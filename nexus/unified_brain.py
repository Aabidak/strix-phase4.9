#!/usr/bin/env python3
"""
STRIX Phase 4.1 — Unified Expert Brain Orchestration Facade
(`$STRIX_CTF_HOME/nexus/unified_brain.py`).

Design invariants (Strict Consolidation — NOT a Competing Engine):
  - Single authoritative orchestration facade reusing STRIX's existing proven modules:
      * `enterprise/state.py` (`AssessmentStateStore`) & `nexus/knowledge_graph.py` (`KnowledgeGraph`)
      * `nexus/discovery_intelligence.py` (`build_domain_intelligence_profile`, `generate_out_of_the_box_hypotheses`)
      * `nexus/endpoint_intelligence.py` (`EndpointIntelligenceManager`)
      * `nexus/task_planner.py` (`build_root_dispatch_plan`, `build_specialist_context_package`, `compute_verification_budget_reservation`)
      * `nexus/hierarchical_agents.py` (`build_180_methodology_agent_routing`)
      * `nexus/kali_tool_intelligence.py` (`discover_kali_tools`)
      * `nexus/finding_accuracy.py` (`FindingAccuracyEngine`, `IndependentVerificationGuard`)
      * `nexus/memory.py` (`ThreeLayerMemory`)
  - ZERO new SQLite databases. ZERO destructive schema migrations.
  - ZERO fabricated observations, tool invocations, findings, or decision records.
  - Every `DecisionRecord` is persisted to existing `state.db:nexus_decisions` AND
    losslessly archived in `store.save_run_dataset(rid, "unified_brain_decisions", ...)`.
  - AG-12 independent verification (`proposer != verifier`, 25% reserve, SHA-256 seals)
    remains strictly untouched and authoritative.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from enterprise.safety import ScopeManifest, check_emergency_stop
from enterprise.state import AssessmentStateStore, utc_now
from nexus.knowledge_graph import KnowledgeGraph
from nexus.memory import ThreeLayerMemory, _sanitize_ident, _sanitize_tech_tokens

VALID_OPERATING_MODES = ("vapt", "bug_bounty", "security_audit", "ctf", "research")


def _new_decision_id(stage: str) -> str:
    tag = _sanitize_ident(stage, max_len=16).upper() or "STEP"
    return f"DEC-{tag}-{uuid.uuid4().hex[:8].upper()}"


@dataclass
class DecisionRecord:
    """Auditable, evidence-backed decision summary (never fabricated hidden reasoning)."""

    decision_id: str
    question: str
    known_facts: list[str] = field(default_factory=list)
    unknowns: list[str] = field(default_factory=list)
    hypotheses: list[str] = field(default_factory=list)
    selected_action: str = ""
    reason_for_selection: str = ""
    alternative_actions: list[str] = field(default_factory=list)
    expected_evidence: list[str] = field(default_factory=list)
    risk_assessment: str = ""
    budget_allocation: dict[str, Any] = field(default_factory=dict)
    result: str = "PENDING"
    next_action: str = ""
    # Traceability metadata
    mode: str = "vapt"
    stage: str = "REASONING"
    agent_name: str = "UnifiedBrain"
    project_id: str = ""
    run_id: str = ""
    evidence_refs: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class _ClassOrInstanceMethod:
    """Descriptor allowing class-level pure calls and instance-level state-updating calls."""

    def __init__(self, func: Any) -> None:
        self.func = func
        self.__name__ = getattr(func, "__name__", "method")
        self.__doc__ = getattr(func, "__doc__", None)
        self.__module__ = getattr(func, "__module__", __name__)

    def __get__(self, instance: Any, owner: Any = None) -> Any:
        def _dispatch(
            exec_rec: dict[str, Any],
            *,
            security_property: str = "",
            probe_token: str = "",
            record_decision: bool = False,
        ) -> dict[str, Any]:
            return self.func(
                instance,
                exec_rec,
                security_property=security_property,
                probe_token=probe_token,
                record_decision=record_decision,
            )

        _dispatch.__name__ = self.__name__
        _dispatch.__qualname__ = f"{getattr(owner, '__name__', 'UnifiedBrain')}.{self.__name__}"
        _dispatch.__doc__ = self.__doc__
        _dispatch.__module__ = self.__module__
        return _dispatch


class UnifiedBrain:
    """
    Single authoritative orchestration facade over STRIX's existing intelligence,
    planning, specialist delegation, verification, and knowledge persistence modules.
    """

    def __init__(
        self,
        store: AssessmentStateStore,
        manifest: ScopeManifest | None = None,
        *,
        run_id: str = "",
        mode: str = "vapt",
    ) -> None:
        self.store = store
        proj = store.load_project() or {}
        if manifest is None:
            saved_m = proj.get("manifest")
            if isinstance(saved_m, dict) and saved_m:
                manifest = ScopeManifest.from_dict(saved_m)
            else:
                manifest = ScopeManifest(
                    project_id=str(proj.get("project_id") or store.project_dir.name),
                    target_id=str(proj.get("target_id") or "TRG-DEFAULT"),
                    primary_domain=str(proj.get("primary_domain") or ""),
                    seed_url=str(proj.get("seed_url") or ""),
                    authorized_subdomains=list(proj.get("authorized_subdomains") or []),
                )
        self.manifest = manifest
        self.project_id = str(proj.get("project_id") or getattr(manifest, "project_id", "") or store.project_dir.name)
        self.run_id = str(run_id or "").strip()
        self.mode = mode if mode in VALID_OPERATING_MODES else "vapt"
        self.kg = KnowledgeGraph(store.db_path)

    # ------------------------------------------------------------------
    # Dataset Helpers (Existing AssessmentStateStore — Zero New DBs)
    # ------------------------------------------------------------------
    def _load_run_ds(self, key: str, default: Any) -> Any:
        if self.run_id and hasattr(self.store, "load_run_dataset"):
            val = self.store.load_run_dataset(self.run_id, key, None)
            if val is not None:
                return val
        return self.store.load_dataset(key, default)

    def _save_run_ds(self, key: str, value: Any) -> None:
        if self.run_id and hasattr(self.store, "save_run_dataset"):
            try:
                self.store.save_run_dataset(self.run_id, key, value)
            except Exception:
                pass
        try:
            self.store.save_dataset(key, value)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # 1. Auditable Decision Record Persistence (Existing state.db:nexus_decisions)
    # ------------------------------------------------------------------
    def record_decision(
        self,
        *,
        stage: str,
        question: str,
        selected_action: str,
        reason_for_selection: str,
        known_facts: list[str] | None = None,
        unknowns: list[str] | None = None,
        hypotheses: list[str] | None = None,
        alternative_actions: list[str] | None = None,
        expected_evidence: list[str] | None = None,
        risk_assessment: str = "LOW — authorized in-scope non-destructive operation",
        budget_allocation: dict[str, Any] | None = None,
        result: str = "RECORDED",
        next_action: str = "",
        agent_name: str = "UnifiedBrain",
        evidence_refs: list[str] | None = None,
    ) -> dict[str, Any]:
        rec = DecisionRecord(
            decision_id=_new_decision_id(stage),
            question=str(question)[:300],
            known_facts=[str(x)[:200] for x in (known_facts or []) if str(x).strip()][:12],
            unknowns=[str(x)[:200] for x in (unknowns or []) if str(x).strip()][:12],
            hypotheses=[str(x)[:120] for x in (hypotheses or []) if str(x).strip()][:12],
            selected_action=str(selected_action)[:260],
            reason_for_selection=str(reason_for_selection)[:360],
            alternative_actions=[str(x)[:180] for x in (alternative_actions or []) if str(x).strip()][:10],
            expected_evidence=[str(x)[:200] for x in (expected_evidence or []) if str(x).strip()][:10],
            risk_assessment=str(risk_assessment)[:240],
            budget_allocation=dict(budget_allocation or {}),
            result=str(result)[:200],
            next_action=str(next_action)[:240],
            mode=self.mode,
            stage=str(stage)[:64],
            agent_name=str(agent_name)[:80],
            project_id=self.project_id,
            run_id=self.run_id,
            evidence_refs=[str(x)[:180] for x in (evidence_refs or []) if str(x).strip()][:10],
        )
        rec_dict = rec.to_dict()

        # 1) Persist directly into existing SQLite table `nexus_decisions` via KnowledgeGraph
        obs_str = (
            f"[{rec.decision_id}] Q: {rec.question} | "
            f"Facts({len(rec.known_facts)}): {'; '.join(rec.known_facts[:3]) or 'none'}"
        )
        und_str = (
            f"Unknowns({len(rec.unknowns)}): {'; '.join(rec.unknowns[:2]) or 'none'} | "
            f"Hyps: {', '.join(rec.hypotheses[:4]) or 'none'} | "
            f"ExpectedEv: {'; '.join(rec.expected_evidence[:2]) or 'none'}"
        )
        rat_str = (
            f"{rec.reason_for_selection} | Alts: {'; '.join(rec.alternative_actions[:2]) or 'none'} | "
            f"Risk: {rec.risk_assessment} | Result: {rec.result} | Next: {rec.next_action}"
        )
        self.kg.record_decision(
            step_phase=f"UB:{rec.mode}:{rec.stage}",
            agent_name=rec.agent_name,
            observation=obs_str,
            understanding=und_str,
            decision=f"{rec.decision_id}: {rec.selected_action}",
            rationale=rat_str,
        )

        # 2) Persist lossless structured JSON array in AssessmentStateStore run dataset
        hist = list(self._load_run_ds("unified_brain_decisions", []) or [])
        hist.append(rec_dict)
        if len(hist) > 250:
            hist = hist[-250:]
        self._save_run_ds("unified_brain_decisions", hist)
        return rec_dict

    def get_decision_records(self, *, limit: int = 100) -> list[dict[str, Any]]:
        recs = list(self._load_run_ds("unified_brain_decisions", []) or [])
        return recs[-max(1, min(250, int(limit))):]

    # ------------------------------------------------------------------
    # 2. Negative Knowledge Management (Engagement-Scoped + Optional Layer C)
    # ------------------------------------------------------------------
    def get_negative_knowledge(self, *, current_target_fingerprint: str = "") -> list[dict[str, Any]]:
        raw_items = list(self._load_run_ds("unified_negative_knowledge", []) or [])
        now_dt = datetime.now(timezone.utc)
        cur_fp = str(current_target_fingerprint or "").strip()
        active: list[dict[str, Any]] = []
        for it in raw_items:
            if not isinstance(it, dict) or it.get("invalidated"):
                continue
            if cur_fp and it.get("target_fingerprint") and str(it.get("target_fingerprint")) != cur_fp:
                continue
            ttl_sec = float(it.get("ttl_seconds") or 86400.0)
            ts_raw = str(it.get("timestamp") or "")
            if ts_raw and ttl_sec > 0:
                try:
                    dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                    if (now_dt - dt).total_seconds() > ttl_sec:
                        continue
                except Exception:
                    pass
            active.append(it)
        return active

    def invalidate_negative_knowledge(
        self,
        *,
        endpoint: str = "",
        subject_id: str = "",
        new_target_fingerprint: str = "",
        reason: str = "target_or_auth_context_changed",
    ) -> dict[str, Any]:
        """Invalidate engagement-scoped negative knowledge when target headers/auth/config change."""
        raw_items = list(self._load_run_ds("unified_negative_knowledge", []) or [])
        ep_norm = str(endpoint or "").strip().lower()
        sub_norm = str(subject_id or "").strip().lower()
        new_fp = str(new_target_fingerprint or "").strip()
        now_iso = utc_now()
        invalidated_ids: list[str] = []
        for it in raw_items:
            if not isinstance(it, dict) or it.get("invalidated"):
                continue
            match = False
            if sub_norm and str(it.get("subject_id") or "").strip().lower() == sub_norm:
                match = True
            elif ep_norm and str(it.get("endpoint") or "").strip().lower() == ep_norm:
                match = True
            elif new_fp and it.get("target_fingerprint") and str(it.get("target_fingerprint")) != new_fp:
                match = True
            if match:
                it["invalidated"] = True
                it["invalidated_at"] = now_iso
                it["invalidation_reason"] = str(reason)[:160]
                invalidated_ids.append(str(it.get("negative_id") or ""))
        if invalidated_ids:
            self._save_run_ds("unified_negative_knowledge", raw_items[-200:])
        return {"invalidated_count": len(invalidated_ids), "invalidated_ids": invalidated_ids}

    def record_negative_knowledge(
        self,
        *,
        kind: str = "disproved_hypothesis",
        subject_id: str = "",
        endpoint: str = "/",
        reason: str = "",
        agent_name: str = "AG-04",
        counterevidence_refs: list[str] | None = None,
        vuln_class: str = "",
        evidence_refs: list[str] | None = None,
        methodology_id: str = "",
        tech_stack: list[str] | None = None,
        ttl_seconds: float = 86400.0,
        target_fingerprint: str = "",
        record_global_pattern: bool = False,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Record evidence-backed negative knowledge (disproved hypothesis, rejected candidate,
        or inapplicable methodology) to prevent redundant low-value re-testing.
        """
        if not subject_id:
            subject_id = f"{vuln_class or kind}:{endpoint}"
        if counterevidence_refs is None and evidence_refs is not None:
            counterevidence_refs = evidence_refs
        entry = {
            "negative_id": f"NEG-{hashlib.sha256(f'{self.run_id}:{kind}:{subject_id}:{endpoint}'.encode()).hexdigest()[:10].upper()}",
            "kind": str(kind)[:48],
            "subject_id": str(subject_id)[:120],
            "endpoint": str(endpoint or "/")[:180],
            "methodology_id": str(methodology_id)[:80],
            "reason": str(reason)[:300],
            "counterevidence_refs": [str(x)[:160] for x in (counterevidence_refs or []) if str(x).strip()][:8],
            "recorded_by": str(agent_name)[:80],
            "project_id": self.project_id,
            "run_id": self.run_id,
            "provenance": f"state.db:{self.project_id}:{self.run_id}",
            "timestamp": utc_now(),
            "ttl_seconds": float(max(1.0, ttl_seconds)),
            "target_fingerprint": str(target_fingerprint or "")[:80],
            "invalidated": False,
            "scope": "engagement_specific_negative_knowledge",
        }
        items = list(self._load_run_ds("unified_negative_knowledge", []) or [])
        # Deduplicate by negative_id while updating timestamp/counterevidence
        replaced = False
        for idx, cur in enumerate(items):
            if cur.get("negative_id") == entry["negative_id"]:
                items[idx] = entry
                replaced = True
                break
        if not replaced:
            items.append(entry)
        self._save_run_ds("unified_negative_knowledge", items[-200:])

        # Optional strictly anonymized Layer C global negative-knowledge counter (NO domains/IPs/secrets)
        if record_global_pattern and (methodology_id or kind):
            try:
                ThreeLayerMemory.record_negative_knowledge(
                    pattern_key=methodology_id or kind,
                    reason_category=kind,
                    tech_stack=tech_stack or [],
                    memory_path=memory_path,
                )
            except Exception:
                pass
        return entry

    def _is_disproved_endpoint_methodology(self, endpoint: str, methodology_id: str = "", hypothesis_id: str = "") -> bool:
        neg = self.get_negative_knowledge()
        ep_norm = str(endpoint or "/").strip().lower()
        mid_norm = str(methodology_id or "").strip().lower()
        hid_norm = str(hypothesis_id or "").strip().lower()
        for item in neg:
            if hid_norm and str(item.get("subject_id") or "").strip().lower() == hid_norm:
                return True
            if mid_norm and ep_norm and str(item.get("endpoint") or "").strip().lower() == ep_norm and str(item.get("methodology_id") or "").strip().lower() == mid_norm:
                return True
        return False

    # ------------------------------------------------------------------
    # 3. Single Authoritative Shared Investigation Context
    # ------------------------------------------------------------------
    def _summarize_phase5_srg(self, srg: Any = None) -> dict[str, Any]:
        try:
            g = srg if srg is not None else self.get_or_create_security_relationship_graph()
            integ = g.validate_integrity()
            paths = g.analyze_defensive_risk_paths()
            type_counts = dict(integ.get("node_types_present") or {})
            return {
                "assessment_id": getattr(g, "assessment_id", self.project_id),
                "node_count": int(integ.get("node_count") or 0),
                "edge_count": int(integ.get("edge_count") or 0),
                "verified_findings_count": int(type_counts.get("VERIFIED_FINDING", 0)),
                "candidate_nodes_count": int(type_counts.get("VULNERABILITY_CANDIDATE", 0)),
                "defensive_risk_paths_count": len(paths),
                "confirmed_risk_paths_count": sum(1 for p in paths if p.get("confirmed_weakness")),
                "integrity_valid": bool(integ.get("valid", True)),
            }
        except Exception:
            return {
                "assessment_id": self.project_id,
                "node_count": 0,
                "edge_count": 0,
                "verified_findings_count": 0,
                "candidate_nodes_count": 0,
                "defensive_risk_paths_count": 0,
                "confirmed_risk_paths_count": 0,
                "integrity_valid": False,
            }

    def _summarize_phase5_ledger(self, ledger: Any = None) -> dict[str, Any]:
        try:
            led = ledger if ledger is not None else self.get_or_create_epistemic_ledger()
            entries = list(getattr(led, "entries", {}).values())
            active = [e for e in entries if getattr(e, "superseded_by", None) is None]
            return {
                "assessment_id": getattr(led, "assessment_id", self.project_id),
                "entries_count": len(entries),
                "active_entries_count": len(active),
                "reviews_count": len(getattr(led, "reviews", []) or []),
                "revisions_count": len(getattr(led, "revisions", []) or []),
                "verified_claims": sorted({e.claim_group for e in active if e.state == "VERIFIED_CONCLUSION"}),
                "contradicted_claims": sorted({e.claim_group for e in active if e.state == "CONTRADICTORY_EVIDENCE"}),
            }
        except Exception:
            return {
                "assessment_id": self.project_id,
                "entries_count": 0,
                "active_entries_count": 0,
                "reviews_count": 0,
                "revisions_count": 0,
                "verified_claims": [],
                "contradicted_claims": [],
            }

    def build_shared_context(
        self,
        *,
        objective: str = "",
        target_domain: str | None = None,
        include_scoped_kb: bool = False,
        max_kb_chars: int = 1200,
    ) -> dict[str, Any]:
        """Build one coherent, evidence-backed context shared across coordinator & all specialists."""
        seed_url = str(getattr(self.manifest, "seed_url", "") or "")
        di = self._load_run_ds("nexus_domain_intelligence", {}) or {}
        hyps_ds = self.store.load_dataset("nexus_oob_hypotheses", []) or []
        kg_hyps = self.kg.get_hypotheses()
        endpoints: list[dict[str, Any]] = []
        try:
            from nexus.endpoint_intelligence import EndpointIntelligenceManager

            ep_snap = EndpointIntelligenceManager(self.store, self.manifest, run_id=self.run_id).get_snapshot()
            endpoints = list(ep_snap.get("endpoints") or [])
        except Exception:
            endpoints = []
        tasks = (
            self.store.get_tool_investigation_tasks(project_id=self.project_id, run_id=self.run_id, limit=150)
            if hasattr(self.store, "get_tool_investigation_tasks")
            else []
        ) or []
        findings = (
            self.store.get_run_findings(self.run_id)
            if (self.run_id and hasattr(self.store, "get_run_findings"))
            else []
        ) or []
        neg_items = self.get_negative_knowledge()
        decisions = self.get_decision_records(limit=25)

        tech_raw: list[str] = []
        app_m = di.get("application_model") or {}
        for k in ("technologies", "frameworks", "tech_stack"):
            val = di.get(k) or app_m.get(k) or []
            if isinstance(val, list):
                tech_raw.extend(str(x) for x in val)
        tech_tokens = _sanitize_tech_tokens(tech_raw)

        known_facts: list[str] = [f"Authorized scope target: {seed_url}"]
        if di.get("live_probed"):
            known_facts.append(f"Live target probed (status={di.get('http_status', 'observed')}, endpoints={len(endpoints)})")
        if tech_tokens:
            known_facts.append(f"Detected technology tokens: {', '.join(tech_tokens[:6])}")
        for ep in endpoints[:6]:
            known_facts.append(
                f"Endpoint {ep.get('http_method', 'GET')} {ep.get('url_path', '/')} "
                f"[access={ep.get('access_class', 'unknown')}, status={ep.get('testing_status', 'discovered')}]"
            )

        untested_eps = [
            f"{ep.get('http_method', 'GET')} {ep.get('url_path', '/')}"
            for ep in endpoints
            if str(ep.get("testing_status") or "discovered").lower() in ("discovered", "untested", "pending")
        ]
        unknowns: list[str] = []
        if untested_eps:
            unknowns.append(f"Untested endpoints ({len(untested_eps)}): {', '.join(untested_eps[:5])}")
        open_hyps = [
            h for h in hyps_ds
            if str(h.get("status") or "hypothesized").lower() not in ("rejected", "disproved", "confirmed")
            and not self._is_disproved_endpoint_methodology(
                (h.get("affected_endpoints") or ["/"])[0],
                hypothesis_id=str(h.get("hypothesis_id") or ""),
            )
        ]
        for h in open_hyps[:5]:
            unknowns.append(f"Unverified hypothesis {h.get('hypothesis_id')}: {str(h.get('title') or '')[:100]}")
        if findings:
            unknowns.append(f"{len(findings)} candidate/recorded findings require independent AG-12 verification check")

        ver_budget: dict[str, Any] = {"findings_count": len(findings)}
        try:
            from nexus.task_planner import compute_verification_budget_reservation

            ver_budget = compute_verification_budget_reservation(
                findings_count=len(findings),
                has_primary_tasks=any(str(t.get("status") or "").lower() in ("queued", "assigned", "dispatched", "running") for t in tasks),
            )
        except Exception:
            pass

        srg_summary = self._summarize_phase5_srg()
        ledger_summary = self._summarize_phase5_ledger()

        eff_objective = str(objective or "").strip()
        if include_scoped_kb or eff_objective:
            try:
                q_str = eff_objective or " ".join(tech_tokens[:4]) or getattr(self.manifest, "primary_domain", "") or "web security"
                scoped_res = self.retrieve_objective_scoped_knowledge(
                    q_str,
                    objective=eff_objective,
                    target_domain=target_domain,
                    top_k=3,
                    max_total_chars=max(400, int(max_kb_chars or 1200)),
                )
                scoped_summary = {
                    "queried": True,
                    "query": q_str[:160],
                    "objective": eff_objective[:160],
                    "results_count": len(scoped_res.get("results") or []),
                    "total_chars": int(scoped_res.get("total_chars") or 0),
                    "knowledge_ids": [r.get("knowledge_id") for r in (scoped_res.get("results") or [])[:5] if r.get("knowledge_id")],
                }
            except Exception:
                scoped_summary = {"queried": False, "results_count": 0, "total_chars": 0, "knowledge_ids": []}
        else:
            cached_kb = self._load_run_ds("phase5_scoped_kb_summary", {})
            scoped_summary = dict(cached_kb) if isinstance(cached_kb, dict) and cached_kb else {
                "queried": False,
                "results_count": 0,
                "total_chars": 0,
                "knowledge_ids": [],
            }

        recent_tool_sels = list(self._load_run_ds("unified_tool_selections", []) or [])[-5:]
        recent_tool_outcomes = list(self._load_run_ds("unified_tool_outcomes", []) or [])[-5:]

        return {
            "project_id": self.project_id,
            "run_id": self.run_id,
            "mode": self.mode,
            "target_url": seed_url,
            "emergency_stop_active": check_emergency_stop(self.store.project_dir),
            "technologies": tech_tokens,
            "known_facts": known_facts,
            "unknowns": unknowns,
            "endpoints_count": len(endpoints),
            "active_hypotheses_count": len(open_hyps),
            "kg_hypotheses_count": len(kg_hyps),
            "tasks_count": len(tasks),
            "findings_count": len(findings),
            "negative_knowledge_count": len(neg_items),
            "negative_knowledge_summary": [
                {
                    "negative_id": n.get("negative_id"),
                    "subject_id": n.get("subject_id"),
                    "endpoint": n.get("endpoint"),
                    "methodology_id": n.get("methodology_id"),
                    "reason": n.get("reason"),
                }
                for n in neg_items[-10:]
            ],
            "recent_decisions_count": len(decisions),
            "verification_budget_reservation": ver_budget,
            "phase5_relationship_graph_summary": srg_summary,
            "phase5_epistemic_ledger_summary": ledger_summary,
            "phase5_scoped_knowledge_summary": scoped_summary,
            "recent_tool_selections": recent_tool_sels,
            "recent_tool_outcomes": recent_tool_outcomes,
        }

    # ------------------------------------------------------------------
    # 4. Unified Planning & Specialist Dispatch (Reuses Existing Planner!)
    # ------------------------------------------------------------------
    def plan_investigation_dispatch(
        self,
        *,
        refresh: bool = False,
        wave_filter: str = "all",
        operator_instruction: str = "",
        cfg: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Authoritative entry for building Wave-1 / Wave-2 specialist dispatch plans.
        Reuses `discovery_intelligence`, `hierarchical_agents`, `kali_tool_intelligence`,
        and `task_planner` directly while filtering out disproved Negative Knowledge and
        persisting an auditable `DecisionRecord` to `state.db:nexus_decisions`.
        """
        from nexus.config_manager import load_config
        from nexus.discovery_intelligence import (
            build_domain_intelligence_profile,
            generate_out_of_the_box_hypotheses,
        )
        from nexus.hierarchical_agents import build_180_methodology_agent_routing
        from nexus.kali_tool_intelligence import discover_kali_tools
        from nexus.task_planner import build_root_dispatch_plan

        if check_emergency_stop(self.store.project_dir):
            return {"blocked": True, "reason": "emergency_stop_active", "project_id": self.project_id, "run_id": self.run_id}

        di = self._load_run_ds("nexus_domain_intelligence", {}) or {}
        cached_plan = self._load_run_ds("specialist_dispatch_plan", None) if not refresh else None
        if not refresh and not isinstance(cached_plan, dict) and self.run_id:
            _dp_file = self.store.project_dir / "runs" / self.run_id / "specialist_dispatch_plan.json"
            if _dp_file.is_file():
                try:
                    import json as _ub_json
                    _loaded_dp = _ub_json.loads(_dp_file.read_text(encoding="utf-8"))
                    if isinstance(_loaded_dp, dict) and _loaded_dp.get("wave1_primary_specialists") is not None:
                        cached_plan = _loaded_dp
                except Exception:
                    cached_plan = None

        # Fast-path for Turn-1 MCP dispatch: reuse pre-flight run-scoped specialist_dispatch_plan when refresh=False
        # unless negative knowledge has disproved hypotheses mid-run or no cached plan exists yet.
        hyps_existing = self.store.load_dataset("nexus_oob_hypotheses", []) or []
        suppressed_hyps: list[str] = []
        hyps_active: list[dict[str, Any]] = []
        for h in hyps_existing:
            hid = str(h.get("hypothesis_id") or "")
            ep = (h.get("affected_endpoints") or ["/"])[0]
            if str(h.get("status") or "").lower() in ("rejected", "disproved") or self._is_disproved_endpoint_methodology(ep, hypothesis_id=hid):
                suppressed_hyps.append(hid)
            else:
                hyps_active.append(h)

        import os as _ub_os
        eff_op_instr = (
            str(operator_instruction or "").strip()
            or str(getattr(self.manifest, "operator_instruction", "") or "").strip()
            or str(_ub_os.environ.get("STRIX_OPERATOR_INSTRUCTION", "") or "").strip()
        )
        _cached_op_mismatch = bool(
            eff_op_instr
            and isinstance(cached_plan, dict)
            and str(cached_plan.get("operator_instruction") or "").strip() != eff_op_instr
        )

        if not refresh and not _cached_op_mismatch and isinstance(cached_plan, dict) and not suppressed_hyps and cached_plan.get("wave1_primary_specialists"):
            plan = cached_plan
        else:
            if refresh or not di.get("live_probed"):
                di = build_domain_intelligence_profile(
                    self.store,
                    self.manifest,
                    probe_live=True,
                    probe_discovery_files=bool(refresh),
                    run_id=self.run_id,
                    force_refresh=refresh,
                )

            hyps_all = self.store.load_dataset("nexus_oob_hypotheses", []) or generate_out_of_the_box_hypotheses(self.store, di)
            suppressed_hyps = []
            hyps_active = []
            for h in hyps_all:
                hid = str(h.get("hypothesis_id") or "")
                ep = (h.get("affected_endpoints") or ["/"])[0]
                if str(h.get("status") or "").lower() in ("rejected", "disproved") or self._is_disproved_endpoint_methodology(ep, hypothesis_id=hid):
                    suppressed_hyps.append(hid)
                else:
                    hyps_active.append(h)

            eff_cfg = cfg if cfg is not None else load_config()
            inv = discover_kali_tools(use_cache_max_age_sec=300)
            routing_180 = build_180_methodology_agent_routing(self.manifest, cfg=eff_cfg, inventory=inv)
            plan = build_root_dispatch_plan(
                self.store,
                self.manifest,
                di,
                hyps_active,
                run_id=self.run_id,
                operator_instruction=eff_op_instr,
                routing_180=routing_180,
                kali_inventory=inv,
                cfg=eff_cfg,
                persist_tasks=True,
            )

        # Persist auditable DecisionRecord into existing state.db:nexus_decisions
        shared_ctx = self.build_shared_context()
        w1 = plan.get("wave1_primary_specialists") or []
        na_domains = plan.get("not_applicable_domains") or []
        selected_specs = [f"{s.get('specialist_id')} ({s.get('agent_name')})" for s in w1]
        alt_actions = [f"SKIPPED/NA: {d}" for d in na_domains[:6]]
        if suppressed_hyps:
            alt_actions.append(f"SUPPRESSED_BY_NEGATIVE_KNOWLEDGE: {', '.join(suppressed_hyps[:4])}")
        expected_ev = [
            f"{s.get('specialist_id')}: reproducible HTTP/tool evidence on {', '.join(str(t.get('endpoint') or '/') for t in (s.get('tasks') or [])[:2]) or '/'}"
            for s in w1[:4]
        ] or ["Evidence-backed endpoint observations and safe validation outputs"]

        dec = self.record_decision(
            stage="PLAN_DISPATCH",
            question=f"Which specialist investigations offer the highest authorized information gain on {self.manifest.seed_url}?",
            known_facts=shared_ctx["known_facts"],
            unknowns=shared_ctx["unknowns"],
            hypotheses=[str(h.get("hypothesis_id") or "") for h in hyps_active[:8]],
            selected_action=f"Dispatch Wave-1 specialists: {', '.join(selected_specs) or 'none'} (Wave-2 AG-12 reserved)",
            reason_for_selection=(
                f"Evidence-backed domain intelligence selected {len(w1)} applicable Wave-1 specialist team(s) "
                f"from {len(hyps_active)} active hypotheses ({len(suppressed_hyps)} suppressed by negative knowledge, "
                f"{plan.get('duplicates_prevented', 0)} duplicate tasks prevented)."
            ),
            alternative_actions=alt_actions,
            expected_evidence=expected_ev,
            risk_assessment="LOW — bounded non-destructive in-scope investigation with 25% AG-12 verification reserve protected",
            budget_allocation=plan.get("budget_allocation") or shared_ctx["verification_budget_reservation"],
            result=f"PLANNED:{len(w1)}_WAVE1_SPECIALISTS",
            next_action="Execute Wave-1 specialists with shared context, return evidence to coordinator, then run AG-12 verification",
            agent_name="UnifiedBrain:Coordinator",
            evidence_refs=[f"domain_intel:live_probed={bool(di.get('live_probed'))}"],
        )

        if self.run_id and hasattr(self.store, "save_run_dataset"):
            try:
                self.store.save_run_dataset(self.run_id, "specialist_dispatch_plan", plan)
            except Exception:
                pass

        return {
            "plan": plan,
            "decision_record": dec,
            "shared_context": shared_ctx,
            "suppressed_by_negative_knowledge": suppressed_hyps,
            "wave_filter": wave_filter,
        }

    # ------------------------------------------------------------------
    # 5. Specialist Context Delivery (Shared Context + Existing Builder)
    # ------------------------------------------------------------------
    def get_specialist_context(
        self,
        specialist_id: str,
        *,
        tasks: list[dict[str, Any]] | None = None,
        shared_discoveries: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Deliver authoritative specialist context enriched with UnifiedBrain shared state & negative knowledge."""
        from nexus.kali_tool_intelligence import discover_kali_tools
        from nexus.specialist_registry import SPECIALIST_REGISTRY_BY_ID, resolve_specialist_id
        from nexus.task_planner import build_specialist_context_package

        sid = resolve_specialist_id(specialist_id)
        if not sid or sid not in SPECIALIST_REGISTRY_BY_ID:
            return {"error": f"Unknown specialist_id '{specialist_id}'"}

        di = self._load_run_ds("nexus_domain_intelligence", {}) or {}
        inv = discover_kali_tools(use_cache_max_age_sec=300)
        eff_tasks = tasks if tasks is not None else (
            self.store.get_tool_investigation_tasks(project_id=self.project_id, run_id=self.run_id, limit=150)
            if hasattr(self.store, "get_tool_investigation_tasks")
            else []
        )
        eff_shared = shared_discoveries if shared_discoveries is not None else (
            self._load_run_ds("nexus_shared_discoveries", []) or []
        )
        pkg = build_specialist_context_package(
            self.store,
            self.manifest,
            sid,
            eff_tasks,
            domain_intel=di,
            shared_discoveries=eff_shared,
            kali_inventory=inv,
            run_id=self.run_id,
        )
        shared_ctx = self.build_shared_context()
        neg = self.get_negative_knowledge()

        # Enrich existing package non-destructively with unified shared brain context
        as_model = self._load_run_ds("unified_attack_surface_model", {}) or {}
        pkg["unified_brain_context"] = {
            "mode": self.mode,
            "known_facts": shared_ctx["known_facts"][:8],
            "unknowns": shared_ctx["unknowns"][:8],
            "negative_knowledge_do_not_repeat": [
                {"subject_id": n["subject_id"], "endpoint": n["endpoint"], "reason": n["reason"]}
                for n in neg[-8:]
            ],
            "cross_endpoint_inconsistencies": list(as_model.get("cross_endpoint_inconsistencies") or [])[:5],
            "property_hypotheses_priority": [
                {
                    "hypothesis_id": h.get("hypothesis_id"),
                    "security_property": h.get("security_property"),
                    "endpoints": h.get("endpoints"),
                    "discriminating_test": h.get("discriminating_test"),
                }
                for h in (as_model.get("property_driven_hypotheses") or [])[:5]
            ],
            "recent_decision_ids": [d["decision_id"] for d in self.get_decision_records(limit=5)],
            "ag12_independence_rule": "Proposing specialist CANNOT independently verify its own finding; escalate to AG-12.",
        }

        dec = self.record_decision(
            stage="DELEGATE_SPECIALIST",
            question=f"What focused context and guardrails should {sid} ({pkg.get('agent_name')}) receive?",
            known_facts=shared_ctx["known_facts"][:5],
            unknowns=shared_ctx["unknowns"][:5],
            hypotheses=[str(t.get("parent_finding_id") or t.get("task_id") or "") for t in (pkg.get("assigned_tasks") or [])[:5]],
            selected_action=f"Provide shared context package to {sid} with {len(pkg.get('assigned_tasks') or [])} assigned task(s)",
            reason_for_selection=f"Specialist {sid} owns matched domain tasks; injecting {len(neg)} negative-knowledge guard(s) prevents duplicate probing.",
            expected_evidence=[f"Structured evidence_ref & command/HTTP trace returned to coordinator by {sid}"],
            budget_allocation=shared_ctx["verification_budget_reservation"],
            result="CONTEXT_DELIVERED",
            next_action=f"{sid} executes authorized tests and reports results back to UnifiedBrain coordinator",
            agent_name=f"UnifiedBrain->{sid}",
        )
        pkg["decision_record"] = dec
        return pkg

    # ------------------------------------------------------------------
    # 6. Central Result Ingestion & Hypothesis / Negative Knowledge Closure
    # ------------------------------------------------------------------
    def record_hypothesis_outcome(
        self,
        *,
        hypothesis_id: str,
        status: str,
        agent_name: str,
        evidence_ref: str = "",
        counterevidence: str = "",
        reason: str = "",
        endpoint: str = "",
        methodology_id: str = "",
        record_global_pattern: bool = False,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Single authoritative handler for hypothesis state transitions.
        - NEVER converts a hypothesis directly into an independently verified finding.
        - Automatically records structured Negative Knowledge when a hypothesis is disproved/rejected.
        - Persists an auditable DecisionRecord into `state.db:nexus_decisions`.
        """
        hid = str(hypothesis_id or "").strip()
        st_norm = str(status or "inconclusive").strip().lower()
        if not hid:
            return {"ok": False, "error": "hypothesis_id is required"}

        hyps = self.store.load_dataset("nexus_oob_hypotheses", []) or []
        matched = None
        for h in hyps:
            if str(h.get("hypothesis_id") or "") == hid:
                h["status"] = st_norm
                h["verified_by"] = agent_name
                h["updated_at"] = utc_now()
                if evidence_ref:
                    h["verification_evidence"] = evidence_ref[:400]
                if counterevidence:
                    h["counterevidence_observed"] = counterevidence[:400]
                matched = h
                break

        eff_ep = endpoint or ((matched.get("affected_endpoints") or ["/"])[0] if matched else "/")
        eff_mid = methodology_id or ((matched.get("recommended_methodologies") or [""])[0] if matched else "")
        if matched is not None:
            self.store.save_dataset("nexus_oob_hypotheses", hyps)

        # Always keep existing `state.db:nexus_hypotheses` synchronized with evidence-calibrated state
        kg_status_map = {
            "confirmed": "Likely",  # Never auto-confirm finding without AG-12!
            "supported": "Likely",
            "likely": "Likely",
            "rejected": "Rejected",
            "disproved": "Rejected",
            "false_positive": "Rejected",
            "inconclusive": "Inconclusive",
        }
        conf_state_map = {
            "rejected": "DISPROVED",
            "disproved": "DISPROVED",
            "false_positive": "DISPROVED",
            "supported": "SUPPORTED",
            "likely": "SUPPORTED",
            "confirmed": "SUPPORTED",
            "inconclusive": "INCONCLUSIVE",
        }
        cal_conf_state = conf_state_map.get(st_norm, "SUSPECTED")
        self.kg.upsert_hypothesis({
            "hypothesis_id": hid,
            "title": (matched or {}).get("title", hid),
            "security_concept": ", ".join((matched or {}).get("vulnerability_classes") or [])[:180] or eff_mid,
            "endpoint": eff_ep,
            "trust_boundary": (matched or {}).get("cross_feature_interactions", "")[:180],
            "supporting": [x for x in [(matched or {}).get("supporting_evidence", ""), evidence_ref] if x],
            "contradicting": [x for x in [counterevidence, reason] if x],
            "confidence": cal_conf_state,
            "potential_impact": (matched or {}).get("assumption_failure_modes", "")[:240],
            "prerequisites": (matched or {}).get("prerequisites", ""),
            "safe_validation_method": (matched or {}).get("safe_verification_steps", ""),
            "required_accounts": (matched or {}).get("prerequisites", ""),
            "fp_criteria": (matched or {}).get("counterevidence_criteria", ""),
            "remediation_hint": "",
            "status": kg_status_map.get(st_norm, "Unresolved"),
        })

        neg_entry = None
        alt_pivots: list[dict[str, Any]] = []
        if st_norm in ("rejected", "disproved", "false_positive"):
            neg_entry = self.record_negative_knowledge(
                kind="disproved_hypothesis",
                subject_id=hid,
                endpoint=eff_ep,
                reason=reason or counterevidence or f"Hypothesis {hid} disproved by {agent_name}",
                agent_name=agent_name,
                counterevidence_refs=[x for x in [counterevidence, evidence_ref] if x],
                methodology_id=eff_mid,
                tech_stack=self.build_shared_context().get("technologies") or [],
                record_global_pattern=record_global_pattern,
                memory_path=memory_path,
            )
            # Phase 4.2.1 Generative Adaptive Investigation: synthesize bounded alternative pivot hypothesis
            # (never re-pivots an already-pivoted hypothesis to guarantee clean termination).
            if not hid.startswith("PIVOT-HYP-"):
                alt_pivots = self._synthesize_disproof_pivots(
                    disproved_hypothesis_id=hid,
                    endpoint=eff_ep,
                    counterevidence=counterevidence or reason,
                    methodology_id=eff_mid,
                )

        next_act = (
            f"Suppress redundant probes on {hid} via negative knowledge; pivot to {len(alt_pivots)} alternative hypothesis ({alt_pivots[0]['hypothesis_id']})"
            if (neg_entry and alt_pivots)
            else (
                "Suppress redundant probes on this disproved hypothesis via negative knowledge"
                if neg_entry
                else (
                    "Escalate supported hypothesis candidate with evidence_ref to AG-12 independent verification"
                    if st_norm in ("supported", "likely", "confirmed")
                    else "Select alternative safe test or mark INCONCLUSIVE if budget exhausted"
                )
            )
        )
        dec = self.record_decision(
            stage="HYPOTHESIS_EVALUATION",
            question=f"Does collected evidence support or disprove hypothesis {hid} on {eff_ep}?",
            known_facts=[x for x in [f"Endpoint: {eff_ep}", f"Evidence: {evidence_ref}" if evidence_ref else "", f"Counterevidence: {counterevidence}" if counterevidence else ""] if x],
            unknowns=[p["title"] for p in alt_pivots] if alt_pivots else ([] if neg_entry else [f"Independent AG-12 verification pending for {hid}"]),
            hypotheses=[hid] + [p["hypothesis_id"] for p in alt_pivots],
            selected_action=f"Transition {hid} -> {st_norm}" + (f" & record {neg_entry['negative_id']}" if neg_entry else "") + (f" & pivot->{alt_pivots[0]['hypothesis_id']}" if alt_pivots else ""),
            reason_for_selection=reason or counterevidence or evidence_ref or f"Evaluated by {agent_name}",
            expected_evidence=[p["evidence_to_confirm"] for p in alt_pivots[:2]] if alt_pivots else (["AG-12 independent reproduction + SHA-256 seal"] if not neg_entry else []),
            result=cal_conf_state,
            next_action=next_act,
            agent_name=agent_name,
            evidence_refs=[x for x in [evidence_ref, counterevidence] if x],
        )
        return {
            "ok": True,
            "hypothesis_id": hid,
            "status": st_norm,
            "confidence_state": cal_conf_state,
            "endpoint": eff_ep,
            "negative_knowledge_recorded": neg_entry,
            "alternative_hypotheses_generated": alt_pivots,
            "decision_record": dec,
        }

    def _synthesize_disproof_pivots(
        self,
        *,
        disproved_hypothesis_id: str,
        endpoint: str,
        counterevidence: str,
        methodology_id: str = "",
    ) -> list[dict[str, Any]]:
        """
        Phase 4.2.1 Adaptive Disproof Pivot:
        Analyzes which assumption failed when a hypothesis was disproved and generates
        bounded, non-redundant alternative testable hypotheses (never bypassing scope/auth).
        """
        ce_low = str(counterevidence or "").lower()
        ep = str(endpoint or "/")
        pivots: list[dict[str, Any]] = []

        # Case 1: Anonymous / unauthenticated access denied (401/403) -> DO NOT conclude resource is secure;
        # pivot to authenticated horizontal/vertical authorization verification with authorized synthetic accounts!
        if any(k in ce_low for k in ("401", "403", "unauthorized", "forbidden", "unauthenticated", "anonymous", "auth required")):
            pid = f"PIVOT-HYP-{hashlib.sha256(f'authz_pivot:{disproved_hypothesis_id}:{ep}'.encode()).hexdigest()[:8].upper()}"
            if not self._is_disproved_endpoint_methodology(ep, methodology_id="bola_idor", hypothesis_id=pid):
                is_admin = any(k in ep.lower() for k in ("admin", "manage", "config", "audit", "approve", "export"))
                sec_prop = "vertical_privilege_boundary" if is_admin else "horizontal_authorization_isolation"
                meth_h = "bfla_assessment" if is_admin else "bola_idor"
                pivots.append({
                    "hypothesis_id": pid,
                    "parent_disproved_id": disproved_hypothesis_id,
                    "disproved_assumption": f"Unauthenticated/anonymous access was denied on {ep} ({counterevidence[:120]}).",
                    "security_property": sec_prop,
                    "title": f"Authenticated {'Vertical Role' if is_admin else 'Horizontal Ownership'} Pivot on {ep} (after unauth denial)",
                    "endpoints": [ep],
                    "supporting_observations": [f"Anonymous request rejected on {ep}; authentication gate exists, leaving authenticated authorization untested."],
                    "contradicting_observations": [f"Prior hypothesis {disproved_hypothesis_id} disproved: {counterevidence[:160]}"],
                    "competing_explanations": [
                        f"Endpoint {ep} validates session authentication (401/403 unauth) but fails to enforce {'admin role checks' if is_admin else 'per-object ownership'} for authenticated standard users.",
                        f"Endpoint {ep} enforces both authentication AND server-side {'RBAC role checks' if is_admin else 'owner_id scoping'} for authenticated principals.",
                    ],
                    "discriminating_test": (
                        f"Using authorized synthetic {'standard user vs admin' if is_admin else 'User A vs User B'} test accounts, "
                        f"invoke {ep} with a valid low-privilege/User-A session and compare against expected HTTP 403/404."
                    ),
                    "required_evidence": [f"Authenticated differential HTTP trace on {ep} showing role/owner boundary behavior"],
                    "expected_outcomes": {
                        "if_vulnerable": f"Authenticated {'standard user accesses admin action' if is_admin else 'User A accesses User B resource'} with HTTP 200",
                        "if_secure": "Server consistently returns HTTP 403/404 for unauthorized authenticated principal",
                    },
                    "evidence_to_confirm": f"Authenticated {'standard user' if is_admin else 'foreign user'} receives privileged/foreign data or mutates state on {ep}.",
                    "evidence_to_disprove": f"Authenticated {'standard user' if is_admin else 'User A targeting User B resource'} receives consistent HTTP 403/404.",
                    "confidence_state": "SUSPECTED",
                    "confidence_score": 0.42,
                    "confidence_justification": f"Elevated from UNOBSERVED to SUSPECTED because {ep} enforced anonymous denial without yet demonstrating authenticated {sec_prop}.",
                    "expected_value_score": 85,
                    "recommended_methodology": meth_h,
                    "recommended_specialist": "AG-08",
                    "provenance": f"disproof_pivot:{disproved_hypothesis_id}",
                    "status": "hypothesized",
                })
        # Case 4: Webhook/callback URL allowlist enforced -> pivot to webhook signature & replay verification
        elif (
            any(k in ce_low for k in ("egress blocked", "signature", "webhook", "callback"))
            or ("allowlist" in ce_low and any(w in f"{ce_low} {ep.lower()}" for w in ("webhook", "callback", "url", "egress")))
        ):
            pid = f"PIVOT-HYP-{hashlib.sha256(f'webhook_pivot:{disproved_hypothesis_id}:{ep}'.encode()).hexdigest()[:8].upper()}"
            if not self._is_disproved_endpoint_methodology(ep, methodology_id="business_logic", hypothesis_id=pid):
                pivots.append({
                    "hypothesis_id": pid,
                    "parent_disproved_id": disproved_hypothesis_id,
                    "disproved_assumption": f"Outbound egress/allowlist held on {ep} ({counterevidence[:120]}).",
                    "security_property": "webhook_callback_integrity",
                    "title": f"Webhook Signature, Timestamp Window & Replay Pivot on {ep}",
                    "endpoints": [ep],
                    "supporting_observations": [f"Outbound URL filter enforced on {ep}; inbound signature verification and event replay protection remain unverified."],
                    "contradicting_observations": [f"Prior hypothesis {disproved_hypothesis_id} disproved: {counterevidence[:160]}"],
                    "competing_explanations": [
                        f"Webhook handler {ep} accepts unsigned/replayed callbacks or ignores timestamp tolerance.",
                        f"Webhook handler {ep} validates cryptographic HMAC signatures and rejects stale/replayed event IDs.",
                    ],
                    "discriminating_test": f"In isolated local fixture, submit an unsigned/replayed synthetic webhook event to {ep} and verify strict 401/403/409 rejection.",
                    "required_evidence": [f"HTTP response & state check for unsigned/replayed callback on {ep}"],
                    "expected_outcomes": {
                        "if_vulnerable": f"Unsigned or replayed callback mutates internal workflow state on {ep}",
                        "if_secure": f"Server rejects unsigned/replayed callback with 401/403/409 and zero state change",
                    },
                    "evidence_to_confirm": f"Server processes unsigned or duplicate webhook event on {ep}.",
                    "evidence_to_disprove": f"Server rejects invalid signature and duplicate event IDs on {ep}.",
                    "confidence_state": "SUSPECTED",
                    "confidence_score": 0.36,
                    "confidence_justification": f"SUSPECTED pivot after URL egress check on {ep}; evaluates inbound callback authenticity.",
                    "expected_value_score": 78,
                    "recommended_methodology": "business_logic",
                    "recommended_specialist": "AG-09",
                    "provenance": f"disproof_pivot:{disproved_hypothesis_id}",
                    "status": "hypothesized",
                })
        # Case 3: Mass-assignment / DTO field rejected on standard JSON field -> pivot to parameter alias / content-type boundary
        elif any(k in ce_low for k in ("422", "400", "stripped", "ignored", "not allowed", "allowlist", "mass assignment", "dto")):
            pid = f"PIVOT-HYP-{hashlib.sha256(f'alias_pivot:{disproved_hypothesis_id}:{ep}'.encode()).hexdigest()[:8].upper()}"
            if not self._is_disproved_endpoint_methodology(ep, methodology_id="http_parameter_pollution", hypothesis_id=pid):
                pivots.append({
                    "hypothesis_id": pid,
                    "parent_disproved_id": disproved_hypothesis_id,
                    "disproved_assumption": f"Direct JSON field binding was filtered/rejected on {ep} ({counterevidence[:120]}).",
                    "security_property": "parameter_alias_and_precedence",
                    "title": f"Parameter Alias & Alternate Content-Type Parser Pivot on {ep}",
                    "endpoints": [ep],
                    "supporting_observations": [f"Primary JSON DTO rejected privileged property on {ep}; aliased field names (camelCase/snake_case) and form/multipart parsers remain untested."],
                    "contradicting_observations": [f"Prior hypothesis {disproved_hypothesis_id} disproved: {counterevidence[:160]}"],
                    "competing_explanations": [
                        f"Alternate serializer/parser (form-urlencoded, nested object, or aliased key) on {ep} bypasses the JSON DTO allowlist.",
                        f"Server enforces strict schema validation across all content types and parameter aliases on {ep}.",
                    ],
                    "discriminating_test": f"With a synthetic standard account, verify whether {ep} rejects alternate Content-Type or aliased keys (e.g. camelCase vs snake_case) with 400/415/422.",
                    "required_evidence": [f"Differential parser/alias response trace on {ep}"],
                    "expected_outcomes": {
                        "if_vulnerable": f"Alternate content-type or aliased parameter persists privileged state change on {ep}",
                        "if_secure": f"Server rejects unsupported media types (415) and ignores aliased keys consistently on {ep}",
                    },
                    "evidence_to_confirm": f"Privileged attribute updated via alternate parameter alias or parser on {ep}.",
                    "evidence_to_disprove": f"Consistent 400/415/422 or zero state change across aliases and content types on {ep}.",
                    "confidence_state": "SUSPECTED",
                    "confidence_score": 0.34,
                    "confidence_justification": f"SUSPECTED pivot after direct JSON DTO rejection on {ep}; checks parser/alias consistency without repeating disproved field.",
                    "expected_value_score": 76,
                    "recommended_methodology": "mass_assignment",
                    "recommended_specialist": "AG-06",
                    "provenance": f"disproof_pivot:{disproved_hypothesis_id}",
                    "status": "hypothesized",
                })
        # Case 2: Read/GET exposure confirmed non-sensitive public metadata -> pivot to state-changing methods / parameter tampering
        elif any(k in ce_low for k in ("public", "non-sensitive", "static", "feature flag", "read-only", "intended")):
            pid = f"PIVOT-HYP-{hashlib.sha256(f'mut_pivot:{disproved_hypothesis_id}:{ep}'.encode()).hexdigest()[:8].upper()}"
            if not self._is_disproved_endpoint_methodology(ep, methodology_id="bfla_assessment", hypothesis_id=pid):
                pivots.append({
                    "hypothesis_id": pid,
                    "parent_disproved_id": disproved_hypothesis_id,
                    "disproved_assumption": f"GET read response on {ep} was confirmed non-sensitive ({counterevidence[:120]}).",
                    "security_property": "http_method_policy_asymmetry",
                    "title": f"State-Changing Method & Mutation Pivot on {ep} (after benign GET read)",
                    "endpoints": [ep],
                    "supporting_observations": [f"GET {ep} returned benign public data; write methods (POST/PUT/PATCH/DELETE) remain untested."],
                    "contradicting_observations": [f"Prior hypothesis {disproved_hypothesis_id} disproved: {counterevidence[:160]}"],
                    "competing_explanations": [
                        f"Route {ep} permits unauthenticated/under-authorized write methods (PUT/PATCH/POST) because read middleware exempted the path.",
                        f"Route {ep} strictly restricts non-GET methods with HTTP 405/401/403.",
                    ],
                    "discriminating_test": f"Send safe non-destructive OPTIONS / benign PUT/PATCH probe to {ep} to verify whether mutating methods enforce 401/403/405.",
                    "required_evidence": [f"HTTP status & Allow/error response for non-GET methods on {ep}"],
                    "expected_outcomes": {
                        "if_vulnerable": f"Mutating method accepted on {ep} without required authorization",
                        "if_secure": f"HTTP 405 Method Not Allowed or 401/403 enforced on {ep}",
                    },
                    "evidence_to_confirm": f"Server accepts unauthorized state mutation on {ep}.",
                    "evidence_to_disprove": f"Server returns HTTP 405/401/403 for all non-GET methods on {ep}.",
                    "confidence_state": "SUSPECTED",
                    "confidence_score": 0.35,
                    "confidence_justification": f"SUSPECTED pivot after benign GET read on {ep}; verifies write-path isolation without repeating read check.",
                    "expected_value_score": 74,
                    "recommended_methodology": "bfla_assessment",
                    "recommended_specialist": "AG-08",
                    "provenance": f"disproof_pivot:{disproved_hypothesis_id}",
                    "status": "hypothesized",
                })
        # Case 5 (Phase 4.7 GAP-09): HTTP 404 route missing -> NEVER treat as security control; pivot to route/method discovery!
        elif any(k in ce_low for k in ("404", "not found", "missing_route", "no route")):
            pid = f"PIVOT-HYP-{hashlib.sha256(f'route_pivot:{disproved_hypothesis_id}:{ep}'.encode()).hexdigest()[:8].upper()}"
            if not self._is_disproved_endpoint_methodology(ep, methodology_id="endpoint_discovery", hypothesis_id=pid):
                pivots.append({
                    "hypothesis_id": pid,
                    "parent_disproved_id": disproved_hypothesis_id,
                    "disproved_assumption": f"Target returned HTTP 404 for {ep} ({counterevidence[:120]}).",
                    "security_property": "route_and_method_discovery",
                    "title": f"Route & Alternate HTTP Method Discovery Pivot after 404 on {ep}",
                    "endpoints": [ep],
                    "supporting_observations": [f"HTTP 404 observed on {ep}; endpoint may require a different HTTP method, API version prefix, or trailing slash."],
                    "contradicting_observations": [f"Initial probe returned 404: {counterevidence[:160]}"],
                    "competing_explanations": [
                        f"Endpoint {ep} exists under a different HTTP method (OPTIONS/POST) or API version prefix.",
                        f"Endpoint {ep} is genuinely absent or retired on this deployment.",
                    ],
                    "discriminating_test": f"Send safe OPTIONS/HEAD check and verify OpenAPI/JS route map for {ep} before retiring the lead.",
                    "required_evidence": [f"OPTIONS Allow header or route-discovery evidence for {ep}"],
                    "expected_outcomes": {
                        "if_vulnerable": f"Alternate method/version exposes unprotected resource related to {ep}",
                        "if_secure": f"Route genuinely absent across methods and version prefixes",
                    },
                    "evidence_to_confirm": f"Active route/method discovered for {ep} with missing security controls.",
                    "evidence_to_disprove": f"Consistent 404/405 across documented methods and route inventory.",
                    "confidence_state": "SUSPECTED",
                    "confidence_score": 0.30,
                    "confidence_justification": f"SUSPECTED route-discovery pivot after HTTP 404 on {ep} (404 never proves absence of vulnerability).",
                    "expected_value_score": 70,
                    "recommended_methodology": "endpoint_discovery",
                    "recommended_specialist": "AG-02",
                    "provenance": f"route_pivot:{disproved_hypothesis_id}",
                    "status": "hypothesized",
                })

        if pivots:
            existing = list(self._load_run_ds("unified_pivot_hypotheses", []) or [])
            by_id = {p["hypothesis_id"]: p for p in existing if isinstance(p, dict) and p.get("hypothesis_id")}
            for p in pivots:
                by_id[p["hypothesis_id"]] = p
                self.kg.upsert_hypothesis({
                    "hypothesis_id": p["hypothesis_id"],
                    "title": p["title"],
                    "security_concept": f"{p['security_property']} ({p['recommended_methodology']})",
                    "endpoint": ep,
                    "trust_boundary": p["disproved_assumption"][:180],
                    "supporting": p["supporting_observations"],
                    "contradicting": p["contradicting_observations"],
                    "confidence": p["confidence_state"],
                    "potential_impact": f"Alternative security property check: {p['security_property']} on {ep}",
                    "prerequisites": "Authorized scope & synthetic accounts where applicable",
                    "safe_validation_method": p["discriminating_test"][:240],
                    "required_accounts": "Authorized synthetic test accounts",
                    "fp_criteria": p["evidence_to_disprove"][:240],
                    "remediation_hint": f"Verify consistent server-side enforcement of {p['security_property']}.",
                    "status": "Unresolved",
                })
            self._save_run_ds("unified_pivot_hypotheses", list(by_id.values())[-50:])
        return pivots

    def ingest_specialist_result(
        self,
        *,
        task_id: str,
        agent_name: str,
        specialist_id: str,
        status: str,
        summary: str,
        endpoint: str = "/",
        evidence_ref: str = "",
        findings_discovered: list[str] | None = None,
        hypotheses_verified: list[str] | None = None,
        hypotheses_rejected: list[str] | None = None,
        tool_exec_ids: list[str] | None = None,
        methodology_id: str = "",
        record_global_pattern: bool = False,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Return specialist execution results to the central coordinator with full decision & negative-knowledge sync."""
        f_list = list(findings_discovered or [])
        h_ver = list(hypotheses_verified or [])
        h_rej = list(hypotheses_rejected or [])

        neg_recorded: list[dict[str, Any]] = []
        for hid in h_rej:
            out = self.record_hypothesis_outcome(
                hypothesis_id=hid,
                status="rejected",
                agent_name=agent_name,
                evidence_ref=evidence_ref,
                counterevidence=summary,
                reason=f"Disproved during task {task_id}: {summary[:180]}",
                endpoint=endpoint,
                methodology_id=methodology_id,
                record_global_pattern=record_global_pattern,
                memory_path=memory_path,
            )
            if out.get("negative_knowledge_recorded"):
                neg_recorded.append(out["negative_knowledge_recorded"])

        for hid in h_ver:
            self.record_hypothesis_outcome(
                hypothesis_id=hid,
                status="supported",
                agent_name=agent_name,
                evidence_ref=evidence_ref,
                reason=f"Supported by evidence during task {task_id} (awaiting AG-12 verification): {summary[:180]}",
                endpoint=endpoint,
                methodology_id=methodology_id,
            )

        # If task completed cleanly with zero findings and explicit negative/enforced language, record negative knowledge
        low_sum = summary.lower()
        if not f_list and not h_rej and status.lower() == "completed" and any(
            k in low_sum for k in ("not vulnerable", "enforced", "403", "blocked", "hardened", "rejected", "false positive")
        ):
            neg_recorded.append(self.record_negative_knowledge(
                kind="negative_test_result",
                subject_id=task_id,
                endpoint=endpoint,
                reason=summary[:260],
                agent_name=agent_name,
                counterevidence_refs=[x for x in [evidence_ref, *(tool_exec_ids or [])] if x],
                methodology_id=methodology_id,
                tech_stack=self.build_shared_context().get("technologies") or [],
                record_global_pattern=record_global_pattern,
                memory_path=memory_path,
            ))

        next_act = (
            f"Escalate candidate finding(s) {', '.join(f_list[:4])} to independent AG-12 verification (proposer != verifier)"
            if f_list
            else (
                "Negative knowledge recorded; deprioritize duplicate tests on this surface and move to remaining unknowns"
                if neg_recorded
                else "Reprioritize remaining hypotheses within budget"
            )
        )
        dec = self.record_decision(
            stage="EVALUATE_SPECIALIST_RESULT",
            question=f"What did specialist {specialist_id} ({agent_name}) prove or disprove in task {task_id} on {endpoint}?",
            known_facts=[x for x in [f"Task {task_id} status={status}", f"Summary: {summary[:160]}", f"Evidence: {evidence_ref}" if evidence_ref else ""] if x],
            unknowns=[f"Independent AG-12 confirmation required for {', '.join(f_list[:4])}"] if f_list else [],
            hypotheses=h_ver + h_rej,
            selected_action=f"Ingest task {task_id} outcome (findings={len(f_list)}, negative_knowledge={len(neg_recorded)})",
            reason_for_selection=summary[:260] or f"Specialist {specialist_id} completed {task_id}",
            expected_evidence=["AG-12 independent reproduction evidence"] if f_list else [],
            result="CANDIDATES_FOR_AG12" if f_list else ("NEGATIVE_KNOWLEDGE_RECORDED" if neg_recorded else status.upper()),
            next_action=next_act,
            agent_name=agent_name,
            evidence_refs=[x for x in [evidence_ref, *(tool_exec_ids or [])] if x],
        )
        return {
            "ok": True,
            "task_id": task_id,
            "decision_record": dec,
            "negative_knowledge_recorded": neg_recorded,
            "requires_ag12_verification": bool(f_list),
        }

    # ------------------------------------------------------------------
    # 7. Independent AG-12 Verification Orchestration (Preserves Strict Independence!)
    # ------------------------------------------------------------------
    def verify_finding_with_ag12(
        self,
        *,
        finding_id: str,
        original_agent: str,
        verifier_agent: str = "Verification-Team-Lead",
        reproduced: bool = False,
        preconditions_met: bool = True,
        expected_secure_behavior: str = "",
        observed_behavior: str = "",
        independent_evidence_refs: list[str] | None = None,
        original_evidence_refs: list[str] | None = None,
        previous_state: str = "UNDER_INVESTIGATION",
        false_positive_reason: str = "",
        notes: str = "",
        endpoint: str = "/",
        cwe: str = "",
        severity: str = "medium",
        title: str = "",
        methodology_id: str = "",
        record_global_pattern: bool = False,
        memory_path: Path | str | None = None,
        outcomes_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Delegates strictly to authoritative `IndependentVerificationGuard` + `FindingAccuracyEngine`.
        Never overrides AG-12 independence (`original_agent != verifier_agent`) or SHA-256 sealing.
        Records an auditable DecisionRecord and negative knowledge on rejection.
        """
        from nexus.finding_accuracy import (
            FindingAccuracyEngine,
            IndependentVerificationGuard,
            _agents_conflict_or_unauthorized_verifier,
        )

        eff_ver_raw = str(verifier_agent or "").strip()
        if not eff_ver_raw:
            # Missing verifier identity must NEVER fabricate a False-Positive/REJECTED verdict or stamp AG-12 authority
            eff_verdict = "INCONCLUSIVE"
            eff_prev = str(previous_state or "UNDER_INVESTIGATION")
            eff_fp = str(false_positive_reason or "").strip()
            eff_notes = f"{notes} | missing_verifier_identity".strip(" | ")
            eff_indep_refs = list(independent_evidence_refs or [])
            eff_orig_refs = list(original_evidence_refs or [])
            stored = self.store.record_verification_result(
                {
                    "project_id": self.project_id,
                    "run_id": self.run_id,
                    "target_type": "finding",
                    "target_id": finding_id,
                    "original_agent": original_agent,
                    "verifier_agent": "MISSING_VERIFIER_IDENTITY",
                    "verifier_specialist_id": "",
                    "independent_verified": False,
                    "reproduced": bool(reproduced),
                    "preconditions_met": bool(preconditions_met),
                    "expected_secure_behavior": expected_secure_behavior,
                    "observed_behavior": observed_behavior,
                    "verdict": eff_verdict,
                    "previous_state": eff_prev,
                    "resulting_state": "NOT_VERIFIED",
                    "independent_evidence_refs": eff_indep_refs,
                    "false_positive_reason": eff_fp,
                    "notes": eff_notes,
                    "seal_sha256": "",
                }
            )
            res = {
                "verification_id": str((stored or {}).get("verification_id") or (stored or {}).get("id") or ""),
                "finding_id": finding_id,
                "independent_verified": False,
                "missing_verifier_identity": True,
                "reproduced": bool(reproduced),
                "preconditions_met": bool(preconditions_met),
                "verdict": eff_verdict,
                "phase47_verdict": eff_verdict,
                "previous_state": eff_prev,
                "resulting_state": eff_verdict,
                "false_positive_reason": eff_fp,
                "verification_seal_sha256": "",
                "notes": eff_notes,
                "evidence_dossier": {
                    "independent_evidence_refs": eff_indep_refs,
                    "original_evidence_refs": eff_orig_refs,
                    "expected_secure_behavior": expected_secure_behavior,
                    "observed_behavior": observed_behavior,
                    "original_agent": original_agent,
                    "verifier_agent": "MISSING_VERIFIER_IDENTITY",
                },
            }
        else:
            guard = IndependentVerificationGuard(self.store, run_id=self.run_id)
            res = guard.verify_finding(
                finding_id=finding_id,
                original_agent=original_agent,
                verifier_agent=verifier_agent,
                reproduced=reproduced,
                preconditions_met=preconditions_met,
                expected_secure_behavior=expected_secure_behavior,
                observed_behavior=observed_behavior,
                independent_evidence_refs=list(independent_evidence_refs or []),
                original_evidence_refs=list(original_evidence_refs or []),
                previous_state=previous_state,
                false_positive_reason=false_positive_reason,
                notes=notes,
                endpoint=endpoint,
                cwe=cwe,
                severity=severity,
            )
        acc_eval = FindingAccuracyEngine().evaluate_finding({
            "id": finding_id,
            "title": title or observed_behavior or f"Finding {finding_id}",
            "endpoint": endpoint,
            "cwe": cwe,
            "severity": severity,
            "evidence_references": list(independent_evidence_refs or []) or list(original_evidence_refs or []),
            "independent_verified": bool(res.get("independent_verified")),
            "verdict": res.get("verdict"),
        })
        res["accuracy_evaluation"] = acc_eval

        # Phase 4.8 / 5.x Reasoning Calibration Evaluation (non-overriding diagnostic + ledger sync)
        reason_eval: dict[str, Any] = {}
        try:
            _orig_ev_list = [str(x).strip() for x in (original_evidence_refs or []) if str(x).strip()]
            _ind_ev_list = [str(x).strip() for x in (independent_evidence_refs or []) if str(x).strip()]
            _distinct_ev_total = len(set(_orig_ev_list + _ind_ev_list))
            _obs_items: list[str] = []
            for _otxt in (
                observed_behavior,
                false_positive_reason if str(res.get("verdict") or "").upper() == "REJECTED" else "",
                notes,
            ):
                _s = str(_otxt or "").strip()
                if _s and _s not in _obs_items:
                    _obs_items.append(_s)
            if _obs_items or title:
                _is_indep_repro = bool(res.get("independent_verified") and reproduced)
                _canary_hit = bool(
                    re.search(
                        r"\b(?:matched\s+(?:/strix-)?canary|spa\s+soft[- ]?200)\b",
                        f"{false_positive_reason} {notes}".lower(),
                    )
                )
                reason_eval = self.evaluate_finding_reasoning({
                    "claim": str(title or observed_behavior or f"Finding {finding_id}"),
                    "observations": _obs_items,
                    "cwe": str(cwe or ""),
                    "reproduced_independently": _is_indep_repro,
                    "differential_verified": bool(
                        _is_indep_repro and preconditions_met and str(expected_secure_behavior or "").strip()
                    ),
                    "independent_review_completed": bool(res.get("independent_verified")),
                    "evidence_count": max(1, _distinct_ev_total) if (_distinct_ev_total or _obs_items) else 0,
                    "missing_prerequisites": [] if preconditions_met else ["preconditions_not_met"],
                    "canary_matched": _canary_hit,
                })
                res["reasoning_evaluation"] = reason_eval
                _re_hist = dict(self._load_run_ds("unified_reasoning_evaluations", {}) or {})
                _re_hist[str(finding_id)] = {
                    "finding_id": str(finding_id),
                    "label": reason_eval.get("label"),
                    "confidence": reason_eval.get("confidence"),
                    "evidence_state": reason_eval.get("evidence_state"),
                    "contradiction_detected": bool(reason_eval.get("contradiction_detected")),
                    "evaluated_at": utc_now(),
                }
                self._save_run_ds("unified_reasoning_evaluations", _re_hist)
        except Exception:
            reason_eval = {}

        # Fail-closed AG-12 identity independence tuple (do NOT default blank verifier_agent here!)
        _same_agent_or_team, _verifier_authorized, _ = _agents_conflict_or_unauthorized_verifier(
            original_agent,
            verifier_agent,
        )

        # Phase 4.9.1 Section 9 & 12: Synchronize 8-check IndependentEvidenceReviewer + structured_hypotheses_v491
        try:
            from nexus.dynamic_reasoning_engine import HypothesisManager, IndependentEvidenceReviewer

            tgt_asset = (
                endpoint
                if str(endpoint).startswith(("http://", "https://"))
                else f"{self.manifest.seed_url.rstrip('/')}/{str(endpoint or '/').lstrip('/')}"
            )
            hm = HypothesisManager(self.store, project_id=self.project_id, run_id=self.run_id)
            hyp_rec = hm.create_or_merge_hypothesis(
                associated_asset=tgt_asset,
                security_control_under_assessment=title or cwe or f"Control on {endpoint}",
                applicable_methodology=cwe or "independent_verification",
                proposing_agent=original_agent,
                supporting_observation=observed_behavior or title or f"Candidate {finding_id}",
                evidence_ref=(list(independent_evidence_refs or []) or list(original_evidence_refs or []) or [""])[0],
                proposed_severity=severity,
            )
            reviewer = IndependentEvidenceReviewer(self.manifest)
            has_ind_ev = len(independent_evidence_refs or []) > 0
            p491_rev = reviewer.review(
                hyp_rec,
                proposer_agent=original_agent,
                verifier_agent=verifier_agent,
                proof_basis="differential_behavioral_proof" if (reproduced and has_ind_ev and bool(res.get("independent_verified"))) else "scanner_reported_only",
                reproducible=bool(reproduced and has_ind_ev),
                baseline_diff_demonstrated=bool(reproduced and preconditions_met and expected_secure_behavior),
                control_violation_demonstrated=bool(reproduced and bool(res.get("independent_verified"))),
                impact_statement=observed_behavior or title or "",
                severity_justification=f"{severity} ({cwe})" if severity else "",
                raw_evidence_sample=observed_behavior or notes or "",
                verifier_agrees=bool(res.get("independent_verified")),
            )
            res["phase49_1_evidence_review"] = p491_rev
            if bool(res.get("independent_verified")) and p491_rev.get("verified"):
                hm.set_disposition(
                    hyp_rec["hypothesis_id"],
                    "VERIFIED",
                    verification_status="independently_verified",
                    verifier_agent=verifier_agent,
                    evidence_ref=(list(independent_evidence_refs or [""]))[0],
                    confidence_level=0.95,
                )
            elif str(res.get("verdict") or "").upper() == "REJECTED":
                hm.set_disposition(
                    hyp_rec["hypothesis_id"],
                    "REJECTED",
                    verification_status="rejected_by_verifier",
                    verifier_agent=verifier_agent,
                    confidence_level=0.05,
                )
        except Exception:
            pass

        # Phase 5.3 Active Runtime Integration: Synchronize SQLite-backed EpistemicReasoningLedger,
        # SecurityRelationshipGraph, and BugBountyQualityGate on every AG-12 verification call
        try:
            ledger = self.get_or_create_epistemic_ledger()
            srg = self.get_or_create_security_relationship_graph()
            all_ev = list(independent_evidence_refs or []) or list(original_evidence_refs or [])
            eff_ver_prov = str(verifier_agent or "").strip() or "AG-12:unspecified_verifier"
            if all_ev:
                ledger.record(
                    finding_id,
                    "OBSERVATION",
                    observed_behavior or title or f"Observation on {endpoint}",
                    provenance=original_agent or "AG-04",
                    evidence_refs=all_ev,
                )
            if not preconditions_met:
                ledger.record(
                    finding_id,
                    "MISSING_PREREQUISITE",
                    f"Preconditions not met for {finding_id} on {endpoint}",
                    provenance=eff_ver_prov,
                    evidence_refs=all_ev,
                )
            asset_nid = f"asset:{getattr(self.manifest, 'primary_domain', '') or 'target'}"
            cand_nid = f"cand:{finding_id}"
            vf_nid = f"vf:{finding_id}"
            if all_ev:
                if asset_nid not in srg.nodes:
                    srg.add_node(
                        asset_nid,
                        "AUTHORIZED_ASSET",
                        getattr(self.manifest, "primary_domain", "") or "127.0.0.1",
                        provenance="scope",
                    )
                if cand_nid not in srg.nodes:
                    srg.add_node(
                        cand_nid,
                        "VULNERABILITY_CANDIDATE",
                        title or finding_id,
                        provenance=original_agent or "AG-04",
                        evidence_refs=all_ev,
                    )
                    srg.add_edge(
                        asset_nid,
                        "INDICATES_CANDIDATE",
                        cand_nid,
                        relationship_nature="OBSERVED",
                        provenance=original_agent or "AG-04",
                        evidence_refs=all_ev,
                    )
            _confirmed_ag12 = (
                bool(res.get("independent_verified"))
                and str(res.get("verdict") or "").upper() == "ACCEPTED"
                and str(res.get("resulting_state") or "").upper() == "CONFIRMED"
            )
            if _confirmed_ag12 and independent_evidence_refs:
                ep_ver = ledger.run_skeptical_review(
                    finding_id,
                    reviewer_id=eff_ver_prov,
                    proposed_conclusion=title or observed_behavior or f"Verified {finding_id}",
                    independent_evidence_refs=list(independent_evidence_refs),
                )
                res["phase5_epistemic_verified"] = ep_ver.approved
                if (
                    all_ev
                    and vf_nid not in srg.nodes
                    and not _same_agent_or_team
                    and _verifier_authorized
                    and eff_ver_prov != (original_agent or "AG-04")
                ):
                    srg.promote_candidate_to_verified(
                        cand_nid,
                        vf_nid,
                        verifier_provenance=eff_ver_prov,
                        evidence_refs=list(independent_evidence_refs),
                        rationale=notes or "AG-12 verified",
                    )
            elif str(res.get("verdict") or "").upper() == "REJECTED" and all_ev:
                ledger.record(
                    finding_id,
                    "CONTRADICTORY_EVIDENCE",
                    false_positive_reason or notes or "Rejected during AG-12 verification",
                    provenance=eff_ver_prov,
                    evidence_refs=all_ev,
                )
                res["phase5_epistemic_verified"] = False
                ev_nid = f"ev:contra:{finding_id}"
                if ev_nid not in srg.nodes:
                    srg.add_node(
                        ev_nid,
                        "EVIDENCE_REFERENCE",
                        false_positive_reason or notes or "AG-12 contradiction",
                        provenance=eff_ver_prov,
                        confidence_class="HIGH",
                        evidence_refs=all_ev,
                    )
                if cand_nid in srg.nodes:
                    srg.add_edge(
                        cand_nid,
                        "CONTRADICTED_BY",
                        ev_nid,
                        relationship_nature="OBSERVED",
                        provenance=eff_ver_prov,
                        confidence_class="HIGH",
                        evidence_refs=all_ev,
                        rationale=false_positive_reason or notes or "Rejected during AG-12 verification",
                    )
            self._save_run_ds("phase5_epistemic_ledger", ledger.to_dict())
            self._save_run_ds("phase5_security_relationship_graph", srg.to_dict())
            res["phase5_srg_summary"] = self._summarize_phase5_srg(srg)
            _is_contra = (
                str(res.get("verdict") or "").upper() == "REJECTED"
                or (bool(reason_eval.get("contradiction_detected")) and not _confirmed_ag12)
            )
            res["phase5_bounty_gate"] = self.classify_phase5_bounty_finding({
                "finding_id": finding_id,
                "title": title or observed_behavior or finding_id,
                "claimed_severity": severity,
                "demonstrated_impact": severity if _confirmed_ag12 else "info",
                "independently_verified": _confirmed_ag12,
                "contradicted": _is_contra,
                "missing_prerequisite": not preconditions_met,
                "evidence_refs": all_ev,
            })
        except Exception:
            pass

        verdict = str(res.get("verdict") or "UNKNOWN").upper()
        neg_entry = None
        learned_entry = None
        dual_kb_outcomes: list[dict[str, Any]] = []
        shared_techs = self.build_shared_context().get("technologies") or []

        # Resolve canonical CWE, methodology_id, category & title from kwargs, run findings, or inference
        eff_cwe = str(cwe or "").strip()
        eff_mid = str(methodology_id or "").strip()
        eff_title = str(title or observed_behavior or "").strip()
        eff_cat = ""
        if (not eff_mid or not eff_cwe or not title) and self.run_id and hasattr(self.store, "get_run_findings"):
            try:
                for _rf in (self.store.get_run_findings(self.run_id) or []):
                    _raw_rf = _rf.get("raw") if isinstance(_rf.get("raw"), dict) else {}
                    _rf_id = str(
                        _rf.get("finding_id") or _rf.get("id") or _raw_rf.get("finding_id") or _raw_rf.get("id") or ""
                    ).strip()
                    if _rf_id == str(finding_id):
                        if not eff_mid:
                            eff_mid = str(_rf.get("methodology_id") or _raw_rf.get("methodology_id") or "").strip()
                        if not eff_cwe:
                            eff_cwe = str(_rf.get("cwe") or _raw_rf.get("cwe") or "").strip()
                        if not eff_cat:
                            eff_cat = str(_rf.get("category") or _raw_rf.get("category") or "").strip()
                        if not title and (_rf.get("title") or _raw_rf.get("title")):
                            eff_title = str(_rf.get("title") or _raw_rf.get("title") or "").strip()
                        break
            except Exception:
                pass
        if not eff_mid and eff_cwe and not eff_cwe.upper().startswith("CWE-"):
            eff_mid = eff_cwe
        if not eff_mid:
            try:
                from nexus.native_bridge import infer_methodology_id_for_finding
                eff_mid = str(
                    infer_methodology_id_for_finding({
                        "title": eff_title,
                        "cwe": eff_cwe,
                        "endpoint": endpoint,
                        "evidence": observed_behavior,
                    })
                    or ""
                ).strip()
            except Exception:
                eff_mid = ""

        # Phase 5.4: Fail-closed AG-12 independence check — self-verification, same-team verification,
        # unauthorized verifiers, blank proposer/verifier, or missing distinct independent evidence MUST NEVER trigger global
        # Layer C lessons, global negative-knowledge counters, or Dual-KB outcome adjustments.
        _orig_ev_set = {str(x).strip() for x in (original_evidence_refs or []) if str(x).strip()}
        _ind_ev_clean = [str(x).strip() for x in (independent_evidence_refs or []) if str(x).strip()]
        _distinct_ind_ev = [e for e in _ind_ev_clean if e not in _orig_ev_set] if _orig_ev_set else _ind_ev_clean
        _res_notes = str(res.get("notes") or "")
        _ag12_independence_valid = (
            bool(str(original_agent or "").strip())
            and bool(str(verifier_agent or "").strip())
            and not _same_agent_or_team
            and _verifier_authorized
            and bool(_distinct_ind_ev)
            and "self_verification" not in _res_notes
            and "missing_independent_evidence" not in _res_notes
            and "unrelated_endpoint_blocked" not in _res_notes
        )
        _allow_global_learning = bool(
            record_global_pattern
            and _ag12_independence_valid
            and not os.environ.get("STRIX_DISABLE_GLOBAL_LEARNING")
            and os.environ.get("STRIX_TEST_ISOLATION", "0") != "1"
        )

        if verdict == "REJECTED":
            # Record engagement-scoped negative knowledge; defer global Layer C counter to
            # synthesize_lessons_from_verified_findings when _allow_global_learning is True to avoid double-counting.
            neg_entry = self.record_negative_knowledge(
                kind="ag12_rejected_finding",
                subject_id=finding_id,
                endpoint=endpoint,
                reason=false_positive_reason or notes or f"Rejected by AG-12 ({verifier_agent})",
                agent_name=verifier_agent,
                counterevidence_refs=list(independent_evidence_refs or []),
                methodology_id=eff_mid or eff_cwe or "verification",
                tech_stack=shared_techs,
                record_global_pattern=False,
                memory_path=memory_path,
            )
            if _allow_global_learning:
                try:
                    _prior_synth_r = self._load_run_ds("nexus_synthesized_finding_ids", []) or []
                    _rej_synth = ThreeLayerMemory.synthesize_lessons_from_verified_findings(
                        rejected_findings=[{
                            "id": finding_id,
                            "title": eff_title,
                            "endpoint": endpoint,
                            "cwe": eff_cwe,
                            "category": eff_cat,
                            "methodology_id": eff_mid,
                            "false_positive_reason": false_positive_reason or notes,
                        }],
                        tech_stack=shared_techs,
                        engagement_id=self.project_id,
                        prior_synthesized_ids=_prior_synth_r if isinstance(_prior_synth_r, list) else [],
                        memory_path=memory_path,
                    )
                    if isinstance(_rej_synth.get("synthesized_ids"), list):
                        self._save_run_ds("nexus_synthesized_finding_ids", _rej_synth["synthesized_ids"])
                except Exception:
                    pass
        elif verdict == "ACCEPTED" and bool(res.get("independent_verified")) and _allow_global_learning:
            try:
                _prior_synth_c = self._load_run_ds("nexus_synthesized_finding_ids", []) or []
                learned_entry = ThreeLayerMemory.synthesize_lessons_from_verified_findings(
                    confirmed_findings=[{
                        "id": finding_id,
                        "title": eff_title,
                        "endpoint": endpoint,
                        "cwe": eff_cwe,
                        "category": eff_cat,
                        "methodology_id": eff_mid,
                        "severity": severity,
                        "independent_verified": True,
                        "validation_status": "Confirmed",
                    }],
                    tech_stack=shared_techs,
                    engagement_id=self.project_id,
                    prior_synthesized_ids=_prior_synth_c if isinstance(_prior_synth_c, list) else [],
                    memory_path=memory_path,
                )
                if isinstance((learned_entry or {}).get("synthesized_ids"), list):
                    self._save_run_ds("nexus_synthesized_finding_ids", learned_entry["synthesized_ids"])
            except Exception:
                learned_entry = None

        # Phase 5.4: Automatic AG-12 -> Dual-KB outcome feedback (strictly gated on _allow_global_learning & isolation)
        if _allow_global_learning and verdict in ("ACCEPTED", "REJECTED"):
            try:
                from nexus.dual_knowledge_brain import DUAL_KB_DB, OUTCOMES_PATH, record_knowledge_outcome, retrieve_for_specialist
                from nexus.memory import GLOBAL_KNOWLEDGE_PATH

                _env_ko = os.environ.get("STRIX_KNOWLEDGE_OUTCOMES_PATH", "").strip()
                _env_mem_u = os.environ.get("STRIX_GLOBAL_MEMORY_PATH", "").strip()
                _eff_mem_u = Path(memory_path) if memory_path is not None else (Path(_env_mem_u) if _env_mem_u else None)
                _store_pdir = getattr(self.store, "project_dir", None)
                _is_tmp_store = bool(
                    _store_pdir is not None
                    and not str(Path(_store_pdir).resolve()).startswith(str((__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))).resolve()))
                )
                _eff_ko_path: Path | None
                if outcomes_path is not None:
                    _eff_ko_path = Path(outcomes_path)
                elif _env_ko:
                    _eff_ko_path = Path(_env_ko)
                elif _eff_mem_u is not None and _eff_mem_u.resolve() != GLOBAL_KNOWLEDGE_PATH.resolve():
                    _eff_ko_path = _eff_mem_u.resolve().parent / "knowledge_outcomes.json"
                elif _is_tmp_store and _store_pdir is not None:
                    _eff_ko_path = Path(_store_pdir).resolve() / "knowledge_outcomes.json"
                elif (
                    str(getattr(self.manifest, "environment", "") or "").lower() in ("local-lab", "test", "fixture")
                    or str(self.project_id or "").upper().startswith(("PRJ-TEST", "PRJ-P4", "PRJ-REPRO", "PRJ-SYNTH"))
                ):
                    _eff_ko_path = None
                else:
                    _eff_ko_path = OUTCOMES_PATH

                if _eff_ko_path is not None and DUAL_KB_DB.exists():
                    kb_hits = retrieve_for_specialist(
                        "AG-12",
                        signals=f"{eff_cwe} {eff_mid} {eff_title}".strip(),
                        technologies=shared_techs[:4],
                        endpoints=[endpoint] if endpoint else [],
                        limit=2,
                        max_context_chars=1200,
                    ).get("items") or []
                    _is_ver_succ = verdict == "ACCEPTED" and bool(res.get("independent_verified"))
                    otype = "verified_success" if _is_ver_succ else "failed_verification"
                    for kh in kb_hits[:2]:
                        kid = str(kh.get("knowledge_id") or "").strip()
                        if kid:
                            ko_res = record_knowledge_outcome(
                                knowledge_id=kid,
                                outcome_type=otype,
                                ag12_verified=bool(_is_ver_succ),
                                source_id=str(kh.get("source_id") or ""),
                                vuln_class=str(kh.get("vulnerability_class") or eff_cwe or ""),
                                methodology_id=eff_mid,
                                evidence_ref=finding_id,
                                notes=f"AG-12 {verdict} ({eff_cwe or eff_mid or 'general'})",
                                outcomes_path=_eff_ko_path,
                            )
                            dual_kb_outcomes.append(ko_res)
            except Exception:
                pass

        dec = self.record_decision(
            stage="INDEPENDENT_VERIFICATION",
            question=f"Does independent AG-12 verification confirm or reject candidate {finding_id} on {endpoint}?",
            known_facts=[
                f"Proposer={original_agent}, Verifier={verifier_agent}",
                f"Reproduced={reproduced}, PreconditionsMet={preconditions_met}",
                f"IndependentEvidenceCount={len(independent_evidence_refs or [])}",
            ],
            unknowns=[] if verdict in ("ACCEPTED", "REJECTED") else ["Further independent reproduction needed"],
            hypotheses=[finding_id],
            selected_action=f"AG-12 Verdict: {verdict} (resulting_state={res.get('resulting_state')})",
            reason_for_selection=notes or false_positive_reason or observed_behavior or f"AG-12 verification completed ({verdict})",
            expected_evidence=["Independent SHA-256 sealed verification record"],
            risk_assessment="LOW — independent verification using protected 25% AG-12 budget reserve",
            result=verdict,
            next_action=(
                "Include independently verified finding in final report & attack-chain evaluation"
                if verdict == "ACCEPTED"
                else "Record negative knowledge and exclude rejected candidate from confirmed findings"
            ),
            agent_name=verifier_agent,
            evidence_refs=list(independent_evidence_refs or []),
        )
        res["decision_record"] = dec
        if neg_entry:
            res["negative_knowledge_recorded"] = neg_entry
        if learned_entry:
            res["reusable_lesson_synthesized"] = learned_entry
        if dual_kb_outcomes:
            res["dual_kb_outcomes_recorded"] = dual_kb_outcomes
        return res

    # ------------------------------------------------------------------
    # 8. Phase 4.2.1 — Generalized Access-Control, Data-Flow & Property Reasoning
    # ------------------------------------------------------------------
    @staticmethod
    def _classify_access_posture(ep: dict[str, Any], *, tenant_scoped: bool = False) -> dict[str, Any]:
        """
        Separate authentication state (`authn_state`) from authorization enforcement (`authz_state`),
        role context, and verified object ownership — never collapsing 401 and 403 into one bucket.
        """
        ar = str(ep.get("auth_requirements") or "unknown").lower().strip()
        authz_ctx = str(ep.get("authorization_context") or "").lower().strip()
        authz_obs = [str(x) for x in (ep.get("authz_observations") or [])]
        resp_pats = [str(x) for x in (ep.get("response_patterns") or [])]
        obs_txt = " ".join(authz_obs + resp_pats + [authz_ctx]).lower()

        has_401 = any(k in obs_txt for k in ("401", "unauthorized", "login required", "missing token"))
        has_403 = any(k in obs_txt for k in ("403", "forbidden", "access denied", "insufficient role", "permission denied"))
        has_unauth_200 = (
            ar in ("none_observed_on_sensitive", "unauthenticated", "none", "public_open")
            or any(k in obs_txt for k in ("unauth", "anonymous")) and any(k in obs_txt for k in ("-> 200", "200 ok", "http/1.1 200", "http/1.0 200"))
            or (not has_401 and not has_403 and ar not in ("authenticated", "admin_only", "role_restricted", "bearer_required", "cookie_session")
                and any(k in obs_txt for k in ("200 ok", "http/1.1 200", "http/1.0 200", "unauth_200")))
        )
        has_cross_user_200 = any(
            k in obs_txt for k in ("user b", "other user", "foreign owner", "cross-user", "cross_user", "other tenant", "cross-tenant")
        ) and any(k in obs_txt for k in ("200", "leaked", "returned", "accessible"))
        has_cross_user_denied = any(
            k in obs_txt for k in ("user b", "other user", "foreign", "cross-user", "other tenant")
        ) and any(k in obs_txt for k in ("403", "404", "denied", "blocked", "isolated"))
        has_low_priv_admin_200 = any(
            k in obs_txt for k in ("standard user", "low-priv", "regular user", "non-admin")
        ) and any(k in obs_txt for k in ("200", "accepted", "allowed"))

        # 1) Authentication posture
        if has_401 or ar in ("authenticated", "admin_only", "role_restricted", "bearer_required", "cookie_session"):
            authn_state = "required"
        elif has_unauth_200 or ar in ("public", "public_expected"):
            authn_state = "anonymous_allowed"
        else:
            authn_state = "unknown"

        # 2) Authorization posture (strictly separated from authentication!)
        if has_cross_user_200:
            authz_state = "horizontal_violation_observed"
        elif has_low_priv_admin_200:
            authz_state = "vertical_violation_observed"
        elif has_403 or has_cross_user_denied:
            authz_state = "enforced_403"
        elif has_unauth_200 and ar not in ("public", "public_expected"):
            authz_state = "open_sensitive_unauth"
        elif authn_state == "required":
            # Critical distinction: 401/authenticated alone does NOT prove object/role authorization!
            authz_state = "authn_only_authz_unverified"
        else:
            authz_state = "unknown"

        # 3) Role context & ownership proof
        if has_cross_user_200 or has_cross_user_denied:
            role_ctx = "cross_user_differential"
        elif ar == "admin_only" or has_low_priv_admin_200:
            role_ctx = "privileged_or_admin"
        elif authn_state == "required":
            role_ctx = "authenticated_session"
        elif authn_state == "anonymous_allowed":
            role_ctx = "anonymous"
        else:
            role_ctx = "unknown"

        ownership_verified = bool(has_cross_user_denied and not has_cross_user_200)
        # Backward-compatible summary signal for Phase 4.2 consumers
        if authz_state in ("enforced_403", "authn_only_authz_unverified") and not has_cross_user_200 and not has_low_priv_admin_200:
            compat_signal = "enforced"
        elif authz_state in ("open_sensitive_unauth", "horizontal_violation_observed", "vertical_violation_observed"):
            compat_signal = "open_observed"
        else:
            compat_signal = "unknown"

        return {
            "authn_state": authn_state,
            "authz_state": authz_state,
            "role_context": role_ctx,
            "ownership_verified": ownership_verified,
            "tenant_scoped": bool(tenant_scoped),
            "auth_signal": compat_signal,
        }

    @staticmethod
    def _calibrate_hypothesis_confidence(
        *,
        supporting_count: int,
        contradicting_count: int = 0,
        direct_anomaly_observed: bool = False,
        differential_evidence: bool = False,
        reproduced: bool = False,
        independent_verified: bool = False,
        disproved: bool = False,
    ) -> dict[str, Any]:
        """
        Evidence-based confidence calibration — never hardcoded and never conflated with severity.
        Hypothesis confidence is strictly capped at <=0.75 prior to independent AG-12 verification.
        """
        if disproved:
            return {"state": "DISPROVED", "score": 0.05, "justification": f"Disproved by {max(1, contradicting_count)} contradicting observation(s)."}
        if independent_verified:
            return {"state": "INDEPENDENTLY_VERIFIED", "score": 0.95, "justification": "Reproduced and sealed independently by AG-12."}
        if reproduced:
            return {"state": "REPRODUCED", "score": 0.75, "justification": "Directly reproduced; awaiting independent AG-12 confirmation."}
        if supporting_count <= 0:
            return {"state": "UNOBSERVED", "score": 0.15, "justification": "Structural surface present with zero supporting behavioral observations yet."}

        score = 0.25 + min(0.20, supporting_count * 0.08)
        reasons = [f"{supporting_count} supporting observation(s)"]
        if direct_anomaly_observed:
            score += 0.18
            reasons.append("direct policy/behavior anomaly observed")
        if differential_evidence:
            score += 0.12
            reasons.append("cross-endpoint or multi-identity differential signal")
        if contradicting_count > 0:
            score -= min(0.25, contradicting_count * 0.12)
            reasons.append(f"penalized by {contradicting_count} contradicting observation(s)")

        score = round(max(0.10, min(0.75, score)), 2)
        if contradicting_count > 0 and score < 0.35:
            st = "INCONCLUSIVE"
        elif score >= 0.55:
            st = "SUPPORTED"
        else:
            st = "SUSPECTED"
        return {"state": st, "score": score, "justification": f"{st} ({score}): " + "; ".join(reasons) + "."}

    @staticmethod
    def evaluate_finding_reasoning(case: dict[str, Any]) -> dict[str, Any]:
        """
        Phase 4.8 Structured Reasoning & Uncertainty Calibration Gate.
        Evaluates evidence claims for contradictions, missing prerequisites, banner-only
        inferences, SPA Soft-200 false positives, and calibrated confidence.
        """
        from .reasoning_support import evaluate_evidence_claim
        return evaluate_evidence_claim(case)

    @staticmethod
    def _extract_response_fields(ep: dict[str, Any]) -> list[str]:
        """Extract concrete field/key names observed in response patterns, JSON snippets, or observations."""
        raw_texts = [str(x) for x in (ep.get("response_patterns") or [])] + [str(x) for x in (ep.get("authz_observations") or [])]
        fields: set[str] = set()
        key_re = re.compile(r"['\"]([a-zA-Z_][a-zA-Z0-9_]{1,40})['\"]\s*:")
        skip = {"status", "error", "message", "data", "items", "body", "http", "ok", "type", "code"}
        for txt in raw_texts:
            # Try parsing structured JSON payload if embedded
            if "{" in txt and "}" in txt:
                s_idx = txt.find("{")
                e_idx = txt.rfind("}")
                if e_idx > s_idx:
                    try:
                        parsed = json.loads(txt[s_idx:e_idx + 1])
                        if isinstance(parsed, dict):
                            stack = [parsed]
                            depth = 0
                            while stack and depth < 40:
                                depth += 1
                                cur = stack.pop()
                                if isinstance(cur, dict):
                                    for k, v in cur.items():
                                        ks = str(k).strip()
                                        if len(ks) >= 2 and ks.lower() not in skip:
                                            fields.add(ks)
                                        if isinstance(v, (dict, list)):
                                            stack.append(v)
                                elif isinstance(cur, list) and cur and isinstance(cur[0], dict):
                                    stack.append(cur[0])
                    except Exception:
                        pass
            for m in key_re.findall(txt):
                if m.lower() not in skip:
                    fields.add(m)
        return sorted(fields)

    @staticmethod
    def _parse_graphql_schema_observations(
        enriched_endpoints: list[dict[str, Any]],
        graphql_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Extract real GraphQL Query/Mutation resolvers, sensitive fields, and object relationships
        from an observed GraphQL introspection payload (never fabricated when absent).
        """
        gql_eps = [e for e in enriched_endpoints if e.get("protocol") == "graphql" or "/graphql" in str(e.get("url_path") or "").lower()]
        schema_obj = graphql_schema
        if not isinstance(schema_obj, dict):
            # Also check if introspection JSON was captured inside endpoint response_patterns
            for ge in gql_eps:
                for pat in (ge.get("response_patterns") or []):
                    s = str(pat or "")
                    if "__schema" in s and "{" in s:
                        try:
                            j = json.loads(s[s.find("{"):s.rfind("}") + 1])
                            if isinstance(j, dict):
                                schema_obj = j
                                break
                        except Exception:
                            pass
                if isinstance(schema_obj, dict):
                    break

        if not isinstance(schema_obj, dict):
            return {
                "graphql_endpoints": [f"{e['http_method']} {e['url_path']}" for e in gql_eps],
                "introspection_observed": False,
                "queries": [],
                "mutations": [],
                "object_relationships": [],
                "sensitive_resolvers": [],
            }

        sc = (schema_obj.get("data") or {}).get("__schema") or schema_obj.get("__schema") or schema_obj
        q_name = str(((sc.get("queryType") or {}).get("name")) or "Query")
        m_name = str(((sc.get("mutationType") or {}).get("name")) or "Mutation")
        types_list = sc.get("types") or []
        queries: list[dict[str, Any]] = []
        mutations: list[dict[str, Any]] = []
        obj_rels: list[dict[str, Any]] = []
        sens_resolvers: list[dict[str, Any]] = []
        sens_re = re.compile(r"(admin|role|perm|secret|token|password|key|tenant|org|billing|payout|refund|delete|promote|impersonate|export|audit|user|order|invoice)", re.I)

        def _unwrap_type(tref: Any) -> str:
            cur = tref if isinstance(tref, dict) else {}
            for _ in range(5):
                if cur.get("name"):
                    return str(cur["name"])
                cur = cur.get("ofType") if isinstance(cur.get("ofType"), dict) else {}
            return "Unknown"

        for t in types_list:
            if not isinstance(t, dict):
                continue
            tname = str(t.get("name") or "")
            if not tname or tname.startswith("__"):
                continue
            fields = t.get("fields") or []
            for f in fields:
                if not isinstance(f, dict) or not f.get("name"):
                    continue
                fname = str(f["name"])
                ret_t = _unwrap_type(f.get("type"))
                args = [str(a.get("name") or "") for a in (f.get("args") or []) if isinstance(a, dict) and a.get("name")]
                rec = {"type": tname, "field": fname, "args": args, "return_type": ret_t}
                if tname == q_name:
                    queries.append(rec)
                elif tname == m_name:
                    mutations.append(rec)
                elif ret_t not in ("String", "Int", "Float", "Boolean", "ID", "Unknown"):
                    obj_rels.append({"from_type": tname, "field": fname, "to_type": ret_t})
                if sens_re.search(fname) or (tname == m_name):
                    sens_resolvers.append(rec)

        return {
            "graphql_endpoints": [f"{e['http_method']} {e['url_path']}" for e in gql_eps],
            "introspection_observed": bool(queries or mutations or obj_rels),
            "queries": queries[:40],
            "mutations": mutations[:40],
            "object_relationships": obj_rels[:50],
            "sensitive_resolvers": sens_resolvers[:30],
        }

    def _synthesize_multi_step_attack_paths(
        self,
        *,
        enriched_endpoints: list[dict[str, Any]],
        producer_consumer_flows: list[dict[str, Any]],
        inconsistencies: list[dict[str, Any]],
        source_reconciliation: dict[str, Any],
        identity_graph: dict[str, Any],
        mobile_intel: dict[str, Any],
        distributed_async: dict[str, Any],
        infra_intel: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """
        Phase 4.2.2 Evidence-Backed Multi-Step Attack-Path Reasoning.
        Synthesizes theoretical multi-step attack paths ONLY from observed relationships.
        NEVER labels a theoretical path as a confirmed vulnerability (confidence strictly <= 0.75).
        """
        paths: list[dict[str, Any]] = []
        seen_pids: set[str] = set()

        def _add_path(
            *,
            seed: str,
            title: str,
            initial_cond: str,
            related: list[str],
            req_ident: str,
            data_deps: list[str],
            boundaries: list[str],
            sec_prop: str,
            supporting: list[str],
            competing: list[str],
            disc_tests: list[str],
            direct_anom: bool,
            limitations: list[str],
        ) -> None:
            pid = f"APATH-{hashlib.sha256(seed.encode()).hexdigest()[:8].upper()}"
            if pid in seen_pids:
                return
            seen_pids.add(pid)
            cal = self._calibrate_hypothesis_confidence(
                supporting_count=len(supporting),
                contradicting_count=0,
                direct_anomaly_observed=direct_anom,
                differential_evidence=len(related) >= 2,
            )
            rec = {
                "path_id": pid,
                "title": title,
                "status": "THEORETICAL_HYPOTHESIS",
                "initial_observable_condition": initial_cond,
                "related_endpoints_or_services": related[:10],
                "required_identity_and_permissions": req_ident,
                "data_dependencies": data_deps[:8],
                "relevant_trust_boundaries": boundaries[:6],
                "expected_security_property": sec_prop,
                "supporting_observations": supporting[:8],
                "competing_explanations": competing[:4],
                "safe_discriminating_tests": disc_tests[:5],
                "confidence_state": cal["state"],
                "confidence_score": cal["score"],
                "confidence_justification": cal["justification"],
                "evidence_limitations": limitations[:5],
                "provenance": "unified_brain_phase4_2_2_attack_path",
            }
            paths.append(rec)
            # Persist into existing SQLite `nexus_attack_paths` via KnowledgeGraph (zero new tables)
            try:
                self.kg.upsert_attack_path({
                    "path_id": pid,
                    "title": title,
                    "entry_point": related[0] if related else "/",
                    "initial_weakness": initial_cond[:220],
                    "subsequent_weakness": sec_prop,
                    "prerequisites": req_ident,
                    "relationship": " -> ".join(related[:4]),
                    "validation_status": "THEORETICAL_HYPOTHESIS",
                    "impact_description": f"Potential multi-step violation of {sec_prop}",
                    "business_consequence": "; ".join(boundaries[:3]),
                    "attack_path_risk_score": int(round(cal["score"] * 100)),
                    "confidence": cal["state"],
                    "evidence_refs": supporting[:4],
                    "remediation": f"Enforce {sec_prop} across every hop: {', '.join(related[:4])}.",
                })
            except Exception:
                pass

        # Path Type A: Producer -> Consumer Data-Flow Escalation Chain
        for fl in (producer_consumer_flows or [])[:6]:
            if not fl.get("sensitive_parameters") and not fl.get("crosses_privilege_or_state"):
                continue
            plist = list(fl.get("sensitive_parameters") or fl.get("shared_parameters") or [])
            aliases = list(fl.get("matched_aliases") or [])
            _add_path(
                seed=f"path_flow:{fl['flow_id']}",
                title=f"Cross-Endpoint Data-Flow Chain: {fl['producer_endpoint']} -> {fl['consumer_endpoint']}",
                initial_cond=f"Producer {fl['producer_endpoint']} (authn={fl['producer_authn']}) returns field(s) {', '.join(plist[:4])}.",
                related=[fl["producer_endpoint"], fl["consumer_endpoint"]],
                req_ident="Anonymous or Low-Privilege Principal" if fl["producer_authn"] == "anonymous_allowed" else "Authenticated User (Account A)",
                data_deps=plist + aliases,
                boundaries=["TB-02: Unauthenticated <-> Authenticated", "TB-03: Role / Ownership Boundary"],
                sec_prop="cross_endpoint_token_and_ownership_binding",
                supporting=[
                    f"Observed response field(s) on {fl['producer_endpoint']}: {', '.join(plist[:4])}",
                    f"Matched consumer input(s) on {fl['consumer_endpoint']}" + (f" via alias(es) {', '.join(aliases[:3])}" if aliases else ""),
                ],
                competing=[
                    f"Consumer {fl['consumer_endpoint']} accepts replayed {', '.join(plist[:2])} across principals/tenants without binding to session owner.",
                    f"Consumer {fl['consumer_endpoint']} validates cryptographic binding between caller session and {', '.join(plist[:2])}.",
                ],
                disc_tests=[
                    f"Using two isolated synthetic accounts, obtain {', '.join(plist[:2])} from {fl['producer_endpoint']} and test whether {fl['consumer_endpoint']} rejects cross-account replay with 401/403.",
                ],
                direct_anom=bool(fl["producer_authn"] == "anonymous_allowed" and fl["sensitive_parameters"]),
                limitations=["Multi-step exploitability requires controlled two-account differential verification; not confirmed by static/single-step observation alone."],
            )

        # Path Type B: Source-Code Middleware / Unscoped DB Ownership -> Cross-Tenant Data Access
        for uq in (source_reconciliation.get("unscoped_db_ownership_queries") or [])[:4]:
            _add_path(
                seed=f"path_db_own:{uq['endpoint']}:{uq['model']}",
                title=f"Unscoped ORM Ownership Path: {uq['endpoint']} -> Model {uq['model']}",
                initial_cond=f"Static source analysis observed handler '{uq['handler']}' querying ownership-bearing model '{uq['model']}' ({', '.join(uq['ownership_fields'])}) without visible owner/tenant predicate.",
                related=[uq["endpoint"], f"Handler:{uq['handler']}", f"Model:{uq['model']}"],
                req_ident="Authenticated Standard User / Tenant A Member",
                data_deps=list(uq.get("ownership_fields") or []),
                boundaries=["TB-03: Resource Ownership Boundary", "TB-05: Multi-Tenant Isolation"],
                sec_prop="server_side_db_ownership_scoping",
                supporting=[uq.get("observation", ""), f"Source file: {uq.get('source_file', '')}"],
                competing=[
                    f"Handler '{uq['handler']}' relies solely on route authentication without filtering '{uq['model']}' by caller owner_id/tenant_id.",
                    f"Downstream ORM hook, row-level security (RLS), or service layer enforces tenant/owner scoping outside '{uq['handler']}'.",
                ],
                disc_tests=[
                    f"With synthetic Tenant A and Tenant B records, request Tenant B's ID via {uq['endpoint']} using Tenant A's session and verify strict 403/404 isolation.",
                ],
                direct_anom=False,
                limitations=["Static source observation only; ORM middleware/RLS or runtime verification has not yet been executed."],
            )

        # Path Type C: Mobile / Client-Side Auth Assumption -> Direct Server API Invocation
        client_guards = list(mobile_intel.get("client_side_auth_assumptions") or [])
        mobile_only = list(mobile_intel.get("mobile_only_endpoints") or [])
        if client_guards or mobile_only:
            rel_eps = mobile_only[:3] or [e["url_path"] for e in enriched_endpoints if e.get("access_class") in ("administrative", "privileged")][:2]
            _add_path(
                seed=f"path_mobile_client:{','.join(rel_eps[:2])}:{len(client_guards)}",
                title="Client-Side Authorization Assumption -> Direct Server API Bypass Path",
                initial_cond=(
                    f"Client/mobile artifacts revealed {len(client_guards)} client-only role guard(s) and "
                    f"{len(mobile_only)} mobile-only API route(s) not observed during web runtime discovery."
                ),
                related=rel_eps or ["mobile_client_api"],
                req_ident="Authenticated Non-Privileged Mobile/Web User",
                data_deps=[g.get("guard_excerpt", "") for g in client_guards[:2]] + mobile_only[:3],
                boundaries=["TB-01: Client <-> API Gateway", "TB-03: Client UI Guard vs Server RBAC"],
                sec_prop="server_side_enforcement_independent_of_client_ui",
                supporting=(
                    [f"Client guard in {g['source_file']}: {g['guard_excerpt']}" for g in client_guards[:3]]
                    + [f"Mobile-only contract: {m}" for m in mobile_only[:3]]
                ),
                competing=[
                    "Backend trusts mobile/web client UI gating and omits server-side RBAC on direct API calls.",
                    "Backend independently enforces identical RBAC/ownership checks on all mobile and web routes.",
                ],
                disc_tests=[
                    "Invoke mobile-only or client-guarded API routes directly with a standard synthetic user token (bypassing client UI) and verify HTTP 403 enforcement.",
                ],
                direct_anom=False,
                limitations=["Client artifact signal is a hypothesis only; direct server-side response under standard-user credentials is required."],
            )

        # Path Type D: Distributed / Async / Webhook -> Internal Worker / Cross-Service State Change
        whs = list(distributed_async.get("webhooks") or [])
        jobs = list(distributed_async.get("job_queue_endpoints") or [])
        workers = list(distributed_async.get("background_workers") or [])
        proxies = [p for p in (infra_intel.get("reverse_proxies") or []) if p.get("strips_auth_or_internal")]
        if whs or (jobs and workers) or proxies:
            rel_nodes = (
                [w["endpoint"] for w in whs[:2]]
                + [j["endpoint"] for j in jobs[:2]]
                + [f"Worker:{w['name']}" for w in workers[:2]]
                + [f"Proxy:{p['location']}->{p['upstream']}" for p in proxies[:2]]
            )
            _add_path(
                seed=f"path_async_dist:{','.join(rel_nodes[:3])}",
                title="Distributed / Asynchronous Trust-Boundary Escalation Path",
                initial_cond=(
                    f"Observed distributed surface connecting {len(whs)} webhook(s), {len(jobs)} async job trigger(s), "
                    f"{len(workers)} background worker(s), and {len(proxies)} sensitive reverse-proxy route(s)."
                ),
                related=rel_nodes,
                req_ident="External Unauthenticated Caller or Low-Privilege Job Submitter",
                data_deps=["webhook_event_payload", "job_id_or_queue_message"],
                boundaries=["External Caller -> Inbound Webhook/Gateway -> Async Queue -> Background Worker -> Internal Store"],
                sec_prop="distributed_message_authenticity_and_worker_authorization",
                supporting=(
                    [f"Webhook: {w['endpoint']} (authn={w['authn_state']})" for w in whs[:2]]
                    + [f"Worker: {w['name']} (idempotency={w.get('has_idempotency_guard')}, auth={w.get('has_auth_or_sig_check')})" for w in workers[:2]]
                    + [f"Reverse proxy exposes {p['location']} -> {p['upstream']}" for p in proxies[:2]]
                ),
                competing=[
                    "Inbound webhook or background worker trusts queued messages without HMAC/principal verification or idempotency locks.",
                    "Gateway/worker validates cryptographic signatures, enforces caller tenant scope in job metadata, and deduplicates replays.",
                ],
                disc_tests=[
                    "In isolated local fixture, verify unsigned/replayed webhook delivery and cross-tenant async job submission are rejected with 401/403/409.",
                ],
                direct_anom=any(w.get("authz_state") == "open_sensitive_unauth" for w in whs) or bool(proxies),
                limitations=["Async worker execution side effects must be verified in isolated staging/fixture without impacting production queues."],
            )

        return paths[:15]

    @staticmethod
    def _compute_discovery_completeness_and_blind_spots(
        *,
        enriched_endpoints: list[dict[str, Any]],
        source_reconciliation: dict[str, Any],
        infra_intel: dict[str, Any],
        mobile_intel: dict[str, Any],
        identity_graph: dict[str, Any],
        structured_workflows: list[dict[str, Any]],
        producer_consumer_flows: list[dict[str, Any]],
        prop_hyps: list[dict[str, Any]],
        multi_step_paths: list[dict[str, Any]],
        verified_records_count: int = 0,
    ) -> dict[str, Any]:
        """
        Phase 4.2.2 Honest Discovery Completeness & Blind-Spot Accounting.
        NEVER reports 100% coverage without a defensible finite denominator.
        """
        src_avail = bool(source_reconciliation.get("source_available"))
        src_cnt = int(source_reconciliation.get("source_routes_count") or 0)
        rt_cnt = int(source_reconciliation.get("runtime_routes_count") or 0)
        matched_cnt = len(source_reconciliation.get("matched_routes") or [])
        src_only_cnt = len(source_reconciliation.get("source_only_routes") or [])

        unavailable_sources: list[str] = []
        if not src_avail:
            unavailable_sources.append("authorized_source_code (static route/middleware/ORM visibility unavailable)")
        if not infra_intel.get("available"):
            unavailable_sources.append("infrastructure_and_iac_artifacts (proxy/gateway/container topology unavailable)")
        if not mobile_intel.get("available"):
            unavailable_sources.append("mobile_and_client_artifacts (deep links/mobile contracts/client guards unavailable)")
        if not any(e.get("role_context") == "cross_user_differential" for e in enriched_endpoints):
            unavailable_sources.append("multi_role_authenticated_sessions (User A vs User B / Admin runtime differential incomplete)")

        unresolved_workflows = [
            w["workflow_id"] + ": " + w["name"]
            for w in structured_workflows
            if int(w.get("mutation_count") or 0) > 0
        ][:15]

        untested_authz = [
            e["endpoint"]
            for e in (identity_graph.get("authn_without_authz_edges") or [])
        ][:20]

        inferred_rels = (
            len(producer_consumer_flows)
            + len(identity_graph.get("horizontal_risk_edges") or [])
            + len(identity_graph.get("vertical_risk_edges") or [])
            + len(multi_step_paths)
        )

        # Honest denominator calculation: NEVER claim 100% when source or multi-role evidence is absent!
        if src_avail and src_cnt > 0:
            denom_basis = f"finite_source_denominator ({matched_cnt}/{src_cnt} source routes confirmed at runtime; {src_only_cnt} source-only routes unprobed)"
            runtime_vs_source_pct: float | None = round((matched_cnt / src_cnt) * 100.0, 1)
            # Never claim 100% total completeness while unavailable sources or untested authz boundaries remain
            if runtime_vs_source_pct >= 100.0 and (unavailable_sources or untested_authz):
                runtime_vs_source_pct = 99.0
        else:
            denom_basis = "INDETERMINATE_WITHOUT_FULL_SOURCE (runtime-only observation cannot prove absence of undocumented routes)"
            runtime_vs_source_pct = None

        return {
            "discovered_surfaces_count": len(enriched_endpoints),
            "source_derived_surfaces_count": src_cnt,
            "runtime_confirmed_surfaces_count": rt_cnt,
            "source_runtime_overlap_count": matched_cnt,
            "source_only_unprobed_count": src_only_cnt,
            "runtime_only_unmapped_in_source_count": len(source_reconciliation.get("runtime_only_routes") or []),
            "inferred_relationships_count": inferred_rels,
            "independently_verified_relationships_count": int(verified_records_count),
            "unavailable_discovery_sources": unavailable_sources,
            "unresolved_workflows_count": len(unresolved_workflows),
            "unresolved_workflows": unresolved_workflows,
            "untested_authorization_boundaries_count": len(untested_authz),
            "untested_authorization_boundaries": untested_authz,
            "unverified_hypotheses_count": len(prop_hyps),
            "theoretical_attack_paths_count": len(multi_step_paths),
            "runtime_vs_source_coverage_pct": runtime_vs_source_pct,
            "coverage_denominator_basis": denom_basis,
        }

    def analyze_attack_surface(
        self,
        *,
        ingest_domain_intel: bool = True,
        record_decision: bool = True,
        source_dir: str = "",
        infra_dir: str = "",
        client_dir: str = "",
        graphql_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Synthesize an evidence-backed, security-property model of the target application
        directly from live `EndpointIntelligenceManager` records + `app_model` semantics.

        Detects non-obvious security properties beyond static checklists:
          1. Business components, structured 9-question workflows & trust boundaries
          2. Source-code-to-runtime reconciliation (middleware, ORM ownership, source-to-sink)
          3. Identity & Authorization Graph (horizontal, vertical, tenant, AuthN!=AuthZ)
          4. Passive in-scope Infrastructure & Mobile/Client artifact intelligence
          5. Distributed & Asynchronous workflow modeling (webhooks, queues, workers)
          6. Multi-step evidence-backed theoretical attack paths (never auto-confirmed)
          7. Honest discovery completeness & blind-spot accounting
        """
        from nexus.app_model import (
            _infer_endpoint_purpose,
            build_distributed_async_workflows,
            build_identity_authorization_graph,
            build_structured_workflows,
            build_trust_boundaries,
        )
        from nexus.endpoint_intelligence import (
            EndpointIntelligenceManager,
            analyze_infrastructure_artifacts,
            analyze_mobile_and_client_artifacts,
            analyze_source_code_architecture,
            canonicalize_param_alias,
            canonicalize_resource_tree,
            classify_endpoint_access_class,
            classify_surface_protocol_and_category,
            classify_workflow_group,
            extract_error_and_metadata_hints,
            extract_resource_identifiers,
            generate_adaptive_discovery_candidates,
            is_likely_public_endpoint,
            reconcile_source_vs_runtime,
        )

        mgr = EndpointIntelligenceManager(self.store, self.manifest, run_id=self.run_id)
        di: dict[str, Any] = {}
        if ingest_domain_intel:
            di = self._load_run_ds("nexus_domain_intelligence", {}) or {}
            if di:
                try:
                    mgr.ingest_from_domain_intelligence(di)
                except Exception:
                    pass
            # Phase 4.7.3 Architectural Contract Reconciliation:
            # Hydrate EndpointIntelligenceManager from cold `p04_endpoints` dataset when present
            # so `analyze_attack_surface()` works seamlessly without requiring prior live HTTP probing.
            p04_raw = self.store.load_dataset("p04_endpoints", None)
            p04_list: list[Any] = []
            if isinstance(p04_raw, dict):
                p04_list = list(p04_raw.get("endpoints") or p04_raw.get("items") or [])
            elif isinstance(p04_raw, list):
                p04_list = list(p04_raw)
            for p04_ep in p04_list:
                try:
                    if isinstance(p04_ep, str):
                        mgr.upsert_endpoint({"url_path": p04_ep, "http_method": "GET", "discovery_source": "p04_endpoints"})
                    elif isinstance(p04_ep, dict):
                        _auth_req = p04_ep.get("auth_requirements")
                        if not _auth_req:
                            if p04_ep.get("auth_required") is True:
                                _auth_req = "authenticated"
                            elif p04_ep.get("auth_required") is False:
                                _auth_req = "none_observed_on_sensitive" if any(
                                    tok in str(p04_ep.get("path") or p04_ep.get("url_path") or "").lower()
                                    for tok in ("/admin", "/internal", "/config", "/manage", "/debug")
                                ) else "public"
                            else:
                                _auth_req = "unknown"
                        mgr.upsert_endpoint({
                            "url_path": p04_ep.get("url_path") or p04_ep.get("path") or p04_ep.get("endpoint") or "/",
                            "http_method": str(p04_ep.get("http_method") or p04_ep.get("method") or "GET").upper(),
                            "query_parameters": list(p04_ep.get("query_parameters") or p04_ep.get("parameters") or []),
                            "input_fields": list(p04_ep.get("input_fields") or p04_ep.get("fields") or []),
                            "auth_requirements": _auth_req,
                            "discovery_source": str(p04_ep.get("discovery_source") or "p04_endpoints"),
                        })
                except Exception:
                    pass
        source_arch: dict[str, Any] = {"available": False, "routes": []}
        source_routes_ingested = 0
        if source_dir:
            try:
                source_arch = analyze_source_code_architecture(source_dir)
                for sr in (source_arch.get("routes") or []):
                    if mgr.upsert_endpoint(sr) is not None:
                        source_routes_ingested += 1
            except Exception:
                source_arch = {"available": False, "routes": []}
        try:
            mgr.link_related_endpoints()
        except Exception:
            pass

        snap = mgr.get_snapshot()
        endpoints = list(snap.get("endpoints") or [])

        components: dict[str, dict[str, Any]] = {}
        workflows_map: dict[str, list[dict[str, Any]]] = {}
        by_resource_family: dict[str, list[dict[str, Any]]] = {}
        by_parent_resource: dict[str, list[dict[str, Any]]] = {}
        by_path_methods: dict[str, list[dict[str, Any]]] = {}
        by_canonical_resource: dict[str, list[dict[str, Any]]] = {}
        surface_taxonomy: dict[str, int] = {}
        protocol_taxonomy: dict[str, int] = {}
        parameter_aliases: list[dict[str, Any]] = []
        error_metadata_leaks: list[dict[str, Any]] = []
        enriched_endpoints: list[dict[str, Any]] = []
        ownership_surfaces: list[dict[str, Any]] = []
        state_transitions: list[dict[str, Any]] = []

        for ep in endpoints:
            path = str(ep.get("url_path") or "/")
            method = str(ep.get("http_method") or "GET").upper()
            qparams = list(ep.get("query_parameters") or [])
            input_fields = list(ep.get("input_fields") or [])
            body_schema = ep.get("request_body_schema") if isinstance(ep.get("request_body_schema"), dict) else {}
            all_input_params = sorted(set(qparams + input_fields + [str(k) for k in body_schema.keys()]))
            resp_fields = self._extract_response_fields(ep)

            wf = str(ep.get("workflow_group") or classify_workflow_group(path))
            tree = canonicalize_resource_tree(path)
            id_info = extract_resource_identifiers(path, query_parameters=qparams, input_fields=all_input_params)
            acc_cls = str(ep.get("access_class") or "")
            ownership = str(ep.get("resource_ownership") or "")
            if not acc_cls or not ownership:
                acc_cls, ownership = classify_endpoint_access_class(
                    path, http_method=method, auth_requirements=str(ep.get("auth_requirements") or "unknown")
                )
            if id_info["tenant_scoped"] and ownership in ("public_or_unclassified", "authenticated_user"):
                ownership = "tenant_owned"
            elif id_info["has_identifier"] and ownership in ("public_or_unclassified", "authenticated_user"):
                ownership = "resource_owned"

            comp_name, purpose, crit = _infer_endpoint_purpose(path, method, all_input_params)
            posture = self._classify_access_posture(ep, tenant_scoped=id_info["tenant_scoped"])
            auth_sig = posture["auth_signal"]
            surf_cls = classify_surface_protocol_and_category(
                path,
                http_method=method,
                content_type=str(ep.get("request_content_type") or ep.get("response_content_type") or ""),
                discovery_source=str(ep.get("discovery_source") or ""),
            )
            surface_taxonomy[surf_cls["surface_category"]] = surface_taxonomy.get(surf_cls["surface_category"], 0) + 1
            protocol_taxonomy[surf_cls["protocol"]] = protocol_taxonomy.get(surf_cls["protocol"], 0) + 1

            # Detect parameter aliases & duplicates within the same endpoint (e.g., userId + user_id)
            canon_in_map: dict[str, list[str]] = {}
            for p_raw in all_input_params:
                cp = canonicalize_param_alias(p_raw)
                if cp:
                    canon_in_map.setdefault(cp, []).append(p_raw)
            for cp, raw_list in sorted(canon_in_map.items()):
                if len(set(raw_list)) >= 2:
                    parameter_aliases.append({
                        "endpoint": f"{method} {path}",
                        "url_path": path,
                        "http_method": method,
                        "canonical_param": cp,
                        "observed_aliases": sorted(set(raw_list)),
                    })

            # Passive error/metadata structure disclosure extraction
            err_hints = extract_error_and_metadata_hints(
                list(ep.get("response_patterns") or []) + list(ep.get("authz_observations") or [])
            )
            if err_hints["has_structure_disclosure"]:
                error_metadata_leaks.append({
                    "endpoint": f"{method} {path}",
                    "url_path": path,
                    "http_method": method,
                    **err_hints,
                })

            c_rec = components.setdefault(comp_name, {
                "component": comp_name,
                "criticality": crit,
                "purpose": purpose,
                "endpoints": [],
                "auth_enforced_count": 0,
                "auth_open_count": 0,
            })
            c_rec["endpoints"].append(f"{method} {path}")
            if auth_sig == "enforced":
                c_rec["auth_enforced_count"] += 1
            elif auth_sig == "open_observed":
                c_rec["auth_open_count"] += 1

            ep_enriched = {
                "endpoint_key": ep.get("endpoint_key") or f"{method}:{path}",
                "http_method": method,
                "url_path": path,
                "protocol": surf_cls["protocol"],
                "surface_category": surf_cls["surface_category"],
                "workflow_group": wf,
                "resource_family": tree["resource_family"],
                "parent_resource": tree["parent_resource"],
                "canonical_path": tree["canonical_path"],
                "versionless_canonical": tree["versionless_canonical"],
                "is_child_action": tree["is_child_action"],
                "access_class": acc_cls,
                "resource_ownership": ownership,
                "identifiers": id_info,
                "query_parameters": qparams,
                "input_fields": input_fields,
                "all_input_params": all_input_params,
                "canonical_input_map": canon_in_map,
                "response_fields": resp_fields,
                "canonical_response_map": {canonicalize_param_alias(rf): rf for rf in resp_fields if canonicalize_param_alias(rf)},
                "error_hints": err_hints,
                "auth_requirements": str(ep.get("auth_requirements") or "unknown"),
                "authz_observations": list(ep.get("authz_observations") or []),
                "response_patterns": list(ep.get("response_patterns") or []),
                "authn_state": posture["authn_state"],
                "authz_state": posture["authz_state"],
                "role_context": posture["role_context"],
                "ownership_verified": posture["ownership_verified"],
                "tenant_scoped": posture["tenant_scoped"],
                "auth_signal": auth_sig,
                "testing_status": str(ep.get("testing_status") or "discovered"),
                "priority_score": int(ep.get("priority_score") or 50),
                "component": comp_name,
            }
            enriched_endpoints.append(ep_enriched)
            workflows_map.setdefault(wf, []).append(ep_enriched)
            by_resource_family.setdefault(tree["resource_family"], []).append(ep_enriched)
            by_parent_resource.setdefault(tree["parent_resource"], []).append(ep_enriched)
            by_parent_resource.setdefault(tree["canonical_path"], []).append(ep_enriched)
            by_path_methods.setdefault(path, []).append(ep_enriched)
            by_canonical_resource.setdefault(tree["versionless_canonical"], []).append(ep_enriched)

            # Generalized data-ownership & tenant-isolation surface detection (numeric, UUID, hex, slug, tenant)
            if acc_cls == "user_specific" or id_info["has_identifier"] or id_info["tenant_scoped"]:
                ownership_surfaces.append({
                    "endpoint": f"{method} {path}",
                    "url_path": path,
                    "http_method": method,
                    "workflow_group": wf,
                    "resource_family": tree["resource_family"],
                    "resource_ownership": ownership,
                    "identifier_kinds": sorted({x["kind"] for x in id_info["path_identifiers"]}),
                    "param_identifiers": id_info["param_identifiers"],
                    "tenant_scoped": id_info["tenant_scoped"],
                    "authn_state": posture["authn_state"],
                    "authz_state": posture["authz_state"],
                    "ownership_verified": posture["ownership_verified"],
                    "auth_signal": auth_sig,
                    "testing_status": ep_enriched["testing_status"],
                })

            # State-changing operation detection across ALL routes (not just 3 hardcoded workflows!)
            if method in ("POST", "PUT", "PATCH", "DELETE"):
                state_transitions.append({
                    "endpoint": f"{method} {path}",
                    "url_path": path,
                    "http_method": method,
                    "workflow_group": wf,
                    "resource_family": tree["resource_family"],
                    "parent_resource": tree["parent_resource"],
                    "is_child_action": tree["is_child_action"],
                    "component": comp_name,
                    "access_class": acc_cls,
                    "authn_state": posture["authn_state"],
                    "authz_state": posture["authz_state"],
                    "auth_signal": auth_sig,
                    "input_params": all_input_params,
                })

            enid = f"ep:{hashlib.sha256(f'{method}:{path}'.encode()).hexdigest()[:10]}"
            cnid = f"comp:{_sanitize_ident(comp_name, max_len=36)}"
            self.kg.upsert_node(enid, "Endpoint", f"{method} {path}", {
                "workflow_group": wf, "resource_family": tree["resource_family"],
                "access_class": acc_cls, "ownership": ownership,
                "authn_state": posture["authn_state"], "authz_state": posture["authz_state"],
                "tenant_scoped": id_info["tenant_scoped"],
            })
            self.kg.upsert_node(cnid, "Component", comp_name, {"criticality": crit, "purpose": purpose})
            self.kg.add_edge(enid, "BELONGS_TO_COMPONENT", cnid, {"workflow_group": wf})

        # ------------------------------------------------------------------
        # Cross-Endpoint Producer -> Consumer Data-Flow Correlation (Exact + Alias-Aware)
        # ------------------------------------------------------------------
        producer_consumer_flows: list[dict[str, Any]] = []
        _SENSITIVE_FLOW_KEY_RE = re.compile(
            r"(?:token|nonce|secret|code|otp|pin|reset|invite|session|key|uuid|guid|ticket|voucher|coupon|account_?id|user_?id|order_?id|tenant_?id|invoice_?id|project_?id|download)",
            re.I,
        )
        for prod in enriched_endpoints:
            if not prod["response_fields"]:
                continue
            prod_canon = prod.get("canonical_response_map") or {}
            for cons in enriched_endpoints:
                if prod["endpoint_key"] == cons["endpoint_key"] or not cons["all_input_params"]:
                    continue
                cons_canon = cons.get("canonical_input_map") or {}
                shared_params_set: set[str] = set()
                matched_aliases: list[str] = []
                # Exact case-insensitive matches
                for pf in prod["response_fields"]:
                    if any(pf.lower() == cp.lower() for cp in cons["all_input_params"]):
                        shared_params_set.add(pf)
                # Canonical parameter-alias matches (e.g. inviteToken -> invite_token, orderId -> order_id)
                for ckey, raw_pf in prod_canon.items():
                    if ckey in cons_canon:
                        for raw_cp in cons_canon[ckey]:
                            shared_params_set.add(ckey if raw_pf.lower() != raw_cp.lower() else raw_pf)
                            if raw_pf.lower() != raw_cp.lower():
                                matched_aliases.append(f"{raw_pf}->{raw_cp}")
                shared_params = sorted(shared_params_set)
                if not shared_params:
                    continue
                sens_shared = [p for p in shared_params if _SENSITIVE_FLOW_KEY_RE.search(p)]
                flow_seed = f"{prod['endpoint_key']}->{cons['endpoint_key']}:{','.join(shared_params)}"
                flow_id = f"FLOW-{hashlib.sha256(flow_seed.encode()).hexdigest()[:8].upper()}"
                producer_consumer_flows.append({
                    "flow_id": flow_id,
                    "producer_endpoint": f"{prod['http_method']} {prod['url_path']}",
                    "producer_path": prod["url_path"],
                    "producer_authn": prod["authn_state"],
                    "consumer_endpoint": f"{cons['http_method']} {cons['url_path']}",
                    "consumer_path": cons["url_path"],
                    "consumer_method": cons["http_method"],
                    "consumer_authn": cons["authn_state"],
                    "shared_parameters": shared_params,
                    "matched_aliases": sorted(set(matched_aliases)),
                    "sensitive_parameters": sens_shared,
                    "crosses_privilege_or_state": bool(
                        cons["http_method"] in ("POST", "PUT", "PATCH", "DELETE")
                        or (prod["authn_state"] == "anonymous_allowed" and sens_shared)
                    ),
                })
                p_seed = f"{prod['http_method']}:{prod['url_path']}"
                c_seed = f"{cons['http_method']}:{cons['url_path']}"
                p_nid = f"ep:{hashlib.sha256(p_seed.encode()).hexdigest()[:10]}"
                c_nid = f"ep:{hashlib.sha256(c_seed.encode()).hexdigest()[:10]}"
                self.kg.add_edge(p_nid, "DEPENDS_ON", c_nid, {
                    "shared_parameters": shared_params,
                    "matched_aliases": sorted(set(matched_aliases)),
                    "flow_id": flow_id,
                })

        # ------------------------------------------------------------------
        # Structural Cross-Endpoint Policy Inconsistency Detection (Zero Allowlists!)
        # ------------------------------------------------------------------
        inconsistencies: list[dict[str, Any]] = []
        seen_inc_keys: set[str] = set()

        def _push_inc(rec: dict[str, Any]) -> None:
            k = f"{rec['kind']}:{rec['divergent_endpoint']}"
            pair_k = f"pair:{rec['divergent_endpoint']}|{rec['enforced_reference']}"
            if k not in seen_inc_keys and not (rec["kind"] == "resource_tree_policy_divergence" and pair_k in seen_inc_keys):
                seen_inc_keys.add(k)
                seen_inc_keys.add(pair_k)
                inconsistencies.append(rec)

        # (A1) Named-Workflow AuthZ Divergence (evidence-backed across observed workflows, excluding generic web_general/api_general)
        for wf, eps in sorted(workflows_map.items()):
            if wf in ("web_general", "api_general", "catalog_products"):
                continue
            enforced = [e for e in eps if e["authn_state"] == "required" or e["authz_state"] == "enforced_403"]
            open_sens = [
                e for e in eps
                if e["authz_state"] in ("open_sensitive_unauth", "horizontal_violation_observed", "vertical_violation_observed")
                and not is_likely_public_endpoint(e["url_path"])
                and e["access_class"] in ("administrative", "privileged", "user_specific", "authenticated")
            ]
            if enforced and open_sens:
                ref = enforced[0]
                for oe in open_sens[:4]:
                    ek = oe["endpoint_key"]
                    inc_hash = hashlib.sha256(f"{wf}:{ek}".encode()).hexdigest()[:8].upper()
                    _push_inc({
                        "inconsistency_id": f"INC-WF-{inc_hash}",
                        "kind": "workflow_authz_policy_divergence",
                        "workflow_group": wf,
                        "resource_family": oe["resource_family"],
                        "enforced_reference": f"{ref['http_method']} {ref['url_path']}",
                        "divergent_endpoint": f"{oe['http_method']} {oe['url_path']}",
                        "url_path": oe["url_path"],
                        "http_method": oe["http_method"],
                        "access_class": oe["access_class"],
                        "authn_state": oe["authn_state"],
                        "authz_state": oe["authz_state"],
                        "observation": (
                            f"Within workflow '{wf}', {ref['http_method']} {ref['url_path']} enforces authn/authz, "
                            f"whereas sibling {oe['http_method']} {oe['url_path']} ({oe['access_class']}) shows {oe['authz_state']}."
                        ),
                    })

        # (A2) Structural Parent-Child / Resource-Family AuthN/AuthZ Divergence (works on ANY non-allowlisted path, incl. /svc/x9/ledger/*!)
        for parent_key, group_eps in sorted(by_parent_resource.items()):
            if len(group_eps) < 2 or parent_key == "/":
                continue
            enforced = [e for e in group_eps if e["authn_state"] == "required" or e["authz_state"] == "enforced_403"]
            open_sens = [
                e for e in group_eps
                if e["authz_state"] in ("open_sensitive_unauth", "horizontal_violation_observed", "vertical_violation_observed")
                and not is_likely_public_endpoint(e["url_path"])
            ]
            if enforced and open_sens:
                ref = enforced[0]
                for oe in open_sens[:4]:
                    ek = oe["endpoint_key"]
                    inc_hash = hashlib.sha256(f"tree:{parent_key}:{ek}".encode()).hexdigest()[:8].upper()
                    _push_inc({
                        "inconsistency_id": f"INC-TREE-{inc_hash}",
                        "kind": "resource_tree_policy_divergence",
                        "workflow_group": oe["workflow_group"],
                        "resource_family": oe["resource_family"],
                        "enforced_reference": f"{ref['http_method']} {ref['url_path']}",
                        "divergent_endpoint": f"{oe['http_method']} {oe['url_path']}",
                        "url_path": oe["url_path"],
                        "http_method": oe["http_method"],
                        "access_class": oe["access_class"],
                        "authn_state": oe["authn_state"],
                        "authz_state": oe["authz_state"],
                        "observation": (
                            f"On shared resource '{parent_key}', {ref['http_method']} {ref['url_path']} enforces "
                            f"authn={ref['authn_state']}/authz={ref['authz_state']}, while child/sibling "
                            f"{oe['http_method']} {oe['url_path']} exhibits authn={oe['authn_state']}/authz={oe['authz_state']}."
                        ),
                    })

        # (B) HTTP-Method Policy Asymmetry on identical route
        for path, meps in sorted(by_path_methods.items()):
            if len(meps) < 2:
                continue
            enforced_m = [e for e in meps if e["authn_state"] == "required" or e["authz_state"] == "enforced_403"]
            weaker_m = [
                e for e in meps
                if e["authz_state"] in ("open_sensitive_unauth", "vertical_violation_observed", "unknown")
                and e["authn_state"] != "required"
                and e["http_method"] in ("POST", "PUT", "PATCH", "DELETE")
            ]
            if enforced_m and weaker_m:
                ref = enforced_m[0]
                for wm in weaker_m[:3]:
                    wm_m = wm["http_method"]
                    inc_hash = hashlib.sha256(f"{path}:{wm_m}".encode()).hexdigest()[:8].upper()
                    _push_inc({
                        "inconsistency_id": f"INC-METH-{inc_hash}",
                        "kind": "http_method_policy_asymmetry",
                        "workflow_group": wm["workflow_group"],
                        "resource_family": wm["resource_family"],
                        "enforced_reference": f"{ref['http_method']} {path}",
                        "divergent_endpoint": f"{wm['http_method']} {path}",
                        "url_path": path,
                        "http_method": wm["http_method"],
                        "access_class": wm["access_class"],
                        "authn_state": wm["authn_state"],
                        "authz_state": wm["authz_state"],
                        "observation": (
                            f"{ref['http_method']} {path} enforces access control ({ref['authn_state']}/{ref['authz_state']}), "
                            f"while state-changing {wm['http_method']} {path} shows {wm['authn_state']}/{wm['authz_state']}."
                        ),
                    })

        # (C) API Version / Prefix Policy Drift on equivalent canonical resource
        for canon, reps in sorted(by_canonical_resource.items()):
            distinct_paths = {r["url_path"] for r in reps}
            if len(distinct_paths) < 2 or canon == "/":
                continue
            enf = [r for r in reps if r["authn_state"] == "required" or r["authz_state"] == "enforced_403"]
            non_enf = [
                r for r in reps
                if r["authz_state"] in ("open_sensitive_unauth", "horizontal_violation_observed", "vertical_violation_observed")
                and not is_likely_public_endpoint(r["url_path"])
            ]
            if enf and non_enf:
                ref = enf[0]
                for ne in non_enf[:2]:
                    ne_p = ne["url_path"]
                    inc_hash = hashlib.sha256(f"{canon}:{ne_p}".encode()).hexdigest()[:8].upper()
                    _push_inc({
                        "inconsistency_id": f"INC-VER-{inc_hash}",
                        "kind": "api_version_or_prefix_policy_drift",
                        "workflow_group": ne["workflow_group"],
                        "resource_family": ne["resource_family"],
                        "enforced_reference": f"{ref['http_method']} {ref['url_path']}",
                        "divergent_endpoint": f"{ne['http_method']} {ne['url_path']}",
                        "url_path": ne["url_path"],
                        "http_method": ne["http_method"],
                        "access_class": ne["access_class"],
                        "authn_state": ne["authn_state"],
                        "authz_state": ne["authz_state"],
                        "observation": (
                            f"Equivalent resource '{canon}' enforces auth on {ref['url_path']} but exhibits "
                            f"{ne['authn_state']}/{ne['authz_state']} on sibling route {ne['url_path']}."
                        ),
                    })

        # ------------------------------------------------------------------
        # Property-Driven Hypothesis Synthesis (Generalized + Calibrated Confidence)
        # ------------------------------------------------------------------
        prop_hyps: list[dict[str, Any]] = []
        suppressed_prop_hyps: list[str] = []
        seen_hyp_ids: set[str] = set()

        def _add_prop_hyp(
            *,
            key_seed: str,
            sec_prop: str,
            title: str,
            endpoints_list: list[str],
            assumption: str,
            supporting_obs: list[str],
            contradicting_obs: list[str],
            competing: list[str],
            disc_test: str,
            confirm_ev: str,
            disprove_ev: str,
            ev_score: int,
            methodology_hint: str,
            specialist_hint: str,
            provenance: str,
            direct_anomaly: bool = False,
            differential: bool = False,
        ) -> None:
            hid = f"PROP-HYP-{hashlib.sha256(key_seed.encode()).hexdigest()[:8].upper()}"
            if hid in seen_hyp_ids:
                return
            prim_ep = endpoints_list[0] if endpoints_list else "/"
            if self._is_disproved_endpoint_methodology(prim_ep, methodology_id=methodology_hint, hypothesis_id=hid):
                suppressed_prop_hyps.append(hid)
                return
            seen_hyp_ids.add(hid)
            cal = self._calibrate_hypothesis_confidence(
                supporting_count=len(supporting_obs),
                contradicting_count=len(contradicting_obs),
                direct_anomaly_observed=direct_anomaly,
                differential_evidence=differential,
            )
            prio_breakdown = {
                "novelty": 85 if not direct_anomaly else 90,
                "impact": min(98, max(60, int(ev_score))),
                "evidence_likelihood": int(round(cal["score"] * 100)),
                "information_gain": 90 if differential else 78,
                "cost_efficiency": 86,
                "risk_guard": "in_scope_non_destructive_only",
            }
            hyp = {
                "hypothesis_id": hid,
                "security_property": sec_prop,
                "title": title,
                "endpoint": prim_ep,
                "endpoints": endpoints_list,
                "affected_endpoints": endpoints_list,
                "assumption_challenged": assumption,
                "supporting_observations": supporting_obs[:8],
                "contradicting_observations": contradicting_obs[:6],
                "competing_explanations": competing,
                "discriminating_test": disc_test,
                "required_evidence": [confirm_ev],
                "expected_outcomes": {"if_violated": confirm_ev, "if_enforced": disprove_ev},
                "actual_test_outcome": "PENDING",
                "evidence_to_confirm": confirm_ev,
                "evidence_to_disprove": disprove_ev,
                "confidence_state": cal["state"],
                "confidence_score": cal["score"],
                "confidence_justification": cal["justification"],
                "expected_value_score": ev_score,
                "prioritization_breakdown": prio_breakdown,
                "recommended_methodology": methodology_hint,
                "recommended_specialist": specialist_hint,
                "provenance": provenance,
                "status": "hypothesized",
            }
            prop_hyps.append(hyp)
            self.kg.upsert_hypothesis({
                "hypothesis_id": hid,
                "title": title,
                "security_concept": f"{sec_prop} ({methodology_hint})",
                "endpoint": prim_ep,
                "trust_boundary": assumption[:180],
                "supporting": supporting_obs[:6] or [f"Endpoints: {', '.join(endpoints_list[:3])}"],
                "contradicting": contradicting_obs[:4],
                "confidence": cal["state"],
                "potential_impact": f"Potential violation of {sec_prop} on {prim_ep}",
                "prerequisites": "Authorized scope + isolated test identities where role comparison required",
                "safe_validation_method": disc_test[:240],
                "required_accounts": "Isolated test accounts (User A / User B / Anonymous baseline)",
                "fp_criteria": disprove_ev[:240],
                "remediation_hint": f"Enforce consistent server-side {sec_prop} validation across all endpoints.",
                "status": "Unresolved",
            })

        # 1) Policy inconsistencies (structural resource tree, workflow, HTTP method, API version)
        for inc in inconsistencies[:10]:
            _add_prop_hyp(
                key_seed=f"{inc['kind']}:{inc['divergent_endpoint']}",
                sec_prop=inc["kind"],
                title=f"Cross-Endpoint Policy Inconsistency: {inc['divergent_endpoint']} vs {inc['enforced_reference']}",
                endpoints_list=[inc["url_path"], inc["enforced_reference"].split(" ", 1)[-1]],
                assumption=f"Server applies identical access policy to {inc['divergent_endpoint']} as reference {inc['enforced_reference']}.",
                supporting_obs=[inc["observation"], f"Posture on divergent route: authn={inc.get('authn_state')}, authz={inc.get('authz_state')}"],
                contradicting_obs=[],
                competing=[
                    f"{inc['divergent_endpoint']} lacks the server-side access check present on {inc['enforced_reference']}.",
                    f"{inc['divergent_endpoint']} intentionally serves non-sensitive public data or a client-router 200 fallback.",
                ],
                disc_test=(
                    f"1) Compare {inc['divergent_endpoint']} response against a non-existent canary path to exclude soft-200 fallbacks; "
                    f"2) Compare unauthenticated vs authorized account responses against {inc['enforced_reference']}."
                ),
                confirm_ev=f"Sensitive/privileged data or unauthorized state change observed on {inc['divergent_endpoint']} without required principal.",
                disprove_ev=f"Consistent 401/403 response, soft-200 canary match, or verified non-sensitive public response on {inc['divergent_endpoint']}.",
                ev_score=94 if inc["access_class"] in ("administrative", "privileged") else 89,
                methodology_hint="bfla_assessment" if inc["access_class"] in ("administrative", "privileged") else "bola_idor",
                specialist_hint="AG-08",
                provenance=f"inconsistency:{inc['inconsistency_id']}",
                direct_anomaly=True,
                differential=True,
            )

        # 2) Horizontal object ownership & tenant isolation (NEVER skips merely because authn=401 passed!)
        for own in ownership_surfaces[:10]:
            if own.get("ownership_verified"):
                continue
            is_horiz_obs = own.get("authz_state") == "horizontal_violation_observed"
            is_tenant = bool(own.get("tenant_scoped"))
            sec_p = "tenant_isolation_boundary" if is_tenant else ("horizontal_authorization_isolation" if is_horiz_obs else "object_ownership_isolation")
            id_desc = ", ".join(own.get("identifier_kinds") or own.get("param_identifiers") or ["resource_id"])
            sup = [
                f"Identifier surface ({id_desc}) detected on {own['endpoint']} (authn={own['authn_state']}, authz={own['authz_state']})",
            ]
            if is_horiz_obs:
                sup.append(f"Cross-user access anomaly directly observed in authz_observations on {own['endpoint']} while authenticated.")
            if own.get("authn_state") == "required" and own.get("authz_state") == "authn_only_authz_unverified":
                sup.append("Authentication is enforced, but object/tenant-level authorization across distinct principals remains unverified.")
            _add_prop_hyp(
                key_seed=f"{sec_p}:{own['endpoint']}",
                sec_prop=sec_p,
                title=f"{'Tenant Isolation' if is_tenant else 'Object Ownership Authorization'} Check on {own['endpoint']} ({id_desc})",
                endpoints_list=[own["url_path"]],
                assumption=f"Server binds {'tenant scope' if is_tenant else 'resource ownership'} on {own['endpoint']} to the verified session principal rather than trusting path/query IDs ({id_desc}).",
                supporting_obs=sup,
                contradicting_obs=[],
                competing=[
                    f"Backend validates session authentication on {own['endpoint']} but omits {'tenant_id' if is_tenant else 'owner_id'} verification for identifier ({id_desc}).",
                    f"Backend enforces strict {'tenant' if is_tenant else 'owner'} scoping in queries and denies cross-principal identifiers with 403/404.",
                ],
                disc_test=(
                    f"With two isolated synthetic accounts ({'Tenant A vs Tenant B' if is_tenant else 'User A vs User B'}), "
                    f"request the second account's identifier ({id_desc}) on {own['endpoint']} using the first account's session."
                ),
                confirm_ev=f"First synthetic principal retrieves or mutates second principal's {'tenant' if is_tenant else 'owned'} record via {own['endpoint']}.",
                disprove_ev=f"Server returns consistent 403/404 for foreign {'tenant' if is_tenant else 'user'} identifiers while returning 200 for own identifier.",
                ev_score=95 if is_horiz_obs else (90 if is_tenant else 86),
                methodology_hint="bola_idor",
                specialist_hint="AG-08",
                provenance=f"ownership_surface:{own['endpoint']}",
                direct_anomaly=is_horiz_obs,
                differential=is_horiz_obs,
            )

        # 3) Generalized State-Transition & Privileged Child-Action Integrity (ANY resource family — no 3-workflow allowlist!)
        for fam, feps in sorted(by_resource_family.items()):
            mutating = [e for e in feps if e["http_method"] in ("POST", "PUT", "PATCH", "DELETE")]
            if not mutating:
                continue
            if len(feps) < 2 and not any(m["is_child_action"] for m in mutating):
                continue
            m0 = mutating[0]
            unauth_mut = m0["authz_state"] == "open_sensitive_unauth"
            _add_prop_hyp(
                key_seed=f"state_machine:{fam}:{m0['http_method']}:{m0['url_path']}",
                sec_prop="workflow_state_machine_integrity",
                title=f"State-Transition & Authorization Integrity on '{fam}' ({m0['http_method']} {m0['url_path']})",
                endpoints_list=[m0["url_path"]] + [e["url_path"] for e in feps if e["url_path"] != m0["url_path"]][:3],
                assumption=f"Server enforces prerequisite state, role authorization, and invariants before executing {m0['http_method']} {m0['url_path']}.",
                supporting_obs=[
                    f"Mutating endpoint {m0['http_method']} {m0['url_path']} operates on resource family '{fam}' ({len(feps)} related route(s)).",
                    f"Observed access posture: authn={m0['authn_state']}, authz={m0['authz_state']}.",
                ],
                contradicting_obs=[],
                competing=[
                    f"{m0['http_method']} {m0['url_path']} permits unauthorized role execution, skipped workflow steps, or invalid state values.",
                    f"Server validates caller role and prerequisite state transition atomically, rejecting invalid calls with 400/403/409.",
                ],
                disc_test=f"In isolated test state, call {m0['http_method']} {m0['url_path']} without prerequisite stage or with low-privilege synthetic account and inspect status + persisted state.",
                confirm_ev=f"Server persists unauthorized or out-of-order state transition via {m0['http_method']} {m0['url_path']}.",
                disprove_ev=f"Server rejects out-of-order or unauthorized mutation with 400/401/403/409 and leaves resource state unchanged.",
                ev_score=91 if unauth_mut else 84,
                methodology_hint="business_logic",
                specialist_hint="AG-09",
                provenance=f"resource_family:{fam}",
                direct_anomaly=unauth_mut,
                differential=len(feps) >= 2,
            )

        # 4) Producer -> Consumer cross-endpoint data-flow hypotheses
        for fl in producer_consumer_flows[:8]:
            if not fl.get("sensitive_parameters") and not fl.get("crosses_privilege_or_state"):
                continue
            plist = ", ".join(fl["sensitive_parameters"] or fl["shared_parameters"])
            _add_prop_hyp(
                key_seed=f"dataflow:{fl['flow_id']}",
                sec_prop="cross_endpoint_data_flow",
                title=f"Cross-Endpoint Parameter Flow ({plist}): {fl['producer_endpoint']} -> {fl['consumer_endpoint']}",
                endpoints_list=[fl["consumer_path"], fl["producer_path"]],
                assumption=f"Server binds parameter(s) ({plist}) consumed by {fl['consumer_endpoint']} to the originating authorized principal rather than accepting values exposed on {fl['producer_endpoint']}.",
                supporting_obs=[
                    f"Producer {fl['producer_endpoint']} (authn={fl['producer_authn']}) returned field(s): {plist}.",
                    f"Consumer {fl['consumer_endpoint']} accepts matching input parameter(s): {plist}.",
                ],
                contradicting_obs=[],
                competing=[
                    f"Value(s) ({plist}) read from {fl['producer_endpoint']} can be replayed into {fl['consumer_endpoint']} across trust boundaries.",
                    f"Consumer {fl['consumer_endpoint']} enforces independent session binding and rejects unassociated {plist} values.",
                ],
                disc_test=f"Using isolated test accounts, obtain {plist} from {fl['producer_endpoint']} and verify whether {fl['consumer_endpoint']} rejects cross-account or unauthenticated submission with 401/403.",
                confirm_ev=f"Consumer {fl['consumer_endpoint']} accepts {plist} obtained from a different/lower-privilege context on {fl['producer_endpoint']}.",
                disprove_ev=f"Consumer {fl['consumer_endpoint']} rejects mismatched {plist} with 401/403/400.",
                ev_score=92 if fl["sensitive_parameters"] else 82,
                methodology_hint="business_logic",
                specialist_hint="AG-09",
                provenance=f"dataflow:{fl['flow_id']}",
                direct_anomaly=bool(fl["producer_authn"] == "anonymous_allowed" and fl["sensitive_parameters"]),
                differential=True,
            )

        # 5) Input-schema & parameter-driven security-property hypotheses
        _PRIV_FIELDS = {"isadmin", "is_admin", "role", "roles", "permissions", "privilege", "tier", "balance", "credit", "verified", "owner_id", "tenant_id", "price", "discount", "status"}
        _URL_PARAM_RE = re.compile(r"(?:url|uri|callback|webhook|dest|redirect|fetch|target|endpoint|avatar_url|import_url)", re.I)
        _REPLAY_PARAM_RE = re.compile(r"(?:voucher|coupon|promo|redeem|credit|amount|quantity|transfer|nonce)", re.I)

        for ep in enriched_endpoints:
            params = ep["all_input_params"]
            ep_label = f"{ep['http_method']} {ep['url_path']}"
            # (5a) Privileged field binding on mutating routes
            priv_hits = [p for p in params if p.lower() in _PRIV_FIELDS]
            if priv_hits and ep["http_method"] in ("POST", "PUT", "PATCH"):
                p_str = ", ".join(priv_hits[:4])
                _add_prop_hyp(
                    key_seed=f"field_binding:{ep_label}:{p_str}",
                    sec_prop="mass_assignment_field_binding",
                    title=f"Privileged Input Field Allowlist Check ({p_str}) on {ep_label}",
                    endpoints_list=[ep["url_path"]],
                    assumption=f"Server uses an explicit DTO allowlist on {ep_label} and ignores client-supplied privileged field(s): {p_str}.",
                    supporting_obs=[f"Observed input schema/fields on {ep_label} include privileged property name(s): {p_str}."],
                    contradicting_obs=[],
                    competing=[
                        f"Server binds request body directly to model on {ep_label}, persisting client-modified {p_str}.",
                        f"Server strips or rejects non-allowlisted field(s) ({p_str}) and leaves privileged attributes unchanged.",
                    ],
                    disc_test=f"With an isolated synthetic standard-user account, submit a benign update including {p_str} on {ep_label} and re-read profile/state to verify whether {p_str} changed.",
                    confirm_ev=f"Privileged attribute ({p_str}) persisted in server state for a non-privileged synthetic account.",
                    disprove_ev=f"Server returns 400/422 or ignores {p_str} with zero persisted change on follow-up read.",
                    ev_score=87,
                    methodology_hint="mass_assignment",
                    specialist_hint="AG-06",
                    provenance=f"input_schema:{ep_label}",
                    direct_anomaly=False,
                    differential=False,
                )
            # (5b) URL/callback egress validation (strictly local-only safe loopback verification)
            url_hits = [p for p in params if _URL_PARAM_RE.search(p)]
            if url_hits:
                u_str = ", ".join(url_hits[:3])
                _add_prop_hyp(
                    key_seed=f"url_egress:{ep_label}:{u_str}",
                    sec_prop="server_side_url_validation",
                    title=f"Server-Side URL Egress Validation ({u_str}) on {ep_label}",
                    endpoints_list=[ep["url_path"]],
                    assumption=f"Server enforces strict scheme/host allowlisting and blocks internal/loopback targets on parameter(s) {u_str}.",
                    supporting_obs=[f"Endpoint {ep_label} accepts URL/callback parameter(s): {u_str}."],
                    contradicting_obs=[],
                    competing=[
                        f"Server fetches unvalidated {u_str} destinations without allowlist or private-IP egress filtering.",
                        f"Server strictly validates {u_str} against an explicit allowlist and rejects unauthorized hosts with 400/403.",
                    ],
                    disc_test=f"In isolated local fixture only, pass a local loopback canary listener URL via {u_str} on {ep_label} to verify whether outbound fetch occurs or is rejected.",
                    confirm_ev=f"Local-only canary listener records an unsolicited server-side connection triggered by {u_str}.",
                    disprove_ev=f"Server rejects non-allowlisted {u_str} with 400/403/422 and zero connection hits the local canary.",
                    ev_score=86,
                    methodology_hint="ssrf_assessment",
                    specialist_hint="AG-04",
                    provenance=f"url_param:{ep_label}",
                    direct_anomaly=False,
                    differential=False,
                )
            # (5c) Replay / idempotency on value-bearing mutating routes
            rep_hits = [p for p in params if _REPLAY_PARAM_RE.search(p)]
            if rep_hits and ep["http_method"] in ("POST", "PUT", "PATCH"):
                r_str = ", ".join(rep_hits[:3])
                _add_prop_hyp(
                    key_seed=f"replay_idem:{ep_label}:{r_str}",
                    sec_prop="workflow_replay_concurrency_integrity",
                    title=f"Idempotency & Single-Use Enforcement ({r_str}) on {ep_label}",
                    endpoints_list=[ep["url_path"]],
                    assumption=f"Server atomically enforces single-use / idempotency locks for {r_str} on {ep_label}.",
                    supporting_obs=[f"Mutating endpoint {ep_label} consumes value/voucher parameter(s): {r_str}."],
                    contradicting_obs=[],
                    competing=[
                        f"Missing atomic lock allows duplicate application of {r_str} on {ep_label}.",
                        f"Transactional uniqueness constraint rejects duplicate/concurrent {r_str} requests with 409/400.",
                    ],
                    disc_test=f"Using synthetic test state, submit two controlled requests with the same synthetic {r_str} value on {ep_label} and verify second application is rejected.",
                    confirm_ev=f"Same single-use synthetic {r_str} applied more than once with cumulative balance/credit change.",
                    disprove_ev=f"Second request rejected with 400/409 and synthetic state reflects at most one application.",
                    ev_score=85,
                    methodology_hint="business_logic",
                    specialist_hint="AG-09",
                    provenance=f"replay_param:{ep_label}",
                    direct_anomaly=False,
                    differential=False,
                )
            # (5d) GraphQL API schema / query boundary
            if "/graphql" in ep["url_path"].lower():
                _add_prop_hyp(
                    key_seed=f"graphql_boundary:{ep_label}",
                    sec_prop="api_schema_and_query_boundary",
                    title=f"GraphQL Introspection, Authorization & Query-Depth Boundary on {ep_label}",
                    endpoints_list=[ep["url_path"]],
                    assumption=f"GraphQL endpoint {ep_label} enforces field-level authorization, query depth limits, and disables unintended introspection.",
                    supporting_obs=[f"GraphQL endpoint observed at {ep_label} (authn={ep['authn_state']}, authz={ep['authz_state']})."],
                    contradicting_obs=[],
                    competing=[
                        f"GraphQL resolvers on {ep_label} expose unintended introspection or skip per-field authorization checks.",
                        f"GraphQL endpoint disables introspection and enforces per-resolver authorization + depth limits.",
                    ],
                    disc_test=f"Send benign __typename / bounded introspection check and role-scoped query against {ep_label}.",
                    confirm_ev=f"Sensitive internal schema or unauthorized resolver data returned on {ep_label}.",
                    disprove_ev=f"Introspection disabled and unauthorized queries rejected with authz error on {ep_label}.",
                    ev_score=83,
                    methodology_hint="graphql_query_complexity",
                    specialist_hint="AG-06",
                    provenance=f"graphql_surface:{ep_label}",
                    direct_anomaly=False,
                    differential=False,
                )
            # (5e) Webhook & callback authenticity / replay boundary
            if ep["surface_category"] == "webhooks_and_callbacks":
                _add_prop_hyp(
                    key_seed=f"webhook_integrity:{ep_label}",
                    sec_prop="webhook_callback_integrity",
                    title=f"Webhook Signature Verification & Replay Protection on {ep_label}",
                    endpoints_list=[ep["url_path"]],
                    assumption=f"Webhook receiver {ep_label} validates cryptographic HMAC signatures, timestamp tolerance, and unique delivery IDs before mutating state.",
                    supporting_obs=[f"Webhook/callback surface observed at {ep_label} (authn={ep['authn_state']}, authz={ep['authz_state']})."],
                    contradicting_obs=[],
                    competing=[
                        f"Webhook endpoint {ep_label} accepts unsigned or replayed events without verifying provider HMAC signature.",
                        f"Webhook endpoint {ep_label} enforces cryptographic signature & nonce/timestamp verification, rejecting unsigned events with 401/403.",
                    ],
                    disc_test=f"In isolated test environment, send an unsigned synthetic test webhook payload to {ep_label} and verify 401/403 rejection with zero state transition.",
                    confirm_ev=f"Unsigned or replayed synthetic webhook payload accepted with 200 and modifies application state on {ep_label}.",
                    disprove_ev=f"Unsigned and replayed payloads consistently rejected with 401/403/409 on {ep_label}.",
                    ev_score=89,
                    methodology_hint="business_logic",
                    specialist_hint="AG-09",
                    provenance=f"webhook_surface:{ep_label}",
                    direct_anomaly=bool(ep["authz_state"] == "open_sensitive_unauth"),
                    differential=False,
                )
            # (5f) File upload / import / export / document-processing boundary
            if ep["surface_category"] == "files_and_document_processing":
                _add_prop_hyp(
                    key_seed=f"file_boundary:{ep_label}",
                    sec_prop="file_processing_and_storage_boundary",
                    title=f"File Validation, Path Isolation & Owner Scoping on {ep_label}",
                    endpoints_list=[ep["url_path"]],
                    assumption=f"File endpoint {ep_label} validates file type/magic bytes, sanitizes filenames, and enforces per-owner/per-tenant storage isolation.",
                    supporting_obs=[f"File/document handling surface observed at {ep_label} (params={', '.join(params[:4]) or 'none'})."],
                    contradicting_obs=[],
                    competing=[
                        f"Endpoint {ep_label} permits unsafe filename/path resolution, spoofed content types, or cross-user file access.",
                        f"Endpoint {ep_label} strictly validates allowlisted types, generates opaque storage keys, and scopes downloads to verified owner.",
                    ],
                    disc_test=f"Using harmless synthetic test files and isolated accounts, verify filename normalization, MIME validation, and cross-user download isolation on {ep_label}.",
                    confirm_ev=f"Unauthorized file read across accounts or unsafe content/path handling verified on {ep_label}.",
                    disprove_ev=f"Invalid types rejected (400/415) and foreign file IDs return 403/404 on {ep_label}.",
                    ev_score=86,
                    methodology_hint="file_upload_security",
                    specialist_hint="AG-10",
                    provenance=f"file_surface:{ep_label}",
                    direct_anomaly=False,
                    differential=False,
                )
            # (5g) Async jobs / background queue authorization & idempotency
            if ep["surface_category"] == "async_jobs_and_queues":
                _add_prop_hyp(
                    key_seed=f"async_boundary:{ep_label}",
                    sec_prop="async_workflow_boundary",
                    title=f"Asynchronous Job Ownership & Re-Execution Boundary on {ep_label}",
                    endpoints_list=[ep["url_path"]],
                    assumption=f"Background job surface {ep_label} enforces principal scoping on job status/results and prevents unauthorized job triggering.",
                    supporting_obs=[f"Async/job workflow surface observed at {ep_label} (authn={ep['authn_state']})."],
                    contradicting_obs=[],
                    competing=[
                        f"Job status/output or job submission on {ep_label} trusts predictable job IDs without verifying owning principal.",
                        f"Server binds job records to authenticated principal/tenant and enforces idempotency keys.",
                    ],
                    disc_test=f"With two synthetic accounts, verify whether {ep_label} blocks cross-account job ID inspection or unauthorized job dispatch.",
                    confirm_ev=f"Foreign job output or unauthorized job execution confirmed on {ep_label}.",
                    disprove_ev=f"Cross-account job access consistently returns 403/404 on {ep_label}.",
                    ev_score=82,
                    methodology_hint="business_logic",
                    specialist_hint="AG-09",
                    provenance=f"async_surface:{ep_label}",
                    direct_anomaly=False,
                    differential=False,
                )

        # (5h) Parameter alias / precedence ambiguity across inputs on the same route
        for pa in parameter_aliases[:6]:
            aliases_s = ", ".join(pa["observed_aliases"])
            _add_prop_hyp(
                key_seed=f"param_alias:{pa['endpoint']}:{pa['canonical_param']}",
                sec_prop="parameter_alias_and_precedence",
                title=f"Parameter Alias & Precedence Discrepancy ({aliases_s}) on {pa['endpoint']}",
                endpoints_list=[pa["url_path"]],
                assumption=f"Validation middleware and business handler on {pa['endpoint']} resolve aliased parameters ({aliases_s}) consistently.",
                supporting_obs=[f"Endpoint {pa['endpoint']} exposes multiple aliases mapping to '{pa['canonical_param']}': {aliases_s}."],
                contradicting_obs=[],
                competing=[
                    f"Authorization middleware checks one alias while downstream handler reads another ({aliases_s}) on {pa['endpoint']}.",
                    f"Server rejects duplicate/aliased parameters or resolves them identically across middleware and handler.",
                ],
                disc_test=f"In isolated test state, verify how {pa['endpoint']} handles conflicting benign values across {aliases_s} (reject 400 vs consistent single binding).",
                confirm_ev=f"Security check bypassed by supplying divergent values across aliased parameters ({aliases_s}) on {pa['endpoint']}.",
                disprove_ev=f"Server rejects conflicting aliases with 400/422 or enforces identical ownership check on resolved principal.",
                ev_score=85,
                methodology_hint="parameter_pollution",
                specialist_hint="AG-06",
                provenance=f"param_alias:{pa['endpoint']}",
                direct_anomaly=False,
                differential=True,
            )

        # (5i) Error message & metadata structure leaks
        for leak in error_metadata_leaks[:6]:
            hints_desc = ", ".join(
                (leak.get("leaked_routes") or [])[:3]
                + (leak.get("stack_or_framework_signals") or [])[:3]
                + (leak.get("parameter_or_field_hints") or [])[:3]
            )
            _add_prop_hyp(
                key_seed=f"err_leak:{leak['endpoint']}:{hints_desc[:40]}",
                sec_prop="error_and_metadata_structure_leak",
                title=f"Diagnostic Error & Application Structure Disclosure on {leak['endpoint']}",
                endpoints_list=[leak["url_path"]],
                assumption=f"Production error responses on {leak['endpoint']} return sanitized generic errors without internal routes, stack traces, or schema hints.",
                supporting_obs=[f"Observed structural error/metadata disclosure signals on {leak['endpoint']}: {hints_desc}."],
                contradicting_obs=[],
                competing=[
                    f"Verbose error handler on {leak['endpoint']} leaks internal routes, framework stack details, or undocumented fields ({hints_desc}).",
                    f"Observed strings are benign public documentation or expected client validation messages.",
                ],
                disc_test=f"Compare baseline vs benign malformed request on {leak['endpoint']} to confirm whether internal paths/stack traces are returned to unauthenticated callers.",
                confirm_ev=f"Reproducible unauthenticated diagnostic stack trace, DB error, or internal route leak on {leak['endpoint']}.",
                disprove_ev=f"Only sanitized generic 400/404 error returned with zero internal structure exposure.",
                ev_score=80,
                methodology_hint="error_handling_disclosure",
                specialist_hint="AG-04",
                provenance=f"error_metadata:{leak['endpoint']}",
                direct_anomaly=bool(leak.get("stack_or_framework_signals")),
                differential=False,
            )

        # (5j) GraphQL schema & resolver relationships (when introspection/schema observed!)
        graphql_rels = self._parse_graphql_schema_observations(enriched_endpoints, graphql_schema=graphql_schema)
        if graphql_rels.get("introspection_observed"):
            gql_ep0 = (graphql_rels.get("graphql_endpoints") or ["POST /graphql"])[0]
            gql_path = gql_ep0.split(" ", 1)[-1]
            gql_nid = f"ep:{hashlib.sha256(f'POST:{gql_path}'.encode()).hexdigest()[:10]}"
            for rel in (graphql_rels.get("object_relationships") or [])[:15]:
                t1 = f"gql:{_sanitize_ident(rel['from_type'], max_len=28)}"
                t2 = f"gql:{_sanitize_ident(rel['to_type'], max_len=28)}"
                self.kg.upsert_node(t1, "Resource", f"GraphQL:{rel['from_type']}", {"protocol": "graphql"})
                self.kg.upsert_node(t2, "Resource", f"GraphQL:{rel['to_type']}", {"protocol": "graphql"})
                self.kg.add_edge(t1, "EXPOSES", t2, {"field": rel["field"], "endpoint": gql_path})
            sens_res = graphql_rels.get("sensitive_resolvers") or []
            if sens_res:
                res_names = ", ".join(f"{r['type']}.{r['field']}" for r in sens_res[:5])
                _add_prop_hyp(
                    key_seed=f"gql_resolvers:{gql_path}:{res_names[:40]}",
                    sec_prop="graphql_resolver_authorization",
                    title=f"GraphQL Privileged Resolver & Nested Object Authorization ({res_names}) on {gql_path}",
                    endpoints_list=[gql_path],
                    assumption=f"Each GraphQL resolver ({res_names}) independently enforces role and object-ownership authorization.",
                    supporting_obs=[
                        f"GraphQL introspection observed {len(graphql_rels['queries'])} queries, {len(graphql_rels['mutations'])} mutations, and {len(graphql_rels['object_relationships'])} object relationships.",
                        f"Sensitive/mutating resolvers exposed: {res_names}.",
                    ],
                    contradicting_obs=[],
                    competing=[
                        f"One or more resolvers ({res_names}) omit per-field RBAC/ownership checks or allow traversing nested object graphs across tenants.",
                        f"Every resolver enforces per-field authorization and blocks unauthorized queries/mutations cleanly.",
                    ],
                    disc_test=f"With isolated standard synthetic account, invoke bounded read/dry-run checks against {res_names} on {gql_path} and verify authorization errors.",
                    confirm_ev=f"Unauthorized resolver data or privileged mutation succeeds for non-privileged account on {gql_path}.",
                    disprove_ev=f"All sensitive resolvers return explicit authorization error for low-privilege/foreign principal.",
                    ev_score=91,
                    methodology_hint="graphql_query_complexity",
                    specialist_hint="AG-06",
                    provenance=f"graphql_schema:{gql_path}",
                    direct_anomaly=True,
                    differential=True,
                )

        # Build structured 9-question business-logic workflow model
        structured_workflows = build_structured_workflows(enriched_endpoints, producer_consumer_flows)
        adaptive_candidates = generate_adaptive_discovery_candidates(endpoints, max_candidates=24)

        # Phase 4.2.2: Source-to-Runtime, Infrastructure, Mobile/Client, Identity/AuthZ, Async, Attack Paths & Blind Spots
        source_reconciliation = reconcile_source_vs_runtime(source_arch, endpoints)
        infra_intel = analyze_infrastructure_artifacts(infra_dir, domain_intel=di, manifest=self.manifest)
        mobile_intel = analyze_mobile_and_client_artifacts(client_dir, runtime_endpoints=endpoints)
        identity_graph = build_identity_authorization_graph(
            enriched_endpoints,
            source_reconciliation=source_reconciliation,
            mobile_intel=mobile_intel,
        )
        distributed_async = build_distributed_async_workflows(
            enriched_endpoints,
            source_arch=source_arch,
            infra_intel=infra_intel,
            producer_consumer_flows=producer_consumer_flows,
        )

        # Generate calibrated static-source, mobile/client & infra hypotheses (strictly hypotheses, NEVER confirmed!)
        for mwi in (source_reconciliation.get("middleware_auth_inconsistencies") or [])[:6]:
            _add_prop_hyp(
                key_seed=f"src_mw_inconsistency:{mwi['unprotected_route']}",
                sec_prop="source_middleware_auth_inconsistency",
                title=f"Source Middleware Auth Inconsistency: {mwi['unprotected_route']} vs {mwi['protected_reference']}",
                endpoints_list=[mwi["url_path"]],
                assumption=f"Handler '{mwi['handler']}' enforces equivalent authentication/RBAC as sibling {mwi['protected_reference']}.",
                supporting_obs=[mwi["observation"], f"Source file: {mwi['source_file']} (static hypothesis — requires runtime check)."],
                contradicting_obs=[],
                competing=[
                    f"Route {mwi['unprotected_route']} omits auth middleware enforced on sibling {mwi['protected_reference']}.",
                    "Global router/gateway middleware enforces authentication externally outside the handler file.",
                ],
                disc_test=f"Send unauthenticated vs authenticated synthetic request to {mwi['unprotected_route']} and compare status/body against {mwi['protected_reference']}.",
                confirm_ev=f"Unauthenticated or low-privilege caller accesses {mwi['unprotected_route']} at runtime.",
                disprove_ev=f"Runtime gateway/middleware returns consistent 401/403 on {mwi['unprotected_route']}.",
                ev_score=91,
                methodology_hint="bfla_assessment",
                specialist_hint="AG-08",
                provenance=f"static_source_reconciliation:{mwi['source_file']}",
                direct_anomaly=False,
                differential=True,
            )

        for uq in (source_reconciliation.get("unscoped_db_ownership_queries") or [])[:6]:
            _add_prop_hyp(
                key_seed=f"src_unscoped_orm:{uq['endpoint']}:{uq['model']}",
                sec_prop="unscoped_db_ownership_query",
                title=f"Unscoped ORM Ownership Query ({uq['model']}) on {uq['endpoint']}",
                endpoints_list=[uq["url_path"]],
                assumption=f"ORM query on '{uq['model']}' inside '{uq['handler']}' scopes results by authenticated owner/tenant.",
                supporting_obs=[uq["observation"], f"Ownership columns on {uq['model']}: {', '.join(uq['ownership_fields'])}"],
                contradicting_obs=[],
                competing=[
                    f"Handler '{uq['handler']}' fetches '{uq['model']}' strictly by client ID without owner/tenant scoping.",
                    "Service layer, ORM filter hook, or DB row-level security enforces ownership scoping transparently.",
                ],
                disc_test=f"With two synthetic accounts/tenants, query foreign record ID on {uq['endpoint']} and verify strict 403/404 isolation.",
                confirm_ev=f"Foreign tenant/user record returned by {uq['endpoint']} at runtime.",
                disprove_ev=f"Foreign record access consistently rejected with 403/404 on {uq['endpoint']}.",
                ev_score=90,
                methodology_hint="bola_idor",
                specialist_hint="AG-08",
                provenance=f"static_orm_analysis:{uq['source_file']}",
                direct_anomaly=False,
                differential=True,
            )

        for sig in (source_reconciliation.get("source_to_sink_signals") or [])[:5]:
            s_str = ", ".join(sig["sinks"])
            _add_prop_hyp(
                key_seed=f"src_sink:{sig['endpoint']}:{s_str}",
                sec_prop="source_to_sink_input_validation",
                title=f"Source-to-Sink Validation Check ({s_str}) on {sig['endpoint']}",
                endpoints_list=[sig["url_path"]],
                assumption=f"Handler '{sig['handler']}' validates/parameterizes untrusted inputs before reaching {s_str}.",
                supporting_obs=[f"Static scan observed {s_str} in '{sig['handler']}' ({sig['source_file']}) without visible schema validator."],
                contradicting_obs=[],
                competing=[
                    f"Untrusted input on {sig['endpoint']} reaches {s_str} without strict parameterization or allowlist validation.",
                    "Validation or safe parameterization occurs in an upstream middleware or callee helper.",
                ],
                disc_test=f"Send benign syntax-boundary control probe to {sig['endpoint']} in isolated fixture and verify strict input rejection / safe encoding.",
                confirm_ev=f"Reproducible differential behavior confirming unvalidated input reaches {s_str} on {sig['endpoint']}.",
                disprove_ev=f"Server rejects malformed syntax cleanly (400/422) and treats input strictly as literal data.",
                ev_score=86,
                methodology_hint="sql_injection" if "sql" in s_str else "ssrf_assessment",
                specialist_hint="AG-11" if "sql" in s_str or "template" in s_str else "AG-04",
                provenance=f"static_sink:{sig['source_file']}",
                direct_anomaly=False,
                differential=False,
            )

        for cg in (mobile_intel.get("client_side_auth_assumptions") or [])[:3]:
            m_eps = (mobile_intel.get("mobile_only_endpoints") or ["/"])[:3]
            _add_prop_hyp(
                key_seed=f"mobile_client_guard:{cg['source_file']}:{cg['guard_excerpt'][:30]}",
                sec_prop="client_side_authorization_assumption",
                title=f"Client-Side Role Guard Without Proven Server Enforcement ({cg['source_file']})",
                endpoints_list=m_eps,
                assumption="Server enforces role/permission checks independently of client-side UI visibility or mobile app guards.",
                supporting_obs=[f"Client guard in {cg['source_file']}: {cg['guard_excerpt']}", f"Mobile-only contracts observed: {', '.join(m_eps)}"],
                contradicting_obs=[],
                competing=[
                    "Backend relies on mobile/web client guard and accepts direct API calls from low-privilege tokens.",
                    "Backend enforces server-side RBAC on every API regardless of client UI state.",
                ],
                disc_test=f"Call {', '.join(m_eps[:2])} directly with a standard synthetic user token (bypassing client UI) and verify HTTP 403.",
                confirm_ev="Direct API invocation succeeds for standard user despite client-side role restriction.",
                disprove_ev="Server returns HTTP 403 Forbidden for direct standard-user API request.",
                ev_score=88,
                methodology_hint="bfla_assessment",
                specialist_hint="AG-08",
                provenance=f"mobile_client_artifact:{cg['source_file']}",
                direct_anomaly=False,
                differential=True,
            )

        for px in [p for p in (infra_intel.get("reverse_proxies") or []) if p.get("strips_auth_or_internal")][:3]:
            _add_prop_hyp(
                key_seed=f"infra_proxy:{px['location']}:{px['upstream']}",
                sec_prop="reverse_proxy_internal_exposure",
                title=f"Reverse Proxy Exposes Internal Route {px['location']} -> {px['upstream']}",
                endpoints_list=[px["location"]],
                assumption=f"Reverse proxy location {px['location']} restricts external access via auth/IP allowlist before forwarding to {px['upstream']}.",
                supporting_obs=[f"Proxy config {px['source_file']} maps {px['location']} -> {px['upstream']} without visible 'deny all' restriction."],
                contradicting_obs=[],
                competing=[
                    f"External clients can reach internal upstream {px['upstream']} directly via {px['location']}.",
                    "Upstream service or outer edge firewall independently enforces authentication/network isolation.",
                ],
                disc_test=f"Send benign unauthenticated GET probe to in-scope {px['location']} and verify 401/403/404 enforcement.",
                confirm_ev=f"Internal upstream telemetry or admin endpoint reachable externally via {px['location']}.",
                disprove_ev=f"External access to {px['location']} returns consistent 401/403/404.",
                ev_score=87,
                methodology_hint="bfla_assessment",
                specialist_hint="AG-13",
                provenance=f"infra_config:{px['source_file']}",
                direct_anomaly=False,
                differential=False,
            )

        multi_step_paths = self._synthesize_multi_step_attack_paths(
            enriched_endpoints=enriched_endpoints,
            producer_consumer_flows=producer_consumer_flows,
            inconsistencies=inconsistencies,
            source_reconciliation=source_reconciliation,
            identity_graph=identity_graph,
            mobile_intel=mobile_intel,
            distributed_async=distributed_async,
            infra_intel=infra_intel,
        )

        ver_recs_cnt = 0
        try:
            ver_recs_cnt = len(self.store.get_verification_records(project_id=self.project_id, run_id=self.run_id, limit=200))
        except Exception:
            ver_recs_cnt = 0

        completeness_report = self._compute_discovery_completeness_and_blind_spots(
            enriched_endpoints=enriched_endpoints,
            source_reconciliation=source_reconciliation,
            infra_intel=infra_intel,
            mobile_intel=mobile_intel,
            identity_graph=identity_graph,
            structured_workflows=structured_workflows,
            producer_consumer_flows=producer_consumer_flows,
            prop_hyps=prop_hyps,
            multi_step_paths=multi_step_paths,
            verified_records_count=ver_recs_cnt,
        )

        # 6) Merge active disproof-generated pivot hypotheses (filtering any disproved pivots)
        active_pivots: list[dict[str, Any]] = []
        for pv in (self._load_run_ds("unified_pivot_hypotheses", []) or []):
            if not isinstance(pv, dict) or not pv.get("hypothesis_id"):
                continue
            pvid = str(pv["hypothesis_id"])
            pep = (pv.get("endpoints") or ["/"])[0]
            if self._is_disproved_endpoint_methodology(pep, hypothesis_id=pvid):
                suppressed_prop_hyps.append(pvid)
                continue
            active_pivots.append(pv)
            if pvid not in seen_hyp_ids:
                seen_hyp_ids.add(pvid)
                prop_hyps.append(pv)

        prop_hyps.sort(key=lambda h: (-int(h.get("expected_value_score") or 50), str(h.get("hypothesis_id") or "")))

        # Reuse single authoritative trust-boundary builder from nexus/app_model.py (zero duplication)
        trust_boundaries = build_trust_boundaries(endpoints)
        auth_posture_summary = {
            "authn_required_count": sum(1 for e in enriched_endpoints if e["authn_state"] == "required"),
            "anonymous_allowed_count": sum(1 for e in enriched_endpoints if e["authn_state"] == "anonymous_allowed"),
            "authz_enforced_403_count": sum(1 for e in enriched_endpoints if e["authz_state"] == "enforced_403"),
            "authn_only_authz_unverified_count": sum(1 for e in enriched_endpoints if e["authz_state"] == "authn_only_authz_unverified"),
            "horizontal_violations_observed": sum(1 for e in enriched_endpoints if e["authz_state"] == "horizontal_violation_observed"),
            "vertical_violations_observed": sum(1 for e in enriched_endpoints if e["authz_state"] == "vertical_violation_observed"),
            "tenant_scoped_endpoints": sum(1 for e in enriched_endpoints if e["tenant_scoped"]),
        }

        model = {
            "project_id": self.project_id,
            "run_id": self.run_id,
            "target_url": self.manifest.seed_url,
            "total_endpoints": len(endpoints),
            "components": list(components.values()),
            "workflows": {k: [f"{e['http_method']} {e['url_path']}" for e in v] for k, v in workflows_map.items()},
            "structured_workflows": structured_workflows,
            "resource_families": {k: [f"{e['http_method']} {e['url_path']}" for e in v] for k, v in by_resource_family.items()},
            "surface_taxonomy": surface_taxonomy,
            "protocol_taxonomy": protocol_taxonomy,
            "trust_boundaries": trust_boundaries,
            "auth_posture_summary": auth_posture_summary,
            "ownership_surfaces": ownership_surfaces,
            "state_transition_surfaces": state_transitions,
            "producer_consumer_flows": producer_consumer_flows,
            "parameter_aliases": parameter_aliases,
            "error_metadata_leaks": error_metadata_leaks,
            "graphql_relationships": graphql_rels,
            "cross_endpoint_inconsistencies": inconsistencies,
            "hypotheses": prop_hyps,
            "property_driven_hypotheses": prop_hyps,
            "alternative_pivot_hypotheses": active_pivots,
            "adaptive_discovery_candidates": adaptive_candidates,
            "source_code_routes_ingested": source_routes_ingested,
            "source_runtime_reconciliation": source_reconciliation,
            "identity_authorization_graph": identity_graph,
            "infrastructure_intelligence": infra_intel,
            "mobile_client_intelligence": mobile_intel,
            "distributed_async_workflows": distributed_async,
            "multi_step_attack_paths": multi_step_paths,
            "completeness_and_blind_spots": completeness_report,
            "suppressed_by_negative_knowledge": sorted(set(suppressed_prop_hyps)),
            "generated_at": utc_now(),
        }
        self._save_run_ds("unified_attack_surface_model", model)
        try:
            self.sync_attack_surface_to_relationship_graph(as_model=model, save=True)
        except Exception:
            pass

        dec = None
        if record_decision:
            dec = self.record_decision(
                stage="ATTACK_SURFACE_ANALYSIS",
                question=f"What trust boundaries, ownership surfaces, business workflows, and cross-endpoint policy inconsistencies exist on {self.manifest.seed_url}?",
                known_facts=[
                    f"Observed {len(endpoints)} in-scope endpoint(s) across {len(components)} business component(s) and {len(workflows_map)} workflow(s)",
                    f"Detected {len(ownership_surfaces)} ownership/object-ID surface(s) and {len(state_transitions)} state-changing mutation endpoint(s)",
                    f"Detected {len(inconsistencies)} cross-endpoint policy inconsistency signal(s)",
                ],
                unknowns=[h["title"] for h in prop_hyps[:5]],
                hypotheses=[h["hypothesis_id"] for h in prop_hyps[:8]],
                selected_action=f"Prioritize {len(prop_hyps)} property-driven hypotheses (top: {prop_hyps[0]['hypothesis_id'] if prop_hyps else 'none'})",
                reason_for_selection=(
                    f"Analyzed live endpoint inventory for security-property violations beyond checklists: "
                    f"{len(inconsistencies)} cross-endpoint inconsistencies, {len(ownership_surfaces)} ownership boundaries, "
                    f"{len(state_transitions)} state transitions ({len(suppressed_prop_hyps)} suppressed by negative knowledge)."
                ),
                alternative_actions=["Avoid unguided checklist scanning on verified public static catalog endpoints"],
                expected_evidence=[h["evidence_to_confirm"] for h in prop_hyps[:3]] or ["Observed endpoint access & response baselines"],
                risk_assessment="LOW — read-only attack-surface modeling & passive/authorized differential analysis",
                result=f"MODELED:{len(endpoints)}_ENDPOINTS:{len(inconsistencies)}_INCONSISTENCIES:{len(prop_hyps)}_HYPOTHESES",
                next_action="Dispatch top property-driven hypotheses to matched specialists (AG-08/AG-09) with discriminating test criteria",
                agent_name="UnifiedBrain:AttackSurface",
                evidence_refs=[f"endpoint_inventory:count={len(endpoints)}"],
            )
            model["decision_record"] = dec

        return model

    def expand_attack_surface_iteratively(
        self,
        *,
        max_probes: int = 12,
        allow_active_probes: bool = False,
        source_dir: str = "",
        infra_dir: str = "",
        client_dir: str = "",
        graphql_schema: dict[str, Any] | None = None,
        timeout_sec: float = 4.0,
    ) -> dict[str, Any]:
        """
        Iterative, scope-bound, non-destructive attack-surface expansion loop:
          1. Build initial model (+ optional read-only source-code route extraction).
          2. Generate deduplicated adaptive discovery candidates (API version drift, alternate prefixes,
             nested parent/siblings, OPTIONS method enumeration, schema/OpenAPI/GraphQL/robots descriptors).
          3. When `allow_active_probes=True`, execute bounded, strictly in-scope, emergency-stop-checked
             non-destructive HTTP probes (GET/OPTIONS/HEAD + bounded read-only GraphQL introspection if /graphql found).
          4. Ingest discovered routes, Allow-header methods, OpenAPI paths, robots.txt hints, JSON fields,
             and error metadata into `EndpointIntelligenceManager`, then rebuild the relationship graph & hypotheses.
        """
        import urllib.error
        import urllib.request
        from urllib.parse import urljoin

        from enterprise.safety import check_emergency_stop, is_in_scope
        from nexus.endpoint_intelligence import EndpointIntelligenceManager, extract_error_and_metadata_hints

        if check_emergency_stop(self.store.project_dir):
            return {"blocked": True, "reason": "emergency_stop_active", "project_id": self.project_id, "run_id": self.run_id}

        initial_model = self.analyze_attack_surface(
            ingest_domain_intel=True,
            record_decision=False,
            source_dir=source_dir,
            infra_dir=infra_dir,
            client_dir=client_dir,
            graphql_schema=graphql_schema,
        )
        initial_ep_count = int(initial_model.get("total_endpoints") or 0)
        candidates = list(initial_model.get("adaptive_discovery_candidates") or [])

        probes_executed = 0
        duplicates_prevented = 0
        newly_discovered: list[str] = []
        probe_telemetry: list[dict[str, Any]] = []
        discovered_gql_schema: dict[str, Any] | None = graphql_schema
        mgr = EndpointIntelligenceManager(self.store, self.manifest, run_id=self.run_id)
        probed_keys: set[tuple[str, str]] = set()

        base_url = str(self.manifest.seed_url or "").rstrip("/") + "/"
        max_budget = max(0, min(30, int(max_probes)))

        def _safe_http(method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
            target = urljoin(base_url, path.lstrip("/"))
            _sc_res = is_in_scope(target, self.manifest)
            _in_sc = _sc_res[0] if isinstance(_sc_res, tuple) else bool(_sc_res)
            if not _in_sc:
                return 0, {}, ""
            req = urllib.request.Request(target, data=body, method=method.upper())
            req.add_header("User-Agent", "STRIX-AttackSurface-Discovery/4.2")
            for hk, hv in (headers or {}).items():
                req.add_header(hk, hv)
            from enterprise.safety import ScopeEnforcingRedirectHandler
            _handlers: list[Any] = [ScopeEnforcingRedirectHandler(self.manifest)]
            _px = os.environ.get("STRIX_EGRESS_PROXY", "").strip()
            if _px:
                _handlers.append(urllib.request.ProxyHandler({"http": _px, "https": _px}))
            _opener = urllib.request.build_opener(*_handlers)
            try:
                with _opener.open(req, timeout=timeout_sec) as resp:
                    raw_b = resp.read(32768).decode("utf-8", errors="ignore")
                    hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    return int(resp.status), hdrs, raw_b
            except urllib.error.HTTPError as he:
                try:
                    try:
                        raw_b = he.read(16384).decode("utf-8", errors="ignore")
                    except Exception:
                        raw_b = ""
                    hdrs = {k.lower(): v for k, v in (he.headers.items() if he.headers else [])}
                    return int(he.code), hdrs, raw_b
                finally:
                    try:
                        he.close()
                    except Exception:
                        pass
            except Exception:
                return 0, {}, ""

        if allow_active_probes and max_budget > 0 and base_url.startswith(("http://", "https://")):
            for cand in candidates:
                if probes_executed >= max_budget:
                    break
                if check_emergency_stop(self.store.project_dir):
                    break
                m = str(cand.get("http_method") or "GET").upper()
                p = str(cand.get("url_path") or "/")
                if m not in ("GET", "OPTIONS", "HEAD"):
                    continue
                pk = (m, p)
                if pk in probed_keys:
                    duplicates_prevented += 1
                    continue
                probed_keys.add(pk)

                code, hdrs, body_txt = _safe_http(m, p)
                if code == 0:
                    continue
                probes_executed += 1
                ct = hdrs.get("content-type", "")
                probe_telemetry.append({
                    "method": m,
                    "path": p,
                    "candidate_type": cand.get("candidate_type"),
                    "status": code,
                    "content_type": ct[:64],
                })

                # Record real non-404 endpoints (including 401/403/405/500 — they reveal real routes & policy!)
                if code not in (404, 410):
                    ar = "authenticated" if code == 401 else ("admin_only" if code == 403 else ("none_observed_on_sensitive" if (code == 200 and not p.endswith(("robots.txt", "health", "status"))) else "unknown"))
                    obs_line = f"unauth {m} {p} -> {code}"
                    pat_list = [f"HTTP {code} {ct}"]
                    if body_txt and len(body_txt) > 2:
                        pat_list.append(body_txt[:600])
                    up = mgr.upsert_endpoint({
                        "http_method": m,
                        "url_path": p,
                        "auth_requirements": ar,
                        "response_content_type": ct[:80],
                        "response_patterns": pat_list,
                        "authz_observations": [obs_line],
                        "discovery_source": f"adaptive:{cand.get('candidate_type', 'probe')}",
                    })
                    if up is not None:
                        newly_discovered.append(f"{m} {p}")

                    # OPTIONS Allow header -> register real alternate HTTP methods for asymmetry analysis!
                    allow_hdr = hdrs.get("allow", "")
                    if m == "OPTIONS" and allow_hdr:
                        for am in [x.strip().upper() for x in allow_hdr.split(",") if x.strip()]:
                            if am in ("PUT", "PATCH", "DELETE", "POST", "GET") and (am, p) not in probed_keys:
                                mgr.upsert_endpoint({
                                    "http_method": am,
                                    "url_path": p,
                                    "auth_requirements": "unknown",
                                    "authz_observations": [f"OPTIONS Allow header advertised {am} on {p}"],
                                    "discovery_source": "adaptive:options_allow_header",
                                })
                                newly_discovered.append(f"{am} {p}")

                    # OpenAPI / Swagger JSON parsing -> ingest undocumented routes & parameter schemas!
                    if code == 200 and ("openapi" in p.lower() or "swagger" in p.lower()) and "{" in body_txt:
                        try:
                            spec = json.loads(body_txt)
                            paths_obj = spec.get("paths") if isinstance(spec, dict) else None
                            if isinstance(paths_obj, dict):
                                for spath, pitem in list(paths_obj.items())[:40]:
                                    if not isinstance(pitem, dict):
                                        continue
                                    for smeth, op in pitem.items():
                                        sm_u = smeth.upper()
                                        if sm_u not in ("GET", "POST", "PUT", "PATCH", "DELETE") or not isinstance(op, dict):
                                            continue
                                        qps = [str(pr.get("name")) for pr in (op.get("parameters") or []) if isinstance(pr, dict) and pr.get("name")]
                                        in_f: list[str] = []
                                        rb = ((op.get("requestBody") or {}).get("content") or {}).get("application/json") or {}
                                        props = (rb.get("schema") or {}).get("properties") if isinstance(rb, dict) else None
                                        if isinstance(props, dict):
                                            in_f = [str(k) for k in props.keys()][:20]
                                        mgr.upsert_endpoint({
                                            "http_method": sm_u,
                                            "url_path": str(spath),
                                            "query_parameters": qps,
                                            "input_fields": in_f,
                                            "discovery_source": f"adaptive:openapi:{p}",
                                        })
                                        newly_discovered.append(f"{sm_u} {spath}")
                        except Exception:
                            pass

                    # robots.txt path hints -> passive route registration
                    if code == 200 and p.lower().endswith("robots.txt"):
                        for line in body_txt.splitlines()[:60]:
                            m_rob = re.match(r"^\s*(?:Disallow|Allow)\s*:\s*(/[^\s#]+)", line, re.I)
                            if m_rob:
                                rpath = m_rob.group(1).rstrip("*")
                                if len(rpath) >= 2 and rpath != "/":
                                    mgr.upsert_endpoint({
                                        "http_method": "GET",
                                        "url_path": rpath,
                                        "discovery_source": "adaptive:robots_txt",
                                    })
                                    newly_discovered.append(f"GET {rpath}")

                    # Error-message leaked routes -> feed back into inventory
                    hints = extract_error_and_metadata_hints([body_txt])
                    for lr in hints.get("leaked_routes") or []:
                        if lr != p:
                            mgr.upsert_endpoint({
                                "http_method": "GET",
                                "url_path": lr,
                                "discovery_source": f"adaptive:error_leak:{p}",
                            })
                            newly_discovered.append(f"GET {lr}")

                    # Read-only GraphQL introspection when /graphql responded alive
                    if "/graphql" in p.lower() and discovered_gql_schema is None and probes_executed < max_budget:
                        gql_q = json.dumps({
                            "query": "{ __schema { queryType { name } mutationType { name } types { name fields { name args { name } type { name ofType { name } } } } } }"
                        }).encode("utf-8")
                        gcode, _, gbody = _safe_http("POST", p, body=gql_q, headers={"Content-Type": "application/json"})
                        if gcode == 200 and "__schema" in gbody:
                            probes_executed += 1
                            try:
                                discovered_gql_schema = json.loads(gbody)
                                mgr.upsert_endpoint({
                                    "http_method": "POST",
                                    "url_path": p,
                                    "auth_requirements": "none_observed_on_sensitive",
                                    "response_patterns": [gbody[:1200]],
                                    "authz_observations": [f"unauth POST {p} introspection -> 200"],
                                    "discovery_source": "adaptive:graphql_introspection",
                                })
                                newly_discovered.append(f"POST {p}")
                            except Exception:
                                pass

        final_model = self.analyze_attack_surface(
            ingest_domain_intel=False,
            record_decision=False,
            source_dir=source_dir,
            infra_dir=infra_dir,
            client_dir=client_dir,
            graphql_schema=discovered_gql_schema,
        )
        final_model["source_code_routes_ingested"] = max(
            int(initial_model.get("source_code_routes_ingested") or 0),
            int(final_model.get("source_code_routes_ingested") or 0),
        )
        self._save_run_ds("unified_attack_surface_model", final_model)
        final_ep_count = int(final_model.get("total_endpoints") or 0)
        uniq_new = sorted(set(newly_discovered))
        useful_per_req = round(len(uniq_new) / max(1, probes_executed), 3) if probes_executed > 0 else 0.0

        dec = self.record_decision(
            stage="ATTACK_SURFACE_EXPANSION",
            question=f"What hidden, versioned, nested, GraphQL, or data-flow-connected attack surfaces exist on {self.manifest.seed_url}?",
            known_facts=[
                f"Initial endpoints: {initial_ep_count} -> Expanded endpoints: {final_ep_count} (+{len(uniq_new)} unique adaptive discoveries)",
                f"Probes executed: {probes_executed}/{max_budget} (duplicates prevented: {duplicates_prevented}, discoveries/req: {useful_per_req})",
                f"Relationships mapped: {len(final_model.get('producer_consumer_flows') or [])} data flows, {len(final_model.get('structured_workflows') or [])} structured workflows, {len(final_model.get('cross_endpoint_inconsistencies') or [])} policy inconsistencies",
            ],
            unknowns=[h["title"] for h in (final_model.get("property_driven_hypotheses") or [])[:5]],
            hypotheses=[h["hypothesis_id"] for h in (final_model.get("property_driven_hypotheses") or [])[:10]],
            selected_action=f"Expanded attack surface to {final_ep_count} endpoints and synthesized {len(final_model.get('property_driven_hypotheses') or [])} prioritized hypotheses",
            reason_for_selection="Iterative passive + safe non-destructive adaptive discovery expanded coverage beyond initial endpoint inventory without violating scope or safety boundaries.",
            alternative_actions=["Static flat endpoint checklist without adaptive sibling/version/schema probing"],
            expected_evidence=[h["evidence_to_confirm"] for h in (final_model.get("property_driven_hypotheses") or [])[:3]],
            risk_assessment="LOW — strictly in-scope non-destructive GET/OPTIONS/HEAD & passive source/schema analysis",
            result=f"EXPANDED:{initial_ep_count}->{final_ep_count}:PROBES={probes_executed}:HYPS={len(final_model.get('property_driven_hypotheses') or [])}",
            next_action="Dispatch highest expected-value hypotheses to matched specialists and verify independently with AG-12",
            agent_name="UnifiedBrain:AttackSurfaceExpansion",
            evidence_refs=[f"probes={probes_executed}", f"new_endpoints={len(uniq_new)}"],
        )

        return {
            "project_id": self.project_id,
            "run_id": self.run_id,
            "initial_endpoint_count": initial_ep_count,
            "expanded_endpoint_count": final_ep_count,
            "probes_executed": probes_executed,
            "duplicates_prevented": duplicates_prevented,
            "discoveries_per_request": useful_per_req,
            "newly_discovered_endpoints": uniq_new,
            "probe_telemetry": probe_telemetry,
            "attack_surface_model": final_model,
            "decision_record": dec,
        }

    # ------------------------------------------------------------------
    # 9. Phase 4.3 — Adaptive Methodology Selection, Capability-Aware Tool
    #    Selection, Differentiated Specialist Dispatch & Controlled Loop
    # ------------------------------------------------------------------
    @_ClassOrInstanceMethod
    def classify_tool_execution_outcome(
        brain_instance: "UnifiedBrain | None",
        exec_rec: dict[str, Any],
        *,
        security_property: str = "",
        probe_token: str = "",
        record_decision: bool = False,
    ) -> dict[str, Any]:
        """
        Phase 4.7 GAP-02: Strictly separate tool/network/permission/404/429/502/503/401
        states from genuine negative findings using HttpResponseAnalyzer.
        NEVER interpret a failed, missing-route, rate-limited, or unavailable execution
        as proof that no vulnerability exists.
        When called on a `UnifiedBrain` instance, also persists shared tool-outcome
        telemetry and optional `DecisionRecord`/epistemic updates.
        """
        from nexus.dynamic_reasoning_engine import (
            classify_tool_failure_and_plan_recovery,
            sanitize_untrusted_tool_output,
        )
        from nexus.vulnerability_intelligence import HttpResponseAnalyzer

        exec_rec = exec_rec if isinstance(exec_rec, dict) else {}
        status_raw = str(exec_rec.get("execution_status") or exec_rec.get("status") or "").lower().strip()
        raw_rc = exec_rec.get("exit_code")
        if raw_rc is None:
            raw_rc = exec_rec.get("returncode")
        rc: int | None
        try:
            rc = int(raw_rc) if raw_rc is not None and not isinstance(raw_rc, bool) else None
        except (TypeError, ValueError):
            rc = None
        err_txt = " ".join([
            str(exec_rec.get("error") or ""),
            str(exec_rec.get("stderr") or ""),
            str(exec_rec.get("stderr_summary") or ""),
            str(exec_rec.get("reason") or ""),
            str(exec_rec.get("blocked_reason") or ""),
            str(exec_rec.get("scope_reason") or ""),
        ]).lower()
        out_txt = str(
            exec_rec.get("stdout")
            or exec_rec.get("output_summary")
            or exec_rec.get("output_preview")
            or exec_rec.get("output")
            or ""
        )
        ev_path = str(exec_rec.get("evidence_path") or "").strip()
        if ev_path and Path(ev_path).is_file():
            try:
                raw_ev = Path(ev_path).read_text(encoding="utf-8", errors="ignore")[:65536]
                if "--- STDOUT ---\n" in raw_ev:
                    raw_ev = raw_ev.split("--- STDOUT ---\n", 1)[1].split("\n--- STDERR ---", 1)[0]
                if len(raw_ev) > len(out_txt):
                    out_txt = raw_ev
            except OSError:
                pass

        san_out = sanitize_untrusted_tool_output(out_txt, source_kind="http_response")
        p491_fail = classify_tool_failure_and_plan_recovery({
            "tool_id": str(exec_rec.get("tool_id") or exec_rec.get("tool_name") or exec_rec.get("tool") or ""),
            "execution_status": status_raw or ("failed" if (rc is not None and int(rc) != 0) else "success"),
            "policy_decision": str(exec_rec.get("policy_decision") or exec_rec.get("blocked_reason") or exec_rec.get("scope_reason") or ""),
            "parser_status": str(exec_rec.get("parser_status") or ""),
            "exit_code": rc if rc is not None else 0,
            "stderr": err_txt,
            "stdout": out_txt[:4000],
            "timed_out": status_raw in ("timeout", "timed_out") or rc in (28, 124),
            "cancelled": status_raw == "cancelled" or bool(exec_rec.get("cancelled")),
        })

        def _attach_p491(payload: dict[str, Any]) -> dict[str, Any]:
            payload["phase49_1_failure_recovery"] = p491_fail
            payload["sanitized_output"] = san_out
            if brain_instance is not None:
                try:
                    tname = str(exec_rec.get("tool_id") or exec_rec.get("tool_name") or exec_rec.get("tool") or "")
                    target_val = str(exec_rec.get("target") or exec_rec.get("endpoint") or "")
                    hist = list(brain_instance._load_run_ds("unified_tool_outcomes", []) or [])
                    hist.append({
                        "tool_name": tname,
                        "target": target_val[:180],
                        "canonical_outcome": payload.get("canonical_outcome"),
                        "outcome_class": payload.get("outcome_class"),
                        "proves_absence_of_issue": bool(payload.get("proves_absence_of_issue")),
                        "should_try_fallback_tool": bool(payload.get("should_try_fallback_tool")),
                        "http_status": payload.get("http_status"),
                        "timestamp": utc_now(),
                    })
                    brain_instance._save_run_ds("unified_tool_outcomes", hist[-100:])
                    if record_decision:
                        payload["decision_record"] = brain_instance.record_decision(
                            stage="TOOL_EXECUTION_OUTCOME",
                            question=f"What did tool '{tname or 'unknown'}' demonstrate on {target_val or '/'}?",
                            known_facts=[
                                f"canonical_outcome={payload.get('canonical_outcome')}",
                                f"outcome_class={payload.get('outcome_class')}",
                                f"proves_absence_of_issue={bool(payload.get('proves_absence_of_issue'))}",
                            ],
                            selected_action=f"Classify outcome as {payload.get('canonical_outcome')}",
                            reason_for_selection=str(payload.get("detail") or payload.get("outcome_class") or "Classified tool execution"),
                            result=str(payload.get("canonical_outcome") or "INCONCLUSIVE"),
                            next_action=(
                                "Try fallback tool"
                                if payload.get("should_try_fallback_tool")
                                else ("Escalate candidate observation to AG-12" if payload.get("outcome_class") == "evidence_observed" else "Continue adaptive workflow")
                            ),
                            agent_name=str(exec_rec.get("agent") or "UnifiedBrain:ToolOutcome"),
                            evidence_refs=[str(x) for x in [exec_rec.get("evidence_id"), exec_rec.get("exec_id")] if x],
                        )
                except Exception:
                    pass
            return payload

        if status_raw in ("missing", "unavailable", "not_installed", "tool_unavailable") or rc in (127, -4) or any(
            k in err_txt for k in ("not installed", "not found", "no such file", "filenotfounderror", "command not found", "not functional")
        ):
            return _attach_p491({
                "canonical_outcome": "PREREQUISITE_MISSING",
                "outcome_class": "tool_unavailable",
                "proves_absence_of_issue": False,
                "should_try_fallback_tool": True,
                "http_status": None,
                "detail": "Selected tool binary is unavailable; cannot infer target security posture.",
            })
        if status_raw == "blocked_scope" or rc == -3 or "out of scope" in err_txt:
            return _attach_p491({
                "canonical_outcome": "OUT_OF_SCOPE",
                "outcome_class": "insufficient_permissions",
                "proves_absence_of_issue": False,
                "should_try_fallback_tool": False,
                "http_status": None,
                "detail": "Target or redirect blocked by ScopeManifest enforcement.",
            })
        if status_raw.startswith("blocked") or exec_rec.get("blocked") or rc in (-2, -5) or any(
            k in err_txt for k in ("emergency_stop", "approval required", "permission denied", "egress blocked", "insufficient permissions")
        ):
            return _attach_p491({
                "canonical_outcome": "PREREQUISITE_MISSING",
                "outcome_class": "insufficient_permissions",
                "proves_absence_of_issue": False,
                "should_try_fallback_tool": False,
                "http_status": None,
                "detail": "Execution gated by authorization, approval policy, or permissions.",
            })
        if status_raw in ("unsupported_target", "unsupported_direct_exec") or rc == -6 or any(
            k in err_txt for k in ("unsupported target", "protocol mismatch", "not https", "plain http", "invalid scheme", "no direct host wrapper")
        ):
            return _attach_p491({
                "canonical_outcome": "PREREQUISITE_MISSING",
                "outcome_class": "unsupported_target",
                "proves_absence_of_issue": False,
                "should_try_fallback_tool": True,
                "http_status": None,
                "detail": "Tool is incompatible with the target protocol or direct host execution wrapper.",
            })
        if status_raw in ("timeout", "timed_out", "network_failure") or rc in (6, 7, 28, 35, 52, 56, 124) or any(
            k in err_txt for k in ("connection refused", "could not resolve", "timed out", "timeout", "network is unreachable", "ssl handshake", "reset by peer")
        ):
            return _attach_p491({
                "canonical_outcome": "TARGET_UNAVAILABLE",
                "outcome_class": "network_failure",
                "proves_absence_of_issue": False,
                "should_try_fallback_tool": True,
                "http_status": None,
                "detail": "Network, timeout, or transport failure prevented clean target observation.",
            })
        if (rc is not None and int(rc) != 0) or status_raw in ("failed", "error"):
            return _attach_p491({
                "canonical_outcome": "EXECUTION_FAILED",
                "outcome_class": "execution_failure",
                "proves_absence_of_issue": False,
                "should_try_fallback_tool": True,
                "http_status": None,
                "detail": f"Tool execution exited abnormally (rc={rc}, status={status_raw}); result is inconclusive.",
            })

        # Clean execution: use structured HttpResponseAnalyzer (never truncating at 600 chars!)
        rec = HttpResponseAnalyzer.parse_raw_http(
            out_txt,
            http_method=str(exec_rec.get("http_method") or (exec_rec.get("input_options") or {}).get("method") or "GET"),
            sanitized_url=str(exec_rec.get("target") or ""),
            timing_ms=float(exec_rec.get("duration_ms") or 0.0),
            exec_id=str(exec_rec.get("exec_id") or ""),
            exit_code=int(rc or 0),
            evidence_hash=str(exec_rec.get("sha256") or ""),
            evidence_path=ev_path,
        )
        if rec.status_code == 0 and isinstance(exec_rec.get("parsed"), dict):
            sc = exec_rec["parsed"].get("status_code")
            if isinstance(sc, int):
                rec.status_code = sc
        analysis = HttpResponseAnalyzer.analyze(
            rec,
            probe_token=probe_token,
            security_property=security_property,
        )
        if bool(exec_rec.get("findings_produced")) and analysis["canonical_outcome"] == "NO_VULNERABILITY_OBSERVED":
            analysis["canonical_outcome"] = "VULNERABILITY_EVIDENCE_OBSERVED"
            analysis["outcome_class"] = "evidence_observed"
            analysis["proves_absence_of_issue"] = False

        return _attach_p491({
            "canonical_outcome": analysis["canonical_outcome"],
            "outcome_class": analysis["outcome_class"],
            "proves_absence_of_issue": analysis["proves_absence_of_issue"],
            "should_try_fallback_tool": False,
            "http_status": analysis["http_status"] if analysis["http_status"] else None,
            "retry_after_sec": analysis.get("retry_after_sec"),
            "response_analysis": analysis,
            "structured_response": rec.to_dict(),
            "detail": analysis["detail"],
        })

    def select_adaptive_methodologies(
        self,
        *,
        hypothesis: dict[str, Any] | None = None,
        endpoint: str = "",
        top_k: int = 5,
        allow_intrusive: bool = False,
        budget_ratio: float = 1.0,
        record_decision: bool = True,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Dynamically evaluate the existing 180 methodologies against live target architecture,
        hypotheses, negative knowledge, prerequisites, cost, risk, and time-decayed priors.
        Selects the smallest effective set and explains why alternatives were deprioritized.
        """
        from nexus.specialist_registry import METHODOLOGY_BY_ID, SPECIALIST_REGISTRY_BY_ID, resolve_specialist_id

        as_model = self._load_run_ds("unified_attack_surface_model", {}) or {}
        if not as_model.get("total_endpoints"):
            as_model = self.analyze_attack_surface(ingest_domain_intel=True, record_decision=False)
        shared_ctx = self.build_shared_context()
        techs = shared_ctx.get("technologies") or []
        priors = ThreeLayerMemory.get_historical_priors(tech_stack=techs, memory_path=memory_path)
        meth_mults = priors.get("methodology_multipliers") or {}
        global_neg = ThreeLayerMemory.get_negative_knowledge(tech_stack=techs, memory_path=memory_path).get("patterns") or {}

        # Already-executed methodologies in current run
        exec_states = (
            self.store.get_run_methodology_states(self.run_id)
            if (self.run_id and hasattr(self.store, "get_run_methodology_states"))
            else {}
        ) or {}
        already_exec = {
            str(mid) for mid, rec in exec_states.items()
            if str((rec or {}).get("status") or "").lower() in ("completed", "verified", "executed", "completed_with_evidence")
        }

        hyps = [hypothesis] if isinstance(hypothesis, dict) else list(as_model.get("property_driven_hypotheses") or [])
        hyp_mids: dict[str, list[dict[str, Any]]] = {}
        for h in hyps:
            rm = str(h.get("recommended_methodology") or "").strip()
            if rm:
                hyp_mids.setdefault(rm, []).append(h)

        seed_low = str(self.manifest.seed_url or "").lower()
        is_https = seed_low.startswith("https://")
        is_local = any(x in seed_low for x in ("127.0.0.1", "localhost", "172.17.", "10.", "192.168."))
        has_gql = any("/graphql" in str(e).lower() for eps in (as_model.get("workflows") or {}).values() for e in eps)
        has_ownership = bool(as_model.get("ownership_surfaces"))
        has_state = bool(as_model.get("state_transition_surfaces"))
        has_incons = bool(as_model.get("cross_endpoint_inconsistencies"))
        has_flows = bool(as_model.get("producer_consumer_flows"))
        has_source = bool(as_model.get("source_code_routes_ingested"))
        eff_ep = endpoint or ((hyps[0].get("endpoints") or ["/"])[0] if hyps else "/")

        scored: list[dict[str, Any]] = []
        deprioritized: list[dict[str, Any]] = []

        for mid, mobj in sorted(METHODOLOGY_BY_ID.items()):
            cat = str(mobj.get("category") or "General")
            cat_low = cat.lower()
            mid_low = mid.lower()
            intensity = str(mobj.get("estimated_intensity") or "Controlled / Moderate").lower()
            tier = str(mobj.get("policy_tier") or "routine_approved").lower()
            req_cfg = bool(mobj.get("requires_config"))
            app_req = bool(mobj.get("approval_required"))

            # 1) Hard applicability / prerequisite / safety gates (deprioritize with explicit reason)
            if mid in already_exec:
                deprioritized.append({"methodology_id": mid, "reason": "already_executed_in_run"})
                continue
            if self._is_disproved_endpoint_methodology(eff_ep, methodology_id=mid):
                deprioritized.append({"methodology_id": mid, "reason": f"disproved_by_engagement_negative_knowledge_on:{eff_ep}"})
                continue
            if not allow_intrusive and (app_req or "intrusive" in tier or "disruptive" in tier):
                deprioritized.append({"methodology_id": mid, "reason": f"gated_by_safety_policy:{tier}"})
                continue
            if not has_source and any(k in cat_low or k in mid_low for k in ("source_code", "sast", "dependency", "supply_chain", "sbom", "lockfile")):
                deprioritized.append({"methodology_id": mid, "reason": "prerequisite_unmet:no_source_code_supplied"})
                continue
            if is_local and any(k in cat_low or k in mid_low for k in ("subdomain", "dns_", "whois", "crt_sh", "cloud_", "aws_", "gcp_", "azure_", "kubernetes", "container_registry")):
                deprioritized.append({"methodology_id": mid, "reason": "target_incompatible:isolated_local_http_target"})
                continue
            if not is_https and any(k in mid_low for k in ("tls_", "ssl_", "hsts", "certificate")):
                deprioritized.append({"methodology_id": mid, "reason": "target_incompatible:plain_http_no_tls"})
                continue
            if not has_gql and "graphql" in mid_low:
                deprioritized.append({"methodology_id": mid, "reason": "surface_absent:no_graphql_endpoint_observed"})
                continue

            # 2) Compute calibrated bounded factors
            matched_hyps = hyp_mids.get(mid) or []
            info_gain = 0.28
            applicability = 0.35
            impact = 0.45
            why_parts: list[str] = []

            if matched_hyps:
                top_h = matched_hyps[0]
                info_gain = min(1.0, 0.72 + float(top_h.get("confidence_score") or 0.3) * 0.35)
                applicability = 0.95
                impact = 0.90 if top_h.get("security_property") in (
                    "horizontal_authorization_isolation", "vertical_privilege_boundary", "tenant_isolation_boundary",
                    "cross_endpoint_data_flow", "resource_tree_policy_divergence", "workflow_authz_policy_divergence",
                    "http_method_policy_asymmetry", "api_version_or_prefix_policy_drift",
                ) else 0.78
                why_parts.append(f"Directly tests open hypothesis {top_h['hypothesis_id']} ({top_h.get('security_property')})")
            else:
                if has_ownership and any(k in mid_low for k in ("bola", "idor", "ownership", "horizontal")):
                    info_gain, applicability, impact = 0.72, 0.85, 0.88
                    why_parts.append("Matches observed object-ownership identifier surfaces")
                elif has_incons and any(k in mid_low for k in ("bfla", "authorization", "rbac", "privilege", "access_control")):
                    info_gain, applicability, impact = 0.76, 0.88, 0.90
                    why_parts.append("Matches observed cross-endpoint authorization inconsistencies")
                elif (has_state or has_flows) and any(k in mid_low for k in ("business_logic", "state", "workflow", "race", "replay", "mass_assignment")):
                    info_gain, applicability, impact = 0.68, 0.80, 0.82
                    why_parts.append("Matches observed mutating state-transition or parameter data-flow surfaces")
                elif any(k in mid_low for k in ("sql_injection", "xss", "ssrf", "cors", "header", "error_handling", "info_disclosure")):
                    info_gain, applicability, impact = 0.46, 0.65, 0.65
                    why_parts.append("Baseline web/API verification relevant to observed HTTP surface")
                else:
                    deprioritized.append({"methodology_id": mid, "reason": "low_contextual_signal_for_observed_surface"})
                    continue

            if req_cfg:
                applicability *= 0.75
            evidence_val = 0.90 if (mobj.get("evidence_proof_criteria") and mobj.get("implemented")) else 0.65
            cost = 0.65 if "low" in intensity else (1.45 if "active" in intensity or "high" in intensity else 1.0)
            if budget_ratio < 0.45:
                cost *= 1.25  # Prefer lower-cost checks when budget is tight
            risk = 0.70 if "passive" in intensity else (1.35 if "active" in intensity else 0.95)

            prior_mult = float(meth_mults.get(mid, 1.0))
            if mid in global_neg and int((global_neg[mid] or {}).get("disproved_count") or 0) >= 2:
                prior_mult = round(max(0.70, prior_mult * 0.88), 3)
                why_parts.append("Moderated by fresh Layer C negative-knowledge disproof history")

            priority_score = round(((info_gain * impact * applicability * evidence_val) / max(0.25, cost * risk)) * prior_mult, 4)

            # Match authoritative specialist from 62-role registry
            team_list = list(mobj.get("team_agents") or [])
            spec_id = resolve_specialist_id(team_list[0]) if team_list else "AG-04"
            if matched_hyps and matched_hyps[0].get("recommended_specialist"):
                spec_id = resolve_specialist_id(matched_hyps[0]["recommended_specialist"]) or spec_id
            if spec_id not in SPECIALIST_REGISTRY_BY_ID:
                spec_id = "AG-04"

            scored.append({
                "methodology_id": mid,
                "label": str(mobj.get("label") or mid),
                "category": cat,
                "priority_score": priority_score,
                "matched_specialist_id": spec_id,
                "matched_specialist_name": str(SPECIALIST_REGISTRY_BY_ID[spec_id].get("agent_name") or spec_id),
                "hypothesis_ids": [h["hypothesis_id"] for h in matched_hyps[:3]],
                "target_endpoint": ((matched_hyps[0].get("endpoints") or [eff_ep])[0] if matched_hyps else eff_ep),
                "why_applicable": "; ".join(why_parts),
                "question_answered": (matched_hyps[0]["title"] if matched_hyps else f"Verify {mobj.get('label') or mid} on {eff_ep}"),
                "expected_evidence": (matched_hyps[0]["evidence_to_confirm"] if matched_hyps else str(mobj.get("evidence_proof_criteria") or "Reproducible HTTP/tool trace"))[:220],
                "if_positive_next": "Collect SHA-256 evidence artifact and escalate to AG-12 independent verification (proposer != verifier).",
                "if_negative_next": "Record negative knowledge and evaluate adaptive pivot hypothesis before stopping.",
                "score_breakdown": {
                    "expected_info_gain": round(info_gain, 3),
                    "impact_potential": round(impact, 3),
                    "applicability": round(applicability, 3),
                    "evidence_value": round(evidence_val, 3),
                    "cost_factor": round(cost, 3),
                    "risk_factor": round(risk, 3),
                    "historical_prior_mult": prior_mult,
                },
            })

        scored.sort(key=lambda r: (-r["priority_score"], r["methodology_id"]))
        selected = scored[:max(1, min(12, int(top_k)))]
        for extra in scored[len(selected):len(selected) + 8]:
            deprioritized.append({
                "methodology_id": extra["methodology_id"],
                "reason": f"lower_priority_score:{extra['priority_score']}_vs_cutoff:{selected[-1]['priority_score'] if selected else 0}",
            })

        dec = None
        if record_decision:
            dec = self.record_decision(
                stage="METHODOLOGY_SELECTION",
                question=f"Which smallest set of the 180 methodologies delivers the highest expected information gain on {eff_ep}?",
                known_facts=[
                    f"Evaluated 180 registered methodologies against {as_model.get('total_endpoints', 0)} endpoints & {len(hyps)} open hypotheses",
                    f"Already executed in run: {len(already_exec)}; deprioritized/gated: {len(deprioritized)}",
                ],
                unknowns=[s["question_answered"] for s in selected[:4]],
                hypotheses=[hid for s in selected for hid in s["hypothesis_ids"]][:8],
                selected_action=f"Selected {len(selected)} methodology(ies): {', '.join(s['methodology_id'] for s in selected)}",
                reason_for_selection=(
                    f"Top methodology '{selected[0]['methodology_id']}' scored {selected[0]['priority_score']} "
                    f"({selected[0]['why_applicable']})."
                    if selected else "No applicable remaining methodologies meet safety/information-gain criteria."
                ),
                alternative_actions=[f"{d['methodology_id']} ({d['reason']})" for d in deprioritized[:6]],
                expected_evidence=[s["expected_evidence"] for s in selected[:3]],
                risk_assessment=f"LOW — allow_intrusive={allow_intrusive}; policy/scope gates enforced",
                budget_allocation={"budget_ratio": round(budget_ratio, 2), "selected_count": len(selected), "ag12_reserve_protected": True},
                result=f"SELECTED:{len(selected)}_OF_180",
                next_action="Select capability-matched non-redundant Kali/MCP tool for each selected methodology",
                agent_name="UnifiedBrain:MethodologySelector",
                evidence_refs=[f"catalog_size=180", f"deprioritized={len(deprioritized)}"],
            )

        return {
            "total_catalog_evaluated": len(METHODOLOGY_BY_ID),
            "selected_count": len(selected),
            "deprioritized_count": len(deprioritized),
            "selected_methodologies": selected,
            "deprioritized_alternatives": deprioritized[:25],
            "decision_record": dec,
        }

    def select_adaptive_tool(
        self,
        methodology_id: str,
        *,
        hypothesis_id: str = "",
        endpoint: str = "/",
        specialist_id: str = "",
        allow_intrusive: bool = False,
        exclude_tools: list[str] | None = None,
        max_tools: int = 3,
        record_decision: bool = True,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Capability-aware, non-redundant Kali/MCP tool selection reusing `kali_tool_intelligence`,
        `specialist_registry`, historical tool reliability priors, and past run executions.
        """
        from nexus.kali_tool_intelligence import discover_kali_tools, select_tools_for_task
        from nexus.specialist_registry import SPECIALIST_REGISTRY_BY_ID, resolve_specialist_id

        shared_ctx = self.build_shared_context()
        techs = shared_ctx.get("technologies") or []
        seed_low = str(self.manifest.seed_url or "").lower()
        is_local = any(x in seed_low for x in ("127.0.0.1", "localhost", "172.17.", "10.", "192.168."))
        inv = discover_kali_tools(use_cache_max_age_sec=300)
        priors = ThreeLayerMemory.get_historical_priors(tech_stack=techs, memory_path=memory_path)
        tool_mults = priors.get("tool_multipliers") or {}

        sid = resolve_specialist_id(specialist_id) if specialist_id else ""
        spec_tools = list((SPECIALIST_REGISTRY_BY_ID.get(sid) or {}).get("preferred_tools") or [])

        raw_sel = select_tools_for_task(
            task=f"Execute {methodology_id} discriminating test on {endpoint}",
            methodology_id=methodology_id,
            technologies=techs,
            endpoint=endpoint,
            allow_intrusive=allow_intrusive,
            is_local_target=is_local,
            max_tools=max(6, max_tools * 2),
            inventory=inv,
            active_specialist_tools=spec_tools,
        )

        # Check already-executed tool+endpoint pairs in this run to avoid redundant tool execution
        prev_execs = (
            self.store.get_dynamic_tool_executions(project_id=self.project_id, run_id=self.run_id, limit=150)
            if hasattr(self.store, "get_dynamic_tool_executions")
            else []
        ) or []
        already_ran = {
            (str(e.get("tool_name") or "").lower(), str(e.get("target") or "").lower())
            for e in prev_execs
            if int(e.get("exit_code") if e.get("exit_code") is not None else 1) == 0
        }
        excl = {str(x).lower().strip() for x in (exclude_tools or []) if str(x).strip()}
        ep_str = str(endpoint or "/").strip()
        is_local_raw = bool(ep_str) and not ep_str.lower().startswith(("http://", "https://", "ws://", "wss://", "grpc://")) and Path(ep_str).exists() and ep_str != "/"
        _looks_like_bare_host = self._is_bare_host_token(ep_str, is_local_existing=is_local_raw)
        if ep_str.lower().startswith(("http://", "https://", "ws://", "wss://", "grpc://")) or _looks_like_bare_host:
            target_full = ep_str
        else:
            target_full = f"{self.manifest.seed_url.rstrip('/')}/{ep_str.lstrip('/')}" if ep_str != "/" else self.manifest.seed_url
        _sens_blocked = False
        if is_local_raw:
            try:
                _ep_res = str(Path(ep_str).resolve())
                if (
                    _ep_res.startswith(("/etc/", "/proc/", "/sys/", "/root/"))
                    or _ep_res in ("/etc", "/proc", "/sys", "/root")
                    or "/.ssh" in _ep_res
                    or Path(ep_str).name in ("cli-config.json", ".env")
                ):
                    _sens_blocked = True
            except Exception:
                _sens_blocked = True
        is_local_dir = is_local_raw and not _sens_blocked

        def _persist_tool_sel(payload: dict[str, Any]) -> dict[str, Any]:
            try:
                hist = list(self._load_run_ds("unified_tool_selections", []) or [])
                hist.append({
                    "methodology_id": methodology_id,
                    "endpoint": endpoint,
                    "specialist_id": sid or "",
                    "primary_tool": (payload.get("primary_tool") or {}).get("name") if isinstance(payload.get("primary_tool"), dict) else None,
                    "selected_tools": [t.get("name") for t in (payload.get("selected_tools") or []) if isinstance(t, dict)],
                    "policy_blocked": bool(payload.get("policy_blocked")),
                    "policy_decision": str(payload.get("policy_decision") or ("ALLOWED" if not payload.get("policy_blocked") else "")),
                    "timestamp": utc_now(),
                })
                self._save_run_ds("unified_tool_selections", hist[-60:])
            except Exception:
                pass
            return payload

        # Phase 4.9.1 Section 7 Mandatory Authorization & Scope Prerequisite Gate (NEVER overridden by relevance!)
        from enterprise.safety import is_in_scope
        if _sens_blocked:
            dec_sens = None
            if record_decision:
                dec_sens = self.record_decision(
                    stage="TOOL_SELECTION_BLOCKED_SCOPE",
                    question=f"Is tool selection permitted for {methodology_id} on {ep_str}?",
                    known_facts=[f"Sensitive path '{ep_str}' rejected fail-closed"],
                    selected_action="BLOCKED_BY_POLICY:blocked_sensitive_path",
                    reason_for_selection=f"Blocked sensitive filesystem path '{ep_str}' fail-closed.",
                    result="BLOCKED_BY_POLICY",
                    next_action="Restrict assessment strictly to authorized ScopeManifest assets or non-sensitive target directories",
                    agent_name=f"UnifiedBrain:ToolSelector:{sid or 'Coordinator'}",
                )
            return _persist_tool_sel({
                "methodology_id": methodology_id,
                "endpoint": endpoint,
                "primary_tool": None,
                "selected_tools": [],
                "policy_blocked": True,
                "policy_decision": "BLOCKED_BY_POLICY:blocked_sensitive_path",
                "redundant_tools_avoided": [],
                "skipped_missing_tools": [],
                "decision_record": dec_sens,
            })

        if not is_local_dir:
            ok_scope, scope_why = is_in_scope(target_full, self.manifest)
            if not ok_scope:
                dec_oos = None
                if record_decision:
                    dec_oos = self.record_decision(
                        stage="TOOL_SELECTION_BLOCKED_SCOPE",
                        question=f"Is tool selection permitted for {methodology_id} on {ep_str}?",
                        known_facts=[f"Target={target_full} rejected by ScopeManifest ({scope_why})"],
                        selected_action="BLOCKED_BY_POLICY:out_of_scope",
                        reason_for_selection=f"Mandatory ScopeManifest prerequisite rejected '{target_full}' ({scope_why}); refusing tool selection.",
                        result="BLOCKED_BY_POLICY",
                        next_action="Restrict assessment strictly to authorized ScopeManifest assets",
                        agent_name=f"UnifiedBrain:ToolSelector:{sid or 'Coordinator'}",
                    )
                if hasattr(self.store, "record_reasoning_decision_telemetry"):
                    self.store.record_reasoning_decision_telemetry(
                        {
                            "current_assessment_objective": f"{methodology_id} on {ep_str}",
                            "current_agent": sid or "AG-01",
                            "selected_methodology": methodology_id,
                            "selected_tool": "",
                            "concise_selection_rationale": f"Blocked out-of-scope target '{target_full}' ({scope_why}).",
                            "supporting_evidence_references": [],
                            "current_hypothesis_status": "POLICY_BLOCKED",
                            "tool_execution_status": "policy_blocked",
                            "policy_decision": f"BLOCKED_BY_POLICY:out_of_scope:{scope_why}",
                            "remaining_execution_budget": 0,
                            "coverage_progress": {},
                            "verification_progress": {},
                            "completion_state": "BLOCKED_BY_POLICY",
                        },
                        project_id=self.project_id,
                        run_id=self.run_id,
                    )
                return _persist_tool_sel({
                    "methodology_id": methodology_id,
                    "endpoint": endpoint,
                    "primary_tool": None,
                    "selected_tools": [],
                    "policy_blocked": True,
                    "policy_decision": f"BLOCKED_BY_POLICY:out_of_scope:{scope_why}",
                    "redundant_tools_avoided": [],
                    "skipped_missing_tools": [],
                    "decision_record": dec_oos,
                })

        adapter_schemas: dict[str, dict[str, Any]] = {}
        try:
            from nexus.tool_registry import ADAPTER_SCHEMAS
            adapter_schemas = dict(ADAPTER_SCHEMAS or {})
        except Exception:
            adapter_schemas = {}

        candidates: list[dict[str, Any]] = []
        redundant_avoided: list[dict[str, Any]] = []
        covered_primary_caps: set[str] = set()
        mid_low = str(methodology_id or "").lower()
        is_source_meth = any(k in mid_low for k in ("source", "sast", "secret", "dependency", "supply_chain", "iac", "container", "sbom", "sca", "lockfile"))

        for t in (raw_sel.get("selected_tools") or []):
            tname = str(t.get("name") or "")
            tlow = tname.lower()
            if not tname or tlow in excl:
                if tname:
                    redundant_avoided.append({"tool": tname, "reason": "excluded_after_prior_failure_or_caller_constraint"})
                continue
            if (tlow, target_full.lower()) in already_ran:
                redundant_avoided.append({"tool": tname, "reason": f"already_executed_cleanly_on:{endpoint}"})
                continue
            app_lvl = str(t.get("approval_level") or "read_only").lower()
            if not allow_intrusive and app_lvl in ("intrusive", "destructive", "active_exploitation"):
                redundant_avoided.append({"tool": tname, "reason": f"gated_by_safety_level:{app_lvl}"})
                continue
            if app_lvl == "local_static" and not is_source_meth and not is_local_dir:
                redundant_avoided.append({"tool": tname, "reason": "target_incompatible:local_static_tool_requires_source_dir"})
                continue
            if tlow == "jsluice" and not str(endpoint or "").lower().endswith((".js", ".mjs", ".map")) and "javascript" not in mid_low and "sourcemap" not in mid_low:
                redundant_avoided.append({"tool": tname, "reason": "target_incompatible:js_analyzer_requires_js_asset"})
                continue
            is_dns_meth = any(k in mid_low for k in ("dns", "subdomain", "zone", "whois", "crt_sh", "domain_"))
            if tlow in ("dig", "dnsx", "subfinder", "amass", "whois") and (is_local or not is_dns_meth):
                redundant_avoided.append({"tool": tname, "reason": "target_incompatible:dns_tool_not_applicable_to_http_app_logic"})
                continue
            is_crawler_meth = any(k in mid_low for k in ("crawl", "discovery", "spider", "sitemap", "recon", "endpoint_enum"))
            if tlow in ("katana", "gau", "waybackurls", "hakrawler") and not is_crawler_meth:
                redundant_avoided.append({"tool": tname, "reason": "capability_mismatch:crawler_not_suitable_for_targeted_endpoint_probe"})
                continue

            caps = set(str(c) for c in (t.get("capabilities") or []))
            base_score = float(t.get("score") or 40.0)
            mult = float(tool_mults.get(tlow, 1.0))
            cost_pen = 1.0 if str(t.get("execution_cost") or "low").lower() == "low" else 0.85
            eff_score = round(base_score * mult * cost_pen, 2)

            # Equivalent-capability deduplication: if an already-selected higher-ranked tool covers the exact same capabilities, skip redundancy
            if candidates and caps and caps.issubset(covered_primary_caps):
                redundant_avoided.append({
                    "tool": tname,
                    "reason": f"redundant_capability_overlap_with:{candidates[0]['name']}",
                })
                continue

            adp_key = "httpx-toolkit" if tlow == "httpx" else tlow
            adp_meta = adapter_schemas.get(adp_key)
            cand_entry: dict[str, Any] = {
                "name": tname,
                "executable": str(t.get("executable") or ""),
                "capabilities": sorted(caps),
                "execution_cost": str(t.get("execution_cost") or "low"),
                "approval_level": app_lvl,
                "historical_reliability_mult": mult,
                "effective_score": eff_score,
                "why_selected": str(t.get("why_selected") or f"Matches {methodology_id} capabilities"),
            }
            if isinstance(adp_meta, dict):
                cand_entry["adapter_schema"] = {
                    "adapter_name": adp_key,
                    "scope_mode": adp_meta.get("scope_mode"),
                    "requires_approval": bool(adp_meta.get("requires_approval")),
                    "category": adp_meta.get("category"),
                }
            candidates.append(cand_entry)
            covered_primary_caps.update(caps)
            if len(candidates) >= max_tools:
                break

        candidates.sort(key=lambda c: (-float(c.get("effective_score") or 0.0), str(c.get("name") or "")))

        # Ensure safe deterministic fallback (`curl`) is available for HTTP differential verification if all candidates filtered out
        if not candidates and "curl" not in excl:
            candidates.append({
                "name": "curl",
                "executable": "/usr/bin/curl",
                "capabilities": ["http_probing", "differential_verification", "header_inspection"],
                "execution_cost": "low",
                "approval_level": "read_only",
                "historical_reliability_mult": float(tool_mults.get("curl", 1.0)),
                "effective_score": 60.0,
                "why_selected": f"Safe read-only HTTP differential fallback for {methodology_id} on {endpoint}",
            })

        primary = candidates[0] if candidates else None
        dec = None
        if record_decision:
            dec = self.record_decision(
                stage="TOOL_SELECTION",
                question=f"Which non-redundant Kali/MCP tool is safest and most effective for {methodology_id} on {endpoint}?",
                known_facts=[
                    f"Target={self.manifest.seed_url} (local={is_local}), methodology={methodology_id}",
                    f"Evaluated {len(raw_sel.get('selected_tools') or [])} candidate tools; avoided {len(redundant_avoided)} redundant/gated tools",
                ],
                unknowns=[f"Target behavior on {endpoint} under {methodology_id}"],
                hypotheses=[h for h in [hypothesis_id] if h],
                selected_action=f"Select primary tool '{primary['name']}' (score={primary['effective_score']})" if primary else "No eligible tool available",
                reason_for_selection=primary["why_selected"] if primary else "All tools excluded or unavailable",
                alternative_actions=[f"{r['tool']} ({r['reason']})" for r in redundant_avoided[:5]] + [f"{s.get('tool')} ({s.get('reason')})" for s in (raw_sel.get("skipped_tools") or [])[:3]],
                expected_evidence=[f"Real CLI output, HTTP status/headers & exit code from {primary['name']}" if primary else "None"],
                risk_assessment=f"LOW — approval_level={primary['approval_level'] if primary else 'none'}, in-scope={self.manifest.seed_url}",
                budget_allocation={"cost_tier": primary["execution_cost"] if primary else "none", "max_tools": max_tools},
                result=f"SELECTED:{primary['name']}" if primary else "NO_TOOL",
                next_action=f"Execute {primary['name']} against authorized endpoint {endpoint} and classify outcome honestly" if primary else "Stop or request alternative tool",
                agent_name=f"UnifiedBrain:ToolSelector:{sid or 'Coordinator'}",
                evidence_refs=[f"methodology={methodology_id}", f"endpoint={endpoint}"],
            )

        # Phase 4.9.1 ContextAwareToolSelector 12-question & 8-factor normalized score attachment
        p491_sel: dict[str, Any] = {}
        try:
            from nexus.dynamic_reasoning_engine import ContextAwareToolSelector, DynamicTargetProfile

            prof = DynamicTargetProfile(
                self.manifest,
                asset_type="source_repository" if is_local_dir else "web_application",
                source_code_path=ep_str if is_local_dir else "",
            )
            for tk in techs:
                prof.record_observation("framework", str(tk), evidence_ref="shared_context", is_confirmed_fact=True)
            p491_sel = ContextAwareToolSelector(self.manifest).select_action(
                objective=f"{methodology_id} on {endpoint}",
                target=ep_str if is_local_dir else target_full,
                profile=prof,
                execution_mode="offline_analysis" if is_local_dir else ("controlled_lab_validation" if allow_intrusive and is_local else "authorized_low_impact"),
                methodology_id=methodology_id,
            )
            if record_decision and hasattr(self.store, "record_reasoning_decision_telemetry"):
                self.store.record_reasoning_decision_telemetry(
                    {
                        "current_assessment_objective": f"{methodology_id} on {endpoint}",
                        "current_agent": sid or p491_sel.get("assigned_agent") or "AG-01",
                        "selected_methodology": methodology_id,
                        "selected_tool": primary["name"] if primary else (p491_sel.get("selected_tool") or ""),
                        "concise_selection_rationale": primary["why_selected"] if primary else p491_sel.get("concise_selection_rationale", ""),
                        "supporting_evidence_references": [f"methodology={methodology_id}", f"endpoint={endpoint}"],
                        "current_hypothesis_status": "OPEN" if hypothesis_id else "NONE",
                        "tool_execution_status": "selected",
                        "policy_decision": p491_sel.get("policy_decision", "ALLOWED"),
                        "remaining_execution_budget": max_tools,
                        "coverage_progress": {},
                        "verification_progress": {},
                        "completion_state": "PARTIALLY_COMPLETED",
                        "details": {"score_breakdown": p491_sel.get("score_breakdown", {})},
                    },
                    project_id=self.project_id,
                    run_id=self.run_id,
                )
        except Exception:
            pass

        return _persist_tool_sel({
            "methodology_id": methodology_id,
            "endpoint": endpoint,
            "primary_tool": primary,
            "selected_tools": candidates,
            "redundant_tools_avoided": redundant_avoided,
            "skipped_missing_tools": list(raw_sel.get("skipped_tools") or [])[:8],
            "phase49_1_selection": p491_sel,
            "decision_record": dec,
        })

    def orchestrate_differentiated_specialists(
        self,
        selected_methodologies: list[dict[str, Any]],
        *,
        max_specialists: int = 4,
        allow_intrusive: bool = False,
        record_decision: bool = True,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Dispatch only relevant specialists from the existing 62-role registry with
        strictly differentiated objectives, endpoint boundaries, expected outputs,
        evidence requirements, and non-overlapping tool assignments.
        """
        from nexus.specialist_registry import METHODOLOGY_BY_ID, SPECIALIST_REGISTRY_BY_ID, resolve_specialist_id

        assignments: list[dict[str, Any]] = []
        deduplicated: list[dict[str, Any]] = []
        claimed_scopes: set[tuple[str, str]] = set()  # (specialist_id, endpoint)
        claimed_work_keys: set[tuple[str, str]] = set()  # (methodology_id, endpoint)
        used_specialists: dict[str, int] = {}

        for m in (selected_methodologies or []):
            mid = str(m.get("methodology_id") or "").strip()
            ep = str(m.get("target_endpoint") or "/").strip() or "/"
            if not mid:
                continue
            if (mid, ep) in claimed_work_keys:
                deduplicated.append({"methodology_id": mid, "endpoint": ep, "reason": "duplicate_methodology_endpoint_pair"})
                continue

            mobj = METHODOLOGY_BY_ID.get(mid) or {}
            cand_sids: list[str] = []
            if m.get("matched_specialist_id"):
                cand_sids.append(resolve_specialist_id(m["matched_specialist_id"]) or str(m["matched_specialist_id"]))
            for ta in (mobj.get("team_agents") or []):
                rs = resolve_specialist_id(ta)
                if rs and rs not in cand_sids:
                    cand_sids.append(rs)
            if not cand_sids:
                cand_sids = ["AG-04"]

            # Pick the first specialist that preserves distinct scope ownership without duplicating work
            chosen_sid = ""
            for sid in cand_sids:
                if sid not in SPECIALIST_REGISTRY_BY_ID:
                    continue
                if sid == "AG-12":
                    continue  # Preserve AG-12 independence: never assign Wave-1 discovery/probing to AG-12!
                if (sid, ep) not in claimed_scopes and used_specialists.get(sid, 0) == 0:
                    chosen_sid = sid
                    break
            if not chosen_sid:
                # If all preferred specialists already have a distinct assignment on another endpoint, allow a distinct endpoint only
                for sid in cand_sids:
                    if sid in SPECIALIST_REGISTRY_BY_ID and sid != "AG-12" and (sid, ep) not in claimed_scopes:
                        chosen_sid = sid
                        break
            if not chosen_sid:
                deduplicated.append({
                    "methodology_id": mid,
                    "endpoint": ep,
                    "reason": f"overlapping_specialist_scope_already_owned:{cand_sids[0]}@{ep}",
                })
                continue

            spec_meta = SPECIALIST_REGISTRY_BY_ID[chosen_sid]
            tool_plan = self.select_adaptive_tool(
                mid,
                hypothesis_id=(m.get("hypothesis_ids") or [""])[0],
                endpoint=ep,
                specialist_id=chosen_sid,
                allow_intrusive=allow_intrusive,
                max_tools=2,
                record_decision=False,
                memory_path=memory_path,
            )
            primary_tool = tool_plan.get("primary_tool") or {}
            fallback_tools = [t["name"] for t in (tool_plan.get("selected_tools") or [])[1:]]

            assignments.append({
                "specialist_id": chosen_sid,
                "specialist_name": str(spec_meta.get("agent_name") or chosen_sid),
                "category": str(spec_meta.get("category") or m.get("category") or "Application"),
                "methodology_id": mid,
                "hypothesis_ids": list(m.get("hypothesis_ids") or []),
                "endpoint_boundary": ep,
                "investigation_objective": str(m.get("question_answered") or f"Evaluate {mid} on {ep}"),
                "why_assigned": str(m.get("why_applicable") or f"Matches {chosen_sid} capability for {mid}"),
                "selected_tool": str(primary_tool.get("name") or "curl"),
                "fallback_tools": fallback_tools,
                "expected_outputs": list(spec_meta.get("expected_outputs") or ["reproducible_evidence", "hypothesis_outcome"])[:4],
                "evidence_requirements": [
                    str(m.get("expected_evidence") or "Raw HTTP/CLI response, exit code, and SHA-256 artifact"),
                    "Never auto-confirm: escalate supported hypotheses to independent AG-12 verifier.",
                ],
                "priority_score": float(m.get("priority_score") or 0.0),
                "ag12_independence_preserved": True,
            })
            claimed_scopes.add((chosen_sid, ep))
            claimed_work_keys.add((mid, ep))
            used_specialists[chosen_sid] = used_specialists.get(chosen_sid, 0) + 1
            if len(assignments) >= max(1, int(max_specialists)):
                break

        dec = None
        if record_decision:
            dec = self.record_decision(
                stage="SPECIALIST_ORCHESTRATION",
                question="Which differentiated specialists should own each selected methodology without overlapping work?",
                known_facts=[
                    f"Input selected methodologies: {len(selected_methodologies or [])}",
                    f"Assigned differentiated specialists: {len(assignments)}; overlapping/duplicate assignments prevented: {len(deduplicated)}",
                    "AG-12 independent verifier strictly excluded from Wave-1 discovery dispatch.",
                ],
                unknowns=[a["investigation_objective"] for a in assignments[:4]],
                hypotheses=[hid for a in assignments for hid in a["hypothesis_ids"]][:8],
                selected_action="; ".join(
                    f"{a['specialist_id']}({a['methodology_id']}@{a['endpoint_boundary']} via {a['selected_tool']})"
                    for a in assignments
                ) or "No specialist dispatch required",
                reason_for_selection=(
                    "Each dispatched specialist owns a distinct (specialist, endpoint, methodology) boundary "
                    "with tailored expected outputs and non-redundant tool assignment."
                ),
                alternative_actions=[f"{d['methodology_id']}@{d['endpoint']} ({d['reason']})" for d in deduplicated[:5]],
                expected_evidence=[a["evidence_requirements"][0] for a in assignments[:3]],
                risk_assessment="LOW — bounded non-overlapping specialist roles; AG-12 independence enforced",
                budget_allocation={"max_specialists": max_specialists, "dispatched": len(assignments)},
                result=f"DISPATCHED:{len(assignments)}_DEDUP:{len(deduplicated)}",
                next_action="Execute bounded discriminating probe for highest-priority specialist assignment",
                agent_name="UnifiedBrain:SpecialistOrchestrator",
                evidence_refs=[f"specialists={','.join(a['specialist_id'] for a in assignments)}"],
            )

        return {
            "dispatched_count": len(assignments),
            "deduplicated_count": len(deduplicated),
            "specialist_assignments": assignments,
            "deduplicated_overlaps": deduplicated,
            "ag12_excluded_from_wave1": all(a["specialist_id"] != "AG-12" for a in assignments),
            "decision_record": dec,
        }

    def run_adaptive_investigation_step(
        self,
        *,
        hypothesis_id: str = "",
        endpoint: str = "",
        allow_intrusive: bool = False,
        execute_tool: bool = True,
        preferred_tool: str = "",
        budget_ratio: float = 1.0,
        time_ratio: float = 1.0,
        current_depth: int = 1,
        max_depth: int = 4,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Phase 4.3 Controlled Adaptive Investigation Loop (single bounded step):
        Understand -> Identify Gaps -> Rank Hypotheses -> Select Methodology ->
        Differentiated Specialist Orchestration -> Select Capability-Matched Tool ->
        Execute Authorized Real Tool -> Classify Outcome Honestly (with Fallback on Failure) ->
        Update Model/Hypothesis (Supported -> AG-12; Disproved -> Negative Knowledge + Pivot) ->
        Record Auditable STOP/CONTINUE/PIVOT/ESCALATE_AG12 Decision.
        """
        from enterprise.safety import check_emergency_stop, is_in_scope
        from nexus.deep_investigation import plan_next_investigation_step
        from nexus.execution_trace import CostPerformanceTracker
        from nexus.kali_tool_intelligence import execute_kali_tool

        def _stop_result(reason_code: str, detail: str, *, extra: dict[str, Any] | None = None) -> dict[str, Any]:
            dec = self.record_decision(
                stage="STOP_CONTINUE",
                question="Should STRIX continue, pivot, escalate to AG-12, or stop this investigation branch?",
                known_facts=[
                    f"budget_ratio={round(budget_ratio, 2)}, time_ratio={round(time_ratio, 2)}, depth={current_depth}/{max_depth}",
                    f"stop_reason={reason_code}",
                ],
                unknowns=[],
                hypotheses=[h for h in [hypothesis_id] if h],
                selected_action=f"STOP ({reason_code})",
                reason_for_selection=detail,
                alternative_actions=["CONTINUE (blocked by safety/budget/completion gate)"],
                expected_evidence=[],
                risk_assessment="SAFE — 0 unauthorized or over-budget requests executed",
                budget_allocation={"budget_ratio": round(budget_ratio, 2), "time_ratio": round(time_ratio, 2), "ag12_reserve_protected": True},
                result=f"STOP:{reason_code}",
                next_action="Yield to AG-12 independent verification or finalize assessment report",
                agent_name="UnifiedBrain:AdaptiveLoop",
                evidence_refs=[f"stop_reason={reason_code}"],
            )
            out = {
                "ok": True,
                "loop_decision": "STOP",
                "stop_reason": reason_code,
                "detail": detail,
                "executed": False,
                "decision_record": dec,
            }
            if extra:
                out.update(extra)
            return out

        # 1. Hard safety, emergency stop, depth, and AG-12 25% reserve gates (0 requests if tripped)
        if check_emergency_stop(self.store.project_dir):
            return _stop_result("emergency_stop_active", "Emergency stop marker active; halted immediately with 0 requests.")

        budget_gate = CostPerformanceTracker(self.store, run_id=self.run_id).check_budget_gate(
            agent_name="UnifiedBrain:AdaptiveLoop",
            requested_depth=current_depth,
        )
        if not budget_gate.get("allowed", True):
            return _stop_result(
                str(budget_gate.get("reason") or "budget_gate_blocked"),
                f"CostPerformanceTracker halted step: {budget_gate.get('reason')}",
                extra={"budget_gate": budget_gate},
            )
        if budget_ratio <= 0.25:
            return _stop_result(
                "ag12_verification_reserve_protected",
                f"Remaining budget ratio ({budget_ratio:.2f}) reached protected 25% AG-12 verification reserve; halting Wave-1 probing.",
            )
        if time_ratio <= 0.15 or current_depth > max_depth:
            return _stop_result(
                "time_or_depth_limit_reached",
                f"Time ratio ({time_ratio:.2f}) or depth ({current_depth}/{max_depth}) exhausted; stopping cleanly.",
            )

        # 2. Understand target & choose open hypothesis
        as_model = self._load_run_ds("unified_attack_surface_model", {}) or {}
        if not as_model.get("total_endpoints"):
            as_model = self.analyze_attack_surface(ingest_domain_intel=True, record_decision=False)

        pivots = self._load_run_ds("unified_pivot_hypotheses", []) or []
        neg_set = {
            (str(n.get("endpoint") or ""), str(n.get("methodology_id") or ""))
            for n in self.get_negative_knowledge()
        }
        all_hyps = list(as_model.get("property_driven_hypotheses") or []) + [
            p for p in pivots if isinstance(p, dict)
        ]

        target_hyp: dict[str, Any] | None = None
        if hypothesis_id:
            for h in all_hyps:
                if str(h.get("hypothesis_id") or "") == hypothesis_id:
                    target_hyp = h
                    break
        if target_hyp is None and endpoint:
            for h in all_hyps:
                if endpoint in (h.get("endpoints") or []) and str(h.get("confidence_state") or "") != "DISPROVED":
                    target_hyp = h
                    break
        if target_hyp is None:
            for h in all_hyps:
                ep0 = (h.get("endpoints") or ["/"])[0]
                rm0 = str(h.get("recommended_methodology") or "")
                if str(h.get("confidence_state") or "") == "DISPROVED":
                    continue
                if (ep0, rm0) in neg_set:
                    continue
                target_hyp = h
                break

        if target_hyp is None:
            return _stop_result("no_open_hypotheses_remaining", "All known hypotheses are resolved or suppressed by Negative Knowledge.")

        hid = str(target_hyp.get("hypothesis_id") or "")
        target_ep = endpoint or ((target_hyp.get("endpoints") or ["/"])[0])
        sec_prop = str(target_hyp.get("security_property") or "")

        # 3. Adaptive methodology selection
        meth_res = self.select_adaptive_methodologies(
            hypothesis=target_hyp,
            endpoint=target_ep,
            top_k=3,
            allow_intrusive=allow_intrusive,
            budget_ratio=budget_ratio,
            record_decision=True,
            memory_path=memory_path,
        )
        sel_meths = meth_res.get("selected_methodologies") or []
        if not sel_meths:
            return _stop_result(
                "no_eligible_methodology",
                f"No remaining applicable safe methodology for {hid} on {target_ep}.",
                extra={"methodology_selection": meth_res},
            )

        # 4. Differentiated specialist orchestration
        orch_res = self.orchestrate_differentiated_specialists(
            sel_meths,
            max_specialists=3,
            allow_intrusive=allow_intrusive,
            record_decision=True,
            memory_path=memory_path,
        )
        assignments = orch_res.get("specialist_assignments") or []
        lead_assign = assignments[0] if assignments else {
            "specialist_id": sel_meths[0]["matched_specialist_id"],
            "specialist_name": sel_meths[0]["matched_specialist_name"],
            "methodology_id": sel_meths[0]["methodology_id"],
            "endpoint_boundary": target_ep,
            "selected_tool": "curl",
        }
        primary_mid = str(lead_assign["methodology_id"])
        primary_sid = str(lead_assign["specialist_id"])
        primary_spec_name = str(lead_assign["specialist_name"])

        # 5. Capability-aware tool selection
        tool_res = self.select_adaptive_tool(
            primary_mid,
            hypothesis_id=hid,
            endpoint=target_ep,
            specialist_id=primary_sid,
            allow_intrusive=allow_intrusive,
            max_tools=3,
            record_decision=True,
            memory_path=memory_path,
        )
        chosen_tool = preferred_tool.strip() if preferred_tool.strip() else str((tool_res.get("primary_tool") or {}).get("name") or "curl")

        # 6. Scope verification & bounded real Kali tool execution (with honest fallback on tool failure)
        target_url = f"{self.manifest.seed_url.rstrip('/')}/{target_ep.lstrip('/')}" if target_ep != "/" else self.manifest.seed_url
        in_scope_ok, scope_reason = is_in_scope(target_url, self.manifest)
        if not in_scope_ok:
            return _stop_result("out_of_scope", f"Target {target_url} blocked by scope enforcement ({scope_reason}).")

        execution_trace: list[dict[str, Any]] = []
        final_exec: dict[str, Any] = {}
        final_outcome: dict[str, Any] = {}
        used_tool = chosen_tool

        if execute_tool:
            exec_rec = execute_kali_tool(
                self.store,
                self.manifest,
                chosen_tool,
                target_url,
                run_id=self.run_id,
                agent=primary_spec_name,
                methodology_id=primary_mid,
                allow_intrusive=allow_intrusive,
                timeout=20,
                suppress_duplicates=True,
            )
            outcome = self.classify_tool_execution_outcome(exec_rec, security_property=sec_prop)
            execution_trace.append({
                "attempt": 1,
                "tool_name": chosen_tool,
                "exec_id": exec_rec.get("exec_id", ""),
                "command": exec_rec.get("command", ""),
                "exit_code": exec_rec.get("exit_code"),
                "execution_status": exec_rec.get("execution_status", ""),
                "sha256": exec_rec.get("sha256", ""),
                "evidence_path": exec_rec.get("evidence_path", ""),
                "outcome_classification": outcome,
            })
            final_exec = exec_rec
            final_outcome = outcome

            # Honest failure handling: if primary tool failed/unavailable/unsupported, NEVER disprove — try fallback!
            if outcome.get("should_try_fallback_tool"):
                fb_sel = self.select_adaptive_tool(
                    primary_mid,
                    hypothesis_id=hid,
                    endpoint=target_ep,
                    specialist_id=primary_sid,
                    allow_intrusive=allow_intrusive,
                    exclude_tools=[chosen_tool],
                    max_tools=2,
                    record_decision=True,
                    memory_path=memory_path,
                )
                direct_wrappers = {"curl", "httpx-toolkit", "whatweb", "wafw00f", "katana", "nmap", "sslscan", "dig", "dnsx"}
                fb_tool = next(
                    (t["name"] for t in (fb_sel.get("selected_tools") or []) if t["name"] in direct_wrappers and t["name"] != chosen_tool),
                    "curl" if chosen_tool != "curl" else "",
                )
                if fb_tool:
                    used_tool = fb_tool
                    fb_exec = execute_kali_tool(
                        self.store,
                        self.manifest,
                        fb_tool,
                        target_url,
                        run_id=self.run_id,
                        agent=primary_spec_name,
                        methodology_id=primary_mid,
                        allow_intrusive=allow_intrusive,
                        timeout=20,
                        suppress_duplicates=True,
                    )
                    fb_outcome = self.classify_tool_execution_outcome(fb_exec, security_property=sec_prop)
                    execution_trace.append({
                        "attempt": 2,
                        "fallback_from": chosen_tool,
                        "fallback_reason": outcome["outcome_class"],
                        "tool_name": fb_tool,
                        "exec_id": fb_exec.get("exec_id", ""),
                        "command": fb_exec.get("command", ""),
                        "exit_code": fb_exec.get("exit_code"),
                        "execution_status": fb_exec.get("execution_status", ""),
                        "sha256": fb_exec.get("sha256", ""),
                        "evidence_path": fb_exec.get("evidence_path", ""),
                        "outcome_classification": fb_outcome,
                    })
                    final_exec = fb_exec
                    final_outcome = fb_outcome
        else:
            final_outcome = {
                "outcome_class": "planned_only",
                "proves_absence_of_issue": False,
                "should_try_fallback_tool": False,
                "http_status": None,
                "detail": "Execution skipped (execute_tool=False); returned full adaptive plan.",
            }

        # 7. Evidence evaluation, hypothesis lifecycle update & adaptive pivot (NEVER auto-confirm!)
        oc = str(final_outcome.get("outcome_class") or "planned_only")
        http_st = final_outcome.get("http_status")
        ev_ref = f"exec:{final_exec.get('exec_id') or 'plan'}:sha256={str(final_exec.get('sha256') or '')[:16]}"
        hyp_update: dict[str, Any] = {}
        loop_decision = "CONTINUE"
        ev_strength = 0.25

        if oc == "evidence_observed":
            hyp_update = self.record_hypothesis_outcome(
                hypothesis_id=hid,
                status="supported",  # NEVER auto-confirm; AG-12 must verify independently!
                agent_name=primary_spec_name,
                evidence_ref=ev_ref,
                reason=f"Real {used_tool} execution observed supporting signal on {target_ep} (HTTP {http_st})",
                endpoint=target_ep,
                methodology_id=primary_mid,
                record_global_pattern=True,
                memory_path=memory_path,
            )
            loop_decision = "ESCALATE_AG12"
            ev_strength = 0.78
        elif oc == "no_vulnerability_observed" and final_outcome.get("proves_absence_of_issue"):
            hyp_update = self.record_hypothesis_outcome(
                hypothesis_id=hid,
                status="rejected",
                agent_name=primary_spec_name,
                evidence_ref=ev_ref,
                counterevidence=f"Clean {used_tool} probe returned HTTP {http_st} with no anomaly on {target_ep}",
                reason=f"Probe cleanly disproved {sec_prop or primary_mid} on {target_ep}",
                endpoint=target_ep,
                methodology_id=primary_mid,
                record_global_pattern=True,
                memory_path=memory_path,
            )
            alt_pivs = hyp_update.get("alternative_hypotheses_generated") or []
            loop_decision = "PIVOT" if alt_pivs else "CONTINUE"
            ev_strength = 0.0
        elif final_outcome.get("canonical_outcome") == "RATE_LIMITED" or oc == "rate_limited":
            retry_s = min(2.0, float(final_outcome.get("retry_after_sec") or 1.0))
            hyp_update = self.record_hypothesis_outcome(
                hypothesis_id=hid,
                status="inconclusive",
                agent_name=primary_spec_name,
                evidence_ref=ev_ref,
                counterevidence=f"HTTP 429 rate-limited (Retry-After={retry_s}s) on {target_ep}; NOT negative evidence.",
                reason=f"Rate-limited on {target_ep}; bounded backoff {retry_s}s required",
                endpoint=target_ep,
                methodology_id=primary_mid,
                record_global_pattern=False,
                memory_path=memory_path,
            )
            loop_decision = "BACKOFF_RETRY"
            ev_strength = 0.15
        elif oc == "missing_route" or (http_st == 404 and not final_outcome.get("proves_absence_of_issue")):
            # Phase 4.7 GAP-09: HTTP 404 NEVER disproves; synthesize route-discovery pivot!
            route_pivs = self._synthesize_disproof_pivots(
                disproved_hypothesis_id=hid,
                endpoint=target_ep,
                counterevidence=f"HTTP 404 missing_route on {target_ep}",
                methodology_id=primary_mid,
            )
            hyp_update = self.record_hypothesis_outcome(
                hypothesis_id=hid,
                status="inconclusive",
                agent_name=primary_spec_name,
                evidence_ref=ev_ref,
                counterevidence=f"HTTP 404 missing route on {target_ep}; pivoting to route/method discovery (NOT disproved).",
                reason=f"HTTP 404 on {target_ep}",
                endpoint=target_ep,
                methodology_id=primary_mid,
                record_global_pattern=False,
                memory_path=memory_path,
            )
            hyp_update["alternative_hypotheses_generated"] = route_pivs
            loop_decision = "PIVOT" if route_pivs else "CONTINUE"
            ev_strength = 0.10
        elif final_outcome.get("canonical_outcome") == "AUTHENTICATION_REQUIRED" or http_st == 401:
            auth_pivs = self._synthesize_disproof_pivots(
                disproved_hypothesis_id=hid,
                endpoint=target_ep,
                counterevidence=f"HTTP 401 authentication required on {target_ep}",
                methodology_id=primary_mid,
            )
            hyp_update = self.record_hypothesis_outcome(
                hypothesis_id=hid,
                status="inconclusive",
                agent_name=primary_spec_name,
                evidence_ref=ev_ref,
                counterevidence=f"HTTP 401 authentication prerequisite missing on {target_ep}; authenticated authorization remains untested.",
                reason=f"Authentication required (401) on {target_ep}",
                endpoint=target_ep,
                methodology_id=primary_mid,
                record_global_pattern=False,
                memory_path=memory_path,
            )
            hyp_update["alternative_hypotheses_generated"] = auth_pivs
            loop_decision = "PIVOT" if auth_pivs else "STOP"
            ev_strength = 0.15
        elif oc in ("tool_unavailable", "network_failure", "execution_failure", "unsupported_target", "insufficient_permissions", "inconclusive") or final_outcome.get("canonical_outcome") in ("TARGET_UNAVAILABLE", "PREREQUISITE_MISSING", "EXECUTION_FAILED", "OUT_OF_SCOPE", "INCONCLUSIVE"):
            hyp_update = self.record_hypothesis_outcome(
                hypothesis_id=hid,
                status="inconclusive",
                agent_name=primary_spec_name,
                evidence_ref=ev_ref,
                counterevidence=f"Tool outcome '{final_outcome.get('canonical_outcome') or oc}': {final_outcome.get('detail')} — NEVER treated as absence of vulnerability.",
                reason=f"Inconclusive due to {final_outcome.get('canonical_outcome') or oc}",
                endpoint=target_ep,
                methodology_id=primary_mid,
                record_global_pattern=False,
                memory_path=memory_path,
            )
            loop_decision = "STOP" if (oc == "insufficient_permissions" or final_outcome.get("canonical_outcome") == "OUT_OF_SCOPE") else "CONTINUE"
            ev_strength = 0.15

        # Persist endpoint-level adaptive retry counter & circuit breaker (max 3 consecutive transient/429 failures)
        _ast_retry = self._load_run_ds("phase47_adaptive_retry_state", {}) or {}
        _ast_rkey = f"{target_ep}::{primary_mid}"
        _ast_rec = dict(_ast_retry.get(_ast_rkey) or {"transient_failures": 0, "last_outcome": "", "breaker_open": False})
        _is_transient = (
            final_outcome.get("canonical_outcome") in ("RATE_LIMITED", "TARGET_UNAVAILABLE", "EXECUTION_FAILED")
            or oc in ("rate_limited", "network_failure", "execution_failure", "tool_unavailable")
        )
        if _is_transient:
            _ast_rec["transient_failures"] = int(_ast_rec.get("transient_failures") or 0) + 1
            _ast_rec["last_outcome"] = str(final_outcome.get("canonical_outcome") or oc)
            _ast_rec["breaker_open"] = _ast_rec["transient_failures"] >= 3
            if _ast_rec["breaker_open"]:
                loop_decision = "CIRCUIT_BREAKER_STOP"
        else:
            _ast_rec["transient_failures"] = 0
            _ast_rec["breaker_open"] = False
        _ast_retry[_ast_rkey] = _ast_rec
        self._save_run_ds("phase47_adaptive_retry_state", _ast_retry)

        # 8. Consult authoritative strategic depth planner & record STOP_CONTINUE DecisionRecord
        depth_plan = plan_next_investigation_step(
            endpoint=target_ep,
            vulnerability_hint=f"{primary_mid} {sec_prop}",
            evidence_strength=ev_strength,
            risk_severity="high" if sec_prop else "medium",
            has_related_endpoints=len(as_model.get("ownership_surfaces") or []) > 1,
            has_chain_candidate=bool(as_model.get("producer_consumer_flows")),
            independent_verified=False,
            remaining_budget_ratio=budget_ratio,
            remaining_time_ratio=time_ratio,
            in_scope=True,
            current_depth=current_depth,
            max_configured_depth=max_depth,
            available_evidence_refs=[ev_ref],
        )

        alt_pivs_final = (hyp_update.get("alternative_hypotheses_generated") or []) if isinstance(hyp_update, dict) else []
        pivot_hyp = alt_pivs_final[0] if alt_pivs_final else None
        next_step_text = (
            f"Escalate {hid} with evidence {ev_ref} to independent AG-12 verifier (proposer != verifier)."
            if loop_decision == "ESCALATE_AG12"
            else (
                f"Pivot to {pivot_hyp['hypothesis_id']}: {pivot_hyp['title']}"
                if (loop_decision == "PIVOT" and isinstance(pivot_hyp, dict))
                else f"Proceed to next open hypothesis or depth level {depth_plan.get('target_depth_level', current_depth)}"
            )
        )
        stop_dec = self.record_decision(
            stage="STOP_CONTINUE",
            question=f"After executing {used_tool} ({primary_mid}) on {target_ep}, should STRIX continue, pivot, escalate to AG-12, or stop?",
            known_facts=[
                f"Hypothesis={hid} ({sec_prop}), methodology={primary_mid}, specialist={primary_sid}",
                f"Execution attempts={len(execution_trace)}, final_tool={used_tool}, outcome={oc}, http_status={http_st}",
                f"Calibrated hypothesis state={hyp_update.get('confidence_state', 'UNCHANGED')}; auto_confirmed=False",
            ],
            unknowns=(
                [pivot_hyp["title"]] if isinstance(pivot_hyp, dict)
                else ([f"Independent AG-12 replay verification of {hid}"] if loop_decision == "ESCALATE_AG12" else [])
            ),
            hypotheses=[h for h in [hid, (pivot_hyp or {}).get("hypothesis_id", "")] if h],
            selected_action=f"{loop_decision} — {next_step_text[:180]}",
            reason_for_selection=str(final_outcome.get("detail") or ""),
            alternative_actions=[
                "STOP (rejected while budget > 25% AG-12 reserve and productive leads exist)" if loop_decision != "STOP" else "CONTINUE (rejected by gate)",
                "AUTO_CONFIRM (strictly forbidden — AG-12 independence enforced)",
            ],
            expected_evidence=[ev_ref],
            risk_assessment=f"LOW — in-scope={target_url}, allow_intrusive={allow_intrusive}",
            budget_allocation={"budget_ratio": round(budget_ratio, 2), "time_ratio": round(time_ratio, 2), "current_depth": current_depth},
            result=f"{loop_decision}:{oc}",
            next_action=next_step_text[:220],
            agent_name="UnifiedBrain:AdaptiveLoop",
            evidence_refs=[ev_ref, f"outcome={oc}"],
        )

        return {
            "ok": True,
            "hypothesis_id": hid,
            "endpoint": target_ep,
            "security_property": sec_prop,
            "selected_methodology": sel_meths[0],
            "methodology_selection": meth_res,
            "specialist_orchestration": orch_res,
            "tool_selection": tool_res,
            "executed": execute_tool,
            "execution_trace": execution_trace,
            "final_outcome": final_outcome,
            "hypothesis_update": hyp_update,
            "pivot_hypothesis": pivot_hyp,
            "auto_confirmed": False,
            "ag12_verification_required": loop_decision == "ESCALATE_AG12",
            "loop_decision": loop_decision,
            "depth_plan": depth_plan,
            "stop_continue_decision": stop_dec,
        }

    # ==========================================================================
    # PHASE 4.4 — OFFENSIVE SECURITY BRAIN EVOLUTION (6 INTEGRATED CAPABILITIES)
    # ==========================================================================

    def enrich_with_vulnerability_intelligence(
        self,
        *,
        signals: list[str] | str = "",
        domain: str = "",
        technologies: list[str] | None = None,
        endpoints: list[str] | None = None,
        memory_path: Any = None,
        limit: int = 8,
    ) -> dict[str, Any]:
        """
        Phase 4.4.1 + 4.4.4: Combine the 75-class causal vulnerability ontology with
        6-namespace reusable lessons (strictly engagement-isolated) to select precise
        methodologies, differential tests, and specialists.
        """
        from nexus.memory import ThreeLayerMemory
        from nexus.vulnerability_intelligence import query_vulnerability_knowledge

        vk = query_vulnerability_knowledge(
            signals=signals,
            domain=domain,
            technologies=technologies,
            endpoints=endpoints,
            limit=limit,
        )
        matched_vcs = [m["vuln_class"] for m in (vk.get("matches") or [])]
        lessons_pack = ThreeLayerMemory.retrieve_reusable_lessons(
            technologies=technologies,
            vuln_classes=matched_vcs,
            engagement_id=self.manifest.project_id,
            memory_path=memory_path,
        )
        lesson_by_vc: dict[str, list[dict[str, Any]]] = {}
        for ls in (lessons_pack.get("lessons") or []):
            lesson_by_vc.setdefault(str(ls.get("vuln_class") or ""), []).append(ls)

        enriched: list[dict[str, Any]] = []
        for m in (vk.get("matches") or []):
            item = dict(m)
            rel_lessons = lesson_by_vc.get(item["vuln_class"], [])
            if rel_lessons:
                boost = min(0.25, 0.12 * len(rel_lessons))
                item["relevance_score"] = round(min(1.0, float(item.get("relevance_score") or 0.5) + boost), 3)
                item["applied_lessons"] = [
                    {"lesson_id": l["lesson_id"], "recommended_technique": l["recommended_technique"], "namespace": l["namespace"]}
                    for l in rel_lessons[:3]
                ]
            else:
                item["applied_lessons"] = []
            enriched.append(item)

        enriched.sort(key=lambda x: -float(x.get("relevance_score") or 0.0))
        recommended_methodologies = list(dict.fromkeys(
            mid for e in enriched for mid in (e.get("recommended_methodologies") or [])
        ))[:12]
        recommended_specialists = list(dict.fromkeys(
            e["specialist_id"] for e in enriched if e.get("specialist_id")
        ))[:6]

        self.record_decision(
            stage="VULN_INTELLIGENCE_SELECTION",
            question=f"Which vulnerability classes & methodologies apply to signals={str(signals)[:80]} endpoints={(endpoints or [])[:3]}?",
            selected_action=", ".join(recommended_methodologies[:5]) or "none",
            reason_for_selection=(
                f"Matched {len(enriched)} causal vulnerability classes and reused {lessons_pack.get('count', 0)} "
                f"verified lessons (blocked {lessons_pack.get('blocked_cross_engagement_leaks', 0)} cross-engagement leaks)."
            ),
            known_facts=[f"technologies={technologies or []}", f"endpoints={(endpoints or [])[:4]}"],
            hypotheses=[e["vuln_class"] for e in enriched[:8]],
            alternative_actions=[e["vuln_class"] for e in enriched[:8]],
            expected_evidence=[ev for e in enriched[:3] for ev in (e.get("supporting_evidence") or [])[:1]],
            risk_assessment="LOW — evidence-based methodology & specialist selection only.",
            budget_allocation={"limit": limit},
            result=f"matched={len(enriched)}",
            next_action=f"Dispatch specialists {recommended_specialists[:3]} with harmless differential checks first.",
            agent_name="UnifiedBrain:VulnIntel",
        )
        return {
            "total_catalog_classes": vk["total_catalog_classes"],
            "domains_covered": vk["domains_covered"],
            "matched_classes": enriched,
            "recommended_methodologies": recommended_methodologies,
            "recommended_specialists": recommended_specialists,
            "reused_lessons_count": lessons_pack.get("count", 0),
            "blocked_cross_engagement_leaks": lessons_pack.get("blocked_cross_engagement_leaks", 0),
            "auto_confirmed": False,
        }

    def run_differential_investigation(
        self,
        *,
        endpoint: str,
        vuln_class: str,
        baseline: dict[str, Any],
        test_case: dict[str, Any],
        comparison_type: str = "unauth_vs_auth",
        benign_control: dict[str, Any] | None = None,
        hypothesis_id: str = "",
        memory_path: Any = None,
    ) -> dict[str, Any]:
        """
        Phase 4.4.2 + 4.4.3: Systematic differential testing with KnowledgeGraph typed
        edge updates, negative-knowledge recording on disproof, and AG-12 escalation on inconsistency.
        """
        from nexus.memory import ThreeLayerMemory
        from nexus.vulnerability_intelligence import evaluate_differential_comparison

        diff = evaluate_differential_comparison(
            baseline, test_case, comparison_type=comparison_type, benign_control=benign_control
        )
        ep_node = f"ep:{endpoint}"
        vc_node = f"vc:{vuln_class}"
        self.kg.upsert_node(ep_node, "Endpoint", endpoint, {"endpoint": endpoint})
        self.kg.upsert_node(vc_node, "Hypothesis", f"{vuln_class} on {endpoint}", {"vuln_class": vuln_class})

        disproved = diff["verdict"] in ("CONTROL_ENFORCED", "AUTHORIZATION_ENFORCED", "STATE_CONTROL_ENFORCED", "REJECTED_MATCHES_BENIGN_CONTROL")
        if disproved:
            self.kg.add_typed_edge(
                ep_node, "VALIDATES", vc_node,
                epistemic_type="OBSERVED", confidence=0.9,
                provenance=f"differential:{comparison_type}:{diff['verdict']}",
                disproved=True,
            )
            self.record_negative_knowledge(
                kind="disproved_hypothesis",
                subject_id=hypothesis_id or f"{vuln_class}:{endpoint}",
                endpoint=endpoint,
                reason=diff["explanation"],
                agent_name="UnifiedBrain:DifferentialEngine",
                counterevidence_refs=[f"diff:{comparison_type}:{diff['verdict']}"],
                methodology_id=vuln_class,
                memory_path=memory_path,
            )
            ThreeLayerMemory.record_technique_outcome(
                technique=f"{vuln_class}_{comparison_type}",
                false_positive=(diff["verdict"] == "REJECTED_MATCHES_BENIGN_CONTROL"),
                failure_reason=diff["verdict"],
                memory_path=memory_path,
            )
            next_action = "STOP_TESTING_DISPROVED_CONTROL"
        elif diff["inconsistency_detected"]:
            self.kg.add_typed_edge(
                ep_node, "AFFECTS", vc_node,
                epistemic_type="OBSERVED", confidence=0.82,
                provenance=f"differential:{comparison_type}:{diff['verdict']}",
                disproved=False,
            )
            next_action = "ESCALATE_AG12_INDEPENDENT_VERIFICATION"
        else:
            self.kg.add_typed_edge(
                ep_node, "CORRELATES_WITH", vc_node,
                epistemic_type="HYPOTHETICAL", confidence=0.45,
                provenance=f"differential:{comparison_type}:{diff['verdict']}",
                disproved=False,
            )
            next_action = "COLLECT_DISAMBIGUATING_EVIDENCE"

        self.record_decision(
            stage="DIFFERENTIAL_EVALUATION",
            question=f"Does {endpoint} exhibit a real {vuln_class} boundary inconsistency under {comparison_type}?",
            selected_action=next_action,
            reason_for_selection=diff["explanation"],
            known_facts=[f"endpoint={endpoint}", f"comparison={comparison_type}", f"verdict={diff['verdict']}"],
            alternative_actions=["ESCALATE_AG12_INDEPENDENT_VERIFICATION", "COLLECT_DISAMBIGUATING_EVIDENCE", "STOP_TESTING_DISPROVED_CONTROL"],
            expected_evidence=[f"differential:{comparison_type}"],
            risk_assessment="LOW — controlled differential comparison.",
            budget_allocation={},
            result=diff["verdict"],
            next_action=next_action,
            agent_name="UnifiedBrain:DifferentialEngine",
        )
        return {
            **diff,
            "endpoint": endpoint,
            "vuln_class": vuln_class,
            "hypothesis_id": hypothesis_id,
            "disproved": disproved,
            "ag12_verification_required": bool(diff["inconsistency_detected"]),
            "next_action": next_action,
        }

    def manage_hypothesis_lifecycle(
        self,
        action: str,
        *,
        hypotheses: list[dict[str, Any]] | None = None,
        target_id: str = "",
        new_evidence: str = "",
        max_age_hours: float = 24.0,
    ) -> dict[str, Any]:
        """
        Phase 4.4.2: Full hypothesis lifecycle operations:
          - `merge`: deduplicates hypotheses sharing root cause + endpoint, combining evidence
          - `expire_stale`: marks old unresolved hypotheses EXPIRED without deleting history
          - `resurrect`: revives a REJECTED/DISPROVED/EXPIRED hypothesis ONLY when concrete new evidence arrives
          - `evaluate_alternatives`: enumerates benign alternative explanations for ambiguous observations
        Never converts confidence into a confirmed finding.
        """
        act = str(action or "").strip().lower()
        hyps = [dict(h) for h in (hypotheses if hypotheses is not None else self.kg.get_hypotheses())]

        if act == "merge":
            merged_map: dict[tuple[str, str], dict[str, Any]] = {}
            merged_count = 0
            for h in hyps:
                key = (
                    str(h.get("endpoint") or "/").strip().lower(),
                    str(h.get("vuln_class") or h.get("security_concept") or "").strip().lower(),
                )
                if key not in merged_map:
                    merged_map[key] = dict(h)
                    merged_map[key]["merged_from"] = [h.get("hypothesis_id") or h.get("id") or ""]
                else:
                    merged_count += 1
                    base = merged_map[key]
                    base["supporting"] = list(dict.fromkeys(list(base.get("supporting") or []) + list(h.get("supporting") or [])))
                    base["contradicting"] = list(dict.fromkeys(list(base.get("contradicting") or []) + list(h.get("contradicting") or [])))
                    base["merged_from"].append(h.get("hypothesis_id") or h.get("id") or "")
            return {"action": "merge", "original_count": len(hyps), "merged_count": merged_count, "hypotheses": list(merged_map.values())}

        if act == "expire_stale":
            now_dt = datetime.now(timezone.utc)
            expired_ids: list[str] = []
            for h in hyps:
                st = str(h.get("status") or "").upper()
                if st in ("CONFIRMED", "VERIFIED", "REJECTED", "DISPROVED", "EXPIRED"):
                    continue
                ts = str(h.get("updated_at") or h.get("created_at") or "")
                if ts:
                    try:
                        age_h = (now_dt - datetime.fromisoformat(ts.replace("Z", "+00:00"))).total_seconds() / 3600.0
                        if age_h >= float(max_age_hours):
                            h["status"] = "EXPIRED"
                            expired_ids.append(str(h.get("hypothesis_id") or h.get("id") or ""))
                    except Exception:
                        pass
            return {"action": "expire_stale", "expired_count": len(expired_ids), "expired_ids": expired_ids, "hypotheses": hyps}

        if act == "resurrect":
            if not str(new_evidence or "").strip():
                return {"action": "resurrect", "resurrected": False, "reason": "new_concrete_evidence_required"}
            resurrected: list[str] = []
            for h in hyps:
                hid = str(h.get("hypothesis_id") or h.get("id") or "")
                if target_id and hid != target_id:
                    continue
                if str(h.get("status") or "").upper() in ("REJECTED", "DISPROVED", "EXPIRED"):
                    h["status"] = "RESURRECTED_NEEDS_VERIFICATION"
                    sup = list(h.get("supporting") or [])
                    sup.append(f"new_evidence:{new_evidence[:180]}")
                    h["supporting"] = sup
                    h["confirmed_finding"] = False
                    resurrected.append(hid)
            return {"action": "resurrect", "resurrected": bool(resurrected), "resurrected_ids": resurrected, "hypotheses": hyps}

        if act == "evaluate_alternatives":
            evaluated = []
            for h in hyps:
                sup_n = len(h.get("supporting") or [])
                con_n = len(h.get("contradicting") or [])
                alts = list(h.get("alternative_explanations") or [])
                if not alts:
                    alts = [
                        "Endpoint is intentionally public or returns default fallback content",
                        "Observed anomaly is caused by transient upstream/proxy/WAF behavior",
                    ]
                verdict = "REJECT_UNSUPPORTED" if (con_n > sup_n or sup_n == 0) else "INVESTIGATE_WITH_CONTROL"
                evaluated.append({
                    "hypothesis_id": h.get("hypothesis_id") or h.get("id") or "",
                    "supporting_count": sup_n,
                    "contradicting_count": con_n,
                    "alternative_explanations": alts,
                    "decision": verdict,
                    "confirmed_finding": False,
                })
            return {"action": "evaluate_alternatives", "evaluated": evaluated}

        return {"action": act, "error": "unsupported_hypothesis_action"}

    def prioritize_security_questions(
        self,
        *,
        candidates: list[dict[str, Any]],
        budget_ratio: float = 1.0,
    ) -> dict[str, Any]:
        """
        Phase 4.4.2 + Section 11: Transparent 9-factor Expected Information Gain (EIG)
        decision engine answering the 10 senior-researcher questions with an auditable score.
        """
        import math as _math

        def _safe_unit(val: Any, default: float) -> float:
            if val is None or isinstance(val, bool):
                return default
            try:
                f = float(val)
            except (TypeError, ValueError):
                return default
            if not _math.isfinite(f):
                return default
            return max(0.0, min(1.0, f))

        ranked: list[dict[str, Any]] = []
        for idx, c in enumerate(candidates or []):
            if not isinstance(c, dict):
                continue
            ev_s = _safe_unit(c.get("evidence_strength"), 0.5)
            crit = _safe_unit(c.get("asset_criticality"), 0.6)
            app = _safe_unit(c.get("vulnerability_applicability"), 0.6)
            imp = _safe_unit(c.get("potential_impact"), 0.6)
            prereq = 1.0 if c.get("prerequisites_met", True) else 0.45
            cost = _safe_unit(c.get("investigation_cost"), 0.3)
            risk = _safe_unit(c.get("testing_risk"), 0.2)
            dup_p = _safe_unit(c.get("duplicate_probability"), 0.0)
            eig = _safe_unit(c.get("expected_information_gain"), 0.7)

            # Respect negative knowledge (raise duplicate penalty if already disproved)
            ep = str(c.get("endpoint") or "/")
            vc = str(c.get("vuln_class") or c.get("methodology_id") or "")
            if self._is_disproved_endpoint_methodology(ep, vc):
                dup_p = max(dup_p, 0.9)

            score = round(
                max(
                    0.0,
                    min(
                        100.0,
                        (18.0 * ev_s)
                        + (16.0 * crit)
                        + (15.0 * app)
                        + (18.0 * imp)
                        + (10.0 * prereq)
                        + (18.0 * eig)
                        - (12.0 * cost)
                        - (14.0 * risk)
                        - (25.0 * dup_p),
                    ),
                ),
                2,
            )
            ranked.append({
                "rank_index": idx,
                "question": str(c.get("question") or f"Does {ep} enforce controls against {vc}?"),
                "endpoint": ep,
                "vuln_class": vc,
                "recommended_technique": str(c.get("technique") or "harmless_differential_check"),
                "assigned_specialist": str(c.get("specialist_id") or "AG-04"),
                "least_intrusive_test": str(c.get("least_intrusive_test") or "Controlled read-only differential probe"),
                "confirming_evidence": str(c.get("confirming_evidence") or "Deterministic differential bypassing expected boundary"),
                "rejecting_evidence": str(c.get("rejecting_evidence") or "401/403 enforcement or identical benign-control response"),
                "priority_score": score,
                "factors": {
                    "evidence_strength": ev_s, "asset_criticality": crit, "vulnerability_applicability": app,
                    "potential_impact": imp, "prerequisites_met": bool(c.get("prerequisites_met", True)),
                    "investigation_cost": cost, "testing_risk": risk, "duplicate_probability": dup_p,
                    "expected_information_gain": eig,
                },
            })

        ranked.sort(key=lambda x: -x["priority_score"])
        top = ranked[0] if ranked else None
        self.record_decision(
            stage="EIG_QUESTION_PRIORITIZATION",
            question=f"Which of {len(ranked)} unresolved security questions yields the highest expected information gain?",
            selected_action=(top["question"][:120] if top else "none"),
            reason_for_selection=(
                f"Selected highest auditable EIG score ({top['priority_score']}/100) for {top['assigned_specialist']}."
                if top else "No unresolved questions."
            ),
            alternative_actions=[r["question"][:80] for r in ranked[:5]],
            expected_evidence=[top["confirming_evidence"]] if top else [],
            risk_assessment=f"LOW — least intrusive test selected: {top['least_intrusive_test']}" if top else "LOW",
            budget_allocation={"budget_ratio": round(budget_ratio, 2)},
            result=f"top_score={top['priority_score']}" if top else "empty",
            next_action=f"Execute {top['recommended_technique']} via {top['assigned_specialist']}" if top else "complete",
            agent_name="UnifiedBrain:DecisionEngine",
        )
        return {
            "total_evaluated": len(ranked),
            "highest_value_question": top,
            "ranked_questions": ranked,
        }

    def synthesize_and_score_attack_paths(
        self,
        *,
        weakness_links: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """
        Phase 4.4.3: Construct typed KnowledgeGraph attack paths from related weaknesses,
        score each path using grounded multi-factor scoring (preferring strong evidence &
        fewer assumptions), persist to `nexus_attack_paths`, and NEVER auto-confirm.
        """
        from nexus.vulnerability_intelligence import VULNERABILITY_KNOWLEDGE_CATALOG

        paths_out: list[dict[str, Any]] = []
        n = len(weakness_links or [])
        for i in range(n):
            a = weakness_links[i]
            vc_a = str(a.get("vuln_class") or "").strip().lower()
            meta_a = VULNERABILITY_KNOWLEDGE_CATALOG.get(vc_a) or {}
            chain_targets = set(meta_a.get("chaining_opportunities") or [])
            for j in range(n):
                if i == j:
                    continue
                b = weakness_links[j]
                vc_b = str(b.get("vuln_class") or "").strip().lower()
                if vc_b not in chain_targets and not a.get("explicit_links_to") == b.get("id"):
                    continue
                ev_strength = round((float(a.get("evidence_strength", 0.6)) + float(b.get("evidence_strength", 0.6))) / 2.0, 3)
                verified_cnt = int(bool(a.get("verified"))) + int(bool(b.get("verified")))
                unverified_assump = max(0, (2 - verified_cnt) + int(a.get("assumptions", 0)) + int(b.get("assumptions", 0)))
                scored = self.kg.score_attack_path(
                    evidence_strength=ev_strength,
                    unverified_assumptions=unverified_assump,
                    required_privilege_level=str(a.get("required_privilege", "none")),
                    exploit_prerequisites_met=bool(a.get("prerequisites_met", True) and b.get("prerequisites_met", True)),
                    potential_impact=float(b.get("impact", 0.85)),
                    reachability=float(a.get("reachability", 0.8)),
                    reproducibility=float(a.get("reproducibility", 0.75)),
                    testing_risk=float(max(a.get("testing_risk", 0.2), b.get("testing_risk", 0.2))),
                    verified_links=verified_cnt,
                    total_links=2,
                )
                pid = f"AP-{vc_a[:12]}-{vc_b[:12]}-{i}{j}".upper()
                src_n = f"vuln:{a.get('id') or vc_a}"
                dst_n = f"vuln:{b.get('id') or vc_b}"
                self.kg.upsert_node(src_n, "Vulnerability", f"{vc_a} @ {a.get('endpoint', '/')}", a)
                self.kg.upsert_node(dst_n, "Vulnerability", f"{vc_b} @ {b.get('endpoint', '/')}", b)
                edge_type = "VERIFIED_IMPACT" if verified_cnt == 2 and unverified_assump == 0 else ("INFERRED" if verified_cnt == 1 else "HYPOTHETICAL")
                self.kg.add_typed_edge(
                    src_n, "CHAINS_TO", dst_n,
                    epistemic_type=edge_type,
                    confidence=round(scored["score"] / 100.0, 3),
                    provenance=f"attack_path:{pid}",
                )
                ap_record = {
                    "path_id": pid,
                    "title": f"{vc_a} ({a.get('endpoint', '/')}) -> {vc_b} ({b.get('endpoint', '/')})",
                    "entry_point": str(a.get("endpoint") or "/"),
                    "initial_weakness": vc_a,
                    "subsequent_weakness": vc_b,
                    "prerequisites": f"unverified_assumptions={unverified_assump}",
                    "relationship": f"CHAINS_TO ({edge_type})",
                    "validation_status": scored["epistemic_status"],
                    "impact_description": f"Chained {vc_a} enabling {vc_b}",
                    "business_consequence": "Elevated combined security boundary exposure (requires AG-12 verification)",
                    "attack_path_risk_score": scored["score"],
                    "confidence": "High" if scored["score"] >= 70 else ("Medium" if scored["score"] >= 45 else "Low"),
                    "evidence_refs": list(a.get("evidence_refs") or []) + list(b.get("evidence_refs") or []),
                    "remediation": f"Remediate both {vc_a} and {vc_b} to break the attack chain.",
                }
                self.kg.upsert_attack_path(ap_record)
                paths_out.append({**ap_record, "scoring": scored, "confirmed_finding": False})

        paths_out.sort(key=lambda x: -float(x["attack_path_risk_score"]))
        return {"paths_count": len(paths_out), "attack_paths": paths_out, "confirmed_findings": 0}

    def recursive_scope_aware_discovery(
        self,
        discovered_items: list[dict[str, Any]],
        *,
        seen_urls: set[str] | None = None,
    ) -> dict[str, Any]:
        """
        Phase 4.4.6: Validate EVERY newly discovered asset/endpoint against ScopeManifest
        BEFORE adding to KnowledgeGraph or generating hypotheses. Prevents out-of-scope
        expansion and rediscovery loops.
        """
        from enterprise.safety import is_in_scope
        from nexus.vulnerability_intelligence import query_vulnerability_knowledge

        seen = set(seen_urls or set())
        accepted: list[dict[str, Any]] = []
        blocked_oos: list[dict[str, Any]] = []
        deduped: list[str] = []
        generated_hypotheses: list[dict[str, Any]] = []

        for item in (discovered_items or []):
            url = str(item.get("url") or "").strip()
            ep = str(item.get("endpoint") or "/").strip()
            full_target = url if url.startswith(("http://", "https://")) else f"{self.manifest.seed_url.rstrip('/')}/{ep.lstrip('/')}"
            norm = full_target.split("#")[0].rstrip("/")
            if norm in seen:
                deduped.append(norm)
                continue
            seen.add(norm)
            ok, why = is_in_scope(norm, self.manifest)
            if not ok:
                blocked_oos.append({"target": norm, "reason": why})
                continue
            accepted.append({"target": norm, "endpoint": ep, "source": item.get("source") or "recursive_discovery"})
            ep_node = f"ep:{ep}"
            self.kg.upsert_node(ep_node, "Endpoint", ep, {"url": norm, "source": item.get("source") or "recursive_discovery"})
            self.kg.add_typed_edge(
                f"app:{self.manifest.primary_domain}", "EXPOSES", ep_node,
                epistemic_type="OBSERVED", confidence=0.95,
                provenance=str(item.get("source") or "recursive_discovery"),
            )
            vk = query_vulnerability_knowledge(endpoints=[ep], signals=str(item.get("signals") or ep), limit=2)
            for m in (vk.get("matches") or []):
                generated_hypotheses.append({
                    "endpoint": ep,
                    "vuln_class": m["vuln_class"],
                    "specialist_id": m["specialist_id"],
                    "methodologies": m["recommended_methodologies"],
                    "confirmed_finding": False,
                })

        return {
            "accepted_in_scope": accepted,
            "blocked_out_of_scope": blocked_oos,
            "deduped_loops_prevented": len(deduped),
            "generated_hypotheses": generated_hypotheses,
            "seen_urls_count": len(seen),
        }

    def investigate_with_dual_knowledge(
        self,
        *,
        signals: str,
        endpoints: list[str] | None = None,
        technologies: list[str] | None = None,
        domain: str = "",
        platform: str = "",
        specialist_id: str = "",
        limit_per_source: int = 3,
        db_path: Path | None = None,
        commercial_safe_only: bool = False,
    ) -> dict[str, Any]:
        """
        Phase 8 Dual-Source Cybersecurity Brain Integration (RedStack Vault + HackTricks).
        Retrieves relevant knowledge from both preserved sources, compares them,
        projects relationships into STRIX's EXISTING KnowledgeGraph, enforces fail-closed
        safety policy on restricted techniques, updates methodology & specialist selection,
        and generates testable (never auto-confirmed) hypotheses with auditable DecisionRecords.
        """
        from nexus.dual_knowledge_brain import (
            DUAL_KB_DB,
            compare_sources_for_topic,
            evaluate_knowledge_execution_policy,
            query_dual_knowledge,
            read_local_source_section,
            resolve_canonical_methodologies,
            select_specialist_for_topic,
        )
        from nexus.vulnerability_intelligence import query_vulnerability_knowledge

        eff_db = db_path or DUAL_KB_DB
        q_parts = [str(signals or "").strip()]
        if technologies:
            q_parts.extend(str(t) for t in technologies[:4])
        if endpoints:
            q_parts.extend(str(e) for e in endpoints[:2])
        topic = " ".join(p for p in q_parts if p).strip() or "web authorization"

        if commercial_safe_only:
            cs_q = query_dual_knowledge(
                topic,
                source="commercial_safe",
                domain=domain,
                platform=platform,
                limit=max(2, limit_per_source * 2),
                commercial_safe_only=True,
                db_path=eff_db,
            )
            combined_records = list(cs_q.get("results") or [])
            cmp_res = {
                "topic": topic,
                "commercial_safe_only": True,
                "hacktricks_results": [],
                "redstack_results": [],
                "commercial_safe_results": combined_records,
                "correlations": [],
                "conflicts": [],
            }
        else:
            cmp_res = compare_sources_for_topic(topic, limit_per_source=limit_per_source, db_path=eff_db)
            os_q = query_dual_knowledge(
                topic,
                source="commercial_safe",
                domain=domain,
                platform=platform,
                limit=max(1, limit_per_source),
                commercial_safe_only=True,
                db_path=eff_db,
            )
            os_recs = list(os_q.get("results") or [])
            cmp_res["open_standard_results"] = os_recs
            combined_records = list(cmp_res.get("hacktricks_results") or []) + list(cmp_res.get("redstack_results") or []) + os_recs
        ontology = query_vulnerability_knowledge(
            signals=signals, domain=domain, technologies=technologies, endpoints=endpoints, limit=5,
        )
        ep_primary = str((endpoints or ["/"])[0])
        graph_nodes = 0
        graph_edges = 0
        raw_methodologies: list[str] = []
        blocked_high_impact: list[dict[str, Any]] = []
        hypotheses_out: list[dict[str, Any]] = []
        why_relevant_list: list[str] = []
        deep_sections: list[dict[str, Any]] = []

        ontology_spec = (ontology.get("matches") or [{}])[0].get("specialist_id") or "AG-04"
        for m in (ontology.get("matches") or [])[:4]:
            for mid in (m.get("recommended_methodologies") or []):
                if mid not in raw_methodologies:
                    raw_methodologies.append(mid)

        dom_compat = {
            "api": {"api", "web"},
            "web": {"web", "api"},
            "cloud": {"cloud", "container_k8s"},
            "identity_ad": {"active_directory", "network"},
            "active_directory": {"active_directory", "network"},
            "binary": {"binary_re"},
            "binary_re": {"binary_re"},
            "mobile": {"mobile", "api"},
        }.get(str(domain or "").strip().lower(), set())

        # Only accept Dual-KB methodologies from high-relevance, domain-compatible hits (prevent noisy spillover!)
        for idx, rec in enumerate(combined_records):
            pol = evaluate_knowledge_execution_policy(rec, requested_action="active_probe")
            if rec.get("safety_classification") == "high_impact_restricted_reference":
                blocked_high_impact.append({
                    "knowledge_id": rec["knowledge_id"],
                    "title": rec["normalized_title"],
                    "source_id": rec["source_id"],
                    "policy_decision": pol["policy_decision"],
                    "reason": pol["reason"],
                })
            rec_dom = str(rec.get("security_domain") or "").lower()
            dom_ok = (not dom_compat) or (rec_dom in dom_compat)
            if dom_ok and (float(rec.get("relevance_score", 0.0)) >= 0.65 or int(rec.get("title_anchor_hits", 0)) >= 1):
                for mid in (rec.get("testing_methodology") or []):
                    if mid not in raw_methodologies:
                        raw_methodologies.append(mid)

        # Phase 4.5 (Phase 3): Resolve strictly to canonical existing 180 STRIX methodology IDs
        meth_res = resolve_canonical_methodologies(raw_methodologies, source_context="unified_brain_dual_kb")
        selected_methodologies = meth_res["canonical_methodology_ids"]

        # Phase 4.5 (Phase 4): Route accurately to STRIX's real 16-team / 62-agent specialist registry
        if specialist_id:
            spec_info = select_specialist_for_topic(
                signals=signals, domain=domain, technologies=technologies, endpoints=endpoints,
                ontology_specialist=specialist_id, canonical_methodologies=selected_methodologies,
            )
            recommended_specialist = specialist_id
        else:
            spec_info = select_specialist_for_topic(
                signals=signals, domain=domain, technologies=technologies, endpoints=endpoints,
                ontology_specialist=ontology_spec, canonical_methodologies=selected_methodologies,
            )
            recommended_specialist = spec_info["specialist_id"]

        for idx, rec in enumerate(combined_records):
            pol = evaluate_knowledge_execution_policy(rec, requested_action="active_probe")
            hid = f"HYP-DKB-{hashlib.sha256((ep_primary + rec['knowledge_id']).encode('utf-8')).hexdigest()[:10].upper()}"
            links_in_rec = rec.get("graph_relationships") or []
            proj = self.kg.link_dual_knowledge_record(
                rec,
                hypothesis_id=hid,
                endpoint=ep_primary,
                cross_source_links=[
                    {"target_id": lnk.get("target_kid", ""), "relation": lnk.get("relation", "related_to"), "similarity": lnk.get("similarity", 0.7), "reason": lnk.get("reason", "")}
                    for lnk in links_in_rec
                ],
            )
            graph_nodes += proj["nodes_added"]
            graph_edges += proj["edges_added"]
            why_relevant_list.append(f"[{rec['source_id']}] {rec['normalized_title']}: {rec.get('why_relevant', '')}")

            # Phase 4.5 (Phase 5): Read deeper Layer-A section context for top match per source (read-only)
            if len(deep_sections) < 2 and eff_db == DUAL_KB_DB:
                sec = read_local_source_section(
                    knowledge_id=rec["knowledge_id"],
                    section_query=topic,
                    max_chars=900,
                    db_path=eff_db,
                )
                if sec.get("ok") and sec.get("sections"):
                    deep_sections.append({
                        "knowledge_id": rec["knowledge_id"],
                        "source_id": rec["source_id"],
                        "source_file": rec.get("source_file", ""),
                        "attribution": rec.get("attribution", ""),
                        "license_classification": rec.get("license_classification", ""),
                        "sections": sec["sections"][:1],
                    })

            if idx < 4:
                rec_canon = resolve_canonical_methodologies(rec.get("testing_methodology") or [], source_context=rec["source_id"])
                hypotheses_out.append({
                    "hypothesis_id": hid,
                    "endpoint": ep_primary,
                    "vuln_class": rec.get("vulnerability_class") or ((ontology.get("matches") or [{}])[0].get("vuln_class") or "security_review"),
                    "supporting_knowledge_id": rec["knowledge_id"],
                    "source_id": rec["source_id"],
                    "source_url": rec.get("source_url", ""),
                    "attribution": rec.get("attribution", ""),
                    "prerequisites": rec.get("prerequisites") or "Verify target authorization scope and live preconditions first.",
                    "verification_requirements": rec.get("verification_requirements", ""),
                    "recommended_specialist": recommended_specialist,
                    "recommended_methodologies": rec_canon["canonical_methodology_ids"] or selected_methodologies[:3],
                    "source_terminology": rec.get("testing_methodology") or [],
                    "safety_classification": rec.get("safety_classification", ""),
                    "execution_policy": pol["policy_decision"],
                    "confirmed_finding": False,  # Knowledge NEVER auto-confirms findings
                })

        self.record_decision(
            stage="DUAL_KNOWLEDGE_INVESTIGATION",
            question=f"Which RedStack Vault & HackTricks techniques refine investigation of '{topic[:90]}' on {ep_primary}?",
            selected_action=f"assign={recommended_specialist}; methodologies={','.join(selected_methodologies[:6]) or 'default'}",
            reason_for_selection=f"{spec_info['routing_reason']} | " + ("; ".join(why_relevant_list[:2]) or "Matched dual-source cybersecurity knowledge"),
            known_facts=[
                f"endpoint={ep_primary}",
                f"redstack_hits={cmp_res.get('redstack_count', 0)}",
                f"hacktricks_hits={cmp_res.get('hacktricks_count', 0)}",
                f"canonical_methodologies={len(selected_methodologies)}",
                f"unmapped_methodologies={len(meth_res['unmapped_methodologies'])}",
                f"deep_sections_read={len(deep_sections)}",
                f"conflicts_detected={len(cmp_res.get('conflicts_detected') or [])}",
                f"blocked_high_impact={len(blocked_high_impact)}",
                f"graph_linked={graph_nodes}n/{graph_edges}e",
            ],
            hypotheses=[h["hypothesis_id"] for h in hypotheses_out],
            expected_evidence=["Scoped differential HTTP/control evidence + AG-12 independent verification"],
            evidence_refs=[r["knowledge_id"] for r in combined_records[:6]],
            agent_name=recommended_specialist,
        )
        return {
            "topic": topic,
            "endpoint": ep_primary,
            "sources_compared": {
                "redstack_count": cmp_res.get("redstack_count", 0),
                "hacktricks_count": cmp_res.get("hacktricks_count", 0),
                "open_standard_count": len(cmp_res.get("open_standard_results") or []),
                "open_standard_sources": sorted({str(r.get("source_id") or "") for r in (cmp_res.get("open_standard_results") or []) if r.get("source_id")}),
                "conflicts_detected": cmp_res.get("conflicts_detected") or [],
                "shared_tools": cmp_res.get("shared_tools") or [],
            },
            "recommended_specialist": recommended_specialist,
            "specialist_routing": spec_info,
            "selected_methodologies": selected_methodologies[:10],
            "methodology_resolution": meth_res,
            "deep_section_context": deep_sections,
            "knowledge_backed_hypotheses": hypotheses_out,
            "blocked_high_impact_references": blocked_high_impact,
            "graph_integration": {"nodes_added": graph_nodes, "edges_added": graph_edges},
            "why_relevant": why_relevant_list[:6],
            "confirmed_findings": 0,
            "policy_notice": "Retrieved external knowledge generates testable hypotheses only; AG-12 independent verification required.",
        }

    def record_dual_knowledge_outcome(
        self,
        *,
        knowledge_id: str,
        outcome_type: str,
        ag12_verified: bool = False,
        source_id: str = "",
        vuln_class: str = "",
        methodology_id: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        """Phase 4.5 (Phase 6): Record AG-12-gated outcome feedback to refine Dual-KB ranking."""
        from nexus.dual_knowledge_brain import record_knowledge_outcome
        res = record_knowledge_outcome(
            knowledge_id=knowledge_id,
            outcome_type=outcome_type,
            ag12_verified=ag12_verified,
            source_id=source_id,
            vuln_class=vuln_class,
            methodology_id=methodology_id,
            notes=notes,
        )
        self.record_decision(
            stage="KNOWLEDGE_OUTCOME_FEEDBACK",
            question=f"Update Dual-KB ranking for {knowledge_id} from outcome '{outcome_type}'?",
            selected_action=f"recorded={res.get('recorded')} delta={res.get('delta_applied', 0.0)}",
            reason_for_selection=str(res.get("reason") or f"Applied outcome weight for {outcome_type} (ag12_verified={ag12_verified})"),
            evidence_refs=[knowledge_id],
            agent_name="UnifiedBrain",
        )
        return res

    def propose_knowledge_backed_attack_chains(
        self,
        *,
        topic: str,
        observed_weaknesses: list[dict[str, Any]],
        db_path: Path | None = None,
    ) -> dict[str, Any]:
        """
        Phase 10: Combine RedStack attack-chain references with HackTricks technical
        knowledge and STRIX's grounded attack-path scorer. Every chain starts as an
        evidence-scored hypothesis and NEVER auto-executes or auto-confirms.
        """
        from nexus.dual_knowledge_brain import DUAL_KB_DB, get_attack_chain_context

        eff_db = db_path or DUAL_KB_DB
        ctx = get_attack_chain_context(topic, limit=3, db_path=eff_db)
        scored_paths = self.synthesize_and_score_attack_paths(weakness_links=observed_weaknesses)
        for rec in (ctx.get("attack_chain_references") or [])[:3]:
            self.kg.link_dual_knowledge_record(rec)
        return {
            "topic": topic,
            "redstack_chain_references": [
                {
                    "knowledge_id": r["knowledge_id"],
                    "title": r["normalized_title"],
                    "source_url": r["source_url"],
                    "safety_classification": r["safety_classification"],
                    "attribution": r["attribution"],
                }
                for r in (ctx.get("attack_chain_references") or [])
            ],
            "hacktricks_technical_context": [
                {
                    "knowledge_id": r["knowledge_id"],
                    "title": r["normalized_title"],
                    "source_url": r["source_url"],
                    "attribution": r["attribution"],
                }
                for r in (ctx.get("supporting_hacktricks_knowledge") or [])
            ],
            "grounded_attack_paths": scored_paths.get("attack_paths") or [],
            "confirmed_findings": 0,
            "policy_notice": "Attack-chain knowledge informs stage-by-stage scoped verification only; never auto-executes or auto-confirms.",
        }

    def execute_controlled_security_validation(
        self,
        *,
        topic: str,
        target_url: str,
        hypothesis_class: str = "general",
        method: str = "GET",
        headers: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        body: Any = None,
        baseline_url: str = "",
        baseline_method: str = "GET",
        baseline_headers: dict[str, Any] | None = None,
        baseline_params: dict[str, Any] | None = None,
        baseline_body: Any = None,
        expected_secure_behavior: str = "",
        marker: str = "",
        evidence_indicators: list[str] | None = None,
        contradiction_indicators: list[str] | None = None,
        specialist_id: str = "",
        methodology_id: str = "",
        required_tool: str = "http_client",
        allowed_hosts: set[str] | list[str] | None = None,
        allow_local_fixture_only: bool = True,
        untrusted_reference_content: str = "",
        auto_execute_reference: bool = False,
        run_independent_verification: bool = True,
        verifier_agent: str = "AG-12-Verification-Specialist",
        cwe: str = "",
        severity: str = "medium",
        security_impact: str = "",
        reproduction_instructions: str = "",
        timeout: float = 8.0,
        new_evidence_available: bool = False,
        extra_verifier_check: Any = None,
        initial_confidence: float = 0.55,
    ) -> dict[str, Any]:
        """
        Phase 4.7 Controlled Security Validation & Execution Evidence Orchestrator.

        Connects existing STRIX components end-to-end:
          Hypothesis -> Dual-KB & Methodology -> Specialist Registry (62 agents) ->
          Tool & Prerequisite Check -> Scope & Untrusted-Content Guard ->
          Deduplication -> Controlled HTTP Execution -> Behavioral Response Analysis ->
          Adaptive Hypothesis Update -> Independent AG-12 Verification ->
          Real Specialist Execution Audit & KnowledgeGraph Persistence.
        """
        import shutil as _shutil
        import time as _time
        import urllib.parse as _urlparse

        from nexus.execution_intelligence import (
            analyze_response_behavior,
            collect_controlled_http_response,
            validate_untrusted_content_policy,
        )
        from nexus.finding_accuracy import IndependentVerificationGuard
        from nexus.methodology_catalog import METHODOLOGY_BY_ID
        from nexus.specialist_registry import SPECIALIST_REGISTRY_BY_ID

        t0 = _time.monotonic()
        parsed_target = _urlparse.urlsplit(str(target_url or ""))
        endpoint_path = parsed_target.path or "/"
        test_sig = hashlib.sha256(
            json.dumps(
                {
                    "url": str(target_url or ""),
                    "method": str(method or "GET").upper(),
                    "params": sorted((str(k), str(v)) for k, v in (params or {}).items()),
                    "body": str(body or "")[:256],
                    "marker": str(marker or ""),
                    "hypothesis_class": str(hypothesis_class or "general").lower(),
                },
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()[:16]

        # Step 1 & 2: Retrieve Dual-KB context, specialist from existing 62-agent registry, and canonical methodology
        dual_ctx: dict[str, Any] = {}
        try:
            dual_ctx = self.investigate_with_dual_knowledge(
                signals=topic,
                endpoints=[endpoint_path] if endpoint_path else None,
                limit_per_source=2,
                include_deep_sections=False,
            )
        except Exception:
            dual_ctx = {}

        class_spec_map = {
            "sqli": "AG-11-A",
            "xss": "AG-05",
            "bola": "AG-08-A",
            "idor": "AG-08-A",
            "jwt": "AG-07-C",
            "ssrf": "AG-11-C",
            "command_handling": "AG-11-B",
            "file_upload": "AG-04-B",
            "business_logic": "AG-09-A",
        }
        hclass_key = str(hypothesis_class or "").lower()
        resolved_spec_id = str(
            specialist_id
            or class_spec_map.get(hclass_key, "")
            or dual_ctx.get("recommended_specialist")
            or "AG-06"
        ).strip()
        if resolved_spec_id not in SPECIALIST_REGISTRY_BY_ID:
            resolved_spec_id = "AG-06"
        spec_meta = SPECIALIST_REGISTRY_BY_ID.get(resolved_spec_id, {})
        spec_name = str(spec_meta.get("agent_name") or spec_meta.get("name") or resolved_spec_id)
        spec_specialty = str(spec_meta.get("specialty") or hypothesis_class)

        cand_meths = list(dual_ctx.get("selected_methodologies") or [])
        class_meth_map = {
            "sqli": "sql_injection",
            "xss": "reflected_xss",
            "bola": "bola_idor",
            "idor": "bola_idor",
            "jwt": "jwt_validation",
            "ssrf": "ssrf_assessment",
            "command_handling": "command_injection_detection",
            "file_upload": "file_upload_security",
            "business_logic": "business_logic",
        }
        resolved_meth_id = str(
            methodology_id
            or class_meth_map.get(hclass_key, "")
            or (cand_meths[0] if cand_meths else "")
        ).strip()
        if resolved_meth_id and resolved_meth_id not in METHODOLOGY_BY_ID:
            resolved_meth_id = cand_meths[0] if cand_meths and cand_meths[0] in METHODOLOGY_BY_ID else ""
        if not resolved_meth_id:
            mapped = class_meth_map.get(hclass_key, "")
            if mapped in METHODOLOGY_BY_ID:
                resolved_meth_id = mapped
            else:
                resolved_meth_id = next(iter(METHODOLOGY_BY_ID.keys()), "endpoint_discovery")
        meth_meta = METHODOLOGY_BY_ID.get(resolved_meth_id, {})
        meth_label = str(meth_meta.get("label") or meth_meta.get("name") or resolved_meth_id)

        hyp_id = f"HYP-P47-{test_sig[:10].upper()}"
        finding_id = f"FND-P47-{test_sig[:10].upper()}"
        dedup_key = f"{endpoint_path}::{resolved_meth_id}::{str(hypothesis_class).lower()}::{test_sig}"

        # Load prior executions to prevent repeating identical tests without new information
        exec_log: list[dict[str, Any]] = list(self._load_run_ds("phase47_specialist_executions", []) or [])
        if not new_evidence_available:
            for prev in reversed(exec_log):
                if prev.get("dedup_key") == dedup_key and prev.get("executed"):
                    return {
                        "hypothesis_id": prev.get("hypothesis_id", hyp_id),
                        "finding_id": prev.get("finding_id", finding_id),
                        "deduplicated": True,
                        "skipped_reason": "identical_test_already_executed_without_new_evidence",
                        "specialist_execution": prev,
                        "ag12_verdict": prev.get("ag12_verdict", "INCONCLUSIVE"),
                        "adaptive_update": prev.get("adaptive_update", {}),
                    }

        # Register hypothesis node in KnowledgeGraph using canonical upsert_hypothesis(dict) schema
        try:
            self.kg.upsert_hypothesis({
                "hypothesis_id": hyp_id,
                "title": f"[{hypothesis_class.upper()}] {topic[:120]}",
                "security_concept": str(hypothesis_class or "general"),
                "endpoint": endpoint_path,
                "trust_boundary": f"{resolved_spec_id}:{resolved_meth_id}",
                "supporting": [],
                "contradicting": [],
                "confidence": str(round(float(initial_confidence), 4)),
                "potential_impact": str(security_impact or ""),
                "prerequisites": f"tool={required_tool}",
                "safe_validation_method": f"{resolved_meth_id} ({meth_label})",
                "required_accounts": "Controlled local test accounts",
                "fp_criteria": "HTTP 200 alone never confirms vulnerability; requires behavioral & AG-12 proof.",
                "remediation_hint": str(expected_secure_behavior or ""),
                "status": "UNDER_INVESTIGATION",
            })
        except Exception:
            pass

        # Step 3 & 4: Untrusted content policy & tool availability/prerequisites check
        untrusted_check = None
        if untrusted_reference_content or auto_execute_reference:
            untrusted_check = validate_untrusted_content_policy(
                untrusted_reference_content,
                source_type="imported_reference",
                auto_execute=auto_execute_reference,
            )

        builtin_tools = {"http_client", "python_urllib", "builtin_http", "strix_http"}
        req_tool_norm = str(required_tool or "http_client").strip()
        tool_available = (req_tool_norm in builtin_tools) or bool(_shutil.which(req_tool_norm))
        missing_prerequisites: list[str] = []

        if untrusted_check and untrusted_check.get("blocked") and auto_execute_reference:
            missing_prerequisites.append("untrusted_content_auto_execution_blocked_by_policy")
        if not tool_available:
            missing_prerequisites.append(f"required_tool_unavailable:{req_tool_norm}")

        # Early safe halt when required tool is missing or untrusted auto-exec was requested
        if missing_prerequisites:
            elapsed_ms = round((_time.monotonic() - t0) * 1000.0, 2)
            fail_reason = "; ".join(missing_prerequisites)
            guard = IndependentVerificationGuard(self.store, run_id=self.run_id)
            ver_res = guard.verify_finding(
                finding_id=finding_id,
                original_agent=resolved_spec_id,
                verifier_agent=verifier_agent,
                reproduced=False,
                preconditions_met=False,
                tested=False,
                evidence_strength="not_tested",
                expected_secure_behavior=expected_secure_behavior or "Prerequisites must be satisfied before executing test.",
                observed_behavior=f"Test not executed due to missing prerequisites: {fail_reason}",
                independent_evidence_refs=[],
                endpoint=endpoint_path,
                cwe=cwe,
                severity=severity,
                test_procedure=f"{resolved_meth_id} via {req_tool_norm}",
                execution_metadata={"tool_selected": req_tool_norm, "tool_available": tool_available, "missing_prerequisites": missing_prerequisites},
                security_impact=security_impact or "Not evaluated because prerequisites were not met.",
                limitations=[
                    f"Missing prerequisites: {fail_reason}",
                    "Failed/unexecuted verification does NOT prove absence of a security weakness.",
                ],
            )
            adaptive_upd = {
                "hypothesis_id": hyp_id,
                "previous_confidence": round(float(initial_confidence), 4),
                "updated_confidence": round(float(initial_confidence), 4),
                "new_status": "NOT_TESTED",
                "signals": ["missing_prerequisites_recorded"],
                "missing_prerequisites": missing_prerequisites,
                "absence_of_weakness_proven": False,
            }
            spec_rec = {
                "execution_id": f"EXEC-{test_sig[:8].upper()}-{len(exec_log) + 1:03d}",
                "dedup_key": dedup_key,
                "hypothesis_id": hyp_id,
                "finding_id": finding_id,
                "specialist_id": resolved_spec_id,
                "specialist_name": spec_name,
                "specialty": spec_specialty,
                "context_provided": bool(dual_ctx) or bool(meth_meta),
                "dual_kb_hits": int((dual_ctx.get("sources_compared") or {}).get("redstack_count", 0))
                + int((dual_ctx.get("sources_compared") or {}).get("hacktricks_count", 0)),
                "methodology_id": resolved_meth_id,
                "methodology_name": meth_label,
                "tool_selected": req_tool_norm,
                "tool_available": tool_available,
                "executed": False,
                "deduplicated": False,
                "duration_ms": elapsed_ms,
                "evidence_refs": [],
                "ag12_verdict": ver_res["phase47_verdict"],
                "failure_reason": fail_reason,
                "missing_prerequisites": missing_prerequisites,
                "adaptive_update": adaptive_upd,
                "recorded_at": utc_now(),
            }
            exec_log.append(spec_rec)
            self._save_run_ds("phase47_specialist_executions", exec_log[-300:])
            self.record_negative_knowledge(
                kind="missing_prerequisites",
                subject_id=f"{hypothesis_class}:{endpoint_path}",
                endpoint=endpoint_path,
                vuln_class=hypothesis_class,
                reason=f"Execution blocked by prerequisites ({fail_reason}); absence of weakness NOT proven.",
                counterevidence_refs=[],
                agent_name=resolved_spec_id,
            )
            return {
                "hypothesis_id": hyp_id,
                "finding_id": finding_id,
                "deduplicated": False,
                "untrusted_content_policy": untrusted_check,
                "baseline_response": None,
                "probe_response": None,
                "response_analysis": None,
                "adaptive_update": adaptive_upd,
                "verification": ver_res,
                "ag12_verdict": ver_res["phase47_verdict"],
                "specialist_execution": spec_rec,
            }

        # Step 5, 6 & 7: Scoped baseline + controlled probe execution
        baseline_resp: dict[str, Any] | None = None
        if baseline_url:
            baseline_resp = collect_controlled_http_response(
                baseline_url,
                method=baseline_method,
                headers=baseline_headers,
                params=baseline_params,
                body=baseline_body,
                timeout=timeout,
                allowed_hosts=allowed_hosts,
                allow_local_fixture_only=allow_local_fixture_only,
                manifest=self.manifest,
            )

        probe_resp = collect_controlled_http_response(
            target_url,
            method=method,
            headers=headers,
            params=params,
            body=body,
            timeout=timeout,
            allowed_hosts=allowed_hosts,
            allow_local_fixture_only=allow_local_fixture_only,
            manifest=self.manifest,
        )

        # Step 8: Structured behavioral interpretation
        analysis = analyze_response_behavior(
            probe_response=probe_resp,
            baseline_response=baseline_resp,
            expected_behavior=expected_secure_behavior,
            hypothesis_class=hypothesis_class,
            marker=marker,
            evidence_indicators=evidence_indicators,
            contradiction_indicators=contradiction_indicators,
            require_independent_confirmation=run_independent_verification,
        )

        ev_primary_ref = f"EV-P47-SPEC-{resolved_spec_id}-{test_sig[:8].upper()}"
        ev_refs = [ev_primary_ref]
        if baseline_resp:
            ev_refs.append(f"EV-P47-BASE-{test_sig[:8].upper()}")

        # Step 9: Adaptive hypothesis update based on real observed behavior
        prev_conf = float(initial_confidence)
        new_conf = prev_conf
        adaptive_signals: list[str] = []
        next_actions: list[str] = []
        b_verdict = str(analysis.get("behavior_verdict") or "inconclusive")
        p_status = int(probe_resp.get("status") or 0)
        absence_proven = False

        if probe_resp.get("blocked_by_scope"):
            new_status = "NOT_TESTED"
            adaptive_signals.append("blocked_by_authorization_scope")
            missing_prerequisites.append(f"scope_authorization:{probe_resp.get('scope_reason')}")
        elif b_verdict == "execution_failed":
            new_status = "INCONCLUSIVE"
            err_cls = str((probe_resp.get("error_info") or {}).get("error_class") or "execution_error")
            adaptive_signals.append(f"execution_failed:{err_cls}")
            missing_prerequisites.append(f"target_reachability_or_runtime:{err_cls}")
            next_actions.append("Verify local fixture/target availability and retry with bounded timeout.")
        elif b_verdict == "supports_hypothesis":
            new_conf = min(0.92, prev_conf + 0.25)
            new_status = "AWAITING_VERIFICATION"
            adaptive_signals.append("behavioral_evidence_supports_hypothesis")
            next_actions.append("Submit to AG-12 independent verifier for reproduction and impact confirmation.")
        elif b_verdict == "contradicts_hypothesis":
            new_conf = max(0.08, prev_conf - 0.35)
            new_status = "REJECTED"
            absence_proven = False  # Even rejected test on one vector is scoped to tested vector
            if p_status in (401, 403):
                adaptive_signals.append("access_control_enforced_update_authz_hypothesis")
            elif p_status == 404:
                adaptive_signals.append("missing_route_inform_application_discovery")
            if any("html-encoded" in c.lower() for c in (analysis.get("contradictory_evidence") or [])):
                adaptive_signals.append("encoded_output_update_output_context_analysis")
            if not adaptive_signals:
                adaptive_signals.append("contradictory_evidence_lowered_confidence")
            self.record_negative_knowledge(
                kind="contradicted_hypothesis",
                subject_id=f"{hypothesis_class}:{endpoint_path}",
                endpoint=endpoint_path,
                vuln_class=hypothesis_class,
                reason="; ".join(analysis.get("contradictory_evidence") or ["Observed behavior contradicted hypothesis."]),
                counterevidence_refs=ev_refs,
                agent_name=resolved_spec_id,
            )
        else:
            new_conf = max(0.25, prev_conf - 0.10)
            new_status = "INCONCLUSIVE"
            if p_status in (401, 403):
                adaptive_signals.append("auth_barrier_encountered_update_access_hypothesis")
                missing_prerequisites.append("authenticated_session_context_for_deeper_route")
            elif p_status == 404:
                adaptive_signals.append("missing_route_inform_application_discovery")
            else:
                adaptive_signals.append("inconclusive_observation_requires_differential_test")

        # Step 10: Independent AG-12 verification with real separate replay
        guard = IndependentVerificationGuard(self.store, run_id=self.run_id)
        ind_probe_resp: dict[str, Any] | None = None
        extra_check_res: dict[str, Any] | None = None
        ver_res: dict[str, Any]

        if probe_resp.get("blocked_by_scope"):
            ver_res = guard.verify_finding(
                finding_id=finding_id,
                original_agent=resolved_spec_id,
                verifier_agent=verifier_agent,
                reproduced=False,
                preconditions_met=False,
                tested=False,
                evidence_strength="not_tested",
                expected_secure_behavior=expected_secure_behavior or analysis["expected_behavior"],
                observed_behavior=analysis["actual_behavior"],
                independent_evidence_refs=[],
                original_evidence_refs=ev_refs,
                endpoint=endpoint_path,
                cwe=cwe,
                severity=severity,
                test_procedure=f"{resolved_meth_id} ({method} {endpoint_path})",
                request_response_evidence={"probe": probe_resp},
                security_impact=security_impact or "Not evaluated (outside authorized scope).",
                limitations=list(analysis.get("remaining_uncertainty") or []),
            )
        elif b_verdict == "execution_failed":
            ver_res = guard.verify_finding(
                finding_id=finding_id,
                original_agent=resolved_spec_id,
                verifier_agent=verifier_agent,
                reproduced=True,  # keep preconditions_met=False -> INCONCLUSIVE (not false REJECTED)
                preconditions_met=False,
                tested=True,
                evidence_strength="inconclusive",
                expected_secure_behavior=expected_secure_behavior or analysis["expected_behavior"],
                observed_behavior=analysis["actual_behavior"],
                independent_evidence_refs=[f"EV-P47-AG12-FAIL-{test_sig[:8].upper()}"],
                original_evidence_refs=ev_refs,
                endpoint=endpoint_path,
                cwe=cwe,
                severity=severity,
                test_procedure=f"{resolved_meth_id} ({method} {endpoint_path})",
                execution_metadata={"error_info": probe_resp.get("error_info"), "missing_prerequisites": missing_prerequisites},
                request_response_evidence={"probe": probe_resp},
                security_impact=security_impact or "Undetermined due to failed execution.",
                limitations=[
                    f"Execution failed: {(probe_resp.get('error_info') or {}).get('reason', 'unknown')}",
                    "Failed verification does NOT prove that a weakness cannot exist.",
                ],
            )
        elif run_independent_verification:
            # Genuine independent replay executed by AG-12 verifier (distinct from specialist)
            ind_probe_resp = collect_controlled_http_response(
                target_url,
                method=method,
                headers=headers,
                params=params,
                body=body,
                timeout=timeout,
                allowed_hosts=allowed_hosts,
                allow_local_fixture_only=allow_local_fixture_only,
                manifest=self.manifest,
            )
            ind_analysis = analyze_response_behavior(
                probe_response=ind_probe_resp,
                baseline_response=baseline_resp,
                expected_behavior=expected_secure_behavior,
                hypothesis_class=hypothesis_class,
                marker=marker,
                evidence_indicators=evidence_indicators,
                contradiction_indicators=contradiction_indicators,
                require_independent_confirmation=False,
            )
            if callable(extra_verifier_check):
                try:
                    extra_check_res = extra_verifier_check(probe_resp, ind_probe_resp, ind_analysis)
                    if isinstance(extra_check_res, dict):
                        for se in (extra_check_res.get("supporting_evidence") or []):
                            if se and se not in ind_analysis["supporting_evidence"]:
                                ind_analysis["supporting_evidence"].append(str(se))
                        for ce in (extra_check_res.get("contradictory_evidence") or []):
                            if ce and ce not in ind_analysis["contradictory_evidence"]:
                                ind_analysis["contradictory_evidence"].append(str(ce))
                        if extra_check_res.get("override_verdict"):
                            ind_analysis["behavior_verdict"] = str(extra_check_res["override_verdict"])
                        elif ind_analysis["supporting_evidence"] and not ind_analysis["contradictory_evidence"]:
                            ind_analysis["behavior_verdict"] = "supports_hypothesis"
                        elif ind_analysis["contradictory_evidence"] and not ind_analysis["supporting_evidence"]:
                            ind_analysis["behavior_verdict"] = "contradicts_hypothesis"
                except Exception as exc:
                    extra_check_res = {"passed": False, "error": str(exc)}

            ind_ev_ref = f"EV-P47-AG12-{test_sig[:8].upper()}-{int(_time.time()) % 100000}"
            ind_verdict = str(ind_analysis.get("behavior_verdict") or "inconclusive")
            extra_confirmed = bool((extra_check_res or {}).get("confirmed", True)) if extra_check_res is not None else True

            if ind_verdict == "supports_hypothesis" and extra_confirmed:
                # Require concrete behavioral evidence (not just HTTP 200) for CONFIRMED
                has_concrete_impact = bool(ind_analysis.get("supporting_evidence"))
                repro_ok = has_concrete_impact
                precond_ok = has_concrete_impact and not bool(ind_analysis.get("contradictory_evidence"))
                eff_strength = "confirmed" if (repro_ok and precond_ok) else "strong_evidence"
                if eff_strength == "confirmed":
                    new_conf = 0.95
                    new_status = "CONFIRMED"
            elif ind_verdict == "supports_hypothesis" and not extra_confirmed:
                repro_ok = True
                precond_ok = False
                eff_strength = "strong_evidence" if (extra_check_res or {}).get("strong_evidence") else "potential"
                new_conf = 0.72 if eff_strength == "strong_evidence" else 0.55
                new_status = eff_strength.upper()
            elif ind_verdict == "contradicts_hypothesis":
                repro_ok = False
                precond_ok = True
                eff_strength = "rejected"
                new_conf = 0.10
                new_status = "REJECTED"
            else:
                repro_ok = True
                precond_ok = False
                eff_strength = "inconclusive"
                new_conf = 0.40
                new_status = "INCONCLUSIVE"

            obs_summary = ind_analysis["actual_behavior"]
            if ind_analysis.get("supporting_evidence"):
                obs_summary += " Supporting: " + " | ".join(ind_analysis["supporting_evidence"][:3])
            if ind_analysis.get("contradictory_evidence"):
                obs_summary += " Contradictory: " + " | ".join(ind_analysis["contradictory_evidence"][:3])
            if extra_check_res:
                obs_summary += f" ExtraCheck: {json.dumps(extra_check_res, default=str)[:300]}"

            ver_res = guard.verify_finding(
                finding_id=finding_id,
                original_agent=resolved_spec_id,
                verifier_agent=verifier_agent,
                reproduced=repro_ok,
                preconditions_met=precond_ok,
                tested=True,
                evidence_strength=eff_strength,
                expected_secure_behavior=expected_secure_behavior or ind_analysis["expected_behavior"],
                observed_behavior=obs_summary,
                independent_evidence_refs=[ind_ev_ref],
                original_evidence_refs=ev_refs,
                endpoint=endpoint_path,
                cwe=cwe,
                severity=severity,
                test_procedure=f"{resolved_meth_id} ({meth_label}): {method} {endpoint_path}",
                execution_metadata={
                    "specialist_id": resolved_spec_id,
                    "verifier_agent": verifier_agent,
                    "methodology_id": resolved_meth_id,
                    "tool_selected": req_tool_norm,
                    "probe_status": probe_resp.get("status"),
                    "independent_status": ind_probe_resp.get("status"),
                    "elapsed_ms": probe_resp.get("elapsed_ms"),
                    "independent_elapsed_ms": ind_probe_resp.get("elapsed_ms"),
                    "extra_verifier_check": extra_check_res,
                },
                request_response_evidence={
                    "baseline": baseline_resp,
                    "specialist_probe": probe_resp,
                    "independent_replay": ind_probe_resp,
                    "before_after_diff": ind_analysis.get("before_after_diff"),
                },
                reproduction_instructions=reproduction_instructions
                or f"Issue {method} {probe_resp['sanitized_request']['sanitized_url']} and compare against baseline response.",
                security_impact=security_impact
                or f"Security impact evaluated for {hypothesis_class} ({cwe or 'N/A'}) on {endpoint_path}.",
                evidence_provenance={
                    "specialist_agent": resolved_spec_id,
                    "verifier_agent": verifier_agent,
                    "specialist_evidence_refs": ev_refs,
                    "independent_evidence_refs": [ind_ev_ref],
                    "dual_kb_refs": [h.get("supporting_knowledge_id") for h in (dual_ctx.get("knowledge_backed_hypotheses") or [])[:3]],
                },
                confidence=new_conf,
                limitations=list(ind_analysis.get("remaining_uncertainty") or []) + list(ind_analysis.get("alternative_explanations") or []),
            )
            ev_refs.append(ind_ev_ref)
        else:
            ver_res = {
                "verification_id": None,
                "finding_id": finding_id,
                "independent_verified": False,
                "phase47_verdict": str(analysis.get("recommended_evidence_strength") or "inconclusive").upper(),
                "resulting_state": str(analysis.get("recommended_evidence_strength") or "inconclusive").upper(),
            }

        # Persist adaptive hypothesis state
        adaptive_upd = {
            "hypothesis_id": hyp_id,
            "endpoint": endpoint_path,
            "hypothesis_class": hypothesis_class,
            "previous_confidence": round(prev_conf, 4),
            "updated_confidence": round(float(new_conf), 4),
            "new_status": new_status,
            "signals": adaptive_signals,
            "next_actions": next_actions,
            "missing_prerequisites": missing_prerequisites,
            "absence_of_weakness_proven": absence_proven,
            "updated_at": utc_now(),
        }
        try:
            self.kg.upsert_hypothesis({
                "hypothesis_id": hyp_id,
                "title": f"[{hypothesis_class.upper()}] {topic[:120]}",
                "security_concept": str(hypothesis_class or "general"),
                "endpoint": endpoint_path,
                "trust_boundary": f"{resolved_spec_id}:{resolved_meth_id}",
                "supporting": list(analysis.get("supporting_evidence") or []),
                "contradicting": list(analysis.get("contradictory_evidence") or []),
                "confidence": str(round(float(new_conf), 4)),
                "potential_impact": str(security_impact or ""),
                "prerequisites": ", ".join(missing_prerequisites) if missing_prerequisites else f"tool={req_tool_norm}",
                "safe_validation_method": f"{resolved_meth_id} ({meth_label})",
                "required_accounts": "Controlled local test accounts",
                "fp_criteria": "; ".join(analysis.get("alternative_explanations") or [])[:300],
                "remediation_hint": str(expected_secure_behavior or ""),
                "status": new_status,
            })
        except Exception:
            pass

        hyp_store: dict[str, Any] = dict(self._load_run_ds("phase47_adaptive_hypotheses", {}) or {})
        hyp_store[hyp_id] = adaptive_upd
        self._save_run_ds("phase47_adaptive_hypotheses", hyp_store)

        elapsed_ms = round((_time.monotonic() - t0) * 1000.0, 2)
        spec_rec = {
            "execution_id": f"EXEC-{test_sig[:8].upper()}-{len(exec_log) + 1:03d}",
            "dedup_key": dedup_key,
            "hypothesis_id": hyp_id,
            "finding_id": finding_id,
            "endpoint": endpoint_path,
            "hypothesis_class": hypothesis_class,
            "specialist_id": resolved_spec_id,
            "specialist_name": spec_name,
            "specialty": spec_specialty,
            "context_provided": bool(dual_ctx) or bool(meth_meta),
            "dual_kb_hits": int((dual_ctx.get("sources_compared") or {}).get("redstack_count", 0))
            + int((dual_ctx.get("sources_compared") or {}).get("hacktricks_count", 0)),
            "methodology_id": resolved_meth_id,
            "methodology_name": meth_label,
            "tool_selected": req_tool_norm,
            "tool_available": tool_available,
            "executed": bool(probe_resp.get("executed")),
            "deduplicated": False,
            "duration_ms": elapsed_ms,
            "http_status": p_status,
            "evidence_refs": ev_refs,
            "ag12_verdict": ver_res.get("phase47_verdict", ver_res.get("resulting_state", "INCONCLUSIVE")),
            "independent_verified": bool(ver_res.get("independent_verified")),
            "failure_reason": str((probe_resp.get("error_info") or {}).get("reason") or (probe_resp.get("scope_reason") if probe_resp.get("blocked_by_scope") else "")),
            "missing_prerequisites": missing_prerequisites,
            "adaptive_update": adaptive_upd,
            "recorded_at": utc_now(),
        }
        exec_log.append(spec_rec)
        self._save_run_ds("phase47_specialist_executions", exec_log[-300:])

        self.record_decision(
            stage="CONTROLLED_SECURITY_VALIDATION",
            question=f"Does controlled validation of '{topic[:80]}' on {endpoint_path} yield verifiable evidence?",
            selected_action=f"specialist={resolved_spec_id}; methodology={resolved_meth_id}; verdict={spec_rec['ag12_verdict']}",
            reason_for_selection=analysis["actual_behavior"],
            known_facts=[
                f"http_status={p_status}",
                f"behavior_verdict={b_verdict}",
                f"ag12_verdict={spec_rec['ag12_verdict']}",
                f"confidence={round(float(new_conf), 2)}",
            ],
            unknowns=list(analysis.get("remaining_uncertainty") or [])[:4],
            hypotheses=[hyp_id],
            expected_evidence=[expected_secure_behavior or analysis["expected_behavior"]],
            evidence_refs=ev_refs,
            agent_name=resolved_spec_id,
        )

        return {
            "hypothesis_id": hyp_id,
            "finding_id": finding_id,
            "deduplicated": False,
            "untrusted_content_policy": untrusted_check,
            "baseline_response": baseline_resp,
            "probe_response": probe_resp,
            "independent_replay_response": ind_probe_resp,
            "response_analysis": analysis,
            "adaptive_update": adaptive_upd,
            "verification": ver_res,
            "ag12_verdict": spec_rec["ag12_verdict"],
            "specialist_execution": spec_rec,
        }

    def get_specialist_execution_audit(self) -> dict[str, Any]:
        """
        Phase 4.7 Real Specialist Execution Audit:
        Measures ACTUAL executed specialist runs (never dispatch plans) across the run.
        """
        exec_log: list[dict[str, Any]] = list(self._load_run_ds("phase47_specialist_executions", []) or [])
        hyp_store: dict[str, Any] = dict(self._load_run_ds("phase47_adaptive_hypotheses", {}) or {})
        dossiers: dict[str, Any] = dict(self._load_run_ds("phase47_verification_dossiers", {}) or {})

        verdict_counts = {
            "CONFIRMED": 0,
            "STRONG_EVIDENCE": 0,
            "POTENTIAL": 0,
            "INCONCLUSIVE": 0,
            "REJECTED": 0,
            "NOT_TESTED": 0,
        }
        by_specialist: dict[str, dict[str, Any]] = {}
        executed_count = 0
        failed_count = 0
        indep_verified_count = 0

        for rec in exec_log:
            sid = str(rec.get("specialist_id") or "UNKNOWN")
            v = str(rec.get("ag12_verdict") or "INCONCLUSIVE").upper()
            if v in verdict_counts:
                verdict_counts[v] += 1
            if rec.get("executed"):
                executed_count += 1
            if rec.get("failure_reason"):
                failed_count += 1
            if rec.get("independent_verified"):
                indep_verified_count += 1

            s_entry = by_specialist.setdefault(sid, {
                "specialist_id": sid,
                "specialist_name": rec.get("specialist_name", sid),
                "specialty": rec.get("specialty", ""),
                "invocations": 0,
                "executed_count": 0,
                "failed_count": 0,
                "context_provided_count": 0,
                "methodologies": [],
                "tools_used": [],
                "verdicts": [],
            })
            s_entry["invocations"] += 1
            if rec.get("executed"):
                s_entry["executed_count"] += 1
            if rec.get("failure_reason"):
                s_entry["failed_count"] += 1
            if rec.get("context_provided"):
                s_entry["context_provided_count"] += 1
            mid = rec.get("methodology_id")
            if mid and mid not in s_entry["methodologies"]:
                s_entry["methodologies"].append(mid)
            tl = rec.get("tool_selected")
            if tl and tl not in s_entry["tools_used"]:
                s_entry["tools_used"].append(tl)
            s_entry["verdicts"].append(v)

        return {
            "project_id": self.project_id,
            "run_id": self.run_id,
            "total_records": len(exec_log),
            "actually_executed": executed_count,
            "failed_or_blocked": failed_count,
            "independently_verified": indep_verified_count,
            "unique_specialists_executed": len(by_specialist),
            "verdict_counts": verdict_counts,
            "adaptive_hypotheses_tracked": len(hyp_store),
            "verification_dossiers_persisted": len(dossiers),
            "by_specialist": list(by_specialist.values()),
            "executions": exec_log,
        }

    def execute_reviewed_verification_variant(
        self,
        variant_spec: dict[str, Any],
        *,
        baseline_spec: dict[str, Any] | None = None,
        comparison_type: str = "unauth_vs_auth",
        auth_sessions: dict[str, dict[str, str]] | None = None,
        hypothesis_id: str = "",
        agent_name: str = "UnifiedBrain:VerificationLifecycle",
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Phase 4.7 GAP-06 — Full Auditable Verification Variant Lifecycle:
        Candidate -> Review & Risk Gate -> Negative-Knowledge Replay Suppression ->
        Scope/Policy Check -> Bounded SafeHttpVerificationClient Execution ->
        Structured HttpResponseAnalyzer + Baseline/Probe/Benign-Control Comparison ->
        Hypothesis Update (Awaiting_Verification for AG-12, NEVER auto-confirmed!) ->
        Negative Knowledge & Adaptive Pivot on Disproof.
        """
        from nexus.kali_tool_intelligence import (
            ReviewedVerificationVariant,
            SafeHttpVerificationClient,
            validate_verification_variant,
        )
        from nexus.vulnerability_intelligence import HttpResponseAnalyzer

        v_fields = set(ReviewedVerificationVariant.__dataclass_fields__.keys())
        v_clean = {k: v for k, v in (variant_spec or {}).items() if k in v_fields}
        v_clean.setdefault("test_id", f"VAR-{hashlib.sha256(json.dumps(variant_spec or {}, sort_keys=True, default=str).encode()).hexdigest()[:8].upper()}")
        v_clean.setdefault("vuln_category", "broken_access_control")
        v_clean.setdefault("target_component", "/")
        v_obj = ReviewedVerificationVariant(**v_clean)

        # Stage 1–3: Strict fail-closed variant review gate
        chk = validate_verification_variant(v_obj)
        if not chk["valid"]:
            dec = self.record_decision(
                stage="VERIFICATION_VARIANT_REVIEW",
                question=f"Is candidate verification variant {v_obj.test_id} safe, reviewed, and policy-compliant?",
                selected_action="REJECT_CANDIDATE_VARIANT",
                reason_for_selection=f"Blocked fail-closed: {', '.join(chk['reasons'])}",
                known_facts=[f"test_id={v_obj.test_id}", f"target={v_obj.target_component}", f"method={v_obj.allowed_http_method}"],
                result="BLOCKED_REVIEW",
                next_action="Do not execute invalid/unreviewed/destructive variant",
                agent_name=agent_name,
            )
            return {
                "ok": False,
                "blocked": True,
                "lifecycle_stage": "REJECTED_REVIEW",
                "test_id": v_obj.test_id,
                "validation_errors": chk["reasons"],
                "auto_confirmed": False,
                "decision_record": dec,
            }

        # Stage 4: Suppress blind replay of already-disproved (endpoint, category) checks
        ep = v_obj.target_component
        if self._is_disproved_endpoint_methodology(ep, methodology_id=v_obj.vuln_category, hypothesis_id=hypothesis_id):
            return {
                "ok": True,
                "suppressed": True,
                "lifecycle_stage": "SUPPRESSED_NEGATIVE_KNOWLEDGE",
                "test_id": v_obj.test_id,
                "endpoint": ep,
                "reason": f"Suppressed blind replay: ({ep}, {v_obj.vuln_category}) already disproved in Negative Knowledge.",
                "auto_confirmed": False,
            }

        # Stage 4b (GAP-09): Persisted adaptive retry circuit breaker across calls for transient failures
        _retry_state = self._load_run_ds("phase47_adaptive_retry_state", {}) or {}
        _retry_key = f"{ep}::{v_obj.vuln_category}"
        _rec_r = dict(_retry_state.get(_retry_key) or {"transient_failures": 0, "last_outcome": "", "breaker_open": False})
        if _rec_r.get("breaker_open"):
            return {
                "ok": False,
                "blocked": True,
                "circuit_breaker_open": True,
                "lifecycle_stage": "CIRCUIT_BREAKER_OPEN",
                "canonical_outcome": _rec_r.get("last_outcome") or "TARGET_UNAVAILABLE",
                "test_id": v_obj.test_id,
                "endpoint": ep,
                "transient_failures": int(_rec_r.get("transient_failures") or 0),
                "reason": f"Adaptive retry circuit breaker open for ({ep}, {v_obj.vuln_category}) after {_rec_r.get('transient_failures')} consecutive transient failures; do not interpret as absence of vulnerability.",
                "auto_confirmed": False,
            }

        # Stage 5–6: Bounded authorized HTTP execution (+ optional baseline + benign control + cleanup)
        client = SafeHttpVerificationClient(
            self.store,
            self.manifest,
            run_id=self.run_id,
            auth_sessions=auth_sessions,
            max_requests=max(3, v_obj.request_budget),
        )
        baseline_res = None
        if isinstance(baseline_spec, dict):
            baseline_res = client.send_request(
                method=str(baseline_spec.get("method") or "GET"),
                path_or_url=str(baseline_spec.get("path_or_url") or ep),
                query=baseline_spec.get("query") if isinstance(baseline_spec.get("query"), dict) else None,
                headers=baseline_spec.get("headers") if isinstance(baseline_spec.get("headers"), dict) else None,
                json_body=baseline_spec.get("json_body"),
                auth_context_ref=str(baseline_spec.get("auth_context_ref") or "anonymous"),
                timeout_sec=v_obj.timeout_sec,
                role="baseline",
                agent=agent_name,
                methodology_id=v_obj.vuln_category,
                allow_state_changing=bool(baseline_spec.get("allow_state_changing", False)),
            )

        exec_pack = client.execute_variant(v_obj, agent=agent_name, methodology_id=v_obj.vuln_category)
        probe_res = exec_pack.get("probe_result") or {}
        ctrl_res = exec_pack.get("benign_control_result")
        canonical = str(exec_pack.get("canonical_outcome") or "INCONCLUSIVE")

        # Stage 7: Differential comparison if baseline or benign_control present
        diff_res = None
        if probe_res.get("response_record") is not None and (
            (baseline_res and baseline_res.get("response_record") is not None)
            or (ctrl_res and ctrl_res.get("response_record") is not None)
        ):
            base_rec = (baseline_res or {}).get("response_record") or (ctrl_res or {}).get("response_record")
            ctrl_rec = (ctrl_res or {}).get("response_record")
            diff_res = HttpResponseAnalyzer.compare_differential(
                base_rec,
                probe_res["response_record"],
                benign_control=ctrl_rec,
                comparison_type=comparison_type,
            )
            if diff_res["verdict"] in ("CONTROL_ENFORCED", "AUTHORIZATION_ENFORCED", "STATE_CONTROL_ENFORCED", "REJECTED_MATCHES_BENIGN_CONTROL"):
                canonical = "NO_VULNERABILITY_OBSERVED"
            elif diff_res.get("inconsistency_detected"):
                canonical = "VULNERABILITY_EVIDENCE_OBSERVED"

        # Stage 8–10: Hypothesis transition & Negative Knowledge (NEVER auto-confirm!)
        eff_hid = hypothesis_id or f"HYP-VAR-{v_obj.test_id}"
        ev_ref = f"ev:{probe_res.get('evidence_id', '')}:sha256={str(probe_res.get('evidence_sha256', ''))[:16]}"
        hyp_upd: dict[str, Any] = {}
        lifecycle_stage = "INCONCLUSIVE"
        if canonical == "VULNERABILITY_EVIDENCE_OBSERVED":
            lifecycle_stage = "Awaiting_Verification"
            hyp_upd = self.record_hypothesis_outcome(
                hypothesis_id=eff_hid,
                status="supported",
                agent_name=agent_name,
                evidence_ref=ev_ref,
                reason=f"Reviewed variant {v_obj.test_id} observed structured anomaly on {ep}; awaiting AG-12 independent verification.",
                endpoint=ep,
                methodology_id=v_obj.vuln_category,
                memory_path=memory_path,
            )
        elif canonical == "NO_VULNERABILITY_OBSERVED":
            lifecycle_stage = "Rejected"
            hyp_upd = self.record_hypothesis_outcome(
                hypothesis_id=eff_hid,
                status="rejected",
                agent_name=agent_name,
                evidence_ref=ev_ref,
                counterevidence=(diff_res or {}).get("explanation") or (probe_res.get("analysis") or {}).get("detail") or f"Control enforced on {ep}",
                reason=f"Reviewed variant {v_obj.test_id} cleanly disproved hypothesis on {ep}",
                endpoint=ep,
                methodology_id=v_obj.vuln_category,
                record_global_pattern=True,
                memory_path=memory_path,
            )
        else:
            lifecycle_stage = "Inconclusive"
            hyp_upd = self.record_hypothesis_outcome(
                hypothesis_id=eff_hid,
                status="inconclusive",
                agent_name=agent_name,
                evidence_ref=ev_ref,
                counterevidence=f"Canonical outcome={canonical} (NEVER treated as absence of vulnerability)",
                reason=f"Inconclusive outcome {canonical} for variant {v_obj.test_id}",
                endpoint=ep,
                methodology_id=v_obj.vuln_category,
                record_global_pattern=False,
                memory_path=memory_path,
            )

        dec = self.record_decision(
            stage="VERIFICATION_VARIANT_EXECUTION",
            question=f"Did reviewed verification variant {v_obj.test_id} ({v_obj.vuln_category}) produce verifiable evidence on {ep}?",
            known_facts=[
                f"test_id={v_obj.test_id}, method={v_obj.allowed_http_method}, auth={v_obj.required_auth_context}",
                f"canonical_outcome={canonical}, http_status={(probe_res.get('response_dict') or {}).get('status_code')}",
                f"evidence_sha256={probe_res.get('evidence_sha256', '')[:24]}, cleanup_executed={exec_pack.get('cleanup_result') is not None}",
            ],
            hypotheses=[eff_hid],
            selected_action=f"Lifecycle -> {lifecycle_stage} (auto_confirmed=False)",
            reason_for_selection=str((diff_res or {}).get("explanation") or (probe_res.get("analysis") or {}).get("detail") or canonical),
            expected_evidence=[ev_ref],
            result=f"{lifecycle_stage}:{canonical}",
            next_action="Escalate to AG-12 IndependentVerificationGuard" if lifecycle_stage == "Awaiting_Verification" else "Update adaptive planner / Negative Knowledge",
            agent_name=agent_name,
            evidence_refs=[ev_ref],
        )

        # Persist adaptive retry counter & circuit breaker state across calls (GAP-09)
        if canonical in ("RATE_LIMITED", "TARGET_UNAVAILABLE", "EXECUTION_FAILED"):
            _rec_r["transient_failures"] = int(_rec_r.get("transient_failures") or 0) + 1
            _rec_r["last_outcome"] = canonical
            _rec_r["breaker_open"] = _rec_r["transient_failures"] >= 3
        else:
            _rec_r["transient_failures"] = 0
            _rec_r["last_outcome"] = canonical
            _rec_r["breaker_open"] = False
        _retry_state[_retry_key] = _rec_r
        self._save_run_ds("phase47_adaptive_retry_state", _retry_state)

        return {
            "ok": True,
            "test_id": v_obj.test_id,
            "hypothesis_id": eff_hid,
            "endpoint": ep,
            "canonical_outcome": canonical,
            "lifecycle_stage": lifecycle_stage,
            "transient_failures": int(_rec_r.get("transient_failures") or 0),
            "circuit_breaker_open": bool(_rec_r.get("breaker_open")),
            "probe_response": probe_res.get("response_dict"),
            "probe_analysis": probe_res.get("analysis"),
            "differential_comparison": diff_res,
            "evidence_id": probe_res.get("evidence_id", ""),
            "evidence_path": probe_res.get("evidence_path", ""),
            "evidence_sha256": probe_res.get("evidence_sha256", ""),
            "cleanup_executed": exec_pack.get("cleanup_result") is not None,
            "hypothesis_update": hyp_upd,
            "auto_confirmed": False,
            "ag12_verification_required": lifecycle_stage == "Awaiting_Verification",
            "decision_record": dec,
        }

    def get_brain_snapshot(self) -> dict[str, Any]:
        p491_snap: dict[str, Any] = {}
        try:
            from nexus.dynamic_reasoning_engine import get_phase49_1_reasoning_dashboard_snapshot

            p491_snap = get_phase49_1_reasoning_dashboard_snapshot(self.store)
        except Exception:
            pass
        srg_dict: dict[str, Any] = {}
        try:
            srg_dict = self.get_or_create_security_relationship_graph().to_dict()
        except Exception:
            srg_dict = {}
        ledger_summary = self._summarize_phase5_ledger()
        return {
            "shared_context": self.build_shared_context(),
            "attack_surface_model": self._load_run_ds("unified_attack_surface_model", {}) or {},
            "decisions": self.get_decision_records(limit=50),
            "negative_knowledge": self.get_negative_knowledge(),
            "kg_decisions_count": len(self.kg.get_decisions()),
            "kg_hypotheses_count": len(self.kg.get_hypotheses()),
            "phase49_1_dynamic_reasoning": p491_snap,
            "phase5_security_relationship_graph": srg_dict,
            "phase5_epistemic_ledger": ledger_summary,
            "phase5_scoped_knowledge_summary": self._load_run_ds("phase5_scoped_kb_summary", {}) or {},
            "phase5_methodology_dispositions": self._load_run_ds("phase5_methodology_dispositions", {}) or {},
            "phase5_completion_coverage": self._load_run_ds("phase5_completion_coverage", {}) or {},
            "phase5_bounty_classifications": self._load_run_ds("phase5_bounty_classifications", {}) or {},
            "tool_selections": list(self._load_run_ds("unified_tool_selections", []) or [])[-20:],
            "tool_execution_outcomes": list(self._load_run_ds("unified_tool_outcomes", []) or [])[-20:],
            "reasoning_evaluations": self._load_run_ds("unified_reasoning_evaluations", {}) or {},
        }

    # ==========================================================================
    # PHASE 5.0 — ADVANCED SECURITY REASONING & INTELLIGENCE OPTIMIZATION HOOKS
    # ==========================================================================

    def create_security_relationship_graph(self, authorized_scope: list[str] | None = None) -> Any:
        """Create a Phase 5.0 provenance-enforced SecurityRelationshipGraph scoped to this project."""
        from .phase5.security_relationship_graph import SecurityRelationshipGraph

        if authorized_scope is not None:
            raw_scope = list(authorized_scope)
        else:
            raw_scope = [
                getattr(self.manifest, "primary_domain", ""),
                *(getattr(self.manifest, "authorized_subdomains", []) or []),
            ]
        scope = list(dict.fromkeys(str(s).strip() for s in raw_scope if str(s).strip()))
        return SecurityRelationshipGraph(
            assessment_id=str(getattr(self, "project_id", "strix-session")),
            authorized_scope=scope,
        )

    def get_or_create_security_relationship_graph(self) -> Any:
        """Hydrate or create persistent SecurityRelationshipGraph active across runtime turns."""
        if getattr(self, "_active_phase5_srg", None) is not None:
            return self._active_phase5_srg
        saved = self._load_run_ds("phase5_security_relationship_graph", None)
        if isinstance(saved, dict) and (saved.get("nodes") or saved.get("edges")):
            srg = self.create_security_relationship_graph(authorized_scope=saved.get("authorized_scope") or None)
            for nd in (saved.get("nodes") or []):
                if not isinstance(nd, dict):
                    continue
                nid = str(nd.get("node_id") or "")
                if not nid:
                    continue
                try:
                    gnode = srg.add_node(
                        nid,
                        str(nd.get("node_type") or "APPLICATION_COMPONENT"),
                        str(nd.get("label") or nid),
                        provenance=str(nd.get("provenance") or "restored"),
                        confidence_class=str(nd.get("confidence_class") or "MEDIUM"),
                        evidence_refs=list(nd.get("evidence_refs") or []),
                        attributes=dict(nd.get("attributes") or {}),
                    )
                    if nd.get("created_at"):
                        gnode.created_at = str(nd["created_at"])
                except Exception:
                    continue
            for ed in (saved.get("edges") or []):
                if not isinstance(ed, dict):
                    continue
                src = str(ed.get("source_id") or "")
                dst = str(ed.get("target_id") or "")
                if src in srg.nodes and dst in srg.nodes:
                    try:
                        gedge = srg.add_edge(
                            src,
                            str(ed.get("relation") or "RELATES_TO"),
                            dst,
                            relationship_nature=str(ed.get("relationship_nature") or "INFERRED"),
                            provenance=str(ed.get("provenance") or "restored"),
                            confidence_class=str(ed.get("confidence_class") or "MEDIUM"),
                            evidence_refs=list(ed.get("evidence_refs") or []),
                            rationale=str(ed.get("rationale") or ""),
                        )
                        if ed.get("created_at"):
                            gedge.created_at = str(ed["created_at"])
                    except Exception:
                        continue
            self._active_phase5_srg = srg
        else:
            self._active_phase5_srg = self.create_security_relationship_graph()
        return self._active_phase5_srg

    def create_epistemic_ledger(self) -> Any:
        """Create a Phase 5.0 EpistemicReasoningLedger with skeptical review & belief revision."""
        from .phase5.epistemic_reasoning import EpistemicReasoningLedger

        return EpistemicReasoningLedger(
            assessment_id=str(getattr(self, "project_id", "strix-session")),
        )

    def get_or_create_epistemic_ledger(self) -> Any:
        """Hydrate or create SQLite-backed EpistemicReasoningLedger active across runtime turns."""
        from .phase5.epistemic_reasoning import EpistemicReasoningLedger

        if getattr(self, "_active_phase5_ledger", None) is not None:
            return self._active_phase5_ledger
        saved = self._load_run_ds("phase5_epistemic_ledger", None)
        if isinstance(saved, dict) and (saved.get("entries") or saved.get("reviews") or saved.get("revisions")):
            self._active_phase5_ledger = EpistemicReasoningLedger.from_dict(saved)
        else:
            self._active_phase5_ledger = self.create_epistemic_ledger()
        return self._active_phase5_ledger

    def retrieve_objective_scoped_knowledge(
        self,
        query: str,
        *,
        objective: str = "",
        target_domain: str | None = None,
        top_k: int = 5,
        max_total_chars: int = 3200,
        exclude_legacy: bool = True,
        require_attribution: bool = True,
        min_relevance_score: float = 0.0,
        commercial_safe_only: bool = False,
    ) -> dict[str, Any]:
        """Objective-scoped, deduplicated, attribution-preserving KB retrieval (never dumps full KB)."""
        from .phase5.kb_optimizer import ObjectiveScopedKBRetriever

        try:
            res = ObjectiveScopedKBRetriever().retrieve_scoped(
                query,
                objective=objective,
                target_domain=target_domain,
                top_k=top_k,
                max_total_chars=max_total_chars,
                exclude_legacy=exclude_legacy,
                require_attribution=require_attribution,
                min_relevance_score=min_relevance_score,
                commercial_safe_only=commercial_safe_only,
            )
        except Exception as exc:
            res = {
                "results": [],
                "total_chars": 0,
                "budget_chars": max_total_chars,
                "deduplicated_count": 0,
                "error": str(exc)[:180],
            }
        try:
            items = list(res.get("results") or [])
            self._save_run_ds("phase5_scoped_kb_summary", {
                "queried": True,
                "query": str(query or "")[:160],
                "objective": str(objective or "")[:160],
                "target_domain": target_domain,
                "results_count": len(items),
                "total_chars": int(res.get("total_chars") or 0),
                "knowledge_ids": [str(r.get("knowledge_id") or "") for r in items[:8] if r.get("knowledge_id")],
                "sources": sorted({str(r.get("source_id") or "") for r in items if r.get("source_id")}),
                "updated_at": utc_now(),
            })
        except Exception:
            pass
        return res

    def _infer_phase5_methodology_context(self) -> tuple[set[str], set[str], set[str]]:
        """Infer default target_types, authorized_modes, and executed_ids from manifest & run store."""
        seed_low = str(getattr(self.manifest, "seed_url", "") or "").lower()
        di = self._load_run_ds("nexus_domain_intelligence", {}) or {}
        as_model = self._load_run_ds("unified_attack_surface_model", {}) or {}

        t_types: set[str] = set()
        if seed_low.startswith(("http://", "https://", "ws://", "wss://")):
            t_types.add("remote_web")
        if (
            di.get("api_routes")
            or (di.get("application_model") or {}).get("openapi_operations")
            or (as_model.get("surface_taxonomy") or {}).get("api")
            or "/api" in seed_low
            or seed_low.startswith("api.")
        ):
            t_types.add("api")
        if (seed_low and not seed_low.startswith(("http://", "https://", "ws://", "wss://")) and Path(seed_low).exists()) or as_model.get("source_code_routes_ingested"):
            t_types.add("local_repo")
        infra = as_model.get("infrastructure_intelligence") or {}
        if infra.get("containers") or "dockerfile" in str(di).lower():
            t_types.add("container_image")
        if infra.get("iac"):
            t_types.add("infra_source")
        if not t_types:
            t_types.add("remote_web")

        if bool(getattr(self.manifest, "passive_only", False)) or self.mode == "research":
            a_modes = {"passive"}
        else:
            a_modes = {"passive", "active"}

        exec_states = (
            self.store.get_run_methodology_states(self.run_id)
            if (self.run_id and hasattr(self.store, "get_run_methodology_states"))
            else (self.store.load_dataset("methodology_progress", {}) or {})
        ) or {}
        done_ids = {
            str(mid)
            for mid, rec in exec_states.items()
            if str((rec or {}).get("status") or "").lower() in ("completed", "verified", "executed", "completed_with_evidence")
        }
        return t_types, a_modes, done_ids

    def evaluate_phase5_methodology_dispositions(
        self,
        *,
        target_types: set[str] | None = None,
        authorized_modes: set[str] | None = None,
        approved_restricted: bool = False,
        executed_ids: set[str] | None = None,
        satisfied_prerequisites: set[str] | None = None,
    ) -> dict[str, Any]:
        """Assign explicit applicability dispositions to all 180 registered methodologies."""
        from .phase5.methodology_accountability import evaluate_methodology_dispositions

        def_targets, def_modes, def_exec = self._infer_phase5_methodology_context()
        eff_targets = set(target_types) if target_types is not None else def_targets
        eff_modes = set(authorized_modes) if authorized_modes is not None else def_modes
        eff_exec = set(executed_ids) if executed_ids is not None else def_exec

        res = evaluate_methodology_dispositions(
            target_types=eff_targets,
            authorized_modes=eff_modes,
            approved_restricted=approved_restricted,
            executed_ids=eff_exec,
            satisfied_prerequisites=satisfied_prerequisites,
        )
        try:
            self._save_run_ds("phase5_methodology_dispositions", {
                "evaluated_at": res.get("evaluated_at"),
                "total_accounted": res.get("total_accounted"),
                "silent_omissions": res.get("silent_omissions"),
                "disposition_counts": dict(res.get("disposition_counts") or {}),
                "applicable_total": res.get("applicable_total"),
                "applicable_executed_pct": res.get("applicable_executed_pct"),
                "target_types": sorted(eff_targets),
                "authorized_modes": sorted(eff_modes),
            })
        except Exception:
            pass
        return res

    def build_phase5_completion_payload(self) -> dict[str, Any]:
        """Build a truthful 10-dimension Section 11 payload directly from run state (zero fabrication)."""
        disp = self.evaluate_phase5_methodology_dispositions()
        dispositions = list(disp.get("dispositions") or [])
        applicable_m: list[str] = []
        reviewed_m: list[str] = []
        incomplete_m_reasons: dict[str, str] = {}

        exec_states = (
            self.store.get_run_methodology_states(self.run_id)
            if (self.run_id and hasattr(self.store, "get_run_methodology_states"))
            else (self.store.load_dataset("methodology_progress", {}) or {})
        ) or {}
        for d in dispositions:
            mid = str(d.get("methodology_id") or "")
            dp = str(d.get("disposition") or "")
            if dp in ("APPLICABLE_EXECUTED", "APPLICABLE_PENDING"):
                applicable_m.append(mid)
                if dp == "APPLICABLE_EXECUTED":
                    reviewed_m.append(mid)
                else:
                    rec = exec_states.get(mid) or {}
                    st = str(rec.get("status") or "").lower()
                    rsn = str(rec.get("reason") or rec.get("note") or rec.get("skip_reason") or "").strip()
                    if st in ("skipped", "deferred", "blocked", "blocked_config", "blocked_scope", "not_applicable") and rsn:
                        incomplete_m_reasons[mid] = rsn

        tool_execs = (
            self.store.get_dynamic_tool_executions(project_id=self.project_id, run_id=self.run_id, limit=250)
            if hasattr(self.store, "get_dynamic_tool_executions")
            else []
        ) or []
        tool_records: list[dict[str, Any]] = []
        applicable_tools_set: set[str] = set()
        for te in tool_execs:
            tname = str(te.get("tool_name") or te.get("tool") or "").strip()
            if not tname:
                continue
            applicable_tools_set.add(tname)
            st_raw = str(te.get("execution_status") or te.get("status") or "").lower()
            rc = te.get("exit_code")
            is_ok = (rc == 0) and st_raw in ("completed", "ok", "success", "")
            tool_records.append({
                "tool_name": tname,
                "status": "ok" if is_ok else (st_raw or "failed"),
                "exec_id": te.get("exec_id") or "",
            })

        # Include any selected tools that never ran so unexecuted selections stay honestly accounted for
        incomplete_t_reasons: dict[str, str] = {}
        for ts in (self._load_run_ds("unified_tool_selections", []) or []):
            if not isinstance(ts, dict):
                continue
            if ts.get("policy_blocked"):
                continue
            pt = str(ts.get("primary_tool") or "").strip()
            if pt:
                applicable_tools_set.add(pt)

        tasks = (
            self.store.get_tool_investigation_tasks(project_id=self.project_id, run_id=self.run_id, limit=200)
            if hasattr(self.store, "get_tool_investigation_tasks")
            else []
        ) or []
        agent_dispositions: dict[str, Any] = {}
        for t in tasks:
            sid = str(t.get("assigned_specialist_id") or t.get("agent") or "").strip()
            if sid:
                agent_dispositions[sid] = str(t.get("status") or "queued")

        as_model = self._load_run_ds("unified_attack_surface_model", {}) or {}
        auth_posture = dict(as_model.get("auth_posture_summary") or {})
        sec_controls: dict[str, Any] = {str(k): v for k, v in auth_posture.items()}
        for tb in (as_model.get("trust_boundaries") or [])[:12]:
            if isinstance(tb, dict) and tb.get("name"):
                sec_controls[str(tb["name"])] = tb.get("status") or "modeled"

        ev_rows = (
            self.store.get_evidence(run_id=self.run_id)
            if hasattr(self.store, "get_evidence")
            else []
        ) or []
        findings = (
            self.store.get_run_findings(self.run_id)
            if (self.run_id and hasattr(self.store, "get_run_findings"))
            else []
        ) or []
        if hasattr(self.store, "get_verification_records"):
            ver_rows = (
                self.store.get_verification_records(
                    project_id=self.project_id,
                    run_id=self.run_id,
                )
                or []
            )
        elif hasattr(self.store, "get_verification_results"):
            ver_rows = self.store.get_verification_results(run_id=self.run_id) or []
        else:
            ver_rows = []
        ver_records: list[dict[str, Any]] = []
        for vr in ver_rows:
            fid = str(vr.get("target_id") or vr.get("finding_id") or "").strip()
            if not fid:
                continue
            ver_agent = str(vr.get("verifier_agent") or "").strip()
            orig_agent = str(vr.get("original_agent") or "").strip()
            if not ver_agent or ver_agent == "MISSING_VERIFIER_IDENTITY":
                continue
            if orig_agent and orig_agent.lower() == ver_agent.lower():
                continue
            if not bool(vr.get("independent_verified")):
                continue
            v_str = str(vr.get("verdict") or "").upper()
            r_str = str(vr.get("resulting_state") or "").upper()
            if v_str == "ACCEPTED" and r_str == "CONFIRMED":
                norm_v = "confirmed"
            elif v_str == "REJECTED" and r_str in ("", "REJECTED", "FALSE_POSITIVE"):
                norm_v = "rejected"
            else:
                continue
            ver_records.append({
                "finding_id": fid,
                "verdict": norm_v,
                "independent_verified": True,
            })

        limitations: list[str] = []
        for t in tasks:
            st_t = str(t.get("status") or "").lower()
            if st_t in ("blocked", "failed", "cancelled", "timed_out", "interrupted"):
                limitations.append(f"task:{t.get('task_id')}:{st_t}")
        for nk in self.get_negative_knowledge():
            limitations.append(f"neg:{nk.get('subject_id')}:{nk.get('kind')}")

        return {
            "applicable_methodologies": applicable_m,
            "reviewed_methodologies": reviewed_m,
            "incomplete_methodology_reasons": incomplete_m_reasons,
            "applicable_tools": sorted(applicable_tools_set),
            "tool_execution_records": tool_records,
            "incomplete_tool_reasons": incomplete_t_reasons,
            "agent_capability_dispositions": agent_dispositions,
            "security_control_coverage": sec_controls,
            "evidence_records": list(ev_rows),
            "candidate_findings": list(findings),
            "independent_verification_records": ver_records,
            "unresolved_limitations": limitations[:50],
        }

    def reconcile_phase5_completion_coverage(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Run Section 11 10-dimension pre-completion coverage reconciliation."""
        from .phase5.completion_and_bounty_gate import CompletionCoverageReconciler

        eff_payload = self.build_phase5_completion_payload() if payload is None else payload
        res = CompletionCoverageReconciler().reconcile(eff_payload)
        try:
            self._save_run_ds("phase5_completion_coverage", res)
        except Exception:
            pass
        return res

    def classify_phase5_bounty_finding(
        self,
        finding: dict[str, Any],
        *,
        in_scope: bool = True,
        program_exclusions: list[str] | None = None,
        human_authorized_sensitive: bool = False,
        existing_known_signatures: set[str] | None = None,
    ) -> dict[str, Any]:
        """Run Section 12 7-axis BugBountyQualityGate classification."""
        from .phase5.completion_and_bounty_gate import BugBountyQualityGate

        res = BugBountyQualityGate().classify(
            finding,
            in_scope=in_scope,
            program_exclusions=program_exclusions,
            human_authorized_sensitive=human_authorized_sensitive,
            existing_known_signatures=existing_known_signatures,
        )
        try:
            fid = str(res.get("finding_id") or (finding or {}).get("finding_id") or (finding or {}).get("id") or "").strip()
            if fid:
                bmap = dict(self._load_run_ds("phase5_bounty_classifications", {}) or {})
                bmap[fid] = res
                if len(bmap) > 100:
                    keys = list(bmap.keys())[-100:]
                    bmap = {k: bmap[k] for k in keys}
                self._save_run_ds("phase5_bounty_classifications", bmap)
        except Exception:
            pass
        return res

    # ==========================================================================
    # PHASE 6.1 — COHESIVE RUNTIME FACADE HELPERS FOR SWARM CALLERS
    # ==========================================================================

    def evaluate_and_record_finding_reasoning(
        self,
        case: dict[str, Any],
        *,
        finding_id: str = "",
        agent_name: str = "UnifiedBrain:Reasoning",
        record_decision: bool = True,
    ) -> dict[str, Any]:
        """Evaluate finding reasoning deterministically, persist summary & sync EpistemicReasoningLedger."""
        res = self.evaluate_finding_reasoning(case)
        fid = str(finding_id or case.get("finding_id") or case.get("id") or "claim:general").strip()
        try:
            re_hist = dict(self._load_run_ds("unified_reasoning_evaluations", {}) or {})
            re_hist[fid] = {
                "finding_id": fid,
                "label": res.get("label"),
                "confidence": res.get("confidence"),
                "evidence_state": res.get("evidence_state"),
                "contradiction_detected": bool(res.get("contradiction_detected")),
                "missing_info_detected": bool(res.get("missing_info_detected")),
                "evaluated_at": utc_now(),
            }
            self._save_run_ds("unified_reasoning_evaluations", re_hist)
        except Exception:
            pass
        try:
            ledger = self.get_or_create_epistemic_ledger()
            ev_refs = [str(x).strip() for x in (case.get("evidence_refs") or []) if str(x).strip()]
            lbl = str(res.get("label") or "")
            if lbl == "contradiction" and ev_refs:
                ledger.record(
                    fid,
                    "CONTRADICTORY_EVIDENCE",
                    str(res.get("rationale") or "Contradiction detected"),
                    provenance=agent_name,
                    evidence_refs=ev_refs,
                )
            elif lbl == "needs_more_info":
                ledger.record(
                    fid,
                    "MISSING_PREREQUISITE",
                    str(res.get("rationale") or "Prerequisites or independent evidence missing"),
                    provenance=agent_name,
                    evidence_refs=ev_refs,
                )
            elif ev_refs:
                ledger.record(
                    fid,
                    "OBSERVATION",
                    str(case.get("claim") or res.get("rationale") or fid),
                    provenance=agent_name,
                    evidence_refs=ev_refs,
                )
            else:
                ledger.record(
                    fid,
                    "HYPOTHESIS",
                    str(case.get("claim") or res.get("rationale") or fid),
                    provenance=agent_name,
                )
            self._save_run_ds("phase5_epistemic_ledger", ledger.to_dict())
        except Exception:
            pass
        if record_decision:
            res["decision_record"] = self.record_decision(
                stage="FINDING_REASONING_EVALUATION",
                question=f"Does available evidence support or refute '{str(case.get('claim') or fid)[:120]}'?",
                known_facts=list(res.get("observed_facts") or [])[:4],
                unknowns=list(res.get("unresolved_unknowns") or [])[:4],
                hypotheses=[fid],
                selected_action=f"Classify reasoning={res.get('label')} (conf={res.get('confidence')})",
                reason_for_selection=str(res.get("rationale") or "Deterministic evidence claim evaluation"),
                result=str(res.get("label") or "needs_more_info").upper(),
                next_action=(
                    "Escalate to independent AG-12 verification"
                    if res.get("label") == "confirmed"
                    else "Gather missing prerequisites or record counterevidence"
                ),
                agent_name=agent_name,
            )
        return res

    def sync_attack_surface_to_relationship_graph(
        self,
        *,
        as_model: dict[str, Any] | None = None,
        findings: list[dict[str, Any]] | None = None,
        save: bool = True,
    ) -> dict[str, Any]:
        """Project attack-surface assets/endpoints/boundaries & candidate findings into SecurityRelationshipGraph."""
        srg = self.get_or_create_security_relationship_graph()
        model = as_model if isinstance(as_model, dict) else (self._load_run_ds("unified_attack_surface_model", {}) or {})
        dom = str(getattr(self.manifest, "primary_domain", "") or "target").strip() or "target"
        asset_nid = f"asset:{dom}"
        if asset_nid not in srg.nodes:
            srg.add_node(
                asset_nid,
                "AUTHORIZED_ASSET",
                dom,
                provenance="scope",
                confidence_class="HIGH",
                attributes={"seed_url": getattr(self.manifest, "seed_url", "")},
            )

        for comp in (model.get("components") or [])[:16]:
            if not isinstance(comp, dict):
                continue
            cname = str(comp.get("name") or comp.get("component") or "").strip()
            if not cname:
                continue
            cnid = f"comp:{cname.lower()[:48]}"
            if cnid not in srg.nodes:
                srg.add_node(cnid, "APPLICATION_COMPONENT", cname, provenance="UnifiedBrain:AttackSurface", confidence_class="MEDIUM")
                srg.add_edge(
                    asset_nid,
                    "HOSTS",
                    cnid,
                    relationship_nature="INFERRED",
                    provenance="UnifiedBrain:AttackSurface",
                    confidence_class="MEDIUM",
                    rationale="Attack surface component model",
                )

        for tb in (model.get("trust_boundaries") or [])[:12]:
            if not isinstance(tb, dict):
                continue
            tname = str(tb.get("name") or tb.get("boundary") or "").strip()
            if not tname:
                continue
            tnid = f"tb:{tname.lower()[:48]}"
            if tnid not in srg.nodes:
                srg.add_node(tnid, "TRUST_BOUNDARY", tname, provenance="UnifiedBrain:AttackSurface", confidence_class="MEDIUM")
                srg.add_edge(
                    asset_nid,
                    "CROSSES_TRUST_BOUNDARY",
                    tnid,
                    relationship_nature="INFERRED",
                    provenance="UnifiedBrain:AttackSurface",
                    confidence_class="MEDIUM",
                    rationale="Modeled trust boundary",
                )

        for ep_group in list((model.get("workflows") or {}).values())[:8]:
            if not isinstance(ep_group, list):
                continue
            for ep_item in ep_group[:6]:
                ep_str = str(ep_item or "").strip()
                if not ep_str:
                    continue
                anid = f"api:{ep_str[:80]}"
                if anid not in srg.nodes:
                    srg.add_node(
                        anid,
                        "API",
                        ep_str,
                        provenance="UnifiedBrain:AttackSurface",
                        confidence_class="HIGH",
                        evidence_refs=[f"endpoint:{ep_str}"],
                    )
                    srg.add_edge(
                        asset_nid,
                        "EXPOSES",
                        anid,
                        relationship_nature="OBSERVED",
                        provenance="UnifiedBrain:AttackSurface",
                        confidence_class="HIGH",
                        evidence_refs=[f"endpoint:{ep_str}"],
                    )

        for f in (findings or [])[:30]:
            if not isinstance(f, dict):
                continue
            fid = str(f.get("finding_id") or f.get("id") or "").strip()
            if not fid:
                continue
            cand_nid = f"cand:{fid}"
            ev_refs = [str(x).strip() for x in (f.get("evidence_refs") or f.get("evidence_references") or []) if str(x).strip()]
            proposer = str(f.get("discovered_by_agent") or f.get("original_agent") or f.get("agent_name") or "AG-04").strip() or "AG-04"
            if cand_nid not in srg.nodes:
                srg.add_node(
                    cand_nid,
                    "VULNERABILITY_CANDIDATE",
                    str(f.get("title") or fid)[:140],
                    provenance=proposer,
                    confidence_class="MEDIUM" if ev_refs else "LOW",
                    evidence_refs=ev_refs,
                )
                srg.add_edge(
                    asset_nid,
                    "INDICATES_CANDIDATE",
                    cand_nid,
                    relationship_nature="OBSERVED" if ev_refs else "INFERRED",
                    provenance=proposer,
                    confidence_class="MEDIUM" if ev_refs else "LOW",
                    evidence_refs=ev_refs,
                    rationale="Candidate finding linked before AG-12 verification",
                )

        if save:
            self._save_run_ds("phase5_security_relationship_graph", srg.to_dict())
        return {
            **self._summarize_phase5_srg(srg),
            "integrity": srg.validate_integrity(),
            "defensive_risk_paths": srg.analyze_defensive_risk_paths(),
            "remediation_priority": srg.prioritize_remediations(),
        }

    def record_tool_execution_feedback(
        self,
        exec_rec: dict[str, Any],
        *,
        security_property: str = "",
        probe_token: str = "",
        endpoint: str = "/",
        methodology_id: str = "",
        hypothesis_id: str = "",
        specialist_id: str = "",
        record_decision: bool = True,
    ) -> dict[str, Any]:
        """Classify a tool/adapter execution, record decision/shared state, and sync epistemic ledger."""
        enriched_rec = dict(exec_rec or {})
        if endpoint and not enriched_rec.get("target"):
            enriched_rec["target"] = endpoint
        if specialist_id and not enriched_rec.get("agent"):
            enriched_rec["agent"] = specialist_id
        res = self.classify_tool_execution_outcome(
            enriched_rec,
            security_property=security_property,
            probe_token=probe_token,
            record_decision=record_decision,
        )
        claim_grp = str(hypothesis_id or enriched_rec.get("finding_id") or "").strip()
        if claim_grp:
            try:
                ledger = self.get_or_create_epistemic_ledger()
                tname = str(enriched_rec.get("tool_id") or enriched_rec.get("tool_name") or "tool")
                ev_ref = str(enriched_rec.get("evidence_id") or enriched_rec.get("exec_id") or "")
                ev_refs = [ev_ref] if ev_ref else []
                canon = str(res.get("canonical_outcome") or "")
                prov = str(specialist_id or enriched_rec.get("agent") or "UnifiedBrain:ToolFeedback")
                if canon in ("PREREQUISITE_MISSING", "TARGET_UNAVAILABLE", "EXECUTION_FAILED", "OUT_OF_SCOPE"):
                    ledger.record(claim_grp, "MISSING_PREREQUISITE", f"{tname} outcome={canon}: {res.get('detail', '')}", provenance=prov, evidence_refs=ev_refs)
                elif ev_refs:
                    ledger.record(claim_grp, "OBSERVATION", f"{tname} outcome={canon}: {res.get('detail', '')}", provenance=prov, evidence_refs=ev_refs)
                self._save_run_ds("phase5_epistemic_ledger", ledger.to_dict())
            except Exception:
                pass
        return res

    @staticmethod
    def _is_bare_host_token(token: str, *, is_local_existing: bool = False) -> bool:
        """Return True when `token` looks like a bare hostname/IP rather than a relative file path."""
        ep_str = str(token or "").strip()
        if not ep_str or is_local_existing or ep_str.startswith("/"):
            return False
        ep_low = ep_str.lower()
        if ep_low.startswith(("http://", "https://", "ws://", "wss://", "grpc://")):
            return False
        if "/" in ep_str or "." not in ep_str:
            return False
        _non_host_exts = (
            ".json", ".js", ".mjs", ".map", ".html", ".htm", ".xml", ".txt",
            ".yaml", ".yml", ".py", ".php", ".jsp", ".asp", ".aspx", ".css",
            ".apk", ".ipa", ".aab", ".bin", ".zip", ".tar", ".gz",
            ".wsdl", ".wadl", ".graphql", ".env", ".sql", ".log", ".md",
            ".csv", ".pdf", ".svg", ".png", ".ico", ".wasm", ".toml", ".ini",
            ".conf", ".cfg", ".bak", ".old",
        )
        return not ep_low.endswith(_non_host_exts)

    def select_verified_adapter(
        self,
        methodology_id: str,
        *,
        target: str = "",
        endpoint: str = "/",
        specialist_id: str = "",
        allow_intrusive: bool = False,
        approved: bool = False,
        max_tools: int = 3,
        record_decision: bool = True,
    ) -> dict[str, Any]:
        """
        Select eligible typed adapters from all 54 `ADAPTER_SCHEMAS` respecting fail-closed
        `ScopeManifest` validation, `requires_approval=True` gating, and adaptive tool priors.
        """
        from enterprise.safety import is_in_scope
        from nexus.tool_registry import ADAPTER_SCHEMAS

        eff_target = str(target or endpoint or getattr(self.manifest, "seed_url", "") or "/").strip()
        base_sel = self.select_adaptive_tool(
            methodology_id,
            endpoint=eff_target if eff_target != "/" else endpoint,
            specialist_id=specialist_id,
            allow_intrusive=allow_intrusive,
            max_tools=max_tools,
            record_decision=record_decision,
        )
        if base_sel.get("policy_blocked"):
            return {
                **base_sel,
                "eligible_adapters": [],
                "approval_gated_adapters": [],
                "total_adapter_schemas": len(ADAPTER_SCHEMAS),
            }

        mid_low = str(methodology_id or "").lower()
        ep_low = eff_target.lower()
        is_url = ep_low.startswith(("http://", "https://", "ws://", "wss://", "grpc://"))
        is_local = (not is_url) and eff_target != "/" and Path(eff_target).exists()
        is_usb_ref = (not is_url) and (not is_local) and (ep_low.startswith("usb") or "usb_device" in mid_low)
        if not is_local and not is_usb_ref and eff_target != "/":
            seed_u = str(getattr(self.manifest, "seed_url", "") or "").rstrip("/")
            if is_url or self._is_bare_host_token(eff_target, is_local_existing=is_local):
                full_u = eff_target
            elif seed_u:
                full_u = f"{seed_u}/{eff_target.lstrip('/')}"
            else:
                full_u = eff_target
            ok_sc, sc_why = is_in_scope(full_u, self.manifest)
            if not ok_sc:
                return {
                    **base_sel,
                    "policy_blocked": True,
                    "policy_decision": f"BLOCKED_BY_POLICY:out_of_scope:{sc_why}",
                    "eligible_adapters": [],
                    "approval_gated_adapters": [],
                    "total_adapter_schemas": len(ADAPTER_SCHEMAS),
                }

        eligible_adapters: list[dict[str, Any]] = []
        approval_gated: list[dict[str, Any]] = []
        sel_names = {str(t.get("name") or "").lower() for t in (base_sel.get("selected_tools") or [])}

        for aname, meta in sorted(ADAPTER_SCHEMAS.items()):
            sm = str(meta.get("scope_mode") or "")
            req_app = bool(meta.get("requires_approval"))
            cat = str(meta.get("category") or "")
            cat_low = cat.lower()
            if sm == "usb_device" and not any(k in mid_low or k in ep_low for k in ("mobile", "apk", "ipa", "android", "ios", "frida", "masvs", "usb")):
                continue
            if sm == "local_dir" and not is_local and not any(k in mid_low for k in ("sast", "secret", "source", "iac", "container", "sbom", "sca", "apk", "ipa", "mobile", "binary", "firmware", "masvs")):
                continue
            if sm in ("host", "public_domain") and is_local:
                continue
            relevance = 0.0
            if aname.lower() in sel_names or (aname == "httpx-toolkit" and "httpx" in sel_names):
                relevance += 2.0
            if any(tok in f"{aname.lower()} {cat_low}" for tok in re.findall(r"[a-z0-9]{3,}", mid_low)):
                relevance += 1.5
            if sm == "usb_device" and (is_usb_ref or any(k in mid_low for k in ("mobile", "apk", "ipa", "android", "ios", "masvs", "frida", "usb"))):
                relevance += 1.25 if is_usb_ref else 0.75
            if sm == "local_dir" and is_local:
                relevance += 0.5
            if sm == "url" and (is_url or eff_target == "/"):
                relevance += 0.5
            if relevance <= 0.0:
                continue
            item = {
                "adapter_name": aname,
                "scope_mode": sm,
                "requires_approval": req_app,
                "approved": bool(approved or not req_app),
                "category": cat,
                "relevance": round(relevance, 2),
            }
            if req_app and not approved:
                approval_gated.append(item)
            else:
                eligible_adapters.append(item)

        eligible_adapters.sort(key=lambda x: (-x["relevance"], x["adapter_name"]))
        return {
            **base_sel,
            "eligible_adapters": eligible_adapters[:max(6, max_tools * 3)],
            "approval_gated_adapters": approval_gated,
            "total_adapter_schemas": len(ADAPTER_SCHEMAS),
        }

    def build_preflight_brief_context(
        self,
        *,
        objective: str = "",
        profile: str = "enterprise",
        max_kb_chars: int = 1200,
    ) -> dict[str, Any]:
        """Compile compact pre-flight Phase 5 shared context, methodology dispositions & scoped KB."""
        shared = self.build_shared_context(
            objective=objective,
            include_scoped_kb=bool(objective),
            max_kb_chars=max_kb_chars,
        )
        dispositions = self.evaluate_phase5_methodology_dispositions()
        return {
            "project_id": self.project_id,
            "run_id": self.run_id,
            "profile": profile,
            "shared_context": shared,
            "methodology_dispositions_summary": {
                "total_accounted": dispositions.get("total_accounted", 0),
                "silent_omissions": dispositions.get("silent_omissions", 0),
                "disposition_counts": dispositions.get("disposition_counts") or {},
                "applicable_total": dispositions.get("applicable_total", 0),
            },
            "phase5_srg_summary": shared.get("phase5_relationship_graph_summary") or {},
            "phase5_epistemic_ledger_summary": shared.get("phase5_epistemic_ledger_summary") or {},
            "phase5_scoped_knowledge_summary": shared.get("phase5_scoped_knowledge_summary") or {},
        }
