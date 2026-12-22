#!/usr/bin/env python3
"""
STRIX Phase 5.0 (Section 5) — Methodology Accountability & Disposition Engine.

Audits all 180 registered methodologies across all 12 required attributes and
enforces explicit applicability dispositions:
  - APPLICABLE_EXECUTED
  - APPLICABLE_PENDING
  - NOT_APPLICABLE_TECHNOLOGY
  - NOT_APPLICABLE_SCOPE
  - UNAUTHORIZED_EXCLUDED
  - BLOCKED_PREREQUISITE

Guarantees:
  - Zero silent omissions (all 180 methodologies accounted for on every run).
  - Never executes irrelevant or unauthorized methodologies to inflate utilization.
"""

from __future__ import annotations

import datetime
from collections import Counter
from typing import Any

from nexus import methodology_catalog as mc
from nexus import specialist_registry as sr

DISPOSITIONS: tuple[str, ...] = (
    "APPLICABLE_EXECUTED",
    "APPLICABLE_PENDING",
    "NOT_APPLICABLE_TECHNOLOGY",
    "NOT_APPLICABLE_SCOPE",
    "UNAUTHORIZED_EXCLUDED",
    "BLOCKED_PREREQUISITE",
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def audit_all_180_methodologies() -> dict[str, Any]:
    """Audit every registered methodology across all 12 Section 5 dimensions."""
    catalog = list(getattr(mc, "METHODOLOGY_CATALOG", []))
    valid_agents = set(getattr(sr, "SPECIALIST_REGISTRY_BY_ID", {}).keys())

    matrix: list[dict[str, Any]] = []
    gaps = Counter()

    for m in catalog:
        mid = str(m.get("id") or "")
        purpose = str(m.get("description") or m.get("label") or "").strip()
        controls = list(m.get("framework_refs") or [])
        cwe_ids = list(m.get("cwe_ids") or [])
        techs = list(m.get("supported_targets") or [])
        prereqs = list(m.get("dependencies") or []) + list(m.get("restricted_requirements") or [])
        ev_reqs = list(m.get("evidence_requirements") or [])
        req_tools = list(m.get("required_tools") or [])
        opt_tools = list(m.get("optional_tools") or [])
        all_tools = req_tools + opt_tools
        agents = list(m.get("agents") or [])
        unregistered_agents = [a for a in agents if a not in valid_agents]
        auth_req = {
            "approval_required": bool(m.get("approval_required", False)),
            "execution_mode": m.get("execution_mode", "passive"),
            "policy_tier": m.get("policy_tier", "standard"),
            "scope_requirements": m.get("scope_requirements") or [],
        }
        op_cat = str(m.get("operational_category") or "unknown")
        is_tool_free_ok = op_cat in ("reporting_only", "passive_analysis", "configuration_auditing")

        issues: list[str] = []
        if not mid:
            issues.append("missing_id"); gaps["missing_id"] += 1
        if not purpose:
            issues.append("missing_purpose"); gaps["missing_purpose"] += 1
        if not controls and not cwe_ids:
            issues.append("missing_security_controls"); gaps["missing_security_controls"] += 1
        if not techs:
            issues.append("missing_relevant_technologies"); gaps["missing_relevant_technologies"] += 1
        if not ev_reqs:
            issues.append("missing_evidence_requirements"); gaps["missing_evidence_requirements"] += 1
        if not all_tools and not is_tool_free_ok:
            issues.append("missing_associated_tools"); gaps["missing_associated_tools"] += 1
        if not agents or unregistered_agents:
            issues.append(f"invalid_agent_refs:{unregistered_agents}"); gaps["invalid_agent_refs"] += 1
        if not m.get("implemented"):
            issues.append("not_implemented"); gaps["not_implemented"] += 1
        if not m.get("tested_live"):
            issues.append("no_live_or_lab_test_record"); gaps["no_live_or_lab_test_record"] += 1

        matrix.append({
            "id": mid,
            "label": m.get("label", ""),
            "category": m.get("category", ""),
            "operational_category": op_cat,
            "purpose_present": bool(purpose),
            "security_controls_count": len(controls) + len(cwe_ids),
            "technologies": techs,
            "prerequisites": prereqs,
            "evidence_requirements_count": len(ev_reqs),
            "required_tools": req_tools,
            "optional_tools": opt_tools,
            "tool_free_methodology": len(all_tools) == 0 and is_tool_free_ok,
            "agents": agents,
            "authorization": auth_req,
            "runtime_integrated": bool(m.get("implemented")) and bool(m.get("execution_handler")),
            "execution_handler": m.get("execution_handler", ""),
            "tested_live": bool(m.get("tested_live", False)),
            "issues": issues,
        })

    return {
        "audited_at": _utc_now(),
        "total_methodologies": len(matrix),
        "implemented_count": sum(1 for x in matrix if x["runtime_integrated"]),
        "tested_live_count": sum(1 for x in matrix if x["tested_live"]),
        "evidence_distinction": {
            "methodology_handler_or_lab_probe_validated_count": sum(1 for x in matrix if x["tested_live"]),
            "probe_execution_equals_confirmed_vulnerability": False,
            "note": "tested_live indicates the methodology handler or safe controlled lab check executed cleanly; confirmed vulnerabilities require separate differential reproduction + independent AG-12 verification.",
        },
        "tool_backed_count": sum(1 for x in matrix if x["required_tools"] or x["optional_tools"]),
        "tool_free_valid_count": sum(1 for x in matrix if x["tool_free_methodology"]),
        "untested_live_ids": [x["id"] for x in matrix if not x["tested_live"]],
        "gaps_summary": dict(gaps),
        "matrix": matrix,
    }


def evaluate_methodology_dispositions(
    *,
    target_types: set[str],
    authorized_modes: set[str],
    approved_restricted: bool = False,
    executed_ids: set[str] | None = None,
    satisfied_prerequisites: set[str] | None = None,
) -> dict[str, Any]:
    """
    Assign an explicit applicability disposition to EVERY one of the 180 methodologies.
    Guarantees 180/180 coverage accounting without executing irrelevant or unauthorized items.
    """
    catalog = list(getattr(mc, "METHODOLOGY_CATALOG", []))
    executed = set(executed_ids or set())
    satisfied = set(satisfied_prerequisites or set())
    TARGET_ALIASES = {
        "web_app": "remote_web",
        "web": "remote_web",
        "source_repo": "local_repo",
        "repo": "local_repo",
        "iac": "infra_source",
        "container": "container_image",
    }
    norm_targets = set()
    for t in target_types:
        tl = t.lower().strip()
        if tl:
            norm_targets.add(tl)
            if tl in TARGET_ALIASES:
                norm_targets.add(TARGET_ALIASES[tl])
    norm_modes = {m.lower() for m in authorized_modes}

    dispositions: list[dict[str, Any]] = []
    counts = Counter()

    for m in catalog:
        mid = str(m.get("id") or "")
        mode = str(m.get("execution_mode") or "passive").lower()
        supported = {str(t).lower() for t in (m.get("supported_targets") or [])}
        approval_req = bool(m.get("approval_required", False))
        deps = [str(d) for d in (m.get("dependencies") or []) if d]

        if approval_req and not approved_restricted:
            disp = "UNAUTHORIZED_EXCLUDED"
            reason = "Requires explicit human authorization/approval for restricted execution"
        elif mode not in norm_modes and mode != "passive":
            disp = "UNAUTHORIZED_EXCLUDED"
            reason = f"Execution mode '{mode}' not in authorized modes {sorted(norm_modes)}"
        elif supported and norm_targets and not (supported & norm_targets) and "any" not in supported:
            disp = "NOT_APPLICABLE_TECHNOLOGY"
            reason = f"Target types {sorted(norm_targets)} do not intersect supported targets {sorted(supported)}"
        elif any(d not in executed and d not in satisfied for d in deps):
            missing = [d for d in deps if d not in executed and d not in satisfied]
            disp = "BLOCKED_PREREQUISITE"
            reason = f"Unmet prerequisite methodology/state: {missing}"
        elif mid in executed:
            disp = "APPLICABLE_EXECUTED"
            reason = "Applicable to authorized target and execution evidence recorded"
        else:
            disp = "APPLICABLE_PENDING"
            reason = "Applicable and authorized; awaiting execution or documented deferral"

        counts[disp] += 1
        dispositions.append({
            "methodology_id": mid,
            "disposition": disp,
            "reason": reason,
            "execution_mode": mode,
            "approval_required": approval_req,
        })

    applicable_total = counts["APPLICABLE_EXECUTED"] + counts["APPLICABLE_PENDING"]
    return {
        "evaluated_at": _utc_now(),
        "total_accounted": len(dispositions),
        "silent_omissions": max(0, len(catalog) - len(dispositions)),
        "disposition_counts": dict(counts),
        "applicable_total": applicable_total,
        "applicable_executed_pct": round((counts["APPLICABLE_EXECUTED"] / max(1, applicable_total)) * 100.0, 2),
        "dispositions": dispositions,
    }
