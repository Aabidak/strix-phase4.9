#!/usr/bin/env python3
"""
STRIX — Red Team Control Center & Interactive Settings Engine (Single Authoritative Registry).

Integrates directly into STRIX's existing 16-agent architecture, CollaborationBus,
tool_registry, skill_selector, ScopeManifest, terminal HUD (F2), and web dashboards:
  1. 180 Red Team assessment methodologies across 11 professional categories imported from
     `nexus/methodology_catalog.py`, with full 12-field operational metadata and honest
     `NOT IMPLEMENTED` classification for checks lacking automated execution handlers.
  2. 3 Real Assessment Modes (PASSIVE / ACTIVE / FULL) + 10 Professional Built-In Presets
     + Save / Rename / Duplicate / Delete Custom Presets in `~/.strix/settings_profiles.json`.
  3. Accurate 7-tier availability status: tested, integrated, available,
     requires_configuration, requires_approval, unavailable, not_implemented.
  4. Safe hot-reload during active assessments: Save & Apply updates pending tasks cleanly
     without interrupting running processes or erasing completed items.
  5. Redesigned Cyberpunk Terminal UI (`curses` on `/dev/tty`) with mouse click & wheel
     support, horizontal category navigation bar + live counters, split-pane details
     inspector, live search (`/`), 9 distinct color-coded visual states, subtle non-blocking
     animations, and a dedicated Live Assessment Control tab (Pause/Resume/Stop/Logs/Agents).
"""

from __future__ import annotations

import curses
import datetime
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_HOME) not in sys.path:
    sys.path.insert(0, str(STRIX_HOME))

from nexus.methodology_catalog import (  # noqa: E402
    ACTIVE_IDS,
    AGENT_ID_TO_NAME,
    ALL_IDS,
    BUILT_IN_PRESETS,
    CATEGORIES,
    CATEGORY_SHORT_LABELS,
    EXTENDED_CLOUD_SAST_METHODOLOGY_IDS,
    EXTENDED_IMPLEMENTED_IDS,
    EXTENDED_METHODOLOGY_BY_ID,
    EXTENDED_METHODOLOGY_CATALOG,
    EXTENDED_METHODOLOGY_IDS,
    EXTENDED_MOBILE_METHODOLOGY_IDS,
    FULL_ACTIVE_IDS,
    FULL_ALL_IDS,
    FULL_IMPLEMENTED_IDS,
    FULL_METHODOLOGY_BY_ID,
    FULL_METHODOLOGY_CATALOG,
    FULL_PASSIVE_IDS,
    IMPLEMENTED_IDS,
    LEGACY_ID_ALIASES,
    METHODOLOGY_BY_ID,
    METHODOLOGY_CATALOG,
    PASSIVE_IDS,
    RECOMMENDED_IDS,
    REGISTERED_TASK_HANDLERS,
    build_agent_team_for_methodology,
    detect_target_surfaces,
    filter_methodologies_by_surface,
    get_extended_methodology_catalog,
    get_full_runtime_methodology_catalog,
    get_methodology_catalog_counts,
    get_runtime_methodology_by_id,
)

SETTINGS_PROFILES_PATH = STRIX_HOME / "settings_profiles.json"
DEFAULTS_PATH = STRIX_HOME / "methodology_defaults.json"

ANSI_RESET = "\x1b[0m"
ANSI_BOLD = "\x1b[1m"
ANSI_DIM_STRIKE = "\x1b[2;9m"
ANSI_GREEN = "\x1b[38;5;46m"
ANSI_CYAN = "\x1b[38;5;51m"
ANSI_PURPLE = "\x1b[38;5;177m"
ANSI_MAGENTA = "\x1b[38;5;201m"
ANSI_YELLOW = "\x1b[38;5;226m"
ANSI_RED = "\x1b[38;5;197m"
ANSI_GRAY = "\x1b[38;5;244m"

SPINNER_FRAMES: tuple[str, ...] = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")

ASSESSMENT_MODES: dict[str, dict[str, str]] = {
    "passive": {
        "label": "PASSIVE RECON",
        "short": "PASSIVE",
        "summary": "Passive recon, DNS, tech fingerprinting, app mapping, JS intel & read-only config audit (no active testing).",
    },
    "active": {
        "label": "ACTIVE ASSESSMENT",
        "short": "ACTIVE",
        "summary": "Dedicated multi-agent active vulnerability testing (never silently downgrades to passive-only; enforces scope & approval).",
    },
    "full": {
        "label": "FULL ASSESSMENT",
        "short": "FULL",
        "summary": "Combines passive reconnaissance with multi-agent active vulnerability verification, validation & reporting.",
    },
}

DEFAULT_SCHEDULER_CONFIG: dict[str, Any] = {
    "agents_per_methodology": 5,
    "max_concurrency": 4,
    "per_agent_limit": 1,
    "sequential_only": False,
}

# Canonical 7-state task lifecycle (backwards-compatible) + full 9-state execution integrity lifecycle
CANONICAL_TASK_LIFECYCLE: tuple[str, ...] = (
    "selected",
    "scheduled",
    "running",
    "completed",
    "failed",
    "blocked",
    "skipped",
)

EXTENDED_EXECUTION_LIFECYCLE: tuple[str, ...] = (
    "selected",
    "scheduled",
    "running",
    "passive_completed",
    "active_completed",
    "verified",
    "blocked",
    "failed",
    "unsupported",
)

AUTH_CONFIG_METHODOLOGY_IDS: frozenset[str] = frozenset({
    "horizontal_authz",
    "vertical_authz",
    "bola_idor",
    "bfla_assessment",
    "multi_account_authz_comparison",
})

# Supply-chain & dependency methodologies that genuinely support BOTH remote web/API passive discovery
# (JS bundles, sourcemaps, exposed manifests, public SBOMs, SRI, redacted web secrets) AND local repo analysis.
REMOTE_AND_LOCAL_SUPPLY_METHODOLOGY_IDS: frozenset[str] = frozenset({
    "dependency_inventory",
    "dependency_vuln_analysis",
    "outdated_package_detection",
    "supply_chain_cve_mapping",
    "package_integrity_review",
    "exposed_dev_dependencies",
    "secret_scanning",
    "frontend_dependency_analysis",
})

# Methodologies that genuinely require a local source repository (lockfile graph, full license/SBOM).
LOCAL_REPO_ONLY_METHODOLOGY_IDS: frozenset[str] = frozenset({
    "lockfile_analysis",
    "license_supply_chain_inventory",
})

# Methodologies that require an authorized container image or local Dockerfile directory.
CONTAINER_IMAGE_METHODOLOGY_IDS: frozenset[str] = frozenset({
    "container_image_vulnerabilities",
    "container_config_assessment",
})

# Methodologies that require an authorized local IaC / infrastructure repository.
INFRA_SOURCE_METHODOLOGY_IDS: frozenset[str] = frozenset({
    "infra_dependency_review",
    "cloud_config_review",
    "kubernetes_config_assessment",
    "infrastructure_secrets_exposure",
})

# Union of all local-repo / container / infra-only methodologies (never blocks remote web checks!).
LOCAL_DIR_METHODOLOGY_IDS: frozenset[str] = (
    LOCAL_REPO_ONLY_METHODOLOGY_IDS
    | CONTAINER_IMAGE_METHODOLOGY_IDS
    | INFRA_SOURCE_METHODOLOGY_IDS
)


def classify_execution_stage(raw_status: str) -> str:
    """Map detailed session status onto the full 9-state honest execution lifecycle."""
    st = (raw_status or "").strip().lower()
    if st in ("selected", "pending"):
        return "selected"
    if st in ("scheduled", "queued"):
        return "scheduled"
    if st in ("running", "in_progress"):
        return "running"
    if st in ("passive_completed", "completed"):
        return "passive_completed"
    if st == "active_completed":
        return "active_completed"
    if st == "verified":
        return "verified"
    if st == "failed":
        return "failed"
    if st in ("not_implemented", "unsupported"):
        return "unsupported"
    if st.startswith("blocked") or st.startswith("skipped") or "excluded" in st:
        return "blocked"
    return "selected"


def canonicalize_status(raw_status: str) -> str:
    """Map detailed session status onto canonical lifecycle while preserving passive vs active honesty."""
    st = (raw_status or "").strip().lower()
    if st in ("selected", "pending"):
        return "selected"
    if st in ("scheduled", "queued"):
        return "scheduled"
    if st in ("running", "in_progress"):
        return "running"
    if st == "completed":
        return "completed"
    if st in ("passive_completed", "active_completed", "verified", "unsupported"):
        return st
    if st == "failed":
        return "failed"
    if st.startswith("blocked") or st == "not_implemented":
        return "blocked"
    if st.startswith("skipped") or "excluded" in st:
        return "skipped"
    return "selected"


def get_methodology_completion_criteria(methodology_id: str) -> dict[str, Any]:
    """
    Define explicit, verifiable completion criteria for any methodology.
    Active vulnerability methodologies NEVER become `active_completed` from passive/KB/modeling handlers alone.
    """
    norm = normalize_methodology_ids([methodology_id], include_extended=True)
    mid = norm[0] if norm else str(methodology_id or "").strip()
    meta = FULL_METHODOLOGY_BY_ID.get(mid) or {}
    if not meta or not meta.get("implemented", True):
        return {
            "methodology_id": mid,
            "implemented": False,
            "requires_active_evidence": False,
            "passive_completion_status": "unsupported",
            "active_evidence_sources": [],
            "verification_sources": [],
        }
    exec_mode = str(meta.get("execution_mode") or "passive").lower()
    requires_active = exec_mode == "active"
    active_sources: list[str] = []
    if requires_active:
        active_sources.extend(["native_strix_coverage", "native_strix_vuln"])
        if mid in AUTH_CONFIG_METHODOLOGY_IDS or mid in ("api_authorization", "workflow_authorization"):
            active_sources.append("ag08_dual_account_live")
        if mid in ("config_infra_assessment", "security_headers", "owasp_top10", "cors_analysis"):
            active_sources.append("nuclei_approved_live")
    return {
        "methodology_id": mid,
        "implemented": True,
        "execution_mode": exec_mode,
        "requires_active_evidence": requires_active,
        "passive_completion_status": "passive_completed" if requires_active else "completed",
        "active_evidence_sources": active_sources,
        "verification_sources": ["ag12_controlled_live_2x", "native_strix_vuln_reconciled"],
    }


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


# ==============================================================================
# 1. NORMALIZATION, DEPENDENCY RESOLUTION & PRESET SELECTION
# ==============================================================================

def normalize_methodology_ids(
    ids: list[str] | set[str],
    *,
    include_extended: bool = True,
) -> list[str]:
    """Expand legacy ID aliases cleanly and keep only valid catalog IDs in canonical order."""
    lookup = FULL_METHODOLOGY_BY_ID if include_extended else METHODOLOGY_BY_ID
    ordered_catalog = FULL_METHODOLOGY_CATALOG if include_extended else METHODOLOGY_CATALOG
    expanded: set[str] = set()
    for raw in ids:
        k = str(raw or "").strip()
        if k in lookup:
            expanded.add(k)
        elif k in LEGACY_ID_ALIASES:
            expanded.update(LEGACY_ID_ALIASES[k])
    return [m["id"] for m in ordered_catalog if m["id"] in expanded]


def ids_for_mode(
    mode: str,
    catalog: list[dict[str, Any]] | None = None,
    *,
    include_extended: bool | None = None,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
) -> list[str]:
    """Return eligible methodology IDs for a named mode or any of the 10 built-in presets."""
    m_low = (mode or "recommended").strip().lower()
    if catalog is None:
        cat = resolve_methodology_catalog(
            None,
            include_extended=include_extended,
            surface=surface,
            target=target,
        )
    else:
        cat = (
            filter_methodologies_by_surface(
                catalog,
                surface=surface,
                target=target,
                include_extended=include_extended,
            )
            if (surface is not None or target or include_extended is not None)
            else catalog
        )
    avail = {x["id"] for x in cat if x.get("available", True)}
    has_ext = any(bool(x.get("is_extended") or x["id"] in EXTENDED_METHODOLOGY_IDS) for x in cat)
    if m_low in BUILT_IN_PRESETS:
        if m_low == "full_red_team" and has_ext:
            return [x["id"] for x in cat if x["id"] in avail]
        base = [x for x in normalize_methodology_ids(BUILT_IN_PRESETS[m_low]["selected_ids"], include_extended=has_ext) if x in avail]
        if m_low == "supply_chain" and has_ext:
            ext_supply = [
                x["id"]
                for x in cat
                if x["id"] in EXTENDED_CLOUD_SAST_METHODOLOGY_IDS and x["id"] in avail
            ]
            return list(dict.fromkeys(base + ext_supply))
        return base
    if m_low == "passive":
        return [x["id"] for x in cat if x["execution_mode"] == "passive" and x["id"] in avail]
    if m_low == "active":
        return [x["id"] for x in cat if x["execution_mode"] == "active" and x["id"] in avail]
    if m_low in ("full", "all", "red_team"):
        return [x["id"] for x in cat if x["id"] in avail]
    return [x["id"] for x in cat if x["recommended"] and x["id"] in avail]


def resolve_dependencies(
    selected_ids: list[str] | set[str],
    *,
    include_extended: bool = True,
) -> tuple[list[str], list[str]]:
    """
    Resolve transitive prerequisite methodologies required to execute selected_ids.
    Returns (resolved_all_ids, auto_added_dependency_ids).
    """
    lookup = FULL_METHODOLOGY_BY_ID if include_extended else METHODOLOGY_BY_ID
    ordered_catalog = FULL_METHODOLOGY_CATALOG if include_extended else METHODOLOGY_CATALOG
    explicit = set(normalize_methodology_ids(selected_ids, include_extended=include_extended))
    resolved = set(explicit)
    changed = True
    while changed:
        changed = False
        for mid in list(resolved):
            meta = lookup.get(mid)
            if not meta:
                continue
            for dep in meta.get("dependencies") or []:
                if dep in lookup and dep not in resolved:
                    resolved.add(dep)
                    changed = True
    auto_added = [m["id"] for m in ordered_catalog if m["id"] in (resolved - explicit)]
    ordered_all = [m["id"] for m in ordered_catalog if m["id"] in resolved]
    return ordered_all, auto_added


# ==============================================================================
# 2. ACCURATE 7-TIER AVAILABILITY, PERSISTENCE & CUSTOM PRESET MANAGEMENT
# ==============================================================================

def _tool_health_map() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    try:
        from nexus.tool_registry import load_cached_tool_health
        data = load_cached_tool_health(max_age_seconds=3600)
        for t in (data.get("tools") or []):
            out[str(t.get("name", ""))] = t
    except Exception:
        th_p = STRIX_HOME / "skill-registry" / "tool_health.json"
        if th_p.is_file():
            try:
                data = json.loads(th_p.read_text(encoding="utf-8"))
                for t in (data.get("tools") or []):
                    out[str(t.get("name", ""))] = t
            except Exception:
                pass
    # Merge central config_manager toolchain verification (includes python3, whois, ssh-audit, docker, etc.)
    try:
        from nexus.config_manager import verify_entire_toolchain
        tc = verify_entire_toolchain(force_refresh=False)
        for tname, tinfo in (tc.get("tools") or {}).items():
            if not isinstance(tinfo, dict):
                continue
            if tinfo.get("verified"):
                out[tname] = {
                    "name": tname,
                    "operational_status": "working",
                    "executable": tinfo.get("resolved_path") or tname,
                    "version": tinfo.get("version") or "",
                }
            elif tname not in out:
                out[tname] = {
                    "name": tname,
                    "operational_status": "missing" if not tinfo.get("installed") else "broken",
                    "error_detail": tinfo.get("error") or "not verified",
                }
    except Exception:
        pass
    # Ensure python3 runtime itself is recognized as working
    if "python3" not in out:
        out["python3"] = {"name": "python3", "operational_status": "working", "executable": sys.executable}
    return out


def resolve_methodology_catalog(
    store: Any | None = None,
    *,
    run_id: str = "",
    fresh_run: bool = False,
    include_extended: bool | None = None,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
) -> list[dict[str, Any]]:
    """
    Annotate core 180 (and surface-matched or opt-in 48 extended = up to 228)
    methodologies with live tool availability, honest 7-tier status
    (tested / integrated / available / requires_configuration / requires_approval /
    unavailable / not_implemented), and STRICTLY run-scoped execution progress.
    When `fresh_run=True`, prior-run completion states are NEVER loaded.
    """
    th = _tool_health_map()
    progress: dict[str, Any] = {}
    if store is not None and not fresh_run:
        eff_rid = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
        if eff_rid and hasattr(store, "get_run_methodology_states"):
            progress = store.get_run_methodology_states(eff_rid)
        if not progress and not eff_rid:
            progress = store.load_dataset("methodology_progress", {}) or {}
    try:
        from nexus.config_manager import (
            classify_approval_tier,
            evaluate_methodology_prerequisites,
            inspect_external_requirements,
            is_methodology_approved,
            load_config,
        )
        cfg = load_config()
        ext_reqs = inspect_external_requirements(cfg)
    except Exception:
        cfg = {}
        ext_reqs = {}
        classify_approval_tier = None  # type: ignore[assignment]
        evaluate_methodology_prerequisites = None  # type: ignore[assignment]
        is_methodology_approved = None  # type: ignore[assignment]

    target_hint = str(target or (cfg.get("external_inputs") or {}).get("authorized_target") or "").strip()
    proj: Any = None
    store_ext_ids: set[str] = set()
    if store is not None:
        try:
            proj = store.load_project()
            if not target_hint:
                if isinstance(proj, dict) and proj.get("seed_url"):
                    target_hint = str(proj["seed_url"])
                elif proj and getattr(proj, "seed_url", ""):
                    target_hint = str(proj.seed_url)
        except Exception:
            proj = None
        try:
            sel_ds = store.load_dataset("methodology_selection", {}) or {}
            plan_ds = store.load_dataset("methodology_plan", {}) or {}
            for x in list(sel_ds.get("selected_ids") or []) + list(plan_ds.get("selected_ids") or []):
                sx = str(x or "").strip()
                if sx in EXTENDED_METHODOLOGY_IDS:
                    store_ext_ids.add(sx)
        except Exception:
            pass

    cfg_for_surface = cfg if (store is not None or target or surface is not None) else None
    surfaces = detect_target_surfaces(
        target=target_hint,
        surface=surface,
        manifest=proj,
        config=cfg_for_surface,
    )
    env_ext = os.environ.get("STRIX_INCLUDE_EXTENDED_METHODOLOGIES", "0").strip() == "1"

    if include_extended is False:
        base_catalog = list(METHODOLOGY_CATALOG)
    elif include_extended is True:
        base_catalog = get_full_runtime_methodology_catalog(
            include_extended=True,
            surface=surface,
            target=target_hint,
            manifest=proj,
            config=cfg_for_surface,
        )
    elif surfaces["extended_surface_active"] or env_ext:
        base_catalog = filter_methodologies_by_surface(
            FULL_METHODOLOGY_CATALOG,
            surface=surface,
            target=target_hint,
            include_extended=True if (env_ext and not surfaces["extended_surface_active"]) else None,
            include_core=True,
            manifest=proj,
            config=cfg_for_surface,
        )
    elif store_ext_ids:
        base_catalog = list(METHODOLOGY_CATALOG) + [
            m for m in EXTENDED_METHODOLOGY_CATALOG if m["id"] in store_ext_ids
        ]
    else:
        base_catalog = list(METHODOLOGY_CATALOG)

    resolved: list[dict[str, Any]] = []

    for m in base_catalog:
        rec = dict(m)
        mid = m["id"]
        unavail_reasons: list[str] = []
        config_missing: list[str] = []
        tool_states: dict[str, str] = {}
        is_impl = bool(m.get("implemented", True))
        has_handler = bool(set(m.get("task_types") or []) & REGISTERED_TASK_HANDLERS)

        tier_info = classify_approval_tier(mid, m) if classify_approval_tier else {
            "tier": "none", "tier_label": "No Special Approval Required",
            "impact_summary": "", "non_destructive": True, "modifies_state": False,
            "requires_synthetic_accounts": mid in AUTH_CONFIG_METHODOLOGY_IDS,
        }
        appr_ok, appr_reason = (
            is_methodology_approved(mid, m, cfg)
            if is_methodology_approved
            else (not bool(m.get("approval_required")), "default")
        )

        # Single authoritative prerequisite evaluation across remote_web / api / local_repo / container_image / infra_source / mobile / cloud_sast
        if m.get("is_extended") or mid in EXTENDED_METHODOLOGY_IDS:
            if mid in EXTENDED_MOBILE_METHODOLOGY_IDS:
                if surfaces["has_android"] and not surfaces["has_ios"]:
                    rec["execution_path"] = "mobile+apk"
                elif surfaces["has_ios"] and not surfaces["has_android"]:
                    rec["execution_path"] = "mobile+ipa"
                else:
                    rec["execution_path"] = "mobile"
            else:
                if surfaces["has_container"]:
                    rec["execution_path"] = "container_image"
                elif surfaces["has_iac"]:
                    rec["execution_path"] = "infra_source"
                elif surfaces["has_sast"]:
                    rec["execution_path"] = "local_repo"
                else:
                    rec["execution_path"] = "cloud_sast"
            rec["missing_input"] = ""
            if m.get("requires_config"):
                config_missing.append(str(m.get("config_hint") or "Target-specific configuration required."))
        elif evaluate_methodology_prerequisites is not None:
            prereq_eval = evaluate_methodology_prerequisites(
                mid,
                m,
                cfg,
                ext_reqs=ext_reqs,
                target=target_hint,
                catalog_preview=(not bool(target_hint)),
            )
            if not prereq_eval.get("ready", True):
                config_missing.extend(list(prereq_eval.get("missing_items") or []))
            rec["execution_path"] = prereq_eval.get("execution_path", "remote_web")
            rec["missing_input"] = prereq_eval.get("missing_input", "")
        else:
            rec["execution_path"] = "remote_web"
            rec["missing_input"] = ""
            if m.get("requires_config"):
                config_missing.append(str(m.get("config_hint") or "Target-specific configuration required."))

        if not is_impl or not has_handler:
            avail_status = "not_implemented"
            readiness_st = "NOT IMPLEMENTED"
            is_avail = False
            unavail_reasons.append("NOT IMPLEMENTED: No automated STRIX execution handler yet (tracked for manual assessment).")
        else:
            for tname in m["required_tools"]:
                info = th.get(tname)
                if not info:
                    tool_states[tname] = "unverified"
                    unavail_reasons.append(f"{tname}: not found in verified toolchain health registry")
                    continue
                st = str(info.get("operational_status") or "missing")
                tool_states[tname] = st
                if st != "working":
                    alt = info.get("safe_alternative") or ""
                    if not alt:
                        unavail_reasons.append(f"{tname}: {st} ({info.get('error_detail') or info.get('permission_status')})")

            is_avail = len(unavail_reasons) == 0
            if not is_avail:
                avail_status = "unavailable"
                readiness_st = "BLOCKED"
            elif config_missing:
                avail_status = "requires_configuration"
                readiness_st = "CONFIGURATION REQUIRED"
            elif m.get("approval_required") and not appr_ok:
                avail_status = "requires_approval"
                readiness_st = "APPROVAL REQUIRED"
            elif m.get("tested_live"):
                avail_status = "tested"
                readiness_st = "READY"
            else:
                avail_status = "integrated"
                readiness_st = "READY"

        p_info = progress.get(mid) or {}
        sess_st = "not_implemented" if avail_status == "not_implemented" else str(p_info.get("status") or "pending")
        if sess_st in ("running", "in_progress"):
            readiness_st = "RUNNING"
        elif sess_st in ("completed", "active_completed", "verified"):
            readiness_st = "COMPLETED"
        elif sess_st == "failed":
            readiness_st = "FAILED"

        blocker_reason = (
            unavail_reasons[0] if unavail_reasons
            else (config_missing[0] if config_missing
            else (f"{tier_info['tier_label']}: {appr_reason} — {tier_info['impact_summary']}" if (m.get("approval_required") and not appr_ok)
            else ""))
        )

        rec["available"] = is_avail
        rec["availability_status"] = avail_status
        rec["readiness_status"] = readiness_st
        rec["approval_granted"] = bool(appr_ok)
        rec["approval_reason"] = appr_reason
        rec["approval_tier"] = tier_info["tier"]
        rec["approval_tier_number"] = tier_info.get("tier_number", "None")
        rec["approval_tier_label"] = tier_info["tier_label"]
        rec["approver_role"] = tier_info.get("approver_role", "Authorized Local Operator")
        rec["approver"] = tier_info.get("approver", "Authorized Local Operator (local ~/.strix/strix_config.json)")
        rec["approval_reason_detail"] = tier_info.get("approval_reason_detail", tier_info["impact_summary"])
        rec["risk_explanation"] = tier_info.get("risk_explanation", tier_info["impact_summary"])
        rec["how_to_approve"] = tier_info.get("how_to_approve", "")
        rec["impact_summary"] = tier_info["impact_summary"]
        rec["non_destructive"] = bool(tier_info["non_destructive"])
        rec["modifies_state"] = bool(tier_info["modifies_state"])
        rec["requires_synthetic_accounts"] = bool(tier_info["requires_synthetic_accounts"])
        rec["config_missing"] = config_missing
        rec["blocker_reason"] = blocker_reason
        rec["unavailable_reason"] = "; ".join(unavail_reasons)
        rec["tool_states"] = tool_states
        p_info = progress.get(m["id"]) or {}
        rec["session_status"] = "not_implemented" if avail_status == "not_implemented" else str(p_info.get("status") or ("selected" if fresh_run else "pending"))
        rec["session_truth_state"] = str(p_info.get("truth_state") or ("Unsupported" if avail_status == "not_implemented" else "Selected"))
        rec["session_run_id"] = str(p_info.get("run_id") or "")
        rec["session_attempt"] = int(p_info.get("current_attempt") or 1)
        rec["session_note"] = str(p_info.get("note") or (unavail_reasons[0] if avail_status == "not_implemented" else ""))
        rec["completed_at"] = str(p_info.get("completed_at") or "")
        resolved.append(rec)
    return resolved


def _default_settings_store() -> dict[str, Any]:
    return {
        "schema_version": 4,
        "last_used": {
            "mode": "full",
            "preset": "recommended",
            "profile_name": "Recommended",
            "selected_ids": list(RECOMMENDED_IDS),
            "updated_at": _utc_now(),
        },
        "scheduler": dict(DEFAULT_SCHEDULER_CONFIG),
        "custom_profiles": {},
    }


def _clean_scheduler_config(raw: dict[str, Any] | None) -> dict[str, Any]:
    r = raw if isinstance(raw, dict) else {}
    return {
        "agents_per_methodology": max(1, min(6, int(r.get("agents_per_methodology", 5) or 5))),
        "max_concurrency": max(1, min(8, int(r.get("max_concurrency", 4) or 4))),
        "per_agent_limit": max(1, min(3, int(r.get("per_agent_limit", 1) or 1))),
        "sequential_only": bool(r.get("sequential_only", False)),
    }


def load_scheduler_config() -> dict[str, Any]:
    """Load persistent multi-agent team & parallel scheduler settings."""
    st = load_settings_store()
    return _clean_scheduler_config(st.get("scheduler"))


def save_scheduler_config(
    *,
    agents_per_methodology: int | None = None,
    max_concurrency: int | None = None,
    per_agent_limit: int | None = None,
    sequential_only: bool | None = None,
    sync_config: bool = True,
) -> dict[str, Any]:
    """Persist multi-agent team & scheduler settings cleanly across restarts."""
    st = load_settings_store()
    cur = _clean_scheduler_config(st.get("scheduler"))
    if agents_per_methodology is not None:
        cur["agents_per_methodology"] = max(1, min(6, int(agents_per_methodology)))
    if max_concurrency is not None:
        cur["max_concurrency"] = max(1, min(8, int(max_concurrency)))
    if per_agent_limit is not None:
        cur["per_agent_limit"] = max(1, min(3, int(per_agent_limit)))
    if sequential_only is not None:
        cur["sequential_only"] = bool(sequential_only)
    st["scheduler"] = cur
    save_settings_store(st)
    if sync_config:
        try:
            from nexus.config_manager import load_config, save_config
            cfg = load_config()
            ex = dict(cfg.get("execution") or {})
            ex["agents_per_methodology"] = cur["agents_per_methodology"]
            ex["max_concurrency"] = cur["max_concurrency"]
            ex["per_agent_limit"] = cur["per_agent_limit"]
            ex["sequential_only"] = cur["sequential_only"]
            cfg["execution"] = ex
            save_config(cfg)
        except Exception:
            pass
    return cur


def load_settings_store() -> dict[str, Any]:
    """Load persistent settings, scheduler config & custom named profiles from ~/.strix/settings_profiles.json."""
    base = _default_settings_store()
    if SETTINGS_PROFILES_PATH.is_file():
        try:
            d = json.loads(SETTINGS_PROFILES_PATH.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                lu = d.get("last_used") or {}
                sel = [x for x in normalize_methodology_ids(lu.get("selected_ids") or [], include_extended=True) if FULL_METHODOLOGY_BY_ID[x]["implemented"]]
                mode = str(lu.get("mode") or "full").lower()
                if mode not in ASSESSMENT_MODES:
                    mode = "full"
                if sel:
                    base["last_used"] = {
                        "mode": mode,
                        "preset": str(lu.get("preset") or "custom"),
                        "profile_name": str(lu.get("profile_name") or "Last Used"),
                        "selected_ids": sel,
                        "updated_at": str(lu.get("updated_at") or ""),
                    }
                if isinstance(d.get("scheduler"), dict):
                    base["scheduler"] = _clean_scheduler_config(d.get("scheduler"))
                cprofs = d.get("custom_profiles") or {}
                if isinstance(cprofs, dict):
                    cleaned = {}
                    for pname, pval in cprofs.items():
                        if not isinstance(pval, dict):
                            continue
                        psel = [x for x in normalize_methodology_ids(pval.get("selected_ids") or [], include_extended=True) if FULL_METHODOLOGY_BY_ID[x]["implemented"]]
                        pmode = str(pval.get("mode") or "full").lower()
                        if pmode not in ASSESSMENT_MODES:
                            pmode = "full"
                        cleaned[str(pname)] = {
                            "mode": pmode,
                            "selected_ids": psel,
                            "description": str(pval.get("description") or ""),
                            "updated_at": str(pval.get("updated_at") or ""),
                        }
                    base["custom_profiles"] = cleaned
                return base
        except Exception:
            pass
    if DEFAULTS_PATH.is_file():
        try:
            legacy = json.loads(DEFAULTS_PATH.read_text(encoding="utf-8"))
            sel = [x for x in normalize_methodology_ids(legacy.get("selected_ids") or [], include_extended=True) if FULL_METHODOLOGY_BY_ID[x]["implemented"]]
            if sel:
                base["last_used"]["selected_ids"] = sel
                base["last_used"]["preset"] = str(legacy.get("preset") or "custom")
                base["last_used"]["mode"] = str(legacy.get("mode") or "full")
        except Exception:
            pass
    return base


def save_settings_store(data: dict[str, Any]) -> None:
    SETTINGS_PROFILES_PATH.parent.mkdir(parents=True, exist_ok=True)
    SETTINGS_PROFILES_PATH.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    lu = data.get("last_used") or {}
    DEFAULTS_PATH.write_text(
        json.dumps(
            {
                "mode": lu.get("mode", "full"),
                "preset": lu.get("preset", "custom"),
                "profile_name": lu.get("profile_name", "Custom"),
                "selected_ids": normalize_methodology_ids(lu.get("selected_ids") or []),
                "updated_at": lu.get("updated_at") or _utc_now(),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def load_saved_defaults() -> dict[str, Any]:
    st = load_settings_store()
    lu = st["last_used"]
    return {
        "mode": lu.get("mode", "full"),
        "preset": lu.get("preset", "recommended"),
        "profile_name": lu.get("profile_name", "Recommended"),
        "selected_ids": list(lu.get("selected_ids") or RECOMMENDED_IDS),
        "updated_at": lu.get("updated_at", ""),
    }


def save_user_defaults(
    selected_ids: list[str],
    preset: str = "custom",
    *,
    mode: str = "full",
    profile_name: str = "",
) -> dict[str, Any]:
    st = load_settings_store()
    m_clean = mode.lower() if mode.lower() in ASSESSMENT_MODES else "full"
    sel_clean = [x for x in normalize_methodology_ids(selected_ids, include_extended=True) if FULL_METHODOLOGY_BY_ID[x]["implemented"]]
    st["last_used"] = {
        "mode": m_clean,
        "preset": preset,
        "profile_name": profile_name or preset.title(),
        "selected_ids": sel_clean,
        "updated_at": _utc_now(),
    }
    save_settings_store(st)
    return st["last_used"]


def save_custom_profile(name: str, selected_ids: list[str], mode: str = "full", description: str = "") -> dict[str, Any]:
    clean_name = name.strip()[:48]
    if not clean_name:
        raise ValueError("Profile name cannot be empty")
    st = load_settings_store()
    m_clean = mode.lower() if mode.lower() in ASSESSMENT_MODES else "full"
    entry = {
        "mode": m_clean,
        "selected_ids": [x for x in normalize_methodology_ids(selected_ids, include_extended=True) if FULL_METHODOLOGY_BY_ID[x]["implemented"]],
        "description": description.strip()[:140],
        "updated_at": _utc_now(),
    }
    st.setdefault("custom_profiles", {})[clean_name] = entry
    save_settings_store(st)
    return entry


def rename_custom_profile(old_name: str, new_name: str) -> dict[str, Any]:
    """Rename an existing custom preset cleanly while preserving its selection & mode."""
    old_k = old_name.strip()
    new_k = new_name.strip()[:48]
    if not old_k or not new_k:
        raise ValueError("Both old and new profile names are required")
    st = load_settings_store()
    cprofs = st.get("custom_profiles") or {}
    if old_k not in cprofs:
        raise KeyError(f"Profile not found: {old_k}")
    if new_k != old_k and new_k in cprofs:
        raise ValueError(f"Profile already exists: {new_k}")
    entry = dict(cprofs.pop(old_k))
    entry["updated_at"] = _utc_now()
    cprofs[new_k] = entry
    if (st.get("last_used") or {}).get("profile_name") == old_k:
        st["last_used"]["profile_name"] = new_k
    save_settings_store(st)
    return entry


def duplicate_custom_profile(source_name: str, new_name: str = "") -> tuple[str, dict[str, Any]]:
    """Duplicate an existing custom or built-in preset into a new custom preset."""
    src_k = source_name.strip()
    st = load_settings_store()
    cprofs = st.setdefault("custom_profiles", {})
    if src_k in cprofs:
        base = dict(cprofs[src_k])
    elif src_k in BUILT_IN_PRESETS:
        bp = BUILT_IN_PRESETS[src_k]
        base = {"mode": bp["mode"], "selected_ids": list(bp["selected_ids"]), "description": bp["description"]}
    else:
        raise KeyError(f"Source preset not found: {src_k}")

    target_name = (new_name or f"{src_k} (Copy)").strip()[:48]
    suffix = 2
    cand = target_name
    while cand in cprofs:
        cand = f"{target_name[:42]} ({suffix})"
        suffix += 1
    entry = {
        "mode": base.get("mode", "full"),
        "selected_ids": [x for x in normalize_methodology_ids(base.get("selected_ids") or [], include_extended=True) if FULL_METHODOLOGY_BY_ID[x]["implemented"]],
        "description": str(base.get("description") or f"Duplicated from {src_k}")[:140],
        "updated_at": _utc_now(),
    }
    cprofs[cand] = entry
    save_settings_store(st)
    return cand, entry


def delete_custom_profile(name: str) -> bool:
    st = load_settings_store()
    cprofs = st.get("custom_profiles") or {}
    if name in cprofs:
        del cprofs[name]
        save_settings_store(st)
        return True
    return False


def list_profiles() -> dict[str, Any]:
    st = load_settings_store()
    built_in: dict[str, Any] = {
        "recommended": {"label": "Recommended", "mode": "full", "description": "Balanced recommended checks across all categories.", "selected_ids": list(RECOMMENDED_IDS)},
        "passive": {"label": "Passive Preset", "mode": "passive", "description": "All implemented passive & read-only methodologies.", "selected_ids": list(PASSIVE_IDS)},
        "active": {"label": "Active Preset", "mode": "active", "description": "All implemented active verification methodologies.", "selected_ids": list(ACTIVE_IDS)},
        "full": {"label": "Full Assessment Preset", "mode": "full", "description": "All implemented passive + active methodologies.", "selected_ids": list(IMPLEMENTED_IDS)},
    }
    for pid, pmeta in BUILT_IN_PRESETS.items():
        built_in[pid] = {
            "label": pmeta["label"],
            "mode": pmeta["mode"],
            "description": pmeta["description"],
            "selected_ids": list(pmeta["selected_ids"]),
        }
    return {
        "built_in": built_in,
        "professional_presets": list(BUILT_IN_PRESETS.keys()),
        "last_used": st["last_used"],
        "custom_profiles": st.get("custom_profiles") or {},
    }


def reset_user_defaults() -> dict[str, Any]:
    save_user_defaults(list(RECOMMENDED_IDS), preset="recommended", mode="full", profile_name="Recommended")
    return load_saved_defaults()


# ==============================================================================
# 3. EXECUTION PLAN BUILDER, SAFE LIVE HOT-RELOAD & LIFECYCLE ENGINE
# ==============================================================================

def build_execution_plan(
    selected_ids: list[str],
    store: Any | None = None,
    *,
    preset: str = "custom",
    mode: str = "full",
    profile_name: str = "",
    allow_intrusive_approved: bool = False,
    run_id: str = "",
    is_resume: bool = False,
    include_extended: bool | None = None,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
) -> dict[str, Any]:
    """
    Build real assessment execution plan from selected methodologies + required dependencies.
    - Supports both core 180 methodologies and extended 48 Mobile MASVS / Cloud & SAST methodologies (228 total).
    - Unselected methodologies are strictly excluded.
    - Unimplemented (`NOT IMPLEMENTED`) and unavailable methodologies are reported honestly and NEVER scheduled.
    - PASSIVE MODE enforces passive_only=True so active checks never execute unintentionally.
    - Fresh Run Isolation (`is_resume=False`): NEVER inherits prior-run completed statuses!
    - Explicit Resume (`is_resume=True`): preserves ONLY verified completions belonging to `run_id`.
    """
    raw_sel_ext = [str(x or "").strip() for x in (selected_ids or []) if str(x or "").strip() in EXTENDED_METHODOLOGY_IDS]
    eff_inc_ext = True if (include_extended is None and raw_sel_ext and surface is None and not target) else include_extended
    catalog = resolve_methodology_catalog(
        store,
        run_id=run_id,
        fresh_run=not is_resume,
        include_extended=eff_inc_ext,
        surface=surface,
        target=target,
    )
    cat_has_ext = any(bool(m.get("is_extended") or m["id"] in EXTENDED_METHODOLOGY_IDS) for m in catalog) or bool(raw_sel_ext)
    mode_clean = (mode or "full").strip().lower()
    if mode_clean not in ASSESSMENT_MODES:
        mode_clean = "full"

    explicit_ids = normalize_methodology_ids(selected_ids, include_extended=cat_has_ext)
    if mode_clean == "passive":
        explicit_ids = [mid for mid in explicit_ids if FULL_METHODOLOGY_BY_ID[mid]["execution_mode"] == "passive"]

    resolved_ids, auto_deps = resolve_dependencies(explicit_ids, include_extended=cat_has_ext)
    if mode_clean == "passive":
        resolved_ids = [mid for mid in resolved_ids if FULL_METHODOLOGY_BY_ID[mid]["execution_mode"] == "passive"]
        auto_deps = [mid for mid in auto_deps if mid in resolved_ids]
    sel_set = set(resolved_ids)
    # Ensure any explicitly selected extended IDs are present in catalog even when partial surface filter ran
    cat_ids_seen = {m["id"] for m in catalog}
    missing_sel_ext = [mid for mid in resolved_ids if mid not in cat_ids_seen and mid in EXTENDED_METHODOLOGY_BY_ID]
    if missing_sel_ext:
        extra_resolved = resolve_methodology_catalog(
            store,
            run_id=run_id,
            fresh_run=not is_resume,
            include_extended=True,
            surface="all",
        )
        catalog = list(catalog) + [m for m in extra_resolved if m["id"] in set(missing_sel_ext)]

    active_ids: list[str] = []
    already_completed_ids: list[str] = []
    running_ids: list[str] = []
    unavailable_selected: list[dict[str, str]] = []
    not_implemented_selected: list[dict[str, str]] = []
    approval_gated_selected: list[dict[str, str]] = []
    config_required_selected: list[dict[str, str]] = []
    excluded_ids: list[str] = []

    allowed_agents: set[str] = {"AG-01"}
    allowed_phases: set[str] = {"P01"}
    allowed_task_types: set[str] = set()
    allowed_skills: set[str] = set()
    selected_tools: set[str] = set()

    sched_cfg = load_scheduler_config()
    max_ag_per_m = sched_cfg["agents_per_methodology"]
    methodology_teams: dict[str, list[dict[str, Any]]] = {}
    unexecutable_reasons: list[dict[str, str]] = []

    for m in catalog:
        mid = m["id"]
        if mid not in sel_set:
            excluded_ids.append(mid)
            continue
        if m["availability_status"] == "not_implemented":
            not_implemented_selected.append({"id": mid, "label": m["label"], "reason": m["unavailable_reason"]})
            unavailable_selected.append({"id": mid, "label": m["label"], "reason": m["unavailable_reason"]})
            unexecutable_reasons.append({"id": mid, "label": m["label"], "code": "unsupported_methodology", "reason": m["unavailable_reason"]})
            continue
        if is_resume and m["session_status"] == "completed" and (not run_id or m.get("session_run_id") == run_id):
            already_completed_ids.append(mid)
            continue
        if is_resume and m["session_status"] == "running" and (not run_id or m.get("session_run_id") == run_id):
            running_ids.append(mid)
        if not m["available"]:
            unavailable_selected.append({"id": mid, "label": m["label"], "reason": m["unavailable_reason"]})
            unexecutable_reasons.append({"id": mid, "label": m["label"], "code": "missing_tool", "reason": m["unavailable_reason"]})
            continue
        if m["approval_required"] and not (allow_intrusive_approved or m.get("approval_granted", False)):
            approval_gated_selected.append({
                "id": mid,
                "label": m["label"],
                "reason": "Requires explicit operator approval before active/intrusive verification.",
            })
            unexecutable_reasons.append({"id": mid, "label": m["label"], "code": "approval_required", "reason": "Requires explicit operator approval before active execution."})
        if m.get("requires_config") and (m.get("config_missing") or []):
            config_required_selected.append({
                "id": mid,
                "label": m["label"],
                "reason": str((m.get("config_missing") or [m.get("config_hint") or "Requires target-specific operator configuration."])[0]),
            })
            unexecutable_reasons.append({"id": mid, "label": m["label"], "code": "configuration_required", "reason": str((m.get("config_missing") or [m.get("config_hint") or "Configuration required."])[0])})
        active_ids.append(mid)
        team = build_agent_team_for_methodology(m, max_agents=max_ag_per_m)
        methodology_teams[mid] = team
        allowed_agents.update(m["agents"])
        allowed_agents.update(s["agent_id"] for s in team)
        allowed_phases.update(m["phases"])
        allowed_task_types.update(m["task_types"])
        allowed_skills.update(m["skills"])
        selected_tools.update(m["required_tools"])

    ext_in_cat = sum(1 for m in catalog if m.get("is_extended") or m["id"] in EXTENDED_METHODOLOGY_IDS)
    ext_selected_ids = [mid for mid in resolved_ids if mid in EXTENDED_METHODOLOGY_IDS]
    plan = {
        "generated_at": _utc_now(),
        "run_id": run_id,
        "is_resume": bool(is_resume),
        "allow_intrusive_approved": bool(allow_intrusive_approved),
        "assessment_mode": mode_clean,
        "passive_only": mode_clean == "passive",
        "no_silent_passive_fallback": mode_clean == "active",
        "scheduler_config": sched_cfg,
        "methodology_teams": methodology_teams,
        "unexecutable_reasons": unexecutable_reasons,
        "preset": preset,
        "profile_name": profile_name or preset.title(),
        "user_selected_ids": explicit_ids,
        "auto_dependencies": auto_deps,
        "selected_ids": resolved_ids,
        "selected_count": len(resolved_ids),
        "user_selected_count": len(explicit_ids),
        "total_methodologies": len(catalog),
        "implemented_methodologies": sum(1 for m in catalog if m.get("implemented", True)),
        "core_methodologies_count": len(METHODOLOGY_CATALOG),
        "extended_methodologies_count": ext_in_cat,
        "full_runtime_catalog_count": len(FULL_METHODOLOGY_CATALOG),
        "extended_selected_ids": ext_selected_ids,
        "active_ids": active_ids,
        "running_ids": running_ids,
        "already_completed_ids": already_completed_ids,
        "excluded_ids": excluded_ids,
        "unavailable_selected": unavailable_selected,
        "not_implemented_selected": not_implemented_selected,
        "approval_gated_selected": approval_gated_selected,
        "config_required_selected": config_required_selected,
        "allowed_agents": sorted(allowed_agents),
        "allowed_phases": sorted(allowed_phases),
        "allowed_task_types": sorted(allowed_task_types),
        "allowed_skills": sorted(allowed_skills),
        "selected_tools": sorted(selected_tools),
    }

    if store is not None:
        store.save_dataset("methodology_selection", {
            "mode": mode_clean,
            "preset": preset,
            "profile_name": plan["profile_name"],
            "user_selected_ids": explicit_ids,
            "auto_dependencies": auto_deps,
            "selected_ids": resolved_ids,
            "run_id": run_id,
            "updated_at": plan["generated_at"],
        })
        store.save_dataset("methodology_plan", plan)
        if run_id and hasattr(store, "save_run_dataset"):
            store.save_run_dataset(run_id, "methodology_plan", plan)

        # Fresh runs NEVER inherit prior completions; explicit resumes preserve ONLY same-run completions!
        prog: dict[str, Any] = {}
        if is_resume:
            if run_id and hasattr(store, "get_run_methodology_states"):
                prog = dict(store.get_run_methodology_states(run_id) or {})
            else:
                prog = dict(store.load_dataset("methodology_progress", {}) or {})
        unavail_map = {u["id"]: u["reason"] for u in unavailable_selected}
        notimpl_set = {u["id"] for u in not_implemented_selected}
        for m in catalog:
            mid = m["id"]
            cur = prog.get(mid) or {}
            if (
                is_resume
                and cur.get("status") in ("completed", "passive_completed", "active_completed", "verified", "running")
                and (not run_id or cur.get("run_id") in ("", run_id))
            ):
                continue
            if mid not in sel_set:
                st_out = "not_implemented" if m["availability_status"] == "not_implemented" else "excluded"
                note_out = "NOT IMPLEMENTED" if st_out == "not_implemented" else "Not selected by operator"
                t_out = "Unsupported" if st_out == "not_implemented" else "Excluded"
                prog[mid] = {"run_id": run_id, "status": st_out, "truth_state": t_out, "note": note_out, "updated_at": plan["generated_at"]}
            elif mid in notimpl_set:
                prog[mid] = {"run_id": run_id, "status": "not_implemented", "truth_state": "Unsupported", "note": unavail_map[mid], "updated_at": plan["generated_at"]}
            elif mid in unavail_map:
                prog[mid] = {"run_id": run_id, "status": "blocked_unavailable", "truth_state": "Blocked", "note": unavail_map[mid], "updated_at": plan["generated_at"]}
            else:
                dep_note = "Auto-included prerequisite dependency" if mid in auto_deps else f"Selected for run {run_id or 'current'}"
                prog[mid] = {"run_id": run_id, "status": "selected", "truth_state": "Selected", "note": dep_note, "updated_at": plan["generated_at"]}
        if run_id and hasattr(store, "save_run_dataset"):
            store.save_run_dataset(run_id, "methodology_progress", prog)
        store.save_dataset("methodology_progress", prog)
        write_live_methodology_file(store)
    return plan


def apply_settings_to_active_session(
    store: Any,
    selected_ids: list[str],
    *,
    mode: str = "full",
    preset: str = "custom",
    profile_name: str = "",
    allow_intrusive_approved: bool = False,
    run_id: str = "",
) -> dict[str, Any]:
    """Save settings persistently AND apply them safely to an active session's pending tasks (same run)."""
    save_user_defaults(selected_ids, preset=preset, mode=mode, profile_name=profile_name)
    eff_rid = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    plan = build_execution_plan(
        selected_ids,
        store,
        preset=preset,
        mode=mode,
        profile_name=profile_name,
        allow_intrusive_approved=allow_intrusive_approved,
        run_id=eff_rid,
        is_resume=True,
    )
    if store is not None and eff_rid:
        try:
            from enterprise.safety import load_run_scoped_manifest
            from nexus.native_bridge import compile_native_methodology_package

            run_rec = store.get_assessment_run(eff_rid) if hasattr(store, "get_assessment_run") else None
            rstat = str((run_rec or {}).get("status") or "").strip().lower()
            r_manifest = load_run_scoped_manifest(store.project_dir, eff_rid)
            r_plan_file = store.project_dir / "runs" / eff_rid / "methodology_plan.json"
            if r_manifest is not None and r_plan_file.is_file() and rstat not in {"completed", "failed", "stopped", "cancelled"}:
                eff_prof = str((run_rec or {}).get("profile") or (store.load_dataset("universal_profile", {}) or {}).get("profile") or "bugbounty")
                compile_native_methodology_package(
                    store,
                    r_manifest,
                    plan,
                    eff_prof,
                    run_id=eff_rid,
                    is_resume=True,
                    passive_only=(str(plan.get("assessment_mode") or "").lower() == "passive"),
                )
        except Exception:
            pass
    return plan


def update_methodology_status(
    store: Any,
    methodology_ids: list[str],
    status: str,
    note: str = "",
    *,
    run_id: str = "",
    evidence_ref: str = "",
    evidence_refs: list[str] | None = None,
    provenance: str = "",
    tool_version: str = "",
    structured_output: dict[str, Any] | None = None,
    error: str = "",
) -> None:
    """Update per-session status, structured output, evidence refs & provenance truthfully."""
    if store is None:
        return
    plan = store.load_dataset("methodology_plan", {})
    sel_set = set(plan.get("selected_ids") or [])
    prog = store.load_dataset("methodology_progress", {})
    now = _utc_now()
    eff_run = run_id or str((store.load_dataset("active_run_meta", {}) or {}).get("run_id") or "")
    proj = store.load_project() if hasattr(store, "load_project") else None
    pid = (proj or {}).get("project_id", "PRJ")
    tgt = (proj or {}).get("seed_url") or (proj or {}).get("primary_domain") or ""
    canon_st = canonicalize_status(status)
    prov_log = list(store.load_dataset("nexus_provenance_log", []) or [])

    ev_list_in = [str(x) for x in (evidence_refs or []) if x]
    if evidence_ref and evidence_ref not in ev_list_in:
        ev_list_in.insert(0, evidence_ref)

    for raw_mid in methodology_ids:
        for mid in normalize_methodology_ids([raw_mid], include_extended=True):
            meta = FULL_METHODOLOGY_BY_ID.get(mid)
            if not meta or not meta.get("implemented", True):
                continue
            if sel_set and mid not in sel_set and status != "excluded":
                continue
            prev = prog.get(mid) or {}
            prev_st = str(prev.get("status") or "").lower()
            # Protect higher-integrity completion states from being overwritten by weaker/earlier states
            _rank = {
                "pending": 0, "selected": 0, "scheduled": 1, "running": 2,
                "passive_completed": 3, "completed": 4, "active_completed": 5, "verified": 6,
            }
            if prev_st in ("completed", "active_completed", "verified") and status in ("running", "scheduled", "pending", "selected"):
                continue
            if prev_st in ("active_completed", "verified") and status in ("passive_completed", "completed"):
                continue
            if prev_st == "verified" and status == "active_completed":
                continue
            started_ts = prev.get("started_at") or (
                now if status in ("running", "completed", "passive_completed", "active_completed", "verified", "failed") else ""
            )
            if (
                prev.get("run_id") == eff_run
                and prev.get("completed_at")
                and status in _rank
                and prev_st in _rank
                and _rank[status] <= _rank[prev_st]
            ):
                completed_ts = str(prev.get("completed_at") or now)
            else:
                completed_ts = now if status in (
                    "completed", "passive_completed", "active_completed", "verified",
                    "failed", "skipped", "blocked_unavailable", "blocked_approval", "blocked_config",
                ) else prev.get("completed_at", "")
            merged_evs = list(dict.fromkeys(list(prev.get("evidence_refs") or []) + ev_list_in))
            primary_ev = merged_evs[0] if merged_evs else (evidence_ref or prev.get("evidence_ref", ""))
            out_payload = structured_output if structured_output is not None else (prev.get("structured_output") or {})
            err_str = error or (note[:240] if status == "failed" else prev.get("error", ""))
            exec_stage = classify_execution_stage(status)

            prog[mid] = {
                "status": status,
                "canonical_status": canon_st,
                "execution_stage": exec_stage,
                "note": note[:240],
                "run_id": eff_run,
                "started_at": started_ts,
                "updated_at": now,
                "completed_at": completed_ts,
                "evidence_ref": primary_ev,
                "evidence_refs": merged_evs,
                "structured_output": out_payload,
                "error": err_str,
                "provenance": provenance or prev.get("provenance", ""),
            }
            if status in ("completed", "passive_completed", "active_completed", "verified", "failed", "blocked_approval", "blocked_config", "blocked_unavailable", "skipped"):
                prov_log.append({
                    "timestamp": now,
                    "run_id": eff_run,
                    "methodology_id": mid,
                    "assigned_agent": (meta.get("agents") or ["AG-01"])[0],
                    "handler": provenance or (meta.get("task_types") or [""])[0],
                    "status": status,
                    "canonical_status": canon_st,
                    "execution_stage": exec_stage,
                    "evidence_refs": merged_evs,
                    "output_summary": str((out_payload or {}).get("summary") or note)[:180],
                    "error": err_str,
                })
            if eff_run and hasattr(store, "record_methodology_run"):
                store.record_methodology_run(
                    project_id=pid,
                    run_id=eff_run,
                    target=tgt,
                    methodology_id=mid,
                    status=status,
                    started_at=started_ts or now,
                    completed_at=completed_ts,
                    tool_version=tool_version,
                    evidence_ref=",".join(merged_evs[:5]) if merged_evs else primary_ev,
                    provenance=provenance or prev.get("provenance", ""),
                    note=note[:240],
                )
    if eff_run and hasattr(store, "save_run_dataset"):
        store.save_run_dataset(eff_run, "methodology_progress", prog)
    store.save_dataset("methodology_progress", prog)
    store.save_dataset("nexus_provenance_log", prov_log[-250:])
    write_live_methodology_file(store)


def validate_methodology_input(
    methodology_id: str,
    target: str,
    *,
    store: Any | None = None,
    manifest: Any | None = None,
    config: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Deterministic pre-execution input & governance validation for any methodology."""
    norm = normalize_methodology_ids([methodology_id], include_extended=True)
    if not norm:
        return False, f"unknown_methodology:{methodology_id}"
    mid = norm[0]
    meta = FULL_METHODOLOGY_BY_ID[mid]
    cfg = config or {}

    if not meta.get("implemented", True):
        return False, f"not_implemented:{mid}"

    t = (target or "").strip()
    if not t:
        return False, "empty_target"
    if manifest is not None:
        if not getattr(manifest, "authorization_confirmed", False):
            return False, "authorization_not_confirmed"
        if not Path(t).exists():
            from enterprise.safety import is_in_scope
            ok_sc, why = is_in_scope(t, manifest)
            if not ok_sc:
                return False, f"scope_blocked:{why}"

    if meta.get("approval_required") and not bool(cfg.get("approval_granted", False)):
        return False, "blocked_approval:explicit_operator_approval_required"
    if mid in AUTH_CONFIG_METHODOLOGY_IDS and not bool(cfg.get("has_auth_profile", False)):
        return False, "blocked_config:synthetic_auth_profile_required"
    if mid in LOCAL_DIR_METHODOLOGY_IDS:
        from nexus.config_manager import evaluate_methodology_prerequisites, load_config
        prereq = evaluate_methodology_prerequisites(mid, meta, load_config(), target=t)
        if not prereq.get("ready"):
            miss_k = prereq.get("missing_input") or "local_source_dir"
            return False, f"blocked_config:{miss_k}_required"

    resolved = {m["id"]: m for m in resolve_methodology_catalog(store, include_extended=(True if mid in EXTENDED_METHODOLOGY_IDS else None), target=t)}
    if not resolved[mid]["available"]:
        return False, f"blocked_unavailable:{resolved[mid]['unavailable_reason']}"
    return True, "ok"


def get_methodology_interface(
    methodology_id: str,
    store: Any | None = None,
    *,
    include_extended: bool = True,
    _resolved_map: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return the standardized execution interface contract for a methodology."""
    norm = normalize_methodology_ids([methodology_id], include_extended=include_extended)
    if not norm:
        raise KeyError(f"Unknown methodology_id: {methodology_id}")
    mid = norm[0]
    if _resolved_map is not None and mid in _resolved_map:
        m = _resolved_map[mid]
    else:
        cat_map = {m["id"]: m for m in resolve_methodology_catalog(store, include_extended=(True if mid in EXTENDED_METHODOLOGY_IDS else None))}
        m = cat_map[mid]
    prog = (store.load_dataset("methodology_progress", {}) if store is not None else {}).get(mid) or {}
    raw_st = str(prog.get("status") or m.get("session_status") or "selected")
    ev_refs = list(prog.get("evidence_refs") or ([] if not prog.get("evidence_ref") else [prog["evidence_ref"]]))
    primary_handler = next((tt for tt in (m.get("task_types") or []) if tt in REGISTERED_TASK_HANDLERS), "")
    return {
        "methodology_id": mid,
        "label": m["label"],
        "category": m["category"],
        "description": m["description"],
        "assessment_type": m["assessment_type"],
        "assigned_agent": (m.get("agents") or ["AG-01"])[0],
        "supporting_agents": list(m.get("agents") or []),
        "handler": primary_handler or "NOT IMPLEMENTED",
        "all_handlers": list(m.get("task_types") or []),
        "handler_bound": bool(primary_handler),
        "implemented": bool(m.get("implemented", True)),
        "scope_requirements": m.get("scope_requirements", ""),
        "evidence_requirements": m.get("evidence_requirements", ""),
        "estimated_intensity": m.get("estimated_intensity", ""),
        "config": {
            "execution_mode": m.get("execution_mode", "passive"),
            "approval_required": bool(m.get("approval_required", False)),
            "requires_config": bool(m.get("requires_config", False)),
            "required_tools": list(m.get("required_tools") or []),
            "optional_tools": list(m.get("optional_tools") or []),
            "dependencies": list(m.get("dependencies") or []),
            "phases": list(m.get("phases") or []),
            "skills": list(m.get("skills") or []),
        },
        "input_validation": {
            "validator": "nexus.methodology_selector.validate_methodology_input",
            "available": bool(m.get("available")),
            "availability_status": m.get("availability_status", "available"),
            "unavailable_reason": m.get("unavailable_reason", ""),
        },
        "execution_status": {
            "canonical": canonicalize_status(raw_st),
            "detail": raw_st,
            "run_id": prog.get("run_id", ""),
            "started_at": prog.get("started_at", ""),
            "completed_at": prog.get("completed_at", ""),
        },
        "structured_output": prog.get("structured_output") or {"summary": prog.get("note", "")},
        "evidence_refs": ev_refs,
        "error_handling": {
            "error": prog.get("error", ""),
            "fail_closed": True,
            "silent_ignore_prohibited": True,
        },
        "test_coverage": {
            "verified_live": bool(m.get("tested_live", False)),
            "suites": [
                "test_redteam_control_center.py",
                "test_settings_control_center.py",
                "test_master_repair_acceptance.py",
                "test_phase4_acceptance.py",
            ],
        },
    }


def list_methodology_interfaces(
    store: Any | None = None,
    *,
    include_extended: bool = False,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
) -> list[dict[str, Any]]:
    """Return the execution interface matrix (180 core by default; 228 when include_extended=True)."""
    cat = resolve_methodology_catalog(
        store,
        include_extended=include_extended,
        surface=surface,
        target=target,
    )
    resolved_map = {m["id"]: m for m in cat}
    return [
        get_methodology_interface(m["id"], store=store, include_extended=include_extended, _resolved_map=resolved_map)
        for m in cat
    ]


def reset_progress_for_fresh_run(
    store: Any,
    run_id: str = "",
    *,
    include_extended: bool | None = None,
) -> None:
    """Clear stale prior-run methodology completion states so a fresh run executes cleanly."""
    if store is None:
        return
    plan = store.load_dataset("methodology_plan", {})
    sel_set = set(plan.get("selected_ids") or [])
    unavail_map = {u["id"]: u["reason"] for u in (plan.get("unavailable_selected") or [])}
    has_ext = bool(include_extended) if include_extended is not None else (
        any(mid in EXTENDED_METHODOLOGY_IDS for mid in sel_set)
        or int(plan.get("extended_methodologies_count") or 0) > 0
    )
    catalog_iter = (
        list(METHODOLOGY_CATALOG) + [m for m in EXTENDED_METHODOLOGY_CATALOG if include_extended or m["id"] in sel_set]
        if has_ext
        else list(METHODOLOGY_CATALOG)
    )
    now = _utc_now()
    prog: dict[str, Any] = {}
    for m in catalog_iter:
        mid = m["id"]
        if not m.get("implemented", True):
            prog[mid] = {"status": "not_implemented", "note": "NOT IMPLEMENTED", "run_id": run_id, "updated_at": now}
        elif sel_set and mid not in sel_set:
            prog[mid] = {"status": "excluded", "note": "Not selected by operator", "run_id": run_id, "updated_at": now}
        elif mid in unavail_map:
            prog[mid] = {"status": "blocked_unavailable", "note": unavail_map[mid], "run_id": run_id, "updated_at": now}
        else:
            prog[mid] = {"status": "scheduled", "note": "Scheduled for fresh run", "run_id": run_id, "updated_at": now}
    if run_id and hasattr(store, "save_run_dataset"):
        store.save_run_dataset(run_id, "methodology_progress", prog)
    store.save_dataset("methodology_progress", prog)
    write_live_methodology_file(store)


def reset_selected_for_rerun(store: Any, methodology_ids: list[str], run_id: str = "") -> set[str]:
    """
    Selective rerun: create a NEW execution attempt (`attempt_no + 1`) for ONLY chosen
    methodologies inside `run_id`, preserving ALL prior attempt history and unrelated completed work.
    """
    if store is None:
        return set()
    eff_run = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    proj = store.load_project() if hasattr(store, "load_project") else {}
    pid = str((proj or {}).get("project_id") or "PRJ")
    tgt = str(((proj or {}).get("manifest") or {}).get("seed_url") or (proj or {}).get("primary_domain") or "")
    prog = (
        (
            store.load_run_dataset(eff_run, "methodology_progress", {})
            if (eff_run and hasattr(store, "load_run_dataset"))
            else {}
        )
        or (
            store.get_run_methodology_states(eff_run)
            if (eff_run and hasattr(store, "get_run_methodology_states"))
            else {}
        )
        or (store.load_dataset("methodology_progress", {}) or {})
    )
    now = _utc_now()
    task_types_to_reset: set[str] = set()
    for mid in normalize_methodology_ids(methodology_ids, include_extended=True):
        m = FULL_METHODOLOGY_BY_ID.get(mid)
        if not m or not m.get("implemented", True):
            continue
        att_no = 2
        if eff_run and hasattr(store, "start_methodology_rerun_attempt"):
            att_rec = store.start_methodology_rerun_attempt(
                pid, eff_run, mid, reason="Selective operator rerun", target=tgt
            )
            att_no = int(att_rec.get("attempt_no") or 2)
        prog[mid] = {
            "run_id": eff_run,
            "current_attempt": att_no,
            "status": "selected",
            "truth_state": "Selected",
            "execution_stage": "selected",
            "note": f"Rerun attempt #{att_no}: Re-selected for selective rerun",
            "updated_at": now,
            "completed_at": "",
        }
        task_types_to_reset.update(m.get("task_types") or [])
    if eff_run and hasattr(store, "save_run_dataset"):
        store.save_run_dataset(eff_run, "methodology_progress", prog)
    store.save_dataset("methodology_progress", prog)
    write_live_methodology_file(store)
    return task_types_to_reset


def finalize_session_methodologies(
    store: Any,
    *,
    mode: str = "B",
    run_id: str = "",
    approval_granted: bool = False,
    is_local_dir: bool = False,
    has_auth_profile: bool = False,
    active_run_interrupted: bool = False,
    include_extended: bool | None = None,
) -> dict[str, int]:
    """
    Guarantee NO selected methodology remains indefinitely 'pending'/'scheduled' after an assessment finishes.
    Transitions every non-terminal selected item honestly to blocked_approval, blocked_config,
    blocked_unavailable, not_implemented, or skipped with an explicit auditable reason.
    """
    if store is None:
        return {}
    plan = store.load_dataset("methodology_plan", {})
    sel_set = set(plan.get("selected_ids") or [])
    prog = store.load_dataset("methodology_progress", {})
    eff_run = run_id or str((store.load_dataset("active_run_meta", {}) or {}).get("run_id") or "")
    proj = store.load_project() if hasattr(store, "load_project") else None
    pid = (proj or {}).get("project_id", "PRJ")
    tgt = (proj or {}).get("seed_url") or (proj or {}).get("primary_domain") or ""
    now = _utc_now()
    terminal = {
        "completed", "passive_completed", "active_completed", "verified",
        "failed", "blocked_unavailable", "blocked_approval", "blocked_config",
        "not_implemented", "unsupported", "skipped", "excluded",
    }

    ext_active = set(sel_set & EXTENDED_METHODOLOGY_IDS) | set(set(prog.keys()) & EXTENDED_METHODOLOGY_IDS)
    if include_extended is True:
        catalog_iter = list(FULL_METHODOLOGY_CATALOG)
    elif include_extended is False or (not ext_active and int(plan.get("extended_methodologies_count") or 0) == 0):
        catalog_iter = list(METHODOLOGY_CATALOG)
    else:
        catalog_iter = list(METHODOLOGY_CATALOG) + [m for m in EXTENDED_METHODOLOGY_CATALOG if m["id"] in ext_active]

    for m in catalog_iter:
        mid = m["id"]
        rec = prog.get(mid) or {}
        if not m.get("implemented", True):
            prog[mid] = {"status": "not_implemented", "canonical_status": "unsupported", "execution_stage": "unsupported", "note": "NOT IMPLEMENTED", "run_id": eff_run, "updated_at": now}
            continue
        cur_st = str(rec.get("status") or ("excluded" if sel_set and mid not in sel_set else "pending"))
        if sel_set and mid not in sel_set:
            if cur_st != "excluded":
                prog[mid] = {"status": "excluded", "canonical_status": "skipped", "execution_stage": "blocked", "note": "Not selected by operator", "run_id": eff_run, "updated_at": now}
            continue
        # Approval-gated or auth-config-gated active checks that only received passive prep MUST still surface their gate!
        if cur_st == "passive_completed":
            if m.get("approval_required") and not approval_granted:
                cur_st = "pending"  # allow honest blocked_approval below
            elif mid in AUTH_CONFIG_METHODOLOGY_IDS and not has_auth_profile:
                cur_st = "pending"  # allow honest blocked_config below
        if cur_st in terminal:
            continue

        if m.get("approval_required") and not approval_granted:
            new_st = "blocked_approval"
            reason = "Blocked: requires explicit operator approval before active execution."
        elif mid in AUTH_CONFIG_METHODOLOGY_IDS and not has_auth_profile:
            new_st = "blocked_config"
            reason = "Blocked: requires synthetic test identities (--auth-profile); never fabricated."
        elif mid in LOCAL_DIR_METHODOLOGY_IDS and not is_local_dir:
            from nexus.config_manager import evaluate_methodology_prerequisites, load_config
            pr = evaluate_methodology_prerequisites(mid, m, load_config(), target=tgt)
            if not pr.get("ready"):
                new_st = "blocked_config"
                miss_in = pr.get("missing_input") or "local_source_dir"
                reason = f"BLOCKED_CONFIG ({miss_in}): {'; '.join(pr.get('missing_items') or ['Local source repository required.'])}"
            else:
                new_st = "skipped"
                reason = "Skipped: prerequisite surface or task did not execute in this run."
        elif mode.upper() == "A" and any(p in ("P06", "P08", "P09", "P10", "P11") for p in (m.get("phases") or [])):
            new_st = "skipped"
            reason = "Skipped in PASSIVE / MODE A discovery-only assessment."
        elif active_run_interrupted:
            new_st = "skipped"
            reason = "Skipped: autonomous active assessment was interrupted before this methodology ran."
        else:
            new_st = "skipped"
            reason = "Skipped: prerequisite surface or task did not execute in this run."

        prog[mid] = {
            "status": new_st,
            "note": reason,
            "run_id": eff_run,
            "updated_at": now,
            "completed_at": now,
            "provenance": "lifecycle_finalizer",
        }
        if eff_run and hasattr(store, "record_methodology_run"):
            store.record_methodology_run(
                project_id=pid,
                run_id=eff_run,
                target=tgt,
                methodology_id=mid,
                status=new_st,
                started_at=rec.get("started_at") or now,
                completed_at=now,
                provenance="lifecycle_finalizer",
                note=reason,
            )

    if eff_run and hasattr(store, "save_run_dataset"):
        store.save_run_dataset(eff_run, "methodology_progress", prog)
    store.save_dataset("methodology_progress", prog)
    write_live_methodology_file(store)
    counts: dict[str, int] = {}
    for rec in prog.values():
        st = str(rec.get("status") or "pending")
        counts[st] = counts.get(st, 0) + 1
    return counts


def is_methodology_selected(store: Any | None, methodology_id: str) -> bool:
    """Return True if methodology_id (or any alias expansion) is active in this session's resolved plan."""
    if store is None:
        return True
    plan = store.load_dataset("methodology_plan", {})
    ids = plan.get("selected_ids")
    if not ids:
        sel = store.load_dataset("methodology_selection", {})
        ids = sel.get("selected_ids")
    if not ids:
        return True
    sel_set = set(ids)
    candidates = set(normalize_methodology_ids([methodology_id], include_extended=True)) | {methodology_id}
    return bool(candidates & sel_set)


def is_any_methodology_selected(store: Any | None, methodology_ids: list[str]) -> bool:
    if store is None:
        return True
    plan = store.load_dataset("methodology_plan", {})
    ids = plan.get("selected_ids")
    if not ids:
        return True
    sel_set = set(ids)
    candidates = set(normalize_methodology_ids(methodology_ids, include_extended=True)) | set(methodology_ids)
    return bool(candidates & sel_set)


def is_task_type_allowed(store: Any | None, task_type: str) -> bool:
    """Dynamically check SQLite methodology_plan before every pending task executes (supports live hot-reload!)."""
    if store is None:
        return True
    plan = store.load_dataset("methodology_plan", {})
    allowed = plan.get("allowed_task_types")
    if not allowed:
        return True
    if task_type in set(allowed):
        return True
    governed = {tt for m in FULL_METHODOLOGY_CATALOG for tt in m["task_types"]}
    return task_type not in governed


def write_live_methodology_file(store: Any) -> Path:
    """Persist lightweight JSON snapshot read by strix_hud_bar.py & web/terminal live control views."""
    prog = store.load_dataset("methodology_progress", {})
    plan = store.load_dataset("methodology_plan", {})
    p02 = store.load_dataset("p02_recon", {})
    p08 = store.load_dataset("p08_validated_findings", {})
    p09 = store.load_dataset("p09_risk_analysis", {})
    tool_logs = store.get_tool_logs() if hasattr(store, "get_tool_logs") else []
    ev_rows = store.get_evidence() if hasattr(store, "get_evidence") else []
    counts = {
        "running": 0, "completed": 0, "pending": 0, "scheduled": 0, "failed": 0,
        "blocked_unavailable": 0, "blocked_approval": 0, "blocked_config": 0,
        "not_implemented": 0, "skipped": 0, "excluded": 0,
    }
    running_labels: list[str] = []
    for mid, rec in prog.items():
        st = str(rec.get("status") or "pending")
        counts[st] = counts.get(st, 0) + 1
        if st == "running" and mid in FULL_METHODOLOGY_BY_ID:
            running_labels.append(FULL_METHODOLOGY_BY_ID[mid]["label"])
    sel_cnt = int(plan.get("selected_count") or 0)
    cov_pct = round((counts["completed"] / sel_cnt) * 100.0, 1) if sel_cnt > 0 else 0.0
    snap = {
        "updated_at": _utc_now(),
        "assessment_mode": plan.get("assessment_mode", "full"),
        "profile_name": plan.get("profile_name", "Recommended"),
        "selected_count": sel_cnt,
        "coverage_pct": cov_pct,
        "coverage_state": str((p09.get("assessment_coverage") or {}).get("state") or ""),
        "subdomains_count": len(p02.get("subdomain_inventory") or p02.get("subdomains") or []),
        "evidence_count": len(ev_rows),
        "preset": plan.get("preset", "recommended"),
        "counts": counts,
        "running_labels": running_labels[:4],
        "recent_tools": [
            {"tool": t.get("tool_name", ""), "phase": t.get("phase_id", ""), "rc": t.get("exit_code", 0)}
            for t in tool_logs[-6:]
        ],
        "findings_confirmed": len(p08.get("confirmed") or []),
        "findings_awaiting_validation": len(p08.get("likely") or []) + len(p08.get("unverified") or []),
    }
    out = store.project_dir / "methodology_live.json"
    out.write_text(json.dumps(snap, indent=2), encoding="utf-8")
    return out


def get_live_control_snapshot(
    store: Any | None,
    *,
    run_id: str = "",
    runs_dir: str | Path | None = None,
) -> dict[str, Any]:
    """
    Assemble full live assessment state strictly grounded in CURRENT RUN native strix.real telemetry.
    NEVER imports prior-run completions or prior-run findings into the active assessment status.
    Exposes separate structured views for Current Assessment, Previous Assessments, and Historical Findings.
    """
    if store is None:
        return {
            "active_session": False,
            "current_run_id": "",
            "engine": "native_strix",
            "emergency_stopped": False,
            "counts": {"selected": 0, "running": 0, "completed": 0, "pending": 0, "waiting": 0, "failed": 0, "blocked": 0, "blocked_unavailable": 0},
            "truth_counts": {},
            "selected": [],
            "running": [],
            "completed": [],
            "pending": [],
            "waiting": [],
            "failed": [],
            "blocked": [],
            "tools": [],
            "native_agents": [],
            "native_skills_loaded": [],
            "native_tools_invoked": [],
            "evidence_count": 0,
            "findings_confirmed": 0,
            "findings_awaiting": 0,
            "agents_active": [],
            "agent_activity": [],
            "current_assessment": {},
            "previous_assessments": [],
            "historical_findings": [],
        }
    from enterprise.safety import check_emergency_stop, normalize_host
    from nexus.native_bridge import COMPLETED_TRUTH_STATES, TRUTH_STATES, sync_native_run_telemetry

    proj_meta = store.load_project() or {}
    manifest_d = proj_meta.get("manifest") or {}
    current_run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    run_rec = store.get_assessment_run(current_run_id) if (current_run_id and hasattr(store, "get_assessment_run")) else None

    # Sync live native strix.real telemetry ONLY from a native run folder verified to belong to current_run_id!
    native_tel: dict[str, Any] = (
        store.load_run_dataset(current_run_id, "native_run_telemetry", {})
        if (current_run_id and hasattr(store, "load_run_dataset"))
        else {}
    ) or {}
    is_ro_store = bool(getattr(store, "read_only", False))
    run_st_low = str((run_rec or {}).get("status") or "").strip().lower()
    is_terminal_run = bool(
        (run_rec or {}).get("ended_at")
        or (run_rec or {}).get("finished_at")
        or (run_rec or {}).get("completed_at")
        or run_st_low in {"completed", "done", "finished", "failed", "interrupted", "cancelled", "stopped", "timed_out"}
    )
    # Avoid expensive read-write re-ingestion of 7,000+ row agents.db on read-only dashboard polls or already-synced completed runs
    global _LIVE_SYNC_TTL_CACHE
    if "_LIVE_SYNC_TTL_CACHE" not in globals():
        _LIVE_SYNC_TTL_CACHE = {}
    _sync_cache_k = (str(getattr(store, "project_dir", "")), str(current_run_id or ""))
    _now_sync_m = time.monotonic()
    _last_sync_hit = _LIVE_SYNC_TTL_CACHE.get(_sync_cache_k)
    _recently_synced = bool(_last_sync_hit and (_now_sync_m - _last_sync_hit[0]) < 45.0 and native_tel)
    if not is_ro_store and not (is_terminal_run and native_tel) and not _recently_synced:
        try:
            bound_dir = str((run_rec or {}).get("native_run_dir") or "")
            if bound_dir and Path(bound_dir).is_dir():
                if not is_ro_store:
                    native_tel = sync_native_run_telemetry(store, bound_dir, run_id=current_run_id)
                    _LIVE_SYNC_TTL_CACHE[_sync_cache_k] = (time.monotonic(), True)
            elif not is_ro_store:
                rbase = Path(runs_dir).expanduser() if runs_dir else (Path.cwd() / "strix_runs")
                if not rbase.is_dir():
                    rbase = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "strix_runs")
                seed = str(manifest_d.get("seed_url") or proj_meta.get("primary_domain") or "")
                if seed and rbase.is_dir():
                    from nexus.universal_hook import _find_matching_strix_run
                    h, rd, _ = normalize_host(seed)
                    mrun = _find_matching_strix_run(rbase, h, rd, baseline=None)
                    if mrun:
                        cand_tel = sync_native_run_telemetry(store, mrun, run_id=current_run_id)
                        if not cand_tel.get("ownership_rejected"):
                            native_tel = cand_tel
                            _LIVE_SYNC_TTL_CACHE[_sync_cache_k] = (time.monotonic(), True)
        except Exception:
            pass

    catalog = resolve_methodology_catalog(store, run_id=current_run_id, fresh_run=False)
    plan = (
        store.load_run_dataset(current_run_id, "methodology_plan", {})
        if (current_run_id and hasattr(store, "load_run_dataset"))
        else {}
    ) or store.load_dataset("methodology_plan", {}) or {}
    prog_raw = (
        store.get_run_methodology_states(current_run_id)
        if (current_run_id and hasattr(store, "get_run_methodology_states"))
        else (store.load_dataset("methodology_progress", {}) or {})
    )
    sel_set = set(plan.get("selected_ids") or [])

    # Strictly current-run findings & evidence (historical findings separated below!)
    cur_p08 = (
        store.load_run_dataset(current_run_id, "p08_validated_findings", {})
        if (current_run_id and hasattr(store, "load_run_dataset"))
        else {}
    ) or {}
    cur_run_findings = store.get_run_findings(current_run_id) if (current_run_id and hasattr(store, "get_run_findings")) else []
    tool_logs = store.get_tool_logs(run_id=current_run_id) if (current_run_id and hasattr(store, "get_tool_logs")) else []
    ev_rows = store.get_evidence(run_id=current_run_id) if (current_run_id and hasattr(store, "get_evidence")) else []
    agent_mat = store.load_dataset("nexus_agent_execution_matrix", {})
    agent_act = store.load_dataset("nexus_agent_activity", [])
    sched_tel = store.load_dataset("nexus_scheduler_telemetry", {})

    from nexus.execution_state import compute_counters_14, infer_state_17_from_record

    running, completed, waiting, failed, blocked = [], [], [], [], []
    truth_counts: dict[str, int] = {st: 0 for st in TRUTH_STATES}
    for m in catalog:
        if sel_set and m["id"] not in sel_set:
            continue
        prec = prog_raw.get(m["id"]) or {}
        st = str(prec.get("status") or ("not_implemented" if m["availability_status"] == "not_implemented" else "selected"))
        t_st = str(prec.get("truth_state") or ("Unsupported" if st == "not_implemented" else ("Selected" if st in ("selected", "pending") else st.title())))
        s17 = infer_state_17_from_record(prec)
        if t_st in truth_counts:
            truth_counts[t_st] += 1
        team = (plan.get("methodology_teams") or {}).get(m["id"]) or m.get("agent_team") or []
        item = {
            "id": m["id"],
            "label": m["label"],
            "category": m["category"],
            "run_id": current_run_id,
            "attempt_no": int(prec.get("current_attempt") or 1),
            "agents": prec.get("native_agents") or m["agents"],
            "team_agents": [s["agent_id"] for s in team],
            "tools": m["required_tools"],
            "status": st,
            "state_17": s17,
            "truth_state": t_st,
            "evidence_ref": str(prec.get("evidence_ref") or ""),
            "note": str(prec.get("note") or m["session_note"]),
        }
        if s17 == "RUNNING":
            running.append(item)
        elif s17 in ("EXECUTED", "CONFIRMED", "NOT_CONFIRMED", "CANDIDATE_FOUND"):
            completed.append(item)
        elif s17 == "FAILED":
            failed.append(item)
        elif s17 in ("BLOCKED_SCOPE", "BLOCKED_CONFIG", "BLOCKED_APPROVAL", "NOT_APPLICABLE"):
            blocked.append(item)
        elif s17 != "NOT_SELECTED":
            waiting.append(item)

    c14_pack = compute_counters_14(prog_raw, total_implemented=len(catalog))
    c14 = native_tel.get("counters_14") or c14_pack["counters_14"]
    s17_counts = native_tel.get("state_17_counts") or c14_pack["state_17_counts"]
    comp_gate = native_tel.get("completion_gate") or {}
    overall_status = comp_gate.get("overall_assessment_status") or native_tel.get("overall_assessment_status") or (run_rec or {}).get("status", "ready")

    all_runs = store.list_assessment_runs() if hasattr(store, "list_assessment_runs") else []
    previous_assessments = [r for r in all_runs if r.get("run_id") != current_run_id]
    historical_findings = store.get_historical_findings(exclude_run_id=current_run_id) if hasattr(store, "get_historical_findings") else []

    cur_confirmed_cnt = max(
        len(cur_p08.get("confirmed") or []),
        sum(1 for f in cur_run_findings if str(f.get("classification") or "").upper() in ("CONFIRMED", "VERIFIED")),
        int(native_tel.get("findings_count") or 0),
    )
    cur_awaiting_cnt = len(cur_p08.get("likely") or []) + len(cur_p08.get("unverified") or [])

    return {
        "active_session": True,
        "current_run_id": current_run_id,
        "current_run_meta": run_rec or {},
        "engine": "native_strix",
        "native_run_status": native_tel.get("run_status", "ready"),
        "overall_assessment_status": overall_status,
        "counters_14": c14,
        "state_17_counts": s17_counts,
        "completion_gate": comp_gate,
        "native_run_dir": native_tel.get("run_dir", ""),
        "native_agents": list(native_tel.get("native_agents") or []),
        "native_skills_loaded": list(native_tel.get("skills_loaded") or []),
        "native_tools_invoked": list(native_tel.get("tools_invoked") or []),
        "native_coverage_entries": int(native_tel.get("coverage_entries_count") or 0),
        "mcp_calls_count": int(native_tel.get("mcp_calls_count") or 0),
        "mcp_tools_used": list(native_tel.get("mcp_tools_used") or []),
        "recent_findings": [
            {
                "id": f.get("id", ""),
                "title": f.get("title", ""),
                "methodology_id": f.get("methodology_id", ""),
                "severity": f.get("severity", ""),
                "validation_status": f.get("validation_status") or f.get("classification", ""),
                "confidence": f.get("confidence", ""),
                "evidence_refs": list(f.get("evidence_refs") or []),
                "endpoint": f.get("endpoint", "/"),
            }
            for f in (list((cur_p08 or {}).get("confirmed") or []) + list((cur_p08 or {}).get("likely") or []) + list((cur_p08 or {}).get("unverified") or []))[:15]
        ],
        "recent_evidence": [
            {
                "evidence_id": er.get("evidence_id", ""),
                "finding_id": er.get("finding_id", ""),
                "tool_used": er.get("tool_used", ""),
                "validation_result": er.get("validation_result", ""),
                "sha256": str(er.get("sha256") or "")[:16],
            }
            for er in ev_rows[-15:]
        ],
        "truth_counts": truth_counts,
        "emergency_stopped": check_emergency_stop(store.project_dir),
        "project_id": proj_meta.get("project_id", ""),
        "domain": proj_meta.get("primary_domain", ""),
        "assessment_mode": plan.get("assessment_mode", "full"),
        "profile_name": plan.get("profile_name", "Recommended"),
        "scheduler_config": plan.get("scheduler_config") or load_scheduler_config(),
        "scheduler_telemetry": sched_tel,
        "failed_tasks": list(sched_tel.get("failed_tasks") or []),
        "agent_health": dict(sched_tel.get("agent_health") or {}),
        "methodology_agents_map": dict(sched_tel.get("methodology_agents_map") or {}),
        "counts": {
            "selected": len(sel_set),
            "running": len(running),
            "completed": len(completed),
            "pending": len(waiting),
            "waiting": len(waiting),
            "failed": len(failed),
            "blocked": len(blocked),
            "blocked_unavailable": len(blocked),
        },
        "running": running,
        "completed": completed,
        "pending": waiting,
        "waiting": waiting,
        "failed": failed,
        "blocked": blocked,
        "current_assessment": {
            "run_id": current_run_id,
            "mode": plan.get("assessment_mode", "full"),
            "status": (run_rec or {}).get("status", "running"),
            "started_at": (run_rec or {}).get("started_at", ""),
            "native_run_dir": native_tel.get("run_dir", ""),
            "completed_count": len(completed),
            "selected_count": len(sel_set),
            "findings_confirmed": cur_confirmed_cnt,
        },
        "previous_assessments": previous_assessments,
        "historical_findings": historical_findings,
        "tools": [
            {
                "tool": t.get("tool"),
                "phase": "native",
                "rc": 0,
                "summary": f"{t.get('count', 0)} native call(s)",
                "log_path": native_tel.get("run_dir", ""),
                "time": str(native_tel.get("synced_at", ""))[11:19],
            }
            for t in (native_tel.get("tools_invoked") or [])[:20]
        ] or [
            {
                "tool": t.get("tool_name"),
                "phase": t.get("phase_id"),
                "rc": t.get("exit_code"),
                "summary": t.get("summary", ""),
                "log_path": t.get("log_path", ""),
                "time": str(t.get("started_at", ""))[11:19],
            }
            for t in tool_logs[-20:]
        ],
        "evidence_count": len(ev_rows) + int(native_tel.get("coverage_entries_count") or 0),
        "findings_confirmed": cur_confirmed_cnt,
        "findings_awaiting": cur_awaiting_cnt,
        "agents_active": [
            {
                "id": ag.get("agent_id", ""),
                "name": ag.get("name", ""),
                "status": ag.get("status", ""),
                "skills": ag.get("skills") or [],
                "tools": list(ag.get("tools_executed") or ag.get("tools") or []),
                "evidence_count": len(ag.get("evidence_refs") or []),
                "received_task": True,
                "results_processed": ag.get("status") == "completed",
            }
            for ag in (native_tel.get("native_agents") or [])
        ] or [
            {
                "id": aid,
                "received_task": bool(rec.get("received_task")),
                "results_processed": bool(rec.get("results_processed")),
                "tools": rec.get("tools_invoked") or [],
                "evidence_count": len(rec.get("evidence_ids") or []),
            }
            for aid, rec in sorted(agent_mat.items())
            if isinstance(rec, dict)
        ],
        "agent_activity": list(agent_act[-20:]) if isinstance(agent_act, list) else [],
    }


def trigger_live_control_action(
    action: str,
    *,
    store: Any | None = None,
    pause_file: str = "",
    pane_id: str = "",
    sock: str = "",
) -> dict[str, Any]:
    """Execute real native STRIX process control action (pause / resume / toggle / stop / clear_stop)."""
    act = (action or "").strip().lower()
    toggle_sh = STRIX_HOME / "strix_pause_toggle.sh"

    if act in ("pause", "resume", "toggle"):
        if pause_file and pane_id and toggle_sh.is_file():
            subprocess.run([str(toggle_sh), pause_file, pane_id, sock or "-", act], check=False, capture_output=True)
            paused = Path(pause_file).is_file() and "PAUSED" in Path(pause_file).read_text(encoding="utf-8", errors="ignore")
            return {"ok": True, "action": act, "paused": paused, "message": "Native STRIX PAUSED safely (SIGSTOP)." if paused else "Native STRIX RESUMED cleanly (SIGCONT)."}
        # Never signal global live interactive TUI sessions during automated tests unless explicit pause_file+pane_id were passed
        if os.environ.get("STRIX_TEST_MODE", "") == "1":
            return {
                "ok": False,
                "action": act,
                "test_isolated": True,
                "message": "Skipped global live-session pause/resume during STRIX_TEST_MODE.",
            }
        # Check BOTH canonical /tmp/strix-session-*.meta (created by bin/strix) and legacy strix-pause-*.meta
        meta_files = sorted(set(list(Path("/tmp").glob("strix-session-*.meta")) + list(Path("/tmp").glob("strix-pause-*.meta"))))
        if meta_files and toggle_sh.is_file():
            hit = 0
            target_pdir = str(store.project_dir.resolve()) if store is not None else ""
            for mf in meta_files:
                try:
                    # Scope signaling strictly to sessions matching `store.project_dir` when `store` is supplied
                    if target_pdir and mf.name.startswith("strix-session-") and mf.name.endswith(".meta"):
                        sess_pid = mf.name[len("strix-session-"):-len(".meta")]
                        from strix_paths import get_run_dir
                        sess_json_p = get_run_dir() / f"strix-interactive-{sess_pid}.json"
                        if sess_json_p.is_file():
                            sj = json.loads(sess_json_p.read_text(encoding="utf-8", errors="ignore") or "{}")
                            bound_pdirs = {
                                str(Path(str(sj.get("project_dir"))).resolve())
                                for _ in [1]
                                if sj.get("project_dir")
                            }
                            for br in (sj.get("bound_runs") or []):
                                if isinstance(br, dict) and br.get("project_dir"):
                                    bound_pdirs.add(str(Path(str(br["project_dir"])).resolve()))
                            if bound_pdirs and target_pdir not in bound_pdirs:
                                continue
                    parts = mf.read_text(encoding="utf-8", errors="ignore").strip().split("|")
                    if len(parts) >= 2:
                        sf, tp = parts[0], parts[1]
                        sk = parts[2] if len(parts) >= 3 and parts[2] else "-"
                        subprocess.run([str(toggle_sh), sf, tp, sk, act], check=False, capture_output=True)
                        hit += 1
                except Exception:
                    continue
            if hit:
                return {"ok": True, "action": act, "sessions": hit, "message": f"Executed '{act}' on {hit} active native STRIX session(s)."}
        return {"ok": False, "action": act, "message": "No active tmux native STRIX scan found to pause/resume."}

    if act == "stop":
        signaled = False
        scope_tokens: list[str] = []
        if store is not None:
            stop_p = store.project_dir / "EMERGENCY_STOP"
            stop_p.write_text(f"Operator triggered STOP from STRIX Live Control at {_utc_now()}\n", encoding="utf-8")
            scope_tokens.append(str(store.project_dir))
            if store.project_dir.name:
                scope_tokens.append(store.project_dir.name)
        # Strictly scope SIGTERM to strix.real processes belonging to THIS project (never kill unrelated scans or live sessions during tests!)
        if not (os.environ.get("STRIX_TEST_MODE", "") == "1" and not scope_tokens):
            try:
                r_pg = subprocess.run(["pgrep", "-x", "strix.real"], capture_output=True, text=True, check=False)
                pids = [p.strip() for p in r_pg.stdout.splitlines() if p.strip().isdigit()]
                for pid_s in pids:
                    try:
                        if scope_tokens:
                            cmdline = Path(f"/proc/{pid_s}/cmdline").read_bytes().decode("utf-8", errors="ignore").replace("\x00", " ")
                            if not any(tok in cmdline for tok in scope_tokens):
                                continue
                        os.kill(int(pid_s), 15)  # SIGTERM for graceful native shutdown
                        signaled = True
                    except OSError:
                        pass
            except Exception:
                pass
        if store is None and not signaled:
            return {"ok": False, "action": "stop", "message": "No active project store or native strix.real process found to stop."}
        return {
            "ok": True,
            "action": "stop",
            "native_signaled": signaled,
            "stop_file": str(store.project_dir / "EMERGENCY_STOP") if store is not None else "",
            "message": f"EMERGENCY_STOP activated{' & SIGTERM sent to matching native strix.real' if signaled else ' (no matching strix.real PID found for this project)'}.",
        }

    if act == "clear_stop":
        if store is None:
            return {"ok": False, "action": "clear_stop", "message": "No active project store bound."}
        stop_p = store.project_dir / "EMERGENCY_STOP"
        stop_p.unlink(missing_ok=True)
        return {"ok": True, "action": "clear_stop", "message": "EMERGENCY_STOP cleared. Assessment may resume cleanly."}

    return {"ok": False, "action": act, "message": f"Unknown control action: {act}"}


def render_live_console_snapshot(store: Any, *, run_id: str = "") -> str:
    """Render clean ANSI terminal progress board strictly scoped to CURRENT RUN (completed items dimmed & struck through)."""
    eff_rid = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    catalog = resolve_methodology_catalog(store, run_id=eff_rid, fresh_run=False)
    plan = (
        store.load_run_dataset(eff_rid, "methodology_plan", {})
        if (eff_rid and hasattr(store, "load_run_dataset"))
        else {}
    ) or store.load_dataset("methodology_plan", {}) or {}
    sel_set = set(plan.get("selected_ids") or [])
    p08 = (
        store.load_run_dataset(eff_rid, "p08_validated_findings", {})
        if (eff_rid and hasattr(store, "load_run_dataset"))
        else {}
    ) or {}
    mode_lbl = str(plan.get("assessment_mode") or "full").upper()
    lines = [
        f"{ANSI_BOLD}{ANSI_CYAN}═══ STRIX RED TEAM CONTROL CENTER │ CURRENT RUN: {eff_rid or 'UNASSIGNED'} ({mode_lbl} | {len(sel_set)}/{len(catalog)} selected | profile={plan.get('profile_name','Recommended')}) ═══{ANSI_RESET}"
    ]
    for cat in CATEGORIES:
        cat_items = [m for m in catalog if m["category"] == cat and m["id"] in sel_set]
        if not cat_items:
            continue
        lines.append(f"{ANSI_BOLD}{ANSI_PURPLE}▸ {cat} ({len(cat_items)}){ANSI_RESET}")
        for m in cat_items:
            st = m["session_status"]
            ag = ",".join(m["agents"])
            if st == "completed":
                lines.append(f"  {ANSI_DIM_STRIKE}[✓] {m['label']} ({ag}) — completed{ANSI_RESET}")
            elif st == "running":
                lines.append(f"  {ANSI_CYAN}[▶] {ANSI_BOLD}{m['label']}{ANSI_RESET}{ANSI_CYAN} ({ag}) — running{ANSI_RESET}")
            elif st == "failed":
                lines.append(f"  {ANSI_RED}[✗] {m['label']} ({ag}) — failed: {m['session_note']}{ANSI_RESET}")
            elif st.startswith("blocked"):
                lines.append(f"  {ANSI_YELLOW}[⊘] {m['label']} ({ag}) — {st}: {m['session_note']}{ANSI_RESET}")
            elif st == "not_implemented":
                lines.append(f"  {ANSI_GRAY}[—] {m['label']} ({ag}) — NOT IMPLEMENTED{ANSI_RESET}")
            else:
                ap = f" {ANSI_YELLOW}[APPROVAL]{ANSI_RESET}" if m["approval_required"] else ""
                lines.append(f"  {ANSI_GRAY}[○] {m['label']} ({ag}) — pending{ANSI_RESET}{ap}")
    lines.append(
        f"{ANSI_GRAY}Findings confirmed: {len(p08.get('confirmed') or [])} | Awaiting verification: {len(p08.get('likely') or []) + len(p08.get('unverified') or [])} | Hotkeys: F2 Settings · F9 Pause/Resume{ANSI_RESET}"
    )
    return "\n".join(lines)


# ==============================================================================
# 4. TESTABLE UI STATE CONTROLLER + CYBERPUNK RED TEAM CONTROL CENTER (CURSES)
# ==============================================================================

_AVAIL_BADGE: dict[str, tuple[str, int]] = {
    "tested": ("TESTED", 2),
    "integrated": ("INTEGRATED", 1),
    "available": ("AVAILABLE", 1),
    "requires_configuration": ("REQ-CFG", 6),
    "requires_approval": ("APPROVAL", 3),
    "unavailable": ("BLOCKED", 4),
    "not_implemented": ("NOT IMPL", 9),
}


class SettingsUIController:
    """
    Pure-Python state & interaction controller powering the Cyberpunk Red Team Curses TUI.
    Handles category navigation, collapsible groups, live search, checkboxes, invert,
    all 10 professional presets, custom profile management, mouse hit-testing, and Live Control.
    """

    def __init__(
        self,
        catalog: list[dict[str, Any]],
        initial_selected: set[str],
        initial_mode: str = "full",
        initial_preset: str = "recommended",
        initial_profile_name: str = "Recommended",
        *,
        store: Any | None = None,
        pause_file: str = "",
        pane_id: str = "",
        sock: str = "",
    ):
        self.catalog = catalog
        self.by_id = {m["id"]: m for m in catalog}
        self.store = store
        self.pause_file = pause_file
        self.pane_id = pane_id
        self.sock = sock

        self.selected: set[str] = {
            x for x in normalize_methodology_ids(initial_selected, include_extended=True)
            if x in self.by_id
        }
        self.mode: str = initial_mode if initial_mode in ASSESSMENT_MODES else "full"
        self.preset: str = initial_preset or "recommended"
        self.profile_name: str = initial_profile_name or self.preset.title()

        self.tabs: list[str] = ["ALL"] + list(CATEGORIES) + ["LIVE CONTROL"]
        self.active_tab_idx: int = 0
        self.collapsed_categories: set[str] = set()
        self.search_query: str = ""
        self.search_active: bool = False
        self.cursor_idx: int = 0
        self.top_offset: int = 0
        self.live_subview: int = 0  # 0=Overview, 1=Logs, 2=Agents, 3=Methodologies, 4=Failed
        self.live_scroll_offset: int = 0
        self.saved_only: bool = False
        self.flash_until: float = 0.0
        self.flash_id: str = ""
        self.status_msg: str = (
            "A:Select All(180) · D:Deselect · C:Category · R:Recommended · I:Invert · "
            "E:Approve Eligible · F:Fix Config · P:Policy · O:Approve Item · Enter:Apply · Esc:Close"
        )

    def refresh_catalog(self) -> None:
        """Reload live readiness, approval policy, and AuthSessionManager statuses while preserving selections."""
        had_ext = any(bool(m.get("is_extended") or m["id"] in EXTENDED_METHODOLOGY_IDS) for m in self.catalog)
        self.catalog = resolve_methodology_catalog(self.store, include_extended=(True if had_ext else None))
        self.by_id = {m["id"]: m for m in self.catalog}

    def readiness_summary_counts(self) -> dict[str, int]:
        """Compute separated selected vs execution-readiness counts directly from live catalog."""
        cnt = {
            "total": len(self.catalog),
            "selected": len(self.selected),
            "ready": 0,
            "approval": 0,
            "config": 0,
            "scope": 0,
            "blocked": 0,
            "not_implemented": 0,
            "running": 0,
            "completed": 0,
            "failed": 0,
        }
        for m in self.catalog:
            rs = str(m.get("readiness_status") or "").upper()
            if rs == "READY":
                cnt["ready"] += 1
            elif rs == "APPROVAL REQUIRED":
                cnt["approval"] += 1
            elif rs == "CONFIGURATION REQUIRED":
                cnt["config"] += 1
            elif rs == "SCOPE REQUIRED":
                cnt["scope"] += 1
            elif rs == "NOT IMPLEMENTED":
                cnt["not_implemented"] += 1
            elif rs == "RUNNING":
                cnt["running"] += 1
            elif rs == "COMPLETED":
                cnt["completed"] += 1
            elif rs == "FAILED":
                cnt["failed"] += 1
            elif rs in ("BLOCKED", "TOOL MISSING"):
                cnt["blocked"] += 1
        return cnt

    def readiness_summary_bar(self) -> str:
        c = self.readiness_summary_counts()
        return (
            f"SELECTED: {c['selected']}/{c['total']} | READY: {c['ready']} | "
            f"APPROVAL: {c['approval']} | CONFIG: {c['config']} | "
            f"BLOCKED: {c['blocked']} | NOT IMPLEMENTED: {c['not_implemented']}"
        )

    def bulk_confirmation_summary(self) -> dict[str, Any]:
        """Return honest confirmation counts separating selected, ready, approval, config, unavailable & auto-deps."""
        resolved_all, auto_deps = resolve_dependencies(self.selected)
        sel_items = [self.by_id[mid] for mid in resolved_all if mid in self.by_id]
        ready_cnt = sum(1 for m in sel_items if m.get("readiness_status") in ("READY", "COMPLETED"))
        appr_cnt = sum(1 for m in sel_items if m.get("readiness_status") == "APPROVAL REQUIRED")
        cfg_cnt = sum(1 for m in sel_items if m.get("readiness_status") == "CONFIGURATION REQUIRED")
        unavail_cnt = sum(1 for m in sel_items if m.get("readiness_status") in ("BLOCKED", "TOOL MISSING", "NOT IMPLEMENTED", "FAILED"))
        return {
            "selected": len(self.selected),
            "resolved_total": len(resolved_all),
            "auto_dependencies": len(auto_deps),
            "ready": ready_cnt,
            "approval_required": appr_cnt,
            "config_required": cfg_cnt,
            "unavailable": unavail_cnt,
            "message": (
                f"Selected {len(self.selected)}/{len(self.catalog)} (+{len(auto_deps)} deps) — "
                f"READY: {ready_cnt} | APPROVAL: {appr_cnt} | CONFIG: {cfg_cnt} | BLOCKED/UNAVAIL: {unavail_cnt}"
            ),
        }

    @property
    def current_tab(self) -> str:
        return self.tabs[self.active_tab_idx]

    def set_tab(self, idx: int) -> None:
        self.active_tab_idx = idx % len(self.tabs)
        self.cursor_idx = 0
        self.top_offset = 0
        self.live_scroll_offset = 0
        self.flash_until = time.monotonic() + 0.18

    def set_live_subview(self, subview_idx: int) -> None:
        self.live_subview = max(0, min(4, int(subview_idx)))
        self.live_scroll_offset = 0

    def scroll_live(self, delta: int, max_offset: int | None = None) -> int:
        nxt = max(0, self.live_scroll_offset + int(delta))
        if max_offset is not None:
            nxt = min(nxt, max(0, int(max_offset)))
        self.live_scroll_offset = nxt
        return self.live_scroll_offset

    def next_tab(self) -> None:
        self.set_tab(self.active_tab_idx + 1)

    def prev_tab(self) -> None:
        self.set_tab(self.active_tab_idx - 1)

    def toggle_category_collapse(self, category: str) -> bool:
        if category in self.collapsed_categories:
            self.collapsed_categories.remove(category)
            self.status_msg = f"Expanded category: {category}"
            return True
        self.collapsed_categories.add(category)
        self.status_msg = f"Collapsed category: {category}"
        return False

    def category_counts(self, category: str) -> tuple[int, int, int]:
        """Return (selected_count, total_count, implemented_count) for a category."""
        items = [m for m in self.catalog if m["category"] == category]
        sel_c = sum(1 for m in items if m["id"] in self.selected)
        impl_c = sum(1 for m in items if m.get("implemented", True))
        return sel_c, len(items), impl_c

    def filtered_rows(self) -> list[tuple[str, Any]]:
        """Return visible rows [('cat', name) | ('item', dict)] respecting active tab, collapse, & search."""
        tab = self.current_tab
        if tab == "LIVE CONTROL":
            return []
        q = self.search_query.strip().lower()
        out: list[tuple[str, Any]] = []
        cats_to_show = CATEGORIES if tab == "ALL" else [tab]
        for cat in cats_to_show:
            items = []
            for m in self.catalog:
                if m["category"] != cat:
                    continue
                if q:
                    blob = (
                        f"{m['id']} {m['label']} {m['category']} {m['description']} "
                        f"{' '.join(m['agents'])} {' '.join(m['required_tools'])} {' '.join(m.get('optional_tools') or [])} "
                        f"{m['availability_status']} {m['session_status']} {m['execution_mode']} {m.get('assessment_type', '')}"
                    ).lower()
                    if q not in blob:
                        continue
                items.append(m)
            if items:
                out.append(("cat", cat))
                if cat not in self.collapsed_categories or q:
                    for it in items:
                        out.append(("item", it))
        return out

    def selectable_row_indices(self, rows: list[tuple[str, Any]] | None = None) -> list[int]:
        r = rows if rows is not None else self.filtered_rows()
        # Allow navigating both category headers (for expand/collapse) and items!
        return list(range(len(r)))

    def current_row(self, rows: list[tuple[str, Any]] | None = None) -> tuple[str, Any] | None:
        r = rows if rows is not None else self.filtered_rows()
        if not r:
            self.cursor_idx = 0
            return None
        self.cursor_idx = max(0, min(self.cursor_idx, len(r) - 1))
        return r[self.cursor_idx]

    def toggle_item(self, mid: str) -> bool:
        m = self.by_id.get(mid)
        if not m:
            return False
        if m["availability_status"] == "not_implemented":
            self.status_msg = f"NOT IMPLEMENTED: '{m['label']}' has no automated execution handler in STRIX yet."
            return False
        if m["session_status"] == "completed":
            self.status_msg = f"'{m['label']}' is already COMPLETED in this session (preserved)."
            return False
        if m["session_status"] == "running":
            self.status_msg = f"'{m['label']}' is currently RUNNING (cannot interrupt safely)."
            return False
        if not m["available"]:
            self.status_msg = f"UNAVAILABLE: {m['unavailable_reason']}"
            return False
        if mid in self.selected:
            self.selected.remove(mid)
            self.status_msg = f"Deselected '{m['label']}' ({len(self.selected)} selected)."
        else:
            self.selected.add(mid)
            if m["execution_mode"] == "active" and self.mode == "passive":
                self.mode = "full"
            self.status_msg = f"Selected '{m['label']}' ({len(self.selected)} selected)."
        self.preset = "custom"
        self.profile_name = "Custom"
        self.flash_id = mid
        self.flash_until = time.monotonic() + 0.25
        return True

    def toggle_current(self) -> bool:
        row = self.current_row()
        if not row:
            return False
        kind, payload = row
        if kind == "cat":
            return self.toggle_category_collapse(payload)
        return self.toggle_item(payload["id"])

    def select_all(self, *, current_scope_only: bool = False) -> int:
        """
        GLOBAL SELECT ALL across all 180 methodologies by default (including outside visible category).
        Separates selection from execution readiness: selects every entry, resolves dependencies,
        and displays honest confirmation counts of READY, APPROVAL, CONFIG, and BLOCKED/UNAVAILABLE.
        """
        pool = (
            [payload for k, payload in self.filtered_rows() if k == "item"]
            if (current_scope_only and self.current_tab not in ("ALL", "LIVE CONTROL"))
            else self.catalog
        )
        for m in pool:
            if not current_scope_only and self.mode == "passive":
                self.mode = "full"
            self.selected.add(m["id"])
        # Resolve dependencies automatically
        resolved_all, _ = resolve_dependencies(self.selected)
        self.selected.update(resolved_all)
        self.preset = "full_all_180" if not current_scope_only else "custom"
        self.profile_name = "All 180 Methodologies" if not current_scope_only else f"Category: {self.current_tab}"
        conf = self.bulk_confirmation_summary()
        self.status_msg = conf["message"]
        return len(self.selected)

    def select_all_global(self) -> int:
        return self.select_all(current_scope_only=False)

    def select_all_implemented(self) -> int:
        self.mode = "full"
        self.selected = {m["id"] for m in self.catalog if m.get("implemented", True)}
        resolved_all, _ = resolve_dependencies(self.selected)
        self.selected.update(resolved_all)
        self.preset = "all_implemented"
        self.profile_name = "All Implemented"
        self.status_msg = self.bulk_confirmation_summary()["message"]
        return len(self.selected)

    def select_all_passive(self) -> int:
        self.mode = "passive"
        self.selected = {m["id"] for m in self.catalog if m.get("execution_mode") == "passive"}
        resolved_all, _ = resolve_dependencies(self.selected)
        self.selected.update(x for x in resolved_all if self.by_id[x]["execution_mode"] == "passive")
        self.preset = "passive"
        self.profile_name = "All Passive"
        self.status_msg = self.bulk_confirmation_summary()["message"]
        return len(self.selected)

    def select_all_active(self) -> int:
        self.mode = "active"
        self.selected = {m["id"] for m in self.catalog if m.get("execution_mode") == "active"}
        resolved_all, _ = resolve_dependencies(self.selected)
        self.selected.update(resolved_all)
        self.preset = "active"
        self.profile_name = "All Active (+Deps)"
        self.status_msg = self.bulk_confirmation_summary()["message"]
        return len(self.selected)

    def select_all_red_team(self) -> int:
        self.mode = "full"
        self.apply_preset("full_red_team")
        self.status_msg = self.bulk_confirmation_summary()["message"]
        return len(self.selected)

    def select_category(self) -> int:
        if self.current_tab in ("ALL", "LIVE CONTROL"):
            return self.select_all(current_scope_only=False)
        return self.select_all(current_scope_only=True)

    def deselect_all(self, *, current_scope_only: bool = False) -> int:
        if current_scope_only and self.current_tab not in ("ALL", "LIVE CONTROL"):
            for k, payload in self.filtered_rows():
                if k == "item" and payload["session_status"] not in ("completed", "running"):
                    self.selected.discard(payload["id"])
        else:
            self.selected = {m["id"] for m in self.catalog if m["session_status"] in ("completed", "running")}
        self.preset = "custom"
        self.profile_name = "Custom"
        self.status_msg = f"Deselected pending methodologies ({len(self.selected)}/{len(self.catalog)} remaining)."
        return len(self.selected)

    def approve_all_eligible_action(self, *, include_intrusive: bool = False) -> dict[str, Any]:
        from nexus.config_manager import approve_all_eligible
        res = approve_all_eligible(include_intrusive=include_intrusive)
        self.refresh_catalog()
        c = self.readiness_summary_counts()
        self.status_msg = (
            f"Approved {res['eligible_approved_count']} eligible check(s) (policy={res['approval_profile']}; "
            f"{res['still_requires_approval_count']} still require explicit approval) · READY: {c['ready']}/{c['total']}"
        )
        return res

    def fix_all_configuration_action(self) -> dict[str, Any]:
        from nexus.readiness_engine import run_fix_configuration_and_audit
        res = run_fix_configuration_and_audit(store=self.store)
        self.refresh_catalog()
        fx = res.get("fix_result") or {}
        c = self.readiness_summary_counts()
        self.status_msg = (
            f"Auto-fixed {len(fx.get('auto_fixed') or [])} item(s); {len(fx.get('manual_action_required') or [])} external item(s) need operator input · "
            f"READY: {c['ready']}/{c['total']} | CONFIG: {c['config']}"
        )
        return res

    def invert_selection(self) -> int:
        rows = self.filtered_rows()
        pool = [payload for k, payload in rows if k == "item"] if rows else self.catalog
        toggled = 0
        for m in pool:
            if not m["available"] or m["session_status"] in ("completed", "running"):
                continue
            if self.mode == "passive" and m["execution_mode"] != "passive":
                continue
            if m["id"] in self.selected:
                self.selected.remove(m["id"])
            else:
                self.selected.add(m["id"])
            toggled += 1
        self.preset = "custom"
        self.profile_name = "Custom"
        self.status_msg = f"Inverted {toggled} eligible item(s) ({len(self.selected)} selected)."
        return len(self.selected)

    def apply_preset(self, preset_key: str) -> int:
        pk = preset_key.strip().lower()
        if pk in BUILT_IN_PRESETS:
            bp = BUILT_IN_PRESETS[pk]
            self.mode = bp["mode"]
            self.selected = set(ids_for_mode(pk, self.catalog))
            self.preset = pk
            self.profile_name = bp["label"]
            self.status_msg = f"Loaded preset '{bp['label']}' ({len(self.selected)} checks, {self.mode.upper()})."
        elif pk == "passive":
            self.mode = "passive"
            self.selected = set(ids_for_mode("passive", self.catalog))
            self.preset = "passive"
            self.profile_name = "Passive Only"
            self.status_msg = f"PASSIVE MODE active ({len(self.selected)} read-only methodologies)."
        elif pk == "active":
            self.mode = "active"
            self.selected = set(ids_for_mode("active", self.catalog))
            self.preset = "active"
            self.profile_name = "Active Only"
            self.status_msg = f"ACTIVE MODE active ({len(self.selected)} active methodologies + auto deps)."
        elif pk in ("full", "all"):
            self.mode = "full"
            self.selected = set(ids_for_mode("full", self.catalog))
            self.preset = "full"
            self.profile_name = "Full Assessment"
            self.status_msg = f"FULL ASSESSMENT active ({len(self.selected)} implemented methodologies)."
        else:
            self.mode = "full"
            self.selected = set(ids_for_mode("recommended", self.catalog))
            self.preset = "recommended"
            self.profile_name = "Recommended"
            self.status_msg = f"Loaded RECOMMENDED preset ({len(self.selected)} methodologies)."
        self.flash_until = time.monotonic() + 0.2
        return len(self.selected)

    def reset_defaults(self) -> int:
        reset_user_defaults()
        return self.apply_preset("recommended")

    def save_only(self) -> bool:
        if not self.selected:
            self.status_msg = "Select at least 1 methodology before saving."
            return False
        save_user_defaults(sorted(self.selected), preset=self.preset, mode=self.mode, profile_name=self.profile_name)
        self.saved_only = True
        self.status_msg = f"Saved persistently to ~/.strix/settings_profiles.json ({self.mode.upper()}, {len(self.selected)} checks)."
        return True

    def result_payload(self, action: str) -> dict[str, Any]:
        return {
            "action": action,
            "mode": self.mode,
            "preset": self.preset,
            "profile_name": self.profile_name,
            "selected_ids": sorted(self.selected),
        }


def _wrap_text(text: str, width: int, max_lines: int = 3) -> list[str]:
    if width < 8:
        return [text[:width]]
    words = str(text or "").split()
    lines: list[str] = []
    cur = ""
    for w in words:
        if not cur:
            cur = w
        elif len(cur) + 1 + len(w) <= width:
            cur += " " + w
        else:
            lines.append(cur)
            cur = w
            if len(lines) >= max_lines - 1:
                break
    if cur and len(lines) < max_lines:
        lines.append(cur[:width])
    return lines or [""]


def _run_curses_settings_center(
    catalog: list[dict[str, Any]],
    initial_selected: set[str],
    initial_mode: str,
    initial_preset: str,
    initial_profile_name: str,
    target_url: str,
    project_id: str,
    *,
    store: Any | None = None,
    live_session: bool = False,
    pause_file: str = "",
    pane_id: str = "",
    sock: str = "",
) -> dict[str, Any]:
    """Redesigned Cyberpunk Red Team Control Center running directly on /dev/tty."""
    ctrl = SettingsUIController(
        catalog, initial_selected, initial_mode, initial_preset, initial_profile_name,
        store=store, pause_file=pause_file, pane_id=pane_id, sock=sock,
    )

    def _prompt_line(stdscr: Any, prompt: str) -> str:
        max_y, max_x = stdscr.getmaxyx()
        stdscr.timeout(-1)
        curses.echo()
        curses.curs_set(1)
        stdscr.addnstr(max_y - 1, 0, (" " * (max_x - 1)), max_x - 1, curses.color_pair(5))
        stdscr.addnstr(max_y - 1, 0, f" {prompt}: ", max_x - 2, curses.color_pair(5) | curses.A_BOLD)
        stdscr.refresh()
        try:
            raw = stdscr.getstr(max_y - 1, min(len(prompt) + 3, max_x - 4), 46)
            val = raw.decode("utf-8", errors="ignore").strip()
        except Exception:
            val = ""
        finally:
            curses.noecho()
            curses.curs_set(0)
            stdscr.timeout(150)
        return val

    def _presets_and_profiles_modal(stdscr: Any) -> None:
        """Full Preset Manager: 10 Professional Built-In Presets + Save / Rename / Duplicate / Delete Custom."""
        stdscr.timeout(-1)
        p_idx = 0
        while True:
            profs = list_profiles()
            custom = profs.get("custom_profiles") or {}
            entries: list[tuple[str, str, dict[str, Any]]] = []
            for pk in BUILT_IN_PRESETS:
                entries.append(("builtin", pk, BUILT_IN_PRESETS[pk]))
            for cname, cmeta in custom.items():
                entries.append(("custom", cname, cmeta))
            p_idx = max(0, min(p_idx, max(0, len(entries) - 1)))

            max_y, max_x = stdscr.getmaxyx()
            w = min(max_x - 4, 86)
            h = min(max_y - 2, max(16, min(26, len(entries) + 8)))
            y0 = max(1, (max_y - h) // 2)
            x0 = max(2, (max_x - w) // 2)
            win = curses.newwin(h, w, y0, x0)
            win.keypad(True)
            win.erase()
            win.attron(curses.color_pair(6))
            win.box()
            win.attroff(curses.color_pair(6))
            win.addnstr(0, 2, " PRESETS & CUSTOM PROFILES (Enter:Load · n:Save · e:Rename · u:Dup · x:Del · Esc:Back) ", w - 4, curses.color_pair(6) | curses.A_BOLD)
            win.addnstr(1, 2, f"Active: {ctrl.profile_name} │ Mode: {ctrl.mode.upper()} │ Selected: {len(ctrl.selected)}/{len(ctrl.catalog)}", w - 4, curses.color_pair(1) | curses.A_BOLD)

            vis_h = h - 5
            scroll_p = max(0, p_idx - vis_h + 1)
            for vi in range(vis_h):
                ei = scroll_p + vi
                if ei >= len(entries):
                    break
                kind, key, meta = entries[ei]
                tag = "PRESET" if kind == "builtin" else "CUSTOM"
                lbl = meta.get("label") or key
                cnt = len(meta.get("selected_ids") or [])
                m_str = str(meta.get("mode") or "full").upper()
                desc = str(meta.get("description") or "")
                line = f" {'>' if ei == p_idx else ' '} [{tag}] {lbl:<30s} [{m_str:<7s}] {cnt:>3d}  {desc}"
                if ei == p_idx:
                    attr = curses.color_pair(5) | curses.A_BOLD
                elif kind == "custom":
                    attr = curses.color_pair(2)
                else:
                    attr = curses.A_NORMAL
                win.addnstr(3 + vi, 2, line.ljust(w - 4)[: w - 4], w - 4, attr)

            win.addnstr(h - 2, 2, "Persisted to ~/.strix/settings_profiles.json across restarts", w - 4, curses.A_DIM)
            win.refresh()
            k = win.getch()
            if k in (27, ord("q"), ord("Q")):
                stdscr.timeout(150)
                return
            elif k in (curses.KEY_UP, ord("k")):
                p_idx = (p_idx - 1) % max(1, len(entries))
            elif k in (curses.KEY_DOWN, ord("j")):
                p_idx = (p_idx + 1) % max(1, len(entries))
            elif k in (ord("n"), ord("N")):
                nm = _prompt_line(stdscr, "Save current selection as custom preset name")
                if nm:
                    save_custom_profile(nm, sorted(ctrl.selected), mode=ctrl.mode)
                    ctrl.profile_name = nm
                    ctrl.preset = "custom"
                    ctrl.status_msg = f"Saved custom preset '{nm}' ({len(ctrl.selected)} checks)."
            elif k in (10, 13) and entries:
                kind, key, meta = entries[p_idx]
                if kind == "builtin":
                    ctrl.apply_preset(key)
                else:
                    avail = {m["id"] for m in ctrl.catalog if m["available"]}
                    ctrl.selected = {x for x in (meta.get("selected_ids") or []) if x in avail}
                    ctrl.mode = meta.get("mode", "full")
                    ctrl.preset = "custom"
                    ctrl.profile_name = key
                    ctrl.status_msg = f"Loaded custom preset '{key}' ({len(ctrl.selected)} checks, {ctrl.mode.upper()})."
                stdscr.timeout(150)
                return
            elif k in (ord("e"), ord("E")) and entries:
                kind, key, _ = entries[p_idx]
                if kind != "custom":
                    ctrl.status_msg = "Built-in presets cannot be renamed; press 'u' to duplicate into a custom preset."
                else:
                    nn = _prompt_line(stdscr, f"Rename custom preset '{key}' to")
                    if nn:
                        try:
                            rename_custom_profile(key, nn)
                            if ctrl.profile_name == key:
                                ctrl.profile_name = nn
                            ctrl.status_msg = f"Renamed custom preset '{key}' -> '{nn}'."
                        except Exception as exc:
                            ctrl.status_msg = f"Rename error: {exc}"
            elif k in (ord("u"), ord("U")) and entries:
                _, key, _ = entries[p_idx]
                nn = _prompt_line(stdscr, f"Duplicate '{key}' as (blank for auto copy)")
                try:
                    created_nm, _ = duplicate_custom_profile(key, nn)
                    ctrl.status_msg = f"Duplicated '{key}' -> '{created_nm}'."
                except Exception as exc:
                    ctrl.status_msg = f"Duplicate error: {exc}"
            elif k in (ord("x"), ord("X")) and entries:
                kind, key, _ = entries[p_idx]
                if kind == "custom":
                    delete_custom_profile(key)
                    ctrl.status_msg = f"Deleted custom preset '{key}'."
                else:
                    ctrl.status_msg = "Built-in presets cannot be deleted."

    def _scheduler_config_modal(stdscr: Any) -> None:
        """Interactive Agent Team & Parallel Scheduler Config Modal (persists to settings_profiles.json)."""
        stdscr.timeout(-1)
        cfg = load_scheduler_config()
        fields = [
            ("agents_per_methodology", "Agents per Methodology (1-6)", 1, 6),
            ("max_concurrency", "Concurrent Agent Limit (1-8)", 1, 8),
            ("per_agent_limit", "Per-Agent Concurrency Limit (1-3)", 1, 3),
            ("sequential_only", "Sequential Execution Only", 0, 1),
        ]
        f_idx = 0
        while True:
            max_y, max_x = stdscr.getmaxyx()
            w = min(max_x - 6, 76)
            h = 14
            y0 = max(1, (max_y - h) // 2)
            x0 = max(2, (max_x - w) // 2)
            win = curses.newwin(h, w, y0, x0)
            win.keypad(True)
            win.erase()
            win.attron(curses.color_pair(1))
            win.box()
            win.attroff(curses.color_pair(1))
            win.addnstr(0, 2, " AGENT TEAM & PARALLEL SCHEDULER CONFIG (←/→:Adjust · Enter:Save · Esc:Back) ", w - 4, curses.color_pair(1) | curses.A_BOLD)
            for i, (key, lbl, lo, hi) in enumerate(fields):
                val = cfg[key]
                vstr = ("ON (Sequential)" if val else "OFF (Parallel DAG)") if key == "sequential_only" else f"◄ {val} ►"
                line = f" {'>' if i == f_idx else ' '} {lbl:<38s} {vstr}"
                attr = (curses.color_pair(5) | curses.A_BOLD) if i == f_idx else curses.A_NORMAL
                win.addnstr(3 + i * 2, 2, line.ljust(w - 4)[: w - 4], w - 4, attr)
            win.addnstr(h - 2, 2, "Controls multi-agent specialist team depth & parallel target-rate-limited workers.", w - 4, curses.A_DIM)
            win.refresh()
            k = win.getch()
            if k in (27, ord("q"), ord("Q")):
                stdscr.timeout(150)
                return
            elif k in (curses.KEY_UP, ord("k")):
                f_idx = (f_idx - 1) % len(fields)
            elif k in (curses.KEY_DOWN, ord("j")):
                f_idx = (f_idx + 1) % len(fields)
            elif k in (curses.KEY_LEFT, ord("-"), ord("h")):
                key, _, lo, hi = fields[f_idx]
                cfg[key] = (not cfg[key]) if key == "sequential_only" else max(lo, int(cfg[key]) - 1)
            elif k in (curses.KEY_RIGHT, ord("+"), ord("="), ord("l"), ord(" ")):
                key, _, lo, hi = fields[f_idx]
                cfg[key] = (not cfg[key]) if key == "sequential_only" else min(hi, int(cfg[key]) + 1)
            elif k in (10, 13, ord("s"), ord("S")):
                saved_c = save_scheduler_config(**cfg)
                mode_lbl = "SEQUENTIAL" if saved_c["sequential_only"] else f"PARALLEL(max={saved_c['max_concurrency']})"
                ctrl.status_msg = f"Scheduler saved: {saved_c['agents_per_methodology']} agents/check · {mode_lbl}"
                stdscr.timeout(150)
                return

    def _confirm_state_changing(stdscr: Any, label: str) -> bool:
        """Explicit local operator confirmation required before enabling Tier-3 state-changing checks."""
        ans = _prompt_line(
            stdscr,
            f"TIER 3 STATE-CHANGING WARNING ({label}): Mutates target state! Type YES to confirm (isolated/sandbox only)",
        )
        return ans.strip().upper() == "YES"

    def _approval_policy_modal(stdscr: Any) -> None:
        """Dedicated Persistent Approval Policy & AuthSessionManager Profile Panel."""
        from nexus.config_manager import (
            get_local_operator_identity,
            inspect_external_requirements,
            list_approval_profiles,
            load_approval_profile,
            load_config,
            save_approval_profile,
            update_approval_policy,
        )
        stdscr.timeout(-1)
        f_idx = 0
        local_op = get_local_operator_identity()
        while True:
            cfg = load_config()
            pol = cfg.get("approval_policy") or {}
            ext = inspect_external_requirements(cfg)
            auth = ext.get("auth_profile") or {}
            aprofs = list_approval_profiles()
            max_y, max_x = stdscr.getmaxyx()
            h = min(23, max_y - 4)
            w = min(88, max_x - 4)
            y0, x0 = max(1, (max_y - h) // 2), max(1, (max_x - w) // 2)
            win = curses.newwin(h, w, y0, x0)
            win.keypad(True)
            win.box()
            win.addnstr(0, 2, " 🛡 PERSISTENT APPROVAL POLICY & AUTH PROFILES ", w - 4, curses.color_pair(10) | curses.A_BOLD)
            win.addnstr(
                1, 2,
                f"Designated Approver: Authorized Local Operator ({local_op}) · Stored: ~/.strix/strix_config.json"[: w - 4],
                w - 4,
                curses.color_pair(1) | curses.A_BOLD,
            )
            items = [
                ("routine_non_destructive", "Tier 1: Routine Non-Destructive (7 checks — active DNS/ports/vhosts)", bool(pol.get("routine_non_destructive"))),
                ("intrusive_verification", "Tier 2: Intrusive Verification (16 checks — SQLi/XSS/SSRF/LFI/XXE)", bool(pol.get("intrusive_verification"))),
                ("state_changing_disruptive", "Tier 3: State-Changing & Disruptive (12 checks — explicit YES required)", bool(pol.get("state_changing_disruptive"))),
                ("approve_eligible", "▶ ACTION: APPROVE ALL ELIGIBLE (Tier 1 routine non-destructive)", None),
                ("fix_config", "▶ ACTION: FIX ALL CONFIGURATION & REFRESH READINESS", None),
                ("save_profile", f"▶ ACTION: SAVE AS NAMED APPROVAL PROFILE (current: {aprofs['active']})", None),
            ]
            for i, (_k, lbl, val) in enumerate(items):
                attr = curses.color_pair(5) | curses.A_BOLD if i == f_idx else curses.A_NORMAL
                st_str = ("[ENABLED] " if val else "[DISABLED]") if val is not None else "[RUN]     "
                win.addnstr(3 + i, 2, f" {st_str} {lbl}"[: w - 4].ljust(w - 4), w - 4, attr)

            win.addnstr(10, 2, "─" * (w - 4), w - 4, curses.A_DIM)
            auth_st = "READY" if (auth.get("horizontal_ready") and auth.get("vertical_ready")) else "CONFIGURATION REQUIRED"
            win.addnstr(11, 2, f"AuthSessionManager Profile: [{auth_st}] roles={auth.get('roles') or []}"[: w - 4], w - 4, curses.color_pair(2 if auth_st == "READY" else 3) | curses.A_BOLD)
            miss_txt = "; ".join(auth.get("missing_details") or ["Validated synthetic accounts ready."])
            win.addnstr(12, 2, f"Detail: {miss_txt}"[: w - 4], w - 4, curses.A_DIM)
            win.addnstr(14, 2, "Built-in Profiles: [1]strict_manual [2]routine_authorized [3]authorized_pentest [4]isolated_lab_full"[: w - 4], w - 4, curses.color_pair(1))
            win.addnstr(15, 2, f"Saved Custom Profiles: {', '.join(aprofs['custom'].keys()) or 'None'}"[: w - 4], w - 4, curses.color_pair(6))
            win.addnstr(h - 2, 2, "Space/Enter:Toggle/Run · 1-4:Load Built-in Profile · Esc/q:Close", w - 4, curses.A_DIM)
            win.refresh()
            k = win.getch()
            if k in (27, ord("q"), ord("Q")):
                ctrl.refresh_catalog()
                stdscr.timeout(150)
                return
            elif k in (curses.KEY_UP, ord("k")):
                f_idx = (f_idx - 1) % len(items)
            elif k in (curses.KEY_DOWN, ord("j")):
                f_idx = (f_idx + 1) % len(items)
            elif k in (ord("1"), ord("2"), ord("3"), ord("4")):
                pname = ("strict_manual", "routine_authorized", "authorized_pentest", "isolated_lab_full")[k - ord("1")]
                if pname == "isolated_lab_full" and not _confirm_state_changing(stdscr, "isolated_lab_full"):
                    ctrl.status_msg = "Cancelled enabling isolated_lab_full (Tier-3 state-changing remains protected)."
                    continue
                load_approval_profile(pname)
                ctrl.refresh_catalog()
                ctrl.status_msg = f"Loaded approval profile '{pname}' (by {local_op}) · {ctrl.readiness_summary_bar()}"
            elif k in (ord(" "), 10, 13):
                key, _, val = items[f_idx]
                if key == "routine_non_destructive":
                    update_approval_policy(routine_non_destructive=not val)
                elif key == "intrusive_verification":
                    update_approval_policy(intrusive_verification=not val)
                elif key == "state_changing_disruptive":
                    if not val and not _confirm_state_changing(stdscr, "Tier 3 State-Changing"):
                        ctrl.status_msg = "Tier 3 State-Changing remains DISABLED (confirmation cancelled)."
                        continue
                    update_approval_policy(state_changing_disruptive=not val)
                elif key == "approve_eligible":
                    ctrl.approve_all_eligible_action(include_intrusive=False)
                elif key == "fix_config":
                    ctrl.fix_all_configuration_action()
                elif key == "save_profile":
                    nm = _prompt_line(stdscr, "Save Approval Policy Profile Name")
                    if nm:
                        try:
                            save_approval_profile(
                                nm,
                                routine_non_destructive=bool(pol.get("routine_non_destructive")),
                                intrusive_verification=bool(pol.get("intrusive_verification")),
                                state_changing_disruptive=bool(pol.get("state_changing_disruptive")),
                            )
                            ctrl.status_msg = f"Saved approval policy profile '{nm}'."
                        except Exception as exc:
                            ctrl.status_msg = f"Profile save error: {exc}"
                ctrl.refresh_catalog()

    def _draw(stdscr: Any) -> dict[str, Any]:
        curses.curs_set(0)
        stdscr.keypad(True)
        stdscr.timeout(150)  # Subtle non-blocking animation tick for running spinners & live refresh
        try:
            curses.mousemask(curses.ALL_MOUSE_EVENTS | curses.REPORT_MOUSE_POSITION)
            curses.mouseinterval(120)
        except Exception:
            pass

        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            if curses.COLORS >= 256:
                curses.init_pair(1, 51, -1)     # Electric Cyan (running / highlights)
                curses.init_pair(2, 46, -1)     # Neon Green (selected / tested)
                curses.init_pair(3, 226, -1)    # Neon Amber (approval required)
                curses.init_pair(4, 197, -1)    # Neon Red (failed / blocked / accent)
                curses.init_pair(5, 231, 24)    # Electric Blue active cursor bar
                curses.init_pair(6, 177, -1)    # Neon Purple (categories / req-cfg)
                curses.init_pair(7, 231, 197)   # Neon Magenta/Red active mode pill
                curses.init_pair(8, 231, 55)    # Neon Purple active tab pill
                curses.init_pair(9, 244, -1)    # Muted Gray (not implemented / completed)
                curses.init_pair(10, 201, -1)   # Neon Magenta (headers / badges)
                curses.init_pair(11, 231, 28)   # Neon Green flash pill (Save & Apply)
            else:
                curses.init_pair(1, curses.COLOR_CYAN, -1)
                curses.init_pair(2, curses.COLOR_GREEN, -1)
                curses.init_pair(3, curses.COLOR_YELLOW, -1)
                curses.init_pair(4, curses.COLOR_RED, -1)
                curses.init_pair(5, curses.COLOR_WHITE, curses.COLOR_BLUE)
                curses.init_pair(6, curses.COLOR_MAGENTA, -1)
                curses.init_pair(7, curses.COLOR_WHITE, curses.COLOR_RED)
                curses.init_pair(8, curses.COLOR_WHITE, curses.COLOR_MAGENTA)
                curses.init_pair(9, curses.COLOR_WHITE, -1)
                curses.init_pair(10, curses.COLOR_MAGENTA, -1)
                curses.init_pair(11, curses.COLOR_WHITE, curses.COLOR_GREEN)

        tick = 0
        # Clickable hitboxes rebuilt each frame
        mode_hits: list[tuple[int, int, str]] = []
        tab_hits: list[tuple[int, int, int]] = []
        btn_hits: list[tuple[int, int, str]] = []
        row_y_map: dict[int, int] = {}

        while True:
            tick = (tick + 1) % 10000
            spinner = SPINNER_FRAMES[tick % len(SPINNER_FRAMES)]
            now_mono = time.monotonic()
            stdscr.erase()
            max_y, max_x = stdscr.getmaxyx()

            if max_y < 16 or max_x < 68:
                stdscr.addnstr(0, 0, "Terminal too small (min 68x16). Enter: Save & Apply | q: Close", max_x - 1)
                stdscr.refresh()
                ch = stdscr.getch()
                if ch in (10, 13):
                    return ctrl.result_payload("apply")
                if ch in (27, ord("q"), ord("Q"), curses.KEY_F2):
                    return ctrl.result_payload("saved" if ctrl.saved_only else "cancel")
                continue

            resolved_all, auto_deps = resolve_dependencies(ctrl.selected, include_extended=True)
            if ctrl.mode == "passive":
                resolved_all = [x for x in resolved_all if FULL_METHODOLOGY_BY_ID[x]["execution_mode"] == "passive"]
                auto_deps = [x for x in auto_deps if x in resolved_all]

            # ---- ROW 0: CYBERPUNK HEADER BAR ----
            hdr_left = f" ⚙ STRIX RED TEAM CONTROL CENTER │ {project_id or 'GLOBAL'} │ {target_url or 'Persistent Defaults'}"
            hdr_right = f" {len(ctrl.selected)}/{len(IMPLEMENTED_IDS)} IMPL ({len(ctrl.catalog)} TOTAL) +{len(auto_deps)} DEPS "
            stdscr.addnstr(0, 0, hdr_left.ljust(max_x - 1), max_x - 1, curses.color_pair(10) | curses.A_BOLD)
            if len(hdr_right) < max_x - 2:
                stdscr.addnstr(0, max_x - len(hdr_right) - 1, hdr_right, len(hdr_right), curses.color_pair(1) | curses.A_BOLD)

            # ---- ROW 1: MODE PILLS + PROFILE + SEARCH BOX ----
            mode_hits.clear()
            stdscr.addnstr(1, 0, " MODE:", 6, curses.color_pair(6) | curses.A_BOLD)
            mx = 7
            for mkey, shortcut in (("passive", "v"), ("active", "c"), ("full", "f")):
                lbl = f" [{shortcut}] {ASSESSMENT_MODES[mkey]['short']} "
                is_act = (ctrl.mode == mkey)
                attr = (curses.color_pair(7) | curses.A_BOLD) if is_act else (curses.color_pair(1) | curses.A_DIM)
                if mx + len(lbl) < max_x - 26:
                    stdscr.addnstr(1, mx, lbl, max_x - mx - 1, attr)
                    mode_hits.append((mx, mx + len(lbl) - 1, mkey))
                mx += len(lbl) + 1
            prof_str = f"PRESET: {ctrl.profile_name[:22]}"
            if mx + len(prof_str) + 2 < max_x - 24:
                stdscr.addnstr(1, mx + 1, prof_str, len(prof_str), curses.color_pair(6) | curses.A_BOLD)
            srch_box = f" [/] {ctrl.search_query or 'Search name/cat/agent/tool/status...'} "
            srch_w = min(38, max(18, max_x - mx - len(prof_str) - 4))
            if srch_w >= 14:
                s_attr = (curses.color_pair(5) | curses.A_BOLD) if ctrl.search_active else curses.color_pair(1)
                stdscr.addnstr(1, max_x - srch_w - 1, srch_box[:srch_w].ljust(srch_w), srch_w, s_attr)

            # ---- ROW 2: HORIZONTAL CATEGORY NAVIGATION BAR (CLICKABLE + SCROLLING) ----
            tab_hits.clear()
            tab_pills: list[tuple[int, str]] = []
            for ti, tname in enumerate(ctrl.tabs):
                if tname == "ALL":
                    short_t = "`:ALL"
                elif tname == "LIVE CONTROL":
                    short_t = "L:LIVE"
                else:
                    short_t = CATEGORY_SHORT_LABELS.get(tname, tname[:10])
                tab_pills.append((ti, f" {short_t} "))

            # Ensure active tab is visible in horizontal viewport
            start_ti = 0
            if ctrl.active_tab_idx > 4:
                total_w = 0
                start_ti = ctrl.active_tab_idx
                while start_ti > 0:
                    pw = len(tab_pills[start_ti - 1][1]) + 1
                    if total_w + pw + len(tab_pills[ctrl.active_tab_idx][1]) + 6 > max_x - 4:
                        break
                    total_w += pw
                    start_ti -= 1
            tx = 1
            if start_ti > 0:
                stdscr.addnstr(2, 0, "◂", 1, curses.color_pair(6) | curses.A_BOLD)
                tx = 2
            for ti, pill in tab_pills[start_ti:]:
                if tx + len(pill) >= max_x - 2:
                    stdscr.addnstr(2, max_x - 2, "▸", 1, curses.color_pair(6) | curses.A_BOLD)
                    break
                if ti == ctrl.active_tab_idx:
                    attr = curses.color_pair(8) | curses.A_BOLD
                elif ctrl.tabs[ti] == "LIVE CONTROL":
                    attr = curses.color_pair(2) | curses.A_BOLD
                else:
                    attr = curses.A_DIM
                stdscr.addnstr(2, tx, pill, max_x - tx - 1, attr)
                tab_hits.append((tx, tx + len(pill) - 1, ti))
                tx += len(pill) + 1

            # ---- ROW 3: GLOBAL ACTION & BULK READINESS TOOLBAR ----
            btn_hits.clear()
            from nexus.config_manager import load_config as _tui_load_cfg
            _sub_all_on = bool((_tui_load_cfg().get("subdomain_scope_policy") or {}).get("allow_all_subdomains", False))
            buttons = [
                ("[A]SelAll", "all", 2),
                ("[D]Desel", "none", 4),
                ("[E]ApprElig", "approve_elig", 3),
                ("[F]FixCfg", "fix_cfg", 1),
                ("[P]Policy", "policy", 10),
                ("[W]Sub:ALL" if _sub_all_on else "[W]Sub:STRICT", "sub_scope", 2 if _sub_all_on else 3),
                ("[R]Rec", "rec", 1),
                ("[C]Cat", "cat", 6),
                ("[T]RedTeam", "redteam", 10),
                ("[I]Invert", "invert", 6),
                ("[Enter]Apply", "apply", 11),
            ]
            bx = 1
            for blbl, bkey, bcol in buttons:
                if bx + len(blbl) + 1 >= max_x:
                    break
                stdscr.addnstr(3, bx, blbl, max_x - bx - 1, curses.color_pair(bcol) | curses.A_BOLD)
                btn_hits.append((bx, bx + len(blbl) - 1, bkey))
                bx += len(blbl) + 1

            # ---- ROW 4: LIVE READINESS SUMMARY & CATEGORY COUNTER BANNER ----
            cur_tab = ctrl.current_tab
            rd_bar = ctrl.readiness_summary_bar()
            if cur_tab == "LIVE CONTROL":
                banner = f" ══ LIVE CONTROL │ [1]Overview [2]Logs [3]Agents/Health [4]Methodologies [5]Failed │ [↑↓/PgUp/PgDn/Wheel]Scroll │ [P]Pause [R]Resume [X]Stop "
            elif cur_tab == "ALL":
                banner = f" ══ {rd_bar} "
            else:
                csel, ctot, cimpl = ctrl.category_counts(cur_tab)
                banner = f" ══ {cur_tab.upper()} [{csel}/{ctot}] │ {rd_bar} "
            stdscr.addnstr(4, 0, banner.ljust(max_x - 1, "═")[: max_x - 1], max_x - 1, curses.color_pair(6) | curses.A_BOLD)

            # ---- MAIN BODY ----
            body_top = 5
            wide_split = (max_x >= 114 and cur_tab != "LIVE CONTROL")
            footer_h = 2 if wide_split else 7
            body_h = max(4, max_y - body_top - footer_h)
            row_y_map.clear()
            cur_item: dict[str, Any] | None = None
            live_max_scroll = 0
            live_scroll_h = max(1, body_h - 4)

            if cur_tab == "LIVE CONTROL":
                snap = get_live_control_snapshot(store)
                cnts = snap["counts"]
                paused_now = bool(pause_file and Path(pause_file).is_file() and "PAUSED" in Path(pause_file).read_text(encoding="utf-8", errors="ignore"))
                stopped_now = bool(snap.get("emergency_stopped"))
                state_txt = "⛔ EMERGENCY STOPPED" if stopped_now else ("⏸ PAUSED" if paused_now else (f"{spinner} ACTIVE" if snap["active_session"] else "○ STANDBY"))
                state_col = 4 if stopped_now else (3 if paused_now else 2)

                pinned_lines: list[tuple[str, int]] = [
                    (
                        f" CURRENT RUN: {snap.get('current_run_id') or 'NONE'}  │  STATE: {state_txt}  │  MODE: {str(snap.get('assessment_mode', ctrl.mode)).upper()}  │  "
                        f"PROJECT: {snap.get('project_id') or project_id} ({snap.get('domain') or 'global'})  │  EVIDENCE: {snap.get('evidence_count', 0)}",
                        curses.color_pair(state_col) | curses.A_BOLD,
                    ),
                    (
                        f" Selected: {cnts.get('selected', len(ctrl.selected))}  │  Completed: {cnts.get('completed', 0)}  │  "
                        f"Running: {cnts.get('running', 0)}  │  Failed: {cnts.get('failed', 0)}  │  "
                        f"Blocked: {cnts.get('blocked', 0)}  │  Waiting: {cnts.get('waiting', 0)}  │  "
                        f"Run Findings: {snap['findings_confirmed']} confirmed  │  Historical: {len(snap.get('historical_findings') or [])}",
                        curses.color_pair(1) | curses.A_BOLD,
                    ),
                    ("─" * (max_x - 2), curses.A_DIM),
                ]
                scroll_lines: list[tuple[str, int]] = []
                if ctrl.live_subview == 0:  # Overview
                    scroll_lines.append((" RUNNING METHODOLOGIES:", curses.color_pair(1) | curses.A_BOLD))
                    for it in (snap.get("running") or []):
                        scroll_lines.append((f"   {spinner} {it['label']} ({','.join(it['agents'])})", curses.color_pair(1) | curses.A_BOLD))
                    if not snap.get("running"):
                        scroll_lines.append(("   (None currently executing)", curses.A_DIM))
                    scroll_lines.append((" ACTIVE AGENTS & TOOLS:", curses.color_pair(6) | curses.A_BOLD))
                    for ag in (snap.get("agents_active") or []):
                        _ag_tools = ag.get("tools") or []
                        _ag_t_str = ",".join(str(x) for x in _ag_tools) if isinstance(_ag_tools, list) else str(_ag_tools)
                        scroll_lines.append((f"   ◈ {ag.get('id', '')}  tools={_ag_t_str or 'internal'}  evidence={ag.get('evidence_count', 0)}", curses.color_pair(2)))
                    if not snap.get("agents_active"):
                        scroll_lines.append(("   (No active agent telemetry yet — start or resume an assessment)", curses.A_DIM))
                    scroll_lines.append((" RECENT TOOLS EXECUTED:", curses.color_pair(1) | curses.A_BOLD))
                    for tl in (snap.get("tools") or [])[::-1]:
                        scroll_lines.append((f"   [{tl['time']}] {tl['phase']} {tl['tool']:<16s} rc={tl['rc']}  {tl['summary'][:68]}", curses.A_NORMAL))
                elif ctrl.live_subview == 1:  # Execution Logs
                    scroll_lines.append((f" EXECUTION LOGS ({len(snap.get('tools') or [])} recorded):", curses.color_pair(1) | curses.A_BOLD))
                    for tl in (snap.get("tools") or [])[::-1]:
                        col = 2 if tl.get("rc") == 0 else 4
                        scroll_lines.append((f"   [{tl['time']}] {tl['phase']} {tl['tool']:<16s} rc={tl['rc']}  {tl['summary'][:68]}", curses.color_pair(col)))
                    if not snap.get("tools"):
                        scroll_lines.append(("   (No tool execution logs recorded yet in this project)", curses.A_DIM))
                elif ctrl.live_subview == 2:  # Agent Activity & Health Monitor (Full Scrollable List)
                    native_ags = snap.get("native_agents") or []
                    ag_h = snap.get("agent_health") or {}
                    ag_act = snap.get("agent_activity") or []
                    scroll_lines.append((
                        f" NATIVE STRIX AGENTS ({len(native_ags)}) & AGENT HEALTH ({len(ag_h)}) │ Peak Parallel: {(snap.get('scheduler_telemetry') or {}).get('parallel_peak_concurrency', 0)}:",
                        curses.color_pair(6) | curses.A_BOLD,
                    ))
                    for nag in native_ags:
                        if isinstance(nag, dict):
                            n_name = str(nag.get("name") or nag.get("agent_name") or nag.get("id") or "Agent")
                            n_st = str(nag.get("status") or "active").upper()
                            n_sk = len(nag.get("skills") or nag.get("loaded_skills") or [])
                            n_task = str(nag.get("task") or nag.get("role") or "").replace("\n", " ").strip()
                        else:
                            n_name, n_st, n_sk, n_task = str(nag), "ACTIVE", 0, ""
                        nc = 2 if n_st in ("COMPLETED", "DONE", "ACTIVE", "RUNNING") else (3 if n_st in ("WAITING", "PAUSED") else 4)
                        scroll_lines.append((f"   ◈ [{n_st:<10s}] {n_name[:34]:<34s} skills={n_sk:<2d} {n_task[:42]}", curses.color_pair(nc)))
                    if ag_h:
                        scroll_lines.append((" SPECIALIST AGENT HEALTH:", curses.color_pair(1) | curses.A_BOLD))
                        for aname, hrec in ag_h.items():
                            hst = str(hrec.get("health_state", "healthy")).upper()
                            hc = 2 if hst == "HEALTHY" else (3 if hst == "DEGRADED" else 4)
                            scroll_lines.append((f"   [{hst:<9s}] {aname[:36]:<36s} ok={hrec.get('tasks_completed',0)} fail={hrec.get('tasks_failed',0)} avg={hrec.get('avg_duration_ms',0):.0f}ms", curses.color_pair(hc)))
                    if ag_act:
                        scroll_lines.append((f" AGENT ACTIVITY STREAM ({len(ag_act)} events):", curses.color_pair(1) | curses.A_BOLD))
                        for act in ag_act[::-1]:
                            scroll_lines.append((f"   [{str(act.get('timestamp',''))[11:19]}] {act.get('agent_id','')} {act.get('status',''):<10s} {str(act.get('summary',''))[:68]}", curses.A_NORMAL))
                    if not native_ags and not ag_h and not ag_act:
                        scroll_lines.append(("   (No agent activity recorded yet)", curses.A_DIM))
                elif ctrl.live_subview == 3:  # Methodology Details
                    combined = (snap.get("running") or []) + (snap.get("failed") or []) + (snap.get("blocked") or []) + (snap.get("waiting") or []) + (snap.get("completed") or [])
                    scroll_lines.append((f" SELECTED METHODOLOGY LIVE STATUS ({len(combined)} items):", curses.color_pair(10) | curses.A_BOLD))
                    for it in combined:
                        st_u = str(it.get("status") or "").upper()
                        c_pair = 2 if st_u == "COMPLETED" else (1 if st_u == "RUNNING" else (4 if st_u == "FAILED" else (3 if "BLOCKED" in st_u else 9)))
                        t_ags = "→".join(it.get("team_agents") or it.get("agents") or [])[:18]
                        scroll_lines.append((f"   [{st_u:<15s}] {it['label']:<30s} {t_ags:<18s} {it['note'][:34]}", curses.color_pair(c_pair)))
                    if not combined:
                        scroll_lines.append(("   (No active session methodologies loaded)", curses.A_DIM))
                else:  # Subview 4 -> [5] Failed Task Explanations
                    ftasks = snap.get("failed_tasks") or []
                    scroll_lines.append((f" FAILED & BLOCKED TASK EXPLANATIONS ({len(ftasks)} recorded):", curses.color_pair(4) | curses.A_BOLD))
                    for ft in ftasks:
                        scroll_lines.append((f"   ✗ [{ft.get('status','failed').upper()}] {ft.get('task_type','')} ({ft.get('agent','')[:24]}): {ft.get('error','')[:64]}", curses.color_pair(4)))
                    if not ftasks:
                        scroll_lines.append(("   ✓ Zero failed tasks recorded in active scheduler telemetry.", curses.color_pair(2)))

                # Render pinned summary header, scrollable viewport with right-edge scrollbar, and scroll indicator
                for pi, (txt, attr) in enumerate(pinned_lines[:body_h]):
                    stdscr.addnstr(body_top + pi, 0, txt[: max_x - 1], max_x - 1, attr)

                vp_top = body_top + min(len(pinned_lines), body_h)
                rem_h = max(0, body_h - len(pinned_lines))
                has_scroll_bar = rem_h >= 2
                live_scroll_h = max(1, rem_h - (1 if has_scroll_bar else 0))
                total_scroll = len(scroll_lines)
                live_max_scroll = max(0, total_scroll - live_scroll_h)
                ctrl.live_scroll_offset = max(0, min(ctrl.live_scroll_offset, live_max_scroll))

                visible_slice = scroll_lines[ctrl.live_scroll_offset : ctrl.live_scroll_offset + live_scroll_h]
                show_track = total_scroll > live_scroll_h and max_x >= 10
                content_w = max(1, max_x - (3 if show_track else 1))
                if show_track:
                    thumb_h = max(1, int(round(live_scroll_h * live_scroll_h / max(1, total_scroll))))
                    thumb_pos = int(round((live_scroll_h - thumb_h) * (ctrl.live_scroll_offset / max(1, live_max_scroll))))
                else:
                    thumb_h, thumb_pos = 0, -1

                for vi in range(min(live_scroll_h, rem_h)):
                    row_y = vp_top + vi
                    if vi < len(visible_slice):
                        txt, attr = visible_slice[vi]
                        stdscr.addnstr(row_y, 0, txt[:content_w], content_w, attr)
                    if show_track:
                        is_thumb = thumb_pos <= vi < (thumb_pos + thumb_h)
                        bar_ch = "█" if is_thumb else "│"
                        bar_attr = (curses.color_pair(1) | curses.A_BOLD) if is_thumb else curses.A_DIM
                        try:
                            stdscr.addnstr(row_y, max_x - 2, bar_ch, 1, bar_attr)
                        except curses.error:
                            pass

                if has_scroll_bar and rem_h >= 2:
                    s_start = (ctrl.live_scroll_offset + 1) if total_scroll else 0
                    s_end = min(total_scroll, ctrl.live_scroll_offset + live_scroll_h)
                    scroll_info = (
                        f" ↕ Lines {s_start}-{s_end} / {total_scroll}  │  ↑/↓ or j/k: Line  │  PgUp/PgDn: Page  │  Home/End: Top/Bottom  │  Mouse Wheel: Scroll "
                    )
                    stdscr.addnstr(vp_top + live_scroll_h, 0, scroll_info[: max_x - 1], max_x - 1, curses.color_pair(6) | curses.A_DIM)
            else:
                rows = ctrl.filtered_rows()
                list_w = int(max_x * 0.62) if wide_split else (max_x - 1)
                if not rows:
                    ctrl.cursor_idx = 0
                    stdscr.addnstr(body_top + 1, 2, f"No methodologies match '{ctrl.search_query}'. Press Esc to clear search.", list_w - 3, curses.color_pair(3))
                else:
                    ctrl.cursor_idx = max(0, min(ctrl.cursor_idx, len(rows) - 1))
                    if ctrl.cursor_idx < ctrl.top_offset:
                        ctrl.top_offset = max(0, ctrl.cursor_idx - 1)
                    elif ctrl.cursor_idx >= ctrl.top_offset + body_h:
                        ctrl.top_offset = ctrl.cursor_idx - body_h + 1

                    kind_cur, payload_cur = rows[ctrl.cursor_idx]
                    if kind_cur == "item":
                        cur_item = payload_cur

                    for vi in range(body_h):
                        r_idx = ctrl.top_offset + vi
                        if r_idx >= len(rows):
                            break
                        kind, payload = rows[r_idx]
                        y = body_top + vi
                        row_y_map[y] = r_idx
                        is_cur = (r_idx == ctrl.cursor_idx)

                        if kind == "cat":
                            csel, ctot, cimpl = ctrl.category_counts(payload)
                            arrow = "▸" if payload in ctrl.collapsed_categories else "▾"
                            c_line = f" {arrow} {payload.upper()}  [{csel}/{ctot} selected · {cimpl} impl]"
                            attr = (curses.color_pair(5) | curses.A_BOLD) if is_cur else (curses.color_pair(6) | curses.A_BOLD)
                            stdscr.addnstr(y, 0, c_line.ljust(list_w)[:list_w], list_w, attr)
                        else:
                            m = payload
                            st_sess = m["session_status"]
                            st_avail = m["availability_status"]
                            is_sel = m["id"] in ctrl.selected
                            is_dep = (m["id"] in auto_deps and not is_sel)
                            is_flash = (m["id"] == ctrl.flash_id and now_mono < ctrl.flash_until)
                            team_ags = m.get("team_agents") or m.get("agents") or []
                            ag_str = ("→".join(a.replace("AG-", "") for a in team_ags[:5])) if len(team_ags) > 1 else ",".join(team_ags)
                            ag_col = f"T[{ag_str}]"[:15] if m.get("implemented") else "—"
                            m_tag = "PSV" if m["execution_mode"] == "passive" else "ACT"
                            lbl_w = max(16, list_w - 39)

                            # 9 distinct visual states driven by LIVE readiness_status (immediately reflects operator approval & config!)
                            rd_st = m.get("readiness_status", "")
                            if st_avail == "not_implemented" or rd_st == "NOT IMPLEMENTED":
                                box, tag_s, base_attr = "[—]", "NOT IMPL  ", curses.color_pair(9) | curses.A_DIM
                            elif st_sess == "completed":
                                box, tag_s, base_attr = "[✓]", "COMPLETED ", curses.color_pair(2) | curses.A_DIM
                            elif st_sess == "running":
                                box, tag_s, base_attr = f"[{spinner}]", "RUNNING   ", curses.color_pair(1) | curses.A_BOLD
                            elif st_sess == "failed":
                                box, tag_s, base_attr = "[✗]", "FAILED    ", curses.color_pair(4) | curses.A_BOLD
                            elif st_sess.startswith("blocked") or rd_st in ("BLOCKED", "TOOL MISSING", "SCOPE REQUIRED"):
                                box, tag_s, base_attr = "[⊘]", "BLOCKED   ", curses.color_pair(4)
                            elif rd_st == "APPROVAL REQUIRED" or (m["approval_required"] and not m.get("approval_granted")):
                                box = "[■]" if is_sel else ("[+]" if is_dep else "[▲]")
                                tag_s = "APPROVAL  "
                                base_attr = curses.color_pair(3) | (curses.A_BOLD if is_sel else curses.A_NORMAL)
                            elif rd_st == "CONFIGURATION REQUIRED" or (m.get("requires_config") and m.get("config_missing")):
                                box = "[■]" if is_sel else ("[+]" if is_dep else "[⚙]")
                                tag_s = "REQ-CFG   "
                                base_attr = curses.color_pair(6) | (curses.A_BOLD if is_sel else curses.A_NORMAL)
                            elif is_sel:
                                box, tag_s, base_attr = "[■]", f"{m_tag}/READY ", curses.color_pair(2) | curses.A_BOLD
                            elif is_dep:
                                box, tag_s, base_attr = "[+]", "AUTO-DEP  ", curses.color_pair(6)
                            else:
                                box, tag_s, base_attr = "[ ]", f"{m_tag}/AVAIL ", curses.A_NORMAL

                            line = f"  {box} {m['label'][:lbl_w]:<{lbl_w}s} [{tag_s.strip():<9s}] {ag_col:<15s}"
                            if is_cur:
                                attr = curses.color_pair(11 if is_flash else 5) | curses.A_BOLD
                            else:
                                attr = base_attr
                            stdscr.addnstr(y, 0, line.ljust(list_w)[:list_w], list_w, attr)

                # ---- RIGHT SPLIT DETAILS INSPECTOR PANEL (wide terminals >= 114 cols) ----
                if wide_split:
                    px = list_w + 1
                    pw = max_x - px - 1
                    for vy in range(body_h):
                        stdscr.addnstr(body_top + vy, list_w, "│", 1, curses.color_pair(6) | curses.A_DIM)
                    if cur_item is not None:
                        m = cur_item
                        tools_s = ", ".join(m["required_tools"] or m.get("optional_tools") or []) or "Internal STRIX Engine"
                        deps_s = ", ".join(m.get("dependencies") or []) or "None"
                        b_txt, b_col = _AVAIL_BADGE.get(m["availability_status"], ("AVAIL", 1))
                        det: list[tuple[str, int]] = [
                            (f" ◈ {m['label']}", curses.color_pair(1) | curses.A_BOLD),
                            (f" ID: {m['id']}  [{b_txt}]", curses.color_pair(b_col) | curses.A_BOLD),
                            ("─" * pw, curses.A_DIM),
                        ]
                        for dl in _wrap_text(m["description"], pw - 2, max_lines=3):
                            det.append((f" {dl}", curses.A_NORMAL))
                        det.extend([
                            ("", curses.A_NORMAL),
                            (f" Category    : {m['category'][:pw-16]}", curses.color_pair(6)),
                            (f" Type        : {m.get('assessment_type', m['execution_mode'].upper())}", curses.color_pair(1)),
                            (f" Intensity   : {m.get('estimated_intensity', 'N/A')}", curses.A_NORMAL),
                            (f" Agents      : {', '.join(m.get('team_agents') or m['agents'])} ({len(m.get('agent_team') or [])} stage team)", curses.color_pair(2)),
                            (f" Tools       : {tools_s[:pw-16]}", curses.A_NORMAL),
                            (f" Handler     : {m.get('execution_handler', 'NOT IMPLEMENTED')[:pw-16]}", curses.color_pair(2 if m.get("implemented") else 4)),
                            (f" Dependencies: {deps_s[:pw-16]}", curses.A_NORMAL),
                            (
                                f" Approval    : {'APPROVED (Local Operator)' if (m['approval_required'] and m.get('approval_granted')) else ('REQUIRED — Approver: YOU (Local Operator)' if m['approval_required'] else 'Not required')}",
                                curses.color_pair(2 if (not m["approval_required"] or m.get("approval_granted")) else 3) | curses.A_BOLD,
                            ),
                            (f" Last Status : {m['session_status'].upper()}", curses.color_pair(1) | curses.A_BOLD),
                        ])
                        if m.get("approval_required"):
                            det.append((f" Policy Tier : {m.get('approval_tier_number', '')} — {m.get('approval_tier_label', '')}"[: pw - 2], curses.color_pair(3)))
                            for rl in _wrap_text(f"Why/Risk: {m.get('approval_reason_detail', '')} Risk: {m.get('risk_explanation', '')}", pw - 2, max_lines=3):
                                det.append((f" {rl}", curses.color_pair(3) if not m.get("approval_granted") else curses.A_DIM))
                            if not m.get("approval_granted"):
                                for hl in _wrap_text(f"Approve: {m.get('how_to_approve', '[P] Policy · [O] Approve Item')}", pw - 2, max_lines=2):
                                    det.append((f" {hl}", curses.color_pair(1) | curses.A_BOLD))
                        if m.get("agent_team"):
                            det.append((" SPECIALIST TEAM PIPELINE:", curses.color_pair(6) | curses.A_BOLD))
                            for stg in (m.get("agent_team") or [])[:5]:
                                det.append((f"  {stg['stage']}. {stg['agent_id']} {stg['role'][:pw-12]}", curses.color_pair(2)))
                        for sl in _wrap_text(f"Scope: {m.get('scope_requirements', '')}", pw - 2, max_lines=2):
                            det.append((f" {sl}", curses.A_DIM))
                        for el in _wrap_text(f"Evidence: {m.get('evidence_requirements', '')}", pw - 2, max_lines=2):
                            det.append((f" {el}", curses.A_DIM))
                        if m.get("config_hint"):
                            for cl in _wrap_text(f"Config: {m['config_hint']}", pw - 2, max_lines=2):
                                det.append((f" {cl}", curses.color_pair(6)))
                        if not m["available"]:
                            for ul in _wrap_text(f"Status Note: {m['unavailable_reason']}", pw - 2, max_lines=2):
                                det.append((f" {ul}", curses.color_pair(4) | curses.A_BOLD))
                        for di, (dtxt, dattr) in enumerate(det[:body_h]):
                            stdscr.addnstr(body_top + di, px, dtxt[:pw], pw, dattr)
                    else:
                        stdscr.addnstr(body_top + 1, px + 1, "CATEGORY HEADER SELECTED", pw - 2, curses.color_pair(6) | curses.A_BOLD)
                        stdscr.addnstr(body_top + 3, px + 1, "Press Space to expand/collapse", pw - 2, curses.A_NORMAL)
                        stdscr.addnstr(body_top + 4, px + 1, "or Down Arrow to inspect checks.", pw - 2, curses.A_DIM)

            # ---- FOOTER BAR ----
            fy = max_y - footer_h
            stdscr.addnstr(fy, 0, "─" * (max_x - 1), max_x - 1, curses.color_pair(1) | curses.A_DIM)
            if not wide_split and cur_item is not None:
                m = cur_item
                stdscr.addnstr(fy + 1, 0, f" ◈ {m['label']} ({m['category']} · {m.get('assessment_type','')}) │ {', '.join(m['agents'])} │ Handler: {m.get('execution_handler','')}"[: max_x - 1], max_x - 1, curses.color_pair(1) | curses.A_BOLD)
                stdscr.addnstr(fy + 2, 0, f"   {m['description']}"[: max_x - 1], max_x - 1, curses.A_NORMAL)
                stdscr.addnstr(fy + 3, 0, f"   Tools: {', '.join(m['required_tools']) or 'Internal'} │ Deps: {', '.join(m.get('dependencies') or []) or 'None'} │ Intensity: {m.get('estimated_intensity','')}"[: max_x - 1], max_x - 1, curses.A_DIM)
                stdscr.addnstr(fy + 4, 0, f"   Availability: {m['availability_status'].upper()} │ Approval: {'YES' if m['approval_required'] else 'NO'} │ Session: {m['session_status'].upper()}"[: max_x - 1], max_x - 1, curses.color_pair(3 if m["approval_required"] else 2))
                stdscr.addnstr(fy + 5, 0, f"   {m['unavailable_reason'] or m.get('config_hint') or m.get('scope_requirements','')}"[: max_x - 1], max_x - 1, curses.color_pair(4 if not m["available"] else 6))
            stdscr.addnstr(max_y - 1, 0, f" {ctrl.status_msg}"[: max_x - 1], max_x - 1, curses.color_pair(6) | curses.A_BOLD)
            stdscr.refresh()

            # ---- INPUT HANDLING (KEYBOARD + MOUSE) ----
            ch = stdscr.getch()
            if ch == -1:
                continue  # 150ms animation tick

            if ch == curses.KEY_MOUSE:
                try:
                    _, mx_c, my_c, _, bstate = curses.getmouse()
                except Exception:
                    continue
                if bstate & getattr(curses, "BUTTON4_PRESSED", 0):  # Wheel Up
                    if cur_tab == "LIVE CONTROL":
                        ctrl.scroll_live(-3, live_max_scroll)
                    else:
                        ctrl.cursor_idx = max(0, ctrl.cursor_idx - 3)
                    continue
                if bstate & getattr(curses, "BUTTON5_PRESSED", 0):  # Wheel Down
                    if cur_tab == "LIVE CONTROL":
                        ctrl.scroll_live(3, live_max_scroll)
                    else:
                        ctrl.cursor_idx += 3
                    continue
                if my_c == 1:
                    for x0, x1, mkey in mode_hits:
                        if x0 <= mx_c <= x1:
                            ctrl.apply_preset(mkey)
                            break
                elif my_c == 2:
                    for x0, x1, ti in tab_hits:
                        if x0 <= mx_c <= x1:
                            ctrl.set_tab(ti)
                            break
                elif my_c == 3:
                    for x0, x1, bkey in btn_hits:
                        if x0 <= mx_c <= x1:
                            if bkey == "all":
                                ctrl.select_all_global()
                            elif bkey == "none":
                                ctrl.deselect_all(current_scope_only=False)
                            elif bkey == "approve_elig":
                                ctrl.approve_all_eligible_action(include_intrusive=False)
                            elif bkey == "fix_cfg":
                                ctrl.fix_all_configuration_action()
                            elif bkey == "policy":
                                _approval_policy_modal(stdscr)
                            elif bkey == "sub_scope":
                                from nexus.config_manager import apply_subdomain_scope_policy_to_store, load_config as _lc_sub, update_subdomain_scope_policy
                                _cur_sa = bool((_lc_sub().get("subdomain_scope_policy") or {}).get("allow_all_subdomains", False))
                                _new_cfg = update_subdomain_scope_policy(allow_all_subdomains=(not _cur_sa))
                                apply_subdomain_scope_policy_to_store(store, policy=_new_cfg.get("subdomain_scope_policy"))
                                ctrl.status_msg = f"Subdomain Scope Saved: {'ALLOW ALL (*.domain)' if not _cur_sa else 'STRICT EXPLICIT ONLY'} (excluded & third-party still blocked)"
                            elif bkey == "rec":
                                ctrl.apply_preset("recommended")
                            elif bkey == "cat":
                                ctrl.select_category()
                            elif bkey == "redteam":
                                ctrl.select_all_red_team()
                            elif bkey == "invert":
                                ctrl.invert_selection()
                            elif bkey == "teams":
                                _scheduler_config_modal(stdscr)
                            elif bkey == "presets":
                                _presets_and_profiles_modal(stdscr)
                            elif bkey == "reset":
                                ctrl.reset_defaults()
                            elif bkey == "save":
                                ctrl.save_only()
                            elif bkey == "apply" and ctrl.selected:
                                return ctrl.result_payload("apply")
                            break
                elif my_c in row_y_map:
                    ctrl.cursor_idx = row_y_map[my_c]
                    ctrl.toggle_current()
                continue

            if ctrl.search_active:
                if ch == 27:
                    ctrl.search_query = ""
                    ctrl.search_active = False
                    ctrl.cursor_idx = 0
                    ctrl.status_msg = "Search cleared."
                elif ch in (10, 13):
                    ctrl.search_active = False
                    ctrl.status_msg = f"Filtered by '{ctrl.search_query}' (Space to toggle, / to edit, Esc to clear)."
                elif ch in (curses.KEY_BACKSPACE, 127, 8):
                    ctrl.search_query = ctrl.search_query[:-1]
                    ctrl.cursor_idx = 0
                elif 32 <= ch <= 126:
                    ctrl.search_query += chr(ch)
                    ctrl.cursor_idx = 0
                continue

            if ch == ord("/"):
                ctrl.search_active = True
                if ctrl.current_tab == "LIVE CONTROL":
                    ctrl.set_tab(0)
                ctrl.status_msg = "Live Search: type name/category/agent/tool/status (Enter:lock · Esc:clear)..."
            elif ch in (9, curses.KEY_RIGHT):
                ctrl.next_tab()
            elif ch in (curses.KEY_BTAB, curses.KEY_LEFT):
                ctrl.prev_tab()
            elif ch == ord("`"):
                ctrl.set_tab(0)
            elif ch in (ord("l"), ord("L")):
                ctrl.set_tab(len(ctrl.tabs) - 1)
            elif cur_tab == "LIVE CONTROL" and ch in (ord("1"), ord("2"), ord("3"), ord("4"), ord("5")):
                ctrl.set_live_subview(ch - ord("1"))
                ctrl.status_msg = f"Live Control view: {['Overview', 'Execution Logs', 'Agent Activity & Health', 'Methodology Details', 'Failed Tasks'][ctrl.live_subview]} (↑/↓/PgUp/PgDn/Wheel to scroll)."
            elif cur_tab == "LIVE CONTROL" and ch in (curses.KEY_UP, ord("k")):
                ctrl.scroll_live(-1, live_max_scroll)
            elif cur_tab == "LIVE CONTROL" and ch in (curses.KEY_DOWN, ord("j")):
                ctrl.scroll_live(1, live_max_scroll)
            elif cur_tab == "LIVE CONTROL" and ch == curses.KEY_PPAGE:
                ctrl.scroll_live(-max(3, live_scroll_h - 1), live_max_scroll)
            elif cur_tab == "LIVE CONTROL" and ch == curses.KEY_NPAGE:
                ctrl.scroll_live(max(3, live_scroll_h - 1), live_max_scroll)
            elif cur_tab == "LIVE CONTROL" and ch == curses.KEY_HOME:
                ctrl.live_scroll_offset = 0
            elif cur_tab == "LIVE CONTROL" and ch == curses.KEY_END:
                ctrl.live_scroll_offset = live_max_scroll
            elif cur_tab == "LIVE CONTROL" and ch in (ord("P"), curses.KEY_F9):
                res_act = trigger_live_control_action("pause" if ch == ord("P") else "toggle", store=store, pause_file=pause_file, pane_id=pane_id, sock=sock)
                ctrl.status_msg = res_act["message"]
            elif cur_tab == "LIVE CONTROL" and ch == ord("R"):
                res_act = trigger_live_control_action("resume", store=store, pause_file=pause_file, pane_id=pane_id, sock=sock)
                ctrl.status_msg = res_act["message"]
            elif cur_tab == "LIVE CONTROL" and ch in (ord("x"), ord("X")):
                confirm = _prompt_line(stdscr, "Type STOP to trigger EMERGENCY_STOP")
                if confirm.upper() == "STOP":
                    res_act = trigger_live_control_action("stop", store=store)
                    ctrl.status_msg = res_act["message"]
                else:
                    ctrl.status_msg = "Emergency stop cancelled."
            elif cur_tab == "LIVE CONTROL" and ch in (ord("C"),):
                res_act = trigger_live_control_action("clear_stop", store=store)
                ctrl.status_msg = res_act["message"]
            elif ord("1") <= ch <= ord("9"):
                cat_num = ch - ord("0")  # 1..9 -> tabs[1..9]
                if cat_num < len(ctrl.tabs) - 1:
                    ctrl.set_tab(cat_num)
            elif ch == ord("0"):
                if 10 < len(ctrl.tabs) - 1:
                    ctrl.set_tab(10)
            elif ch == ord("-"):
                if 11 < len(ctrl.tabs) - 1:
                    ctrl.set_tab(11)
            elif ch in (curses.KEY_UP, ord("k")) and cur_tab != "LIVE CONTROL":
                ctrl.cursor_idx = max(0, ctrl.cursor_idx - 1)
            elif ch in (curses.KEY_DOWN, ord("j")) and cur_tab != "LIVE CONTROL":
                ctrl.cursor_idx += 1
            elif ch == curses.KEY_PPAGE and cur_tab != "LIVE CONTROL":
                ctrl.cursor_idx = max(0, ctrl.cursor_idx - 10)
            elif ch == curses.KEY_NPAGE and cur_tab != "LIVE CONTROL":
                ctrl.cursor_idx += 10
            elif ch == ord(" ") and cur_tab != "LIVE CONTROL":
                ctrl.toggle_current()
            elif ch in (ord("v"), ord("V")):
                ctrl.select_all_passive()
            elif ch in (ord("c"), ord("C")):
                ctrl.select_category()
            elif ch in (ord("e"), ord("E")):
                ctrl.approve_all_eligible_action(include_intrusive=False)
            elif ch in (ord("f"), ord("F")):
                ctrl.fix_all_configuration_action()
            elif ch in (ord("t"), ord("T")):
                ctrl.select_all_red_team()
            elif ch in (ord("r"), ord("R")):
                ctrl.apply_preset("recommended")
            elif ch in (ord("a"), ord("A")):
                ctrl.select_all_global()
            elif ch in (ord("d"), ord("D")):
                ctrl.deselect_all(current_scope_only=False)
            elif ch in (ord("i"), ord("I")):
                ctrl.invert_selection()
            elif ch in (ord("g"), ord("G")):
                _scheduler_config_modal(stdscr)
            elif ch in (ord("p"), ord("P")):
                _approval_policy_modal(stdscr)
            elif ch in (ord("w"), ord("W")):
                from nexus.config_manager import apply_subdomain_scope_policy_to_store, load_config as _lc_sub, update_subdomain_scope_policy
                _cur_sa = bool((_lc_sub().get("subdomain_scope_policy") or {}).get("allow_all_subdomains", False))
                _new_cfg = update_subdomain_scope_policy(allow_all_subdomains=(not _cur_sa))
                apply_subdomain_scope_policy_to_store(store, policy=_new_cfg.get("subdomain_scope_policy"))
                ctrl.status_msg = f"Subdomain Scope Saved: {'ALLOW ALL (*.domain)' if not _cur_sa else 'STRICT EXPLICIT ONLY'} (excluded & third-party still blocked)"
            elif ch in (ord("o"), ord("O")):
                cur = ctrl.current_row()
                if cur and cur[0] == "item":
                    m_cur = cur[1]
                    if not m_cur.get("approval_required"):
                        ctrl.status_msg = f"'{m_cur['label']}' does not require special approval."
                    else:
                        from nexus.config_manager import get_local_operator_identity, update_approval_policy
                        want_grant = not bool(m_cur.get("approval_granted"))
                        if want_grant and m_cur.get("approval_tier") == "state_changing_disruptive":
                            if not _confirm_state_changing(stdscr, m_cur["id"]):
                                ctrl.status_msg = f"Cancelled approval for Tier-3 state-changing '{m_cur['label']}'."
                                continue
                        update_approval_policy(methodology_id=m_cur["id"], approved=want_grant)
                        ctrl.refresh_catalog()
                        act_lbl = "APPROVED" if want_grant else "REVOKED"
                        ctrl.status_msg = f"{act_lbl} '{m_cur['label']}' by local operator ({get_local_operator_identity()}) · {ctrl.readiness_summary_bar()}"
            elif ch in (ord("m"), ord("M")):
                _presets_and_profiles_modal(stdscr)
            elif ch in (ord("s"), ord("S")):
                ctrl.save_only()
            elif ch == curses.KEY_F9 and live_session:
                res_act = trigger_live_control_action("toggle", store=store, pause_file=pause_file, pane_id=pane_id, sock=sock)
                ctrl.status_msg = res_act["message"]
            elif ch in (10, 13, ord("u"), ord("U")):
                if not ctrl.selected:
                    ctrl.status_msg = "Select at least 1 methodology (press a/m/t/v or Space)."
                    continue
                return ctrl.result_payload("apply")
            elif ch in (27, ord("q"), ord("Q"), curses.KEY_F2):
                if ctrl.search_query:
                    ctrl.search_query = ""
                    ctrl.cursor_idx = 0
                    ctrl.status_msg = "Search filter cleared (press Esc/q again to close)."
                    continue
                return ctrl.result_payload("saved" if ctrl.saved_only else "cancel")

    tty_fd = os.open("/dev/tty", os.O_RDWR)
    saved_in = os.dup(0)
    saved_out = os.dup(1)
    try:
        os.dup2(tty_fd, 0)
        os.dup2(tty_fd, 1)
        return curses.wrapper(_draw)
    finally:
        os.dup2(saved_in, 0)
        os.dup2(saved_out, 1)
        os.close(saved_in)
        os.close(saved_out)
        os.close(tty_fd)


def get_runtime_methodology_counts(
    store: Any | None = None,
    *,
    include_extended: bool | None = None,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
) -> dict[str, Any]:
    """Return consistent runtime methodology counts across core (180), extended (48), and full (228)."""
    active_cat = resolve_methodology_catalog(
        store,
        include_extended=include_extended,
        surface=surface,
        target=target,
    )
    active_ext = [m for m in active_cat if m.get("is_extended") or m["id"] in EXTENDED_METHODOLOGY_IDS]
    return {
        "core_count": len(METHODOLOGY_CATALOG),
        "extended_count": len(EXTENDED_METHODOLOGY_CATALOG),
        "mobile_masvs_count": len(EXTENDED_MOBILE_METHODOLOGY_IDS),
        "cloud_sast_count": len(EXTENDED_CLOUD_SAST_METHODOLOGY_IDS),
        "full_runtime_count": len(FULL_METHODOLOGY_CATALOG),
        "active_catalog_count": len(active_cat),
        "active_extended_count": len(active_ext),
        "active_mobile_masvs_count": sum(1 for m in active_ext if m["id"] in EXTENDED_MOBILE_METHODOLOGY_IDS),
        "active_cloud_sast_count": sum(1 for m in active_ext if m["id"] in EXTENDED_CLOUD_SAST_METHODOLOGY_IDS),
    }


def select_methodologies(
    *,
    mode: str = "full",
    target: str = "",
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target_types: list[str] | set[str] | tuple[str, ...] | None = None,
    categories: list[str] | set[str] | tuple[str, ...] | None = None,
    stages: list[str] | set[str] | tuple[str, ...] | None = None,
    include_extended: bool | None = None,
    include_core: bool = True,
    resolve_deps: bool = True,
    store: Any | None = None,
    manifest: Any | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Surface-aware runtime methodology selector supporting core 180 + 48 extended (36 Mobile MASVS + 12 Cloud/SAST = 228).
      - Pure web targets select core methodologies only (no mobile/cloud/SAST pollution).
      - Mobile targets (`mobile`/`apk`/`ipa`/`android`/`ios`) activate matching MASVS methodologies.
      - Cloud/SAST/IaC/Container/Source targets activate matching Cloud & SAST methodologies.
      - `include_extended=True` opts into all 48 extended methodologies (228 total when unrestricted by surface).
    """
    eff_target = str(target or (getattr(manifest, "seed_url", "") if manifest is not None else "") or "").strip()
    eff_surface: Any = surface
    if target_types is not None:
        tt_list = [str(x).strip() for x in target_types if str(x).strip()]
        if eff_surface is None:
            eff_surface = tt_list
        elif isinstance(eff_surface, (list, tuple, set, frozenset)):
            eff_surface = list(eff_surface) + tt_list
        else:
            eff_surface = [eff_surface] + tt_list

    surfaces = detect_target_surfaces(
        target=eff_target,
        surface=eff_surface,
        manifest=manifest,
        config=config,
    )
    resolved_catalog = resolve_methodology_catalog(
        store,
        include_extended=include_extended,
        surface=eff_surface,
        target=eff_target,
    )
    by_id = {m["id"]: m for m in resolved_catalog}

    mode_low = (mode or "full").strip().lower()
    mode_ids = ids_for_mode(mode_low, resolved_catalog)

    cat_filter = {str(c).strip() for c in (categories or []) if str(c).strip()}
    stage_filter = {str(s).strip().lower() for s in (stages or []) if str(s).strip()}

    filtered_ids: list[str] = []
    for mid in mode_ids:
        m = by_id.get(mid)
        if not m:
            continue
        is_ext = bool(m.get("is_extended") or mid in EXTENDED_METHODOLOGY_IDS)
        if not include_core and not is_ext:
            continue
        if cat_filter and not (
            m.get("category") in cat_filter
            or m.get("domain") in cat_filter
            or m.get("extended_category") in cat_filter
        ):
            continue
        if stage_filter and not (
            str(m.get("stage") or "").lower() in stage_filter
            or str(m.get("operational_category") or "").lower() in stage_filter
        ):
            continue
        filtered_ids.append(mid)

    has_ext_selected = any(mid in EXTENDED_METHODOLOGY_IDS for mid in filtered_ids)
    if resolve_deps and filtered_ids:
        resolved_all, auto_deps = resolve_dependencies(filtered_ids, include_extended=True)
        if mode_low == "passive":
            resolved_all = [x for x in resolved_all if (FULL_METHODOLOGY_BY_ID.get(x) or {}).get("execution_mode") == "passive"]
            auto_deps = [x for x in auto_deps if x in resolved_all]
        if not include_core:
            resolved_all = [x for x in resolved_all if x in EXTENDED_METHODOLOGY_IDS]
            auto_deps = [x for x in auto_deps if x in resolved_all]
    else:
        resolved_all = filtered_ids
        auto_deps = []

    selected_methodologies = [by_id.get(mid) or dict(FULL_METHODOLOGY_BY_ID[mid]) for mid in resolved_all if mid in FULL_METHODOLOGY_BY_ID]
    core_selected = [mid for mid in resolved_all if mid in METHODOLOGY_BY_ID]
    ext_selected = [mid for mid in resolved_all if mid in EXTENDED_METHODOLOGY_IDS]
    mob_selected = [mid for mid in ext_selected if mid in EXTENDED_MOBILE_METHODOLOGY_IDS]
    cld_selected = [mid for mid in ext_selected if mid in EXTENDED_CLOUD_SAST_METHODOLOGY_IDS]

    stage_groups: dict[str, list[str]] = {}
    category_groups: dict[str, list[str]] = {}
    for m in selected_methodologies:
        stage_groups.setdefault(str(m.get("stage") or "passive_analysis"), []).append(m["id"])
        category_groups.setdefault(str(m.get("category") or "Web Application Security"), []).append(m["id"])

    return {
        "mode": mode_low,
        "target": eff_target,
        "include_extended": include_extended,
        "surfaces": surfaces,
        "selected_ids": resolved_all,
        "auto_dependencies": auto_deps,
        "selected_methodologies": selected_methodologies,
        "core_selected_ids": core_selected,
        "extended_selected_ids": ext_selected,
        "mobile_selected_ids": mob_selected,
        "cloud_sast_selected_ids": cld_selected,
        "selected_count": len(resolved_all),
        "core_selected_count": len(core_selected),
        "extended_selected_count": len(ext_selected),
        "core_catalog_count": len(METHODOLOGY_CATALOG),
        "extended_catalog_count": len(EXTENDED_METHODOLOGY_CATALOG),
        "full_runtime_catalog_count": len(FULL_METHODOLOGY_CATALOG),
        "total_catalog_count": len(resolved_catalog),
        "stage_groups": stage_groups,
        "category_groups": category_groups,
    }


def select_methodologies_for_session(
    store: Any,
    manifest: Any,
    *,
    non_interactive: bool = False,
    run_id: str = "",
    is_resume: bool = False,
    include_extended: bool | None = None,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
) -> dict[str, Any] | None:
    """
    Entry point called inside `strix -t <target>` pre-flight:
      - Interactive TTY: opens the Cyberpunk Red Team Control Center.
      - Non-interactive / STRIX_METHODOLOGIES / STRIX_ASSESSMENT_MODE / STRIX_NO_METHODOLOGY_UI=1:
        compiles the execution plan cleanly from env overrides or saved persistent settings.
      - Surface-aware: activates extended Mobile MASVS / Cloud & SAST methodologies when target
        surface matches mobile/apk/ipa or cloud/sast/source/iac/container (or `include_extended=True`).
      - Strictly isolated per `run_id`: fresh assessments (`is_resume=False`) NEVER inherit
        prior-run methodology completions!
    """
    eff_target = str(target or (getattr(manifest, "seed_url", "") if manifest is not None else "") or "").strip()
    catalog = resolve_methodology_catalog(
        store,
        run_id=run_id,
        fresh_run=not is_resume,
        include_extended=include_extended,
        surface=surface,
        target=eff_target,
    )
    env_mode = os.environ.get("STRIX_ASSESSMENT_MODE", "").strip().lower()
    env_sel = os.environ.get("STRIX_METHODOLOGIES", "").strip()

    if env_sel or env_mode in ASSESSMENT_MODES:
        mode_eff = env_mode if env_mode in ASSESSMENT_MODES else "full"
        env_low = env_sel.lower()
        if env_low in BUILT_IN_PRESETS:
            chosen = ids_for_mode(env_low, catalog)
            preset = env_low
            mode_eff = BUILT_IN_PRESETS[env_low]["mode"]
        elif env_low == "recommended":
            chosen = ids_for_mode("recommended", catalog)
            preset = "recommended"
        elif env_low == "passive" or (not env_sel and mode_eff == "passive"):
            chosen = ids_for_mode("passive", catalog)
            preset = "passive"
            mode_eff = "passive"
        elif env_low == "active" or (not env_sel and mode_eff == "active"):
            chosen = ids_for_mode("active", catalog)
            preset = "active"
            mode_eff = "active"
        elif env_low in ("full", "all") or (not env_sel and mode_eff == "full"):
            chosen = ids_for_mode("full", catalog)
            preset = "full"
            mode_eff = "full"
        else:
            chosen = normalize_methodology_ids([x.strip() for x in env_sel.split(",") if x.strip()], include_extended=True)
            preset = "custom"
        return build_execution_plan(
            chosen, store, preset=preset, mode=mode_eff, profile_name=preset.title(),
            allow_intrusive_approved=bool(getattr(manifest, "allow_intrusive_testing", False)),
            run_id=run_id,
            is_resume=is_resume,
            include_extended=include_extended,
            surface=surface,
            target=eff_target,
        )

    sess_sel = store.load_dataset("methodology_selection", {})
    if sess_sel.get("selected_ids"):
        init_ids = set(normalize_methodology_ids(sess_sel.get("user_selected_ids") or sess_sel["selected_ids"], include_extended=True))
        init_mode = str(sess_sel.get("mode") or "full")
        init_preset = str(sess_sel.get("preset") or "custom")
        init_prof = str(sess_sel.get("profile_name") or init_preset.title())
    else:
        saved = load_saved_defaults()
        init_ids = set(saved["selected_ids"])
        init_mode = str(saved.get("mode") or "full")
        init_preset = str(saved.get("preset") or "recommended")
        init_prof = str(saved.get("profile_name") or init_preset.title())
        # Surface-aware inclusion: when target/surface triggers extended methodologies, add matching surface checks cleanly
        if include_extended is not False:
            for m in catalog:
                if m.get("is_extended") or m["id"] in EXTENDED_METHODOLOGY_IDS:
                    if init_mode != "passive" or m.get("execution_mode") == "passive":
                        init_ids.add(m["id"])

    avail_map = {m["id"]: m["available"] or (is_resume and m["session_status"] in ("completed", "running")) for m in catalog}
    init_ids = {x for x in init_ids if avail_map.get(x, False)}

    has_tty = False
    if not non_interactive and os.environ.get("STRIX_NO_METHODOLOGY_UI", "0") != "1":
        try:
            fd = os.open("/dev/tty", os.O_RDWR)
            os.close(fd)
            has_tty = sys.stderr.isatty() or bool(os.environ.get("TERM"))
        except OSError:
            has_tty = False

    if has_tty:
        res = _run_curses_settings_center(
            catalog, init_ids, init_mode, init_preset, init_prof,
            getattr(manifest, "seed_url", ""), getattr(manifest, "project_id", ""),
            store=store, live_session=False,
        )
        if res["action"] == "cancel":
            return None
        chosen = res["selected_ids"]
        mode_eff = res["mode"]
        preset = res["preset"]
        prof_name = res["profile_name"]
        save_user_defaults(chosen, preset=preset, mode=mode_eff, profile_name=prof_name)
    else:
        chosen = sorted(init_ids) if init_ids else list(RECOMMENDED_IDS)
        mode_eff = init_mode
        preset = init_preset
        prof_name = init_prof

    return build_execution_plan(
        chosen, store, preset=preset, mode=mode_eff, profile_name=prof_name,
        allow_intrusive_approved=bool(getattr(manifest, "allow_intrusive_testing", False)),
        run_id=run_id,
        is_resume=is_resume,
        include_extended=include_extended,
        surface=surface,
        target=eff_target,
    )


def open_settings_popup_cli(argv: list[str] | None = None) -> int:
    """Standalone CLI & tmux F2 popup launcher (`strix settings` or F2 during live scan)."""
    import argparse
    ap = argparse.ArgumentParser(prog="strix-settings")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--project-dir", default="")
    ap.add_argument("--session-file", default=os.environ.get("STRIX_INTERACTIVE_SESSION_FILE", ""))
    ap.add_argument("--pause-file", default="")
    ap.add_argument("--pane", default="")
    ap.add_argument("--sock", default="")
    ap.add_argument("--live", action="store_true")
    ns = ap.parse_args(argv)

    eff_project_dir = ns.project_dir
    if not eff_project_dir and ns.session_file and Path(ns.session_file).is_file():
        try:
            sd = json.loads(Path(ns.session_file).read_text(encoding="utf-8", errors="ignore"))
            if isinstance(sd, dict) and sd.get("project_dir"):
                eff_project_dir = str(sd["project_dir"])
        except Exception:
            pass

    store = None
    target_url = "Global Persistent Defaults"
    project_id = "GLOBAL"
    if eff_project_dir and Path(eff_project_dir).is_dir():
        from enterprise.state import AssessmentStateStore
        store = AssessmentStateStore(Path(eff_project_dir))
        proj = store.load_project() or {}
        project_id = str(proj.get("project_id") or Path(eff_project_dir).name)
        target_url = str((proj.get("manifest") or {}).get("seed_url") or proj.get("primary_domain") or "")

    catalog = resolve_methodology_catalog(store)
    if ns.summary:
        print(json.dumps({
            "total": len(catalog),
            "implemented": len(IMPLEMENTED_IDS),
            "not_implemented": len(catalog) - len(IMPLEMENTED_IDS),
            "modes": list(ASSESSMENT_MODES.keys()),
            "presets": list(BUILT_IN_PRESETS.keys()),
            "categories": {c: sum(1 for m in catalog if m["category"] == c) for c in CATEGORIES},
            "passive_count": len(PASSIVE_IDS),
            "active_count": len(ACTIVE_IDS),
            "recommended": len(RECOMMENDED_IDS),
            "available": sum(1 for m in catalog if m["available"]),
            "approval_required": sum(1 for m in catalog if m["approval_required"]),
            "status_breakdown": {
                st: sum(1 for m in catalog if m["availability_status"] == st)
                for st in ("tested", "integrated", "available", "requires_configuration", "requires_approval", "unavailable", "not_implemented")
            },
        }, indent=2))
        return 0

    if store is not None:
        sess_sel = store.load_dataset("methodology_selection", {})
        saved = load_saved_defaults()
        init_ids = set(normalize_methodology_ids(sess_sel.get("user_selected_ids") or sess_sel.get("selected_ids") or saved["selected_ids"]))
        init_mode = str(sess_sel.get("mode") or saved["mode"])
        init_preset = str(sess_sel.get("preset") or saved["preset"])
        init_prof = str(sess_sel.get("profile_name") or saved["profile_name"])
    else:
        saved = load_saved_defaults()
        init_ids = set(saved["selected_ids"])
        init_mode = str(saved["mode"])
        init_preset = str(saved["preset"])
        init_prof = str(saved["profile_name"])

    res = _run_curses_settings_center(
        catalog, init_ids, init_mode, init_preset, init_prof,
        target_url, project_id,
        store=store, live_session=bool(store is not None or ns.live),
        pause_file=ns.pause_file, pane_id=ns.pane, sock=ns.sock,
    )
    if res["action"] == "apply":
        if store is not None:
            proj = store.load_project() or {}
            allow_intr = bool((proj.get("manifest") or {}).get("allow_intrusive_testing", False))
            apply_settings_to_active_session(
                store, res["selected_ids"],
                mode=res["mode"], preset=res["preset"], profile_name=res["profile_name"],
                allow_intrusive_approved=allow_intr,
            )
        else:
            save_user_defaults(res["selected_ids"], preset=res["preset"], mode=res["mode"], profile_name=res["profile_name"])
    return 0


if __name__ == "__main__":
    raise SystemExit(open_settings_popup_cli())
