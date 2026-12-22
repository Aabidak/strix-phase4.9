#!/usr/bin/env python3
"""
STRIX — Authoritative Run-Scoped 17-State Methodology Execution Lifecycle,
14-Counter Breakdown & 7-Gate Assessment Completion Engine (`nexus/execution_state.py`).

Single source of truth synchronized across:
  - Top AI Meter (`strix_hud_bar.py` via `methodology_live.json`)
  - Native-First Telemetry Bridge (`nexus/native_bridge.py`)
  - Interactive TUI & Live Control (`nexus/methodology_selector.py`)
  - Web Control Center (`skill_dashboard.py` -> `/api/execution-state`, `/api/settings`, `/api/readiness`)
  - Final Assessment Reports (`enterprise/report_generator.py`)

Guarantees:
  1. Every methodology has one exact run-scoped state from EXECUTION_STATES_17.
  2. No methodology remains RUNNING after its assigned native agent or run terminates.
  3. 14 separate counters prevent conflating Implemented, Selected, Applicable, Ready,
     Queued, Dispatched, Running, Executed, Findings, Confirmed, Not Confirmed,
     Blocked, Failed, and Skipped.
  4. Root Agent completion != Overall Assessment completion until specialist agents,
     queued tasks, active tool processes, and pending validations are reconciled.
"""

from __future__ import annotations

import datetime as _dt
import json as _json
import os
import time as _time
from pathlib import Path as _Path
from typing import Any

LIVE_RUN_STATUSES: frozenset[str] = frozenset({"running", "executing", "active", "in_progress", "started"})
INTERRUPTED_RUN_STATUSES: frozenset[str] = frozenset({
    "interrupted", "interrupted_stale_reconciled", "timed_out", "timeout",
    "failed", "error", "stopped", "cancelled", "stale", "aborted",
})
ENDED_RUN_STATUSES: frozenset[str] = (
    frozenset({"completed", "done", "finished", "blocked"}) | INTERRUPTED_RUN_STATUSES
)


def _safe_load_json_obj(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed = _json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _safe_read_run_json(native_run_dir: str) -> dict[str, Any]:
    nrd = str(native_run_dir or "").strip()
    if not nrd:
        return {}
    try:
        rjp = _Path(nrd) / "run.json"
        if rjp.is_file():
            parsed = _json.loads(rjp.read_text(encoding="utf-8", errors="ignore"))
            return parsed if isinstance(parsed, dict) else {}
    except Exception:
        pass
    return {}


_BASELINE_RECONCILE_CACHE: dict[tuple[str, bool], tuple[float, dict[str, Any]]] = {}


def _get_runtime_methodology_catalog_sets() -> tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str]]:
    """
    Resolve canonical Core (180), Mobile MASVS (36), Cloud/SAST (12), and Full Runtime (228)
    methodology ID sets using @meth-48-wire catalog exports when present, with graceful fallbacks.
    """
    core_ids: set[str] = set()
    mobile_ids: set[str] = set()
    cloud_sast_ids: set[str] = set()

    try:
        from nexus import methodology_catalog as _mc

        for m in getattr(_mc, "METHODOLOGY_CATALOG", []) or []:
            if isinstance(m, dict) and m.get("id"):
                core_ids.add(str(m["id"]))

        # Forward-compatible support for extended catalog exports (48 / 228)
        ext_entries: list[dict[str, Any]] = []
        if hasattr(_mc, "get_full_runtime_methodology_catalog") and callable(_mc.get_full_runtime_methodology_catalog):
            try:
                ext_entries = list(_mc.get_full_runtime_methodology_catalog() or [])
            except Exception:
                ext_entries = []
        if not ext_entries:
            ext_entries = list(getattr(_mc, "EXTENDED_METHODOLOGY_CATALOG", []) or []) or list(
                getattr(_mc, "FULL_METHODOLOGY_CATALOG", []) or []
            )
        for m in ext_entries:
            if not isinstance(m, dict) or not m.get("id"):
                continue
            mid = str(m["id"])
            if mid in core_ids:
                continue
            src_hint = f"{m.get('source_catalog', '')} {m.get('catalog_tier', '')} {m.get('domain', '')} {m.get('category', '')}".lower()
            if mid.startswith("masvs_") or "masvs" in src_hint or "mobile" in src_hint:
                mobile_ids.add(mid)
            else:
                cloud_sast_ids.add(mid)
    except Exception:
        pass

    if not mobile_ids:
        try:
            from nexus.mobile_security_intelligence import MOBILE_MASVS_METHODOLOGIES

            for m in MOBILE_MASVS_METHODOLOGIES or []:
                if isinstance(m, dict) and m.get("id") and str(m["id"]) not in core_ids:
                    mobile_ids.add(str(m["id"]))
        except Exception:
            pass

    if not cloud_sast_ids:
        try:
            from nexus.semgrep_rules_intelligence import CLOUD_AND_SAST_METHODOLOGIES

            for m in CLOUD_AND_SAST_METHODOLOGIES or []:
                if isinstance(m, dict) and m.get("id") and str(m["id"]) not in core_ids:
                    cloud_sast_ids.add(str(m["id"]))
        except Exception:
            pass

    c_fs = frozenset(core_ids)
    m_fs = frozenset(mobile_ids - c_fs)
    cs_fs = frozenset(cloud_sast_ids - c_fs - m_fs)
    full_fs = c_fs | m_fs | cs_fs
    return c_fs, m_fs, cs_fs, full_fs


def _extract_lifecycle_extended_coverage(
    sj: dict[str, Any],
    rj: dict[str, Any],
    methodology_records: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Derive additive extended methodology coverage metadata (180 core + 36 mobile MASVS +
    12 cloud/SAST = 228) without mutating any Phase 5.6 lifecycle status or timestamp fields.
    """
    core_ids, mob_ids, cs_ids, full_ids = _get_runtime_methodology_catalog_sets()
    core_cnt = len(core_ids) or 180
    mob_cnt = len(mob_ids)
    cs_cnt = len(cs_ids)
    ext_cnt = mob_cnt + cs_cnt
    full_cnt = len(full_ids) or (core_cnt + ext_cnt)

    if isinstance(methodology_records, dict) and methodology_records:
        cov = compute_counters_14(methodology_records).get("extended_coverage") or {}
        return {
            **cov,
            "source": "methodology_records",
        }

    for src_name, blob in (("summary_json", sj), ("run_json", rj)):
        if not isinstance(blob, dict):
            continue
        ext_cov = blob.get("extended_coverage") or blob.get("extended_methodology_coverage")
        if isinstance(ext_cov, dict) and ext_cov:
            return {
                "core_catalog_count": int(ext_cov.get("core_catalog_count") or core_cnt),
                "extended_catalog_count": int(ext_cov.get("extended_catalog_count") or ext_cnt),
                "mobile_masvs_catalog_count": int(ext_cov.get("mobile_masvs_catalog_count") or mob_cnt),
                "cloud_sast_catalog_count": int(ext_cov.get("cloud_sast_catalog_count") or cs_cnt),
                "full_runtime_catalog_count": int(ext_cov.get("full_runtime_catalog_count") or full_cnt),
                "extended_active_in_run": bool(ext_cov.get("extended_active_in_run", False)),
                "mobile_masvs": dict(ext_cov.get("mobile_masvs") or {}),
                "cloud_sast": dict(ext_cov.get("cloud_sast") or {}),
                "source": src_name,
            }

    return {
        "core_catalog_count": core_cnt,
        "extended_catalog_count": ext_cnt,
        "mobile_masvs_catalog_count": mob_cnt,
        "cloud_sast_catalog_count": cs_cnt,
        "full_runtime_catalog_count": full_cnt,
        "extended_active_in_run": False,
        "source": "catalog_baseline",
    }


def resolve_authoritative_run_lifecycle(
    *,
    run_id: str,
    db_status: str,
    ended_at: str = "",
    started_at: str = "",
    interrupted_flag: bool = False,
    native_run_dir: str = "",
    summary_json: Any = "",
    emergency_stop: bool = False,
    tui_rerun_live: bool = False,
    has_live_process: bool | None = None,
    methodology_records: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Phase 5.6 Single Authoritative Run Lifecycle Resolver shared across `enterprise/state.py`,
    `nexus/visual_brain_telemetry.py`, `nexus/observability.py`, and `nexus/finding_accuracy.py`.

    Guarantees:
      - Zero impossible contradictions (e.g. `status='running'` alongside `is_live=False` or non-empty `ended_at`).
      - Authentic `native_run_dir/run.json` status and `end_time` take precedence over unclosed DB placeholders.
      - Corrupted or missing metadata degrades safely without crashing or fabricating completion timestamps.
    """
    db_st_low = str(db_status or "").strip().lower()
    db_ended = str(ended_at or "").strip()
    sj = _safe_load_json_obj(summary_json)
    rj = _safe_read_run_json(native_run_dir or str(sj.get("native_run_dir") or ""))
    sj_st = str(sj.get("native_scan_status") or "").strip().lower()
    rj_st = str(rj.get("status") or "").strip().lower()
    rj_end = str(rj.get("end_time") or "").strip()

    run_json_ended = bool(rj_end) or (rj_st in ENDED_RUN_STATUSES)
    eff_ended_at = db_ended or rj_end
    ext_cov = _extract_lifecycle_extended_coverage(sj, rj, methodology_records)

    if emergency_stop or db_st_low == "blocked":
        return {
            "status": "blocked",
            "is_live": False,
            "is_closed": True,
            "terminal_kind": "blocked",
            "ended_at": eff_ended_at,
            "interrupted": False,
            "emergency_stop": emergency_stop,
            "run_json_status": rj_st,
            "run_json_end_time": rj_end,
            "extended_methodology_coverage": ext_cov,
        }

    if tui_rerun_live:
        return {
            "status": "running",
            "is_live": True,
            "is_closed": False,
            "terminal_kind": "active",
            "ended_at": "",
            "interrupted": False,
            "emergency_stop": False,
            "run_json_status": rj_st,
            "run_json_end_time": rj_end,
            "extended_methodology_coverage": ext_cov,
        }

    is_explicitly_ended = bool(db_ended) or run_json_ended or interrupted_flag or (db_st_low in ENDED_RUN_STATUSES)
    if is_explicitly_ended:
        if db_st_low and db_st_low not in LIVE_RUN_STATUSES and db_st_low != "unknown":
            eff_status = db_st_low
        elif rj_st in ENDED_RUN_STATUSES:
            eff_status = rj_st
        elif sj_st in ENDED_RUN_STATUSES:
            eff_status = sj_st
        elif interrupted_flag:
            eff_status = "interrupted"
        else:
            eff_status = "completed"
        if eff_status in LIVE_RUN_STATUSES:
            eff_status = "interrupted" if interrupted_flag else "completed"
        term_kind = (
            "blocked" if eff_status == "blocked"
            else ("interrupted" if (interrupted_flag or eff_status in INTERRUPTED_RUN_STATUSES) else "completed")
        )
        return {
            "status": eff_status,
            "is_live": False,
            "is_closed": True,
            "terminal_kind": term_kind,
            "ended_at": eff_ended_at,
            "interrupted": term_kind == "interrupted",
            "emergency_stop": False,
            "run_json_status": rj_st,
            "run_json_end_time": rj_end,
            "extended_methodology_coverage": ext_cov,
        }

    # Row says running/active and neither DB nor run.json shows closure
    if has_live_process is False:
        # Process ownership inspection confirmed NO live STRIX process owns this historical running row
        return {
            "status": "interrupted" if interrupted_flag else "interrupted",
            "is_live": False,
            "is_closed": True,
            "terminal_kind": "interrupted",
            "ended_at": eff_ended_at,
            "interrupted": True,
            "emergency_stop": False,
            "run_json_status": rj_st,
            "run_json_end_time": rj_end,
            "extended_methodology_coverage": ext_cov,
        }

    return {
        "status": db_st_low if db_st_low in LIVE_RUN_STATUSES else "running",
        "is_live": True,
        "is_closed": False,
        "terminal_kind": "active",
        "ended_at": "",
        "interrupted": False,
        "emergency_stop": False,
        "run_json_status": rj_st,
        "run_json_end_time": rj_end,
        "extended_methodology_coverage": ext_cov,
    }

# ==============================================================================
# 1. CANONICAL 17-STATE EXECUTION LIFECYCLE
# ==============================================================================

EXECUTION_STATES_17: tuple[str, ...] = (
    "NOT_SELECTED",
    "NOT_APPLICABLE",
    "READY",
    "QUEUED",
    "DISPATCHED",
    "RUNNING",
    "EXECUTED",
    "CANDIDATE_FOUND",
    "VALIDATING",
    "CONFIRMED",
    "NOT_CONFIRMED",
    "INCONCLUSIVE",
    "BLOCKED_SCOPE",
    "BLOCKED_CONFIG",
    "BLOCKED_APPROVAL",
    "FAILED",
    "SKIPPED",
)

# Valid forward lifecycle transitions (enforced by validate_state_transition)
ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "NOT_SELECTED": frozenset({"READY", "QUEUED", "NOT_APPLICABLE", "BLOCKED_SCOPE", "BLOCKED_CONFIG", "BLOCKED_APPROVAL", "SKIPPED"}),
    "NOT_APPLICABLE": frozenset({"READY", "QUEUED", "NOT_SELECTED", "SKIPPED"}),
    "READY": frozenset({"QUEUED", "DISPATCHED", "RUNNING", "BLOCKED_SCOPE", "BLOCKED_CONFIG", "BLOCKED_APPROVAL", "NOT_APPLICABLE", "SKIPPED", "FAILED"}),
    "QUEUED": frozenset({"DISPATCHED", "RUNNING", "BLOCKED_SCOPE", "BLOCKED_CONFIG", "BLOCKED_APPROVAL", "NOT_APPLICABLE", "SKIPPED", "FAILED"}),
    "DISPATCHED": frozenset({"RUNNING", "EXECUTED", "CANDIDATE_FOUND", "VALIDATING", "CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE", "FAILED", "SKIPPED", "QUEUED"}),
    "RUNNING": frozenset({"EXECUTED", "CANDIDATE_FOUND", "VALIDATING", "CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE", "FAILED", "SKIPPED", "DISPATCHED"}),
    "EXECUTED": frozenset({"CANDIDATE_FOUND", "VALIDATING", "CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE"}),
    "CANDIDATE_FOUND": frozenset({"VALIDATING", "CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE"}),
    "VALIDATING": frozenset({"CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE", "FAILED"}),
    "CONFIRMED": frozenset({"CONFIRMED"}),
    "NOT_CONFIRMED": frozenset({"CANDIDATE_FOUND", "VALIDATING", "CONFIRMED", "INCONCLUSIVE", "NOT_CONFIRMED"}),
    "INCONCLUSIVE": frozenset({"QUEUED", "DISPATCHED", "RUNNING", "VALIDATING", "CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE", "SKIPPED"}),
    "BLOCKED_SCOPE": frozenset({"READY", "QUEUED", "BLOCKED_SCOPE", "SKIPPED"}),
    "BLOCKED_CONFIG": frozenset({"READY", "QUEUED", "BLOCKED_CONFIG", "SKIPPED"}),
    "BLOCKED_APPROVAL": frozenset({"READY", "QUEUED", "BLOCKED_APPROVAL", "SKIPPED"}),
    "FAILED": frozenset({"QUEUED", "DISPATCHED", "RUNNING", "FAILED", "SKIPPED"}),
    "SKIPPED": frozenset({"QUEUED", "DISPATCHED", "RUNNING", "SKIPPED"}),
}

TERMINAL_EXECUTED_STATES: frozenset[str] = frozenset({
    "EXECUTED",
    "CANDIDATE_FOUND",
    "VALIDATING",
    "CONFIRMED",
    "NOT_CONFIRMED",
    "INCONCLUSIVE",
})

BLOCKED_STATES: frozenset[str] = frozenset({
    "BLOCKED_SCOPE",
    "BLOCKED_CONFIG",
    "BLOCKED_APPROVAL",
})

COUNTER_14_DEFINITIONS: dict[str, str] = {
    "implemented": "Methodologies with an implementation in the registry",
    "selected": "Methodologies selected for this assessment run",
    "applicable": "Selected methodologies applicable to the target surface",
    "not_applicable": "Selected methodologies genuinely not applicable to the target surface",
    "ready": "Applicable methodologies with prerequisites & approvals satisfied",
    "queued": "Methodologies waiting in queue for execution",
    "dispatched": "Methodologies assigned to native execution awaiting start/evidence",
    "running": "Methodologies actively executing right now in a live agent",
    "executed": "Methodologies backed by actual execution evidence",
    "findings": "Methodologies that produced candidate or confirmed findings",
    "confirmed": "Methodologies with independently confirmed findings",
    "not_confirmed": "Tested methodologies with no confirmed issue (ruled out / clean)",
    "blocked": "Methodologies prevented from running (scope, config, or approval)",
    "failed": "Methodologies whose agent or tool execution failed/crashed",
    "skipped": "Selected applicable methodologies deliberately not run or unfinished at termination",
}


def validate_state_transition(old_state: str, new_state: str) -> tuple[bool, str]:
    """Validate transition against the 17-state execution lifecycle."""
    o = str(old_state or "READY").upper()
    n = str(new_state or "READY").upper()
    if n not in EXECUTION_STATES_17:
        return False, f"invalid_target_state:{n}"
    if o == n:
        return True, "noop"
    if o not in ALLOWED_TRANSITIONS:
        return True, "initialized"
    if n in ALLOWED_TRANSITIONS[o]:
        return True, "valid"
    return False, f"illegal_transition:{o}->{n}"


def map_state_17_to_legacy(state_17: str) -> tuple[str, str]:
    """Map canonical 17-state to backwards-compatible (legacy_status, truth_state)."""
    s = str(state_17 or "QUEUED").upper()
    mapping: dict[str, tuple[str, str]] = {
        "NOT_SELECTED": ("excluded", "Excluded"),
        "NOT_APPLICABLE": ("skipped", "Unsupported"),
        "READY": ("selected", "Selected"),
        "QUEUED": ("selected", "Planned"),
        "DISPATCHED": ("pending", "Assigned"),
        "RUNNING": ("running", "Running"),
        "EXECUTED": ("completed", "Active assessment completed"),
        "CANDIDATE_FOUND": ("completed", "Active assessment completed"),
        "VALIDATING": ("pending", "Assigned"),
        "CONFIRMED": ("completed", "Verification completed"),
        "NOT_CONFIRMED": ("completed", "Active assessment completed"),
        "INCONCLUSIVE": ("pending", "Assigned"),
        "BLOCKED_SCOPE": ("blocked_scope", "Blocked"),
        "BLOCKED_CONFIG": ("blocked_config", "Blocked"),
        "BLOCKED_APPROVAL": ("blocked_approval", "Blocked"),
        "FAILED": ("failed", "Failed"),
        "SKIPPED": ("skipped", "Selected"),
    }
    return mapping.get(s, ("selected", "Selected"))


def infer_state_17_from_record(rec: dict[str, Any]) -> str:
    """Resolve canonical 17-state from an existing progress record cleanly."""
    explicit = str(rec.get("state_17") or rec.get("execution_state_17") or rec.get("execution_stage") or "").upper()
    if explicit in EXECUTION_STATES_17:
        return explicit
    st = str(rec.get("status") or "").lower()
    ts = str(rec.get("truth_state") or "")
    if st in ("excluded", "excluded_by_methodology") or ts == "Excluded":
        return "NOT_SELECTED"
    if st == "blocked_scope":
        return "BLOCKED_SCOPE"
    if st == "blocked_config":
        return "BLOCKED_CONFIG"
    if st == "blocked_approval":
        return "BLOCKED_APPROVAL"
    if st == "blocked_unavailable" or ts == "Unsupported":
        return "NOT_APPLICABLE"
    if st == "failed" or ts == "Failed":
        return "FAILED"
    if st == "running" or ts == "Running":
        return "RUNNING"
    if st == "skipped":
        return "SKIPPED"
    if int(rec.get("verified_findings") or 0) > 0 or ts == "Verification completed":
        return "CONFIRMED"
    if st in ("completed", "active_completed", "passive_completed", "verified") or ts in (
        "Passive analysis completed",
        "Active assessment completed",
    ):
        return "EXECUTED"
    if ts == "Assigned" or st == "pending":
        return "DISPATCHED"
    if ts == "Planned":
        return "QUEUED"
    return "READY"


# ==============================================================================
# 2. 14-COUNTER AUTHORITATIVE BREAKDOWN
# ==============================================================================

def _init_tier_bucket() -> dict[str, int]:
    return {
        "tracked": 0,
        "selected": 0,
        "applicable": 0,
        "not_applicable": 0,
        "ready": 0,
        "queued": 0,
        "dispatched": 0,
        "running": 0,
        "executed": 0,
        "findings": 0,
        "confirmed": 0,
        "not_confirmed": 0,
        "blocked": 0,
        "failed": 0,
        "skipped": 0,
    }


def _accumulate_tier_bucket(
    bucket: dict[str, int],
    s17: str,
    rec: dict[str, Any],
    *,
    is_executed: bool,
    has_finding: bool,
) -> None:
    bucket["tracked"] += 1
    if s17 != "NOT_SELECTED":
        bucket["selected"] += 1
        if s17 not in ("NOT_APPLICABLE", "BLOCKED_SCOPE"):
            bucket["applicable"] += 1
        if s17 not in ("NOT_APPLICABLE", "BLOCKED_SCOPE", "BLOCKED_CONFIG", "BLOCKED_APPROVAL"):
            bucket["ready"] += 1
    if s17 == "NOT_APPLICABLE":
        bucket["not_applicable"] += 1
    if s17 in ("QUEUED", "READY"):
        bucket["queued"] += 1
    elif s17 == "DISPATCHED":
        bucket["dispatched"] += 1
    elif s17 == "RUNNING":
        bucket["running"] += 1
    elif s17 == "CONFIRMED":
        bucket["confirmed"] += 1
    elif s17 == "NOT_CONFIRMED":
        bucket["not_confirmed"] += 1
    elif s17 in ("BLOCKED_SCOPE", "BLOCKED_CONFIG", "BLOCKED_APPROVAL"):
        bucket["blocked"] += 1
    elif s17 == "FAILED":
        bucket["failed"] += 1
    elif s17 == "SKIPPED":
        bucket["skipped"] += 1
    if is_executed:
        bucket["executed"] += 1
    if has_finding:
        bucket["findings"] += 1


def compute_counters_14(
    records: dict[str, dict[str, Any]],
    *,
    total_implemented: int = 180,
    include_extended: bool | None = None,
) -> dict[str, Any]:
    """
    Compute all 14 separate counters from canonical 17-state records, plus per-tier
    extended methodology coverage tracking (180 core + 36 mobile MASVS + 12 cloud/SAST = 228).
    Never conflates `implemented` with `executed` or agent count with methodology count.
    """
    core_ids, mobile_ids, cloud_sast_ids, full_ids = _get_runtime_methodology_catalog_sets()
    core_cnt = len(core_ids) or 180
    ext_cnt = len(mobile_ids) + len(cloud_sast_ids)
    full_cnt = len(full_ids) or (core_cnt + ext_cnt)

    state_counts = {s: 0 for s in EXECUTION_STATES_17}
    findings_cnt = 0
    executed_cnt = 0
    applicable_cnt = 0
    ready_cnt = 0

    tier_core = _init_tier_bucket()
    tier_mobile = _init_tier_bucket()
    tier_cloud = _init_tier_bucket()
    tier_ext = _init_tier_bucket()
    unclassified_tracked = 0

    for _mid, rec in (records or {}).items():
        if not isinstance(rec, dict):
            continue
        s17 = infer_state_17_from_record(rec)
        state_counts[s17] += 1
        if s17 != "NOT_SELECTED":
            if s17 not in ("NOT_APPLICABLE", "BLOCKED_SCOPE"):
                applicable_cnt += 1
            if s17 not in ("NOT_APPLICABLE", "BLOCKED_SCOPE", "BLOCKED_CONFIG", "BLOCKED_APPROVAL"):
                ready_cnt += 1
        is_exec = False
        if s17 in ("EXECUTED", "CANDIDATE_FOUND", "VALIDATING", "CONFIRMED", "NOT_CONFIRMED"):
            if rec.get("executed_with_evidence", True):
                executed_cnt += 1
                is_exec = True
        elif s17 == "INCONCLUSIVE":
            # Inconclusive counts as attempted execution ONLY when genuine probe evidence was recorded
            if int(rec.get("coverage_records") or 0) > 0 and rec.get("executed_with_evidence", True):
                executed_cnt += 1
                is_exec = True
        has_find = bool(
            s17 in ("CANDIDATE_FOUND", "VALIDATING", "CONFIRMED")
            or int(rec.get("verified_findings") or 0) > 0
            or int(rec.get("candidate_findings") or 0) > 0
        )
        if has_find:
            findings_cnt += 1

        mid_s = str(_mid or "").strip()
        if mid_s in mobile_ids:
            _accumulate_tier_bucket(tier_mobile, s17, rec, is_executed=is_exec, has_finding=has_find)
            _accumulate_tier_bucket(tier_ext, s17, rec, is_executed=is_exec, has_finding=has_find)
        elif mid_s in cloud_sast_ids:
            _accumulate_tier_bucket(tier_cloud, s17, rec, is_executed=is_exec, has_finding=has_find)
            _accumulate_tier_bucket(tier_ext, s17, rec, is_executed=is_exec, has_finding=has_find)
        elif mid_s in core_ids:
            _accumulate_tier_bucket(tier_core, s17, rec, is_executed=is_exec, has_finding=has_find)
        else:
            unclassified_tracked += 1

    selected_cnt = sum(v for k, v in state_counts.items() if k != "NOT_SELECTED")
    blocked_cnt = state_counts["BLOCKED_SCOPE"] + state_counts["BLOCKED_CONFIG"] + state_counts["BLOCKED_APPROVAL"]

    ext_active = bool(tier_ext["selected"] > 0 or include_extended is True)
    eff_impl = int(total_implemented)
    if include_extended is True:
        eff_impl = max(eff_impl, full_cnt) if eff_impl == core_cnt else eff_impl
    elif include_extended is None and eff_impl == core_cnt and tier_ext["selected"] > 0:
        eff_impl = full_cnt

    counters = {
        "implemented": eff_impl,
        "selected": selected_cnt,
        "applicable": applicable_cnt,
        "not_applicable": state_counts["NOT_APPLICABLE"],
        "ready": ready_cnt,
        "queued": state_counts["QUEUED"] + state_counts["READY"],
        "dispatched": state_counts["DISPATCHED"],
        "running": state_counts["RUNNING"],
        "executed": executed_cnt,
        "findings": findings_cnt,
        "confirmed": state_counts["CONFIRMED"],
        "not_confirmed": state_counts["NOT_CONFIRMED"],
        "blocked": blocked_cnt,
        "failed": state_counts["FAILED"],
        "skipped": state_counts["SKIPPED"],
    }
    extended_coverage = {
        "core_catalog_count": core_cnt,
        "extended_catalog_count": ext_cnt,
        "mobile_masvs_catalog_count": len(mobile_ids),
        "cloud_sast_catalog_count": len(cloud_sast_ids),
        "full_runtime_catalog_count": full_cnt,
        "extended_active_in_run": ext_active,
        "effective_implemented_denominator": eff_impl,
        "unclassified_tracked": unclassified_tracked,
        "core": tier_core,
        "extended_total": tier_ext,
        "mobile_masvs": tier_mobile,
        "cloud_sast": tier_cloud,
    }
    return {
        "counters_14": counters,
        "state_17_counts": state_counts,
        "definitions": COUNTER_14_DEFINITIONS,
        "extended_coverage": extended_coverage,
    }


# ==============================================================================
# 3. 7-CONDITION ASSESSMENT COMPLETION GATE & TERMINAL RECONCILIATION
# ==============================================================================

def _is_native_process_alive(run_name: str = "") -> int:
    """Read-only check for live native strix.real worker processes (never signals or modifies them)."""
    alive = 0
    try:
        for pid_str in os.listdir("/proc"):
            if not pid_str.isdigit():
                continue
            try:
                with open(f"/proc/{pid_str}/cmdline", "rb") as _cf:
                    cmd = _cf.read().decode("utf-8", errors="ignore")
                if "strix.real" in cmd:
                    if not run_name or run_name in cmd:
                        alive += 1
            except OSError:
                continue
    except OSError:
        pass
    return alive


def reconcile_assessment_completion_phase5(
    *,
    records: dict[str, dict[str, Any]],
    native_agents: list[dict[str, Any]] | None = None,
    applicable_tools: list[str] | None = None,
    tool_execution_records: list[dict[str, Any]] | None = None,
    security_control_coverage: dict[str, Any] | None = None,
    evidence_records: list[dict[str, Any]] | None = None,
    candidate_findings: list[dict[str, Any]] | None = None,
    independent_verification_records: list[dict[str, Any]] | None = None,
    unresolved_limitations: list[str] | None = None,
) -> dict[str, Any]:
    """
    Phase 5 10-dimension pre-completion coverage reconciliation helper wrapping
    `nexus.phase5.completion_and_bounty_gate.CompletionCoverageReconciler` with graceful fallback.
    """
    applicable_m: list[str] = []
    reviewed_m: list[str] = []
    incomplete_reasons: dict[str, str] = {}
    derived_ev_records: list[dict[str, Any]] = list(evidence_records or [])

    for mid, rec in (records or {}).items():
        if not isinstance(rec, dict):
            continue
        s17 = infer_state_17_from_record(rec)
        if s17 in ("NOT_SELECTED", "NOT_APPLICABLE"):
            continue
        applicable_m.append(str(mid))
        if s17 in ("EXECUTED", "CANDIDATE_FOUND", "VALIDATING", "CONFIRMED", "NOT_CONFIRMED") and rec.get(
            "executed_with_evidence", True
        ):
            reviewed_m.append(str(mid))
        elif s17 == "INCONCLUSIVE" and int(rec.get("coverage_records") or 0) > 0 and rec.get("executed_with_evidence", True):
            reviewed_m.append(str(mid))
        else:
            incomplete_reasons[str(mid)] = ensure_skip_reason(
                s17, str(rec.get("note") or rec.get("skip_reason") or "")
            ) or f"Pending state {s17}"
        if not evidence_records and str(rec.get("evidence_ref") or "").strip():
            derived_ev_records.append({
                "methodology_id": str(mid),
                "evidence_ref": str(rec.get("evidence_ref")),
                "state_17": s17,
            })

    agent_disp: dict[str, str] = {}
    for ag in (native_agents or []):
        if not isinstance(ag, dict):
            continue
        nm = str(ag.get("name") or ag.get("agent_name") or ag.get("agent_id") or "").strip()
        if nm:
            agent_disp[nm] = str(ag.get("status") or "unknown").lower()

    payload = {
        "applicable_methodologies": applicable_m,
        "reviewed_methodologies": reviewed_m,
        "incomplete_methodology_reasons": incomplete_reasons,
        "applicable_tools": list(applicable_tools or []),
        "tool_execution_records": list(tool_execution_records or []),
        "incomplete_tool_reasons": {
            str(t): "Not invoked during bounded run"
            for t in (applicable_tools or [])
            if t not in {
                str(r.get("tool_name") or r.get("tool") or "")
                for r in (tool_execution_records or [])
                if isinstance(r, dict)
            }
        },
        "agent_capability_dispositions": agent_disp,
        "security_control_coverage": dict(security_control_coverage or {}),
        "evidence_records": derived_ev_records,
        "candidate_findings": list(candidate_findings or []),
        "independent_verification_records": list(independent_verification_records or []),
        "unresolved_limitations": list(unresolved_limitations or []),
    }

    try:
        from nexus.phase5.completion_and_bounty_gate import CompletionCoverageReconciler

        res = CompletionCoverageReconciler().reconcile(payload)
        res["fallback_used"] = False
        return res
    except Exception as exc:
        return {
            "reconciled_at": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
            "ready_to_complete": False,
            "blocking_issues": [f"phase5_reconciler_unavailable:{exc}"],
            "dimensions": {
                "applicable_methodologies_count": len(applicable_m),
                "reviewed_methodologies_count": len(reviewed_m),
                "evidence_records_count": len(derived_ev_records),
                "unresolved_limitations_count": len(unresolved_limitations or []),
            },
            "fallback_used": True,
        }


def reconcile_runtime_baseline_snapshot(
    root: _Path | str | None = None,
    *,
    include_benchmarks: bool = False,
    dry_run: bool = True,
    force_refresh: bool = False,
    max_cache_age_sec: float = 300.0,
) -> dict[str, Any]:
    """
    Read-only / dry-run safe Phase 5.0 baseline verification wrapper around
    `nexus.phase5.baseline_reconciler` (`verify_actual_baseline`, `reconcile_benchmark_files`).
    Never mutates production DBs or files; degrades gracefully on error.
    """
    eff_root = _Path(root) if root is not None else ___import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
    cache_key = (str(eff_root), bool(include_benchmarks))
    now_m = _time.monotonic()
    if not force_refresh and max_cache_age_sec > 0:
        cached = _BASELINE_RECONCILE_CACHE.get(cache_key)
        if cached is not None and (now_m - cached[0]) < max_cache_age_sec:
            snap = dict(cached[1])
            snap["cache_hit"] = True
            return snap

    core_ids, mob_ids, cs_ids, full_ids = _get_runtime_methodology_catalog_sets()
    runtime_counts = {
        "core_180": len(core_ids) or 180,
        "mobile_masvs": len(mob_ids),
        "cloud_sast": len(cs_ids),
        "extended_48": len(mob_ids) + len(cs_ids),
        "full_runtime_228": len(full_ids) or ((len(core_ids) or 180) + len(mob_ids) + len(cs_ids)),
    }

    try:
        from nexus.phase5.baseline_reconciler import reconcile_benchmark_files, verify_actual_baseline

        base = verify_actual_baseline(root=eff_root)
        benchmarks = reconcile_benchmark_files(root=eff_root) if include_benchmarks else {}
        out: dict[str, Any] = {
            "ok": True,
            "read_only": True,
            "dry_run": True,
            "dry_run_enforced": bool(dry_run),
            "mutations_applied": 0,
            "cache_hit": False,
            "audited_at": base.get("audited_at", ""),
            "classification": base.get("classification", "MEASURED"),
            "inventory": base.get("inventory") or {},
            "discrepancies": list(base.get("discrepancies") or []),
            "runtime_methodology_counts": runtime_counts,
            "benchmarks": benchmarks,
        }
    except Exception as exc:
        out = {
            "ok": False,
            "read_only": True,
            "dry_run": True,
            "dry_run_enforced": True,
            "mutations_applied": 0,
            "cache_hit": False,
            "error": str(exc),
            "inventory": {},
            "discrepancies": [],
            "runtime_methodology_counts": runtime_counts,
            "benchmarks": {},
        }

    _BASELINE_RECONCILE_CACHE[cache_key] = (now_m, dict(out))
    return out


def reconcile_run_execution_against_baseline(
    records: dict[str, dict[str, Any]],
    *,
    run_id: str = "",
    root: _Path | str | None = None,
    include_extended: bool | None = None,
    dry_run: bool = True,
    include_benchmarks: bool = False,
    native_run_status: str = "completed",
    native_agents: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Clean read-only / dry-run safe reconciliation comparing a run's 17-state methodology
    records against the verified Phase 5.0 baseline & 228 runtime methodology inventory.
    """
    core_ids, mob_ids, cs_ids, full_ids = _get_runtime_methodology_catalog_sets()
    c_pack = compute_counters_14(records, include_extended=include_extended)
    baseline = reconcile_runtime_baseline_snapshot(
        root=root,
        include_benchmarks=include_benchmarks,
        dry_run=dry_run,
    )
    comp_gate = evaluate_assessment_completion(
        run_id=run_id or "DRYRUN-RECON",
        native_run_status=native_run_status,
        native_agents=list(native_agents or []),
        records=records,
        include_extended=include_extended,
    )

    known_all = full_ids or (core_ids | mob_ids | cs_ids)
    rec_keys = {str(k) for k in (records or {}).keys() if str(k).strip()}
    unknown_ids = sorted(rec_keys - known_all)
    ext_cov = c_pack.get("extended_coverage") or {}

    return {
        "ok": True,
        "read_only": True,
        "dry_run": True,
        "mutations_applied": 0,
        "run_id": run_id,
        "counters_14": c_pack["counters_14"],
        "state_17_counts": c_pack["state_17_counts"],
        "extended_coverage": ext_cov,
        "overall_assessment_status": comp_gate["overall_assessment_status"],
        "can_declare_complete": comp_gate["can_declare_complete"],
        "phase5_completion_reconciliation": comp_gate.get("phase5_completion_reconciliation") or {},
        "baseline_ok": bool(baseline.get("ok")),
        "baseline_inventory": baseline.get("inventory") or {},
        "runtime_methodology_counts": baseline.get("runtime_methodology_counts") or {},
        "unknown_methodology_ids": unknown_ids,
        "catalog_alignment_ok": len(unknown_ids) == 0,
    }


def evaluate_assessment_completion(
    *,
    run_id: str,
    native_run_status: str,
    native_agents: list[dict[str, Any]],
    records: dict[str, dict[str, Any]],
    pending_validation_count: int = 0,
    active_tool_processes: int | None = None,
    emergency_stopped: bool = False,
    operator_paused: bool = False,
    coverage_completeness: dict[str, Any] | None = None,
    budget_exhausted: bool = False,
    coverage_gaps_count: int = 0,
    stale_process_check: bool = False,
    native_run_name: str = "",
    termination_reason: str = "",
    unfinished_operator_objectives: int = 0,
    include_extended: bool | None = None,
    total_implemented: int | None = None,
    applicable_tools: list[str] | None = None,
    tool_execution_records: list[dict[str, Any]] | None = None,
    security_control_coverage: dict[str, Any] | None = None,
    evidence_records: list[dict[str, Any]] | None = None,
    candidate_findings: list[dict[str, Any]] | None = None,
    independent_verification_records: list[dict[str, Any]] | None = None,
    unresolved_limitations: list[str] | None = None,
    include_baseline_reconciliation: bool = False,
) -> dict[str, Any]:
    """
    Evaluate all 7 independent completion conditions BEFORE declaring an assessment completed.
    Separates Root Agent completion from Specialist Agent completion, Methodology completion,
    Tool execution completion, Finding validation completion, Budget exhaustion, Interruption,
    and Overall Assessment completion.

    CRITICAL RULE: NEVER report an incomplete, interrupted, budget-exhausted, or partial-coverage
    assessment as fully complete (`can_declare_complete=True` ONLY for `COMPLETED_FULL`).
    """
    c_pack = compute_counters_14(
        records,
        total_implemented=int(total_implemented) if total_implemented is not None else 180,
        include_extended=include_extended,
    )
    c14 = c_pack["counters_14"]
    s17 = c_pack["state_17_counts"]
    ext_cov = c_pack.get("extended_coverage") or {}

    root_status = "unknown"
    spec_running: list[str] = []
    spec_completed: list[str] = []
    spec_failed: list[str] = []
    for ag in (native_agents or []):
        name = str(ag.get("name") or ag.get("agent_name") or ag.get("agent_id") or "")
        st = str(ag.get("status") or "").lower()
        is_root = (name.lower() == "root agent") or not str(ag.get("parent_id") or "").strip()
        if is_root and root_status == "unknown":
            root_status = st or "unknown"
        else:
            if st in ("running", "in_progress", "active", "waiting"):
                spec_running.append(name)
            elif st in ("failed", "error", "crashed", "stopped_error"):
                spec_failed.append(name)
            elif st in ("completed", "done", "finished"):
                spec_completed.append(name)

    any_agent_running = (root_status in ("running", "in_progress", "active")) or bool(spec_running)
    native_status_low = str(native_run_status or "unknown").lower()

    # Detect stale crashed/unrecorded-interruption runs left as "running" with no live native process
    stale_crashed_run = False
    if stale_process_check and native_status_low == "running" and not operator_paused:
        if _is_native_process_alive(native_run_name) == 0:
            stale_crashed_run = True
            any_agent_running = False

    native_terminated = (
        native_status_low in ("completed", "failed", "error", "stopped", "interrupted", "cancelled", "budget_exhausted")
        and not any_agent_running
    )
    tool_procs = int(active_tool_processes) if active_tool_processes is not None else 0
    validating_meths = s17["VALIDATING"]
    pending_val_total = max(int(pending_validation_count or 0), validating_meths)
    open_gaps = max(0, int(coverage_gaps_count or 0))
    cov_complete_flag = bool((coverage_completeness or {}).get("complete", True)) if coverage_completeness is not None else True

    unfinished_eligible = c14["queued"] + c14["dispatched"] + c14["running"]
    unfinished_reasons: list[str] = []
    if stale_crashed_run:
        unfinished_reasons.append("Native run status was left 'running' with no active strix.real process (unrecorded interruption/crash).")
    if budget_exhausted or native_status_low == "budget_exhausted":
        unfinished_reasons.append("Assessment budget (turns, requests, credits, or time limit) was exhausted before full coverage.")
    if open_gaps > 0:
        unfinished_reasons.append(f"{open_gaps} open coverage gap(s) recorded in coverage.json without resolution.")
    if not cov_complete_flag:
        unfinished_reasons.append("Native coverage.completeness.complete is False (under-covered or stopped specialist surfaces).")
    if spec_running:
        unfinished_reasons.append(f"{len(spec_running)} specialist agent(s) still running: {', '.join(spec_running[:4])}")
    if s17["RUNNING"] > 0:
        unfinished_reasons.append(f"{s17['RUNNING']} methodology task(s) actively running")
    if s17["DISPATCHED"] > 0:
        unfinished_reasons.append(f"{s17['DISPATCHED']} dispatched methodology task(s) awaiting execution evidence")
    if c14["queued"] > 0:
        unfinished_reasons.append(f"{c14['queued']} eligible methodology task(s) still queued/unexecuted")
    if pending_val_total > 0:
        unfinished_reasons.append(f"{pending_val_total} candidate finding(s) pending independent validation")
    if c14["failed"] > 0 or spec_failed:
        unfinished_reasons.append(f"{c14['failed']} failed methodology task(s) / {len(spec_failed)} failed agent(s)")
    if c14["blocked"] > 0:
        unfinished_reasons.append(f"{c14['blocked']} blocked methodology task(s) (scope/config/approval)")
    if c14["skipped"] > 0:
        unfinished_reasons.append(f"{c14['skipped']} applicable READY methodology task(s) skipped/unexecuted before scan completion")
    if s17["INCONCLUSIVE"] > 0:
        unfinished_reasons.append(f"{s17['INCONCLUSIVE']} methodology task(s) ended INCONCLUSIVE (insufficient proof / follow-up needed)")
    if tool_procs > 0:
        unfinished_reasons.append(f"{tool_procs} tool process(es) still running")
    if int(unfinished_operator_objectives or 0) > 0:
        unfinished_reasons.append(f"{int(unfinished_operator_objectives)} explicit operator objective(s) pending verifiable execution")

    # Explicit workflow state classification for pending, deferred, interrupted, failed & authorization-blocked work
    workflow_state_breakdown = {
        "pending": int(c14["queued"] + s17["DISPATCHED"] + s17["RUNNING"] + max(0, int(unfinished_operator_objectives or 0))),
        "deferred": int(c14["skipped"] + s17["INCONCLUSIVE"]),
        "interrupted": int(1 if (stale_crashed_run or native_status_low in ("stopped", "interrupted", "cancelled") or emergency_stopped) else 0),
        "failed": int(c14["failed"] + len(spec_failed)),
        "authorization_blocked": int(s17["BLOCKED_SCOPE"] + s17["BLOCKED_APPROVAL"]),
        "config_blocked": int(s17["BLOCKED_CONFIG"]),
        "completed_verified": int(c14["executed"]),
    }

    # Determine overall assessment status & structured termination reason
    resolved_term_reason = str(termination_reason or "").strip()
    if emergency_stopped:
        overall = "EMERGENCY_STOPPED"
        resolved_term_reason = resolved_term_reason or "emergency_stop_triggered"
    elif operator_paused:
        overall = "PAUSED"
        resolved_term_reason = resolved_term_reason or "operator_paused"
    elif stale_crashed_run:
        overall = "INTERRUPTED"
        resolved_term_reason = resolved_term_reason or "unrecorded_process_interruption_or_crash"
    elif budget_exhausted or native_status_low == "budget_exhausted":
        overall = "BUDGET_EXHAUSTED"
        resolved_term_reason = resolved_term_reason or "resource_or_turn_budget_exhausted"
    elif any_agent_running or tool_procs > 0 or (s17["RUNNING"] > 0 and not native_terminated):
        overall = "RUNNING"
        resolved_term_reason = resolved_term_reason or "in_progress"
    elif pending_val_total > 0:
        overall = "COMPLETING_VALIDATION"
        resolved_term_reason = resolved_term_reason or "awaiting_independent_verification"
    elif native_status_low in ("failed", "error") or (spec_failed and c14["executed"] == 0):
        overall = "FAILED"
        resolved_term_reason = resolved_term_reason or "native_execution_or_agent_failure"
    elif native_status_low in ("stopped", "interrupted", "cancelled"):
        overall = "INTERRUPTED"
        resolved_term_reason = resolved_term_reason or f"native_run_{native_status_low}"
    elif native_terminated or (native_agents and not any_agent_running):
        if (
            unfinished_eligible == 0
            and int(unfinished_operator_objectives or 0) == 0
            and c14["failed"] == 0
            and c14["skipped"] == 0
            and s17["INCONCLUSIVE"] == 0
            and open_gaps == 0
            and cov_complete_flag
            and not spec_failed
            and c14["executed"] > 0
        ):
            overall = "COMPLETED_FULL"
            resolved_term_reason = resolved_term_reason or "all_applicable_methodologies_verified"
        else:
            overall = "COMPLETED_PARTIAL_COVERAGE"
            resolved_term_reason = resolved_term_reason or (
                "root_agent_finished_with_open_coverage_gaps"
                if open_gaps > 0
                else "terminated_with_unfinished_or_blocked_methodologies"
            )
    elif c14["executed"] == 0 and c14["dispatched"] == 0 and not native_agents:
        overall = "READY"
        resolved_term_reason = resolved_term_reason or "not_started"
    else:
        overall = "IN_PROGRESS"
        resolved_term_reason = resolved_term_reason or "in_progress"

    # Build 9-state coverage ledger summary alongside legacy 14-counter view
    ledger_9_counts: dict[str, int] = {}
    try:
        from nexus.coverage_assurance import build_coverage_ledger
        ledger_9_counts = build_coverage_ledger(
            records,
            run_id=run_id,
            run_status=overall,
            termination_reason=resolved_term_reason,
            budget_exhausted=(overall == "BUDGET_EXHAUSTED" or budget_exhausted),
            coverage_gaps=[{"gap_idx": i} for i in range(open_gaps)],
            total_catalog=int(c14.get("implemented") or 180),
        )["counts_9"]
    except Exception:
        ledger_9_counts = {}

    phase5_recon = reconcile_assessment_completion_phase5(
        records=records,
        native_agents=native_agents,
        applicable_tools=applicable_tools,
        tool_execution_records=tool_execution_records,
        security_control_coverage=security_control_coverage,
        evidence_records=evidence_records,
        candidate_findings=candidate_findings,
        independent_verification_records=independent_verification_records,
        unresolved_limitations=list(unresolved_limitations) if unresolved_limitations is not None else unfinished_reasons,
    )

    out: dict[str, Any] = {
        "run_id": run_id,
        "overall_assessment_status": overall,
        "termination_reason": resolved_term_reason,
        "is_terminal": overall in ("COMPLETED_FULL", "COMPLETED_PARTIAL_COVERAGE", "BUDGET_EXHAUSTED", "FAILED", "INTERRUPTED", "EMERGENCY_STOPPED"),
        "can_declare_complete": overall == "COMPLETED_FULL",
        "is_partial_or_incomplete": overall in ("COMPLETED_PARTIAL_COVERAGE", "BUDGET_EXHAUSTED", "INTERRUPTED", "FAILED", "EMERGENCY_STOPPED"),
        "checks": {
            "1_outstanding_native_tasks": s17["DISPATCHED"] + s17["RUNNING"],
            "2_root_agent_status": root_status,
            "2_specialist_agents_running": len(spec_running),
            "2_specialist_agents_completed": len(spec_completed),
            "2_specialist_agents_failed": len(spec_failed),
            "3_queued_methodologies": c14["queued"],
            "4_running_tool_processes": tool_procs,
            "5_pending_validation_findings": pending_val_total,
            "6_failed_methodologies": c14["failed"],
            "6_blocked_methodologies": c14["blocked"],
            "7_native_coverage_complete": bool(cov_complete_flag and open_gaps == 0),
            "8_open_coverage_gaps": open_gaps,
            "9_budget_exhausted": bool(budget_exhausted or overall == "BUDGET_EXHAUSTED"),
            "10_stale_crashed_run": stale_crashed_run,
        },
        "native_run_status": native_status_low,
        "specialist_running_names": spec_running,
        "specialist_failed_names": spec_failed,
        "unfinished_reasons": unfinished_reasons,
        "workflow_state_breakdown": workflow_state_breakdown,
        "counters_14": c14,
        "state_17_counts": s17,
        "extended_coverage": ext_cov,
        "coverage_ledger_9_counts": ledger_9_counts,
        "phase5_completion_reconciliation": phase5_recon,
    }
    if include_baseline_reconciliation:
        out["baseline_reconciliation"] = reconcile_runtime_baseline_snapshot(dry_run=True)
    return out


def reconcile_terminated_methodology_state(
    *,
    current_state_17: str,
    agent_terminated: bool,
    run_terminated: bool,
    has_confirmed_findings: bool,
    has_candidate_findings: bool,
    has_verified_clean_coverage: bool,
    has_verified_exec_coverage: bool,
    has_followup_gap: bool,
    has_attempted_followup_evidence: bool = True,
    has_scope_blocked_followup: bool = False,
    agent_error: str = "",
    blocked_state: str = "",
    not_applicable_reason: str = "",
) -> tuple[str, str]:
    """
    Compute the exact truthful 17-state for a methodology, guaranteeing that
    NO methodology ever remains RUNNING after its assigned agent or run terminates,
    and that BLOCKED_CONFIG / BLOCKED_SCOPE / INCONCLUSIVE are strictly evidence-backed.
    """
    # Preserve explicit prerequisite/approval blocks unless a directly confirmed finding proved it
    if blocked_state in BLOCKED_STATES and not has_confirmed_findings:
        return blocked_state, f"Blocked by policy/prerequisite ({blocked_state})"
    if has_confirmed_findings:
        return "CONFIRMED", "Verified finding confirmed with current-run evidence"
    if has_candidate_findings:
        return "CANDIDATE_FOUND" if run_terminated else "VALIDATING", "Candidate finding discovered; awaiting independent validation"
    if has_verified_clean_coverage:
        return "NOT_CONFIRMED", "Tested with verifiable current-run evidence; no confirmed vulnerability found"
    if has_verified_exec_coverage:
        return "EXECUTED", "Executed with verifiable current-run evidence"
    if agent_error:
        return "FAILED", f"Native agent failed: {agent_error[:140]}"
    if has_scope_blocked_followup and not has_attempted_followup_evidence:
        return "BLOCKED_SCOPE", "Blocked by authorized target scope / egress guard; requires explicit operator scope authorization"
    if has_followup_gap:
        if has_attempted_followup_evidence:
            return "INCONCLUSIVE", "Attempted live investigation recorded needs_follow_up; inconclusive without additional proof"
        if run_terminated:
            return "SKIPPED", "Follow-up gap noted without actual probe execution before scan termination"
        return "DISPATCHED", "Follow-up gap noted; awaiting actual probe execution"
    if not_applicable_reason:
        return "NOT_APPLICABLE", not_applicable_reason

    # No execution evidence yet — differentiate live vs terminated strictly!
    if current_state_17 == "RUNNING":
        if not agent_terminated and not run_terminated:
            return "RUNNING", "Actively executing in live native agent"
        if run_terminated:
            return "SKIPPED", "Run terminated without recording verifiable execution evidence for this methodology"
        return "DISPATCHED", "Assigned agent finished without recording coverage for this methodology; awaiting reconciliation"
    if current_state_17 == "DISPATCHED":
        if run_terminated:
            return "SKIPPED", "Dispatched but run terminated before execution evidence was recorded"
        return "DISPATCHED", "Assigned to native execution; awaiting live evidence"
    if run_terminated:
        return "SKIPPED", "Assessment terminated before this eligible methodology was dispatched"
    return current_state_17 if current_state_17 in EXECUTION_STATES_17 else "QUEUED", "Queued and awaiting native execution"


# ==============================================================================
# 5. CANONICAL 11-STATE LIFECYCLE PROJECTION & MANDATORY SKIP/BLOCK REASONS
# ==============================================================================

CANONICAL_LIFECYCLE_11: tuple[str, ...] = (
    "DISCOVERED",
    "ELIGIBLE",
    "QUEUED",
    "RUNNING",
    "EXECUTED",
    "VALIDATED",
    "SKIPPED",
    "BLOCKED",
    "FAILED",
    "NOT_APPLICABLE",
    "NEEDS_REVIEW",
)

_STATE17_TO_CANONICAL_11: dict[str, str] = {
    "NOT_SELECTED": "DISCOVERED",
    "NOT_APPLICABLE": "NOT_APPLICABLE",
    "READY": "ELIGIBLE",
    "QUEUED": "QUEUED",
    "DISPATCHED": "QUEUED",
    "RUNNING": "RUNNING",
    "EXECUTED": "EXECUTED",
    "CANDIDATE_FOUND": "EXECUTED",
    "VALIDATING": "EXECUTED",
    "CONFIRMED": "VALIDATED",
    "NOT_CONFIRMED": "VALIDATED",
    "INCONCLUSIVE": "NEEDS_REVIEW",
    "BLOCKED_SCOPE": "BLOCKED",
    "BLOCKED_CONFIG": "BLOCKED",
    "BLOCKED_APPROVAL": "BLOCKED",
    "FAILED": "FAILED",
    "SKIPPED": "SKIPPED",
}


def map_state_17_to_canonical_lifecycle(state_17: str) -> str:
    """Map internal 17-state execution status cleanly onto the canonical 11-state lifecycle."""
    return _STATE17_TO_CANONICAL_11.get(str(state_17 or "").upper(), "DISCOVERED")


def ensure_skip_reason(state_17: str, note: str = "") -> str:
    """Guarantee every skipped, blocked, failed, or not-applicable methodology carries a meaningful reason."""
    cleaned = str(note or "").strip()
    if cleaned:
        return cleaned
    st = str(state_17 or "").upper()
    defaults = {
        "SKIPPED": "Eligible methodology was not dispatched before assessment termination or turn budget exhaustion.",
        "BLOCKED_SCOPE": "Blocked by authorized CLI target scope or egress policy.",
        "BLOCKED_CONFIG": "Missing required assessment configuration or prerequisite (e.g., synthetic auth profile, source/IaC directory).",
        "BLOCKED_APPROVAL": "Blocked by active approval policy tier.",
        "NOT_APPLICABLE": "Technology or attack surface prerequisites not observed on authorized target.",
        "FAILED": "Execution encountered an unrecovered agent or tool error.",
        "INCONCLUSIVE": "Live probe produced ambiguous or blocked evidence; escalated for manual review.",
    }
    return defaults.get(st, "")

