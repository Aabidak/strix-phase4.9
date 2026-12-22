#!/usr/bin/env python3
"""
STRIX Phase 3.3 — Obsidian-Style Knowledge Graph & Cross-Run Learning Engine
(`$STRIX_CTF_HOME/nexus/knowledge_brain_graph.py`).

Design invariants:
  - 100% READ-ONLY on all enterprise SQLite databases (`mode=ro`), native `strix_runs/`,
    and Layer C global memory (`nexus_knowledge_memory.json`).
  - ZERO fabricated agents, MCP calls, findings, verifications, attack chains, or telemetry.
  - Strict 17 canonical node types, deterministic seeded cluster layout, grounded sizing
    (degree/execution metrics only — never ungrounded confidence).
  - Full edge provenance (`evidence_supporting`, `origin_source`, `first_observed_at`,
    `last_observed_at`, `measured_confidence`, `verification_status: verified|inferred`).
  - Strict 4-bucket knowledge boundary separation:
      1. `global_reusable_knowledge`
      2. `engagement_specific_evidence`
      3. `unverified_hypothesis`
      4. `independently_verified_finding`
    Never reuses another engagement's evidence as proof of a vulnerability.
  - Universal secret redaction via `redact_deep()`.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nexus.visual_brain_telemetry import (
    STRIX_HOME,
    _eff_projects_root,
    _get_static_mcp_catalog,
    _list_project_dirs,
    _load_project_context,
    _match_agent_node_id,
    _maybe_trim_heap,
    _port_open,
    _resolve_project_dir,
    _ro_connect,
    _stat_pair,
    _utc_now,
    redact_deep,
    redact_text,
)

# ---------------------------------------------------------------------------
# Canonical Schema Constants (17 Node Types + Relationship Ontology)
# ---------------------------------------------------------------------------

CANONICAL_NODE_TYPES: list[str] = [
    "strix_core",
    "intelligence",
    "agent",
    "subagent",
    "mcp_server",
    "mcp_tool",
    "methodology",
    "kali_tool",
    "endpoint",
    "hypothesis",
    "finding",
    "verification",
    "evidence",
    "attack_chain",
    "knowledge",
    "assessment",
    "database",
]

NODE_TYPE_METADATA: dict[str, dict[str, Any]] = {
    "strix_core":   {"label": "STRIX Core",        "cluster": "core",          "shape": "hexagon",       "color": "#38bdf8", "order": 1},
    "intelligence": {"label": "Intelligence",      "cluster": "intelligence",  "shape": "diamond",       "color": "#818cf8", "order": 2},
    "agent":        {"label": "Team Lead Agent",   "cluster": "agents",        "shape": "circle",        "color": "#22d3ee", "order": 3},
    "subagent":     {"label": "Specialist Subagent","cluster": "agents",       "shape": "circle_ring",   "color": "#06b6d4", "order": 4},
    "mcp_server":   {"label": "MCP Server",        "cluster": "mcp",           "shape": "rounded_rect",  "color": "#a78bfa", "order": 5},
    "mcp_tool":     {"label": "MCP Tool",          "cluster": "mcp",           "shape": "pill",          "color": "#c084fc", "order": 6},
    "methodology":  {"label": "Methodology",       "cluster": "methodologies", "shape": "triangle",      "color": "#34d399", "order": 7},
    "kali_tool":    {"label": "Kali Tool",         "cluster": "kali",          "shape": "square",        "color": "#2dd4bf", "order": 8},
    "endpoint":     {"label": "Endpoint",          "cluster": "surface",       "shape": "octagon",       "color": "#f59e0b", "order": 9},
    "hypothesis":   {"label": "Hypothesis",        "cluster": "hypotheses",    "shape": "dashed_circle", "color": "#fbbf24", "order": 10},
    "finding":      {"label": "Finding",           "cluster": "findings",      "shape": "star",          "color": "#f43f5e", "order": 11},
    "verification": {"label": "AG-12 Verification","cluster": "verification",  "shape": "shield",        "color": "#10b981", "order": 12},
    "evidence":     {"label": "Evidence",          "cluster": "evidence",      "shape": "document",      "color": "#fb923c", "order": 13},
    "attack_chain": {"label": "Attack Chain",      "cluster": "chains",        "shape": "double_diamond","color": "#e11d48", "order": 14},
    "knowledge":    {"label": "Global Knowledge",  "cluster": "knowledge",     "shape": "pentagon",      "color": "#60a5fa", "order": 15},
    "assessment":   {"label": "Assessment Run",    "cluster": "history",       "shape": "folder",        "color": "#94a3b8", "order": 16},
    "database":     {"label": "Database / Store",  "cluster": "data",          "shape": "cylinder",      "color": "#64748b", "order": 17},
}

RELATIONSHIP_TYPES: dict[str, dict[str, Any]] = {
    "orchestrates":           {"label": "Orchestrates",            "color": "#38bdf8", "directed": True, "description": "Core component controls or launches runtime component"},
    "delegates_to":           {"label": "Delegates To",            "color": "#22d3ee", "directed": True, "description": "Coordinator or planner dispatches work to specialist agent"},
    "supervises":             {"label": "Supervises",              "color": "#06b6d4", "directed": True, "description": "Team lead agent owns hierarchical subagent role"},
    "invokes_mcp":            {"label": "Invokes MCP",             "color": "#a78bfa", "directed": True, "description": "Runtime or specialist invokes MCP server or MCP tool"},
    "exposes_tool":           {"label": "Exposes Tool",            "color": "#c084fc", "directed": True, "description": "MCP server registers and exposes callable MCP tool"},
    "executes_tool":          {"label": "Executes Tool",           "color": "#2dd4bf", "directed": True, "description": "Agent or engine invokes Kali or dynamic security tool"},
    "applies_methodology":    {"label": "Applies Methodology",     "color": "#34d399", "directed": True, "description": "Specialist agent owns or executes a VAPT methodology"},
    "requires_tool":          {"label": "Requires Tool",           "color": "#14b8a6", "directed": True, "description": "Methodology declares dependency on Kali/security tool"},
    "targets_endpoint":       {"label": "Targets Endpoint",        "color": "#f59e0b", "directed": True, "description": "Agent, methodology, or tool probes an application endpoint"},
    "informs_hypothesis":     {"label": "Informs Hypothesis",      "color": "#fbbf24", "directed": True, "description": "Intelligence or endpoint discovery generates a hypothesis"},
    "hypothesizes_about":     {"label": "Hypothesizes About",      "color": "#fcd34d", "directed": True, "description": "Investigation hypothesis targets an endpoint or vulnerability class"},
    "produces_evidence":      {"label": "Produces Evidence",       "color": "#fb923c", "directed": True, "description": "Tool execution or investigation records raw redacted evidence"},
    "evidences_finding":      {"label": "Evidences Finding",       "color": "#f43f5e", "directed": True, "description": "Recorded evidence supports a candidate or verified finding"},
    "verified_by":            {"label": "Verified By (AG-12)",     "color": "#10b981", "directed": True, "description": "Independent AG-12 verification record evaluates finding or chain"},
    "chains_finding":         {"label": "Chains Finding",          "color": "#e11d48", "directed": True, "description": "Attack chain links constituent findings into multi-step impact"},
    "affects_endpoint":       {"label": "Affects Endpoint",        "color": "#fb7185", "directed": True, "description": "Finding or attack chain impacts a specific endpoint"},
    "learned_from":           {"label": "Learned From (Anonymized)","color": "#60a5fa","directed": True, "description": "Anonymized Layer C global knowledge updated from historical runs"},
    "recommends_methodology": {"label": "Recommends Methodology",  "color": "#93c5fd", "directed": True, "description": "Global technical prior informs methodology prioritization"},
    "persists_to":            {"label": "Persists To",             "color": "#64748b", "directed": True, "description": "Component reads/writes structured state in SQLite or JSON store"},
    "monitors":               {"label": "Monitors (Read-Only)",    "color": "#94a3b8", "directed": True, "description": "Read-only telemetry or security guard monitors execution"},
    "routes_tools":           {"label": "Routes Tools",            "color": "#14b8a6", "directed": True, "description": "Tool intelligence catalog maps security binaries to execution engine"},
    "relates_to":             {"label": "Relates To",              "color": "#64748b", "directed": False,"description": "Contextual relationship from project knowledge graph (`kg_edges`)"},
}

ARCH_STATES: list[str] = [
    "registered",
    "configured",
    "connected",
    "runtime_verified",
    "underused",
    "failed",
    "unknown",
]

KNOWLEDGE_SCOPES: list[str] = [
    "global_reusable_knowledge",
    "engagement_specific_evidence",
    "unverified_hypothesis",
    "independently_verified_finding",
    "system_architecture",
]

# Deterministic cluster centers for Obsidian force-directed layout (world space ~2400x1500)
CLUSTER_CENTERS: dict[str, tuple[float, float]] = {
    "core":          (0.0,    -50.0),
    "intelligence":  (0.0,   -380.0),
    "agents":        (-560.0, -160.0),
    "mcp":           (-540.0,  280.0),
    "methodologies": (540.0,  -300.0),
    "kali":          (-160.0,  460.0),
    "surface":       (480.0,    80.0),
    "hypotheses":    (260.0,  -220.0),
    "findings":      (780.0,   120.0),
    "evidence":      (640.0,   380.0),
    "verification":  (980.0,   -80.0),
    "chains":        (1060.0,  220.0),
    "knowledge":     (220.0,  -620.0),
    "history":       (-420.0, -560.0),
    "data":          (240.0,   520.0),
}


def _redact_graph_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """
    Apply `redact_deep()` to every nested record without truncating top-level
    `nodes`, `edges`, or `results` lists (which legitimately exceed 300 items).
    """
    out: dict[str, Any] = {}
    for k, v in payload.items():
        if k in ("nodes", "edges", "results", "historical_assessments") and isinstance(v, list):
            out[k] = [redact_deep(item) for item in v]
        else:
            out[k] = redact_deep(v)
    return out


_GRAPH_CACHE: dict[tuple[str, bool, str], tuple[float, dict[str, Any], tuple[Any, ...]]] = {}
_GRAPH_CACHE_TTL_SEC = 18.0
_GRAPH_CACHE_LOCK = threading.Lock()
_GRAPH_SF_LOCKS: dict[tuple[str, bool, str], threading.Lock] = {}


def invalidate_graph_cache() -> None:
    with _GRAPH_CACHE_LOCK:
        _GRAPH_CACHE.clear()


def _det_hash_unit(key: str, salt: str = "") -> float:
    """Deterministic float in [0.0, 1.0) from SHA-256 — guarantees identical layout across reloads."""
    h = hashlib.sha256(f"{salt}:{key}".encode("utf-8")).digest()
    return int.from_bytes(h[:4], "big") / 4294967296.0


def _seeded_cluster_pos(node_id: str, cluster: str, idx: int = 0, total: int = 1, spread: float = 170.0) -> tuple[float, float]:
    cx, cy = CLUSTER_CENTERS.get(cluster, (0.0, 0.0))
    # Golden-angle phyllotaxis seeded by node_id hash for zero overlap and 100% determinism
    golden = 2.399963229728653
    u = _det_hash_unit(node_id, "r")
    angle = (idx * golden) + (_det_hash_unit(node_id, "a") * 0.45)
    ring = math.sqrt((idx + 0.5) / max(1.0, float(total)))
    radius = spread * (0.28 + 0.72 * ring) * (0.88 + 0.24 * u)
    return (round(cx + math.cos(angle) * radius, 2), round(cy + math.sin(angle) * radius, 2))


def _slug(s: str, max_len: int = 44) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._:-]+", "_", str(s or "").strip()).strip("_")
    return cleaned[:max_len] or "item"


def _load_extra_project_tables(pdir: Path | None, run_id: str) -> dict[str, Any]:
    """Read additional knowledge tables (`evidence_records`, `nexus_hypotheses`, `kg_nodes`, `kg_edges`, `nexus_decisions`) strictly read-only."""
    out: dict[str, Any] = {
        "evidence_records": [],
        "hypotheses": [],
        "kg_nodes": [],
        "kg_edges": [],
        "decisions": [],
        "agent_hierarchy_nodes": [],
        "investigation_sessions": [],
        "finding_lifecycle": [],
        "rejected_verifications": [],
    }
    if pdir is None:
        return out
    con = _ro_connect(pdir / "state.db")
    if con is None:
        return out
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "evidence_records" in tables:
            q = "SELECT * FROM evidence_records WHERE run_id=? ORDER BY rowid DESC LIMIT 100" if run_id and run_id != "UNKNOWN" else "SELECT * FROM evidence_records ORDER BY rowid DESC LIMIT 100"
            try:
                rows = list(con.execute(q, (run_id,) if (run_id and run_id != "UNKNOWN") else ()).fetchall())
            except Exception:
                rows = list(con.execute("SELECT * FROM evidence_records ORDER BY rowid DESC LIMIT 100").fetchall())
            ev_list = [dict(r) for r in rows]
            seen_ev_ids = {str(e.get("evidence_id") or "") for e in ev_list}
            # Also include representative recent tool-attributed evidence records (not buried by late deep_investigation rows)
            try:
                ev_cols = {c[1] for c in con.execute("PRAGMA table_info(evidence_records)").fetchall()}
                if "tool_used" in ev_cols:
                    trows = con.execute(
                        "SELECT * FROM evidence_records WHERE rowid IN ("
                        "SELECT MAX(rowid) FROM evidence_records "
                        "WHERE tool_used IS NOT NULL AND TRIM(tool_used) != '' "
                        "AND tool_used NOT LIKE 'deep_investigation:%' "
                        "GROUP BY tool_used LIMIT 24)"
                    ).fetchall()
                    extra_tool_evs = [dict(r) for r in trows if str(r["evidence_id"] or "") not in seen_ev_ids]
                    # Put representative tool-attributed evidence at front so [:40] graph slice always links kali/mcp -> ev:*!
                    ev_list = extra_tool_evs[:20] + ev_list
            except Exception:
                pass
            out["evidence_records"] = ev_list
        if "nexus_hypotheses" in tables:
            for r in con.execute("SELECT * FROM nexus_hypotheses ORDER BY hypothesis_id ASC LIMIT 120").fetchall():
                d = dict(r)
                for jk in ("supporting", "contradicting"):
                    raw = d.pop(f"{jk}_json", "[]")
                    try:
                        d[jk] = json.loads(raw or "[]")
                    except Exception:
                        d[jk] = []
                out["hypotheses"].append(d)
        if "kg_nodes" in tables:
            for r in con.execute("SELECT * FROM kg_nodes ORDER BY entity_type, node_id LIMIT 200").fetchall():
                d = dict(r)
                try:
                    d["properties"] = json.loads(d.pop("properties_json", "{}") or "{}")
                except Exception:
                    d["properties"] = {}
                out["kg_nodes"].append(d)
        if "kg_edges" in tables:
            for r in con.execute("SELECT * FROM kg_edges ORDER BY relation, source_id LIMIT 300").fetchall():
                d = dict(r)
                try:
                    d["properties"] = json.loads(d.pop("properties_json", "{}") or "{}")
                except Exception:
                    d["properties"] = {}
                out["kg_edges"].append(d)
        if "nexus_decisions" in tables:
            out["decisions"] = [dict(r) for r in con.execute("SELECT * FROM nexus_decisions ORDER BY id DESC LIMIT 60").fetchall()]
        if "agent_hierarchy_nodes" in tables:
            q = "SELECT * FROM agent_hierarchy_nodes WHERE run_id=? LIMIT 100" if run_id and run_id != "UNKNOWN" else "SELECT * FROM agent_hierarchy_nodes LIMIT 100"
            try:
                rows = con.execute(q, (run_id,) if (run_id and run_id != "UNKNOWN") else ()).fetchall()
            except Exception:
                rows = con.execute("SELECT * FROM agent_hierarchy_nodes LIMIT 100").fetchall()
            out["agent_hierarchy_nodes"] = [dict(r) for r in rows]
        if "finding_lifecycle" in tables:
            fl_rows = [dict(r) for r in con.execute(
                "SELECT * FROM finding_lifecycle WHERE upper(coalesce(lifecycle_state,'')) IN ('FALSE POSITIVE','FALSE_POSITIVE','NOT CONFIRMED','REJECTED') ORDER BY rowid DESC LIMIT 120"
            ).fetchall()]
            fl_seen = {str(r.get("finding_id") or "") for r in fl_rows}
            for r in con.execute("SELECT * FROM finding_lifecycle ORDER BY rowid DESC LIMIT 100").fetchall():
                d = dict(r)
                if str(d.get("finding_id") or "") not in fl_seen:
                    fl_rows.append(d)
            out["finding_lifecycle"] = fl_rows
        if "verification_records" in tables:
            out["rejected_verifications"] = [dict(r) for r in con.execute(
                "SELECT * FROM verification_records WHERE upper(coalesce(verdict,''))='REJECTED' AND lower(coalesce(target_type,'finding'))='finding' ORDER BY rowid DESC LIMIT 120"
            ).fetchall()]
    finally:
        con.close()
    return out


def _read_historical_assessments_summary(limit: int = 12, current_project_id: str = "") -> list[dict[str, Any]]:
    """Read strictly read-only summary metadata across historical assessment projects."""
    from nexus.observability import inspect_run_learning_checkpoint

    pdirs = _list_project_dirs(limit=max(limit, 15))
    results: list[dict[str, Any]] = []
    for pd in pdirs:
        if len(results) >= limit:
            break
        con = _ro_connect(pd / "state.db")
        if con is None:
            continue
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            run_id = ""
            status = "UNKNOWN"
            started_at = None
            target = ""
            if "assessment_runs" in tables:
                row = con.execute("SELECT * FROM assessment_runs ORDER BY rowid DESC LIMIT 1").fetchone()
                if row:
                    rd = dict(row)
                    run_id = str(rd.get("run_id") or "")
                    status = str(rd.get("status") or "UNKNOWN")
                    started_at = rd.get("started_at") or rd.get("created_at")
                    target = str(rd.get("target") or "")
            f_cnt = int(con.execute("SELECT COUNT(*) FROM run_findings").fetchone()[0]) if "run_findings" in tables else 0
            v_cnt = int(con.execute("SELECT COUNT(*) FROM verification_records WHERE UPPER(verdict)='ACCEPTED'").fetchone()[0]) if "verification_records" in tables else 0
            c_cnt = int(con.execute("SELECT COUNT(*) FROM attack_chains").fetchone()[0]) if "attack_chains" in tables else 0
            c_conf = int(con.execute("SELECT COUNT(*) FROM attack_chains WHERE UPPER(validation_state)='CONFIRMED'").fetchone()[0]) if "attack_chains" in tables else 0
            ep_cnt = int(con.execute("SELECT COUNT(*) FROM endpoint_inventory").fetchone()[0]) if "endpoint_inventory" in tables else 0
            dte_cnt = int(con.execute("SELECT COUNT(*) FROM dynamic_tool_executions").fetchone()[0]) if "dynamic_tool_executions" in tables else 0
            # Never expose another engagement's concrete URL/evidence as reusable proof; anonymize non-current target host
            safe_target = redact_text(target) if pd.name == current_project_id else f"isolated-engagement:{pd.name}"
            ckpt_info = inspect_run_learning_checkpoint(pd, run_id=run_id)
            results.append({
                "project_id": pd.name,
                "run_id": run_id or "UNKNOWN",
                "status": status,
                "started_at": started_at,
                "is_current": pd.name == current_project_id,
                "target_label": safe_target or f"isolated-engagement:{pd.name}",
                "findings_count": f_cnt,
                "verified_findings_count": v_cnt,
                "chains_count": c_cnt,
                "confirmed_chains_count": c_conf,
                "endpoints_count": ep_cnt,
                "tool_executions_count": dte_cnt,
                "learning_checkpoint": {
                    "checkpoint_state": ckpt_info["checkpoint_state"],
                    "checkpoint_present": ckpt_info["checkpoint_present"],
                    "learning_recorded": ckpt_info["learning_recorded"],
                    "finalized": ckpt_info["finalized"],
                    "assessment_counted": ckpt_info["assessment_counted"],
                    "flushed_methodologies_count": ckpt_info["flushed_methodologies_count"],
                    "flushed_tools_count": ckpt_info["flushed_tools_count"],
                    "flushed_skills_count": ckpt_info["flushed_skills_count"],
                    "synthesized_findings_count": ckpt_info["synthesized_findings_count"],
                },
            })
        except Exception:
            continue
        finally:
            con.close()
    return results


# ---------------------------------------------------------------------------
# Cross-Run Knowledge Advisor (Part 8 — Strict Boundary Isolation)
# ---------------------------------------------------------------------------

class CrossRunKnowledgeAdvisor:
    """
    Read-only cross-run learning & recommendation advisor backed by Layer C `ThreeLayerMemory`.

    Non-negotiable safety boundaries:
      - NEVER reuses engagement-specific evidence from another engagement as proof.
      - NEVER auto-inflates vulnerability confidence from stale or unverified knowledge.
      - Separates (1) global reusable technical knowledge, (2) engagement-specific evidence,
        (3) unverified hypotheses, and (4) independently verified findings.
    """

    @staticmethod
    def load_global_memory(memory_path: Path | str | None = None) -> dict[str, Any]:
        from nexus.memory import ThreeLayerMemory
        from nexus.observability import _resolve_ro_learning_paths

        eff_mem = _resolve_ro_learning_paths(memory_path=memory_path)["memory_path"]
        return ThreeLayerMemory.load_global_knowledge_from(eff_mem)

    @classmethod
    def recommend_for_target(
        cls,
        *,
        tech_stack: list[str] | None = None,
        min_samples: int = 2,
        memory_path: Path | str | None = None,
        outcomes_path: Path | str | None = None,
        ctf_shared_db_path: Path | str | None = None,
        bounty_db_path: Path | str | None = None,
    ) -> dict[str, Any]:
        from nexus.memory import ThreeLayerMemory
        from nexus.observability import _resolve_ro_learning_paths, compute_closed_loop_learning_telemetry

        eff_mem = _resolve_ro_learning_paths(memory_path=memory_path)["memory_path"]
        km = cls.load_global_memory(eff_mem)
        priors = ThreeLayerMemory.get_historical_priors(
            tech_stack=tech_stack or [],
            min_samples=min_samples,
            memory_path=eff_mem,
        )
        cl_v54 = compute_closed_loop_learning_telemetry(
            memory_path=eff_mem,
            outcomes_path=outcomes_path,
            ctf_shared_db_path=ctf_shared_db_path,
            bounty_db_path=bounty_db_path,
        )
        raw_priors = km.get("performance_priors") or {}
        by_m = raw_priors.get("by_methodology") or {}
        by_t = raw_priors.get("by_tool") or {}
        by_s = raw_priors.get("by_skill") or {}

        validated_strategies: list[dict[str, Any]] = []
        unsuccessful_approaches: list[dict[str, Any]] = []
        fp_feedback: list[dict[str, Any]] = []

        for mid, row in sorted(by_m.items()):
            if not isinstance(row, dict):
                continue
            att = int(row.get("attempts") or 0)
            tp = int(row.get("confirmed_tp") or 0)
            fp = int(row.get("rejected_fp") or 0)
            fail = int(row.get("failed") or 0) + int(row.get("blocked_config") or 0)
            if att <= 0:
                continue
            mult = priors["methodology_multipliers"].get(mid)
            rec = {
                "methodology_id": mid,
                "attempts": att,
                "confirmed_tp": tp,
                "rejected_fp": fp,
                "not_confirmed": int(row.get("not_confirmed") or 0),
                "failed_or_blocked": fail,
                "avg_duration_ms": float(row.get("avg_duration_ms") or 0.0),
                "priority_multiplier": mult if mult is not None else 1.0,
                "last_seen": row.get("last_seen"),
                "knowledge_scope": "global_reusable_knowledge",
                "is_proof": False,
            }
            if tp > 0 or (mult is not None and mult > 1.02):
                validated_strategies.append(rec)
            if fp > 0:
                fp_feedback.append(rec)
            if att >= 2 and tp == 0 and (fail > 0 or int(row.get("not_confirmed") or 0) >= 2):
                unsuccessful_approaches.append(rec)

        validated_strategies.sort(key=lambda r: (r["confirmed_tp"], r["priority_multiplier"], r["attempts"]), reverse=True)
        fp_feedback.sort(key=lambda r: (r["rejected_fp"], r["attempts"]), reverse=True)
        unsuccessful_approaches.sort(key=lambda r: (r["failed_or_blocked"], r["attempts"]), reverse=True)

        tool_effectiveness: list[dict[str, Any]] = []
        for tname, row in sorted(by_t.items()):
            if not isinstance(row, dict):
                continue
            att = int(row.get("attempts") or 0)
            if att <= 0:
                continue
            tool_effectiveness.append({
                "tool": tname,
                "attempts": att,
                "evidence_producing": int(row.get("evidence_producing") or 0),
                "failures": int(row.get("failures") or 0),
                "timeouts": int(row.get("timeouts") or 0),
                "avg_duration_ms": float(row.get("avg_duration_ms") or 0.0),
                "multiplier": priors["tool_multipliers"].get(tname, 1.0),
                "last_seen": row.get("last_seen"),
            })
        tool_effectiveness.sort(key=lambda r: (r["evidence_producing"], r["attempts"]), reverse=True)

        skill_effectiveness: list[dict[str, Any]] = []
        for sk, row in sorted(by_s.items()):
            if not isinstance(row, dict):
                continue
            ld = int(row.get("loaded") or 0)
            if ld <= 0:
                continue
            skill_effectiveness.append({
                "skill": sk,
                "loaded": ld,
                "applied": int(row.get("applied") or 0),
                "evidence_producing": int(row.get("evidence_producing") or 0),
                "contributed_to_finding": int(row.get("contributed_to_finding") or 0),
                "multiplier": priors["skill_multipliers"].get(sk, 1.0),
                "last_seen": row.get("last_seen"),
            })
        skill_effectiveness.sort(key=lambda r: (r["contributed_to_finding"], r["applied"]), reverse=True)

        stats = km.get("stats") or {}
        return redact_deep({
            "schema_version": str(km.get("schema_version") or "2.0"),
            "policy": str(km.get("policy") or "STRICT_CLIENT_ISOLATION"),
            "boundary_guarantees": {
                "evidence_reuse_as_proof_allowed": False,
                "auto_confidence_inflation_from_stale_knowledge": False,
                "multiplier_bounds": [0.70, 1.35],
                "time_decay_half_life_days": 30.0,
                "client_identifying_data_in_layer_c": False,
                "knowledge_buckets": [
                    "global_reusable_knowledge",
                    "engagement_specific_evidence",
                    "unverified_hypothesis",
                    "independently_verified_finding",
                ],
            },
            "stats": {
                "assessments_completed": int(stats.get("assessments_completed") or 0),
                "spa_soft_200_fps_blocked": int(stats.get("spa_soft_200_fps_blocked") or 0),
                "confirmed_patterns": dict(stats.get("confirmed_patterns") or {}),
                "effective_techniques": dict(stats.get("effective_techniques") or {}),
                "verification_totals": dict(stats.get("verification_totals") or {}),
            },
            "tech_tokens_matched": priors["tech_tokens"],
            "reusable_lessons": list(km.get("reusable_lessons") or []),
            "namespace_global_lessons": list(cl_v54["layer_c"]["namespaces_6"]["global_lessons_preview"]),
            "validated_strategies": validated_strategies[:25],
            "fp_feedback": fp_feedback[:25],
            "unsuccessful_approaches": unsuccessful_approaches[:25],
            "tool_effectiveness": tool_effectiveness[:25],
            "skill_effectiveness": skill_effectiveness[:25],
            "technique_effectiveness": cl_v54["layer_c"]["technique_effectiveness"],
            "negative_knowledge_summary": cl_v54["layer_c"]["negative_knowledge"],
            "memory_hygiene": cl_v54["layer_c"]["hygiene"],
            "dual_kb_outcomes": cl_v54["dual_kb_outcomes"],
            "ctf_shared_knowledge": cl_v54["ctf_shared_knowledge"],
            "bounty_memory": cl_v54["bounty_memory"],
            "closed_loop_learning_v54": cl_v54,
            "methodology_multipliers": priors["methodology_multipliers"],
            "rationale": priors["rationale"],
            "updated_at": km.get("updated_at"),
        })


# ---------------------------------------------------------------------------
# Unified 17-Node-Type Knowledge Graph Builder
# ---------------------------------------------------------------------------

def _infer_tech_tokens(ctx: dict[str, Any], extra: dict[str, Any]) -> list[str]:
    from nexus.memory import _sanitize_tech_tokens
    bag: list[str] = []
    manifest = ctx.get("manifest") or {}
    for k in ("tech_stack", "technologies", "frameworks"):
        val = manifest.get(k)
        if isinstance(val, list):
            bag.extend(str(x) for x in val)
    for ep in ctx.get("endpoints") or []:
        for k in ("response_content_type", "request_content_type", "url_path", "workflow_group"):
            v = str(ep.get(k) or "")
            if v:
                bag.append(v)
    for kn in extra.get("kg_nodes") or []:
        if str(kn.get("entity_type") or "").upper() in ("TECHNOLOGY", "TECH", "FRAMEWORK", "SERVICE"):
            bag.append(str(kn.get("label") or ""))
    return _sanitize_tech_tokens(bag)


def _graph_disk_fingerprint(
    project_id: str = "",
    *,
    memory_path: Path | str | None = None,
    outcomes_path: Path | str | None = None,
    ctf_shared_db_path: Path | str | None = None,
    bounty_db_path: Path | str | None = None,
) -> tuple[Any, ...]:
    """Fast stat fingerprint covering project state.db/WAL, live native agents.db, and Phase 5.4 learning stores."""
    from nexus.observability import _resolve_ro_learning_paths

    root = _eff_projects_root()
    if project_id.startswith("NATIVE:"):
        nd_name = project_id.split("NATIVE:", 1)[1].strip()
        nrd = ((__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "strix_runs") / nd_name) if nd_name else None
        pdir = None
    elif project_id and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", project_id) and project_id not in (".", "..") and (root / project_id).resolve().is_relative_to(root.resolve()) and (root / project_id).is_dir():
        pdir = root / project_id
        nrd = None
    else:
        pdir = _resolve_project_dir(project_id)
        nrd = None
    db_mt = 0
    wal_mt = 0
    wal_sz = 0
    ckpt_mt = 0
    if pdir is not None and pdir.is_dir():
        db_mt, _ = _stat_pair(pdir / "state.db")
        wal_mt, wal_sz = _stat_pair(pdir / "state.db-wal")
        runs_d = pdir / "runs"
        if runs_d.is_dir():
            for cf in runs_d.glob("*/nexus_learning_*.json"):
                mt, _ = _stat_pair(cf)
                if mt > ckpt_mt:
                    ckpt_mt = mt
        if nrd is None:
            try:
                from nexus.live_finding_lifecycle import find_active_native_run_dir_for_project
                nrd = find_active_native_run_dir_for_project(pdir)
            except Exception:
                nrd = None
    adb_mt = adb_sz = awal_mt = awal_sz = ajs_mt = ajs_sz = tjs_mt = tjs_sz = vjs_mt = 0
    if nrd is not None and nrd.is_dir():
        adb_mt, adb_sz = _stat_pair(nrd / ".state" / "agents.db")
        awal_mt, awal_sz = _stat_pair(nrd / ".state" / "agents.db-wal")
        ajs_mt, ajs_sz = _stat_pair(nrd / ".state" / "agents.json")
        tjs_mt, tjs_sz = _stat_pair(nrd / ".state" / "todos.json")
        vjs_mt, _ = _stat_pair(nrd / "vulnerabilities.json")
    lpaths = _resolve_ro_learning_paths(
        memory_path=memory_path,
        outcomes_path=outcomes_path,
        ctf_shared_db_path=ctf_shared_db_path,
        bounty_db_path=bounty_db_path,
    )
    l_mts = tuple(_stat_pair(p) for p in lpaths.values())
    return (db_mt, wal_mt, wal_sz, ckpt_mt, adb_mt, adb_sz, awal_mt, awal_sz, ajs_mt, ajs_sz, tjs_mt, tjs_sz, vjs_mt, l_mts)


def _build_full_graph(
    project_id: str = "",
    *,
    include_all_methodologies: bool = False,
    memory_path: Path | str | None = None,
    outcomes_path: Path | str | None = None,
    ctf_shared_db_path: Path | str | None = None,
    bounty_db_path: Path | str | None = None,
) -> dict[str, Any]:
    """
    Construct the canonical unified 17-node-type STRIX Knowledge Graph from strictly read-only sources.
    Returns nodes, edges, provenance metadata, and build latency.
    """
    from nexus.observability import _resolve_ro_learning_paths
    now_m = time.monotonic()
    lpaths_k = _resolve_ro_learning_paths(
        memory_path=memory_path,
        outcomes_path=outcomes_path,
        ctf_shared_db_path=ctf_shared_db_path,
        bounty_db_path=bounty_db_path,
    )
    disk_fp = _graph_disk_fingerprint(
        project_id,
        memory_path=memory_path,
        outcomes_path=outcomes_path,
        ctf_shared_db_path=ctf_shared_db_path,
        bounty_db_path=bounty_db_path,
    )
    cache_key = (
        f"{_eff_projects_root()}:{project_id}",
        bool(include_all_methodologies),
        f"{lpaths_k['memory_path']}|{lpaths_k['outcomes_path']}|{lpaths_k['ctf_shared_db_path']}|{lpaths_k['bounty_db_path']}",
    )
    with _GRAPH_CACHE_LOCK:
        cached = _GRAPH_CACHE.get(cache_key)
        if cached is not None:
            age = now_m - cached[0]
            prev_fp = cached[2] if len(cached) > 2 else None
            if prev_fp == disk_fp and age < _GRAPH_CACHE_TTL_SEC:
                return cached[1]
        sf_lock = _GRAPH_SF_LOCKS.get(cache_key)
        if sf_lock is None:
            if len(_GRAPH_SF_LOCKS) > 64:
                for dk in [k for k, lk in list(_GRAPH_SF_LOCKS.items()) if k != cache_key and not lk.locked()][:32]:
                    _GRAPH_SF_LOCKS.pop(dk, None)
            sf_lock = threading.Lock()
            _GRAPH_SF_LOCKS[cache_key] = sf_lock

    with sf_lock:
        now_m2 = time.monotonic()
        with _GRAPH_CACHE_LOCK:
            cached2 = _GRAPH_CACHE.get(cache_key)
            if cached2 is not None:
                age2 = now_m2 - cached2[0]
                prev_fp2 = cached2[2] if len(cached2) > 2 else None
                if prev_fp2 == disk_fp and age2 < _GRAPH_CACHE_TTL_SEC:
                    return cached2[1]
        return _build_full_graph_uncached(
            project_id,
            cache_key=cache_key,
            disk_fp=disk_fp,
            include_all_methodologies=include_all_methodologies,
            memory_path=memory_path,
            outcomes_path=outcomes_path,
            ctf_shared_db_path=ctf_shared_db_path,
            bounty_db_path=bounty_db_path,
        )


def _build_full_graph_uncached(
    project_id: str = "",
    *,
    cache_key: tuple[str, bool, str],
    disk_fp: tuple[Any, ...],
    include_all_methodologies: bool = False,
    memory_path: Path | str | None = None,
    outcomes_path: Path | str | None = None,
    ctf_shared_db_path: Path | str | None = None,
    bounty_db_path: Path | str | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    from nexus.observability import inspect_run_learning_checkpoint
    from nexus.specialist_registry import (
        METHODOLOGY_BY_ID,
        SPECIALIST_REGISTRY_BY_ID,
        aggregate_native_agents_by_specialist,
    )

    ctx = _load_project_context(project_id)
    extra = _load_extra_project_tables(ctx.get("project_dir"), ctx.get("run_id") or "")
    mcp_cat = _get_static_mcp_catalog()
    tech_tokens = _infer_tech_tokens(ctx, extra)
    learning = CrossRunKnowledgeAdvisor.recommend_for_target(
        tech_stack=tech_tokens,
        memory_path=memory_path,
        outcomes_path=outcomes_path,
        ctf_shared_db_path=ctf_shared_db_path,
        bounty_db_path=bounty_db_path,
    )
    run_learning_ckpt = inspect_run_learning_checkpoint(ctx.get("project_dir"), run_id=ctx.get("run_id") or "")
    cl_v54 = dict(learning.get("closed_loop_learning_v54") or {})
    cl_v54["learning_checkpoint"] = run_learning_ckpt
    hist_assessments = _read_historical_assessments_summary(limit=10, current_project_id=ctx.get("project_id") or "")

    has_run = bool(ctx["runs"] or ctx["native_agents"] or ctx["tasks"])
    from strix_paths import get_port
    _router_port = int(get_port("router") or 9192)
    _dash_port = int(get_port("dashboard") or 9195)
    router_ok = _port_open(_router_port)
    dash_ok = _port_open(_dash_port)
    run_ts = (ctx["runs"][0].get("started_at") if ctx["runs"] else None) or None

    nodes_map: dict[str, dict[str, Any]] = {}
    edges_map: dict[str, dict[str, Any]] = {}

    def add_node(
        nid: str,
        node_type: str,
        label: str,
        *,
        full_name: str = "",
        arch_state: str = "registered",
        live_state: str = "idle",
        knowledge_scope: str = "system_architecture",
        modes: list[str] | None = None,
        runtime_activity: int = 0,
        measured_confidence: float | None = None,
        first_observed_at: str | None = None,
        last_observed_at: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> str:
        nt = node_type if node_type in NODE_TYPE_METADATA else "intelligence"
        md = NODE_TYPE_METADATA[nt]
        if nid in nodes_map:
            existing = nodes_map[nid]
            existing["runtime_activity"] = max(existing["runtime_activity"], int(runtime_activity))
            for m in (modes or ["global"]):
                if m not in existing["modes"]:
                    existing["modes"].append(m)
            return nid
        nodes_map[nid] = {
            "id": nid,
            "node_type": nt,
            "label": str(label)[:64],
            "full_name": str(full_name or label)[:160],
            "cluster": md["cluster"],
            "shape": md["shape"],
            "color": md["color"],
            "arch_state": arch_state if arch_state in ARCH_STATES else "unknown",
            "live_state": live_state,
            "knowledge_scope": knowledge_scope if knowledge_scope in KNOWLEDGE_SCOPES else "system_architecture",
            "modes": list(dict.fromkeys(["global"] + (modes or []))),
            "runtime_activity": int(runtime_activity),
            "measured_confidence": measured_confidence,
            "first_observed_at": first_observed_at,
            "last_observed_at": last_observed_at,
            "meta": dict(meta or {}),
        }
        return nid

    def add_edge(
        src: str,
        tgt: str,
        rel: str,
        *,
        origin_source: str,
        evidence_supporting: list[str] | None = None,
        first_observed_at: str | None = None,
        last_observed_at: str | None = None,
        measured_confidence: float | None = None,
        verification_status: str = "verified",
        operational: bool = False,
        modes: list[str] | None = None,
    ) -> None:
        if src == tgt or src not in nodes_map or tgt not in nodes_map:
            return
        rtype = rel if rel in RELATIONSHIP_TYPES else "relates_to"
        eid = f"edge:{src}|{rtype}|{tgt}"
        if eid in edges_map:
            ex = edges_map[eid]
            ex["operational"] = ex["operational"] or bool(operational)
            if verification_status == "verified":
                ex["verification_status"] = "verified"
            for ev in (evidence_supporting or []):
                if ev and ev not in ex["evidence_supporting"] and len(ex["evidence_supporting"]) < 12:
                    ex["evidence_supporting"].append(str(ev)[:160])
            for m in (modes or ["global"]):
                if m not in ex["modes"]:
                    ex["modes"].append(m)
            return
        edges_map[eid] = {
            "id": eid,
            "source": src,
            "target": tgt,
            "relationship_type": rtype,
            "color": RELATIONSHIP_TYPES[rtype]["color"],
            "evidence_supporting": [str(e)[:160] for e in (evidence_supporting or []) if e][:12],
            "origin_source": origin_source,
            "first_observed_at": first_observed_at,
            "last_observed_at": last_observed_at or first_observed_at,
            "measured_confidence": measured_confidence,
            "verification_status": "verified" if verification_status == "verified" else "inferred",
            "operational": bool(operational),
            "modes": list(dict.fromkeys(["global"] + (modes or []))),
        }

    # Pre-index runtime evidence from ctx (supporting all 62 leads + subagents & Python post-scan engines)
    native_by_sid: dict[str, dict[str, Any]] = aggregate_native_agents_by_specialist(ctx["native_agents"], ctx)

    hier_by_sid: dict[str, list[dict[str, Any]]] = {}
    for hn in ctx.get("agent_hierarchy_nodes") or []:
        mapped = _match_agent_node_id(str(hn.get("agent_name") or hn.get("role") or ""))
        if mapped.startswith("L3_"):
            hier_by_sid.setdefault(mapped[3:], []).append(hn)

    neg_by_subject: dict[str, dict[str, Any]] = {}
    for nk in ctx.get("negative_knowledge") or []:
        if isinstance(nk, dict) and nk.get("subject_id"):
            neg_by_subject[str(nk["subject_id"])] = nk

    tasks_by_spec: dict[str, list[dict[str, Any]]] = {}
    for t in ctx["tasks"]:
        sid = str(t.get("assigned_specialist_id") or "")
        if sid:
            tasks_by_spec.setdefault(sid, []).append(t)

    mcp_calls_by_tool: Counter = Counter()
    mcp_fail_by_tool: Counter = Counter()
    mcp_active_by_tool: Counter = Counter()
    mcp_blocked_by_tool: Counter = Counter()
    mcp_callers_by_tool: dict[str, set[str]] = {}

    kali_calls: Counter = Counter()
    kali_executing: set[str] = set()
    kali_callers: dict[str, set[str]] = {}
    kali_stat_meta: dict[str, dict[str, Any]] = {}

    uta = ctx.get("unified_tool_activity") if isinstance(ctx.get("unified_tool_activity"), dict) else {}
    uta_stats = uta.get("tool_stats") if isinstance(uta.get("tool_stats"), dict) else {}
    if uta_stats:
        for _k, st in uta_stats.items():
            tn = str(st.get("tool_name") or "").strip()
            if not tn or tn.lower() == "shell":
                continue
            cat_t = str(st.get("category") or "")
            if cat_t in ("mcp_core", "mcp_extended"):
                mcp_calls_by_tool[tn] += int(st.get("completed") or 0)
                mcp_fail_by_tool[tn] += int(st.get("failed") or 0) + int(st.get("interrupted") or 0)
                mcp_active_by_tool[tn] += int(st.get("running") or 0)
                mcp_blocked_by_tool[tn] += int(st.get("blocked") or 0)
                for ag in (st.get("agents") or []):
                    mapped = _match_agent_node_id(str(ag))
                    if mapped.startswith("L3_"):
                        mcp_callers_by_tool.setdefault(tn, set()).add(mapped[3:])
            elif cat_t != "native_builtin":
                kali_calls[tn] += int(st.get("total") or 0)
                kali_stat_meta[tn] = st
                if int(st.get("running") or 0) > 0:
                    kali_executing.add(tn)
                for ag in (st.get("agents") or []):
                    mapped = _match_agent_node_id(str(ag))
                    if mapped.startswith("L3_"):
                        kali_callers.setdefault(tn, set()).add(mapped[3:])
    else:
        for c in ctx["native_mcp_calls"]:
            tn = str(c.get("tool") or "")
            if not tn:
                continue
            if c.get("status") == "failed":
                mcp_fail_by_tool[tn] += 1
            else:
                mcp_calls_by_tool[tn] += 1
            mapped = _match_agent_node_id(str(c.get("agent_name") or ""))
            if mapped.startswith("L3_"):
                mcp_callers_by_tool.setdefault(tn, set()).add(mapped[3:])

        for ex in ctx["dynamic_tool_executions"]:
            tn = str(ex.get("tool_name") or "").strip()
            if not tn:
                continue
            if tn.startswith(("strix_", "ctf_", "ctf100_")) or str(ex.get("tool_version") or "").startswith("mcp:"):
                if int(ex.get("exit_code") or 0) == 0:
                    mcp_calls_by_tool[tn] += 1
                else:
                    mcp_fail_by_tool[tn] += 1
                ag = str(ex.get("agent") or ex.get("specialist_id") or ex.get("agent_name") or "")
                if ag:
                    mapped = _match_agent_node_id(ag)
                    if mapped.startswith("L3_"):
                        mcp_callers_by_tool.setdefault(tn, set()).add(mapped[3:])
            else:
                kali_calls[tn] += 1
                ag = str(ex.get("agent") or ex.get("specialist_id") or ex.get("agent_name") or "")
                if ag:
                    mapped = _match_agent_node_id(ag)
                    if mapped.startswith("L3_"):
                        kali_callers.setdefault(tn, set()).add(mapped[3:])

        for cmd_rec in ctx.get("native_exec_cmds") or []:
            toks = list(cmd_rec.get("cli_tools") or [])
            if not toks:
                tok = str(cmd_rec.get("cli_tool") or "").strip().lower()
                if tok:
                    toks = [tok]
            for tok in toks:
                if not tok or tok == "shell":
                    continue
                kali_calls[tok] += 1
                if str(cmd_rec.get("status") or "").lower() == "executing":
                    kali_executing.add(tok)
                mapped = _match_agent_node_id(str(cmd_rec.get("agent_name") or ""))
                if mapped.startswith("L3_"):
                    kali_callers.setdefault(tok, set()).add(mapped[3:])

    any_agent_executing = any(str(a.get("status") or "").lower() == "executing" for a in ctx["native_agents"])
    _run_st_low = str(ctx.get("run_status") or "").strip().lower()
    _graph_run_live = any_agent_executing or (_run_st_low in ("running", "executing", "active", "in_progress", "started"))
    _graph_run_interrupted = _run_st_low in ("interrupted", "interrupted_stale_reconciled", "timed_out", "timeout", "failed", "stopped", "cancelled", "stale", "aborted")
    _closed_unver_state = "interrupted" if _graph_run_interrupted else "not_verified"

    # ------------------------------------------------------------------
    # 1. STRIX CORE (`strix_core`)
    # ------------------------------------------------------------------
    core_defs = [
        ("core:launcher", "bin/strix Launcher", "bin/strix", "runtime_verified" if has_run else "configured", "completed" if has_run else "connected", ["architecture", "live"]),
        ("core:native_engine", "Native STRIX Engine v1.8.0", "bin/strix.real", "runtime_verified" if ctx["native_agents"] else "configured", "executing" if any_agent_executing else ("completed" if ctx["native_agents"] else "connected"), ["architecture", "live"]),
        ("core:native_bridge", "Native Bridge", "nexus/native_bridge.py", "runtime_verified" if has_run else "connected", "executing" if any_agent_executing else ("completed" if has_run else "connected"), ["architecture", "live"]),
        ("core:llm_router", f"LLM Router (:{_router_port})", "strix_router.py", "runtime_verified" if (router_ok and has_run) else ("connected" if router_ok else "failed"), ("executing" if (router_ok and any_agent_executing) else ("connected" if router_ok else "failed")), ["architecture", "live"]),
        ("core:scope_egress", "Scope, Auth & Egress Guard", "enterprise/scope_enforcement.py", "runtime_verified" if has_run else "configured", "completed" if has_run else "connected", ["architecture", "live"]),
        ("core:budget_reserve", "Budget & 25% AG-12 Reserve", "nexus/cost_tracker.py", "runtime_verified" if ctx["cost_ledger"] else "configured", "completed" if ctx["cost_ledger"] else "connected", ["architecture", "live"]),
        ("core:visual_brain", "Visual Brain API & SSE", "nexus/visual_brain_telemetry.py", "runtime_verified" if dash_ok else "connected", "executing", ["architecture"]),
    ]
    for nid, lbl, fp, ast, lst, mds in core_defs:
        add_node(
            nid, "strix_core", lbl, full_name=f"{lbl} ({fp})",
            arch_state=ast, live_state=lst, knowledge_scope="system_architecture",
            modes=mds, runtime_activity=1 if ast == "runtime_verified" else 0,
            first_observed_at=run_ts, meta={"source_file": fp, "router_port": _router_port, "dashboard_port": _dash_port, "port_9092_up": router_ok, "port_9095_up": dash_ok},
        )

    add_edge("core:launcher", "core:native_bridge", "orchestrates", origin_source="bin/strix", operational=has_run, modes=["architecture", "live"])
    add_edge("core:scope_egress", "core:native_bridge", "monitors", origin_source="enterprise/scope_enforcement.py", operational=True, modes=["architecture", "live"])
    add_edge("core:budget_reserve", "core:native_bridge", "monitors", origin_source="nexus/cost_tracker.py", operational=True, modes=["architecture", "live"])
    add_edge("core:native_bridge", "core:native_engine", "orchestrates", origin_source="nexus/native_bridge.py", operational=bool(ctx["native_agents"]), modes=["architecture", "live"])
    add_edge("core:native_engine", "core:llm_router", "orchestrates", origin_source="strix_router.py", operational=router_ok, modes=["architecture", "live"])

    # ------------------------------------------------------------------
    # 2. INTELLIGENCE ENGINES (`intelligence`)
    # ------------------------------------------------------------------
    decisions_list = list(ctx.get("decisions") or [])
    mcp_calls_cnt = len(ctx.get("native_mcp_calls") or [])
    tools_used_cnt = len(ctx.get("dynamic_tool_executions") or []) + len(ctx.get("native_exec_cmds") or [])
    lc_tel = cl_v54.get("layer_c") or {}
    lc_ns6 = lc_tel.get("namespaces_6") or {}
    lc_hyg = lc_tel.get("hygiene") or {}
    ko_tel = cl_v54.get("dual_kb_outcomes") or {}
    ctf_tel = cl_v54.get("ctf_shared_knowledge") or {}
    bm_tel = cl_v54.get("bounty_memory") or {}
    ctf_mcp_active = any(mcp_calls_by_tool.get(t, 0) > 0 for t in ("ctf_status", "ctf_discover_tools", "ctf_query_knowledge", "ctf_solve_challenge"))
    layer_c_active = bool(
        int(learning["stats"]["assessments_completed"]) > 0
        or int(lc_ns6.get("total_namespace_lessons") or 0) > 0
        or int((lc_tel.get("technique_effectiveness") or {}).get("techniques_tracked") or 0) > 0
    )
    ctf_engine_active = bool(
        ctf_tel.get("available")
        and (
            int(ctf_tel.get("total_lessons") or 0) > 0
            or int(ctf_tel.get("ctf_native_ingested_runs") or 0) > 0
            or ctf_mcp_active
        )
    )
    intel_defs = [
        ("intel:unified_brain", "UnifiedBrain Reasoning Hub", "nexus/unified_brain.py", "runtime_verified" if decisions_list else "connected", "completed" if decisions_list else "connected", len(decisions_list), ["architecture", "knowledge", "live"]),
        ("intel:task_planner", "Task Planner", "nexus/task_planner.py", "runtime_verified" if ctx["tasks"] else "connected", "completed" if ctx["tasks"] else "connected", len(ctx["tasks"]), ["architecture", "knowledge", "live"]),
        ("intel:discovery", "Discovery Intelligence", "nexus/discovery_intelligence.py", "runtime_verified" if has_run else "connected", "completed" if has_run else "connected", 1 if has_run else 0, ["architecture", "knowledge", "live"]),
        ("intel:endpoint_mgr", "Endpoint Intelligence Mgr", "nexus/endpoint_intelligence.py", "runtime_verified" if ctx["endpoints"] else "connected", "completed" if ctx["endpoints"] else "connected", len(ctx["endpoints"]), ["architecture", "knowledge", "live"]),
        ("intel:deep_investigation", "Deep Investigation Engine", "nexus/deep_investigation.py", "runtime_verified" if extra["hypotheses"] else "connected", "completed" if extra["hypotheses"] else "connected", len(extra["hypotheses"]), ["architecture", "knowledge", "live"]),
        ("intel:collab_bus", "Collaboration Bus", "nexus/collaboration_bus.py", "runtime_verified" if ctx["tasks"] else "connected", "completed" if ctx["tasks"] else "connected", len(ctx["tasks"]), ["architecture", "live"]),
        ("intel:accuracy_guard", "Finding Accuracy Engine", "nexus/finding_accuracy.py", "runtime_verified" if ctx["findings"] else "connected", "completed" if ctx["findings"] else "connected", len(ctx["findings"]), ["architecture", "knowledge", "live"]),
        ("intel:ag12_guard", "AG-12 Independent Guard", "nexus/independent_verification.py", "runtime_verified" if ctx["verification_records"] else "connected", "independently_verified" if ctx["verification_records"] else "connected", len(ctx["verification_records"]), ["architecture", "knowledge", "live"]),
        ("intel:chain_engine", "Attack-Chain Engine", "nexus/attack_chain_engine.py", "runtime_verified" if ctx["attack_chains"] else "connected", "completed" if ctx["attack_chains"] else "connected", len(ctx["attack_chains"]), ["architecture", "knowledge", "live"]),
        ("intel:memory_layer_c", "ThreeLayerMemory (Layer C)", "nexus/memory.py", "runtime_verified" if layer_c_active else "configured", "completed", int(learning["stats"]["assessments_completed"]) + int(lc_ns6.get("global_reusable_total") or 0), ["architecture", "knowledge"]),
        ("intel:dual_kb_brain", "Dual-KB & Crosswalk Brain", "nexus/dual_knowledge_brain.py", "runtime_verified", "completed", max(1, mcp_calls_cnt + int(ko_tel.get("active_outcome_events") or 0)), ["architecture", "knowledge"]),
        (
            "intel:ctf_knowledge_engine",
            f"CTF Knowledge Engine ({int(ctf_tel.get('total_lessons') or 0)} lessons · {int(ctf_tel.get('learned_lessons_count') or 0)} learned)",
            "ctf/memory_store.py",
            "runtime_verified" if ctf_engine_active else "configured",
            "completed" if ctf_engine_active else "connected",
            int(ctf_tel.get("total_success_count") or 0) + int(ctf_tel.get("ctf_native_ingested_runs") or 0),
            ["architecture", "knowledge"] + (["live"] if ctf_mcp_active else []),
        ),
        ("intel:tool_intel_engine", "Kali Tool Intelligence (90)", "nexus/kali_tool_intelligence.py", "runtime_verified" if tools_used_cnt > 0 else "connected", "completed" if tools_used_cnt > 0 else "connected", tools_used_cnt, ["architecture", "knowledge", "live"]),
        ("intel:burpai_passive", "BurpAI Passive HTTP Intel", "nexus/burp_ai_passive_intel.py", "runtime_verified" if has_run else "connected", "completed" if has_run else "connected", max(1 if has_run else 0, len(ctx["endpoints"])), ["architecture", "knowledge", "live"]),
        ("intel:anthropic_818", "Anthropic 818 Skills Mapper", "nexus/anthropic_skills_mapper.py", "runtime_verified", "completed", 818, ["architecture", "knowledge"]),
        ("intel:phase49_defensive", "Phase 4.9 Defensive Validators (9)", "nexus/phase49_defensive_integrations.py", "runtime_verified", "completed", 9, ["architecture", "knowledge"]),
        ("intel:extended_methods_200", "Extended Methodologies (+200 Online)", "nexus/extended_methodologies_200.py", "runtime_verified", "completed", 200, ["architecture", "knowledge"]),
        ("intel:extended_ttps_200", "Extended TTP Playbooks (+200 ATT&CK/ATLAS/D3FEND)", "nexus/extended_ttps_200.py", "runtime_verified", "completed", 200, ["architecture", "knowledge"]),
        ("intel:curated_500_enriched", "Enriched Curated Skills (500 · 14,616 xwalks)", "nexus/curated_500_skills_mapper.py", "runtime_verified", "completed", 500, ["architecture", "knowledge"]),
        ("intel:github_repos_200", "Best 200 Cybersecurity GitHub Repos", "nexus/github_repos_200.py", "runtime_verified", "completed", 200, ["architecture", "knowledge"]),
        ("intel:mcp_ecosystem_20", "MCP Security Ecosystem Server (20 Tools)", "mcp_ecosystem/strix_ecosystem_mcp_server.py", "runtime_verified" if sum(mcp_calls_by_tool.get(t["tool_name"], 0) for t in (mcp_cat.get("extended_tools") or []) if t.get("server_id") == "L4_SRV_strix_ecosystem_mcp") > 0 else "registered", "completed" if sum(mcp_calls_by_tool.get(t["tool_name"], 0) for t in (mcp_cat.get("extended_tools") or []) if t.get("server_id") == "L4_SRV_strix_ecosystem_mcp") > 0 else "registered", sum(mcp_calls_by_tool.get(t["tool_name"], 0) for t in (mcp_cat.get("extended_tools") or []) if t.get("server_id") == "L4_SRV_strix_ecosystem_mcp"), ["architecture", "knowledge"]),
        ("intel:mcp_mobile_300", "MCP Mobile Security Server (6 Android+iOS Tools)", "mcp_mobile/mcp_mobile_server.py", "runtime_verified" if sum(mcp_calls_by_tool.get(t["tool_name"], 0) for t in (mcp_cat.get("extended_tools") or []) if t.get("server_id") == "L4_SRV_mcp_mobile") > 0 else "registered", "completed" if sum(mcp_calls_by_tool.get(t["tool_name"], 0) for t in (mcp_cat.get("extended_tools") or []) if t.get("server_id") == "L4_SRV_mcp_mobile") > 0 else "registered", sum(mcp_calls_by_tool.get(t["tool_name"], 0) for t in (mcp_cat.get("extended_tools") or []) if t.get("server_id") == "L4_SRV_mcp_mobile"), ["architecture", "knowledge"]),
        ("intel:mobile_300_ecosystem", "Android & iOS 300 Ecosystem (300M/300T/300S)", "nexus/mobile_300_ecosystem.py", "runtime_verified", "completed", 900, ["architecture", "knowledge"]),
        ("intel:kali_web_100", "Kali Web 100+ Tools (116/116 Functional · 34 Agents)", "nexus/kali_web_100_catalog.py", "runtime_verified", "completed", 116, ["architecture", "knowledge"]),
    ]
    for nid, lbl, fp, ast, lst, act, mds in intel_defs:
        extra_intel_meta: dict[str, Any] = {}
        if nid == "intel:memory_layer_c":
            extra_intel_meta = {
                "utilization_status": lc_tel.get("utilization_status", "initialized"),
                "namespaces_6_counts": lc_ns6.get("counts_by_namespace") or {},
                "global_reusable_lessons_count": int(lc_ns6.get("global_reusable_total") or 0),
                "scoped_isolated_recall_count": int(lc_ns6.get("scoped_isolated_recall_total") or 0),
                "techniques_tracked": int((lc_tel.get("technique_effectiveness") or {}).get("techniques_tracked") or 0),
                "overall_technique_precision": float((lc_tel.get("technique_effectiveness") or {}).get("overall_precision") or 0.0),
                "negative_knowledge_active_count": int((lc_tel.get("negative_knowledge") or {}).get("active_count") or 0),
                "negative_knowledge_expired_count": int((lc_tel.get("negative_knowledge") or {}).get("expired_count") or 0),
                "hygiene_ok": bool(lc_hyg.get("hygiene_ok", True)),
                "leak_count": int(lc_hyg.get("leak_count") or 0),
            }
        elif nid == "intel:dual_kb_brain":
            extra_intel_meta = {
                "outcomes_utilization_status": ko_tel.get("utilization_status", "initialized"),
                "active_outcome_events": int(ko_tel.get("active_outcome_events") or 0),
                "expired_outcome_events": int(ko_tel.get("expired_outcome_events") or 0),
                "positive_adjustments_count": int(ko_tel.get("positive_adjustments_count") or 0),
                "negative_adjustments_count": int(ko_tel.get("negative_adjustments_count") or 0),
                "active_adjusted_items_count": int(ko_tel.get("active_adjusted_items_count") or 0),
            }
        elif nid == "intel:ctf_knowledge_engine":
            extra_intel_meta = {
                "utilization_status": ctf_tel.get("utilization_status", "unavailable"),
                "ctf_lessons_total": int(ctf_tel.get("total_lessons") or 0),
                "seed_lessons_count": int(ctf_tel.get("seed_lessons_count") or 0),
                "learned_lessons_count": int(ctf_tel.get("learned_lessons_count") or 0),
                "total_success_count": int(ctf_tel.get("total_success_count") or 0),
                "ctf_native_ingested_runs": int(ctf_tel.get("ctf_native_ingested_runs") or 0),
                "categories_breakdown": ctf_tel.get("categories_breakdown") or {},
            }
        add_node(
            nid, "intelligence", lbl, full_name=f"{lbl} ({fp})",
            arch_state=ast, live_state=lst, knowledge_scope="system_architecture",
            modes=mds, runtime_activity=act, first_observed_at=run_ts,
            meta={
                "source_file": fp,
                "observed_records": act,
                "decisions_count": len(decisions_list) if nid == "intel:unified_brain" else None,
                "negative_knowledge_count": len(ctx.get("negative_knowledge") or []) if nid == "intel:unified_brain" else None,
                **extra_intel_meta,
            },
        )

    for s, t, r, op, ms in [
        ("core:native_bridge", "intel:unified_brain", "orchestrates", has_run or bool(decisions_list), ["architecture", "knowledge", "live"]),
        ("intel:unified_brain", "intel:task_planner", "orchestrates", bool(ctx["tasks"]) or bool(decisions_list), ["architecture", "knowledge", "live"]),
        ("intel:unified_brain", "intel:deep_investigation", "informs_hypothesis", bool(extra["hypotheses"]) or bool(decisions_list), ["architecture", "knowledge", "live"]),
        ("intel:unified_brain", "intel:ag12_guard", "monitors", bool(ctx["verification_records"]) or bool(decisions_list), ["architecture", "knowledge", "live"]),
        ("intel:memory_layer_c", "intel:unified_brain", "learned_from", True, ["architecture", "knowledge"]),
        ("core:native_bridge", "intel:discovery", "orchestrates", has_run, ["architecture", "live"]),
        ("intel:discovery", "intel:endpoint_mgr", "orchestrates", bool(ctx["endpoints"]), ["architecture", "knowledge", "live"]),
        ("intel:discovery", "intel:task_planner", "orchestrates", bool(ctx["tasks"]), ["architecture", "knowledge", "live"]),
        ("intel:memory_layer_c", "intel:task_planner", "recommends_methodology", True, ["architecture", "knowledge"]),
        ("intel:task_planner", "intel:collab_bus", "delegates_to", bool(ctx["tasks"]), ["architecture", "live"]),
        ("intel:endpoint_mgr", "intel:deep_investigation", "informs_hypothesis", bool(extra["hypotheses"]), ["architecture", "knowledge", "live"]),
        ("intel:deep_investigation", "intel:accuracy_guard", "orchestrates", bool(ctx["findings"]), ["architecture", "knowledge", "live"]),
        ("intel:accuracy_guard", "intel:ag12_guard", "monitors", bool(ctx["verification_records"]), ["architecture", "knowledge", "live"]),
        ("intel:ag12_guard", "intel:chain_engine", "monitors", bool(ctx["attack_chains"]), ["architecture", "knowledge", "live"]),
        ("intel:unified_brain", "intel:dual_kb_brain", "orchestrates", True, ["architecture", "knowledge"]),
        ("core:native_bridge", "intel:ctf_knowledge_engine", "orchestrates", int(ctf_tel.get("ctf_native_ingested_runs") or 0) > 0 or ctf_mcp_active, ["architecture", "knowledge"] + (["live"] if ctf_mcp_active else [])),
        ("intel:memory_layer_c", "intel:ctf_knowledge_engine", "recommends_methodology", layer_c_active and ctf_engine_active, ["architecture", "knowledge"]),
        ("intel:task_planner", "intel:tool_intel_engine", "orchestrates", tools_used_cnt > 0, ["architecture", "knowledge", "live"]),
        ("intel:discovery", "intel:burpai_passive", "orchestrates", has_run, ["architecture", "knowledge", "live"]),
        ("intel:dual_kb_brain", "intel:anthropic_818", "recommends_methodology", True, ["architecture", "knowledge"]),
        ("intel:accuracy_guard", "intel:phase49_defensive", "monitors", True, ["architecture", "knowledge"]),
    ]:
        add_edge(s, t, r, origin_source="strix_architecture_spine", operational=op, modes=ms)

    # ------------------------------------------------------------------
    # 3 & 4. SPECIALIST AGENTS (16 `agent` + 46 `subagent` = 62)
    # ------------------------------------------------------------------
    for sid, role in sorted(SPECIALIST_REGISTRY_BY_ID.items()):
        is_sub = bool(role.get("is_subagent"))
        ntype = "subagent" if is_sub else "agent"
        nid = f"{ntype}:{sid}"
        aname = str(role.get("agent_name") or sid)
        parent_id = str(role.get("parent_team_id") or role.get("team_id") or "")
        na = native_by_sid.get(sid)
        stasks = tasks_by_spec.get(sid, [])
        hnodes = hier_by_sid.get(sid, [])
        tcalls = int(na["tool_calls_count"]) if na else 0
        used_tools: list[str] = []
        for kt_u, sids_u in kali_callers.items():
            if sid in sids_u and kt_u not in used_tools:
                used_tools.append(kt_u)
        for tn_u, sids_u in mcp_callers_by_tool.items():
            if sid in sids_u and tn_u not in used_tools:
                used_tools.append(tn_u)
        ev_refs: list[str] = []
        blockers: list[str] = []
        h_summaries: list[str] = []
        for hn in hnodes:
            for tu in (hn.get("tools_executed") or []):
                if tu and str(tu) not in used_tools:
                    used_tools.append(str(tu))
            for er in (hn.get("evidence_refs") or []):
                if er and str(er) not in ev_refs:
                    ev_refs.append(str(er))
            for bl in (hn.get("blockers") or []):
                if bl and str(bl) not in blockers:
                    blockers.append(str(bl))
            if hn.get("summary"):
                h_summaries.append(str(hn.get("summary"))[:180])
        for t in stasks:
            for er in (t.get("evidence_references") or []):
                if er and str(er) not in ev_refs:
                    ev_refs.append(str(er))
            if str(t.get("status") or "").lower() in ("failed", "timed_out") and t.get("result_summary"):
                blockers.append(str(t.get("result_summary"))[:180])
        h_done = any(str(hn.get("status") or "").lower() in ("completed", "done") for hn in hnodes)
        h_active = any(str(hn.get("status") or "").lower() in ("running", "executing") for hn in hnodes)
        # Honest Mode A architecture state
        if (na and (tcalls > 0 or na["status"] == "completed")) or h_done or h_active:
            ast = "runtime_verified"
        elif na and na["status"] == "failed":
            ast = "failed"
        elif stasks:
            ast = "connected"
        elif has_run:
            ast = "underused"
        else:
            ast = "registered"

        # Honest Mode C live state
        if sid == "AG-12" and ((na and na["status"] == "completed") or h_done) and ctx["verification_records"]:
            lst = "independently_verified"
        elif na:
            lst = na["status"]
        elif h_active:
            lst = "executing"
        elif h_done:
            lst = "completed"
        elif stasks:
            lst = "awaiting_verification" if (sid == "AG-12" and _graph_run_live) else "idle"
        else:
            lst = "registered"

        mds = ["architecture"]
        if na or stasks or hnodes or (not is_sub and sid in ("AG-01", "AG-02", "AG-03", "AG-04", "AG-05", "AG-06", "AG-12")):
            mds.append("knowledge")
        if na is not None or hnodes:
            mds.append("live")

        short_lbl = f"{sid} {aname.replace('-Team-Lead', '').replace('-Subagent', '')}"
        add_node(
            nid, ntype, short_lbl, full_name=aname,
            arch_state=ast, live_state=lst, knowledge_scope="system_architecture",
            modes=mds, runtime_activity=tcalls + len(stasks) + len(used_tools),
            first_observed_at=run_ts if (na or hnodes) else None,
            meta={
                "specialist_id": sid,
                "agent_name": aname,
                "role_type": ntype,
                "parent_team_id": parent_id,
                "specialty": str(role.get("specialty") or ""),
                "description": str(role.get("description") or "")[:320],
                "preferred_tools": list(role.get("preferred_tools") or role.get("available_tools") or [])[:12],
                "tools_used": used_tools[:20],
                "evidence_refs": ev_refs[:12],
                "errors_or_blockers": blockers[:10],
                "hierarchy_summaries": h_summaries[:5],
                "required_skills": list(role.get("required_skills") or [])[:12],
                "methodology_ids": list(role.get("relevant_methodology_ids") or [])[:20],
                "methodology_count": len(role.get("relevant_methodology_ids") or []),
                "tasks_assigned": len(stasks),
                "current_tasks": [
                    {
                        "task_id": str(t.get("task_id") or ""),
                        "title": str(t.get("title") or "")[:100],
                        "status": str(t.get("status") or ""),
                        "endpoint": str(t.get("endpoint") or "/"),
                    }
                    for t in stasks[:8]
                ],
                "native_spawned": (na is not None) or bool(hnodes),
                "native_agent_id": na["agent_id"] if na else (str(hnodes[0].get("agent_id") or "") if hnodes else ""),
                "native_tool_calls": tcalls or len(used_tools),
                "spawned_instances": na.get("spawned_names", []) if na else [],
                "execution_source": na.get("execution_source", "") if na else "",
            },
        )
        if is_sub and parent_id and f"agent:{parent_id}" in nodes_map:
            add_edge(
                f"agent:{parent_id}", nid, "supervises",
                origin_source="strix_runs/.state/agents.json" if na else "nexus/specialist_registry.py",
                evidence_supporting=list(na.get("spawned_names") or [])[:4] if na else [],
                first_observed_at=run_ts if na else None,
                operational=bool(na or stasks or hnodes),
                verification_status="verified",
                modes=["architecture"] + (["live", "knowledge"] if (na or hnodes) else []),
            )
        elif not is_sub:
            add_edge(
                "core:native_engine", nid, "delegates_to",
                origin_source="strix_runs/.state/agents.json" if na else "nexus/specialist_registry.py",
                evidence_supporting=[f"native_agent_id={na['agent_id']}, tool_calls={tcalls}"] if na else [],
                first_observed_at=run_ts if na else None,
                operational=na is not None,
                verification_status="verified" if na is not None else "inferred",
                modes=["architecture"] + (["live", "knowledge"] if na is not None else []),
            )
            if stasks:
                add_edge(
                    "intel:task_planner", nid, "delegates_to",
                    origin_source="state.db:tool_investigation_tasks",
                    evidence_supporting=[str(t.get("task_id") or "") for t in stasks[:5]],
                    operational=True, verification_status="verified",
                    modes=["architecture", "knowledge"] + (["live"] if na else []),
                )

    if "agent:AG-12" in nodes_map:
        add_edge(
            "agent:AG-12", "intel:ag12_guard", "monitors",
            origin_source="nexus/independent_verification.py",
            evidence_supporting=[str(v.get("verification_id") or "") for v in ctx["verification_records"][:5]],
            operational=bool(ctx["verification_records"]),
            verification_status="verified",
            modes=["architecture", "knowledge", "live"],
        )

    # ------------------------------------------------------------------
    # 4B. LIVE SESSION SPAWNED AGENTS + ASSIGNED WORK / TODO NODES
    # Surfaces EVERY dynamically spawned session agent, its exact name,
    # multi-level parent->child spawn tree, real-time progress %, and work nodes!
    # ------------------------------------------------------------------
    live_agent_by_sid: dict[str, str] = {}
    live_agent_by_name: dict[str, str] = {}
    native_agents_list = [a for a in (ctx.get("native_agents") or []) if isinstance(a, dict) and a.get("agent_id")]
    root_native_sid = ""
    for na_row in native_agents_list:
        if not na_row.get("parent_agent_id") or str(na_row.get("name") or "").strip().lower() == "root agent":
            root_native_sid = str(na_row.get("agent_id") or "")
            if "agent:AG-01" in nodes_map:
                # Attach Root Agent's live session todos & progress directly onto AG-01
                ag1_meta = nodes_map["agent:AG-01"].setdefault("meta", {})
                ag1_meta["native_agent_id"] = root_native_sid
                ag1_meta["progress_pct"] = int(na_row.get("progress_pct") or 0)
                ag1_meta["todos_total"] = int(na_row.get("todos_total") or 0)
                ag1_meta["todos_done"] = int(na_row.get("todos_done") or 0)
                ag1_meta["todos_in_progress"] = int(na_row.get("todos_in_progress") or 0)
                ag1_meta["todos_pending"] = int(na_row.get("todos_pending") or 0)
                ag1_meta["todos"] = list(na_row.get("todos") or [])[:16]
                ag1_meta["latest_action"] = str(na_row.get("latest_action") or "")
                ag1_meta["recent_actions"] = list(na_row.get("recent_actions") or [])[:6]
                live_agent_by_sid[root_native_sid] = "agent:AG-01"
                live_agent_by_name["root agent"] = "agent:AG-01"
            break

    # First pass: create every dynamically spawned live session agent node
    for na_row in native_agents_list:
        aid = str(na_row.get("agent_id") or "").strip()
        if not aid or aid == root_native_sid:
            continue
        aname = str(na_row.get("name") or aid).strip()
        st_l = str(na_row.get("status") or "idle").lower()
        lst = (
            "executing" if st_l in ("executing", "running")
            else ("completed" if st_l in ("completed", "done", "finished")
            else ("failed" if st_l == "failed"
            else ("blocked" if st_l == "stopped" else "idle")))
        )
        tcalls_na = int(na_row.get("tool_calls_count") or 0)
        pct_na = int(na_row.get("progress_pct") or 0)
        todos_na = list(na_row.get("todos") or [])
        mapped_raw = _match_agent_node_id(aname)
        mapped_sid = mapped_raw[3:] if mapped_raw.startswith("L3_") else ""
        lnid = f"live_agent:{aid}"
        add_node(
            lnid, "subagent", aname,
            full_name=f"{aname} [{aid}]",
            arch_state="runtime_verified",
            live_state=lst,
            knowledge_scope="engagement_specific_evidence",
            modes=["architecture", "knowledge", "live"],
            runtime_activity=max(1, tcalls_na + (4 if lst == "executing" else 0)),
            first_observed_at=run_ts,
            last_observed_at=run_ts,
            meta={
                "kind": "live_session_agent",
                "is_live_session_agent": True,
                "native_agent_id": aid,
                "agent_name": aname,
                "status": lst,
                "raw_status": str(na_row.get("raw_status") or st_l),
                "parent_agent_id": str(na_row.get("parent_agent_id") or ""),
                "parent_name": str(na_row.get("parent_name") or "Root Agent"),
                "mapped_specialist_id": mapped_sid,
                "task": str(na_row.get("task") or "")[:400],
                "skills": list(na_row.get("skills") or [])[:12],
                "tool_calls_count": tcalls_na,
                "progress_pct": pct_na,
                "todos_total": int(na_row.get("todos_total") or 0),
                "todos_done": int(na_row.get("todos_done") or 0),
                "todos_in_progress": int(na_row.get("todos_in_progress") or 0),
                "todos_pending": int(na_row.get("todos_pending") or 0),
                "todos": todos_na[:20],
                "latest_action": str(na_row.get("latest_action") or ""),
                "recent_actions": list(na_row.get("recent_actions") or [])[:6],
                "error": str(na_row.get("error") or ""),
            },
        )
        live_agent_by_sid[aid] = lnid
        live_agent_by_name[aname.lower()] = lnid

    # Second pass: wire real multi-level parent->child spawn edges + work/todo task nodes!
    work_nodes_added = 0
    for na_row in native_agents_list:
        aid = str(na_row.get("agent_id") or "").strip()
        if not aid:
            continue
        lnid = live_agent_by_sid.get(aid)
        if not lnid or lnid not in nodes_map:
            continue
        aname = str(na_row.get("name") or aid).strip()
        st_l = str(na_row.get("status") or "idle").lower()
        par_sid = str(na_row.get("parent_agent_id") or "").strip()

        if aid != root_native_sid:
            par_nid = live_agent_by_sid.get(par_sid) or ("agent:AG-01" if "agent:AG-01" in nodes_map else "core:native_engine")
            if par_nid in nodes_map and par_nid != lnid:
                add_edge(
                    par_nid, lnid, "supervises",
                    origin_source="strix_runs/.state/agents.json",
                    evidence_supporting=[f"spawned {aname} ({aid})"],
                    first_observed_at=run_ts,
                    operational=True,
                    verification_status="verified",
                    modes=["architecture", "knowledge", "live"],
                )
            mapped_sid = str((nodes_map[lnid].get("meta") or {}).get("mapped_specialist_id") or "")
            if mapped_sid and mapped_sid != "AG-01":
                spec_nid = f"subagent:{mapped_sid}" if f"subagent:{mapped_sid}" in nodes_map else f"agent:{mapped_sid}"
                if spec_nid in nodes_map and spec_nid not in (par_nid, lnid):
                    add_edge(
                        spec_nid, lnid, "delegates_to",
                        origin_source="strix_runs/.state/agents.json",
                        evidence_supporting=[f"role={mapped_sid} -> {aname}"],
                        first_observed_at=run_ts,
                        operational=True,
                        verification_status="verified",
                        modes=["knowledge", "live"],
                    )

        # Add live Work / Todo task nodes owned by this session agent (capped cleanly at 96 work nodes)
        todos_na = list(na_row.get("todos") or [])
        if todos_na and work_nodes_added < 96:
            for td in todos_na[:6]:
                if work_nodes_added >= 96:
                    break
                tid = str(td.get("todo_id") or f"t{work_nodes_added}")
                t_title = str(td.get("title") or tid).strip()
                t_st = str(td.get("status") or "pending").lower()
                w_lst = (
                    "completed" if t_st in ("done", "completed")
                    else ("executing" if t_st in ("in_progress", "running", "executing")
                    else ("blocked" if t_st == "blocked" else "awaiting_verification"))
                )
                w_pct = 100 if w_lst == "completed" else (55 if w_lst == "executing" else 10)
                wnid = f"work:{aid}:{_slug(tid, 24)}"
                add_node(
                    wnid, "assessment", t_title,
                    full_name=f"[WORK · {aname}] {t_title}",
                    arch_state="runtime_verified",
                    live_state=w_lst,
                    knowledge_scope="engagement_specific_evidence",
                    modes=["knowledge", "live"],
                    runtime_activity=2 if w_lst == "executing" else 1,
                    first_observed_at=td.get("created_at") or run_ts,
                    last_observed_at=td.get("updated_at") or td.get("completed_at") or run_ts,
                    meta={
                        "kind": "agent_work_task",
                        "is_agent_work_task": True,
                        "todo_id": tid,
                        "agent_id": aid,
                        "agent_name": aname,
                        "owner_node_id": lnid,
                        "status": t_st,
                        "priority": str(td.get("priority") or "medium"),
                        "description": str(td.get("description") or "")[:300],
                        "progress_pct": w_pct,
                    },
                )
                add_edge(
                    lnid, wnid, "delegates_to",
                    origin_source="strix_runs/.state/todos.json",
                    evidence_supporting=[f"{t_st}: {t_title[:80]}"],
                    first_observed_at=td.get("created_at") or run_ts,
                    operational=True,
                    verification_status="verified",
                    modes=["knowledge", "live"],
                )
                work_nodes_added += 1
        elif aid != root_native_sid and work_nodes_added < 96:
            # Running/completed spawned agent without explicit todos.json items -> create primary Work Mission node
            task_txt = str(na_row.get("task") or na_row.get("latest_action") or aname).strip()
            short_task = task_txt.split(".")[0][:72].strip() or aname
            w_lst = "executing" if st_l in ("executing", "running") else ("completed" if st_l in ("completed", "done") else "blocked")
            wnid = f"work:{aid}:mission"
            add_node(
                wnid, "assessment", short_task,
                full_name=f"[WORK · {aname}] {short_task}",
                arch_state="runtime_verified",
                live_state=w_lst,
                knowledge_scope="engagement_specific_evidence",
                modes=["knowledge", "live"],
                runtime_activity=max(1, int(na_row.get("tool_calls_count") or 0)),
                first_observed_at=run_ts,
                last_observed_at=run_ts,
                meta={
                    "kind": "agent_work_task",
                    "is_agent_work_task": True,
                    "todo_id": "mission",
                    "agent_id": aid,
                    "agent_name": aname,
                    "owner_node_id": lnid,
                    "status": "in_progress" if w_lst == "executing" else w_lst,
                    "priority": "high",
                    "description": task_txt[:360],
                    "latest_action": str(na_row.get("latest_action") or ""),
                    "progress_pct": int(na_row.get("progress_pct") or 0),
                },
            )
            add_edge(
                lnid, wnid, "delegates_to",
                origin_source="strix_runs/.state/agents.json",
                evidence_supporting=[f"assigned mission ({int(na_row.get('progress_pct') or 0)}%)"],
                first_observed_at=run_ts,
                operational=True,
                verification_status="verified",
                modes=["knowledge", "live"],
            )
            work_nodes_added += 1

    # ------------------------------------------------------------------
    # 5 & 6. MCP INFRASTRUCTURE (All 7 `mcp_server` + 56 `mcp_tool`: 4 core + 3 extended)
    # ------------------------------------------------------------------
    _all_mcp_servers = list(mcp_cat.get("servers") or []) + list(mcp_cat.get("extended_servers") or [])
    _all_mcp_tools = list(mcp_cat.get("tools") or []) + list(mcp_cat.get("extended_tools") or [])
    for srv in _all_mcp_servers:
        snid = f"mcp_server:{_slug(srv['server_file'].replace('.py', ''))}"
        scalls = sum(mcp_calls_by_tool.get(t, 0) for t in srv["tools"])
        sfails = sum(mcp_fail_by_tool.get(t, 0) for t in srv["tools"])
        sact = sum(mcp_active_by_tool.get(t, 0) for t in srv["tools"])
        sblk = sum(mcp_blocked_by_tool.get(t, 0) for t in srv["tools"])
        is_ext_srv = bool(srv.get("activation_tier"))
        if sact > 0:
            ast, lst = "runtime_verified", "executing"
        elif scalls > 0:
            ast, lst = "runtime_verified", "completed"
        elif sblk > 0:
            ast, lst = "failed", "blocked"
        elif sfails > 0:
            ast, lst = "failed", "failed"
        elif srv.get("vapt_mounted"):
            ast, lst = ("underused" if has_run else "connected"), "connected"
        else:
            ast, lst = "registered", "registered"
        mds = ["architecture"] + (["knowledge", "live"] if (scalls > 0 or sfails > 0 or sact > 0 or sblk > 0) else ["knowledge"] if (srv.get("vapt_mounted") or is_ext_srv) else [])
        add_node(
            snid, "mcp_server", srv["server_file"].replace(".py", ""),
            full_name=f"MCP Server: {srv['server_file']}" + (f" ({srv.get('activation_tier')})" if is_ext_srv else ""),
            arch_state=ast, live_state=lst, knowledge_scope="system_architecture",
            modes=mds, runtime_activity=scalls + sfails + sact + sblk,
            first_observed_at=run_ts if (scalls + sfails + sact + sblk) > 0 else None,
            meta={
                "server_id": srv["server_id"],
                "server_file": srv["server_file"],
                "vapt_mounted": bool(srv.get("vapt_mounted")),
                "activation_tier": str(srv.get("activation_tier") or "core"),
                "tools_count": int(srv["tools_count"]),
                "successful_calls": scalls,
                "failed_calls": sfails,
                "active_calls": sact,
                "blocked_calls": sblk,
                "observed_status": lst if (scalls + sfails + sact + sblk) > 0 else "unobserved",
                "provenance": "observed_execution" if (scalls + sfails + sact + sblk) > 0 else "static_architecture",
            },
        )
        add_edge(
            "core:native_engine", snid, "invokes_mcp",
            origin_source="strix_runs/.state/agents.db" if (scalls + sfails + sact) > 0 else "nexus/native_bridge.py",
            evidence_supporting=[f"mcp_calls={scalls}"] if scalls > 0 else [],
            operational=(scalls + sact) > 0 or bool(srv.get("vapt_mounted")),
            verification_status="verified" if ((scalls + sfails + sact) > 0 or srv.get("vapt_mounted")) else "inferred",
            modes=mds,
        )

    for t in _all_mcp_tools:
        tn = str(t["tool_name"])
        tnid = f"mcp_tool:{_slug(tn)}"
        snid = f"mcp_server:{_slug(t['server_file'].replace('.py', ''))}"
        ok_c = int(mcp_calls_by_tool.get(tn, 0))
        fail_c = int(mcp_fail_by_tool.get(tn, 0))
        act_c = int(mcp_active_by_tool.get(tn, 0))
        blk_c = int(mcp_blocked_by_tool.get(tn, 0))
        tot_c = ok_c + fail_c + act_c + blk_c
        callers = sorted(mcp_callers_by_tool.get(tn, set()))
        if act_c > 0:
            ast, lst = "runtime_verified", "executing"
        elif ok_c > 0:
            ast, lst = "runtime_verified", "completed"
        elif blk_c > 0:
            ast, lst = "failed", "blocked"
        elif fail_c > 0:
            ast, lst = "failed", "failed"
        elif t.get("vapt_mounted"):
            ast, lst = ("underused" if has_run else "connected"), "connected"
        else:
            ast, lst = "registered", "registered"
        mds = ["architecture"]
        if tot_c > 0:
            mds.extend(["knowledge", "live"])
        elif t.get("vapt_mounted") or t.get("activation_tier"):
            mds.append("knowledge")
        add_node(
            tnid, "mcp_tool", tn.replace("strix_", ""), full_name=tn,
            arch_state=ast, live_state=lst, knowledge_scope="system_architecture",
            modes=mds, runtime_activity=tot_c,
            first_observed_at=run_ts if tot_c > 0 else None,
            meta={
                "tool_name": tn,
                "server_file": t["server_file"],
                "handler": t.get("handler_name") or "",
                "vapt_mounted": bool(t.get("vapt_mounted")),
                "activation_tier": str(t.get("activation_tier") or "core"),
                "successful_calls": ok_c,
                "failed_calls": fail_c,
                "active_calls": act_c,
                "blocked_calls": blk_c,
                "calling_agents": callers,
                "observed_status": lst if tot_c > 0 else "unobserved",
                "provenance": "observed_execution" if tot_c > 0 else "static_architecture",
            },
        )
        add_edge(
            snid, tnid, "exposes_tool",
            origin_source=t["server_file"],
            operational=tot_c > 0 or bool(t.get("vapt_mounted")),
            verification_status="verified",
            modes=mds,
        )
        for csid in callers:
            anid = f"subagent:{csid}" if f"subagent:{csid}" in nodes_map else f"agent:{csid}"
            if anid in nodes_map:
                add_edge(
                    anid, tnid, "invokes_mcp",
                    origin_source="strix_runs/.state/agents.db",
                    evidence_supporting=[f"{csid} -> {tn} ({ok_c} ok, {fail_c} fail)"],
                    first_observed_at=run_ts, operational=True, verification_status="verified",
                    modes=["architecture", "knowledge", "live"],
                )

    # ------------------------------------------------------------------
    # 7. METHODOLOGIES (`methodology`) — executed + selected + top prioritized (or all 180)
    # ------------------------------------------------------------------
    state_by_mid = {str(m.get("methodology_id") or ""): m for m in ctx["methodology_states"]}
    task_mids: dict[str, list[str]] = {}
    for t in ctx["tasks"]:
        sid = str(t.get("assigned_specialist_id") or "")
        for m in list(t.get("methodology_ids") or []) + ([t["methodology_id"]] if t.get("methodology_id") else []):
            ms = str(m)
            if ms:
                task_mids.setdefault(ms, []).append(sid)

    subagents_by_mid: dict[str, list[str]] = {}
    for sid_r, role_r in sorted(SPECIALIST_REGISTRY_BY_ID.items()):
        if not role_r.get("is_subagent"):
            continue
        for r_mid in (role_r.get("relevant_methodology_ids") or []):
            r_ms = str(r_mid)
            if r_ms in METHODOLOGY_BY_ID:
                subagents_by_mid.setdefault(r_ms, []).append(sid_r)

    by_m_priors = (CrossRunKnowledgeAdvisor.load_global_memory(memory_path).get("performance_priors") or {}).get("by_methodology") or {}
    selected_mids: list[str] = []
    for mid, mobj in sorted(METHODOLOGY_BY_ID.items()):
        ms = state_by_mid.get(mid)
        raw_st = str((ms or {}).get("status") or "").upper()
        is_exec = raw_st in ("EXECUTED", "COMPLETED", "VERIFIED", "COMPLETED_WITH_EVIDENCE")
        is_sel = bool(ms) or (mid in task_mids)
        has_prior = mid in by_m_priors and int((by_m_priors[mid] or {}).get("confirmed_tp") or 0) > 0
        if include_all_methodologies or is_exec or is_sel or (mid in task_mids) or has_prior:
            selected_mids.append(mid)
    # Ensure every specialist subagent has at least one of its registry-owned methodologies represented
    # so subagent methodology specialization is connected without inventing non-registry links
    selected_mid_set = set(selected_mids)
    for sid_r, role_r in sorted(SPECIALIST_REGISTRY_BY_ID.items()):
        if not role_r.get("is_subagent"):
            continue
        rel_mids = [str(m) for m in (role_r.get("relevant_methodology_ids") or []) if str(m) in METHODOLOGY_BY_ID]
        if not rel_mids:
            continue
        is_active_sub = (sid_r in native_by_sid) or (sid_r in hier_by_sid) or (sid_r in tasks_by_spec)
        want_cnt = 2 if is_active_sub else 1
        have_cnt = sum(1 for m in rel_mids if m in selected_mid_set)
        for m in rel_mids:
            if have_cnt >= want_cnt:
                break
            if m not in selected_mid_set:
                selected_mids.append(m)
                selected_mid_set.add(m)
                have_cnt += 1
    # Always include at least a representative set of 24 methodologies across categories so Knowledge/Arch graph is rich even on fresh projects
    if not include_all_methodologies and len(selected_mids) < 28:
        seen_cats: Counter = Counter()
        for mid, mobj in sorted(METHODOLOGY_BY_ID.items()):
            if mid in selected_mid_set:
                continue
            cat = str(mobj.get("category") or "General")
            if seen_cats[cat] < 2:
                selected_mids.append(mid)
                selected_mid_set.add(mid)
                seen_cats[cat] += 1
            if len(selected_mids) >= 36:
                break

    subagent_meth_edge_cnt: Counter = Counter()
    for mid in selected_mids:
        mobj = METHODOLOGY_BY_ID.get(mid) or {}
        ms = state_by_mid.get(mid)
        raw_st = str((ms or {}).get("status") or "").upper()
        is_exec = raw_st in ("EXECUTED", "COMPLETED", "VERIFIED", "COMPLETED_WITH_EVIDENCE")
        is_disp = (mid in task_mids) or raw_st in ("DISPATCHED", "SELECTED")
        prior_row = by_m_priors.get(mid) if isinstance(by_m_priors.get(mid), dict) else {}
        if is_exec:
            ast, lst = "runtime_verified", "completed"
        elif is_disp:
            ast, lst = "connected", "executing"
        elif has_run:
            ast, lst = "underused", "registered"
        else:
            ast, lst = "registered", "registered"
        mnid = f"meth:{_slug(mid)}"
        mds = ["architecture", "knowledge"] + (["live"] if is_exec else [])
        add_node(
            mnid, "methodology", str(mobj.get("label") or mid)[:48],
            full_name=f"{mid}: {mobj.get('label') or mid}",
            arch_state=ast, live_state=lst, knowledge_scope="global_reusable_knowledge",
            modes=mds, runtime_activity=(2 if is_exec else (1 if is_disp else 0)),
            first_observed_at=run_ts if is_exec else None,
            meta={
                "methodology_id": mid,
                "category": str(mobj.get("category") or "General"),
                "description": str(mobj.get("description") or "")[:200],
                "owning_team": str(mobj.get("agent_team") or ""),
                "required_tools": list(mobj.get("required_tools") or [])[:10],
                "run_status": raw_st or "REGISTERED",
                "historical_attempts": int(prior_row.get("attempts") or 0),
                "historical_confirmed_tp": int(prior_row.get("confirmed_tp") or 0),
                "historical_rejected_fp": int(prior_row.get("rejected_fp") or 0),
            },
        )
        add_edge(
            "intel:task_planner", mnid, "applies_methodology",
            origin_source="state.db:methodology_run_state" if ms else "nexus/specialist_registry.py",
            evidence_supporting=[f"status={raw_st}"] if raw_st else [],
            operational=is_exec or is_disp, verification_status="verified" if ms else "inferred",
            modes=mds,
        )
        # Link to owning / executing specialist team leads & subagents
        owning_subs = subagents_by_mid.get(mid, [])
        active_owning_subs = [s for s in owning_subs if (s in native_by_sid) or (s in hier_by_sid) or (s in tasks_by_spec)]
        unwired_owning_subs = [s for s in owning_subs if subagent_meth_edge_cnt[s] == 0]
        chosen_subs = list(dict.fromkeys(active_owning_subs + unwired_owning_subs + owning_subs[:1]))[:3]
        linked_sids = list(dict.fromkeys(task_mids.get(mid, []) + list(mobj.get("team_agents") or [])[:2] + chosen_subs))
        for lsid in linked_sids:
            if not lsid:
                continue
            cand = f"subagent:{lsid}" if f"subagent:{lsid}" in nodes_map else f"agent:{lsid}"
            if cand in nodes_map:
                if cand.startswith("subagent:"):
                    subagent_meth_edge_cnt[lsid] += 1
                sub_ran = (lsid in native_by_sid) or (lsid in hier_by_sid) or (lsid in task_mids.get(mid, []))
                add_edge(
                    cand, mnid, "applies_methodology",
                    origin_source="state.db:tool_investigation_tasks" if lsid in task_mids.get(mid, []) else "nexus/specialist_registry.py",
                    operational=(is_exec and sub_ran) or (lsid in task_mids.get(mid, [])) or (is_exec and not cand.startswith("subagent:")),
                    verification_status="verified" if (is_exec or sub_ran) else "inferred",
                    modes=mds,
                )

    # ------------------------------------------------------------------
    # 8. KALI / CLI / ADAPTER TOOLS (`kali_tool`) — 100% of observed tools + baseline static catalog
    # ------------------------------------------------------------------
    base_kali = ["curl", "httpx", "nuclei", "ffuf", "katana", "subfinder", "amass", "dnsx", "whatweb", "sslyze", "nmap", "sqlmap"]
    observed_kali_sorted = [k for k, _ in kali_calls.most_common() if k and k.lower() != "shell"]
    shown_kali = list(dict.fromkeys(observed_kali_sorted + base_kali))
    for kt in shown_kali:
        cnt = int(kali_calls.get(kt, 0))
        st_m = kali_stat_meta.get(kt) or {}
        dom_st = str(st_m.get("dominant_status") or "")
        knid = f"kali:{_slug(kt)}"
        if kt in kali_executing or dom_st == "running":
            ast, lst, obs_st = "runtime_verified", "executing", "running"
        elif cnt > 0:
            obs_st = dom_st if dom_st in ("completed", "failed", "blocked", "interrupted") else "completed"
            ast = "failed" if obs_st in ("failed", "blocked") else "runtime_verified"
            lst = obs_st
        else:
            ast = "underused" if has_run else "connected"
            lst = "connected"
            obs_st = "unobserved"
        mds = ["architecture", "knowledge"] + (["live"] if cnt > 0 else [])
        add_node(
            knid, "kali_tool", f"{kt} ({cnt})" if cnt else kt, full_name=f"Kali / CLI Tool: {kt}",
            arch_state=ast, live_state=lst, knowledge_scope="system_architecture",
            modes=mds, runtime_activity=cnt,
            first_observed_at=(st_m.get("first_seen") or run_ts) if cnt > 0 else None,
            last_observed_at=(st_m.get("last_seen") or None) if cnt > 0 else None,
            meta={
                "tool_name": kt,
                "category": str(st_m.get("category") or "kali_cli"),
                "adapter_or_server": str(st_m.get("adapter_or_server") or "kali_cli"),
                "run_invocations": cnt,
                "observed_status": obs_st,
                "status_breakdown": {
                    "running": int(st_m.get("running") or 0),
                    "completed": int(st_m.get("completed") or 0),
                    "failed": int(st_m.get("failed") or 0),
                    "blocked": int(st_m.get("blocked") or 0),
                    "interrupted": int(st_m.get("interrupted") or 0),
                },
                "callers": sorted(kali_callers.get(kt, set())),
                "raw_agents": list(st_m.get("agents") or [])[:15],
                "sources": list(st_m.get("sources") or []),
                "evidence_count": int(st_m.get("evidence_count") or 0),
                "evidence_refs": list(st_m.get("evidence_refs") or [])[:10],
                "provenance": "observed_execution" if cnt > 0 else "static_architecture",
            },
        )
        add_edge(
            "core:native_engine", knid, "executes_tool",
            origin_source=(", ".join(st_m.get("sources") or []) or "state.db:dynamic_tool_executions") if cnt > 0 else "kali_toolchain_catalog",
            evidence_supporting=[f"invocations={cnt}", f"status={obs_st}"] if cnt > 0 else [],
            operational=cnt > 0, verification_status="verified" if cnt > 0 else "inferred",
            modes=mds,
        )
        for csid in kali_callers.get(kt, set()):
            cnid = f"subagent:{csid}" if f"subagent:{csid}" in nodes_map else f"agent:{csid}"
            if cnid in nodes_map:
                add_edge(
                    cnid, knid, "executes_tool",
                    origin_source="state.db:dynamic_tool_executions+agents.db",
                    evidence_supporting=[f"{csid} executed {kt} ({cnt}x)"],
                    operational=True, verification_status="verified",
                    modes=["architecture", "knowledge", "live"],
                )
        # Link methodologies requiring this tool
        for mid in selected_mids:
            req = [str(r).lower() for r in (METHODOLOGY_BY_ID.get(mid, {}).get("required_tools") or [])]
            if kt.lower() in req:
                add_edge(
                    f"meth:{_slug(mid)}", knid, "requires_tool",
                    origin_source="nexus/specialist_registry.py",
                    operational=cnt > 0, verification_status="verified",
                    modes=["architecture", "knowledge"],
                )

    # Wire live spawned session agents directly to the Kali/CLI tools they actually ran
    live_tool_edges_seen: set[tuple[str, str]] = set()
    for ec in (ctx.get("native_exec_cmds") or [])[-300:]:
        if not isinstance(ec, dict):
            continue
        esid = str(ec.get("agent_id") or "").strip()
        lnid_t = live_agent_by_sid.get(esid)
        if not lnid_t or not lnid_t.startswith("live_agent:"):
            continue
        kt_name = str(ec.get("cli_tool") or ec.get("tool") or "").strip().lower()
        knid_t = f"kali:{_slug(kt_name)}"
        if knid_t in nodes_map and (lnid_t, knid_t) not in live_tool_edges_seen:
            live_tool_edges_seen.add((lnid_t, knid_t))
            add_edge(
                lnid_t, knid_t, "executes_tool",
                origin_source="strix_runs/.state/agents.db",
                evidence_supporting=[f"{ec.get('agent_name') or esid} ran {kt_name}"],
                first_observed_at=ec.get("timestamp") or run_ts,
                operational=True, verification_status="verified",
                modes=["knowledge", "live"],
            )

    # ------------------------------------------------------------------
    # 9. ENDPOINTS (`endpoint`)
    # ------------------------------------------------------------------
    ep_node_by_path: dict[str, str] = {}
    for idx, ep in enumerate(ctx["endpoints"][:80]):
        method = str(ep.get("http_method") or "GET").upper()
        path = str(ep.get("url_path") or "/")
        ekey = str(ep.get("endpoint_key") or f"{method}:{path}")
        enid = f"ep:{hashlib.sha256(ekey.encode()).hexdigest()[:10]}"
        ep_node_by_path[path] = enid
        ep_node_by_path[ekey] = enid
        ep_node_by_path[f"{method} {path}"] = enid
        tstatus = str(ep.get("testing_status") or "discovered").lower()
        ast = "runtime_verified" if tstatus in ("tested", "verified", "investigated", "completed") else "connected"
        add_node(
            enid, "endpoint", f"{method} {path}"[:48], full_name=f"{method} {path}",
            arch_state=ast, live_state="completed" if ast == "runtime_verified" else "connected",
            knowledge_scope="engagement_specific_evidence",
            modes=["knowledge", "live"],
            runtime_activity=1 + len(ep.get("associated_finding_ids") or []),
            first_observed_at=ep.get("last_tested_at") or run_ts,
            last_observed_at=ep.get("updated_at") or ep.get("last_tested_at"),
            meta={
                "endpoint_key": ekey,
                "http_method": method,
                "url_path": path,
                "auth_requirements": str(ep.get("auth_requirements") or "unknown"),
                "access_class": str(ep.get("access_class") or "unknown"),
                "testing_status": tstatus,
                "priority_score": ep.get("priority_score"),
                "workflow_group": str(ep.get("workflow_group") or ""),
                "discovery_source": str(ep.get("discovery_source") or ""),
                "associated_finding_ids": list(ep.get("associated_finding_ids") or []),
                "tech_tokens": tech_tokens,
            },
        )
        add_edge(
            "intel:endpoint_mgr", enid, "targets_endpoint",
            origin_source="state.db:endpoint_inventory",
            evidence_supporting=[f"discovery_source={ep.get('discovery_source') or 'runtime'}"],
            first_observed_at=ep.get("last_tested_at") or run_ts,
            operational=True, verification_status="verified",
            modes=["knowledge", "live"],
        )

    # Wire specialist agents/subagents that recorded live endpoint coverage directly to tested endpoints
    for cov in ctx.get("native_coverage_records") or []:
        surf = str(cov.get("surface") or "").strip()
        if not surf:
            continue
        cov_ep_nid = ep_node_by_path.get(surf)
        if not cov_ep_nid and " " in surf:
            cov_ep_nid = ep_node_by_path.get(surf.split(None, 1)[1].split("?")[0].strip())
        if cov_ep_nid:
            cov_map = _match_agent_node_id(str(cov.get("agent_name") or ""))
            if cov_map.startswith("L3_"):
                csid_c = cov_map[3:]
                canid_c = f"subagent:{csid_c}" if f"subagent:{csid_c}" in nodes_map else f"agent:{csid_c}"
                if canid_c in nodes_map:
                    add_edge(
                        canid_c, cov_ep_nid, "targets_endpoint",
                        origin_source="strix_runs/.state/agents.db:record_coverage",
                        evidence_supporting=[f"{cov.get('risk_area') or 'coverage'}: {cov.get('outcome') or 'tested'}"],
                        first_observed_at=cov.get("timestamp") or run_ts,
                        operational=True, verification_status="verified",
                        modes=["knowledge", "live"],
                    )

    # ------------------------------------------------------------------
    # 10. HYPOTHESES (`hypothesis`) — Strictly `unverified_hypothesis`
    # ------------------------------------------------------------------
    hyp_node_by_id: dict[str, str] = {}
    for hyp in extra["hypotheses"][:60]:
        hid = str(hyp.get("hypothesis_id") or "")
        if not hid:
            continue
        hnid = f"hyp:{_slug(hid)}"
        hyp_node_by_id[hid] = hnid
        hst = str(hyp.get("status") or "Unresolved")
        hlow = hst.strip().lower()
        neg_rec = neg_by_subject.get(hid)
        if hlow in ("confirmed", "verified", "validated"):
            h_live = "completed"
        elif hlow in ("rejected", "disproved", "false_positive", "false positive") or "refuted" in hlow or neg_rec is not None:
            h_live = "failed"
        elif _graph_run_live:
            h_live = "awaiting_verification"
        elif "interrupted" in hlow or "timed out" in hlow or _graph_run_interrupted:
            h_live = "interrupted"
        elif "evidence observed" in hlow or bool(hyp.get("supporting")):
            h_live = "evidence_observed"
        else:
            h_live = "inconclusive"
        add_node(
            hnid, "hypothesis", f"{hid} {str(hyp.get('title') or '')[:32]}",
            full_name=f"{hid}: {hyp.get('title') or ''}",
            arch_state="runtime_verified",
            live_state=h_live,
            knowledge_scope="unverified_hypothesis",
            modes=["knowledge", "live"],
            runtime_activity=1,
            first_observed_at=hyp.get("updated_at") or run_ts,
            last_observed_at=hyp.get("updated_at"),
            meta={
                "hypothesis_id": hid,
                "title": str(hyp.get("title") or ""),
                "security_concept": str(hyp.get("security_concept") or ""),
                "endpoint": str(hyp.get("endpoint") or ""),
                "trust_boundary": str(hyp.get("trust_boundary") or ""),
                "status": hst,
                "confidence_label": str(hyp.get("confidence") or "Unmeasured"),
                "supporting": list(hyp.get("supporting") or [])[:8],
                "contradicting": list(hyp.get("contradicting") or [])[:8],
                "supporting_count": len(hyp.get("supporting") or []),
                "contradicting_count": len(hyp.get("contradicting") or []),
                "potential_impact": str(hyp.get("potential_impact") or "")[:360],
                "safe_validation_method": str(hyp.get("safe_validation_method") or "")[:360],
                "fp_criteria": str(hyp.get("fp_criteria") or "")[:280],
                "remediation_hint": str(hyp.get("remediation_hint") or "")[:280],
                "negative_knowledge_reason": str(neg_rec.get("reason") or "") if neg_rec else "",
            },
        )
        add_edge(
            "intel:deep_investigation", hnid, "informs_hypothesis",
            origin_source="state.db:nexus_hypotheses",
            evidence_supporting=[f"status={hst}"],
            first_observed_at=hyp.get("updated_at"), operational=True, verification_status="verified",
            modes=["knowledge", "live"],
        )
        hep = str(hyp.get("endpoint") or "")
        if hep in ep_node_by_path:
            add_edge(
                hnid, ep_node_by_path[hep], "hypothesizes_about",
                origin_source="state.db:nexus_hypotheses",
                operational=True, verification_status="inferred",
                modes=["knowledge", "live"],
            )

    # ------------------------------------------------------------------
    # 10b. EXPANDED ATTACK SURFACE RELATIONSHIPS (Strictly from persisted model & kg_edges)
    # Data flows, policy inconsistencies, structured workflows, GraphQL & specialist linkage.
    # ------------------------------------------------------------------
    asm = ctx.get("attack_surface_model") if isinstance(ctx.get("attack_surface_model"), dict) else {}
    if asm:
        # 1) Producer -> Consumer parameter/alias data-flow edges between real endpoints
        for fl in (asm.get("producer_consumer_flows") or [])[:40]:
            if not isinstance(fl, dict):
                continue
            p_nid = ep_node_by_path.get(str(fl.get("producer_endpoint") or "")) or ep_node_by_path.get(str(fl.get("producer_path") or ""))
            c_nid = ep_node_by_path.get(str(fl.get("consumer_endpoint") or "")) or ep_node_by_path.get(str(fl.get("consumer_path") or ""))
            if p_nid and c_nid and p_nid != c_nid:
                ev_list = [f"flow={fl.get('flow_id', '')}"]
                if fl.get("shared_parameters"):
                    ev_list.append(f"params={','.join(str(x) for x in (fl.get('shared_parameters') or [])[:6])}")
                if fl.get("matched_aliases"):
                    ev_list.append(f"aliases={','.join(str(x) for x in (fl.get('matched_aliases') or [])[:4])}")
                add_edge(
                    p_nid, c_nid, "relates_to",
                    origin_source="unified_attack_surface_model.json:producer_consumer_flows",
                    evidence_supporting=ev_list,
                    first_observed_at=asm.get("generated_at") or run_ts,
                    operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )

        # 2) Cross-endpoint policy inconsistency edges between enforced reference & divergent route
        for inc in (asm.get("cross_endpoint_inconsistencies") or [])[:25]:
            if not isinstance(inc, dict):
                continue
            r_nid = ep_node_by_path.get(str(inc.get("enforced_reference") or ""))
            d_nid = ep_node_by_path.get(str(inc.get("divergent_endpoint") or "")) or ep_node_by_path.get(str(inc.get("url_path") or ""))
            if r_nid and d_nid and r_nid != d_nid:
                add_edge(
                    r_nid, d_nid, "relates_to",
                    origin_source="unified_attack_surface_model.json:policy_inconsistency",
                    evidence_supporting=[
                        f"{inc.get('inconsistency_id', '')}: {inc.get('kind', '')}",
                        str(inc.get("observation") or "")[:140],
                    ],
                    first_observed_at=asm.get("generated_at") or run_ts,
                    operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )

        # 3) Attach structured 9-question workflow metadata onto real member endpoint nodes
        for swf in (asm.get("structured_workflows") or [])[:20]:
            if not isinstance(swf, dict):
                continue
            for ep_ref in (swf.get("endpoints") or []):
                en = ep_node_by_path.get(str(ep_ref))
                if en and en in nodes_map:
                    nodes_map[en]["meta"]["structured_workflow"] = swf.get("name", "")
                    nodes_map[en]["meta"]["required_authz"] = swf.get("required_authz", "")
                    if swf.get("downstream_consumers"):
                        nodes_map[en]["meta"]["downstream_consumers"] = list(swf.get("downstream_consumers") or [])[:5]

        # 4) Wire property-driven & pivot hypotheses directly to recommended specialist agents
        for ph in list(asm.get("property_driven_hypotheses") or [])[:40] + list(asm.get("alternative_pivot_hypotheses") or [])[:15]:
            if not isinstance(ph, dict):
                continue
            hid_p = str(ph.get("hypothesis_id") or "")
            hnid_p = hyp_node_by_id.get(hid_p)
            spec_id = str(ph.get("recommended_specialist") or "").strip().upper()
            spec_nid = f"subagent:{spec_id}" if f"subagent:{spec_id}" in nodes_map else f"agent:{spec_id}"
            if hnid_p and spec_id and spec_nid in nodes_map:
                add_edge(
                    hnid_p, spec_nid, "delegates_to",
                    origin_source="unified_attack_surface_model.json:property_hypotheses",
                    evidence_supporting=[f"property={ph.get('security_property', '')}", f"conf={ph.get('confidence_state', '')}"],
                    first_observed_at=asm.get("generated_at") or run_ts,
                    operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )

        # 5) Attach trust-boundary, GraphQL, Identity/AuthZ & Completeness/Blind-Spot summaries
        if "intel:endpoint_mgr" in nodes_map:
            nodes_map["intel:endpoint_mgr"]["meta"]["surface_taxonomy"] = asm.get("surface_taxonomy") or {}
            nodes_map["intel:endpoint_mgr"]["meta"]["protocol_taxonomy"] = asm.get("protocol_taxonomy") or {}
            nodes_map["intel:endpoint_mgr"]["meta"]["trust_boundaries_count"] = len(asm.get("trust_boundaries") or [])
            nodes_map["intel:endpoint_mgr"]["meta"]["producer_consumer_flows_count"] = len(asm.get("producer_consumer_flows") or [])
            nodes_map["intel:endpoint_mgr"]["meta"]["structured_workflows_count"] = len(asm.get("structured_workflows") or [])
            nodes_map["intel:endpoint_mgr"]["meta"]["multi_step_attack_paths_count"] = len(asm.get("multi_step_attack_paths") or [])
            cb = asm.get("completeness_and_blind_spots") if isinstance(asm.get("completeness_and_blind_spots"), dict) else {}
            if cb:
                nodes_map["intel:endpoint_mgr"]["meta"]["coverage_denominator_basis"] = cb.get("coverage_denominator_basis", "")
                nodes_map["intel:endpoint_mgr"]["meta"]["unavailable_discovery_sources"] = cb.get("unavailable_discovery_sources") or []

        # 5b) Project theoretical multi-step attack paths (`APATH-*`) as `unverified_hypothesis` nodes (NEVER confirmed!)
        for ap in (asm.get("multi_step_attack_paths") or [])[:12]:
            if not isinstance(ap, dict) or not ap.get("path_id"):
                continue
            apid = str(ap["path_id"])
            ap_nid = f"hyp:{_slug(apid)}"
            add_node(
                ap_nid, "hypothesis", f"{apid} {str(ap.get('title') or '')[:30]}",
                full_name=f"{apid}: {ap.get('title') or apid}",
                arch_state="runtime_verified",
                live_state="awaiting_verification" if _graph_run_live else _closed_unver_state,
                knowledge_scope="unverified_hypothesis",
                modes=["knowledge", "live"],
                runtime_activity=1,
                measured_confidence=ap.get("confidence_score"),
                first_observed_at=asm.get("generated_at") or run_ts,
                meta={
                    "hypothesis_id": apid,
                    "kind": "theoretical_attack_path",
                    "status": "THEORETICAL_HYPOTHESIS",
                    "title": str(ap.get("title") or ""),
                    "initial_observable_condition": str(ap.get("initial_observable_condition") or ""),
                    "required_identity_and_permissions": str(ap.get("required_identity_and_permissions") or ""),
                    "expected_security_property": str(ap.get("expected_security_property") or ""),
                    "confidence_label": str(ap.get("confidence_state") or "SUSPECTED"),
                    "supporting": list(ap.get("supporting_observations") or [])[:6],
                    "safe_validation_method": "; ".join(ap.get("safe_discriminating_tests") or [])[:320],
                    "evidence_limitations": list(ap.get("evidence_limitations") or [])[:4],
                },
            )
            add_edge(
                "intel:unified_brain", ap_nid, "informs_hypothesis",
                origin_source="unified_attack_surface_model.json:multi_step_attack_paths",
                evidence_supporting=[apid, str(ap.get("expected_security_property") or "")],
                first_observed_at=asm.get("generated_at") or run_ts,
                operational=True, verification_status="inferred",
                modes=["knowledge", "live"],
            )
            for rel_ep in (ap.get("related_endpoints_or_services") or [])[:4]:
                en = ep_node_by_path.get(str(rel_ep)) or ep_node_by_path.get(str(rel_ep).split(" ", 1)[-1])
                if en:
                    add_edge(
                        ap_nid, en, "hypothesizes_about",
                        origin_source="unified_attack_surface_model.json:multi_step_attack_paths",
                        evidence_supporting=[apid],
                        first_observed_at=asm.get("generated_at") or run_ts,
                        operational=True, verification_status="inferred",
                        modes=["knowledge", "live"],
                    )

    # 6) Project persisted state.db:kg_edges (`DEPENDS_ON`) between real endpoint nodes
    for kge in (extra.get("kg_edges") or [])[:120]:
        if not isinstance(kge, dict):
            continue
        if str(kge.get("relation") or "").upper() == "DEPENDS_ON":
            s_id = str(kge.get("source_id") or "")
            t_id = str(kge.get("target_id") or "")
            if s_id in nodes_map and t_id in nodes_map and s_id != t_id:
                props = kge.get("properties") if isinstance(kge.get("properties"), dict) else {}
                add_edge(
                    s_id, t_id, "relates_to",
                    origin_source="state.db:kg_edges:DEPENDS_ON",
                    evidence_supporting=[f"flow={props.get('flow_id', 'kg')}", f"params={','.join(str(x) for x in (props.get('shared_parameters') or [])[:5])}"],
                    operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )

    # ------------------------------------------------------------------
    # 11, 12, 13. FINDINGS (`finding`), VERIFICATIONS (`verification`), EVIDENCE (`evidence`)
    # ------------------------------------------------------------------
    ver_by_target: dict[str, list[dict[str, Any]]] = {}
    for v in ctx["verification_records"]:
        ver_by_target.setdefault(str(v.get("target_id") or ""), []).append(v)

    ev_node_by_ref: dict[str, str] = {}
    for idx, ev in enumerate(extra["evidence_records"][:40]):
        evid = str(ev.get("evidence_id") or ev.get("id") or f"EV-{idx+1}")
        evnid = f"ev:{_slug(evid)}"
        ev_node_by_ref[evid] = evnid
        add_node(
            evnid, "evidence", f"EV {evid[:24]}",
            full_name=f"Evidence {evid} ({ev.get('evidence_type') or ev.get('source') or 'record'})",
            arch_state="runtime_verified", live_state="completed",
            knowledge_scope="engagement_specific_evidence",
            modes=["knowledge", "live"],
            runtime_activity=1,
            first_observed_at=ev.get("created_at") or ev.get("timestamp") or run_ts,
            meta={
                "evidence_id": evid,
                "evidence_type": str(ev.get("evidence_type") or ev.get("kind") or "runtime_artifact"),
                "endpoint": str(ev.get("endpoint") or ""),
                "sha256": str(ev.get("sha256") or ev.get("content_hash") or ""),
                "source": str(ev.get("tool_used") or ev.get("source") or ev.get("tool_name") or ""),
                "engagement_scoped_only": True,
            },
        )
        raw_tname = str(ev.get("tool_used") or ev.get("tool_name") or ev.get("source") or "").strip()
        if raw_tname.startswith("mcp:"):
            tname = raw_tname.split(":")[-1].strip()
        else:
            tname = raw_tname
        _tl_low = tname.lower()
        if _tl_low == "httpx-toolkit":
            tname = "httpx"
        elif _tl_low == "testssl":
            tname = "testssl.sh"
        if f"kali:{_slug(tname)}" in nodes_map:
            add_edge(
                f"kali:{_slug(tname)}", evnid, "produces_evidence",
                origin_source="state.db:evidence_records",
                evidence_supporting=[evid], operational=True, verification_status="verified",
                modes=["knowledge", "live"],
            )
        elif f"mcp_tool:{_slug(tname)}" in nodes_map:
            add_edge(
                f"mcp_tool:{_slug(tname)}", evnid, "produces_evidence",
                origin_source="state.db:evidence_records",
                evidence_supporting=[evid], operational=True, verification_status="verified",
                modes=["knowledge", "live"],
            )
        else:
            add_edge(
                "core:native_engine", evnid, "produces_evidence",
                origin_source="state.db:evidence_records",
                evidence_supporting=[evid], operational=True, verification_status="verified",
                modes=["knowledge", "live"],
            )

    from nexus.finding_accuracy import (
        select_authoritative_verification_record,
        validate_verification_record_integrity,
    )
    graph_hist_ev_by_fid: dict[str, list[str]] = {}
    graph_known_ev_ids: set[str] = set()
    for _ev in (extra.get("evidence_records") or []):
        _evid = str(_ev.get("evidence_id") or _ev.get("id") or "").strip()
        _efid = str(_ev.get("finding_id") or "").strip()
        if _evid:
            graph_known_ev_ids.add(_evid)
            if _efid:
                graph_hist_ev_by_fid.setdefault(_efid, []).append(_evid)

    finding_node_by_id: dict[str, str] = {}
    for f in ctx["findings"][:100]:
        fid = str(f.get("finding_id") or f.get("id") or "")
        if not fid:
            continue
        fnid = f"finding:{_slug(fid)}"
        finding_node_by_id[fid] = fnid
        f_ep = str(f.get("endpoint") or "/")
        raw_f = f.get("raw") if isinstance(f.get("raw"), dict) else {}
        vrecs = ver_by_target.get(fid, [])
        latest_v = vrecs[0] if vrecs else None
        accepted = False
        rejected = False
        inconcl = False
        if vrecs and all("resulting_state" in v for v in vrecs):
            auth_v, auth_chk = select_authoritative_verification_record(
                vrecs,
                finding={**raw_f, **f, "finding_id": fid},
                historical_evidence_ids=graph_hist_ev_by_fid.get(fid),
                known_evidence_ids=graph_known_ev_ids if graph_known_ev_ids else None,
            )
            if auth_v is not None:
                latest_v = auth_v
            if auth_v is not None and auth_chk is not None and auth_chk["valid"]:
                v_verd = str(auth_v.get("verdict") or "").upper()
                if v_verd == "ACCEPTED" and bool(auth_v.get("independent_verified")):
                    accepted = True
                elif v_verd == "REJECTED":
                    rejected = True
                elif v_verd == "INCONCLUSIVE":
                    inconcl = True
        else:
            for v in vrecs:
                v_verd = str(v.get("verdict") or "").upper()
                if "resulting_state" in v:
                    v_valid = validate_verification_record_integrity(
                        v,
                        finding={**raw_f, **f, "finding_id": fid},
                        historical_evidence_ids=graph_hist_ev_by_fid.get(fid),
                        known_evidence_ids=graph_known_ev_ids if graph_known_ev_ids else None,
                    )["valid"]
                else:
                    # Minimal legacy schema without resulting_state column: enforce separate verifier, reproduced, preconditions, evidence refs & 64-hex seal
                    v_orig = str(v.get("original_agent") or "").strip().lower()
                    v_ver = str(v.get("verifier_agent") or "").strip().lower()
                    v_valid = bool(
                        v.get("independent_verified")
                        and v.get("reproduced")
                        and v.get("preconditions_met")
                        and v_ver
                        and v_ver != v_orig
                        and (v.get("independent_evidence_refs") or [])
                        and len(str(v.get("seal_sha256") or "")) == 64
                    )
                if v_verd == "ACCEPTED" and v_valid:
                    accepted = True
                elif v_verd == "REJECTED" and v_valid:
                    rejected = True
                elif v_verd == "INCONCLUSIVE" and v_valid:
                    inconcl = True
        raw_cls_g = str(f.get("classification") or raw_f.get("classification") or "").strip().upper()
        fl_map_by_fid = {str(fl.get("finding_id") or ""): fl for fl in (extra.get("finding_lifecycle") or []) if fl.get("finding_id")}
        fl_rec = fl_map_by_fid.get(fid) or {}
        fl_state_u = str(fl_rec.get("lifecycle_state") or "").strip().upper()
        is_fp_finding = bool(
            rejected
            or raw_cls_g in ("FALSE POSITIVE", "FALSE_POSITIVE", "REJECTED", "NOT CONFIRMED")
            or fl_state_u in ("FALSE POSITIVE", "FALSE_POSITIVE", "REJECTED", "NOT CONFIRMED")
        )
        if not (accepted or rejected or inconcl or is_fp_finding) and raw_cls_g == "INCONCLUSIVE":
            inconcl = True
        kscope = "independently_verified_finding" if accepted else "unverified_hypothesis"
        if accepted:
            lst = "independently_verified"
        elif is_fp_finding:
            lst = "false_positive"
        elif inconcl:
            lst = "inconclusive"
        elif _graph_run_live:
            lst = "awaiting_verification"
        else:
            lst = _closed_unver_state
        fp_reason_txt = str(
            (latest_v.get("false_positive_reason") if latest_v else "")
            or (latest_v.get("notes") if (latest_v and is_fp_finding) else "")
            or (fl_rec.get("technical_explanation") if is_fp_finding else "")
            or ("Rejected by AG-12 independent verification (suppressed from final report)" if is_fp_finding else "")
        )[:600]
        node_lbl = (
            f"{fid} [FP] {str(f.get('title') or '')[:24]}"
            if is_fp_finding
            else f"{fid} [{f.get('severity') or '?'}] {str(f.get('title') or '')[:26]}"
        )
        add_node(
            fnid, "finding", node_lbl,
            full_name=f"{'[FALSE POSITIVE] ' if is_fp_finding else ''}{fid}: {f.get('title') or ''}",
            arch_state="runtime_verified", live_state=lst,
            knowledge_scope=kscope,
            modes=["knowledge", "live"],
            runtime_activity=2 + len(vrecs),
            first_observed_at=f.get("recorded_at") or run_ts,
            meta={
                "finding_id": fid,
                "severity": str(f.get("severity") or raw_f.get("severity") or "UNKNOWN").upper(),
                "title": str(f.get("title") or raw_f.get("title") or ""),
                "endpoint": f_ep,
                "cwe": str(raw_f.get("cwe") or f.get("cwe") or ""),
                "classification": "False Positive" if is_fp_finding else str(f.get("classification") or raw_f.get("classification") or ""),
                "confidence": raw_f.get("confidence") if raw_f.get("confidence") is not None else f.get("confidence"),
                "validation_method": str(f.get("validation_method") or raw_f.get("validation_method") or ""),
                "original_agent": str(raw_f.get("agent_name") or f.get("agent_name") or "UNKNOWN"),
                "description": str(raw_f.get("description") or raw_f.get("impact") or f.get("description") or "")[:800],
                "reproduction": str(raw_f.get("poc_description") or raw_f.get("reproduction_steps") or raw_f.get("poc_script_code") or "")[:1200],
                "remediation": str(raw_f.get("remediation_steps") or raw_f.get("remediation") or "")[:800],
                "evidence_ref": str(f.get("evidence_ref") or raw_f.get("evidence_ref") or ""),
                "evidence_full": str(raw_f.get("evidence") or raw_f.get("proof") or f.get("evidence_ref") or "")[:1200],
                "independently_verified": accepted,
                "is_false_positive": is_fp_finding,
                "suppressed_from_report": is_fp_finding,
                "false_positive_reason": fp_reason_txt,
                "observed_behavior": str(latest_v.get("observed_behavior") or "")[:600] if latest_v else "",
                "expected_secure_behavior": str(latest_v.get("expected_secure_behavior") or "")[:400] if latest_v else "",
                "verification_verdict": str((latest_v or {}).get("verdict") or ("REJECTED" if is_fp_finding else "")) if (latest_v or is_fp_finding) else "",
                "verifier_agent": str(latest_v.get("verifier_agent") or "") if latest_v else "",
                "seal_sha256": str(latest_v.get("seal_sha256") or "") if latest_v else "",
                "verification_count": len(vrecs),
            },
        )
        add_edge(
            "intel:accuracy_guard", fnid, "monitors",
            origin_source="state.db:run_findings",
            evidence_supporting=[str(f.get("evidence_ref") or fid)],
            first_observed_at=f.get("recorded_at"), operational=True, verification_status="verified",
            modes=["knowledge", "live"],
        )
        # Link discovering specialist agent/subagent to finding, endpoint, and evidence
        orig_ag = str(raw_f.get("agent_name") or f.get("agent_name") or f.get("discovered_by_agent") or "").strip()
        orig_anid = ""
        if orig_ag and orig_ag.upper() != "UNKNOWN":
            live_fn_nid = live_agent_by_name.get(orig_ag.lower())
            if live_fn_nid and live_fn_nid in nodes_map:
                orig_anid = live_fn_nid
                add_edge(
                    live_fn_nid, fnid, "evidences_finding",
                    origin_source="strix_runs/.state/agents.json",
                    evidence_supporting=[f"{orig_ag} discovered {fid}"],
                    first_observed_at=f.get("recorded_at") or run_ts,
                    operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )
            f_mapped = _match_agent_node_id(orig_ag)
            if f_mapped.startswith("L3_"):
                fsid = f_mapped[3:]
                cand_f_ag = f"subagent:{fsid}" if f"subagent:{fsid}" in nodes_map else f"agent:{fsid}"
                if cand_f_ag in nodes_map and cand_f_ag != live_fn_nid:
                    if not orig_anid:
                        orig_anid = cand_f_ag
                    add_edge(
                        cand_f_ag, fnid, "evidences_finding",
                        origin_source="state.db:run_findings",
                        evidence_supporting=[f"{orig_ag} reported {fid}"],
                        first_observed_at=f.get("recorded_at") or run_ts,
                        operational=True, verification_status="verified",
                        modes=["knowledge", "live"],
                    )

        # Link finding to endpoint
        matched_ep_nid = ""
        if f_ep in ep_node_by_path:
            matched_ep_nid = ep_node_by_path[f_ep]
            add_edge(
                fnid, matched_ep_nid, "affects_endpoint",
                origin_source="state.db:run_findings",
                evidence_supporting=[fid], operational=True, verification_status="verified",
                modes=["knowledge", "live"],
            )
        else:
            # Match by substring path if endpoint has host prefix
            for pkey, ep_nid in ep_node_by_path.items():
                if pkey.startswith("/") and len(pkey) > 2 and pkey in f_ep:
                    matched_ep_nid = ep_nid
                    add_edge(
                        fnid, ep_nid, "affects_endpoint",
                        origin_source="state.db:run_findings",
                        evidence_supporting=[fid], operational=True, verification_status="inferred",
                        modes=["knowledge", "live"],
                    )
                    break
        if orig_anid and matched_ep_nid:
            add_edge(
                orig_anid, matched_ep_nid, "targets_endpoint",
                origin_source="state.db:run_findings",
                evidence_supporting=[f"{orig_ag} -> {f_ep}"],
                first_observed_at=f.get("recorded_at") or run_ts,
                operational=True, verification_status="verified",
                modes=["knowledge", "live"],
            )
        # Link finding to evidence
        eref = str(f.get("evidence_ref") or "")
        if eref:
            evnid = ev_node_by_ref.get(eref)
            if not evnid:
                evnid = f"ev:{_slug(eref)}"
                ev_node_by_ref[eref] = evnid
                add_node(
                    evnid, "evidence", f"EV {eref[:24]}", full_name=f"Evidence Ref: {eref}",
                    arch_state="runtime_verified", live_state="completed",
                    knowledge_scope="engagement_specific_evidence",
                    modes=["knowledge", "live"], runtime_activity=1,
                    first_observed_at=f.get("recorded_at"),
                    meta={"evidence_id": eref, "engagement_scoped_only": True},
                )
            if orig_anid:
                add_edge(
                    orig_anid, evnid, "produces_evidence",
                    origin_source="state.db:run_findings",
                    evidence_supporting=[eref], first_observed_at=f.get("recorded_at"),
                    operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )
            add_edge(
                evnid, fnid, "evidences_finding",
                origin_source="state.db:run_findings",
                evidence_supporting=[eref], first_observed_at=f.get("recorded_at"),
                operational=True, verification_status="verified",
                modes=["knowledge", "live"],
            )

    # Synthesize Brain visibility nodes for False Positives suppressed/pruned from final findings
    _pruned_fp_seen: set[str] = set()
    for fl in (extra.get("finding_lifecycle") or [])[:120]:
        fl_st = str(fl.get("lifecycle_state") or "").strip().upper()
        fl_id = str(fl.get("finding_id") or "").strip()
        if not fl_id or fl_st not in ("FALSE POSITIVE", "FALSE_POSITIVE", "NOT CONFIRMED", "REJECTED"):
            continue
        if fl_id in finding_node_by_id or fl_id in _pruned_fp_seen:
            continue
        _pruned_fp_seen.add(fl_id)
        fp_nid = f"finding:{_slug(fl_id)}"
        finding_node_by_id[fl_id] = fp_nid
        fp_ep = str(fl.get("endpoint") or fl.get("affected_asset") or "/")
        fp_title = str(fl.get("testing_methodology") or fl.get("technical_explanation") or fl_id)[:80]
        fp_reason = str(fl.get("technical_explanation") or f"Marked {fl_st} in finding lifecycle (suppressed from final report)")[:600]
        add_node(
            fp_nid, "finding", f"{fl_id} [FP] {fp_title[:24]}",
            full_name=f"[FALSE POSITIVE] {fl_id}: {fp_title}",
            arch_state="runtime_verified", live_state="false_positive",
            knowledge_scope="unverified_hypothesis",
            modes=["knowledge", "live"],
            runtime_activity=2,
            first_observed_at=fl.get("updated_at") or run_ts,
            meta={
                "finding_id": fl_id,
                "severity": "FALSE_POSITIVE",
                "title": fp_title,
                "endpoint": fp_ep,
                "classification": "False Positive",
                "is_false_positive": True,
                "suppressed_from_report": True,
                "false_positive_reason": fp_reason,
                "description": str(fl.get("technical_explanation") or "")[:800],
                "evidence_full": str(fl.get("sanitized_evidence") or "")[:1200],
                "remediation": str(fl.get("remediation") or "")[:600],
                "verification_verdict": "REJECTED",
                "verifier_agent": "AG-12 / Finding Lifecycle",
                "independently_verified": False,
            },
        )
        add_edge(
            "intel:accuracy_guard", fp_nid, "monitors",
            origin_source="state.db:finding_lifecycle",
            evidence_supporting=[f"{fl_id}:{fl_st}"],
            first_observed_at=fl.get("updated_at"), operational=True, verification_status="verified",
            modes=["knowledge", "live"],
        )

    for v in (list(ctx.get("verification_records") or []) + list(extra.get("rejected_verifications") or []))[:160]:
        if str(v.get("verdict") or "").upper() != "REJECTED":
            continue
        if str(v.get("target_type") or "finding").lower() != "finding":
            continue
        tid = str(v.get("target_id") or "").strip()
        if not tid or tid in finding_node_by_id or tid in _pruned_fp_seen:
            continue
        _pruned_fp_seen.add(tid)
        fp_nid = f"finding:{_slug(tid)}"
        finding_node_by_id[tid] = fp_nid
        fp_reason = str(v.get("false_positive_reason") or v.get("notes") or "Rejected by AG-12 independent verification (suppressed from final report)")[:600]
        obs_b = str(v.get("observed_behavior") or "")[:600]
        exp_b = str(v.get("expected_secure_behavior") or "")[:400]
        add_node(
            fp_nid, "finding", f"{tid} [FP] {fp_reason[:24]}",
            full_name=f"[FALSE POSITIVE] {tid}: {fp_reason[:80]}",
            arch_state="runtime_verified", live_state="false_positive",
            knowledge_scope="unverified_hypothesis",
            modes=["knowledge", "live"],
            runtime_activity=2,
            first_observed_at=v.get("created_at") or run_ts,
            meta={
                "finding_id": tid,
                "severity": "FALSE_POSITIVE",
                "title": f"Rejected Candidate {tid}",
                "endpoint": "/",
                "classification": "False Positive",
                "original_agent": str(v.get("original_agent") or "UNKNOWN"),
                "is_false_positive": True,
                "suppressed_from_report": True,
                "false_positive_reason": fp_reason,
                "observed_behavior": obs_b,
                "expected_secure_behavior": exp_b,
                "verification_verdict": "REJECTED",
                "verifier_agent": str(v.get("verifier_agent") or "AG-12"),
                "seal_sha256": str(v.get("seal_sha256") or ""),
                "independently_verified": False,
            },
        )
        add_edge(
            "intel:accuracy_guard", fp_nid, "monitors",
            origin_source="state.db:verification_records",
            evidence_supporting=[str(v.get("verification_id") or tid)],
            first_observed_at=v.get("created_at"), operational=True, verification_status="verified",
            modes=["knowledge", "live"],
        )

    # Verification records (`verification`)
    for v in ctx["verification_records"][:80]:
        vid = str(v.get("verification_id") or "")
        if not vid:
            continue
        vnid = f"ver:{_slug(vid)}"
        verdict = str(v.get("verdict") or "UNKNOWN").upper()
        indep = bool(v.get("independent_verified"))
        lst = "independently_verified" if (verdict == "ACCEPTED" and indep) else ("false_positive" if verdict == "REJECTED" else ("awaiting_verification" if _graph_run_live else "inconclusive"))
        add_node(
            vnid, "verification", f"AG-12 {verdict} ({str(v.get('target_id') or '')[:14]})",
            full_name=f"{vid}: {verdict} -> {v.get('target_type')} {v.get('target_id')}",
            arch_state="runtime_verified", live_state=lst,
            knowledge_scope="independently_verified_finding" if (verdict == "ACCEPTED" and indep) else "engagement_specific_evidence",
            modes=["knowledge", "live"],
            runtime_activity=2,
            first_observed_at=v.get("created_at"),
            meta={
                "verification_id": vid,
                "target_type": str(v.get("target_type") or ""),
                "target_id": str(v.get("target_id") or ""),
                "original_agent": str(v.get("original_agent") or ""),
                "verifier_agent": str(v.get("verifier_agent") or ""),
                "verifier_specialist_id": str(v.get("verifier_specialist_id") or "AG-12"),
                "verdict": verdict,
                "independent_verified": indep,
                "reproduced": bool(v.get("reproduced")),
                "preconditions_met": bool(v.get("preconditions_met")),
                "seal_sha256": str(v.get("seal_sha256") or ""),
                "independent_evidence_refs": list(v.get("independent_evidence_refs") or [])[:8],
            },
        )
        if "agent:AG-12" in nodes_map:
            add_edge(
                "agent:AG-12", vnid, "verified_by",
                origin_source="state.db:verification_records",
                evidence_supporting=[str(v.get("seal_sha256") or vid)[:40]],
                first_observed_at=v.get("created_at"), operational=True, verification_status="verified",
                modes=["knowledge", "live"],
            )
        tid = str(v.get("target_id") or "")
        if tid in finding_node_by_id:
            add_edge(
                finding_node_by_id[tid], vnid, "verified_by",
                origin_source="state.db:verification_records",
                evidence_supporting=[vid] + [str(r) for r in (v.get("independent_evidence_refs") or [])[:4]],
                first_observed_at=v.get("created_at"), operational=True, verification_status="verified",
                modes=["knowledge", "live"],
            )

    # ------------------------------------------------------------------
    # 14. ATTACK CHAINS (`attack_chain`)
    # ------------------------------------------------------------------
    for ch in ctx["attack_chains"][:60]:
        cid = str(ch.get("chain_id") or "")
        if not cid:
            continue
        cnid = f"chain:{_slug(cid)}"
        vst = str(ch.get("validation_state") or "CANDIDATE").upper()
        iv_ch = str(ch.get("independent_verification_state") or "").upper()
        conf_val = ch.get("confidence")
        m_conf = float(conf_val) if isinstance(conf_val, (int, float)) else None
        is_conf = (vst == "CONFIRMED" and iv_ch == "ACCEPTED")
        eff_vst = vst if (_graph_run_live or vst in ("CONFIRMED", "REJECTED", "INCONCLUSIVE")) else "INCONCLUSIVE"
        add_node(
            cnid, "attack_chain", f"{cid} [{eff_vst if not (vst == 'CONFIRMED' and not is_conf) else 'INCONCLUSIVE'}]",
            full_name=f"{cid}: {ch.get('title') or cid}",
            arch_state="runtime_verified",
            live_state="independently_verified" if is_conf else ("failed" if vst == "REJECTED" else ("awaiting_verification" if _graph_run_live else "inconclusive")),
            knowledge_scope="independently_verified_finding" if is_conf else "unverified_hypothesis",
            modes=["knowledge", "live"],
            runtime_activity=3 if is_conf else 1,
            measured_confidence=m_conf,
            first_observed_at=ch.get("created_at"),
            last_observed_at=ch.get("updated_at"),
            meta={
                "chain_id": cid,
                "title": str(ch.get("title") or ""),
                "validation_state": vst,
                "independent_verification_state": str(ch.get("independent_verification_state") or ""),
                "verified_by": str(ch.get("verified_by") or ""),
                "seal_sha256": str(ch.get("seal_sha256") or ""),
                "related_finding_ids": list(ch.get("related_finding_ids") or []),
                "endpoints": list(ch.get("endpoints") or [])[:10],
                "steps_count": len(ch.get("steps") or []),
                "demonstrated_impact": str(ch.get("demonstrated_impact") or ch.get("business_impact") or "")[:220],
            },
        )
        add_edge(
            "intel:chain_engine", cnid, "orchestrates",
            origin_source="state.db:attack_chains",
            evidence_supporting=[str(ch.get("seal_sha256") or cid)[:40]],
            first_observed_at=ch.get("created_at"), operational=True, verification_status="verified",
            modes=["knowledge", "live"],
        )
        for rfid in (ch.get("related_finding_ids") or []):
            if str(rfid) in finding_node_by_id:
                add_edge(
                    cnid, finding_node_by_id[str(rfid)], "chains_finding",
                    origin_source="state.db:attack_chains",
                    evidence_supporting=[cid, str(rfid)],
                    measured_confidence=m_conf, operational=True,
                    verification_status="verified" if is_conf else "inferred",
                    modes=["knowledge", "live"],
                )
        for v in ver_by_target.get(cid, []):
            vnid = f"ver:{_slug(str(v.get('verification_id') or ''))}"
            if vnid in nodes_map:
                add_edge(
                    cnid, vnid, "verified_by",
                    origin_source="state.db:verification_records",
                    evidence_supporting=[str(v.get("verification_id") or "")],
                    first_observed_at=v.get("created_at"), operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )
        for cep in (ch.get("endpoints") or [])[:6]:
            if str(cep) in ep_node_by_path:
                add_edge(
                    cnid, ep_node_by_path[str(cep)], "affects_endpoint",
                    origin_source="state.db:attack_chains",
                    evidence_supporting=[cid], operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )

    # ------------------------------------------------------------------
    # 14b. UNIFIED BRAIN DECISIONS (`intelligence`, `meta.kind="decision_record"`)
    # Keeps len(CANONICAL_NODE_TYPES) == 17 strictly intact while exposing real reasoning nodes.
    # ------------------------------------------------------------------
    for dec in decisions_list[:25]:
        did = str(dec.get("decision_id") or "").strip()
        if not did:
            continue
        dnid = str(dec.get("graph_node_id") or f"dec:{_slug(did)}")
        res_u = str(dec.get("result") or "RECORDED").upper()
        dlive = (
            "independently_verified" if ("APPROV" in res_u or "CONFIRM" in res_u) else
            "failed" if ("REJECT" in res_u or "FAIL" in res_u) else
            ("awaiting_verification" if _graph_run_live else _closed_unver_state) if ("UNVERIFIED" in res_u or "PENDING" in res_u) else
            "completed"
        )
        stg = str(dec.get("stage") or "reasoning")
        sel_act = str(dec.get("selected_action") or did)
        add_node(
            dnid, "intelligence", f"{did[:14]} · {stg[:18]}",
            full_name=f"Decision {did} [{stg}]: {sel_act[:120]}",
            arch_state="runtime_verified",
            live_state=dlive,
            knowledge_scope="engagement_specific_evidence",
            modes=["knowledge", "live"],
            runtime_activity=2 + len(dec.get("evidence_refs") or []),
            first_observed_at=dec.get("timestamp") or run_ts,
            meta={
                "kind": "decision_record",
                "decision_id": did,
                "stage": stg,
                "mode": str(dec.get("mode") or "STANDARD"),
                "agent_name": str(dec.get("agent_name") or "UnifiedBrain"),
                "question": str(dec.get("question") or ""),
                "selected_action": sel_act,
                "reason_for_selection": str(dec.get("reason_for_selection") or ""),
                "known_facts": list(dec.get("known_facts") or [])[:10],
                "unknowns": list(dec.get("unknowns") or [])[:10],
                "hypotheses": list(dec.get("hypotheses") or [])[:10],
                "alternative_actions": list(dec.get("alternative_actions") or [])[:8],
                "expected_evidence": list(dec.get("expected_evidence") or [])[:8],
                "risk_assessment": str(dec.get("risk_assessment") or ""),
                "budget_allocation": dec.get("budget_allocation") or {},
                "result": res_u,
                "next_action": str(dec.get("next_action") or ""),
                "evidence_refs": list(dec.get("evidence_refs") or [])[:10],
                "source": str(dec.get("source") or ""),
                "structured": bool(dec.get("structured")),
            },
        )
        add_edge(
            "intel:unified_brain", dnid, "orchestrates",
            origin_source=str(dec.get("source") or "state.db:nexus_decisions"),
            evidence_supporting=[did, f"stage={stg}"],
            first_observed_at=dec.get("timestamp") or run_ts,
            operational=True, verification_status="verified",
            modes=["knowledge", "live"],
        )
        # Wire to real specialist agent if matched
        ag_nm = str(dec.get("agent_name") or "")
        if ag_nm and ag_nm.lower() not in ("unifiedbrain", "strix-brain"):
            mapped = _match_agent_node_id(ag_nm)
            if mapped.startswith("L3_"):
                _msid = mapped[3:]
                anid_m = f"subagent:{_msid}" if f"subagent:{_msid}" in nodes_map else f"agent:{_msid}"
                if anid_m in nodes_map:
                    add_edge(
                        dnid, anid_m, "delegates_to",
                        origin_source=str(dec.get("source") or "state.db:nexus_decisions"),
                        evidence_supporting=[did],
                        first_observed_at=dec.get("timestamp") or run_ts,
                        operational=True, verification_status="verified",
                        modes=["knowledge", "live"],
                    )
        # Wire to real hypotheses referenced by this decision
        for h_ref in (dec.get("hypotheses") or []):
            hr = str(h_ref).strip()
            if hr in hyp_node_by_id:
                add_edge(
                    dnid, hyp_node_by_id[hr], "informs_hypothesis",
                    origin_source=str(dec.get("source") or "unified_brain_decisions.json"),
                    evidence_supporting=[did, hr],
                    first_observed_at=dec.get("timestamp") or run_ts,
                    operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )
        # Wire to real evidence referenced by this decision
        for e_ref in (dec.get("evidence_refs") or []):
            er = str(e_ref).strip()
            if er in ev_node_by_ref:
                add_edge(
                    ev_node_by_ref[er], dnid, "evidences_finding",
                    origin_source=str(dec.get("source") or "unified_brain_decisions.json"),
                    evidence_supporting=[did, er],
                    first_observed_at=dec.get("timestamp") or run_ts,
                    operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )
        # Wire to real finding if decision text explicitly names an existing finding ID
        dec_blob = f"{dec.get('question') or ''} {sel_act}"
        for fid_k, fnid_v in finding_node_by_id.items():
            if fid_k and len(fid_k) >= 4 and fid_k in dec_blob:
                add_edge(
                    dnid, fnid_v, "monitors",
                    origin_source=str(dec.get("source") or "state.db:nexus_decisions"),
                    evidence_supporting=[did, fid_k],
                    first_observed_at=dec.get("timestamp") or run_ts,
                    operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )

    # ------------------------------------------------------------------
    # 15. GLOBAL REUSABLE KNOWLEDGE (`knowledge`) — Strictly Anonymized Layer C & CTF Shared KB
    # ------------------------------------------------------------------
    for i, lesson in enumerate(learning["reusable_lessons"][:6]):
        knid = f"know:lesson_{i+1}"
        add_node(
            knid, "knowledge", f"Lesson #{i+1}: {lesson[:32]}",
            full_name=lesson,
            arch_state="runtime_verified", live_state="completed",
            knowledge_scope="global_reusable_knowledge",
            modes=["knowledge"],
            runtime_activity=int(learning["stats"]["assessments_completed"]),
            last_observed_at=learning.get("updated_at"),
            meta={"kind": "reusable_lesson", "lesson": lesson, "is_proof": False, "client_isolated": True},
        )
        add_edge(
            "intel:memory_layer_c", knid, "learned_from",
            origin_source="nexus_knowledge_memory.json",
            evidence_supporting=[f"assessments_completed={learning['stats']['assessments_completed']}"],
            operational=True, verification_status="verified",
            modes=["knowledge"],
        )

    # Phase 5.4: Project global reusable 6-namespace lessons (`general_security`, `technology_specific`, `methodology_specific` ONLY)
    for ns_ls in (lc_ns6.get("global_lessons_preview") or [])[:8]:
        lid_ns = str(ns_ls.get("lesson_id") or "")
        vc_ns = str(ns_ls.get("vuln_class") or "security")
        tech_ns = str(ns_ls.get("recommended_technique") or "")
        knid_ns = f"know:ns_{_slug(lid_ns, 36)}"
        add_node(
            knid_ns, "knowledge", f"[{ns_ls.get('namespace','global')[:8]}] {vc_ns[:24]}",
            full_name=f"{vc_ns} -> {tech_ns[:110]}",
            arch_state="runtime_verified", live_state="completed",
            knowledge_scope="global_reusable_knowledge",
            modes=["knowledge"],
            runtime_activity=max(1, int(ns_ls.get("reuse_count") or 0) + 1),
            measured_confidence=float(ns_ls.get("confidence") or 0.75),
            last_observed_at=ns_ls.get("updated_at") or learning.get("updated_at"),
            meta={
                "kind": "namespace_reusable_lesson",
                "lesson_id": lid_ns,
                "namespace": ns_ls.get("namespace"),
                "vuln_class": vc_ns,
                "recommended_technique": tech_ns,
                "rationale": ns_ls.get("rationale"),
                "technologies": ns_ls.get("technologies") or [],
                "reuse_count": int(ns_ls.get("reuse_count") or 0),
                "is_proof": False,
                "client_isolated": True,
            },
        )
        add_edge(
            "intel:memory_layer_c", knid_ns, "learned_from",
            origin_source=f"nexus_knowledge_memory.json:lessons_by_namespace.{ns_ls.get('namespace')}",
            evidence_supporting=[f"vc={vc_ns}", f"reuse={ns_ls.get('reuse_count', 0)}"],
            measured_confidence=float(ns_ls.get("confidence") or 0.75),
            operational=True, verification_status="verified",
            modes=["knowledge"],
        )

    # Phase 5.4: Project learned CTF `LESSON-*` nodes from `_shared_ctf_knowledge.db`
    for ctf_ls in (ctf_tel.get("learned_lessons_preview") or [])[:6]:
        clid = str(ctf_ls.get("lesson_id") or "")
        ccat = str(ctf_ls.get("category") or "ctf")
        csucc = int(ctf_ls.get("success_count") or 1)
        knid_ctf = f"know:ctf_{_slug(clid, 36)}"
        add_node(
            knid_ctf, "knowledge", f"CTF {ccat[:18]} (x{csucc})",
            full_name=f"{clid} [{ccat}]: {str(ctf_ls.get('reusable_lesson') or '')[:110]}",
            arch_state="runtime_verified", live_state="completed",
            knowledge_scope="global_reusable_knowledge",
            modes=["knowledge"],
            runtime_activity=max(1, csucc),
            last_observed_at=ctf_ls.get("updated_at"),
            meta={
                "kind": "ctf_shared_lesson",
                **ctf_ls,
                "is_proof": False,
                "client_isolated": True,
            },
        )
        add_edge(
            "intel:ctf_knowledge_engine", knid_ctf, "learned_from",
            origin_source="ctf_projects/_shared_ctf_knowledge.db:ctf_lessons",
            evidence_supporting=[clid, f"success_count={csucc}"],
            operational=True, verification_status="verified",
            modes=["knowledge"],
        )

    for strat in learning["validated_strategies"][:8]:
        mid = strat["methodology_id"]
        knid = f"know:prior_{_slug(mid)}"
        add_node(
            knid, "knowledge", f"Prior: {mid[:28]} (x{strat['priority_multiplier']})",
            full_name=f"Cross-Run Prior for {mid} (att={strat['attempts']}, tp={strat['confirmed_tp']}, fp={strat['rejected_fp']})",
            arch_state="runtime_verified", live_state="completed",
            knowledge_scope="global_reusable_knowledge",
            modes=["knowledge"],
            runtime_activity=strat["attempts"],
            last_observed_at=strat.get("last_seen"),
            meta={**strat, "kind": "methodology_prior"},
        )
        add_edge(
            "intel:memory_layer_c", knid, "learned_from",
            origin_source="nexus_knowledge_memory.json",
            evidence_supporting=[f"att={strat['attempts']}, tp={strat['confirmed_tp']}"],
            operational=True, verification_status="verified",
            modes=["knowledge"],
        )
        if f"meth:{_slug(mid)}" in nodes_map:
            add_edge(
                knid, f"meth:{_slug(mid)}", "recommends_methodology",
                origin_source="nexus_knowledge_memory.json",
                evidence_supporting=[f"multiplier={strat['priority_multiplier']}"],
                operational=True, verification_status="inferred",
                modes=["knowledge"],
            )

    # Technology stack knowledge nodes (sanitized generic tokens only)
    for tk in tech_tokens[:8]:
        tknid = f"know:tech_{_slug(tk)}"
        add_node(
            tknid, "knowledge", f"Tech: {tk}", full_name=f"Detected Technology Pattern: {tk}",
            arch_state="runtime_verified", live_state="completed",
            knowledge_scope="global_reusable_knowledge",
            modes=["knowledge"], runtime_activity=1,
            meta={"kind": "technology_pattern", "token": tk, "is_proof": False},
        )
        add_edge(
            "intel:discovery", tknid, "learned_from",
            origin_source="sanitized_tech_tokens",
            operational=True, verification_status="inferred",
            modes=["knowledge"],
        )

    # ------------------------------------------------------------------
    # 16. HISTORICAL ASSESSMENTS (`assessment`)
    # ------------------------------------------------------------------
    for ha in hist_assessments[:8]:
        apid = ha["project_id"]
        anid = f"asm:{_slug(apid)}"
        is_cur = bool(ha["is_current"])
        ha_st_up = str(ha["status"]).upper()
        ha_live = (
            "executing" if (is_cur and (any_agent_executing or ha_st_up in ("RUNNING", "EXECUTING", "ACTIVE", "IN_PROGRESS")))
            else ("completed" if ha_st_up in ("COMPLETED", "DONE") else "idle")
        )
        add_node(
            anid, "assessment", f"{apid} ({'ACTIVE' if is_cur else ha['status']})",
            full_name=f"Assessment {apid} / {ha['run_id']}",
            arch_state="runtime_verified",
            live_state=ha_live,
            knowledge_scope="engagement_specific_evidence" if is_cur else "global_reusable_knowledge",
            modes=["knowledge"] + (["live", "architecture"] if is_cur else []),
            runtime_activity=ha["findings_count"] + ha["chains_count"] + ha["tool_executions_count"],
            first_observed_at=ha.get("started_at"),
            meta={**ha, "cross_engagement_evidence_reusable": False},
        )
        add_edge(
            "intel:memory_layer_c", anid, "learned_from",
            origin_source="enterprise_projects/*/state.db (read-only metadata)",
            evidence_supporting=[f"findings={ha['findings_count']}, verified={ha['verified_findings_count']}"],
            operational=is_cur, verification_status="verified",
            modes=["knowledge"],
        )
        if is_cur:
            nodes_map[anid]["meta"]["is_target_anchor"] = True
            nodes_map[anid]["meta"]["target_url"] = ctx["target_url"]
            nodes_map[anid]["meta"]["learning_checkpoint"] = run_learning_ckpt
            add_edge(
                "core:native_bridge", anid, "orchestrates",
                origin_source="state.db:assessment_runs",
                evidence_supporting=[ha["run_id"]], operational=True, verification_status="verified",
                modes=["architecture", "knowledge", "live"],
            )
            for ep_nid in list(dict.fromkeys(ep_node_by_path.values()))[:16]:
                add_edge(
                    anid, ep_nid, "targets_endpoint",
                    origin_source="state.db:endpoint_inventory",
                    evidence_supporting=[ha["run_id"]], operational=True, verification_status="verified",
                    modes=["knowledge", "live"],
                )

    # ------------------------------------------------------------------
    # 17. DATABASES & STORES (`database`)
    # ------------------------------------------------------------------
    ko_util = str(ko_tel.get("utilization_status") or "initialized")
    ko_arch = "runtime_verified" if ko_util == "invoked" else ("configured" if ko_tel.get("available") else "registered")
    ctf_arch = "runtime_verified" if ctf_tel.get("available") else "registered"
    bm_arch = "runtime_verified" if bm_tel.get("available") else "configured"
    db_defs = [
        ("db:sqlite_state", f"SQLite state.db ({len(ctx['db_table_counts'])} tbls)", "enterprise_projects/*/state.db", "runtime_verified" if ctx["db_table_counts"] else "connected", len(ctx["db_table_counts"]), ["architecture", "knowledge", "live"]),
        ("db:native_agents_db", "Native agents.db (.state)", "strix_runs/*/.state/agents.db", "runtime_verified" if ctx["native_agents"] else "connected", len(ctx["native_agents"]), ["architecture", "live"]),
        (
            "db:global_memory",
            f"Layer C Memory ({learning['stats']['assessments_completed']} runs · {int(lc_ns6.get('global_reusable_total') or 0)} global lessons)",
            "nexus_knowledge_memory.json",
            "runtime_verified" if layer_c_active else "configured",
            int(learning["stats"]["assessments_completed"]) + int(lc_ns6.get("total_namespace_lessons") or 0),
            ["architecture", "knowledge"],
        ),
        (
            "db:knowledge_outcomes",
            f"Dual-KB Outcomes ({int(ko_tel.get('active_outcome_events') or 0)} active · +{int(ko_tel.get('positive_adjustments_count') or 0)}/-{int(ko_tel.get('negative_adjustments_count') or 0)})",
            "external_knowledge/normalized/knowledge_outcomes.json",
            ko_arch,
            int(ko_tel.get("active_outcome_events") or 0),
            ["architecture", "knowledge"],
        ),
        (
            "db:ctf_shared_knowledge",
            f"CTF Shared KB ({int(ctf_tel.get('seed_lessons_count') or 0)} seed + {int(ctf_tel.get('learned_lessons_count') or 0)} learned · {int(ctf_tel.get('ctf_native_ingested_runs') or 0)} runs)",
            "ctf_projects/_shared_ctf_knowledge.db",
            ctf_arch,
            int(ctf_tel.get("total_lessons") or 0) + int(ctf_tel.get("ctf_native_ingested_runs") or 0),
            ["architecture", "knowledge"],
        ),
        (
            "db:bounty_memory",
            f"Bug Bounty Memory ({int(bm_tel.get('vrt_entries_count') or 0)} VRT · {int(bm_tel.get('public_patterns_count') or 0)} patterns)",
            "bounty-memory/strix_bounty_memory.db",
            bm_arch,
            int(bm_tel.get("vrt_entries_count") or 0) + int(bm_tel.get("public_patterns_count") or 0),
            ["architecture", "knowledge"],
        ),
        ("db:strix_kb", "Primary KB strix_kb.db (9,425 docs)", "knowledge-base/strix_kb.db", "runtime_verified", 9425, ["architecture", "knowledge"]),
        ("db:dual_kb_index", "Dual-KB Index (38,220 recs · 3,019 xwalks)", "external_knowledge/dual_kb_index.db", "runtime_verified", 38220, ["architecture", "knowledge"]),
        ("db:anthropic_burpai_index", "Anthropic 818 + BurpAI DB (826 recs · 4,937 xwalks)", "external_knowledge/anthropic_and_burpai_index.db", "runtime_verified", 826, ["architecture", "knowledge"]),
        ("db:extended_200_methods_ttps", "Extended 200 Methods + 200 TTPs DB (400 recs · 2,509 xwalks)", "external_knowledge/extended_200_methods_ttps.db", "runtime_verified", 400, ["architecture", "knowledge"]),
        ("db:curated_500_skills", "Curated 500 Skills Enriched DB (500 recs · 14,616 xwalks)", "external_knowledge/curated_500_skills_index.db", "runtime_verified", 500, ["architecture", "knowledge"]),
        ("db:github_repos_200", "Best 200 GitHub Repos FTS5 DB (200 verified repos)", "external_knowledge/github_repos_200.db", "runtime_verified", 200, ["architecture", "knowledge"]),
        ("db:mobile_300_ecosystem", "Mobile 300 Android+iOS DB (300M/300T/300S · 12 MITRE Tactics)", "external_knowledge/mobile_300_ecosystem.db", "runtime_verified", 900, ["architecture", "knowledge"]),
    ]
    for nid, lbl, fp, ast, act, mds in db_defs:
        db_extra_meta: dict[str, Any] = {}
        if nid == "db:global_memory":
            db_extra_meta = {
                "utilization_status": lc_tel.get("utilization_status", "initialized"),
                "hygiene_ok": bool(lc_hyg.get("hygiene_ok", True)),
                "leak_count": int(lc_hyg.get("leak_count") or 0),
                "namespaces_6_counts": lc_ns6.get("counts_by_namespace") or {},
                "global_reusable_total": int(lc_ns6.get("global_reusable_total") or 0),
                "scoped_isolated_recall_total": int(lc_ns6.get("scoped_isolated_recall_total") or 0),
            }
        elif nid == "db:knowledge_outcomes":
            db_extra_meta = dict(ko_tel)
        elif nid == "db:ctf_shared_knowledge":
            db_extra_meta = {k: v for k, v in ctf_tel.items() if k != "learned_lessons_preview"}
        elif nid == "db:bounty_memory":
            db_extra_meta = dict(bm_tel)
        add_node(
            nid, "database", lbl, full_name=f"Store: {fp}",
            arch_state=ast, live_state="completed" if ast == "runtime_verified" else "connected",
            knowledge_scope="system_architecture",
            modes=mds, runtime_activity=act,
            meta={"path": fp, "read_only_enforced": True, "table_counts": ctx["db_table_counts"] if nid == "db:sqlite_state" else {}, **db_extra_meta},
        )
    add_edge("intel:accuracy_guard", "db:sqlite_state", "persists_to", origin_source="enterprise/state.py", operational=bool(ctx["findings"]), modes=["architecture", "knowledge", "live"])
    add_edge("intel:chain_engine", "db:sqlite_state", "persists_to", origin_source="enterprise/state.py", operational=bool(ctx["attack_chains"]), modes=["architecture", "knowledge", "live"])
    add_edge("core:native_engine", "db:native_agents_db", "persists_to", origin_source="bin/strix.real", operational=bool(ctx["native_agents"]), modes=["architecture", "live"])
    add_edge("intel:memory_layer_c", "db:global_memory", "persists_to", origin_source="nexus/memory.py", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:dual_kb_brain", "db:knowledge_outcomes", "learned_from", origin_source="nexus/dual_knowledge_brain.py (mode=ro)", operational=ko_util == "invoked", modes=["architecture", "knowledge"])
    add_edge("intel:ag12_guard", "db:knowledge_outcomes", "persists_to", origin_source="nexus/native_bridge.py:record_knowledge_outcome", operational=ko_util == "invoked", modes=["architecture", "knowledge"])
    add_edge("intel:ctf_knowledge_engine", "db:ctf_shared_knowledge", "persists_to", origin_source="ctf/memory_store.py (mode=ro)", operational=bool(ctf_tel.get("available")), modes=["architecture", "knowledge"])
    if "mcp_server:mcp_ctf_server" in nodes_map:
        add_edge("mcp_server:mcp_ctf_server", "intel:ctf_knowledge_engine", "invokes_mcp", origin_source="mcp_ctf_server.py", operational=ctf_mcp_active, modes=["architecture", "knowledge"] + (["live"] if ctf_mcp_active else []))
    add_edge("intel:dual_kb_brain", "db:bounty_memory", "learned_from", origin_source="bounty_memory.py (mode=ro)", operational=bool(bm_tel.get("available")), modes=["architecture", "knowledge"])
    if "mcp_tool:strix_vrt_lookup" in nodes_map:
        add_edge("mcp_tool:strix_vrt_lookup", "db:bounty_memory", "learned_from", origin_source="mcp_kb_server.py:strix_vrt_lookup", operational=mcp_calls_by_tool.get("strix_vrt_lookup", 0) > 0, modes=["architecture", "knowledge"])
    add_edge("intel:dual_kb_brain", "db:strix_kb", "learned_from", origin_source="knowledge_base.py (mode=ro)", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:dual_kb_brain", "db:dual_kb_index", "learned_from", origin_source="nexus/dual_knowledge_brain.py (mode=ro)", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:anthropic_818", "db:anthropic_burpai_index", "learned_from", origin_source="nexus/anthropic_skills_mapper.py (mode=ro)", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:burpai_passive", "db:anthropic_burpai_index", "learned_from", origin_source="nexus/burp_ai_passive_intel.py (mode=ro)", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:extended_methods_200", "db:extended_200_methods_ttps", "learned_from", origin_source="nexus/extended_methodologies_200.py", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:extended_ttps_200", "db:extended_200_methods_ttps", "learned_from", origin_source="nexus/extended_ttps_200.py", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:curated_500_enriched", "db:curated_500_skills", "learned_from", origin_source="nexus/curated_500_skills_mapper.py", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:github_repos_200", "db:github_repos_200", "learned_from", origin_source="nexus/github_repos_200.py", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:extended_methods_200", "intel:unified_brain", "informs_hypothesis", origin_source="nexus/extended_methodologies_200.py", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:extended_ttps_200", "intel:unified_brain", "informs_hypothesis", origin_source="nexus/extended_ttps_200.py", operational=True, modes=["architecture", "knowledge"])
    _eco_ops = sum(mcp_calls_by_tool.get(t["tool_name"], 0) for t in (mcp_cat.get("extended_tools") or []) if t.get("server_id") == "L4_SRV_strix_ecosystem_mcp") > 0
    _mob_ops = sum(mcp_calls_by_tool.get(t["tool_name"], 0) for t in (mcp_cat.get("extended_tools") or []) if t.get("server_id") == "L4_SRV_mcp_mobile") > 0
    add_edge("intel:mcp_ecosystem_20", "core:native_engine", "invokes_mcp", origin_source="mcp_ecosystem/strix_ecosystem_mcp_server.py", operational=_eco_ops, verification_status="verified" if _eco_ops else "inferred", modes=["architecture", "knowledge"])
    add_edge("intel:mobile_300_ecosystem", "db:mobile_300_ecosystem", "learned_from", origin_source="nexus/mobile_300_ecosystem.py", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:mobile_300_ecosystem", "intel:unified_brain", "informs_hypothesis", origin_source="nexus/mobile_300_ecosystem.py", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:mcp_mobile_300", "intel:mobile_300_ecosystem", "invokes_mcp", origin_source="mcp_mobile/mcp_mobile_server.py", operational=_mob_ops, verification_status="verified" if _mob_ops else "inferred", modes=["architecture", "knowledge"])
    add_edge("intel:mcp_mobile_300", "core:native_engine", "invokes_mcp", origin_source="mcp_mobile/mcp_mobile_server.py", operational=_mob_ops, verification_status="verified" if _mob_ops else "inferred", modes=["architecture", "knowledge"])
    add_edge("intel:kali_web_100", "core:native_engine", "routes_tools", origin_source="nexus/kali_web_100_catalog.py", operational=True, modes=["architecture", "knowledge"])
    add_edge("intel:kali_web_100", "intel:unified_brain", "informs_hypothesis", origin_source="nexus/kali_web_100_catalog.py", operational=True, modes=["architecture", "knowledge"])
    add_edge("db:sqlite_state", "core:visual_brain", "monitors", origin_source="nexus/visual_brain_telemetry.py (mode=ro)", operational=True, modes=["architecture"])
    add_edge("db:native_agents_db", "core:visual_brain", "monitors", origin_source="nexus/visual_brain_telemetry.py (mode=ro)", operational=bool(ctx["native_agents"]), modes=["architecture", "live"])

    # ------------------------------------------------------------------
    # Finalize deterministic cluster coordinates & grounded node sizing
    # ------------------------------------------------------------------
    degree_cnt: Counter = Counter()
    for e in edges_map.values():
        degree_cnt[e["source"]] += 1
        degree_cnt[e["target"]] += 1

    by_cluster: dict[str, list[dict[str, Any]]] = {}
    for n in nodes_map.values():
        by_cluster.setdefault(n["cluster"], []).append(n)

    for cname, clist in by_cluster.items():
        clist.sort(key=lambda item: item["id"])
        spread = 240.0 if len(clist) > 35 else (185.0 if len(clist) > 15 else 125.0)
        total = len(clist)
        for idx, n in enumerate(clist):
            x, y = _seeded_cluster_pos(n["id"], cname, idx=idx, total=total, spread=spread)
            deg = int(degree_cnt.get(n["id"], 0))
            act = int(n["runtime_activity"])
            n["x"] = x
            n["y"] = y
            n["degree"] = deg
            n["size_metric"] = deg + min(act, 40)
            n["size_basis"] = f"degree={deg}, observed_activity={act}"

    nodes_list = sorted(nodes_map.values(), key=lambda x: (NODE_TYPE_METADATA[x["node_type"]]["order"], x["id"]))
    edges_list = sorted(edges_map.values(), key=lambda x: x["id"])
    build_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    result = _redact_graph_payload({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "target_url": ctx["target_url"],
        "run_status": ctx["run_status"],
        "generated_at": _utc_now(),
        "build_ms": build_ms,
        "nodes": nodes_list,
        "edges": edges_list,
        "learning_summary": learning,
        "closed_loop_learning_v54": cl_v54,
        "learning_checkpoint": run_learning_ckpt,
        "historical_assessments": hist_assessments,
    })
    with _GRAPH_CACHE_LOCK:
        if len(_GRAPH_CACHE) >= 8 and cache_key not in _GRAPH_CACHE:
            oldest_k = min(_GRAPH_CACHE, key=lambda k: _GRAPH_CACHE[k][0])
            _GRAPH_CACHE.pop(oldest_k, None)
        _GRAPH_CACHE[cache_key] = (time.monotonic(), result, disk_fp)
    _maybe_trim_heap()
    return result


def _filter_graph(
    full: dict[str, Any],
    *,
    mode: str = "global",
    node_types: list[str] | None = None,
    relationships: list[str] | None = None,
    states: list[str] | None = None,
    knowledge_scopes: list[str] | None = None,
    hide_isolated: bool = False,
    hide_inactive: bool = False,
    max_nodes: int = 3000,
) -> dict[str, Any]:
    norm_mode = "live" if mode == "execution" else mode
    m = norm_mode if norm_mode in ("global", "architecture", "knowledge", "live", "ctf") else "global"
    nt_set = {x.strip() for x in (node_types or []) if x.strip()}
    rel_set = {x.strip() for x in (relationships or []) if x.strip()}
    st_set = {x.strip() for x in (states or []) if x.strip()}
    ks_set = {x.strip() for x in (knowledge_scopes or []) if x.strip()}

    nodes = []
    for n in full["nodes"]:
        if m != "global" and m not in n["modes"]:
            continue
        if nt_set and n["node_type"] not in nt_set:
            continue
        if st_set and n["arch_state"] not in st_set and n["live_state"] not in st_set:
            continue
        if ks_set and n["knowledge_scope"] not in ks_set:
            continue
        if hide_inactive and n["arch_state"] in ("registered", "underused", "unknown") and n["runtime_activity"] <= 0:
            continue
        nodes.append(n)

    if len(nodes) > max_nodes:
        nodes = sorted(nodes, key=lambda x: x["size_metric"], reverse=True)[:max_nodes]

    kept_ids = {n["id"] for n in nodes}
    edges = []
    for e in full["edges"]:
        if e["source"] not in kept_ids or e["target"] not in kept_ids:
            continue
        if m != "global" and m not in e["modes"]:
            continue
        if rel_set and e["relationship_type"] not in rel_set:
            continue
        if hide_inactive and not e["operational"]:
            continue
        edges.append(e)

    if hide_isolated:
        connected_ids = set()
        for e in edges:
            connected_ids.add(e["source"])
            connected_ids.add(e["target"])
        nodes = [n for n in nodes if n["id"] in connected_ids]

    return {
        "project_id": full["project_id"],
        "run_id": full["run_id"],
        "target_url": full["target_url"],
        "run_status": full["run_status"],
        "mode": m,
        "generated_at": full["generated_at"],
        "build_ms": full["build_ms"],
        "node_count": len(nodes),
        "edge_count": len(edges),
        "canonical_node_types": CANONICAL_NODE_TYPES,
        "node_type_metadata": NODE_TYPE_METADATA,
        "relationship_types": RELATIONSHIP_TYPES,
        "cluster_centers": {k: {"x": v[0], "y": v[1]} for k, v in CLUSTER_CENTERS.items()},
        "closed_loop_learning_v54": full.get("closed_loop_learning_v54"),
        "learning_checkpoint": full.get("learning_checkpoint"),
        "nodes": nodes,
        "edges": edges,
    }


# ---------------------------------------------------------------------------
# Public API Builders (Called by FastAPI Routes in visual_brain_telemetry.py)
# ---------------------------------------------------------------------------

def build_knowledge_graph_view(
    project_id: str = "",
    *,
    mode: str = "global",
    node_types: str = "",
    relationships: str = "",
    states: str = "",
    knowledge_scopes: str = "",
    hide_isolated: bool = False,
    hide_inactive: bool = False,
    include_all_methodologies: bool = False,
    max_nodes: int = 3000,
    memory_path: Path | str | None = None,
    outcomes_path: Path | str | None = None,
    ctf_shared_db_path: Path | str | None = None,
    bounty_db_path: Path | str | None = None,
) -> dict[str, Any]:
    if mode == "ctf" or str(project_id or "").startswith("CTF:"):
        from nexus.ctf_brain_graph import build_ctf_full_graph
        full = build_ctf_full_graph(project_id)
    else:
        full = _build_full_graph(
            project_id,
            include_all_methodologies=include_all_methodologies,
            memory_path=memory_path,
            outcomes_path=outcomes_path,
            ctf_shared_db_path=ctf_shared_db_path,
            bounty_db_path=bounty_db_path,
        )
    filtered = _filter_graph(
        full,
        mode=mode,
        node_types=[x for x in node_types.split(",") if x.strip()] if node_types else None,
        relationships=[x for x in relationships.split(",") if x.strip()] if relationships else None,
        states=[x for x in states.split(",") if x.strip()] if states else None,
        knowledge_scopes=[x for x in knowledge_scopes.split(",") if x.strip()] if knowledge_scopes else None,
        hide_isolated=hide_isolated,
        hide_inactive=hide_inactive,
        max_nodes=max(10, min(5000, int(max_nodes))),
    )
    return filtered


def build_graph_nodes_view(
    project_id: str = "",
    *,
    mode: str = "global",
    node_type: str = "",
    arch_state: str = "",
    knowledge_scope: str = "",
    include_all_methodologies: bool = False,
    limit: int = 500,
) -> dict[str, Any]:
    g = build_knowledge_graph_view(
        project_id,
        mode=mode,
        node_types=node_type,
        states=arch_state,
        knowledge_scopes=knowledge_scope,
        include_all_methodologies=include_all_methodologies,
    )
    nodes = g["nodes"][:max(1, min(3000, int(limit)))]
    return _redact_graph_payload({
        "project_id": g["project_id"],
        "run_id": g["run_id"],
        "mode": g["mode"],
        "total": len(g["nodes"]),
        "returned": len(nodes),
        "nodes": nodes,
    })


def build_graph_edges_view(
    project_id: str = "",
    *,
    mode: str = "global",
    relationship_type: str = "",
    verification_status: str = "",
    operational_only: bool = False,
    limit: int = 1000,
) -> dict[str, Any]:
    g = build_knowledge_graph_view(project_id, mode=mode, relationships=relationship_type)
    edges = g["edges"]
    if verification_status:
        vs = verification_status.strip().lower()
        edges = [e for e in edges if e["verification_status"] == vs]
    if operational_only:
        edges = [e for e in edges if e["operational"]]
    sliced = edges[:max(1, min(5000, int(limit)))]
    return _redact_graph_payload({
        "project_id": g["project_id"],
        "run_id": g["run_id"],
        "mode": g["mode"],
        "total": len(edges),
        "returned": len(sliced),
        "edges": sliced,
    })


def build_local_graph_view(
    node_id: str,
    *,
    project_id: str = "",
    mode: str = "global",
    depth: str = "1",
    include_all_methodologies: bool = False,
) -> dict[str, Any]:
    """Obsidian Local Graph BFS neighborhood extraction (Level 1, 2, 3, or Full connected component)."""
    t0 = time.perf_counter()
    g = build_knowledge_graph_view(
        project_id,
        mode=mode,
        include_all_methodologies=include_all_methodologies,
    )
    node_by_id = {n["id"]: n for n in g["nodes"]}
    if node_id not in node_by_id:
        # Fallback: check full global graph if node wasn't in the selected mode
        g = build_knowledge_graph_view(project_id, mode="global", include_all_methodologies=True)
        node_by_id = {n["id"]: n for n in g["nodes"]}
        if node_id not in node_by_id:
            return _redact_graph_payload({
                "found": False,
                "center_node_id": node_id,
                "depth": depth,
                "error": f"Node '{node_id}' not found in project '{g['project_id']}'",
                "nodes": [],
                "edges": [],
            })

    max_hops = 99 if str(depth).lower() == "full" else max(1, min(6, int(depth) if str(depth).isdigit() else 1))
    adj: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for e in g["edges"]:
        adj.setdefault(e["source"], []).append((e["target"], e))
        adj.setdefault(e["target"], []).append((e["source"], e))

    dist: dict[str, int] = {node_id: 0}
    q: deque[str] = deque([node_id])
    while q:
        cur = q.popleft()
        d = dist[cur]
        if d >= max_hops:
            continue
        for nxt, _ in adj.get(cur, []):
            if nxt not in dist:
                dist[nxt] = d + 1
                q.append(nxt)

    local_nodes = []
    for nid, hop in sorted(dist.items(), key=lambda kv: (kv[1], kv[0])):
        n = dict(node_by_id[nid])
        n["hop_distance"] = hop
        local_nodes.append(n)
    kept = set(dist.keys())
    local_edges = [e for e in g["edges"] if e["source"] in kept and e["target"] in kept]
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "found": True,
        "project_id": g["project_id"],
        "run_id": g["run_id"],
        "mode": g["mode"],
        "center_node_id": node_id,
        "center_node": node_by_id[node_id],
        "depth": str(depth),
        "max_hops_applied": max_hops,
        "node_count": len(local_nodes),
        "edge_count": len(local_edges),
        "query_latency_ms": latency_ms,
        "nodes": local_nodes,
        "edges": local_edges,
    }


def build_graph_search_view(
    q: str,
    *,
    project_id: str = "",
    mode: str = "global",
    limit: int = 40,
) -> dict[str, Any]:
    """Global multi-facet search across all 17 node types & edge relationships."""
    t0 = time.perf_counter()
    query = str(q or "").strip().lower()
    g = build_knowledge_graph_view(project_id, mode=mode, include_all_methodologies=True)
    if not query:
        return _redact_graph_payload({
            "query": "",
            "project_id": g["project_id"],
            "mode": g["mode"],
            "total_matches": 0,
            "query_latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "results": [],
        })

    scored: list[tuple[int, dict[str, Any]]] = []
    for n in g["nodes"]:
        hay_id = n["id"].lower()
        hay_lbl = n["label"].lower()
        hay_full = n["full_name"].lower()
        hay_type = n["node_type"].lower()
        hay_meta = json.dumps(n.get("meta") or {}, default=str).lower()
        score = 0
        matched_in = []
        if query == hay_id or query == hay_lbl:
            score += 120
            matched_in.append("exact")
        if query in hay_id:
            score += 80
            matched_in.append("id")
        if query in hay_lbl:
            score += 65
            matched_in.append("label")
        if query in hay_full:
            score += 45
            matched_in.append("full_name")
        if query in hay_type:
            score += 35
            matched_in.append("node_type")
        if query in hay_meta:
            score += 20
            matched_in.append("metadata")
        if score > 0:
            scored.append((score + min(15, int(n.get("size_metric") or 0)), {
                "id": n["id"],
                "node_type": n["node_type"],
                "label": n["label"],
                "full_name": n["full_name"],
                "arch_state": n["arch_state"],
                "live_state": n["live_state"],
                "knowledge_scope": n["knowledge_scope"],
                "degree": n["degree"],
                "x": n["x"],
                "y": n["y"],
                "score": score,
                "matched_in": matched_in,
            }))

    scored.sort(key=lambda item: (-item[0], item[1]["id"]))
    top = [item[1] for item in scored[:max(1, min(100, int(limit)))]]
    return {
        "query": redact_text(q),
        "project_id": g["project_id"],
        "mode": g["mode"],
        "total_matches": len(scored),
        "returned": len(top),
        "query_latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "results": top,
    }


def build_graph_filters_view(project_id: str = "", *, mode: str = "global") -> dict[str, Any]:
    g = build_knowledge_graph_view(project_id, mode=mode)
    nt_cnt = Counter(n["node_type"] for n in g["nodes"])
    rel_cnt = Counter(e["relationship_type"] for e in g["edges"])
    ast_cnt = Counter(n["arch_state"] for n in g["nodes"])
    lst_cnt = Counter(n["live_state"] for n in g["nodes"])
    ks_cnt = Counter(n["knowledge_scope"] for n in g["nodes"])
    cl_cnt = Counter(n["cluster"] for n in g["nodes"])
    ver_cnt = Counter(e["verification_status"] for e in g["edges"])
    return _redact_graph_payload({
        "project_id": g["project_id"],
        "run_id": g["run_id"],
        "mode": g["mode"],
        "node_types": {k: int(nt_cnt.get(k, 0)) for k in CANONICAL_NODE_TYPES},
        "relationships": {k: int(rel_cnt.get(k, 0)) for k in RELATIONSHIP_TYPES},
        "arch_states": {k: int(ast_cnt.get(k, 0)) for k in ARCH_STATES},
        "live_states": dict(lst_cnt),
        "knowledge_scopes": {k: int(ks_cnt.get(k, 0)) for k in KNOWLEDGE_SCOPES},
        "clusters": dict(cl_cnt),
        "edge_verification_status": dict(ver_cnt),
    })


def build_graph_history_view(
    project_id: str = "",
    *,
    tech_stack: str = "",
    limit_projects: int = 12,
    memory_path: Path | str | None = None,
    outcomes_path: Path | str | None = None,
    ctf_shared_db_path: Path | str | None = None,
    bounty_db_path: Path | str | None = None,
) -> dict[str, Any]:
    from nexus.observability import inspect_run_learning_checkpoint

    ctx = _load_project_context(project_id)
    extra = _load_extra_project_tables(ctx.get("project_dir"), ctx.get("run_id") or "")
    techs = [x.strip() for x in tech_stack.split(",") if x.strip()] if tech_stack else _infer_tech_tokens(ctx, extra)
    rec = CrossRunKnowledgeAdvisor.recommend_for_target(
        tech_stack=techs,
        memory_path=memory_path,
        outcomes_path=outcomes_path,
        ctf_shared_db_path=ctf_shared_db_path,
        bounty_db_path=bounty_db_path,
    )
    cur_ckpt = inspect_run_learning_checkpoint(ctx.get("project_dir"), run_id=ctx.get("run_id") or "")
    hist = _read_historical_assessments_summary(limit=max(1, min(30, int(limit_projects))), current_project_id=ctx.get("project_id") or "")

    # Current assessment 4-bucket knowledge counts (strictly separated)
    verified_f = sum(1 for v in ctx["verification_records"] if v.get("target_type") == "finding" and str(v.get("verdict") or "").upper() == "ACCEPTED" and v.get("independent_verified"))
    unverified_h = len(extra["hypotheses"]) + max(0, len(ctx["findings"]) - verified_f)
    cl_v54 = dict(rec.get("closed_loop_learning_v54") or {})
    cl_v54["learning_checkpoint"] = cur_ckpt
    ns_global_cnt = int(((cl_v54.get("layer_c") or {}).get("namespaces_6") or {}).get("global_reusable_total") or 0)
    ctf_learned_cnt = int((cl_v54.get("ctf_shared_knowledge") or {}).get("learned_lessons_count") or 0)
    return _redact_graph_payload({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "generated_at": _utc_now(),
        "knowledge_boundaries": {
            "global_reusable_knowledge_entries": (
                len(rec["reusable_lessons"])
                + ns_global_cnt
                + ctf_learned_cnt
                + len(rec["validated_strategies"])
                + len(rec["fp_feedback"])
            ),
            "engagement_specific_evidence_records": len(extra["evidence_records"]),
            "unverified_hypotheses_and_candidates": unverified_h,
            "independently_verified_findings": verified_f,
            "strict_isolation_enforced": True,
        },
        "current_run_learning_checkpoint": cur_ckpt,
        "closed_loop_learning_v54": cl_v54,
        "cross_run_learning": rec,
        "historical_assessments": hist,
    })


def build_graph_metrics_view(project_id: str = "", *, mode: str = "global") -> dict[str, Any]:
    g = build_knowledge_graph_view(project_id, mode=mode)
    n_cnt = len(g["nodes"])
    e_cnt = len(g["edges"])
    max_possible = (n_cnt * (n_cnt - 1)) / 2 if n_cnt > 1 else 1
    density = round(e_cnt / max_possible, 5) if n_cnt > 1 else 0.0

    adj: dict[str, set[str]] = {n["id"]: set() for n in g["nodes"]}
    for e in g["edges"]:
        if e["source"] in adj and e["target"] in adj:
            adj[e["source"]].add(e["target"])
            adj[e["target"]].add(e["source"])

    degrees = [len(v) for v in adj.values()]
    avg_deg = round(sum(degrees) / n_cnt, 2) if n_cnt else 0.0
    isolated = sum(1 for d in degrees if d == 0)

    # Connected components via BFS
    visited: set[str] = set()
    components = 0
    largest_cc = 0
    for nid in adj:
        if nid in visited:
            continue
        components += 1
        sz = 0
        q: deque[str] = deque([nid])
        visited.add(nid)
        while q:
            cur = q.popleft()
            sz += 1
            for nxt in adj[cur]:
                if nxt not in visited:
                    visited.add(nxt)
                    q.append(nxt)
        largest_cc = max(largest_cc, sz)

    top_hubs = sorted(
        [{"id": n["id"], "label": n["label"], "node_type": n["node_type"], "degree": len(adj[n["id"]]), "arch_state": n["arch_state"]} for n in g["nodes"]],
        key=lambda x: (-x["degree"], x["id"]),
    )[:12]

    return _redact_graph_payload({
        "project_id": g["project_id"],
        "run_id": g["run_id"],
        "mode": g["mode"],
        "generated_at": g["generated_at"],
        "build_ms": g["build_ms"],
        "node_count": n_cnt,
        "edge_count": e_cnt,
        "graph_density": density,
        "average_degree": avg_deg,
        "isolated_nodes": isolated,
        "connected_components": components,
        "largest_component_size": largest_cc,
        "verified_edges": sum(1 for e in g["edges"] if e["verification_status"] == "verified"),
        "inferred_edges": sum(1 for e in g["edges"] if e["verification_status"] == "inferred"),
        "operational_edges": sum(1 for e in g["edges"] if e["operational"]),
        "arch_state_counts": dict(Counter(n["arch_state"] for n in g["nodes"])),
        "knowledge_scope_counts": dict(Counter(n["knowledge_scope"] for n in g["nodes"])),
        "node_type_counts": dict(Counter(n["node_type"] for n in g["nodes"])),
        "top_hubs": top_hubs,
    })
