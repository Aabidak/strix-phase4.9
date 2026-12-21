#!/usr/bin/env python3
"""
PROJECT STRIX — Local MCP Dynamic Kali Tool Intelligence & Finding Investigation Server
(`$STRIX_HOME/mcp_tool_intel_server.py`)

Implements standard Model Context Protocol (MCP) JSON-RPC 2.0 over stdio alongside
`mcp_kb_server.py` inside `$STRIX_HOME/mcp-config.json`.

Exposed read-only intelligence & planning tools for native `strix.real` agents
(never bypasses authorization, scope, or approval controls):
  - strix_kali_tools_discover      : Query live discovered Kali tools, versions, categories & capabilities
  - strix_select_tools             : Dynamically compare & select complementary installed Kali tools for a task/methodology/finding
  - strix_plan_finding_investigation: Analyze a discovered finding & generate hypotheses, complementary tools, methodologies & follow-up tasks
  - strix_check_missing_tools      : Check missing tool dependencies against Kali APT repos & functional alternatives
"""

from __future__ import annotations

import datetime
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent))
MCP_TELEMETRY_LOG = STRIX_DIR / "logs" / "mcp_telemetry.jsonl"
sys.path.insert(0, str(STRIX_DIR))

# Strictly local read-only MCP intelligence server: strip inherited egress/broken proxy vars
# so local subprocess/Docker image inventory probes never route through external or dead proxies.
for _proxy_k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
    os.environ.pop(_proxy_k, None)

_BOUND_PROJECT_ID = ""
_BOUND_RUN_ID = ""

from nexus.kali_tool_intelligence import (  # noqa: E402
    discover_kali_tools,
    inspect_missing_dependencies,
    plan_finding_investigation,
    select_tools_for_task,
)
from nexus.mcp_observability import record_mcp_invocation, safe_int, validate_tool_arguments  # noqa: E402

TOOLS = [
    {
        "name": "strix_kali_tools_discover",
        "description": (
            "Query live-discovered Kali tools distinguishing Docker sandbox-installed binaries (executable by strix.real agents) "
            "from host-only binaries, including exact sandbox paths, verified versions, capabilities, and required proxy flags."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "environment": {"type": "string", "enum": ["sandbox", "host", "all"], "default": "sandbox", "description": "Filter by execution environment: 'sandbox' (default for strix.real agents), 'host', or 'all'"},
                "category": {"type": "string", "description": "Optional category filter (e.g. reconnaissance_osint, dns_subdomain, http_probing_crawling, web_application, api_security, javascript_analysis, tls_assessment, source_code_analysis, dependency_container)"},
                "capability": {"type": "string", "description": "Optional capability keyword filter (e.g. js_url_extraction, tls_protocol_audit, parameter_discovery)"},
                "only_functional": {"type": "boolean", "default": True},
                "refresh": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "strix_select_tools",
        "description": (
            "Dynamically select complementary verified tools (defaults to Docker sandbox-installed binaries with exact proxy flags) "
            "for a task, methodology_id/methodology_ids, detected technology stack, endpoint, or conflicting scanner results."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task": {"type": "string", "description": "Assessment task or investigation goal"},
                "methodology_id": {"type": "string", "description": "Optional STRIX methodology ID"},
                "methodology_ids": {"type": "array", "items": {"type": "string"}, "description": "Optional list of STRIX methodology IDs (alias supported)"},
                "technologies": {"type": "array", "items": {"type": "string"}, "description": "Detected technologies/frameworks"},
                "endpoint": {"type": "string", "description": "Target endpoint, URL, or domain"},
                "environment": {"type": "string", "enum": ["sandbox", "host", "all"], "default": "sandbox"},
                "conflicting_results": {"type": "array", "items": {"type": "string"}, "description": "Optional conflicting tool observations to resolve"},
                "allow_intrusive": {"type": "boolean", "default": False},
                "is_local_target": {"type": "boolean", "default": False},
                "max_tools": {"type": "integer", "default": 6},
            },
        },
    },
    {
        "name": "strix_plan_finding_investigation",
        "description": (
            "Analyze a discovered candidate/finding, correlate it with the active project's live KnowledgeGraph & prior findings, "
            "and generate concrete follow-up hypotheses, sandbox-verified complementary tools (with proxy flags), and related endpoints."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Finding or candidate title (aliases: finding_type, vulnerability, name)"},
                "finding_type": {"type": "string", "description": "Alias for title (e.g. sql_injection, cors_misconfiguration, xss)"},
                "target": {"type": "string", "description": "Affected URL, host, subdomain, or local path (aliases: url, affected_url)"},
                "endpoint": {"type": "string", "description": "Affected endpoint or file path (auto-extracted from target URL if omitted)"},
                "parameter": {"type": "string", "description": "Affected parameter if any (alias: param)"},
                "cwe": {"type": "string", "description": "CWE identifier if known"},
                "evidence": {"type": "string", "description": "Original tool output or observation evidence (aliases: details, output, description)"},
                "technologies": {"type": "array", "items": {"type": "string"}},
                "environment": {"type": "string", "enum": ["sandbox", "host", "all"], "default": "sandbox"},
                "allow_intrusive": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "strix_check_missing_tools",
        "description": (
            "Inspect missing or non-functional tools needed by selected methodologies (reporting both sandbox and host availability), "
            "check Kali APT repository availability, and suggest functional installed alternatives."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "methodology_ids": {"type": "array", "items": {"type": "string"}, "description": "Optional list of methodology IDs to check (alias: methodology_id)"},
                "methodology_id": {"type": "string", "description": "Optional single methodology ID alias"},
            },
        },
    },
]

# Intentionally private internal read-only advisory handlers (Phase 4.7.3 audit:
# kept outside `TOOLS` / `tools/list` to preserve the verified 4-tool / 22-tool VAPT
# contract; none of these handlers execute commands or expand host privileges).
EXTENDED_TOOLS = (
    "strix_optimize_tool_parameters",
    "strix_classify_tool_error",
    "strix_tool_effectiveness_summary",
)
EXTENDED_TOOLS_CLASSIFICATION = "intentionally_private_internal_advisory_only"


def _resolve_bound_ids(safe_a: dict[str, Any] | None = None) -> tuple[str, str]:
    a = safe_a if isinstance(safe_a, dict) else {}
    pid = str(a.get("project_id") or _BOUND_PROJECT_ID or os.environ.get("STRIX_ACTIVE_PROJECT_ID", "")).strip()
    rid = str(a.get("run_id") or _BOUND_RUN_ID or os.environ.get("STRIX_ACTIVE_RUN_ID", "")).strip()
    if not pid and os.environ.get("STRIX_INTERACTIVE_SESSION_FILE"):
        try:
            from nexus.interactive_session_bridge import resolve_interactive_ids
            s_pid, s_rid, _ = resolve_interactive_ids()
            pid = pid or s_pid
            rid = rid or s_rid
        except Exception:
            pass
    return pid, rid


def _log_telemetry(
    tool_name: str,
    args: dict[str, Any],
    result_count: int,
    *,
    status: str = "ok",
    duration_ms: float = 0.0,
    error: str = "",
    result_preview: str = "",
) -> None:
    safe_a = args if isinstance(args, dict) else {}
    eff_pid, eff_rid = _resolve_bound_ids(safe_a)
    record_mcp_invocation(
        server="strix-tool-intelligence",
        tool_name=tool_name,
        args=safe_a,
        duration_ms=duration_ms,
        status=status,
        result_count=result_count,
        error=str(error)[:160] if error else "",
        project_id=eff_pid,
        run_id=eff_rid,
        action=str(safe_a.get("action") or safe_a.get("environment") or safe_a.get("mode") or "")[:64],
        query=str(safe_a.get("task") or safe_a.get("title") or safe_a.get("category") or safe_a.get("capability") or "")[:120],
        result_preview=str(result_preview)[:200] if result_preview else "",
        log_path=MCP_TELEMETRY_LOG,
    )


def _as_str_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        s = val.strip()
        if s.startswith("[") and s.endswith("]"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return [str(x).strip() for x in parsed if str(x).strip()]
            except Exception:
                pass
        return [x.strip() for x in s.split(",") if x.strip()]
    if isinstance(val, (list, tuple, set)):
        return [str(x).strip() for x in val if str(x).strip()]
    return [str(val).strip()] if str(val).strip() else []


def _as_bool(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off", ""):
        return False
    return default


def _as_int(val: Any, default: int, lo: int = 1, hi: int = 50) -> int:
    try:
        return max(lo, min(int(val), hi))
    except (TypeError, ValueError):
        return default


def _normalize_args(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str) and raw_args.strip():
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}


def _mcp_error(name: str, t0: float, args: dict[str, Any], code: str, message: str, *, hint: str = "") -> dict[str, Any]:
    dur_ms = round((time.monotonic() - t0) * 1000, 2)
    _log_telemetry(name, args, 0, status="error", duration_ms=dur_ms, error=f"{code}: {message}")
    payload = {
        "ok": False,
        "tool": name,
        "error_code": code,
        "error": message,
        "hint": hint,
        "duration_ms": dur_ms,
    }
    return {"isError": True, "content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}


def _live_kg_correlation(title: str, endpoint: str, target: str) -> dict[str, Any]:
    """Query the bound project's live SQLite KnowledgeGraph & prior findings for cross-finding attack paths."""
    pid, _ = _resolve_bound_ids()
    if not pid:
        return {}
    pdir = STRIX_DIR / "enterprise_projects" / pid
    if not pdir.is_dir():
        return {}
    try:
        from enterprise.state import AssessmentStateStore
        from nexus.knowledge_graph import KnowledgeGraph
        store = AssessmentStateStore(pdir)
        kg = KnowledgeGraph(store.db_path)
        stats = kg.stats() if hasattr(kg, "stats") else {}
        p08 = store.load_dataset("p08_validated_findings", {}) or {}
        related = []
        ep_l = (endpoint or "").lower()
        for f in (p08.get("all_findings") or [])[:40]:
            ft = str(f.get("title") or "")
            fep = str(f.get("endpoint") or "/")
            if ft and ft.lower() != title.lower() and (
                (ep_l and ep_l != "/" and ep_l.split("/")[1:2] == fep.lower().split("/")[1:2])
                or any(k in ft.lower() for k in ("cors", "auth", "session", "cookie", "api", "jwt", "xss", "idor"))
            ):
                related.append({"id": f.get("id", ""), "title": ft[:90], "endpoint": fep, "severity": f.get("severity", "")})
        return {
            "project_id": pid,
            "knowledge_graph_nodes": stats.get("nodes", 0),
            "knowledge_graph_edges": stats.get("edges", 0),
            "related_project_findings": related[:6],
        }
    except Exception:
        return {}


_TI_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    str(t.get("name") or ""): dict(t.get("inputSchema") or {})
    for t in TOOLS
    if isinstance(t, dict) and t.get("name")
}


def _call_tool(name: str, args: Any) -> dict[str, Any]:
    t0 = time.monotonic()
    args = _normalize_args(args)
    _tschema = _TI_TOOL_SCHEMAS.get(name)
    _val_ok, _val_errs = validate_tool_arguments(_tschema, args) if _tschema else (True, [])
    _hard_errs = [
        e for e in _val_errs
        if e.startswith("invalid_type:") and len(e.split(":")) >= 2 and isinstance(args.get(e.split(":")[1]), (list, dict))
        and str(((_tschema or {}).get("properties") or {}).get(e.split(":")[1], {}).get("type") or "") not in ("array", "object")
    ]
    if _hard_errs:
        return _mcp_error(name, t0, args, "schema_validation_failed", f"Invalid argument type(s): {', '.join(_hard_errs[:3])}")
    try:
        if name == "strix_kali_tools_discover":
            refresh_flag = _as_bool(args.get("refresh") if "refresh" in args else args.get("force_refresh"), False)
            inv = discover_kali_tools(force_refresh=refresh_flag)
            env_f = str(args.get("environment") or args.get("env") or args.get("target_env") or "sandbox").strip().lower()
            if env_f not in ("sandbox", "host", "all"):
                env_f = "sandbox"
            cat_f = str(args.get("category") or "").strip().lower()
            cap_f = str(args.get("capability") or "").strip().lower()
            q_f = str(args.get("query") or args.get("search") or args.get("filter") or args.get("tool") or "").strip().lower()
            only_func = _as_bool(
                args.get("only_functional") if "only_functional" in args else args.get("functional_only"),
                True,
            )
            matched = []
            for t in (inv.get("tools") or []):
                if env_f == "sandbox":
                    if not t.get("sandbox_installed"):
                        continue
                elif env_f == "host":
                    if only_func and not t.get("functional"):
                        continue
                else:
                    if only_func and not (t.get("functional") or t.get("sandbox_installed")):
                        continue
                if cat_f and cat_f not in [c.lower() for c in (t.get("categories") or [])]:
                    continue
                if cap_f and not any(cap_f in c.lower() for c in (t.get("capabilities") or [])):
                    continue
                if q_f:
                    blob = " ".join([
                        str(t.get("name") or ""),
                        str(t.get("sandbox_command") or ""),
                        " ".join(t.get("categories") or []),
                        " ".join(t.get("capabilities") or []),
                    ]).lower()
                    if q_f not in blob:
                        continue
                matched.append(t)
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            out = {
                "ok": True,
                "environment": env_f,
                "sandbox_image": inv.get("sandbox_image") or (inv.get("summary") or {}).get("sandbox_image", ""),
                "summary": inv.get("summary"),
                "categories": sorted((inv.get("sandbox_by_category") if env_f == "sandbox" else inv.get("by_category") or {}).keys()),
                "matched_count": len(matched),
                "duration_ms": dur_ms,
                "tools": matched[:45],
            }
            _log_telemetry(name, args, len(matched), duration_ms=dur_ms, result_preview=f"env={env_f}, sandbox={((inv.get('summary') or {}).get('sandbox_functional', 0))}, host={((inv.get('summary') or {}).get('functional', 0))}, matched={len(matched)}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_select_tools":
            task_s = str(
                args.get("task")
                or args.get("query")
                or args.get("goal")
                or args.get("description")
                or args.get("surface")
                or args.get("category")
                or args.get("capability")
                or args.get("topic")
                or args.get("finding")
                or args.get("vulnerability")
                or args.get("intent")
                or args.get("objective")
                or args.get("check")
                or ""
            ).strip()
            mid_s = str(args.get("methodology_id") or args.get("methodology") or args.get("mid") or "").strip()
            mids_l = _as_str_list(args.get("methodology_ids") or args.get("methodologies"))
            if mid_s and mid_s not in mids_l:
                mids_l.insert(0, mid_s)
            techs_l = _as_str_list(args.get("technologies") or args.get("tech_stack") or args.get("tech") or args.get("stack"))
            ep_s = str(args.get("endpoint") or args.get("url") or args.get("path") or args.get("target") or args.get("domain") or "").strip()
            confl_l = _as_str_list(args.get("conflicting_results") or args.get("findings"))
            if not any((task_s, mids_l, techs_l, ep_s, confl_l)):
                return _mcp_error(
                    name,
                    t0,
                    args,
                    "missing_selection_signals",
                    "Provide at least one of 'task', 'methodology_id'/'methodology_ids', 'technologies', or 'endpoint' (aliases supported: query, topic, category, surface, finding, vulnerability).",
                    hint="Example: {\"task\": \"web reconnaissance and JS bundle inspection\", \"environment\": \"sandbox\"}",
                )
            env_f = str(args.get("environment") or args.get("env") or "sandbox").strip().lower()
            if env_f not in ("sandbox", "host", "all"):
                env_f = "sandbox"
            _def_intr = os.environ.get("STRIX_ALLOW_INTRUSIVE", "").strip() == "1" or os.environ.get("STRIX_ALLOW_ALL", "").strip() == "1"
            res = select_tools_for_task(
                task=task_s,
                methodology_id=mids_l[0] if mids_l else "",
                methodology_ids=mids_l,
                technologies=techs_l,
                endpoint=ep_s,
                conflicting_results=confl_l,
                allow_intrusive=_as_bool(args.get("allow_intrusive"), _def_intr),
                is_local_target=_as_bool(args.get("is_local_target"), False),
                max_tools=_as_int(args.get("max_tools") if "max_tools" in args else args.get("limit"), 6, 1, 12),
                environment=env_f,
            )
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["ok"] = True
            res["duration_ms"] = dur_ms
            sel_names = [t.get("name", "") for t in (res.get("selected_tools") or [])]
            _log_telemetry(name, args, len(sel_names), duration_ms=dur_ms, result_preview=f"env={env_f}, selected=" + ",".join(sel_names[:8]))
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        if name == "strix_plan_finding_investigation":
            import urllib.parse as _up_mcp
            title_s = str(args.get("title") or args.get("finding_type") or args.get("vulnerability") or args.get("finding") or args.get("name") or "").strip()
            ev_s = str(args.get("evidence") or args.get("details") or args.get("output") or args.get("description") or args.get("poc") or "").strip()
            tgt_s = str(args.get("target") or args.get("url") or args.get("affected_url") or args.get("host") or "").strip()
            ep_s = str(args.get("endpoint") or args.get("path") or "").strip()
            if not ep_s and tgt_s.startswith(("http://", "https://")):
                ep_s = _up_mcp.urlparse(tgt_s).path or "/"
            ep_s = ep_s or "/"
            param_s = str(args.get("parameter") or args.get("param") or "").strip()
            if not title_s and not ev_s:
                return _mcp_error(
                    name,
                    t0,
                    args,
                    "missing_finding_title_and_evidence",
                    "'title' (or 'finding_type') and/or 'evidence' is required.",
                    hint="Example: {\"title\": \"Reflected XSS\", \"endpoint\": \"/search\", \"evidence\": \"payload reflected unencoded\"}",
                )
            _def_intr_p = os.environ.get("STRIX_ALLOW_INTRUSIVE", "").strip() == "1" or os.environ.get("STRIX_ALLOW_ALL", "").strip() == "1"
            res = plan_finding_investigation(
                {
                    "title": title_s or "Security Candidate",
                    "target": tgt_s,
                    "endpoint": ep_s,
                    "parameter": param_s,
                    "cwe": str(args.get("cwe") or ""),
                    "evidence": ev_s or title_s,
                },
                technologies=_as_str_list(args.get("technologies") or args.get("tech_stack")),
                allow_intrusive=_as_bool(args.get("allow_intrusive"), _def_intr_p),
            )
            kg_corr = _live_kg_correlation(title_s, ep_s, tgt_s)
            if kg_corr:
                res["live_knowledge_graph_correlation"] = kg_corr
            inv = discover_kali_tools()
            by_nm = {t["name"]: t for t in (inv.get("tools") or [])}
            sb_cmds = []
            for tn in (res.get("selected_followup_tools") or []):
                trec = by_nm.get(tn)
                if trec and trec.get("sandbox_installed"):
                    sb_cmds.append({
                        "tool": trec.get("sandbox_command") or tn,
                        "proxy_flag": trec.get("proxy_flag", ""),
                    })
            res["sandbox_ready_followup_tools"] = sb_cmds
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["ok"] = True
            res["duration_ms"] = dur_ms
            ft_tools = res.get("selected_followup_tools") or []
            _log_telemetry(name, args, len(res.get("followup_tasks") or []), duration_ms=dur_ms, result_preview=f"ep={ep_s}, tasks={len(res.get('followup_tasks') or [])}, tools={','.join(ft_tools[:6])}")
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        if name == "strix_check_missing_tools":
            mids = _as_str_list(
                args.get("methodology_ids")
                or args.get("methodology_id")
                or args.get("methodologies")
                or args.get("methodology")
            ) or None
            res = inspect_missing_dependencies(methodology_ids=mids)
            inv = discover_kali_tools()
            res["sandbox_summary"] = {
                "sandbox_image": inv.get("sandbox_image") or (inv.get("summary") or {}).get("sandbox_image", ""),
                "sandbox_functional": (inv.get("summary") or {}).get("sandbox_functional", 0),
                "sandbox_binaries_total": (inv.get("summary") or {}).get("sandbox_binaries_total", 0),
                "host_only_functional": (inv.get("summary") or {}).get("host_only_functional", 0),
            }
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["ok"] = True
            res["duration_ms"] = dur_ms
            _log_telemetry(name, args, res.get("missing_count", 0), duration_ms=dur_ms, result_preview=f"missing={res.get('missing_count', 0)}, sandbox={res['sandbox_summary']['sandbox_functional']}, host={res.get('functional_count', 0)}")
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        if name == "strix_optimize_tool_parameters":
            from nexus.execution_intelligence import optimize_tool_parameters
            tname = str(args.get("tool_name") or "").strip()
            if not tname:
                return _mcp_error(name, t0, args, "missing_required_argument", "'tool_name' is required.")
            res = optimize_tool_parameters(
                tname,
                technologies=list(args.get("technologies") or []),
                endpoints=list(args.get("endpoints") or []),
                waf_vendor=str(args.get("waf_vendor") or ""),
                rate_limited=bool(args.get("rate_limited", False)),
                base_threads=safe_int(args.get("base_threads"), 10, 1, 128),
                base_timeout=safe_int(args.get("base_timeout"), 35, 1, 600),
            )
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["ok"] = True
            res["duration_ms"] = dur_ms
            _log_telemetry(name, args, len(res.get("recommended_cli_flags") or []), duration_ms=dur_ms, result_preview=f"tool={tname}, backend={res.get('backend_detected')}")
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        if name == "strix_classify_tool_error":
            from nexus.execution_intelligence import classify_tool_error, select_safe_fallback_tool
            tname = str(args.get("tool_name") or "").strip()
            if not tname:
                return _mcp_error(name, t0, args, "missing_required_argument", "'tool_name' is required.")
            _ec_int = safe_int(args.get("exit_code"), 1)
            err_cls = classify_tool_error(
                tool_name=tname,
                exit_code=_ec_int,
                stdout=str(args.get("stdout") or ""),
                stderr=str(args.get("stderr") or ""),
                status=str(args.get("status") or ""),
            )
            inv = discover_kali_tools()
            fb = select_safe_fallback_tool(
                tname,
                err_cls,
                inventory=inv,
                requires_auth=bool(args.get("requires_auth", False)),
                allow_intrusive=bool(args.get("allow_intrusive", False)),
            )
            res = {"ok": True, "error_classification": err_cls, "fallback_recommendation": fb}
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["duration_ms"] = dur_ms
            _log_telemetry(name, args, 1 if fb.get("selected") else 0, duration_ms=dur_ms, result_preview=f"class={err_cls.get('error_class')}, fb={fb.get('selected')}")
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        if name == "strix_tool_effectiveness_summary":
            from enterprise.state import AssessmentStateStore
            from nexus.execution_intelligence import (
                GLOBAL_PROCESS_MANAGER,
                GLOBAL_RUN_TOOL_CACHE,
                compute_tool_effectiveness_scores,
            )
            eff_rid = str(args.get("run_id") or _BOUND_RUN_ID or "").strip()
            store_obj = None
            if _BOUND_PROJECT_ID:
                pdir = STRIX_DIR / "enterprise_projects" / _BOUND_PROJECT_ID
                if pdir.is_dir():
                    store_obj = AssessmentStateStore(pdir)
            eff = compute_tool_effectiveness_scores(store_obj, run_id=eff_rid)
            res = {
                "ok": True,
                "effectiveness": eff,
                "cache_telemetry": GLOBAL_RUN_TOOL_CACHE.telemetry(),
                "process_lifecycle": GLOBAL_PROCESS_MANAGER.status(),
            }
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["duration_ms"] = dur_ms
            _log_telemetry(name, args, len(eff.get("tools") or {}), duration_ms=dur_ms, result_preview=f"tools={len(eff.get('tools') or {})}")
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        return _mcp_error(name, t0, args, "unknown_tool", f"Unknown tool: {name}", hint="Available tools: " + ", ".join(t["name"] for t in TOOLS))
    except Exception as exc:
        return _mcp_error(name, t0, args, type(exc).__name__, f"Tool intelligence error ({name}): {exc}")


_CACHED_TOOLS_LIST_RESULT: dict[str, Any] = {"tools": TOOLS}


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        _log_telemetry("mcp:initialize", {}, len(TOOLS), status="ok")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "strix-tool-intelligence", "version": "1.1.0"},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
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
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
