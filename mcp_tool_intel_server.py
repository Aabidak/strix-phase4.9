#!/usr/bin/env python3
"""
PROJECT STRIX — Local MCP Dynamic Kali Tool Intelligence & Finding Investigation Server
(`$STRIX_CTF_HOME/mcp_tool_intel_server.py`)

Implements standard Model Context Protocol (MCP) JSON-RPC 2.0 over stdio alongside
`mcp_kb_server.py` inside `$STRIX_CTF_HOME/mcp-config.json`.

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

STRIX_DIR = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent)))
MCP_TELEMETRY_LOG = STRIX_DIR / "logs" / "mcp_telemetry.jsonl"
sys.path.insert(0, str(STRIX_DIR))

# Strictly local read-only MCP intelligence server: strip inherited egress/broken proxy vars
# so local subprocess/Docker image inventory probes never route through external or dead proxies.
for _proxy_k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
    os.environ.pop(_proxy_k, None)

_BOUND_PROJECT_ID = ""
_BOUND_RUN_ID = ""

from nexus.burp_ai_passive_intel import McpToolSecTierGate  # noqa: E402
from nexus.dynamic_tool_knowledge import (  # noqa: E402
    audit_tool_intelligence_and_adapters,
    evaluate_tool_outcome_and_recovery,
    list_typed_adapter_schemas,
    recommend_tools_for_extended_methodology,
    validate_adapter_or_cli_invocation,
)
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
                "action": {"type": "string", "description": "Optional sub-action: 'discover' (default), 'adapters' (inspect 54 ADAPTER_SCHEMAS), 'audit' (Phase 5 tool intelligence audit), or 'validate_cli'"},
                "environment": {"type": "string", "enum": ["sandbox", "host", "all"], "default": "sandbox", "description": "Filter by execution environment: 'sandbox' (default for strix.real agents), 'host', or 'all'"},
                "category": {"type": "string", "description": "Optional category filter (e.g. reconnaissance_osint, dns_subdomain, http_probing_crawling, web_application, api_security, javascript_analysis, tls_assessment, source_code_analysis, dependency_container)"},
                "capability": {"type": "string", "description": "Optional capability keyword filter (e.g. js_url_extraction, tls_protocol_audit, parameter_discovery)"},
                "scope_mode": {"type": "string", "description": "Optional adapter scope_mode filter when action='adapters' (host, url, local_dir, local_or_stdin, public_domain, usb_device)"},
                "requires_approval": {"type": "boolean", "description": "Optional adapter requires_approval filter when action='adapters'"},
                "include_adapters": {"type": "boolean", "default": False, "description": "Include 54 typed ADAPTER_SCHEMAS summary alongside discovered tools"},
                "include_audit": {"type": "boolean", "default": False, "description": "Include Phase 5 tool_intelligence_audit summary"},
                "tool_name": {"type": "string", "description": "Optional tool name for action='validate_cli' or adapter lookup"},
                "cli_args": {"type": "array", "items": {"type": "string"}, "description": "Optional CLI argument list to verify when action='validate_cli'"},
                "only_functional": {"type": "boolean", "default": True},
                "refresh": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "strix_select_tools",
        "description": (
            "Dynamically select complementary verified tools (defaults to Docker sandbox-installed binaries with exact proxy flags) "
            "for a task, methodology_id/methodology_ids (including EXTM-001..EXTM-200), detected technology stack, endpoint, or conflicting scanner results."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "Optional sub-action: 'select' (default), 'extm200_recommend', 'adaptive' (UnifiedBrain.select_adaptive_tool), 'adapters', or gated 'dispatch_adapter'"},
                "task": {"type": "string", "description": "Assessment task or investigation goal"},
                "methodology_id": {"type": "string", "description": "Optional STRIX methodology ID (core or EXTM-001..EXTM-200)"},
                "methodology_ids": {"type": "array", "items": {"type": "string"}, "description": "Optional list of STRIX methodology IDs (alias supported)"},
                "technologies": {"type": "array", "items": {"type": "string"}, "description": "Detected technologies/frameworks"},
                "endpoint": {"type": "string", "description": "Target endpoint, URL, or domain"},
                "target": {"type": "string", "description": "Target URL, host, or local path for adaptive selection or validated dispatch"},
                "environment": {"type": "string", "enum": ["sandbox", "host", "all"], "default": "sandbox"},
                "conflicting_results": {"type": "array", "items": {"type": "string"}, "description": "Optional conflicting tool observations to resolve"},
                "allow_intrusive": {"type": "boolean", "default": False},
                "is_local_target": {"type": "boolean", "default": False},
                "include_extm200": {"type": "boolean", "default": False, "description": "Include matching EXTM-200 methodology & tool recommendations"},
                "include_adapters": {"type": "boolean", "default": False, "description": "Include matching 54 ADAPTER_SCHEMAS metadata"},
                "use_unified_brain": {"type": "boolean", "default": False, "description": "Run UnifiedBrain.select_adaptive_tool when a bound project ScopeManifest is active"},
                "tool_name": {"type": "string", "description": "Verified adapter name when action='dispatch_adapter'"},
                "approved": {"type": "boolean", "default": False, "description": "Explicit approval for requires_approval=True adapters"},
                "operator_approved": {"type": "boolean", "default": False, "description": "Explicit operator approval required for action='dispatch_adapter'"},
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
                "include_extm200": {"type": "boolean", "default": True, "description": "Include matching EXTM-200 verification guidance & FP guards"},
                "include_adapters": {"type": "boolean", "default": True, "description": "Include matching 54 ADAPTER_SCHEMAS safety metadata"},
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
                "action": {"type": "string", "description": "Optional sub-action: 'check' (default) or 'audit' (Phase 5 tool intelligence & 54-adapter audit)"},
                "methodology_ids": {"type": "array", "items": {"type": "string"}, "description": "Optional list of methodology IDs to check (alias: methodology_id)"},
                "methodology_id": {"type": "string", "description": "Optional single methodology ID alias"},
                "include_audit": {"type": "boolean", "default": False, "description": "Include full Phase 5 tool intelligence audit summary"},
            },
        },
    },
]

# Intentionally private internal advisory & gated adapter handlers (Phase 4.7.3 audit:
# kept outside `TOOLS` / `tools/list` to preserve the verified 4-tool / 26-tool VAPT
# contract; never inject raw shell commands or bypass ScopeManifest / approval gates).
EXTENDED_TOOLS = (
    "strix_optimize_tool_parameters",
    "strix_classify_tool_error",
    "strix_tool_effectiveness_summary",
    "strix_dispatch_verified_adapter",
    "strix_adapter_lookup",
    "strix_extm200_tool_recommend",
    "strix_tool_intelligence_audit",
    "strix_eco_semgrep_scan",
    "strix_eco_bandit_sast",
    "strix_eco_trivy_vuln_scan",
    "strix_eco_osv_sca_scan",
    "strix_eco_gitleaks_audit",
    "strix_eco_trufflehog_audit",
    "strix_eco_checkov_iac_scan",
    "strix_eco_hadolint_dockerfile",
    "strix_eco_kubesec_manifest",
    "strix_eco_nuclei_passive_check",
    "strix_eco_subfinder_passive",
    "strix_eco_dnsx_resolve",
    "strix_eco_httpx_fingerprint",
    "strix_eco_nmap_service_check",
    "strix_eco_katana_crawl",
    "strix_eco_mobile_masvs_inspect",
    "strix_eco_jwt_security_audit",
    "strix_eco_sarif_correlate",
    "strix_eco_mcp_security_audit",
    "strix_eco_knowledge_navigator",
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


def _resolve_bound_store_and_manifest(args: dict[str, Any] | None = None) -> tuple[Any | None, Any | None, str, str]:
    """Resolve active AssessmentStateStore and ScopeManifest fail-closed from bound project/run IDs."""
    safe_a = args if isinstance(args, dict) else {}
    eff_pid, eff_rid = _resolve_bound_ids(safe_a)
    pdir: Path | None = None
    if eff_pid:
        proot = Path(os.environ.get("STRIX_PROJECTS_ROOT") or (STRIX_DIR / "ctf_projects"))
        cand = proot / eff_pid
        if cand.is_dir():
            pdir = cand
    elif os.environ.get("STRIX_TEST_MODE", "").strip() == "1" and safe_a.get("project_dir"):
        import tempfile as _tf_mod

        try:
            cand = Path(str(safe_a["project_dir"])).expanduser().resolve()
            tmp_root = Path(_tf_mod.gettempdir()).resolve()
            if cand.is_dir() and (cand == tmp_root or tmp_root in cand.parents):
                pdir = cand
                eff_pid = cand.name
        except Exception:
            pdir = None

    if pdir is None:
        return None, None, eff_pid, eff_rid

    try:
        from enterprise.safety import ScopeManifest, load_run_scoped_manifest
        from enterprise.state import AssessmentStateStore

        store = AssessmentStateStore(pdir)
        eff_rid = eff_rid or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
        manifest = None
        if eff_rid:
            try:
                manifest = load_run_scoped_manifest(pdir, eff_rid)
            except Exception:
                manifest = None
        if manifest is None:
            proj = store.load_project() or {}
            m_dict = proj.get("manifest") or {}
            if not m_dict:
                sf = pdir / "scope_manifest.json"
                if sf.is_file():
                    raw = json.loads(sf.read_text(encoding="utf-8", errors="ignore"))
                    m_dict = raw.get("manifest") if isinstance(raw.get("manifest"), dict) else raw
            if isinstance(m_dict, dict) and m_dict.get("primary_domain"):
                manifest = ScopeManifest.from_dict(m_dict)
        return store, manifest, eff_pid, eff_rid
    except Exception:
        return None, None, eff_pid, eff_rid


def _live_kg_correlation(title: str, endpoint: str, target: str) -> dict[str, Any]:
    """Query the bound project's live SQLite KnowledgeGraph & prior findings for cross-finding attack paths."""
    pid, _ = _resolve_bound_ids()
    if not pid:
        return {}
    proot = Path(os.environ.get("STRIX_PROJECTS_ROOT") or (STRIX_DIR / "ctf_projects"))
    pdir = proot / pid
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


def _dispatch_verified_adapter(req_tool: str, args: dict[str, Any], t0: float) -> dict[str, Any]:
    """
    Safely execute one of the 54 typed ADAPTER_SCHEMAS entries strictly via
    `run_verified_defensive_tool` with fail-closed ScopeManifest, emergency-stop,
    approval, and untrusted-output wrapping checks (zero raw shell execution).
    """
    from enterprise.safety import check_emergency_stop, is_in_scope
    from nexus import tool_registry as tr
    from nexus.phase5.tool_intelligence_audit import wrap_untrusted_tool_output

    raw_tool = str(args.get("tool_name") or args.get("adapter") or args.get("tool") or "").strip()
    if not raw_tool:
        return _mcp_error(req_tool, t0, args, "missing_required_argument", "'tool_name' is required for verified adapter dispatch.")

    if any(k in args for k in ("command", "raw_command", "shell", "cmd")):
        return _mcp_error(req_tool, t0, args, "raw_shell_prohibited", "Raw shell commands are prohibited; supply typed adapter parameters only.")

    canon_name = "httpx-toolkit" if raw_tool == "httpx" else raw_tool
    if canon_name not in tr.ADAPTER_SCHEMAS:
        return _mcp_error(req_tool, t0, args, "unsupported_adapter", f"Adapter '{raw_tool}' is not in the 54-entry ADAPTER_SCHEMAS allowlist.")

    schema = tr.ADAPTER_SCHEMAS[canon_name]
    scope_mode = str(schema.get("scope_mode") or "")
    approved = _as_bool(args.get("approved"), False)
    if schema.get("requires_approval") and not approved:
        return _mcp_error(
            req_tool,
            t0,
            args,
            "human_approval_required",
            f"Adapter '{canon_name}' (scope_mode={scope_mode}) has requires_approval=True; explicit approved=True is required.",
            hint="Pass approved=true and operator_approved=true only after explicit operator authorization.",
        )

    target = str(args.get("target") or args.get("url") or args.get("endpoint") or args.get("path") or "").strip()
    if not target and scope_mode == "local_or_stdin" and args.get("stdin_text") is not None:
        target = "stdin"
    if not target:
        return _mcp_error(req_tool, t0, args, "missing_required_argument", "'target' is required for verified adapter dispatch.")

    store, manifest, eff_pid, eff_rid = _resolve_bound_store_and_manifest(args)
    if manifest is None:
        return _mcp_error(
            req_tool,
            t0,
            args,
            "scope_manifest_required",
            "Fail-closed ScopeManifest check rejected dispatch: bind an active project_id/run_id with a valid scope_manifest.",
        )

    if (STRIX_DIR / "EMERGENCY_STOP").is_file() or (store is not None and hasattr(store, "project_dir") and check_emergency_stop(store.project_dir)):
        return _mcp_error(req_tool, t0, args, "emergency_stop_active", "Adapter execution halted because EMERGENCY_STOP is active.")

    if scope_mode in ("host", "url", "public_domain", "usb_device") and not getattr(manifest, "authorization_confirmed", False):
        return _mcp_error(req_tool, t0, args, "authorization_not_confirmed", "ScopeManifest.authorization_confirmed is False; failing closed.")

    if scope_mode in ("host", "url", "public_domain"):
        ok_sc, sc_why = is_in_scope(target, manifest)
        if not ok_sc:
            return _mcp_error(req_tool, t0, args, "scope_blocked", f"Target '{target}' blocked by ScopeManifest ({sc_why}).")

    if scope_mode in ("local_dir", "local_or_stdin") and not (scope_mode == "local_or_stdin" and args.get("stdin_text") is not None):
        try:
            lp = Path(target).expanduser().resolve()
            if tr._is_blocked_local_artifact_path(lp):
                return _mcp_error(req_tool, t0, args, "blocked_sensitive_path", f"Sensitive path blocked by policy: {lp}")
        except Exception:
            return _mcp_error(req_tool, t0, args, "invalid_local_path", f"Invalid local artifact path: {target}")

    rec_type = str(args.get("record_type") or "A").strip().upper()
    port_num = safe_int(args.get("port"), 443, 1, 65535)
    timeout_s = safe_int(args.get("timeout"), 30, 1, 120)
    stdin_txt = str(args["stdin_text"]) if args.get("stdin_text") is not None else None
    js_mode = str(args.get("jsluice_mode") or "urls").strip()
    am_mode = str(args.get("amass_mode") or "enum").strip()

    exec_res = tr.run_verified_defensive_tool(
        canon_name,
        target,
        record_type=rec_type,
        port=port_num,
        stdin_text=stdin_txt,
        jsluice_mode=js_mode,
        amass_mode=am_mode,
        approved=approved,
        persist_evidence=_as_bool(args.get("persist_evidence"), True),
        store=store,
        manifest=manifest,
        exec_id=str(args.get("exec_id") or "MCP-ADP"),
        phase_id=str(args.get("phase_id") or "P05"),
        run_id=eff_rid,
        timeout=timeout_s,
    )

    raw_err = str(exec_res.get("error") or "")
    if not exec_res.get("ok") and (
        exec_res.get("requires_human_approval")
        or raw_err.startswith(("scope_blocked:", "TARGET_SCOPE_MISMATCH:", "blocked_sensitive_path:", "emergency_stop_active"))
        or "human_approval_required" in raw_err
    ):
        err_code = "human_approval_required" if exec_res.get("requires_human_approval") else raw_err.split(":", 1)[0]
        return _mcp_error(req_tool, t0, args, err_code, raw_err or f"Adapter '{canon_name}' blocked by safety control.")

    raw_stdout = str(exec_res.get("stdout_excerpt") or exec_res.get("stdout") or "")
    wrapped = wrap_untrusted_tool_output(
        canon_name,
        raw_stdout,
        exit_code=safe_int(exec_res.get("exit_code"), 0 if exec_res.get("ok") else 1),
    )

    outcome_and_recovery: dict[str, Any] = {}
    try:
        outcome_and_recovery = evaluate_tool_outcome_and_recovery(
            {
                "tool_id": canon_name,
                "tool_name": canon_name,
                "target": target,
                "methodology_id": str(args.get("methodology_id") or ""),
                "execution_status": "success" if exec_res.get("ok") else ("missing" if raw_err == "executable_not_found" else "failed"),
                "exit_code": exec_res.get("exit_code") if exec_res.get("exit_code") is not None else (0 if exec_res.get("ok") else 1),
                "stdout": raw_stdout,
                "stderr": str(exec_res.get("stderr_excerpt") or raw_err),
                "error": raw_err,
            },
            attempt_number=safe_int(args.get("attempt_number"), 1, 1, 5),
            max_retries=safe_int(args.get("max_retries"), 1, 0, 3),
            store=store,
            manifest=manifest,
            run_id=eff_rid,
        )
    except Exception:
        outcome_and_recovery = {}

    dur_ms = round((time.monotonic() - t0) * 1000, 2)
    ok_exec = bool(exec_res.get("ok"))
    payload = {
        "ok": ok_exec,
        "tool": canon_name,
        "project_id": eff_pid,
        "run_id": eff_rid,
        "adapter_schema": dict(schema),
        "execution": exec_res,
        "untrusted_output_audit": wrapped,
        "outcome_and_recovery": outcome_and_recovery,
        "duration_ms": dur_ms,
    }
    _log_telemetry(
        req_tool,
        args,
        safe_int(exec_res.get("items_count"), 1 if ok_exec else 0),
        status="ok" if ok_exec else "error",
        duration_ms=dur_ms,
        error="" if ok_exec else raw_err[:120],
        result_preview=f"adapter={canon_name}, ok={ok_exec}, items={exec_res.get('items_count', 0)}",
    )
    return {"isError": not ok_exec, "content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}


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
    if name in _TI_TOOL_SCHEMAS or name in EXTENDED_TOOLS:
        _sec_gate = McpToolSecTierGate.evaluate(name, operator_approved=_as_bool(args.get("operator_approved"), False))
        if not _sec_gate["allowed"]:
            return _mcp_error(name, t0, args, "sec_tier_denied", f"SecTier gate denied {name} ({_sec_gate['decision']})")
    try:
        if name == "strix_kali_tools_discover":
            sub_action = str(args.get("action") or "").strip().lower()
            if sub_action in ("adapters", "list_adapters", "adapter_schemas"):
                req_app_arg = args.get("requires_approval")
                req_app_filter = _as_bool(req_app_arg) if req_app_arg is not None else None
                res_adp = list_typed_adapter_schemas(
                    scope_mode=str(args.get("scope_mode") or ""),
                    requires_approval=req_app_filter,
                    category=str(args.get("category") or ""),
                    query=str(args.get("query") or args.get("tool_name") or ""),
                    include_kb=_as_bool(args.get("include_kb"), True),
                )
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                res_adp["ok"] = True
                res_adp["action"] = "adapters"
                res_adp["duration_ms"] = dur_ms
                _log_telemetry(name, args, res_adp["matched_count"], duration_ms=dur_ms, result_preview=f"adapters={res_adp['matched_count']}/{res_adp['total_registered_adapters']}")
                return {"content": [{"type": "text", "text": json.dumps(res_adp, indent=2)}]}
            if sub_action in ("audit", "audit_tools", "phase5_audit"):
                res_aud = audit_tool_intelligence_and_adapters(include_full_audit=True)
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                res_aud["action"] = "audit"
                res_aud["duration_ms"] = dur_ms
                _log_telemetry(name, args, res_aud.get("adapter_schemas_total", 0), duration_ms=dur_ms, result_preview=f"audit_adapters={res_aud.get('adapter_schemas_total')}, mcp_total={(res_aud.get('phase5_summary') or {}).get('mcp_tools_total')}")
                return {"content": [{"type": "text", "text": json.dumps(res_aud, indent=2)}]}
            if sub_action == "validate_cli":
                tname = str(args.get("tool_name") or args.get("tool") or "").strip()
                if not tname:
                    return _mcp_error(name, t0, args, "missing_required_argument", "'tool_name' is required for action='validate_cli'.")
                cli_args = _as_str_list(args.get("cli_args") if "cli_args" in args else args.get("args"))
                res_val = validate_adapter_or_cli_invocation(tname, cli_args)
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                res_val["ok"] = bool(res_val.get("valid"))
                res_val["action"] = "validate_cli"
                res_val["duration_ms"] = dur_ms
                _log_telemetry(name, args, 1 if res_val["valid"] else 0, duration_ms=dur_ms, result_preview=f"validate_cli={tname}, valid={res_val['valid']}")
                return {"isError": not bool(res_val["valid"]), "content": [{"type": "text", "text": json.dumps(res_val, indent=2)}]}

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
            try:
                from nexus.kali_web_100_catalog import get_kali_web_100_summary

                web100_sum = get_kali_web_100_summary()
            except Exception:
                web100_sum = {}
            adp_meta = audit_tool_intelligence_and_adapters(include_full_audit=_as_bool(args.get("include_audit"), False))
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            out = {
                "ok": True,
                "environment": env_f,
                "sandbox_image": inv.get("sandbox_image") or (inv.get("summary") or {}).get("sandbox_image", ""),
                "summary": inv.get("summary"),
                "kali_web_100_summary": web100_sum,
                "adapter_schemas_total": adp_meta.get("adapter_schemas_total", 54),
                "categories": sorted((inv.get("sandbox_by_category") if env_f == "sandbox" else inv.get("by_category") or {}).keys()),
                "matched_count": len(matched),
                "duration_ms": dur_ms,
                "tools": matched[:45],
            }
            if _as_bool(args.get("include_adapters"), False):
                out["adapter_schemas"] = list_typed_adapter_schemas(include_kb=False)
            if _as_bool(args.get("include_audit"), False):
                out["phase5_tool_audit"] = adp_meta
            _log_telemetry(name, args, len(matched), duration_ms=dur_ms, result_preview=f"env={env_f}, sandbox={((inv.get('summary') or {}).get('sandbox_functional', 0))}, host={((inv.get('summary') or {}).get('functional', 0))}, matched={len(matched)}")
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_select_tools":
            sub_action = str(args.get("action") or "").strip().lower()
            if sub_action == "dispatch_adapter":
                _disp_gate = McpToolSecTierGate.evaluate(
                    "strix_dispatch_verified_adapter",
                    operator_approved=_as_bool(args.get("operator_approved"), False),
                )
                if not _disp_gate["allowed"]:
                    return _mcp_error(
                        name,
                        t0,
                        args,
                        "sec_tier_denied",
                        f"SecTier gate denied dispatch_adapter ({_disp_gate['decision']})",
                        hint="Explicit operator_approved=true and active ScopeManifest are required for adapter dispatch.",
                    )
                return _dispatch_verified_adapter(name, args, t0)

            if sub_action in ("adapters", "list_adapters"):
                req_app_arg = args.get("requires_approval")
                req_app_filter = _as_bool(req_app_arg) if req_app_arg is not None else None
                res_adp = list_typed_adapter_schemas(
                    scope_mode=str(args.get("scope_mode") or ""),
                    requires_approval=req_app_filter,
                    category=str(args.get("category") or ""),
                    query=str(args.get("query") or args.get("task") or args.get("tool_name") or ""),
                    include_kb=True,
                )
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                res_adp["ok"] = True
                res_adp["action"] = "adapters"
                res_adp["duration_ms"] = dur_ms
                _log_telemetry(name, args, res_adp["matched_count"], duration_ms=dur_ms, result_preview=f"adapters={res_adp['matched_count']}")
                return {"content": [{"type": "text", "text": json.dumps(res_adp, indent=2)}]}

            mid_s = str(args.get("methodology_id") or args.get("methodology") or args.get("mid") or "").strip()
            mids_l = _as_str_list(args.get("methodology_ids") or args.get("methodologies"))
            if mid_s and mid_s not in mids_l:
                mids_l.insert(0, mid_s)
            techs_l = _as_str_list(args.get("technologies") or args.get("tech_stack") or args.get("tech") or args.get("stack"))
            ep_s = str(args.get("endpoint") or args.get("url") or args.get("path") or args.get("target") or args.get("domain") or "").strip()
            confl_l = _as_str_list(args.get("conflicting_results") or args.get("findings"))
            action_as_task = "" if sub_action in ("select", "extm200_recommend", "adaptive", "adapters", "dispatch_adapter") else str(args.get("action") or "").strip()
            task_s = str(
                args.get("task")
                or args.get("query")
                or args.get("q")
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
                or args.get("context")
                or args.get("instruction")
                or action_as_task
                or args.get("check")
                or ""
            ).strip()

            store_b, manifest_b, eff_pid, eff_rid = _resolve_bound_store_and_manifest(args)
            if sub_action == "extm200_recommend":
                q_ext = (mids_l[0] if mids_l else "") or task_s or " ".join(techs_l)
                if not q_ext:
                    return _mcp_error(name, t0, args, "missing_selection_signals", "Provide 'methodology_id' (e.g. EXTM-001) or 'task'/'query' for EXTM-200 tool recommendation.")
                ext_res = recommend_tools_for_extended_methodology(
                    q_ext,
                    target=ep_s,
                    technologies=techs_l,
                    domain=str(args.get("domain") or ""),
                    specialist_id=str(args.get("specialist_id") or ""),
                    allow_intrusive=_as_bool(args.get("allow_intrusive"), False),
                    store=store_b,
                    manifest=manifest_b,
                    run_id=eff_rid,
                    limit=_as_int(args.get("max_tools") if "max_tools" in args else args.get("limit"), 6, 1, 20),
                )
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                ext_res["action"] = "extm200_recommend"
                ext_res["duration_ms"] = dur_ms
                _log_telemetry(name, args, ext_res.get("matched_count", 0), status="ok" if ext_res.get("ok") else "error", duration_ms=dur_ms, result_preview=f"extm200={ext_res.get('matched_count', 0)}, blocked={ext_res.get('policy_blocked')}")
                return {"isError": bool(ext_res.get("policy_blocked")), "content": [{"type": "text", "text": json.dumps(ext_res, indent=2)}]}

            if not any((task_s, mids_l, techs_l, ep_s, confl_l)):
                return _mcp_error(
                    name,
                    t0,
                    args,
                    "missing_selection_signals",
                    "Provide at least one of 'task', 'methodology_id'/'methodology_ids', 'technologies', or 'endpoint' (aliases supported: query, topic, category, surface, finding, vulnerability).",
                    hint="Example: {\"task\": \"web reconnaissance and JS bundle inspection\", \"environment\": \"sandbox\"}",
                )
            if not techs_l and store_b is not None:
                try:
                    di_b = (
                        (store_b.load_run_dataset(eff_rid, "nexus_domain_intelligence", {}) if (eff_rid and hasattr(store_b, "load_run_dataset")) else {})
                        or store_b.load_dataset("nexus_domain_intelligence", {})
                        or {}
                    )
                    if isinstance(di_b.get("domain_intelligence"), dict):
                        di_b = di_b["domain_intelligence"]
                    techs_l = [str(x).strip() for x in (di_b.get("technologies") or []) if str(x).strip()]
                    if di_b.get("web_server") and str(di_b["web_server"]).strip() not in techs_l:
                        techs_l.append(str(di_b["web_server"]).strip())
                except Exception:
                    pass

            # Enrich EXTM-001..EXTM-200 methodologies before calling core 180 selector
            extm_ids = [m for m in mids_l if m.upper().startswith("EXTM-")]
            extm_guidance: dict[str, Any] | None = None
            if extm_ids or _as_bool(args.get("include_extm200"), False):
                q_ext = extm_ids[0] if extm_ids else (task_s or " ".join(techs_l))
                extm_guidance = recommend_tools_for_extended_methodology(
                    q_ext,
                    target=ep_s,
                    technologies=techs_l,
                    allow_intrusive=_as_bool(args.get("allow_intrusive"), False),
                    limit=4,
                )
                if not task_s and extm_guidance.get("matched_methodologies"):
                    m0 = extm_guidance["matched_methodologies"][0]
                    task_s = f"{m0.get('name', '')} {m0.get('domain', '')} {' '.join(m0.get('cli_tools') or [])}".strip()

            env_f = str(args.get("environment") or args.get("env") or "sandbox").strip().lower()
            if env_f not in ("sandbox", "host", "all"):
                env_f = "sandbox"
            _def_intr = os.environ.get("STRIX_ALLOW_INTRUSIVE", "").strip() == "1" or os.environ.get("STRIX_ALLOW_ALL", "").strip() == "1"
            _mem_override = os.environ.get("STRIX_GLOBAL_MEMORY_PATH", "").strip() or None
            eff_allow_intrusive = _as_bool(args.get("allow_intrusive"), _def_intr)
            eff_max_tools = _as_int(args.get("max_tools") if "max_tools" in args else args.get("limit"), 6, 1, 12)
            res = select_tools_for_task(
                task=task_s,
                methodology_id=mids_l[0] if mids_l else "",
                methodology_ids=mids_l,
                technologies=techs_l,
                endpoint=ep_s,
                conflicting_results=confl_l,
                allow_intrusive=eff_allow_intrusive,
                is_local_target=_as_bool(args.get("is_local_target"), False),
                max_tools=eff_max_tools,
                environment=env_f,
                memory_path=_mem_override,
            )
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["ok"] = True
            res["duration_ms"] = dur_ms
            if extm_guidance is not None:
                res["extm200_guidance"] = extm_guidance

            # Attach matching 54 ADAPTER_SCHEMAS safety/scope metadata
            try:
                from nexus.tool_registry import ADAPTER_SCHEMAS

                adp_matches = []
                for t in (res.get("selected_tools") or []):
                    t_nm = str(t.get("host_name") or t.get("name") or "")
                    c_nm = "httpx-toolkit" if t_nm == "httpx" else t_nm
                    if c_nm in ADAPTER_SCHEMAS:
                        s_meta = ADAPTER_SCHEMAS[c_nm]
                        adp_matches.append({
                            "tool_name": c_nm,
                            "scope_mode": s_meta.get("scope_mode"),
                            "requires_approval": bool(s_meta.get("requires_approval")),
                            "category": s_meta.get("category"),
                        })
                if adp_matches:
                    res["adapter_matches"] = adp_matches
                elif _as_bool(args.get("include_adapters"), False):
                    res["adapter_matches"] = []
            except Exception:
                pass

            # Optional UnifiedBrain.select_adaptive_tool wiring when bound ScopeManifest exists
            if sub_action == "adaptive" or _as_bool(args.get("use_unified_brain"), False):
                if store_b is not None and manifest_b is not None:
                    try:
                        from nexus.unified_brain import UnifiedBrain

                        brain = UnifiedBrain(store_b, manifest_b, run_id=eff_rid)
                        eff_mid_ub = mids_l[0] if mids_l else "live_host_discovery"
                        eff_rec_dec = _as_bool(args.get("record_decision"), False)
                        if hasattr(brain, "select_verified_adapter"):
                            ub_sel = brain.select_verified_adapter(
                                eff_mid_ub,
                                target=ep_s,
                                endpoint=ep_s or "/",
                                specialist_id=str(args.get("specialist_id") or ""),
                                allow_intrusive=eff_allow_intrusive,
                                approved=_as_bool(args.get("approved"), False),
                                max_tools=min(6, eff_max_tools),
                                record_decision=eff_rec_dec,
                            )
                        else:
                            ub_sel = brain.select_adaptive_tool(
                                eff_mid_ub,
                                endpoint=ep_s or "/",
                                specialist_id=str(args.get("specialist_id") or ""),
                                allow_intrusive=eff_allow_intrusive,
                                max_tools=min(6, eff_max_tools),
                                record_decision=eff_rec_dec,
                            )
                        res["unified_brain_adaptive_selection"] = ub_sel
                        if ub_sel.get("policy_blocked"):
                            res["ok"] = False
                            res["policy_blocked"] = True
                            res["policy_decision"] = ub_sel.get("policy_decision")
                    except Exception as exc_ub:
                        res["unified_brain_adaptive_error"] = str(exc_ub)
                else:
                    res["unified_brain_adaptive_status"] = "no_bound_project_manifest"

            try:
                from nexus.kali_web_100_catalog import WEB_TOOL_BY_ID

                web_matches = []
                for t in (res.get("selected_tools") or []):
                    t_id = str(t.get("name") or "")
                    w_rec = WEB_TOOL_BY_ID.get(t_id)
                    if w_rec is None and t_id == "httpx-toolkit":
                        w_rec = WEB_TOOL_BY_ID.get("httpx")
                    elif w_rec is None and t_id == "testssl":
                        w_rec = WEB_TOOL_BY_ID.get("testssl.sh")
                    elif w_rec is None and t_id == "wcvs":
                        w_rec = WEB_TOOL_BY_ID.get("Web-Cache-Vulnerability-Scanner")
                    elif w_rec is None and t_id == "DumpsterDiver":
                        w_rec = WEB_TOOL_BY_ID.get("dumpsterdiver")
                    if w_rec:
                        web_matches.append({
                            "tool_id": w_rec.get("tool_id"),
                            "display_name": w_rec.get("display_name"),
                            "domain": w_rec.get("domain"),
                            "primary_agent": w_rec.get("primary_agent"),
                            "supporting_agents": list(w_rec.get("supporting_agents") or []),
                            "mapped_methodologies": list(w_rec.get("mapped_methodologies") or []),
                            "approval_level": w_rec.get("approval_level"),
                            "requires_approval": bool(w_rec.get("requires_approval")),
                        })
                if web_matches:
                    res["kali_web_100_matches"] = web_matches
            except Exception:
                pass
            sel_names = [t.get("name", "") for t in (res.get("selected_tools") or [])]
            _log_telemetry(name, args, len(sel_names), duration_ms=dur_ms, result_preview=f"env={env_f}, selected=" + ",".join(sel_names[:8]))
            return {"isError": bool(res.get("policy_blocked")), "content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        if name == "strix_plan_finding_investigation":
            import urllib.parse as _up_mcp
            title_s = str(
                args.get("title")
                or args.get("finding_type")
                or args.get("vulnerability")
                or args.get("finding")
                or args.get("issue")
                or args.get("risk")
                or args.get("hypothesis")
                or args.get("cwe")
                or args.get("category")
                or args.get("task")
                or args.get("name")
                or args.get("query")
                or args.get("q")
                or args.get("summary")
                or ""
            ).strip()
            ev_s = str(
                args.get("evidence")
                or args.get("details")
                or args.get("output")
                or args.get("description")
                or args.get("poc")
                or args.get("context")
                or args.get("observation")
                or ""
            ).strip()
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
            if _as_bool(args.get("include_extm200"), True):
                try:
                    q_f = " ".join(x for x in (str(args.get("cwe") or ""), title_s, ev_s[:100]) if x).strip()
                    res["extm200_guidance"] = recommend_tools_for_extended_methodology(q_f, limit=3)
                except Exception:
                    pass
            if _as_bool(args.get("include_adapters"), True):
                try:
                    from nexus.tool_registry import ADAPTER_SCHEMAS

                    res["adapter_recommendations"] = [
                        {
                            "tool_name": ("httpx-toolkit" if tn == "httpx" else tn),
                            "scope_mode": ADAPTER_SCHEMAS["httpx-toolkit" if tn == "httpx" else tn]["scope_mode"],
                            "requires_approval": bool(ADAPTER_SCHEMAS["httpx-toolkit" if tn == "httpx" else tn]["requires_approval"]),
                        }
                        for tn in (res.get("selected_followup_tools") or [])
                        if ("httpx-toolkit" if tn == "httpx" else tn) in ADAPTER_SCHEMAS
                    ]
                except Exception:
                    pass
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["ok"] = True
            res["duration_ms"] = dur_ms
            ft_tools = res.get("selected_followup_tools") or []
            _log_telemetry(name, args, len(res.get("followup_tasks") or []), duration_ms=dur_ms, result_preview=f"ep={ep_s}, tasks={len(res.get('followup_tasks') or [])}, tools={','.join(ft_tools[:6])}")
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        if name == "strix_check_missing_tools":
            sub_action = str(args.get("action") or "").strip().lower()
            if sub_action in ("audit", "audit_tools", "phase5_audit"):
                res_aud = audit_tool_intelligence_and_adapters(include_full_audit=True)
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                res_aud["action"] = "audit"
                res_aud["duration_ms"] = dur_ms
                _log_telemetry(name, args, res_aud.get("adapter_schemas_total", 0), duration_ms=dur_ms, result_preview=f"audit_adapters={res_aud.get('adapter_schemas_total')}, mcp_total={(res_aud.get('phase5_summary') or {}).get('mcp_tools_total')}")
                return {"content": [{"type": "text", "text": json.dumps(res_aud, indent=2)}]}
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
            include_aud = _as_bool(args.get("include_audit"), False)
            res["adapter_schemas_summary"] = audit_tool_intelligence_and_adapters(include_full_audit=include_aud)
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["ok"] = True
            res["duration_ms"] = dur_ms
            _log_telemetry(name, args, res.get("missing_count", 0), duration_ms=dur_ms, result_preview=f"missing={res.get('missing_count', 0)}, sandbox={res['sandbox_summary']['sandbox_functional']}, host={res.get('functional_count', 0)}")
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        if name == "strix_optimize_tool_parameters":
            from nexus.execution_intelligence import optimize_tool_parameters
            from nexus.tool_registry import ADAPTER_SCHEMAS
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
            canon_t = "httpx-toolkit" if tname == "httpx" else tname
            if canon_t in ADAPTER_SCHEMAS:
                res["adapter_schema"] = dict(ADAPTER_SCHEMAS[canon_t])
            try:
                res["cli_flag_validation"] = validate_adapter_or_cli_invocation(
                    tname,
                    [str(f) for f in (res.get("recommended_cli_flags") or [])],
                )
            except Exception:
                pass
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["ok"] = True
            res["duration_ms"] = dur_ms
            _log_telemetry(name, args, len(res.get("recommended_cli_flags") or []), duration_ms=dur_ms, result_preview=f"tool={tname}, backend={res.get('backend_detected')}")
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        if name == "strix_classify_tool_error":
            from nexus.dynamic_reasoning_engine import classify_tool_failure_and_plan_recovery
            from nexus.execution_intelligence import classify_tool_error, select_safe_fallback_tool
            from nexus.tool_registry import ADAPTER_SCHEMAS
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
            exec_rec = {
                "tool_id": tname,
                "tool_name": tname,
                "target": str(args.get("target") or ""),
                "methodology_id": str(args.get("methodology_id") or ""),
                "exit_code": _ec_int,
                "stdout": str(args.get("stdout") or ""),
                "stderr": str(args.get("stderr") or ""),
                "execution_status": str(args.get("status") or ""),
                "policy_decision": str(args.get("policy_decision") or ""),
                "parser_status": str(args.get("parser_status") or ""),
            }
            p491_rec = classify_tool_failure_and_plan_recovery(
                exec_rec,
                attempt_number=safe_int(args.get("attempt_number"), 1, 1, 10),
                max_retries=safe_int(args.get("max_retries"), 1, 0, 5),
            )
            inv = discover_kali_tools()
            fb = select_safe_fallback_tool(
                tname,
                err_cls,
                inventory=inv,
                requires_auth=_as_bool(args.get("requires_auth"), False),
                allow_intrusive=_as_bool(args.get("allow_intrusive"), False),
            )
            if fb.get("selected"):
                fb_canon = "httpx-toolkit" if fb["selected"] == "httpx" else str(fb["selected"])
                if fb_canon in ADAPTER_SCHEMAS:
                    fb["requires_approval"] = bool(ADAPTER_SCHEMAS[fb_canon].get("requires_approval"))
                    fb["scope_mode"] = str(ADAPTER_SCHEMAS[fb_canon].get("scope_mode") or "")

            store_b, manifest_b, _pid, eff_rid = _resolve_bound_store_and_manifest(args)
            ub_rec = evaluate_tool_outcome_and_recovery(
                exec_rec,
                security_property=str(args.get("security_property") or ""),
                probe_token=str(args.get("probe_token") or ""),
                attempt_number=safe_int(args.get("attempt_number"), 1, 1, 10),
                max_retries=safe_int(args.get("max_retries"), 1, 0, 5),
                store=store_b,
                manifest=manifest_b,
                run_id=eff_rid,
            )
            res = {
                "ok": True,
                "error_classification": err_cls,
                "fallback_recommendation": fb,
                "phase49_1_failure_recovery": p491_rec,
                "unified_brain_outcome": ub_rec.get("unified_brain_outcome"),
                "untrusted_output_audit": ub_rec.get("untrusted_output_audit"),
                "adapter_fallback_safety": ub_rec.get("adapter_fallback_safety"),
            }
            if ub_rec.get("adaptive_fallback_suggestion") is not None:
                res["adaptive_fallback_suggestion"] = ub_rec["adaptive_fallback_suggestion"]
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["duration_ms"] = dur_ms
            _log_telemetry(name, args, 1 if fb.get("selected") else 0, duration_ms=dur_ms, result_preview=f"class={p491_rec.get('failure_classification')}, fb={fb.get('selected') or p491_rec.get('recommended_alternative_tool')}")
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        if name == "strix_tool_effectiveness_summary":
            from nexus.execution_intelligence import (
                GLOBAL_PROCESS_MANAGER,
                GLOBAL_RUN_TOOL_CACHE,
                compute_tool_effectiveness_scores,
            )
            store_obj, _manifest_obj, _eff_pid, eff_rid = _resolve_bound_store_and_manifest(args)
            eff = compute_tool_effectiveness_scores(store_obj, run_id=eff_rid)
            res = {
                "ok": True,
                "effectiveness": eff,
                "cache_telemetry": GLOBAL_RUN_TOOL_CACHE.telemetry(),
                "process_lifecycle": GLOBAL_PROCESS_MANAGER.status(),
                "adapter_schemas_summary": audit_tool_intelligence_and_adapters(include_full_audit=_as_bool(args.get("include_audit"), False)),
            }
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res["duration_ms"] = dur_ms
            _log_telemetry(name, args, len(eff.get("tools") or {}), duration_ms=dur_ms, result_preview=f"tools={len(eff.get('tools') or {})}")
            return McpToolSecTierGate.scrub_mcp_response({"content": [{"type": "text", "text": json.dumps(res, indent=2)}]})

        if name == "strix_dispatch_verified_adapter":
            return _dispatch_verified_adapter(name, args, t0)

        if name == "strix_adapter_lookup":
            req_app_arg = args.get("requires_approval")
            req_app_filter = _as_bool(req_app_arg) if req_app_arg is not None else None
            res_adp = list_typed_adapter_schemas(
                scope_mode=str(args.get("scope_mode") or ""),
                requires_approval=req_app_filter,
                category=str(args.get("category") or ""),
                query=str(args.get("query") or args.get("tool_name") or ""),
                include_kb=_as_bool(args.get("include_kb"), True),
            )
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res_adp["ok"] = True
            res_adp["duration_ms"] = dur_ms
            _log_telemetry(name, args, res_adp["matched_count"], duration_ms=dur_ms, result_preview=f"adapters={res_adp['matched_count']}/{res_adp['total_registered_adapters']}")
            return {"content": [{"type": "text", "text": json.dumps(res_adp, indent=2)}]}

        if name == "strix_extm200_tool_recommend":
            q_ext = str(args.get("methodology_id") or args.get("query") or args.get("task") or "").strip()
            if not q_ext:
                return _mcp_error(name, t0, args, "missing_required_argument", "'methodology_id' or 'query' is required.")
            store_b, manifest_b, _pid, eff_rid = _resolve_bound_store_and_manifest(args)
            res_ext = recommend_tools_for_extended_methodology(
                q_ext,
                target=str(args.get("target") or args.get("endpoint") or ""),
                technologies=_as_str_list(args.get("technologies")),
                domain=str(args.get("domain") or ""),
                specialist_id=str(args.get("specialist_id") or ""),
                allow_intrusive=_as_bool(args.get("allow_intrusive"), False),
                store=store_b,
                manifest=manifest_b,
                run_id=eff_rid,
                limit=safe_int(args.get("limit"), 8, 1, 25),
            )
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res_ext["duration_ms"] = dur_ms
            _log_telemetry(name, args, res_ext.get("matched_count", 0), status="ok" if res_ext.get("ok") else "error", duration_ms=dur_ms, result_preview=f"extm200={res_ext.get('matched_count', 0)}")
            return {"isError": bool(res_ext.get("policy_blocked")), "content": [{"type": "text", "text": json.dumps(res_ext, indent=2)}]}

        if name == "strix_tool_intelligence_audit":
            res_aud = audit_tool_intelligence_and_adapters(include_full_audit=_as_bool(args.get("include_full_audit"), True))
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            res_aud["duration_ms"] = dur_ms
            _log_telemetry(name, args, res_aud.get("adapter_schemas_total", 0), duration_ms=dur_ms, result_preview=f"audit_adapters={res_aud.get('adapter_schemas_total')}")
            return {"content": [{"type": "text", "text": json.dumps(res_aud, indent=2)}]}

        if name.startswith("strix_eco_") and name in EXTENDED_TOOLS:
            from strix_paths import load_optional_module; _eco = load_optional_module('mcp_ecosystem.strix_ecosystem_mcp_server'); _eco_call_tool = getattr(_eco, '_call_tool', None)
            eco_res = _eco_call_tool(name, args)
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            _log_telemetry(
                name,
                args,
                0 if eco_res.get("isError") else 1,
                status="error" if eco_res.get("isError") else "ok",
                duration_ms=dur_ms,
                result_preview=f"eco_dispatch={name}",
            )
            return McpToolSecTierGate.scrub_mcp_response(eco_res)

        return _mcp_error(name, t0, args, "unknown_tool", f"Unknown tool: {name}", hint="Available tools: " + ", ".join(t["name"] for t in TOOLS))
    except Exception as exc:
        return _mcp_error(name, t0, args, type(exc).__name__, f"Tool intelligence error ({name}): {exc}")


_CACHED_TOOLS_LIST_RESULT: dict[str, Any] = {"tools": TOOLS}


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(req, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") if isinstance(req.get("params"), dict) else {}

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
    if method == "shutdown":
        return {"jsonrpc": "2.0", "id": req_id, "result": None}
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        _log_telemetry("mcp:tools/list", {}, len(TOOLS), status="ok", result_preview="cached_tools_list")
        return {"jsonrpc": "2.0", "id": req_id, "result": _CACHED_TOOLS_LIST_RESULT}
    if method == "tools/call":
        targs = params.get("arguments") if "arguments" in params and params.get("arguments") is not None else {}
        res = McpToolSecTierGate.scrub_mcp_response(_call_tool(str(params.get("name", "")), targs))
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
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: invalid JSON"}}) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(req, dict):
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
