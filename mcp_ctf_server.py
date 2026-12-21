#!/usr/bin/env python3
"""
STRIX CTF Intelligence Node — Isolated Optional MCP Server (`$STRIX_HOME/mcp_ctf_server.py`).

Strictly isolated from Enterprise VAPT MCP (`mcp_strix_server.py` / `mcp-config.run.json`).
NOT loaded during enterprise VAPT runs when CTF mode is disabled.
"""
from __future__ import annotations
import os

import json
import sys
import urllib.parse
from pathlib import Path
from typing import Any

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent.parent if (Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox")) else (os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent))
if str(STRIX_DIR) not in sys.path:
    sys.path.insert(0, str(STRIX_DIR))

from ctf import (
    CTF_10_CATEGORY_MATRIX,
    CTFBudget,
    CTFChallengeSpec,
    CTFIntelligenceNode,
    CTFKnowledgeEngine,
    CTFScopePolicy,
    CTFToolSelector,
    analyze_artifact_deep,
    get_ctf_dashboard_snapshot,
    is_ctf_mode_enabled,
)
from nexus.mcp_observability import record_mcp_invocation, safe_float, safe_int, validate_tool_arguments

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "ctf_status",
        "description": "Return isolated CTF Intelligence Node status, mode flag, and challenge summary.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "ctf_discover_tools",
        "description": "Verify which Kali CTF tools are actually installed vs missing on the host.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "ctf_query_knowledge",
        "description": "Query the sanitized cross-challenge CTF knowledge base (no secrets or flags).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {"type": "string"},
                "clues": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer", "default": 8},
            },
        },
    },
    {
        "name": "ctf_solve_challenge",
        "description": "Run the 12-step autonomous CTF challenge lifecycle on an authorized challenge.",
        "inputSchema": {
            "type": "object",
            "required": ["title"],
            "properties": {
                "title": {"type": "string"},
                "description": {"type": "string"},
                "project_id": {"type": "string", "default": "CTF-MCP"},
                "artifact_paths": {"type": "array", "items": {"type": "string"}},
                "target_url": {"type": "string"},
                "allowed_origins": {"type": "array", "items": {"type": "string"}},
                "flag_formats": {"type": "array", "items": {"type": "string"}},
                "category_hint": {"type": "string"},
                "max_time_sec": {"type": "number", "default": 60.0},
                "max_tool_calls": {"type": "integer", "default": 20},
                "authorized": {"type": "boolean", "default": True},
                "expected_flag_sha256": {"type": "string", "default": "", "description": "Optional 64-hex blind SHA-256 flag oracle"},
                "deep_artifact_analysis": {"type": "boolean", "default": True, "description": "Enable Phase 4.8 Kaitai-informed deterministic artifact comprehension"},
            },
        },
    },
]


TOOLS: list[dict[str, Any]] = TOOLS_SCHEMA


def handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(args, dict):
        args = {}
    if name == "ctf_status":
        snap = get_ctf_dashboard_snapshot()
        snap["capability_matrix_10"] = CTF_10_CATEGORY_MATRIX
        return snap
    if name == "ctf_inspect_artifact_deep":
        return analyze_artifact_deep(
            str(args.get("artifact_path") or ""),
            description=str(args.get("description") or ""),
            flag_formats=[str(f) for f in (args.get("flag_formats") or [])] or None,
            expected_flag_sha256=str(args.get("expected_flag_sha256") or "").strip(),
        )
    if name == "ctf_discover_tools":
        return CTFToolSelector().discover_tools()
    if name == "ctf_query_knowledge":
        ke = CTFKnowledgeEngine()
        lessons = ke.retrieve_relevant_knowledge(
            category=str(args.get("category") or ""),
            indicators=[str(c) for c in (args.get("clues") or [])],
            limit=safe_int(args.get("limit"), 8, 1, 50),
        )
        return {"count": len(lessons), "lessons": lessons}
    if name == "ctf_solve_challenge":
        if not is_ctf_mode_enabled():
            return {
                "error": "ctf_mode_disabled",
                "message": "Enable STRIX_CTF_MODE=1 or POST /api/ctf/mode before invoking ctf_solve_challenge.",
            }
        target_url = str(args.get("target_url") or "")
        allowed = [str(o) for o in (args.get("allowed_origins") or [])]
        if target_url:
            p = urllib.parse.urlparse(target_url)
            if p.scheme in ("http", "https") and p.netloc:
                origin = f"{p.scheme}://{p.netloc}"
                if origin not in allowed:
                    allowed.append(origin)
        spec = CTFChallengeSpec(
            title=str(args.get("title") or "Untitled CTF Challenge"),
            description=str(args.get("description") or ""),
            project_id=str(args.get("project_id") or "CTF-MCP"),
            artifact_paths=[str(p) for p in (args.get("artifact_paths") or [])],
            target_url=target_url,
            flag_formats=[str(f) for f in (args.get("flag_formats") or [])]
            or [r"flag\{[^}\r\n]{3,128}\}", r"CTF\{[^}\r\n]{3,128}\}"],
            category_hint=str(args.get("category_hint") or ""),
            scope=CTFScopePolicy(
                authorized=bool(args.get("authorized", True)),
                authorization_ref="AUTHORIZED-CTF-MCP",
                allowed_origins=allowed,
                allow_network=bool(target_url or allowed),
            ),
            budget=CTFBudget(
                max_time_sec=safe_float(args.get("max_time_sec"), 60.0, 1.0, 600.0),
                max_tool_calls=safe_int(args.get("max_tool_calls"), 20, 1, 100),
            ),
            expected_flag_sha256=str(args.get("expected_flag_sha256") or "").strip(),
            deep_artifact_analysis=bool(args.get("deep_artifact_analysis", True)),
        )
        return CTFIntelligenceNode().solve_challenge(spec)
    return {
        "ok": False,
        "error": f"unknown_ctf_tool:{name}",
        "server": "strix-ctf-intelligence-node",
        "tool": name,
        "available_tools": [t["name"] for t in TOOLS_SCHEMA],
        "hint": "Pass a valid tool name from available_tools with a JSON object for arguments.",
    }


_CTF_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    str(t.get("name") or ""): dict(t.get("inputSchema") or {})
    for t in TOOLS
    if isinstance(t, dict) and t.get("name")
}


def _log_ctf_telemetry(tool_name: str, args: dict[str, Any], result_count: int, *, status: str = "ok", duration_ms: float = 0.0, error: str = "", validation_ok: bool = True) -> None:
    import os as _os
    safe_a = args if isinstance(args, dict) else {}
    eff_pid = str(safe_a.get("project_id") or _os.environ.get("STRIX_ACTIVE_PROJECT_ID", "")).strip()
    eff_rid = str(safe_a.get("run_id") or _os.environ.get("STRIX_ACTIVE_RUN_ID", "")).strip()
    if not eff_pid and _os.environ.get("STRIX_INTERACTIVE_SESSION_FILE"):
        try:
            from nexus.interactive_session_bridge import resolve_interactive_ids
            s_pid, s_rid, _ = resolve_interactive_ids()
            eff_pid = eff_pid or s_pid
            eff_rid = eff_rid or s_rid
        except Exception:
            pass
    record_mcp_invocation(
        server="strix-ctf-intelligence-node",
        tool_name=tool_name,
        args=safe_a,
        duration_ms=duration_ms,
        status=status,
        result_count=result_count,
        error=str(error)[:160] if error else "",
        validation_ok=validation_ok,
        project_id=eff_pid,
        run_id=eff_rid,
        action=str(safe_a.get("category_hint") or safe_a.get("category") or "")[:64],
        query=str(safe_a.get("title") or safe_a.get("category") or "")[:120],
        log_path=STRIX_DIR / "logs" / "mcp_telemetry.jsonl",
    )


def _call_tool(name: str, args: Any) -> dict[str, Any]:
    import time as _t
    t0 = _t.monotonic()
    if isinstance(args, str):
        try:
            parsed = json.loads(args) if args.strip() else {}
            args = parsed if isinstance(parsed, dict) else {}
        except Exception:
            _log_ctf_telemetry(name, {}, 0, status="error", duration_ms=(_t.monotonic() - t0) * 1000.0, error="invalid_json_arguments", validation_ok=False)
            return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "invalid_json_arguments", "tool": name}, indent=2)}]}
    if not isinstance(args, dict):
        _log_ctf_telemetry(name, {}, 0, status="error", duration_ms=(_t.monotonic() - t0) * 1000.0, error="non_dict_arguments", validation_ok=False)
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "arguments_must_be_object", "tool": name}, indent=2)}]}
    _tschema = _CTF_TOOL_SCHEMAS.get(name)
    _val_ok, _val_errs = validate_tool_arguments(_tschema, args) if _tschema else (True, [])
    _hard_errs = [
        e for e in _val_errs
        if e.startswith("invalid_type:") and len(e.split(":")) >= 2 and isinstance(args.get(e.split(":")[1]), (list, dict))
    ]
    if _hard_errs:
        _log_ctf_telemetry(name, args, 0, status="error", duration_ms=(_t.monotonic() - t0) * 1000.0, error=f"schema_validation_failed:{','.join(_hard_errs[:3])}", validation_ok=False)
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "schema_validation_failed", "validation_errors": _hard_errs, "tool": name}, indent=2)}]}
    try:
        res = handle_tool_call(name, args)
        has_err = isinstance(res, dict) and bool(res.get("error"))
        _log_ctf_telemetry(
            name,
            args,
            int(res.get("count") or len((res.get("flags") or {}).get("valid") or []) or (0 if has_err else 1)) if isinstance(res, dict) else 0,
            status="error" if has_err else "ok",
            duration_ms=(_t.monotonic() - t0) * 1000.0,
            error=str(res.get("error") or "") if has_err else "",
        )
        return {
            **({"isError": True} if has_err else {}),
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
        }
    except Exception as exc:
        _log_ctf_telemetry(name, args, 0, status="error", duration_ms=(_t.monotonic() - t0) * 1000.0, error=str(exc))
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)[:240], "tool": name}, indent=2)}]}


def handle_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    import time as _t
    mid = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "initialize":
        _log_ctf_telemetry("mcp:initialize", {}, len(TOOLS_SCHEMA), status="ok")
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "strix-ctf-intelligence-node", "version": "1.0.0"},
                "capabilities": {"tools": {}},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        _log_ctf_telemetry("mcp:tools/list", {}, len(TOOLS_SCHEMA), status="ok")
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS_SCHEMA}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") if "arguments" in params and params.get("arguments") is not None else {}
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": _call_tool(tname, targs),
        }
    if mid is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": mid,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: invalid JSON"}}) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(msg, dict):
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
