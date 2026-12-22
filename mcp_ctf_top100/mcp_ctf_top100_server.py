#!/usr/bin/env python3
"""
STRIX CTF Top-100 Ecosystem & Solver MCP Server (`$STRIX_CTF_HOME/mcp_ctf_top100/mcp_ctf_top100_server.py`).

Companion isolated MCP server augmenting `strix-ctf-intelligence-node` without altering
frozen 26-tool legacy contracts. Registered under `mcp-ctf-top100-config.json` and gated
by CTF mode / `McpToolSecTierGate` / `CTFScopePolicy`.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

STRIX_DIR = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
MCP_TELEMETRY_LOG = STRIX_DIR / "logs" / "mcp_telemetry.jsonl"
if str(STRIX_DIR) not in sys.path:
    sys.path.insert(0, str(STRIX_DIR))

for _pk in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
    os.environ.pop(_pk, None)

_BOUND_PROJECT_ID = ""
_BOUND_RUN_ID = ""

from ctf.tool_selector import CTFToolSelector
from ctf.top100_catalog import CTFKnowledge100Store
from nexus.burp_ai_passive_intel import McpToolSecTierGate
from nexus.mcp_observability import record_mcp_invocation, safe_int, validate_tool_arguments

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "ctf100_status",
        "description": "Return Top-100 CTF repository status, ingested skill/TTP counts, and verified host CLI + Python solver availability.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "ctf100_query_skills",
        "description": "Search prompt-injection-sanitized CTF skills & playbooks across ingested Top-100 GitHub repositories (FTS5).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {"type": "string"},
                "query": {"type": "string"},
                "keywords": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer", "default": 6},
            },
        },
    },
    {
        "name": "ctf100_query_ttps",
        "description": "Query structured CTF TTPs, indicator triggers, failure pivots, and false-positive guards across all 11 categories.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {"type": "string"},
                "query": {"type": "string"},
                "keywords": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer", "default": 8},
            },
        },
    },
    {
        "name": "ctf100_re_pwn_triage",
        "description": "Run strictly read-only static ELF/binary triage (checksec, radare2/objdump functions, ROPgadget summary, one_gadget check) with zero host binary execution.",
        "inputSchema": {
            "type": "object",
            "required": ["binary_path"],
            "properties": {
                "binary_path": {"type": "string"},
                "include_gadgets": {"type": "boolean", "default": True},
            },
        },
    },
]

TOOLS: list[dict[str, Any]] = TOOLS_SCHEMA
_SCHEMAS_BY_NAME = {t["name"]: t["inputSchema"] for t in TOOLS_SCHEMA}


def handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    args = args if isinstance(args, dict) else {}
    store = CTFKnowledge100Store()
    selector = CTFToolSelector()

    if name == "ctf100_status":
        inv = selector.discover_tools()
        return {
            "ok": True,
            "kb_summary": store.get_summary(),
            "tools_summary": inv.get("summary"),
            "python_libraries": inv.get("python_libraries"),
            "python_libraries_by_env": inv.get("python_libraries_by_env"),
        }
    def _extract_keywords(a: dict[str, Any]) -> list[str]:
        kws_raw = [str(k).strip() for k in (a.get("keywords") or []) if str(k).strip()]
        q_str = str(a.get("query") or "").strip()
        if q_str:
            for tok in re.findall(r"[A-Za-z0-9_+-]{2,}", q_str):
                if tok not in kws_raw:
                    kws_raw.append(tok)
        return kws_raw

    def _clean_skill_titles(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        cleaned: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row) if isinstance(row, dict) else {"value": row}
            t = str(item.get("title") or "").strip()
            if not t or t in ("---", "===", "```") or t.startswith(("<div", "<p ", "<p>", "<img", "<h1", "<picture", "<!--", "<a ", "![")):
                fallback = str(item.get("slug") or item.get("source_file") or item.get("skill_name") or item.get("file_path") or item.get("repo_id") or item.get("skill_id") or "ctf-skill").strip()
                item["title"] = Path(fallback).stem if ("/" in fallback or fallback.endswith(".md")) else fallback
            cleaned.append(item)
        return cleaned

    if name == "ctf100_query_skills":
        cat = str(args.get("category") or "").strip()
        kws = _extract_keywords(args)
        lim = safe_int(args.get("limit"), 6, 1, 30)
        items = _clean_skill_titles(store.query_skills(category=cat, keywords=kws, limit=lim))
        return {"ok": True, "count": len(items), "skills": items}
    if name == "ctf100_query_ttps":
        cat = str(args.get("category") or "").strip()
        kws = _extract_keywords(args)
        lim = safe_int(args.get("limit"), 8, 1, 30)
        ttps = store.query_ttps(category=cat, keywords=kws, limit=lim)
        return {"ok": True, "count": len(ttps), "ttps": ttps}
    if name == "ctf100_re_pwn_triage":
        raw_bp = str(args.get("binary_path") or "").strip()
        if not raw_bp or "\x00" in raw_bp:
            return {"ok": False, "error": "invalid_binary_path"}
        bp = Path(raw_bp).expanduser().resolve()
        home = Path.home()
        strix_home = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
        blocked_paths = (
            "/etc", "/proc", "/sys", "/dev", "/root",
            str(home / ".ssh"), str(home / ".gnupg"), str(home / ".aws"),
            str(strix_home / "auth_profiles"), str(strix_home / "strix_config.json"),
            str(strix_home / "config.json"), str(strix_home / "enterprise_p65_state" / "keys"),
            str(strix_home / "cli-config.json"), str(strix_home / ".env"),
        )
        for blk in blocked_paths:
            if str(bp) == blk or str(bp).startswith(blk + "/"):
                return {"ok": False, "error": "blocked_sensitive_path"}
        if not bp.is_file():
            return {"ok": False, "error": f"binary_not_found:{bp}"}
        inv = selector.discover_tools()["tools"]
        env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}

        def _run_pg_cmd(argv: list[str], to_sec: float) -> tuple[str, str]:
            import signal as _signal
            proc = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env=env, shell=False, start_new_session=True,
            )
            try:
                so, se = proc.communicate(timeout=to_sec)
                return so or "", se or ""
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), _signal.SIGKILL)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
                raise TimeoutError(f"timed_out_after_{to_sec}s")

        out: dict[str, Any] = {"ok": True, "binary": str(bp), "size_bytes": bp.stat().st_size, "static_only": True}
        for tname, targs in (("file", [str(bp)]), ("checksec", [f"--file={bp}"]), ("readelf", ["-hS", str(bp)])):
            tinfo = inv.get(tname) or {}
            if tinfo.get("installed"):
                try:
                    so, se = _run_pg_cmd([tinfo["path"], *targs], 8.0)
                    out[tname] = (so or se or "")[:4096]
                except Exception as exc:
                    out[f"{tname}_error"] = str(exc)
        r2 = inv.get("radare2") or {}
        if r2.get("installed"):
            try:
                so, _ = _run_pg_cmd([r2["path"], "-2", "-q", "-c", "aaa;afl", str(bp)], 15.0)
                out["radare2_functions"] = (so or "")[:6144]
            except Exception as exc:
                out["radare2_error"] = str(exc)
        if args.get("include_gadgets", True):
            rg = inv.get("ROPgadget") or {}
            if rg.get("installed"):
                try:
                    so, _ = _run_pg_cmd([rg["path"], "--binary", str(bp), "--depth", "4"], 15.0)
                    lines = [ln for ln in (so or "").splitlines() if re.search(r"pop |ret|syscall|int 0x80|leave", ln)]
                    out["rop_gadgets_sample"] = lines[:40]
                    out["rop_gadgets_matched"] = len(lines)
                except Exception as exc:
                    out["rop_gadgets_error"] = str(exc)
        return out

    return {"ok": False, "error": f"unknown_tool:{name}", "available_tools": list(_SCHEMAS_BY_NAME.keys())}


def _resolve_ids(args: dict[str, Any]) -> tuple[str, str]:
    eff_pid = str(args.get("project_id") or _BOUND_PROJECT_ID or os.environ.get("STRIX_ACTIVE_PROJECT_ID", "")).strip()
    eff_rid = str(args.get("run_id") or _BOUND_RUN_ID or os.environ.get("STRIX_ACTIVE_RUN_ID", "")).strip()
    if not eff_pid and os.environ.get("STRIX_INTERACTIVE_SESSION_FILE"):
        try:
            from nexus.interactive_session_bridge import resolve_interactive_ids
            s_pid, s_rid, _ = resolve_interactive_ids()
            eff_pid = eff_pid or s_pid
            eff_rid = eff_rid or s_rid
        except Exception:
            pass
    return eff_pid, eff_rid


def _call_tool(name: str, args: Any) -> dict[str, Any]:
    t0 = time.monotonic()
    if isinstance(args, str):
        try:
            args = json.loads(args) if args.strip() else {}
        except Exception:
            return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "invalid_json_arguments"})}]}
    if not isinstance(args, dict):
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "arguments_must_be_object"})}]}

    eff_pid, eff_rid = _resolve_ids(args)
    schema = _SCHEMAS_BY_NAME.get(name)
    _, verrs = validate_tool_arguments(schema, args) if schema else (True, [])
    if schema and schema.get("required"):
        missing = [r for r in schema["required"] if not str(args.get(r) or "").strip()]
        if missing:
            record_mcp_invocation(
                server="strix-ctf-top100", tool_name=name, args=args,
                duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                status="error", result_count=0, error="missing_required",
                validation_ok=False, project_id=eff_pid, run_id=eff_rid, log_path=MCP_TELEMETRY_LOG,
            )
            return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "missing_required", "missing": missing})}]}
    if verrs:
        hard = [e for e in verrs if e.startswith("invalid_type:")]
        if hard:
            record_mcp_invocation(
                server="strix-ctf-top100", tool_name=name, args=args,
                duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                status="error", result_count=0, error="schema_validation_failed",
                validation_ok=False, project_id=eff_pid, run_id=eff_rid, log_path=MCP_TELEMETRY_LOG,
            )
            return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "schema_validation_failed", "details": hard})}]}

    gate = McpToolSecTierGate.evaluate(name, operator_approved=bool(args.get("operator_approved", False)))
    if not gate["allowed"]:
        record_mcp_invocation(
            server="strix-ctf-top100", tool_name=name, args=args,
            duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
            status="error", result_count=0, error="sec_tier_denied",
            validation_ok=False, project_id=eff_pid, run_id=eff_rid, log_path=MCP_TELEMETRY_LOG,
        )
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "sec_tier_denied", "gate": gate})}]}

    try:
        res = handle_tool_call(name, args)
    except Exception as exc:
        res = {"ok": False, "error": f"tool_exception:{exc}"}
    has_err = bool(res.get("error")) or (res.get("ok") is False)
    record_mcp_invocation(
        server="strix-ctf-top100",
        tool_name=name,
        args=args,
        duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
        status="error" if has_err else "ok",
        result_count=int(res.get("count") or (1 if res.get("ok") else 0)),
        error=str(res.get("error") or "")[:160],
        validation_ok=not has_err,
        project_id=eff_pid,
        run_id=eff_rid,
        log_path=MCP_TELEMETRY_LOG,
    )
    return McpToolSecTierGate.scrub_mcp_response({
        **({"isError": True} if has_err else {}),
        "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
    })


def handle_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(msg, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    mid = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "strix-ctf-top100", "version": "1.0.0"}, "capabilities": {"tools": {}}}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "shutdown":
        return {"jsonrpc": "2.0", "id": mid, "result": None}
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS_SCHEMA}}
    if method == "tools/call":
        return {"jsonrpc": "2.0", "id": mid, "result": _call_tool(str(params.get("name") or ""), params.get("arguments") or {})}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    global _BOUND_PROJECT_ID, _BOUND_RUN_ID
    argv = sys.argv[1:]
    for i, tok in enumerate(argv):
        if tok == "--project-id" and i + 1 < len(argv):
            _BOUND_PROJECT_ID = argv[i + 1].strip()
        elif tok.startswith("--project-id="):
            _BOUND_PROJECT_ID = tok.split("=", 1)[1].strip()
        elif tok == "--run-id" and i + 1 < len(argv):
            _BOUND_RUN_ID = argv[i + 1].strip()
        elif tok.startswith("--run-id="):
            _BOUND_RUN_ID = tok.split("=", 1)[1].strip()
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except Exception:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
