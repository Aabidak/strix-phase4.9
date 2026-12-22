#!/usr/bin/env python3
"""
STRIX — Unified MCP Reliability & Invocation Observability (`nexus/mcp_observability.py`).

Provides shared JSONL observability across all STRIX MCP servers:
  - `strix-tool-intelligence` (`mcp_tool_intel_server.py`)
  - `strix-knowledge-base` (`mcp_kb_server.py`)
  - `strix-live-intelligence` (`mcp_live_intel_server.py`)
  - `strix-ctf-intelligence-node` (`mcp_ctf_server.py`)

Tracks server availability, tool discovery, argument validation, execution duration,
classified errors, and audits configured-but-never-invoked MCP tools per run.
"""
from __future__ import annotations

import datetime
import json
import os
import time
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
MCP_TELEMETRY_LOG = STRIX_HOME / "logs" / "mcp_telemetry.jsonl"
MCP_TEST_TELEMETRY_LOG = STRIX_HOME / "logs" / "mcp_test_telemetry.jsonl"

_SYNTHETIC_TEST_PROJECT_PREFIXES: tuple[str, ...] = (
    "PRJ-TEST", "PRJ-P4", "PRJ-P3", "PRJ-P1", "PRJ-REPRO", "PRJ-SYNTH",
    "PRJ-E2E", "PRJ-NG", "PRJ-MCP", "PRJ-RO", "PRJ-BENCH", "PRJ-REC",
    "PRJ-SUB", "PRJ-OP", "PRJ-DUAL", "PRJ-KALI", "PRJ-CTF", "PRJ-DI-",
    "PRJ-DEEP", "CTF-QA", "TEST-",
)
_SYNTHETIC_TEST_RUN_PREFIXES: tuple[str, ...] = (
    "RUN-TEST", "RUN-P4", "RUN-P3", "RUN-P1", "RUN-E2E", "RUN-NG",
    "RUN-SYNTH", "RUN-BENCH", "RUN-REC", "RUN-QA", "RUN-DI-", "RUN-DEEP",
    "TEST-",
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def safe_int(
    val: Any,
    default: int = 0,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    """Safely parse integer MCP arguments without raising ValueError/TypeError or coercing booleans."""
    if val is None or isinstance(val, bool) or val == "":
        res = int(default)
    else:
        try:
            res = int(val)
        except (ValueError, TypeError, OverflowError):
            try:
                res = int(float(str(val).strip()))
            except (ValueError, TypeError, OverflowError):
                res = int(default)
    if min_val is not None and res < min_val:
        res = min_val
    if max_val is not None and res > max_val:
        res = max_val
    return res


def safe_float(
    val: Any,
    default: float = 0.0,
    min_val: float | None = None,
    max_val: float | None = None,
) -> float:
    """Safely parse floating-point MCP arguments without raising ValueError/TypeError or coercing booleans."""
    if val is None or isinstance(val, bool) or val == "":
        res = float(default)
    else:
        try:
            res = float(val)
            if res != res or res in (float("inf"), float("-inf")):  # NaN / Inf guard
                res = float(default)
        except (ValueError, TypeError, OverflowError):
            res = float(default)
    if min_val is not None and res < min_val:
        res = min_val
    if max_val is not None and res > max_val:
        res = max_val
    return res


def validate_tool_arguments(tool_schema: dict[str, Any] | None, args: dict[str, Any]) -> tuple[bool, list[str]]:
    """Lightweight schema validation for MCP tool inputs (`required` & primitive types)."""
    if not isinstance(tool_schema, dict):
        return True, []
    errors: list[str] = []
    if not isinstance(args, dict):
        return False, ["arguments must be a JSON object"]
    required = tool_schema.get("required") or []
    for req_k in required:
        if req_k not in args or args.get(req_k) in (None, ""):
            errors.append(f"missing_required_argument:{req_k}")
    props = tool_schema.get("properties") or {}
    type_map = {
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "array": list,
        "object": dict,
    }
    for k, val in args.items():
        if val is None or k not in props:
            continue
        raw_t = (props[k] or {}).get("type") or ""
        if isinstance(raw_t, list):
            allowed_types = tuple(t for t in raw_t if t in type_map)
            py_tuple = tuple(type_map[t] for t in allowed_types if not isinstance(type_map[t], tuple))
            # Flatten any tuple entries like ("number": (int, float))
            flat_types: list[type[Any]] = []
            for t in allowed_types:
                mapped = type_map[t]
                if isinstance(mapped, tuple):
                    flat_types.extend(mapped)
                else:
                    flat_types.append(mapped)
            if flat_types:
                ok_t = isinstance(val, tuple(flat_types))
                if ok_t and isinstance(val, bool) and "boolean" not in allowed_types:
                    ok_t = False
                if not ok_t:
                    errors.append(f"invalid_type:{k}:expected_{'|'.join(allowed_types)}")
        else:
            exp_t = str(raw_t)
            py_t = type_map.get(exp_t)
            if py_t is not None and not isinstance(val, py_t):
                # In Python bool is a subclass of int; reject bool for integer/number
                errors.append(f"invalid_type:{k}:expected_{exp_t}")
            elif exp_t in ("integer", "number") and isinstance(val, bool):
                errors.append(f"invalid_type:{k}:expected_{exp_t}")
        prop_spec = props[k] or {}
        enum_vals = prop_spec.get("enum")
        if isinstance(enum_vals, list) and enum_vals and val not in enum_vals:
            errors.append(f"invalid_enum:{k}:expected_one_of_{'|'.join(str(x) for x in enum_vals[:10])}")
        if isinstance(val, list) and isinstance(prop_spec.get("items"), dict):
            item_t = str(prop_spec["items"].get("type") or "")
            item_py = type_map.get(item_t)
            if item_py is not None:
                for idx_i, iv in enumerate(val):
                    if not isinstance(iv, item_py) or (item_t in ("integer", "number") and isinstance(iv, bool)):
                        errors.append(f"invalid_item_type:{k}[{idx_i}]:expected_{item_t}")
                        break
    return len(errors) == 0, errors


def classify_telemetry_scope(project_id: str, run_id: str, tool_name: str = "") -> str:
    """Classify an MCP telemetry record into run_bound, test_scoped, or unscoped."""
    pid = str(project_id or "").strip()
    rid = str(run_id or "").strip()
    tn = str(tool_name or "").strip().lower()
    if (
        os.environ.get("STRIX_TEST_MODE", "").strip() == "1"
        or os.environ.get("STRIX_TEST_ISOLATION", "").strip() == "1"
    ):
        return "test_scoped"
    for _env_dir in ("STRIX_PROJECTS_DIR", "STRIX_PROJECTS_ROOT", "STRIX_HOME_OVERRIDE"):
        if os.environ.get(_env_dir, "").strip().startswith(("/tmp/", "/var/tmp/")):
            return "test_scoped"
    if (
        tn.startswith("unknown_mcp_tool")
        or rid.upper().startswith(_SYNTHETIC_TEST_RUN_PREFIXES)
        or pid.upper().startswith(_SYNTHETIC_TEST_PROJECT_PREFIXES)
    ):
        return "test_scoped"
    if not pid or not rid:
        return "unscoped"
    return "run_bound"


def record_mcp_invocation(
    *,
    server: str,
    tool_name: str,
    args: dict[str, Any],
    duration_ms: float,
    status: str = "ok",
    result_count: int = 0,
    error: str = "",
    error_class: str = "",
    validation_ok: bool = True,
    project_id: str = "",
    run_id: str = "",
    action: str = "",
    query: str = "",
    result_preview: str = "",
    log_path: Path = MCP_TELEMETRY_LOG,
) -> dict[str, Any]:
    """Append a normalized MCP invocation record, isolating synthetic test calls from operational telemetry."""
    safe_args = args if isinstance(args, dict) else {}
    resolved_pid = str(project_id or safe_args.get("project_id") or "").strip()
    resolved_rid = str(run_id or safe_args.get("run_id") or "").strip()
    resolved_action = str(
        action
        or safe_args.get("action")
        or safe_args.get("mode")
        or safe_args.get("environment")
        or safe_args.get("category_hint")
        or ""
    )[:64]
    resolved_query = str(
        query
        or safe_args.get("query")
        or safe_args.get("title")
        or safe_args.get("task")
        or safe_args.get("target")
        or safe_args.get("category")
        or ""
    )[:120]
    clean_error = str(error or "")[:240]
    try:
        from enterprise.safety import redact_sensitive as _mcp_redact
        resolved_query = _mcp_redact(resolved_query)[:120]
        if result_preview:
            result_preview = _mcp_redact(str(result_preview))[:200]
        if clean_error:
            clean_error = _mcp_redact(clean_error)[:240]
    except Exception:
        pass
    eff_error_class = str(error_class or "").strip()
    if not eff_error_class and (status != "ok" or clean_error):
        low_e = clean_error.lower()
        if "sec_tier" in low_e or "denied" in low_e or "blocked" in low_e or "unauthorized" in low_e or "approval" in low_e:
            eff_error_class = "policy_denied"
        elif "timeout" in low_e or "timed out" in low_e:
            eff_error_class = "timeout"
        elif "invalid_json" in low_e or "schema_validation" in low_e or "missing_required" in low_e or "arguments_must_be_object" in low_e or "non_dict" in low_e:
            eff_error_class = "validation_error"
        elif "not_found" in low_e or "unknown_tool" in low_e or "no such file" in low_e:
            eff_error_class = "not_found"
        else:
            eff_error_class = "runtime_error"
    scope_tag = classify_telemetry_scope(resolved_pid, resolved_rid, tool_name)
    effective_log = Path(log_path)
    if effective_log == MCP_TELEMETRY_LOG:
        env_log = os.environ.get("STRIX_MCP_TELEMETRY_LOG", "").strip()
        if env_log:
            effective_log = Path(env_log)
        elif scope_tag == "test_scoped":
            effective_log = MCP_TEST_TELEMETRY_LOG
    rec: dict[str, Any] = {
        "timestamp": _utc_now(),
        "server": server,
        "tool": tool_name,
        "action": resolved_action,
        "query": resolved_query,
        "project_id": resolved_pid,
        "run_id": resolved_rid,
        "telemetry_scope": scope_tag,
        "arg_keys": sorted(str(k) for k in safe_args.keys())[:20],
        "validation_ok": bool(validation_ok),
        "result_count": safe_int(result_count, 0),
        "status": status,
        "error_class": eff_error_class,
        "error": clean_error,
        "duration_ms": round(safe_float(duration_ms, 0.0), 2),
    }
    if result_preview:
        rec["result_preview"] = str(result_preview)[:200]
    try:
        effective_log.parent.mkdir(parents=True, exist_ok=True)
        try:
            from nexus.observability import rotate_jsonl_if_needed
            rotate_jsonl_if_needed(effective_log)
        except Exception:
            pass
        with effective_log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    except Exception:
        pass
    return rec


def audit_mcp_usage(
    *,
    mcp_config_path: Path | None = None,
    run_id: str = "",
    project_id: str = "",
    exclude_unscoped: bool = False,
    log_path: Path = MCP_TELEMETRY_LOG,
) -> dict[str, Any]:
    """
    Compare configured MCP servers/tools against actual recorded invocations.
    Explicitly separates `invoked_tools` from `configured_but_never_invoked` so
    server startup is NEVER confused with genuine runtime tool utilization.
    Supports both dict (`{"mcpServers": {...}}`) and list (`[{"name": ..., "allowed_tools": [...]}]`) configs.
    Phase 4.7.3: Supports strict (project_id, run_id) scoping and tracks excluded
    unscoped / cross-run telemetry records without deleting historical logs.
    """
    cfg_path = Path(mcp_config_path) if mcp_config_path else (STRIX_HOME / "mcp-config.json")
    configured_servers: dict[str, list[str]] = {}
    if cfg_path.is_file():
        try:
            raw_cfg = json.loads(cfg_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(raw_cfg, list):
                for item in raw_cfg:
                    if isinstance(item, dict) and item.get("name"):
                        sname = str(item["name"])
                        allowed = list(item.get("allowed_tools") or [])
                        configured_servers[sname] = [str(t) for t in allowed]
            elif isinstance(raw_cfg, dict):
                mcp_srv = raw_cfg.get("mcpServers") or raw_cfg.get("servers") or {}
                if isinstance(mcp_srv, dict):
                    for sname, scfg in mcp_srv.items():
                        allowed = list((scfg or {}).get("allowed_tools") or []) if isinstance(scfg, dict) else []
                        configured_servers[str(sname)] = [str(t) for t in allowed]
                elif isinstance(mcp_srv, list):
                    for item in mcp_srv:
                        if isinstance(item, dict) and item.get("name"):
                            configured_servers[str(item["name"])] = [str(t) for t in (item.get("allowed_tools") or [])]
        except Exception:
            pass

    invoked_counts: dict[str, int] = {}
    error_counts: dict[str, int] = {}
    durations: dict[str, list[float]] = {}
    invoked_by_server: dict[str, set[str]] = {}
    excluded_unscoped_count = 0
    excluded_cross_run_count = 0

    if log_path.is_file():
        for ln in log_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not ln.strip():
                continue
            try:
                ev = json.loads(ln)
            except Exception:
                continue
            ev_rid = str(ev.get("run_id") or "").strip()
            ev_pid = str(ev.get("project_id") or "").strip()
            if exclude_unscoped and (not ev_rid or not ev_pid):
                excluded_unscoped_count += 1
                continue
            if run_id and ev_rid != run_id:
                if not ev_rid:
                    excluded_unscoped_count += 1
                else:
                    excluded_cross_run_count += 1
                continue
            if project_id and ev_pid != project_id:
                if not ev_pid:
                    excluded_unscoped_count += 1
                else:
                    excluded_cross_run_count += 1
                continue
            srv = str(ev.get("server") or "unknown")
            tl = str(ev.get("tool") or "")
            if not tl:
                continue
            key = f"{srv}::{tl}"
            invoked_counts[key] = invoked_counts.get(key, 0) + 1
            invoked_by_server.setdefault(srv, set()).add(tl)
            if str(ev.get("status") or "ok") != "ok":
                error_counts[key] = error_counts.get(key, 0) + 1
            durations.setdefault(key, []).append(float(ev.get("duration_ms") or 0.0))

    configured_never_invoked: list[str] = []
    for sname, tools in configured_servers.items():
        used = invoked_by_server.get(sname, set())
        for t in tools:
            if t not in used:
                configured_never_invoked.append(f"{sname}::{t}")

    return {
        "run_id": run_id,
        "project_id": project_id,
        "excluded_unscoped_count": excluded_unscoped_count,
        "excluded_cross_run_count": excluded_cross_run_count,
        "configured_servers": sorted(configured_servers.keys()),
        "total_invocations": sum(invoked_counts.values()),
        "unique_tools_invoked": len(invoked_counts),
        "invoked_tools": {
            k: {
                "count": c,
                "errors": error_counts.get(k, 0),
                "avg_duration_ms": round(sum(durations.get(k, [0.0])) / max(1, len(durations.get(k, []))), 2),
            }
            for k, c in sorted(invoked_counts.items(), key=lambda kv: -kv[1])
        },
        "configured_but_never_invoked": configured_never_invoked,
    }
