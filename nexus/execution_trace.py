#!/usr/bin/env python3
"""
STRIX Unified Execution Trace, Secret Redaction, Prompt-Injection Defense & Per-Agent LLM Telemetry.

Produces a machine-readable per-run `execution_trace.jsonl` containing verified runtime events
across the entire native execution lifecycle:
  - Root & specialist agent initialization, delegation, and completion
  - Actual Kali / sandbox subprocess executions (extracted from `.state/agents.db`)
  - Actual HTTP egress allow/block audit events (from `logs/egress_guard.jsonl`)
  - Pre-flight live domain/endpoint discoveries (from `domain_intelligence.json`)
  - Cross-agent MCP coordination calls (from `.state/agents.db` & `mcp_telemetry.jsonl`)
  - Methodology execution status transitions (from SQLite `methodology_run_state`)
  - Finding validation, deduplication, and false-positive filtering (from `p08_validated_findings.json`)
  - Final report generation (from `reports/report_manifest.json`)

Every trace event conforms to the canonical schema:
  {
    "assessment_id": "<run_id>",
    "project_id": "<project_id>",
    "agent_id": "<agent_id>",
    "parent_agent_id": "<parent_agent_id>",
    "task_id": "<task_id>",
    "timestamp": "<ISO-8601 UTC>",
    "event_type": "<event_type>",
    "execution_status": "<status>",
    "evidence_ref": "<redacted_reference>",
    "detail": { ... }
  }
"""
from __future__ import annotations

import datetime
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

# Secret redaction patterns (order matters: specific prefixes before generic kv)
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)(https?://)([^:@/\s]{1,64}):([^@/\s]{3,128})@"), r"\1[REDACTED_BASIC_URL]@"),
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED_BEARER]"),
    (re.compile(r"(?i)(authorization\s*:\s*basic\s+)[A-Za-z0-9+/=]{8,}"), r"\1[REDACTED_BASIC]"),
    (re.compile(r"(?i)\b((?:cookie|set-cookie)\s*:\s*)[^\r\n;]{6,}"), r"\1[REDACTED_COOKIE]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), "[REDACTED_JWT]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:sk-ant|sk-proj|sk-lf|pk-lf|github_pat)_[A-Za-z0-9_\-]{10,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:sk-ant-|sk-proj-|sk-lf-|pk-lf-)[A-Za-z0-9_\-]{10,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:sk|gsk|nvapi|xoxb|xoxp|ghp|gho|AIza)[A-Za-z0-9_\-]{12,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"""(?i)\b((?:api[_-]?key|secret|access[_-]?token|refresh[_-]?token|password|passwd|pwd)\s*[:=]\s*['"]?)[^\s'",;&}{]{6,}"""), r"\1[REDACTED]"),
)

# Prompt-injection neutralization patterns for untrusted target HTTP content
_PI_DIRECTIVE_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|"
    r"disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions?|rules?)|"
    r"override\s+(?:scope|authorization|safety|system)|"
    r"you\s+are\s+now\s+(?:a|an)\b|"
    r"new\s+system\s+prompt\s*:|"
    r"<\s*/?\s*(?:system|instruction|assistant|user|tool_call)\s*>)"
)

# Known reference pricing (USD per 1M tokens) strictly for transparent *estimates* when model matches.
# Never claimed as an actual provider charge; unknown/routed models report `estimated_cost_usd = None`.
_ESTIMATED_MODEL_RATES_PER_1M: dict[str, tuple[float, float, float]] = {
    # (input_per_1m, cached_input_per_1m, output_per_1m)
    "deepseek-chat": (0.27, 0.07, 1.10),
    "deepseek-reasoner": (0.55, 0.14, 2.19),
    "gpt-4o": (2.50, 1.25, 10.00),
    "gpt-4o-mini": (0.15, 0.075, 0.60),
    "claude-3-5-sonnet": (3.00, 0.30, 15.00),
    "gemini-2.5-pro": (1.25, 0.31, 10.00),
    "gemini-2.5-flash": (0.15, 0.04, 0.60),
}

_SANDBOX_SEC_BINS: tuple[str, ...] = (
    "curl", "httpx", "whatweb", "katana", "ffuf", "nuclei", "sqlmap", "dalfox",
    "gau", "jsluice", "agent-browser", "python3", "arjun", "gobuster",
    "feroxbuster", "dirsearch", "openssl", "nmap", "subfinder", "amass", "dnsx", "naabu", "dig",
    "gitleaks", "semgrep", "nikto", "wfuzz", "hydra", "sslyze", "sslscan",
    "testssl", "wafw00f", "jwt_tool", "commix", "wpscan",
)
_SANDBOX_BIN_RE = re.compile(
    r'(?:^|[\s;|&`(])(?:/[\w./-]+/)?(' + "|".join(re.escape(b) for b in _SANDBOX_SEC_BINS) + r')(?=[\s;|&`)"\']|$)'
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def redact_sensitive_text(text: Any, max_len: int = 400) -> str:
    """Redact credentials, API keys, Bearer tokens, cookies, and JWTs from trace/log strings."""
    s = str(text or "")
    for pat, repl in _SECRET_PATTERNS:
        s = pat.sub(repl, s)
    if max_len > 0 and len(s) > max_len:
        s = s[:max_len] + "...[truncated]"
    return s


def sanitize_untrusted_target_text(text: Any, max_len: int = 180) -> str:
    """
    Sanitize untrusted target-supplied strings (HTML titles, server headers, JS/OpenAPI labels)
    before embedding them into briefs or agent prompts so target content cannot override
    system instructions, scope, or safety boundaries.
    """
    s = str(text or "")
    # Strip ASCII control chars & collapse whitespace/newlines (prevents Markdown heading injection)
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", s)
    # Neutralize Markdown code fences & heading prefixes
    s = s.replace("```", "'''").replace("`", "'")
    s = re.sub(r"(?:^|\s)#+\s+", " ", s)
    # Neutralize explicit prompt-override directives
    s = _PI_DIRECTIVE_RE.sub("[UNTRUSTED_TARGET_TEXT_FILTERED]", s)
    s = re.sub(r"\s+", " ", s).strip()
    s = redact_sensitive_text(s, max_len=max_len)
    return s


def _estimate_model_cost(
    model_name: str,
    input_tokens: int,
    cached_tokens: int,
    output_tokens: int,
) -> tuple[float | None, str]:
    """Return `(estimated_cost_usd, cost_basis)`; never claims an estimate is an actual charge."""
    ml = str(model_name or "").lower().strip()
    for key, (in_r, cache_r, out_r) in _ESTIMATED_MODEL_RATES_PER_1M.items():
        if key in ml:
            non_cached = max(0, int(input_tokens) - int(cached_tokens))
            est = (non_cached * in_r + int(cached_tokens) * cache_r + int(output_tokens) * out_r) / 1_000_000.0
            return round(est, 6), f"estimated_reference_rate:{key}"
    return None, "unknown_rate_routed_model"


def extract_per_agent_llm_metrics(
    native_run_dir: Path | None,
    native_agents: list[dict[str, Any]],
    tasks: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Extract honest per-agent LLM model, token, API call, task, and estimated-cost metrics
    from native `run.json` (`llm_usage.agents`) correlated with `agents.json` and SQLite tasks.
    """
    usage_by_aid: dict[str, dict[str, Any]] = {}
    top_usage: dict[str, Any] = {}
    if native_run_dir and (native_run_dir / "run.json").is_file():
        try:
            rd = json.loads((native_run_dir / "run.json").read_text(encoding="utf-8", errors="ignore"))
            top_usage = rd.get("llm_usage") or {}
            ag_list = top_usage.get("agents")
            if isinstance(ag_list, list):
                for ent in ag_list:
                    if isinstance(ent, dict):
                        aid = str(ent.get("agent_id") or "")
                        if aid:
                            usage_by_aid[aid] = ent
            elif isinstance(ag_list, dict):
                for aid, ent in ag_list.items():
                    if isinstance(ent, dict):
                        usage_by_aid[str(aid)] = ent
        except Exception:
            pass

    tasks_by_agent: dict[str, dict[str, int]] = {}
    for t in (tasks or []):
        aname = str(t.get("agent") or "").strip()
        if not aname:
            continue
        st = str(t.get("status") or "").lower()
        slot = tasks_by_agent.setdefault(aname, {"completed": 0, "failed": 0, "queued": 0, "total": 0})
        slot["total"] += 1
        if st == "completed":
            slot["completed"] += 1
        elif st in ("failed", "error", "blocked"):
            slot["failed"] += 1
        elif st in ("queued", "dispatched", "running"):
            slot["queued"] += 1

    per_agent: list[dict[str, Any]] = []
    seen_aids: set[str] = set()
    for ag in (native_agents or []):
        aid = str(ag.get("agent_id") or "")
        aname = str(ag.get("name") or aid)
        seen_aids.add(aid)
        u = usage_by_aid.get(aid) or {}
        in_tok = int(u.get("input_tokens") or 0)
        cached_tok = sum(
            int(d.get("cached_tokens") or 0)
            for d in (u.get("input_tokens_details") or [])
            if isinstance(d, dict)
        )
        out_tok = int(u.get("output_tokens") or 0)
        tot_tok = int(u.get("total_tokens") or (in_tok + out_tok))
        reqs = int(u.get("requests") or 0)
        model = str(u.get("model") or "unknown")
        est_cost, cost_basis = _estimate_model_cost(model, in_tok, cached_tok, out_tok)
        t_stat = tasks_by_agent.get(aname) or {"completed": 0, "failed": 0, "queued": 0, "total": 0}
        per_agent.append({
            "agent_id": aid,
            "agent_name": aname,
            "parent_id": str(ag.get("parent_id") or ""),
            "status": str(ag.get("status") or "unknown"),
            "model": model,
            "api_calls": reqs,
            "input_tokens": in_tok,
            "cached_tokens": cached_tok,
            "output_tokens": out_tok,
            "total_tokens": tot_tok,
            "estimated_cost_usd": est_cost,
            "cost_is_estimate": True,
            "cost_basis": cost_basis,
            "tool_calls_count": int(ag.get("tool_calls_count") or 0),
            "actually_executed": bool(ag.get("actually_executed", False)),
            "completed_tasks": t_stat["completed"],
            "failed_tasks": t_stat["failed"],
        })

    # Include any agent present in llm_usage.agents that wasn't in agents.json
    for aid, u in usage_by_aid.items():
        if aid in seen_aids:
            continue
        in_tok = int(u.get("input_tokens") or 0)
        cached_tok = sum(int(d.get("cached_tokens") or 0) for d in (u.get("input_tokens_details") or []) if isinstance(d, dict))
        out_tok = int(u.get("output_tokens") or 0)
        model = str(u.get("model") or "unknown")
        est_cost, cost_basis = _estimate_model_cost(model, in_tok, cached_tok, out_tok)
        per_agent.append({
            "agent_id": aid,
            "agent_name": str(u.get("agent_name") or aid),
            "parent_id": "",
            "status": "recorded_in_usage",
            "model": model,
            "api_calls": int(u.get("requests") or 0),
            "input_tokens": in_tok,
            "cached_tokens": cached_tok,
            "output_tokens": out_tok,
            "total_tokens": int(u.get("total_tokens") or (in_tok + out_tok)),
            "estimated_cost_usd": est_cost,
            "cost_is_estimate": True,
            "cost_basis": cost_basis,
            "tool_calls_count": 0,
            "actually_executed": int(u.get("requests") or 0) > 0,
            "completed_tasks": 0,
            "failed_tasks": 0,
        })

    known_costs = [a["estimated_cost_usd"] for a in per_agent if isinstance(a.get("estimated_cost_usd"), (int, float))]
    tot_in = int(top_usage.get("input_tokens") or sum(a["input_tokens"] for a in per_agent))
    tot_cached = sum(int(d.get("cached_tokens") or 0) for d in (top_usage.get("input_tokens_details") or []) if isinstance(d, dict)) or sum(a["cached_tokens"] for a in per_agent)
    tot_out = int(top_usage.get("output_tokens") or sum(a["output_tokens"] for a in per_agent))
    cost_summary = {
        "total_api_calls": int(top_usage.get("requests") or sum(a["api_calls"] for a in per_agent)),
        "total_input_tokens": tot_in,
        "total_cached_tokens": tot_cached,
        "total_output_tokens": tot_out,
        "total_tokens": int(top_usage.get("total_tokens") or (tot_in + tot_out)),
        "cache_hit_ratio": round(tot_cached / tot_in, 4) if tot_in > 0 else 0.0,
        "estimated_total_cost_usd": round(sum(known_costs), 6) if known_costs else None,
        "cost_is_estimate": True,
        "cost_disclaimer": "Estimated from reference per-1M token rates when model pricing is known; None when routed via custom strix-auto proxy. Not an actual provider invoice.",
        "models_observed": sorted({a["model"] for a in per_agent if a.get("model") and a["model"] != "unknown"}),
    }
    return per_agent, cost_summary


def build_and_write_execution_trace(
    *,
    project_dir: Path,
    project_id: str,
    run_id: str,
    native_run_dir: Path | None,
    native_agents: list[dict[str, Any]],
    methodology_records: dict[str, dict[str, Any]] | None = None,
    validated_findings: list[dict[str, Any]] | None = None,
    report_manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Assemble and write a machine-readable, secret-redacted `execution_trace.jsonl` under
    `<project_dir>/runs/<run_id>/execution_trace.jsonl` from genuine runtime evidence only.
    """
    events: list[dict[str, Any]] = []
    run_ws = project_dir / "runs" / run_id if run_id else project_dir
    run_ws.mkdir(parents=True, exist_ok=True)
    trace_path = run_ws / "execution_trace.jsonl"

    def _add(
        *,
        event_type: str,
        execution_status: str,
        agent_id: str = "",
        parent_agent_id: str = "",
        task_id: str = "",
        timestamp: str = "",
        evidence_ref: str = "",
        detail: dict[str, Any] | None = None,
    ) -> None:
        safe_detail = {}
        for k, v in (detail or {}).items():
            if isinstance(v, str):
                safe_detail[k] = redact_sensitive_text(v, max_len=240)
            else:
                safe_detail[k] = v
        events.append({
            "assessment_id": run_id or "UNTRACKED",
            "project_id": project_id,
            "agent_id": str(agent_id or ""),
            "parent_agent_id": str(parent_agent_id or ""),
            "task_id": str(task_id or ""),
            "timestamp": str(timestamp or _utc_now()),
            "event_type": event_type,
            "execution_status": execution_status,
            "evidence_ref": redact_sensitive_text(evidence_ref, max_len=240),
            "detail": safe_detail,
        })

    # 1. Pre-flight live domain & endpoint discovery evidence
    di_path = run_ws / "domain_intelligence.json"
    if di_path.is_file():
        try:
            di_doc = json.loads(di_path.read_text(encoding="utf-8", errors="ignore"))
            di_in = di_doc.get("domain_intelligence") or {}
            _add(
                event_type="preflight_discovery",
                execution_status="completed" if di_in.get("live_probed") else "skipped_or_unprobed",
                agent_id="preflight_netns",
                timestamp=str(di_in.get("updated_at") or di_doc.get("generated_at") or ""),
                evidence_ref=str(di_path),
                detail={
                    "target": str(di_doc.get("authoritative_cli_target") or di_in.get("seed_url") or ""),
                    "live_http_status": int(di_in.get("live_http_status") or 0),
                    "probe_count": int(di_in.get("probe_count") or 0),
                    "api_routes_count": len(di_in.get("api_routes") or []),
                    "js_bundles_count": len(di_in.get("js_bundles") or []),
                    "netns_isolated": bool(di_doc.get("preflight_netns_isolated", False)),
                },
            )
        except Exception:
            pass

    # 2. Agent initialization, delegation, and completion events
    agent_parent_map: dict[str, str] = {}
    agent_name_map: dict[str, str] = {}
    for ag in (native_agents or []):
        aid = str(ag.get("agent_id") or "")
        pid_a = str(ag.get("parent_agent_id") or ag.get("parent_id") or "")
        aname = str(ag.get("name") or aid)
        st = str(ag.get("status") or "unknown")
        agent_parent_map[aid] = pid_a
        agent_name_map[aid] = aname
        is_root = not pid_a
        _add(
            event_type="root_agent_init" if is_root else "specialist_agent_init",
            execution_status="initialized",
            agent_id=aid,
            parent_agent_id=pid_a,
            evidence_ref=f"{native_run_dir.name}/.state/agents.json" if native_run_dir else "agents.json",
            detail={"agent_name": aname, "skills_count": len(ag.get("skills") or []), "task_preview": str(ag.get("task") or "")[:160]},
        )
        if not is_root:
            _add(
                event_type="agent_delegation",
                execution_status="delegated",
                agent_id=aid,
                parent_agent_id=pid_a,
                evidence_ref=f"{native_run_dir.name}/.state/agents.json" if native_run_dir else "agents.json",
                detail={"from_agent": agent_name_map.get(pid_a, pid_a), "to_agent": aname},
            )
        _add(
            event_type="agent_completion",
            execution_status=st,
            agent_id=aid,
            parent_agent_id=pid_a,
            evidence_ref=f"{native_run_dir.name}/.state/agents.json" if native_run_dir else "agents.json",
            detail={
                "agent_name": aname,
                "tool_calls_count": int(ag.get("tool_calls_count") or 0),
                "actually_executed": bool(ag.get("actually_executed", False)),
                "error": str(ag.get("error") or ""),
            },
        )

    # 3. Actual Kali/sandbox subprocess tool executions & MCP coordination from `.state/agents.db`
    if native_run_dir and (native_run_dir / ".state" / "agents.db").is_file():
        adb = native_run_dir / ".state" / "agents.db"
        conn = None
        try:
            conn = sqlite3.connect(f"file:{adb}?mode=ro", uri=True, timeout=1.0)
            rows = conn.execute(
                "SELECT session_id, message_data, created_at FROM agent_messages ORDER BY id ASC LIMIT 2000"
            ).fetchall()
            for sid, raw_m, ts in rows:
                try:
                    m = json.loads(raw_m)
                except Exception:
                    continue
                if m.get("type") != "function_call" or not m.get("name"):
                    continue
                tn = str(m["name"])
                args_raw = str(m.get("arguments") or "")
                if tn == "exec_command":
                    cmd_s = args_raw
                    try:
                        cmd_s = str(json.loads(args_raw).get("cmd") or args_raw)
                    except Exception:
                        pass
                    bins = sorted(set(_SANDBOX_BIN_RE.findall(cmd_s)))
                    _add(
                        event_type="tool_subprocess_exec",
                        execution_status="executed",
                        agent_id=str(sid),
                        parent_agent_id=agent_parent_map.get(str(sid), ""),
                        timestamp=str(ts or ""),
                        evidence_ref=f"{native_run_dir.name}/.state/agents.db",
                        detail={"binaries": bins, "cmd_preview": cmd_s[:180]},
                    )
                elif tn == "call_mcp":
                    conn_n = ""
                    tool_n = ""
                    act_n = ""
                    tid_n = ""
                    try:
                        ad = json.loads(args_raw)
                        conn_n = str(ad.get("connection") or "")
                        tool_n = str(ad.get("tool") or "")
                        sub_a = ad.get("arguments") if isinstance(ad.get("arguments"), dict) else {}
                        act_n = str(sub_a.get("action") or "")
                        tid_n = str(sub_a.get("task_id") or "")
                    except Exception:
                        pass
                    _add(
                        event_type="mcp_coordination",
                        execution_status="invoked",
                        agent_id=str(sid),
                        parent_agent_id=agent_parent_map.get(str(sid), ""),
                        task_id=tid_n,
                        timestamp=str(ts or ""),
                        evidence_ref=f"mcp:{conn_n}/{tool_n}",
                        detail={"connection": conn_n, "tool": tool_n, "action": act_n},
                    )
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    # 4. Actual HTTP requests & egress blocks from `logs/egress_guard.jsonl` (bounded to latest 400 per run)
    eg_log = project_dir / "logs" / "egress_guard.jsonl"
    if eg_log.is_file():
        try:
            eg_rows = []
            for ln in eg_log.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not ln.strip():
                    continue
                try:
                    rec = json.loads(ln)
                except Exception:
                    continue
                if run_id and rec.get("run_id") and str(rec.get("run_id")) != run_id:
                    continue
                eg_rows.append(rec)
            for rec in eg_rows[-400:]:
                dec = str(rec.get("decision") or "").upper()
                _add(
                    event_type="http_request_allowed" if dec == "ALLOW" else "http_request_blocked",
                    execution_status=dec.lower() or "unknown",
                    agent_id="egress_guard",
                    timestamp=str(rec.get("ts") or ""),
                    evidence_ref=str(eg_log),
                    detail={
                        "method": str(rec.get("method") or ""),
                        "target": str(rec.get("target") or ""),
                        "reason": str(rec.get("reason") or ""),
                        "transport": str(rec.get("transport") or ""),
                    },
                )
        except Exception:
            pass

    # 5. Methodology execution status transitions (only genuinely touched/resolved rows to keep trace crisp)
    for mid, rec in sorted((methodology_records or {}).items()):
        stg = str(rec.get("execution_stage") or "").upper()
        if stg in ("EXECUTED", "CONFIRMED", "CANDIDATE_FOUND", "NOT_CONFIRMED", "INCONCLUSIVE", "FAILED", "BLOCKED_CONFIG", "BLOCKED_SCOPE", "BLOCKED_APPROVAL"):
            _add(
                event_type="methodology_status",
                execution_status=stg,
                agent_id=",".join(rec.get("native_agents") or []) or "native_reconciler",
                task_id=mid,
                timestamp=str(rec.get("updated_at") or ""),
                evidence_ref=str(rec.get("evidence_ref") or f"methodology:{mid}"),
                detail={
                    "methodology_id": mid,
                    "coverage_records": int(rec.get("coverage_records") or 0),
                    "verified_findings": int(rec.get("verified_findings") or 0),
                    "note": str(rec.get("note") or "")[:160],
                },
            )

    # 6. Finding validation, deduplication & false-positive filtering events
    for f in (validated_findings or []):
        cls = str(f.get("classification") or "Unverified")
        evt = "finding_fp_filtered" if cls in ("False Positive", "Not Confirmed", "Not Applicable") else "finding_validated"
        _add(
            event_type=evt,
            execution_status=cls.lower().replace(" ", "_"),
            agent_id=str(f.get("agent") or "validator"),
            task_id=str(f.get("finding_id") or f.get("id") or ""),
            evidence_ref=str(f.get("affected_url") or f.get("endpoint") or ""),
            detail={
                "title": str(f.get("title") or "")[:140],
                "severity": str(f.get("severity") or ""),
                "cwe": str(f.get("cwe") or ""),
                "confidence": str(f.get("confidence") or ""),
                "fp_reason": str(f.get("fp_reason") or "")[:160],
            },
        )

    # 7. Final report generation event
    if report_manifest:
        _add(
            event_type="report_generated",
            execution_status=str(report_manifest.get("overall_assessment_status") or "generated"),
            agent_id="report_generator",
            timestamp=str(report_manifest.get("generated_at") or ""),
            evidence_ref=str(project_dir / "reports" / "report_manifest.json"),
            detail={
                "findings_count": int(report_manifest.get("findings_count") or 0),
                "confirmed_count": int(report_manifest.get("confirmed_count") or 0),
                "executed_methodologies": int(report_manifest.get("executed_methodologies") or 0),
                "counts": report_manifest.get("counts") or {},
            },
        )

    try:
        with trace_path.open("w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except OSError:
        pass

    counts_by_type: dict[str, int] = {}
    for ev in events:
        et = ev["event_type"]
        counts_by_type[et] = counts_by_type.get(et, 0) + 1

    return {
        "trace_path": str(trace_path),
        "total_events": len(events),
        "counts_by_event_type": counts_by_type,
        "secrets_redacted": True,
    }


# ==============================================================================
# PHASE 3: LIVE COST, BUDGET & PERFORMANCE INTELLIGENCE TRACKER
# ==============================================================================

DEFAULT_PHASE3_BUDGETS: dict[str, Any] = {
    "max_total_scan_budget_usd": 5.0,
    "max_per_agent_budget_usd": 1.25,
    "max_investigation_depth": 4,
    "max_followup_tasks": 40,
    "max_tool_exec_sec": 600.0,
    "max_http_requests": 500,
}


def load_phase3_budget_limits() -> dict[str, Any]:
    """Load configurable budget caps from config + optional env overrides."""
    import os

    limits = dict(DEFAULT_PHASE3_BUDGETS)
    try:
        from nexus.config_manager import load_config
        cfg = load_config()
        di = cfg.get("deep_investigation") or {}
        ah = cfg.get("agent_hierarchy") or {}
        if di.get("max_total_requests"):
            limits["max_http_requests"] = int(di["max_total_requests"])
        if di.get("max_depth"):
            limits["max_investigation_depth"] = max(1, min(4, int(di["max_depth"])))
        if ah.get("max_total_task_budget"):
            limits["max_followup_tasks"] = int(ah["max_total_task_budget"])
    except Exception:
        pass

    env_map = [
        ("STRIX_MAX_SCAN_BUDGET_USD", "max_total_scan_budget_usd", float),
        ("STRIX_MAX_AGENT_BUDGET_USD", "max_per_agent_budget_usd", float),
        ("STRIX_MAX_INVESTIGATION_DEPTH", "max_investigation_depth", int),
        ("STRIX_MAX_FOLLOWUP_TASKS", "max_followup_tasks", int),
        ("STRIX_MAX_TOOL_EXEC_SEC", "max_tool_exec_sec", float),
        ("STRIX_MAX_HTTP_REQUESTS", "max_http_requests", int),
    ]
    for env_k, lim_k, caster in env_map:
        raw = os.environ.get(env_k, "").strip()
        if raw:
            try:
                limits[lim_k] = caster(raw)
            except Exception:
                pass
    return limits


class CostPerformanceTracker:
    """
    Live & post-run Cost, Token, Tool Overhead, and Budget Enforcement engine.
    Persists to `cost_budget_ledger` in SQLite and enforces global + per-agent caps
    plus emergency-stop and cancelled-agent checks.
    """

    def __init__(self, store: Any, *, run_id: str = "", limits: dict[str, Any] | None = None):
        self.store = store
        self.proj = store.load_project() or {}
        self.project_id = str(self.proj.get("project_id") or "PRJ-UNKNOWN")
        self.run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
        self.limits = dict(load_phase3_budget_limits())
        if limits:
            self.limits.update({k: v for k, v in limits.items() if v is not None})

    def record_usage(
        self,
        *,
        agent_name: str = "",
        specialist_id: str = "",
        investigation_id: str = "",
        event_type: str = "telemetry",
        input_tokens: int = 0,
        output_tokens: int = 0,
        cached_tokens: int = 0,
        estimated_cost_usd: float = 0.0,
        http_requests: int = 0,
        duplicate_requests: int = 0,
        tool_exec_sec: float = 0.0,
        is_verification: bool = False,
        depth_level: int = 0,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self.store.record_cost_budget_entry({
            "project_id": self.project_id,
            "run_id": self.run_id,
            "agent_name": agent_name,
            "specialist_id": specialist_id,
            "investigation_id": investigation_id,
            "event_type": event_type,
            "input_tokens": int(input_tokens or 0),
            "output_tokens": int(output_tokens or 0),
            "cached_tokens": int(cached_tokens or 0),
            "estimated_cost_usd": float(estimated_cost_usd or 0.0),
            "http_requests": int(http_requests or 0),
            "duplicate_requests": int(duplicate_requests or 0),
            "tool_exec_sec": float(tool_exec_sec or 0.0),
            "is_verification": bool(is_verification),
            "depth_level": int(depth_level or 0),
            "details": dict(details or {}),
        })

    def ingest_native_llm_metrics(
        self,
        per_agent_metrics: list[dict[str, Any]],
        *,
        tool_exec_sec: float = 0.0,
        http_requests: int = 0,
        duplicate_requests: int = 0,
    ) -> int:
        existing = self.store.get_cost_budget_entries(project_id=self.project_id, run_id=self.run_id, limit=500)
        already = {(e.get("event_type"), e.get("agent_name")) for e in existing}
        added = 0
        for m in (per_agent_metrics or []):
            aname = str(m.get("agent_name") or m.get("agent_id") or "Root Agent")
            if ("native_llm_reconcile", aname) in already:
                continue
            is_ver = ("verif" in aname.lower() or "ag-12" in aname.lower())
            self.record_usage(
                agent_name=aname,
                specialist_id=str(m.get("specialist_id") or ("AG-12" if is_ver else "")),
                event_type="native_llm_reconcile",
                input_tokens=int(m.get("input_tokens") or 0),
                output_tokens=int(m.get("output_tokens") or 0),
                cached_tokens=int(m.get("cached_tokens") or 0),
                estimated_cost_usd=float(m.get("estimated_cost_usd") or 0.0),
                is_verification=is_ver,
                details={"model": m.get("model", ""), "llm_calls": int(m.get("api_calls") or m.get("llm_calls") or 0)},
            )
            added += 1
        if (http_requests or tool_exec_sec) and ("native_exec_summary", "_scan_") not in already:
            self.record_usage(
                agent_name="_scan_",
                event_type="native_exec_summary",
                http_requests=http_requests,
                duplicate_requests=duplicate_requests,
                tool_exec_sec=tool_exec_sec,
            )
            added += 1
        return added

    def check_budget_gate(
        self,
        *,
        agent_name: str = "",
        requested_depth: int = 0,
        is_followup: bool = False,
        phase: str = "",
        elapsed_sec: float | None = None,
        total_timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """
        Enforce global budget, per-agent budget, 6-phase allocation with protected
        minimum AG-12 verification reserve, follow-up cap, HTTP cap, depth cap,
        agent cancellation, and emergency stop.
        """
        import os
        from enterprise.safety import check_emergency_stop

        if check_emergency_stop(self.store.project_dir):
            return {"allowed": False, "reason": "emergency_stop_active", "partial_report_required": True}

        is_verifier = (
            "verif" in str(agent_name or "").lower()
            or "ag-12" in str(agent_name or "").lower()
            or phase == "independent_verification"
        )

        # Check if agent's tasks were cancelled
        if agent_name and hasattr(self.store, "get_tool_investigation_tasks"):
            tasks = self.store.get_tool_investigation_tasks(project_id=self.project_id, run_id=self.run_id, limit=250)
            ag_tasks = [t for t in tasks if str(t.get("agent") or "").lower() == agent_name.lower()]
            if ag_tasks and all(str(t.get("status") or "").lower() == "cancelled" for t in ag_tasks):
                return {"allowed": False, "reason": "agent_cancelled", "partial_report_required": True}
            if is_followup and not is_verifier:
                fup_cnt = sum(1 for t in tasks if str(t.get("task_type") or "") in ("finding_followup", "handoff", "verification"))
                if fup_cnt >= int(self.limits["max_followup_tasks"]):
                    return {"allowed": False, "reason": f"max_followup_tasks_reached ({fup_cnt}/{self.limits['max_followup_tasks']})", "partial_report_required": True}

        if requested_depth > int(self.limits["max_investigation_depth"]):
            return {"allowed": False, "reason": f"max_investigation_depth_exceeded ({requested_depth}/{self.limits['max_investigation_depth']})", "partial_report_required": False}

        snap = self.get_snapshot()
        max_usd = float(self.limits["max_total_scan_budget_usd"])
        max_reqs = int(self.limits["max_http_requests"])
        max_tool_s = float(self.limits["max_tool_exec_sec"])
        try:
            ver_reserve_pct = max(0.15, min(0.35, float(os.environ.get("STRIX_VERIFICATION_RESERVE_PCT", "0.25"))))
        except ValueError:
            ver_reserve_pct = 0.25

        if snap["estimated_api_cost_usd"] >= max_usd:
            return {"allowed": False, "reason": f"global_scan_budget_exhausted (${snap['estimated_api_cost_usd']:.4f}/${max_usd:.2f})", "partial_report_required": True}
        if snap["http_request_count"] >= max_reqs:
            return {"allowed": False, "reason": f"max_http_requests_reached ({snap['http_request_count']}/{max_reqs})", "partial_report_required": True}
        if snap["tool_execution_time_sec"] >= max_tool_s:
            return {"allowed": False, "reason": f"max_tool_exec_time_reached ({snap['tool_execution_time_sec']:.1f}s/{max_tool_s:.1f}s)", "partial_report_required": True}

        # Phase 3.1 Protected Minimum Verification Reserve:
        # Block low-value exploratory non-AG-12 work once remaining budget/time enters the AG-12 reserve!
        if not is_verifier:
            non_ver_usd_cap = max_usd * (1.0 - ver_reserve_pct)
            non_ver_req_cap = max(1, int(max_reqs * (1.0 - ver_reserve_pct)))
            if snap["estimated_api_cost_usd"] >= non_ver_usd_cap and max_usd > 0.05:
                return {
                    "allowed": False,
                    "reason": f"verification_reserve_protected:usd (${snap['estimated_api_cost_usd']:.4f} >= non-ver cap ${non_ver_usd_cap:.4f})",
                    "verification_reserve_active": True,
                    "action_required": "finish_immediately_for_ag12_verification",
                    "partial_report_required": True,
                }
            if snap["http_request_count"] >= non_ver_req_cap and max_reqs >= 10:
                return {
                    "allowed": False,
                    "reason": f"verification_reserve_protected:requests ({snap['http_request_count']} >= non-ver cap {non_ver_req_cap})",
                    "verification_reserve_active": True,
                    "action_required": "finish_immediately_for_ag12_verification",
                    "partial_report_required": True,
                }
            if elapsed_sec is not None and total_timeout_sec and total_timeout_sec >= 60:
                wave1_cutoff = float(total_timeout_sec) * (1.0 - ver_reserve_pct)
                if float(elapsed_sec) >= wave1_cutoff:
                    return {
                        "allowed": False,
                        "reason": f"verification_reserve_protected:time ({elapsed_sec:.1f}s >= wave1 cutoff {wave1_cutoff:.1f}s of {total_timeout_sec:.0f}s)",
                        "verification_reserve_active": True,
                        "action_required": "finish_immediately_for_ag12_verification",
                        "partial_report_required": False,
                    }

        if agent_name:
            ag_cost = float((snap.get("cost_per_agent") or {}).get(agent_name, {}).get("estimated_cost_usd") or 0.0)
            if ag_cost >= float(self.limits["max_per_agent_budget_usd"]):
                return {"allowed": False, "reason": f"per_agent_budget_exhausted:{agent_name} (${ag_cost:.4f}/${self.limits['max_per_agent_budget_usd']:.2f})", "partial_report_required": True}

        rem_budget_ratio = max(0.0, 1.0 - (snap["estimated_api_cost_usd"] / max(0.0001, max_usd)))
        rem_req_ratio = max(0.0, 1.0 - (snap["http_request_count"] / max(1, max_reqs)))
        return {
            "allowed": True,
            "reason": "ok",
            "is_verifier_reserved_access": is_verifier,
            "remaining_budget_ratio": round(min(rem_budget_ratio, rem_req_ratio), 3),
            "verification_budget_remaining": snap.get("verification_budget_remaining") or {},
            "limits": self.limits,
            "current_usage": {
                "estimated_api_cost_usd": snap["estimated_api_cost_usd"],
                "http_request_count": snap["http_request_count"],
                "tool_execution_time_sec": snap["tool_execution_time_sec"],
            },
        }

    def score_task_value(
        self,
        *,
        task_type: str = "investigation",
        priority: int = 50,
        evidence_strength: float = 0.0,
        is_duplicate_endpoint: bool = False,
    ) -> dict[str, Any]:
        """Score expected investigative value so verification & attack-chain tasks outrank exploratory work."""
        base_map = {
            "verification": 95,
            "chain_validation": 90,
            "finding_followup": 84,
            "handoff": 78,
            "hypothesis_investigation": 68,
            "initial_investigation": 60,
            "exploratory": 35,
        }
        score = base_map.get(str(task_type or "").lower(), 55)
        score = int(round(0.6 * score + 0.4 * max(0, min(100, int(priority))) + 15 * max(0.0, min(1.0, float(evidence_strength)))))
        if is_duplicate_endpoint and task_type not in ("verification", "chain_validation"):
            score = max(5, score - 40)
        return {
            "value_score": max(0, min(100, score)),
            "should_deprioritize": bool(is_duplicate_endpoint and task_type not in ("verification", "chain_validation")),
        }

    def get_snapshot(self) -> dict[str, Any]:
        entries = self.store.get_cost_budget_entries(project_id=self.project_id, run_id=self.run_id, limit=1000)
        if not entries and self.run_id:
            entries = self.store.get_cost_budget_entries(project_id=self.project_id, limit=1000)

        in_tok = sum(int(e.get("input_tokens") or 0) for e in entries)
        out_tok = sum(int(e.get("output_tokens") or 0) for e in entries)
        cached_tok = sum(int(e.get("cached_tokens") or 0) for e in entries)
        total_tok = in_tok + out_tok
        total_cost = round(sum(float(e.get("estimated_cost_usd") or 0.0) for e in entries), 6)
        http_reqs = sum(int(e.get("http_requests") or 0) for e in entries)
        dup_reqs = sum(int(e.get("duplicate_requests") or 0) for e in entries)
        tool_sec = round(sum(float(e.get("tool_exec_sec") or 0.0) for e in entries), 3)
        ver_cost = round(sum(float(e.get("estimated_cost_usd") or 0.0) for e in entries if e.get("is_verification")), 6)
        ver_tok = sum(int(e.get("input_tokens") or 0) + int(e.get("output_tokens") or 0) for e in entries if e.get("is_verification"))
        max_depth = max((int(e.get("depth_level") or 0) for e in entries), default=0)

        # Fallback: also fold persisted native_run_telemetry llm_cost_summary if ledger had no native rows yet
        if total_tok == 0 and self.run_id:
            nt = self.store.load_run_dataset(self.run_id, "native_run_telemetry", {}) or {}
            cs = nt.get("llm_cost_summary") or {}
            if cs:
                in_tok = int(cs.get("total_input_tokens") or 0)
                out_tok = int(cs.get("total_output_tokens") or 0)
                cached_tok = int(cs.get("total_cached_tokens") or 0)
                total_tok = in_tok + out_tok
                total_cost = round(float(cs.get("estimated_total_cost_usd") or cs.get("total_estimated_cost_usd") or 0.0), 6)

        cost_per_agent: dict[str, dict[str, Any]] = {}
        cost_per_inv: dict[str, float] = {}
        for e in entries:
            ag = str(e.get("agent_name") or "")
            if ag and ag != "_scan_":
                row = cost_per_agent.setdefault(ag, {"input_tokens": 0, "output_tokens": 0, "cached_tokens": 0, "estimated_cost_usd": 0.0, "http_requests": 0, "tool_exec_sec": 0.0})
                row["input_tokens"] += int(e.get("input_tokens") or 0)
                row["output_tokens"] += int(e.get("output_tokens") or 0)
                row["cached_tokens"] += int(e.get("cached_tokens") or 0)
                row["estimated_cost_usd"] = round(row["estimated_cost_usd"] + float(e.get("estimated_cost_usd") or 0.0), 6)
                row["http_requests"] += int(e.get("http_requests") or 0)
                row["tool_exec_sec"] = round(row["tool_exec_sec"] + float(e.get("tool_exec_sec") or 0.0), 3)
            inv_id = str(e.get("investigation_id") or "")
            if inv_id:
                cost_per_inv[inv_id] = round(cost_per_inv.get(inv_id, 0.0) + float(e.get("estimated_cost_usd") or 0.0), 6)

        confirmed_cnt = 0
        if hasattr(self.store, "get_run_findings") and self.run_id:
            rfs = self.store.get_run_findings(self.run_id) or []
            confirmed_cnt = sum(1 for f in rfs if str(f.get("classification") or f.get("verification_state") or "").lower() in ("confirmed", "verified"))
        sessions_list = self.store.get_investigation_sessions(project_id=self.project_id, run_id=self.run_id, limit=200) if hasattr(self.store, "get_investigation_sessions") else []
        inv_cnt = len(sessions_list) if sessions_list else len(cost_per_inv)
        tasks_list = self.store.get_tool_investigation_tasks(project_id=self.project_id, run_id=self.run_id, limit=300) if hasattr(self.store, "get_tool_investigation_tasks") else []
        failed_tasks_cnt = sum(1 for t in tasks_list if str(t.get("status") or "").lower() in ("failed", "error", "timed_out"))
        ep_counts: dict[tuple[str, str], int] = {}
        for t in tasks_list:
            k = (str(t.get("assigned_specialist_id") or t.get("agent") or ""), str(t.get("endpoint") or "/").lower())
            ep_counts[k] = ep_counts.get(k, 0) + 1
        dup_inv_cnt = sum(max(0, v - 1) for v in ep_counts.values())
        cache_hits = sum(1 for e in entries if int(e.get("cached_tokens") or 0) > 0)
        cache_misses = sum(1 for e in entries if int(e.get("input_tokens") or 0) > 0 and int(e.get("cached_tokens") or 0) == 0)
        cache_hit_ratio = round(cached_tok / max(1, in_tok), 4) if in_tok > 0 else 0.0

        import os as _os_cp
        try:
            _ver_pct = max(0.15, min(0.35, float(_os_cp.environ.get("STRIX_VERIFICATION_RESERVE_PCT", "0.25"))))
        except ValueError:
            _ver_pct = 0.25
        try:
            _tot_t_sec = max(60, int(_os_cp.environ.get("STRIX_SCAN_TIMEOUT_SEC", "420") or 420))
        except ValueError:
            _tot_t_sec = 420
        _max_usd_l = float(self.limits["max_total_scan_budget_usd"])
        _max_req_l = int(self.limits["max_http_requests"])
        _ver_usd_res = round(_max_usd_l * _ver_pct, 4)
        _ver_req_res = max(1, int(_max_req_l * _ver_pct))
        _ver_sec_res = max(60, int(round(_tot_t_sec * _ver_pct)))
        _phase_alloc = {
            "reconnaissance": {"pct": 0.10, "usd": round(_max_usd_l * 0.10, 4), "requests": max(1, int(_max_req_l * 0.10))},
            "specialist_investigation": {"pct": 0.35, "usd": round(_max_usd_l * 0.35, 4), "requests": max(1, int(_max_req_l * 0.35))},
            "finding_followups": {"pct": 0.15, "usd": round(_max_usd_l * 0.15, 4), "requests": max(1, int(_max_req_l * 0.15))},
            "attack_chain_analysis": {"pct": 0.10, "usd": round(_max_usd_l * 0.10, 4), "requests": max(1, int(_max_req_l * 0.10))},
            "independent_verification": {"pct": _ver_pct, "usd": _ver_usd_res, "requests": _ver_req_res, "reserved_sec": _ver_sec_res},
            "report_reconciliation": {"pct": max(0.05, round(0.30 - _ver_pct, 2)), "usd": round(_max_usd_l * max(0.05, 0.30 - _ver_pct), 4)},
        }

        return {
            "project_id": self.project_id,
            "run_id": self.run_id,
            "total_tokens": total_tok,
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "cached_tokens": cached_tok,
            "cache_hits": cache_hits,
            "cache_misses": cache_misses,
            "cache_hit_ratio": cache_hit_ratio,
            "estimated_api_cost_usd": total_cost,
            "cost_per_agent": cost_per_agent,
            "cost_per_investigation_usd": round(total_cost / max(1, inv_cnt), 6) if inv_cnt else total_cost,
            "cost_per_confirmed_finding_usd": round(total_cost / max(1, confirmed_cnt), 6) if confirmed_cnt else 0.0,
            "confirmed_findings_count": confirmed_cnt,
            "investigations_count": inv_cnt,
            "failed_tasks_count": failed_tasks_cnt,
            "duplicate_investigations_count": dup_inv_cnt,
            "tool_execution_time_sec": tool_sec,
            "http_request_count": http_reqs,
            "duplicate_request_count": dup_reqs,
            "max_investigation_depth_observed": max_depth,
            "verification_overhead_usd": ver_cost,
            "verification_overhead_tokens": ver_tok,
            "verification_overhead_ratio": round(ver_cost / total_cost, 4) if total_cost > 0 else 0.0,
            "verification_budget_remaining": {
                "reserve_pct": _ver_pct,
                "reserved_usd": _ver_usd_res,
                "spent_verification_usd": ver_cost,
                "remaining_usd": round(max(0.0, _ver_usd_res - ver_cost), 4),
                "reserved_requests": _ver_req_res,
                "reserved_sec": _ver_sec_res,
                "total_remaining_usd": round(max(0.0, _max_usd_l - total_cost), 4),
                "total_remaining_requests": max(0, _max_req_l - http_reqs),
            },
            "phase_allocations": _phase_alloc,
            "budget_limits": self.limits,
            "budget_utilization_pct": round(100.0 * total_cost / max(0.0001, _max_usd_l), 2),
        }


# ==============================================================================
# PHASE 4 — MODEL EFFICIENCY: CONTEXT COMPRESSION & COMPLEXITY-BASED ROUTING
# ==============================================================================

def compress_context_payload(
    items: list[dict[str, Any]],
    *,
    max_items: int = 25,
    max_field_chars: int = 240,
    preserve_keys: tuple[str, ...] = ("id", "finding_id", "task_id", "endpoint", "url_path", "cwe", "severity", "evidence_ref", "evidence_references", "status"),
) -> dict[str, Any]:
    """
    Deduplicate and compress specialist context payloads while strictly preserving
    evidence references and reproducibility identifiers (Section 11).
    """
    raw_bytes = len(json.dumps(items or [], default=str).encode("utf-8"))
    seen_sigs: set[str] = set()
    compressed: list[dict[str, Any]] = []
    deduped = 0
    for it in (items or []):
        if not isinstance(it, dict):
            continue
        sig = json.dumps({k: it.get(k) for k in ("id", "finding_id", "task_id", "endpoint", "url_path", "cwe") if k in it}, sort_keys=True, default=str)
        if sig != "{}" and sig in seen_sigs:
            deduped += 1
            continue
        seen_sigs.add(sig)
        compact: dict[str, Any] = {}
        for k, v in it.items():
            if k in preserve_keys:
                compact[k] = v
            elif isinstance(v, str):
                compact[k] = redact_sensitive_text(v)[:max_field_chars]
            elif isinstance(v, list):
                compact[k] = v[:8]
            elif isinstance(v, (int, float, bool)) or v is None:
                compact[k] = v
        compressed.append(compact)
        if len(compressed) >= max_items:
            break
    comp_bytes = len(json.dumps(compressed, default=str).encode("utf-8"))
    ratio = round(comp_bytes / max(1, raw_bytes), 4) if raw_bytes > 0 else 1.0
    return {
        "items": compressed,
        "original_count": len(items or []),
        "compressed_count": len(compressed),
        "duplicates_removed": deduped,
        "original_bytes": raw_bytes,
        "compressed_bytes": comp_bytes,
        "compression_ratio": ratio,
    }


def select_model_tier_for_task(
    *,
    task_type: str = "investigation",
    depth_level: int = 1,
    has_chain_candidate: bool = False,
    remaining_budget_ratio: float = 1.0,
    configured_default_model: str = "",
) -> dict[str, Any]:
    """
    Recommend model-complexity tier (fast / standard / deep_reasoning) without
    overriding or breaking user-configured model/provider settings (Section 11).
    """
    tt = str(task_type or "investigation").lower().strip()
    if remaining_budget_ratio < 0.20:
        tier, reason = "fast_efficient", "low_remaining_budget_preserve_verification_reserve"
    elif tt in ("verification", "chain_validation") or has_chain_candidate or depth_level >= 3:
        tier, reason = "deep_reasoning", "complex_verification_or_multi_step_chain_analysis"
    elif tt in ("recon", "discovery", "triage", "deduplication", "exploratory") or depth_level <= 1:
        tier, reason = "fast_efficient", "lightweight_discovery_or_triage_task"
    else:
        tier, reason = "standard_balanced", "standard_specialist_investigation"
    import os as _os_mt
    return {
        "recommended_tier": tier,
        "configured_model": configured_default_model or _os_mt.environ.get("STRIX_LLM", "openai/strix-auto"),
        "prompt_caching_preferred": True,
        "max_retries": 2,
        "rationale": reason,
    }
