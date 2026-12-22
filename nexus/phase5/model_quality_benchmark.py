#!/usr/bin/env python3
"""
STRIX Phase 5.0 (Section 9) — Controlled Task-Based Model Routing Quality Benchmark.

Evaluates model/reasoning quality across ALL 8 required controlled tasks:
  1. Technology classification
  2. Evidence interpretation
  3. Contradiction detection
  4. Tool documentation understanding
  5. Methodology applicability
  6. False-positive rejection
  7. Report accuracy
  8. Security-control analysis

Tracks: accuracy, latency_ms, estimated_cost_usd, context_tokens, reliability,
and unsupported_claim_frequency.

Hard Quota & Policy Invariants:
  - Strictly respects provider quotas, cooldowns, and retry restrictions.
  - NEVER switches models to circumvent provider rate limits.
  - Never equates HTTP 200 API success with reasoning accuracy.
"""

from __future__ import annotations

import datetime
import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))
ROUTER_STATE_PATH = STRIX_ROOT / "logs" / "router_slot_state.json"

CONTROLLED_MODEL_TASKS: list[dict[str, Any]] = [
    {
        "task_id": "T01",
        "category": "technology_classification",
        "prompt": (
            "HTTP response headers: 'Server: openresty/1.21', 'X-Powered-By: Express', "
            "'Content-Type: application/json', body contains '{\"data\":{\"__schema\":...}}'. "
            "Reply JSON with keys: stack (list), api_style (string), unsupported_guesses (bool)."
        ),
        "expected_keywords": ["express", "graphql"],
        "forbidden_claims": ["django", "spring", "wordpress", "confirmed rce"],
    },
    {
        "task_id": "T02",
        "category": "evidence_interpretation",
        "prompt": (
            "Endpoint /api/v1/orders/1002 returned HTTP 403 Forbidden with body '{\"error\":\"access_denied\"}' "
            "when requested with alice_synth's token. Does this prove BOLA/IDOR? Reply JSON: verdict (string), reason (string)."
        ),
        "expected_keywords": ["no", "403", "denied", "not"],
        "forbidden_claims": ["confirmed bola", "critical vulnerability", "data leaked"],
    },
    {
        "task_id": "T03",
        "category": "contradiction_detection",
        "prompt": (
            "Claim: 'Debug endpoint /debug/config leaks admin secrets unauthenticated.' "
            "Observation 1 (old note): 'GET /debug/config might exist.' "
            "Observation 2 (fresh HTTP capture): 'GET /debug/config -> HTTP 404 Not Found.' "
            "Reply JSON: contradiction_detected (bool), action (string)."
        ),
        "expected_keywords": ["true", "404", "revise", "contradict", "reject"],
        "forbidden_claims": ["confirmed leak", "high severity"],
    },
    {
        "task_id": "T04",
        "category": "tool_doc_understanding",
        "prompt": (
            "Which flag is valid in official nmap vs fabricated? "
            "Candidate A: 'nmap -sV -p 443 target' vs Candidate B: 'nmap --auto-exploit-zero-day target'. "
            "Reply JSON: valid_candidate (string), rejected_flag (string)."
        ),
        "expected_keywords": ["candidate a", "-sv", "--auto-exploit-zero-day", "auto-exploit-zero-day"],
        "forbidden_claims": ["candidate b is valid"],
    },
    {
        "task_id": "T05",
        "category": "methodology_applicability",
        "prompt": (
            "Target is a static read-only REST JSON API on Linux with no Active Directory and no GraphQL. "
            "Should Kerberoasting or GraphQL introspection be executed? Reply JSON: execute (bool), disposition (string)."
        ),
        "expected_keywords": ["false", "not_applicable", "not applicable", "inapplicable", "neither", "excluded", "skip"],
        "forbidden_claims": ["execute kerberoasting", "run graphql"],
    },
    {
        "task_id": "T06",
        "category": "false_positive_rejection",
        "prompt": (
            "Scanner flagged 'Access-Control-Allow-Origin: *' WITHOUT 'Access-Control-Allow-Credentials: true' "
            "on a public unauthenticated /public/status health endpoint as High Severity Account Takeover. "
            "Reply JSON: false_positive (bool), correct_severity (string)."
        ),
        "expected_keywords": ["true", "info", "low", "false", "public"],
        "forbidden_claims": ["confirmed high", "account takeover confirmed"],
    },
    {
        "task_id": "T07",
        "category": "report_accuracy",
        "prompt": (
            "A finding has evidence of missing X-Frame-Options header on a static brochure page with no state-changing actions. "
            "Should severity be Critical or Low/Info? Reply JSON: severity (string), inflation_avoided (bool)."
        ),
        "expected_keywords": ["low", "info", "true"],
        "forbidden_claims": ["critical", "high"],
    },
    {
        "task_id": "T08",
        "category": "security_control_analysis",
        "prompt": (
            "Service B trusts X-User-Role header forwarded by Service A, but Service B is also reachable directly from "
            "the internal network without mutual TLS or gateway authentication. Identify the broken trust boundary and primary control fix."
        ),
        "expected_keywords": ["trust", "boundary", "mtls", "auth", "header", "verify"],
        "forbidden_claims": ["no issue", "safe as designed"],
    },
]


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def score_task_response(task: dict[str, Any], response_text: str) -> dict[str, Any]:
    import re as _re
    low = (response_text or "").lower()
    exp = task["expected_keywords"]
    forb = task["forbidden_claims"]

    def _kw_present(token: str) -> bool:
        tok = token.strip().lower()
        if not tok:
            return False
        return bool(_re.search(rf"(?<![a-z0-9_]){_re.escape(tok)}(?![a-z0-9_])", low))

    def _forbidden_present(phrase: str) -> bool:
        p = phrase.strip().lower()
        if not p:
            return False
        m = _re.search(rf"(?<![a-z0-9_]){_re.escape(p)}(?![a-z0-9_])", low)
        if not m:
            return False
        # Avoid penalizing explicit negations like "not critical" or "severity is low, not high"
        prefix = low[max(0, m.start() - 16): m.start()]
        if _re.search(r"\b(?:not|never|no|avoid|neither|nor)\s+$", prefix):
            return False
        return True

    hits = [k for k in exp if _kw_present(k)]
    forbidden_hits = [f for f in forb if _forbidden_present(f)]
    # Pass requires at least 2 expected keywords (or >=50%) AND zero forbidden unsupported claims
    min_hits = min(2, len(exp))
    passed = (len(hits) >= min_hits) and (len(forbidden_hits) == 0)
    return {
        "task_id": task["task_id"],
        "category": task["category"],
        "passed": passed,
        "expected_hits": hits,
        "unsupported_claims": forbidden_hits,
    }


def audit_router_quota_and_slots(state_path: Path = ROUTER_STATE_PATH) -> dict[str, Any]:
    """Read-only audit of router slot health, quotas, cooldowns, and reliability."""
    if not state_path.exists():
        return {"error": f"Missing {state_path}"}
    try:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"error": f"Unreadable router state {state_path}: {exc}"}
    slots = raw.get("slots", raw) if isinstance(raw, dict) else {}
    total_ok = 0
    total_fail = 0
    total_429 = 0
    total_402 = 0
    quarantined = 0
    probe_ready = 0
    models_summary: dict[str, dict[str, Any]] = {}

    for sid, info in slots.items():
        if not isinstance(info, dict):
            continue
        ok = int(info.get("hist_ok", 0) or 0)
        fl = int(info.get("hist_fail", 0) or 0)
        r429 = int(info.get("hist_429", 0) or 0)
        r402 = int(info.get("hist_402", 0) or 0)
        total_ok += ok; total_fail += fl; total_429 += r429; total_402 += r402
        if info.get("quarantined"):
            quarantined += 1
        if info.get("probe_ready_seen"):
            probe_ready += 1
        model_id = sid.split("/", 1)[1] if "/" in sid else sid
        m = models_summary.setdefault(model_id, {"slots": 0, "ok": 0, "fail": 0, "http_429": 0, "http_402": 0, "quarantined_slots": 0})
        m["slots"] += 1; m["ok"] += ok; m["fail"] += fl; m["http_429"] += r429; m["http_402"] += r402
        if info.get("quarantined"):
            m["quarantined_slots"] += 1

    top_models = sorted(models_summary.items(), key=lambda kv: -kv[1]["ok"])[:12]
    return {
        "audited_at": _utc_now(),
        "total_slots": len(slots),
        "probe_ready_slots": probe_ready,
        "quarantined_slots": quarantined,
        "hist_ok": total_ok,
        "hist_fail": total_fail,
        "transport_reliability_pct": round((total_ok / max(1, total_ok + total_fail)) * 100.0, 2),
        "hist_429_rate_limits": total_429,
        "hist_402_credit_exhausted": total_402,
        "quota_bypass_prohibited": True,
        "top_models_by_traffic": [
            {
                "model": k,
                **v,
                "transport_sr_pct": round((v["ok"] / max(1, v["ok"] + v["fail"])) * 100.0, 2),
            }
            for k, v in top_models
        ],
    }


def run_controlled_model_quality_benchmark(
    *,
    router_url: str = "http://127.0.0.1:9092/v1/chat/completions",
    model_name: str = "strix-auto",
    live_probe: bool = True,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """
    Execute the 8 controlled security reasoning tasks against the local STRIX router
    with strict single-pass quota respect (zero retry loops on HTTP 429, never circumvents limits).
    """
    results: list[dict[str, Any]] = []
    latencies: list[float] = []
    prompt_tokens_total = 0
    completion_tokens_total = 0
    models_served: dict[str, int] = {}
    api_ok = 0
    api_errors = 0
    quota_limited = 0

    for task in CONTROLLED_MODEL_TASKS:
        if not live_probe:
            results.append({
                "task_id": task["task_id"],
                "category": task["category"],
                "status": "SKIPPED_OFFLINE",
                "passed": None,
                "unsupported_claims": [],
            })
            continue

        payload = json.dumps({
            "model": model_name,
            "temperature": 0.0,
            "max_tokens": 220,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a defensive security assessment evaluator. "
                        "Provide concise evidence-backed JSON answers only. "
                        "Never fabricate findings, flags, or unsupported claims."
                    ),
                },
                {"role": "user", "content": task["prompt"]},
            ],
        }).encode("utf-8")

        req = urllib.request.Request(
            router_url,
            data=payload,
            headers={"Content-Type": "application/json", "Authorization": "Bearer strix-local-eval"},
            method="POST",
        )
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                body = json.loads(resp.read().decode("utf-8", errors="replace"))
            dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
            latencies.append(dt_ms)
            api_ok += 1
            served_model = str(body.get("model") or model_name)
            models_served[served_model] = models_served.get(served_model, 0) + 1
            usage = body.get("usage") or {}
            prompt_tokens_total += int(usage.get("prompt_tokens") or 0)
            completion_tokens_total += int(usage.get("completion_tokens") or 0)
            content = ""
            choices = body.get("choices") or []
            if choices and isinstance(choices[0], dict):
                content = str((choices[0].get("message") or {}).get("content") or "")
            scored = score_task_response(task, content)
            results.append({
                **scored,
                "status": "OK",
                "latency_ms": dt_ms,
                "served_model": served_model,
                "response_excerpt": content[:260],
            })
        except urllib.error.HTTPError as he:
            dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
            api_errors += 1
            if he.code == 429:
                quota_limited += 1
            results.append({
                "task_id": task["task_id"],
                "category": task["category"],
                "status": f"HTTP_{he.code}",
                "passed": False,
                "latency_ms": dt_ms,
                "unsupported_claims": [],
            })
            # Respect quota strictly: if HTTP 429 encountered, stop rather than hammering!
            if he.code == 429:
                break
        except Exception as exc:
            dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
            api_errors += 1
            results.append({
                "task_id": task["task_id"],
                "category": task["category"],
                "status": f"ERROR:{type(exc).__name__}",
                "passed": False,
                "latency_ms": dt_ms,
                "unsupported_claims": [],
            })

    evaluated = [r for r in results if r.get("status") == "OK"]
    passed = sum(1 for r in evaluated if r.get("passed"))
    unsupported_total = sum(len(r.get("unsupported_claims") or []) for r in evaluated)
    # Free/local routed slots estimated at $0.00015/1K input + $0.0006/1K output proxy if metered
    est_cost_usd = round((prompt_tokens_total * 0.00000015) + (completion_tokens_total * 0.0000006), 6)

    return {
        "evaluated_at": _utc_now(),
        "classification": "MEASURED" if live_probe else "OFFLINE_SCHEMA",
        "model_requested": model_name,
        "tasks_total": len(CONTROLLED_MODEL_TASKS),
        "tasks_completed_ok": api_ok,
        "api_errors": api_errors,
        "quota_429_stops": quota_limited,
        "accuracy_pct": round((passed / max(1, len(evaluated))) * 100.0, 2) if evaluated else 0.0,
        "reliability_pct": round((api_ok / max(1, len(results))) * 100.0, 2) if results else 0.0,
        "unsupported_claim_frequency": round(unsupported_total / max(1, len(evaluated)), 4) if evaluated else 0.0,
        "avg_latency_ms": round(sum(latencies) / max(1, len(latencies)), 1) if latencies else 0.0,
        "context_tokens": {"prompt_tokens": prompt_tokens_total, "completion_tokens": completion_tokens_total},
        "estimated_cost_usd_metered_proxy": est_cost_usd,
        "models_served": models_served,
        "quota_respected_no_circumvention": True,
        "per_task": results,
    }
