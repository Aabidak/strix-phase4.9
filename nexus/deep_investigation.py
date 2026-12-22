#!/usr/bin/env python3
"""
STRIX — Deep Recursive Investigation, Subdomain History & Finding Correlation Engine.

Extends the existing Native-First STRIX architecture (`$STRIX_CTF_HOME/bin/strix.real`)
so every authorized discovery becomes the starting point for bounded, scope-enforced,
multi-stage defensive investigation, independent validation, and graph correlation.

Core Guarantees:
  1. Preserves Native-First architecture: native `strix.real` remains authoritative for
     active vulnerability assessments; custom follow-up checks are strictly read-only
     configuration, discovery, posture, and authorized multi-account boundary checks.
  2. Strict scope, authorization, and Emergency Stop enforcement on every domain,
     subdomain, and follow-up request. Out-of-scope assets are blocked with 0 requests.
  3. Configurable stopping controls: max_depth, max_followups_per_finding,
     max_total_requests, concurrency, rate_limit, per_endpoint_timeout,
     duplicate_test_suppression, finding_deduplication, and time_budget_sec.
  4. Honest validation states (Confirmed, Likely, Unverified, Not Confirmed, Inconclusive)
     and honest chain correlation (related findings are never falsely confirmed as chains).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from enterprise.safety import (
    ScopeManifest,
    check_emergency_stop,
    is_in_scope,
    is_third_party_host,
    normalize_host,
    redact_sensitive,
)
from enterprise.state import AssessmentStateStore, new_id, utc_now
from nexus.config_manager import load_config
from nexus.knowledge_graph import KnowledgeGraph
from nexus.methodology_catalog import METHODOLOGY_BY_ID, NATIVE_STRIX_ACTIVE_METHODOLOGIES

# ==============================================================================
# 1. FINDING-TO-FOLLOWUP INVESTIGATION PLAYBOOKS
# ==============================================================================

INVESTIGATION_PLAYBOOKS: dict[str, dict[str, Any]] = {
    "sourcemap_exposure": {
        "component": "Frontend Bundle & Source Map",
        "lead_agent": "AG-05",
        "supporting_agents": ["AG-06", "AG-07", "AG-12"],
        "related_methodologies": [
            "javascript_intelligence",
            "hidden_api_discovery",
            "endpoint_discovery",
            "api_key_exposure",
            "websocket_security",
        ],
        "followups": [
            {
                "task_type": "extract_sourcemap_routes",
                "title": "Parse exposed source map for referenced API routes, auth endpoints & client config",
                "agent": "AG-05",
                "methodology_id": "hidden_api_discovery",
                "authority": "defensive_handler",
            },
            {
                "task_type": "inspect_adjacent_manifests",
                "title": "Check adjacent exposed build manifests and OpenAPI specifications",
                "agent": "AG-06",
                "methodology_id": "exposed_dev_dependencies",
                "authority": "defensive_handler",
            },
        ],
    },
    "openapi_exposure": {
        "component": "API Specification & Route Inventory",
        "lead_agent": "AG-06",
        "supporting_agents": ["AG-07", "AG-08", "AG-12"],
        "related_methodologies": [
            "api_security",
            "api_authorization",
            "jwt_configuration",
            "cors_analysis",
            "graphql_query_complexity",
        ],
        "followups": [
            {
                "task_type": "inspect_openapi_routes",
                "title": "Parse OpenAPI specification paths & inspect related routes for auth/token/posture consistency",
                "agent": "AG-06",
                "methodology_id": "api_security",
                "authority": "defensive_handler",
            },
            {
                "task_type": "queue_native_api_review",
                "title": "Queue native STRIX deep API parameter & authorization review for discovered spec routes",
                "agent": "AG-06",
                "methodology_id": "api_authorization",
                "authority": "native_strix",
            },
        ],
    },
    "dev_manifest": {
        "component": "Build Configuration & Dependency Metadata",
        "lead_agent": "AG-10",
        "supporting_agents": ["AG-05", "AG-06", "AG-12"],
        "related_methodologies": [
            "exposed_dev_dependencies",
            "sourcemap_exposure",
            "api_security",
            "package_integrity_review",
        ],
        "followups": [
            {
                "task_type": "inspect_manifest_tech_and_docs",
                "title": "Analyze exposed manifest dependencies & inspect related docs/OIDC/GraphQL endpoints",
                "agent": "AG-10",
                "methodology_id": "exposed_dev_dependencies",
                "authority": "defensive_handler",
            },
        ],
    },
    "jwt_config": {
        "component": "Token & Identity Configuration",
        "lead_agent": "AG-07",
        "supporting_agents": ["AG-08", "AG-12", "AG-15"],
        "related_methodologies": [
            "jwt_configuration",
            "jwt_validation",
            "sso_configuration",
            "session_security",
            "bola_idor",
        ],
        "followups": [
            {
                "task_type": "inspect_oidc_and_auth_siblings",
                "title": "Inspect OIDC discovery metadata, cookie flags, and sibling auth/token endpoints",
                "agent": "AG-07",
                "methodology_id": "sso_configuration",
                "authority": "defensive_handler",
            },
            {
                "task_type": "queue_native_jwt_authz_review",
                "title": "Queue native STRIX token validation & authorization boundary assessment",
                "agent": "AG-07",
                "methodology_id": "jwt_validation",
                "authority": "native_strix",
            },
        ],
    },
    "oidc_config": {
        "component": "SSO / OIDC Identity Provider Configuration",
        "lead_agent": "AG-07",
        "supporting_agents": ["AG-06", "AG-12"],
        "related_methodologies": [
            "sso_configuration",
            "oauth_configuration",
            "jwt_configuration",
            "cookie_security",
        ],
        "followups": [
            {
                "task_type": "inspect_auth_token_endpoints",
                "title": "Inspect token issuance endpoints & session cookie hardening alongside OIDC config",
                "agent": "AG-07",
                "methodology_id": "jwt_configuration",
                "authority": "defensive_handler",
            },
        ],
    },
    "graphql_introspection": {
        "component": "GraphQL API Surface",
        "lead_agent": "AG-06",
        "supporting_agents": ["AG-08", "AG-12"],
        "related_methodologies": [
            "graphql_query_complexity",
            "graphql_authorization",
            "api_authorization",
        ],
        "followups": [
            {
                "task_type": "inspect_graphql_schema_surface",
                "title": "Inspect exposed GraphQL schema query/mutation names & check auth posture",
                "agent": "AG-06",
                "methodology_id": "graphql_query_complexity",
                "authority": "defensive_handler",
            },
            {
                "task_type": "queue_native_graphql_authz",
                "title": "Queue native STRIX resolver-level GraphQL authorization review",
                "agent": "AG-08",
                "methodology_id": "graphql_authorization",
                "authority": "native_strix",
            },
        ],
    },
    "ws_cleartext": {
        "component": "Real-Time WebSocket Transport",
        "lead_agent": "AG-06",
        "supporting_agents": ["AG-05", "AG-07", "AG-12"],
        "related_methodologies": [
            "websocket_security",
            "cors_analysis",
            "session_security",
        ],
        "followups": [
            {
                "task_type": "inspect_websocket_origin_posture",
                "title": "Inspect WebSocket endpoint transport, origin policy & authentication headers",
                "agent": "AG-06",
                "methodology_id": "websocket_security",
                "authority": "defensive_handler",
            },
        ],
    },
    "authz_dual": {
        "component": "Object & Role Authorization Boundary",
        "lead_agent": "AG-08",
        "supporting_agents": ["AG-06", "AG-07", "AG-12"],
        "related_methodologies": [
            "bola_idor",
            "bfla_assessment",
            "horizontal_authz",
            "vertical_authz",
            "api_authorization",
        ],
        "followups": [
            {
                "task_type": "inspect_sibling_authz_routes",
                "title": "Audit sibling object-access & administrative endpoints using authorized synthetic roles",
                "agent": "AG-08",
                "methodology_id": "multi_account_authz_comparison",
                "authority": "defensive_handler",
            },
        ],
    },
    "cors": {
        "component": "Cross-Origin Resource Sharing Policy",
        "lead_agent": "AG-06",
        "supporting_agents": ["AG-07", "AG-12"],
        "related_methodologies": ["cors_analysis", "api_cors_configuration", "cookie_security"],
        "followups": [
            {
                "task_type": "inspect_sibling_cors_and_cookies",
                "title": "Check CORS header reflection & credentialed cookie flags across sibling API routes",
                "agent": "AG-06",
                "methodology_id": "api_cors_configuration",
                "authority": "defensive_handler",
            },
        ],
    },
    "sri_missing": {
        "component": "Client-Side Asset Integrity",
        "lead_agent": "AG-05",
        "supporting_agents": ["AG-10", "AG-12"],
        "related_methodologies": ["package_integrity_review", "csp_assessment", "javascript_intelligence"],
        "followups": [
            {
                "task_type": "inspect_csp_and_client_headers",
                "title": "Verify Content-Security-Policy and script-src hardening compensating controls",
                "agent": "AG-05",
                "methodology_id": "csp_assessment",
                "authority": "defensive_handler",
            },
        ],
    },
    "js_storage_postmessage": {
        "component": "Client-Side Browser Storage & Messaging",
        "lead_agent": "AG-05",
        "supporting_agents": ["AG-07", "AG-12"],
        "related_methodologies": ["browser_storage_security", "postmessage_security", "csp_assessment"],
        "followups": [
            {
                "task_type": "inspect_csp_and_client_headers",
                "title": "Inspect CSP, cookie HttpOnly flags, and client bundle references for token exposure context",
                "agent": "AG-05",
                "methodology_id": "csp_assessment",
                "authority": "defensive_handler",
            },
        ],
    },
    "native_active_candidate": {
        "component": "Application Input & Business Logic Surface",
        "lead_agent": "AG-11",
        "supporting_agents": ["AG-06", "AG-12", "AG-15"],
        "related_methodologies": ["input_validation", "api_error_disclosure", "owasp_top10"],
        "followups": [
            {
                "task_type": "queue_native_deep_verification",
                "title": "Queue controlled native STRIX verification & sibling parameter analysis within scope",
                "agent": "AG-11",
                "methodology_id": "input_validation",
                "authority": "native_strix",
            },
        ],
    },
}


def classify_finding_playbook(finding: dict[str, Any]) -> str:
    """Map any candidate/confirmed finding deterministically to an investigation playbook key."""
    fcls = str(finding.get("finding_class") or "").strip().lower()
    if fcls in INVESTIGATION_PLAYBOOKS:
        return fcls
    mid = str(finding.get("methodology_id") or "").strip().lower()
    title = str(finding.get("title") or "").lower()
    ep = str(finding.get("endpoint") or "").lower()
    if "sourcemap" in title or ep.endswith(".js.map") or mid == "sourcemap_exposure":
        return "sourcemap_exposure"
    if "openapi" in title or "swagger" in title or ep.endswith("openapi.json"):
        return "openapi_exposure"
    if "jwt" in title or mid in ("jwt_configuration", "jwt_validation"):
        return "jwt_config"
    if "oidc" in title or "openid" in title or mid in ("sso_configuration", "oauth_configuration"):
        return "oidc_config"
    if "graphql" in title or "graphql" in ep:
        return "graphql_introspection"
    if "websocket" in title or "ws://" in title or mid == "websocket_security":
        return "ws_cleartext"
    if "package.json" in title or "manifest" in title or mid == "exposed_dev_dependencies":
        return "dev_manifest"
    if "bola" in title or "idor" in title or "bfla" in title or str(finding.get("tool_used") or "").startswith("nexus/auth_sessions:"):
        return "authz_dual"
    if "cors" in title or mid in ("cors_analysis", "api_cors_configuration"):
        return "cors"
    if "sri" in title or "subresource integrity" in title:
        return "sri_missing"
    if "localstorage" in title or "postmessage" in title:
        return "js_storage_postmessage"
    return "native_active_candidate"


def _finding_dedup_key(f: dict[str, Any]) -> str:
    """Canonical finding deduplication key including host/subdomain, HTTP method, path, and parameter."""
    from nexus.intelligence_engine import compute_finding_dedup_key

    f_with_cls = dict(f)
    if not f_with_cls.get("finding_class"):
        f_with_cls["finding_class"] = classify_finding_playbook(f)
    return compute_finding_dedup_key(f_with_cls)


def _task_dedup_key(task_type: str, target_url: str, methodology_id: str) -> str:
    norm_u = target_url.strip().rstrip("/").lower()
    return hashlib.sha256(f"{task_type}|{norm_u}|{methodology_id}".encode("utf-8")).hexdigest()[:16]


def _extract_host_subdomain(url_or_host: str, primary_domain: str) -> tuple[str, str]:
    from nexus.subdomain_assessment import extract_valid_hosts_from_text

    raw = str(url_or_host or "").strip()
    hosts = extract_valid_hosts_from_text(raw)
    if hosts:
        pdom_low = (primary_domain or "").strip().lower().rstrip(".")
        if pdom_low:
            for h in hosts:
                if h == pdom_low or h.endswith("." + pdom_low):
                    return pdom_low, h
        return pdom_low, hosts[0]
    try:
        parsed = urllib.parse.urlparse(raw if "://" in raw else f"http://{raw}")
        host = (parsed.hostname or primary_domain or "").lower().rstrip(".")
    except ValueError:
        host = (primary_domain or "").lower().rstrip(".")
    return (primary_domain or "").lower().rstrip("."), host


def _inspect_jwt_read_only(tok: str, ep_path: str) -> list[dict[str, Any]]:
    """Read-only JWT header/claim configuration check (zero token forging or signing)."""
    issues: list[dict[str, Any]] = []
    parts = tok.split(".")
    if len(parts) < 2:
        return issues
    try:
        def _b64d(seg: str) -> dict[str, Any]:
            return json.loads(
                base64.urlsafe_b64decode((seg + "=" * (-len(seg) % 4)).encode("ascii")).decode("utf-8", errors="ignore")
            )
        hdr = _b64d(parts[0])
        pld = _b64d(parts[1])
        if not isinstance(hdr, dict) or not isinstance(pld, dict):
            return issues
    except Exception:
        return issues

    alg = str(hdr.get("alg") or "").strip()
    if alg.lower() == "none" or not alg:
        issues.append({
            "finding_class": "jwt_config",
            "methodology_id": "jwt_configuration",
            "title": f"Insecure JWT Algorithm Configuration (`alg: {alg or 'missing'}`) on {ep_path}",
            "severity": "high",
            "cwe": "CWE-347",
            "evidence": f"Read-only JWT inspection on {ep_path} observed alg='{alg or 'missing'}'.",
            "remediation": "Enforce an explicit asymmetric/HMAC algorithm allow-list (e.g. RS256/ES256) and reject unsigned tokens.",
        })
    if "exp" not in pld:
        issues.append({
            "finding_class": "jwt_config",
            "methodology_id": "jwt_configuration",
            "title": f"JWT Missing Expiration Claim (`exp`) on {ep_path}",
            "severity": "medium",
            "cwe": "CWE-613",
            "evidence": f"Read-only JWT inspection on {ep_path} observed missing `exp` claim (alg={alg}).",
            "remediation": "Issue short-lived JWTs with mandatory `exp` and `iat` claims and enforce server-side expiration checks.",
        })
    sens_keys = [k for k in pld.keys() if re.search(r"(password|passwd|secret|private_key|ssn|credit_card)", str(k), re.I)]
    if sens_keys:
        issues.append({
            "finding_class": "jwt_config",
            "methodology_id": "jwt_configuration",
            "title": f"Sensitive Data Exposed in Unencrypted JWT Payload ({', '.join(sens_keys)}) on {ep_path}",
            "severity": "high",
            "cwe": "CWE-200",
            "evidence": f"Read-only JWT inspection on {ep_path} found sensitive claim key(s): {', '.join(sens_keys)}.",
            "remediation": "Remove secrets/PII from JWT payloads; store sensitive attributes server-side.",
        })
    return issues


# ==============================================================================
# 2. CONTROLLED RECURSIVE INVESTIGATION ENGINE
# ==============================================================================

class DeepInvestigationEngine:
    """
    Executes bounded recursive defensive investigation across authorized domains/subdomains,
    correlates discoveries in SQLite KnowledgeGraph, validates candidates through AG-12,
    and packages structured native follow-up directives for `bin/strix.real`.
    """

    def __init__(
        self,
        store: AssessmentStateStore,
        manifest: ScopeManifest,
        *,
        config_override: dict[str, Any] | None = None,
        run_id: str = "",
    ):
        self.store = store
        self.manifest = manifest
        self.kg = KnowledgeGraph(store.db_path)
        self.run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")

        cfg = load_config()
        di = dict(cfg.get("deep_investigation") or {})
        if config_override:
            di.update({k: v for k, v in config_override.items() if v is not None})

        self.enabled: bool = bool(di.get("enabled", True))
        self.max_depth: int = max(1, int(di.get("max_depth", 3)))
        self.max_followups_per_finding: int = max(1, int(di.get("max_followups_per_finding", 6)))
        self.max_total_requests: int = max(1, int(di.get("max_total_requests", 120)))
        self.concurrency: int = max(1, int(di.get("concurrency", 4)))
        self.rate_limit: int = max(1, int(di.get("rate_limit", 5)))
        self.per_endpoint_timeout: int = max(3, int(di.get("per_endpoint_timeout", 15)))
        self.duplicate_test_suppression: bool = bool(di.get("duplicate_test_suppression", True))
        self.finding_deduplication: bool = bool(di.get("finding_deduplication", True))
        self.time_budget_sec: int = max(10, int(di.get("time_budget_sec", 300)))

        # Runtime accounting & loop-prevention state
        self._start_ts: float = time.monotonic()
        self._last_req_ts: float = 0.0
        self._requests_sent: int = 0
        self._seen_task_keys: set[str] = set()
        self._seen_finding_keys: set[str] = set()
        self._seen_finding_map: dict[str, dict[str, Any]] = {}
        self._suppressed_duplicates: int = 0
        self._deduped_findings: int = 0
        self._depth_reached: int = 0
        self._stopped_reason: str = ""

        self.tasks: list[dict[str, Any]] = []
        self.native_followup_queue: list[dict[str, Any]] = []
        self.remaining_gaps: list[dict[str, Any]] = []
        self.conflicting_results: list[dict[str, Any]] = []
        self.subdomain_histories: dict[str, dict[str, Any]] = {}
        self.discovered_routes: list[str] = []

    def _budget_ok(self) -> tuple[bool, str]:
        if check_emergency_stop(self.store.project_dir):
            self._stopped_reason = "emergency_stop_active"
            return False, "emergency_stop_active"
        if self._requests_sent >= self.max_total_requests:
            self._stopped_reason = "max_total_requests_reached"
            return False, f"max_total_requests_reached ({self._requests_sent}/{self.max_total_requests})"
        elapsed = time.monotonic() - self._start_ts
        if elapsed >= self.time_budget_sec:
            self._stopped_reason = "time_budget_exceeded"
            return False, f"time_budget_exceeded ({elapsed:.1f}s/{self.time_budget_sec}s)"
        return True, "ok"

    def _safe_http(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Scope-checked, emergency-stop-checked, rate-paced, timeout-bounded HTTP helper."""
        from enterprise.safety import ScopeEnforcingRedirectHandler, verify_target_consistency

        ok_b, why_b = self._budget_ok()
        if not ok_b:
            return {"ok": False, "blocked": True, "reason": why_b, "status": 0, "body": "", "headers": {}, "set_cookies": []}
        cli_t = (os.environ.get("STRIX_CLI_TARGET", "") or getattr(self.manifest, "cli_target", "")).strip()
        if cli_t:
            ok_con, inc_con = verify_target_consistency(
                cli_t,
                manifest=self.manifest,
                observed_target=url,
                component="deep_investigation:_safe_http",
                project_dir=self.store.project_dir,
                run_id=self.run_id,
            )
            if not ok_con:
                return {"ok": False, "blocked": True, "reason": f"TARGET_SCOPE_MISMATCH:{inc_con.get('reason')}", "status": 0, "body": "", "headers": {}, "set_cookies": []}
        in_sc, sc_why = is_in_scope(url, self.manifest)
        if not in_sc:
            return {"ok": False, "blocked": True, "reason": f"out_of_scope:{sc_why}", "status": 0, "body": "", "headers": {}, "set_cookies": []}
        host = urllib.parse.urlparse(url).hostname or ""
        if is_third_party_host(host, self.manifest.primary_domain):
            return {"ok": False, "blocked": True, "reason": f"third_party_blocked:{host}", "status": 0, "body": "", "headers": {}, "set_cookies": []}

        # Pacing (skip sleep on local loopback to keep isolated fixtures fast while enforcing rate limit externally)
        if host not in ("127.0.0.1", "localhost"):
            min_iv = 1.0 / max(1, self.rate_limit)
            wait = min_iv - (time.monotonic() - self._last_req_ts)
            if wait > 0:
                time.sleep(min(wait, 1.0))

        self._last_req_ts = time.monotonic()
        self._requests_sent += 1

        req_headers = {"User-Agent": "STRIX-DeepInvestigation/1.0 (Authorized Defensive Audit)"}
        if headers:
            req_headers.update(headers)
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
        proxy_url = os.environ.get("STRIX_EGRESS_PROXY", "").strip()
        handlers: list[Any] = [ScopeEnforcingRedirectHandler(self.manifest, project_dir=self.store.project_dir, component="deep_investigation:_safe_http")]
        if proxy_url:
            handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=self.per_endpoint_timeout) as resp:
                raw = resp.read(65536).decode("utf-8", errors="ignore")
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                scs = resp.headers.get_all("Set-Cookie") or []
                return {"ok": True, "status": resp.status, "body": raw, "headers": hdrs, "set_cookies": scs}
        except urllib.error.HTTPError as he:
            raw = he.read(32768).decode("utf-8", errors="ignore") if he.fp else ""
            hdrs = {k.lower(): v for k, v in (he.headers.items() if he.headers else [])}
            scs = he.headers.get_all("Set-Cookie") or [] if he.headers else []
            if he.code == 403 and (
                hdrs.get("x-strix-egress-guard", "").startswith("BLOCKED:")
                or "TARGET_SCOPE_MISMATCH" in str(he.reason or "")
            ):
                return {"ok": False, "blocked": True, "reason": hdrs.get("x-strix-egress-guard") or str(he.reason), "status": he.code, "body": raw, "headers": hdrs, "set_cookies": scs}
            return {"ok": True, "status": he.code, "body": raw, "headers": hdrs, "set_cookies": scs}
        except Exception as exc:
            return {"ok": False, "status": 0, "error": str(exc)[:180], "body": "", "headers": {}, "set_cookies": []}

    def _archive_evidence(self, agent_id: str, endpoint: str, tool_used: str, summary: str, payload: Any, finding_id: str = "") -> str:
        ev_id = new_id("EV-DEEP")
        ev_dir = self.store.project_dir / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_path = ev_dir / f"{ev_id}_{re.sub(r'[^a-zA-Z0-9_-]+', '_', tool_used)[:40]}.json"
        body_txt = redact_sensitive(json.dumps(payload, indent=2, default=str))
        ev_path.write_text(body_txt, encoding="utf-8")
        sha = hashlib.sha256(body_txt.encode("utf-8")).hexdigest()
        self.store.record_evidence({
            "evidence_id": ev_id,
            "project_id": self.manifest.project_id,
            "run_id": self.run_id,
            "finding_id": finding_id,
            "phase_id": "P06",
            "target": self.manifest.seed_url,
            "endpoint": endpoint or "/",
            "http_method": "DEEP_INVESTIGATION",
            "tool_used": f"deep_investigation:{tool_used}",
            "validation_result": summary[:220],
            "file_path": str(ev_path),
            "sha256": sha,
            "timestamp": utc_now(),
            "metadata": {"agent_id": agent_id, "depth": self._depth_reached},
        })
        return ev_id

    def _register_candidate(
        self,
        all_findings: list[dict[str, Any]],
        unverified_list: list[dict[str, Any]],
        *,
        parent_finding: dict[str, Any],
        followup_task: dict[str, Any],
        depth: int,
        finding_class: str,
        methodology_id: str,
        title: str,
        severity: str,
        cwe: str,
        endpoint: str,
        method: str,
        evidence: str,
        evidence_id: str,
        remediation: str,
        target_url: str = "",
        parameter: str = "",
    ) -> dict[str, Any] | None:
        base_t = target_url or self.manifest.seed_url
        dom, sub = _extract_host_subdomain(base_t, self.manifest.primary_domain)
        cand: dict[str, Any] = {
            "id": new_id("DEEP-CAND"),
            "methodology_id": methodology_id,
            "finding_class": finding_class,
            "title": title,
            "severity": severity.lower(),
            "cwe": cwe,
            "classification": "Candidate",
            "lifecycle_state": "CANDIDATE_FOUND",
            "target": base_t,
            "domain": dom,
            "subdomain": sub,
            "endpoint": endpoint,
            "parameter": parameter,
            "method": method.upper(),
            "tool_used": f"deep_investigation:{followup_task['task_type']}",
            "source": "deep_recursive_investigation",
            "evidence": redact_sensitive(evidence),
            "evidence_ids": [evidence_id] if evidence_id else [],
            "remediation": remediation,
            "live_verified": False,
            "validation_method": "candidate_pending_2x_live_verification",
            "investigation_depth": depth,
            "parent_finding_id": str(parent_finding.get("id") or ""),
            "discovered_by_followup_id": followup_task["followup_id"],
            "discovered_at": utc_now(),
            "run_id": self.run_id,
        }
        dkey = _finding_dedup_key(cand)
        if self.finding_deduplication and dkey in self._seen_finding_keys:
            self._deduped_findings += 1
            # Non-destructive merge: preserve evidence_id, affected asset reference, and occurrence lineage on canonical finding
            canon = self._seen_finding_map.get(dkey)
            if canon is None:
                for ef in all_findings:
                    if _finding_dedup_key(ef) == dkey:
                        canon = ef
                        self._seen_finding_map[dkey] = ef
                        break
            if canon is not None:
                ev_ids = list(canon.get("evidence_ids") or [])
                if evidence_id and evidence_id not in ev_ids:
                    ev_ids.append(evidence_id)
                canon["evidence_ids"] = ev_ids
                rel_assets = list(canon.get("related_assets") or [])
                asset_ref = f"{method.upper()} {base_t.rstrip('/')}{endpoint if endpoint.startswith('/') else '/' + endpoint}"
                if parameter:
                    asset_ref += f" [param={parameter}]"
                if asset_ref not in rel_assets:
                    rel_assets.append(asset_ref)
                canon["related_assets"] = rel_assets
                occ = list(canon.get("merged_occurrences") or [])
                occ.append({
                    "followup_id": followup_task.get("followup_id", ""),
                    "parent_finding_id": str(parent_finding.get("id") or ""),
                    "evidence_id": evidence_id,
                    "evidence_snippet": redact_sensitive(evidence)[:240],
                    "subdomain": sub,
                    "endpoint": endpoint,
                    "method": method.upper(),
                    "parameter": parameter,
                    "merged_at": utc_now(),
                })
                canon["merged_occurrences"] = occ
                canon["duplicate_count"] = int(canon.get("duplicate_count") or 0) + 1
                followup_task["merged_into_finding_id"] = canon.get("id", "")
            return None
        self._seen_finding_keys.add(dkey)
        self._seen_finding_map[dkey] = cand
        all_findings.append(cand)
        unverified_list.append(cand)
        followup_task.setdefault("discovered_finding_ids", []).append(cand["id"])
        return cand

    @staticmethod
    def _mark_finding_interrupted(
        finding: dict[str, Any],
        *,
        reason: str,
        depth: int,
        remaining_tasks: list[str] | None = None,
        recommended_action: str = "",
    ) -> None:
        """Attach explicit interruption & resume metadata directly onto a finding record without deleting it."""
        finding["interrupted_reason"] = reason
        finding["followup_incomplete"] = True
        finding["interrupted_at_depth"] = depth
        finding["interrupted_at"] = utc_now()
        if recommended_action:
            finding["resume_recommended_action"] = recommended_action
        if remaining_tasks:
            existing_rem = list(finding.get("remaining_followup_tasks") or [])
            for rt in remaining_tasks:
                if rt and rt not in existing_rem:
                    existing_rem.append(rt)
            finding["remaining_followup_tasks"] = existing_rem

    # ------------------------------------------------------------------
    # Safe Read-Only Defensive Follow-Up Executors
    # ------------------------------------------------------------------
    def _execute_defensive_followup(
        self,
        ftask: dict[str, Any],
        parent_finding: dict[str, Any],
        all_findings: list[dict[str, Any]],
        unverified_list: list[dict[str, Any]],
        base_url: str,
    ) -> list[dict[str, Any]]:
        ttype = ftask["task_type"]
        depth = int(ftask["depth"])
        new_cands: list[dict[str, Any]] = []
        base = base_url.rstrip("/")

        if ttype == "extract_sourcemap_routes":
            ep = str(parent_finding.get("endpoint") or "/app.js.map")
            u = f"{base}{ep}" if ep.startswith("/") else ep
            r = self._safe_http(u)
            ftask["http_status"] = r.get("status", 0)
            if r.get("blocked"):
                ftask["status"] = "blocked"
                ftask["outcome"] = r.get("reason", "blocked")
                return []
            body = r.get("body") or ""
            found_paths: list[str] = []
            found_ws: list[str] = []
            if r.get("status") == 200 and body.lstrip().startswith("{"):
                try:
                    sm = json.loads(body)
                    corpus = "\n".join(str(x) for x in (sm.get("sourcesContent") or [])) + "\n" + " ".join(str(x) for x in (sm.get("sources") or []))
                except Exception:
                    corpus = body
                for m_p in re.findall(r"""['"](/[a-zA-Z0-9_./-]{2,80})['"]""", corpus):
                    if m_p not in found_paths and not m_p.endswith((".png", ".jpg", ".svg", ".css", ".woff2")):
                        found_paths.append(m_p)
                for m_ws in re.findall(r"ws://[A-Za-z0-9._:/-]+", corpus, re.I):
                    if m_ws not in found_ws:
                        found_ws.append(m_ws)

            ev_id = self._archive_evidence(
                "AG-05", ep, "extract_sourcemap_routes",
                f"Extracted {len(found_paths)} route(s) and {len(found_ws)} cleartext WS ref(s) from {ep}",
                {"sourcemap_url": u, "routes": found_paths[:30], "ws_urls": found_ws[:10]},
                finding_id=str(parent_finding.get("id") or ""),
            )
            ftask["evidence_id"] = ev_id
            ftask["extracted_routes"] = found_paths[:30]
            for rp in found_paths:
                if rp not in self.discovered_routes:
                    self.discovered_routes.append(rp)

            # Emit cleartext WebSocket candidate if discovered inside sourcemap
            if found_ws:
                c = self._register_candidate(
                    all_findings, unverified_list,
                    parent_finding=parent_finding, followup_task=ftask, depth=depth,
                    finding_class="ws_cleartext", methodology_id="websocket_security",
                    title=f"Cleartext WebSocket Reference Discovered via Source Map ({found_ws[0]})",
                    severity="medium", cwe="CWE-319", endpoint=ep, method="GET",
                    evidence=f"Source map {ep} references cleartext WebSocket URI: {found_ws[0]}",
                    evidence_id=ev_id,
                    remediation="Use encrypted wss:// transport and enforce Origin & authentication checks on WebSocket handshakes.",
                    target_url=base_url,
                )
                if c:
                    new_cands.append(c)

            # Probe discovered in-scope routes safely for exposed specs, JWT configs, manifests, GraphQL, OIDC
            for rp in found_paths[:8]:
                ok_b, why_b = self._budget_ok()
                if not ok_b:
                    self.remaining_gaps.append({
                        "finding_id": parent_finding.get("id"),
                        "endpoint": rp,
                        "reason": why_b,
                        "recommended_action": f"Inspect discovered route {rp} in follow-up round.",
                    })
                    break
                ru = f"{base}{rp}"
                if rp.lower().endswith(("openapi.json", "swagger.json")):
                    rr = self._safe_http(ru)
                    if rr.get("status") == 200 and '"paths"' in (rr.get("body") or ""):
                        ev2 = self._archive_evidence("AG-06", rp, "inspect_discovered_openapi", f"Discovered live OpenAPI spec at {rp}", {"url": ru, "status": 200, "bytes": len(rr["body"])})
                        c = self._register_candidate(
                            all_findings, unverified_list,
                            parent_finding=parent_finding, followup_task=ftask, depth=depth,
                            finding_class="openapi_exposure", methodology_id="api_security",
                            title=f"Exposed OpenAPI Specification Discovered via Source Map ({rp})",
                            severity="low", cwe="CWE-200", endpoint=rp, method="GET",
                            evidence=f"GET {rp} returned HTTP 200 OpenAPI JSON ({len(rr['body'])}B) referenced from {ep}.",
                            evidence_id=ev2,
                            remediation="Restrict API documentation endpoints to authenticated internal/developer networks.",
                            target_url=base_url,
                        )
                        if c:
                            new_cands.append(c)
                elif "graphql" in rp.lower():
                    rg = self._safe_http(ru, method="POST", json_body={"query": "{ __schema { queryType { name } } }"})
                    if rg.get("status") == 200 and "__schema" in (rg.get("body") or ""):
                        ev2 = self._archive_evidence("AG-06", rp, "inspect_discovered_graphql", f"GraphQL introspection enabled at {rp}", {"url": ru, "status": 200})
                        c = self._register_candidate(
                            all_findings, unverified_list,
                            parent_finding=parent_finding, followup_task=ftask, depth=depth,
                            finding_class="graphql_introspection", methodology_id="graphql_query_complexity",
                            title=f"GraphQL Schema Introspection Enabled on Route from Source Map ({rp})",
                            severity="low", cwe="CWE-200", endpoint=rp, method="POST",
                            evidence=f"POST {rp} returned __schema metadata after discovery from {ep}.",
                            evidence_id=ev2,
                            remediation="Disable GraphQL introspection in production and enforce query complexity limits.",
                            target_url=base_url,
                        )
                        if c:
                            new_cands.append(c)
                elif rp.lower().endswith(("package.json", "composer.json", "yarn.lock")):
                    rr = self._safe_http(ru)
                    b2 = (rr.get("body") or "").lstrip()
                    if rr.get("status") == 200 and b2.startswith("{"):
                        ev2 = self._archive_evidence("AG-10", rp, "inspect_discovered_manifest", f"Exposed manifest {rp}", {"url": ru, "status": 200})
                        c = self._register_candidate(
                            all_findings, unverified_list,
                            parent_finding=parent_finding, followup_task=ftask, depth=depth,
                            finding_class="dev_manifest", methodology_id="exposed_dev_dependencies",
                            title=f"Exposed Build/Dependency Manifest ({rp})",
                            severity="low", cwe="CWE-200", endpoint=rp, method="GET",
                            evidence=f"GET {rp} returned HTTP 200 JSON manifest ({len(b2)}B).",
                            evidence_id=ev2,
                            remediation="Block public web server access to dependency manifests and lockfiles.",
                            target_url=base_url,
                        )
                        if c:
                            new_cands.append(c)
                elif re.search(r"(auth|token|login|session|config|openid)", rp, re.I):
                    rr = self._safe_http(ru)
                    if rr.get("status") == 200:
                        blob = (rr.get("body") or "") + "\n" + "\n".join(rr.get("set_cookies") or [])
                        for tok in re.findall(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*", blob)[:3]:
                            for ji in _inspect_jwt_read_only(tok, rp):
                                ev2 = self._archive_evidence("AG-07", rp, "inspect_discovered_jwt", ji["title"], {"url": ru, "issue": ji})
                                c = self._register_candidate(
                                    all_findings, unverified_list,
                                    parent_finding=parent_finding, followup_task=ftask, depth=depth,
                                    finding_class=ji["finding_class"], methodology_id=ji["methodology_id"],
                                    title=ji["title"], severity=ji["severity"], cwe=ji["cwe"],
                                    endpoint=rp, method="GET", evidence=ji["evidence"],
                                    evidence_id=ev2, remediation=ji["remediation"], target_url=base_url,
                                )
                                if c:
                                    new_cands.append(c)
                        if "openid-configuration" in rp and (rr.get("body") or "").lstrip().startswith("{"):
                            try:
                                doc = json.loads(rr["body"])
                                pkce = doc.get("code_challenge_methods_supported") or []
                                rts = doc.get("response_types_supported") or []
                                if "S256" not in pkce or any("token" in str(x).split() for x in rts):
                                    ev2 = self._archive_evidence("AG-07", rp, "inspect_discovered_oidc", f"Weak OIDC config on {rp}", doc)
                                    c = self._register_candidate(
                                        all_findings, unverified_list,
                                        parent_finding=parent_finding, followup_task=ftask, depth=depth,
                                        finding_class="oidc_config", methodology_id="sso_configuration",
                                        title=f"Weak OIDC Configuration (Missing PKCE S256 or Implicit Grant) on {rp}",
                                        severity="medium", cwe="CWE-346", endpoint=rp, method="GET",
                                        evidence=f"OIDC metadata on {rp}: pkce={pkce}, response_types={rts}",
                                        evidence_id=ev2,
                                        remediation="Require Authorization Code flow with PKCE S256 and disable implicit token grants.",
                                        target_url=base_url,
                                    )
                                    if c:
                                        new_cands.append(c)
                            except Exception:
                                pass

            ftask["status"] = "completed"
            ftask["outcome"] = f"Extracted {len(found_paths)} route(s); discovered {len(new_cands)} new candidate(s)."
            return new_cands

        if ttype == "inspect_openapi_routes":
            ep = str(parent_finding.get("endpoint") or "/openapi.json")
            u = f"{base}{ep}" if ep.startswith("/") else ep
            r = self._safe_http(u)
            ftask["http_status"] = r.get("status", 0)
            spec_paths: list[str] = []
            if r.get("status") == 200 and (r.get("body") or "").lstrip().startswith("{"):
                try:
                    spec = json.loads(r["body"])
                    spec_paths = [str(k) for k in (spec.get("paths") or {}).keys() if str(k).startswith("/")]
                except Exception:
                    spec_paths = []
            ev_id = self._archive_evidence("AG-06", ep, "inspect_openapi_routes", f"Parsed {len(spec_paths)} OpenAPI path(s)", {"url": u, "paths": spec_paths[:30]}, finding_id=str(parent_finding.get("id") or ""))
            ftask["evidence_id"] = ev_id
            for sp in spec_paths[:8]:
                if sp not in self.discovered_routes:
                    self.discovered_routes.append(sp)
                if "{" in sp:
                    continue
                rr = self._safe_http(f"{base}{sp}", headers={"Origin": "https://strix-verify-live.invalid"})
                if rr.get("blocked") or not rr.get("ok"):
                    continue
                h = rr.get("headers") or {}
                if h.get("access-control-allow-origin", "").lower() == "https://strix-verify-live.invalid" and h.get("access-control-allow-credentials", "").lower() == "true":
                    ev2 = self._archive_evidence("AG-06", sp, "openapi_route_cors_check", f"Permissive credentialed CORS on {sp}", {"url": f"{base}{sp}", "headers": h})
                    c = self._register_candidate(
                        all_findings, unverified_list,
                        parent_finding=parent_finding, followup_task=ftask, depth=depth,
                        finding_class="cors", methodology_id="api_cors_configuration",
                        title=f"Permissive Credentialed CORS Reflection on OpenAPI Route ({sp})",
                        severity="medium", cwe="CWE-942", endpoint=sp, method="GET",
                        evidence=f"GET {sp} reflected untrusted Origin with Access-Control-Allow-Credentials: true.",
                        evidence_id=ev2,
                        remediation="Restrict Access-Control-Allow-Origin to an explicit allow-list of trusted origins.",
                        target_url=base_url,
                    )
                    if c:
                        new_cands.append(c)
                blob = (rr.get("body") or "") + "\n" + "\n".join(rr.get("set_cookies") or [])
                for tok in re.findall(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*", blob)[:2]:
                    for ji in _inspect_jwt_read_only(tok, sp):
                        ev2 = self._archive_evidence("AG-07", sp, "openapi_route_jwt_check", ji["title"], {"url": f"{base}{sp}", "issue": ji})
                        c = self._register_candidate(
                            all_findings, unverified_list,
                            parent_finding=parent_finding, followup_task=ftask, depth=depth,
                            finding_class=ji["finding_class"], methodology_id=ji["methodology_id"],
                            title=ji["title"], severity=ji["severity"], cwe=ji["cwe"],
                            endpoint=sp, method="GET", evidence=ji["evidence"],
                            evidence_id=ev2, remediation=ji["remediation"], target_url=base_url,
                        )
                        if c:
                            new_cands.append(c)
            ftask["status"] = "completed"
            ftask["outcome"] = f"Inspected {len(spec_paths)} OpenAPI route(s); discovered {len(new_cands)} candidate(s)."
            return new_cands

        if ttype in ("inspect_adjacent_manifests", "inspect_manifest_tech_and_docs", "inspect_oidc_and_auth_siblings", "inspect_auth_token_endpoints"):
            probe_list = (
                ["/package.json", "/openapi.json"]
                if ttype == "inspect_adjacent_manifests"
                else (
                    ["/.well-known/openid-configuration", "/graphql", "/openapi.json"]
                    if ttype == "inspect_manifest_tech_and_docs"
                    else ["/.well-known/openid-configuration", "/api/auth/token", "/login"]
                )
            )
            checked_log: list[dict[str, Any]] = []
            for pp in probe_list:
                if pp == "/graphql":
                    rg = self._safe_http(f"{base}{pp}", method="POST", json_body={"query": "{ __schema { queryType { name } } }"})
                    checked_log.append({"path": pp, "status": rg.get("status", 0)})
                    if rg.get("status") == 200 and "__schema" in (rg.get("body") or ""):
                        ev2 = self._archive_evidence("AG-06", pp, ttype, f"GraphQL introspection enabled on {pp}", {"url": f"{base}{pp}"})
                        c = self._register_candidate(
                            all_findings, unverified_list,
                            parent_finding=parent_finding, followup_task=ftask, depth=depth,
                            finding_class="graphql_introspection", methodology_id="graphql_query_complexity",
                            title=f"GraphQL Schema Introspection Enabled ({pp})",
                            severity="low", cwe="CWE-200", endpoint=pp, method="POST",
                            evidence=f"POST {pp} returned __schema metadata during follow-up inspection.",
                            evidence_id=ev2,
                            remediation="Disable GraphQL introspection in production.",
                            target_url=base_url,
                        )
                        if c:
                            new_cands.append(c)
                    continue

                rr = self._safe_http(f"{base}{pp}")
                checked_log.append({"path": pp, "status": rr.get("status", 0)})
                if rr.get("status") != 200:
                    continue
                body = (rr.get("body") or "").lstrip()
                if pp == "/package.json" and body.startswith("{"):
                    ev2 = self._archive_evidence("AG-10", pp, ttype, f"Exposed manifest {pp}", {"url": f"{base}{pp}", "bytes": len(body)})
                    c = self._register_candidate(
                        all_findings, unverified_list,
                        parent_finding=parent_finding, followup_task=ftask, depth=depth,
                        finding_class="dev_manifest", methodology_id="exposed_dev_dependencies",
                        title=f"Exposed Build/Dependency Manifest ({pp})",
                        severity="low", cwe="CWE-200", endpoint=pp, method="GET",
                        evidence=f"GET {pp} returned HTTP 200 JSON manifest ({len(body)}B).",
                        evidence_id=ev2,
                        remediation="Deny web access to package.json and dependency lockfiles.",
                        target_url=base_url,
                    )
                    if c:
                        new_cands.append(c)
                elif pp == "/openapi.json" and body.startswith("{") and '"paths"' in body:
                    ev2 = self._archive_evidence("AG-06", pp, ttype, f"Exposed OpenAPI {pp}", {"url": f"{base}{pp}", "bytes": len(body)})
                    c = self._register_candidate(
                        all_findings, unverified_list,
                        parent_finding=parent_finding, followup_task=ftask, depth=depth,
                        finding_class="openapi_exposure", methodology_id="api_security",
                        title=f"Exposed OpenAPI Specification ({pp})",
                        severity="low", cwe="CWE-200", endpoint=pp, method="GET",
                        evidence=f"GET {pp} returned HTTP 200 OpenAPI JSON ({len(body)}B).",
                        evidence_id=ev2,
                        remediation="Restrict OpenAPI/Swagger endpoints to authorized internal users.",
                        target_url=base_url,
                    )
                    if c:
                        new_cands.append(c)
                elif pp == "/.well-known/openid-configuration" and body.startswith("{"):
                    try:
                        doc = json.loads(body)
                        pkce = doc.get("code_challenge_methods_supported") or []
                        rts = doc.get("response_types_supported") or []
                        if "S256" not in pkce or any("token" in str(x).split() for x in rts):
                            ev2 = self._archive_evidence("AG-07", pp, ttype, f"Weak OIDC configuration on {pp}", doc)
                            c = self._register_candidate(
                                all_findings, unverified_list,
                                parent_finding=parent_finding, followup_task=ftask, depth=depth,
                                finding_class="oidc_config", methodology_id="sso_configuration",
                                title=f"Weak OIDC Configuration (Missing PKCE S256 or Implicit Grant) on {pp}",
                                severity="medium", cwe="CWE-346", endpoint=pp, method="GET",
                                evidence=f"OIDC discovery on {pp}: pkce={pkce}, response_types={rts}.",
                                evidence_id=ev2,
                                remediation="Enforce PKCE S256 and disable implicit response types.",
                                target_url=base_url,
                            )
                            if c:
                                new_cands.append(c)
                    except Exception:
                        pass
                else:
                    blob = body + "\n" + "\n".join(rr.get("set_cookies") or [])
                    for tok in re.findall(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*", blob)[:2]:
                        for ji in _inspect_jwt_read_only(tok, pp):
                            ev2 = self._archive_evidence("AG-07", pp, ttype, ji["title"], {"url": f"{base}{pp}", "issue": ji})
                            c = self._register_candidate(
                                all_findings, unverified_list,
                                parent_finding=parent_finding, followup_task=ftask, depth=depth,
                                finding_class=ji["finding_class"], methodology_id=ji["methodology_id"],
                                title=ji["title"], severity=ji["severity"], cwe=ji["cwe"],
                                endpoint=pp, method="GET", evidence=ji["evidence"],
                                evidence_id=ev2, remediation=ji["remediation"], target_url=base_url,
                            )
                            if c:
                                new_cands.append(c)

            ev_id = self._archive_evidence(ftask["agent"], str(parent_finding.get("endpoint") or "/"), ttype, f"Checked {len(checked_log)} adjacent endpoint(s)", {"checks": checked_log}, finding_id=str(parent_finding.get("id") or ""))
            ftask["evidence_id"] = ev_id
            ftask["status"] = "completed"
            ftask["outcome"] = f"Checked {len(checked_log)} related endpoint(s); discovered {len(new_cands)} new candidate(s)."
            return new_cands

        if ttype in ("inspect_graphql_schema_surface", "inspect_websocket_origin_posture", "inspect_csp_and_client_headers", "inspect_sibling_cors_and_cookies", "inspect_sibling_authz_routes"):
            ep = str(parent_finding.get("endpoint") or "/")
            u = f"{base}{ep}" if ep.startswith("/") else base + "/"
            r = self._safe_http(u)
            ev_id = self._archive_evidence(
                ftask["agent"], ep, ttype,
                f"Defensive follow-up check on {ep} (HTTP {r.get('status', 0)})",
                {"url": u, "status": r.get("status", 0), "headers": r.get("headers") or {}, "cookies": len(r.get("set_cookies") or [])},
                finding_id=str(parent_finding.get("id") or ""),
            )
            ftask["evidence_id"] = ev_id
            ftask["http_status"] = r.get("status", 0)
            ftask["status"] = "completed"
            ftask["outcome"] = f"Completed defensive posture follow-up on {ep} (HTTP {r.get('status', 0)})."
            return new_cands

        ftask["status"] = "completed"
        ftask["outcome"] = f"Recorded defensive follow-up {ttype}."
        return new_cands

    # ------------------------------------------------------------------
    # Subdomain-by-Subdomain Scope-Verified Investigation
    # ------------------------------------------------------------------
    def investigate_subdomains(self, subdomains: list[str] | None = None) -> dict[str, dict[str, Any]]:
        """Verify scope for every discovered subdomain and maintain isolated per-subdomain history."""
        from nexus.subdomain_assessment import extract_valid_hosts_from_text

        p02 = self.store.load_dataset("p02_recon", {}) or {}
        candidates: list[str] = []
        primary_h = (urllib.parse.urlparse(self.manifest.seed_url).hostname or self.manifest.primary_domain).lower().rstrip(".")
        if primary_h:
            candidates.append(primary_h)
        for item in (p02.get("subdomain_inventory") or []):
            raw_h = str(item.get("hostname") or item.get("domain") or "").strip()
            for h in extract_valid_hosts_from_text(raw_h):
                if h and h not in candidates:
                    candidates.append(h)
        for h in (self.manifest.authorized_subdomains or []):
            hc = str(h).strip().lower()
            if hc and not hc.startswith("*."):
                for clean_h in extract_valid_hosts_from_text(hc):
                    if clean_h and clean_h not in candidates:
                        candidates.append(clean_h)
        for h in (subdomains or []):
            for clean_h in extract_valid_hosts_from_text(str(h)):
                if clean_h and clean_h not in candidates:
                    candidates.append(clean_h)

        scheme = urllib.parse.urlparse(self.manifest.seed_url).scheme or "https"
        port = urllib.parse.urlparse(self.manifest.seed_url).port
        dom_id = f"dom:{self.manifest.primary_domain}"
        self.kg.upsert_node(dom_id, "Domain", self.manifest.primary_domain, {"seed_url": self.manifest.seed_url})

        for sub in candidates:
            sub_url = self.manifest.seed_url if sub == primary_h else f"{scheme}://{sub}" + (f":{port}" if (port and sub in ("127.0.0.1", "localhost")) else "")
            in_sc, sc_why = is_in_scope(sub_url, self.manifest)
            is_3p = is_third_party_host(sub, self.manifest.primary_domain)
            if not in_sc or is_3p:
                self.subdomain_histories[sub] = {
                    "subdomain": sub,
                    "url": sub_url,
                    "scope_status": "OUT_OF_SCOPE_BLOCKED",
                    "scope_reason": f"third_party:{sub}" if is_3p else sc_why,
                    "live_status": "not_probed_out_of_scope",
                    "technologies": [],
                    "endpoints": [],
                    "parameters": [],
                    "auth_requirements": "Not probed (out of scope)",
                    "methodologies_run": [],
                    "initial_findings": [],
                    "followup_tasks": [],
                    "new_findings": [],
                    "confirmed_findings": [],
                    "remaining_gaps": [f"Subdomain {sub} is outside ScopeManifest ({sc_why}); zero active requests sent."],
                    "investigation_depth_reached": 0,
                    "active_requests_sent": 0,
                }
                self.kg.upsert_node(f"sub:{sub}", "Subdomain", sub, {"scope_status": "OUT_OF_SCOPE_BLOCKED"})
                continue

            # Authorized in-scope subdomain: probe root & preserve isolated history
            req_before = self._requests_sent
            r = self._safe_http(sub_url)
            hdrs = r.get("headers") or {}
            techs = [hdrs["server"]] if hdrs.get("server") else []
            if hdrs.get("x-powered-by"):
                techs.append(hdrs["x-powered-by"])
            eps = ["/"] if r.get("ok") else []
            auth_req = "Bearer/Cookie observed" if (r.get("set_cookies") or "www-authenticate" in hdrs) else "Public / Unauthenticated"
            self.subdomain_histories[sub] = {
                "subdomain": sub,
                "url": sub_url,
                "scope_status": "IN_SCOPE_AUTHORIZED",
                "scope_reason": sc_why,
                "live_status": f"HTTP {r.get('status', 0)}" if r.get("ok") else f"unreachable ({r.get('error', r.get('reason', 'unknown'))})",
                "technologies": techs,
                "endpoints": eps,
                "parameters": [],
                "auth_requirements": auth_req,
                "methodologies_run": ["live_host_discovery", "endpoint_discovery"],
                "initial_findings": [],
                "followup_tasks": [],
                "new_findings": [],
                "confirmed_findings": [],
                "remaining_gaps": [],
                "investigation_depth_reached": 0,
                "active_requests_sent": self._requests_sent - req_before,
            }
            sub_node = f"sub:{sub}"
            self.kg.upsert_node(sub_node, "Subdomain", sub, {"scope_status": "IN_SCOPE_AUTHORIZED", "live_status": self.subdomain_histories[sub]["live_status"]})
            self.kg.add_edge(dom_id, "HAS_SUBDOMAIN", sub_node)
        return self.subdomain_histories

    # ------------------------------------------------------------------
    # Main Recursive Investigation + Validation + Correlation Runner
    # ------------------------------------------------------------------
    def run_recursive_investigation(
        self,
        *,
        subdomains: list[str] | None = None,
        run_live_validation: bool = True,
    ) -> dict[str, Any]:
        """
        Execute the full recursive investigation cycle:
          Discovery -> Analysis -> Follow-up Testing -> New Discoveries -> Validation -> Further Investigation
        """
        from nexus.agents import StrixNexusCore

        # 1. Subdomain scope audit & baseline history
        self.investigate_subdomains(subdomains=subdomains)

        # 2. Load initial findings from p08_validated_findings
        p08 = self.store.load_dataset("p08_validated_findings", {}) or {}
        all_findings: list[dict[str, Any]] = [dict(f) for f in (p08.get("all_findings") or []) if isinstance(f, dict)]
        unverified_list: list[dict[str, Any]] = [dict(f) for f in (p08.get("unverified") or []) if isinstance(f, dict)]

        initial_ids: list[str] = []
        for f in all_findings:
            f.setdefault("investigation_depth", 0)
            dom, sub = _extract_host_subdomain(str(f.get("target") or self.manifest.seed_url), self.manifest.primary_domain)
            f.setdefault("domain", dom)
            f.setdefault("subdomain", sub)
            dkey_init = _finding_dedup_key(f)
            self._seen_finding_keys.add(dkey_init)
            self._seen_finding_map.setdefault(dkey_init, f)
            fid = str(f.get("id") or new_id("INIT-F"))
            f["id"] = fid
            initial_ids.append(fid)

        # 3. Breadth-first recursive investigation up to max_depth
        frontier: list[dict[str, Any]] = list(all_findings)
        for depth in range(1, self.max_depth + 1):
            if not frontier:
                break
            ok_b, why_b = self._budget_ok()
            if not ok_b:
                for rem_f in frontier:
                    rec_act = "Increase budget or clear Emergency Stop and resume investigation."
                    pb_rem = INVESTIGATION_PLAYBOOKS.get(classify_finding_playbook(rem_f)) or INVESTIGATION_PLAYBOOKS["native_active_candidate"]
                    rem_t = [fs["task_type"] for fs in (pb_rem.get("followups") or [])]
                    self._mark_finding_interrupted(rem_f, reason=why_b, depth=depth, remaining_tasks=rem_t, recommended_action=rec_act)
                    self.remaining_gaps.append({
                        "finding_id": rem_f.get("id"),
                        "endpoint": rem_f.get("endpoint", "/"),
                        "depth": depth,
                        "reason": why_b,
                        "remaining_tasks": rem_t,
                        "recommended_action": rec_act,
                    })
                break

            next_frontier: list[dict[str, Any]] = []
            budget_halted = False
            for p_idx, parent in enumerate(frontier):
                ok_bp, why_bp = self._budget_ok()
                if not ok_bp:
                    rec_act = "Increase budget or clear Emergency Stop and resume investigation."
                    for rem_f in frontier[p_idx:]:
                        pb_rem = INVESTIGATION_PLAYBOOKS.get(classify_finding_playbook(rem_f)) or INVESTIGATION_PLAYBOOKS["native_active_candidate"]
                        rem_t = [fs["task_type"] for fs in (pb_rem.get("followups") or [])]
                        self._mark_finding_interrupted(rem_f, reason=why_bp, depth=depth, remaining_tasks=rem_t, recommended_action=rec_act)
                        self.remaining_gaps.append({
                            "finding_id": rem_f.get("id"),
                            "endpoint": rem_f.get("endpoint", "/"),
                            "depth": depth,
                            "reason": why_bp,
                            "remaining_tasks": rem_t,
                            "recommended_action": rec_act,
                        })
                    budget_halted = True
                    break

                pid = str(parent.get("id") or "")
                pb_key = classify_finding_playbook(parent)
                pb = INVESTIGATION_PLAYBOOKS.get(pb_key) or INVESTIGATION_PLAYBOOKS["native_active_candidate"]
                raw_f_target = str(parent.get("target") or self.manifest.seed_url).strip()
                if "://" in raw_f_target and " " not in raw_f_target and "(" not in raw_f_target:
                    f_target = raw_f_target
                else:
                    _, clean_sub = _extract_host_subdomain(raw_f_target, self.manifest.primary_domain)
                    seed_parsed = urllib.parse.urlparse(self.manifest.seed_url or f"https://{self.manifest.primary_domain}")
                    seed_scheme = seed_parsed.scheme or "https"
                    seed_host = (seed_parsed.hostname or self.manifest.primary_domain or "").lower().rstrip(".")
                    if clean_sub and clean_sub == seed_host and self.manifest.seed_url:
                        f_target = self.manifest.seed_url
                    elif clean_sub:
                        f_target = f"{seed_scheme}://{clean_sub}" + (f":{seed_parsed.port}" if (seed_parsed.port and clean_sub in ("127.0.0.1", "localhost")) else "")
                    else:
                        f_target = raw_f_target
                f_ep = str(parent.get("endpoint") or "/")

                # Enforce strict scope before queuing any follow-up for this finding
                in_sc, sc_why = is_in_scope(f_target, self.manifest)
                if not in_sc:
                    parent["verification_skipped"] = True
                    parent["verification_skipped_reason"] = f"out_of_scope:{sc_why}"
                    parent["blocked_reason"] = f"BLOCKED_SCOPE:{sc_why}"
                    self.remaining_gaps.append({
                        "finding_id": pid,
                        "endpoint": f_ep,
                        "depth": depth,
                        "reason": f"out_of_scope:{sc_why}",
                        "recommended_action": "Verify ScopeManifest before investigating this host.",
                    })
                    continue

                queued_for_parent = 0
                followups_list = list(pb.get("followups") or [])
                for f_idx, fspec in enumerate(followups_list):
                    if queued_for_parent >= self.max_followups_per_finding:
                        rem_types = [fs["task_type"] for fs in followups_list[f_idx:]]
                        rsn_mf = f"max_followups_per_finding_reached ({self.max_followups_per_finding})"
                        rec_mf = f"Increase max_followups_per_finding to run {', '.join(rem_types[:4])}."
                        self._mark_finding_interrupted(parent, reason=rsn_mf, depth=depth, remaining_tasks=rem_types, recommended_action=rec_mf)
                        self.remaining_gaps.append({
                            "finding_id": pid,
                            "endpoint": f_ep,
                            "depth": depth,
                            "reason": rsn_mf,
                            "remaining_tasks": rem_types,
                            "recommended_action": rec_mf,
                        })
                        break

                    if fspec["authority"] != "native_strix":
                        ok_bt, why_bt = self._budget_ok()
                        if not ok_bt:
                            rem_types = [fs["task_type"] for fs in followups_list[f_idx:]]
                            rec_bt = "Increase deep_investigation budget or clear Emergency Stop and resume."
                            self._mark_finding_interrupted(parent, reason=why_bt, depth=depth, remaining_tasks=rem_types, recommended_action=rec_bt)
                            self.remaining_gaps.append({
                                "finding_id": pid,
                                "endpoint": f_ep,
                                "depth": depth,
                                "reason": why_bt,
                                "remaining_tasks": rem_types,
                                "recommended_action": rec_bt,
                            })
                            budget_halted = True
                            break

                    dedup_url = f"{f_target.rstrip('/')}{f_ep}" if f_ep.startswith("/") else f_target
                    tkey = _task_dedup_key(fspec["task_type"], dedup_url, fspec["methodology_id"])
                    if self.duplicate_test_suppression and tkey in self._seen_task_keys:
                        self._suppressed_duplicates += 1
                        continue
                    self._seen_task_keys.add(tkey)
                    queued_for_parent += 1

                    ftask: dict[str, Any] = {
                        "followup_id": new_id("FUP"),
                        "parent_finding_id": pid,
                        "parent_title": str(parent.get("title") or ""),
                        "depth": depth,
                        "task_type": fspec["task_type"],
                        "title": fspec["title"],
                        "agent": fspec["agent"],
                        "methodology_id": fspec["methodology_id"],
                        "authority": fspec["authority"],
                        "target": f_target,
                        "endpoint": f_ep,
                        "component": pb["component"],
                        "status": "queued",
                        "outcome": "",
                        "evidence_id": "",
                        "discovered_finding_ids": [],
                        "created_at": utc_now(),
                    }
                    self.tasks.append(ftask)
                    self._depth_reached = max(self._depth_reached, depth)

                    if fspec["authority"] == "native_strix":
                        ftask["status"] = "queued_for_native_strix"
                        ftask["outcome"] = "Packaged into investigation_followup_plan.json for authoritative native strix.real execution."
                        self.native_followup_queue.append({
                            "followup_id": ftask["followup_id"],
                            "parent_finding_id": pid,
                            "depth": depth,
                            "methodology_id": fspec["methodology_id"],
                            "agent": fspec["agent"],
                            "target": f_target,
                            "endpoint": f_ep,
                            "directive": fspec["title"],
                            "native_execution_spec": (METHODOLOGY_BY_ID.get(fspec["methodology_id"]) or {}).get("native_execution_spec"),
                        })
                    else:
                        new_cands = self._execute_defensive_followup(
                            ftask, parent, all_findings, unverified_list, f_target,
                        )
                        next_frontier.extend(new_cands)
                        if ftask.get("status") == "blocked" and any(
                            k in str(ftask.get("outcome") or "")
                            for k in ("max_total_requests", "time_budget", "emergency_stop")
                        ):
                            rem_types = [fs["task_type"] for fs in followups_list[f_idx:]]
                            rsn_blk = str(ftask.get("outcome") or "budget_exhausted")
                            rec_blk = "Increase deep_investigation budget or clear Emergency Stop and resume."
                            self._mark_finding_interrupted(parent, reason=rsn_blk, depth=depth, remaining_tasks=rem_types, recommended_action=rec_blk)
                            self.remaining_gaps.append({
                                "finding_id": pid,
                                "endpoint": f_ep,
                                "depth": depth,
                                "reason": rsn_blk,
                                "remaining_tasks": rem_types,
                                "recommended_action": rec_blk,
                            })
                            budget_halted = True
                            break
                if budget_halted:
                    break

            # Record max_depth gap if discoveries remain at the depth boundary
            if depth == self.max_depth and next_frontier:
                for nf in next_frontier:
                    rsn_md = f"max_depth_reached ({self.max_depth})"
                    rec_md = f"Increase deep_investigation.max_depth beyond {self.max_depth} to continue investigating {nf.get('title', '')}."
                    self._mark_finding_interrupted(nf, reason=rsn_md, depth=depth + 1, recommended_action=rec_md)
                    self.remaining_gaps.append({
                        "finding_id": nf.get("id"),
                        "endpoint": nf.get("endpoint", "/"),
                        "depth": depth + 1,
                        "reason": rsn_md,
                        "recommended_action": rec_md,
                    })
            if budget_halted:
                break
            frontier = next_frontier

        # 4. Save updated candidate findings into p08_validated_findings and run AG-12 2x live validation
        p08["all_findings"] = all_findings
        p08["unverified"] = unverified_list
        p08.setdefault("confirmed", [])
        p08.setdefault("likely", [])
        p08.setdefault("not_confirmed", [])
        p08.setdefault("inconclusive", [])
        p08.setdefault("false_positives", [])
        self.store.save_dataset("p08_validated_findings", p08)

        if run_live_validation and all_findings and not check_emergency_stop(self.store.project_dir):
            _di_live_rid = str(
                getattr(self, "run_id", "")
                or getattr(self.manifest, "run_id", "")
                or (self.store.get_active_run_id() if hasattr(self.store, "get_active_run_id") else "")
                or ""
            ).strip()
            core = StrixNexusCore(self.store)
            if _di_live_rid and getattr(core, "bus", None) is not None:
                core.bus.active_run_id = _di_live_rid
            sctx: dict[str, Any] = {
                "agent_matrix": {},
                "p02": self.store.load_dataset("p02_recon", {}) or {},
                "p03": self.store.load_dataset("p03_attack_surface", {}) or {},
                "p04": self.store.load_dataset("p04_endpoints", {}) or {},
                "p05": self.store.load_dataset("p05_tech_infra", {}) or {},
                "p08": p08,
            }
            core._exec_ctx = {"approve_validation": True, "has_auth_profile": False, "is_local_dir": False, "state_ctx": sctx}
            hs = core._build_defensive_worker_handlers(sctx)
            hs["run_controlled_live_validation"](
                {"task_id": "DEEP-VAL", "task_type": "run_controlled_live_validation", "target_ref": self.manifest.seed_url},
                core.bus,
            )
            p08 = self.store.load_dataset("p08_validated_findings", {}) or p08
            all_findings = list(p08.get("all_findings") or all_findings)

        # Normalize explicit validation buckets with mandatory AG-12 promotion gate (NEVER persist unsealed Confirmed!)
        try:
            from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _di_ag12_gate
            _di_rid = str(getattr(self, "run_id", "") or getattr(self.manifest, "run_id", "") or (self.store.get_active_run_id() if hasattr(self.store, "get_active_run_id") else "") or "")
            for _df in all_findings:
                if isinstance(_df, dict) and _df.get("classification") == "Confirmed":
                    _dg = _di_ag12_gate(
                        _df,
                        store=self.store,
                        project_id=self.manifest.project_id,
                        run_id=_di_rid,
                        manifest=self.manifest,
                    )
                    _df["ag12_seal_verified"] = bool(_dg["allowed_confirmed"])
                    if not _dg["allowed_confirmed"]:
                        if _dg["authoritative_state"] == "Rejected":
                            _df["classification"] = "False Positive"
                            _df["lifecycle_state"] = "REJECTED"
                        elif _dg["authoritative_state"] == "Inconclusive":
                            _df["classification"] = "Inconclusive"
                            _df["lifecycle_state"] = "INCONCLUSIVE"
                        else:
                            _df["classification"] = "Awaiting_Verification"
                            _df["lifecycle_state"] = "AWAITING_VERIFICATION"
        except Exception:
            for _df in all_findings:
                if isinstance(_df, dict) and _df.get("classification") == "Confirmed":
                    _df["classification"] = "Awaiting_Verification"
                    _df["lifecycle_state"] = "AWAITING_VERIFICATION"

        confirmed = [f for f in all_findings if f.get("classification") == "Confirmed"]
        awaiting_ver = [f for f in all_findings if f.get("classification") == "Awaiting_Verification"]
        likely = [f for f in all_findings if f.get("classification") in ("Likely", "Awaiting_Verification")]
        not_conf = [f for f in all_findings if f.get("classification") in ("Not Confirmed", "False Positive")]
        inconc = [f for f in all_findings if f.get("classification") == "Inconclusive"]
        unv = [f for f in all_findings if f.get("classification") in ("Candidate", "Unverified")]
        p08["confirmed"] = confirmed
        p08["awaiting_verification"] = awaiting_ver
        p08["likely"] = likely
        p08["not_confirmed"] = not_conf
        p08["inconclusive"] = inconc
        p08["unverified"] = unv
        _save_rid = str(getattr(self, "run_id", "") or getattr(self.manifest, "run_id", "") or "").strip()
        if _save_rid and hasattr(self.store, "save_run_dataset"):
            self.store.save_run_dataset(_save_rid, "p08_validated_findings", p08)
        self.store.save_dataset("p08_validated_findings", p08)

        # 5. Populate Investigation Graph & Correlate Related Findings (NEVER auto-confirming chains!)
        chains = self._correlate_and_populate_graph(all_findings)

        # 6. Update per-subdomain histories with exact discoveries & follow-up outcomes
        for f in all_findings:
            sub = str(f.get("subdomain") or self.manifest.primary_domain).lower()
            sh = self.subdomain_histories.get(sub)
            if not sh:
                continue
            fid = str(f.get("id") or "")
            if int(f.get("investigation_depth") or 0) == 0:
                if fid not in sh["initial_findings"]:
                    sh["initial_findings"].append(fid)
            else:
                if fid not in sh["new_findings"]:
                    sh["new_findings"].append(fid)
            if f.get("classification") == "Confirmed" and fid not in sh["confirmed_findings"]:
                sh["confirmed_findings"].append(fid)
            sh["investigation_depth_reached"] = max(sh["investigation_depth_reached"], int(f.get("investigation_depth") or 0))
            ep = str(f.get("endpoint") or "/")
            if ep not in sh["endpoints"]:
                sh["endpoints"].append(ep)
            mid = str(f.get("methodology_id") or "")
            if mid and mid not in sh["methodologies_run"]:
                sh["methodologies_run"].append(mid)
        for ft in self.tasks:
            _, sub = _extract_host_subdomain(str(ft.get("target") or self.manifest.seed_url), self.manifest.primary_domain)
            if sub in self.subdomain_histories:
                self.subdomain_histories[sub]["followup_tasks"].append(ft["followup_id"])

        # 7. Persist native follow-up plan JSON for strix.real workspace injection
        followup_plan_path = self.store.project_dir / "investigation_followup_plan.json"
        followup_plan_doc = {
            "generated_at": utc_now(),
            "project_id": self.manifest.project_id,
            "run_id": self.run_id,
            "primary_domain": self.manifest.primary_domain,
            "deep_investigation_config": {
                "max_depth": self.max_depth,
                "max_followups_per_finding": self.max_followups_per_finding,
                "max_total_requests": self.max_total_requests,
                "time_budget_sec": self.time_budget_sec,
            },
            "pending_native_followups": self.native_followup_queue,
            "discovered_routes": self.discovered_routes,
            "remaining_gaps": self.remaining_gaps,
        }
        followup_plan_path.write_text(json.dumps(followup_plan_doc, indent=2) + "\n", encoding="utf-8")

        # 8. Build per-finding complete investigation histories & final persisted summary
        finding_histories = {
            str(f.get("id") or ""): self._build_finding_history(f, all_findings, chains)
            for f in all_findings
            if f.get("id")
        }
        graph_snap = self.kg.export_graph()

        summary_doc = {
            "updated_at": utc_now(),
            "project_id": self.manifest.project_id,
            "run_id": self.run_id,
            "config": {
                "enabled": self.enabled,
                "max_depth": self.max_depth,
                "max_followups_per_finding": self.max_followups_per_finding,
                "max_total_requests": self.max_total_requests,
                "concurrency": self.concurrency,
                "rate_limit": self.rate_limit,
                "per_endpoint_timeout": self.per_endpoint_timeout,
                "duplicate_test_suppression": self.duplicate_test_suppression,
                "finding_deduplication": self.finding_deduplication,
                "time_budget_sec": self.time_budget_sec,
            },
            "metrics": {
                "initial_discoveries": len(initial_ids),
                "findings_under_investigation": len({t["parent_finding_id"] for t in self.tasks if t.get("parent_finding_id")}),
                "followups_queued": sum(1 for t in self.tasks if t["status"] in ("queued", "queued_for_native_strix")),
                "followups_completed": sum(1 for t in self.tasks if t["status"] == "completed"),
                "followups_total": len(self.tasks),
                "newly_discovered_findings": sum(1 for f in all_findings if int(f.get("investigation_depth") or 0) > 0),
                "confirmed_findings": len(confirmed),
                "likely_findings": len(likely),
                "unverified_findings": len(unv),
                "not_confirmed_findings": len(not_conf),
                "inconclusive_findings": len(inconc),
                "false_positives": len(not_conf),
                "investigation_depth_reached": self._depth_reached,
                "max_depth_configured": self.max_depth,
                "vulnerability_chains_count": len(chains),
                "remaining_followup_tasks": len(self.native_followup_queue) + len(self.remaining_gaps),
                "suppressed_duplicates": self._suppressed_duplicates,
                "deduplicated_findings": self._deduped_findings,
                "requests_sent": self._requests_sent,
                "stopped_reason": self._stopped_reason or "exhausted_within_limits",
            },
            "followup_tasks": self.tasks,
            "native_followup_queue": self.native_followup_queue,
            "native_followup_plan_file": str(followup_plan_path),
            "remaining_gaps": self.remaining_gaps,
            "conflicting_results": self.conflicting_results,
            "vulnerability_chains": chains,
            "subdomain_histories": self.subdomain_histories,
            "discovered_routes": self.discovered_routes,
            "finding_histories": finding_histories,
            "investigation_graph": {
                "node_count": graph_snap["node_count"],
                "edge_count": graph_snap["edge_count"],
                "nodes": graph_snap["nodes"][:120],
                "edges": graph_snap["edges"][:200],
            },
        }
        self.store.save_dataset("nexus_deep_investigation", summary_doc)
        if self.run_id and hasattr(self.store, "save_run_dataset"):
            self.store.save_run_dataset(self.run_id, "nexus_deep_investigation", summary_doc)
        return summary_doc

    def _correlate_and_populate_graph(self, all_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Populate KnowledgeGraph with investigation lineage and correlate related findings without false chain confirmation."""
        by_id = {str(f.get("id") or ""): f for f in all_findings if f.get("id")}
        for f in all_findings:
            fid = str(f.get("id") or "")
            if not fid:
                continue
            vid = f"vuln:{fid}"
            ep = str(f.get("endpoint") or "/")
            sub = str(f.get("subdomain") or self.manifest.primary_domain).lower()
            pb_key = classify_finding_playbook(f)
            comp = (INVESTIGATION_PLAYBOOKS.get(pb_key) or {}).get("component", "Application Component")
            comp_id = f"comp:{re.sub(r'[^a-z0-9]+', '_', comp.lower()).strip('_')}"
            ep_id = f"ep:{re.sub(r'[^a-z0-9]+', '_', f'{sub}_{ep}'.lower()).strip('_')}"

            self.kg.upsert_node(vid, "Vulnerability", f"{fid} [{str(f.get('classification', 'Candidate'))}] {str(f.get('title', ''))[:65]}", {
                "severity": f.get("severity"),
                "classification": f.get("classification"),
                "depth": f.get("investigation_depth", 0),
                "subdomain": sub,
                "endpoint": ep,
            })
            self.kg.upsert_node(ep_id, "Endpoint", f"{sub}{ep}", {"subdomain": sub, "path": ep})
            self.kg.upsert_node(comp_id, "Component", comp, {"playbook": pb_key})
            self.kg.add_edge(f"sub:{sub}", "EXPOSES", ep_id)
            self.kg.add_edge(vid, "AFFECTS", ep_id)
            self.kg.add_edge(ep_id, "BELONGS_TO_COMPONENT", comp_id)
            if f.get("parameter"):
                prm_id = f"param:{re.sub(r'[^a-z0-9_]+', '_', str(f['parameter']).lower()).strip('_')}"
                self.kg.upsert_node(prm_id, "Parameter", str(f["parameter"]), {"endpoint": ep})
                self.kg.add_edge(ep_id, "ACCEPTS_PARAM", prm_id)
            for eid in (f.get("evidence_ids") or []):
                self.kg.upsert_node(f"ev:{eid}", "Evidence", str(eid), {"finding_id": fid})
                self.kg.add_edge(f"ev:{eid}", "VALIDATES", vid)

        for ft in self.tasks:
            ft_node = f"fup:{ft['followup_id']}"
            self.kg.upsert_node(ft_node, "FollowUpTest", f"{ft['agent']} {ft['task_type']} (D{ft['depth']})", {
                "status": ft["status"],
                "authority": ft["authority"],
                "methodology_id": ft["methodology_id"],
            })
            if ft.get("parent_finding_id"):
                self.kg.add_edge(f"vuln:{ft['parent_finding_id']}", "TRIGGERED_FOLLOWUP", ft_node)
            for child_fid in (ft.get("discovered_finding_ids") or []):
                self.kg.add_edge(ft_node, "DISCOVERED", f"vuln:{child_fid}")

        # Build correlated vulnerability chains (lineage-based + shared-surface) WITHOUT falsely confirming chain exploitability!
        chains: list[dict[str, Any]] = []
        seen_pairs: set[tuple[str, str]] = set()
        for f in all_findings:
            parent_id = str(f.get("parent_finding_id") or "")
            child_id = str(f.get("id") or "")
            if parent_id and parent_id in by_id and child_id and (parent_id, child_id) not in seen_pairs:
                seen_pairs.add((parent_id, child_id))
                pf = by_id[parent_id]
                self.kg.add_edge(f"vuln:{parent_id}", "CORRELATES_WITH", f"vuln:{child_id}", {"depth": f.get("investigation_depth", 1)})
                both_conf = (pf.get("classification") == "Confirmed" and f.get("classification") == "Confirmed")
                chain_status = (
                    "Correlated (Both Links Confirmed — Chain Impact Requires Independent End-to-End Verification)"
                    if both_conf
                    else "Hypothesized Correlation (One or More Links Unconfirmed — Not Proven Exploitable)"
                )
                chains.append({
                    "chain_id": f"CHAIN-{len(chains)+1:03d}",
                    "root_finding_id": parent_id,
                    "root_title": pf.get("title", ""),
                    "root_status": pf.get("classification", "Candidate"),
                    "related_finding_id": child_id,
                    "related_title": f.get("title", ""),
                    "related_status": f.get("classification", "Candidate"),
                    "via_followup_id": str(f.get("discovered_by_followup_id") or ""),
                    "depth": int(f.get("investigation_depth") or 1),
                    "chain_confirmed_exploitable": False,
                    "validation_status": chain_status,
                    "rationale": f"Investigation of {parent_id} ({pf.get('endpoint', '/')}) led to discovery of {child_id} ({f.get('endpoint', '/')}).",
                })
        return chains

    def _build_finding_history(
        self,
        finding: dict[str, Any],
        all_findings: list[dict[str, Any]],
        chains: list[dict[str, Any]],
    ) -> dict[str, Any]:
        fid = str(finding.get("id") or "")
        followups = [t for t in self.tasks if t.get("parent_finding_id") == fid]
        children = [
            {"id": c.get("id"), "title": c.get("title"), "classification": c.get("classification"), "depth": c.get("investigation_depth", 1), "endpoint": c.get("endpoint", "/")}
            for c in all_findings if c.get("parent_finding_id") == fid
        ]
        related_chains = [ch for ch in chains if ch["root_finding_id"] == fid or ch["related_finding_id"] == fid]
        gaps = [g for g in self.remaining_gaps if g.get("finding_id") == fid]
        return {
            "finding_id": fid,
            "original_discovery": {
                "title": finding.get("title", ""),
                "source": finding.get("source") or finding.get("tool_used", ""),
                "discovered_at": finding.get("discovered_at", ""),
                "investigation_depth": int(finding.get("investigation_depth") or 0),
                "parent_finding_id": str(finding.get("parent_finding_id") or ""),
                "discovered_by_followup_id": str(finding.get("discovered_by_followup_id") or ""),
            },
            "domain": finding.get("domain") or self.manifest.primary_domain,
            "subdomain": finding.get("subdomain") or self.manifest.primary_domain,
            "endpoint": finding.get("endpoint", "/"),
            "parameter": finding.get("parameter", ""),
            "method": finding.get("method", "GET"),
            "cwe": finding.get("cwe", ""),
            "severity": finding.get("severity", "info"),
            "classification": finding.get("classification", "Candidate"),
            "confidence": finding.get("confidence") or f"Score {finding.get('confidence_score', 0)}/100",
            "evidence": finding.get("evidence", ""),
            "evidence_ids": list(finding.get("evidence_ids") or []),
            "verification_performed": {
                "live_verified": bool(finding.get("live_verified", False)),
                "repro_runs_attempted": int(finding.get("repro_runs_attempted") or 0),
                "repro_runs_passed": int(finding.get("repro_runs_passed") or 0),
                "validation_method": finding.get("validation_method", ""),
                "notes": finding.get("live_verification_notes") or [],
            },
            "followups_performed": [
                {
                    "followup_id": t["followup_id"],
                    "depth": t["depth"],
                    "agent": t["agent"],
                    "task_type": t["task_type"],
                    "methodology_id": t["methodology_id"],
                    "authority": t["authority"],
                    "status": t["status"],
                    "outcome": t["outcome"],
                    "evidence_id": t.get("evidence_id", ""),
                    "discovered_finding_ids": list(t.get("discovered_finding_ids") or []),
                }
                for t in followups
            ],
            "related_discoveries": children,
            "correlated_chains": related_chains,
            "confirmed_impact": (
                f"Confirmed {finding.get('severity', 'medium').upper()} security weakness on {finding.get('endpoint', '/')} ({finding.get('cwe', '')})."
                if finding.get("classification") == "Confirmed"
                else f"Not confirmed as exploitable ({finding.get('classification', 'Candidate')}); requires further verification."
            ),
            "reproduction_guidance": f"Send authorized {finding.get('method', 'GET')} request to {finding.get('endpoint', '/')} within scope and inspect response against security baseline.",
            "remediation": finding.get("remediation") or "Apply defense-in-depth hardening and re-verify.",
            "remaining_investigation_gaps": gaps,
        }


def build_deep_investigation_brief_section(cfg: dict[str, Any] | None = None) -> list[str]:
    """Build native strix.real prompt directives for recursive investigation & subdomain scoping."""
    di = dict((cfg or load_config()).get("deep_investigation") or {})
    return [
        "## Deep Recursive Investigation & Validation Directive (DEEP Mode)",
        "- **Rule:** Never stop at initial discovery. Treat every candidate finding as an investigation starting point.",
        "- **Cycle:** `Discovery -> Context Analysis -> Scope-Verified Follow-Up Testing -> New Discoveries -> Independent 2x Validation -> Correlation`.",
        f"- **Configurable Limits:** `max_depth={di.get('max_depth', 3)}`, `max_followups_per_finding={di.get('max_followups_per_finding', 6)}`, `max_total_requests={di.get('max_total_requests', 120)}`, `time_budget_sec={di.get('time_budget_sec', 300)}`, `duplicate_test_suppression={di.get('duplicate_test_suppression', True)}`.",
        "- **Subdomain Discipline:** Verify every discovered subdomain against `/workspace/scope_manifest.json` before active probing; record separate per-subdomain findings & coverage; NEVER probe out-of-scope or third-party assets.",
        "- **Honest Correlation:** Correlate related findings in evidence, but NEVER assume a vulnerability chain is exploitable without independent verification.",
        "- **Follow-Up Plan:** If `/workspace/investigation_followup_plan.json` is attached, execute its pending in-scope native follow-up items and record verifiable evidence in `coverage.json` / `vulnerabilities.json`.",
        "",
    ]


# ==============================================================================
# PHASE 3: 12-STAGE AUTONOMOUS INVESTIGATION LIFECYCLE & LEVEL 0-4 DEPTH CONTROL
# ==============================================================================

INVESTIGATION_STAGES: tuple[str, ...] = (
    "initial_discovery",
    "attack_surface_mapping",
    "endpoint_classification",
    "auth_authz_analysis",
    "hypothesis_generation",
    "specialist_investigation",
    "evidence_collection",
    "cross_specialist_correlation",
    "investigation_depth_assessment",
    "safe_validation",
    "independent_verification",
    "final_finding_classification",
)

INVESTIGATION_DEPTH_LEVELS: dict[int, dict[str, str]] = {
    0: {"level": "Level 0", "name": "Initial reconnaissance and surface discovery"},
    1: {"level": "Level 1", "name": "Individual endpoint and vulnerability checks"},
    2: {"level": "Level 2", "name": "Related endpoint and identity analysis"},
    3: {"level": "Level 3", "name": "Multi-step vulnerability investigation"},
    4: {"level": "Level 4", "name": "Attack-chain validation and independent verification"},
}

TERMINATION_REASONS: tuple[str, ...] = (
    "evidence_disproved",
    "confirmed_with_sufficient_evidence",
    "negligible_expected_value",
    "out_of_scope",
    "budget_limit_reached",
    "time_limit_reached",
    "safety_limit_reached",
    "emergency_stop_active",
    "missing_approval_or_auth",
    "agent_cancelled",
)


def select_investigation_depth(
    *,
    evidence_strength: float = 0.0,
    risk_severity: str = "medium",
    in_scope: bool = True,
    remaining_budget_ratio: float = 1.0,
    remaining_time_ratio: float = 1.0,
    has_related_endpoints: bool = False,
    has_chain_candidate: bool = False,
    max_configured_depth: int = 4,
) -> dict[str, Any]:
    """
    Dynamically select investigation depth (Level 0..4) based on evidence strength,
    risk, scope, remaining budget, and remaining time. Never runs every investigation
    blindly to maximum depth.
    """
    cap = max(0, min(4, int(max_configured_depth)))
    if not in_scope:
        return {"depth_level": 0, "reason": "out_of_scope", "should_stop": True, "stopped_reason": "out_of_scope"}
    if remaining_budget_ratio <= 0.05:
        return {"depth_level": 0, "reason": "budget_limit_reached", "should_stop": True, "stopped_reason": "budget_limit_reached"}
    if remaining_time_ratio <= 0.05:
        return {"depth_level": 0, "reason": "time_limit_reached", "should_stop": True, "stopped_reason": "time_limit_reached"}

    sev = str(risk_severity or "medium").lower()
    ev = max(0.0, min(1.0, float(evidence_strength or 0.0)))

    # Low evidence on low-severity surface -> cap at Level 0 or Level 1
    if ev < 0.15 and sev in ("info", "low"):
        lvl = min(cap, 0 if remaining_budget_ratio < 0.35 else 1)
        return {"depth_level": lvl, "reason": "low_evidence_low_risk_bounded", "should_stop": False, "stopped_reason": ""}

    # Strong evidence + chain candidate + healthy budget -> Level 4
    if has_chain_candidate and ev >= 0.65 and remaining_budget_ratio >= 0.25 and remaining_time_ratio >= 0.20:
        lvl = min(cap, 4)
        return {"depth_level": lvl, "reason": "chain_candidate_high_evidence", "should_stop": False, "stopped_reason": ""}

    # Strong evidence or high/critical risk with related endpoints -> Level 3
    if (ev >= 0.55 or sev in ("critical", "high")) and has_related_endpoints and remaining_budget_ratio >= 0.20:
        lvl = min(cap, 3)
        return {"depth_level": lvl, "reason": "multi_step_related_surface", "should_stop": False, "stopped_reason": ""}

    # Moderate evidence or auth/related endpoints -> Level 2
    if ev >= 0.30 or has_related_endpoints or sev in ("high", "critical"):
        lvl = min(cap, 2)
        return {"depth_level": lvl, "reason": "related_endpoint_and_identity_analysis", "should_stop": False, "stopped_reason": ""}

    # Default single-endpoint check -> Level 1
    lvl = min(cap, 1)
    return {"depth_level": lvl, "reason": "individual_endpoint_check", "should_stop": False, "stopped_reason": ""}


class InvestigationLifecycleCoordinator:
    """Persists real 12-stage execution records and Level 0-4 depth assessments to SQLite."""

    def __init__(self, store: AssessmentStateStore, manifest: ScopeManifest | None = None, *, run_id: str = ""):
        self.store = store
        self.manifest = manifest
        self.proj = store.load_project() or {}
        self.project_id = str(self.proj.get("project_id") or (manifest.project_id if manifest else "PRJ-UNKNOWN"))
        self.run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")

    def start_session(
        self,
        *,
        endpoint: str,
        assigned_specialist_id: str,
        hypothesis_id: str = "",
        finding_id: str = "",
        depth_level: int = 1,
        max_depth_level: int = 4,
        related_task_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        sess = self.store.upsert_investigation_session({
            "project_id": self.project_id,
            "run_id": self.run_id,
            "target_origin": self.manifest.seed_url if self.manifest else "",
            "endpoint": endpoint,
            "hypothesis_id": hypothesis_id,
            "finding_id": finding_id,
            "assigned_specialist_id": assigned_specialist_id,
            "depth_level": max(0, min(4, int(depth_level))),
            "max_depth_level": max(0, min(4, int(max_depth_level))),
            "current_stage": "initial_discovery",
            "status": "active",
            "stage_records": [{
                "stage": "initial_discovery",
                "status": "completed",
                "agent": assigned_specialist_id,
                "summary": f"Initialized investigation on {endpoint}",
                "timestamp": utc_now(),
            }],
            "related_task_ids": list(related_task_ids or []),
        })
        return sess

    def record_stage(
        self,
        session_id: str,
        stage: str,
        *,
        agent: str = "",
        status: str = "completed",
        summary: str = "",
        evidence_refs: list[str] | None = None,
        depth_level: int | None = None,
        finding_id: str = "",
    ) -> dict[str, Any] | None:
        if stage not in INVESTIGATION_STAGES:
            stage = "specialist_investigation"
        sessions = self.store.get_investigation_sessions(project_id=self.project_id, run_id=self.run_id, limit=250)
        sess = next((s for s in sessions if s.get("session_id") == session_id), None)
        if not sess:
            return None
        recs = list(sess.get("stage_records") or [])
        recs.append({
            "stage": stage,
            "status": status,
            "agent": agent or sess.get("assigned_specialist_id", ""),
            "summary": summary[:300],
            "evidence_refs": list(evidence_refs or []),
            "timestamp": utc_now(),
        })
        sess["stage_records"] = recs
        sess["current_stage"] = stage
        if depth_level is not None:
            sess["depth_level"] = max(0, min(int(sess.get("max_depth_level") or 4), int(depth_level)))
        if finding_id:
            sess["finding_id"] = finding_id
        if evidence_refs:
            sess["evidence_refs"] = list(dict.fromkeys(list(sess.get("evidence_refs") or []) + list(evidence_refs)))
        if stage == "final_finding_classification" and status == "completed":
            sess["status"] = "completed"
            sess["completed_at"] = utc_now()
        return self.store.upsert_investigation_session(sess)

    def stop_session(
        self,
        session_id: str,
        *,
        stopped_reason: str,
        final_status: str = "stopped",
        summary: str = "",
    ) -> dict[str, Any] | None:
        sessions = self.store.get_investigation_sessions(project_id=self.project_id, run_id=self.run_id, limit=250)
        sess = next((s for s in sessions if s.get("session_id") == session_id), None)
        if not sess:
            return None
        reason = stopped_reason if stopped_reason in TERMINATION_REASONS else (stopped_reason or "negligible_expected_value")
        sess["status"] = final_status
        sess["stopped_reason"] = reason
        sess["completed_at"] = utc_now()
        recs = list(sess.get("stage_records") or [])
        recs.append({
            "stage": sess.get("current_stage") or "final_finding_classification",
            "status": final_status,
            "agent": sess.get("assigned_specialist_id", ""),
            "summary": summary or f"Investigation stopped: {reason}",
            "stopped_reason": reason,
            "timestamp": utc_now(),
        })
        sess["stage_records"] = recs
        return self.store.upsert_investigation_session(sess)


def get_deep_investigation_snapshot(store: AssessmentStateStore | None) -> dict[str, Any]:
    """Return persisted deep investigation state + Phase 3 12-stage sessions for Control Center API."""
    cfg = load_config()
    di_cfg = dict(cfg.get("deep_investigation") or {})
    if store is None:
        return {
            "available": False,
            "config": di_cfg,
            "metrics": {
                "initial_discoveries": 0,
                "findings_under_investigation": 0,
                "followups_queued": 0,
                "followups_completed": 0,
                "followups_total": 0,
                "newly_discovered_findings": 0,
                "confirmed_findings": 0,
                "likely_findings": 0,
                "unverified_findings": 0,
                "not_confirmed_findings": 0,
                "inconclusive_findings": 0,
                "false_positives": 0,
                "investigation_depth_reached": 0,
                "max_depth_configured": di_cfg.get("max_depth", 4),
                "vulnerability_chains_count": 0,
                "remaining_followup_tasks": 0,
                "suppressed_duplicates": 0,
                "deduplicated_findings": 0,
                "requests_sent": 0,
                "active_investigations": 0,
                "completed_investigations": 0,
                "failed_investigations": 0,
                "stopped_investigations": 0,
            },
            "followup_tasks": [],
            "native_followup_queue": [],
            "remaining_gaps": [],
            "vulnerability_chains": [],
            "subdomain_histories": {},
            "finding_histories": {},
            "investigation_sessions": [],
            "stopped_reasons_summary": {},
            "depth_levels_spec": INVESTIGATION_DEPTH_LEVELS,
            "lifecycle_stages": list(INVESTIGATION_STAGES),
            "investigation_graph": {"node_count": 0, "edge_count": 0, "nodes": [], "edges": []},
        }
    doc = store.load_dataset("nexus_deep_investigation", None)
    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or "")
    rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
    sessions = store.get_investigation_sessions(project_id=pid, run_id=rid, limit=200) if hasattr(store, "get_investigation_sessions") else []
    if not sessions and rid and hasattr(store, "get_investigation_sessions"):
        sessions = store.get_investigation_sessions(project_id=pid, limit=200)

    if not isinstance(doc, dict) or not doc.get("metrics"):
        snap = get_deep_investigation_snapshot(None)
        snap["project_id"] = pid
        out = snap
    else:
        out = dict(doc)
        out["available"] = True
        out["config"] = di_cfg
        raw_sh = out.get("subdomain_histories")
        if isinstance(raw_sh, dict) and raw_sh:
            from nexus.subdomain_assessment import extract_valid_hosts_from_text

            manifest_d = proj.get("manifest") if isinstance(proj.get("manifest"), dict) else {}
            manifest_obj = ScopeManifest.from_dict(manifest_d) if manifest_d else None
            seed_u = str((manifest_d or {}).get("seed_url") or proj.get("seed_url") or "")
            seed_p = urllib.parse.urlparse(seed_u) if seed_u else None
            seed_h = (seed_p.hostname if seed_p else "") or str(proj.get("primary_domain") or "")
            seed_h = seed_h.lower().rstrip(".")
            seed_scheme = (seed_p.scheme if (seed_p and seed_p.scheme) else "https")
            clean_sh: dict[str, dict[str, Any]] = {}
            # First copy already-clean RFC-1123 / IP entries
            for raw_k, sh_val in raw_sh.items():
                if not isinstance(sh_val, dict):
                    continue
                valid_hs = extract_valid_hosts_from_text(str(raw_k))
                if len(valid_hs) == 1 and valid_hs[0] == str(raw_k).strip().lower().rstrip("."):
                    clean_sh[valid_hs[0]] = dict(sh_val)
            # Then fold or re-classify any historical prose-polluted subdomain keys cleanly
            for raw_k, sh_val in raw_sh.items():
                if not isinstance(sh_val, dict):
                    continue
                valid_hs = extract_valid_hosts_from_text(str(raw_k))
                if len(valid_hs) == 1 and valid_hs[0] == str(raw_k).strip().lower().rstrip("."):
                    continue
                for vh in valid_hs:
                    if vh in clean_sh:
                        existing_entry = clean_sh[vh]
                        for list_k in ("initial_findings", "followup_tasks", "new_findings", "confirmed_findings", "methodologies_run", "endpoints"):
                            merged = list(dict.fromkeys(list(existing_entry.get(list_k) or []) + list(sh_val.get(list_k) or [])))
                            existing_entry[list_k] = merged
                        continue
                    vh_url = seed_u if (vh == seed_h and seed_u) else f"{seed_scheme}://{vh}"
                    if manifest_obj is not None:
                        in_sc_v, why_v = is_in_scope(vh_url, manifest_obj)
                        is_3p_v = is_third_party_host(vh, manifest_obj.primary_domain)
                        sc_stat = "OUT_OF_SCOPE_BLOCKED" if (not in_sc_v or is_3p_v) else "IN_SCOPE_AUTHORIZED"
                        sc_rsn = (f"third_party:{vh}" if is_3p_v else why_v) if sc_stat == "OUT_OF_SCOPE_BLOCKED" else why_v
                    else:
                        sc_stat = str(sh_val.get("scope_status") or "IN_SCOPE_AUTHORIZED")
                        sc_rsn = str(sh_val.get("scope_reason") or "normalized_host")
                    clean_sh[vh] = {
                        **sh_val,
                        "subdomain": vh,
                        "url": vh_url,
                        "scope_status": sc_stat,
                        "scope_reason": sc_rsn,
                        "live_status": "passive_host_extracted" if "control characters" in str(sh_val.get("live_status") or "") else str(sh_val.get("live_status") or "not_probed"),
                    }
            out["subdomain_histories"] = clean_sh

    stopped_reasons: dict[str, int] = {}
    for s in sessions:
        sr = str(s.get("stopped_reason") or "")
        if sr:
            stopped_reasons[sr] = stopped_reasons.get(sr, 0) + 1
    m = dict(out.get("metrics") or {})
    m["active_investigations"] = sum(1 for s in sessions if s.get("status") == "active")
    m["completed_investigations"] = sum(1 for s in sessions if s.get("status") == "completed")
    m["failed_investigations"] = sum(1 for s in sessions if s.get("status") == "failed")
    m["stopped_investigations"] = sum(1 for s in sessions if s.get("status") == "stopped")
    if sessions:
        m["investigation_depth_reached"] = max(int(m.get("investigation_depth_reached") or 0), max(int(s.get("depth_level") or 0) for s in sessions))
    out["metrics"] = m
    out["investigation_sessions"] = sessions[:100]
    out["stopped_reasons_summary"] = stopped_reasons
    out["depth_levels_spec"] = INVESTIGATION_DEPTH_LEVELS
    out["lifecycle_stages"] = list(INVESTIGATION_STAGES)
    if sessions:
        out["available"] = True
    return out


def get_finding_investigation_history(store: AssessmentStateStore | None, finding_id: str) -> dict[str, Any] | None:
    """Return complete per-finding investigation history for Control Center drill-down."""
    if store is None or not finding_id:
        return None
    doc = store.load_dataset("nexus_deep_investigation", {}) or {}
    hists = doc.get("finding_histories") or {}
    if finding_id in hists:
        return hists[finding_id]
    # Fallback: build minimal history directly from p08_validated_findings
    p08 = store.load_dataset("p08_validated_findings", {}) or {}
    for f in (p08.get("all_findings") or []):
        if str(f.get("id") or "") == finding_id:
            return {
                "finding_id": finding_id,
                "original_discovery": {"title": f.get("title", ""), "source": f.get("tool_used", ""), "investigation_depth": int(f.get("investigation_depth") or 0)},
                "domain": f.get("domain", ""),
                "subdomain": f.get("subdomain", ""),
                "endpoint": f.get("endpoint", "/"),
                "parameter": f.get("parameter", ""),
                "severity": f.get("severity", "info"),
                "classification": f.get("classification", "Candidate"),
                "confidence": f.get("confidence", ""),
                "evidence": f.get("evidence", ""),
                "evidence_ids": list(f.get("evidence_ids") or []),
                "verification_performed": {"live_verified": bool(f.get("live_verified", False))},
                "followups_performed": [],
                "related_discoveries": [],
                "correlated_chains": [],
                "remediation": f.get("remediation", ""),
                "remaining_investigation_gaps": [],
            }
    return None


def plan_next_investigation_step(
    *,
    endpoint: str,
    vulnerability_hint: str = "",
    evidence_strength: float = 0.0,
    risk_severity: str = "medium",
    has_related_endpoints: bool = False,
    has_chain_candidate: bool = False,
    independent_verified: bool = False,
    remaining_budget_ratio: float = 1.0,
    remaining_time_ratio: float = 1.0,
    in_scope: bool = True,
    current_depth: int = 0,
    max_configured_depth: int = 4,
    available_evidence_refs: list[str] | None = None,
) -> dict[str, Any]:
    """
    Phase 4 Strategic Investigation Step Planner (Section 4 — Levels 0..4).
    Decides: what to investigate, why, which specialist/methodology/tool is appropriate,
    what evidence is missing, whether another step is worthwhile, when to request AG-12
    independent verification, and when to stop.
    """
    depth_decision = select_investigation_depth(
        evidence_strength=evidence_strength,
        risk_severity=risk_severity,
        has_related_endpoints=has_related_endpoints,
        has_chain_candidate=has_chain_candidate,
        remaining_budget_ratio=remaining_budget_ratio,
        remaining_time_ratio=remaining_time_ratio,
        in_scope=in_scope,
        max_configured_depth=max_configured_depth,
    )
    target_level = int(depth_decision["depth_level"])
    hint_low = f"{endpoint} {vulnerability_hint}".lower()
    ev_refs = [str(x) for x in (available_evidence_refs or []) if str(x).strip()]

    # Specialist, methodology, and tool mapping strictly reusing existing AG-01..AG-16 registry
    if any(k in hint_low for k in ("bola", "idor", "bfla", "authz", "admin", "access control", "basket", "order", "user")):
        specialist_id, methodology_id, tool = "AG-08", "bfla_assessment", "curl"
    elif any(k in hint_low for k in ("jwt", "login", "session", "auth", "cookie", "password", "oauth")):
        specialist_id, methodology_id, tool = "AG-07", "auth_security", "curl"
    elif any(k in hint_low for k in ("sql", "nosql", "ssti", "cmd", "inject", "search")):
        specialist_id, methodology_id, tool = "AG-11", "sql_injection", "python3"
    elif any(k in hint_low for k in ("xss", "dom", "spa", "main.js", "client", "csrf")):
        specialist_id, methodology_id, tool = "AG-05", "reflected_xss", "agent-browser"
    elif any(k in hint_low for k in ("ssrf", "upload", "ftp", "traversal", "redirect")):
        specialist_id, methodology_id, tool = "AG-04", "path_traversal", "curl"
    elif any(k in hint_low for k in ("cors", "csp", "header", "metrics", "debug", "config", "stack")):
        specialist_id, methodology_id, tool = "AG-04", "info_disclosure", "curl"
    else:
        specialist_id, methodology_id, tool = "AG-02", "endpoint_discovery", "httpx"

    missing_evidence: list[str] = []
    if not ev_refs:
        missing_evidence.append("initial_reproducible_http_or_tool_evidence")
    if evidence_strength < 0.50:
        missing_evidence.append("paired_benign_control_baseline_comparison")
    if has_chain_candidate and target_level >= 3:
        missing_evidence.append("cross_endpoint_precondition_validation")
    if not independent_verified and evidence_strength >= 0.55:
        missing_evidence.append("independent_ag12_verification")

    if depth_decision["should_stop"]:
        action = "stop"
        request_ag12 = False
        worthwhile = False
        rationale = f"Stopped cleanly: {depth_decision['stopped_reason']}"
    elif independent_verified:
        action = "finalize_report"
        request_ag12 = False
        worthwhile = False
        rationale = "Independent verification already completed; ready for final finding classification."
    elif (evidence_strength >= 0.60 and len(ev_refs) >= 1) or target_level >= 4 or current_depth >= max_configured_depth:
        action = "request_independent_verification"
        specialist_id = "AG-12"
        methodology_id = "independent_verification"
        request_ag12 = True
        worthwhile = True
        rationale = "Sufficient primary evidence collected; escalate to AG-12 for independent reproduction and false-positive screening."
    elif current_depth > target_level and evidence_strength < 0.25:
        action = "stop"
        request_ag12 = False
        worthwhile = False
        rationale = "Observed evidence does not justify deeper recursion under current risk and budget."
    else:
        action = "investigate"
        request_ag12 = False
        worthwhile = True
        rationale = f"Advance to Level {target_level} ({depth_decision['reason']}) to collect missing evidence."

    return {
        "endpoint": endpoint,
        "recommended_action": action,
        "recommended_level": target_level,
        "current_depth": int(current_depth),
        "specialist_id": specialist_id,
        "methodology_id": methodology_id,
        "recommended_tool": tool,
        "missing_evidence": missing_evidence,
        "worthwhile": worthwhile,
        "request_independent_verification": request_ag12,
        "should_stop": bool(action == "stop"),
        "stopped_reason": depth_decision.get("stopped_reason") or ("" if worthwhile else "negligible_expected_value"),
        "rationale": rationale,
    }
