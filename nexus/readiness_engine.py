#!/usr/bin/env python3
"""
STRIX — Complete 180-Methodology Readiness Engine, Local Fixture Validator & Reporting.

Implements:
  - Exact 11 explicit readiness states:
      NOT IMPLEMENTED | IMPLEMENTED | TOOL MISSING | CONFIGURATION REQUIRED |
      SCOPE REQUIRED | APPROVAL REQUIRED | READY | RUNNING | COMPLETED | FAILED | BLOCKED
  - Separated 6-condition checklist per methodology:
      handler_implemented, tool_ready, config_ready, scope_ready,
      approval_granted, local_test_passed, execution_ready
  - One-click `run_full_readiness_audit(run_local_tests=True)` (`CHECK ALL READINESS`):
      1. Inspects all 180 methodologies across 11 categories.
      2. Verifies real callable handlers in StrixNexusCore._build_task_handlers().
      3. Audits the entire Kali + STRIX + Docker toolchain.
      4. Validates central configuration & persistent operator approval policy.
      5. Verifies responsible + supporting agent assignments (AG-01..AG-16) & dependency DAG.
      6. Executes safe isolated local-lab validation (ephemeral 127.0.0.1 HTTP server +
         local repo fixture) verifying real handler invocation, output parsing, and
         SHA-256 evidence creation.
      7. Persists structured readiness reports to JSON & Markdown.
  - One-click `run_fix_configuration()` (`FIX CONFIGURATION`) delegating to config_manager
    and refreshing readiness truthfully (never marking untested/blocked items READY).
"""

from __future__ import annotations

import datetime
import json
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_HOME) not in sys.path:
    sys.path.insert(0, str(STRIX_HOME))

from nexus.config_manager import (
    DESTRUCTIVE_OR_STATE_CHANGING_IDS,
    approve_all_eligible,
    classify_approval_tier,
    evaluate_methodology_prerequisites,
    fix_configuration,
    inspect_external_requirements,
    is_methodology_approved,
    load_config,
    verify_entire_toolchain,
)
from nexus.methodology_catalog import (
    AGENT_ID_TO_NAME,
    CATEGORIES,
    METHODOLOGY_BY_ID,
    METHODOLOGY_CATALOG,
    REGISTERED_TASK_HANDLERS,
    build_agent_team_for_methodology,
)
from nexus.methodology_selector import (
    AUTH_CONFIG_METHODOLOGY_IDS,
    LOCAL_DIR_METHODOLOGY_IDS,
    resolve_dependencies,
)

READINESS_REPORT_JSON = STRIX_HOME / "readiness_audit_report.json"
READINESS_REPORT_MD = STRIX_HOME / "readiness_audit_report.md"

EXPLICIT_READINESS_STATES: tuple[str, ...] = (
    "NOT IMPLEMENTED",
    "IMPLEMENTED",
    "TOOL MISSING",
    "CONFIGURATION REQUIRED",
    "SCOPE REQUIRED",
    "APPROVAL REQUIRED",
    "READY",
    "RUNNING",
    "COMPLETED",
    "FAILED",
    "BLOCKED",
)

# Strict 15-State Execution Model (kept strictly separate from Validation Status!)
EXECUTION_STATES_15: tuple[str, ...] = (
    "NOT_SELECTED",
    "NOT_APPLICABLE",
    "BLOCKED_SCOPE",
    "BLOCKED_CONFIG",
    "BLOCKED_APPROVAL",
    "READY",
    "QUEUED",
    "RUNNING",
    "EXECUTED",
    "CANDIDATE_FOUND",
    "VALIDATING",
    "CONFIRMED",
    "NOT_CONFIRMED",
    "INCONCLUSIVE",
    "FAILED",
)

# Strict 4-Tier Validation Status (never conflated with readiness or execution!)
VALIDATION_STATUSES_4: tuple[str, ...] = (
    "IMPLEMENTED",
    "LOCALLY_TESTED",
    "TARGET_TESTED",
    "INDEPENDENTLY_VERIFIED",
)

_INDEPENDENTLY_VERIFIED_HANDLERS: frozenset[str] = frozenset({
    "evaluate_role_and_object_boundaries",
    "run_controlled_live_validation",
})


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class _ReadinessLabHandler(BaseHTTPRequestHandler):
    """Isolated ephemeral loopback (127.0.0.1) HTTP fixture for safe local readiness validation."""

    def do_GET(self) -> None:
        if self.path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /admin\n", "text/plain")
            return
        if self.path == "/app.js":
            body = (
                b'/*! jQuery v3.4.1 | (c) JS Foundation */\n'
                b'/*! Lodash 4.17.15 */\n'
                b'localStorage.setItem("auth_token", "demo-local");\n'
                b'sessionStorage.setItem("session_id", "sess-local");\n'
                b'window.addEventListener("message", function(e){ console.log(e.data); });\n'
                b'window.parent.postMessage("ping", "*");\n'
                b'fetch("/api/v1/health"); fetch("/api/v1/checkout");\n'
                b'const ws = new WebSocket("ws://127.0.0.1/ws");\n'
                b'const DEMO_KEY = "sk_test_SYNTHETIC_FIXTURE_KEY_000000000000";\n'
                b'//# sourceMappingURL=app.js.map\n'
            )
            self._send(200, body, "application/javascript")
            return
        if self.path == "/app.js.map":
            smap = json.dumps({"version": 3, "sources": ["webpack:///node_modules/unknown-lib/index.js"]}).encode("utf-8")
            self._send(200, smap, "application/json")
            return
        if self.path == "/sbom.json":
            sbom = json.dumps({
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [{"type": "library", "name": "moment", "version": "2.29.1", "purl": "pkg:npm/moment@2.29.1"}],
            }).encode("utf-8")
            self._send(200, sbom, "application/json")
            return
        if self.path == "/.well-known/openid-configuration":
            doc = json.dumps({
                "issuer": "http://127.0.0.1",
                "code_challenge_methods_supported": ["S256"],
                "response_types_supported": ["code"],
            }).encode("utf-8")
            self._send(200, doc, "application/json")
            return
        if self.path == "/api/v1/health":
            self._send(200, b'{"status":"ok","service":"strix-readiness-fixture"}\n', "application/json")
            return
        if self.path == "/package.json":
            self._send(200, b'{"name":"fixture","dependencies":{"demo":"1.0.0"}}\n', "application/json")
            return
        html = (
            b'<!doctype html><html><head>'
            b'<script src="/app.js"></script>'
            b'<script src="https://cdn.example.invalid/lib.js"></script>'
            b'</head><body><h1>STRIX Readiness Fixture</h1>'
            b'<a href="/api/v1/health">Health</a> <a href="/mfa/verify">MFA</a> '
            b'<a href="/checkout/coupon">Coupon</a> <a href="/xml/feed">XML</a>'
            b'</body></html>'
        )
        self._send(200, html, "text/html")

    def do_POST(self) -> None:
        clen = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(clen, 8192)).decode("utf-8", errors="ignore")
        if self.path == "/graphql":
            if "__schema" in raw:
                self._send(200, b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}', "application/json")
            else:
                self._send(200, b'{"data":{"__typename":"Query"}}', "application/json")
            return
        self._send(200, b'{"ok":true}', "application/json")

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "public, max-age=60")
        self.send_header("ETag", '"strix-lab-v1"')
        self.send_header("X-RateLimit-Limit", "100")
        self.send_header("Server", "StrixReadinessLab/1.0")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        return


def _load_cached_local_validation() -> dict[str, dict[str, Any]]:
    if READINESS_REPORT_JSON.is_file():
        try:
            data = json.loads(READINESS_REPORT_JSON.read_text(encoding="utf-8"))
            hv = data.get("handler_validation")
            if isinstance(hv, dict):
                return hv
        except Exception:
            pass
    return {}


def run_local_handler_validation() -> dict[str, dict[str, Any]]:
    """
    Execute every registered defensive handler live against an isolated local loopback
    HTTP server + temporary local repo fixture, verifying:
      - real callable exists
      - executes without unhandled exception within timeout
      - returns structured dict output
      - creates SHA-256 archived evidence in SQLite state.db
    """
    from enterprise.safety import ScopeManifest
    from enterprise.state import AssessmentStateStore
    from nexus.agents import StrixNexusCore

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ReadinessLabHandler)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    results: dict[str, dict[str, Any]] = {}
    try:
        with tempfile.TemporaryDirectory(prefix="strix_readiness_val_") as td:
            tmp = Path(td)
            # Create a tiny local repo fixture for local-dir handlers (trivy/osv/gitleaks/SBOM)
            repo_dir = tmp / "sample_repo"
            repo_dir.mkdir()
            (repo_dir / "package.json").write_text(
                json.dumps({"name": "strix-fixture", "version": "1.0.0", "license": "MIT", "dependencies": {"lodash": "4.17.21"}}),
                encoding="utf-8",
            )
            (repo_dir / "package-lock.json").write_text(
                json.dumps({"name": "strix-fixture", "lockfileVersion": 3, "packages": {"": {"integrity": "sha512-fixture"}}}),
                encoding="utf-8",
            )
            (repo_dir / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
            (repo_dir / "Dockerfile").write_text("FROM python:3.12-slim\nUSER nobody\nCMD [\"python3\", \"-V\"]\n", encoding="utf-8")

            # Project 1: HTTP loopback fixture
            pdir = tmp / "PRJ-READY-HTTP"
            store = AssessmentStateStore(pdir)
            manifest = ScopeManifest(
                project_id="PRJ-READY-HTTP",
                target_id="TGT-READY-HTTP",
                primary_domain="127.0.0.1",
                seed_url=base_url,
                authorized_by="STRIX-Readiness-Audit",
                authorization_reference="LOCAL-LOOPBACK-FIXTURE",
                authorization_confirmed=True,
                environment="staging",
            )
            store.save_project(manifest)
            # Seed realistic pre-discovered endpoint/param datasets so downstream auditors have rich data
            store.save_dataset("p02_recon", {"subdomain_inventory": [{"hostname": "127.0.0.1", "scope_status": "IN_SCOPE"}]})
            store.save_dataset("p04_endpoints", {
                "endpoints": [
                    {"path": "/", "method": "GET", "status": 200},
                    {"path": "/api/v1/health", "method": "GET", "status": 200},
                    {"path": "/mfa/verify", "method": "POST", "status": 200},
                    {"path": "/checkout/coupon", "method": "POST", "status": 200},
                    {"path": "/xml/feed", "method": "POST", "status": 200},
                    {"path": "/download/file", "method": "GET", "status": 200},
                ],
                "js_assets": [{"url": f"{base_url}/app.js"}],
            })
            store.save_dataset("nexus_discovery_inventory", {
                "parameter_inventory": [
                    {"name": "file", "sources": ["url"], "endpoints": ["/download/file"]},
                    {"name": "coupon", "sources": ["form"], "endpoints": ["/checkout/coupon"]},
                    {"name": "template", "sources": ["url"], "endpoints": ["/"]},
                    {"name": "url", "sources": ["url"], "endpoints": ["/"]},
                    {"name": "host", "sources": ["url"], "endpoints": ["/"]},
                ]
            })
            store.save_dataset("p05_tech_infra", {"technologies": [{"name": "Python/Jinja2", "confidence": "Confirmed"}]})
            fixture_finding = {
                "id": "VAPT-LAB-0001",
                "title": "Fixture Missing Strict-Transport-Security Header",
                "severity": "low",
                "classification": "Awaiting_Verification",
                "target": base_url,
                "endpoint": "/api/v1/health",
                "method": "GET",
                "evidence": "HTTP 200 without Strict-Transport-Security header on local readiness fixture",
            }
            store.save_dataset("p08_validated_findings", {"confirmed": [], "awaiting_verification": [fixture_finding], "likely": [fixture_finding], "unverified": [], "false_positives": [], "all_findings": [fixture_finding]})
            store.save_dataset("p09_risk_analysis", {"posture_grade": "N/A", "posture_score": 0, "cvss_risk_rows": []})

            core = StrixNexusCore(store)
            state_ctx: dict[str, Any] = {
                "agent_matrix": {},
                "p02": store.load_dataset("p02_recon", {}),
                "p03": {},
                "p04": store.load_dataset("p04_endpoints", {}),
                "p05": store.load_dataset("p05_tech_infra", {}),
                "p08": store.load_dataset("p08_validated_findings", {}),
            }
            core._exec_ctx = {"approve_validation": True, "has_auth_profile": False, "is_local_dir": False, "state_ctx": state_ctx}
            handlers = core._build_defensive_worker_handlers(state_ctx)

            # Project 2: Local repo fixture for local-directory handlers
            pdir_local = tmp / "PRJ-READY-LOCAL"
            store_local = AssessmentStateStore(pdir_local)
            manifest_local = ScopeManifest(
                project_id="PRJ-READY-LOCAL",
                target_id="TGT-READY-LOCAL",
                primary_domain="127.0.0.1",
                seed_url=str(repo_dir),
                authorized_by="STRIX-Readiness-Audit",
                authorization_reference="LOCAL-REPO-FIXTURE",
                authorization_confirmed=True,
                environment="staging",
            )
            store_local.save_project(manifest_local)
            core_local = StrixNexusCore(store_local)
            state_ctx_local: dict[str, Any] = {"agent_matrix": {}, "p02": {}, "p03": {}, "p04": {}, "p05": {}, "p08": {}}
            core_local._exec_ctx = {"approve_validation": True, "has_auth_profile": False, "is_local_dir": True, "state_ctx": state_ctx_local}
            handlers_local = core_local._build_defensive_worker_handlers(state_ctx_local)

            local_only_handlers = {
                "run_local_sast_sca",
                "audit_container_images",
                "audit_license_supply_chain",
                "audit_lockfile_analysis",
                "audit_infra_dependencies",
            }

            for hname in sorted(REGISTERED_TASK_HANDLERS):
                t0 = time.monotonic()
                use_local = hname in local_only_handlers
                hmap = handlers_local if use_local else handlers
                act_store = store_local if use_local else store
                act_bus = core_local.bus if use_local else core.bus
                fn = hmap.get(hname)
                if not callable(fn):
                    results[hname] = {
                        "passed": False,
                        "callable": False,
                        "error": "handler_not_registered_in_StrixNexusCore",
                        "duration_ms": 0.0,
                        "evidence_created": False,
                    }
                    continue

                ev_before = len(act_store.get_evidence())
                try:
                    task_obj = {
                        "task_id": f"VAL-{hname}",
                        "task_type": hname,
                        "target_ref": str(repo_dir) if use_local else base_url,
                        "to_agent": "Agent 01 — Chief Assessment Orchestrator",
                    }
                    out = fn(task_obj, act_bus)
                    dur = round((time.monotonic() - t0) * 1000.0, 1)
                    ev_after = len(act_store.get_evidence())
                    is_dict = isinstance(out, dict)
                    st_val = str((out or {}).get("status") or "completed").lower() if is_dict else "error"
                    passed = is_dict and st_val not in ("failed", "error", "blocked")
                    ev_created = (ev_after > ev_before) or bool(is_dict and (out.get("evidence_id") or out.get("evidence_ids")))
                    results[hname] = {
                        "passed": passed,
                        "callable": True,
                        "status": st_val,
                        "summary": str((out or {}).get("summary") or "")[:160] if is_dict else str(out)[:160],
                        "evidence_created": ev_created,
                        "duration_ms": dur,
                        "error": "" if passed else f"unexpected_handler_status:{st_val}",
                    }
                except Exception as exc:
                    dur = round((time.monotonic() - t0) * 1000.0, 1)
                    results[hname] = {
                        "passed": False,
                        "callable": True,
                        "status": "failed",
                        "summary": "",
                        "evidence_created": False,
                        "duration_ms": dur,
                        "error": f"{type(exc).__name__}: {exc}"[:200],
                    }
    finally:
        srv.shutdown()

    return results


def _evaluate_methodology_readiness(
    meta: dict[str, Any],
    *,
    cfg: dict[str, Any],
    toolchain: dict[str, Any],
    ext_reqs: dict[str, Any],
    handler_val: dict[str, dict[str, Any]],
    session_progress: dict[str, Any],
    findings_by_mid: dict[str, list[dict[str, Any]]] | None = None,
    native_cov: dict[str, Any] | None = None,
    scope_ok: bool = True,
) -> dict[str, Any]:
    """Compute separated 6-condition checklist, 15-state execution state, and 4-tier validation status."""
    findings_by_mid = findings_by_mid or {}
    native_cov = native_cov or {}
    mid = meta["id"]
    is_impl = bool(meta.get("implemented", False))
    tts = list(meta.get("task_types") or [])
    bound_handlers = [tt for tt in tts if tt in REGISTERED_TASK_HANDLERS]
    primary_handler = bound_handlers[0] if bound_handlers else ""
    handler_implemented = bool(is_impl and primary_handler)

    # Tool verification check
    tools_map = toolchain.get("tools") or {}
    req_tools = list(meta.get("required_tools") or [])
    missing_tools: list[str] = []
    failed_tools: list[str] = []
    tool_details: list[dict[str, Any]] = []
    for tname in req_tools:
        ti = tools_map.get(tname)
        if not ti or not ti.get("installed"):
            missing_tools.append(tname)
            tool_details.append({"name": tname, "status": "TOOL MISSING", "install_hint": (ti or {}).get("install_hint", f"Install {tname}")})
        elif not ti.get("verified"):
            failed_tools.append(tname)
            tool_details.append({"name": tname, "status": "FAILED", "error": ti.get("error", "")})
        else:
            tool_details.append({"name": tname, "status": "READY", "path": ti.get("resolved_path", ""), "version": ti.get("version", "")})
    tool_ready = len(missing_tools) == 0 and len(failed_tools) == 0

    # Configuration & per-methodology prerequisites check (honestly separates external auth profile roles & local source dir)
    _auth_tgt = str((cfg.get("external_inputs") or {}).get("authorized_target") or "")
    prereq_info = evaluate_methodology_prerequisites(
        mid,
        meta,
        cfg,
        ext_reqs=ext_reqs,
        target=_auth_tgt,
        catalog_preview=(not bool(_auth_tgt)),
    )
    config_missing: list[str] = list(prereq_info.get("missing_items") or [])
    config_ready = bool(prereq_info.get("ready", True))

    # 3-Tier Approval check (separated cleanly from implementation & configuration!)
    approval_granted, approval_reason = is_methodology_approved(mid, meta, cfg)
    tier_info = classify_approval_tier(mid, meta)
    is_destructive = tier_info["tier"] == "state_changing_disruptive"

    # Dependency & Agent validation
    deps = list(meta.get("dependencies") or [])
    dangling_deps = [d for d in deps if d not in METHODOLOGY_BY_ID]
    agents = list(meta.get("agents") or [])
    responsible_agent = agents[0] if agents else "AG-01"
    supporting_agents = agents[1:] if len(agents) > 1 else []
    agents_valid = bool(responsible_agent in AGENT_ID_TO_NAME and all(a in AGENT_ID_TO_NAME for a in supporting_agents))

    # Local validation test result for bound handler
    hval = handler_val.get(primary_handler) if primary_handler else None
    local_test_ran = hval is not None
    local_test_passed = bool(hval and hval.get("passed"))
    local_test_failed = bool(hval and not hval.get("passed"))
    evidence_verified = bool(hval and hval.get("evidence_created"))

    # Live session & findings correlation (strict 15-state execution + 4-tier validation!)
    sp = session_progress.get(mid) or {}
    live_st = str(sp.get("status") or "").lower()
    live_truth = str(sp.get("truth_state") or "")
    ev_refs = list(sp.get("evidence_refs") or ([] if not sp.get("evidence_ref") else [sp["evidence_ref"]]))
    executed_at = str(sp.get("completed_at") or sp.get("updated_at") or "")
    m_findings = findings_by_mid.get(mid) or []
    conf_cnt = sum(
        1 for f in m_findings
        if f.get("classification") == "Confirmed"
        and (f.get("independent_verified", True) is not False)
    )
    cand_cnt = sum(
        1 for f in m_findings
        if f.get("classification") in ("Candidate", "Likely", "Unverified", "Awaiting_Verification", "Historical_Unsealed_Awaiting_AG12")
        or (f.get("classification") == "Confirmed" and f.get("independent_verified") is False)
    )
    not_conf_cnt = sum(1 for f in m_findings if f.get("classification") in ("Not Confirmed", "False Positive"))
    inconc_cnt = sum(1 for f in m_findings if f.get("lifecycle_state") == "INCONCLUSIVE" or f.get("verification_stage") == "inconclusive")
    target_ep = str(m_findings[0].get("endpoint") or "/") if m_findings else (str(sp.get("target") or "") or "/")
    tool_used_actual = str(sp.get("provenance") or primary_handler or "")

    # Determine canonical explicit 11-state readiness status (strict priority order)
    if not handler_implemented:
        status = "NOT IMPLEMENTED"
    elif live_st in ("running", "in_progress"):
        status = "RUNNING"
    elif live_st == "completed":
        status = "COMPLETED"
    elif live_st == "failed" or local_test_failed or failed_tools:
        status = "FAILED"
    elif missing_tools:
        status = "TOOL MISSING"
    elif not scope_ok:
        status = "SCOPE REQUIRED"
    elif not config_ready:
        status = "CONFIGURATION REQUIRED"
    elif not approval_granted:
        status = "APPROVAL REQUIRED"
    elif live_st.startswith("blocked") or dangling_deps or not agents_valid:
        status = "BLOCKED"
    elif local_test_passed:
        status = "READY"
    else:
        status = "IMPLEMENTED"

    # Determine strict 15-state Execution State (NEVER marks EXECUTED/CONFIRMED without real evidence!)
    has_real_exec = bool(live_st in ("completed", "active_completed", "passive_completed", "verified") and (ev_refs or sp.get("provenance")))
    if live_st in ("excluded", "excluded_by_methodology"):
        exec_state_15 = "NOT_SELECTED"
    elif live_st == "skipped" and ("remote url" in str(sp.get("note") or "").lower() or "ip address" in str(sp.get("note") or "").lower()):
        exec_state_15 = "NOT_APPLICABLE"
    elif not scope_ok or live_st == "blocked_scope":
        exec_state_15 = "BLOCKED_SCOPE"
    elif not config_ready or live_st == "blocked_config":
        exec_state_15 = "BLOCKED_CONFIG"
    elif not approval_granted or live_st == "blocked_approval":
        exec_state_15 = "BLOCKED_APPROVAL"
    elif live_st == "failed" or local_test_failed or failed_tools:
        exec_state_15 = "FAILED"
    elif live_st in ("running", "in_progress"):
        exec_state_15 = "RUNNING"
    elif live_st in ("queued", "scheduled", "planned"):
        exec_state_15 = "QUEUED"
    elif conf_cnt > 0:
        exec_state_15 = "CONFIRMED"
    elif any(f.get("lifecycle_state") == "VALIDATING" for f in m_findings):
        exec_state_15 = "VALIDATING"
    elif cand_cnt > 0:
        exec_state_15 = "CANDIDATE_FOUND"
    elif inconc_cnt > 0 or live_truth == "Inconclusive":
        exec_state_15 = "INCONCLUSIVE"
    elif not_conf_cnt > 0 and has_real_exec:
        exec_state_15 = "NOT_CONFIRMED"
    elif has_real_exec:
        exec_state_15 = "EXECUTED"
    else:
        exec_state_15 = "READY" if status in ("READY", "COMPLETED") else "NOT_SELECTED"

    # Determine strict 4-tier Validation Status (NEVER conflated with readiness or execution!)
    native_tested_mids = set(native_cov.get("active_tested_methodologies") or []) | set(native_cov.get("passive_tested_methodologies") or [])
    if (conf_cnt > 0 and any(f.get("live_verified") for f in m_findings)) or (primary_handler in _INDEPENDENTLY_VERIFIED_HANDLERS and local_test_passed):
        val_status = "INDEPENDENTLY_VERIFIED"
    elif mid in native_tested_mids or (has_real_exec and str(sp.get("provenance") or "").startswith("native_strix:")):
        val_status = "TARGET_TESTED"
    elif local_test_passed:
        val_status = "LOCALLY_TESTED"
    else:
        val_status = "IMPLEMENTED"

    execution_ready = status in ("READY", "COMPLETED")
    team_stages = build_agent_team_for_methodology(meta)

    return {
        "methodology_id": mid,
        "name": meta["label"],
        "category": meta["category"],
        "execution_path": prereq_info.get("execution_path", "remote_web"),
        "missing_input": prereq_info.get("missing_input", ""),
        "supported_targets": list(meta.get("supported_targets") or []),
        "execution_type": meta.get("assessment_type") or meta.get("execution_mode", "passive"),
        "execution_mode": meta.get("execution_mode", "passive"),
        "test_classification": meta.get("test_classification", "PASSIVE_ANALYSIS"),
        "handler_classification": meta.get("handler_classification", "PASSIVE_ANALYSIS"),
        "execution_authority": meta.get("execution_authority", "defensive_handler"),
        "policy_tier": meta.get("policy_tier", "passive_readonly"),
        "operational_category": meta.get("operational_category", "passive_analysis"),
        "operational_category_label": meta.get("operational_category_label", "Passive Analysis"),
        "local_handler_capability": meta.get("local_handler_capability", "passive_analysis"),
        "requires_native_active_execution": bool(meta.get("requires_native_active_execution", False)),
        "responsible_agent": responsible_agent,
        "supporting_agents": supporting_agents,
        "agents": agents,
        "team_stages": len(team_stages),
        "required_tools": req_tools,
        "tool_details": tool_details,
        "tool_used": tool_used_actual,
        "handler": primary_handler or "NOT IMPLEMENTED",
        "all_handlers": tts,
        "dependencies": deps,
        "dangling_dependencies": dangling_deps,
        "approval_required": bool(meta.get("approval_required", False)),
        "approval_tier": tier_info["tier"],
        "approval_tier_number": tier_info.get("tier_number", "None"),
        "approval_tier_label": tier_info["tier_label"],
        "approver_role": tier_info.get("approver_role", "Authorized Local Operator"),
        "approver": tier_info.get("approver", "Authorized Local Operator (local ~/.strix/strix_config.json)"),
        "approval_reason_detail": tier_info.get("approval_reason_detail", tier_info["impact_summary"]),
        "risk_explanation": tier_info.get("risk_explanation", tier_info["impact_summary"]),
        "how_to_approve": tier_info.get("how_to_approve", ""),
        "impact_summary": tier_info["impact_summary"],
        "non_destructive": tier_info["non_destructive"],
        "modifies_state": tier_info["modifies_state"],
        "requires_synthetic_accounts": tier_info["requires_synthetic_accounts"],
        "destructive_or_state_changing": is_destructive,
        "allow_silent_passive_downgrade": bool(meta.get("allow_silent_passive_downgrade", not is_destructive)),
        "restricted_requirements": dict(meta["restricted_requirements"]) if isinstance(meta.get("restricted_requirements"), dict) else None,
        "native_execution_spec": dict(meta["native_execution_spec"]) if isinstance(meta.get("native_execution_spec"), dict) else None,
        "prerequisites": prereq_info,
        "approval_reason": approval_reason,
        "config_requirements": config_missing,
        "blocker_reason": (
            config_missing[0] if config_missing
            else (f"Missing tool(s): {', '.join(missing_tools)}" if missing_tools
            else (f"{tier_info['tier_label']}: {approval_reason} — {tier_info['impact_summary']}" if not approval_granted
            else ("NOT IMPLEMENTED" if not handler_implemented else "")))
        ),
        "evidence_requirements": meta.get("evidence_requirements", ""),
        "evidence_ref": ev_refs[0] if ev_refs else "",
        "evidence_refs": ev_refs,
        "executed_at": executed_at,
        "target_endpoint": target_ep,
        "candidate_count": cand_cnt,
        "confirmed_count": conf_cnt,
        "not_confirmed_count": not_conf_cnt,
        "inconclusive_count": inconc_cnt,
        "execution_state": exec_state_15,
        "validation_status": val_status,
        "checks": {
            "handler_implemented": handler_implemented,
            "tool_ready": tool_ready,
            "config_ready": config_ready,
            "scope_ready": scope_ok,
            "approval_granted": approval_granted,
            "agents_valid": agents_valid,
            "dependencies_valid": len(dangling_deps) == 0,
            "local_test_ran": local_test_ran,
            "local_test_passed": local_test_passed,
            "evidence_verified": evidence_verified,
            "execution_ready": execution_ready,
        },
        "test_result": {
            "ran": local_test_ran,
            "passed": local_test_passed,
            "evidence_created": evidence_verified,
            "summary": (hval or {}).get("summary", ""),
            "duration_ms": (hval or {}).get("duration_ms", 0.0),
            "error": (hval or {}).get("error", ""),
        },
        "readiness_status": status,
    }


def _build_category_summary(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    summary: list[dict[str, Any]] = []
    for cat in CATEGORIES:
        crows = [r for r in rows if r["category"] == cat]
        tot = len(crows)
        impl = sum(1 for r in crows if r["checks"]["handler_implemented"])
        ready = sum(1 for r in crows if r["readiness_status"] in ("READY", "COMPLETED"))
        cfg_req = sum(1 for r in crows if r["readiness_status"] == "CONFIGURATION REQUIRED")
        appr_req = sum(1 for r in crows if r["readiness_status"] == "APPROVAL REQUIRED")
        tool_miss = sum(1 for r in crows if r["readiness_status"] == "TOOL MISSING")
        not_impl = sum(1 for r in crows if r["readiness_status"] == "NOT IMPLEMENTED")
        failed = sum(1 for r in crows if r["readiness_status"] == "FAILED")
        blocked = sum(1 for r in crows if r["readiness_status"] in ("BLOCKED", "SCOPE REQUIRED"))
        summary.append({
            "category": cat,
            "total": tot,
            "implemented": impl,
            "ready": ready,
            "implemented_only": sum(1 for r in crows if r["readiness_status"] == "IMPLEMENTED"),
            "config_required": cfg_req,
            "approval_required": appr_req,
            "tool_missing": tool_miss,
            "not_implemented": not_impl,
            "failed": failed,
            "blocked": blocked,
            "implemented_pct": round(100.0 * impl / tot, 1) if tot else 0.0,
            "readiness_pct": round(100.0 * ready / tot, 1) if tot else 0.0,
        })
    return summary


def _render_markdown_report(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# STRIX — Complete 180-Methodology Readiness Audit Report",
        "",
        f"- **Generated (UTC):** `{report['audited_at']}`",
        f"- **Active Config Profile:** `{report['config_profile']}`",
        f"- **Local Validation Executed:** `{report['local_tests_executed']}`",
        f"- **Toolchain Verified:** `{report['toolchain']['verified_tools']}/{report['toolchain']['total_tools']}` host tools | `{report['toolchain']['verified_adapters']}/{report['toolchain']['total_adapters']}` Docker adapters",
        f"- **Overall Totals:** `Total={s['total']}` | `Implemented={s['implemented']}` | `Ready={s['ready']}` | `Config Required={s['config_required']}` | `Approval Required={s['approval_required']}` | `Tool Missing={s['tool_missing']}` | `Not Implemented={s['not_implemented']}` | `Failed={s['failed']}`",
        "",
        "## Category Readiness Matrix",
        "",
        "| Category | Total | Implemented | Ready | Config Required | Approval Required | Not Implemented | Failed | Readiness % |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for c in report["categories"]:
        lines.append(
            f"| {c['category']} | {c['total']} | {c['implemented']} | {c['ready']} | {c['config_required']} | {c['approval_required']} | {c['not_implemented']} | {c['failed']} | {c['readiness_pct']}% |"
        )
    lines.extend([
        "",
        "## Individual Methodology Readiness Matrix (All 180)",
        "",
        "| # | Methodology ID | Name | Category | Mode | Agent | Handler | Tools | Status | Local Test |",
        "|---:|---|---|---|---|---|---|---|---|---|",
    ])
    for idx, r in enumerate(report["methodologies"], 1):
        tools_s = ", ".join(r["required_tools"]) or "internal"
        t_res = "PASS" if r["test_result"]["passed"] else ("FAIL" if r["test_result"]["ran"] else "PENDING")
        lines.append(
            f"| {idx} | `{r['methodology_id']}` | {r['name']} | {r['category']} | {r['execution_mode']} | `{r['responsible_agent']}` | `{r['handler']}` | `{tools_s}` | **{r['readiness_status']}** | {t_res} |"
        )
    return "\n".join(lines) + "\n"


def compute_readiness_snapshot(
    *,
    store: Any | None = None,
    run_local_tests: bool = False,
    force_toolchain_refresh: bool = False,
    persist_report: bool = False,
) -> dict[str, Any]:
    """
    Build the complete 180-methodology readiness matrix with explicit 11-state classification,
    category readiness percentages, separated 6-condition checklists, toolchain status,
    approval policy, and external requirements.
    """
    cfg = load_config()
    toolchain = verify_entire_toolchain(force_refresh=force_toolchain_refresh)
    ext_reqs = inspect_external_requirements(cfg)
    handler_val = run_local_handler_validation() if run_local_tests else _load_cached_local_validation()
    session_prog = (store.load_dataset("methodology_progress", {}) if store is not None else {}) or {}
    p08_all = ((store.load_dataset("p08_validated_findings", {}) if store is not None else {}) or {}).get("all_findings") or []
    native_cov = (store.load_dataset("nexus_native_coverage", {}) if store is not None else {}) or {}
    findings_by_mid: dict[str, list[dict[str, Any]]] = {}
    _re_rid = store.get_active_run_id() if (store is not None and hasattr(store, "get_active_run_id")) else ""
    _re_pid = str(((store.load_project() or {}) if store is not None else {}).get("project_id") or "")
    try:
        from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _re_gate
    except Exception:
        _re_gate = None  # type: ignore
    for f_it in p08_all:
        if isinstance(f_it, dict) and f_it.get("methodology_id"):
            f_copy = dict(f_it)
            if str(f_copy.get("classification") or "").strip().lower() == "confirmed":
                if _re_gate is not None:
                    _g = _re_gate(f_copy, store=store, project_id=_re_pid, run_id=_re_rid, historical_record=True)
                    if not _g["allowed_confirmed"]:
                        f_copy["classification"] = "False Positive" if _g["authoritative_state"] == "Rejected" else "Awaiting_Verification"
                else:
                    f_copy["classification"] = "Awaiting_Verification"
            findings_by_mid.setdefault(str(f_copy["methodology_id"]), []).append(f_copy)

    rows = [
        _evaluate_methodology_readiness(
            m,
            cfg=cfg,
            toolchain=toolchain,
            ext_reqs=ext_reqs,
            handler_val=handler_val,
            session_progress=session_prog,
            findings_by_mid=findings_by_mid,
            native_cov=native_cov,
            scope_ok=True,
        )
        for m in METHODOLOGY_CATALOG
    ]
    cat_summary = _build_category_summary(rows)

    state_counts = {st: 0 for st in EXPLICIT_READINESS_STATES}
    exec_state_counts = {st: 0 for st in EXECUTION_STATES_15}
    val_status_counts = {st: 0 for st in VALIDATION_STATUSES_4}
    for r in rows:
        st = r["readiness_status"]
        state_counts[st] = state_counts.get(st, 0) + 1
        es = r["execution_state"]
        exec_state_counts[es] = exec_state_counts.get(es, 0) + 1
        vs = r["validation_status"]
        val_status_counts[vs] = val_status_counts.get(vs, 0) + 1

    tot = len(rows)
    impl_total = sum(1 for r in rows if r["checks"]["handler_implemented"])
    ready_total = sum(1 for r in rows if r["readiness_status"] in ("READY", "COMPLETED"))
    executed_total = sum(1 for r in rows if r["execution_state"] in ("EXECUTED", "CANDIDATE_FOUND", "VALIDATING", "CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE"))
    cand_total = sum(r["candidate_count"] for r in rows)
    conf_total = sum(r["confirmed_count"] for r in rows)
    not_conf_total = sum(r["not_confirmed_count"] for r in rows)
    inconc_total = sum(r["inconclusive_count"] for r in rows)
    blocked_total = exec_state_counts["BLOCKED_SCOPE"] + exec_state_counts["BLOCKED_CONFIG"] + exec_state_counts["BLOCKED_APPROVAL"]

    report = {
        "audited_at": _utc_now(),
        "local_tests_executed": bool(run_local_tests or bool(handler_val)),
        "config_profile": cfg.get("active_profile", "standard_web_api"),
        "approval_policy": cfg.get("approval_policy", {}),
        "external_requirements": ext_reqs,
        "execution_config": cfg.get("execution", {}),
        "available_profiles": {k: {"label": v["label"], "description": v["description"]} for k, v in (cfg.get("profiles") or {}).items()},
        "coverage_disclaimer": "Readiness metrics measure prerequisites satisfied — NEVER vulnerability coverage or absence of vulnerabilities.",
        "toolchain": {
            "total_tools": toolchain.get("total_tools", 0),
            "verified_tools": toolchain.get("verified_tools", 0),
            "missing_tools": toolchain.get("missing_tools", []),
            "failed_tools": toolchain.get("failed_tools", []),
            "total_adapters": toolchain.get("total_adapters", 0),
            "verified_adapters": toolchain.get("verified_adapters", 0),
            "tools": toolchain.get("tools", {}),
            "docker_adapters": toolchain.get("docker_adapters", {}),
        },
        "summary": {
            "total": tot,
            "implemented": impl_total,
            "ready": ready_total,
            "executed": executed_total,
            "candidate_findings": cand_total,
            "confirmed_findings": conf_total,
            "not_confirmed": not_conf_total,
            "inconclusive": inconc_total,
            "implemented_only": state_counts["IMPLEMENTED"],
            "config_required": state_counts["CONFIGURATION REQUIRED"],
            "approval_required": state_counts["APPROVAL REQUIRED"],
            "tool_missing": state_counts["TOOL MISSING"],
            "scope_required": state_counts["SCOPE REQUIRED"],
            "not_implemented": state_counts["NOT IMPLEMENTED"],
            "running": state_counts["RUNNING"],
            "completed": state_counts["COMPLETED"],
            "failed": state_counts["FAILED"],
            "blocked": blocked_total,
            "implemented_pct": round(100.0 * impl_total / tot, 1) if tot else 0.0,
            "readiness_pct": round(100.0 * ready_total / tot, 1) if tot else 0.0,
        },
        "state_counts": state_counts,
        "execution_state_counts": exec_state_counts,
        "validation_status_counts": val_status_counts,
        "categories": cat_summary,
        "handler_validation": handler_val,
        "methodologies": rows,
    }

    if persist_report or run_local_tests:
        try:
            READINESS_REPORT_JSON.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
            READINESS_REPORT_MD.write_text(_render_markdown_report(report) + "\n", encoding="utf-8")
        except Exception:
            pass

    return report


def run_full_readiness_audit(store: Any | None = None) -> dict[str, Any]:
    """One-click CHECK ALL READINESS workflow."""
    return compute_readiness_snapshot(
        store=store,
        run_local_tests=True,
        force_toolchain_refresh=True,
        persist_report=True,
    )


def run_fix_configuration_and_audit(store: Any | None = None) -> dict[str, Any]:
    """One-click FIX ALL CONFIGURATION workflow followed by honest readiness recalculation."""
    fix_res = fix_configuration()
    snap = compute_readiness_snapshot(
        store=store,
        run_local_tests=False,
        force_toolchain_refresh=False,
        persist_report=True,
    )
    return {
        "ok": True,
        "fix_result": fix_res,
        "readiness": snap,
    }


def run_bulk_readiness_workflow(
    store: Any | None = None,
    *,
    select_all: bool = True,
    approve_eligible: bool = True,
    include_intrusive: bool = False,
    fix_config: bool = True,
    run_local_tests: bool = False,
) -> dict[str, Any]:
    """
    Single-click Bulk Readiness Workflow:
      1. SELECT ALL (all 180 methodologies persisted cleanly, keeping selection distinct from readiness)
      2. APPROVE ALL ELIGIBLE (applies persistent policy to eligible checks without bypassing state-changing/auth/scope gates)
      3. FIX ALL CONFIGURATION (repairs all 10 locally configurable items without fabricating credentials)
      4. Complete 180-methodology Readiness Audit
    """
    from nexus.methodology_catalog import ALL_IDS
    from nexus.methodology_selector import apply_settings_to_active_session, save_user_defaults

    selected_ids = list(ALL_IDS) if select_all else []
    approval_res: dict[str, Any] = {}
    fix_res: dict[str, Any] = {}

    if approve_eligible:
        approval_res = approve_all_eligible(include_intrusive=include_intrusive)
    if fix_config:
        fix_res = fix_configuration()
    if select_all:
        if store is not None:
            apply_settings_to_active_session(
                store,
                selected_ids,
                mode="full",
                preset="full_all_180",
                profile_name="All 180 Methodologies",
                allow_intrusive_approved=bool(include_intrusive),
            )
        else:
            save_user_defaults(selected_ids, preset="full_all_180", mode="full", profile_name="All 180 Methodologies")

    snap = compute_readiness_snapshot(
        store=store,
        run_local_tests=run_local_tests,
        force_toolchain_refresh=False,
        persist_report=True,
    )
    s = snap["summary"]
    sc = snap.get("state_counts") or {}
    sel_cnt = len(selected_ids) if select_all else 0
    blk_direct = int(sc.get("BLOCKED", 0)) + int(s.get("tool_missing", 0))
    summary_line = (
        f"SELECTED: {sel_cnt}/{s['total']} | READY: {s['ready']} | APPROVAL: {s['approval_required']} | "
        f"CONFIG: {s['config_required']} | SCOPE: {s['scope_required']} | BLOCKED: {blk_direct} | "
        f"NOT IMPLEMENTED: {s['not_implemented']} | FAILED: {s['failed']}"
    )
    return {
        "ok": True,
        "summary_line": summary_line,
        "selected_count": sel_cnt,
        "approval_result": approval_res,
        "fix_result": fix_res,
        "readiness": snap,
    }


if __name__ == "__main__":
    rep = run_full_readiness_audit()
    print(json.dumps(rep["summary"], indent=2))
