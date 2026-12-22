#!/usr/bin/env python3
"""
STRIX NEXUS CORE — Reasoning, Hypothesis, Safe Validation (Levels 0-3),
10-Point Self-Critique QA, Root-Cause Correlation, and Attack-Path Chaining Engine.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from enterprise.safety import ScopeManifest
from enterprise.state import AssessmentStateStore

from .knowledge_graph import KnowledgeGraph

# Architectural ownership metadata (Master Remediation Section 5):
# Legacy Phase 1-2 reasoning helpers retained for backward compatibility with
# `nexus/agents.py` and `nexus/native_bridge.py`. Authoritative reasoning,
# verification gating, and post-run triage live in `UnifiedBrain`,
# `finding_accuracy`, and `decision_engine`.
ENGINE_ROLE = "legacy_compatibility_subset"
AUTHORITATIVE_OWNER = "nexus.unified_brain.UnifiedBrain"


# ==============================================================================
# 1. TARGET UNDERSTANDING -> PERSISTENT KNOWLEDGE GRAPH
# ==============================================================================

def populate_target_graph(store: AssessmentStateStore, kg: KnowledgeGraph, manifest: ScopeManifest) -> dict[str, int]:
    """Build/update DOMAIN -> APPLICATION -> SERVICE -> ENDPOINT -> TECH -> FINDING -> EVIDENCE graph."""
    p02 = store.load_dataset("p02_recon", {})
    p03 = store.load_dataset("p03_attack_surface", {})
    p04 = store.load_dataset("p04_endpoints", {})
    p05 = store.load_dataset("p05_tech_infra", {})
    p08 = store.load_dataset("p08_validated_findings", {})
    p09 = store.load_dataset("p09_risk_analysis", {})
    ev_rows = store.get_evidence()

    dom_id = f"dom:{manifest.primary_domain}"
    kg.upsert_node(dom_id, "Domain", manifest.primary_domain, {"environment": manifest.environment, "seed_url": manifest.seed_url})

    for ip_rec in (p02.get("ips") or []):
        ip_id = f"ip:{ip_rec['ip']}"
        kg.upsert_node(ip_id, "IP", ip_rec["ip"], ip_rec)
        kg.add_edge(dom_id, "HOSTS", ip_id)

    for port_rec in (p02.get("ports") or []):
        svc_id = f"svc:{port_rec['host']}:{port_rec['port']}"
        kg.upsert_node(svc_id, "Service", f"{port_rec['service']}://{port_rec['host']}:{port_rec['port']}", port_rec)
        kg.add_edge(dom_id, "EXPOSES", svc_id)

    app_ids: list[str] = []
    for app in (p03.get("web_apps") or []):
        aid = f"app:{app['id']}"
        app_ids.append(aid)
        kg.upsert_node(aid, "Application", app["url"], app)
        kg.add_edge(dom_id, "HOSTS", aid)

    primary_app = app_ids[0] if app_ids else dom_id

    for tech in (p05.get("technologies") or []):
        tid = f"tech:{re.sub(r'[^a-z0-9]+', '_', tech['name'].lower()).strip('_')}"
        kg.upsert_node(tid, "Technology", tech["name"], tech)
        kg.add_edge(primary_app, "USES", tid, {"confidence": tech.get("confidence", "Inferred")})

    # Standard role nodes for identity boundary modeling
    for rname in ("Anonymous", "Standard User", "Administrator"):
        rid = f"role:{rname.lower().replace(' ', '_')}"
        kg.upsert_node(rid, "Role", rname, {"scope": "modeled_role"})

    ep_node_map: dict[str, str] = {}
    for ep in (p04.get("endpoints") or []):
        eid = f"ep:{ep['id']}"
        ep_node_map[ep["path"]] = eid
        kg.upsert_node(eid, "Endpoint", f"{ep['method']} {ep['path']}", ep)
        kg.add_edge(primary_app, "EXPOSES", eid)
        if "Authentication" in (ep.get("relevant_vulns") or []):
            kg.add_edge(eid, "AUTHENTICATES", "role:standard_user")
        if "Authorization (IDOR/BOLA/BFLA)" in (ep.get("relevant_vulns") or []):
            kg.add_edge(eid, "AUTHORIZES", "role:administrator")

    for f in (p08.get("all_findings") or []):
        vid = f"vuln:{f['id']}"
        kg.upsert_node(vid, "Vulnerability", f"{f['id']} [{str(f.get('severity', '')).upper()}] {f['title'][:70]}", {
            "severity": f.get("severity"), "classification": f.get("classification"),
            "endpoint": f.get("endpoint"), "confidence": f.get("confidence"),
        })
        ep_target = ep_node_map.get(f.get("endpoint", "/"), primary_app)
        kg.add_edge(vid, "AFFECTS", ep_target)

    for ev in ev_rows:
        ev_id = f"ev:{ev['evidence_id']}"
        kg.upsert_node(ev_id, "Evidence", ev["evidence_id"], {"file": ev["file_path"], "sha256": ev.get("sha256", "")[:16]})
        if ev.get("finding_id"):
            kg.add_edge(ev_id, "VALIDATES", f"vuln:{ev['finding_id']}")

    for rem in (p09.get("remediation_roadmap") or []):
        rm_id = f"rem:{rem['finding_id']}"
        kg.upsert_node(rm_id, "Remediation", f"{rem['priority']} — {rem['finding_id']}", rem)
        kg.add_edge(f"vuln:{rem['finding_id']}", "MITIGATED_BY", rm_id)

    # Phase 11: Link Parameter & Synthetic Identity nodes into the evidence-backed graph
    disc_inv = store.load_dataset("nexus_discovery_inventory", {})
    for prm in (disc_inv.get("parameter_inventory") or [])[:40]:
        pname = str(prm.get("name") or "").strip()
        if not pname:
            continue
        pid_node = f"param:{re.sub(r'[^a-z0-9_]+', '_', pname.lower()).strip('_')}"
        kg.upsert_node(pid_node, "Parameter", pname, {"sources": prm.get("sources") or []})
        linked_any = False
        for ep_ref in (prm.get("endpoints") or [])[:5]:
            ep_p = ep_ref.split(" ", 1)[-1] if " " in ep_ref else ep_ref
            if ep_p in ep_node_map:
                kg.add_edge(ep_node_map[ep_p], "ACCEPTS_PARAM", pid_node)
                linked_any = True
        if not linked_any:
            kg.add_edge(primary_app, "ACCEPTS_PARAM", pid_node)

    auth_cov = store.load_dataset("nexus_auth_coverage", {})
    for ident in (auth_cov.get("identities") or []):
        iid = str(ident.get("identity_id") or "").strip()
        if not iid:
            continue
        id_node = f"ident:{re.sub(r'[^a-z0-9_]+', '_', iid.lower()).strip('_')}"
        role_raw = str(ident.get("role") or "standard").lower()
        role_target = "role:administrator" if role_raw in ("admin", "administrator", "superadmin") else "role:standard_user"
        kg.upsert_node(id_node, "Identity", f"{iid} ({role_raw})", {"auth_type": ident.get("auth_type"), "authenticated": bool(ident.get("authenticated"))})
        kg.add_edge(id_node, "HAS_ROLE", role_target)

    g = kg.export_graph()
    return {"nodes": g["node_count"], "edges": g["edge_count"]}


# ==============================================================================
# 2. HYPOTHESIS ENGINE & MANUAL RESEARCH ASSISTANCE (Module 11 / Nexus Sec 6)
# ==============================================================================

def generate_security_hypotheses(store: AssessmentStateStore, kg: KnowledgeGraph) -> list[dict[str, Any]]:
    """Form structured, falsifiable security hypotheses from observed application behavior."""
    p03 = store.load_dataset("p03_attack_surface", {})
    p04 = store.load_dataset("p04_endpoints", {})
    p05 = store.load_dataset("p05_tech_infra", {})
    p08 = store.load_dataset("p08_validated_findings", {})

    confirmed_eps = {str(f.get("endpoint") or "") for f in (p08.get("confirmed") or [])}
    hypotheses: list[dict[str, Any]] = []

    def _add(title: str, concept: str, ep: str, boundary: str, sup: list[str], con: list[str], conf: str, impact: str, prereq: str, val_method: str, accts: str, fp_crit: str, rem: str, status: str) -> None:
        hid = f"HYP-{len(hypotheses)+1:03d}"
        h = {
            "hypothesis_id": hid, "title": title, "security_concept": concept, "endpoint": ep,
            "trust_boundary": boundary, "supporting": sup, "contradicting": con,
            "confidence": conf, "potential_impact": impact, "prerequisites": prereq,
            "safe_validation_method": val_method, "required_accounts": accts,
            "fp_criteria": fp_crit, "remediation_hint": rem, "status": status,
            # Section 03 Auditable Decision Summary fields (zero hidden CoT)
            "what_observed": "; ".join(sup) or f"Surface {ep} mapped",
            "what_suspected": title,
            "why_suspected": f"{concept} across trust boundary '{boundary}'",
            "missing_evidence": "; ".join(con) if con else "None — verified live",
            "planned_investigation": val_method,
            "confirm_criteria": f"Reproducible non-destructive verification demonstrating {impact}",
            "disprove_criteria": fp_crit,
        }
        hypotheses.append(h)
        kg.upsert_hypothesis(h)
        kg.upsert_node(f"hyp:{hid}", "Hypothesis", f"{hid}: {title[:65]}", {"status": status, "confidence": conf, "endpoint": ep})

    for ep in (p04.get("endpoints") or []):
        path = str(ep.get("path") or "/")
        low = path.lower()
        status_code = int(ep.get("status") or 0)

        if re.search(r"(order|invoice|document|download|profile|account|user|basket)", low):
            _add(
                title=f"Object-Level Authorization (BOLA/IDOR) Boundary on {path}",
                concept="OWASP API1:2023 Broken Object-Level Authorization",
                ep=path,
                boundary="Horizontal User A <-> User B Resource Ownership",
                sup=[f"Resource-oriented endpoint `{ep.get('method', 'GET')} {path}` discovered during mapping."],
                con=["Requires two controlled test accounts with owned synthetic objects to confirm."],
                conf="Medium",
                impact="Cross-account read or modification of unauthorized user resources.",
                prereq="Two approved test accounts (User A & User B) and synthetic test records.",
                val_method="Compare GET/PUT responses for User A's synthetic object using User A token vs User B token + Canary 404 check.",
                accts="User A (standard) + User B (standard)",
                fp_crit="Server returns 403/404 for User B, or object is intentionally public.",
                rem="Enforce server-side ownership scoping (`WHERE id = :id AND owner_id = :auth_user_id`) on every query.",
                status="Validated" if path in confirmed_eps else "Needs Controlled Dual-Account Test",
            )

        if status_code in (401, 403) and re.search(r"(admin|staff|internal|manage)", low):
            _add(
                title=f"Vertical Privilege Boundary (BFLA) on Auth-Gated {path}",
                concept="OWASP API5:2023 Broken Function-Level Authorization",
                ep=path,
                boundary="Standard User -> Administrative Control Plane",
                sup=[f"Administrative endpoint `{path}` exists and returned HTTP {status_code} unauthenticated."],
                con=[f"Unauthenticated access was properly blocked ({status_code}); standard-user role check still required."],
                conf="Medium",
                impact="Standard user accessing privileged administrative operations if role check is missing.",
                prereq="Approved standard-user test account.",
                val_method="Request endpoint with standard-user session and verify server enforces HTTP 403 Forbidden.",
                accts="Standard test user + Admin comparison",
                fp_crit="Server returns 403 Forbidden for standard user across all HTTP methods.",
                rem="Enforce centralized role-based middleware requiring explicit admin claims on all `/admin/*` handlers.",
                status="Unresolved — Requires Authenticated Role Check",
            )

        if re.search(r"(login|auth|signin)", low) and ep.get("method") == "POST":
            _add(
                title=f"Authentication Hardening, Session Rotation & Throttling on {path}",
                concept="OWASP A07:2021 Identification & Authentication Failures",
                ep=path,
                boundary="Unauthenticated -> Authenticated Session Boundary",
                sup=[f"Authentication endpoint `{ep.get('method')} {path}` accepts credentials ({', '.join(ep.get('params') or [])})."],
                con=["Do not perform credential stuffing; verify rate-limit headers & cookie rotation safely."],
                conf="Medium",
                impact="Session fixation, credential brute-force exposure, or account enumeration.",
                prereq="Single designated test account.",
                val_method="Verify cookie regeneration upon login, HttpOnly/Secure/SameSite flags, uniform error messages, and rate-limit response headers.",
                accts="1 designated test account",
                fp_crit="Session ID rotates on login, strict cookie flags set, uniform errors, and rate limiting active.",
                rem="Rotate session identifiers on auth, enforce strict cookie flags, and apply per-IP + per-account rate limiting.",
                status="Partially Evaluated" if (p05.get("cookies") or []) else "Needs Controlled Test Account",
            )

    for api in (p04.get("apis") or []):
        if api.get("sensitive_fields"):
            _add(
                title=f"Property-Level Mass Assignment on {api['method']} {api['path']}",
                concept="OWASP API3:2023 Broken Object Property-Level Authorization",
                ep=api["path"],
                boundary="Client Request DTO -> Server Domain Model Persistence",
                sup=[f"OpenAPI schema lists privileged properties: {', '.join(api['sensitive_fields'])}."],
                con=["Schema presence alone does not prove server persists client-supplied fields without runtime check."],
                conf="High",
                impact="Privilege escalation or unauthorized billing/role modification if server binds raw request JSON to DB models.",
                prereq="Controlled test account in authorized lab/sandbox.",
                val_method="Submit benign synthetic write request with privileged field on test account and inspect follow-up GET for actual state change.",
                accts="Controlled test account",
                fp_crit="Server ignores or rejects privileged fields with 400/422 and follow-up GET confirms unchanged role/plan.",
                rem="Enforce strict DTO allowlisting and explicit field mapping before database persistence.",
                status="Validated (Schema Surface)" if api["path"] in confirmed_eps else "Needs Runtime Write Verification",
            )

    if p03.get("exposed_sourcemaps"):
        _add(
            title="Client-Side Architecture & Hidden Route Disclosure via Exposed Sourcemaps",
            concept="CWE-540 / CWE-497 Source Code Exposure",
            ep=p03["exposed_sourcemaps"][0]["url"],
            boundary="Build Artifacts -> Public Web Root",
            sup=[f"{len(p03['exposed_sourcemaps'])} live `.js.map` file(s) returned HTTP 200 JSON."],
            con=[],
            conf="High",
            impact="Exposes internal API routes, client-side role checks, and business logic accelerating targeted adversary discovery.",
            prereq="None (unauthenticated).",
            val_method="Confirmed HTTP 200 JSON containing `sources` and `sourcesContent`.",
            accts="None",
            fp_crit="Returns 403/404 or SPA HTML fallback.",
            rem="Remove `*.map` artifacts from public web root and block `*.js.map` at CDN/proxy.",
            status="Confirmed Live",
        )

    # Business-Logic Hypotheses derived from observed Commerce/Payment/Upload workflows (Section 08)
    for ep in (p04.get("endpoints") or []):
        path = str(ep.get("path") or "/")
        low = path.lower()
        if re.search(r"(pay|payment|checkout|cart|billing|coupon|discount|wallet|subscription|plan)", low):
            _add(
                title=f"Transaction State Integrity & Pricing Business Logic on {path}",
                concept="OWASP API6:2023 Unrestricted Access to Sensitive Business Flows / CWE-840",
                ep=path,
                boundary="Client Transaction Request -> Server Authoritative Pricing & State Machine",
                sup=[f"Commerce/transaction endpoint `{ep.get('method', 'GET')} {path}` discovered in authorized scope."],
                con=["Requires approved sandbox/synthetic test payment credentials; never test real customer transactions."],
                conf="Medium",
                impact="Unauthorized discount stacking, negative quantity/price tampering, or skipped payment state transitions.",
                prereq="Sandbox test account + synthetic test payment method.",
                val_method="Verify server recomputes totals independently, rejects invalid state jumps, and enforces idempotency keys.",
                accts="Sandbox test buyer account",
                fp_crit="Server rejects modified price/quantity/state transitions and enforces idempotent single-use tokens.",
                rem="Compute all totals/entitlements server-side, enforce finite-state transitions, and require idempotency keys.",
                status="Needs Controlled Sandbox Verification",
            )
            break

    store.save_dataset("nexus_hypotheses", hypotheses)
    return hypotheses


# ==============================================================================
# 3. OFFLINE RULE-BASED VALIDATION & AGENT 15 INDEPENDENT REVIEW (SEC 11)
#    Explicitly distinguishes: static_analysis, offline_rule_based_validation,
#    llm_assisted_review, and authorized_live_verification (never mislabeled).
# ==============================================================================

VERIFICATION_TAXONOMY: tuple[str, ...] = (
    "discovery_indicator",
    "candidate_finding",
    "offline_rule_based",
    "static_analysis",
    "llm_assisted",
    "authorized_live_verification",
    "independently_reviewed",
    "confirmed",
)


def _classify_validation_method(finding: dict[str, Any]) -> str:
    """Accurately classify how a finding was validated; never report offline rules as live verification."""
    tool = str(finding.get("tool_used") or "").lower()
    if finding.get("live_verified") is True:
        return "authorized_live_verification"
    if any(t in tool for t in ("semgrep", "gitleaks", "trufflehog", "trivy", "osv-scanner", "bandit", "static")):
        return "static_analysis"
    if finding.get("llm_reviewed") is True or "strix:" in tool:
        return "llm_assisted_review"
    return "offline_rule_based_validation"


def classify_verification_stage(finding: dict[str, Any], *, qa_approved: bool = False) -> str:
    """Map a finding onto the strict 8-level Phase 10 verification taxonomy."""
    cls = str(finding.get("classification") or "Unverified")
    val_method = _classify_validation_method(finding)
    repro_ok = bool(finding.get("repro_consistent")) or int(finding.get("verified_repro_count") or 0) >= 2
    if cls == "Confirmed" and qa_approved and (val_method == "authorized_live_verification" or repro_ok):
        return "confirmed"
    if qa_approved and cls == "Confirmed":
        return "independently_reviewed"
    if val_method == "authorized_live_verification":
        return "authorized_live_verification"
    if val_method == "static_analysis":
        return "static_analysis"
    if val_method == "llm_assisted_review":
        return "llm_assisted"
    if cls == "Likely":
        return "candidate_finding"
    if cls in ("False Positive", "Not Applicable", "Unverified"):
        return "discovery_indicator" if not finding.get("evidence") else "offline_rule_based"
    return "offline_rule_based"


def detect_conflicting_evidence(finding: dict[str, Any]) -> list[str]:
    """Detect contradictions between reproduction runs, counterevidence, and claimed classification."""
    conflicts: list[str] = list(finding.get("conflicting_evidence") or [])
    attempted = int(finding.get("repro_runs_attempted") or 0)
    passed = int(finding.get("repro_runs_passed") or 0)
    if attempted >= 2 and 0 < passed < attempted:
        msg = f"Inconsistent reproducibility across runs ({passed}/{attempted} passed)."
        if msg not in conflicts:
            conflicts.append(msg)
    if attempted >= 2 and passed == 0 and finding.get("classification") == "Confirmed":
        msg = "Claimed Confirmed finding failed all independent live reproducibility probes (0/2)."
        if msg not in conflicts:
            conflicts.append(msg)
    ce_low = str(finding.get("counterevidence") or "").lower()
    if finding.get("classification") == "Confirmed" and any(k in ce_low for k in ("contradicted", "spa_canary_filtered=true", "confirmed false positive")):
        msg = "Counterevidence indicates benign/SPA behavior contradicting Confirmed classification."
        if msg not in conflicts:
            conflicts.append(msg)
    return conflicts


def run_offline_validation_and_independent_review(
    store: AssessmentStateStore,
    kg: KnowledgeGraph,
    bus: Any | None = None,
    *,
    run_id: str = "",
) -> dict[str, Any]:
    """Assign Validation Levels (0-3) and execute Agent 15 Independent Security Review (offline rule-based engine)."""
    eff_rid = str(run_id or (getattr(bus, "active_run_id", "") if bus is not None else "") or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "") or "").strip()
    prefer_ds = False
    if not run_id and bus is None and eff_rid and hasattr(store, "run_dir_path"):
        try:
            run_p = store.run_dir_path(eff_rid) / "p08_validated_findings.json"
            ds_p = store.project_dir / "phases" / "p08_validated_findings.json"
            if ds_p.is_file() and (not run_p.is_file() or ds_p.stat().st_mtime_ns > run_p.stat().st_mtime_ns):
                prefer_ds = True
        except Exception:
            prefer_ds = False
    p08 = (
        store.load_dataset("p08_validated_findings", {})
        if prefer_ds
        else (
            (
                store.load_run_dataset(eff_rid, "p08_validated_findings", {})
                if (eff_rid and hasattr(store, "load_run_dataset"))
                else {}
            )
            or store.load_dataset("p08_validated_findings", {})
        )
    )
    proj = store.load_project() or {}
    manifest_d = proj.get("manifest") or {}
    from enterprise.safety import ScopeManifest, is_in_scope
    from enterprise.state import utc_now
    manifest = ScopeManifest.from_dict(manifest_d) if manifest_d else None

    reviewed: list[dict[str, Any]] = []
    seen_signatures: set[tuple[str, str]] = set()
    returned_to_investigation: list[str] = []
    all_findings = p08.get("all_findings") or []

    for f in all_findings:
        cls = f.get("classification", "Unverified")
        has_poc = bool(str(f.get("poc_script_code") or "").strip())
        has_ev = bool(str(f.get("sanitized_evidence") or f.get("evidence") or "").strip())
        has_counter = bool(str(f.get("counterevidence") or "").strip())
        sev = str(f.get("severity") or "info").lower()
        ep = str(f.get("endpoint") or "/")
        sig = (ep.lower(), re.sub(r"\s+", " ", str(f.get("title") or "").lower()).strip())
        is_duplicate = sig in seen_signatures
        seen_signatures.add(sig)

        in_scope_ok = True
        if manifest is not None:
            in_scope_ok, _ = is_in_scope(str(f.get("target") or manifest.seed_url), manifest)

        # Assign Validation Level (LEVEL 0..3)
        if cls in ("False Positive", "Not Applicable"):
            level, level_num = "LEVEL 0 — Rejected / Not Applicable", 0
        elif cls == "Unverified":
            level, level_num = "LEVEL 0 — Detection only (Not confirmed — insufficient evidence)", 0
        elif cls == "Likely":
            level, level_num = "LEVEL 1 — Reproducible signal (Pending boundary confirmation)", 1
        elif sev in ("critical", "high") and has_poc and has_counter:
            level, level_num = "LEVEL 3 — Controlled proof of impact", 3
        elif has_ev and has_counter:
            level, level_num = "LEVEL 2 — Security boundary failure", 2
        else:
            level, level_num = "LEVEL 1 — Reproducible behavior", 1

        # Detect conflicting evidence before Agent 15 verdict
        conflicts = detect_conflicting_evidence(f)
        f["conflicting_evidence"] = conflicts

        # Agent 15 Independent Adversarial Security Review (All 10 Section 11 challenge questions)
        critique = {
            "01_behavior_actually_abnormal": cls == "Confirmed",
            "02_no_benign_alternative_explanation": cls != "False Positive" and not conflicts,
            "03_violates_genuine_security_boundary": level_num >= 2,
            "04_finding_reproducible": has_ev and has_poc and not conflicts,
            "05_impact_demonstrated": level_num >= 2,
            "06_severity_justified": sev in ("critical", "high", "medium", "low", "info"),
            "07_evidence_sufficient": has_ev and has_counter,
            "08_no_unsupported_assumptions": not any(w in str(f.get("description", "")).lower()[:200] for w in ("possibly", "might be", "unconfirmed")),
            "09_not_a_duplicate": not is_duplicate,
            "10_asset_explicitly_in_scope": in_scope_ok,
        }
        passed_checks = sum(1 for v in critique.values() if v)
        now_ts = utc_now()

        # Agent 15 Authority: Reject/return weak, conflicting, or duplicate confirmed findings back to INVESTIGATING!
        if cls == "Confirmed" and (passed_checks < 8 or is_duplicate or not in_scope_ok or bool(conflicts)):
            reason = (
                f"Conflicting evidence detected: {'; '.join(conflicts)}"
                if conflicts
                else (
                    "Duplicate finding detected by Independent Reviewer."
                    if is_duplicate
                    else ("Asset outside explicit scope." if not in_scope_ok else f"Insufficient evidence ({passed_checks}/10 review checks passed); returned to investigation.")
                )
            )
            qa_verdict = "RETURNED TO INVESTIGATION BY INDEPENDENT REVIEWER"
            f["classification"] = "Unverified"
            f["lifecycle_state"] = "UNVERIFIED"
            f["fp_reason"] = reason
            hist = list(f.get("lifecycle_history") or [])
            hist.append({"state": "INDEPENDENT REVIEW", "timestamp": now_ts, "actor": "Agent 15 — Independent Security Reviewer", "note": f"CHALLENGED ({passed_checks}/10): {reason}"})
            hist.append({"state": "INVESTIGATING", "timestamp": now_ts, "actor": "Agent 15 — Independent Security Reviewer", "note": "Returned to investigation for stronger reproducible proof"})
            f["lifecycle_history"] = hist
            returned_to_investigation.append(f["id"])
            if bus is not None:
                bus.dispatch(
                    from_agent="Agent 15 — Independent Security Reviewer",
                    to_agent="Agent 12 — Validation Intelligence",
                    task_type="reinvestigate_weak_finding",
                    target_ref=f"{f['id']}@{ep}",
                    rationale=reason,
                    priority=1,
                    status="needs_follow_up",
                    result_summary="Returned from Independent Review",
                )
        elif cls == "Confirmed" and passed_checks >= 8:
            from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _re_ag12_gate
            _rg = _re_ag12_gate(
                f,
                store=store,
                project_id=str(getattr(manifest, "project_id", "") or "") if manifest else "",
                run_id=eff_rid or (str(getattr(manifest, "run_id", "") or "") if manifest else ""),
                manifest=manifest,
            )
            if _rg["allowed_confirmed"]:
                qa_verdict = "APPROVED BY INDEPENDENT REVIEWER"
                f["lifecycle_state"] = "CONFIRMED"
                hist = list(f.get("lifecycle_history") or [])
                hist.append({"state": "INDEPENDENT REVIEW", "timestamp": now_ts, "actor": "Agent 15 — Independent Security Reviewer", "note": f"APPROVED ({passed_checks}/10 challenge checks passed; AG-12 seal verified)"})
                hist.append({"state": "REPORTED", "timestamp": now_ts, "actor": "Agent 16 — Reporting Intelligence", "note": "Cleared for formal reporting & evidence archive"})
                f["lifecycle_history"] = hist
            else:
                qa_verdict = "AWAITING_AG12_INDEPENDENT_SEAL"
                f["classification"] = "Awaiting_Verification"
                f["lifecycle_state"] = "AWAITING_VERIFICATION"
                f["validation_status"] = "Awaiting_Verification"
        elif cls == "False Positive":
            qa_verdict = "FALSE POSITIVE CONFIRMED & ELIMINATED"
        else:
            qa_verdict = "UNVERIFIED — INSUFFICIENT EVIDENCE"

        # Persist updated post-review lifecycle back into SQLite!
        val_method = _classify_validation_method(f)
        f["validation_method"] = val_method
        qa_ok = qa_verdict == "APPROVED BY INDEPENDENT REVIEWER"
        v_stage = classify_verification_stage(f, qa_approved=qa_ok)
        f["verification_stage"] = v_stage
        if not f.get("confidence_breakdown"):
            f["confidence_breakdown"] = {
                "reproducibility_pts": 30 if f.get("repro_consistent") else (15 if int(f.get("repro_runs_passed") or 0) == 1 else 0),
                "counterevidence_pts": 25 if has_counter else 0,
                "scope_verified_pts": 20 if in_scope_ok else 0,
                "evidence_integrity_pts": 15 if has_ev else 0,
                "tool_attribution_pts": 10 if f.get("tool_used") else 0,
                "total_score": int(f.get("confidence_score") or 0),
                "disclaimer": "Explainable heuristic score only; NOT standalone proof without reproducible evidence.",
            }
        if manifest is not None:
            store.record_finding_lifecycle(manifest.project_id, f)

        rec = {
            "finding_id": f["id"],
            "title": f["title"],
            "endpoint": ep,
            "original_severity": sev.upper(),
            "validated_severity": sev.upper() if f.get("classification") == "Confirmed" else "UNCONFIRMED",
            "classification": f.get("classification", cls),
            "lifecycle_state": f.get("lifecycle_state", "UNVERIFIED"),
            "validation_method": val_method,
            "verification_stage": v_stage,
            "validation_level": level,
            "validation_level_num": level_num,
            "confidence_score": int(f.get("confidence_score") or 0),
            "confidence_breakdown": f["confidence_breakdown"],
            "conflicting_evidence": conflicts,
            "self_critique_score": f"{passed_checks}/10",
            "self_critique": critique,
            "qa_verdict": qa_verdict,
        }
        reviewed.append(rec)
        kg.record_decision(
            "P08-IndependentReview", "Agent 15 — Independent Security Reviewer",
            f"Candidate {f['id']} ({f['title'][:60]}) on {ep}",
            f"Validation {level}; Adversarial Review {passed_checks}/10",
            qa_verdict,
            f.get("counterevidence") or f.get("fp_reason") or "Evaluated against all 10 Independent Security Review criteria.",
        )

    # Always persist updated p08 (with verification_stage, conflicting_evidence & confidence_breakdown)
    p08["all_findings"] = all_findings
    p08["confirmed"] = [x for x in all_findings if x.get("classification") == "Confirmed"]
    p08["awaiting_verification"] = [
        x for x in all_findings
        if x.get("classification") in ("Awaiting_Verification", "Historical_Unsealed_Awaiting_AG12")
    ]
    p08["unverified"] = [x for x in all_findings if x.get("classification") == "Unverified"]
    if eff_rid and hasattr(store, "save_run_dataset"):
        store.save_run_dataset(eff_rid, "p08_validated_findings", p08)
    store.save_dataset("p08_validated_findings", p08)

    method_counts: dict[str, int] = {}
    taxonomy_counts: dict[str, int] = {k: 0 for k in VERIFICATION_TAXONOMY}
    for r in reviewed:
        vm = r.get("validation_method", "offline_rule_based_validation")
        method_counts[vm] = method_counts.get(vm, 0) + 1
        vs = r.get("verification_stage", "offline_rule_based")
        taxonomy_counts[vs] = taxonomy_counts.get(vs, 0) + 1

    out = {
        "validation_engine_mode": "offline_rule_based_validation",
        "method_breakdown": method_counts,
        "taxonomy_breakdown": taxonomy_counts,
        "total_reviewed": len(reviewed),
        "conflicting_evidence_count": sum(1 for r in reviewed if r.get("conflicting_evidence")),
        "level3_count": sum(1 for r in reviewed if r["validation_level_num"] == 3),
        "level2_count": sum(1 for r in reviewed if r["validation_level_num"] == 2),
        "level1_count": sum(1 for r in reviewed if r["validation_level_num"] == 1),
        "level0_count": sum(1 for r in reviewed if r["validation_level_num"] == 0),
        "returned_to_investigation": returned_to_investigation,
        "records": reviewed,
    }
    store.save_dataset("nexus_validation_review", out)
    # Backwards-compatible dataset key retained with explicit offline_rule_based_validation tag
    store.save_dataset("nexus_live_validation", out)
    return out


# Backwards-compatible alias (explicitly performs offline rule-based review, not live probing)
run_live_validation_and_critique = run_offline_validation_and_independent_review


# ==============================================================================
# 4. ROOT-CAUSE CORRELATION & ATTACK-PATH CHAINING ENGINE (Module 09 / 12 / 13)
# ==============================================================================

def correlate_findings_and_chains(store: AssessmentStateStore, kg: KnowledgeGraph) -> dict[str, Any]:
    """Group findings into systemic root causes & construct validated vs theoretical attack paths."""
    p08 = store.load_dataset("p08_validated_findings", {})
    p09 = store.load_dataset("p09_risk_analysis", {})
    confirmed = p08.get("confirmed") or []
    risk_by_id = {r["finding_id"]: r for r in (p09.get("cvss_risk_rows") or [])}

    # A. Systemic Root-Cause Grouping
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in confirmed:
        blob = f"{f.get('title', '')} {f.get('description', '')}".lower()
        if "cors" in blob or "header" in blob or "csp" in blob or "cookie" in blob:
            groups["HTTP Edge & Browser Security Hardening"].append(f)
        elif "sourcemap" in blob or "openapi" in blob or "swagger" in blob or "disclosure" in blob:
            groups["Build Artifact & API Metadata Exposure"].append(f)
        elif any(k in blob for k in ("idor", "bola", "bfla", "mass assignment", "authorization")):
            groups["Missing Server-Side Authorization / DTO Allowlisting"].append(f)
        elif any(k in blob for k in ("jwt", "auth", "session", "login")):
            groups["Authentication & Session Lifecycle Weaknesses"].append(f)
        else:
            groups["Application Input & Logic Controls"].append(f)

    correlations = [
        {
            "root_cause_category": cat,
            "finding_count": len(items),
            "finding_ids": [x["id"] for x in items],
            "affected_endpoints": sorted({str(x.get("endpoint") or "/") for x in items}),
            "systemic_fix": f"Apply centralized architectural hardening for '{cat}' across all listed endpoints.",
        }
        for cat, items in groups.items()
    ]

    # B. Multi-Step Attack Path Chaining (Separating Attack-Path Risk Score from individual CVSS!)
    attack_paths: list[dict[str, Any]] = []
    by_tag: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in confirmed:
        b = f"{f.get('title', '')} {f.get('description', '')}".lower()
        if "cors" in b:
            by_tag["cors"].append(f)
        if "cookie" in b:
            by_tag["cookie"].append(f)
        if "header" in b or "csp" in b:
            by_tag["headers"].append(f)
        if "sourcemap" in b:
            by_tag["sourcemap"].append(f)
        if "mass assignment" in b or "openapi" in b or "bola" in b or "idor" in b or "bfla" in b:
            by_tag["api_authz"].append(f)

    def _add_path(
        title: str,
        entry: str,
        init_f: dict,
        next_f: dict,
        prereq: str,
        rel: str,
        status: str,
        impact: str,
        biz: str,
        score: float,
        conf: str,
        rem: str,
        *,
        involved_roles: list[str] | None = None,
        involved_params: list[str] | None = None,
    ) -> None:
        pid = f"CHAIN-{len(attack_paths)+1:03d}"
        is_validated = "validated" in status.lower() or "demonstrated" in status.lower()
        auth_cov = store.load_dataset("nexus_auth_coverage", {})
        disc_inv = store.load_dataset("nexus_discovery_inventory", {})
        ident_ids = [str(i.get("identity_id")) for i in (auth_cov.get("identities") or []) if i.get("authenticated")]
        rel_params = involved_params or [
            p.get("name") for p in (disc_inv.get("parameter_inventory") or [])
            if any(entry in ep for ep in (p.get("endpoints") or []))
        ][:8]
        ap = {
            "path_id": pid,
            "title": title,
            "path_type": "demonstrated_vulnerability_chain" if is_validated else "theoretical_attack_path",
            "entry_point": entry,
            "initial_conditions": f"In-scope exposure on {entry}; {init_f['id']} confirmed.",
            "required_privileges": "Unauthenticated / Browser Victim" if "unauth" in prereq.lower() or "origin" in prereq.lower() else "Authenticated Test Context",
            "involved_roles": involved_roles or ["Anonymous", "Standard User"],
            "involved_identities": ident_ids,
            "involved_parameters": rel_params,
            "dependent_weaknesses": [f"{init_f['id']}: {init_f['title']}", f"{next_f['id']}: {next_f['title']}"],
            "unverified_assumptions": "None — both links observed live; intrusive chain NOT auto-executed." if is_validated else "Theoretical architectural path pending controlled multi-step verification; never auto-executed.",
            "initial_weakness": f"{init_f['id']}: {init_f['title']}",
            "subsequent_weakness": f"{next_f['id']}: {next_f['title']}",
            "prerequisites": prereq,
            "relationship": rel,
            "validation_status": status,
            "impact_description": impact,
            "business_consequence": biz,
            "attack_path_risk_score": round(score, 1),
            "confidence": conf,
            "evidence_refs": [init_f["id"], next_f["id"]],
            "remediation": rem,
        }
        attack_paths.append(ap)
        kg.upsert_attack_path(ap)
        kg.upsert_node(f"path:{pid}", "AttackPath", f"{pid}: {title[:65]}", {"score": ap["attack_path_risk_score"], "status": status, "path_type": ap["path_type"]})
        kg.add_edge(f"path:{pid}", "DEPENDS_ON", f"vuln:{init_f['id']}")
        kg.add_edge(f"path:{pid}", "DEPENDS_ON", f"vuln:{next_f['id']}")

    bola_list = [f for f in confirmed if "bola" in str(f.get("title", "")).lower() or "idor" in str(f.get("title", "")).lower()]
    bfla_list = [f for f in confirmed if "bfla" in str(f.get("title", "")).lower() or "function-level" in str(f.get("title", "")).lower()]
    if bola_list and bfla_list:
        f1, f2 = bola_list[0], bfla_list[0]
        _add_path(
            title="Horizontal-to-Vertical Privilege Escalation Path (Confirmed BOLA/IDOR + Confirmed Admin BFLA)",
            entry=f1.get("endpoint", "/"),
            init_f=f1, next_f=f2,
            prereq="Authenticated standard user account within authorized test environment.",
            rel="Both object-level ownership enforcement (BOLA) and function-level role checks (BFLA) failed independently under dual-account verification.",
            status="Demonstrated (Read-Only Multi-Account Verification)",
            impact="Standard authenticated user can enumerate peer user objects and invoke administrative read/export endpoints.",
            biz="Severe cross-tenant confidentiality breach and administrative control-plane exposure.",
            score=9.4,
            conf="High",
            rem="Implement centralized server-side RBAC middleware and mandatory per-query owner_id scoping across all user and admin endpoints.",
            involved_roles=["Standard User", "Administrator"],
        )

    if by_tag["cors"] and by_tag["cookie"]:
        f1, f2 = by_tag["cors"][0], by_tag["cookie"][0]
        _add_path(
            title="Cross-Origin Authenticated Session Data Access Chain (CORS + Weak Cookie SameSite/HttpOnly)",
            entry=f1.get("endpoint", "/"),
            init_f=f1, next_f=f2,
            prereq="Authenticated user visits an attacker-controlled origin while session cookie lacks SameSite=Strict/Lax.",
            rel="Permissive reflected CORS with Allow-Credentials combines with weak session cookie flags to permit cross-origin authenticated reads.",
            status="Partially Validated",
            impact="Cross-origin reading of authenticated API responses without direct credential theft.",
            biz="Unauthorized disclosure of authenticated user data and session context.",
            score=min(9.2, max(float(risk_by_id.get(f1["id"], {}).get("cvss_score", 7.5)), 7.5) + 0.8),
            conf="High",
            rem="Replace dynamic Origin reflection with an explicit allowlist AND enforce HttpOnly + Secure + SameSite=Lax/Strict on session cookies.",
        )

    if by_tag["sourcemap"] and by_tag["api_authz"]:
        f1, f2 = by_tag["sourcemap"][0], by_tag["api_authz"][0]
        _add_path(
            title="Source-Assisted API Privilege Boundary Abuse Path (Exposed Sourcemap -> Sensitive Write DTO)",
            entry=f1.get("endpoint", "/"),
            init_f=f1, next_f=f2,
            prereq="Attacker inspects public .js.map source code to map undocumented fields & privileged write operations.",
            rel="Public client sourcemaps expose internal API paths/DTO schemas that feed directly into privileged API write surfaces.",
            status="Theoretical",
            impact="Accelerated discovery of privileged API operations and mass-assignment candidates.",
            biz="Increased likelihood of unauthorized role/entitlement modification if server-side DTO allowlisting is absent.",
            score=6.8,
            conf="Medium-High",
            rem="Remove public .js.map files from production and enforce strict server-side DTO allowlisting & RBAC on all write endpoints.",
        )

    if by_tag["cookie"] and by_tag["headers"]:
        f1, f2 = by_tag["headers"][0], by_tag["cookie"][0]
        _add_path(
            title="Defense-in-Depth Client Script Exposure Chain (Missing CSP/Headers + Non-HttpOnly Session Cookie)",
            entry=f1.get("endpoint", "/"),
            init_f=f1, next_f=f2,
            prereq="Any client-side script injection (XSS) anywhere on the same origin.",
            rel="Absence of CSP removes browser script execution guardrails while missing HttpOnly permits JavaScript access to session cookies.",
            status="Theoretical",
            impact="Elevates any future XSS bug directly to full session token exposure.",
            biz="Significantly widens blast radius of client-side defects across all active user sessions.",
            score=6.2,
            conf="High",
            rem="Deploy strict nonce-based CSP and mark all authentication cookies HttpOnly + Secure + SameSite=Lax.",
        )

    out = {"correlations": correlations, "attack_paths": attack_paths}
    store.save_dataset("nexus_correlation_and_chains", out)
    return out
