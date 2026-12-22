#!/usr/bin/env python3
"""
STRIX Application Understanding & Business Logic Intelligence Engine.

Builds a living, evidence-grounded model of the target application:
  - Application components & endpoint functional meaning (not just URL existence)
  - User journeys & multi-step business workflows (auth, account lifecycle, transactions,
    uploads, administrative approvals, entitlements)
  - Trust boundaries, data ownership, role matrices & external integrations
  - Explicit uncertainty records whenever behavior is not directly observable (never fabricated)
"""

from __future__ import annotations

import re
from typing import Any

from enterprise.safety import ScopeManifest
from enterprise.state import AssessmentStateStore

from .knowledge_graph import KnowledgeGraph


def build_trust_boundaries(endpoints: list[dict[str, Any]], *, has_apis: bool = False) -> list[dict[str, Any]]:
    """Single authoritative trust-boundary summary shared by app_model & UnifiedBrain."""
    non_public = 0
    ownership_or_admin = 0
    tenant_count = 0
    for ep in endpoints:
        ac = str(ep.get("access_class") or "").lower()
        p = str(ep.get("url_path") or ep.get("path") or "").lower()
        if ac and ac != "public":
            non_public += 1
        elif not ac and not any(pub in p for pub in ("/health", "/status", "/products/search")):
            non_public += 1
        if ac in ("administrative", "privileged", "user_specific") or any(k in p for k in ("/admin", "/user", "/order", "/account", "/tenant", "/org")):
            ownership_or_admin += 1
        if any(k in p for k in ("/tenant", "/org", "/workspace")):
            tenant_count += 1
    boundaries = [
        {"boundary_id": "TB-01", "name": "External Client <-> Edge/Reverse Proxy", "controls": "TLS, HSTS, CSP, CORS allowlist, Rate Limiting", "endpoints_count": len(endpoints)},
        {"boundary_id": "TB-02", "name": "Unauthenticated <-> Authenticated Application Layer", "controls": "Session cookies (HttpOnly/Secure/SameSite), JWT signature/claims, MFA", "endpoints_count": non_public},
        {"boundary_id": "TB-03", "name": "User Role <-> Tenant/Object Ownership & Admin Plane", "controls": "Server-side RBAC/ABAC, DTO allowlisting, owner_id/tenant_id query scoping", "endpoints_count": ownership_or_admin},
    ]
    if tenant_count > 0:
        boundaries.append({"boundary_id": "TB-05", "name": "Multi-Tenant Isolation Boundary", "controls": "Strict tenant_id binding from verified principal session (never client-supplied path/body)", "endpoints_count": tenant_count})
    if has_apis:
        boundaries.append({"boundary_id": "TB-04", "name": "Client/Partner <-> API Schema & Backend Domain Models", "controls": "OpenAPI auth enforcement, mass-assignment prevention, schema validation", "endpoints_count": len(endpoints)})
    return boundaries


def _infer_endpoint_purpose(path: str, method: str, params: list[str]) -> tuple[str, str, str]:
    """Return (component, functional_purpose, business_criticality) grounded in observed route semantics."""
    low = path.lower()
    if re.search(r"(login|signin|oauth|sso|token|auth|session|logout|reset|register|signup|mfa|2fa|recovery)", low):
        return ("Identity & Session Subsystem", "Authenticates users, issues/rotates sessions, or manages account credentials", "Critical")
    if re.search(r"(pay|payment|payout|checkout|cart|billing|coupon|voucher|discount|wallet|invoice|subscription|plan|order|refund)", low):
        return ("Commerce & Transaction Engine", "Handles financial workflows, pricing, discounts, entitlements, or order state transitions", "Critical")
    if re.search(r"(admin|staff|manage|console|internal|audit|approval|moderate|superuser)", low):
        return ("Administrative Control Plane", "Executes privileged administrative, approval, or configuration actions", "Critical")
    if re.search(r"(webhook|callback|hook|notify|notification|ipn)", low):
        return ("Webhooks & Integration Plane", "Processes external callbacks, notifications, or outbound event integrations", "High")
    if re.search(r"(job|jobs|queue|worker|cron|schedule|async|batch|pipeline)", low):
        return ("Asynchronous Jobs & Queue Engine", "Schedules or processes deferred background tasks and state-changing jobs", "High")
    if re.search(r"(upload|attachment|avatar|media|import|export|download|file|document)", low):
        return ("File & Document Handling", "Accepts, transforms, stores, or serves user-supplied files or exports", "High")
    if re.search(r"(graphql|/api/|/v[1-9]/|/rest/|openapi|swagger|soap|grpc|/ws/)", low):
        return ("Application API Layer", "Exposes structured data operations and business mutations to web/mobile/partner clients", "High")
    if re.search(r"(user|profile|account|member|tenant|org|workspace|project|team|invite)", low):
        return ("Account & Multi-Tenant Management", "Manages user identities, profile properties, invitations, or tenant data ownership", "High")
    if re.search(r"(search|filter|sort|report|analytics)", low):
        return ("Search & Reporting Surface", "Queries, filters, or exports structured datasets across application records", "Medium")
    return ("Web Presentation & Public Surface", f"Serves application UI or resource via {method} ({len(params)} params)", "Medium")


def build_structured_workflows(
    enriched_endpoints: list[dict[str, Any]],
    producer_consumer_flows: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """
    Build a structured 9-question business-logic workflow model strictly from observed endpoints
    and producer->consumer data flows (zero fabricated routes or assumptions).
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    for ep in enriched_endpoints or []:
        wf = str(ep.get("workflow_group") or "web_general")
        fam = str(ep.get("resource_family") or "/")
        # Use concrete resource_family when workflow_group is generic so custom domain workflows are modeled too
        gkey = fam if wf in ("web_general", "api_general") and fam not in ("/", "") else wf
        groups.setdefault(gkey, []).append(ep)

    flows_by_prod: dict[str, list[dict[str, Any]]] = {}
    for fl in producer_consumer_flows or []:
        flows_by_prod.setdefault(str(fl.get("producer_path") or ""), []).append(fl)

    structured: list[dict[str, Any]] = []
    for gkey, eps in sorted(groups.items()):
        if not eps:
            continue
        muts = [e for e in eps if str(e.get("http_method") or "GET").upper() in ("POST", "PUT", "PATCH", "DELETE")]
        reads = [e for e in eps if str(e.get("http_method") or "GET").upper() in ("GET", "HEAD")]
        if len(eps) < 2 and not muts and gkey in ("web_general", "api_general", "/"):
            continue

        has_admin = any(e.get("access_class") in ("administrative", "privileged") for e in eps)
        has_tenant = any(e.get("tenant_scoped") for e in eps)
        has_owner = any(e.get("access_class") == "user_specific" or (e.get("identifiers") or {}).get("has_identifier") for e in eps)
        has_unauth = any(e.get("authn_state") == "anonymous_allowed" for e in eps)

        actors: list[str] = []
        if has_unauth:
            actors.append("Anonymous / Public Client (observed)")
        if has_owner or not has_unauth:
            actors.append("Authenticated Resource Owner")
        if has_tenant:
            actors.append("Tenant / Organization Member")
        if has_admin:
            actors.append("Privileged / Administrative Role")

        ep_paths = {str(e.get("url_path") or "") for e in eps}
        downstream: list[str] = []
        for p in ep_paths:
            for fl in flows_by_prod.get(p, []):
                c_ep = str(fl.get("consumer_endpoint") or "")
                if c_ep and c_ep not in downstream:
                    downstream.append(c_ep)

        objects_mutated = sorted({
            str(e.get("resource_family") or e.get("url_path") or "")
            for e in muts
        })[:8]

        prereqs: list[str] = []
        if any(e.get("authn_state") == "required" for e in eps):
            prereqs.append("Valid authenticated session / Bearer principal")
        if has_tenant:
            prereqs.append("Verified tenant/organization membership matching target scope")
        if len(muts) >= 2:
            prereqs.append("Ordered prior workflow stage completion before final mutation/approval")
        if not prereqs:
            prereqs.append("In-scope request parameters / valid resource identifier")

        ordering_risks: list[str] = []
        if len(muts) >= 2:
            ordering_risks.append("Step-skipping or out-of-order state transition between mutating routes")
        if any(re.search(r"(coupon|voucher|credit|payout|refund|approve|redeem|transfer)", str(e.get("url_path") or ""), re.I) for e in muts):
            ordering_risks.append("Replay / duplicate submission / concurrent race condition on value-bearing state transition")
        if not ordering_risks and muts:
            ordering_risks.append("Repeated mutation idempotency and interrupted partial-state consistency")

        cross_principal: list[str] = []
        if has_owner:
            cross_principal.append("Horizontal isolation: User A accessing/mutating User B object IDs")
        if has_tenant:
            cross_principal.append("Cross-tenant boundary: Tenant A principal supplying Tenant B slug/ID")
        if has_admin:
            cross_principal.append("Vertical escalation: Standard User invoking administrative/approval routes")
        if not cross_principal:
            cross_principal.append("Unauthenticated vs authenticated differential response comparison")

        assumptions: list[str] = [
            f"Server validates caller authorization on every mutating route ({len(muts)} observed) independently of client workflow UI.",
        ]
        if downstream:
            assumptions.append(f"Data exposed by this workflow cannot be replayed across trust boundaries into downstream consumer(s): {', '.join(downstream[:3])}.")
        if has_tenant or has_owner:
            assumptions.append("Object/tenant ownership is derived from verified server session rather than client-supplied path/body identifiers.")

        structured.append({
            "workflow_id": f"SWF-{len(structured)+1:02d}",
            "workflow_key": gkey,
            "name": gkey.replace("_", " ").strip("/").title() or "Application Workflow",
            "endpoints": [f"{e['http_method']} {e['url_path']}" for e in eps[:15]],
            "read_count": len(reads),
            "mutation_count": len(muts),
            "allowed_actors": actors,
            "prerequisites": prereqs,
            "state_changes": [f"{e['http_method']} {e['url_path']}" for e in muts[:10]],
            "objects_mutated": objects_mutated,
            "downstream_consumers": downstream[:8],
            "required_authz": "Server-side RBAC + tenant/owner scoping" if (has_admin or has_tenant) else ("Object owner verification" if has_owner else "Baseline access control"),
            "ordering_and_replay_risks": ordering_risks,
            "cross_principal_checks": cross_principal,
            "testable_assumptions": assumptions,
        })
    return structured[:24]


def build_application_model(
    store: AssessmentStateStore,
    kg: KnowledgeGraph,
    manifest: ScopeManifest,
) -> dict[str, Any]:
    """Synthesize living Application Architecture Map & Business Logic Model strictly from observed datasets."""
    p02 = store.load_dataset("p02_recon", {})
    p03 = store.load_dataset("p03_attack_surface", {})
    p04 = store.load_dataset("p04_endpoints", {})
    p05 = store.load_dataset("p05_tech_infra", {})

    endpoints = p04.get("endpoints") or []
    apis = p04.get("apis") or []
    assets = p03.get("assets") or []
    techs = p05.get("technologies") or []

    components_map: dict[str, dict[str, Any]] = {}
    endpoint_semantics: list[dict[str, Any]] = []
    uncertainties: list[dict[str, Any]] = []

    for ep in endpoints:
        path = str(ep.get("path") or "/")
        method = str(ep.get("method") or "GET").upper()
        params = list(ep.get("params") or [])
        status = int(ep.get("status") or 0)
        comp, purpose, crit = _infer_endpoint_purpose(path, method, params)

        endpoint_semantics.append({
            "endpoint_id": ep.get("id", ""),
            "method": method,
            "path": path,
            "component": comp,
            "purpose": purpose,
            "criticality": crit,
            "auth_boundary": ep.get("auth_boundary", "Unknown"),
            "observed_status": status,
        })

        c_rec = components_map.setdefault(
            comp,
            {"component": comp, "criticality": crit, "endpoints": [], "data_ownership": "Verify per-role", "trust_boundary": ""},
        )
        c_rec["endpoints"].append(f"{method} {path}")
        if status in (0, 401, 403):
            uncertainties.append({
                "surface": f"{method} {path}",
                "component": comp,
                "reason": f"Returned HTTP {status} during unauthenticated mapping; internal state transitions require authorized test accounts.",
            })

    # Derive observed multi-step business workflows (only when matching routes actually exist!)
    all_paths = [str(e.get("path") or "").lower() for e in endpoints]
    workflows: list[dict[str, Any]] = []

    def _matching(rx: str) -> list[str]:
        return sorted({str(e.get("path") or "") for e in endpoints if re.search(rx, str(e.get("path") or ""), re.I)})[:10]

    auth_eps = _matching(r"(login|signin|auth|register|signup|reset|oauth|session)")
    if auth_eps:
        workflows.append({
            "workflow_id": f"WF-{len(workflows)+1:02d}",
            "name": "Account & Identity Lifecycle",
            "endpoints": auth_eps,
            "intended_business_rule": "Credentials validated server-side, sessions rotated on privilege change, cookies hardened (HttpOnly/Secure/SameSite), lockout/rate-limit enforced.",
            "state_transitions": "Anonymous -> Authenticating -> Authenticated Session -> Logout/Revoked",
            "key_business_logic_checks": [
                "Session identifier rotation on authentication",
                "Password reset / invitation token single-use & expiry",
                "Account state enforcement (disabled/unverified accounts blocked)",
            ],
            "test_account_requirement": "Approved synthetic test account(s); never test real user accounts.",
        })

    biz_eps = _matching(r"(pay|payment|checkout|cart|billing|coupon|discount|wallet|invoice|subscription|plan|order)")
    if biz_eps:
        workflows.append({
            "workflow_id": f"WF-{len(workflows)+1:02d}",
            "name": "Transaction, Pricing & Entitlement Integrity (Sandbox Only)",
            "endpoints": biz_eps,
            "intended_business_rule": "Server computes authoritative prices, discounts, quantities, and entitlements; duplicate submissions are idempotent; payment state transitions cannot be skipped.",
            "state_transitions": "Cart/Draft -> Priced -> Payment Pending -> Paid/Verified -> Fulfilled/Entitled",
            "key_business_logic_checks": [
                "Client-supplied price, quantity, discount, or currency tampering rejected server-side",
                "Step-skipping (draft directly to fulfilled) blocked by server state machine",
                "Coupon/promo replay and concurrent duplicate-operation race protection",
                "Entitlement revocation upon refund/cancellation",
            ],
            "test_account_requirement": "STRICTLY sandbox/synthetic test payment credentials; NEVER manipulate real funds.",
        })

    role_eps = _matching(r"(admin|staff|manage|role|tenant|org|profile|account|user|approval)")
    if role_eps:
        workflows.append({
            "workflow_id": f"WF-{len(workflows)+1:02d}",
            "name": "Role Transition, Approval & Resource Ownership",
            "endpoints": role_eps,
            "intended_business_rule": "Every resource read/write enforces owner_id/tenant_id scoping; role elevations and administrative approvals require server-verified privileged roles.",
            "state_transitions": "Standard User -> Resource Owner Check -> Admin/Approver Gate",
            "key_business_logic_checks": [
                "Horizontal isolation (User A cannot access/modify User B objects)",
                "Vertical privilege separation (Standard User blocked from Admin actions)",
                "Mass-assignment / privileged DTO property protection (role, isAdmin, tenant_id)",
            ],
            "test_account_requirement": "Dual controlled synthetic test accounts (User A, User B, plus Admin reference).",
        })

    upload_eps = _matching(r"(upload|attachment|avatar|media|import|file)")
    if upload_eps:
        workflows.append({
            "workflow_id": f"WF-{len(workflows)+1:02d}",
            "name": "File Upload & Processing Lifecycle",
            "endpoints": upload_eps,
            "intended_business_rule": "Uploaded files validated by magic bytes/extension allowlist, renamed safely, stored outside executable web root, and isolated per owner.",
            "state_transitions": "Upload Request -> Validation/Scan -> Isolated Storage -> Controlled Download",
            "key_business_logic_checks": [
                "Content-Type/extension spoofing & path traversal filename sanitization",
                "Cross-user uploaded file access control",
                "Storage quota and size-limit enforcement",
            ],
            "test_account_requirement": "Benign synthetic test files only (e.g., harmless text/PNG); no active malware.",
        })

    # Trust boundaries observed (single authoritative builder shared with UnifiedBrain)
    trust_boundaries = build_trust_boundaries(endpoints, has_apis=bool(apis))

    # External / third-party integrations observed (strictly out-of-scope, documented for awareness only)
    ext_integrations = sorted({
        str(r.get("value") or "")
        for r in (p02.get("passive") or [])
        if str(r.get("in_scope", "")).lower() in ("false", "no")
    })[:20]

    # Populate Application Architecture nodes into Knowledge Graph
    for wf in workflows:
        wid = f"res:workflow:{wf['workflow_id']}"
        kg.upsert_node(wid, "Resource", f"{wf['workflow_id']}: {wf['name']}", {"state_transitions": wf["state_transitions"], "endpoints": wf["endpoints"]})
    for tb in trust_boundaries:
        tbid = f"res:boundary:{tb['boundary_id']}"
        kg.upsert_node(tbid, "Resource", f"{tb['boundary_id']}: {tb['name']}", tb)

    model = {
        "project_id": manifest.project_id,
        "primary_domain": manifest.primary_domain,
        "environment": manifest.environment,
        "components": list(components_map.values()),
        "endpoint_semantics": endpoint_semantics,
        "workflows": workflows,
        "trust_boundaries": trust_boundaries,
        "roles_modeled": ["Anonymous", "Standard User", "Tenant Member", "Administrator"],
        "technologies_observed": [{"name": t.get("name"), "category": t.get("category"), "confidence": t.get("confidence")} for t in techs],
        "external_integrations_excluded": ext_integrations,
        "recorded_uncertainties": uncertainties,
    }
    store.save_dataset("nexus_app_architecture", model)
    return model


def build_identity_authorization_graph(
    enriched_endpoints: list[dict[str, Any]],
    *,
    source_reconciliation: dict[str, Any] | None = None,
    mobile_intel: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Phase 4.2.2 Identity & Authorization Relationship Graph.
    Models Anonymous, Authenticated, Tenant Member, Delegated/API, and Admin principals,
    resource ownership, middleware gates, and horizontal/vertical/tenant risk edges.
    NEVER treats HTTP 401 alone as proof of correct authorization.
    """
    principals = [
        {"id": "principal:anonymous", "name": "Anonymous Client", "trust_level": 0},
        {"id": "principal:authenticated_user", "name": "Authenticated User", "trust_level": 1},
        {"id": "principal:tenant_member", "name": "Organization / Tenant Member", "trust_level": 2},
        {"id": "principal:delegated_client", "name": "Delegated / Mobile / Webhook Client", "trust_level": 2},
        {"id": "principal:administrator", "name": "Administrator / Privileged Role", "trust_level": 3},
    ]

    authn_only_edges: list[dict[str, Any]] = []
    horizontal_risk_edges: list[dict[str, Any]] = []
    vertical_risk_edges: list[dict[str, Any]] = []
    tenant_isolation_gaps: list[dict[str, Any]] = []
    ownership_validation_gaps: list[dict[str, Any]] = []
    session_token_surfaces: list[str] = []

    for ep in enriched_endpoints or []:
        elbl = f"{ep['http_method']} {ep['url_path']}"
        authn = ep.get("authn_state", "unknown")
        authz = ep.get("authz_state", "unknown")
        ac = ep.get("access_class", "public")
        id_info = ep.get("identifiers") or {}

        if ep.get("surface_category") == "authentication_and_session":
            session_token_surfaces.append(elbl)

        # Explicitly track AuthN-only (401) routes where AuthZ is still unverified!
        if authn == "required" and authz == "authn_only_authz_unverified":
            authn_only_edges.append({
                "principal": "principal:authenticated_user",
                "endpoint": elbl,
                "access_class": ac,
                "note": "Authentication required (401), but object/role authorization has NOT been independently verified.",
            })

        # Horizontal & tenant boundaries
        if authz == "horizontal_violation_observed" or (id_info.get("has_identifier") and not ep.get("ownership_verified")):
            rec = {
                "principal": "principal:tenant_member" if ep.get("tenant_scoped") else "principal:authenticated_user",
                "endpoint": elbl,
                "authn_state": authn,
                "authz_state": authz,
                "tenant_scoped": bool(ep.get("tenant_scoped")),
                "ownership_verified": bool(ep.get("ownership_verified")),
                "evidence_strength": "direct_observation" if authz == "horizontal_violation_observed" else "unverified_boundary",
            }
            horizontal_risk_edges.append(rec)
            if ep.get("tenant_scoped"):
                tenant_isolation_gaps.append(rec)

        # Vertical / admin privilege boundaries
        if ac in ("administrative", "privileged") and authz in ("open_sensitive_unauth", "vertical_violation_observed", "authn_only_authz_unverified"):
            vertical_risk_edges.append({
                "from_principal": "principal:anonymous" if authz == "open_sensitive_unauth" else "principal:authenticated_user",
                "required_principal": "principal:administrator",
                "endpoint": elbl,
                "authz_state": authz,
            })

    # Merge source-code unscoped DB ownership queries & middleware inconsistencies
    sr = source_reconciliation if isinstance(source_reconciliation, dict) else {}
    for uq in (sr.get("unscoped_db_ownership_queries") or []):
        ownership_validation_gaps.append({
            "endpoint": uq.get("endpoint"),
            "handler": uq.get("handler"),
            "model": uq.get("model"),
            "ownership_fields": uq.get("ownership_fields"),
            "source_file": uq.get("source_file"),
            "provenance": "static_source_hypothesis",
        })
    for mwi in (sr.get("middleware_auth_inconsistencies") or []):
        vertical_risk_edges.append({
            "from_principal": "principal:anonymous",
            "required_principal": "principal:authenticated_user",
            "endpoint": mwi.get("unprotected_route"),
            "authz_state": "middleware_missing_vs_sibling",
            "reference": mwi.get("protected_reference"),
            "provenance": "static_source_hypothesis",
        })

    # Merge client-side auth assumptions (mobile/web UI-only guards)
    mi = mobile_intel if isinstance(mobile_intel, dict) else {}
    client_only_guards = list(mi.get("client_side_auth_assumptions") or [])

    return {
        "principals": principals,
        "session_and_token_surfaces": sorted(set(session_token_surfaces))[:20],
        "authn_without_authz_count": len(authn_only_edges),
        "authn_without_authz_edges": authn_only_edges[:30],
        "horizontal_risk_edges": horizontal_risk_edges[:30],
        "vertical_risk_edges": vertical_risk_edges[:30],
        "tenant_isolation_gaps": tenant_isolation_gaps[:25],
        "ownership_validation_gaps": ownership_validation_gaps[:25],
        "client_side_auth_assumptions_count": len(client_only_guards),
        "client_side_auth_assumptions": client_only_guards[:15],
    }


def build_distributed_async_workflows(
    enriched_endpoints: list[dict[str, Any]],
    *,
    source_arch: dict[str, Any] | None = None,
    infra_intel: dict[str, Any] | None = None,
    producer_consumer_flows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Phase 4.2.2 Distributed & Asynchronous Workflow Intelligence.
    Connects webhooks, callbacks, event producers, background workers, job queues,
    scheduled tasks, and cross-service hops to the HTTP endpoints & resources they touch.
    """
    webhooks: list[dict[str, Any]] = []
    job_queues: list[dict[str, Any]] = []
    workers: list[dict[str, Any]] = []
    async_links: list[dict[str, Any]] = []

    for ep in enriched_endpoints or []:
        elbl = f"{ep['http_method']} {ep['url_path']}"
        cat = ep.get("surface_category", "")
        if cat == "webhooks_and_callbacks":
            webhooks.append({
                "endpoint": elbl,
                "url_path": ep["url_path"],
                "authn_state": ep.get("authn_state", "unknown"),
                "authz_state": ep.get("authz_state", "unknown"),
                "trust_boundary": "External Provider / Caller -> Inbound Webhook Handler -> Internal State",
                "replay_and_signature_risk": "Verify HMAC signature validation, timestamp window & idempotency key.",
            })
        elif cat == "async_jobs_and_queues":
            job_queues.append({
                "endpoint": elbl,
                "url_path": ep["url_path"],
                "authn_state": ep.get("authn_state", "unknown"),
                "input_params": ep.get("all_input_params") or [],
                "trust_boundary": "HTTP Trigger -> Queue/Broker -> Background Worker -> Data Store",
                "state_consistency_risk": "Verify caller principal propagation into worker and duplicate job idempotency.",
            })

    sa = source_arch if isinstance(source_arch, dict) else {}
    for comp in (sa.get("async_components") or []):
        if comp.get("kind") == "background_worker":
            workers.append(comp)
        elif comp.get("kind") == "async_producer_endpoint":
            async_links.append({
                "producer_endpoint": comp.get("name"),
                "handler": comp.get("handler"),
                "source_file": comp.get("source_file"),
                "has_authn": comp.get("has_authn", False),
                "target_workers": [w["name"] for w in workers[:5]],
            })

    inf = infra_intel if isinstance(infra_intel, dict) else {}
    cross_service_hops = [
        d for d in (inf.get("service_dependencies") or [])
        if any(k in str(d.get("to_service") or "").lower() for k in ("worker", "queue", "redis", "rabbit", "kafka", "celery", "db", "postgres", "mongo", "billing", "auth"))
    ]

    # Link data flows that feed into webhooks or async job endpoints
    async_paths = {x["url_path"] for x in webhooks + job_queues}
    for fl in producer_consumer_flows or []:
        if fl.get("consumer_path") in async_paths or fl.get("producer_path") in async_paths:
            async_links.append({
                "flow_id": fl.get("flow_id"),
                "producer_endpoint": fl.get("producer_endpoint"),
                "consumer_endpoint": fl.get("consumer_endpoint"),
                "shared_parameters": fl.get("shared_parameters") or [],
                "kind": "async_data_flow",
            })

    return {
        "webhooks": webhooks[:20],
        "job_queue_endpoints": job_queues[:20],
        "background_workers": workers[:20],
        "cross_service_dependencies": cross_service_hops[:30],
        "async_links": async_links[:30],
        "has_distributed_surface": bool(webhooks or job_queues or workers or cross_service_hops),
    }

