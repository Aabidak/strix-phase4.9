#!/usr/bin/env python3
"""
STRIX — Advanced Bug Bounty Domain Intelligence, Out-of-the-Box Research,
180-Methodology Applicability Matrix & Iterative Discovery Engine (`nexus/discovery_intelligence.py`).

Preserves Native-First STRIX (`$STRIX_CTF_HOME/bin/strix.real` remains sole authoritative
execution and orchestration engine) while upgrading target understanding, assumption-driven
hypothesis generation, bug bounty program policy mapping, iterative methodology re-evaluation,
and Control Center visibility.
"""

from __future__ import annotations

import hashlib
import json
import re
import socket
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
    redact_sensitive,
)
from enterprise.state import AssessmentStateStore, new_id, utc_now
from nexus.config_manager import (
    evaluate_methodology_prerequisites,
    inspect_external_requirements,
    is_methodology_approved,
    load_config,
    verify_entire_toolchain,
)
from nexus.methodology_catalog import AGENT_ID_TO_NAME, METHODOLOGY_BY_ID, METHODOLOGY_CATALOG
from nexus.methodology_selector import AUTH_CONFIG_METHODOLOGY_IDS, LOCAL_DIR_METHODOLOGY_IDS

COVERAGE_STATES_8: tuple[str, ...] = (
    "Executed",
    "Not applicable",
    "Missing prerequisite",
    "Missing dependency",
    "Approval required",
    "Out of scope",
    "Failed",
    "Not yet executed",
)

# Technology/surface applicability rules for dynamic 180-methodology selection
# Methodologies not listed here are baseline-applicable to any live HTTP web application
_SURFACE_REQUIREMENTS: dict[str, tuple[str, str]] = {
    "graphql_discovery": ("has_graphql_or_api", "Target has no API/GraphQL surface discovered yet."),
    "graphql_authorization": ("has_graphql", "No GraphQL endpoint discovered on target."),
    "graphql_query_complexity": ("has_graphql", "No GraphQL endpoint discovered on target."),
    "websocket_security": ("has_websocket", "No WebSocket (ws:// or wss://) endpoint discovered on target."),
    "file_upload_security": ("has_upload", "No file upload or attachment functionality discovered on target."),
    "price_manipulation_assessment": ("has_payment", "No e-commerce/pricing/checkout workflow discovered on target."),
    "quantity_validation": ("has_payment", "No cart/order quantity workflow discovered on target."),
    "coupon_discount_logic": ("has_payment", "No coupon/discount/promo workflow discovered on target."),
    "payment_workflow_validation": ("has_payment", "No payment/checkout workflow discovered on target."),
    "subscription_logic": ("has_payment", "No subscription/billing entitlement workflow discovered on target."),
    "duplicate_transaction_handling": ("has_payment", "No transactional payment workflow discovered on target."),
    "transaction_integrity": ("has_payment", "No transactional workflow discovered on target."),
    "password_reset_security": ("has_auth_or_recovery", "No authentication or password recovery route discovered."),
    "account_recovery_security": ("has_auth_or_recovery", "No account recovery route discovered."),
    "mfa_configuration": ("has_auth", "No authentication/MFA functionality discovered."),
    "sso_configuration": ("has_sso_or_auth", "No SSO/OIDC/OAuth authentication surface discovered."),
    "oauth_configuration": ("has_sso_or_auth", "No OAuth/OIDC surface discovered."),
    "oauth_security": ("has_sso_or_auth", "No OAuth/OIDC surface discovered."),
    "jwt_configuration": ("has_auth_or_api", "No authentication or token-bearing API surface discovered."),
    "jwt_validation": ("has_auth_or_api", "No authentication or token-bearing API surface discovered."),
    "xml_security_assessment": ("has_xml_or_api", "No XML/SOAP/API input surface discovered."),
    "xxe_detection": ("has_xml_or_api", "No XML/SOAP/API input surface discovered."),
}

# Program rule keyword -> prohibited methodology IDs mapping
_PROHIBITED_POLICY_MAP: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "Rate-limit / DoS / Brute-force prohibited",
        ("dos", "ddos", "denial of service", "brute force", "bruteforce", "rate limit", "stress test", "flooding"),
        ("api_rate_limiting", "api_rate_limit_assessment", "race_condition_assessment", "graphql_query_complexity"),
    ),
    (
        "Payment / Financial / State-changing transactions prohibited",
        ("no payment", "no financial", "no checkout", "no state-changing", "read-only only", "no destructive"),
        (
            "price_manipulation_assessment",
            "quantity_validation",
            "coupon_discount_logic",
            "payment_workflow_validation",
            "subscription_logic",
            "duplicate_transaction_handling",
            "transaction_integrity",
        ),
    ),
    (
        "Automated fuzzing / aggressive scanning prohibited",
        ("no automated scanning", "no fuzzing", "no aggressive scan", "manual only", "no scanner"),
        ("directory_enumeration", "virtual_host_discovery", "api_parameter_discovery"),
    ),
    (
        "File upload testing prohibited",
        ("no file upload", "exclude upload", "file upload out of scope"),
        ("file_upload_security",),
    ),
    (
        "Stored / persistent payload testing prohibited",
        ("no stored xss", "no persistent", "do not persist"),
        ("stored_xss",),
    ),
)

_CDN_WAF_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    ("cf-ray", "", "Cloudflare CDN/WAF"),
    ("x-amz-cf-id", "", "AWS CloudFront CDN"),
    ("x-akamai-transformed", "", "Akamai CDN/WAF"),
    ("x-fastly-request-id", "", "Fastly CDN"),
    ("x-iinfo", "", "Imperva Incapsula WAF"),
    ("server", "cloudflare", "Cloudflare CDN/WAF"),
    ("server", "nginx", "Nginx Reverse Proxy / Web Server"),
    ("server", "envoy", "Envoy Proxy"),
    ("server", "apache", "Apache HTTP Server"),
)


_PRIVILEGED_DTO_FIELDS: frozenset[str] = frozenset({
    "role", "roles", "is_admin", "isadmin", "admin", "platform_admin", "tier", "plan",
    "price", "amount", "total", "discount", "coupon", "quantity", "qty", "credit",
    "balance", "owner_id", "ownerid", "user_id", "userid", "tenant_id", "tenantid",
    "org_id", "approved", "verified", "status", "permissions", "scope",
})

_OBJECT_ID_PARAM_RE = re.compile(
    r"^(?:id|uid|oid|pid|fid|doc_id|file_id|user_id|userid|account_id|accountid|order_id|orderid|"
    r"invoice_id|invoiceid|item_id|itemid|record_id|tenant_id|org_id|member_id|student_id|child_id|profile_id)$",
    re.I,
)
_OBJECT_ID_PATH_RE = re.compile(
    r"/(?:\{[A-Za-z0-9_]*id[A-Za-z0-9_]*\}|:[A-Za-z0-9_]*id[A-Za-z0-9_]*|\$\{[^}]*id[^}]*\}|\d{1,12})(?:/|$)",
    re.I,
)
_INPUT_INJECTION_PARAMS: dict[str, tuple[str, ...]] = {
    "sqli_xss": ("q", "query", "search", "keyword", "filter", "sort", "order", "term", "name", "comment", "message", "title", "bio", "username", "email", "category", "id"),
    "path_file": ("file", "filename", "path", "filepath", "doc", "document", "download", "template", "page", "view", "include", "name", "export", "report"),
    "redirect_ssrf": ("redirect", "redirect_uri", "next", "return", "return_url", "callback", "url", "uri", "dest", "destination", "target", "goto", "continue", "webhook"),
    "ssti": ("template", "tpl", "render", "preview", "greeting", "subject", "body", "name"),
}


def _extract_forms_from_html(html: str, source_url: str) -> list[dict[str, Any]]:
    """Parse observed HTML <form> elements with method, action, input fields, CSRF & upload signals."""
    forms: list[dict[str, Any]] = []
    if not html:
        return forms
    for m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", html, re.I | re.S):
        attrs, inner = m.group(1), m.group(2)
        act_m = re.search(r"""action\s*=\s*['"]([^'"]*)['"]""", attrs, re.I)
        meth_m = re.search(r"""method\s*=\s*['"]([^'"]*)['"]""", attrs, re.I)
        enc_m = re.search(r"""enctype\s*=\s*['"]([^'"]*)['"]""", attrs, re.I)
        action = (act_m.group(1).strip() if act_m else "/") or "/"
        method = (meth_m.group(1).strip().upper() if meth_m else "GET") or "GET"
        enctype = (enc_m.group(1).strip().lower() if enc_m else "")
        inputs: list[dict[str, str]] = []
        has_csrf = False
        has_file = "multipart/form-data" in enctype
        has_pwd = False
        for inp_m in re.finditer(r"<(?:input|textarea|select)\b([^>]*)>", inner, re.I):
            ia = inp_m.group(1)
            nm_m = re.search(r"""name\s*=\s*['"]([^'"]+)['"]""", ia, re.I)
            ty_m = re.search(r"""type\s*=\s*['"]([^'"]+)['"]""", ia, re.I)
            nm = nm_m.group(1).strip() if nm_m else ""
            ty = (ty_m.group(1).strip().lower() if ty_m else "text")
            if nm:
                inputs.append({"name": nm, "type": ty})
                if re.search(r"(csrf|xsrf|_token|authenticity_token|anti[-_]?forgery)", nm, re.I):
                    has_csrf = True
            if ty == "file":
                has_file = True
            if ty == "password":
                has_pwd = True
        forms.append({
            "action": action,
            "method": method,
            "enctype": enctype,
            "inputs": inputs[:20],
            "input_names": [i["name"] for i in inputs[:20]],
            "has_csrf_token": has_csrf,
            "has_file_upload": has_file,
            "has_password_field": has_pwd,
            "source_url": source_url,
        })
        if len(forms) >= 20:
            break
    return forms


def _extract_openapi_operations(spec_dict: dict[str, Any], source_url: str) -> list[dict[str, Any]]:
    """Extract structured API operations, parameters, object IDs, auth declarations, and privileged DTO fields."""
    ops: list[dict[str, Any]] = []
    paths_obj = spec_dict.get("paths")
    if not isinstance(paths_obj, dict):
        return ops
    global_sec = bool(spec_dict.get("security"))
    schemas = ((spec_dict.get("components") or {}).get("schemas") or {}) if isinstance(spec_dict.get("components"), dict) else {}
    for p_str, p_item in list(paths_obj.items())[:40]:
        if not isinstance(p_item, dict):
            continue
        path_ids = re.findall(r"\{([A-Za-z0-9_.\-]+)\}", str(p_str))
        for meth in ("get", "post", "put", "patch", "delete", "options", "head"):
            op = p_item.get(meth)
            if not isinstance(op, dict):
                continue
            params: list[str] = list(path_ids)
            for pm in (op.get("parameters") or []) + (p_item.get("parameters") or []):
                if isinstance(pm, dict) and pm.get("name"):
                    pn = str(pm["name"]).strip()
                    if pn and pn not in params:
                        params.append(pn)
            priv_fields: list[str] = []
            dto_fields: list[str] = []
            rb = op.get("requestBody") or {}
            if isinstance(rb, dict):
                content = rb.get("content") or {}
                for _, cmeta in (content.items() if isinstance(content, dict) else []):
                    sch = (cmeta.get("schema") or {}) if isinstance(cmeta, dict) else {}
                    if isinstance(sch, dict) and "$ref" in sch:
                        ref_name = str(sch["$ref"]).rsplit("/", 1)[-1]
                        sch = schemas.get(ref_name) or {}
                    props = (sch.get("properties") or {}) if isinstance(sch, dict) else {}
                    for fk in (props.keys() if isinstance(props, dict) else []):
                        fk_s = str(fk).strip()
                        if fk_s and fk_s not in dto_fields:
                            dto_fields.append(fk_s)
                        if fk_s.lower() in _PRIVILEGED_DTO_FIELDS and fk_s not in priv_fields:
                            priv_fields.append(fk_s)
                        if fk_s and fk_s not in params:
                            params.append(fk_s)
            op_sec = op.get("security")
            auth_declared = (bool(op_sec) if op_sec is not None else global_sec)
            ops.append({
                "path": str(p_str),
                "method": meth.upper(),
                "summary": str(op.get("summary") or op.get("description") or "")[:140],
                "parameters": params[:20],
                "path_object_ids": path_ids[:8],
                "dto_fields": dto_fields[:20],
                "privileged_dto_fields": priv_fields[:12],
                "auth_declared": auth_declared,
                "source_url": source_url,
            })
            if len(ops) >= 60:
                return ops
    return ops


def _extract_js_route_calls(js_body: str, source_url: str) -> list[dict[str, Any]]:
    """Extract observed frontend->backend HTTP calls, methods, object-ID patterns, and role hints from JS."""
    calls: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    if not js_body:
        return calls
    # Match fetch('/api/...', {method: 'POST'}), axios.post('/api/...'), or route constants
    patterns = (
        (r"""fetch\s*\(\s*[`'"](/[^`'"\s]{1,120})[`'"]\s*(?:,\s*\{[^}]{0,220}method\s*:\s*['"]([A-Za-z]+)['"])?""", None),
        (r"""axios\.(get|post|put|patch|delete)\s*\(\s*[`'"](/[^`'"\s]{1,120})[`'"]""", "axios"),
        (r"""(?:api|endpoint|url|route|path)[A-Za-z0-9_]*\s*[:=]\s*[`'"](/[a-zA-Z0-9_./:\-${}?=&]{2,110})[`'"]""", "const"),
    )
    for pat, mode in patterns:
        for m in re.finditer(pat, js_body, re.I):
            if mode == "axios":
                meth = m.group(1).upper()
                ep = m.group(2)
            elif mode == "const":
                meth = "GET"
                ep = m.group(1)
            else:
                ep = m.group(1)
                meth = (m.group(2) or "GET").upper()
            clean_ep = ep.split("?", 1)[0]
            if not clean_ep.startswith("/") or clean_ep.endswith((".png", ".jpg", ".svg", ".css", ".woff", ".woff2", ".ico")):
                continue
            key = (meth, clean_ep)
            if key in seen:
                continue
            seen.add(key)
            ctx_start = max(0, m.start() - 120)
            ctx_end = min(len(js_body), m.end() + 120)
            ctx_snip = js_body[ctx_start:ctx_end].replace("\n", " ")[:180]
            role_hint = ""
            if re.search(r"\b(?:isAdmin|is_admin|role\s*===?\s*['\"]admin|platform_admin|requireAdmin|admin)\b", ctx_snip, re.I):
                role_hint = "admin_role_referenced"
            elif re.search(r"\b(?:Authorization|Bearer|token|session|loggedIn|isAuthenticated)\b", ctx_snip, re.I):
                role_hint = "auth_context_referenced"
            has_obj_id = bool(_OBJECT_ID_PATH_RE.search(clean_ep) or re.search(r"[?&](?:id|user_id|order_id|account_id|file|name)=", ep, re.I))
            calls.append({
                "method": meth,
                "endpoint": clean_ep,
                "raw_reference": ep[:140],
                "has_object_id": has_obj_id,
                "role_hint": role_hint,
                "source_url": source_url,
                "evidence_excerpt": ctx_snip[:160],
            })
            if len(calls) >= 40:
                return calls
    return calls


def _build_workflows_and_relationships(
    *,
    seed: str,
    discovered_paths: list[str],
    forms: list[dict[str, Any]],
    openapi_ops: list[dict[str, Any]],
    js_calls: list[dict[str, Any]],
    discovered_params: list[str],
    cookies_meta: list[dict[str, Any]],
    hdrs: dict[str, str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Derive evidence-backed object-ID surfaces, multi-step workflows, and route relationships."""
    # Collect normalized endpoint inventory with exact source attribution
    ep_records: dict[str, dict[str, Any]] = {}

    def _reg_ep(path: str, method: str = "GET", params: list[str] | None = None, source: str = "", auth_hint: str = "") -> None:
        clean = (path or "/").split("?", 1)[0].strip() or "/"
        if not clean.startswith("/"):
            return
        rec = ep_records.setdefault(clean, {"path": clean, "methods": [], "parameters": [], "sources": [], "auth_hint": ""})
        m_up = (method or "GET").upper()
        if m_up not in rec["methods"]:
            rec["methods"].append(m_up)
        for p in (params or []):
            if p and p not in rec["parameters"]:
                rec["parameters"].append(p)
        if source and source not in rec["sources"]:
            rec["sources"].append(source)
        if auth_hint and not rec["auth_hint"]:
            rec["auth_hint"] = auth_hint

    for dp in discovered_paths:
        qparams = re.findall(r"[?&]([A-Za-z0-9_.\-]+)=", dp)
        _reg_ep(dp, "GET", qparams, seed)
    for fm in forms:
        _reg_ep(fm["action"], fm["method"], fm.get("input_names") or [], fm.get("source_url", seed), "form_submission")
    for op in openapi_ops:
        _reg_ep(op["path"], op["method"], op.get("parameters") or [], op.get("source_url", ""), "auth_declared" if op.get("auth_declared") else "no_security_declared")
    for jc in js_calls:
        qparams = re.findall(r"[?&]([A-Za-z0-9_.\-]+)=", jc.get("raw_reference", ""))
        _reg_ep(jc["endpoint"], jc["method"], qparams, jc.get("source_url", ""), jc.get("role_hint", ""))

    # Object-ID surfaces (for BOLA/IDOR & resource ownership reasoning)
    object_id_surfaces: list[dict[str, Any]] = []
    for ep_p, rec in sorted(ep_records.items()):
        id_params = [p for p in rec["parameters"] if _OBJECT_ID_PARAM_RE.match(p)]
        has_path_id = bool(_OBJECT_ID_PATH_RE.search(ep_p))
        if has_path_id or id_params:
            object_id_surfaces.append({
                "endpoint": ep_p,
                "methods": rec["methods"],
                "object_id_params": id_params,
                "has_path_object_id": has_path_id,
                "auth_hint": rec["auth_hint"] or "verify_ownership",
                "sources": rec["sources"][:3],
            })

    # Multi-step workflows (ONLY created when matching observed routes/forms exist!)
    all_ep_paths = sorted(ep_records.keys())
    workflows: list[dict[str, Any]] = []

    def _wf_match(rx: str) -> list[str]:
        return [p for p in all_ep_paths if re.search(rx, p, re.I)][:12]

    wf_specs = (
        ("auth_session", "Authentication & Session Lifecycle", r"(login|signin|logout|auth|token|session|register|signup)", "auth_session", "Verify session cookie flags, JWT signature/exp, auth bypass, and logout invalidation."),
        ("password_recovery", "Password Reset & Account Recovery", r"(forgot|reset[-_]?pass|recover|verify[-_]?email|magic[-_]?link)", "auth_session", "Verify reset token entropy, lifetime, single-use invalidation, and account enumeration."),
        ("mfa_sso", "MFA / OAuth / OIDC Identity Federation", r"(mfa|2fa|totp|otp|oauth|oidc|openid-configuration|sso|saml|callback)", "auth_session", "Verify PKCE S256, state/redirect_uri binding, MFA step enforcement, and OIDC metadata."),
        ("admin_control_plane", "Administrative & Privileged Operations", r"(admin|staff|manage|console|internal|debug|metrics|platform-admin|roles)", "authorization", "Verify server-side role enforcement (BFLA) independent of frontend route guards."),
        ("object_crud_idor", "User/Object CRUD & Multi-Tenant Ownership", r"(user|profile|account|order|invoice|record|learner|student|member|tenant|org|document|item)", "authorization", "Verify object-level ownership (BOLA/IDOR) and privileged DTO mass-assignment protection."),
        ("file_upload_download", "File Upload, Export & Document Retrieval", r"(upload|attachment|avatar|media|import|export|download|file)", "injection_client", "Verify path traversal sanitization, file-type validation, and cross-user file ACLs."),
        ("billing_checkout_coupon", "Billing, Checkout, Coupon & Subscription Logic", r"(pay|payment|checkout|cart|billing|coupon|discount|wallet|invoice|subscription|plan|order|price)", "business_logic", "Verify server-side pricing/quantity validation, coupon replay, step-skipping, and race conditions."),
        ("invitation_enrollment", "Invitation, Enrollment & Role Transition", r"(invite|invitation|enroll|onboard|join|accept|decline|approve|transfer)", "business_logic", "Verify invitation scope binding, replay prevention, and unauthorized role transitions."),
        ("search_query_input", "Search, Filter & Dynamic Input Processing", r"(search|query|filter|lookup|find|report|render|preview|redirect|goto)", "injection_client", "Verify SQLi, Reflected/DOM XSS, SSTI, and Open Redirect defenses on observed parameters."),
    )
    for wf_id, wf_name, rx, domain, focus in wf_specs:
        eps = _wf_match(rx)
        if wf_id == "object_crud_idor" and not eps and object_id_surfaces:
            eps = [o["endpoint"] for o in object_id_surfaces[:8]]
        if wf_id == "search_query_input" and not eps:
            inj_p = [p for p in discovered_params if p.lower() in _INPUT_INJECTION_PARAMS["sqli_xss"] + _INPUT_INJECTION_PARAMS["path_file"] + _INPUT_INJECTION_PARAMS["redirect_ssrf"]]
            if inj_p:
                eps = [ep for ep, rec in ep_records.items() if set(rec["parameters"]) & set(inj_p)][:8]
        if eps:
            wf_params = sorted({p for ep in eps for p in (ep_records.get(ep, {}).get("parameters") or [])})[:15]
            wf_methods = sorted({m for ep in eps for m in (ep_records.get(ep, {}).get("methods") or [])})
            workflows.append({
                "workflow_id": wf_id,
                "name": wf_name,
                "domain": domain,
                "endpoints": eps,
                "methods": wf_methods,
                "parameters": wf_params,
                "investigation_focus": focus,
            })

    # Explicit cross-entity relationships
    relationships: list[dict[str, Any]] = []
    for jc in js_calls[:20]:
        relationships.append({
            "source": jc.get("source_url", "frontend_js"),
            "relation": "FRONTEND_CALLS_API",
            "target": f"{jc['method']} {jc['endpoint']}",
            "context": jc.get("role_hint") or ("object_id_route" if jc.get("has_object_id") else "client_request"),
        })
    for fm in forms[:10]:
        relationships.append({
            "source": fm.get("source_url", "/"),
            "relation": "FORM_SUBMITS_TO",
            "target": f"{fm['method']} {fm['action']}",
            "context": f"inputs={','.join(fm['input_names'][:6])}; csrf={fm['has_csrf_token']}; upload={fm['has_file_upload']}",
        })
    for op in openapi_ops[:20]:
        if op.get("privileged_dto_fields"):
            relationships.append({
                "source": f"{op['method']} {op['path']}",
                "relation": "ACCEPTS_PRIVILEGED_DTO",
                "target": ",".join(op["privileged_dto_fields"][:6]),
                "context": f"auth_declared={op['auth_declared']}",
            })
        if not op.get("auth_declared") and re.search(r"(admin|internal|debug|user|order|billing|profile|config)", op["path"], re.I):
            relationships.append({
                "source": op.get("source_url", "/openapi.json"),
                "relation": "UNAUTHENTICATED_SENSITIVE_OP",
                "target": f"{op['method']} {op['path']}",
                "context": op.get("summary") or "no security scheme declared in OpenAPI",
            })
    for oid in object_id_surfaces[:12]:
        relationships.append({
            "source": f"{'/'.join(oid['methods'])} {oid['endpoint']}",
            "relation": "REFERENCES_OBJECT_ID",
            "target": ",".join(oid["object_id_params"] or ["path_id"]),
            "context": oid["auth_hint"],
        })
    return object_id_surfaces[:25], workflows, relationships[:50]


def build_application_attack_graph(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
    profile: dict[str, Any],
) -> dict[str, Any]:
    """
    Populate the persistent SQLite KnowledgeGraph with every observed application entity
    and relationship (Domain -> Application -> Endpoints -> Parameters -> Workflows -> Evidence).
    Never invents unverified endpoints; every node carries source attribution.
    """
    from nexus.knowledge_graph import KnowledgeGraph

    kg = KnowledgeGraph(store.db_path)
    app_model = profile.get("application_model") or {}
    dom_id = f"dom:{manifest.primary_domain}"
    app_id = f"app:{manifest.project_id}:{manifest.primary_domain}"
    kg.upsert_node(dom_id, "Domain", manifest.primary_domain, {"seed_url": manifest.seed_url, "ips": profile.get("dns_ips") or []})
    kg.upsert_node(app_id, "Application", manifest.seed_url or manifest.primary_domain, {
        "web_server": profile.get("web_server", ""),
        "technologies": profile.get("technologies") or [],
        "cdn_waf_proxy": profile.get("cdn_waf_proxy") or [],
        "http_status": profile.get("live_http_status", 0),
    })
    kg.add_edge(dom_id, "HOSTS", app_id, {"source": "cli_target"})

    nodes_added = 2
    edges_added = 1

    for tech in (profile.get("technologies") or [])[:15]:
        tid = f"tech:{re.sub(r'[^a-z0-9_.-]+', '_', str(tech).lower())}"
        kg.upsert_node(tid, "Technology", str(tech), {"source_url": manifest.seed_url})
        kg.add_edge(app_id, "USES", tid)
        nodes_added += 1
        edges_added += 1

    # Endpoints from OpenAPI, forms, JS calls, and discovered paths
    ep_seen: set[str] = set()
    for op in (app_model.get("openapi_operations") or [])[:40]:
        ep_p = str(op.get("path") or "/")
        meth = str(op.get("method") or "GET").upper()
        eid = f"ep:{meth}:{ep_p}"
        ep_seen.add(ep_p)
        kg.upsert_node(eid, "Endpoint", f"{meth} {ep_p}", {
            "method": meth, "path": ep_p, "auth_declared": op.get("auth_declared"),
            "privileged_dto_fields": op.get("privileged_dto_fields") or [],
            "source_url": op.get("source_url", ""),
        })
        kg.add_edge(app_id, "EXPOSES", eid, {"source_url": op.get("source_url", "")})
        nodes_added += 1
        edges_added += 1
        for pn in (op.get("parameters") or [])[:12]:
            pid_n = f"param:{ep_p}:{pn}"
            kg.upsert_node(pid_n, "Parameter", pn, {"endpoint": ep_p, "is_object_id": bool(_OBJECT_ID_PARAM_RE.match(pn)), "is_privileged_dto": pn.lower() in _PRIVILEGED_DTO_FIELDS})
            kg.add_edge(eid, "ACCEPTS_PARAM", pid_n)
            nodes_added += 1
            edges_added += 1

    for fm in (app_model.get("forms") or [])[:15]:
        ep_p = str(fm.get("action") or "/")
        meth = str(fm.get("method") or "POST").upper()
        eid = f"ep:{meth}:{ep_p}"
        ep_seen.add(ep_p)
        kg.upsert_node(eid, "Endpoint", f"{meth} {ep_p}", {
            "method": meth, "path": ep_p, "form": True,
            "has_csrf_token": fm.get("has_csrf_token"), "has_file_upload": fm.get("has_file_upload"),
            "source_url": fm.get("source_url", ""),
        })
        kg.add_edge(app_id, "EXPOSES", eid, {"source_url": fm.get("source_url", "")})
        nodes_added += 1
        edges_added += 1
        for pn in (fm.get("input_names") or [])[:12]:
            pid_n = f"param:{ep_p}:{pn}"
            kg.upsert_node(pid_n, "Parameter", pn, {"endpoint": ep_p, "source_url": fm.get("source_url", "")})
            kg.add_edge(eid, "ACCEPTS_PARAM", pid_n)
            nodes_added += 1
            edges_added += 1

    for jc in (app_model.get("js_route_calls") or [])[:30]:
        ep_p = str(jc.get("endpoint") or "/")
        meth = str(jc.get("method") or "GET").upper()
        eid = f"ep:{meth}:{ep_p}"
        ep_seen.add(ep_p)
        kg.upsert_node(eid, "Endpoint", f"{meth} {ep_p}", {
            "method": meth, "path": ep_p, "role_hint": jc.get("role_hint", ""),
            "has_object_id": jc.get("has_object_id", False),
            "source_url": jc.get("source_url", ""),
        })
        js_nid = f"res:js:{hashlib.sha256(str(jc.get('source_url','')).encode()).hexdigest()[:10]}"
        kg.upsert_node(js_nid, "Resource", str(jc.get("source_url") or "js_bundle")[:140], {"kind": "js_bundle"})
        kg.add_edge(js_nid, "CONNECTS_TO", eid, {"evidence": jc.get("evidence_excerpt", "")[:120]})
        nodes_added += 2
        edges_added += 1

    for dp in (profile.get("discovered_paths") or [])[:50]:
        clean = str(dp).split("?", 1)[0]
        if clean not in ep_seen and clean.startswith("/"):
            eid = f"ep:GET:{clean}"
            kg.upsert_node(eid, "Endpoint", f"GET {clean}", {"method": "GET", "path": clean, "source_url": manifest.seed_url})
            kg.add_edge(app_id, "EXPOSES", eid)
            nodes_added += 1
            edges_added += 1

    for ed in (app_model.get("exposed_directories") or [])[:10]:
        dp = str(ed.get("path") or "/")
        rid_d = f"res:dir:{dp}"
        kg.upsert_node(rid_d, "Resource", f"Exposed Directory: {dp}", ed)
        kg.add_edge(app_id, "EXPOSES", rid_d, {"source": ed.get("source", "/robots.txt")})
        nodes_added += 1
        edges_added += 1

    for eo in (app_model.get("exposed_observability") or [])[:10]:
        op = str(eo.get("path") or "/")
        rid_o = f"res:obs:{op}"
        kg.upsert_node(rid_o, "Resource", f"Observability/Config: {op}", eo)
        kg.add_edge(app_id, "EXPOSES", rid_o, {"kind": eo.get("kind", "observability")})
        nodes_added += 1
        edges_added += 1

    for spa_r in (app_model.get("client_side_routes") or [])[:20]:
        eid_s = f"ep:SPA:{spa_r}"
        kg.upsert_node(eid_s, "Endpoint", f"SPA Route {spa_r}", {"method": "SPA", "path": spa_r, "kind": "client_side_route"})
        kg.add_edge(app_id, "EXPOSES", eid_s, {"kind": "client_side_route"})
        nodes_added += 1
        edges_added += 1

    for wf in (app_model.get("workflows_detected") or []):
        wid = f"res:wf:{wf['workflow_id']}"
        kg.upsert_node(wid, "Resource", f"Workflow: {wf['name']}", wf)
        kg.add_edge(app_id, "DEPENDS_ON", wid)
        nodes_added += 1
        edges_added += 1
        for ep_p in (wf.get("endpoints") or [])[:10]:
            kg.add_edge(f"ep:GET:{ep_p}", "BELONGS_TO_COMPONENT", wid)
            edges_added += 1

    g_export = kg.export_graph()
    summary = {
        "nodes_added_this_pass": nodes_added,
        "edges_added_this_pass": edges_added,
        "total_kg_nodes": g_export["node_count"],
        "total_kg_edges": g_export["edge_count"],
        "workflows_count": len(app_model.get("workflows_detected") or []),
        "relationships_count": len(app_model.get("relationships") or []),
    }
    return summary


# ==============================================================================
# 1. BUG BOUNTY PROGRAM POLICY MAPPER
# ==============================================================================

def map_bug_bounty_program_policy(
    manifest: ScopeManifest,
    program_rules: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Map bug bounty program rules (permitted scope, exclusions, prohibited testing,
    rate limits, auth requirements, automation restrictions) onto concrete STRIX policy
    and exact excluded methodology IDs without blocking permitted work.
    """
    rules = dict(program_rules or {})
    oos_cats = list(manifest.out_of_scope_categories or []) + list(rules.get("prohibited_testing") or []) + list(rules.get("exclusions") or [])
    oos_blob = " | ".join(str(x).lower() for x in oos_cats if x)

    excluded_map: dict[str, str] = {}
    matched_rules: list[dict[str, Any]] = []

    for label, kws, mids in _PROHIBITED_POLICY_MAP:
        hit_kws = [k for k in kws if k in oos_blob]
        if hit_kws:
            matched_rules.append({"policy_rule": label, "matched_terms": hit_kws, "excluded_methodologies": list(mids)})
            for mid in mids:
                if mid in METHODOLOGY_BY_ID:
                    excluded_map[mid] = f"Program policy exclusion ({label}: {', '.join(hit_kws)})"

    # Also honor explicit excluded_methodology_ids if provided
    for mid in (rules.get("excluded_methodology_ids") or []):
        if mid in METHODOLOGY_BY_ID:
            excluded_map[mid] = "Explicitly excluded by bug bounty program rules."

    rate_cap = int(rules.get("max_requests_per_sec") or manifest.max_requests_per_sec or 5)
    return {
        "program_name": str(rules.get("program_name") or manifest.program_slug or manifest.authorization_reference or "Authorized Assessment"),
        "permitted_scope": {
            "primary_domain": manifest.primary_domain,
            "authorized_subdomains": list(manifest.authorized_subdomains or [manifest.primary_domain]),
            "excluded_assets": list(manifest.excluded_assets or []),
            "allow_third_party": bool(manifest.allow_third_party),
        },
        "rate_limit_rps": rate_cap,
        "auth_requirements": str(rules.get("auth_requirements") or "Use dedicated authorized synthetic test accounts only; never access real user data."),
        "automation_restrictions": str(rules.get("automation_restrictions") or ("Bounded rate-limited verification" if "no automated" not in oos_blob else "Strict manual/non-aggressive verification only")),
        "permitted_methods": list(rules.get("permitted_methods") or ["passive_recon", "architecture_mapping", "authorized_non_destructive_verification"]),
        "prohibited_terms_raw": oos_cats,
        "matched_exclusion_rules": matched_rules,
        "excluded_methodology_ids": sorted(excluded_map.keys()),
        "excluded_reasons": excluded_map,
    }


# ==============================================================================
# 2. DOMAIN INTELLIGENCE PROFILER (PRE-TESTING)
# ==============================================================================

def _safe_probe_root(
    url: str,
    manifest: ScopeManifest,
    timeout: int = 4,
    *,
    project_dir: Path | None = None,
    max_bytes: int = 65536,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "status": 0, "headers": {}, "body": "", "set_cookies": []}
    import os as _os_di
    import ssl as _ssl_di
    from enterprise.safety import ScopeEnforcingRedirectHandler, verify_target_consistency

    cli_t = (_os_di.environ.get("STRIX_CLI_TARGET", "") or getattr(manifest, "cli_target", "")).strip()
    if cli_t:
        ok_c, inc_c = verify_target_consistency(
            cli_t,
            manifest=manifest,
            observed_target=url,
            component="discovery_intelligence:_safe_probe_root",
            project_dir=project_dir,
            run_id=getattr(manifest, "run_id", ""),
        )
        if not ok_c:
            return {"ok": False, "blocked": True, "reason": f"TARGET_SCOPE_MISMATCH:{inc_c.get('reason')}", "status": 0, "headers": {}, "body": "", "set_cookies": []}
    in_sc, why = is_in_scope(url, manifest)
    if not in_sc:
        return {"ok": False, "blocked": True, "reason": why, "status": 0, "headers": {}, "body": "", "set_cookies": []}
    _hdrs_req = {"User-Agent": "STRIX-DomainIntel/1.0 (Authorized Assessment)", "Connection": "close"}
    if extra_headers:
        _hdrs_req.update(extra_headers)
    req = urllib.request.Request(url, headers=_hdrs_req)
    ctx = _ssl_di.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = _ssl_di.CERT_NONE
    _eg_px = _os_di.environ.get("STRIX_EGRESS_PROXY", "").strip()
    _handlers: list[Any] = [
        urllib.request.HTTPSHandler(context=ctx),
        ScopeEnforcingRedirectHandler(manifest, project_dir=project_dir, component="discovery_intelligence:_safe_probe_root"),
    ]
    if _eg_px:
        _handlers.insert(0, urllib.request.ProxyHandler({"http": _eg_px, "https": _eg_px}))
    opener = urllib.request.build_opener(*_handlers)
    import http.client as _httpclient_di
    try:
        with opener.open(req, timeout=timeout) as resp:
            try:
                raw_b = resp.read(max(1024, int(max_bytes)))
            except _httpclient_di.IncompleteRead as ire:
                raw_b = ire.partial[:max(1024, int(max_bytes))]
            return {
                "ok": True,
                "status": resp.status,
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                "body": raw_b.decode("utf-8", errors="ignore"),
                "set_cookies": resp.headers.get_all("Set-Cookie") or [],
            }
    except urllib.error.HTTPError as he:
        return {
            "ok": True,
            "status": he.code,
            "headers": {k.lower(): v for k, v in (he.headers.items() if he.headers else [])},
            "body": he.read(32768).decode("utf-8", errors="ignore") if he.fp else "",
            "set_cookies": he.headers.get_all("Set-Cookie") or [] if he.headers else [],
        }
    except Exception as exc:
        return {"ok": False, "status": 0, "error": str(exc)[:140], "headers": {}, "body": "", "set_cookies": []}


def build_domain_intelligence_profile(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
    *,
    program_rules: dict[str, Any] | None = None,
    probe_live: bool = True,
    probe_discovery_files: bool = False,
    run_id: str = "",
    force_refresh: bool = False,
) -> dict[str, Any]:
    """
    Build a structured pre-testing Domain Intelligence Profile strictly within authorized scope:
      - Domain/subdomain inventory, DNS/hosting, live services & headers
      - Frameworks, frontend/backend tech, CDN/reverse proxy/WAF presence
      - API specs, JS bundles, sourcemaps, GraphQL, WebSockets, parameters
      - Auth/recovery/account/admin/upload/payment workflows & third-party trust boundaries
    Caches live probes per `(run_id, seed_url)` to avoid redundant re-probing.
    """
    eff_run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    seed = manifest.seed_url or ""

    prev_run_di = (
        store.load_run_dataset(eff_run_id, "nexus_domain_intelligence", None)
        if (eff_run_id and hasattr(store, "load_run_dataset"))
        else None
    )
    prev_live_ok = bool(isinstance(prev_run_di, dict) and prev_run_di.get("live_probed") and str(prev_run_di.get("seed_url") or "") == seed)

    # Avoid repeatedly probing the exact same surface inside the same run unless force_refresh=True
    if probe_live and not force_refresh and prev_live_ok:
        return prev_run_di

    p02 = store.load_dataset("p02_recon", {}) or {}
    p03 = store.load_dataset("p03_attack_surface", {}) or {}
    p04 = store.load_dataset("p04_endpoints", {}) or {}
    p05 = store.load_dataset("p05_tech_infra", {}) or {}
    deep_inv = store.load_dataset("nexus_deep_investigation", {}) or {}
    js_intel = store.load_dataset("nexus_js_intelligence", {}) or {}

    parsed = urllib.parse.urlparse(seed)
    host = (parsed.hostname or manifest.primary_domain or "").lower()
    is_local_dir = bool(seed and not seed.startswith(("http://", "https://")) and Path(seed).expanduser().is_dir())

    dns_ips: list[str] = []
    if host and not is_local_dir:
        try:
            dns_ips = sorted({info[4][0] for info in socket.getaddrinfo(host, None)})[:6]
        except Exception:
            dns_ips = []

    live_root: dict[str, Any] = {"ok": False, "status": 0, "headers": {}, "body": "", "set_cookies": []}
    extra_passive_paths: list[str] = []
    probed_urls: list[str] = []
    js_signals: list[str] = []
    discovered_params: list[str] = []
    auth_surfaces: list[str] = []
    openapi_ops: list[dict[str, Any]] = []
    forms_found: list[dict[str, Any]] = []
    js_route_calls: list[dict[str, Any]] = []
    exposed_sourcemaps: list[dict[str, Any]] = []
    exposed_directories: list[dict[str, Any]] = []
    exposed_observability: list[dict[str, Any]] = []
    client_side_routes: list[str] = []
    oidc_metadata: dict[str, Any] = {}
    soft_200_baseline: dict[str, Any] = {}
    probe_count = 0

    if probe_live and seed.startswith(("http://", "https://")) and not check_emergency_stop(store.project_dir):
        import concurrent.futures as _cf_di
        import os as _os_disc
        import time as _time_di
        _in_mcp_stdio = _os_disc.environ.get("STRIX_MCP_STDIO_BUDGET") == "1"
        _seed_no_frag = urllib.parse.urldefrag(seed)[0]
        _p_seed = urllib.parse.urlparse(_seed_no_frag)
        origin_base = f"{_p_seed.scheme}://{_p_seed.netloc}" if (_p_seed.scheme and _p_seed.netloc) else _seed_no_frag.rstrip("/")
        live_root = _safe_probe_root(_seed_no_frag, manifest, timeout=(3 if _in_mcp_stdio else 6), project_dir=store.project_dir)
        probe_count += 1
        if live_root.get("ok"):
            probed_urls.append(_seed_no_frag)
            try:
                from nexus.burp_ai_passive_intel import analyze_http_exchange_passively as _burpai_passive
                _burpai_passive(
                    url=_seed_no_frag,
                    method="GET",
                    request_headers={},
                    status_code=int(live_root.get("status") or 0),
                    response_headers=dict(live_root.get("headers") or {}),
                    response_body=str(live_root.get("body") or "")[:32768],
                    record_in_kb=True,
                )
            except Exception:
                pass
            base_clean = origin_base.rstrip("/")
            _root_body_s = str(live_root.get("body") or "")
            _root_ct = str((live_root.get("headers") or {}).get("content-type") or "").lower()
            soft_200_baseline = {
                "status": int(live_root.get("status") or 0),
                "content_type": _root_ct,
                "body_len": len(_root_body_s),
                "title_sig": _root_body_s[:160].strip(),
            }

            def _is_soft_200_spa_fallback(pr_obj: dict[str, Any]) -> bool:
                pb = str(pr_obj.get("body") or "")
                pct = str((pr_obj.get("headers") or {}).get("content-type") or "").lower()
                if "text/html" in pct and "text/html" in _root_ct and _root_body_s:
                    if abs(len(pb) - len(_root_body_s)) <= 40 and pb[:120].strip() == _root_body_s[:120].strip():
                        return True
                return False

            # Bounded, strictly read-only passive discovery within the exact CLI target origin only.
            # Probed concurrently (max_workers=3, respecting <=3 concurrent guardrail + 3.5s deadline)
            # so redirect-heavy origins never exceed native MCP stdio tool timeouts (~7s).
            openapi_found = False
            robots_disallow_paths: list[str] = []
            _disc_deadline = _time_di.monotonic() + (2.0 if _in_mcp_stdio else 5.0)
            _disc_rels = (
                ("/robots.txt", "/openapi.json", "/.well-known/openid-configuration", "/package.json", "/metrics", "/api-docs")
                if probe_discovery_files else ()
            )
            _disc_results: dict[str, dict[str, Any]] = {}
            if _disc_rels and not check_emergency_stop(store.project_dir):
                def _fetch_disc(rel_p: str) -> tuple[str, dict[str, Any]]:
                    if check_emergency_stop(store.project_dir) or _time_di.monotonic() > _disc_deadline:
                        return rel_p, {"ok": False, "skipped": True}
                    return rel_p, _safe_probe_root(base_clean + rel_p, manifest, timeout=2, project_dir=store.project_dir)

                with _cf_di.ThreadPoolExecutor(max_workers=3) as _pool:
                    for _rp, _pr in _pool.map(_fetch_disc, _disc_rels):
                        if not _pr.get("skipped"):
                            probe_count += 1
                            _disc_results[_rp] = _pr

            for probe_rel in _disc_rels:
                pr = _disc_results.get(probe_rel) or {}
                if pr.get("ok") and pr.get("status") == 200 and pr.get("body") and not _is_soft_200_spa_fallback(pr):
                    probed_urls.append(base_clean + probe_rel)
                    if probe_rel == "/robots.txt":
                        for ln in pr["body"].splitlines()[:30]:
                            if ln.lower().startswith(("disallow:", "allow:")):
                                val = ln.split(":", 1)[1].strip()
                                if val.startswith("/") and val != "/" and val not in extra_passive_paths:
                                    extra_passive_paths.append(val)
                                    if ln.lower().startswith("disallow:") and "*" not in val and val not in robots_disallow_paths:
                                        robots_disallow_paths.append(val)
                    elif probe_rel == "/openapi.json":
                        try:
                            spec_d = json.loads(pr["body"])
                            if isinstance(spec_d, dict) and isinstance(spec_d.get("paths"), dict):
                                openapi_found = True
                                extra_passive_paths.append("/openapi.json")
                                ops_ex = _extract_openapi_operations(spec_d, base_clean + probe_rel)
                                openapi_ops.extend(ops_ex)
                                for op_i in ops_ex:
                                    if op_i["path"] not in extra_passive_paths:
                                        extra_passive_paths.append(op_i["path"])
                                    for pm in op_i.get("parameters") or []:
                                        if pm not in discovered_params:
                                            discovered_params.append(pm)
                        except Exception:
                            pass
                    elif probe_rel == "/.well-known/openid-configuration":
                        try:
                            oidc = json.loads(pr["body"])
                            if isinstance(oidc, dict) and oidc.get("issuer"):
                                oidc_metadata = {
                                    "issuer": oidc.get("issuer"),
                                    "response_types_supported": oidc.get("response_types_supported") or [],
                                    "code_challenge_methods_supported": oidc.get("code_challenge_methods_supported") or [],
                                    "source_url": base_clean + probe_rel,
                                }
                                extra_passive_paths.append("/.well-known/openid-configuration")
                                auth_surfaces.append("/.well-known/openid-configuration")
                                for ok_k in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"):
                                    if oidc.get(ok_k):
                                        auth_surfaces.append(str(oidc[ok_k]))
                        except Exception:
                            pass
                    elif probe_rel == "/package.json":
                        try:
                            pkg_d = json.loads(pr["body"])
                            if isinstance(pkg_d, dict) and (pkg_d.get("dependencies") or pkg_d.get("devDependencies") or pkg_d.get("name")):
                                extra_passive_paths.append("/package.json")
                        except Exception:
                            pass
                    elif probe_rel == "/metrics":
                        mb = str(pr.get("body") or "")
                        if "# HELP " in mb or "# TYPE " in mb or "process_cpu_" in mb:
                            extra_passive_paths.append("/metrics")
                            exposed_observability.append({
                                "path": "/metrics",
                                "url": base_clean + "/metrics",
                                "kind": "prometheus_metrics",
                                "status": 200,
                                "evidence_excerpt": mb[:180],
                            })
                    elif probe_rel == "/api-docs":
                        ab = str(pr.get("body") or "")
                        if re.search(r"(swagger|openapi|api-docs|redoc)", ab, re.I):
                            extra_passive_paths.append("/api-docs")
                            exposed_observability.append({
                                "path": "/api-docs",
                                "url": base_clean + "/api-docs",
                                "kind": "api_documentation",
                                "status": 200,
                                "evidence_excerpt": ab[:180],
                            })
            # Bounded read-only check of up to 3 Disallow paths explicitly disclosed in /robots.txt (strictly Soft-200 filtered)
            for rd_p in robots_disallow_paths[:3]:
                if check_emergency_stop(store.project_dir) or _time_di.monotonic() > _disc_deadline:
                    break
                pr_rd = _safe_probe_root(base_clean + rd_p, manifest, timeout=2, project_dir=store.project_dir)
                probe_count += 1
                if not pr_rd.get("ok") and _time_di.monotonic() <= _disc_deadline:
                    # Retry once requesting JSON/plain directory index (handles Express serve-index HTML Content-Length bugs cleanly)
                    pr_rd = _safe_probe_root(
                        base_clean + rd_p,
                        manifest,
                        timeout=2,
                        project_dir=store.project_dir,
                        extra_headers={"Accept": "application/json, text/plain;q=0.9, */*;q=0.1"},
                    )
                    probe_count += 1
                if pr_rd.get("ok") and pr_rd.get("status") == 200 and pr_rd.get("body") and not _is_soft_200_spa_fallback(pr_rd):
                    rdb = str(pr_rd.get("body") or "")
                    probed_urls.append(base_clean + rd_p)
                    listed_files: list[str] = []
                    is_dir_list = False
                    try:
                        parsed_dir = json.loads(rdb)
                        if isinstance(parsed_dir, list) and parsed_dir and all(isinstance(x, str) for x in parsed_dir[:5]):
                            is_dir_list = True
                            listed_files = [str(x) for x in parsed_dir[:12]]
                    except Exception:
                        pass
                    if not is_dir_list:
                        is_dir_list = bool(re.search(r"(index of|listing directory|<ul id=\"files\"|parent directory|\.(?:md|bak|pdf|txt|yml|json|kdbx)\b)", rdb, re.I))
                        if is_dir_list:
                            listed_files = sorted(set(re.findall(r"""href\s*=\s*['"]([^'"?#]+)['"]""", rdb, re.I)))[:12]
                    if is_dir_list:
                        exposed_directories.append({
                            "path": rd_p,
                            "url": base_clean + rd_p,
                            "source": "/robots.txt",
                            "status": 200,
                            "sample_entries": listed_files,
                            "evidence_excerpt": rdb[:200],
                        })
                    else:
                        exposed_observability.append({
                            "path": rd_p,
                            "url": base_clean + rd_p,
                            "kind": "robots_disallowed_accessible",
                            "status": 200,
                            "evidence_excerpt": rdb[:180],
                        })
            if probe_discovery_files and not openapi_found and not check_emergency_stop(store.project_dir) and _time_di.monotonic() <= _disc_deadline:
                pr_sw = _safe_probe_root(base_clean + "/swagger.json", manifest, timeout=2, project_dir=store.project_dir)
                probe_count += 1
                if pr_sw.get("ok") and pr_sw.get("status") == 200 and pr_sw.get("body"):
                    try:
                        spec_d = json.loads(pr_sw["body"])
                        if isinstance(spec_d, dict) and isinstance(spec_d.get("paths"), dict):
                            probed_urls.append(base_clean + "/swagger.json")
                            extra_passive_paths.append("/swagger.json")
                            ops_ex = _extract_openapi_operations(spec_d, base_clean + "/swagger.json")
                            openapi_ops.extend(ops_ex)
                            for op_i in ops_ex:
                                if op_i["path"] not in extra_passive_paths:
                                    extra_passive_paths.append(op_i["path"])
                                for pm in op_i.get("parameters") or []:
                                    if pm not in discovered_params:
                                        discovered_params.append(pm)
                    except Exception:
                        pass

    # Preserve current run's live preflight probe data when refreshing with probe_live=False
    if not probe_live and prev_live_ok and isinstance(prev_run_di, dict):
        if not live_root.get("ok"):
            live_root["status"] = int(prev_run_di.get("live_http_status") or 0)
            live_root["headers"] = dict(prev_run_di.get("live_headers") or {})
        for prev_p in (prev_run_di.get("discovered_paths") or []):
            if prev_p not in extra_passive_paths:
                extra_passive_paths.append(prev_p)
        for prev_js in (prev_run_di.get("js_signals") or []):
            if prev_js not in js_signals:
                js_signals.append(prev_js)
        for prev_u in (prev_run_di.get("probed_urls") or []):
            if prev_u not in probed_urls:
                probed_urls.append(prev_u)
        probe_count = max(probe_count, int(prev_run_di.get("probe_count") or 0))
        for prev_a in (prev_run_di.get("auth_surfaces") or []):
            if prev_a not in auth_surfaces:
                auth_surfaces.append(prev_a)
        for prev_par in (prev_run_di.get("parameters") or []):
            if prev_par not in discovered_params:
                discovered_params.append(prev_par)
        prev_am = prev_run_di.get("application_model") or {}
        if isinstance(prev_am, dict):
            openapi_ops.extend(prev_am.get("openapi_operations") or [])
            forms_found.extend(prev_am.get("forms") or [])
            js_route_calls.extend(prev_am.get("js_route_calls") or [])
            exposed_sourcemaps.extend(prev_am.get("exposed_sourcemaps") or [])
            if not oidc_metadata and isinstance(prev_am.get("oidc_metadata"), dict):
                oidc_metadata = dict(prev_am["oidc_metadata"])

    hdrs = live_root.get("headers") or {}
    body = live_root.get("body") or ""

    # Detect CDN / Reverse Proxy / WAF & Web Server / Frameworks
    cdn_waf: list[str] = []
    for hk, hv_sub, lbl in _CDN_WAF_SIGNATURES:
        val = str(hdrs.get(hk) or "").lower()
        if val and (not hv_sub or hv_sub in val):
            if lbl not in cdn_waf:
                cdn_waf.append(lbl)

    technologies: list[str] = []
    for t in (p05.get("technologies") or []):
        tn = str(t.get("name") if isinstance(t, dict) else t).strip()
        if tn and tn not in technologies:
            technologies.append(tn)
    for hdr_k in ("server", "x-powered-by"):
        if hdrs.get(hdr_k) and hdrs[hdr_k] not in technologies:
            technologies.append(hdrs[hdr_k])
    for fw_lbl, pat in (
        ("React/SPA", r"(__REACT|react-dom|data-reactroot)"),
        ("Next.js", r"(__NEXT_DATA__|/_next/static)"),
        ("Vue.js", r"(__VUE__|vue\.runtime)"),
        ("Angular", r"(ng-version|angular\.min\.js)"),
        ("GraphQL Client", r"(/graphql|__schema|ApolloClient)"),
    ):
        if re.search(pat, body, re.I) and fw_lbl not in technologies:
            technologies.append(fw_lbl)

    # Extract scripts, links, third-party integrations, and route inventory
    js_bundles: list[str] = [str(a.get("url") if isinstance(a, dict) else a) for a in (p04.get("js_assets") or p03.get("js_urls") or [])]
    third_party_integrations: list[str] = []
    discovered_paths: list[str] = [str(e.get("path") or "/") for e in (p04.get("endpoints") or [])]
    for dp in (deep_inv.get("discovered_routes") or []):
        if dp not in discovered_paths:
            discovered_paths.append(dp)
    for dp in (js_intel.get("api_routes") or []):
        if dp not in discovered_paths:
            discovered_paths.append(dp)
    for dp in extra_passive_paths:
        if dp not in discovered_paths:
            discovered_paths.append(dp)

    _seed_no_frag_rel = urllib.parse.urldefrag(seed)[0] if seed else ""
    _p_seed_rel = urllib.parse.urlparse(_seed_no_frag_rel) if _seed_no_frag_rel else None
    _origin_rel = f"{_p_seed_rel.scheme}://{_p_seed_rel.netloc}" if (_p_seed_rel and _p_seed_rel.scheme and _p_seed_rel.netloc) else _seed_no_frag_rel.rstrip("/")
    for src in re.findall(r"""(?:src|href)\s*=\s*['"]([^'"]+)['"]""", body, re.I):
        src_clean = src.strip()
        if not src_clean or src_clean.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
            continue
        if src_clean.startswith(("http://", "https://")):
            rh = (urllib.parse.urlparse(src_clean).hostname or "").lower()
            if rh and rh != host and is_third_party_host(rh, manifest.primary_domain):
                if rh not in third_party_integrations:
                    third_party_integrations.append(rh)
            elif urllib.parse.urlparse(src_clean).path.lower().endswith((".js", ".mjs")) and src_clean not in js_bundles:
                js_bundles.append(src_clean)
        elif src_clean.startswith("/"):
            if src_clean not in discovered_paths:
                discovered_paths.append(src_clean)
            if src_clean.split("?", 1)[0].lower().endswith((".js", ".mjs")):
                full_js = f"{_origin_rel}{src_clean}"
                if full_js not in js_bundles:
                    js_bundles.append(full_js)
        elif src_clean.split("?", 1)[0].lower().endswith((".js", ".mjs")):
            # Handle relative script refs such as <script src="main.js" type="module"> (Angular/Vite/SPA)
            base_for_join = _seed_no_frag_rel if _seed_no_frag_rel.endswith("/") else f"{_origin_rel}/"
            full_js = urllib.parse.urljoin(base_for_join, src_clean)
            jp = urllib.parse.urlparse(full_js).path
            if jp and jp not in discovered_paths:
                discovered_paths.append(jp)
            if (urllib.parse.urlparse(full_js).hostname or "").lower() == host and full_js not in js_bundles:
                js_bundles.append(full_js)

    # Extract structured HTML forms, actions, query parameters & input field names from observed HTML
    if body:
        for fm in _extract_forms_from_html(body, seed):
            forms_found.append(fm)
            if fm["action"].startswith("/") and fm["action"] not in discovered_paths:
                discovered_paths.append(fm["action"])
            for pn in fm["input_names"]:
                if pn not in discovered_params:
                    discovered_params.append(pn)
    for act in re.findall(r"""action\s*=\s*['"]([^'"]+)['"]""", body, re.I):
        if act.startswith("/") and act not in discovered_paths:
            discovered_paths.append(act)
    for inp in re.findall(r"""<input[^>]+name\s*=\s*['"]([A-Za-z0-9_.\-]+)['"]""", body, re.I):
        if inp not in discovered_params:
            discovered_params.append(inp)
    for qp in re.findall(r"""[?&]([A-Za-z0-9_.\-]+)=""", body + " " + " ".join(discovered_paths)):
        if qp not in discovered_params:
            discovered_params.append(qp)

    # Bounded read-only inspection of up to 3 same-origin JS bundles + declared sourcemaps (strictly within exact CLI origin)
    # Prioritize primary app bundles (main.js, app.js, index.js, bundle.js) ahead of runtime/polyfill/vendor chunks.
    js_body_accum = ""
    if probe_live and live_root.get("ok") and not check_emergency_stop(store.project_dir):
        def _js_priority(u: str) -> tuple[int, str]:
            bn = Path(urllib.parse.urlparse(u).path).name.lower()
            if re.match(r"^(main|app|index|bundle)([.\-_].*)?\.m?js$", bn):
                return (0, bn)
            if any(k in bn for k in ("polyfill", "runtime", "vendor", "chunk-")):
                return (2, bn)
            return (1, bn)

        same_origin_js = sorted(
            [
                u for u in js_bundles
                if u.startswith(("http://", "https://")) and (urllib.parse.urlparse(u).hostname or "").lower() == host
            ],
            key=_js_priority,
        )[:3]
        import concurrent.futures as _cf_js
        import os as _os_js
        import time as _time_js
        _js_deadline = (
            _disc_deadline
            if "_disc_deadline" in locals()
            else (_time_js.monotonic() + (1.5 if _os_js.environ.get("STRIX_MCP_STDIO_BUDGET") == "1" else 4.0))
        )
        _js_fetched: dict[str, dict[str, Any]] = {}
        if same_origin_js and _time_js.monotonic() <= _js_deadline and not check_emergency_stop(store.project_dir):
            def _fetch_js_bundle(u_js: str) -> tuple[str, dict[str, Any]]:
                if check_emergency_stop(store.project_dir) or _time_js.monotonic() > _js_deadline:
                    return u_js, {"ok": False, "skipped": True}
                return u_js, _safe_probe_root(u_js, manifest, timeout=2, project_dir=store.project_dir, max_bytes=1572864)

            with _cf_js.ThreadPoolExecutor(max_workers=3) as _js_pool:
                for _ju, _jr in _js_pool.map(_fetch_js_bundle, same_origin_js):
                    if not _jr.get("skipped"):
                        probe_count += 1
                        _js_fetched[_ju] = _jr

        for jsu in same_origin_js:
            pr_js = _js_fetched.get(jsu) or {}
            if pr_js.get("ok") and pr_js.get("status") == 200 and pr_js.get("body"):
                probed_urls.append(jsu)
                jb_full = pr_js["body"]
                jb_scan = jb_full[:1572864]
                jb = jb_full[:64000]
                js_body_accum += "\n" + jb
                jc_found = _extract_js_route_calls(jb_full[:786432], jsu)
                js_route_calls.extend(jc_found)
                for jc_i in jc_found:
                    if not str(jc_i["endpoint"]).startswith("//") and jc_i["endpoint"] not in discovered_paths:
                        discovered_paths.append(jc_i["endpoint"])
                for route_m in re.findall(r"""['"`](/[a-zA-Z0-9_./:\-${}]{2,100})['"`]""", jb_scan):
                    if route_m.startswith("//"):
                        continue
                    if any(seg in route_m.lower() for seg in ("/api", "/rest/", "/v1", "/v2", "/b2b/", "/graphql", "/auth", "/admin", "/internal", "/debug", "/config", "/user", "/profile", "/upload", "/download", "/order", "/checkout", "/billing", "/coupon", "/search", "/files", "/ftp", "/metrics", "/reset", "/invite", "/feedback", "/basket", "/challenge", "/securityquestion", "/whoami", "/application-configuration", "/application-version")):
                        clean_r = route_m.split("?", 1)[0].split("`", 1)[0].strip()
                        if clean_r and not clean_r.startswith("//") and clean_r not in discovered_paths and len(discovered_paths) < 160:
                            discovered_paths.append(clean_r)
                # Extract client-side SPA routes (Angular/React/Vue router definitions & navigate calls) across full bundle
                _spa_cands = re.findall(r"""\bpath\s*:\s*['"`]([a-zA-Z0-9_\-/:]{2,45})['"`]""", jb_scan)
                _spa_cands += re.findall(r"""navigate\(\s*\[\s*['"`](/[a-zA-Z0-9_\-/]{2,45})['"`]""", jb_scan)
                for spa_r in _spa_cands:
                    if any(k in spa_r.lower() for k in ("search", "track", "admin", "score", "contact", "feedback", "login", "register", "basket", "profile", "wallet", "order", "complain", "recycle", "forgot", "accounting", "deluxe")):
                        norm_spa = f"/#/{spa_r.lstrip('/')}"
                        if norm_spa not in client_side_routes and len(client_side_routes) < 30:
                            client_side_routes.append(norm_spa)
                for qjs in re.findall(r"""[?&]([A-Za-z0-9_.\-]+)=""", jb_scan):
                    if qjs not in discovered_params and len(discovered_params) < 50:
                        discovered_params.append(qjs)
                # Scan FULL bundle (up to 1.5MB, not truncated at 64KB!) for DOM/XSS/storage/postMessage sinks
                for sig_lbl, sig_pat in (
                    ("localStorage_token_sink", r"localStorage\.setItem\s*\("),
                    ("postMessage_wildcard", r"postMessage\s*\([^)]*['\"]\*['\"]"),
                    ("dom_innerhtml_sink", r"(?:bypassSecurityTrustHtml|bypassSecurityTrustUrl|innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write)\b"),
                    ("angular_bypass_trust_html", r"bypassSecurityTrustHtml\b"),
                    ("cleartext_websocket", r"ws://"),
                    ("sourcemap_ref", r"sourceMappingURL\s*="),
                    ("graphql_ref", r"(/graphql|__schema)"),
                ):
                    if re.search(sig_pat, jb_scan, re.I) and sig_lbl not in js_signals:
                        js_signals.append(sig_lbl)
                # Verify declared same-origin sourcemap (max 1 per bundle, strictly read-only)
                sm_m = re.search(r"sourceMappingURL\s*=\s*([^\s'\"*]+)", jb_scan[-4096:] + "\n" + jb)
                if sm_m and len(exposed_sourcemaps) < 2:
                    sm_ref = sm_m.group(1).strip()
                    sm_url = urllib.parse.urljoin(jsu, sm_ref)
                    if (urllib.parse.urlparse(sm_url).hostname or "").lower() == host:
                        pr_sm = _safe_probe_root(sm_url, manifest, timeout=2, project_dir=store.project_dir)
                        probe_count += 1
                        if pr_sm.get("ok") and pr_sm.get("status") == 200 and pr_sm.get("body"):
                            try:
                                sm_doc = json.loads(pr_sm["body"])
                                if isinstance(sm_doc, dict) and (sm_doc.get("sources") or sm_doc.get("mappings")):
                                    probed_urls.append(sm_url)
                                    sm_path = urllib.parse.urlparse(sm_url).path
                                    if sm_path and sm_path not in discovered_paths:
                                        discovered_paths.append(sm_path)
                                    exposed_sourcemaps.append({
                                        "url": sm_url,
                                        "path": sm_path,
                                        "sources": [str(s) for s in (sm_doc.get("sources") or [])[:12]],
                                        "from_js": jsu,
                                    })
                            except Exception:
                                pass

    # Parse Set-Cookie posture & auth surfaces from observed live responses
    cookies_meta: list[dict[str, Any]] = []
    for raw_ck in (live_root.get("set_cookies") or []):
        parts_ck = [p.strip() for p in str(raw_ck).split(";") if p.strip()]
        if not parts_ck:
            continue
        ck_name = parts_ck[0].split("=", 1)[0].strip()
        flags_low = {p.lower().split("=", 1)[0].strip() for p in parts_ck[1:]}
        cookies_meta.append({
            "name": ck_name,
            "httponly": "httponly" in flags_low,
            "secure": "secure" in flags_low,
            "samesite": "samesite" in flags_low,
        })
    if not cookies_meta and not probe_live and prev_live_ok and isinstance(prev_run_di, dict):
        cookies_meta = list(prev_run_di.get("cookies") or [])
    for dp in discovered_paths:
        if re.search(r"(login|signin|auth|token|session|oauth|oidc|register|reset|profile|account)", dp, re.I):
            if dp not in auth_surfaces:
                auth_surfaces.append(dp)
    api_routes = sorted({
        dp for dp in discovered_paths
        if not dp.startswith("//") and re.search(r"(/api/|/v[1-9]/|/b2b/|/graphql|openapi\.json|swagger\.json|/rest/)", dp, re.I)
    })[:60]

    # Pull routes & findings from p08 to feed iterative discovery signals
    p08 = store.load_dataset("p08_validated_findings", {}) or {}
    f_blob = " ".join(
        f"{f.get('finding_class', '')} {f.get('methodology_id', '')} {f.get('endpoint', '')} {f.get('title', '')}"
        for f in (p08.get("all_findings") or [])
    ).lower()
    all_surface_blob = (" ".join(discovered_paths) + " " + body[:8000] + " " + js_body_accum[:8000] + " " + f_blob).lower()

    signals = {
        "is_local_dir": is_local_dir,
        "has_http": seed.startswith(("http://", "https://")),
        "has_js": bool(js_bundles) or ".js" in all_surface_blob,
        "has_sourcemap": ".js.map" in all_surface_blob or "sourcemap" in all_surface_blob,
        "has_api": bool(re.search(r"(/api/|/v[1-9]/|openapi|swagger|/rest/)", all_surface_blob)),
        "has_openapi": bool(re.search(r"(openapi\.json|swagger\.json|/docs|/redoc)", all_surface_blob)),
        "has_graphql": "graphql" in all_surface_blob,
        "has_graphql_or_api": ("graphql" in all_surface_blob) or bool(re.search(r"(/api/|openapi|swagger)", all_surface_blob)),
        "has_websocket": bool(re.search(r"(ws://|wss://|/ws\b|websocket)", all_surface_blob)),
        "has_auth": bool(re.search(r"(login|signin|auth|token|session|mfa|2fa|totp|jwt)", all_surface_blob)) or bool(live_root.get("set_cookies")),
        "has_auth_or_recovery": bool(re.search(r"(login|signin|auth|reset|recover|forgot|password)", all_surface_blob)),
        "has_auth_or_api": bool(re.search(r"(login|auth|token|jwt|/api/|openapi)", all_surface_blob)),
        "has_sso_or_auth": bool(re.search(r"(oauth|oidc|openid-configuration|saml|sso|authorize|login|auth)", all_surface_blob)),
        "has_admin": bool(re.search(r"(admin|staff|manage|internal|console|dashboard)", all_surface_blob)),
        "has_upload": bool(re.search(r"(upload|attachment|avatar|import|media|file)", all_surface_blob)),
        "has_payment": bool(re.search(r"(pay|payment|checkout|cart|coupon|discount|billing|subscription|invoice|order|price)", all_surface_blob)),
        "has_xml_or_api": bool(re.search(r"(xml|soap|saml|/api/)", all_surface_blob)),
    }

    functionality: list[str] = []
    for fname, skey in (
        ("Web Frontend / JavaScript Application", "has_js"),
        ("REST / OpenAPI Service", "has_api"),
        ("GraphQL API", "has_graphql"),
        ("WebSocket Real-Time Channel", "has_websocket"),
        ("Authentication & Session Management", "has_auth"),
        ("SSO / OIDC / OAuth Identity", "has_sso_or_auth"),
        ("Administrative Functionality", "has_admin"),
        ("File Upload / Media Handling", "has_upload"),
        ("Payment / Subscription / E-Commerce Workflow", "has_payment"),
    ):
        if signals.get(skey):
            functionality.append(fname)

    subdomains_map = deep_inv.get("subdomain_histories") or {}
    sub_list = list(subdomains_map.values()) if subdomains_map else [
        {"subdomain": host, "scope_status": "IN_SCOPE_AUTHORIZED", "live_status": f"HTTP {live_root.get('status', 0)}" if live_root.get("ok") else "unprobed"}
    ]

    policy_map = map_bug_bounty_program_policy(manifest, program_rules=program_rules)

    # Deduplicate structured application artifacts while preserving source attribution
    def _dedup_dicts(items: list[dict[str, Any]], key_fn: Any) -> list[dict[str, Any]]:
        seen_k: set[str] = set()
        out_l: list[dict[str, Any]] = []
        for it in items:
            k = str(key_fn(it))
            if k not in seen_k:
                seen_k.add(k)
                out_l.append(it)
        return out_l

    openapi_ops_u = _dedup_dicts(openapi_ops, lambda x: f"{x.get('method')}:{x.get('path')}")[:60]
    forms_u = _dedup_dicts(forms_found, lambda x: f"{x.get('method')}:{x.get('action')}:{','.join(x.get('input_names') or [])}")[:20]
    js_calls_u = _dedup_dicts(js_route_calls, lambda x: f"{x.get('method')}:{x.get('endpoint')}")[:40]
    sourcemaps_u = _dedup_dicts(exposed_sourcemaps, lambda x: x.get("path") or x.get("url"))[:10]

    object_id_surfaces, workflows_detected, relationships = _build_workflows_and_relationships(
        seed=seed,
        discovered_paths=sorted(set(discovered_paths))[:80],
        forms=forms_u,
        openapi_ops=openapi_ops_u,
        js_calls=js_calls_u,
        discovered_params=discovered_params[:40],
        cookies_meta=cookies_meta[:15],
        hdrs=hdrs,
    )
    security_posture = {
        "has_csp": "content-security-policy" in hdrs,
        "has_hsts": "strict-transport-security" in hdrs,
        "has_xfo": "x-frame-options" in hdrs,
        "has_xcto": "x-content-type-options" in hdrs,
        "has_referrer_policy": "referrer-policy" in hdrs,
        "cache_control": str(hdrs.get("cache-control") or ""),
        "cors_acao": str(hdrs.get("access-control-allow-origin") or ""),
        "cors_acac": str(hdrs.get("access-control-allow-credentials") or ""),
        "weak_cookies": [
            c["name"] for c in cookies_meta
            if not c.get("httponly") or not c.get("samesite") or (parsed.scheme == "https" and not c.get("secure"))
        ],
    }

    # Build deduplicated structured Endpoint Intelligence keyed by (method, path, params)
    endpoints_intelligence: list[dict[str, Any]] = []
    _ep_seen: set[tuple[str, str, tuple[str, ...]]] = set()
    _origin_ep = f"{parsed.scheme}://{parsed.netloc}" if (parsed.scheme and parsed.netloc) else seed.rstrip("/")

    def _add_ep_intel(path_v: str, method_v: str = "GET", params_v: list[str] | None = None, src_v: str = "preflight", auth_v: str = "unknown") -> None:
        if not path_v or path_v.startswith("//"):
            return
        m_u = str(method_v or "GET").upper()
        p_t = tuple(sorted({str(x) for x in (params_v or []) if x}))
        k = (m_u, path_v, p_t)
        if k in _ep_seen or len(endpoints_intelligence) >= 80:
            return
        _ep_seen.add(k)
        endpoints_intelligence.append({
            "url": f"{_origin_ep}{path_v}" if path_v.startswith("/") else path_v,
            "origin": _origin_ep,
            "path": path_v,
            "method": m_u,
            "parameters": list(p_t),
            "auth_requirement": auth_v,
            "discovery_source": src_v,
            "technology_context": technologies[:4],
            "investigation_status": "untested",
        })

    for op_i in openapi_ops_u:
        _add_ep_intel(str(op_i.get("path") or ""), str(op_i.get("method") or "GET"), list(op_i.get("parameters") or []), src_v=str(op_i.get("source_url") or "/openapi.json"), auth_v="declared" if op_i.get("auth_declared") else "unspecified")
    for jc_i in js_calls_u:
        _add_ep_intel(str(jc_i.get("endpoint") or ""), str(jc_i.get("method") or "GET"), [], src_v=str(jc_i.get("source_url") or "js_bundle"))
    for fm_i in forms_u:
        _add_ep_intel(str(fm_i.get("action") or "/"), str(fm_i.get("method") or "POST"), list(fm_i.get("input_names") or []), src_v="html_form")
    for dp_i in sorted(set(api_routes + [d["path"] for d in exposed_directories] + [o["path"] for o in exposed_observability]))[:40]:
        _add_ep_intel(dp_i, "GET", [], src_v="passive_discovery")

    from nexus.execution_trace import sanitize_untrusted_target_text as _san_untrusted
    for _ed in exposed_directories:
        if isinstance(_ed, dict) and _ed.get("evidence_excerpt"):
            _ed["evidence_excerpt"] = _san_untrusted(_ed["evidence_excerpt"], max_len=180)
    for _eo in exposed_observability:
        if isinstance(_eo, dict) and _eo.get("evidence_excerpt"):
            _eo["evidence_excerpt"] = _san_untrusted(_eo["evidence_excerpt"], max_len=180)
    technologies = [_san_untrusted(t, max_len=80) for t in technologies if str(t or "").strip()]
    if isinstance(hdrs, dict) and hdrs.get("server"):
        hdrs["server"] = _san_untrusted(hdrs["server"], max_len=100)

    application_model = {
        "forms": forms_u,
        "openapi_operations": openapi_ops_u,
        "js_route_calls": js_calls_u,
        "exposed_sourcemaps": sourcemaps_u,
        "exposed_directories": exposed_directories[:10],
        "exposed_observability": exposed_observability[:10],
        "client_side_routes": client_side_routes[:30],
        "endpoints_intelligence": endpoints_intelligence,
        "soft_200_baseline": soft_200_baseline,
        "oidc_metadata": oidc_metadata,
        "object_id_surfaces": object_id_surfaces,
        "workflows_detected": workflows_detected,
        "relationships": relationships,
        "security_posture": security_posture,
    }

    profile = {
        "updated_at": utc_now(),
        "project_id": manifest.project_id,
        "run_id": eff_run_id,
        "primary_domain": manifest.primary_domain,
        "seed_url": seed,
        "environment": manifest.environment,
        "live_probed": bool((probe_live and live_root.get("ok")) or (not probe_live and prev_live_ok)),
        "probe_count": probe_count,
        "probed_urls": probed_urls[:12],
        "dns_ips": dns_ips,
        "live_http_status": live_root.get("status", 0),
        "web_server": str(hdrs.get("server") or ""),
        "live_headers": {k: v for k, v in list(hdrs.items())[:25]},
        "cookies": cookies_meta[:15],
        "technologies": technologies,
        "cdn_waf_proxy": cdn_waf,
        "infrastructure": {
            "dns_ips": dns_ips,
            "web_server": str(hdrs.get("server") or ""),
            "cdn_waf_proxy": cdn_waf,
            "scheme": parsed.scheme or "",
            "port": parsed.port or (443 if parsed.scheme == "https" else (80 if parsed.scheme == "http" else 0)),
        },
        "js_bundles": js_bundles[:30],
        "js_signals": js_signals,
        "api_routes": api_routes,
        "auth_surfaces": auth_surfaces[:20],
        "parameters": sorted(set(discovered_params))[:40],
        "discovered_paths": sorted(set(discovered_paths))[:80],
        "third_party_integrations": third_party_integrations,
        "trust_boundaries": [
            {"boundary": "Browser / Client JS -> Backend API", "controls": "Server-side authn/authz, input validation, CORS, CSP"},
            {"boundary": "CDN / Reverse Proxy -> Origin Server", "controls": "Host/header normalization, cache key isolation"},
            *([{"boundary": "Application -> Third-Party Integrations", "controls": f"External hosts strictly out of active scope ({', '.join(third_party_integrations[:5])})"}] if third_party_integrations else []),
        ],
        "functionality_detected": functionality,
        "application_model": application_model,
        "signals": signals,
        "subdomains": sub_list,
        "program_policy": policy_map,
    }
    try:
        kg_summary = build_application_attack_graph(store, manifest, profile)
        profile["attack_surface_graph"] = kg_summary
    except Exception:
        profile["attack_surface_graph"] = {}
    if eff_run_id and hasattr(store, "save_run_dataset"):
        store.save_run_dataset(eff_run_id, "nexus_domain_intelligence", profile)
    store.save_dataset("nexus_domain_intelligence", profile)
    return profile


# ==============================================================================
# 3. OUT-OF-THE-BOX MULTI-PERSPECTIVE HYPOTHESIS GENERATOR
# ==============================================================================

def generate_out_of_the_box_hypotheses(
    store: AssessmentStateStore,
    domain_intel: dict[str, Any],
) -> list[dict[str, Any]]:
    """
    Generate ranked, evidence-backed, relationship-driven security hypotheses across all 6
    vulnerability domains (Auth/Session, Authorization, API, Injection/Client-Side,
    Business Logic, Infrastructure/Config) grounded in the living Application Model &
    Knowledge Graph. Never reports a hypothesis as a confirmed vulnerability.
    """
    sig = domain_intel.get("signals") or {}
    paths = domain_intel.get("discovered_paths") or []
    params = domain_intel.get("parameters") or []
    app_model = domain_intel.get("application_model") or {}
    forms = app_model.get("forms") or []
    openapi_ops = app_model.get("openapi_operations") or []
    js_calls = app_model.get("js_route_calls") or []
    obj_surfaces = app_model.get("object_id_surfaces") or []
    workflows = app_model.get("workflows_detected") or []
    posture = app_model.get("security_posture") or {}
    sourcemaps = app_model.get("exposed_sourcemaps") or []
    oidc_meta = app_model.get("oidc_metadata") or {}
    js_sigs = domain_intel.get("js_signals") or []
    cookies = domain_intel.get("cookies") or []
    hyps: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    def _add(
        *,
        component: str,
        perspective_agent: str,
        title: str,
        intended_purpose: str,
        application_assumptions: str,
        assumption_failure_modes: str,
        cross_feature_interactions: str,
        scanner_blind_spots: str,
        recommended_methodologies: list[str],
        supporting_evidence: str,
        domain: str = "api_security",
        priority_score: int = 70,
        affected_endpoints: list[str] | None = None,
        affected_parameters: list[str] | None = None,
        relationships_used: list[str] | None = None,
        vulnerability_classes: list[str] | None = None,
        recommended_tools: list[str] | None = None,
        prerequisites: str = "Within authorized CLI target scope",
        safe_verification_steps: str = "Verify with benign control vs targeted probe and capture full HTTP response diff.",
        counterevidence_criteria: str = "Reject if server enforces control consistently across verbs/headers or returns SPA Soft-200 catch-all.",
    ) -> None:
        hkey = hashlib.sha256(f"{component}|{perspective_agent}|{title}".lower().encode()).hexdigest()[:12]
        if hkey in seen_keys:
            return
        seen_keys.add(hkey)
        valid_mids = [m for m in recommended_methodologies if m in METHODOLOGY_BY_ID]
        eps = sorted({str(e) for e in (affected_endpoints or []) if str(e).strip()})[:10]
        prs = sorted({str(p) for p in (affected_parameters or []) if str(p).strip()})[:12]
        hyps.append({
            "hypothesis_id": f"OOB-HYP-{len(hyps)+1:03d}",
            "dedup_key": hkey,
            "priority_score": max(1, min(100, int(priority_score))),
            "domain": domain,
            "component": component,
            "perspective_agent": perspective_agent,
            "perspective_agent_name": AGENT_ID_TO_NAME.get(perspective_agent, perspective_agent),
            "title": title,
            "affected_endpoints": eps,
            "endpoints": eps,
            "affected_parameters": prs,
            "relationships_used": list(relationships_used or [])[:6],
            "vulnerability_classes": list(vulnerability_classes or [])[:6],
            "intended_purpose": intended_purpose,
            "application_assumptions": application_assumptions,
            "assumption_failure_modes": assumption_failure_modes,
            "cross_feature_interactions": cross_feature_interactions,
            "scanner_blind_spots": scanner_blind_spots,
            "recommended_methodologies": valid_mids,
            "methodology_ids": valid_mids,
            "recommended_tools": list(recommended_tools or ["curl", "httpx"])[:6],
            "prerequisites": prerequisites,
            "safe_verification_steps": safe_verification_steps,
            "counterevidence_criteria": counterevidence_criteria,
            "supporting_evidence": supporting_evidence,
            "status": "hypothesized",
            "created_at": utc_now(),
        })

    # 1. AUTHORIZATION — Unauthenticated Admin / Internal Routes (BFLA)
    admin_eps = sorted({
        *(p for p in paths if re.search(r"/(?:admin|internal|debug|metrics|staff|manage|console|platform-admin)\b", p, re.I)),
        *(op["path"] for op in openapi_ops if not op.get("auth_declared") and re.search(r"(admin|internal|debug|metrics|config)", op["path"], re.I)),
        *(jc["endpoint"] for jc in js_calls if jc.get("role_hint") == "admin_role_referenced" or re.search(r"/(?:admin|internal|debug)", jc["endpoint"], re.I)),
    })
    if admin_eps:
        _add(
            component="Administrative & Internal Control Plane",
            perspective_agent="AG-08",
            domain="authorization",
            priority_score=95,
            title="Server-Side BFLA / Missing Authorization on Discovered Admin & Internal Routes",
            affected_endpoints=admin_eps[:8],
            relationships_used=["FRONTEND_CALLS_API -> admin_role_referenced", "UNAUTHENTICATED_SENSITIVE_OP"],
            vulnerability_classes=["BFLA (CWE-285/CWE-862)", "Vertical Privilege Escalation (CWE-269)", "Information Disclosure (CWE-200)"],
            intended_purpose="Restrict administrative/internal management endpoints to privileged operators.",
            application_assumptions="Developers assume hiding admin routes in JS/robots.txt or checking roles client-side prevents direct access.",
            assumption_failure_modes="Direct unauthenticated or low-privilege HTTP requests to admin/internal routes may return sensitive data or permit privileged actions.",
            cross_feature_interactions="JS bundle/OpenAPI/robots.txt route disclosure -> direct backend endpoint -> missing server-side RBAC middleware.",
            scanner_blind_spots="Scanners do not link frontend admin guards or OpenAPI unauthenticated operations to direct BFLA probes.",
            recommended_methodologies=["bfla_assessment", "vertical_authz", "api_authorization", "info_disclosure"],
            recommended_tools=["curl", "httpx", "ffuf"],
            safe_verification_steps="Issue unauthenticated GET/OPTIONS probes to each discovered admin/internal route and compare status/JSON body against 404/Soft-200 baseline.",
            counterevidence_criteria="Reject if endpoint returns 401/403 consistently or matches SPA HTML 404 catch-all.",
            supporting_evidence=f"Discovered admin/internal endpoints: {admin_eps[:6]}",
        )

    # 2. AUTHORIZATION — Object-ID Surfaces (BOLA / IDOR)
    if obj_surfaces:
        oid_eps = [
            (o.get("endpoint") if isinstance(o, dict) else str(o))
            for o in obj_surfaces[:8]
            if (isinstance(o, dict) and o.get("endpoint")) or (isinstance(o, str) and o.strip())
        ]
        oid_params = sorted({p for o in obj_surfaces if isinstance(o, dict) for p in (o.get("object_id_params") or [])})
        _add(
            component="Object-Level Resource Access (BOLA/IDOR)",
            perspective_agent="AG-08",
            domain="authorization",
            priority_score=92,
            title="Cross-Account / Unauthenticated Object Access via Exposed Resource Identifiers",
            affected_endpoints=oid_eps,
            affected_parameters=oid_params,
            relationships_used=["REFERENCES_OBJECT_ID -> owner_id/tenant_id boundary"],
            vulnerability_classes=["BOLA / IDOR (CWE-639)", "Excessive Data Exposure (CWE-200)"],
            intended_purpose="Retrieve or modify user-owned records scoped strictly to the authenticated owner.",
            application_assumptions="Developers assume callers only pass their own numeric/predictable object IDs.",
            assumption_failure_modes="Requesting another user's object ID (e.g., /orders/1001 vs /orders/1002 or ?user_id=2) may return unauthorized records if server-side ownership checks are missing.",
            cross_feature_interactions="Auth/token layer <-> resource ID lookup <-> database owner_id filter.",
            scanner_blind_spots="Scanners cannot tell whether returned record JSON belongs to User A or User B without differential comparison.",
            recommended_methodologies=["bola_idor", "horizontal_authz", "api_authorization", "excessive_data_exposure"],
            recommended_tools=["curl", "httpx"],
            prerequisites="Unauthenticated exposure verifiable directly; multi-user horizontal comparison requires authorized test accounts.",
            safe_verification_steps="Compare response for two distinct object IDs (e.g., ID 1 vs ID 2) unauthenticated and/or across authorized synthetic test tokens.",
            counterevidence_criteria="Reject if object is intentionally public catalog data or returns 401/403/404 for non-owned IDs.",
            supporting_evidence=f"Object-ID endpoints: {oid_eps[:5]}, id_params={oid_params[:5]}",
        )

    # 3. API SECURITY — Mass Assignment / Privileged DTO Properties
    priv_ops = [op for op in openapi_ops if op.get("privileged_dto_fields")]
    priv_form_eps = [fm["action"] for fm in forms if any(p.lower() in _PRIVILEGED_DTO_FIELDS for p in (fm.get("input_names") or []))]
    if priv_ops or priv_form_eps:
        ma_eps = sorted({*(op["path"] for op in priv_ops), *priv_form_eps})
        ma_fields = sorted({f for op in priv_ops for f in (op.get("privileged_dto_fields") or [])})
        _add(
            component="API DTO & Mass Assignment Surface",
            perspective_agent="AG-06",
            domain="api_security",
            priority_score=90,
            title="Mass Assignment / Privileged Property Binding on Profile, Order & Account Mutations",
            affected_endpoints=ma_eps[:8],
            affected_parameters=ma_fields[:10],
            relationships_used=["ACCEPTS_PRIVILEGED_DTO -> server-side model binding"],
            vulnerability_classes=["Mass Assignment / BOPLA (CWE-915)", "Vertical Privilege Escalation (CWE-269)"],
            intended_purpose="Update safe user-editable attributes without allowing callers to overwrite role, price, or ownership fields.",
            application_assumptions="Developers assume clients only send UI-exposed fields and bind JSON bodies directly into models.",
            assumption_failure_modes="Supplying privileged DTO fields (role, isAdmin, plan, price, discount) may elevate privileges or alter financial invariants.",
            cross_feature_interactions="OpenAPI schema / form fields -> backend ORM/JSON binder -> authorization/billing state.",
            scanner_blind_spots="Generic fuzzers do not read OpenAPI DTO property names or verify persisted state changes.",
            recommended_methodologies=["mass_assignment", "api_security", "input_validation", "excessive_data_exposure"],
            recommended_tools=["curl", "strix-api-audit"],
            safe_verification_steps="Submit a benign update payload vs one including a privileged field (e.g., role/tier) on an authorized test record and inspect whether the server ignores or persists it.",
            counterevidence_criteria="Reject if server strips/rejects extra fields (400/422) and persisted state remains unchanged.",
            supporting_evidence=f"Privileged DTO fields {ma_fields[:6]} on {ma_eps[:5]}",
        )

    # 4. INJECTION & CLIENT-SIDE — Parameterized Input (SQLi, XSS, Path Traversal, SSTI, Open Redirect)
    low_params = {p.lower(): p for p in params}
    sqli_xss_hits = [low_params[k] for k in _INPUT_INJECTION_PARAMS["sqli_xss"] if k in low_params]
    file_hits = [low_params[k] for k in _INPUT_INJECTION_PARAMS["path_file"] if k in low_params]
    redir_hits = [low_params[k] for k in _INPUT_INJECTION_PARAMS["redirect_ssrf"] if k in low_params]
    input_eps = sorted({
        *(ep for ep in paths if re.search(r"(search|query|filter|lookup|files|file|download|render|preview|redirect|comment|profile)", ep, re.I)),
        *(op["path"] for op in openapi_ops if op.get("parameters")),
        *(fm["action"] for fm in forms if fm.get("input_names")),
    })
    if sqli_xss_hits or input_eps:
        _add(
            component="Dynamic Input, Search & Parameter Processing",
            perspective_agent="AG-04",
            domain="injection_client",
            priority_score=88 if sqli_xss_hits else 76,
            title="Server-Side Injection (SQLi/SSTI) & Reflected XSS on Parameterized Endpoints",
            affected_endpoints=input_eps[:8] or paths[:5],
            affected_parameters=(sqli_xss_hits or params)[:10],
            relationships_used=["Endpoint -> ACCEPTS_PARAM -> backend query / HTML renderer"],
            vulnerability_classes=["SQL Injection (CWE-89)", "Reflected XSS (CWE-79)", "SSTI (CWE-1336)"],
            intended_purpose="Filter records or render user-supplied query terms safely via parameterized queries and context-aware output encoding.",
            application_assumptions="Developers assume search/query inputs are harmless text or rely solely on client-side validation.",
            assumption_failure_modes="Unparameterized SQL string concatenation leaks DB errors or alters row counts; unencoded HTML reflection enables script execution.",
            cross_feature_interactions="Query/form input -> backend SQL/template engine -> response Content-Type & CSP.",
            scanner_blind_spots="Blind fuzzing misses context-specific differential checks (benign baseline vs syntax probe vs boolean tautology).",
            recommended_methodologies=["sql_injection", "reflected_xss", "input_validation", "output_encoding", "template_injection_detection", "error_handling_assessment"],
            recommended_tools=["curl", "sqlmap", "dalfox", "nuclei"],
            safe_verification_steps="Send benign baseline, syntax boundary probe (single quote / boolean differential), and harmless HTML marker (`<strix_probe>`); compare response diffs & Content-Type.",
            counterevidence_criteria="Reject reflected strings inside JSON/escaped HTML or generic 500s without reproducible differential/error proof.",
            supporting_evidence=f"Observed input params={sqli_xss_hits[:6]}, parameterized routes={input_eps[:5]}",
        )

    if file_hits or sig.get("has_upload") or any(re.search(r"(file|download|export|upload|avatar|doc|media)", p, re.I) for p in paths):
        file_eps = sorted({p for p in paths if re.search(r"(file|download|export|upload|avatar|doc|media)", p, re.I)})
        _add(
            component="File Download, Export & Upload Handling",
            perspective_agent="AG-04",
            domain="injection_client",
            priority_score=87,
            title="Path Traversal / Arbitrary File Read & Unsafe File Upload Validation",
            affected_endpoints=file_eps[:8],
            affected_parameters=file_hits[:8],
            relationships_used=["Endpoint -> file/name param -> filesystem path resolution"],
            vulnerability_classes=["Path Traversal (CWE-22)", "Unrestricted File Upload (CWE-434)", "Local File Inclusion (CWE-98)"],
            intended_purpose="Serve or accept user files strictly within an isolated per-user storage directory.",
            application_assumptions="Developers assume filename parameters stay within the intended folder and MIME types match file content.",
            assumption_failure_modes="Missing path canonicalization allows `../` traversal out of the base directory; weak upload checks accept unexpected extensions or cross-user reads.",
            cross_feature_interactions="Filename parameter / multipart upload -> OS path join -> HTTP response Content-Type.",
            scanner_blind_spots="Scanners do not compare valid filename baseline vs canonicalized traversal differential.",
            recommended_methodologies=["path_traversal", "local_file_inclusion", "file_upload_security"],
            recommended_tools=["curl", "ffuf"],
            safe_verification_steps="Compare baseline valid file fetch vs benign traversal probe (`../` normalization test) and verify whether out-of-root content is returned.",
            counterevidence_criteria="Reject if traversal sequences are normalized/rejected (400/403/404) or return identical error/SPA fallback.",
            supporting_evidence=f"File routes={file_eps[:5]}, file_params={file_hits[:5]}",
        )

    if redir_hits:
        _add(
            component="Redirect & URL Handling Parameters",
            perspective_agent="AG-04",
            domain="injection_client",
            priority_score=80,
            title="Open Redirect & Server-Side URL Fetch Validation on URL/Redirect Parameters",
            affected_endpoints=input_eps[:6],
            affected_parameters=redir_hits[:6],
            relationships_used=["Endpoint -> redirect/url param -> Location header / outbound fetch"],
            vulnerability_classes=["Open Redirect (CWE-601)", "SSRF (CWE-918)"],
            intended_purpose="Redirect users only to same-origin paths after auth/actions.",
            application_assumptions="Developers assume redirect/next/callback URLs point to internal application routes.",
            assumption_failure_modes="Unvalidated external hosts or protocol-relative URLs in Location headers allow phishing/token leakage.",
            cross_feature_interactions="Auth/OAuth callback <-> redirect parameter <-> session/token handoff.",
            scanner_blind_spots="Scanners often miss Location header validation vs body reflection.",
            recommended_methodologies=["open_redirect_assessment", "ssrf_assessment"],
            recommended_tools=["curl", "httpx"],
            safe_verification_steps="Test benign same-origin redirect vs non-routable `.invalid` external URL and inspect `Location` header (strictly within egress policy).",
            counterevidence_criteria="Reject if server enforces relative-path allowlist or strips external authority.",
            supporting_evidence=f"Redirect/URL parameters observed: {redir_hits[:6]}",
        )

    # 5. AUTHENTICATION & SESSION — Weak Cookies, JWT/OIDC, Password Reset, Missing CSRF
    weak_cks = posture.get("weak_cookies") or []
    csrf_missing_forms = [fm for fm in forms if fm.get("method") in ("POST", "PUT", "DELETE") and not fm.get("has_csrf_token")]
    if sig.get("has_auth") or sig.get("has_sso_or_auth") or weak_cks or oidc_meta:
        auth_eps = sorted({*(domain_intel.get("auth_surfaces") or []), *(p for p in paths if re.search(r"(auth|login|token|session|reset|recover|mfa|oauth|oidc)", p, re.I))})
        auth_pri = 91 if (weak_cks or oidc_meta or any("token" in e.lower() for e in auth_eps)) else 82
        _add(
            component="Authentication, Tokens & Session Security",
            perspective_agent="AG-07",
            domain="auth_session",
            priority_score=auth_pri,
            title="JWT Verification, OIDC Flow Downgrade, Session Cookie Flags & Recovery Lifecycle Gaps",
            affected_endpoints=auth_eps[:8] or ["/"],
            relationships_used=["Auth/OIDC endpoint -> Token/Cookie issuance -> Protected API/Session boundary"],
            vulnerability_classes=["Improper JWT Verification (CWE-347)", "Insecure Cookie Flags (CWE-614/CWE-1004)", "Weak Password Recovery (CWE-640)"],
            intended_purpose="Authenticate users reliably with signed expiring tokens, hardened cookies, and single-use recovery flows.",
            application_assumptions="Developers assume JWT signatures/expiration, OIDC PKCE S256, cookie flags, and password-reset invalidation are uniformly enforced.",
            assumption_failure_modes="Unsigned alg:none JWTs, plain PKCE / implicit OIDC flows, missing HttpOnly/Secure/SameSite cookies, or reusable/enumerable reset tokens weaken session security.",
            cross_feature_interactions="OIDC discovery <-> JWT issuance <-> Set-Cookie attributes <-> API authorization.",
            scanner_blind_spots="Scanners rarely decode issued JWT headers/claims or correlate cookie flags with CORS/XSS risk.",
            recommended_methodologies=["auth_security", "jwt_configuration", "jwt_validation", "sso_configuration", "session_security", "cookie_security", "password_reset_security"],
            recommended_tools=["curl", "jwt_tool", "httpx"],
            safe_verification_steps="Inspect Set-Cookie attributes, decode any issued JWT header/payload (alg/exp), verify OIDC discovery metadata, and test auth enforcement on protected routes.",
            counterevidence_criteria="Reject if JWT uses asymmetric signature + exp, cookies enforce HttpOnly/Secure/SameSite, and OIDC enforces HTTPS + S256.",
            supporting_evidence=f"auth_endpoints={auth_eps[:5]}, weak_cookies={weak_cks[:4]}, oidc={bool(oidc_meta)}",
        )

    if csrf_missing_forms:
        _add(
            component="State-Changing HTML Forms & CSRF Protection",
            perspective_agent="AG-04",
            domain="injection_client",
            priority_score=78,
            title="Missing Anti-CSRF Token on State-Changing HTML Forms",
            affected_endpoints=[f["action"] for f in csrf_missing_forms[:6]],
            affected_parameters=sorted({p for f in csrf_missing_forms for p in (f.get("input_names") or [])})[:10],
            relationships_used=["FORM_SUBMITS_TO -> state-changing POST without CSRF field"],
            vulnerability_classes=["Cross-Site Request Forgery (CWE-352)"],
            intended_purpose="Ensure state-changing form submissions originate intentionally from the authenticated user.",
            application_assumptions="Developers assume browser requests originate only from same-origin pages.",
            assumption_failure_modes="Without synchronizer CSRF tokens or SameSite=Strict/Lax enforcement, cross-origin form posts may trigger unauthorized state changes.",
            cross_feature_interactions="HTML form fields <-> cookie SameSite attribute <-> CORS policy.",
            scanner_blind_spots="Scanners often flag GET forms or fail to correlate missing CSRF tokens with SameSite cookie settings.",
            recommended_methodologies=["csrf_assessment", "cookie_security"],
            recommended_tools=["curl"],
            safe_verification_steps="Inspect form inputs, cookie SameSite flag, and whether cross-origin POST without custom headers is accepted.",
            counterevidence_criteria="Reject if SameSite=Strict/Lax blocks cross-site cookies or Origin/Referer validation rejects cross-origin POST.",
            supporting_evidence=f"POST forms without CSRF input: {[f['action'] for f in csrf_missing_forms[:4]]}",
        )

    # 6. CLIENT-SIDE & SUPPLY-CHAIN — JS Bundles, Sourcemaps, DOM Sinks & SPA Routes
    spa_routes = list(app_model.get("client_side_routes") or [])
    if sig.get("has_js") or sig.get("has_sourcemap") or sourcemaps or js_sigs or spa_routes:
        js_eps = sorted({
            *(urllib.parse.urlparse(u).path for u in (domain_intel.get("js_bundles") or []) if u),
            *(s["path"] for s in sourcemaps if s.get("path")),
            *spa_routes[:6],
        })
        has_dom_sink = any(s in js_sigs for s in ("dom_innerhtml_sink", "angular_bypass_trust_html", "postMessage_wildcard"))
        _add(
            component="Client SPA, JavaScript Bundles, DOM XSS Sinks & Sourcemaps",
            perspective_agent="AG-05",
            domain="injection_client",
            priority_score=91 if (has_dom_sink or (spa_routes and sourcemaps)) else (87 if (sourcemaps or js_sigs) else 74),
            title="SPA DOM/Reflected/Stored XSS Sinks, Exposed Sourcemaps & Client-Side Guardrails",
            affected_endpoints=js_eps[:10],
            affected_parameters=[p for p in params if p.lower() in ("q", "search", "id", "comment", "message", "feedback", "name")][:8],
            relationships_used=["JS Bundle -> CONNECTS_TO -> backend routes", "JS Bundle -> EXPOSES -> DOM sinks & client-side routes"],
            vulnerability_classes=["DOM / Reflected / Stored XSS (CWE-79)", "Exposed Source Map (CWE-540)", "Permissive postMessage (CWE-942/CWE-345)", "Insecure Browser Storage (CWE-922)"],
            intended_purpose="Render user UI flows and call backend APIs safely without unsanitized HTML rendering or leaking source code/tokens.",
            application_assumptions="Developers assume SPA framework templates sanitize all user-controlled values and client JS code is non-sensitive.",
            assumption_failure_modes="Bypassing framework sanitization (e.g. bypassSecurityTrustHtml/innerHTML) on search, order-tracking, or feedback views enables DOM/stored XSS; exposed `.js.map` leaks internal endpoints.",
            cross_feature_interactions="SPA routes (/#/search, /#/track-result) <-> DOM sinks <-> missing CSP <-> localStorage/cookie session.",
            scanner_blind_spots="Non-browser HTTP scanners miss client-side hash-route DOM XSS rendering in Angular/React SPAs.",
            recommended_methodologies=["dom_xss", "reflected_xss", "stored_xss", "js_source_analysis", "sourcemap_exposure", "hidden_api_discovery", "browser_storage_security", "postmessage_security"],
            recommended_tools=["agent-browser", "curl", "python3"],
            safe_verification_steps="Inspect SPA routes & DOM sinks (e.g. search/track/feedback) with agent-browser and curl; verify unencoded DOM/HTML rendering vs benign control string.",
            counterevidence_criteria="Reject if user input is strictly HTML-encoded/textContent-rendered and CSP blocks inline execution.",
            supporting_evidence=f"js_bundles={len(domain_intel.get('js_bundles') or [])}, sourcemaps={len(sourcemaps)}, spa_routes={spa_routes[:5]}, js_signals={js_sigs}",
        )

    # 7. API & GRAPHQL — OpenAPI / GraphQL / WebSocket
    if sig.get("has_api") or sig.get("has_openapi"):
        api_eps = sorted({*(domain_intel.get("api_routes") or []), *(op["path"] for op in openapi_ops)})
        _add(
            component="REST / OpenAPI Surface",
            perspective_agent="AG-06",
            domain="api_security",
            priority_score=84,
            title="Browser-vs-Direct-API Inconsistency, Verb Tampering & Sensitive Data Exposure",
            affected_endpoints=api_eps[:10],
            relationships_used=["OpenAPI -> EXPOSES -> API operations", "API -> CORS & Rate-Limit controls"],
            vulnerability_classes=["Broken API Security (CWE-284)", "Excessive Data Exposure (CWE-213)", "Missing Rate Limiting (CWE-770)"],
            intended_purpose="Expose structured resource CRUD operations with uniform authentication, schema validation, and rate limits.",
            application_assumptions="Developers assume API callers follow UI flows and undocumented or error paths do not leak internal details.",
            assumption_failure_modes="Direct HTTP calls or alternate verbs may bypass auth, leak internal host/debug metadata, or omit rate limiting.",
            cross_feature_interactions="OpenAPI schema -> sibling API endpoints -> CORS credentials & token scopes.",
            scanner_blind_spots="Automated scanners miss cross-route auth inconsistency and response over-exposure.",
            recommended_methodologies=["api_security", "api_authorization", "openapi_specification_review", "excessive_data_exposure", "http_method_security", "api_rate_limit_assessment"],
            recommended_tools=["curl", "httpx", "strix-api-audit"],
            safe_verification_steps="Enumerate OpenAPI/JS operations, test unauthenticated vs authorized access, verify HTTP verb handling, and check response fields for internal metadata.",
            counterevidence_criteria="Reject if all sensitive operations require valid auth and return minimal public fields.",
            supporting_evidence=f"api_routes={api_eps[:6]}, openapi_ops={len(openapi_ops)}",
        )

    if sig.get("has_graphql"):
        gql_eps = [p for p in paths if "graphql" in p.lower()] or ["/graphql"]
        _add(
            component="GraphQL API Surface",
            perspective_agent="AG-06",
            domain="api_security",
            priority_score=83,
            title="GraphQL Introspection Exposure, Resolver Authz Gaps & Query Complexity",
            affected_endpoints=gql_eps[:4],
            relationships_used=["GraphQL endpoint -> __schema introspection -> nested mutations/types"],
            vulnerability_classes=["GraphQL Introspection / Info Disclosure (CWE-200)", "Missing Resolver Authz (CWE-862)"],
            intended_purpose="Serve flexible client-defined object graphs with schema introspection disabled in production and per-resolver auth.",
            application_assumptions="Developers assume top-level route authentication covers nested resolvers and introspection is harmless.",
            assumption_failure_modes="Enabled introspection exposes internal admin types/mutations; nested resolvers may bypass ownership checks.",
            cross_feature_interactions="GraphQL schema types -> object ownership boundaries & batching/alias rate-limit bypass.",
            scanner_blind_spots="Standard HTTP path scanners only see one `/graphql` URL returning HTTP 200.",
            recommended_methodologies=["graphql_discovery", "graphql_query_complexity", "graphql_authorization"],
            recommended_tools=["curl", "httpx"],
            safe_verification_steps="Send benign `{ __schema { queryType { name } } }` POST JSON query to `/graphql` and check whether schema metadata is returned.",
            counterevidence_criteria="Reject if introspection returns 403/errors without `__schema` data.",
            supporting_evidence=f"GraphQL surface observed: {gql_eps[:3]}",
        )

    if sig.get("has_websocket"):
        _add(
            component="WebSocket Real-Time Channel",
            perspective_agent="AG-06",
            domain="api_security",
            priority_score=77,
            title="WebSocket Handshake Origin & Post-Upgrade Message Authorization Drift",
            affected_endpoints=[p for p in paths if "ws" in p.lower()][:4],
            relationships_used=["Cookie session <-> WebSocket Upgrade Origin <-> channel subscription"],
            vulnerability_classes=["CSWSH (CWE-346)", "Cleartext Transport (CWE-319)"],
            intended_purpose="Provide low-latency bidirectional messaging for authenticated users.",
            application_assumptions="Developers assume browser SOP protects WebSocket upgrades.",
            assumption_failure_modes="Missing Origin validation enables Cross-Site WebSocket Hijacking; cleartext ws:// exposes tokens.",
            cross_feature_interactions="Cookie SameSite flags <-> WebSocket upgrade handshake <-> real-time event authorization.",
            scanner_blind_spots="Traditional HTTP scanners skip WebSocket upgrade handshakes.",
            recommended_methodologies=["websocket_security", "session_security", "cors_analysis"],
            recommended_tools=["curl", "python3"],
            supporting_evidence="WebSocket URI/endpoint observed in application intelligence.",
        )

    # 8. BUSINESS LOGIC — Payment, Checkout, Coupon, Enrollment/Invitation Workflows
    biz_eps = sorted({p for p in paths if re.search(r"(pay|payment|checkout|cart|billing|coupon|discount|wallet|invoice|subscription|plan|order|price|invite|enroll)", p, re.I)})
    if sig.get("has_payment") or biz_eps:
        _add(
            component="Business Logic, Checkout, Billing & Entitlement Workflows",
            perspective_agent="AG-09",
            domain="business_logic",
            priority_score=89,
            title="Client-Trusted Quantity/Price Tampering, Coupon Replay & Workflow State Manipulation",
            affected_endpoints=biz_eps[:8],
            affected_parameters=[p for p in params if re.search(r"(price|amount|qty|quantity|total|discount|coupon|plan|tier|item|order)", p, re.I)][:10],
            relationships_used=["Checkout/Cart API -> server-side price & quantity invariants -> fulfillment"],
            vulnerability_classes=["Business Logic / Price & Quantity Tampering (CWE-840)", "Workflow Bypass (CWE-841)", "Race Condition (CWE-362)"],
            intended_purpose="Compute authoritative prices, quantities, discounts, and entitlements server-side.",
            application_assumptions="Developers assume users submit positive integers and follow sequential UI checkout steps.",
            assumption_failure_modes="Negative quantities, client-supplied unit prices, repeated coupon codes, or skipped payment steps may produce discounted/free orders.",
            cross_feature_interactions="Cart/Checkout API <-> coupon/discount logic <-> entitlement state machine.",
            scanner_blind_spots="Signature scanners have zero understanding of multi-step business invariants.",
            recommended_methodologies=["business_logic", "price_manipulation_assessment", "quantity_validation", "coupon_discount_logic", "workflow_authorization", "state_transition_validation", "race_condition_assessment"],
            recommended_tools=["curl", "python3"],
            prerequisites="Test ONLY on isolated/sandbox fixtures or authorized test accounts; never manipulate real funds.",
            safe_verification_steps="Send normal baseline order/checkout request vs negative quantity (`-1`), zero/altered price, or repeated coupon code and verify server-side rejection vs accepted total.",
            counterevidence_criteria="Reject if server rejects invalid quantity/price with 400/422 and enforces server-side catalog pricing.",
            supporting_evidence=f"Business-logic workflow endpoints: {biz_eps[:6]}",
        )

    # 9. EXPOSED DIRECTORIES, OBSERVABILITY, CORS, SECURITY HEADERS & VERBOSE ERRORS (AG-04)
    exposed_dirs = list(app_model.get("exposed_directories") or [])
    exposed_obs = list(app_model.get("exposed_observability") or [])
    if exposed_dirs:
        dir_eps = [str(d.get("path") or "/") for d in exposed_dirs]
        sample_f = [f for d in exposed_dirs for f in (d.get("sample_entries") or [])][:6]
        _add(
            component="Exposed Public Directories & Confidential Files",
            perspective_agent="AG-04",
            domain="infra_config",
            priority_score=93,
            title="Publicly Browsable Directory Listing & Confidential File Exposure",
            affected_endpoints=dir_eps[:6],
            relationships_used=["robots.txt Disallow -> EXPOSES -> browsable directory listing & files"],
            vulnerability_classes=["Directory Listing (CWE-548)", "Sensitive Information Exposure (CWE-200)", "Path/Extension Filter Bypass (CWE-22)"],
            intended_purpose="Restrict internal files, backups, and confidential documents from unauthenticated directory browsing.",
            application_assumptions="Developers assume listing paths in robots.txt or filtering file extensions prevents unauthorized downloads.",
            assumption_failure_modes="Public directory listings expose confidential documents, backup manifests, and internal operational records directly via HTTP GET.",
            cross_feature_interactions="robots.txt disclosure -> public directory listing -> sensitive document/backup exposure.",
            scanner_blind_spots="Scanners that ignore robots.txt Disallow paths or treat directory HTML as generic 200 miss exposed document repositories.",
            recommended_methodologies=["info_disclosure", "public_info_disclosure", "path_traversal"],
            recommended_tools=["curl", "python3"],
            safe_verification_steps="Fetch each disclosed directory URL (e.g. /ftp) and verify whether a real directory listing and non-public files (e.g. .md/.bak) are downloadable via HTTP 200 vs 403/404.",
            counterevidence_criteria="Reject if directory returns 401/403/404 or SPA catch-all HTML identical to root /.",
            supporting_evidence=f"exposed_directories={dir_eps}, sample_entries={sample_f}",
        )

    if exposed_obs:
        obs_eps = [str(o.get("path") or "/") for o in exposed_obs]
        _add(
            component="Exposed Metrics, Config & Internal API Documentation",
            perspective_agent="AG-04",
            domain="infra_config",
            priority_score=92,
            title="Unauthenticated Metrics, Application Configuration & API Documentation Disclosure",
            affected_endpoints=obs_eps[:6],
            relationships_used=["Public observability/docs routes -> EXPOSES -> internal runtime & configuration metadata"],
            vulnerability_classes=["Information Exposure (CWE-200)", "Debug/Configuration Exposure (CWE-215)", "System Info Disclosure (CWE-497)"],
            intended_purpose="Keep Prometheus metrics, internal application configuration, and developer API docs restricted to internal networks/admins.",
            application_assumptions="Developers assume internal telemetry/config routes are unlinked or only used by internal monitoring.",
            assumption_failure_modes="Public `/metrics`, `/api-docs`, or `/rest/admin/application-configuration` leak runtime counters, internal flags, product/user metadata, and undocumented API endpoints.",
            cross_feature_interactions="Metrics/config disclosure -> internal architecture & privileged feature enumeration.",
            scanner_blind_spots="Passive homepage checks never probe `/metrics`, `/api-docs`, or JS-referenced admin configuration endpoints.",
            recommended_methodologies=["info_disclosure", "exposed_documentation_discovery", "config_infra_assessment"],
            recommended_tools=["curl", "python3"],
            safe_verification_steps="Fetch `/metrics`, `/api-docs`, and any discovered `/rest/admin/application-configuration` or version routes; verify authentic non-SPA-fallback JSON/Prometheus content without authentication.",
            counterevidence_criteria="Reject if endpoints return 401/403/404 or identical SPA catch-all HTML.",
            supporting_evidence=f"exposed_observability={obs_eps}",
        )

    cors_acao = str(posture.get("cors_acao") or "")
    cors_acac = str(posture.get("cors_acac") or "").lower() == "true"
    has_pkg_json = "/package.json" in paths
    if domain_intel.get("cdn_waf_proxy") or sig.get("has_http") or cors_acao or has_pkg_json:
        infra_pri = 92 if (cors_acao == "*" and cors_acac) else (91 if (cors_acao == "*" or not posture.get("has_csp") or has_pkg_json) else 72)
        infra_eps = sorted({"/"} | ({p for p in ("/package.json", "/robots.txt", "/openapi.json", "/metrics", "/api-docs") if p in paths}))
        _add(
            component="Web Security Posture, CORS, Security Headers & Verbose Error Handling",
            perspective_agent="AG-04",
            domain="infra_config",
            priority_score=infra_pri,
            title="Permissive CORS Policy, Missing CSP/Security Headers & Verbose Error/Stack Trace Disclosure",
            affected_endpoints=infra_eps[:8],
            relationships_used=["Origin header -> CORS ACAO/ACAC -> cross-origin API exposure", "Malformed route/input -> Express/ORM verbose error stack trace (CWE-209)"],
            vulnerability_classes=["Permissive CORS (CWE-942)", "Missing Security Headers / CSP (CWE-693/CWE-1021)", "Verbose Error / Stack Trace Disclosure (CWE-209)", "Exposed Dev Manifest (CWE-200)"],
            intended_purpose="Restrict cross-origin API reads, enforce CSP/browser defenses, and return generic sanitized error responses.",
            application_assumptions="Origin servers assume wildcard CORS is benign and default framework error handlers are suppressed in production.",
            assumption_failure_modes="Wildcard or reflected CORS exposes API responses cross-origin; missing CSP weakens XSS defense-in-depth; unhandled errors leak internal filesystem paths, framework versions, and SQL query syntax.",
            cross_feature_interactions="CORS ACAO <-> Missing CSP <-> DOM XSS & verbose ORM error traces aiding injection.",
            scanner_blind_spots="Single-URL checks miss Origin-reflection differentials and malformed-input verbose stack traces.",
            recommended_methodologies=["cors_analysis", "security_headers", "csp_assessment", "clickjacking_assessment", "error_handling_assessment", "exposed_dev_dependencies"],
            recommended_tools=["curl", "python3", "whatweb"],
            safe_verification_steps="Send `Origin: https://evil.example` to `/` and API routes to verify ACAO/ACAC; audit CSP/XFO/XCTO headers; trigger a benign invalid path/malformed parameter on `/rest/` or `/api/` to check whether full stack traces or SQL/ORM internals leak (CWE-209).",
            counterevidence_criteria="Reject if Origin is restricted, CSP/headers are enforced, and error responses return clean generic JSON without stack traces.",
            supporting_evidence=f"cors_acao={cors_acao or 'none'}, cors_acac={cors_acac}, has_csp={posture.get('has_csp')}, package_json={has_pkg_json}",
        )

    # Sort hypotheses deterministically by priority_score descending & re-number sequentially
    hyps.sort(key=lambda x: (-int(x.get("priority_score", 0)), x.get("title", "")))
    for idx, h in enumerate(hyps, 1):
        h["hypothesis_id"] = f"OOB-HYP-{idx:03d}"

    # Persist into SQLite KnowledgeGraph so live agents/MCP can query & update hypothesis verification status
    try:
        from nexus.knowledge_graph import KnowledgeGraph
        kg = KnowledgeGraph(store.db_path)
        for h in hyps:
            ep0 = (h.get("affected_endpoints") or ["/"])[0]
            kg.upsert_hypothesis({
                "hypothesis_id": h["hypothesis_id"],
                "title": h["title"],
                "security_concept": ", ".join(h.get("vulnerability_classes") or [h.get("domain", "")])[:180],
                "endpoint": ep0,
                "trust_boundary": h.get("cross_feature_interactions", "")[:180],
                "supporting": [h.get("supporting_evidence", "")],
                "contradicting": [],
                "confidence": "High" if h["priority_score"] >= 85 else ("Medium" if h["priority_score"] >= 70 else "Low"),
                "potential_impact": h.get("assumption_failure_modes", "")[:240],
                "prerequisites": h.get("prerequisites", ""),
                "safe_validation_method": h.get("safe_verification_steps", ""),
                "required_accounts": h.get("prerequisites", "Within authorized scope"),
                "fp_criteria": h.get("counterevidence_criteria", ""),
                "remediation_hint": f"Verify & remediate {', '.join(h.get('recommended_methodologies') or [])[:160]}",
                "status": "Unresolved",
            })
    except Exception:
        pass

    store.save_dataset("nexus_oob_hypotheses", hyps)
    return hyps


def ingest_live_observation_and_reason(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
    observation: dict[str, Any],
    *,
    run_id: str = "",
) -> dict[str, Any]:
    """
    Mid-run reasoning cycle: ingest newly observed endpoints, methods, parameters, forms,
    JS routes, headers, or cookies from a native agent -> update Application Model & SQLite
    KnowledgeGraph -> regenerate ranked hypotheses -> return newly unlocked hypotheses,
    recommended methodologies, and sandbox tools (avoiding already-tested endpoints).
    """
    eff_run = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    di = (
        store.load_run_dataset(eff_run, "nexus_domain_intelligence", None)
        if (eff_run and hasattr(store, "load_run_dataset"))
        else None
    ) or store.load_dataset("nexus_domain_intelligence", None) or build_domain_intelligence_profile(store, manifest, probe_live=False, run_id=eff_run)

    prev_hyps = store.load_dataset("nexus_oob_hypotheses", []) or []
    prev_keys = {str(h.get("dedup_key") or "") for h in prev_hyps}

    paths = list(di.get("discovered_paths") or [])
    params = list(di.get("parameters") or [])
    api_routes = list(di.get("api_routes") or [])
    auth_surfaces = list(di.get("auth_surfaces") or [])
    js_sigs = list(di.get("js_signals") or [])
    app_model = dict(di.get("application_model") or {})
    js_calls = list(app_model.get("js_route_calls") or [])
    openapi_ops = list(app_model.get("openapi_operations") or [])
    forms = list(app_model.get("forms") or [])
    hdrs = dict(di.get("live_headers") or {})
    cookies = list(di.get("cookies") or [])
    src_url = str(observation.get("source_url") or manifest.seed_url or "")

    added_eps: list[str] = []
    raw_eps = list(observation.get("endpoints") or [])
    if observation.get("endpoint") and str(observation["endpoint"]).strip() not in raw_eps:
        raw_eps.append(str(observation["endpoint"]).strip())
    for raw_ep in raw_eps:
        ep_s = str(raw_ep).strip()
        if not ep_s:
            continue
        if ep_s.startswith(("http://", "https://")):
            ok_sc, _ = is_in_scope(ep_s, manifest)
            if not ok_sc:
                continue
            ep_s = urllib.parse.urlparse(ep_s).path or "/"
        if ep_s.startswith("/") and ep_s not in paths:
            paths.append(ep_s)
            added_eps.append(ep_s)
            if re.search(r"(/api/|/v[1-9]/|/graphql|openapi|swagger)", ep_s, re.I) and ep_s not in api_routes:
                api_routes.append(ep_s)
            if re.search(r"(login|auth|token|session|reset|mfa|oauth|oidc)", ep_s, re.I) and ep_s not in auth_surfaces:
                auth_surfaces.append(ep_s)

    added_params: list[str] = []
    for raw_p in (observation.get("parameters") or []):
        ps = str(raw_p).strip()
        if ps and ps not in params:
            params.append(ps)
            added_params.append(ps)

    method_obs = str(observation.get("method") or "GET").upper()
    for ep_s in added_eps:
        js_calls.append({
            "method": method_obs,
            "endpoint": ep_s,
            "raw_reference": ep_s,
            "has_object_id": bool(_OBJECT_ID_PATH_RE.search(ep_s)),
            "role_hint": "admin_role_referenced" if re.search(r"(admin|internal|debug)", ep_s, re.I) else "",
            "source_url": src_url,
            "evidence_excerpt": str(observation.get("evidence") or "")[:160],
        })
    for fm in (observation.get("forms") or []):
        if isinstance(fm, dict) and fm.get("action"):
            forms.append(fm)
    for k, v in (observation.get("headers") or {}).items():
        hdrs[str(k).lower()] = str(v)
    for s_lbl in (observation.get("js_signals") or []):
        if str(s_lbl) not in js_sigs:
            js_sigs.append(str(s_lbl))

    # Recompute signals, workflows, object-IDs & relationships
    all_blob = (" ".join(paths) + " " + " ".join(params) + " " + " ".join(js_sigs) + " " + str(observation.get("evidence") or "")).lower()
    sigs = dict(di.get("signals") or {})
    sigs["has_api"] = sigs.get("has_api") or bool(re.search(r"(/api/|/v[1-9]/|openapi|swagger)", all_blob))
    sigs["has_graphql"] = sigs.get("has_graphql") or ("graphql" in all_blob)
    sigs["has_graphql_or_api"] = sigs.get("has_graphql_or_api") or sigs["has_graphql"] or sigs["has_api"]
    sigs["has_auth"] = sigs.get("has_auth") or bool(re.search(r"(login|auth|token|session|mfa|jwt)", all_blob))
    sigs["has_auth_or_recovery"] = sigs.get("has_auth_or_recovery") or bool(re.search(r"(reset|recover|forgot|password|login|auth)", all_blob))
    sigs["has_admin"] = sigs.get("has_admin") or bool(re.search(r"(admin|staff|manage|internal|debug|console)", all_blob))
    sigs["has_upload"] = sigs.get("has_upload") or bool(re.search(r"(upload|attachment|avatar|media|file|download)", all_blob))
    sigs["has_payment"] = sigs.get("has_payment") or bool(re.search(r"(pay|checkout|cart|billing|coupon|discount|subscription|order|price)", all_blob))

    obj_surfaces, workflows, relationships = _build_workflows_and_relationships(
        seed=manifest.seed_url or "",
        discovered_paths=sorted(set(paths))[:80],
        forms=forms[:20],
        openapi_ops=openapi_ops[:60],
        js_calls=js_calls[:40],
        discovered_params=sorted(set(params))[:40],
        cookies_meta=cookies[:15],
        hdrs=hdrs,
    )
    app_model.update({
        "forms": forms[:20],
        "openapi_operations": openapi_ops[:60],
        "js_route_calls": js_calls[:40],
        "object_id_surfaces": obj_surfaces,
        "workflows_detected": workflows,
        "relationships": relationships,
    })
    di.update({
        "updated_at": utc_now(),
        "discovered_paths": sorted(set(paths))[:80],
        "parameters": sorted(set(params))[:40],
        "api_routes": sorted(set(api_routes))[:40],
        "auth_surfaces": sorted(set(auth_surfaces))[:20],
        "js_signals": js_sigs,
        "live_headers": hdrs,
        "signals": sigs,
        "application_model": app_model,
    })
    kg_summary = build_application_attack_graph(store, manifest, di)
    di["attack_surface_graph"] = kg_summary
    if eff_run and hasattr(store, "save_run_dataset"):
        store.save_run_dataset(eff_run, "nexus_domain_intelligence", di)
    store.save_dataset("nexus_domain_intelligence", di)

    new_hyps = generate_out_of_the_box_hypotheses(store, di)
    unlocked = [h for h in new_hyps if str(h.get("dedup_key") or "") not in prev_keys]
    return {
        "ok": True,
        "added_endpoints": added_eps,
        "added_parameters": added_params,
        "workflows_detected": [w["name"] for w in workflows],
        "object_id_surfaces_count": len(obj_surfaces),
        "attack_surface_graph": kg_summary,
        "total_hypotheses": len(new_hyps),
        "newly_unlocked_hypotheses": [
            {
                "hypothesis_id": h["hypothesis_id"],
                "priority_score": h["priority_score"],
                "domain": h["domain"],
                "title": h["title"],
                "affected_endpoints": h["affected_endpoints"],
                "affected_parameters": h["affected_parameters"],
                "recommended_methodologies": h["recommended_methodologies"],
                "recommended_tools": h["recommended_tools"],
                "perspective_agent": h["perspective_agent"],
            }
            for h in unlocked
        ],
        "top_priority_hypotheses": [
            {
                "hypothesis_id": h["hypothesis_id"],
                "priority_score": h["priority_score"],
                "domain": h["domain"],
                "title": h["title"],
                "affected_endpoints": h["affected_endpoints"],
                "recommended_methodologies": h["recommended_methodologies"],
                "recommended_tools": h["recommended_tools"],
            }
            for h in new_hyps[:6]
        ],
    }


# ==============================================================================
# 4. DYNAMIC 180-METHODOLOGY APPLICABILITY & 8-STATE COVERAGE EVALUATOR
# ==============================================================================

def evaluate_180_methodology_coverage(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
    domain_intel: dict[str, Any],
    *,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Classify ALL 180 methodologies dynamically against the target's real Domain Intelligence
    Profile, Bug Bounty Program Policy, Toolchain, Prerequisites, Approval Policy, and
    actual execution state into the exact 8 statuses:
      Executed | Not applicable | Missing prerequisite | Missing dependency |
      Approval required | Out of scope | Failed | Not yet executed
    """
    c = cfg or load_config()
    tc = verify_entire_toolchain(force_refresh=False)
    tools_map = tc.get("tools") or {}
    ext_reqs = inspect_external_requirements(c)
    prog = store.load_dataset("methodology_progress", {}) or {}
    signals = domain_intel.get("signals") or {}
    policy = domain_intel.get("program_policy") or {}
    policy_excl = policy.get("excluded_reasons") or {}

    rows: list[dict[str, Any]] = []
    counts = {s: 0 for s in COVERAGE_STATES_8}

    for meta in METHODOLOGY_CATALOG:
        mid = meta["id"]
        sp = prog.get(mid) or {}
        live_st = str(sp.get("status") or "").lower()
        has_real_exec = bool(
            live_st in ("completed", "active_completed", "passive_completed", "verified")
            and (sp.get("evidence_refs") or sp.get("evidence_ref") or sp.get("provenance"))
        )

        # Check tool dependency availability
        req_tools = list(meta.get("required_tools") or [])
        missing_deps = [t for t in req_tools if not (tools_map.get(t) or {}).get("verified")]

        # Check per-methodology prerequisites (auth profile / local source dir)
        prereq = evaluate_methodology_prerequisites(mid, meta, c, ext_reqs=ext_reqs, target=manifest.seed_url)

        # Check approval policy
        appr_ok, appr_why = is_methodology_approved(mid, meta, c)

        # Check target applicability (never force irrelevant checks, never drop applicable ones!)
        not_app_reason = ""
        if mid in _SURFACE_REQUIREMENTS:
            sig_key, why_na = _SURFACE_REQUIREMENTS[mid]
            if not signals.get(sig_key, False):
                not_app_reason = why_na

        # Deterministic priority into the exact 8 coverage states
        if mid in policy_excl:
            cov_state = "Out of scope"
            reason = policy_excl[mid]
        elif live_st == "failed":
            cov_state = "Failed"
            reason = str(sp.get("error") or sp.get("note") or "Attempted execution failed.")
        elif has_real_exec:
            cov_state = "Executed"
            reason = str(sp.get("note") or f"Executed via {sp.get('provenance', 'verified_handler')}.")
        elif not_app_reason:
            cov_state = "Not applicable"
            reason = not_app_reason
        elif missing_deps:
            cov_state = "Missing dependency"
            reason = f"Missing required tool(s): {', '.join(missing_deps)}"
        elif not prereq["ready"]:
            cov_state = "Missing prerequisite"
            reason = "; ".join(prereq["missing_items"])
        elif not appr_ok:
            cov_state = "Approval required"
            reason = f"Awaiting operator approval ({appr_why})."
        else:
            cov_state = "Not yet executed"
            reason = "Applicable, in-scope, dependencies verified & ready for execution."

        counts[cov_state] += 1
        lead_ag = (meta.get("agents") or ["AG-01"])[0]
        rows.append({
            "methodology_id": mid,
            "name": meta["label"],
            "category": meta["category"],
            "coverage_status": cov_state,
            "reason": reason,
            "execution_authority": meta.get("execution_authority", "defensive_handler"),
            "lead_agent": lead_ag,
            "lead_agent_name": AGENT_ID_TO_NAME.get(lead_ag, lead_ag),
            "required_tools": req_tools,
            "missing_dependencies": missing_deps,
            "prerequisite_ready": prereq["ready"],
            "approval_granted": appr_ok,
        })

    applicable_total = len(rows) - counts["Not applicable"] - counts["Out of scope"]
    coverage_doc = {
        "updated_at": utc_now(),
        "project_id": manifest.project_id,
        "total_methodologies": len(rows),
        "applicable_count": applicable_total,
        "counts_8state": counts,
        "executed_pct_of_applicable": round(100.0 * counts["Executed"] / max(1, applicable_total), 1),
        "remaining_executable_ids": [r["methodology_id"] for r in rows if r["coverage_status"] == "Not yet executed"],
        "methodologies": rows,
    }
    store.save_dataset("nexus_methodology_coverage_8state", coverage_doc)
    return coverage_doc


# ==============================================================================
# 5. ITERATIVE DISCOVERY & RE-EVALUATION CYCLE
# ==============================================================================

def run_iterative_discovery_cycle(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
    *,
    program_rules: dict[str, Any] | None = None,
    subdomains: list[str] | None = None,
    deep_config_override: dict[str, Any] | None = None,
    run_id: str = "",
) -> dict[str, Any]:
    """
    Execute the complete bounded iterative discovery loop:
      Round 1: Domain Intelligence -> Out-of-the-Box Hypotheses -> Initial 180-Methodology Coverage
      Round 2: Recursive Defensive Discovery & Validation (`DeepInvestigationEngine`)
      Round 3: Re-Build Domain Intelligence on Newly Discovered Surfaces ->
               Re-Evaluate 180-Methodology Coverage -> Generate Newly Unlocked Hypotheses!
    """
    from nexus.deep_investigation import DeepInvestigationEngine
    from nexus.intelligence_engine import build_application_intelligence_profile

    # Round 1: Initial Domain Intelligence & Baseline Coverage
    intel_r1 = build_domain_intelligence_profile(store, manifest, program_rules=program_rules, probe_live=True)
    hyps_r1 = generate_out_of_the_box_hypotheses(store, intel_r1)
    cov_r1 = evaluate_180_methodology_coverage(store, manifest, intel_r1)
    na_r1 = {r["methodology_id"] for r in cov_r1["methodologies"] if r["coverage_status"] == "Not applicable"}

    # Round 2: Bounded Recursive Discovery & 2x Live Validation
    deep_res = DeepInvestigationEngine(
        store,
        manifest,
        config_override=deep_config_override,
        run_id=run_id,
    ).run_recursive_investigation(subdomains=subdomains, run_live_validation=True)

    # Round 3: Iterative Re-Evaluation on Newly Discovered Routes/APIs/Auth/Tech/Workflows!
    intel_r2 = build_domain_intelligence_profile(store, manifest, program_rules=program_rules, probe_live=False)
    hyps_r2 = generate_out_of_the_box_hypotheses(store, intel_r2)
    cov_r2 = evaluate_180_methodology_coverage(store, manifest, intel_r2)
    na_r2 = {r["methodology_id"] for r in cov_r2["methodologies"] if r["coverage_status"] == "Not applicable"}
    newly_applicable = sorted(na_r1 - na_r2)
    build_application_intelligence_profile(store, manifest)

    out = {
        "updated_at": utc_now(),
        "project_id": manifest.project_id,
        "rounds_executed": 2,
        "round1_applicable_count": cov_r1["applicable_count"],
        "round2_applicable_count": cov_r2["applicable_count"],
        "newly_unlocked_methodologies": newly_applicable,
        "round1_hypotheses_count": len(hyps_r1),
        "round2_hypotheses_count": len(hyps_r2),
        "domain_intelligence": intel_r2,
        "hypotheses": hyps_r2,
        "coverage_8state": cov_r2,
        "deep_investigation_metrics": deep_res.get("metrics") or {},
    }
    store.save_dataset("nexus_iterative_discovery", out)
    return out


def build_out_of_the_box_brief_section(
    domain_intel: dict[str, Any] | None = None,
    hypotheses: list[dict[str, Any]] | None = None,
    coverage_8: dict[str, Any] | None = None,
) -> list[str]:
    """Compile Domain Intelligence, Out-of-the-Box Hypotheses & Program Policy into native strix.real brief."""
    di = domain_intel or {}
    pol = di.get("program_policy") or {}
    hyps = hypotheses or []
    c8 = (coverage_8 or {}).get("counts_8state") or {}
    lines = [
        "## Out-of-the-Box Bug Bounty Discovery & Domain Intelligence Directive",
        "- **Discovery First:** Reason about feature intent, developer assumptions, feature interactions, and frontend-vs-backend trust boundaries — never rely on generic URL keywords alone.",
        f"- **Live Domain Profile:** Tech=`{', '.join(di.get('technologies') or ['Pending live fingerprint'])}` | CDN/WAF=`{', '.join(di.get('cdn_waf_proxy') or ['None detected'])}` | Workflows=`{', '.join(di.get('functionality_detected') or ['Mapping in progress'])}`.",
        f"- **Policy:** Rate=`{pol.get('rate_limit_rps', 5)} req/s` | Prohibited excluded=`{len(pol.get('excluded_methodology_ids') or [])}`.",
    ]
    disc_eps = list(di.get("discovered_paths") or [])[:12]
    if disc_eps:
        lines.append("- **Pre-Flight Discovered Paths (Verified Read-Only):** " + ", ".join(f"`{p}`" for p in disc_eps))
    hdr_snap = di.get("live_headers") or {}
    if hdr_snap:
        posture_notes = []
        if hdr_snap.get("access-control-allow-origin") == "*":
            posture_notes.append(f"CORS ACAO=*{('+ACAC=true' if str(hdr_snap.get('access-control-allow-credentials','')).lower()=='true' else '')}")
        for h_req in ("content-security-policy", "x-frame-options", "x-content-type-options"):
            if h_req not in hdr_snap:
                posture_notes.append(f"missing {h_req}")
        if posture_notes:
            lines.append("- **Pre-Flight Live Posture Signals:** " + "; ".join(posture_notes[:6]))
    if c8:
        lines.append(
            f"- **180-Methodology Coverage Split:** Executed=`{c8.get('Executed', 0)}`, Not Yet Executed=`{c8.get('Not yet executed', 0)}`, Approval Required=`{c8.get('Approval required', 0)}`, Missing Prerequisite=`{c8.get('Missing prerequisite', 0)}`, Not Applicable=`{c8.get('Not applicable', 0)}`, Out of Scope=`{c8.get('Out of scope', 0)}`."
        )
    if hyps:
        lines.append("- **Priority Hypotheses:**")
        for h in hyps[:4]:
            lines.append(f"  - `[{h['perspective_agent']}] {h['title']}` — {h['assumption_failure_modes'][:110]}")
    lines.append("")
    return lines


def get_discovery_intelligence_snapshot(store: AssessmentStateStore | None) -> dict[str, Any]:
    """Build live Control Center payload for `GET /api/discovery-intelligence`."""
    tc = verify_entire_toolchain(force_refresh=False)
    dep_summary = {
        "verified_tools": tc["verified_tools"],
        "total_tools": tc["total_tools"],
        "verified_adapters": tc["verified_adapters"],
        "total_adapters": tc["total_adapters"],
        "missing_tools": tc["missing_tools"],
    }
    if store is None:
        return {
            "available": False,
            "dependency_summary": dep_summary,
            "domain_intelligence": {},
            "hypotheses": [],
            "coverage_8state": {"total_methodologies": len(METHODOLOGY_CATALOG), "counts_8state": {s: 0 for s in COVERAGE_STATES_8}, "remaining_executable_ids": []},
            "iterative_discovery": {},
        }
    proj = store.load_project() or {}
    manifest = ScopeManifest.from_dict(proj.get("manifest") or {}) if proj.get("manifest") else ScopeManifest(
        project_id=proj.get("project_id", "PRJ"), target_id="TGT",
        primary_domain=proj.get("primary_domain", ""), seed_url=proj.get("seed_url", ""),
    )
    di = store.load_dataset("nexus_domain_intelligence", None) or build_domain_intelligence_profile(store, manifest, probe_live=False)
    hyps = store.load_dataset("nexus_oob_hypotheses", None) or generate_out_of_the_box_hypotheses(store, di)
    cov8 = store.load_dataset("nexus_methodology_coverage_8state", None) or evaluate_180_methodology_coverage(store, manifest, di)
    itd = store.load_dataset("nexus_iterative_discovery", {}) or {}
    return {
        "available": True,
        "project_id": proj.get("project_id", ""),
        "dependency_summary": dep_summary,
        "domain_intelligence": di,
        "hypotheses": hyps,
        "coverage_8state": cov8,
        "iterative_discovery": {
            "rounds_executed": itd.get("rounds_executed", 0),
            "newly_unlocked_methodologies": itd.get("newly_unlocked_methodologies") or [],
        },
    }
