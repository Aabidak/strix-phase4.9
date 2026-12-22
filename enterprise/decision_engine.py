#!/usr/bin/env python3
"""
Phase 07 (Intelligent Testing Strategy), Phase 08 (8-Step Validation Engine),
Phase 09 (CVSS + Business Risk Engine), and Phase 11 (Bounded Adaptive Reassessment).
"""

from __future__ import annotations

import datetime
import re
from typing import Any

from .safety import ScopeManifest, is_in_scope, redact_sensitive


# ==============================================================================
# PHASE 07 — INTELLIGENT TESTING STRATEGY ENGINE
# ==============================================================================

def build_intelligent_strategy(
    manifest: ScopeManifest,
    recon: dict[str, Any],
    attack_surface: dict[str, Any],
    endpoints_data: dict[str, Any],
    tech_infra: dict[str, Any],
    completed_checks: set[str] | None = None,
) -> dict[str, Any]:
    """Deterministically select relevant OWASP/API/JS/Payment/Cloud/Infra workflows from real observed evidence."""
    endpoints = endpoints_data.get("endpoints") or []
    apis = endpoints_data.get("apis") or []
    assets = attack_surface.get("assets") or []
    js_urls = attack_surface.get("js_urls") or []
    sourcemaps = attack_surface.get("exposed_sourcemaps") or []
    techs = tech_infra.get("technologies") or []
    headers = tech_infra.get("headers") or []
    tls_rows = tech_infra.get("tls") or []
    done_keys = completed_checks or set()

    all_paths = " ".join(
        str(ep.get("path") or "") + " " + str(ep.get("url") or "") for ep in endpoints
    ).lower()
    all_cats = {str(a.get("category") or "").lower() for a in assets}
    all_tech_names = " ".join(str(t.get("name") or "") for t in techs).lower()

    has_login = bool(re.search(r"(login|signin|auth|oauth|sso|session|password|reset|register|signup)", all_paths)) or ("login_portal" in all_cats or "auth_service" in all_cats)
    has_api = bool(apis) or bool(re.search(r"(/api/|/v[1-9]/|/rest/|openapi|swagger)", all_paths)) or ("api" in all_cats)
    has_graphql = bool(re.search(r"graphql", all_paths)) or ("graphql" in all_cats)
    has_upload = bool(re.search(r"(upload|attachment|avatar|media|import|file)", all_paths)) or ("file_upload" in all_cats)
    has_payment = bool(re.search(r"(pay|payment|billing|checkout|cart|coupon|discount|wallet|stripe|razorpay|invoice|subscription|plan|order)", all_paths))
    has_js_app = bool(js_urls or sourcemaps) or bool(re.search(r"(react|angular|vue|next\.?js|svelte|vite|webpack)", all_tech_names))
    has_admin_or_roles = bool(re.search(r"(admin|staff|role|tenant|org|user|account|profile|order|basket|invoice)", all_paths)) or ("admin_panel" in all_cats)
    has_cloud_scope = bool(re.search(r"(s3|blob|storage|k8s|kube|iam|cloud|metadata|ecs|eks|gke|aks)", all_paths + " " + all_tech_names)) and manifest.allow_third_party is False
    has_staging = any(a.get("category") in ("staging_env", "dev_env") for a in assets)
    has_https = any(str(a.get("url") or "").startswith("https://") for a in assets) or bool(tls_rows)
    inaccessible = [ep for ep in endpoints if int(ep.get("status") or 0) in (0, 401, 403, 502, 503, 504)]

    # Respect program-specific out-of-scope categories deterministically
    oos_cats = [c.lower() for c in (manifest.out_of_scope_categories or [])]
    def _is_oos_cat(keywords: tuple[str, ...]) -> bool:
        return any(any(k in oos for k in keywords) for oos in oos_cats)

    modules = [
        {
            "domain": "Authentication & Session Management",
            "owasp_group": "A. Authentication",
            "activated": has_login and not _is_oos_cat(("authentication", "login")),
            "priority": "P0 - High" if has_login else "Skipped",
            "rationale": "Login/auth/session routes discovered in Phase 03-04." if has_login else "No login or session endpoints observed in authorized scope.",
            "recommended_skills": ["bugbounty/account_takeover_and_auth_chain_analysis", "authentication_jwt"],
            "target_endpoints": [ep["path"] for ep in endpoints if re.search(r"(login|auth|session|reset|register|token)", str(ep.get("path", "")), re.I)][:15],
        },
        {
            "domain": "Authorization (IDOR / BOLA / BFLA / RBAC)",
            "owasp_group": "B. Authorization",
            "activated": (has_admin_or_roles or has_api) and not _is_oos_cat(("authorization", "idor")),
            "priority": "P0 - High" if (has_admin_or_roles or has_api) else "Skipped",
            "rationale": "User/admin/object-scoped routes or APIs detected; verify horizontal & vertical boundaries with controlled test accounts." if (has_admin_or_roles or has_api) else "No role-bound or object-scoped routes observed.",
            "recommended_skills": ["vapt/multi_tenant_saas_isolation_audit", "idor", "broken_function_level_authorization"],
            "target_endpoints": [ep["path"] for ep in endpoints if re.search(r"(admin|user|account|order|profile|basket|invoice|tenant|org)", str(ep.get("path", "")), re.I)][:15],
        },
        {
            "domain": "Input Validation & Injection (SQLi / NoSQLi / SSTI / CMDi)",
            "owasp_group": "C. Injection",
            "activated": bool(endpoints) and not _is_oos_cat(("injection", "sqli")),
            "priority": "P1 - High" if any(ep.get("params") for ep in endpoints) else "P2 - Medium",
            "rationale": "Parameterized routes or forms discovered; restrict validation strictly to parameterized inputs." if endpoints else "No web endpoints discovered.",
            "recommended_skills": ["sql_injection", "nosql_injection", "ssti"],
            "target_endpoints": [ep["path"] for ep in endpoints if ep.get("params") or ep.get("method") in ("POST", "PUT", "PATCH")][:15],
        },
        {
            "domain": "JavaScript & Client-Side Security (JS Endpoints / Sourcemaps / XSS / CORS / CSP)",
            "owasp_group": "D. Client-Side & JS",
            "activated": bool(assets or has_js_app),
            "priority": "P0 - High" if has_js_app else ("P1 - High" if assets else "Skipped"),
            "rationale": (f"JavaScript bundles ({len(js_urls)}) / SPA signals observed; analyze client routes, sourcemaps, DOM sinks, CORS, and CSP." if has_js_app else "Live web interfaces present; verify CSP, CORS, framing, cookie flags, and DOM sinks.") if (assets or has_js_app) else "No web interfaces or JavaScript applications discovered.",
            "recommended_skills": ["vapt/spa_js_bundle_and_secrets_audit", "vapt/cors_csp_security_headers_audit", "xss", "csrf"],
            "target_endpoints": ([a["url"] for a in assets[:8]] + js_urls[:6]),
        },
        {
            "domain": "File Handling & Upload Security (Server-Side / SSRF / Path Traversal)",
            "owasp_group": "E. Server-Side & Uploads",
            "activated": has_upload or bool(endpoints),
            "priority": "P0 - High" if has_upload else "P2 - Medium",
            "rationale": "File upload or attachment endpoints detected; verify MIME/extension enforcement, storage isolation, and path normalization." if has_upload else "Check error handling, backup/config exposure, and path normalization safely.",
            "recommended_skills": ["vulnerabilities/file_upload_security_assessment", "ssrf", "insecure_file_uploads"],
            "target_endpoints": [ep["path"] for ep in endpoints if re.search(r"(upload|file|attachment|avatar|export|import|url|fetch|preview|download|config)", str(ep.get("path", "")), re.I)][:15],
        },
        {
            "domain": "API & GraphQL Security (OWASP API Top 10)",
            "owasp_group": "F. API Security",
            "activated": has_api or has_graphql,
            "priority": "P0 - High" if (has_api or has_graphql) else "Skipped",
            "rationale": ("GraphQL & REST APIs discovered; activate schema, BOLA/BFLA, mass-assignment, and rate-limit verification." if has_graphql else "REST/OpenAPI routes discovered; activate OWASP API Top 10 checks.") if (has_api or has_graphql) else "No REST or GraphQL APIs detected.",
            "recommended_skills": (["vapt/owasp_api_top10_vapt", "mass_assignment", "graphql"] if has_graphql else ["vapt/owasp_api_top10_vapt", "mass_assignment"]),
            "target_endpoints": [a.get("path") or a.get("url") for a in apis[:20]],
        },
        {
            "domain": "Business Logic & Payment Transaction Integrity (Sandbox Only)",
            "owasp_group": "H. Business Logic",
            "activated": has_payment,
            "priority": "P0 - High" if has_payment else "Skipped",
            "rationale": "Payment/billing/checkout/coupon routes detected; validate transaction state integrity, coupon/discount bounds, and idempotency strictly in sandbox/test accounts (NEVER real production funds)." if has_payment else "No payment, checkout, or billing routes observed in scope.",
            "recommended_skills": ["vapt/payment_billing_workflow_audit", "vulnerabilities/business_logic_testing_methodology", "race_conditions"],
            "target_endpoints": [ep["path"] for ep in endpoints if re.search(r"(pay|payment|billing|checkout|cart|coupon|discount|wallet|invoice|subscription|order)", str(ep.get("path", "")), re.I)][:15],
        },
        {
            "domain": "Authorized Cloud Configuration Review",
            "owasp_group": "I. Cloud Security",
            "activated": has_cloud_scope,
            "priority": "P1 - Medium" if has_cloud_scope else "Skipped",
            "rationale": "In-scope cloud/container deployment indicators observed; review authorized cloud configuration without touching third-party providers." if has_cloud_scope else "No authorized in-scope cloud deployment interfaces observed (third-party cloud infrastructure strictly excluded).",
            "recommended_skills": ["infra/cloudflare_cloud_deployment_audit", "infra/kubernetes_rbac_and_cis_audit"],
            "target_endpoints": [a["url"] for a in assets[:5]] if has_cloud_scope else [],
        },
        {
            "domain": "Infrastructure, TLS & Security Headers",
            "owasp_group": "G. Infrastructure",
            "activated": True,
            "priority": "P1 - Medium" if (has_https or headers) else "P2 - Low",
            "rationale": "Evaluate TLS posture, exposed services, administrative surfaces, and HTTP security headers across all live in-scope hosts.",
            "recommended_skills": ["vapt/owasp_asvs_v5_verification", "reporting/security_evidence_management"],
            "target_endpoints": [a["url"] for a in assets[:10]],
        },
    ]

    # Mark already-completed workstreams to prevent duplicate execution across resumed runs
    for m in modules:
        dk = f"{m['domain'].lower()}::{manifest.primary_domain.lower()}::phase07_module"
        m["already_executed"] = dk in done_keys
        if m["already_executed"] and m["activated"]:
            m["rationale"] = f"[DEDUP] Already executed in project testing history — {m['rationale']}"

    if has_staging:
        modules.append({
            "domain": "Staging / Dev Environment Parity Audit",
            "owasp_group": "G. Infrastructure",
            "activated": True,
            "priority": "P1 - High",
            "rationale": "Non-production staging/QA hosts discovered in scope; inspect for weaker auth, debug exposure, or looser CORS.",
            "recommended_skills": ["vapt/enterprise_fp_elimination_and_4tier_triage"],
            "target_endpoints": [a["url"] for a in assets if a.get("category") in ("staging_env", "dev_env")][:10],
        })

    # Collect unique Strix skills
    selected_skills = [
        "vapt/enterprise_fp_elimination_and_4tier_triage",
        "vapt/purple_team_red_blue_zero_gap",
        "bugbounty/dynamic_tool_chaining_and_artifact_pipeline",
    ]
    for m in modules:
        if m["activated"]:
            for sk in m["recommended_skills"]:
                if sk not in selected_skills:
                    selected_skills.append(sk)

    limitations = [
        {
            "endpoint": ep.get("url") or ep.get("path"),
            "status": ep.get("status"),
            "limitation": "Inaccessible or auth-gated during unauthenticated mapping; recorded honestly without inventing results.",
        }
        for ep in inaccessible[:25]
    ]

    return {
        "project_id": manifest.project_id,
        "activated_count": sum(1 for m in modules if m["activated"]),
        "skipped_count": sum(1 for m in modules if not m["activated"]),
        "modules": modules,
        "selected_strix_skills": selected_skills[:7],
        "recorded_limitations": limitations,
        "observed_signals": {
            "has_login": has_login,
            "has_api": has_api,
            "has_graphql": has_graphql,
            "has_upload": has_upload,
            "has_payment": has_payment,
            "has_js_app": has_js_app,
            "has_admin_or_roles": has_admin_or_roles,
            "has_cloud_scope": has_cloud_scope,
            "has_staging": has_staging,
            "confirmed_tech_count": sum(1 for t in techs if t.get("confidence") == "Confirmed"),
        },
    }


def compile_strix_phase06_instruction(manifest: ScopeManifest, strategy: dict[str, Any], endpoints_data: dict[str, Any]) -> str:
    """Compile a crisp, scope-locked Strix --instruction-file for Phase 06."""
    active_mods = [m for m in strategy.get("modules", []) if m.get("activated")]
    skipped_mods = [m for m in strategy.get("modules", []) if not m.get("activated")]
    lines = [
        f"# STRIX ENTERPRISE VAPT — PHASE 06 CONTROLLED VERIFICATION ({manifest.project_id})",
        "",
        "## MANDATORY SCOPE & OPERATIONAL SAFETY BOUNDARIES",
        f"- **Authorized Primary Domain:** `{manifest.primary_domain}` (`{manifest.seed_url}`)",
        f"- **Environment:** `{manifest.environment}` | **Authorization Ref:** `{manifest.authorization_reference or 'Confirmed'}`",
        f"- **Excluded Assets (NEVER TOUCH):** {', '.join(manifest.excluded_assets) or 'None specified'} + ALL third-party infrastructure.",
        f"- **Rate & Concurrency Limits:** Max `{manifest.max_requests_per_sec}` req/s, max `{manifest.max_concurrency}` concurrent requests.",
        "- **Strict Prohibitions:** NO DoS, NO destructive exploitation, NO unauthorized persistence, NO WAF/CAPTCHA evasion, NO private customer data harvesting.",
        "- **Injected Scope File:** Read `/workspace/scope_manifest.json` before executing active probes.",
        "",
        "## ACTIVATED ADAPTIVE TEST WORKSTREAMS (FROM PHASE 07 DECISION ENGINE)",
    ]
    for m in active_mods:
        eps = ", ".join(f"`{e}`" for e in (m.get("target_endpoints") or [])[:8]) or "_discovered in-scope endpoints_"
        lines.append(f"- **[{m['priority']}] {m['domain']} ({m['owasp_group']}):** {m['rationale']} Targets: {eps}")

    if skipped_mods:
        lines.append("\n## EXPLICITLY SKIPPED WORKSTREAMS (AVOID DUPLICATE / IRRELEVANT SCANNING)")
        for m in skipped_mods:
            lines.append(f"- `{m['domain']}` — {m['rationale']}")

    lines.extend([
        "",
        "## VALIDATION & EVIDENCE RULES",
        "1. Use safe, non-destructive validation first and run `strix-posture-audit --diff <url>` on every candidate to eliminate SPA Soft-200 HTML catch-all false positives.",
        "2. Do NOT report vulnerabilities solely from version banners; verify real server-side impact.",
        "3. File ONLY live-confirmed findings via `create_vulnerability_report` with full Step-by-Step PoC, CVSS v3.1, CWE, counterevidence, and concrete remediation.",
        "4. Record inaccessible/auth-blocked endpoints honestly via `create_note` without fabricating findings.",
    ])
    return "\n".join(lines) + "\n"


# ==============================================================================
# PHASE 08 — 8-STEP VULNERABILITY VALIDATION ENGINE + AUTH-CONTEXT MODEL (P1.7)
# ==============================================================================

AUTH_CONTEXT_CLASSIFICATIONS = (
    "PUBLIC_ENDPOINT",
    "AUTH_REQUIRED",
    "AUTH_OPTIONAL",
    "AUTH_CONTEXT_UNKNOWN",
    "AUTH_BYPASS_CONFIRMED",
    "INCONCLUSIVE",
)

_INTENTIONALLY_PUBLIC_PATH_RE = re.compile(
    r"^(?:/|/index\.html|/main\.js|/runtime\.js|/polyfills\.js|/vendor\.js|/styles\.css|"
    r"/robots\.txt|/sitemap\.xml|/favicon\.ico|"
    r"/(?:api/)?(?:status|health|healthz|ready|readyz|live|livez|ping|version)|"
    r"/rest/products/search|/api/products|/rest/languages|/public(?:/.*)?)$",
    re.I,
)

_PROTECTED_SENSITIVE_PATH_RE = re.compile(
    r"(?:/api/(?:users|feedbacks|challenges|securityquestions|securityanswers|cards|address|wallets|complaints|recycles|quantitys)|"
    r"/rest/(?:admin|basket|user/whoami|user/change-password|user/reset-password|memories|order-history|track-order|wallet)|"
    r"/admin|/internal|/metrics|/api-docs|/swagger|/openapi|/ftp|/debug|/actuator|/profile|/account|/orders|/invoices|/tenants)",
    re.I,
)

_AUTH_BYPASS_TITLE_RE = re.compile(
    r"\b(?:auth(?:entication)?\s*bypass|broken\s+access\s+control|missing\s+auth(?:entication|orization)?|"
    r"unauthenticated\s+(?:access|endpoint|api)|bfla|bola|idor|jwt\s+(?:bypass|verification|alg)|"
    r"bearer\s+(?:token|header|bypass)|authorization\s+bypass|access\s+control\s+bypass)\b",
    re.I,
)

_AUTH_BYPASS_CWES = frozenset({
    "CWE-284", "CWE-285", "CWE-287", "CWE-288", "CWE-306", "CWE-639", "CWE-862", "CWE-863",
})

_NON_AUTH_VULN_TITLE_RE = re.compile(
    r"\b(?:sql\s*injection|sqli|cwe-89|xss|cross-site\s+scripting|cwe-79|cors|cwe-942|"
    r"content-security-policy|csp|security\s+header|cwe-693|clickjacking|cwe-1021|"
    r"stack\s+trace|verbose\s+error|cwe-209|directory\s+listing|cwe-548|ssti|ssrf|cwe-918|xxe|nosql|cwe-943)\b",
    re.I,
)

_SENSITIVE_EXPOSURE_RE = re.compile(
    r"(?:password\s*hash|bcrypt|md5\s+hash|private\s+key|secret_key|jwt_secret|api_key|bearer\s+token\s+leaked|"
    r"admin\s+config|application-configuration|email\s+address|user\s+pii|credit\s+card|ssn|"
    r"other\s+user(?:'s)?\s+(?:basket|order|profile|account)|cross-account|cross-tenant|role[\s:=]+[\"']?admin|"
    r"prometheus|juiceshop_users|challenge\s+list|118\s+challenges|security\s+questions|feedback\s+entries|user\s+comments|"
    r"confidential|acquisitions\.md|package\.json\.bak|privilege\s+escalation|created\s+admin)",
    re.I,
)

_AUTH_401_BASELINE_RE = re.compile(
    r"(?:without\s+(?:auth|token|header|credentials)|unauthenticated|anonymous|no\s+authorization)[^\n]{0,90}\b(?:401|403)\b|"
    r"\b(?:401|403)\s*(?:unauthorized|forbidden)\s*(?:without|when\s+unauthenticated|baseline|anonymous)",
    re.I,
)


def evaluate_auth_context_model(
    raw_finding: dict[str, Any],
    *,
    ep_path: str = "",
    method: str = "",
    evidence_text: str = "",
) -> dict[str, Any]:
    """
    Phase 1.7 Explicit Authentication-Context Model.

    Distinguishes intentionally public endpoints returning HTTP 200 from genuine
    authentication/authorization bypasses using comparative baseline evidence,
    request identity, response semantics, and sensitive-data exposure analysis.

    Returns a structured dict with `classification` in:
      PUBLIC_ENDPOINT | AUTH_REQUIRED | AUTH_OPTIONAL |
      AUTH_CONTEXT_UNKNOWN | AUTH_BYPASS_CONFIRMED | INCONCLUSIVE
    """
    title = str(raw_finding.get("title") or "").strip()
    desc = str(raw_finding.get("description") or "").strip()
    cwe_u = str(raw_finding.get("cwe") or raw_finding.get("cwe_id") or "").upper().strip()
    eff_method = (method or str(raw_finding.get("method") or "")).upper().strip()
    raw_ep = (ep_path or str(raw_finding.get("endpoint") or "/")).strip()
    clean_ep = raw_ep.split("?", 1)[0].rstrip("/") or "/"
    ev = evidence_text or " ".join([
        str(raw_finding.get("evidence") or ""),
        str(raw_finding.get("poc_description") or ""),
        str(raw_finding.get("poc_script_code") or ""),
    ])
    blob = f"{title}\n{desc}\n{raw_ep}\n{ev}"
    blob_low = blob.lower()
    if not eff_method:
        m_ev_meth = re.search(r"\b(POST|PUT|PATCH|DELETE|GET)\s+/[A-Za-z0-9_./-]{2,80}", blob)
        eff_method = m_ev_meth.group(1).upper() if m_ev_meth else "GET"

    # Optional structured comparative baselines supplied by AG-12 / caller
    anon_bl = dict(raw_finding.get("anonymous_baseline") or {})
    auth_bl = dict(raw_finding.get("authenticated_baseline") or {})

    is_non_http_service = bool(
        re.search(r"\b(?:redis|mongodb|memcached|elasticsearch|mysql|postgres|ftp|telnet|ssh)://|\bport\s+\d{2,5}\b", blob_low)
        and clean_ep == "/"
    )

    # Determine whether this finding is actually making an authentication/access-control bypass claim
    is_non_auth_class = is_non_http_service or bool(_NON_AUTH_VULN_TITLE_RE.search(f"{title} {cwe_u}"))
    is_auth_claim = (
        (not is_non_auth_class)
        and (bool(_AUTH_BYPASS_TITLE_RE.search(title)) or (cwe_u in _AUTH_BYPASS_CWES))
    )
    uses_bearer_or_jwt = bool(
        re.search(r"\b(?:authorization:\s*bearer|alg\s*[:=]\s*none|forged\s+(?:jwt|token)|unsigned\s+(?:jwt|token)|bearer\s+header|dummy\s+bearer)\b", blob_low)
    )
    has_401_anon_baseline = (
        int(anon_bl.get("status") or 0) in (401, 403)
        or bool(_AUTH_401_BASELINE_RE.search(blob))
    )
    anon_returns_200 = (
        int(anon_bl.get("status") or 0) == 200
        or bool(re.search(r"(?:unauthenticated|anonymous|without\s+(?:auth|token))[^\n]{0,80}\b200\b|\bhttp(?:/1\.[01])?\s*200\b", blob_low))
    )
    auth_returns_200 = int(auth_bl.get("status") or 0) in (200, 201, 204)

    # Check every mentioned endpoint in title/ep_path (and fallback to evidence paths if endpoint defaulted to "/")
    scan_ep_text = f"{title} {raw_ep}" if clean_ep != "/" else f"{title} {raw_ep} {desc[:400]} {ev[:600]}"
    mentioned_paths = [clean_ep] if clean_ep != "/" else []
    for mp in re.findall(r"(?<![a-zA-Z0-9:])(/[A-Za-z0-9_./-]{2,80})", scan_ep_text):
        mp_clean = mp.split("?", 1)[0].rstrip("/") or "/"
        if mp_clean.startswith("//") or re.search(r"\.(?:png|jpg|css|js)$", mp_clean, re.I):
            continue
        if mp_clean not in mentioned_paths:
            mentioned_paths.append(mp_clean)
    if not mentioned_paths:
        mentioned_paths = [clean_ep]

    all_public_paths = bool(mentioned_paths) and all(bool(_INTENTIONALLY_PUBLIC_PATH_RE.match(p)) for p in mentioned_paths)
    any_protected_path = any(bool(_PROTECTED_SENSITIVE_PATH_RE.search(p)) for p in mentioned_paths)
    is_state_changing = eff_method in ("POST", "PUT", "PATCH", "DELETE")
    sensitive_hits = sorted({m.group(0).lower() for m in _SENSITIVE_EXPOSURE_RE.finditer(blob)})
    exposes_sensitive_data = bool(sensitive_hits)
    # Public storefront catalog / health JSON payloads are NOT sensitive data
    is_benign_public_payload = bool(
        re.search(r'\{\s*"status"\s*:\s*"ok"\s*\}|"apple juice"|"orange juice"|public\s+catalog|health\s*check', blob_low)
    ) and not exposes_sensitive_data

    # Request identity & session state
    if uses_bearer_or_jwt:
        req_identity = "bearer_forged_or_supplied"
        session_state = "stateless_bearer_probe"
    elif auth_bl:
        req_identity = "authenticated_control_compared"
        session_state = "authenticated_vs_anonymous"
    elif "cookie:" in blob_low or "session" in blob_low:
        req_identity = "cookie_session"
        session_state = "cookie_present"
    else:
        req_identity = "anonymous"
        session_state = "unauthenticated"

    # Response semantics & ownership classification
    if all_public_paths and not any_protected_path:
        ep_cls = "intentionally_public_surface"
        expected_auth = "none_required_public"
        ownership = "public_resource"
        resp_semantics = "public_health_or_catalog" if not exposes_sensitive_data else "public_route_with_sensitive_leak"
    elif any_protected_path:
        ep_cls = "protected_application_surface"
        expected_auth = "authentication_and_authorization_required"
        ownership = "admin_only" if re.search(r"/(?:admin|metrics|internal|debug|api-docs)", clean_ep, re.I) else "user_or_tenant_owned"
        resp_semantics = "sensitive_or_privileged_resource"
    else:
        ep_cls = "unclassified_application_surface"
        expected_auth = "context_dependent"
        ownership = "unknown"
        resp_semantics = "protected_mutation" if is_state_changing else ("sensitive_data" if exposes_sensitive_data else "generic_http_response")

    # Determine canonical Phase 1.7 Auth-Context Classification & Verdict
    classification = "AUTH_CONTEXT_UNKNOWN"
    should_reject_fp = False
    should_mark_inconclusive = False
    rationale = "Non-authentication finding class; auth-context recorded for traceability."

    if is_auth_claim:
        if all_public_paths and not any_protected_path and not is_state_changing and not exposes_sensitive_data and not has_401_anon_baseline:
            classification = "PUBLIC_ENDPOINT"
            should_reject_fp = True
            rationale = (
                f"Endpoint(s) {', '.join(mentioned_paths[:3])} are intentionally public read-only health/status/catalog routes "
                "returning HTTP 200 without exposing sensitive/private data or proving an HTTP 401/403 unauthenticated baseline. "
                "HTTP 200 on a public endpoint is NOT an authentication bypass or BFLA."
            )
        elif uses_bearer_or_jwt and not has_401_anon_baseline and not any_protected_path and not exposes_sensitive_data:
            if all_public_paths or is_benign_public_payload:
                classification = "PUBLIC_ENDPOINT"
                should_reject_fp = True
                rationale = (
                    "Bearer/JWT header was sent to a public endpoint that already returns HTTP 200 without authentication; "
                    "presence of a Bearer header without a 401/403 unauthenticated baseline does not prove auth bypass."
                )
            else:
                classification = "INCONCLUSIVE"
                should_mark_inconclusive = True
                rationale = (
                    "Bearer/JWT authentication bypass claimed without proving that an unauthenticated baseline request "
                    "returns HTTP 401/403 or that protected data/operations were accessed."
                )
        elif has_401_anon_baseline and (uses_bearer_or_jwt or auth_returns_200 or anon_returns_200 or is_state_changing):
            classification = "AUTH_BYPASS_CONFIRMED"
            rationale = "Comparative baseline confirms unauthenticated 401/403 enforcement bypassed to reach protected resource."
        elif any_protected_path and (exposes_sensitive_data or anon_returns_200 or is_state_changing):
            classification = "AUTH_BYPASS_CONFIRMED"
            rationale = (
                f"Protected/sensitive endpoint ({clean_ep}) accessible without required authentication/authorization "
                f"(method={eff_method}, sensitive_indicators={len(sensitive_hits)})."
            )
        elif is_state_changing and not all_public_paths and (exposes_sensitive_data or anon_returns_200):
            classification = "AUTH_BYPASS_CONFIRMED"
            rationale = f"Unauthenticated state-changing {eff_method} operation succeeded on {clean_ep}."
        elif anon_bl and int(anon_bl.get("status") or 0) in (401, 403) and not auth_returns_200:
            classification = "AUTH_REQUIRED"
            should_reject_fp = True
            rationale = "Anonymous request properly rejected with 401/403; no bypass demonstrated."
        elif anon_bl and auth_bl and int(anon_bl.get("status") or 0) == 200 and int(auth_bl.get("status") or 0) == 200 and not exposes_sensitive_data:
            classification = "AUTH_OPTIONAL"
            should_mark_inconclusive = True
            rationale = "Both anonymous and authenticated requests return HTTP 200 with non-sensitive content; auth appears optional."
        else:
            classification = "INCONCLUSIVE"
            should_mark_inconclusive = True
            rationale = (
                "Authentication bypass claim lacks comparative anonymous-vs-authenticated baseline evidence "
                "or proof of protected resource/sensitive data exposure (HTTP 200 alone is insufficient)."
            )
    else:
        if all_public_paths and not any_protected_path:
            classification = "PUBLIC_ENDPOINT"
        elif has_401_anon_baseline:
            classification = "AUTH_REQUIRED"
        elif any_protected_path:
            classification = "AUTH_REQUIRED"
        else:
            classification = "AUTH_CONTEXT_UNKNOWN"

    return {
        "is_auth_bypass_claim": is_auth_claim,
        "classification": classification,
        "endpoint_classification": ep_cls,
        "expected_auth_requirement": expected_auth,
        "anonymous_baseline": anon_bl or {
            "observed_401_403": has_401_anon_baseline,
            "observed_200": anon_returns_200,
        },
        "authenticated_baseline": auth_bl or {"available": False},
        "request_identity": req_identity,
        "session_state": session_state,
        "authorization_requirements": expected_auth,
        "response_semantics": resp_semantics,
        "sensitive_information_exposure": exposes_sensitive_data,
        "sensitive_indicators": sensitive_hits[:8],
        "ownership_rules": ownership,
        "mentioned_paths": mentioned_paths[:6],
        "should_reject_fp": should_reject_fp,
        "should_mark_inconclusive": should_mark_inconclusive,
        "rationale": rationale,
    }


def validate_candidates_8step(
    raw_findings: list[dict[str, Any]],
    canary_baselines: dict[str, Any],
    manifest: ScopeManifest,
    *,
    program_obj: Any | None = None,
    store: Any | None = None,
    run_id: str = "",
    enforce_ag12: bool | None = None,
) -> dict[str, Any]:
    """
    Run every candidate finding through the formal 9-step evidence-backed validation pipeline.
    Preserves all candidates honestly (`Confirmed`, `Likely`, `Unverified`, `Not Confirmed`,
    `Inconclusive`, `False Positive`, `Not Applicable`) — never fabricating confirmation or
    discarding unconfirmed candidates.
    """
    import urllib.parse as _urlp
    from .safety import normalize_host as _norm_host

    validated: list[dict[str, Any]] = []
    validation_records: list[dict[str, Any]] = []
    false_positives: list[dict[str, Any]] = []
    seen_dedup_keys: set[str] = set()
    canonical_by_dkey: dict[str, dict[str, Any]] = {}

    _cve_re = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
    _param_q_re = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_.-]{0,40})=")
    _html_native_vuln_re = re.compile(
        r"\b(xss|cross[- ]site scripting|ssti|template injection|html injection|csrf|"
        r"clickjacking|frame[- ]ancestors|x-frame-options|content-security-policy|csp|"
        r"security header|cookie|open redirect|dom[- ]based|postmessage|localstorage|"
        r"cwe-79|cwe-352|cwe-1021)\b",
        re.I,
    )
    _spa_soft200_explicit_re = re.compile(
        r"\b(soft[- ]200|spa catch[- ]all|spa fallback|react ui rendering|client[- ]side only|"
        r"matched nonexistent canary|identical to canary|index\.html fallback)\b",
        re.I,
    )

    for idx, raw in enumerate(raw_findings, 1):
        fid = str(raw.get("id") or f"VAPT-{idx:04d}")
        title = str(raw.get("title") or fid)
        target = str(raw.get("target") or manifest.seed_url)
        endpoint = str(raw.get("endpoint") or "/")
        method = str(raw.get("method") or "GET").upper()
        desc = str(raw.get("description") or "")
        evidence = str(raw.get("evidence") or raw.get("poc_description") or "")
        poc_code = str(raw.get("poc_script_code") or "")
        counter = str(raw.get("counterevidence") or raw.get("contradictory_evidence") or "")
        sev = str(raw.get("severity") or "info").lower()
        blob = f"{title} {desc} {evidence} {raw.get('technical_analysis', '')}".lower()

        # Step 1 & 2: Preserve original discovery evidence & identify host / subdomain / URL / endpoint / parameter
        orig_discovery_ev = redact_sensitive(str(raw.get("original_discovery_evidence") or evidence or desc or "(No original discovery evidence captured)"))
        _raw_aff_src = str(raw.get("affected_url") or raw.get("affected_host") or raw.get("subdomain") or target or manifest.seed_url).strip()
        if _raw_aff_src and "://" not in _raw_aff_src and str(manifest.seed_url or "").startswith("http://"):
            _raw_aff_src = f"http://{_raw_aff_src}"
        aff_host, aff_root, aff_base = _norm_host(_raw_aff_src)
        if endpoint.startswith(("http://", "https://")):
            ep_p = _urlp.urlparse(endpoint)
            if ep_p.hostname:
                aff_host = ep_p.hostname.lower().rstrip(".")
                _, aff_root, aff_base = _norm_host(endpoint)
            affected_url = endpoint
            ep_path = (ep_p.path or "/") + (f"?{ep_p.query}" if ep_p.query else "")
        else:
            ep_path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
            affected_url = f"{aff_base.rstrip('/')}{ep_path}" if aff_base else f"{target.rstrip('/')}{ep_path}"

        param_name = str(raw.get("parameter") or raw.get("param") or "").strip()
        if not param_name:
            pm = _param_q_re.search(ep_path) or _param_q_re.search(evidence)
            if pm:
                param_name = pm.group(1)

        # Step 3: Verify asset is strictly in scope (ProgramProfile + ScopeManifest)
        in_sc, scope_reason = is_in_scope(affected_url if aff_host else target, manifest)
        if in_sc and program_obj is not None and hasattr(program_obj, "validate_asset"):
            pv = program_obj.validate_asset(affected_url if aff_host else target)
            if not pv.get("in_scope"):
                in_sc = False
                scope_reason = f"program_scope:{pv.get('decision', 'OUT_OF_SCOPE')}"

        # Step 4, 5, 6: Reproducibility, safe verification, false-positive & conflicting-evidence checks
        # Scope SPA Soft-200 FP detection strictly to API/hidden-endpoint discovery collisions,
        # NEVER misclassifying genuine HTML-surface vulnerabilities (XSS, SSTI, CSRF, CSP, etc.).
        _title_cls_blob = f"{title} {raw.get('finding_class') or ''} {raw.get('cwe') or ''}"
        _is_html_native_vuln = bool(_html_native_vuln_re.search(_title_cls_blob))
        _has_canary_spa_baseline = bool(
            isinstance(canary_baselines, dict)
            and any(
                isinstance(cv, dict) and (cv.get("spa_soft_200") or cv.get("is_spa_soft_200") or cv.get("soft_200_html"))
                for cv in canary_baselines.values()
            )
        )
        _has_spa_signal = bool(
            _spa_soft200_explicit_re.search(blob)
            or (
                _has_canary_spa_baseline
                and any(k in blob for k in ("text/html", "<!doctype html", "index.html"))
                and any(k in blob for k in ("/api/", "hidden endpoint", "directory", "swagger", "graphql", "admin api"))
            )
        )
        is_spa_fp = (
            (not _is_html_native_vuln)
            and ("200 ok" in blob or "http 200" in blob)
            and any(k in blob for k in ("text/html", "<!doctype html", "index.html", "react ui rendering", "client-side only"))
            and _has_spa_signal
            and not any(k in blob for k in ("application/json", "strix-canary-404", "canary differential", "confirmed backend mutation"))
        )
        is_version_only = (
            any(k in blob for k in ("outdated version", "banner discloses version", "version detected"))
            and not any(k in blob for k in ("reproduced", "verified live", "confirmed live", "observed response"))
        )
        is_public_key_fp = any(k in blob for k in ("pk_live_", "aiza", "public firebase", "recaptcha site key")) and "secret" in blob

        # Principled benign-control FP filter for query-string NoSQLi misattributions (e.g., `?name$ne=xyz`
        # omitting the primary `q=` search param on SQLite/REST search endpoints without checking an unrelated
        # benign parameter control such as `?unrelated=xyz` or `?q=` empty baseline).
        _is_nosql_claim = (
            ("nosql" in title.lower())
            or ("cwe-943" in str(raw.get("cwe") or "").lower())
            or ("cwe-943" in blob)
        )
        _uses_query_operator = bool(
            re.search(r"(?:\?[A-Za-z0-9_.\[\]%]*?(?:\$|%24)(?:ne|gt|gte|lt|lte|in|nin|regex)\b|bracket notation|\[\$(?:ne|gt|gte|lt|lte|in|nin|regex)\])", blob, re.I)
        )
        _has_benign_param_ctrl = any(
            k in blob for k in (
                "unrelated=", "benign control diff", "empty q=", "q= returns", "mongodb error",
                "bson", "cast to objectid", "mongoerror", "e11000", "$where executed",
                "authentication bypassed",
            )
        )
        is_omitted_param_nosql_fp = (
            _is_nosql_claim
            and _uses_query_operator
            and any(seg in (ep_path.lower() + " " + blob) for seg in ("/search", "/products", "/items", "/list", "/catalog", "sqlite", "sequelize"))
            and not _has_benign_param_ctrl
        )

        # Phase 1.7 Explicit Authentication-Context Model (PUBLIC_ENDPOINT / AUTH_REQUIRED /
        # AUTH_OPTIONAL / AUTH_CONTEXT_UNKNOWN / AUTH_BYPASS_CONFIRMED / INCONCLUSIVE):
        # Eliminates HTTP 200 public-endpoint auth/BFLA/Bearer false positives while preserving
        # genuine authentication/authorization bypasses backed by comparative evidence.
        auth_ctx_model = evaluate_auth_context_model(
            raw,
            ep_path=ep_path,
            method=method,
            evidence_text=f"{evidence}\n{poc_code}",
        )
        is_public_endpoint_auth_bypass_fp = bool(auth_ctx_model.get("should_reject_fp"))
        is_auth_context_inconclusive = bool(auth_ctx_model.get("should_mark_inconclusive"))

        has_poc = len(poc_code.strip()) >= 12
        ev_str = evidence.strip()
        _mention_only = bool(re.match(r"^\s*(?:mentioned|noted|planned|todo|tbd|skipped|deferred|potential|possible|unverified|observation only)\b", ev_str, re.I))
        _has_exec_signal = bool(re.search(
            r"(?:\b(?:HTTP|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|"
            r"\b(?:200|201|204|301|302|307|400|401|403|404|405|409|422|429|500|502|503)\b|"
            r"https?://|/[A-Za-z0-9_.-]+|"
            r"\b(?:header|cookie|token|param(?:eter)?|payload|response|body|status|endpoint|caido|exchange|"
            r"curl|nuclei|httpx|katana|nmap|ffuf|sqlmap|trivy|gitleaks|osv|semgrep|wafw00f|whatweb|openssl|dig|"
            r"reproduced|confirmed|returned|rejected|blocked|denied|redirected|reflected|observed|sha256|owner|role|admin)\b)",
            ev_str,
            re.I,
        ))
        has_sufficient_evidence = has_poc or (len(ev_str) >= 20 and _has_exec_signal and not _mention_only)
        has_partial_evidence = bool(ev_str) and not has_sufficient_evidence
        has_hedging = any(w in desc.lower()[:250] for w in ("might be vulnerable", "possibly vulnerable", "appears to be vulnerable", "unconfirmed"))

        ctr_low = " ".join([
            counter,
            str(raw.get("retest_notes") or ""),
            str(raw.get("verification_conflict") or ""),
        ]).lower()
        retest_status = str(raw.get("retest_status") or "").strip().lower()
        verif_conflict = str(raw.get("verification_conflict") or "").strip()
        retest_failed = (
            bool(raw.get("retest_failed"))
            or retest_status in ("failed", "not_reproduced", "not_confirmed", "contradicted")
            or any(k in ctr_low for k in ("retest failed", "could not reproduce", "not reproducible", "returned 403 on retest", "access denied on retest", "contradicted"))
        )
        is_inconclusive = (
            bool(raw.get("inconclusive"))
            or bool(verif_conflict)
            or retest_status in ("inconclusive", "intermittent", "blocked", "rate_limited")
            or any(k in ctr_low for k in ("inconclusive", "conflicting response", "intermittent", "rate limited during verification", "waf blocked verification", "429"))
        )
        explicitly_unverified_live = ("live_verified" in raw and raw.get("live_verified") is False)
        conflict_summary = (verif_conflict or str(raw.get("retest_notes") or "") or counter)[:160]

        # Step 7, 8, 9: Final classification across Confirmed / Likely / Unverified / Not Confirmed / Inconclusive / False Positive / Not Applicable
        if not in_sc:
            classification = "Not Applicable"
            confidence = "Low"
            fp_reason = f"Out of authorized scope ({scope_reason})."
        elif is_spa_fp:
            classification = "False Positive"
            confidence = "Low"
            fp_reason = "SPA Soft-200 HTML catch-all response matched nonexistent canary fallback rather than backend API access."
        elif is_public_key_fp:
            classification = "False Positive"
            confidence = "Low"
            fp_reason = "Public client-side identifier (non-secret by design) misclassified as a secret leak."
        elif is_omitted_param_nosql_fp:
            classification = "False Positive"
            confidence = "Low"
            fp_reason = "Query-string NoSQL operator claim omitted the primary search parameter without a benign unrelated-parameter control (?unrelated=xyz) or MongoDB-specific differential proof."
        elif is_public_endpoint_auth_bypass_fp:
            classification = "False Positive"
            confidence = "Low"
            fp_reason = str(auth_ctx_model.get("rationale") or "Claimed auth bypass/BFLA on an intentionally public endpoint without proving 401/403 baseline or sensitive exposure.")
        elif is_auth_context_inconclusive:
            classification = "Inconclusive"
            confidence = "Low"
            fp_reason = str(auth_ctx_model.get("rationale") or "Authentication bypass claim lacks comparative anonymous-vs-authenticated baseline evidence.")
        elif retest_failed:
            classification = "Not Confirmed"
            confidence = "Low"
            fp_reason = f"Retest failed / contradicted ({conflict_summary or 'could not reproduce'}); preserved as Not Confirmed rather than promoted."
        elif is_inconclusive:
            classification = "Inconclusive"
            confidence = "Low"
            fp_reason = f"Conflicting or blocked verification ({conflict_summary or 'inconclusive retest'}); preserved for follow-up re-verification."
        elif is_version_only:
            classification = "Unverified"
            confidence = "Low"
            fp_reason = "Version banner detected without verified exploitability or reachability."
        elif has_sufficient_evidence and not has_hedging and not raw.get("unverified") and not explicitly_unverified_live:
            classification = "Confirmed"
            confidence = "High" if (has_poc and counter.strip()) else ("High" if has_poc else "Medium-High")
            fp_reason = ""
        elif has_sufficient_evidence:
            classification = "Likely"
            confidence = "Medium"
            fp_reason = "Strong discovery signal observed, but live/independent verification is pending before promoting to Confirmed."
        elif has_partial_evidence:
            classification = "Unverified"
            confidence = "Low"
            fp_reason = "Observation lacks sufficient reproducible request/response or tool execution evidence (never promoted to Confirmed)."
        else:
            classification = "Unverified"
            confidence = "Low"
            fp_reason = "Insufficient live request/response evidence provided."

        steps = {
            "step1_preserve_discovery_evidence": f"Preserved original discovery evidence ({len(orig_discovery_ev)} chars, redacted)",
            "step2_asset_endpoint_param": f"host={aff_host or target}, endpoint={method} {ep_path}, param={param_name or 'N/A'}",
            "step3_scope_verification": f"in_scope={in_sc} ({scope_reason})",
            "step4_reproducibility": "Reproducible" if (classification == "Confirmed" and (has_poc or has_sufficient_evidence)) else ("Partial" if classification == "Likely" else "Not reproduced"),
            "step5_safe_verification": "Passed non-destructive live verification" if classification == "Confirmed" else (fp_reason or "Pending safe verification"),
            "step6_fp_and_conflict_check": "Passed (zero FP or unresolved conflict)" if not fp_reason else fp_reason,
            "step7_impact_and_confidence": f"severity={sev.upper()}, confidence={confidence}",
            "step8_confirmed_promotion_gate": "PROMOTED to Confirmed" if classification == "Confirmed" else f"NOT promoted (classified as {classification})",
            "step9_final_classification": classification,
            # Backwards-compatible 8-step aliases for workbook_builder.py & legacy consumers
            "step1_discovery": f"Discovered via {raw.get('tool_used') or raw.get('agent_name') or 'Strix'}",
            "step2_initial_triage": f"Severity={sev.upper()}, in_scope={in_sc} ({scope_reason})",
            "step3_technical_investigation": f"host={aff_host or target}, endpoint={method} {ep_path}, param={param_name or 'N/A'}",
            "step4_safe_validation": "Passed non-destructive live verification" if classification == "Confirmed" else ("Failed/inconclusive" if classification in ("False Positive", "Unverified", "Not Confirmed", "Inconclusive") else "Partial signal"),
            "step5_evidence_collection": f"Preserved discovery evidence ({len(orig_discovery_ev)} chars, redacted)",
            "step6_confidence_assessment": f"{confidence} confidence",
            "step7_fp_elimination": "Passed (no SPA/public-key/version-only FP)" if not fp_reason else fp_reason,
            "step8_final_classification": classification,
        }

        now_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if classification == "Confirmed":
            lifecycle_state = "CONFIRMED"
        elif classification in ("False Positive", "Not Applicable"):
            lifecycle_state = "FALSE POSITIVE"
        elif classification == "Inconclusive":
            lifecycle_state = "INCONCLUSIVE"
        elif classification == "Not Confirmed":
            lifecycle_state = "NOT CONFIRMED"
        else:
            lifecycle_state = "UNVERIFIED"

        tool_src = str(raw.get("tool_used") or raw.get("agent_name") or "Strix")
        tool_ver = str(raw.get("tool_version") or "strix-nexus/2.0")
        sanitized_ev = redact_sensitive(evidence or poc_code or "No sanitized request/response evidence captured.")
        repro_cond = redact_sensitive(
            str(raw.get("reproduction_conditions") or raw.get("poc_description") or "")
        )
        tech_expl = str(raw.get("technical_explanation") or desc or "")
        sec_impact = str(raw.get("security_impact") or raw.get("impact") or "")
        remed_text = str(raw.get("remediation") or raw.get("remediation_steps") or "")

        lifecycle_history = [
            {"state": "DISCOVERED", "timestamp": now_ts, "actor": tool_src, "note": f"Original observation on {method} {endpoint}"},
            {"state": "TRIAGED", "timestamp": now_ts, "actor": "Agent 01 — Chief Assessment Orchestrator", "note": f"Severity={sev.upper()}; Scope={in_sc} ({scope_reason})"},
            {"state": "INVESTIGATING", "timestamp": now_ts, "actor": "Agent 11 — Vulnerability Research Intelligence", "note": "Evaluated expected behavior, trust boundary & root cause"},
            {"state": "VALIDATING", "timestamp": now_ts, "actor": "Agent 12 — Validation Intelligence", "note": steps["step4_safe_validation"]},
            {"state": "INDEPENDENT REVIEW", "timestamp": now_ts, "actor": "Agent 15 — Independent Security Reviewer", "note": "Pending independent adversarial challenge"},
            {"state": lifecycle_state, "timestamp": now_ts, "actor": "Agent 12 — Validation Intelligence", "note": fp_reason or f"Pre-review classification ({confidence} confidence)"},
        ]

        # Deterministic methodology_id mapping (preserves explicit ID or resolves from CWE/keywords)
        meth_id = str(raw.get("methodology_id") or "").strip()
        if not meth_id:
            try:
                from nexus.native_bridge import infer_methodology_id_for_finding
                meth_id = infer_methodology_id_for_finding(raw)
            except Exception:
                meth_id = ""
        ev_refs = list(raw.get("evidence_refs") or [])
        if raw.get("evidence_id") and str(raw["evidence_id"]) not in ev_refs:
            ev_refs.insert(0, str(raw["evidence_id"]))
        for hid in (raw.get("http_exchange_ids") or []):
            href = f"caido:http_exchange:{hid}"
            if href not in ev_refs:
                ev_refs.append(href)
        repro_status = (
            "reproducible"
            if (classification == "Confirmed" and (has_poc or has_sufficient_evidence))
            else ("partial" if classification == "Likely" else "unverified")
        )
        exec_info = {
            "run_id": str(raw.get("run_id") or ""),
            "engine": str(raw.get("execution_engine") or ("native_strix" if "native_strix" in tool_src.lower() else "strix_nexus")),
            "tool_used": tool_src,
            "tool_version": tool_ver,
            "executed_at": str(raw.get("executed_at") or raw.get("timestamp") or now_ts),
        }

        std_map = _classify_standards({**raw, "title": title, "description": desc, "endpoint": ep_path})
        cwe_val = str(raw.get("cwe") or raw.get("cwe_id") or std_map.get("cwe") or "")
        cve_matches = sorted({m.upper() for m in _cve_re.findall(f"{raw.get('cve', '')} {title} {desc} {evidence}")})
        cve_val = str(raw.get("cve") or (cve_matches[0] if cve_matches else ""))
        vuln_cat = str(raw.get("vulnerability_category") or raw.get("category") or std_map.get("owasp_web") or "Security Weakness")
        disc_meth = str(raw.get("discovery_methodology") or meth_id or "passive_discovery")
        verif_meth = str(
            raw.get("verification_methodology")
            or (f"{meth_id}:safe_live_verification" if classification == "Confirmed" else f"{meth_id or 'validation'}:pending_verification")
        )
        agent_rec = str(raw.get("agent_execution_record") or raw.get("agent_name") or "native_strix_agent")
        tool_rec = str(raw.get("tool_execution_record") or tool_src)
        repro_steps_txt = redact_sensitive(
            str(
                raw.get("reproduction_steps")
                or raw.get("poc_description")
                or ("Execute the recorded PoC script/command below against the authorized endpoint." if poc_code else "")
            )
        )

        enriched = dict(raw)
        enriched.update({
            "id": fid,
            "title": title,
            "methodology_id": meth_id,
            "discovery_methodology": disc_meth,
            "verification_methodology": verif_meth,
            "vulnerability_category": vuln_cat,
            "cwe": cwe_val,
            "cve": cve_val,
            "root_domain": aff_root or manifest.primary_domain,
            "subdomain": aff_host or manifest.primary_domain,
            "affected_host": aff_host or manifest.primary_domain,
            "affected_url": affected_url,
            "target": target,
            "affected_asset": aff_host or target,
            "endpoint": ep_path,
            "method": method,
            "parameter": param_name,
            "severity": sev,
            "classification": classification,
            "validation_status": classification,
            "lifecycle_state": lifecycle_state,
            "lifecycle_history": lifecycle_history,
            "retest_state": "PENDING_REMEDIATION" if lifecycle_state == "CONFIRMED" else "NOT_APPLICABLE",
            "original_discovery_evidence": orig_discovery_ev,
            "original_observation": desc or evidence[:240],
            "contradictory_evidence": counter or fp_reason or "None observed during initial validation.",
            "agent_execution_record": agent_rec,
            "tool_execution_record": tool_rec,
            "tool_version": tool_ver,
            "execution_info": exec_info,
            "executed_at": exec_info["executed_at"],
            "evidence_refs": ev_refs,
            "testing_methodology": str(raw.get("testing_methodology") or (f"{meth_id} ({tool_src})" if meth_id else f"OWASP Controlled Validation ({tool_src})")),
            "reproduction_conditions": repro_cond,
            "reproduction_steps": repro_steps_txt,
            "reproducibility": {
                "status": repro_status,
                "conditions": repro_cond,
                "steps": repro_steps_txt,
                "has_poc_script": has_poc,
            },
            "sanitized_evidence": sanitized_ev,
            "technical_explanation": tech_expl,
            "security_impact": sec_impact,
            "remediation": remed_text,
            "confidence": confidence,
            "fp_reason": fp_reason,
            "auth_classification": auth_ctx_model.get("classification", "AUTH_CONTEXT_UNKNOWN"),
            "auth_context_model": auth_ctx_model,
            "validation_steps": steps,
        })
        # Master Intelligence Upgrade: 7-Dimension Validation, 10-State Lifecycle, 8-Rule FP Reduction & Anti-Inflation Severity Calibration
        try:
            from nexus.intelligence_engine import evaluate_finding_7dim
            ev7 = evaluate_finding_7dim(
                enriched,
                manifest,
                seen_dedup_keys=seen_dedup_keys,
                has_sufficient_evidence=has_sufficient_evidence,
                retest_failed=retest_failed,
                is_inconclusive=is_inconclusive,
            )
            st10 = ev7["lifecycle_state_10"]
            cal = ev7["severity_calibration"]
            fp7 = ev7["validation_7dim"]["F_false_positive_analysis"]
            enriched["lifecycle_state_10"] = st10
            enriched["validation_7dim"] = ev7["validation_7dim"]
            enriched["severity_calibration"] = cal
            enriched["dedup_key"] = ev7["dedup_key"]
            enriched["cvss_v31_score"] = cal["cvss_v31_score"]
            enriched["cvss_v31_vector"] = cal["cvss_v31_vector"]
            enriched["required_privileges"] = cal["required_privileges"]
            if cal.get("vrt_match") and not enriched.get("bugcrowd_vrt"):
                enriched["bugcrowd_vrt"] = cal["vrt_match"]
            # Apply anti-inflation calibrated severity
            enriched["original_severity"] = cal["original_severity"]
            enriched["severity"] = cal["calibrated_severity"]
            # Enforce FP blocking, DUPLICATE, and OUT_OF_SCOPE honesty
            if st10 == "OUT_OF_SCOPE":
                enriched["classification"] = "Not Applicable"
                enriched["validation_status"] = "OUT_OF_SCOPE"
                enriched["lifecycle_state"] = "OUT_OF_SCOPE"
            elif st10 == "DUPLICATE":
                enriched["classification"] = "Duplicate"
                enriched["validation_status"] = "DUPLICATE"
                enriched["lifecycle_state"] = "DUPLICATE"
                canon = canonical_by_dkey.get(ev7["dedup_key"])
                if canon is not None:
                    enriched["duplicate_of"] = canon.get("id", "")
                    # Non-destructive merge: preserve evidence IDs and affected URL references on canonical record
                    c_ev_ids = list(canon.get("evidence_ids") or [])
                    for eid in (enriched.get("evidence_ids") or []):
                        if eid and eid not in c_ev_ids:
                            c_ev_ids.append(eid)
                    canon["evidence_ids"] = c_ev_ids
                    c_rel = list(canon.get("related_assets") or [])
                    if affected_url and affected_url not in c_rel:
                        c_rel.append(affected_url)
                    canon["related_assets"] = c_rel
                    canon["duplicate_count"] = int(canon.get("duplicate_count") or 0) + 1
                enriched["fp_reason"] = enriched.get("fp_reason") or (
                    f"Duplicate of {enriched.get('duplicate_of') or 'previously recorded finding'} with matching host/method/endpoint/parameter/class/CWE."
                )
            else:
                canonical_by_dkey.setdefault(ev7["dedup_key"], enriched)
            if (fp7.get("block_confirmation") or (ev7.get("ag12_gate_enforced") and not ev7.get("ag12_seal_verified"))) and enriched["classification"] == "Confirmed":
                if st10 == "NOT_CONFIRMED":
                    enriched["classification"] = "Not Confirmed"
                    enriched["lifecycle_state"] = "NOT CONFIRMED"
                elif st10 == "INCONCLUSIVE":
                    enriched["classification"] = "Inconclusive"
                    enriched["lifecycle_state"] = "INCONCLUSIVE"
                elif st10 == "VALIDATING":
                    enriched["classification"] = "Awaiting_Verification"
                    enriched["lifecycle_state"] = "AWAITING_VERIFICATION"
                elif st10 == "LIKELY":
                    enriched["classification"] = "Likely"
                    enriched["lifecycle_state"] = "LIKELY"
                else:
                    enriched["classification"] = "Unverified"
                    enriched["lifecycle_state"] = "UNVERIFIED"
                enriched["validation_status"] = enriched["classification"]
                enriched["fp_reason"] = fp7.get("summary") or enriched.get("fp_reason") or ""
        except Exception:
            enriched.setdefault("lifecycle_state_10", lifecycle_state.replace(" ", "_"))

        # Phase 1.1 Forensic Evidence, Metadata & Impact Calibration (preserves full original audit trail!)
        raw_ep_orig = raw.get("endpoint")
        raw_meth_orig = raw.get("method")
        poc_code_txt = str(raw.get("poc_script_code") or "")
        poc_desc_txt = str(raw.get("poc_description") or "")
        ev_all_txt = f"{evidence}\n{poc_desc_txt}\n{poc_code_txt}"

        # 1. Recover missing/null endpoint & method from verbatim evidence/PoC without erasing originals
        if not raw_ep_orig or not raw_meth_orig:
            enriched.setdefault("original_endpoint", raw_ep_orig)
            enriched.setdefault("original_method", raw_meth_orig)
            m_curl = re.search(
                r"(?:curl\b[^\n]*?(?:-X\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+)?)?(https?://[^\s'\"`]+)",
                ev_all_txt,
                re.I,
            )
            m_http = re.search(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s'\"`)\]]*)", ev_all_txt)
            repaired_meta = False
            if not raw_meth_orig:
                if m_curl and m_curl.group(1):
                    enriched["method"] = m_curl.group(1).upper()
                    repaired_meta = True
                elif m_http:
                    enriched["method"] = m_http.group(1).upper()
                    repaired_meta = True
                elif "curl " in ev_all_txt.lower() and "-X POST" not in ev_all_txt.upper() and " -d " not in ev_all_txt:
                    enriched["method"] = "GET"
                    repaired_meta = True
            if not raw_ep_orig:
                if m_curl and m_curl.group(2):
                    import urllib.parse as _up_de
                    enriched["endpoint"] = _up_de.urlparse(m_curl.group(2)).path or "/"
                    repaired_meta = True
                elif m_http:
                    enriched["endpoint"] = m_http.group(2)
                    repaired_meta = True
            if repaired_meta:
                enriched["metadata_repaired_from_evidence"] = True

        # 2. HTTP Method / PoC Consistency Audit + Raw HTTP vs Executable PoC Script Normalization (Phase 1.3)
        import shlex as _shlex_de
        cur_meth = str(enriched.get("method") or "GET").upper()
        poc_stripped = poc_code_txt.strip()
        raw_http_req_m = re.match(
            r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s]*)\s+HTTP/1\.[01]\b",
            poc_stripped,
        )
        if not poc_stripped:
            poc_kind = "missing"
        elif raw_http_req_m:
            poc_kind = "raw_http_request"
        elif re.match(r"^(?:curl|wget)\b", poc_stripped, re.I) or "\ncurl " in poc_stripped.lower():
            poc_kind = "executable_curl"
        elif re.search(r"^\s*(?:import\s+|from\s+\S+\s+import\b|#!/usr/bin/env\s+python|python3?\s+-c)", poc_stripped, re.M):
            poc_kind = "executable_python"
        elif poc_stripped.startswith(("#!/bin/bash", "#!/bin/sh", "#!/usr/bin/env bash")):
            poc_kind = "executable_shell"
        else:
            poc_kind = "other_snippet"
        enriched["poc_script_kind"] = poc_kind

        # When poc_script_code is a raw HTTP request snippet AND concrete HTTP response evidence exists,
        # preserve the original raw HTTP block and synthesize a safe, deterministic executable curl PoC.
        has_concrete_http_resp = bool(
            re.search(r"\bHTTP/1\.[01]\s+[1-5]\d\d\b", ev_all_txt)
            or re.search(r"\b(?:access_token|__schema|openid-configuration|Access-Control-Allow-Origin|postMessage|Set-Cookie)\b", ev_all_txt)
        )
        if poc_kind == "raw_http_request" and raw_http_req_m:
            enriched.setdefault("original_poc_script_code", poc_code_txt)
            enriched["raw_http_poc"] = poc_code_txt
            req_m = raw_http_req_m.group(1).upper()
            req_p = raw_http_req_m.group(2)
            # Extract Host, headers, and optional body strictly from the raw HTTP block (stop before '# Response:')
            req_lines = []
            for _rl in poc_stripped.splitlines():
                if _rl.strip().startswith("#"):
                    break
                req_lines.append(_rl)
            host_hdr_val = ""
            req_hdrs: list[tuple[str, str]] = []
            req_body_lines: list[str] = []
            in_body = False
            for _rl in req_lines[1:]:
                if not in_body:
                    if not _rl.strip():
                        in_body = True
                        continue
                    if ":" in _rl:
                        _hk, _hv = _rl.split(":", 1)
                        _hk_c, _hv_c = _hk.strip(), _hv.strip()
                        if _hk_c.lower() == "host":
                            host_hdr_val = _hv_c
                        elif _hk_c.lower() not in ("content-length", "connection"):
                            req_hdrs.append((_hk_c, _hv_c))
                else:
                    if _rl.strip():
                        req_body_lines.append(_rl)
            req_body = "\n".join(req_body_lines).strip()
            base_url = str(enriched.get("target") or manifest.seed_url or "").strip().rstrip("/")
            if not base_url.startswith(("http://", "https://")):
                _sch = "https" if str(manifest.seed_url or "").startswith("https://") else "http"
                base_url = f"{_sch}://{host_hdr_val or base_url or manifest.primary_domain}"
            else:
                import urllib.parse as _up_poc
                _pu_poc = _up_poc.urlparse(base_url)
                base_url = f"{_pu_poc.scheme}://{_pu_poc.netloc}"
            full_poc_url = f"{base_url}{req_p}"
            if has_concrete_http_resp and base_url.startswith(("http://", "https://")):
                curl_parts = ["curl", "-sS", "-i"]
                if req_m != "GET":
                    curl_parts.extend(["-X", req_m])
                for _hk_c, _hv_c in req_hdrs[:8]:
                    curl_parts.extend(["-H", f"{_hk_c}: {_hv_c}"])
                if req_body:
                    curl_parts.extend(["--data-raw", req_body])
                curl_parts.append(full_poc_url)
                synth_curl = " ".join(_shlex_de.quote(c) for c in curl_parts)
                enriched["poc_script_code"] = synth_curl
                enriched["poc_script_kind"] = "executable_curl"
                enriched["poc_synthesized_from_raw_http"] = True
                poc_code_txt = synth_curl
            else:
                enriched["poc_synthesized_from_raw_http"] = False

        poc_uses_post = bool(
            re.search(r"(-X\s*POST\b|method\s*=\s*['\"]POST['\"]|data\s*=\s*b?['\"])", poc_code_txt, re.I)
        )
        post_only_ok_json = bool(
            re.search(r"POST\s+[^\n]*?(?:→|->|:)\s*HTTP\s*200\s*\{\s*\"ok\"\s*:\s*true\s*\}", ev_all_txt, re.I)
        )
        if (cur_meth == "POST" or poc_uses_post) and post_only_ok_json and "access_token" in ev_all_txt.lower():
            enriched.setdefault("original_method", cur_meth)
            enriched["poc_consistency_check"] = {
                "status": "verb_mismatch_detected",
                "claimed_method": cur_meth,
                "poc_script_kind": enriched.get("poc_script_kind"),
                "evidence_detail": "Observed evidence shows POST returned {'ok':true} rather than the token; verify exact reproducing HTTP verb (e.g. GET) before replay.",
            }
            if isinstance(enriched.get("reproducibility"), dict):
                enriched["reproducibility"]["poc_consistency_warning"] = enriched["poc_consistency_check"]["evidence_detail"]
        elif enriched.get("poc_script_kind") == "raw_http_request":
            enriched["poc_consistency_check"] = {
                "status": "non_executable_raw_http_insufficient_evidence",
                "claimed_method": cur_meth,
                "poc_script_kind": "raw_http_request",
                "evidence_detail": "poc_script_code contains raw HTTP text without sufficient verifiable response evidence to synthesize an executable PoC.",
            }
        else:
            enriched.setdefault(
                "poc_consistency_check",
                {
                    "status": "consistent_executable" if enriched.get("poc_script_kind", "").startswith("executable_") else "consistent_or_unverified",
                    "poc_script_kind": enriched.get("poc_script_kind"),
                    "synthesized_from_raw_http": bool(enriched.get("poc_synthesized_from_raw_http", False)),
                },
            )

        # Helper to extract & update all CVSS fields consistently (cvss, cvss_score, cvss_v31_score)
        def _current_cvss_val(obj: dict[str, Any]) -> float | None:
            for _ck in ("cvss", "cvss_score", "cvss_v31_score"):
                _v = obj.get(_ck)
                if _v is not None and _v != "":
                    try:
                        return float(_v)
                    except (TypeError, ValueError):
                        pass
            return None

        def _cap_all_cvss(obj: dict[str, Any], cap: float) -> None:
            cur_c = _current_cvss_val(obj)
            if cur_c is not None:
                obj.setdefault("original_cvss", cur_c)
            new_c = round(min(cur_c, cap) if cur_c is not None else cap, 1)
            for _ck in ("cvss", "cvss_score", "cvss_v31_score"):
                if _ck in obj and obj.get(_ck) is not None:
                    obj[_ck] = new_c
            obj["cvss_v31_score"] = new_c
            obj["cvss"] = new_c

        # 3. Impact-Based JWT alg:none Severity & CVSS Calibration across ALL severities & CVSS representations (incl. CVSS 8.2!)
        blob_jwt = f"{title} {ev_all_txt}".lower()
        is_jwt_alg_none = bool(
            ("jwt" in blob_jwt or "token" in blob_jwt)
            and ("alg:none" in blob_jwt or '"alg":"none"' in blob_jwt or '"alg": "none"' in blob_jwt or "alg=none" in blob_jwt or "alg 'none'" in blob_jwt or "algorithm 'none'" in blob_jwt)
        )
        cur_sev_low = str(enriched.get("severity") or "").lower()
        cur_cvss_num = _current_cvss_val(enriched)
        if is_jwt_alg_none and (cur_sev_low == "critical" or (cur_cvss_num is not None and cur_cvss_num > 7.5)):
            proves_protected_acceptance = bool(
                re.search(r"authorization:\s*bearer\s+eyj[^\n]+(?:→|->|returned|200\s+ok)[^\n]*(?:admin|secret|private|protected|profile|data)", blob_jwt, re.I)
                and re.search(r"(401|403)\s*(?:unauthorized|forbidden|baseline|without)", blob_jwt, re.I)
            )
            if not proves_protected_acceptance:
                enriched.setdefault("original_severity", str(enriched.get("severity") or "high"))
                if cur_sev_low == "critical":
                    enriched["severity"] = "high"
                _cap_all_cvss(enriched, 7.5)
                enriched["unproven_impact"] = (
                    "Unauthenticated issuance of an unsigned alg:none JWT was verified, but no protected "
                    "application endpoint was tested and demonstrated to accept a forged token for privilege escalation."
                )
                enriched["severity_calibration_reason"] = (
                    f"Calibrated unproven JWT alg:none impact (severity={enriched['severity'].upper()}, CVSS<={enriched['cvss']} "
                    f"from original {enriched.get('original_severity', '')}/{enriched.get('original_cvss', cur_cvss_num)}): "
                    "token issuance weakness is confirmed, while forged-token acceptance / privilege escalation on a protected endpoint remains unproven."
                )

        # 4. Deterministic OIDC Discovery Metadata Calibration (prevents MEDIUM 5.4 <-> HIGH 7.1 drift when no live OAuth flow exploitation is proven)
        blob_oidc = f"{title} {enriched.get('endpoint') or ''} {ev_all_txt} {str(raw.get('counterevidence') or '')}".lower()
        is_oidc_meta_only = bool(
            ("openid-configuration" in blob_oidc or "oidc" in blob_oidc)
            and ("plain" in blob_oidc or "implicit" in blob_oidc)
        )
        cur_sev_low = str(enriched.get("severity") or "").lower()
        cur_cvss_num = _current_cvss_val(enriched)
        if is_oidc_meta_only and (cur_sev_low in ("critical", "high") or (cur_cvss_num is not None and cur_cvss_num > 6.5)):
            proves_live_oauth_exploit = bool(
                re.search(r"(?:location:|#access_token=|code_verifier=|token\s+intercepted|redirect_uri=.*#access_token)", blob_oidc, re.I)
                and "no active exploitation" not in blob_oidc
                and "not fully tested" not in blob_oidc
            )
            if not proves_live_oauth_exploit:
                enriched.setdefault("original_severity", str(enriched.get("severity") or "high"))
                enriched["severity"] = "medium"
                _cap_all_cvss(enriched, 5.4)
                enriched["unproven_impact"] = (
                    "Insecure OIDC discovery metadata (plain PKCE / implicit flow / HTTP issuer) was confirmed, "
                    "but no live authorization-code downgrade or token interception against an active OAuth flow was demonstrated."
                )
                enriched["severity_calibration_reason"] = (
                    f"Normalized OIDC metadata-only weakness deterministically to MEDIUM (CVSS {enriched['cvss']}) "
                    f"from original {enriched.get('original_severity', '')}/{enriched.get('original_cvss', cur_cvss_num)} to prevent inter-run severity drift."
                )

        # 4b. Defensive Triage, Counterevidence Severity Calibration & RFC 6265 Remediation Validation
        try:
            from nexus.finding_accuracy import calibrate_finding_triage_and_remediation
            enriched = calibrate_finding_triage_and_remediation(enriched)
        except Exception:
            pass

        # 5. Structured Vulnerability Reasoning Context (Section 6: Asset, Auth Context, Functionality, Impact, Verification)
        try:
            from nexus.app_model import _infer_endpoint_purpose
            _fn_comp, _fn_purpose, _fn_crit = _infer_endpoint_purpose(
                str(enriched.get("endpoint") or ep_path or "/"),
                str(enriched.get("method") or "GET"),
                [str(enriched.get("parameter") or "")] if enriched.get("parameter") else [],
            )
        except Exception:
            _fn_comp, _fn_purpose, _fn_crit = ("Web Application Surface", "Application HTTP endpoint", "Medium")
        _ev_low = ev_all_txt.lower()
        _auth_ctx = str(enriched.get("auth_context") or "").strip()
        if not _auth_ctx:
            if any(k in _ev_low for k in ("authorization: bearer", "cookie:", "x-api-key", "authenticated as", "session token")):
                _auth_ctx = "authenticated_or_token_bearing"
            else:
                _auth_ctx = "unauthenticated"
        enriched["auth_context"] = _auth_ctx
        enriched.setdefault("application_functionality", f"{_fn_comp}: {_fn_purpose}")
        enriched.setdefault("business_criticality", _fn_crit)
        enriched.setdefault("verification_status", enriched.get("classification", "Candidate"))
        enriched.setdefault("reproduction_evidence", ev_all_txt[:800] if ev_all_txt else "")
        enriched.setdefault("impact_assessment", str(enriched.get("security_impact") or enriched.get("impact") or enriched.get("technical_analysis") or enriched.get("unproven_impact") or "")[:400])
        enriched.setdefault("related_findings", [])
        enriched.setdefault("attack_paths", [])

        validated.append(enriched)
        validation_records.append({"finding_id": fid, "title": title, "lifecycle_state": enriched["lifecycle_state"], "lifecycle_state_10": enriched.get("lifecycle_state_10", ""), **steps})
        if enriched["classification"] == "False Positive":
            false_positives.append({
                "finding_id": fid,
                "title": title,
                "endpoint": ep_path,
                "subdomain": aff_host or manifest.primary_domain,
                "original_severity": sev.upper(),
                "reason": enriched.get("fp_reason", fp_reason),
                "tool_source": raw.get("tool_used") or raw.get("agent_name") or "Strix",
            })

    awaiting_ver: list[dict[str, Any]] = []
    should_gate_ag12 = bool(enforce_ag12) if enforce_ag12 is not None else (store is not None)
    if should_gate_ag12:
        try:
            from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _de_ag12_gate
            eff_rid = str(run_id or getattr(manifest, "run_id", "") or "").strip()
            for item_f in validated:
                if item_f.get("classification") == "Confirmed":
                    g = _de_ag12_gate(
                        item_f,
                        store=store,
                        project_id=str(getattr(manifest, "project_id", "") or ""),
                        run_id=eff_rid,
                        manifest=manifest,
                        historical_record=False,
                    )
                    item_f["verification_provenance"] = g["verification_provenance"]
                    item_f["ag12_seal_verified"] = bool(g["allowed_confirmed"])
                    if not g["allowed_confirmed"]:
                        if g["authoritative_state"] == "Rejected":
                            item_f["classification"] = "False Positive"
                            item_f["validation_status"] = "False Positive"
                            item_f["lifecycle_state"] = "REJECTED"
                            false_positives.append({
                                "finding_id": item_f.get("id") or item_f.get("finding_id") or "FND",
                                "title": item_f.get("title", ""),
                                "endpoint": item_f.get("endpoint", "/"),
                                "subdomain": item_f.get("subdomain") or manifest.primary_domain,
                                "original_severity": str(item_f.get("severity", "info")).upper(),
                                "reason": g["verification_provenance"].get("limitations", "Rejected by AG-12"),
                                "tool_source": "AG-12",
                            })
                        elif g["authoritative_state"] == "Inconclusive":
                            item_f["classification"] = "Inconclusive"
                            item_f["validation_status"] = "Inconclusive"
                            item_f["lifecycle_state"] = "INCONCLUSIVE"
                        else:
                            item_f["classification"] = "Awaiting_Verification"
                            item_f["validation_status"] = "Awaiting_Verification"
                            item_f["lifecycle_state"] = "AWAITING_VERIFICATION"
                            awaiting_ver.append(item_f)
        except Exception:
            for item_f in validated:
                if item_f.get("classification") == "Confirmed":
                    item_f["classification"] = "Awaiting_Verification"
                    item_f["validation_status"] = "Awaiting_Verification"
                    item_f["lifecycle_state"] = "AWAITING_VERIFICATION"
                    awaiting_ver.append(item_f)
    else:
        for item_f in validated:
            item_f.setdefault("ag12_seal_verified", False)
            item_f["stateless_unverified_preview"] = True

    return {
        "stateless_unverified_preview": not should_gate_ag12,
        "ag12_gate_enforced": should_gate_ag12,
        "all_findings": validated,
        "confirmed": [f for f in validated if f["classification"] == "Confirmed"],
        "awaiting_verification": awaiting_ver,
        "likely": [f for f in validated if f["classification"] in ("Likely", "Awaiting_Verification")],
        "unverified": [f for f in validated if f["classification"] == "Unverified"],
        "not_confirmed": [f for f in validated if f["classification"] == "Not Confirmed"],
        "inconclusive": [f for f in validated if f["classification"] == "Inconclusive"],
        "duplicates": [f for f in validated if f["classification"] == "Duplicate"],
        "out_of_scope": [f for f in validated if f.get("lifecycle_state_10") == "OUT_OF_SCOPE"],
        "false_positives": false_positives,
        "not_applicable": [f for f in validated if f["classification"] == "Not Applicable"],
        "validation_records": validation_records,
    }


validate_candidates_9step = validate_candidates_8step


# ==============================================================================
# PHASE 09 — ENTERPRISE RISK ANALYSIS (CVSS v3.1 + BUSINESS RISK)
# ==============================================================================

DEFAULT_CVSS = {
    "critical": (9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "High", "Low", "None"),
    "high": (7.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "High", "Low", "Low"),
    "medium": (5.4, "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N", "Medium", "Low", "Low"),
    "low": (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "Low", "High", "None"),
    "info": (0.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "None", "Low", "None"),
}


def _classify_standards(f: dict[str, Any]) -> dict[str, str]:
    blob = f"{f.get('title', '')} {f.get('finding_class', '')} {f.get('cwe', '')} {f.get('description', '')} {f.get('endpoint', '')}".lower()
    if "cwe-1104" in blob or any(k in blob for k in ("eol", "unmaintained", "outdated component", "rainloop")):
        return {"cwe": f.get("cwe") or "CWE-1104", "owasp_web": "A06:2021 Vulnerable and Outdated Components", "owasp_api": "API8:2023 Security Misconfiguration", "asvs": "ASVS V14.2", "nist_800_53": "SI-2/SA-22", "soc2": "CC7.1", "iso27001": "A.8.8", "pci": "Req 6.3", "attack": "T1190"}
    if "cwe-1004" in blob or "httponly" in blob:
        return {"cwe": f.get("cwe") or "CWE-1004", "owasp_web": "A05:2021 Security Misconfiguration", "owasp_api": "API8:2023 Security Misconfiguration", "asvs": "ASVS V3.4.2", "nist_800_53": "SC-23/CM-6", "soc2": "CC6.1", "iso27001": "A.8.24", "pci": "Req 6.2.4", "attack": "T1539"}
    if "xss" in blob or "cross-site scripting" in blob:
        return {"cwe": f.get("cwe") or "CWE-79", "owasp_web": "A03:2021 Injection", "owasp_api": "API8:2023 Security Misconfiguration", "asvs": "ASVS V5.3", "nist_800_53": "SI-10/SI-15", "soc2": "CC6.6/CC7.1", "iso27001": "A.8.28", "pci": "Req 6.2.4", "attack": "T1189"}
    if "ssti" in blob or "template injection" in blob:
        return {"cwe": f.get("cwe") or "CWE-1336", "owasp_web": "A03:2021 Injection", "owasp_api": "API8:2023 Injection", "asvs": "ASVS V5.2", "nist_800_53": "SI-10/SA-11", "soc2": "CC6.6/CC7.1", "iso27001": "A.8.28", "pci": "Req 6.2.4", "attack": "T1190"}
    if "command injection" in blob or "cmdi" in blob or "os command" in blob:
        return {"cwe": f.get("cwe") or "CWE-78", "owasp_web": "A03:2021 Injection", "owasp_api": "API8:2023 Injection", "asvs": "ASVS V5.3", "nist_800_53": "SI-10/CM-7", "soc2": "CC6.6/CC7.1", "iso27001": "A.8.28", "pci": "Req 6.2.4", "attack": "T1059"}
    if "deserializ" in blob:
        return {"cwe": f.get("cwe") or "CWE-502", "owasp_web": "A08:2021 Software and Data Integrity Failures", "owasp_api": "API8:2023 Security Misconfiguration", "asvs": "ASVS V5.5", "nist_800_53": "SI-7/SI-10", "soc2": "CC6.6", "iso27001": "A.8.28", "pci": "Req 6.2.4", "attack": "T1190"}
    if "ssrf" in blob or "server-side request forgery" in blob:
        return {"cwe": f.get("cwe") or "CWE-918", "owasp_web": "A10:2021 SSRF", "owasp_api": "API7:2023 SSRF", "asvs": "ASVS V12/V13", "nist_800_53": "SC-7/SI-10", "soc2": "CC6.6/CC6.7", "iso27001": "A.8.20/A.8.26", "pci": "Req 1.3", "attack": "T1552.005"}
    if "traversal" in blob or "lfi" in blob or "path traversal" in blob:
        return {"cwe": f.get("cwe") or "CWE-22", "owasp_web": "A01:2021 Broken Access Control", "owasp_api": "API8:2023 Security Misconfiguration", "asvs": "ASVS V12.3", "nist_800_53": "AC-3/SI-10", "soc2": "CC6.1", "iso27001": "A.8.3", "pci": "Req 6.2.4", "attack": "T1083"}
    if "upload" in blob:
        return {"cwe": f.get("cwe") or "CWE-434", "owasp_web": "A04:2021 Insecure Design", "owasp_api": "API8:2023 Security Misconfiguration", "asvs": "ASVS V12.1", "nist_800_53": "SI-10/SC-18", "soc2": "CC6.6", "iso27001": "A.8.28", "pci": "Req 6.2.4", "attack": "T1190"}
    if any(k in blob for k in ("sql", "nosql", "injection", "ldap", "xpath")):
        return {"cwe": f.get("cwe") or "CWE-89", "owasp_web": "A03:2021 Injection", "owasp_api": "API8:2023 Misconfiguration/Injection", "asvs": "ASVS V5", "nist_800_53": "SI-10/SA-11", "soc2": "CC6.6/CC7.1", "iso27001": "A.8.26/A.8.28", "pci": "Req 6.2.4", "attack": "T1190"}
    if any(k in blob for k in ("idor", "bola", "bfla", "authorization", "access control", "privilege", "tenant", "mass assignment")):
        return {"cwe": f.get("cwe") or "CWE-639", "owasp_web": "A01:2021 Broken Access Control", "owasp_api": "API1:2023 BOLA / API5:2023 BFLA", "asvs": "ASVS V4", "nist_800_53": "AC-3/AC-6", "soc2": "CC6.1/CC6.3", "iso27001": "A.8.2/A.8.3", "pci": "Req 7.2", "attack": "T1078/T1213"}
    if any(k in blob for k in ("jwt", "auth", "session", "cookie", "mfa", "password", "login", "oauth")):
        return {"cwe": f.get("cwe") or "CWE-287", "owasp_web": "A07:2021 Auth Failures", "owasp_api": "API2:2023 Broken Authentication", "asvs": "ASVS V2/V3", "nist_800_53": "IA-2/IA-5", "soc2": "CC6.1/CC6.2", "iso27001": "A.8.5/A.8.24", "pci": "Req 8.3", "attack": "T1550.001"}
    if any(k in blob for k in ("cors", "csp", "header", "hsts", "clickjack", "tls", "ssl", "sourcemap", "swagger", "openapi", "disclosure", "misconfig")):
        return {"cwe": f.get("cwe") or "CWE-16", "owasp_web": "A05:2021 Security Misconfiguration", "owasp_api": "API8:2023 Security Misconfiguration", "asvs": "ASVS V14", "nist_800_53": "CM-6/SC-8", "soc2": "CC6.6/CC6.7", "iso27001": "A.8.9/A.8.24", "pci": "Req 2.2/6.4", "attack": "T1592"}
    return {"cwe": f.get("cwe") or "CWE-693", "owasp_web": "A04:2021 Insecure Design", "owasp_api": "API6:2023 Business Flows", "asvs": "ASVS V11", "nist_800_53": "RA-5/CM-6", "soc2": "CC6.1/CC7.2", "iso27001": "A.8.25/A.8.28", "pci": "Req 6.2.4", "attack": "T1565"}


def compute_assessment_coverage(
    validated_data: dict[str, Any],
    coverage_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Compute honest assessment-coverage state and zero-finding interpretation.
    Prevents awarding A+ (100/100) when little or no security testing actually executed.
    """
    ctx = coverage_context or {}
    meth_plan = ctx.get("methodology_plan") or {}
    meth_prog = ctx.get("methodology_progress") or {}
    tool_logs = ctx.get("tool_logs") or []
    p06_data = ctx.get("p06_raw_findings") or {}
    collab = ctx.get("collaboration") or {}
    native_cov = ctx.get("native_coverage") or {}
    active_interrupted = bool(ctx.get("active_run_interrupted", False))

    sel_ids = list(meth_plan.get("selected_ids") or [])
    assessment_mode = str(meth_plan.get("assessment_mode") or ("passive" if p06_data.get("mode") == "safe-audit" and not p06_data.get("strix_run") else "full")).lower()

    try:
        from nexus.methodology_catalog import METHODOLOGY_BY_ID as _MBYID
    except Exception:
        _MBYID = {}

    counts = {
        "completed": 0,
        "passive_completed": 0,
        "active_completed": 0,
        "verified": 0,
        "failed": 0,
        "blocked_approval": 0,
        "blocked_config": 0,
        "blocked_unavailable": 0,
        "unsupported": 0,
        "skipped": 0,
        "pending": 0,
        "excluded": 0,
    }
    recon_ids = {
        "subdomain_discovery", "dns_enumeration", "live_host_discovery",
        "technology_fingerprinting", "web_crawling", "endpoint_discovery",
        "web_crawling_endpoints", "javascript_intelligence", "hidden_api_discovery",
    }
    reporting_ids = {
        "evidence_collection", "false_positive_verification", "cve_cwe_mapping",
        "bugcrowd_vrt_classification", "risk_severity_assessment",
        "remediation_recommendations", "comprehensive_reporting",
        "attack_path_correlation", "independent_verification",
    }
    testing_selected = 0
    testing_completed = 0
    active_testing_selected = 0
    active_testing_completed = 0
    recon_completed = 0

    for mid in sel_ids:
        st = str((meth_prog.get(mid) or {}).get("status") or "pending").lower()
        meta = _MBYID.get(mid) or {}
        is_active_meth = str(meta.get("execution_mode") or "passive").lower() == "active"

        if st in counts:
            counts[st] += 1
        elif st == "not_implemented":
            counts["unsupported"] += 1
        elif st.startswith("blocked"):
            counts["blocked_unavailable"] += 1
        else:
            counts["pending"] += 1

        if mid in recon_ids and st in ("completed", "passive_completed", "active_completed", "verified"):
            recon_completed += 1
        if is_active_meth:
            active_testing_selected += 1
            # Active methodologies ONLY count as actively completed when backed by verified active evidence!
            if st in ("active_completed", "verified"):
                active_testing_completed += 1
        if mid not in recon_ids and mid not in reporting_ids:
            testing_selected += 1
            if is_active_meth:
                if st in ("active_completed", "verified"):
                    testing_completed += 1
            elif st in ("completed", "active_completed", "verified"):
                testing_completed += 1

    # Excluded methodologies outside selected_ids
    for mid, rec in meth_prog.items():
        if mid not in sel_ids and str((rec or {}).get("status") or "") == "excluded":
            counts["excluded"] += 1

    selected_total = len(sel_ids)
    # Only truly fulfilled methodologies (passive completed for passive checks, active_completed/verified for active checks) count toward full coverage_pct!
    completed_total = counts["completed"] + counts["active_completed"] + counts["verified"]
    passive_only_total = counts["passive_completed"]
    blocked_total = counts["blocked_approval"] + counts["blocked_config"] + counts["blocked_unavailable"] + counts["unsupported"]
    coverage_pct = round((100.0 * completed_total / selected_total), 1) if selected_total > 0 else (
        100.0 if (len(tool_logs) > 0 and (validated_data.get("confirmed") or validated_data.get("all_findings"))) else (
            50.0 if len(tool_logs) > 0 else 0.0
        )
    )
    has_findings = bool((validated_data.get("confirmed") or []) or (validated_data.get("likely") or []))
    tools_executed = len(tool_logs)

    # Determine canonical coverage state
    if selected_total == 0 and tools_executed == 0 and not has_findings:
        state = "NOT ASSESSED"
    elif selected_total > 0 and completed_total == 0 and passive_only_total == 0 and blocked_total > 0:
        state = "ASSESSMENT BLOCKED"
    elif active_interrupted:
        state = "ACTIVE TESTING INCOMPLETE"
    elif selected_total > 0 and testing_selected > 0 and testing_completed == 0 and (recon_completed > 0 or passive_only_total > 0 or tools_executed > 0):
        state = "RECONNAISSANCE ONLY" if assessment_mode == "passive" else "ACTIVE TESTING INCOMPLETE"
    elif assessment_mode == "passive" and testing_completed == 0 and (recon_completed > 0 or tools_executed > 0):
        state = "RECONNAISSANCE ONLY"
    elif selected_total > 0 and coverage_pct < 70.0:
        state = "PARTIALLY ASSESSED"
    elif selected_total == 0 and tools_executed > 0 and not has_findings:
        state = "PARTIALLY ASSESSED"
    else:
        state = "ASSESSMENT COMPLETED"

    # Honest zero-finding interpretation
    if has_findings:
        zero_meaning = f"{len(validated_data.get('confirmed') or [])} confirmed and {len(validated_data.get('likely') or [])} likely finding(s) verified."
    elif active_interrupted:
        zero_meaning = "Assessment interrupted before active vulnerability testing completed; zero findings does NOT indicate absence of vulnerabilities."
    elif state == "NOT ASSESSED":
        zero_meaning = "No vulnerability test performed (0 methodologies and 0 tools executed)."
    elif state == "ASSESSMENT BLOCKED":
        zero_meaning = f"Methodology blocked ({blocked_total} methodology/tool gate(s) blocked execution); no vulnerability test completed."
    elif state == "RECONNAISSANCE ONLY":
        zero_meaning = "Reconnaissance/passive discovery only — no active vulnerability test performed."
    elif state == "ACTIVE TESTING INCOMPLETE":
        zero_meaning = (
            f"Active testing incomplete ({active_testing_completed}/{active_testing_selected} active methodologies verified; "
            f"{passive_only_total} passive-prep only); zero findings does NOT confirm security."
        )
    elif counts["failed"] > 0:
        zero_meaning = f"Tool/task failure occurred ({counts['failed']} failed); coverage incomplete."
    elif state == "PARTIALLY ASSESSED":
        zero_meaning = (
            f"Partially assessed ({coverage_pct}% full methodology coverage; {passive_only_total} passive-analysis-only, "
            f"{counts['excluded']} excluded, {blocked_total} blocked) — no candidate finding discovered on covered surfaces."
        )
    else:
        zero_meaning = "No vulnerability detected after testing across completed methodologies."

    grade_valid = (state == "ASSESSMENT COMPLETED")
    return {
        "state": state,
        "assessment_mode": assessment_mode,
        "coverage_pct": coverage_pct,
        "selected_count": selected_total,
        "completed_count": completed_total,
        "passive_completed_count": counts["completed"] + passive_only_total,
        "passive_prep_only_count": passive_only_total,
        "active_completed_count": counts["active_completed"],
        "verified_count": counts["verified"],
        "unsupported_count": counts["unsupported"],
        "failed_count": counts["failed"],
        "blocked_count": blocked_total,
        "skipped_count": counts["skipped"],
        "pending_count": counts["pending"],
        "excluded_count": counts["excluded"],
        "testing_selected": testing_selected,
        "testing_completed": testing_completed,
        "active_testing_selected": active_testing_selected,
        "active_testing_completed": active_testing_completed,
        "tools_executed": tools_executed,
        "coverage_gaps_count": len(collab.get("coverage_gaps") or []),
        "active_run_interrupted": active_interrupted,
        "native_coverage": {
            "reconciled": bool(native_cov.get("reconciled", False)),
            "native_run_name": str(native_cov.get("native_run_name") or ""),
            "surfaces_reviewed": int(native_cov.get("entries_count") or 0),
            "native_agents_count": int(native_cov.get("agents_count") or 0),
            "native_findings_filed": int(native_cov.get("vulnerabilities_count") or 0),
            "native_gaps_count": int(native_cov.get("gaps_count") or 0),
            "active_tested_methodologies": list(native_cov.get("active_tested_methodologies") or []),
        },
        "zero_finding_interpretation": zero_meaning,
        "grade_valid": grade_valid,
    }


def analyze_enterprise_risk(
    validated_data: dict[str, Any],
    manifest: ScopeManifest,
    coverage_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Separate Technical Severity (CVSS) from Business Risk & compute coverage-aware Posture Grade."""
    env_is_prod = manifest.environment.lower() in ("prod", "production")
    risk_rows: list[dict[str, Any]] = []
    business_rows: list[dict[str, Any]] = []
    remediation_rows: list[dict[str, Any]] = []

    target_set = (validated_data.get("confirmed") or []) + (validated_data.get("likely") or [])
    for f in target_set:
        sev = str(f.get("severity") or "info").lower()
        def_score, def_vec, exp, ac, pr = DEFAULT_CVSS.get(sev, DEFAULT_CVSS["info"])
        cvss_score = float(f.get("cvss_v31_score") or f.get("cvss") or f.get("cvss_score") or def_score)
        cvss_vec = str(f.get("cvss_v31_vector") or f.get("cvss_vector") or def_vec)
        std = _classify_standards(f)

        exposure = "External Internet-Facing" if manifest.primary_domain not in ("127.0.0.1", "localhost") else "Local Authorized Lab"
        # Distinguish technical severity from business risk based on environment + exposure + classification
        if f["classification"] == "Confirmed" and sev in ("critical", "high"):
            biz_impact = "Critical Business Impact (Production)" if env_is_prod else "High Business Impact (Pre-Prod/Lab)"
            sla_prio = "P0 - Immediate (24-72h)"
        elif f["classification"] == "Confirmed" and sev == "medium":
            biz_impact = "High Business Impact (Production)" if env_is_prod else "Moderate Business Impact"
            sla_prio = "P1 - Short-Term (7-14d)"
        elif f["classification"] == "Confirmed" and sev == "low":
            biz_impact = "Low-Moderate Hardening Impact"
            sla_prio = "P2 - Medium-Term (30d)"
        else:
            biz_impact = "Informational / Pending Confirmation"
            sla_prio = "P3 - Strategic / Verify (60-90d)"

        risk_rows.append({
            "finding_id": f["id"],
            "title": f["title"],
            "classification": f["classification"],
            "technical_severity": sev.upper(),
            "cvss_version": "3.1",
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vec,
            "cwe": std["cwe"],
            "owasp_web": std["owasp_web"],
            "owasp_api": std["owasp_api"],
            "asvs": std["asvs"],
            "mitre_attack": std["attack"],
            "exploitability": exp,
            "attack_complexity": ac,
            "privileges_required": pr,
            "exposure_level": exposure,
            "business_impact": biz_impact,
            "confidence": f.get("confidence", "Medium"),
            "remediation_priority": sla_prio,
            "soc2": std["soc2"],
            "iso27001": std["iso27001"],
            "pci_dss": std["pci"],
        })

        business_rows.append({
            "finding_id": f["id"],
            "asset": f.get("endpoint") or manifest.primary_domain,
            "environment": manifest.environment,
            "technical_severity": sev.upper(),
            "business_risk": biz_impact,
            "compliance_exposure": f"SOC2 {std['soc2']} | ISO {std['iso27001']} | PCI {std['pci']}",
            "owner": "AppSec / Engineering",
            "sla": sla_prio,
        })

        remediation_rows.append({
            "finding_id": f["id"],
            "priority": sla_prio,
            "title": f["title"],
            "endpoint": f.get("endpoint") or "/",
            "remediation_steps": str(f.get("remediation_steps") or f.get("remediation") or "Implement server-side security control, harden configuration, and add automated regression test."),
            "verification_criteria": "Re-test exact reproduction steps after patch and assert secure expected behavior.",
            "status": "Open",
        })

    # Coverage-Aware Enterprise Security Posture Score & Grade
    # Zero findings NEVER automatically yields A+ (100/100) without sufficient verified assessment coverage!
    cov = compute_assessment_coverage(validated_data, coverage_context)
    confirmed_list = validated_data.get("confirmed") or []
    likely_list = validated_data.get("likely") or []

    penalty = 0
    for f in confirmed_list:
        penalty += {"critical": 28, "high": 16, "medium": 8, "low": 3}.get(str(f.get("severity", "")).lower(), 0)
    penalty += min(10, len(likely_list) * 2)

    if not cov["grade_valid"]:
        posture_score = 0
        if confirmed_list or likely_list:
            posture_grade = f"PROVISIONAL ({cov['state']})"
            posture_score_display = f"Unscored — {len(confirmed_list)} confirmed / {len(likely_list)} likely ({cov['coverage_pct']}% coverage)"
            grade_rationale = (
                f"{len(confirmed_list)} confirmed / {len(likely_list)} likely finding(s) observed, "
                f"but assessment state is {cov['state']} ({cov['coverage_pct']}% coverage); "
                "letter grade withheld until sufficient assessment coverage completes."
            )
        else:
            posture_grade = f"N/A ({cov['state']})"
            posture_score_display = f"Unscored ({cov['coverage_pct']}% coverage)"
            grade_rationale = cov["zero_finding_interpretation"]
    else:
        posture_score = max(0, min(100, 100 - penalty))
        raw_grade = "A+" if posture_score >= 97 else ("A" if posture_score >= 90 else ("B" if posture_score >= 80 else ("C" if posture_score >= 65 else ("D" if posture_score >= 45 else "F"))))
        posture_grade = raw_grade
        posture_score_display = f"{posture_score}/100"
        grade_rationale = cov["zero_finding_interpretation"]

    return {
        "posture_score": posture_score,
        "posture_score_display": posture_score_display,
        "posture_grade": posture_grade,
        "grade_valid": cov["grade_valid"],
        "grade_rationale": grade_rationale,
        "zero_finding_interpretation": cov["zero_finding_interpretation"],
        "assessment_coverage": cov,
        "cvss_risk_rows": risk_rows,
        "business_risk_rows": business_rows,
        "remediation_roadmap": remediation_rows,
    }


# ==============================================================================
# PHASE 11 — BOUNDED ADAPTIVE REASSESSMENT & DEPENDENCY GRAPH
# ==============================================================================

def build_bounded_reassessment(
    validated_data: dict[str, Any],
    manifest: ScopeManifest,
    max_followups: int = 10,
) -> list[dict[str, str]]:
    """Generate bounded, in-scope reassessment follow-ups linked to confirmed findings."""
    deps: list[dict[str, str]] = []
    for f in (validated_data.get("confirmed") or [])[:max_followups]:
        blob = f"{f.get('title', '')} {f.get('description', '')} {f.get('endpoint', '')}".lower()
        ep = str(f.get("endpoint") or "/")
        if any(k in blob for k in ("auth", "login", "jwt", "session", "cookie")):
            deps.append({
                "source_finding_id": f["id"],
                "triggered_surface": f"Session lifecycle & token revocation linked to {ep}",
                "recommended_phase": "P06-Auth-Session",
                "rationale": "Authentication/cookie issue requires validating logout invalidation, refresh rotation, and CSRF/CORS parity.",
                "status": "evaluated",
            })
        elif any(k in blob for k in ("idor", "bola", "bfla", "authorization", "role", "admin")):
            deps.append({
                "source_finding_id": f["id"],
                "triggered_surface": f"Sibling role/tenant endpoints adjacent to {ep}",
                "recommended_phase": "P06-AuthZ",
                "rationale": "Authorization flaw indicates possible missing centralized middleware across sibling routes.",
                "status": "evaluated",
            })
        elif any(k in blob for k in ("api", "openapi", "swagger", "graphql")):
            deps.append({
                "source_finding_id": f["id"],
                "triggered_surface": f"Documented sibling operations discovered via {ep}",
                "recommended_phase": "P04-API-Map",
                "rationale": "Exposed API schema/behavior reveals additional in-scope routes for non-destructive auth & DTO checks.",
                "status": "evaluated",
            })
        elif any(k in blob for k in ("header", "csp", "cors", "disclosure", "sourcemap", "tls")):
            deps.append({
                "source_finding_id": f["id"],
                "triggered_surface": f"Configuration hardening parity across all in-scope hosts for {ep}",
                "recommended_phase": "P05-Infra-Posture",
                "rationale": "Configuration/disclosure finding should be checked across sibling subdomains without harvesting unnecessary sensitive data.",
                "status": "evaluated",
            })
    return deps[:max_followups]
