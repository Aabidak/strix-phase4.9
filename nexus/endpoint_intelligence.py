#!/usr/bin/env python3
"""
STRIX Phase 3 — Advanced Endpoint Intelligence (`nexus/endpoint_intelligence.py`).

Maintains a structured 15-field endpoint inventory in SQLite (`endpoint_inventory`),
discovers endpoint-to-endpoint workflow relationships, tracks authentication and
authorization observations, and prioritizes testing based on observed application
behavior without assuming discovered endpoints are vulnerable.
"""

from __future__ import annotations

import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from enterprise.safety import ScopeManifest, is_in_scope, is_third_party_host
from enterprise.state import AssessmentStateStore


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Semantic workflow families for automatic endpoint relationship mapping
WORKFLOW_FAMILIES: dict[str, tuple[str, ...]] = {
    "auth_identity": (
        "/login", "/signin", "/logout", "/register", "/signup", "/rest/user/login",
        "/rest/user/whoami", "/rest/user/change-password", "/rest/user/reset-password",
        "/api/users", "/auth", "/oauth", "/token", "/session", "/2fa", "/mfa",
    ),
    "profile_settings": (
        "/profile", "/account", "/settings", "/preferences", "/me", "/user/",
        "/rest/user/security-question", "/api/securityanswers", "/api/address",
        "/api/cards", "/api/wallets",
    ),
    "catalog_products": (
        "/product", "/products", "/rest/products/search", "/api/products",
        "/catalog", "/items", "/categories", "/inventory",
    ),
    "order_basket_checkout": (
        "/basket", "/cart", "/order", "/orders", "/checkout", "/payment",
        "/rest/basket", "/api/basketitems", "/rest/order-history", "/rest/track-order",
        "/coupon", "/delivery", "/invoice",
    ),
    "file_upload_retrieval": (
        "/upload", "/file", "/files", "/download", "/ftp", "/assets", "/attachment",
        "/profile/image", "/file-upload", "/complaint", "/export", "/import",
    ),
    "admin_management": (
        "/admin", "/administration", "/manage", "/management", "/internal",
        "/debug", "/config", "/metrics", "/actuator", "/graphql", "/swagger",
        "/openapi", "/api-docs", "/rest/admin", "/api/quantitys",
    ),
    "feedback_reviews": (
        "/feedback", "/review", "/reviews", "/comment", "/comments", "/complaint",
        "/api/feedbacks", "/rest/products/", "/api/recycles",
    ),
}

# Clearly public catalog/static endpoints that must NOT be assumed to be BOLA/BFLA merely for returning HTTP 200
PUBLIC_CATALOG_PATTERNS: tuple[str, ...] = (
    "/rest/products/search",
    "/api/products",
    "/rest/languages",
    "/robots.txt",
    "/sitemap.xml",
    "/favicon.ico",
    "/health",
    "/healthz",
    "/status",
    "/api/status",
    "/ping",
    "/api/ping",
)


# Canonical 7-class Phase 4 endpoint access taxonomy (Section 6)
ENDPOINT_ACCESS_CLASSES_7: tuple[str, ...] = (
    "public",
    "authenticated",
    "privileged",
    "administrative",
    "user_specific",
    "third_party",
    "out_of_scope",
)

_ADMIN_PATH_RE = re.compile(
    r"/(?:admin|administration|manage|management|internal|debug|metrics|actuator|system|console|superuser)(?:/|$)",
    re.I,
)
_PRIVILEGED_PATH_RE = re.compile(
    r"/(?:roles?|permissions?|audit|config|settings|billing|finance|export|api-docs|swagger|openapi|staff|operator)(?:/|$)",
    re.I,
)
_USER_SPECIFIC_PATH_RE = re.compile(
    r"/(?:user|users|account|accounts|profile|me|whoami|basket|baskets|cart|order|orders|cards|wallets|address|addresses|messages|notifications|inbox|memories|tenant|tenants|org|orgs|workspace|workspaces)(?:/|$)|/[0-9]+(?:/|$)|\{[^}]+\}",
    re.I,
)

# Phase 4.2.1 Authoritative Generalized Resource Identifier & Tree Extractors (Single Source of Truth)
_UUID_SEG_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX_ID_SEG_RE = re.compile(r"^[0-9a-f]{8,64}$", re.I)
_NUM_SEG_RE = re.compile(r"^[0-9]+$")
_SLUG_ID_SEG_RE = re.compile(r"^(?=.*[a-z])(?=.*[0-9])[a-z0-9][a-z0-9_-]{2,48}$", re.I)
_TEMPLATE_SEG_RE = re.compile(r"^(?:\{[^}]+\}|:[a-z_][a-z0-9_]*|<[^>]+>)$", re.I)
_VERSION_SEG_RE = re.compile(r"^v[0-9]+$", re.I)
_TENANT_CONTAINER_SEGS = frozenset({"tenant", "tenants", "org", "orgs", "organization", "organizations", "workspace", "workspaces", "project", "projects", "team", "teams"})
_RESOURCE_CONTAINER_SEGS = frozenset({
    "user", "users", "account", "accounts", "profile", "profiles", "order", "orders",
    "basket", "baskets", "invoice", "invoices", "ledger", "ledgers", "record", "records",
    "document", "documents", "file", "files", "item", "items", "ticket", "tickets",
    "member", "members", "customer", "customers", "directory", "wallet", "wallets",
    "card", "cards", "payment", "payments", "payout", "payouts", "report", "reports",
}) | _TENANT_CONTAINER_SEGS
_ACTION_NO_ID_SEGS = frozenset({
    "search", "list", "all", "new", "create", "login", "logout", "register", "signup",
    "health", "healthz", "status", "ping", "metrics", "config", "audit", "approve",
    "reject", "cancel", "complete", "confirm", "redeem", "export", "import", "preview",
    "apply-coupon", "export-csv", "me", "whoami",
})
_ID_PARAM_RE = re.compile(r"(?:^|_)(?:id|uuid|guid|slug|key|owner|user_?id|account_?id|order_?id|basket_?id|tenant_?id|org_?id|workspace_?id|invoice_?id)$", re.I)


def extract_resource_identifiers(
    url_path: str,
    *,
    query_parameters: list[str] | None = None,
    input_fields: list[str] | None = None,
) -> dict[str, Any]:
    """
    Authoritative structural extractor for object, tenant, and resource identifiers
    (supports numeric IDs, UUIDs, hex IDs, alphanumeric slugs, path templates, and
    container-child segments like /tenants/acme or /ledger/alpha-77b).
    """
    clean_path = (url_path or "/").split("?")[0].strip() or "/"
    segs = [s for s in clean_path.strip("/").split("/") if s]
    identifiers: list[dict[str, str]] = []
    tenant_scoped = False

    for idx, seg in enumerate(segs):
        low = seg.lower()
        prev_low = segs[idx - 1].lower() if idx > 0 else ""
        if low in _TENANT_CONTAINER_SEGS:
            tenant_scoped = True
        if _VERSION_SEG_RE.match(seg):
            continue
        if _TEMPLATE_SEG_RE.match(seg):
            identifiers.append({"value": seg, "kind": "template_param", "container": prev_low})
        elif _UUID_SEG_RE.match(seg):
            identifiers.append({"value": seg, "kind": "uuid", "container": prev_low})
        elif _NUM_SEG_RE.match(seg):
            identifiers.append({"value": seg, "kind": "numeric_id", "container": prev_low})
        elif _HEX_ID_SEG_RE.match(seg):
            identifiers.append({"value": seg, "kind": "hex_id", "container": prev_low})
        elif _SLUG_ID_SEG_RE.match(seg) and low not in _ACTION_NO_ID_SEGS and idx >= 2:
            identifiers.append({"value": seg, "kind": "alphanumeric_slug", "container": prev_low})
        elif prev_low in _RESOURCE_CONTAINER_SEGS and low not in _ACTION_NO_ID_SEGS and len(seg) >= 2:
            kind = "tenant_slug" if prev_low in _TENANT_CONTAINER_SEGS else "named_resource_slug"
            identifiers.append({"value": seg, "kind": kind, "container": prev_low})
            if prev_low in _TENANT_CONTAINER_SEGS:
                tenant_scoped = True

    param_ids: list[str] = []
    for p in list(query_parameters or []) + list(input_fields or []):
        ps = str(p or "").strip()
        if ps and _ID_PARAM_RE.search(ps):
            param_ids.append(ps)
            if any(t in ps.lower() for t in ("tenant", "org", "workspace")):
                tenant_scoped = True

    return {
        "has_identifier": bool(identifiers or param_ids),
        "path_identifiers": identifiers,
        "param_identifiers": sorted(set(param_ids)),
        "tenant_scoped": tenant_scoped,
    }


def canonicalize_resource_tree(url_path: str) -> dict[str, Any]:
    """
    Build structural parent-child resource path coordinates independent of English allowlists.
    Example: '/svc/x9/ledger/alpha-77b/approve' ->
      canonical_path='/svc/x9/ledger/{id}/approve',
      versionless_canonical='/svc/x9/ledger/{id}/approve',
      parent_resource='/svc/x9/ledger/{id}',
      resource_family='/svc/x9/ledger'
    """
    clean_path = (url_path or "/").split("?")[0].strip() or "/"
    segs = [s for s in clean_path.strip("/").split("/") if s]
    id_info = extract_resource_identifiers(clean_path)
    id_vals = {x["value"] for x in id_info["path_identifiers"]}

    canon_segs = ["{id}" if s in id_vals else s for s in segs]
    canonical_path = "/" + "/".join(canon_segs) if canon_segs else "/"

    # Strip leading /api/vN, /vN, /rest, /api for cross-version/prefix equivalence
    v_segs = list(canon_segs)
    if len(v_segs) >= 2 and v_segs[0].lower() == "api" and _VERSION_SEG_RE.match(v_segs[1]):
        v_segs = v_segs[2:]
    elif v_segs and (v_segs[0].lower() in ("api", "rest") or _VERSION_SEG_RE.match(v_segs[0])):
        v_segs = v_segs[1:]
    versionless_canonical = "/" + "/".join(v_segs) if v_segs else "/"

    parent_resource = "/" + "/".join(canon_segs[:-1]) if len(canon_segs) >= 2 else canonical_path
    # Structural resource family = prefix up to first {id} or up to depth 3 (excluding trailing action)
    fam_segs: list[str] = []
    for s in canon_segs:
        if s == "{id}":
            break
        fam_segs.append(s)
        if len(fam_segs) >= 3:
            break
    resource_family = "/" + "/".join(fam_segs) if fam_segs else "/"

    return {
        "canonical_path": canonical_path,
        "versionless_canonical": versionless_canonical,
        "parent_resource": parent_resource,
        "resource_family": resource_family,
        "is_child_action": bool(len(canon_segs) >= 2 and canon_segs[-2] == "{id}" and canon_segs[-1] != "{id}"),
        "tenant_scoped": id_info["tenant_scoped"],
        "identifiers": id_info,
    }


def classify_endpoint_access_class(
    url_or_path: str,
    *,
    http_method: str = "GET",
    auth_requirements: str = "unknown",
    in_scope: bool = True,
    is_third_party: bool = False,
) -> tuple[str, str]:
    """
    Deterministically classify an endpoint into one of the 7 Phase 4 access classes
    and return `(access_class, resource_ownership)`.
    Never assumes a publicly accessible endpoint is vulnerable, and never treats
    discovered third-party or out-of-scope endpoints as authorized to test.
    """
    if is_third_party:
        return "third_party", "external_third_party"
    if not in_scope:
        return "out_of_scope", "out_of_scope_asset"

    lp = (url_or_path or "/").lower().split("?")[0].rstrip("/") or "/"
    ar = str(auth_requirements or "unknown").lower().strip()
    m = str(http_method or "GET").upper().strip()

    if ar == "admin_only" or _ADMIN_PATH_RE.search(lp):
        return "administrative", "admin_only"
    if ar == "role_restricted" or _PRIVILEGED_PATH_RE.search(lp):
        return "privileged", "privileged_role"
    if _USER_SPECIFIC_PATH_RE.search(lp):
        return "user_specific", "user_owned"
    if is_likely_public_endpoint(lp) and m == "GET":
        return "public", "public_resource"
    if ar in ("authenticated", "bearer_required", "cookie_session", "auth_entrypoint") or m in ("POST", "PUT", "PATCH", "DELETE"):
        return "authenticated", "authenticated_user"
    return "public", "public_or_unclassified"


def classify_workflow_group(url_path: str) -> str:
    lp = (url_path or "/").lower().strip()
    for grp, needles in WORKFLOW_FAMILIES.items():
        if any(n in lp for n in needles):
            return grp
    if "/api/" in lp or "/rest/" in lp or "/v1/" in lp or "/v2/" in lp:
        return "api_general"
    return "web_general"


def is_likely_public_endpoint(url_path: str) -> bool:
    lp = (url_path or "/").lower().split("?")[0].rstrip("/") or "/"
    return any(lp == p or lp.startswith(p + "/") for p in PUBLIC_CATALOG_PATTERNS)


def compute_behavior_priority(ep: dict[str, Any]) -> int:
    """
    Prioritize endpoint testing based on actual application behavior, auth boundaries,
    input surfaces, and state-changing methods — never assuming vulnerability blindly.
    """
    score = 45
    method = str(ep.get("http_method") or ep.get("method") or "GET").upper()
    path = str(ep.get("url_path") or ep.get("path") or "/").lower()
    auth_req = str(ep.get("auth_requirements") or "unknown").lower()
    wf = str(ep.get("workflow_group") or classify_workflow_group(path))
    params = list(ep.get("query_parameters") or [])
    fields = list(ep.get("input_fields") or [])
    authz_obs = list(ep.get("authz_observations") or [])
    findings = list(ep.get("associated_finding_ids") or [])

    if method in ("POST", "PUT", "PATCH", "DELETE"):
        score += 12
    if wf in ("auth_identity", "admin_management", "order_basket_checkout", "file_upload_retrieval"):
        score += 15
    elif wf in ("profile_settings", "feedback_reviews"):
        score += 10
    if re.search(r"(/[0-9]+|\{[^}]+\}|:[a-z_]+|id=|user|basket|order|account)", path):
        score += 10
    if params or fields:
        score += min(10, 2 * (len(params) + len(fields)))
    if auth_req in ("authenticated", "role_restricted", "admin_only"):
        score += 8
    elif auth_req == "none_observed_on_sensitive":
        score += 16
    if authz_obs:
        score += 8
    if findings:
        score += 6
    if is_likely_public_endpoint(path) and method == "GET" and not params and not authz_obs:
        score = min(score, 40)
    return max(10, min(100, score))


class EndpointIntelligenceManager:
    """
    Structured 15-field endpoint inventory & relationship analyzer backed by SQLite
    (`endpoint_inventory` table in `AssessmentStateStore`).
    """

    def __init__(self, store: AssessmentStateStore, manifest: ScopeManifest, *, run_id: str = ""):
        self.store = store
        self.manifest = manifest
        self.proj = store.load_project() or {}
        self.project_id = str(self.proj.get("project_id") or manifest.project_id)
        self.run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")

    def _normalize_path(self, raw: str) -> tuple[str, list[str]]:
        raw_s = str(raw or "/").strip()
        if raw_s.startswith(("http://", "https://")):
            parsed = urllib.parse.urlparse(raw_s)
            path = parsed.path or "/"
            qparams = sorted({k for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True) if k})
            return path, qparams
        if "?" in raw_s:
            p, q = raw_s.split("?", 1)
            qparams = sorted({k for k, _ in urllib.parse.parse_qsl(q, keep_blank_values=True) if k})
            return (p if p.startswith("/") else f"/{p}"), qparams
        return (raw_s if raw_s.startswith("/") else f"/{raw_s}"), []

    def classify_candidate_url(self, raw_url: str, *, http_method: str = "GET", auth_requirements: str = "unknown") -> dict[str, Any]:
        """Classify any discovered URL (including third-party/out-of-scope) without authorizing testing."""
        raw_s = str(raw_url or "/").strip()
        in_sc = True
        tp = False
        reason = "in_scope"
        if raw_s.startswith(("http://", "https://")):
            in_sc, reason = is_in_scope(raw_s, self.manifest)
            host = urllib.parse.urlparse(raw_s).hostname or ""
            tp = is_third_party_host(host, self.manifest.primary_domain)
        path, _ = self._normalize_path(raw_s)
        acc_cls, ownership = classify_endpoint_access_class(
            path,
            http_method=http_method,
            auth_requirements=auth_requirements,
            in_scope=in_sc,
            is_third_party=tp,
        )
        return {
            "url": raw_s,
            "url_path": path,
            "access_class": acc_cls,
            "resource_ownership": ownership,
            "in_scope": bool(in_sc and not tp),
            "is_third_party": bool(tp),
            "authorized_to_test": bool(in_sc and not tp),
            "scope_reason": reason,
        }

    def upsert_endpoint(self, record: dict[str, Any]) -> dict[str, Any] | None:
        raw_path = str(record.get("url_path") or record.get("path") or record.get("endpoint") or "/").strip()
        if raw_path.startswith(("http://", "https://")):
            in_sc, _ = is_in_scope(raw_path, self.manifest)
            host = urllib.parse.urlparse(raw_path).hostname or ""
            if not in_sc or is_third_party_host(host, self.manifest.primary_domain):
                return None

        path, parsed_q = self._normalize_path(raw_path)
        method = str(record.get("http_method") or record.get("method") or "GET").upper().strip() or "GET"
        qparams = sorted(set(list(record.get("query_parameters") or []) + parsed_q))
        wf = str(record.get("workflow_group") or classify_workflow_group(path))

        # Merge with existing row if present so prior observations are preserved
        existing_rows = self.store.get_endpoint_inventory(project_id=self.project_id, run_id=self.run_id, limit=500)
        ekey = f"{self.run_id or self.project_id}:{method}:{path}"
        prev = next((r for r in existing_rows if r.get("endpoint_key") == ekey), None)

        merged_headers = dict((prev or {}).get("request_headers") or {})
        merged_headers.update(dict(record.get("request_headers") or {}))
        merged_q = sorted(set(list((prev or {}).get("query_parameters") or []) + qparams))
        merged_fields = sorted(set(list((prev or {}).get("input_fields") or []) + list(record.get("input_fields") or [])))
        merged_authz = list(dict.fromkeys(list((prev or {}).get("authz_observations") or []) + list(record.get("authz_observations") or [])))
        merged_rel = sorted(set(list((prev or {}).get("related_endpoints") or []) + list(record.get("related_endpoints") or [])))
        merged_pat = list(dict.fromkeys(list((prev or {}).get("response_patterns") or []) + list(record.get("response_patterns") or [])))
        merged_fids = sorted(set(list((prev or {}).get("associated_finding_ids") or []) + list(record.get("associated_finding_ids") or [])))
        merged_redirects = list(dict.fromkeys(list((prev or {}).get("redirect_targets") or []) + list(record.get("redirect_targets") or [])))
        merged_body_schema = dict((prev or {}).get("request_body_schema") or {})
        if isinstance(record.get("request_body_schema"), dict):
            merged_body_schema.update(record["request_body_schema"])

        auth_req = str(record.get("auth_requirements") or (prev or {}).get("auth_requirements") or "unknown")
        if auth_req == "unknown" and is_likely_public_endpoint(path):
            auth_req = "public_expected"

        inferred_cls, inferred_own = classify_endpoint_access_class(
            path, http_method=method, auth_requirements=auth_req, in_scope=True, is_third_party=False
        )
        acc_cls = str(record.get("access_class") or (prev or {}).get("access_class") or inferred_cls)
        if acc_cls not in ENDPOINT_ACCESS_CLASSES_7:
            acc_cls = inferred_cls
        res_own = str(record.get("resource_ownership") or (prev or {}).get("resource_ownership") or inferred_own)
        authz_ctx = str(record.get("authorization_context") or (prev or {}).get("authorization_context") or "")

        entry = {
            "endpoint_key": ekey,
            "project_id": self.project_id,
            "run_id": self.run_id,
            "http_method": method,
            "url_path": path,
            "target_origin": self.manifest.seed_url,
            "query_parameters": merged_q,
            "request_headers": merged_headers,
            "request_content_type": str(record.get("request_content_type") or (prev or {}).get("request_content_type") or ""),
            "response_content_type": str(record.get("response_content_type") or (prev or {}).get("response_content_type") or ""),
            "auth_requirements": auth_req,
            "authz_observations": merged_authz[:20],
            "input_fields": merged_fields[:40],
            "related_endpoints": merged_rel[:20],
            "response_patterns": merged_pat[:20],
            "discovery_source": str(record.get("discovery_source") or (prev or {}).get("discovery_source") or "live_observation"),
            "last_tested_at": str(record.get("last_tested_at") or (prev or {}).get("last_tested_at") or ""),
            "testing_status": str(record.get("testing_status") or (prev or {}).get("testing_status") or "discovered"),
            "associated_finding_ids": merged_fids[:30],
            "workflow_group": wf,
            "access_class": acc_cls,
            "redirect_targets": merged_redirects[:15],
            "request_body_schema": merged_body_schema,
            "resource_ownership": res_own,
            "authorization_context": authz_ctx[:240],
        }
        entry["priority_score"] = int(record.get("priority_score") or compute_behavior_priority(entry))
        return self.store.upsert_endpoint_inventory(entry)

    def ingest_from_domain_intelligence(self, domain_intel: dict[str, Any] | None) -> dict[str, Any]:
        """Populate structured endpoint inventory from preflight domain intelligence & link workflow peers."""
        di = domain_intel or {}
        if isinstance(di.get("domain_intelligence"), dict):
            di = di["domain_intelligence"]
        app_m = di.get("application_model") or {}
        added = 0
        raw_eps: list[dict[str, Any]] = []

        for ep in (di.get("discovered_endpoints") or di.get("endpoints") or di.get("discovered_paths") or []):
            if isinstance(ep, str):
                raw_eps.append({"url_path": ep, "http_method": "GET", "discovery_source": "domain_intelligence"})
            elif isinstance(ep, dict):
                raw_eps.append({
                    "url_path": ep.get("path") or ep.get("url") or ep.get("endpoint") or "/",
                    "http_method": ep.get("method") or "GET",
                    "query_parameters": ep.get("params") or ep.get("query_parameters") or [],
                    "input_fields": ep.get("fields") or ep.get("input_fields") or [],
                    "response_content_type": ep.get("content_type") or "",
                    "response_patterns": [f"status:{ep['status']}"] if ep.get("status") else [],
                    "discovery_source": ep.get("source") or "domain_intelligence",
                })

        for api_ep in (
            list(di.get("api_endpoints") or [])
            + list(di.get("api_routes") or [])
            + list(di.get("js_discovered_endpoints") or [])
            + list(app_m.get("js_route_calls") or [])
        ):
            if isinstance(api_ep, str):
                raw_eps.append({"url_path": api_ep, "http_method": "GET", "discovery_source": "js_or_api_discovery"})
            elif isinstance(api_ep, dict):
                raw_eps.append({
                    "url_path": api_ep.get("path") or api_ep.get("route") or api_ep.get("endpoint") or "/",
                    "http_method": api_ep.get("method") or "GET",
                    "discovery_source": "js_or_api_discovery",
                })

        for auth_ep in (di.get("auth_surfaces") or []):
            if isinstance(auth_ep, str):
                raw_eps.append({"url_path": auth_ep, "http_method": "POST", "auth_requirements": "auth_entrypoint", "discovery_source": "auth_surface_discovery"})
            elif isinstance(auth_ep, dict):
                raw_eps.append({
                    "url_path": auth_ep.get("path") or auth_ep.get("endpoint") or "/",
                    "http_method": auth_ep.get("method") or "POST",
                    "auth_requirements": "auth_entrypoint",
                    "discovery_source": "auth_surface_discovery",
                })

        for op in (app_m.get("openapi_operations") or []):
            if isinstance(op, dict):
                raw_eps.append({
                    "url_path": op.get("path") or "/",
                    "http_method": str(op.get("method") or "GET").upper(),
                    "query_parameters": list(op.get("parameters") or []),
                    "discovery_source": "openapi_spec",
                })

        for frm in (list(di.get("forms") or []) + list(app_m.get("forms") or [])):
            if isinstance(frm, dict):
                raw_eps.append({
                    "url_path": frm.get("action") or "/",
                    "http_method": str(frm.get("method") or "POST").upper(),
                    "input_fields": list(frm.get("inputs") or frm.get("fields") or []),
                    "request_content_type": "application/x-www-form-urlencoded",
                    "discovery_source": "html_form_discovery",
                })

        for rec in raw_eps:
            if self.upsert_endpoint(rec) is not None:
                added += 1

        rel_summary = self.link_related_endpoints()
        return {"ingested": added, "relationships_linked": rel_summary["relationships_linked"], "total_endpoints": rel_summary["total_endpoints"]}

    def link_related_endpoints(self) -> dict[str, Any]:
        """Identify and persist relationships across endpoints sharing workflow groups or resource prefixes."""
        eps = self.store.get_endpoint_inventory(project_id=self.project_id, run_id=self.run_id, limit=500)
        by_wf: dict[str, list[dict[str, Any]]] = {}
        by_prefix: dict[str, list[dict[str, Any]]] = {}
        for ep in eps:
            wf = ep.get("workflow_group") or classify_workflow_group(ep.get("url_path", "/"))
            by_wf.setdefault(wf, []).append(ep)
            segs = [s for s in str(ep.get("url_path") or "/").strip("/").split("/") if s]
            pref = "/".join(segs[:2]).lower() if len(segs) >= 2 else (segs[0].lower() if segs else "root")
            by_prefix.setdefault(pref, []).append(ep)

        links_added = 0
        for ep in eps:
            wf = ep.get("workflow_group") or classify_workflow_group(ep.get("url_path", "/"))
            segs = [s for s in str(ep.get("url_path") or "/").strip("/").split("/") if s]
            pref = "/".join(segs[:2]).lower() if len(segs) >= 2 else (segs[0].lower() if segs else "root")
            peers: set[str] = set(ep.get("related_endpoints") or [])
            for peer in by_wf.get(wf, []) + by_prefix.get(pref, []):
                if peer["endpoint_key"] != ep["endpoint_key"]:
                    peers.add(f"{peer['http_method']} {peer['url_path']}")
            new_peers = sorted(peers)[:20]
            if new_peers != sorted(ep.get("related_endpoints") or []):
                ep_upd = dict(ep)
                ep_upd["related_endpoints"] = new_peers
                self.store.upsert_endpoint_inventory(ep_upd)
                links_added += 1
        return {"total_endpoints": len(eps), "relationships_linked": links_added}

    def get_snapshot(self) -> dict[str, Any]:
        eps = self.store.get_endpoint_inventory(project_id=self.project_id, run_id=self.run_id, limit=300)
        if not eps and self.run_id:
            eps = self.store.get_endpoint_inventory(project_id=self.project_id, limit=300)
        by_wf: dict[str, int] = {}
        by_status: dict[str, int] = {}
        by_access: dict[str, int] = {k: 0 for k in ENDPOINT_ACCESS_CLASSES_7}
        for ep in eps:
            wf = ep.get("workflow_group") or "web_general"
            st = ep.get("testing_status") or "discovered"
            ac = ep.get("access_class") or classify_endpoint_access_class(
                ep.get("url_path", "/"),
                http_method=ep.get("http_method", "GET"),
                auth_requirements=ep.get("auth_requirements", "unknown"),
            )[0]
            by_wf[wf] = by_wf.get(wf, 0) + 1
            by_status[st] = by_status.get(st, 0) + 1
            by_access[ac] = by_access.get(ac, 0) + 1
        return {
            "project_id": self.project_id,
            "run_id": self.run_id,
            "total_endpoints": len(eps),
            "tested_endpoints": sum(1 for e in eps if str(e.get("testing_status") or "").lower() in ("tested", "verified", "finding_linked")),
            "endpoints_with_relationships": sum(1 for e in eps if e.get("related_endpoints")),
            "endpoints_with_findings": sum(1 for e in eps if e.get("associated_finding_ids")),
            "endpoints_with_redirects": sum(1 for e in eps if e.get("redirect_targets")),
            "workflow_group_counts": by_wf,
            "testing_status_counts": by_status,
            "access_class_counts": by_access,
            "endpoints": eps[:150],
        }


# ---------------------------------------------------------------------------
# Advanced Attack Surface Expansion Helpers (Authoritative Single Source)
# ---------------------------------------------------------------------------

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_PARAM_ALIAS_MAP: dict[str, str] = {
    "uid": "user_id",
    "userid": "user_id",
    "user_id": "user_id",
    "ownerid": "owner_id",
    "owner_id": "owner_id",
    "accountid": "account_id",
    "account_id": "account_id",
    "tenantid": "tenant_id",
    "tenant_id": "tenant_id",
    "tenantslug": "tenant_id",
    "tenant_slug": "tenant_id",
    "orgid": "tenant_id",
    "org_id": "tenant_id",
    "organization_id": "tenant_id",
    "workspaceid": "tenant_id",
    "workspace_id": "tenant_id",
    "orderid": "order_id",
    "order_id": "order_id",
    "invoiceid": "invoice_id",
    "invoice_id": "invoice_id",
    "projectid": "project_id",
    "project_id": "project_id",
    "basketid": "basket_id",
    "basket_id": "basket_id",
    "invitetoken": "invite_token",
    "invite_token": "invite_token",
    "invitation_token": "invite_token",
    "resettoken": "reset_token",
    "reset_token": "reset_token",
    "resetnonce": "reset_nonce",
    "reset_nonce": "reset_nonce",
    "callbackurl": "callback_url",
    "callback_url": "callback_url",
    "webhookurl": "webhook_url",
    "webhook_url": "webhook_url",
    "redirecturl": "redirect_url",
    "redirect_url": "redirect_url",
    "returnurl": "redirect_url",
    "return_url": "redirect_url",
    "isadmin": "is_admin",
    "is_admin": "is_admin",
    "vouchercode": "voucher_code",
    "voucher_code": "voucher_code",
    "couponcode": "coupon_code",
    "coupon_code": "coupon_code",
}


def canonicalize_param_alias(param_name: str) -> str:
    """Normalize camelCase / kebab-case / snake_case and common security-relevant aliases."""
    raw = str(param_name or "").strip()
    if not raw:
        return ""
    snake = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", raw).replace("-", "_").lower()
    snake = re.sub(r"_+", "_", snake).strip("_")
    compact = snake.replace("_", "")
    return _PARAM_ALIAS_MAP.get(snake) or _PARAM_ALIAS_MAP.get(compact) or snake


def classify_surface_protocol_and_category(
    url_path: str,
    *,
    http_method: str = "GET",
    content_type: str = "",
    discovery_source: str = "",
) -> dict[str, str]:
    """Classify an endpoint's protocol & functional attack-surface category."""
    lp = str(url_path or "/").lower().split("?")[0]
    ct = str(content_type or "").lower()
    ds = str(discovery_source or "").lower()

    if "/graphql" in lp or "graphql" in ct:
        protocol = "graphql"
    elif lp.endswith((".wsdl", ".asmx", ".svc")) or "/soap" in lp or "soap+xml" in ct:
        protocol = "soap_xml"
    elif lp.startswith(("/ws/", "/wss/", "/socket.io")) or "/websocket" in lp or lp.endswith("/ws"):
        protocol = "websocket"
    elif "/grpc" in lp or "application/grpc" in ct:
        protocol = "grpc"
    elif "/api/" in lp or "/rest/" in lp or re.search(r"/v[0-9]+/", lp) or "json" in ct:
        protocol = "rest_api"
    else:
        protocol = "http_web"

    if re.search(r"(webhook|callback|hook|notify|notification|event-sink|ipn)", lp):
        category = "webhooks_and_callbacks"
    elif re.search(r"(job|jobs|queue|task|worker|cron|schedule|async|batch|pipeline)", lp):
        category = "async_jobs_and_queues"
    elif re.search(r"(pay|payment|payout|billing|subscription|coupon|voucher|refund|checkout|invoice|wallet|card|cart|basket|order)", lp):
        category = "payments_and_transactions"
    elif re.search(r"(upload|download|import|export|file|files|document|attachment|avatar|media|pdf|csv|ftp)", lp):
        category = "files_and_document_processing"
    elif re.search(r"(login|signin|logout|register|signup|oauth|oidc|sso|mfa|2fa|totp|recovery|reset|password|token|session|auth)", lp):
        category = "authentication_and_session"
    elif re.search(r"(admin|staff|manage|console|internal|audit|debug|actuator|metrics|system|superuser|approval)", lp):
        category = "admin_and_control_plane"
    elif re.search(r"(tenant|org|organization|workspace|project|team|role|permission|acl|member|invite)", lp):
        category = "tenant_and_authorization"
    elif re.search(r"(search|filter|sort|query|report|analytics|catalog|product|graphql)", lp):
        category = "search_query_and_reporting"
    elif re.search(r"(profile|account|user|users|settings|preferences|me|whoami)", lp):
        category = "accounts_and_profiles"
    elif re.search(r"(mobile|app-api|ios|android|device)", lp):
        category = "mobile_backend_api"
    elif re.search(r"(\.well-known|swagger|openapi|api-docs|config|env|storage|bucket|s3|static|assets|robots\.txt|sitemap)", lp):
        category = "cloud_config_and_assets"
    elif "source_code" in ds:
        category = "source_code_derived"
    else:
        category = "general_application_surface"

    return {"protocol": protocol, "surface_category": category}


_LEAKED_ROUTE_RE = re.compile(r"(/(?:api|rest|internal|admin|graphql|v[0-9]+|tenants?|orgs?|webhooks?|svc)/[a-zA-Z0-9._/{}-]{2,80})")
_STACK_SIGNAL_RE = re.compile(
    r"\b(Traceback|SQLITE_ERROR|SequelizeDatabaseError|PostgreSQL|MySQL|MongoError|NullPointerException|"
    r"TypeError:|ReferenceError:|KeyError:|ValidationError|GraphQLError|express|fastapi|django|flask|spring|"
    r"werkzeug|sqlalchemy|prisma|hibernate|jwt\.exceptions)\b",
    re.I,
)
_FIELD_HINT_RE = re.compile(r"\b(?:missing|required|unknown|invalid|unexpected)\s+(?:field|parameter|column|property|header)\s*[:=]?\s*['\"`]?([a-zA-Z_][a-zA-Z0-9_-]{1,40})['\"`]?", re.I)


def extract_error_and_metadata_hints(text_blobs: list[str]) -> dict[str, Any]:
    """Extract leaked internal routes, stack/framework signals, and missing/expected parameter hints from error text."""
    leaked_routes: set[str] = set()
    stack_signals: set[str] = set()
    field_hints: set[str] = set()
    for blob in text_blobs or []:
        s = str(blob or "")
        if not s:
            continue
        for m in _LEAKED_ROUTE_RE.findall(s):
            cleaned = m.rstrip(".,;:)'\"]")
            if len(cleaned) >= 4:
                leaked_routes.add(cleaned)
        for m in _STACK_SIGNAL_RE.findall(s):
            stack_signals.add(str(m))
        for m in _FIELD_HINT_RE.findall(s):
            field_hints.add(str(m))
    return {
        "leaked_routes": sorted(leaked_routes)[:20],
        "stack_or_framework_signals": sorted(stack_signals)[:15],
        "parameter_or_field_hints": sorted(field_hints)[:20],
        "has_structure_disclosure": bool(leaked_routes or stack_signals or field_hints),
    }


_PY_ROUTE_RE = re.compile(
    r"@\w+\.(get|post|put|patch|delete|options|head|route)\(\s*['\"]([^'\"]+)['\"]([^)]*)\)",
    re.I,
)
_JS_ROUTE_RE = re.compile(
    r"\b(?:app|router)\.(get|post|put|patch|delete|all|use)\(\s*['\"](/[^'\"]+)['\"]",
    re.I,
)
_SPRING_ROUTE_RE = re.compile(
    r"@(Get|Post|Put|Patch|Delete|Request)Mapping\([^)]*['\"](/[^'\"]+)['\"]",
    re.I,
)
_AUTH_MIDDLEWARE_RE = re.compile(
    r"(require_?auth|login_?required|Depends\([^)]*auth|isAuthenticated|verifyToken|jwtAuth|@PreAuthorize|@Secured|admin_?required|checkRole)",
    re.I,
)


def extract_source_code_routes(source_dir: str | Any, *, max_files: int = 120) -> list[dict[str, Any]]:
    """
    Read-only static extractor for routes, methods, parameters, and auth middleware hints
    when authorized local source code is available. Zero execution, zero network calls.
    """
    from pathlib import Path
    root = Path(str(source_dir or "")).expanduser()
    if not root.is_dir():
        return []

    exts = {".py", ".js", ".ts", ".mjs", ".cjs", ".java", ".kt", ".go"}
    skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
    discovered: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    scanned = 0

    for path in sorted(root.rglob("*")):
        if scanned >= max_files:
            break
        if any(part in skip_dirs for part in path.parts):
            continue
        if not path.is_file() or path.suffix.lower() not in exts:
            continue
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")[:120000]
        except Exception:
            continue
        rel_file = str(path.relative_to(root))

        for regex, kind in ((_PY_ROUTE_RE, "python"), (_JS_ROUTE_RE, "javascript"), (_SPRING_ROUTE_RE, "spring")):
            for m in regex.finditer(text):
                raw_m = m.group(1).upper()
                if raw_m in ("ROUTE", "REQUEST", "ALL", "USE"):
                    method = "GET"
                    if kind == "python" and len(m.groups()) >= 3 and "POST" in m.group(3).upper():
                        method = "POST"
                else:
                    method = raw_m
                route = str(m.group(2) or "").strip()
                if not route.startswith("/"):
                    continue
                key = (method, route)
                if key in seen:
                    continue
                seen.add(key)
                # Inspect nearby 320-char context window for auth middleware & param names
                ctx_win = text[max(0, m.start() - 120):min(len(text), m.end() + 260)]
                has_auth = bool(_AUTH_MIDDLEWARE_RE.search(ctx_win))
                path_params = re.findall(r"\{([a-zA-Z0-9_]+)\}|:([a-zA-Z0-9_]+)|<(?:[a-z]+:)?([a-zA-Z0-9_]+)>", route)
                pnames = sorted({p for grp in path_params for p in grp if p})
                discovered.append({
                    "http_method": method,
                    "url_path": route,
                    "query_parameters": pnames,
                    "auth_requirements": "authenticated" if has_auth else "unknown",
                    "discovery_source": f"source_code:{rel_file}",
                    "middleware_auth_detected": has_auth,
                    "source_file": rel_file,
                })
    return discovered[:200]


def generate_adaptive_discovery_candidates(
    endpoints: list[dict[str, Any]],
    *,
    max_candidates: int = 24,
) -> list[dict[str, Any]]:
    """
    Generate deduplicated, non-destructive adaptive discovery candidates grounded strictly
    in observed routes: API version drift, alternate prefixes, parent/nested sibling resources,
    alternate HTTP methods, and standard schema/config descriptors.
    """
    existing_keys: set[tuple[str, str]] = set()
    existing_paths: set[str] = set()
    for ep in endpoints or []:
        m = str(ep.get("http_method") or "GET").upper()
        p = (str(ep.get("url_path") or "/").split("?")[0].rstrip("/") or "/")
        existing_keys.add((m, p))
        existing_paths.add(p)

    candidates: list[dict[str, Any]] = []
    seen_cand: set[tuple[str, str]] = set()

    def _add(
        method: str,
        path: str,
        *,
        ctype: str,
        reason: str,
        source_ep: str,
        novelty: int,
        impact: int,
        info_gain: int,
    ) -> None:
        norm_p = (path.split("?")[0].rstrip("/") or "/")
        if not norm_p.startswith("/"):
            norm_p = "/" + norm_p
        m_u = method.upper()
        key = (m_u, norm_p)
        if key in existing_keys or key in seen_cand:
            return
        seen_cand.add(key)
        priority = min(98, max(20, int(round(0.35 * novelty + 0.40 * impact + 0.25 * info_gain))))
        candidates.append({
            "http_method": m_u,
            "url_path": norm_p,
            "candidate_type": ctype,
            "reason": reason,
            "source_endpoint": source_ep,
            "novelty_score": novelty,
            "impact_score": impact,
            "info_gain_score": info_gain,
            "priority_score": priority,
            "safe_non_destructive": m_u in ("GET", "HEAD", "OPTIONS"),
        })

    # 1) High-information-gain structural descriptors FIRST (1 request can unlock dozens of routes/resolvers)
    if endpoints:
        for desc_p, ctype, rsn, imp, ig in [
            ("/openapi.json", "api_schema_descriptor", "Check for OpenAPI specification exposing undocumented routes & schemas.", 94, 98),
            ("/graphql", "graphql_surface_probe", "Check for GraphQL API endpoint & resolver schema.", 92, 96),
            ("/robots.txt", "passive_route_hint", "Inspect robots.txt for unlinked or administrative path hints.", 90, 95),
            ("/swagger.json", "api_schema_descriptor", "Check for Swagger descriptor exposing undocumented routes.", 86, 90),
            ("/.well-known/openid-configuration", "oidc_auth_discovery", "Check OIDC discovery metadata for auth/token endpoints.", 84, 88),
        ]:
            _add("GET", desc_p, ctype=ctype, reason=rsn, source_ep="baseline_surface", novelty=86, impact=imp, info_gain=ig)

    for ep in endpoints or []:
        m = str(ep.get("http_method") or "GET").upper()
        p = str(ep.get("url_path") or "/").split("?")[0]
        src_lbl = f"{m} {p}"
        tree = canonicalize_resource_tree(p)
        segs = [s for s in p.strip("/").split("/") if s]

        # 2) API version & alternate prefix drift (bounded per route to maximize yield/request)
        m_ver = re.match(r"^(/api)?/v([0-9]+)(/.*)$", p, re.I)
        if m_ver:
            pref = m_ver.group(1) or ""
            vnum = int(m_ver.group(2))
            rest = m_ver.group(3)
            if vnum > 1:
                _add(
                    "GET", f"{pref}/v{vnum - 1}{rest}",
                    ctype="api_version_drift",
                    reason=f"Legacy API version v{vnum - 1} derived from observed {src_lbl} to detect policy drift.",
                    source_ep=src_lbl, novelty=90, impact=94, info_gain=90,
                )
            elif vnum == 1:
                _add(
                    "GET", f"{pref}/v2{rest}",
                    ctype="api_version_drift",
                    reason=f"Newer API version v2 derived from observed {src_lbl} to detect policy drift.",
                    source_ep=src_lbl, novelty=84, impact=86, info_gain=84,
                )
            _add(
                "GET", f"/rest{rest}",
                ctype="alternate_prefix_route",
                reason=f"Alternate /rest prefix derived from {src_lbl}.",
                source_ep=src_lbl, novelty=72, impact=74, info_gain=70,
            )

        # 3) Safe OPTIONS method discovery for non-public routes (high info-gain: reveals PUT/PATCH/DELETE via Allow header)
        if m in ("GET", "POST") and not is_likely_public_endpoint(p):
            _add(
                "OPTIONS", p,
                ctype="alternate_http_method_discovery",
                reason=f"Safe OPTIONS probe on {src_lbl} to enumerate allowed HTTP methods & CORS policy.",
                source_ep=src_lbl, novelty=86, impact=88, info_gain=92,
            )

        # 4) Parent collection / nested sibling resource discovery
        if tree["identifiers"]["has_identifier"] and len(segs) >= 3:
            parent_p = "/" + "/".join(segs[:-1])
            _add(
                "GET", parent_p,
                ctype="parent_resource_traversal",
                reason=f"Parent resource container derived from nested route {src_lbl}.",
                source_ep=src_lbl, novelty=82, impact=84, info_gain=86,
            )
            if tree["is_child_action"]:
                base_obj = "/" + "/".join(segs[:-1])
                for sib in ("export", "settings", "audit"):
                    if sib != segs[-1].lower():
                        _add(
                            "GET", f"{base_obj}/{sib}",
                            ctype="nested_sibling_action",
                            reason=f"Nested sibling action '{sib}' on resource {base_obj} derived from {src_lbl}.",
                            source_ep=src_lbl, novelty=74, impact=78, info_gain=76,
                        )

    candidates.sort(key=lambda c: (-c["priority_score"], c["url_path"], c["http_method"]))
    return candidates[:max(1, min(60, int(max_candidates)))]


# ---------------------------------------------------------------------------
# Phase 4.2.2 — Source-to-Runtime, Infrastructure, Mobile/Client & Async Intel
# ---------------------------------------------------------------------------

_RBAC_CHECK_RE = re.compile(
    r"(require_?role|check_?role|admin_?required|@PreAuthorize|@Secured|hasRole|is_admin|require_admin|authorize_role|check_permission)",
    re.I,
)
_OWNER_SCOPE_RE = re.compile(
    r"(owner_id\s*==|tenant_id\s*==|user_id\s*==|\.filter\([^)]*(?:owner_id|tenant_id|user_id)|WHERE[^;]*(?:owner_id|tenant_id|user_id)|assert_owner|check_tenant|enforce_ownership|req\.user\.id)",
    re.I,
)
_ORM_QUERY_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9_]{1,32})\.(?:query|objects|find|findOne|findById|findByPk|get|select|update|delete|create)\s*\(([^)]{0,200})\)",
)
_SQL_SINK_RE = re.compile(r"(?:\.execute\s*\(\s*f['\"]|SELECT\s+.+\+\s*\w+|cursor\.execute\([^)]*%|raw\s*\(\s*f['\"])", re.I)
_TMPL_SINK_RE = re.compile(r"(?:render_template_string|Template\s*\(|ejs\.render|handlebars\.compile)", re.I)
_HTTP_SINK_RE = re.compile(r"(?:requests\.(?:get|post|put)|urllib\.request\.urlopen|httpx\.(?:get|post)|fetch\s*\(|axios\.(?:get|post))", re.I)
_FILE_SINK_RE = re.compile(r"(?:open\s*\([^)]*(?:path|file|name)|send_file\s*\(|fs\.readFile|os\.path\.join\s*\()", re.I)
_VALIDATOR_RE = re.compile(r"(?:pydantic|BaseModel|validate_|validator|allowlist|whitelist|sanitize|Joi\.|zod\.|marshmallow|schema\.parse)", re.I)
_ASYNC_PUB_RE = re.compile(r"(?:\.delay\s*\(|\.apply_async\s*\(|enqueue\s*\(|queue\.add\s*\(|publish_event\s*\(|send_message\s*\(|celery|BackgroundTasks|add_task\s*\()", re.I)
_ASYNC_WORKER_RE = re.compile(r"(?:@(?:celery|app|shared_task)\.task|@cron|@scheduled|queue\.process\s*\(|consumer\.subscribe\s*\(|worker\.register)", re.I)
_MODEL_DEF_RE = re.compile(r"class\s+([A-Z][A-Za-z0-9_]{1,32})\s*\([^)]*(?:Model|Base|Schema|Document|Entity)[^)]*\):", re.I)
_SERVICE_CALL_RE = re.compile(r"\b([a-z_][a-z0-9_]*(?:_service|Service|Manager|Repo|Repository))\.([a-z_][a-z0-9_]*)\s*\(")


def analyze_source_code_architecture(source_dir: str | Any, *, max_files: int = 150) -> dict[str, Any]:
    """
    Phase 4.2.2 Read-Only Source-Code Architecture Analyzer.
    Connects Routes -> Handlers -> Middleware (AuthN/RBAC/Owner) -> Services -> DB Models ->
    Input Validation -> Sensitive Sinks -> External Calls -> Async Producers/Workers.
    Static signals are strictly hypotheses, NEVER confirmed vulnerabilities.
    """
    from pathlib import Path

    root = Path(str(source_dir or "")).expanduser()
    if not root.is_dir():
        return {
            "available": False,
            "source_dir": str(source_dir or ""),
            "files_scanned": 0,
            "routes": [],
            "models": [],
            "services": [],
            "async_components": [],
            "external_calls": [],
            "source_to_sink_signals": [],
            "unscoped_db_ownership_queries": [],
        }

    exts = {".py", ".js", ".ts", ".mjs", ".cjs", ".java", ".kt", ".go"}
    skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
    files_scanned = 0
    routes: list[dict[str, Any]] = []
    models: dict[str, dict[str, Any]] = {}
    services_seen: set[str] = set()
    async_components: list[dict[str, Any]] = []
    external_calls: list[dict[str, Any]] = []
    sink_signals: list[dict[str, Any]] = []
    unscoped_queries: list[dict[str, Any]] = []
    seen_routes: set[tuple[str, str]] = set()

    # Pass 1: discover DB/ORM models & ownership columns
    file_texts: list[tuple[str, str]] = []
    for path in sorted(root.rglob("*")):
        if files_scanned >= max_files:
            break
        if any(part in skip_dirs for part in path.parts):
            continue
        if not path.is_file() or path.suffix.lower() not in exts:
            continue
        files_scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")[:120000]
        except Exception:
            continue
        rel = str(path.relative_to(root))
        file_texts.append((rel, text))

        for mm in _MODEL_DEF_RE.finditer(text):
            mname = mm.group(1)
            body = text[mm.end():min(len(text), mm.end() + 900)]
            own_cols = sorted(set(re.findall(r"\b(owner_id|tenant_id|org_id|user_id|workspace_id|account_id|role|is_admin)\b", body)))
            sens_cols = sorted(set(re.findall(r"\b(email|password_hash|ssn|token|secret|card|iban|balance|salary|billing)\b", body, re.I)))
            models[mname] = {
                "model_name": mname,
                "source_file": rel,
                "ownership_fields": own_cols,
                "sensitive_fields": sens_cols,
                "has_ownership_boundary": bool(own_cols),
            }

    # Pass 2: connect routes -> handlers -> middleware -> services -> ORM queries -> sinks -> async
    for rel, text in file_texts:
        # Detect standalone async workers/consumers
        for wm in _ASYNC_WORKER_RE.finditer(text):
            wctx = text[wm.start():min(len(text), wm.end() + 360)]
            fn_m = re.search(r"def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(", wctx)
            wname = (fn_m.group(1) or fn_m.group(2)) if fn_m else f"worker@{rel}"
            async_components.append({
                "kind": "background_worker",
                "name": wname,
                "source_file": rel,
                "has_idempotency_guard": bool(re.search(r"(idempoten|dedup|lock|processed_ids|unique)", wctx, re.I)),
                "has_auth_or_sig_check": bool(_AUTH_MIDDLEWARE_RE.search(wctx) or re.search(r"(hmac|signature|verify_sig)", wctx, re.I)),
                "provenance": f"static_source:{rel}",
            })

        for regex, kind in ((_PY_ROUTE_RE, "python"), (_JS_ROUTE_RE, "javascript"), (_SPRING_ROUTE_RE, "spring")):
            matches = list(regex.finditer(text))
            for idx_m, m in enumerate(matches):
                raw_m = m.group(1).upper()
                if raw_m in ("ROUTE", "REQUEST", "ALL", "USE"):
                    method = "POST" if (kind == "python" and len(m.groups()) >= 3 and "POST" in m.group(3).upper()) else "GET"
                else:
                    method = raw_m
                route = str(m.group(2) or "").strip()
                if not route.startswith("/"):
                    continue
                rk = (method, route)
                if rk in seen_routes:
                    continue
                seen_routes.add(rk)

                # Isolate this handler's body up to the next handler's decorator block (or +900 chars),
                # and bound pre_ctx strictly to this handler's own contiguous @decorator lines
                # (preventing both backward bleed from the preceding handler and forward bleed into
                # the following handler's stacked decorators).
                def _decorator_block_start(pos: int, floor: int) -> int:
                    ls = text.rfind("\n", floor, pos) + 1
                    if ls < floor:
                        ls = floor
                    ds = ls
                    if kind in ("python", "spring"):
                        sp = ls
                        while sp > floor:
                            pnl = text.rfind("\n", floor, sp - 1)
                            cs = (pnl + 1) if pnl >= floor else floor
                            if text[cs:sp].strip().startswith("@"):
                                ds = cs
                                sp = cs
                            else:
                                break
                    return ds

                prev_end = matches[idx_m - 1].end() if idx_m > 0 else 0
                raw_next_start = matches[idx_m + 1].start() if idx_m + 1 < len(matches) else len(text)
                next_boundary = _decorator_block_start(raw_next_start, m.end()) if idx_m + 1 < len(matches) else len(text)
                body_end = min(next_boundary, m.end() + 900)
                dec_start = _decorator_block_start(m.start(), prev_end)
                pre_ctx = text[dec_start:m.end()]
                handler_body = text[m.end():body_end]
                full_win = pre_ctx + handler_body

                fn_m = re.search(r"def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|(?:const|let|function)\s+([a-zA-Z_][a-zA-Z0-9_]*)", handler_body[:160])
                handler_name = (fn_m.group(1) or fn_m.group(2)) if fn_m else f"{method.lower()}_{re.sub(r'[^a-z0-9]+', '_', route.lower()).strip('_')}"

                has_authn = bool(_AUTH_MIDDLEWARE_RE.search(full_win))
                has_rbac = bool(_RBAC_CHECK_RE.search(full_win))
                has_owner_scope = bool(_OWNER_SCOPE_RE.search(full_win))
                has_validation = bool(_VALIDATOR_RE.search(full_win))

                svc_calls = sorted({f"{sm.group(1)}.{sm.group(2)}" for sm in _SERVICE_CALL_RE.finditer(handler_body)})
                for sc in svc_calls:
                    services_seen.add(sc.split(".")[0])

                orm_hits = []
                for om in _ORM_QUERY_RE.finditer(handler_body):
                    mname, qargs = om.group(1), om.group(2)
                    orm_hits.append({"model": mname, "query_excerpt": qargs[:80]})
                    m_meta = models.get(mname)
                    if m_meta and m_meta.get("has_ownership_boundary") and not has_owner_scope and not _OWNER_SCOPE_RE.search(qargs):
                        unscoped_queries.append({
                            "endpoint": f"{method} {route}",
                            "url_path": route,
                            "http_method": method,
                            "handler": handler_name,
                            "model": mname,
                            "ownership_fields": m_meta["ownership_fields"],
                            "source_file": rel,
                            "provenance": "static_source_hypothesis",
                            "observation": (
                                f"Handler '{handler_name}' ({method} {route}) queries ownership-bearing model "
                                f"'{mname}' ({', '.join(m_meta['ownership_fields'])}) without visible owner/tenant predicate."
                            ),
                        })

                sinks_here: list[str] = []
                if _SQL_SINK_RE.search(handler_body):
                    sinks_here.append("dynamic_sql_sink")
                if _TMPL_SINK_RE.search(handler_body):
                    sinks_here.append("template_render_sink")
                if _HTTP_SINK_RE.search(handler_body):
                    sinks_here.append("outbound_http_sink")
                    external_calls.append({
                        "endpoint": f"{method} {route}",
                        "handler": handler_name,
                        "source_file": rel,
                        "has_allowlist_validation": has_validation,
                    })
                if _FILE_SINK_RE.search(handler_body):
                    sinks_here.append("file_path_sink")
                if sinks_here and not has_validation:
                    sink_signals.append({
                        "endpoint": f"{method} {route}",
                        "url_path": route,
                        "http_method": method,
                        "handler": handler_name,
                        "sinks": sinks_here,
                        "source_file": rel,
                        "provenance": "static_source_hypothesis",
                    })

                enqueues_async = bool(_ASYNC_PUB_RE.search(handler_body))
                if enqueues_async:
                    async_components.append({
                        "kind": "async_producer_endpoint",
                        "name": f"{method} {route}",
                        "handler": handler_name,
                        "source_file": rel,
                        "has_authn": has_authn,
                        "provenance": f"static_source:{rel}",
                    })

                path_params = re.findall(r"\{([a-zA-Z0-9_]+)\}|:([a-zA-Z0-9_]+)|<(?:[a-z]+:)?([a-zA-Z0-9_]+)>", route)
                pnames = sorted({p for grp in path_params for p in grp if p})
                tree = canonicalize_resource_tree(route)
                routes.append({
                    "http_method": method,
                    "url_path": route,
                    "canonical_path": tree["canonical_path"],
                    "resource_family": tree["resource_family"],
                    "handler": handler_name,
                    "source_file": rel,
                    "query_parameters": pnames,
                    "has_authn_middleware": has_authn,
                    "has_rbac_check": has_rbac,
                    "has_ownership_scope": has_owner_scope,
                    "has_input_validation": has_validation,
                    "service_calls": svc_calls[:8],
                    "orm_queries": orm_hits[:8],
                    "sinks": sinks_here,
                    "enqueues_async": enqueues_async,
                    "auth_requirements": "admin_only" if has_rbac else ("authenticated" if has_authn else "unknown"),
                    "discovery_source": f"source_code:{rel}",
                    "provenance": "static_source_hypothesis",
                })

    return {
        "available": True,
        "source_dir": str(root),
        "files_scanned": files_scanned,
        "routes": routes[:200],
        "models": list(models.values())[:80],
        "services": sorted(services_seen)[:60],
        "async_components": async_components[:60],
        "external_calls": external_calls[:40],
        "source_to_sink_signals": sink_signals[:40],
        "unscoped_db_ownership_queries": unscoped_queries[:40],
    }


def reconcile_source_vs_runtime(
    source_arch: dict[str, Any],
    runtime_endpoints: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compare source-derived routes & middleware against runtime-observed endpoints."""
    if not source_arch or not source_arch.get("available"):
        return {
            "source_available": False,
            "source_routes_count": 0,
            "runtime_routes_count": len(runtime_endpoints or []),
            "matched_routes": [],
            "source_only_routes": [],
            "runtime_only_routes": [],
            "middleware_auth_inconsistencies": [],
            "unscoped_db_ownership_queries": [],
            "source_to_sink_signals": [],
        }

    src_routes = list(source_arch.get("routes") or [])
    src_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    src_by_family: dict[str, list[dict[str, Any]]] = {}
    for sr in src_routes:
        k = (str(sr["http_method"]).upper(), str(sr["canonical_path"]))
        src_by_key[k] = sr
        src_by_family.setdefault(str(sr.get("resource_family") or "/"), []).append(sr)

    rt_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for ep in runtime_endpoints or []:
        ds = str(ep.get("discovery_source") or "")
        # Distinguish truly runtime-observed routes from purely source-ingested rows
        if ds.startswith("source_code:") and not (ep.get("response_patterns") or ep.get("authz_observations")):
            continue
        m = str(ep.get("http_method") or "GET").upper()
        p = str(ep.get("url_path") or "/")
        cp = canonicalize_resource_tree(p)["canonical_path"]
        rt_by_key[(m, cp)] = ep

    matched: list[str] = []
    source_only: list[dict[str, Any]] = []
    runtime_only: list[dict[str, Any]] = []

    for k, sr in sorted(src_by_key.items()):
        lbl = f"{k[0]} {sr['url_path']}"
        if k in rt_by_key:
            matched.append(lbl)
        else:
            source_only.append({
                "endpoint": lbl,
                "url_path": sr["url_path"],
                "http_method": k[0],
                "handler": sr.get("handler", ""),
                "source_file": sr.get("source_file", ""),
                "has_authn_middleware": sr.get("has_authn_middleware", False),
                "has_rbac_check": sr.get("has_rbac_check", False),
            })

    for k, ep in sorted(rt_by_key.items()):
        if k not in src_by_key:
            runtime_only.append({
                "endpoint": f"{k[0]} {ep.get('url_path', '/')}",
                "url_path": ep.get("url_path", "/"),
                "http_method": k[0],
                "discovery_source": ep.get("discovery_source", "runtime"),
            })

    # Detect middleware auth/RBAC inconsistencies within the same source resource family
    mw_inconsistencies: list[dict[str, Any]] = []
    for fam, fam_routes in sorted(src_by_family.items()):
        if len(fam_routes) < 2 or fam == "/":
            continue
        protected = [r for r in fam_routes if r.get("has_authn_middleware") or r.get("has_rbac_check")]
        unprotected = [
            r for r in fam_routes
            if not r.get("has_authn_middleware") and not r.get("has_rbac_check")
            and not is_likely_public_endpoint(r["url_path"])
        ]
        if protected and unprotected:
            ref = protected[0]
            for u in unprotected:
                mw_inconsistencies.append({
                    "resource_family": fam,
                    "protected_reference": f"{ref['http_method']} {ref['url_path']} ({ref['handler']})",
                    "unprotected_route": f"{u['http_method']} {u['url_path']}",
                    "url_path": u["url_path"],
                    "http_method": u["http_method"],
                    "handler": u["handler"],
                    "source_file": u["source_file"],
                    "provenance": "static_source_hypothesis",
                    "observation": (
                        f"In source resource family '{fam}', sibling handler '{ref['handler']}' enforces auth/RBAC middleware "
                        f"whereas '{u['handler']}' ({u['http_method']} {u['url_path']}) lacks visible auth middleware."
                    ),
                })

    return {
        "source_available": True,
        "source_routes_count": len(src_routes),
        "runtime_routes_count": len(rt_by_key),
        "matched_routes": matched,
        "source_only_routes": source_only,
        "runtime_only_routes": runtime_only,
        "middleware_auth_inconsistencies": mw_inconsistencies,
        "unscoped_db_ownership_queries": list(source_arch.get("unscoped_db_ownership_queries") or []),
        "source_to_sink_signals": list(source_arch.get("source_to_sink_signals") or []),
    }


def analyze_infrastructure_artifacts(
    infra_dir: str | Any = "",
    *,
    domain_intel: dict[str, Any] | None = None,
    manifest: ScopeManifest | None = None,
) -> dict[str, Any]:
    """
    Phase 4.2.2 Passive In-Scope Infrastructure & Service Intelligence.
    Extracts reverse proxies, API gateways, exposed services, storage/CDN boundaries,
    container dependencies, and TLS/header posture from authorized local IaC/config files
    and observed domain_intel. ZERO uncontrolled network scanning.
    """
    from pathlib import Path

    di = domain_intel if isinstance(domain_intel, dict) else {}
    reverse_proxies: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    service_dependencies: list[dict[str, str]] = []
    cloud_storage_assets: list[str] = []
    tls_and_headers: dict[str, Any] = {}
    subdomains: list[str] = sorted({str(s) for s in (di.get("subdomains") or []) if s})[:30]

    # Passive header/TLS signals from already-captured domain_intel
    hdrs = di.get("response_headers") or di.get("headers") or {}
    if isinstance(hdrs, dict) and hdrs:
        low_h = {str(k).lower(): str(v) for k, v in hdrs.items()}
        for k in ("server", "via", "x-powered-by", "x-kong-proxy-latency", "x-envoy-upstream-service-time", "strict-transport-security", "content-security-policy"):
            if k in low_h:
                tls_and_headers[k] = low_h[k][:120]

    files_scanned = 0
    root = Path(str(infra_dir or "")).expanduser() if infra_dir else None
    if root and root.is_dir():
        for p in sorted(root.rglob("*")):
            if files_scanned >= 60 or not p.is_file():
                continue
            if p.suffix.lower() not in (".conf", ".yml", ".yaml", ".json", ".tf", ".env", "") and "nginx" not in p.name.lower() and "compose" not in p.name.lower():
                continue
            files_scanned += 1
            try:
                txt = p.read_text(encoding="utf-8", errors="ignore")[:80000]
            except Exception:
                continue
            rel = str(p.relative_to(root))

            # Nginx / reverse-proxy location -> proxy_pass mapping
            for lm in re.finditer(r"location\s+([^\s{]+)\s*\{([^}]{0,600})\}", txt, re.I):
                loc_path, block = lm.group(1), lm.group(2)
                pp = re.search(r"proxy_pass\s+([^;\s]+)", block, re.I)
                if pp:
                    reverse_proxies.append({
                        "proxy_type": "nginx_reverse_proxy",
                        "location": loc_path,
                        "upstream": pp.group(1),
                        "strips_auth_or_internal": bool(re.search(r"(internal|admin|metrics|debug)", loc_path, re.I) and "deny all" not in block.lower()),
                        "source_file": rel,
                    })

            # Docker-compose services & depends_on relationships
            if "services:" in txt and p.suffix.lower() in (".yml", ".yaml"):
                cur_svc = ""
                in_deps = False
                for line in txt.splitlines():
                    m_svc = re.match(r"^  ([a-zA-Z0-9_-]+):\s*$", line)
                    if m_svc:
                        cur_svc = m_svc.group(1)
                        in_deps = False
                        services.append({"service": cur_svc, "source_file": rel, "kind": "container_service"})
                    elif cur_svc and re.match(r"^    depends_on:\s*$", line):
                        in_deps = True
                    elif cur_svc and in_deps:
                        m_dep = re.match(r"^      -\s*([a-zA-Z0-9_-]+)", line)
                        if m_dep:
                            service_dependencies.append({"from_service": cur_svc, "to_service": m_dep.group(1), "source_file": rel})
                        elif not line.startswith("      "):
                            in_deps = False

            # Cloud storage / bucket references
            for bm in re.findall(r"(?:s3://[a-z0-9._-]+|https?://[a-z0-9._-]+\.(?:s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net)(?:/[^\s'\"<>]*)?)", txt, re.I):
                if bm not in cloud_storage_assets:
                    cloud_storage_assets.append(bm[:140])

    return {
        "available": bool(files_scanned > 0 or subdomains or tls_and_headers),
        "files_scanned": files_scanned,
        "subdomains_observed": subdomains,
        "reverse_proxies": reverse_proxies[:30],
        "services": services[:40],
        "service_dependencies": service_dependencies[:60],
        "cloud_storage_assets": cloud_storage_assets[:20],
        "tls_and_security_headers": tls_and_headers,
    }


def analyze_mobile_and_client_artifacts(
    client_dir: str | Any = "",
    *,
    runtime_endpoints: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Phase 4.2.2 Passive Mobile & Client-Side Artifact Intelligence.
    Extracts mobile API contracts, deep links, client token-storage boundaries,
    client-only authorization assumptions, and web-vs-mobile API differences.
    """
    from pathlib import Path

    root = Path(str(client_dir or "")).expanduser() if client_dir else None
    if not root or not root.is_dir():
        return {
            "available": False,
            "files_scanned": 0,
            "mobile_api_contracts": [],
            "deep_links": [],
            "token_storage_boundaries": [],
            "client_side_auth_assumptions": [],
            "mobile_only_endpoints": [],
        }

    exts = {".xml", ".plist", ".swift", ".kt", ".java", ".dart", ".js", ".ts", ".tsx", ".jsx", ".json"}
    files_scanned = 0
    mobile_apis: set[str] = set()
    deep_links: list[dict[str, str]] = []
    token_storage: list[dict[str, str]] = []
    client_auth_assumptions: list[dict[str, str]] = []

    api_re = re.compile(r"['\"](/(?:api|mobile|v[0-9]+|rest|graphql)/[a-zA-Z0-9._/{}:-]{2,80})['\"]")
    deeplink_xml_re = re.compile(r"android:scheme=['\"]([a-zA-Z][a-zA-Z0-9+.-]{1,30})['\"][^>]*?(?:android:host=['\"]([^'\"]+)['\"])?", re.I)
    deeplink_uri_re = re.compile(r"['\"]([a-z][a-z0-9+.-]{2,20}://[a-zA-Z0-9._/{}:-]+)['\"]")
    storage_re = re.compile(r"\b(localStorage|sessionStorage|AsyncStorage|SharedPreferences|UserDefaults)\b[^;\n]{0,120}\b(token|jwt|auth|session|secret|apiKey|refresh)", re.I)
    client_guard_re = re.compile(r"(?:if\s*\([^)]*(?:isAdmin|user\.role|isStaff|hasPermission|canApprove)|disabled\s*=\s*\{?!?(?:isAdmin|hasRole))", re.I)

    for p in sorted(root.rglob("*")):
        if files_scanned >= 80 or not p.is_file() or p.suffix.lower() not in exts:
            continue
        files_scanned += 1
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")[:80000]
        except Exception:
            continue
        rel = str(p.relative_to(root))

        for m in api_re.findall(txt):
            mobile_apis.add(m)
        for dm in deeplink_xml_re.finditer(txt):
            deep_links.append({"scheme": dm.group(1), "host": dm.group(2) or "", "source_file": rel})
        for dm2 in deeplink_uri_re.findall(txt):
            if not dm2.startswith(("http://", "https://")):
                deep_links.append({"uri": dm2[:120], "source_file": rel})
        for sm in storage_re.finditer(txt):
            token_storage.append({
                "storage_mechanism": sm.group(1),
                "artifact_type": sm.group(2),
                "source_file": rel,
                "risk_note": "Client-accessible storage (non-HttpOnly / non-Keychain) — verify token sensitivity & XSS/device boundary.",
            })
        for cg in client_guard_re.finditer(txt):
            client_auth_assumptions.append({
                "guard_excerpt": cg.group(0)[:100],
                "source_file": rel,
                "risk_note": "Client-side UI/role guard detected — never assume client checks enforce server-side authorization.",
            })

    rt_paths = {canonicalize_resource_tree(str(e.get("url_path") or "/"))["canonical_path"] for e in (runtime_endpoints or [])}
    mobile_only = sorted(a for a in mobile_apis if canonicalize_resource_tree(a)["canonical_path"] not in rt_paths)

    return {
        "available": True,
        "files_scanned": files_scanned,
        "mobile_api_contracts": sorted(mobile_apis)[:60],
        "deep_links": deep_links[:25],
        "token_storage_boundaries": token_storage[:25],
        "client_side_auth_assumptions": client_auth_assumptions[:25],
        "mobile_only_endpoints": mobile_only[:40],
    }


def compute_evidence_coverage_intelligence(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
    *,
    run_id: str = "",
) -> dict[str, Any]:
    """
    Evidence-based assessment coverage intelligence model.
    Tracks discovered vs tested vs untested endpoints, parameters, auth states,
    roles, HTTP methods, vulnerability categories, executed methodologies, and
    unresolved hypotheses — recommending the highest-value next investigation
    without ever fabricating 100% coverage.
    """
    eff_run = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    mgr = EndpointIntelligenceManager(store, manifest, run_id=eff_run)
    snap = mgr.get_snapshot()
    endpoints = snap.get("endpoints") or []

    discovered_eps: list[str] = []
    tested_eps: list[str] = []
    untested_eps: list[dict[str, Any]] = []
    discovered_params: set[str] = set()
    tested_params: set[str] = set()
    auth_states_seen: set[str] = set()
    roles_seen: set[str] = set()
    http_methods_seen: set[str] = set()

    for ep in endpoints:
        if not isinstance(ep, dict):
            continue
        if not ep.get("in_scope", True) or ep.get("access_class") in ("third_party", "out_of_scope"):
            continue
        path = str(ep.get("url_path") or "/")
        method = str(ep.get("http_method") or "GET").upper()
        ep_key = f"{method} {path}"
        discovered_eps.append(ep_key)
        http_methods_seen.add(method)
        ar = str(ep.get("auth_requirements") or "unknown").strip()
        if ar:
            auth_states_seen.add(ar)
        ac = str(ep.get("access_class") or "public").strip()
        if ac:
            roles_seen.add(ac)
        params = list(dict.fromkeys(
            [str(x) for x in (ep.get("parameters") or []) if x]
            + [str(x) for x in (ep.get("query_parameters") or []) if x]
            + [str(x) for x in (ep.get("input_fields") or []) if x]
        ))
        for p in params:
            if p:
                discovered_params.add(str(p))

        tests_done = ep.get("tests_performed") or []
        t_stat = str(ep.get("testing_status") or ep.get("status") or "").lower()
        is_tested = bool(tests_done) or bool(ep.get("last_tested_at")) or t_stat in ("tested", "verified", "completed", "finding_linked")
        if is_tested:
            tested_eps.append(ep_key)
            for p in params:
                if p:
                    tested_params.add(str(p))
        else:
            untested_eps.append({
                "endpoint": ep_key,
                "access_class": ac,
                "workflow_group": ep.get("workflow_group") or "",
                "auth_requirements": ar,
                "priority_score": int(ep.get("priority_score") or 50),
                "parameters": params[:8],
            })

    untested_eps.sort(key=lambda x: -int(x.get("priority_score") or 0))
    meth_states = store.get_run_methodology_states(eff_run) if (eff_run and hasattr(store, "get_run_methodology_states")) else {}
    executed_mids = sorted(
        mid for mid, rec in meth_states.items()
        if str(rec.get("status") or "").lower() == "completed"
        and str(rec.get("native_agent_id") or "") != "post_pipeline"
    )
    tasks = store.get_tool_investigation_tasks(project_id=manifest.project_id, run_id=eff_run, limit=250) if hasattr(store, "get_tool_investigation_tasks") else []
    unresolved_hyps = [
        {"task_id": t.get("task_id"), "title": t.get("title"), "endpoint": t.get("endpoint"), "status": t.get("status")}
        for t in tasks
        if str(t.get("status") or "").lower() in ("planned", "queued", "assigned", "timed_out")
    ]

    ep_cov_pct = round(100.0 * len(tested_eps) / max(1, len(discovered_eps)), 1) if discovered_eps else 0.0
    param_cov_pct = round(100.0 * len(tested_params) / max(1, len(discovered_params)), 1) if discovered_params else 0.0

    recommendations: list[dict[str, Any]] = []
    for ue in untested_eps[:6]:
        recommendations.append({
            "target_endpoint": ue["endpoint"],
            "priority_score": ue["priority_score"],
            "access_class": ue["access_class"],
            "rationale": (
                f"Untested in-scope {ue['access_class']} endpoint in workflow '{ue['workflow_group'] or 'general'}' "
                f"(auth={ue['auth_requirements']}, params={len(ue['parameters'])})."
            ),
        })

    return {
        "project_id": manifest.project_id,
        "run_id": eff_run,
        "endpoints": {
            "discovered": len(discovered_eps),
            "tested": len(tested_eps),
            "untested": len(untested_eps),
            "coverage_pct": ep_cov_pct,
            "untested_top": untested_eps[:15],
        },
        "parameters": {
            "discovered": len(discovered_params),
            "tested": len(tested_params),
            "untested": max(0, len(discovered_params) - len(tested_params)),
            "coverage_pct": param_cov_pct,
        },
        "auth_states_observed": sorted(auth_states_seen),
        "roles_and_access_classes": sorted(roles_seen),
        "http_methods_observed": sorted(http_methods_seen),
        "executed_native_methodologies_count": len(executed_mids),
        "unresolved_hypotheses_count": len(unresolved_hyps),
        "unresolved_hypotheses_sample": unresolved_hyps[:10],
        "next_best_investigations": recommendations,
    }



