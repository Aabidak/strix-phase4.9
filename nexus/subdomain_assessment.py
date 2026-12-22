#!/usr/bin/env python3
"""
PROJECT STRIX — Subdomain Discovery, Strict Scope Verification & Per-Subdomain Assessment Engine
(~/.strix/nexus/subdomain_assessment.py)

Enhances STRIX's bug bounty & enterprise assessment workflow while preserving native
`$STRIX_CTF_HOME/bin/strix.real` as the sole authoritative assessment execution engine:

  1. Discovers subdomains via existing verified STRIX integrations (subfinder, passive intel,
     supplied candidates, and native recon outputs) with source attribution & SHA-256 evidence.
  2. Classifies every discovered host strictly into:
       - `in_scope`        : Explicitly authorized by ProgramProfile and/or ScopeManifest.
       - `out_of_scope`    : Explicitly excluded or third-party (inventory ONLY — NEVER tested).
       - `scope_uncertain` : Under root domain but NOT explicitly listed/wildcard-authorized
                             (inventory ONLY — NEVER auto-authorized, NEVER actively tested).
  3. For verified `in_scope` hosts ONLY: resolves DNS, identifies live HTTP/HTTPS services,
     detects technologies/web servers/frameworks, extracts endpoints/APIs/JS/parameters,
     checks passive security misconfigurations & sensitive exposure indicators, and selects
     tailored methodologies per subdomain.
  4. Deduplicates assets & tracks cross-run changes (`new`, `changed`, `unchanged`) in SQLite.
  5. Reconciles native `strix.real` coverage.json & validated findings back to each individual
     subdomain so root-domain coverage is NEVER assumed to cover subdomains.
"""

from __future__ import annotations

import hashlib
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from enterprise.safety import (
    ScopeEnforcingRedirectHandler,
    ScopeManifest,
    is_in_scope,
    is_ip_address,
    is_third_party_host,
    log_target_scope_mismatch,
    normalize_host,
    redact_sensitive,
)
from enterprise.state import AssessmentStateStore, new_id, utc_now


_JS_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+\.js(?:\?[^"']*)?)["']""", re.I)
_HREF_ACTION_RE = re.compile(r"""(?:href|action|data-url)=["'](/[^"'#\s]{1,180})["']""", re.I)
_API_ROUTE_RE = re.compile(r"""["'](/(?:api|v[1-9]|graphql|auth|oauth|admin|internal|rest|rpc|webhook)[A-Za-z0-9_./{}:?-]{0,140})["']""", re.I)
_PARAM_RE = re.compile(r"""[?&]([A-Za-z_][A-Za-z0-9_.-]{0,40})=""")
_INPUT_NAME_RE = re.compile(r"""<input[^>]+name=["']([A-Za-z_][A-Za-z0-9_.-]{0,40})["']""", re.I)


def classify_subdomain_scope(
    candidate: str,
    manifest: ScopeManifest,
    program_obj: Any | None = None,
) -> dict[str, Any]:
    """
    Deterministically classify a discovered host/URL into:
      `in_scope` | `out_of_scope` | `scope_uncertain`
    Never automatically authorizes newly discovered subdomains.
    """
    raw = str(candidate or "").strip()
    if not raw:
        return {
            "hostname": "",
            "root_domain": manifest.primary_domain,
            "scope_status": "out_of_scope",
            "scope_reason": "Empty candidate host.",
            "matched_rule": "",
        }
    host, root, _ = normalize_host(raw)
    if not host:
        return {
            "hostname": "",
            "root_domain": manifest.primary_domain,
            "scope_status": "out_of_scope",
            "scope_reason": "Unparseable hostname.",
            "matched_rule": "",
        }

    prim = (manifest.primary_domain or "").strip().lower()
    is_same_tree = (host == prim or host.endswith("." + prim)) if prim else False

    # 1. If bound to an official Bug Bounty ProgramProfile, enforce it FIRST (highest authority)
    if program_obj is not None and hasattr(program_obj, "validate_asset"):
        pv = program_obj.validate_asset(raw)
        dec = str(pv.get("decision") or "")
        if dec == "OUT_OF_SCOPE_EXCLUDED":
            return {
                "hostname": host,
                "root_domain": root or prim,
                "scope_status": "out_of_scope",
                "scope_reason": str(pv.get("reason") or "Excluded by program policy"),
                "matched_rule": str(pv.get("matched_rule") or ""),
            }
        if dec == "IN_SCOPE":
            # Also confirm ScopeManifest exclusions do not block it
            ok_m, rsn_m = is_in_scope(raw, manifest)
            if not ok_m and str(rsn_m).startswith("excluded_asset:"):
                return {
                    "hostname": host,
                    "root_domain": root or prim,
                    "scope_status": "out_of_scope",
                    "scope_reason": f"Excluded by ScopeManifest ({rsn_m})",
                    "matched_rule": rsn_m,
                }
            return {
                "hostname": host,
                "root_domain": root or prim,
                "scope_status": "in_scope",
                "scope_reason": str(pv.get("reason") or "Matched authorized program scope"),
                "matched_rule": str(pv.get("matched_rule") or ""),
            }
        # Unlisted in ProgramProfile: distinguish third-party out_of_scope vs same-tree scope_uncertain
        if is_third_party_host(host, prim) and not is_same_tree:
            return {
                "hostname": host,
                "root_domain": root or prim,
                "scope_status": "out_of_scope",
                "scope_reason": "Third-party / outside program domain tree.",
                "matched_rule": "",
            }
        return {
            "hostname": host,
            "root_domain": root or prim,
            "scope_status": "scope_uncertain",
            "scope_reason": "Subdomain under target domain tree NOT explicitly listed in program scope (inventory only — never auto-authorized).",
            "matched_rule": "",
        }

    # 2. ScopeManifest validation when no ProgramProfile is bound
    ok, reason = is_in_scope(raw, manifest)
    if ok:
        return {
            "hostname": host,
            "root_domain": root or prim,
            "scope_status": "in_scope",
            "scope_reason": f"Explicitly authorized by ScopeManifest ({reason})",
            "matched_rule": reason,
        }
    if (
        reason.startswith("excluded_asset:")
        or reason.startswith("port_mismatch:")
        or reason.startswith("scheme_mismatch:")
        or reason == "third_party_blocked"
        or reason == "ip_not_in_approved_ranges"
    ):
        return {
            "hostname": host,
            "root_domain": root or prim,
            "scope_status": "out_of_scope",
            "scope_reason": f"Blocked by ScopeManifest ({reason})",
            "matched_rule": reason,
        }
    return {
        "hostname": host,
        "root_domain": root or prim,
        "scope_status": "scope_uncertain",
        "scope_reason": f"Discovered subdomain not explicitly listed in authorized_subdomains ({reason}) — kept in inventory only, never auto-authorized.",
        "matched_rule": "",
    }


def select_methodologies_for_subdomain(asset: dict[str, Any]) -> list[str]:
    """
    Dynamically select applicable methodologies for a specific live in-scope subdomain
    based on its detected technologies, web server, frameworks, APIs, JS, auth & misconfigs.
    """
    if asset.get("scope_status") != "in_scope" or asset.get("live_status") != "live":
        return []

    selected: list[str] = [
        "live_host_discovery",
        "technology_fingerprinting",
        "security_headers",
        "cors_analysis",
        "clickjacking_assessment",
        "csp_assessment",
        "info_disclosure",
        "error_handling_assessment",
        "tls_ssl_configuration",
    ]
    tech_blob = " ".join(
        list(asset.get("technologies") or [])
        + list(asset.get("frameworks") or [])
        + [str(asset.get("web_server") or "")]
        + list(asset.get("exposed_services") or [])
    ).lower()
    ep_blob = " ".join(list(asset.get("endpoints") or []) + list(asset.get("api_routes") or [])).lower()
    js_files = list(asset.get("js_files") or [])
    params = list(asset.get("parameters") or [])
    apis = list(asset.get("api_routes") or [])

    if js_files or any(k in tech_blob for k in ("react", "vue", "angular", "next", "nuxt", "spa", "webpack", "vite")):
        selected.extend([
            "javascript_intelligence", "js_source_analysis", "sourcemap_exposure",
            "client_side_secrets_detection", "dom_security_analysis", "dom_xss",
            "hidden_api_discovery", "browser_storage_security",
        ])
    if apis or any(k in ep_blob for k in ("/api", "/v1", "/v2", "swagger", "openapi", "/rest")):
        selected.extend([
            "rest_api_discovery", "api_schema_analysis", "openapi_specification_review",
            "api_security", "api_authorization", "bola_idor", "bfla_assessment",
            "mass_assignment", "excessive_data_exposure", "http_method_security",
            "api_rate_limit_assessment", "api_cors_configuration", "api_error_disclosure",
        ])
    if "graphql" in ep_blob or "graphql" in tech_blob:
        selected.extend(["graphql_discovery", "graphql_authorization", "graphql_query_complexity"])
    if any(k in ep_blob for k in ("login", "signin", "auth", "oauth", "token", "session", "register", "reset", "sso", "mfa")):
        selected.extend([
            "auth_security", "session_security", "cookie_security", "jwt_configuration",
            "jwt_validation", "oauth_configuration", "csrf_assessment", "account_enumeration",
            "password_reset_security", "auth_bypass_assessment",
        ])
    if any(k in ep_blob for k in ("admin", "manage", "internal", "tenant", "org", "account", "user", "profile", "order")):
        selected.extend(["horizontal_authz", "vertical_authz", "rbac_assessment", "privileged_endpoint_access"])
    if params or any(k in ep_blob for k in ("search", "query", "id=", "item", "filter", "redirect", "url", "file", "fetch")):
        selected.extend([
            "input_validation", "parameter_validation", "sql_injection", "reflected_xss",
            "open_redirect_assessment", "ssrf_assessment", "path_traversal",
        ])
    if any(k in ep_blob for k in ("upload", "attachment", "avatar", "import", "export")):
        selected.append("file_upload_security")
    if any(k in ep_blob for k in ("checkout", "pay", "billing", "cart", "coupon", "discount", "subscription", "wallet")):
        selected.extend(["business_logic", "transaction_integrity", "price_manipulation_assessment", "coupon_discount_logic"])
    if any(k in tech_blob for k in ("nginx", "apache", "cloudflare", "envoy", "haproxy", "caddy", "iis")):
        selected.extend(["waf_identification", "host_header_security", "cache_poisoning_assessment"])
    if any(k in tech_blob for k in ("websocket", "socket.io", "ws://", "wss://")):
        selected.append("websocket_security")

    return list(dict.fromkeys(selected))


def _archive_subdomain_evidence(
    store: AssessmentStateStore,
    project_id: str,
    hostname: str,
    source: str,
    content: str,
    *,
    run_id: str = "",
) -> str:
    ev_id = new_id("EV-SUB")
    safe_h = re.sub(r"[^A-Za-z0-9._-]+", "_", hostname)[:60] or "host"
    redacted = redact_sensitive(content)
    ev_dir = store.project_dir / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    out_file = ev_dir / f"subdomain_{safe_h}_{ev_id}.txt"
    out_file.write_text(redacted, encoding="utf-8")
    digest = hashlib.sha256(redacted.encode("utf-8")).hexdigest()
    store.record_evidence({
        "evidence_id": ev_id,
        "project_id": project_id,
        "run_id": run_id,
        "finding_id": f"ASSET:{hostname}",
        "phase_id": "P02",
        "target": hostname,
        "endpoint": "/",
        "http_method": "GET",
        "tool_used": source,
        "validation_result": "asset_evidence",
        "file_path": str(out_file),
        "rel_path": f"evidence/{out_file.name}",
        "sha256": digest,
        "timestamp": utc_now(),
    })
    return ev_id


def _resolve_dns_safe(hostname: str) -> tuple[dict[str, list[str]], list[str]]:
    """Resolve DNS records safely without raising on NXDOMAIN or private/local hosts."""
    dns_records: dict[str, list[str]] = {}
    ips: list[str] = []
    if is_ip_address(hostname):
        return {"A": [hostname]}, [hostname]
    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            ip = str(info[4][0])
            if ip and ip not in ips:
                ips.append(ip)
        v4 = [ip for ip in ips if ":" not in ip]
        v6 = [ip for ip in ips if ":" in ip]
        if v4:
            dns_records["A"] = v4
        if v6:
            dns_records["AAAA"] = v6
    except Exception:
        pass
    return dns_records, ips


def _probe_live_http_safe(
    url: str,
    *,
    timeout: int = 8,
    custom_header: str = "",
    manifest: ScopeManifest | None = None,
    project_dir: Path | None = None,
) -> dict[str, Any]:
    """Bounded, read-only HTTP GET inspection for an explicitly IN-SCOPE subdomain with fail-closed redirect & origin guard."""
    if manifest is not None:
        ok, reason = is_in_scope(url, manifest)
        if not ok:
            if project_dir is not None:
                log_target_scope_mismatch(
                    project_dir,
                    component="subdomain_http_probe",
                    expected_target=manifest.cli_target or manifest.seed_url,
                    conflicting_target=url,
                    reason=f"subdomain_probe_out_of_scope:{reason}",
                    run_id=manifest.run_id,
                )
            return {"live": False, "blocked": True, "error": f"TARGET_SCOPE_MISMATCH: {reason}"}

    headers = {"User-Agent": "STRIX-Authorized-Assessment/2.0"}
    if custom_header and ":" in custom_header:
        k, v = custom_header.split(":", 1)
        if k.strip():
            headers[k.strip()] = v.strip()

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        if manifest is not None:
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=ctx),
                ScopeEnforcingRedirectHandler(
                    manifest,
                    project_dir=project_dir,
                    component="subdomain_http_probe_redirect",
                ),
            )
            resp_cm = opener.open(req, timeout=timeout)
        else:
            resp_cm = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        with resp_cm as resp:
            status = int(getattr(resp, "status", 200) or 200)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(160000).decode("utf-8", errors="ignore")
            final_url = str(resp.geturl() or url)
    except urllib.error.HTTPError as he:
        status = int(he.code)
        resp_headers = {k.lower(): v for k, v in (he.headers.items() if he.headers else [])}
        try:
            body = he.read(80000).decode("utf-8", errors="ignore")
        except Exception:
            body = ""
        final_url = url
    except Exception as exc:
        return {"live": False, "error": str(exc)}

    web_server = resp_headers.get("server", "")
    powered = resp_headers.get("x-powered-by", "")
    techs: list[str] = []
    frameworks: list[str] = []
    if web_server:
        techs.append(web_server)
    if powered:
        techs.append(powered)
        frameworks.append(powered)
    low_body = body.lower()
    for sig, label, is_fw in (
        ("__next_data__", "Next.js", True),
        ("react", "React", True),
        ("vue", "Vue.js", True),
        ("ng-version", "Angular", True),
        ("swagger-ui", "Swagger UI", False),
        ("graphql", "GraphQL", False),
        ("wp-content", "WordPress", True),
        ("django", "Django", True),
        ("fastapi", "FastAPI", True),
        ("express", "Express", True),
        ("cloudflare", "Cloudflare", False),
    ):
        if sig in low_body or sig in str(resp_headers).lower():
            if label not in techs:
                techs.append(label)
            if is_fw and label not in frameworks:
                frameworks.append(label)

    js_files = list(dict.fromkeys(_JS_SRC_RE.findall(body)))[:40]
    endpoints = list(dict.fromkeys(_HREF_ACTION_RE.findall(body)))[:60]
    api_routes = list(dict.fromkeys(_API_ROUTE_RE.findall(body)))[:60]
    params = list(dict.fromkeys(_PARAM_RE.findall(body) + _INPUT_NAME_RE.findall(body)))[:50]

    misconfigs: list[str] = []
    if url.startswith("https://") and "strict-transport-security" not in resp_headers:
        misconfigs.append("Missing Strict-Transport-Security (HSTS) header")
    if "content-security-policy" not in resp_headers:
        misconfigs.append("Missing Content-Security-Policy (CSP) header")
    if "x-frame-options" not in resp_headers and "frame-ancestors" not in resp_headers.get("content-security-policy", "").lower():
        misconfigs.append("Missing clickjacking defense (X-Frame-Options / CSP frame-ancestors)")
    if "x-content-type-options" not in resp_headers:
        misconfigs.append("Missing X-Content-Type-Options: nosniff header")
    acao = resp_headers.get("access-control-allow-origin", "")
    acac = resp_headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        misconfigs.append("Dangerous CORS configuration: Access-Control-Allow-Origin: * with credentials")
    elif acao == "*":
        misconfigs.append("Permissive wildcard CORS header (Access-Control-Allow-Origin: *)")
    sc = resp_headers.get("set-cookie", "")
    if sc and "httponly" not in sc.lower():
        misconfigs.append("Cookie set without HttpOnly attribute")
    if sc and url.startswith("https://") and "secure" not in sc.lower():
        misconfigs.append("Cookie set over HTTPS without Secure attribute")

    sens: list[str] = []
    if ".js.map" in body or "sourceMappingURL=" in body:
        sens.append("JavaScript source map reference detected")
    if any(k in low_body for k in ("traceback (most recent call last)", "stack trace", "sqlstate[", "syntax error at or near")):
        sens.append("Verbose stack trace or backend error disclosure observed")
    if any(k in ep_blob for ep_blob in [body.lower()] for k in ("/swagger.json", "/openapi.json", "/api-docs")):
        sens.append("API specification endpoint referenced in response")

    return {
        "live": True,
        "url": final_url,
        "http_status": status,
        "web_server": web_server,
        "technologies": techs,
        "frameworks": frameworks,
        "js_files": js_files,
        "endpoints": endpoints,
        "api_routes": api_routes,
        "parameters": params,
        "misconfigurations": misconfigs,
        "sensitive_exposures": sens,
        "headers_snapshot": {k: resp_headers[k] for k in sorted(resp_headers)[:18]},
    }


_DEFAULT_PROBE_LIVE_HTTP_SAFE = _probe_live_http_safe


def discover_and_assess_subdomains(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
    *,
    run_id: str = "",
    program_obj: Any | None = None,
    candidate_subdomains: list[str | dict[str, Any]] | None = None,
    run_external_discovery: bool = False,
    probe_in_scope_live: bool = True,
    max_probe_hosts: int = 25,
) -> dict[str, Any]:
    """
    End-to-end Subdomain Discovery -> Strict Program Scope Verification -> Live Probing
    (IN-SCOPE ONLY) -> Technology/Endpoint/Misconfig Intelligence -> Methodology Selection
    -> SQLite Deduplication & Cross-Run Change Tracking.

    CRITICAL GUARANTEE:
      - `out_of_scope` and `scope_uncertain` subdomains are NEVER actively probed or tested.
      - Discovered subdomains are NEVER automatically added to ScopeManifest.authorized_subdomains.
    """
    eff_rid = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    seed_host, root_dom, seed_url = normalize_host(manifest.seed_url or manifest.primary_domain)

    # Collect candidates as hostname -> {sources: set[str], explicit_url: str}
    cand_map: dict[str, dict[str, Any]] = {}

    def _split_atomic_sources(raw_src: Any) -> list[str]:
        tokens: list[str] = []
        items = raw_src if isinstance(raw_src, (list, tuple, set)) else [raw_src]
        for item in items:
            for part in str(item or "").split(","):
                clean = part.strip()
                if clean and len(clean) <= 80 and clean not in tokens:
                    tokens.append(clean)
                    if len(tokens) >= 32:
                        return tokens
        return tokens

    def _add_cand(raw_val: str, source: str) -> None:
        val = str(raw_val or "").strip()
        if not val:
            return
        h, _, parsed_url = normalize_host(val)
        if not h:
            return
        rec = cand_map.setdefault(h, {"sources": [], "explicit_url": ""})
        for atomic_src in _split_atomic_sources(source):
            if atomic_src not in rec["sources"] and len(rec["sources"]) < 32:
                rec["sources"].append(atomic_src)
        if val.startswith(("http://", "https://")) and not rec["explicit_url"]:
            rec["explicit_url"] = parsed_url

    # 1. Always seed with primary target and explicitly listed authorized_subdomains (non-wildcard)
    _add_cand(manifest.seed_url or manifest.primary_domain, "seed_target")
    for sub in (manifest.authorized_subdomains or []):
        s_clean = str(sub or "").strip()
        if s_clean and not s_clean.startswith("*."):
            _add_cand(s_clean, "scope_manifest_authorized")
    if program_obj is not None:
        for d in list(getattr(program_obj, "authorized_domains", []) or []) + list(getattr(program_obj, "authorized_applications", []) or []):
            d_clean = str(d or "").strip()
            if d_clean and "*" not in d_clean:
                _add_cand(d_clean, f"program_profile:{getattr(program_obj, 'slug', 'program')}")

    # 2. Include existing p02_recon / previously discovered SQLite subdomain_assets
    p02 = store.load_dataset("p02_recon", {}) or {}
    for prev_item in (p02.get("subdomain_inventory") or []):
        if isinstance(prev_item, dict) and prev_item.get("hostname"):
            _add_cand(str(prev_item["hostname"]), str(prev_item.get("discovery_source") or "p02_recon"))
    for prev_db in store.get_subdomain_assets(project_id=manifest.project_id):
        if prev_db.get("hostname"):
            _add_cand(str(prev_db["hostname"]), "prior_run_inventory")

    # 3. Caller-supplied discovered candidates (e.g., from subfinder, CT logs, native recon, or fixtures)
    for item in (candidate_subdomains or []):
        if isinstance(item, dict):
            _add_cand(str(item.get("url") or item.get("hostname") or ""), str(item.get("source") or "discovered"))
        elif isinstance(item, str):
            _add_cand(item, "discovered")

    # 4. Optional passive external subdomain discovery via verified `subfinder` & `amass` adapters (public domains only)
    if run_external_discovery and root_dom and not is_ip_address(root_dom) and root_dom != "localhost":
        try:
            from nexus.tool_registry import run_verified_defensive_tool
            for _p_tool, _p_tag in (("subfinder", "subfinder_passive_osint"), ("amass", "amass_passive_oam")):
                _res_p = run_verified_defensive_tool(
                    _p_tool, root_dom, store=store, manifest=manifest,
                    phase_id="P02", run_id=eff_rid, timeout=45,
                )
                if _res_p.get("ok"):
                    _parsed_p = _res_p.get("parsed")
                    if isinstance(_parsed_p, list):
                        for _it_p in _parsed_p:
                            _h_f = _it_p.get("host") if isinstance(_it_p, dict) else _it_p
                            if _h_f:
                                _add_cand(str(_h_f), _p_tag)
                    elif isinstance(_parsed_p, dict):
                        for _h_f in (_parsed_p.get("subdomains") or []):
                            _add_cand(str(_h_f), _p_tag)
        except Exception:
            pass

    results: list[dict[str, Any]] = []
    probed_count = 0

    for host in sorted(cand_map.keys()):
        meta = cand_map[host]
        scope_cls = classify_subdomain_scope(meta["explicit_url"] or host, manifest, program_obj=program_obj)
        scope_st = scope_cls["scope_status"]

        dns_records: dict[str, list[str]] = {}
        ips: list[str] = []
        live_st = (
            "not_probed_out_of_scope"
            if scope_st == "out_of_scope"
            else ("not_probed_uncertain" if scope_st == "scope_uncertain" else "unknown")
        )
        http_urls: list[str] = []
        http_status = 0
        web_server = ""
        technologies: list[str] = []
        frameworks: list[str] = []
        exposed_services: list[str] = []
        endpoints: list[str] = []
        api_routes: list[str] = []
        js_files: list[str] = []
        parameters: list[str] = []
        misconfigurations: list[str] = []
        sensitive_exposures: list[str] = []
        ev_refs: list[str] = []
        assess_st = "out_of_scope_inventory_only" if scope_st == "out_of_scope" else (
            "scope_uncertain_inventory_only" if scope_st == "scope_uncertain" else "not_assessed"
        )
        last_assessed_at = ""

        # CRITICAL SCOPE BOUNDARY: ONLY resolve & probe explicitly `in_scope` hosts!
        if scope_st == "in_scope":
            dns_records, ips = _resolve_dns_safe(host)
            live_st = "unreachable"
            if probe_in_scope_live and probed_count < max_probe_hosts:
                probed_count += 1
                probe_urls: list[str] = []
                if meta["explicit_url"]:
                    probe_urls.append(meta["explicit_url"])
                elif host == seed_host and seed_url.startswith(("http://", "https://")):
                    probe_urls.append(seed_url)
                elif getattr(manifest, "enforce_target_origin", False):
                    # Strict CLI Target Authority: NEVER switch scheme or port autonomously
                    eff_sch = (getattr(manifest, "strict_scheme", "") or "https").lower()
                    eff_pt = getattr(manifest, "strict_port", None)
                    is_def = (eff_sch == "https" and eff_pt in (None, 443)) or (eff_sch == "http" and eff_pt in (None, 80))
                    probe_urls.append(f"{eff_sch}://{host}" if is_def else f"{eff_sch}://{host}:{eff_pt}")
                else:
                    probe_urls.extend([f"https://{host}", f"http://{host}"])

                for pu in probe_urls:
                    ok_pu, _ = is_in_scope(pu, manifest)
                    if not ok_pu:
                        continue
                    if _probe_live_http_safe is _DEFAULT_PROBE_LIVE_HTTP_SAFE:
                        pr = _probe_live_http_safe(
                            pu,
                            timeout=8,
                            custom_header=manifest.custom_header,
                            manifest=manifest,
                            project_dir=store.project_dir,
                        )
                    else:
                        pr = _probe_live_http_safe(
                            pu,
                            timeout=8,
                            custom_header=manifest.custom_header,
                        )
                    if pr.get("live"):
                        live_st = "live"
                        http_urls.append(pr["url"])
                        http_status = int(pr.get("http_status") or 0)
                        web_server = str(pr.get("web_server") or "")
                        technologies = list(pr.get("technologies") or [])
                        frameworks = list(pr.get("frameworks") or [])
                        exposed_services = [f"{'https' if pr['url'].startswith('https://') else 'http'}:{urllib.parse.urlparse(pr['url']).port or (443 if pr['url'].startswith('https://') else 80)}"]
                        endpoints = list(pr.get("endpoints") or [])
                        api_routes = list(pr.get("api_routes") or [])
                        js_files = list(pr.get("js_files") or [])
                        parameters = list(pr.get("parameters") or [])
                        misconfigurations = list(pr.get("misconfigurations") or [])
                        sensitive_exposures = list(pr.get("sensitive_exposures") or [])
                        assess_st = "assessed_passive"
                        last_assessed_at = utc_now()
                        ev_body = json.dumps({
                            "hostname": host,
                            "url": pr["url"],
                            "http_status": http_status,
                            "headers": pr.get("headers_snapshot") or {},
                            "technologies": technologies,
                            "endpoints_count": len(endpoints),
                            "api_routes": api_routes[:20],
                            "js_files": js_files[:20],
                            "misconfigurations": misconfigurations,
                            "sensitive_exposures": sensitive_exposures,
                        }, indent=2)
                        ev_refs.append(_archive_subdomain_evidence(store, manifest.project_id, host, "subdomain_http_probe", ev_body, run_id=eff_rid))
                        break
        else:
            # Record lightweight inventory-only evidence (zero network traffic sent!)
            ev_body = json.dumps({
                "hostname": host,
                "scope_status": scope_st,
                "scope_reason": scope_cls["scope_reason"],
                "sources": meta["sources"],
                "network_probed": False,
            }, indent=2)
            ev_refs.append(_archive_subdomain_evidence(store, manifest.project_id, host, "scope_inventory_only", ev_body, run_id=eff_rid))

        draft_asset: dict[str, Any] = {
            "hostname": host,
            "root_domain": scope_cls["root_domain"],
            "scope_status": scope_st,
            "scope_reason": scope_cls["scope_reason"],
            "matched_rule": scope_cls["matched_rule"],
            "sources": meta["sources"],
            "evidence_refs": ev_refs,
            "dns_records": dns_records,
            "resolved_ips": ips,
            "live_status": live_st,
            "http_urls": http_urls,
            "http_status": http_status,
            "web_server": web_server,
            "technologies": technologies,
            "frameworks": frameworks,
            "exposed_services": exposed_services,
            "endpoints": endpoints,
            "api_routes": api_routes,
            "js_files": js_files,
            "parameters": parameters,
            "misconfigurations": misconfigurations,
            "sensitive_exposures": sensitive_exposures,
            "assessment_status": assess_st,
            "methodologies_executed": ["live_host_discovery", "technology_fingerprinting", "security_headers"] if live_st == "live" else [],
            "last_assessed_at": last_assessed_at,
        }
        draft_asset["recommended_methodologies"] = select_methodologies_for_subdomain(draft_asset)
        saved = store.upsert_subdomain_asset(manifest.project_id, draft_asset, run_id=eff_rid)
        results.append(saved)

    # Sync back to p02_recon["subdomain_inventory"] for backwards compatibility with existing reports/dashboards
    p02["subdomain_inventory"] = [
        {
            "hostname": r["hostname"],
            "root_domain": r["root_domain"],
            "discovery_source": ", ".join(r.get("sources") or []),
            "resolved_addresses": r.get("resolved_ips") or [],
            "dns_records": r.get("dns_records") or {},
            "http_status": r.get("http_status") or 0,
            "live_status": r.get("live_status") or "unknown",
            "http_urls": r.get("http_urls") or [],
            "technology": ", ".join(r.get("technologies") or []),
            "technologies": r.get("technologies") or [],
            "frameworks": r.get("frameworks") or [],
            "web_server": r.get("web_server") or "",
            "endpoints_count": len(r.get("endpoints") or []),
            "api_routes_count": len(r.get("api_routes") or []),
            "js_files_count": len(r.get("js_files") or []),
            "misconfigurations": r.get("misconfigurations") or [],
            "scope_status": r["scope_status"].upper(),
            "scope_reason": r.get("scope_reason") or "",
            "assessment_status": r.get("assessment_status") or "not_assessed",
            "methodologies_executed": r.get("methodologies_executed") or [],
            "recommended_methodologies": r.get("recommended_methodologies") or [],
            "findings_summary": r.get("findings_summary") or {},
            "change_status": r.get("change_status") or "new",
            "last_assessed_at": r.get("last_assessed_at") or "",
        }
        for r in results
    ]
    store.save_dataset("p02_recon", p02)

    summary = summarize_subdomain_inventory(results)
    payload = {
        "project_id": manifest.project_id,
        "run_id": eff_rid,
        "root_domain": root_dom,
        "updated_at": utc_now(),
        "summary": summary,
        "subdomains": results,
    }
    if eff_rid and hasattr(store, "save_run_dataset"):
        store.save_run_dataset(eff_rid, "subdomain_assessment", payload)
    store.save_dataset("subdomain_assessment", payload)
    return payload


def summarize_subdomain_inventory(assets: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "total": len(assets),
        "in_scope": sum(1 for a in assets if a.get("scope_status") == "in_scope"),
        "out_of_scope": sum(1 for a in assets if a.get("scope_status") == "out_of_scope"),
        "scope_uncertain": sum(1 for a in assets if a.get("scope_status") == "scope_uncertain"),
        "live_in_scope": sum(1 for a in assets if a.get("scope_status") == "in_scope" and a.get("live_status") == "live"),
        "assessed": sum(1 for a in assets if a.get("assessment_status") in ("assessed_passive", "assessed_active")),
        "assessed_active": sum(1 for a in assets if a.get("assessment_status") == "assessed_active"),
        "new_this_run": sum(1 for a in assets if a.get("change_status") == "new"),
        "changed_this_run": sum(1 for a in assets if a.get("change_status") == "changed"),
    }


import ipaddress

_NON_HOST_FILE_EXTS = {
    "php", "js", "mjs", "cjs", "css", "html", "htm", "json", "xml", "yml", "yaml",
    "txt", "md", "log", "bak", "old", "sql", "tar", "gz", "zip", "pdf", "csv", "py", "sh",
}
_RFC1123_HOST_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9/_-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}|localhost)(?![A-Za-z0-9._-])"
)
_IPV4_TOKEN_RE = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![0-9.])")


def extract_valid_hosts_from_text(raw: str) -> list[str]:
    """
    Extract valid RFC-1123 hostnames and IPv4/IPv6 literals from raw URLs or prose target strings
    (e.g. `'world.planethoster.net (199.16.129.146)'` or `'a.example.com and subdomains b.example.com'`),
    preferring domain names ahead of parenthetical resolved IP annotations and rejecting filenames.
    """
    s = str(raw or "").strip()
    if not s:
        return []
    out_domains: list[str] = []
    out_ips: list[str] = []

    if "://" in s and " " not in s and "(" not in s:
        try:
            ph = (urllib.parse.urlparse(s).hostname or "").strip().lower().rstrip(".")
            if ph:
                try:
                    ipaddress.ip_address(ph)
                    return [ph]
                except ValueError:
                    if ph == "localhost" or ("." in ph and ph.rsplit(".", 1)[-1] not in _NON_HOST_FILE_EXTS):
                        return [ph]
        except ValueError:
            pass

    # Extract URLs embedded inside prose first
    for um in re.findall(r"https?://[^\s,;)>\]]+", s, flags=re.I):
        try:
            uh = (urllib.parse.urlparse(um).hostname or "").strip().lower().rstrip(".")
        except ValueError:
            uh = ""
        if uh:
            try:
                ipaddress.ip_address(uh)
                if uh not in out_ips:
                    out_ips.append(uh)
            except ValueError:
                if (uh == "localhost" or uh.rsplit(".", 1)[-1] not in _NON_HOST_FILE_EXTS) and uh not in out_domains:
                    out_domains.append(uh)

    for m in _RFC1123_HOST_TOKEN_RE.finditer(s):
        cand = m.group(1).lower().rstrip(".")
        tld = cand.rsplit(".", 1)[-1] if "." in cand else ""
        if cand != "localhost" and tld in _NON_HOST_FILE_EXTS:
            continue
        if cand not in out_domains:
            out_domains.append(cand)

    for im in _IPV4_TOKEN_RE.finditer(s):
        ip_cand = im.group(1)
        try:
            ipaddress.ip_address(ip_cand)
            if ip_cand not in out_ips:
                out_ips.append(ip_cand)
        except ValueError:
            continue

    # Check bare bracketed or clean IPv6 literal
    bare_h = s.split("/", 1)[0].strip()
    if bare_h.startswith("[") and "]" in bare_h:
        v6_cand = bare_h[1:bare_h.index("]")]
        try:
            ipaddress.ip_address(v6_cand)
            if v6_cand not in out_ips:
                out_ips.append(v6_cand)
        except ValueError:
            pass

    return out_domains + out_ips


def _extract_host_from_record(rec: dict[str, Any], default_host: str = "") -> str:
    for key in ("subdomain", "affected_host", "host", "affected_url", "target", "affected_asset", "surface", "url"):
        val = str(rec.get(key) or "").strip()
        if not val:
            continue
        hosts = extract_valid_hosts_from_text(val)
        if hosts:
            return hosts[0]
    fallback = extract_valid_hosts_from_text(default_host)
    return fallback[0] if fallback else default_host.lower().rstrip(".")


def reconcile_native_results_to_subdomains(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
    *,
    native_data: dict[str, Any] | None = None,
    p08: dict[str, Any] | None = None,
    run_id: str = "",
) -> dict[str, Any]:
    """
    Attribute native `strix.real` coverage entries and validated findings strictly to their
    individual target subdomains — NEVER assuming root domain testing covers subdomains.
    """
    from nexus.native_bridge import _is_verifiable_native_evidence, infer_methodology_id_for_finding

    eff_rid = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    existing = {a["hostname"]: a for a in store.get_subdomain_assets(project_id=manifest.project_id)}
    seed_host, root_dom, _ = normalize_host(manifest.seed_url or manifest.primary_domain)
    if seed_host and seed_host not in existing:
        existing[seed_host] = store.upsert_subdomain_asset(
            manifest.project_id,
            {
                "hostname": seed_host,
                "root_domain": root_dom,
                "scope_status": "in_scope",
                "scope_reason": "Primary target seed host",
                "sources": ["seed_target"],
                "live_status": "live",
                "assessment_status": "not_assessed",
            },
            run_id=eff_rid,
        )

    per_host_meths: dict[str, set[str]] = {h: set(a.get("methodologies_executed") or []) for h, a in existing.items()}
    per_host_active: dict[str, bool] = {h: a.get("assessment_status") == "assessed_active" for h, a in existing.items()}
    per_host_findings: dict[str, dict[str, int]] = {
        h: {"confirmed": 0, "likely": 0, "unverified": 0, "not_confirmed": 0, "inconclusive": 0, "false_positive": 0, "total": 0}
        for h in existing
    }

    # 1. Attribute verifiable native coverage.json entries to exact hosts
    verifiable_outcomes = {"reported", "no_issue_found", "ruled_out", "verified", "confirmed"}
    for ce in ((native_data or {}).get("entries") or []):
        if not isinstance(ce, dict):
            continue
        outcome = str(ce.get("outcome") or "").strip().lower()
        ev = str(ce.get("evidence") or "").strip()
        if outcome not in verifiable_outcomes or not _is_verifiable_native_evidence(ev, outcome):
            continue
        h = _extract_host_from_record(ce, default_host="")
        if not h or h not in existing:
            continue
        if existing[h].get("scope_status") != "in_scope":
            continue
        mid = infer_methodology_id_for_finding({"title": ce.get("risk_area", ""), "endpoint": ce.get("surface", ""), "evidence": ev})
        if mid:
            per_host_meths.setdefault(h, set()).add(mid)
        per_host_active[h] = True

    # 2. Attribute validated findings across ALL validation classes to exact hosts
    all_f = list((p08 or {}).get("all_findings") or [])
    for f in all_f:
        if not isinstance(f, dict):
            continue
        h = _extract_host_from_record(f, default_host=seed_host)
        if not h:
            continue
        if h not in existing:
            sc = classify_subdomain_scope(h, manifest)
            existing[h] = store.upsert_subdomain_asset(
                manifest.project_id,
                {
                    "hostname": h,
                    "root_domain": sc["root_domain"],
                    "scope_status": sc["scope_status"],
                    "scope_reason": sc["scope_reason"],
                    "sources": ["native_finding_host"],
                    "live_status": "live" if sc["scope_status"] == "in_scope" else "not_probed_out_of_scope",
                },
                run_id=eff_rid,
            )
            per_host_meths.setdefault(h, set())
            per_host_active.setdefault(h, False)
            per_host_findings.setdefault(h, {"confirmed": 0, "likely": 0, "unverified": 0, "not_confirmed": 0, "inconclusive": 0, "false_positive": 0, "total": 0})

        cls = str(f.get("classification") or f.get("validation_status") or "Unverified").strip().lower()
        if cls == "confirmed" and f.get("ag12_seal_verified") is False:
            cls = "awaiting_verification"
        elif cls == "confirmed" and store is not None:
            try:
                from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _sub_ag12_gate
                _sg = _sub_ag12_gate(f, store=store, project_id=manifest.project_id, run_id=eff_rid, manifest=manifest)
                if not _sg["allowed_confirmed"]:
                    cls = "awaiting_verification"
            except Exception:
                cls = "awaiting_verification"
        bucket = per_host_findings[h]
        if cls == "confirmed":
            bucket["confirmed"] += 1
        elif cls == "likely":
            bucket["likely"] += 1
        elif cls == "not confirmed":
            bucket["not_confirmed"] += 1
        elif cls == "inconclusive":
            bucket["inconclusive"] += 1
        elif cls in ("false positive", "not applicable"):
            bucket["false_positive"] += 1
        else:
            bucket["unverified"] += 1
        bucket["total"] += 1

        mid = str(f.get("methodology_id") or "").strip()
        if mid and existing[h].get("scope_status") == "in_scope":
            per_host_meths[h].add(mid)
            if cls == "confirmed":
                per_host_active[h] = True

    now = utc_now()
    updated_assets: list[dict[str, Any]] = []
    for h, base in sorted(existing.items()):
        sc = base.get("scope_status", "scope_uncertain")
        if sc == "out_of_scope":
            ast = "out_of_scope_inventory_only"
        elif sc == "scope_uncertain":
            ast = "scope_uncertain_inventory_only"
        elif per_host_active.get(h):
            ast = "assessed_active"
        elif per_host_meths.get(h):
            ast = "assessed_passive"
        else:
            ast = base.get("assessment_status") or "not_assessed"

        upd = store.upsert_subdomain_asset(
            manifest.project_id,
            {
                **base,
                "methodologies_executed": sorted(per_host_meths.get(h) or []),
                "assessment_status": ast,
                "findings_summary": per_host_findings.get(h) or {},
                "last_assessed_at": now if ast in ("assessed_passive", "assessed_active") else (base.get("last_assessed_at") or ""),
            },
            run_id=eff_rid,
        )
        updated_assets.append(upd)

    summary = summarize_subdomain_inventory(updated_assets)
    payload = {
        "project_id": manifest.project_id,
        "run_id": eff_rid,
        "root_domain": root_dom,
        "updated_at": now,
        "summary": summary,
        "subdomains": updated_assets,
    }
    if eff_rid and hasattr(store, "save_run_dataset"):
        store.save_run_dataset(eff_rid, "subdomain_assessment", payload)
    store.save_dataset("subdomain_assessment", payload)

    # Keep p02_recon["subdomain_inventory"] in exact sync
    p02 = store.load_dataset("p02_recon", {}) or {}
    p02["subdomain_inventory"] = [
        {
            "hostname": r["hostname"],
            "root_domain": r["root_domain"],
            "discovery_source": ", ".join(r.get("sources") or []),
            "resolved_addresses": r.get("resolved_ips") or [],
            "dns_records": r.get("dns_records") or {},
            "http_status": r.get("http_status") or 0,
            "live_status": r.get("live_status") or "unknown",
            "http_urls": r.get("http_urls") or [],
            "technology": ", ".join(r.get("technologies") or []),
            "technologies": r.get("technologies") or [],
            "frameworks": r.get("frameworks") or [],
            "web_server": r.get("web_server") or "",
            "endpoints_count": len(r.get("endpoints") or []),
            "api_routes_count": len(r.get("api_routes") or []),
            "js_files_count": len(r.get("js_files") or []),
            "misconfigurations": r.get("misconfigurations") or [],
            "scope_status": r["scope_status"].upper(),
            "scope_reason": r.get("scope_reason") or "",
            "assessment_status": r.get("assessment_status") or "not_assessed",
            "methodologies_executed": r.get("methodologies_executed") or [],
            "recommended_methodologies": r.get("recommended_methodologies") or [],
            "findings_summary": r.get("findings_summary") or {},
            "change_status": r.get("change_status") or "new",
            "last_assessed_at": r.get("last_assessed_at") or "",
        }
        for r in updated_assets
    ]
    store.save_dataset("p02_recon", p02)
    return payload
