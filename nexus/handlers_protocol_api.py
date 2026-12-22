#!/usr/bin/env python3
"""
STRIX — Defensive Protocol, API Schema & Caching Posture Handlers.

Strictly read-only header, transport, and API schema configuration auditors:
  1. audit_websocket_security         (websocket_security)
  2. audit_graphql_complexity         (graphql_query_complexity)
  3. audit_xml_security_posture       (xml_security_assessment)
  4. audit_xxe_controls               (xxe_detection)
  5. audit_http_smuggling_posture     (http_request_smuggling)
  6. audit_cache_poisoning_posture    (cache_poisoning_assessment)
"""

from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from nexus.handlers_network_recon import _archive, _emit_candidate_finding, _guard, _http_get


def _http_post_json(url: str, body_dict: dict[str, Any], timeout: int = 5) -> dict[str, Any]:
    data = json.dumps(body_dict).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"User-Agent": "STRIX-Defensive-Audit/2.0", "Content-Type": "application/json"},
        method="POST",
    )
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            txt = resp.read(32768).decode("utf-8", errors="ignore")
            return {"ok": True, "status": int(resp.status), "body": txt}
    except urllib.error.HTTPError as he:
        txt = he.read(16384).decode("utf-8", errors="ignore") if hasattr(he, "read") else ""
        return {"ok": True, "status": int(he.code), "body": txt}
    except Exception as exc:
        return {"ok": False, "status": 0, "body": "", "error": str(exc)[:140]}


def build_protocol_api_handlers(core: Any, state_ctx: dict[str, Any]) -> dict[str, Any]:
    """Return all 6 defensive protocol, API schema & HTTP caching posture handlers."""

    def h_websocket(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        from nexus.handlers_client_supply import _fetch_client_corpus
        corpus_items = _fetch_client_corpus(core)
        p04 = core.store.load_dataset("p04_endpoints", {}) or {}
        corpus = "\n".join(it.get("content", "") for it in corpus_items) + "\n" + json.dumps(p04.get("endpoints") or [])
        ws_urls = sorted(set(re.findall(r"wss?://[A-Za-z0-9._:/-]+", corpus, re.I)))
        cleartext = [u for u in ws_urls if u.lower().startswith("ws://")]
        res = {
            "methodology_id": "websocket_security",
            "websocket_endpoints": ws_urls[:25],
            "cleartext_ws_endpoints": cleartext,
            "recommended_controls": [
                "Require wss:// (TLS) for all WebSocket channels.",
                "Strictly validate Origin headers and session tokens during the WebSocket handshake.",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-06", "P04", core.manifest.seed_url, "websocket_posture_audit", f"WebSocket audit: {len(ws_urls)} endpoint(s), {len(cleartext)} cleartext ws://", res)
        cands = 0
        if cleartext:
            _emit_candidate_finding(
                core,
                methodology_id="websocket_security",
                finding_class="ws_cleartext",
                title=f"Cleartext WebSocket Endpoint Detected ({cleartext[0]})",
                severity="medium",
                cwe="CWE-319",
                endpoint=urllib.parse.urlparse(cleartext[0]).path or "/ws",
                tool_used="websocket_posture_audit",
                evidence_id=ev_id,
                evidence_excerpt=f"Cleartext ws:// reference(s): {cleartext[:5]}",
                remediation="Upgrade WebSocket transport to wss:// (TLS) and enforce strict Origin & session token validation.",
            )
            cands = 1
        return {"summary": f"WebSocket transport audit discovered {len(ws_urls)} endpoint(s) ({len(cleartext)} cleartext)", "items": len(ws_urls), "candidates": cands, "evidence_id": ev_id}

    def h_graphql_complexity(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        base = core.manifest.seed_url.rstrip("/")
        gql_results: list[dict[str, Any]] = []
        for path in ("/graphql", "/api/graphql", "/v1/graphql"):
            u = f"{base}{path}"
            r = _http_post_json(u, {"query": "{ __typename }"})
            if r.get("ok") and r.get("status") == 200 and '"data"' in r.get("body", ""):
                r_intro = _http_post_json(u, {"query": "{ __schema { queryType { name } } }"})
                intro_enabled = r_intro.get("status") == 200 and "__schema" in r_intro.get("body", "")
                r_alias = _http_post_json(u, {"query": "{ a1: __typename a2: __typename a3: __typename }"})
                alias_allowed = r_alias.get("status") == 200 and '"a3"' in r_alias.get("body", "")
                gql_results.append({"endpoint": path, "active": True, "introspection_enabled": intro_enabled, "aliased_queries_allowed": alias_allowed})

        res = {
            "methodology_id": "graphql_query_complexity",
            "graphql_endpoints": gql_results,
            "recommended_controls": [
                "Disable GraphQL introspection in production environments.",
                "Enforce query depth caps, alias limits, and persisted queries.",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-06", "P04", core.manifest.seed_url, "graphql_schema_audit", f"GraphQL complexity & introspection audit: {len(gql_results)} active endpoint(s)", res)
        cands = 0
        for g in gql_results:
            if g.get("introspection_enabled"):
                _emit_candidate_finding(
                    core,
                    methodology_id="graphql_query_complexity",
                    finding_class="graphql_introspection",
                    title=f"GraphQL Schema Introspection Enabled ({g['endpoint']})",
                    severity="low",
                    cwe="CWE-200",
                    endpoint=g["endpoint"],
                    method="POST",
                    tool_used="graphql_schema_audit",
                    evidence_id=ev_id,
                    evidence_excerpt=f"POST {g['endpoint']} returned __schema queryType metadata (aliases_allowed={g.get('aliased_queries_allowed')})",
                    remediation="Disable GraphQL introspection in production and enforce query depth/alias complexity budgets.",
                )
                cands += 1
        return {"summary": f"GraphQL complexity & schema audit inspected {len(gql_results)} active endpoint(s)", "items": len(gql_results), "candidates": cands, "evidence_id": ev_id}

    def h_xml_posture(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        p04 = core.store.load_dataset("p04_endpoints", {}) or {}
        xml_eps = [
            e.get("path") for e in (p04.get("endpoints") or [])
            if any(k in str(e.get("path") or "").lower() for k in ("xml", "soap", "saml", "rss", "atom", "svg", "wsdl"))
        ]
        root = _http_get(core.manifest.seed_url)
        ct = (root.get("headers") or {}).get("content-type", "")
        res = {
            "methodology_id": "xml_security_assessment",
            "root_content_type": ct,
            "xml_related_endpoints": sorted(set(xml_eps))[:25],
            "recommended_controls": [
                "Enforce strict Content-Type allowlists (reject unexpected application/xml with HTTP 415).",
                "Validate XML inputs against strict XSD schemas and disable verbose parser error messages.",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-06", "P04", core.manifest.seed_url, "xml_posture_audit", f"XML surface & Content-Type audit: {len(xml_eps)} XML-related endpoint(s)", res)
        return {"summary": f"XML security posture audit mapped {len(xml_eps)} XML surface(s) (root Content-Type: {ct or 'none'})", "items": len(xml_eps), "evidence_id": ev_id}

    def h_xml_entity_controls(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        p04 = core.store.load_dataset("p04_endpoints", {}) or {}
        xml_eps = [
            e.get("path") for e in (p04.get("endpoints") or [])
            if any(k in str(e.get("path") or "").lower() for k in ("xml", "soap", "saml", "svg", "import", "upload", "feed"))
        ]
        res = {
            "methodology_id": "xxe_detection",
            "xml_parser_surfaces": sorted(set(xml_eps))[:25],
            "defensive_hardening_checklist": [
                "Configure XML parsers with disallow-doctype-decl=true and external-general-entities=false.",
                "Use defusedxml (Python) or secure DocumentBuilderFactory defaults (Java).",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-11", "P04", core.manifest.seed_url, "xml_parser_hardening_audit", f"XML parser entity-hardening surface audit: {len(xml_eps)} candidate surface(s)", res)
        return {"summary": f"XML entity-control review mapped {len(xml_eps)} parser surface(s) and defensive hardening criteria", "items": len(xml_eps), "evidence_id": ev_id}

    def h_http_framing_posture(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        root = _http_get(core.manifest.seed_url)
        hdrs = root.get("headers") or {}
        proxy_headers = {
            k: hdrs[k]
            for k in ("server", "via", "connection", "keep-alive", "transfer-encoding", "alt-svc", "x-forwarded-proto")
            if k in hdrs
        }
        multi_hop = bool("via" in hdrs or "x-cache" in hdrs or "cf-ray" in hdrs)
        res = {
            "methodology_id": "http_request_smuggling",
            "http_status": root["status"],
            "proxy_and_framing_headers": proxy_headers,
            "multi_hop_proxy_detected": multi_hop,
            "recommended_controls": [
                "Use HTTP/2 end-to-end or normalize HTTP/1.1 framing strictly at reverse proxies.",
                "Reject ambiguous Content-Length / Transfer-Encoding combinations with HTTP 400.",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-10", "P05", core.manifest.seed_url, "http_framing_posture", f"HTTP framing & proxy-chain posture audited (multi_hop={multi_hop}, headers={len(proxy_headers)})", res)
        return {"summary": f"HTTP framing & proxy posture audited ({len(proxy_headers)} header(s), multi_hop={multi_hop})", "items": len(proxy_headers), "evidence_id": ev_id}

    def h_cache_header_posture(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        root = _http_get(core.manifest.seed_url)
        hdrs = root.get("headers") or {}
        cache_hdrs = {
            k: hdrs[k]
            for k in ("cache-control", "vary", "age", "etag", "pragma", "expires", "x-cache", "cf-cache-status", "surrogate-control")
            if k in hdrs
        }
        has_vary = "vary" in hdrs
        is_cached = any(k in hdrs for k in ("age", "x-cache", "cf-cache-status")) or "public" in str(hdrs.get("cache-control") or "").lower()
        res = {
            "methodology_id": "cache_poisoning_assessment",
            "cache_headers": cache_hdrs,
            "shared_cache_indicators": is_cached,
            "vary_header_present": has_vary,
            "recommended_controls": [
                "Include all response-affecting headers in Vary or strip untrusted forwarding headers at the edge.",
                "Set Cache-Control: no-store on personalized or authenticated responses.",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-10", "P05", core.manifest.seed_url, "cache_header_audit", f"HTTP cache-header posture audited: {len(cache_hdrs)} header(s), vary={has_vary}, cached={is_cached}", res)
        return {"summary": f"Cache-control & Vary posture audited ({len(cache_hdrs)} cache header(s), vary={has_vary})", "items": len(cache_hdrs), "evidence_id": ev_id}

    return {
        "audit_websocket_security": h_websocket,
        "audit_graphql_complexity": h_graphql_complexity,
        "audit_xml_security_posture": h_xml_posture,
        "audit_xxe_controls": h_xml_entity_controls,
        "audit_http_smuggling_posture": h_http_framing_posture,
        "audit_cache_poisoning_posture": h_cache_header_posture,
    }
