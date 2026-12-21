#!/usr/bin/env python3
"""
STRIX — Defensive Identity Configuration & Transactional Workflow Posture Handlers.

Strictly read-only / configuration & schema auditing handlers:
  1. audit_mfa_configuration              (mfa_configuration)
  2. audit_sso_configuration              (sso_configuration)
  3. audit_coupon_discount_logic          (coupon_discount_logic)
  4. audit_duplicate_transaction_handling (duplicate_transaction_handling)
  5. audit_race_condition_controls        (race_condition_assessment)
"""

from __future__ import annotations

import json
import re
from typing import Any

from nexus.handlers_network_recon import _archive, _emit_candidate_finding, _guard, _http_get


def _collect_endpoints(core: Any) -> list[dict[str, Any]]:
    p04 = core.store.load_dataset("p04_endpoints", {}) or {}
    eps = list(p04.get("endpoints") or [])
    app_model = core.store.load_dataset("nexus_app_architecture", {}) or {}
    for es in (app_model.get("endpoint_semantics") or []):
        eps.append({"path": es.get("path", "/"), "method": es.get("method", "GET"), "status": es.get("observed_status", 0)})
    return eps


def build_auth_bizlogic_handlers(core: Any, state_ctx: dict[str, Any]) -> dict[str, Any]:
    """Return all 5 defensive identity configuration & business-workflow posture handlers."""

    def h_mfa_configuration(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        eps = _collect_endpoints(core)
        mfa_eps = [
            e for e in eps
            if any(k in str(e.get("path") or "").lower() for k in ("mfa", "2fa", "totp", "otp", "webauthn", "passkey", "verify"))
        ]
        root = _http_get(core.manifest.seed_url)
        body_low = (root.get("body") or "").lower()
        hdrs = root.get("headers") or {}
        mfa_signals = [k for k in ("webauthn", "totp", "authenticator", "two-factor", "2fa", "mfa", "otp") if k in body_low]
        rate_limit_hdrs = {k: v for k, v in hdrs.items() if "ratelimit" in k or k == "retry-after"}
        auth_cov = core.store.load_dataset("nexus_auth_coverage", {}) or {}

        res = {
            "methodology_id": "mfa_configuration",
            "mfa_endpoints_discovered": [e.get("path") for e in mfa_eps][:20],
            "mfa_ui_signals": mfa_signals,
            "rate_limit_headers": rate_limit_hdrs,
            "configured_identities_count": len(auth_cov.get("identities") or []),
            "interactive_enrollment_note": "Interactive MFA enrollment/verification requires authorized operator test accounts; read-only posture audited.",
        }
        ev_id = _archive(core, state_ctx, "AG-07", "P04", core.manifest.seed_url, "mfa_posture_audit", f"MFA configuration audit: {len(mfa_eps)} endpoint(s), {len(mfa_signals)} signal(s)", res)
        return {"summary": f"MFA configuration audit inspected {len(mfa_eps)} endpoint(s) & {len(mfa_signals)} signal(s)", "items": len(mfa_eps) + len(mfa_signals), "evidence_id": ev_id}

    def h_sso_configuration(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        base = core.manifest.seed_url.rstrip("/")
        discovered_meta: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []

        for path in ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server", "/saml/metadata"):
            r = _http_get(f"{base}{path}")
            if not r.get("ok") or r.get("status") != 200:
                continue
            body = (r.get("body") or "").strip()
            if path.endswith("metadata") and ("EntityDescriptor" in body or "<md:" in body):
                discovered_meta.append({"path": path, "protocol": "SAML", "length": len(body)})
            elif body.startswith("{"):
                try:
                    doc = json.loads(body)
                    pkce = doc.get("code_challenge_methods_supported") or []
                    resp_types = doc.get("response_types_supported") or []
                    issuer = str(doc.get("issuer") or "")
                    discovered_meta.append({
                        "path": path,
                        "protocol": "OIDC/OAuth2",
                        "issuer": issuer,
                        "pkce_methods": pkce,
                        "response_types": resp_types,
                    })
                    if "S256" not in pkce:
                        findings.append({"issue": "pkce_s256_not_advertised", "path": path})
                    if any("token" in str(rt).split() for rt in resp_types):
                        findings.append({"issue": "legacy_implicit_token_flow_advertised", "path": path})
                    if issuer.startswith("http://") and not issuer.startswith("http://127.0.0.1"):
                        findings.append({"issue": "non_https_issuer", "path": path, "issuer": issuer})
                except Exception:
                    pass

        res = {"methodology_id": "sso_configuration", "metadata_endpoints_found": discovered_meta, "configuration_findings": findings}
        ev_id = _archive(core, state_ctx, "AG-07", "P04", core.manifest.seed_url, "oidc_saml_config_audit", f"SSO discovery audit: {len(discovered_meta)} metadata doc(s), {len(findings)} finding(s)", res)
        cands = 0
        for cf in findings[:3]:
            _emit_candidate_finding(
                core,
                methodology_id="sso_configuration",
                finding_class="oidc_config",
                title=f"OIDC/OAuth Discovery Misconfiguration ({cf['issue']})",
                severity="medium",
                cwe="CWE-346",
                endpoint=cf.get("path", "/.well-known/openid-configuration"),
                tool_used="oidc_saml_config_audit",
                evidence_id=ev_id,
                evidence_excerpt=json.dumps(cf),
                remediation="Require Authorization Code flow with PKCE S256, disable legacy implicit token flow, and enforce HTTPS issuers.",
            )
            cands += 1
        return {"summary": f"SSO/OIDC/SAML configuration audit found {len(discovered_meta)} metadata endpoint(s) & {len(findings)} config note(s)", "items": len(discovered_meta) + len(findings), "candidates": cands, "evidence_id": ev_id}

    def h_coupon_discount_logic(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        eps = _collect_endpoints(core)
        disc_inv = core.store.load_dataset("nexus_discovery_inventory", {}) or {}
        promo_eps = [
            e.get("path") for e in eps
            if any(k in str(e.get("path") or "").lower() for k in ("coupon", "promo", "discount", "voucher", "checkout", "cart", "pricing"))
        ]
        promo_params = [
            p.get("name") for p in (disc_inv.get("parameter_inventory") or [])
            if any(k in str(p.get("name") or "").lower() for k in ("coupon", "promo", "discount", "price", "amount", "total", "percent"))
        ]
        res = {
            "methodology_id": "coupon_discount_logic",
            "promo_endpoints": sorted(set(promo_eps))[:25],
            "client_controlled_pricing_params": sorted(set(promo_params))[:25],
            "recommended_controls": [
                "Recompute all totals and discount caps strictly server-side from authoritative catalog records.",
                "Enforce single-use coupon atomic redemption and mutual-exclusion stacking policies.",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-09", "P04", core.manifest.seed_url, "workflow_pricing_audit", f"Coupon/discount logic review: {len(promo_eps)} endpoint(s), {len(promo_params)} pricing param(s)", res)
        return {"summary": f"Coupon/discount workflow review mapped {len(promo_eps)} endpoint(s) & {len(promo_params)} param(s)", "items": len(promo_eps) + len(promo_params), "evidence_id": ev_id}

    def h_duplicate_transaction(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        eps = _collect_endpoints(core)
        tx_eps = [
            e.get("path") for e in eps
            if any(k in str(e.get("path") or "").lower() for k in ("pay", "order", "transfer", "checkout", "purchase", "submit", "redeem", "withdraw"))
        ]
        root = _http_get(core.manifest.seed_url)
        hdrs = root.get("headers") or {}
        no_store = "no-store" in str(hdrs.get("cache-control") or "").lower()
        res = {
            "methodology_id": "duplicate_transaction_handling",
            "transactional_endpoints": sorted(set(tx_eps))[:25],
            "cache_control_no_store_on_root": no_store,
            "idempotency_header_guidance": "Require client-supplied Idempotency-Key with server-side unique constraint + atomic lock.",
        }
        ev_id = _archive(core, state_ctx, "AG-09", "P04", core.manifest.seed_url, "idempotency_posture_audit", f"Duplicate transaction review: {len(tx_eps)} transactional endpoint(s), no_store={no_store}", res)
        return {"summary": f"Duplicate transaction handling review inspected {len(tx_eps)} transactional surface(s)", "items": len(tx_eps), "evidence_id": ev_id}

    def h_race_condition_controls(task: dict[str, Any], bus: Any) -> dict[str, Any]:
        ok, why = _guard(core, core.manifest.seed_url)
        if not ok:
            return {"status": "blocked", "summary": why}
        eps = _collect_endpoints(core)
        stateful_eps = [
            e.get("path") for e in eps
            if any(k in str(e.get("path") or "").lower() for k in ("balance", "credit", "quota", "redeem", "transfer", "order", "invite", "vote", "claim"))
        ]
        root = _http_get(core.manifest.seed_url)
        hdrs = root.get("headers") or {}
        has_etag = "etag" in hdrs
        has_ratelimit = any("ratelimit" in k or k == "retry-after" for k in hdrs)
        res = {
            "methodology_id": "race_condition_assessment",
            "stateful_endpoints": sorted(set(stateful_eps))[:25],
            "optimistic_locking_etag_observed": has_etag,
            "rate_limit_headers_observed": has_ratelimit,
            "recommended_controls": [
                "Use database row-level locking (SELECT ... FOR UPDATE) or optimistic concurrency tokens (ETag/If-Match/version).",
                "Enforce idempotency keys on all single-use quota/balance/redemption transitions.",
            ],
        }
        ev_id = _archive(core, state_ctx, "AG-09", "P04", core.manifest.seed_url, "concurrency_control_audit", f"Race-condition control review: {len(stateful_eps)} stateful endpoint(s), etag={has_etag}, ratelimit={has_ratelimit}", res)
        return {"summary": f"Concurrency & optimistic-locking audit mapped {len(stateful_eps)} stateful surface(s) (etag={has_etag})", "items": len(stateful_eps), "evidence_id": ev_id}

    return {
        "audit_mfa_configuration": h_mfa_configuration,
        "audit_sso_configuration": h_sso_configuration,
        "audit_coupon_discount_logic": h_coupon_discount_logic,
        "audit_duplicate_transaction_handling": h_duplicate_transaction,
        "audit_race_condition_controls": h_race_condition_controls,
    }
