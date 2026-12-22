#!/usr/bin/env python3
"""
STRIX — Master Intelligence Engine (`nexus/intelligence_engine.py`).

Upgrades application understanding, 10-state finding lifecycle, 7-dimension validation,
8-rule false-positive reduction, evidence-based CVSS v3.1/VRT severity calibration,
cross-run intelligence memory diffing, MCP/VRT knowledge attribution, and Control Center
intelligence visibility — strictly preserving the Native-First architecture where
`$STRIX_CTF_HOME/bin/strix.real` remains the sole authoritative execution engine.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from enterprise.safety import ScopeManifest, is_in_scope, redact_sensitive
from enterprise.state import AssessmentStateStore, utc_now

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
MCP_TELEMETRY_LOG = STRIX_HOME / "logs" / "mcp_telemetry.jsonl"

# ==============================================================================
# 1. CANONICAL 10-STATE FINDING LIFECYCLE
# ==============================================================================

FINDING_LIFECYCLE_STATES_10: tuple[str, ...] = (
    "DISCOVERED",
    "CANDIDATE",
    "UNVERIFIED",
    "VALIDATING",
    "LIKELY",
    "CONFIRMED",
    "NOT_CONFIRMED",
    "INCONCLUSIVE",
    "DUPLICATE",
    "OUT_OF_SCOPE",
)

# Severity rank for deterministic anti-inflation caps
_SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SEV_NAMES = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}


def _cap_severity(sev: str, max_sev: str) -> tuple[str, bool]:
    s = str(sev or "info").lower().strip()
    if s not in _SEV_ORDER:
        s = "info"
    m = max_sev.lower().strip()
    if _SEV_ORDER[s] > _SEV_ORDER[m]:
        return m, True
    return s, False


# ==============================================================================
# 2. 8-RULE INTELLIGENT FALSE-POSITIVE REDUCTION ENGINE
# ==============================================================================

def analyze_false_positive_patterns(finding: dict[str, Any]) -> dict[str, Any]:
    """
    Evaluate 8 concrete bug-bounty false-positive and severity-inflation traps.
    Never silently discards findings — returns explainable flags, cap recommendations,
    and downgrade reasons so findings stay transparently visible in the register.
    """
    title = str(finding.get("title") or "")
    desc = str(finding.get("description") or "")
    evidence = str(finding.get("evidence") or finding.get("poc_description") or "")
    poc = str(finding.get("poc_script_code") or "")
    sev = str(finding.get("severity") or "info").lower()
    ep = str(finding.get("endpoint") or "/")
    blob = f"{title} {desc} {evidence}".lower()
    ev_low = f"{evidence} {poc}".lower()

    triggers: list[dict[str, str]] = []
    max_sev_cap: str | None = None
    block_confirm = False

    # Rule 1: Reflected string is not automatically XSS
    if any(k in title.lower() for k in ("xss", "cross-site scripting")):
        if ("reflect" in blob or "echoed" in blob) and not any(
            k in ev_low for k in ("unencoded", "executable", "script context", "dom sink", "alert(", "onerror=", "verified xss", "live_verified", "repro_runs_passed")
        ) and not finding.get("live_verified"):
            triggers.append({
                "rule": "reflected_string_not_xss",
                "action": "demote_to_unverified",
                "reason": "Input reflection alone without verified unencoded executable HTML/JS context is not confirmed XSS.",
            })
            block_confirm = True

    # Rule 2: Exposed API endpoint is not automatically an authorization vulnerability
    if any(k in title.lower() for k in ("bola", "idor", "bfla", "authorization", "access control")):
        if not any(
            k in ev_low for k in ("user_b", "different user", "other account", "admin", "cross-account", "dual-account", "unauthorized mutation", "private record", "role boundary", "owner")
        ) and any(k in blob for k in ("endpoint exists", "discovered api", "exposed api", "public api", "200 ok")):
            triggers.append({
                "rule": "exposed_api_not_authz",
                "action": "demote_to_unverified",
                "reason": "An accessible API endpoint alone does not prove broken object/function authorization without role or ownership boundary proof.",
            })
            block_confirm = True

    # Rule 3: HTTP 200 OK alone does not prove broken access control (incl. SPA Soft-200)
    # Scoped strictly away from HTML-native vulnerability classes (XSS, SSTI, CSRF, CSP/headers, cookies, clickjacking, open redirect)
    _is_html_native_cls = bool(re.search(
        r"\b(xss|cross[- ]site scripting|ssti|template injection|html injection|csrf|"
        r"clickjacking|frame[- ]ancestors|x-frame-options|content-security-policy|csp|"
        r"security header|cookie|open redirect|dom[- ]based|postmessage|localstorage|"
        r"cwe-79|cwe-352|cwe-1021)\b",
        f"{title} {finding.get('finding_class') or ''} {finding.get('cwe') or ''}",
        re.I,
    ))
    if (not _is_html_native_cls) and ("200 ok" in blob or "http 200" in blob) and any(
        k in blob for k in ("index.html", "<!doctype html", "text/html", "spa fallback", "empty response", "status 200 only")
    ) and not any(k in ev_low for k in ("canary differential", "strix-canary-404", "confirmed backend", "json record", "private data")):
        triggers.append({
            "rule": "http_200_not_broken_acl",
            "action": "demote_to_not_confirmed",
            "reason": "HTTP 200 OK (especially SPA HTML shell or unverified status-only check) does not prove access control bypass.",
        })
        block_confirm = True

    # Rule 4: Missing security header is NEVER critical or high
    if any(k in title.lower() for k in ("missing header", "security header", "strict-transport-security", "hsts", "x-frame-options", "x-content-type-options", "content-security-policy", "referrer-policy", "permissions-policy")):
        if sev in ("critical", "high", "medium"):
            triggers.append({
                "rule": "missing_header_not_critical",
                "action": "cap_severity_low",
                "reason": "Missing defense-in-depth HTTP headers without a chained exploit are capped at Low/Info severity.",
            })
            max_sev_cap = "low"

    # Rule 5: JWT configuration observation does not automatically prove authentication bypass
    if "jwt" in title.lower():
        _has_verified_auth_bypass_ctx = (
            str(finding.get("auth_classification") or "") == "AUTH_BYPASS_CONFIRMED"
            and bool((finding.get("auth_context_model") or {}).get("anonymous_baseline", {}).get("observed_401_403")
                     or int((finding.get("auth_context_model") or {}).get("anonymous_baseline", {}).get("status") or 0) in (401, 403))
        )
        if any(k in title.lower() for k in ("auth bypass", "authentication bypass", "account takeover")) and not _has_verified_auth_bypass_ctx and not any(
            k in ev_low for k in ("accepted forged", "authenticated as", "accessed protected", "verified bypass", "role=admin accepted")
        ):
            triggers.append({
                "rule": "jwt_config_not_auth_bypass",
                "action": "demote_to_likely_cap_medium",
                "reason": "Observing a JWT header/claim configuration weakness does not alone prove authentication bypass without verified unauthorized token acceptance.",
            })
            block_confirm = True
            max_sev_cap = "medium"

    # Rule 6: Exposed JavaScript file / public client key is not automatically a secret leak
    if any(k in title.lower() for k in ("secret", "api key", "credential", "leak")) and (
        any(k in blob for k in ("pk_live_", "pk_test_", "recaptcha", "public firebase", "analytics key", "publishable key"))
        or (ep.endswith(".js") and "bundle" in blob and not any(k in ev_low for k in ("sk_live_", "akia", "private_key", "ghp_", "bearer ", "secret_key")))
    ):
        triggers.append({
            "rule": "exposed_js_not_secret_leak",
            "action": "demote_to_not_confirmed",
            "reason": "Public client-side JavaScript bundles or publishable browser keys are expected public assets, not leaked private secrets.",
        })
        block_confirm = True

    # Rule 7: Generic server error (HTTP 500) is not automatically SQL injection
    if any(k in title.lower() for k in ("sql injection", "sqli")):
        if any(k in blob for k in ("500 internal server error", "http 500", "server error")) and not any(
            k in ev_low for k in ("sql syntax", "sqlite", "postgres", "mysql", "ora-", "mssql", "boolean differential", "time differential", "repro_runs_passed", "verified sqli")
        ) and not finding.get("live_verified"):
            triggers.append({
                "rule": "server_error_not_sqli",
                "action": "demote_to_inconclusive",
                "reason": "A generic HTTP 500 error without database parser/behavioral differential evidence does not confirm SQL injection.",
            })
            block_confirm = True

    # Rule 8: Live subdomain alone is not a vulnerability
    if any(k in title.lower() for k in ("live subdomain", "subdomain discovered", "active host", "subdomain reachable")) and not any(
        k in blob for k in ("takeover", "dangling cname", "unauthenticated admin", "sensitive exposure", "misconfig")
    ):
        triggers.append({
            "rule": "live_subdomain_not_vulnerable",
            "action": "demote_to_not_confirmed_info",
            "reason": "A reachable/live subdomain is an attack-surface inventory item, not a security vulnerability by itself.",
        })
        block_confirm = True
        max_sev_cap = "info"

    # Rule 9 (Bonus Guard): Knowledge-base / scanner-only alert without execution evidence
    src_low = str(finding.get("source") or finding.get("tool_used") or "").lower()
    if any(k in src_low for k in ("kb_lookup", "mcp_kb", "scanner_alert_only", "keyword_match")) and not finding.get("live_verified"):
        triggers.append({
            "rule": "scanner_or_kb_only_not_confirmed",
            "action": "demote_to_candidate",
            "reason": "Knowledge-base matches or unverified scanner alerts cannot confirm a vulnerability without reproducible evidence.",
        })
        block_confirm = True

    return {
        "fp_triggered": len(triggers) > 0,
        "block_confirmation": block_confirm,
        "max_severity_cap": max_sev_cap,
        "triggers": triggers,
        "summary": "; ".join(f"[{t['rule']}] {t['reason']}" for t in triggers) if triggers else "No false-positive patterns detected.",
    }


# ==============================================================================
# 3. EVIDENCE-BASED BUG BOUNTY SEVERITY & CVSS v3.1 CALIBRATION
# ==============================================================================

_CLASS_CVSS_BASE: dict[str, tuple[str, float, str, str, str]] = {
    # class: (cwe, base_score, vector, default_sev, required_privs)
    "authz_dual": ("CWE-639", 7.5, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", "high", "Authenticated standard user"),
    "bola_idor": ("CWE-639", 7.5, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", "high", "Authenticated standard user"),
    "bfla_assessment": ("CWE-285", 8.1, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "high", "Low-privileged or unauthenticated user"),
    "jwt_config": ("CWE-347", 6.5, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N", "medium", "None (token configuration weakness)"),
    "oidc_config": ("CWE-346", 5.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", "medium", "None (user interaction required)"),
    "cors": ("CWE-942", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "medium", "None (victim authenticated session + UI)"),
    "ws_cleartext": ("CWE-319", 5.3, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "medium", "Network path / MitM position"),
    "graphql_introspection": ("CWE-200", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "low", "None"),
    "sourcemap_exposure": ("CWE-540", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "low", "None"),
    "openapi_exposure": ("CWE-200", 3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "low", "None"),
    "dev_manifest": ("CWE-200", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "low", "None"),
    "sri_missing": ("CWE-353", 3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", "low", "Compromised third-party CDN"),
    "header": ("CWE-693", 3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", "low", "None"),
    "cookie": ("CWE-614", 4.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", "low", "None (victim interaction)"),
    "js_storage_postmessage": ("CWE-922", 4.3, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", "low", "Requires XSS or malicious frame"),
}


def calibrate_bug_bounty_severity(
    finding: dict[str, Any],
    *,
    lifecycle_state_10: str,
    fp_analysis: dict[str, Any],
) -> dict[str, Any]:
    """
    Calibrate severity, CVSS v3.1 score/vector, CWE, and Bugcrowd VRT strictly from
    observed impact, exploitability, privileges, and validation state — NEVER inflating severity.
    """
    orig_sev = str(finding.get("severity") or "info").lower()
    if orig_sev not in _SEV_ORDER:
        orig_sev = "info"
    fcls = str(finding.get("finding_class") or "").lower()
    title_low = str(finding.get("title") or "").lower()

    base = _CLASS_CVSS_BASE.get(fcls)
    if not base:
        if "header" in title_low:
            base = _CLASS_CVSS_BASE["header"]
        elif "cookie" in title_low:
            base = _CLASS_CVSS_BASE["cookie"]
        elif "cors" in title_low:
            base = _CLASS_CVSS_BASE["cors"]
        elif "jwt" in title_low:
            base = _CLASS_CVSS_BASE["jwt_config"]
        elif "sourcemap" in title_low:
            base = _CLASS_CVSS_BASE["sourcemap_exposure"]
        elif "openapi" in title_low:
            base = _CLASS_CVSS_BASE["openapi_exposure"]
        elif "graphql" in title_low:
            base = _CLASS_CVSS_BASE["graphql_introspection"]

    cwe = str(finding.get("cwe") or (base[0] if base else "CWE-200"))
    cvss_score = float(finding.get("cvss_score") or (base[1] if base else 3.1))
    cvss_vec = str(finding.get("cvss_vector") or (base[2] if base else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"))
    req_privs = str(finding.get("required_privileges") or (base[4] if base else "None / Context-dependent"))

    eff_sev = orig_sev
    reasons: list[str] = []

    # 1. Apply FP-rule severity cap if triggered
    if fp_analysis.get("max_severity_cap"):
        eff_sev, capped = _cap_severity(eff_sev, fp_analysis["max_severity_cap"])
        if capped:
            reasons.append(f"Capped from {orig_sev.upper()} to {eff_sev.upper()} by FP/impact policy.")

    # 2. Anti-inflation guard: unconfirmed / theoretical findings NEVER receive Critical or High!
    if lifecycle_state_10 != "CONFIRMED":
        eff_sev, capped = _cap_severity(eff_sev, "medium" if lifecycle_state_10 == "LIKELY" else "low")
        if capped:
            reasons.append(f"Unconfirmed state ({lifecycle_state_10}) cannot be rated above {eff_sev.upper()}.")
        cvss_score = min(cvss_score, 5.9 if lifecycle_state_10 == "LIKELY" else 3.9)

    # 3. Info/config-only classes capped at Low unless confirmed high-impact authz/token bypass
    if fcls in ("header", "sri_missing", "openapi_exposure", "sourcemap_exposure", "dev_manifest", "graphql_introspection"):
        eff_sev, capped = _cap_severity(eff_sev, "low")
        if capped:
            reasons.append(f"Informational/hardening class '{fcls}' capped at LOW.")
        cvss_score = min(cvss_score, 3.9)

    # 4. Bugcrowd VRT lookup (never promotes confirmation; purely classification/triage aid)
    vrt_match: dict[str, Any] | None = None
    try:
        import bounty_memory as _bm
        hits = _bm.lookup_vrt(str(finding.get("title") or "") + " " + cwe)[:1]
        if hits:
            vrt_match = hits[0]
    except Exception:
        vrt_match = None

    return {
        "original_severity": orig_sev,
        "calibrated_severity": eff_sev,
        "severity_calibrated": eff_sev != orig_sev,
        "calibration_reason": "; ".join(reasons) if reasons else "Severity aligned with verified impact and CVSS v3.1.",
        "cwe": cwe,
        "cvss_v31_score": round(cvss_score, 1),
        "cvss_v31_vector": cvss_vec,
        "required_privileges": req_privs,
        "vrt_match": vrt_match,
    }


# ==============================================================================
# 4. 7-DIMENSION VALIDATION EVALUATOR & 10-STATE LIFECYCLE CLASSIFIER
# ==============================================================================

def compute_finding_dedup_key(
    finding: dict[str, Any],
    *,
    default_host: str = "",
) -> str:
    """
    Compute a stable, canonical finding deduplication key incorporating:
      - finding_class
      - normalized host / subdomain
      - HTTP method
      - normalized endpoint path (query stripped; trailing slash normalized)
      - parameter identity (explicit parameter/param or first query param)
      - CWE + normalized title stem
    Guarantees that distinct subdomains, HTTP methods, and parameters never collide,
    while genuinely identical findings produce a stable duplicate key.
    """
    import urllib.parse as _up

    fcls = str(finding.get("finding_class") or "").strip().lower()
    raw_ep = str(finding.get("endpoint") or "/").strip()
    ep_parsed = _up.urlparse(raw_ep) if re.match(r"^https?://", raw_ep, re.I) else _up.urlparse(f"http://placeholder{raw_ep if raw_ep.startswith('/') else '/' + raw_ep}")
    ep_path = (ep_parsed.path or "/").strip().lower()
    if ep_path != "/" and ep_path.endswith("/"):
        ep_path = ep_path.rstrip("/")

    # Resolve normalized host/subdomain with clear precedence
    host = ""
    for cand_h in (
        finding.get("subdomain"),
        ep_parsed.hostname if re.match(r"^https?://", raw_ep, re.I) else "",
        finding.get("affected_url"),
        finding.get("target"),
        finding.get("domain"),
        default_host,
    ):
        s = str(cand_h or "").strip()
        if not s:
            continue
        if re.match(r"^https?://", s, re.I):
            h = (_up.urlparse(s).hostname or "").strip().lower().rstrip(".")
        else:
            h = s.split("/", 1)[0].split(":", 1)[0].strip().lower().rstrip(".")
        if h and h != "placeholder":
            host = h
            break

    method = str(finding.get("method") or "").strip().upper()
    if not method:
        mm = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+", raw_ep, re.I)
        method = mm.group(1).upper() if mm else "GET"

    param = str(finding.get("parameter") or finding.get("param") or "").strip().lower()
    if not param and ep_parsed.query:
        qs = _up.parse_qs(ep_parsed.query, keep_blank_values=True)
        if qs:
            param = ",".join(sorted(k.lower() for k in qs.keys()))

    cwe = str(finding.get("cwe") or "").strip().upper()
    tnorm = re.sub(r"[^a-z0-9]+", " ", str(finding.get("title") or "").lower()).strip()[:80]
    key_material = f"{fcls}|{host}|{method}|{ep_path}|{param}|{cwe}|{tnorm}"
    return hashlib.sha256(key_material.encode("utf-8")).hexdigest()[:16]


def evaluate_finding_7dim(
    finding: dict[str, Any],
    manifest: ScopeManifest,
    *,
    seen_dedup_keys: set[str] | None = None,
    has_sufficient_evidence: bool = True,
    retest_failed: bool = False,
    is_inconclusive: bool = False,
    store: Any | None = None,
    run_id: str = "",
    enforce_ag12: bool | None = None,
) -> dict[str, Any]:
    """
    Evaluate every candidate finding across all 7 validation dimensions:
      A. Technical validity
      B. Reproducibility
      C. Security impact
      D. Exploitability
      E. Scope
      F. False-positive analysis
      G. Evidence quality
    and assign one exact state from FINDING_LIFECYCLE_STATES_10.
    """
    target_u = str(finding.get("affected_url") or finding.get("target") or manifest.seed_url)
    in_sc, sc_why = is_in_scope(target_u, manifest)
    fp = analyze_false_positive_patterns(finding)

    # Canonical deduplication key (includes subdomain/host, HTTP method, path, parameter, class, CWE, title)
    dkey = compute_finding_dedup_key(finding, default_host=manifest.primary_domain)
    is_dup = False
    if seen_dedup_keys is not None:
        if dkey in seen_dedup_keys:
            is_dup = True
        else:
            seen_dedup_keys.add(dkey)

    live_ver = bool(finding.get("live_verified", False))
    repro_passed = int(finding.get("repro_runs_passed") or (2 if live_ver else 0))
    repro_attempted = int(finding.get("repro_runs_attempted") or (2 if live_ver else 0))
    ev_text = str(finding.get("evidence") or finding.get("poc_description") or "").strip()
    ev_ids = list(finding.get("evidence_ids") or finding.get("evidence_refs") or [])
    has_orig_ev = len(ev_text) >= 16 or bool(ev_ids)

    # Dimension scores (0..100 overall evidence quality)
    dim_a = bool(has_sufficient_evidence and not fp["block_confirmation"] and not retest_failed)
    dim_b = bool(repro_passed >= 2 or (live_ver and not retest_failed))
    dim_c = not any(t["rule"] == "live_subdomain_not_vulnerable" for t in fp["triggers"])
    dim_d = bool(dim_a and dim_c and (live_ver or len(str(finding.get("poc_script_code") or "")) >= 12))
    dim_e = bool(in_sc)
    dim_f = not fp["block_confirmation"]
    dim_g_score = (40 if has_orig_ev else 0) + (25 if bool(ev_ids) else 0) + (25 if dim_b else 0) + (10 if dim_e else 0)

    # Exact 10-state classification
    cur_cls = str(finding.get("classification") or "").strip().lower()
    if not dim_e:
        state_10 = "OUT_OF_SCOPE"
    elif is_dup:
        state_10 = "DUPLICATE"
    elif retest_failed or (fp["block_confirmation"] and any("not_confirmed" in t["action"] for t in fp["triggers"])):
        state_10 = "NOT_CONFIRMED"
    elif is_inconclusive or (fp["block_confirmation"] and any("inconclusive" in t["action"] for t in fp["triggers"])):
        state_10 = "INCONCLUSIVE"
    elif fp["block_confirmation"]:
        state_10 = "LIKELY" if any("likely" in t["action"] for t in fp["triggers"]) else "UNVERIFIED"
    elif dim_a and dim_b and dim_c and dim_e and dim_f and has_orig_ev:
        state_10 = "CONFIRMED"
    elif cur_cls == "likely" or (dim_a and has_orig_ev and not dim_b):
        state_10 = "LIKELY"
    elif cur_cls == "validating":
        state_10 = "VALIDATING"
    elif has_orig_ev:
        state_10 = "UNVERIFIED"
    else:
        state_10 = "CANDIDATE"

    ag12_enforced = bool(enforce_ag12) if enforce_ag12 is not None else (store is not None)
    ag12_seal_ok = False
    _awaiting_ag12_only = False
    if state_10 == "CONFIRMED" and ag12_enforced:
        try:
            from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _ie_ag12_gate
            _ig = _ie_ag12_gate(
                finding,
                store=store,
                project_id=str(getattr(manifest, "project_id", "") or ""),
                run_id=str(run_id or getattr(manifest, "run_id", "") or ""),
                manifest=manifest,
            )
            ag12_seal_ok = bool(_ig["allowed_confirmed"])
            if not ag12_seal_ok:
                if _ig["authoritative_state"] == "Rejected":
                    state_10 = "NOT_CONFIRMED"
                elif _ig["authoritative_state"] == "Inconclusive":
                    state_10 = "INCONCLUSIVE"
                else:
                    state_10 = "VALIDATING"
                    _awaiting_ag12_only = True
        except Exception:
            state_10 = "VALIDATING"
            _awaiting_ag12_only = True

    cal = calibrate_bug_bounty_severity(
        finding,
        lifecycle_state_10=("CONFIRMED" if _awaiting_ag12_only else state_10),
        fp_analysis=fp,
    )

    return {
        "lifecycle_state_10": state_10,
        "ag12_gate_enforced": ag12_enforced,
        "ag12_seal_verified": ag12_seal_ok,
        "stateless_heuristic_only": not ag12_enforced,
        "dedup_key": dkey,
        "is_duplicate": is_dup,
        "validation_7dim": {
            "A_technical_validity": {"passed": dim_a, "detail": "Observed behavior matches reported weakness" if dim_a else "Insufficient technical proof or blocked by FP rule"},
            "B_reproducibility": {"passed": dim_b, "runs_passed": repro_passed, "runs_attempted": repro_attempted},
            "C_security_impact": {"passed": dim_c, "detail": "Affects CIA or authorization boundary" if dim_c else "Informational inventory item only"},
            "D_exploitability": {"passed": dim_d, "detail": "Demonstrated via safe verification/PoC" if dim_d else "Requires further non-destructive verification"},
            "E_scope": {"passed": dim_e, "reason": sc_why},
            "F_false_positive_analysis": fp,
            "G_evidence_quality": {"score": dim_g_score, "has_original_evidence": has_orig_ev, "evidence_ids_count": len(ev_ids)},
        },
        "severity_calibration": cal,
    }


# ==============================================================================
# 5. CONTEXT-AWARE APPLICATION UNDERSTANDING & REASONING PROFILE
# ==============================================================================

def build_application_intelligence_profile(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
) -> dict[str, Any]:
    """
    Build a context-aware architectural & security-reasoning profile from real observed
    datasets, recording explicit evidence-backed reasons for every major testing decision.
    """
    p02 = store.load_dataset("p02_recon", {}) or {}
    p03 = store.load_dataset("p03_attack_surface", {}) or {}
    p04 = store.load_dataset("p04_endpoints", {}) or {}
    p05 = store.load_dataset("p05_tech_infra", {}) or {}
    js_intel = store.load_dataset("nexus_js_intelligence", {}) or {}
    app_model = store.load_dataset("nexus_app_architecture", {}) or {}
    auth_cov = store.load_dataset("nexus_auth_coverage", {}) or {}
    deep_inv = store.load_dataset("nexus_deep_investigation", {}) or {}

    endpoints = list(p04.get("endpoints") or [])
    techs = [str(t.get("name") or t) for t in (p05.get("technologies") or []) if t]
    js_assets = list(p04.get("js_assets") or p03.get("js_urls") or [])
    paths = [str(e.get("path") or "/") for e in endpoints] + list(deep_inv.get("discovered_routes") or [])
    path_blob = " ".join(paths).lower()

    workflows_detected: list[str] = []
    for wf_name, pat in (
        ("Authentication & Login", r"(login|signin|auth|token|session|oauth|oidc|sso)"),
        ("Password Recovery", r"(reset|recover|forgot)"),
        ("User Account & Profile", r"(user|account|profile|me|settings)"),
        ("Administrative Functions", r"(admin|staff|manage|internal|role)"),
        ("File Upload & Media", r"(upload|attachment|avatar|media|import|file)"),
        ("Payment & Subscription", r"(pay|payment|checkout|cart|coupon|billing|subscription|order|invoice)"),
        ("API & GraphQL", r"(/api/|openapi|swagger|graphql)"),
        ("Real-Time WebSocket", r"(ws://|wss://|/ws|socket)"),
    ):
        if re.search(pat, path_blob, re.I):
            workflows_detected.append(wf_name)

    decisions: list[dict[str, Any]] = []
    # Context-driven (evidence-backed) decisions rather than blind URL keyword guessing
    if techs or endpoints:
        decisions.append({
            "decision": "Context-Aware Technology & Surface Profiling",
            "rationale": f"Mapped {len(endpoints)} endpoint(s), {len(js_assets)} JS asset(s), and {len(techs)} technology fingerprint(s) before selecting active checks.",
            "evidence_basis": f"technologies={techs[:5]}, workflows={workflows_detected[:5]}",
            "selected_methodologies": ["technology_fingerprinting", "endpoint_discovery", "javascript_intelligence"],
        })
    if "Authentication & Login" in workflows_detected or auth_cov.get("identities"):
        decisions.append({
            "decision": "Identity, Token & Session Boundary Verification",
            "rationale": "Authentication routes or synthetic test accounts observed; prioritize JWT/OIDC/session cookie and role-boundary checks.",
            "evidence_basis": f"auth_identities={len(auth_cov.get('identities') or [])}, workflows_match=Authentication",
            "selected_methodologies": ["auth_security", "jwt_configuration", "sso_configuration", "session_security"],
        })
    if "API & GraphQL" in workflows_detected:
        decisions.append({
            "decision": "API Authorization, Schema & CORS Verification",
            "rationale": "Structured API/GraphQL surfaces observed; verify schema exposure, object-level authorization, mass assignment, and CORS.",
            "evidence_basis": f"api_routes_sample={[p for p in paths if '/api/' in p.lower() or 'graphql' in p.lower() or 'openapi' in p.lower()][:5]}",
            "selected_methodologies": ["api_security", "api_authorization", "graphql_query_complexity", "cors_analysis"],
        })
    if "Payment & Subscription" in workflows_detected:
        decisions.append({
            "decision": "Restricted Business-Logic Approval Gate",
            "rationale": "Payment/subscription workflows observed; enforce Tier-3 explicit operator approval and sandbox-only synthetic data before state-changing checks.",
            "evidence_basis": "workflows_match=Payment & Subscription",
            "selected_methodologies": ["payment_workflow_validation", "price_manipulation_assessment", "coupon_discount_logic"],
        })
    if not auth_cov.get("identities"):
        decisions.append({
            "decision": "Skip Unconfigured Multi-Account Authz Checks Honestly",
            "rationale": "No multi-role synthetic auth profile supplied; record exact missing prerequisite while continuing all unrelated security checks.",
            "evidence_basis": "synthetic_accounts=0",
            "selected_methodologies": [],
        })

    profile = {
        "updated_at": utc_now(),
        "project_id": manifest.project_id,
        "primary_domain": manifest.primary_domain,
        "environment": manifest.environment,
        "technologies": techs,
        "endpoints_count": len(set(paths)),
        "js_assets_count": len(js_assets),
        "workflows_detected": workflows_detected,
        "trust_boundaries": list(app_model.get("trust_boundaries") or []),
        "synthetic_identities_count": len(auth_cov.get("identities") or []),
        "reasoning_decisions": decisions,
        "subdomains_tracked": len(p02.get("subdomain_inventory") or []) or len(deep_inv.get("subdomain_histories") or {}),
    }
    store.save_dataset("nexus_intelligence_profile", profile)
    return profile


# ==============================================================================
# 6. CROSS-RUN INTELLIGENCE MEMORY DIFFING (NO EXPIRED EVIDENCE REUSE!)
# ==============================================================================

def compare_runs_intelligence_memory(
    store: AssessmentStateStore,
    *,
    current_run_id: str = "",
    evidence_max_age_hours: int = 24,
) -> dict[str, Any]:
    """
    Compare the current assessment run against historical runs:
      - Tracks new/persisting/resolved findings, previously rejected FPs, and asset deltas.
      - NEVER counts historical findings as newly executed tests.
      - Marks evidence older than `evidence_max_age_hours` or from prior runs as EXPIRED
        for current-run confirmation.
    """
    eff_run = current_run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    runs = store.list_assessment_runs() if hasattr(store, "list_assessment_runs") else []
    prior_runs = [r for r in runs if r.get("run_id") != eff_run]
    hist_findings = store.get_historical_findings(exclude_run_id=eff_run) if hasattr(store, "get_historical_findings") else []

    p08_cur = (
        store.load_run_dataset(eff_run, "p08_validated_findings", None)
        if (eff_run and hasattr(store, "load_run_dataset"))
        else None
    ) or store.load_dataset("p08_validated_findings", {}) or {}
    cur_all = list(p08_cur.get("all_findings") or [])

    def _sig(f: dict[str, Any]) -> str:
        return f"{str(f.get('endpoint') or '/').lower()}|{re.sub(r'[^a-z0-9]+', ' ', str(f.get('title') or '').lower()).strip()[:60]}"

    cur_sigs = {_sig(f): f for f in cur_all}
    hist_conf_sigs = {_sig(f): f for f in hist_findings if str(f.get("classification") or "").lower() == "confirmed"}
    hist_fp_sigs = {_sig(f): f for f in hist_findings if str(f.get("classification") or "").lower() in ("not confirmed", "false positive")}

    new_findings = [f.get("id") for s, f in cur_sigs.items() if s not in hist_conf_sigs]
    persisting = [f.get("id") for s, f in cur_sigs.items() if s in hist_conf_sigs]
    resolved_since_prior = [f.get("title") for s, f in hist_conf_sigs.items() if s not in cur_sigs]
    known_fps_seen_again = [f.get("id") for s, f in cur_sigs.items() if s in hist_fp_sigs]

    # Check evidence freshness (reject expired evidence as current proof)
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    expired_ev_count = 0
    fresh_ev_count = 0
    for ev in store.get_evidence():
        ev_run = str(ev.get("run_id") or "")
        ts_raw = str(ev.get("timestamp") or "")
        is_expired = bool(eff_run and ev_run and ev_run != eff_run)
        if not is_expired and ts_raw:
            try:
                dt = datetime.datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=datetime.timezone.utc)
                if (now_dt - dt).total_seconds() > evidence_max_age_hours * 3600:
                    is_expired = True
            except Exception:
                pass
        if is_expired:
            expired_ev_count += 1
        else:
            fresh_ev_count += 1

    diff = {
        "updated_at": utc_now(),
        "current_run_id": eff_run,
        "prior_runs_count": len(prior_runs),
        "historical_findings_count": len(hist_findings),
        "historical_counted_as_executed": False,
        "expired_evidence_reused_as_proof": False,
        "new_findings_count": len(new_findings),
        "persisting_findings_count": len(persisting),
        "resolved_since_prior_count": len(resolved_since_prior),
        "previously_rejected_fps_count": len(hist_fp_sigs),
        "known_fps_reobserved_count": len(known_fps_seen_again),
        "fresh_evidence_count": fresh_ev_count,
        "expired_evidence_excluded_count": expired_ev_count,
        "resolved_titles": resolved_since_prior[:20],
    }
    store.save_dataset("nexus_memory_diff", diff)
    return diff


# ==============================================================================
# 7. MCP KNOWLEDGE & SKILL ATTRIBUTION TRACKER
# ==============================================================================

def collect_knowledge_attribution(
    store: AssessmentStateStore,
    *,
    run_id: str = "",
) -> dict[str, Any]:
    """
    Track which MCP tools, KB docs, Bugcrowd VRT entries, and skills influenced the run.
    Phase 4.7.3: Strictly binds MCP telemetry to explicit (project_id, run_id) identity so
    unscoped, test-generated, and cross-run telemetry cannot contaminate attribution.
    """
    proj = store.load_project() if hasattr(store, "load_project") else {}
    eff_project_id = str((proj or {}).get("project_id") or getattr(getattr(store, "project_dir", None), "name", "") or "").strip()
    native_tel = store.load_dataset("native_run_telemetry", {}) or {}
    eff_run_id = str(run_id or native_tel.get("run_id") or "").strip()
    if not eff_run_id and hasattr(store, "get_latest_run"):
        try:
            lr = store.get_latest_run() or {}
            eff_run_id = str(lr.get("run_id") or "").strip()
        except Exception:
            eff_run_id = ""

    mcp_tools: dict[str, int] = {}
    excluded_unscoped_count = 0
    excluded_cross_run_count = 0
    if MCP_TELEMETRY_LOG.is_file():
        try:
            for line in MCP_TELEMETRY_LOG.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                tn = str(rec.get("tool") or rec.get("tool_name") or "").strip()
                if not tn or tn.startswith("mcp:"):
                    continue
                rec_rid = str(rec.get("run_id") or "").strip()
                rec_pid = str(rec.get("project_id") or "").strip()
                if not rec_rid or not rec_pid or tn.lower().startswith("unknown_mcp_tool"):
                    excluded_unscoped_count += 1
                    continue
                if eff_project_id and rec_pid != eff_project_id:
                    excluded_cross_run_count += 1
                    continue
                if eff_run_id and rec_rid != eff_run_id:
                    excluded_cross_run_count += 1
                    continue
                if not eff_run_id and not eff_project_id:
                    excluded_unscoped_count += 1
                    continue
                mcp_tools[tn] = mcp_tools.get(tn, 0) + 1
        except Exception:
            pass

    kb_cits = store.load_dataset("nexus_kb_citations", []) or []
    p08 = store.load_dataset("p08_validated_findings", {}) or {}
    vrt_used = [
        f.get("bugcrowd_vrt", {}).get("name") or f.get("severity_calibration", {}).get("vrt_match", {}).get("name")
        for f in (p08.get("all_findings") or [])
        if isinstance(f.get("bugcrowd_vrt") or (f.get("severity_calibration") or {}).get("vrt_match"), dict)
    ]
    vrt_used = sorted({str(x) for x in vrt_used if x})

    attr = {
        "updated_at": utc_now(),
        "project_id": eff_project_id,
        "run_id": eff_run_id,
        "telemetry_identity_strict": True,
        "excluded_unscoped_count": excluded_unscoped_count,
        "excluded_cross_run_count": excluded_cross_run_count,
        "mcp_tool_calls": mcp_tools,
        "mcp_total_calls": sum(mcp_tools.values()),
        "kb_citations_count": len(kb_cits),
        "skills_exercised": list(native_tel.get("skills_loaded") or []),
        "vrt_classifications_applied": vrt_used,
        "kb_only_confirmed_blocked": True,
    }
    store.save_dataset("nexus_knowledge_attribution", attr)
    return attr


# ==============================================================================
# 8. CONTROL CENTER MASTER INTELLIGENCE VISIBILITY SNAPSHOT
# ==============================================================================

def build_intelligence_dashboard_snapshot(store: AssessmentStateStore | None) -> dict[str, Any]:
    """Aggregate intelligence, reasoning decisions, 10-state validation, FP reduction, memory & MCP telemetry."""
    if store is None:
        return {
            "available": False,
            "lifecycle_states_10": {s: 0 for s in FINDING_LIFECYCLE_STATES_10},
            "evidence_quality_avg": 0.0,
            "fp_triggers_total": 0,
            "reasoning_decisions": [],
            "intelligence_profile": {},
            "memory_diff": {"historical_counted_as_executed": False, "expired_evidence_reused_as_proof": False},
            "knowledge_attribution": {"mcp_total_calls": 0, "kb_only_confirmed_blocked": True},
            "deep_investigation_metrics": {},
            "tool_invocations_count": 0,
        }

    proj = store.load_project() or {}
    manifest = ScopeManifest.from_dict(proj.get("manifest") or {}) if proj.get("manifest") else ScopeManifest(
        project_id=proj.get("project_id", "PRJ"), target_id="TGT",
        primary_domain=proj.get("primary_domain", ""), seed_url=proj.get("seed_url", ""),
    )
    intel_prof = store.load_dataset("nexus_intelligence_profile", None) or build_application_intelligence_profile(store, manifest)
    mem_diff = store.load_dataset("nexus_memory_diff", None) or compare_runs_intelligence_memory(store)
    kb_attr = store.load_dataset("nexus_knowledge_attribution", None) or collect_knowledge_attribution(store)
    deep_inv = store.load_dataset("nexus_deep_investigation", {}) or {}
    p08 = store.load_dataset("p08_validated_findings", {}) or {}
    all_f = list(p08.get("all_findings") or [])

    counts_10 = {s: 0 for s in FINDING_LIFECYCLE_STATES_10}
    ev_scores: list[int] = []
    fp_total = 0
    for f in all_f:
        st10 = str(f.get("lifecycle_state_10") or "").upper()
        if st10 not in counts_10:
            cls_low = str(f.get("classification") or "candidate").lower()
            st10 = {
                "confirmed": "CONFIRMED", "likely": "LIKELY", "unverified": "UNVERIFIED",
                "not confirmed": "NOT_CONFIRMED", "false positive": "NOT_CONFIRMED",
                "inconclusive": "INCONCLUSIVE", "duplicate": "DUPLICATE", "out_of_scope": "OUT_OF_SCOPE",
            }.get(cls_low, "CANDIDATE")
        counts_10[st10] += 1
        v7 = f.get("validation_7dim") or {}
        if isinstance(v7.get("G_evidence_quality"), dict):
            ev_scores.append(int(v7["G_evidence_quality"].get("score") or 0))
        if isinstance(v7.get("F_false_positive_analysis"), dict) and v7["F_false_positive_analysis"].get("fp_triggered"):
            fp_total += 1

    return {
        "available": True,
        "project_id": proj.get("project_id", ""),
        "primary_domain": proj.get("primary_domain", ""),
        "lifecycle_states_10": counts_10,
        "evidence_quality_avg": round(sum(ev_scores) / len(ev_scores), 1) if ev_scores else 0.0,
        "fp_triggers_total": fp_total,
        "reasoning_decisions": intel_prof.get("reasoning_decisions") or [],
        "intelligence_profile": intel_prof,
        "memory_diff": mem_diff,
        "knowledge_attribution": kb_attr,
        "deep_investigation_metrics": deep_inv.get("metrics") or {},
        "tool_invocations_count": len(store.get_tool_logs()),
    }
