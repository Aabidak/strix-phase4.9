#!/usr/bin/env python3
"""
STRIX Defensive HTTP Context, Pre-Send Privacy Redaction/Tripwire, Passive Heuristics &
MCP Security-Tier Gate — Adapted from `six2dez/burp-ai-agent` (MIT License).

Source Provenance:
  - Repository: https://github.com/six2dez/burp-ai-agent
  - Commit SHA: b1738c0ef310faee85c59df45827555a6345376a
  - License: MIT (Copyright (c) 2025 six2dez)
  - Adapted Defensive Modules (Active exploit/payload generators strictly EXCLUDED):
      1. `redact/Redaction.kt` + `UrlRedaction.kt`: PRIV-05 JSON-escaped `\\r\\n` boundary-safe
         HTTP header redaction + mandatory `Host:`-first keyed HMAC-SHA256 hostname aliasing.
      2. `redact/SecretShapes.kt` + `SecretTripwire.kt` + `Entropy.kt`: 14 ordered secret shapes +
         Shannon bits/char entropy tripwire with strict SC3 no-leak audit discipline.
      3. `context/ContextCollector.kt`: Schema-versioned sorted-key `HttpContextEnvelope` with
         bounded body truncation and SHA-256 integrity seal.
      4. `scanner/PassiveAiScannerHeuristics.kt` + `JsEndpointExtractor.kt`: Zero-traffic passive
         HTTP security checks (CL.TE/duplicate-CL smuggling indicators, state-changing cookie CSRF,
         serialized object sinks, executable multipart upload reflection, cookie/CORS/error posture,
         JS route extraction, and `LOCAL_FINDING_SKIP_CONFIDENCE = 90` LLM-call suppression).
      5. `scanner/ScanKnowledgeBase.kt`: Thread-safe per-host tech stack, auth-pattern, and bounded
         deduplicated `VulnSignal` store mapped to STRIX 62 Specialists, 180 Methodologies, and
         818 Anthropic Cybersecurity Skills.
      6. `backends/http/ProviderEgressGate.kt` + `mcp/ToolApprovalGate.kt`: Per-request uncached
         AI egress refusal gate (`AiAccessRefusedError`) and 3-tier MCP `SecTier` approval gate.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import hmac
import json
import math
from pathlib import Path
import re
import threading
import time
import urllib.parse
from typing import Any, Callable

BURP_AI_SOURCE_REPO = "https://github.com/six2dez/burp-ai-agent"
BURP_AI_COMMIT_SHA = "b1738c0ef310faee85c59df45827555a6345376a"
BURP_AI_LICENSE = "MIT"

LOCAL_FINDING_SKIP_CONFIDENCE = 90
DEFAULT_REQUEST_BODY_MAX_CHARS = 8192
DEFAULT_RESPONSE_BODY_MAX_CHARS = 16384
MAX_SIGNALS_PER_ENDPOINT = 25


# ==============================================================================
# 1. PRIVACY MODES & PRIV-05 JSON-ESCAPED CRLF BOUNDARY-SAFE HTTP REDACTION
# ==============================================================================

class PrivacyMode(str, enum.Enum):
    STRICT = "STRICT"
    BALANCED = "BALANCED"
    OFF = "OFF"

    @classmethod
    def from_string(cls, raw: str | None) -> "PrivacyMode":
        val = (raw or "").strip().upper()
        for m in cls:
            if m.value == val:
                return m
        return cls.BALANCED


@dataclasses.dataclass(frozen=True)
class RedactionPolicy:
    strip_cookies: bool
    redact_tokens: bool
    anonymize_hosts: bool

    @classmethod
    def from_mode(cls, mode: PrivacyMode | str) -> "RedactionPolicy":
        pm = mode if isinstance(mode, PrivacyMode) else PrivacyMode.from_string(mode)
        if pm == PrivacyMode.STRICT:
            return cls(strip_cookies=True, redact_tokens=True, anonymize_hosts=True)
        if pm == PrivacyMode.BALANCED:
            return cls(strip_cookies=True, redact_tokens=True, anonymize_hosts=False)
        return cls(strip_cookies=False, redact_tokens=False, anonymize_hosts=False)


# PRIV-05 shared boundary composer: matches BOTH real line boundaries (^ / \r\n / \n) AND
# JSON-escaped HTTP message boundaries (\\r\\n / \\n / opening quote) up to real or escaped EOL.
_HDR_BOUNDARY_PREFIX = r"(?:^|(?<=\n)|(?<=\r\n)|(?<=\\n)|(?<=\\r\\n)|(?<=[\"\']))"
_HDR_VALUE_UNTIL_BOUNDARY = r"[^\r\n\"\\]*(?:\\(?![rn])[^\r\n\"\\]*)*"

_COOKIE_HDR_RE = re.compile(
    _HDR_BOUNDARY_PREFIX + r"((?:Cookie|Set-Cookie)\s*:\s*)" + _HDR_VALUE_UNTIL_BOUNDARY,
    re.IGNORECASE | re.MULTILINE,
)
_TOKEN_HDR_RE = re.compile(
    _HDR_BOUNDARY_PREFIX
    + r"((?:Authorization|Proxy-Authorization|X-API-Key|Api-Key|X-Auth-Token|X-Access-Token|"
    + r"X-Session-Token|X-Authenticity-Token|X-CSRF-Token|X-XSRF-TOKEN|X-Amz-Security-Token)\s*:\s*)"
    + _HDR_VALUE_UNTIL_BOUNDARY,
    re.IGNORECASE | re.MULTILINE,
)
_HOST_HDR_RE = re.compile(
    _HDR_BOUNDARY_PREFIX + r"(Host\s*:\s*)([A-Za-z0-9._-]+(?::\d{1,5})?)",
    re.IGNORECASE | re.MULTILINE,
)
_URL_QUERY_SECRET_RE = re.compile(
    r"([?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|jwt|session|secret|password|sig|signature)=)([^&#\s\"'\\]+)",
    re.IGNORECASE,
)
_JSON_SECRET_FIELD_RE = re.compile(
    r'(\\*["\'](?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|password|passwd|secret|private[_-]?key|authenticity_token)\\*["\']\s*:\s*\\*["\'])([^"\'\\]+)(\\*["\'])',
    re.IGNORECASE,
)
_INLINE_BEARER_JWT_RE = re.compile(
    r"\b(Bearer\s+)([A-Za-z0-9._~+/=-]{16,})\b|\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
    re.IGNORECASE,
)


def _hmac_host_alias(host_port: str, salt: str) -> str:
    h_only, sep, port = host_port.strip().partition(":")
    digest = hmac.new(salt.encode("utf-8"), h_only.lower().encode("utf-8"), hashlib.sha256).hexdigest()[:10]
    alias = f"host-{digest}.redacted.local"
    return f"{alias}:{port}" if (sep and port) else alias


class HttpPrivacyRedactor:
    """
    Pure-function pre-flight HTTP & MCP tool-result privacy redactor adapted from
    `com.six2dez.burp.aiagent.redact.Redaction` and `ContextCollector`.
    """

    @staticmethod
    def apply(
        raw_text: str,
        policy: RedactionPolicy | PrivacyMode | str = PrivacyMode.BALANCED,
        *,
        own_host: str = "",
        salt: str = "strix-burpai-privacy-v1",
    ) -> dict[str, Any]:
        pol = policy if isinstance(policy, RedactionPolicy) else RedactionPolicy.from_mode(policy)
        text = str(raw_text or "")
        counts = {"cookies_stripped": 0, "tokens_redacted": 0, "hosts_anonymized": 0}
        host_aliases: dict[str, str] = {}

        if not text or (not pol.strip_cookies and not pol.redact_tokens and not pol.anonymize_hosts):
            return {"redacted_text": text, "policy": dataclasses.asdict(pol), "counts": counts, "host_aliases": host_aliases}

        # Mandatory ordering from ContextCollector.kt: alias `Host:` header value FIRST, then alias
        # `own_host` across Origin, Referer, Location, and embedded URLs so Host aliases are not double-aliased.
        discovered_hosts: list[str] = []
        if pol.anonymize_hosts:
            def _sub_host(m: re.Match[str]) -> str:
                prefix, hp = m.group(1), m.group(2)
                h_clean = hp.split(":", 1)[0].lower()
                if h_clean.endswith(".redacted.local"):
                    return m.group(0)
                alias_hp = _hmac_host_alias(hp, salt)
                host_aliases[h_clean] = alias_hp.split(":", 1)[0]
                if h_clean not in discovered_hosts:
                    discovered_hosts.append(h_clean)
                counts["hosts_anonymized"] += 1
                return f"{prefix}{alias_hp}"

            text = _HOST_HDR_RE.sub(_sub_host, text)
            if own_host:
                oh = own_host.strip().lower().split(":", 1)[0]
                if oh and not oh.endswith(".redacted.local") and oh not in discovered_hosts:
                    discovered_hosts.append(oh)
                    host_aliases.setdefault(oh, _hmac_host_alias(oh, salt))
            for h_orig in discovered_hosts:
                h_alias = host_aliases[h_orig]
                text, n_rep = re.subn(rf"(?<![A-Za-z0-9.-]){re.escape(h_orig)}(?![A-Za-z0-9.-])", h_alias, text, flags=re.IGNORECASE)
                counts["hosts_anonymized"] += n_rep

        if pol.strip_cookies:
            text, n_ck = _COOKIE_HDR_RE.subn(r"\1[REDACTED_COOKIE]", text)
            counts["cookies_stripped"] += n_ck

        if pol.redact_tokens:
            text, n_th = _TOKEN_HDR_RE.subn(r"\1[REDACTED_AUTH_TOKEN]", text)
            text, n_uq = _URL_QUERY_SECRET_RE.subn(r"\1[REDACTED_QUERY_SECRET]", text)
            text, n_jf = _JSON_SECRET_FIELD_RE.subn(r"\1[REDACTED_SECRET]\3", text)

            def _sub_bearer_jwt(m: re.Match[str]) -> str:
                if m.group(1):
                    return f"{m.group(1)}[REDACTED_BEARER]"
                return "[REDACTED_JWT]"

            text, n_bj = _INLINE_BEARER_JWT_RE.subn(_sub_bearer_jwt, text)
            counts["tokens_redacted"] += (n_th + n_uq + n_jf + n_bj)

        return {
            "redacted_text": text,
            "policy": dataclasses.asdict(pol),
            "counts": counts,
            "host_aliases": host_aliases,
        }


# ==============================================================================
# 2. SECRET SHAPES & SC3 NO-LEAK PRE-SEND SECRET TRIPWIRE
# ==============================================================================

# Ordered high-confidence shapes (broad hex intentionally LAST per SecretShapes.kt)
SECRET_SHAPES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b")),
    ("Stripe live secret key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{32,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-api\d{2}-[A-Za-z0-9_-]{32,}\b")),
    ("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b")),
    ("Twilio API key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("PEM private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")),
    ("JSON Web Token (JWT)", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("Database connection credential URI", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s/]+@[^\s\"']+")),
    ("High-entropy bearer/secret assignment", re.compile(r"(?i)\b(?:api_key|client_secret|secret_key)\s*[:=]\s*['\"][A-Za-z0-9/+_-]{24,}['\"]")),
)

_ENTROPY_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{28,128}\b")
_BENIGN_PLACEHOLDER_PREFIXES = ("REDACTED", "host-", "sha256", "CVSS:", "http://", "https://")


def _shannon_bits_per_char(token: str) -> float:
    if not token:
        return 0.0
    n = len(token)
    freqs: dict[str, int] = {}
    for ch in token:
        freqs[ch] = freqs.get(ch, 0) + 1
    return -sum((cnt / n) * math.log2(cnt / n) for cnt in freqs.values())


def max_qualifying_token_entropy(payload: str, *, threshold_bits: float = 4.35) -> float:
    """
    Compute maximum Shannon entropy (bits/char) across qualifying unredacted secret-like tokens,
    excluding hex SHA-256 digests and `[REDACTED_*]` placeholders. Returns 0.0 when none qualify.
    """
    best = 0.0
    for m in _ENTROPY_CANDIDATE_RE.finditer(payload or ""):
        tok = m.group(0)
        if any(p.lower() in tok.lower() for p in _BENIGN_PLACEHOLDER_PREFIXES):
            continue
        # Exclude pure hex SHA-256/SHA-1/MD5 digests (content hashes are not secrets)
        if re.fullmatch(r"[0-9a-fA-F]{32,64}", tok):
            continue
        # Require mixed character classes (upper + lower + digit) to avoid natural-language identifiers
        if not (re.search(r"[a-z]", tok) and re.search(r"[A-Z]", tok) and re.search(r"\d", tok)):
            continue
        ent = _shannon_bits_per_char(tok)
        if ent >= threshold_bits and ent > best:
            best = ent
    return best


@dataclasses.dataclass(frozen=True)
class TripwireScanResult:
    matched: bool
    shape_categories: tuple[str, ...]
    max_entropy_bits_per_char: float


@dataclasses.dataclass(frozen=True)
class TripwireGateDecision:
    banner_risk: bool
    affirmative_label: str
    cancel_is_default: bool = True


class SecretTripwire:
    """
    Pre-send post-redaction secret tripwire with strict SC3 no-leak discipline:
    NEVER records, returns, or logs the raw matched token — only sorted category names
    and a 1-decimal numeric entropy score (present ONLY when entropy > 0.0 contributed).
    """

    @staticmethod
    def find_surviving_shapes(payload: str) -> tuple[str, ...]:
        found: list[str] = []
        txt = payload or ""
        for label, rx in SECRET_SHAPES:
            if rx.search(txt) and label not in found:
                found.append(label)
        return tuple(sorted(found))

    @classmethod
    def scan(cls, final_post_redaction_payload: str) -> TripwireScanResult:
        cats = cls.find_surviving_shapes(final_post_redaction_payload)
        max_ent = max_qualifying_token_entropy(final_post_redaction_payload)
        return TripwireScanResult(
            matched=bool(cats or max_ent > 0.0),
            shape_categories=cats,
            max_entropy_bits_per_char=max_ent,
        )

    @staticmethod
    def gate_decision(scan: TripwireScanResult) -> TripwireGateDecision:
        return TripwireGateDecision(
            banner_risk=scan.matched,
            affirmative_label="Send anyway" if scan.matched else "Send",
            cancel_is_default=True,
        )

    @staticmethod
    def build_no_leak_audit_payload(
        scan: TripwireScanResult,
        *,
        path: str,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "path": path,
            "sessionId": session_id or "none",
            "shapeCategories": sorted(scan.shape_categories),
        }
        # WR-02 from SecretTripwire.kt: emit entropyScore ONLY when entropy detector contributed
        if scan.max_entropy_bits_per_char > 0.0:
            payload["entropyScore"] = f"{int(scan.max_entropy_bits_per_char * 10) / 10.0:.1f}"
        return payload


# ==============================================================================
# 3. PASSIVE HTTP SCANNER HEURISTICS & JS ENDPOINT EXTRACTOR (ZERO TRAFFIC)
# ==============================================================================

_SERIALIZED_NAME_RE = re.compile(r"(data|payload|serialized|object|state|viewstate)", re.IGNORECASE)
_MULTIPART_FILENAME_RE = re.compile(r'filename="([^"]+)"', re.IGNORECASE)
_CSRF_TOKEN_RE = re.compile(r"(csrf|xsrf|anti_csrf|csrfmiddlewaretoken|__requestverificationtoken|authenticity_token)", re.IGNORECASE)
_AUTH_COOKIE_HINT_RE = re.compile(r"(session|auth|token|sid|jwt|remember)", re.IGNORECASE)
_JS_ENDPOINT_RE = re.compile(r"""(?:\\"|\\'|["'`])(/(?:api|v\d+|graphql|admin|internal|auth|oauth|rest|webhooks?|users?|account|export|upload)[A-Za-z0-9_./:?=&{}-]*)(?:\\"|\\'|["'`])""")
_STACK_ERROR_RE = re.compile(
    r"(Traceback \(most recent call last\)|SQL syntax.*MySQL|ORA-\d{5}|PostgreSQL.*ERROR|System\.NullReferenceException|at [A-Za-z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\))",
    re.IGNORECASE,
)

_DANGEROUS_UPLOAD_EXTS = frozenset({
    "php", "phtml", "php5", "asp", "aspx", "jsp", "jspx", "cgi", "pl", "py", "rb", "jar", "war", "ear", "exe", "dll",
})
_AUTH_HEADER_NAMES = frozenset({"authorization", "x-api-key", "x-auth-token", "x-access-token"})


def extract_js_endpoints(body: str) -> list[str]:
    found: list[str] = []
    for m in _JS_ENDPOINT_RE.finditer(body or ""):
        ep = m.group(1).strip()
        if ep and ep not in found:
            found.append(ep)
    return found


def _map_passive_signal_to_strix(cwe: str, vuln_class: str) -> dict[str, Any]:
    """Cross-reference passive HTTP signal to STRIX 62-Specialist IDs, 180 Methodologies & Anthropic Skills."""
    mapping_table: dict[str, dict[str, Any]] = {
        "CWE-444": {
            "specialist_id": "AG-03",
            "methodology_ids": ["http_request_smuggling"],
            "query_hint": "HTTP request smuggling CL.TE TE.CL reverse proxy desync",
        },
        "CWE-352": {
            "specialist_id": "AG-06",
            "methodology_ids": ["csrf_assessment", "session_security"],
            "query_hint": "CSRF anti-CSRF token SameSite cookie state-changing protection",
        },
        "CWE-502": {
            "specialist_id": "AG-09",
            "methodology_ids": ["input_validation"],
            "query_hint": "insecure deserialization Java serialized object gadget mitigation",
        },
        "CWE-434": {
            "specialist_id": "AG-04",
            "methodology_ids": ["file_upload_security"],
            "query_hint": "unrestricted file upload executable extension multipart validation",
        },
        "CWE-1004": {
            "specialist_id": "AG-06",
            "methodology_ids": ["cookie_security", "session_security"],
            "query_hint": "session cookie HttpOnly Secure SameSite attributes",
        },
        "CWE-942": {
            "specialist_id": "AG-04",
            "methodology_ids": ["cors_analysis", "api_cors_configuration"],
            "query_hint": "CORS Access-Control-Allow-Origin credentials reflection misconfiguration",
        },
        "CWE-209": {
            "specialist_id": "AG-04",
            "methodology_ids": ["error_handling_assessment", "api_error_disclosure"],
            "query_hint": "stack trace verbose error disclosure exception handling",
        },
        "CWE-693": {
            "specialist_id": "AG-04",
            "methodology_ids": ["security_headers"],
            "query_hint": "HTTP security headers Content-Security-Policy HSTS hardening",
        },
    }
    base = dict(mapping_table.get(cwe) or {
        "specialist_id": "AG-04",
        "methodology_ids": ["security_headers"],
        "query_hint": vuln_class,
    })
    # Validate methodology IDs against live 180-methodology catalog if importable
    try:
        from nexus.methodology_catalog import METHODOLOGY_BY_ID
        valid_mids = [m for m in base["methodology_ids"] if m in METHODOLOGY_BY_ID]
        if not valid_mids:
            for fb in ("input_validation", "security_headers", next(iter(METHODOLOGY_BY_ID))):
                if fb in METHODOLOGY_BY_ID:
                    valid_mids.append(fb)
                    break
        base["methodology_ids"] = valid_mids
    except Exception:
        pass
    # Attach top matching Anthropic Cybersecurity Skills from local index when available
    try:
        from nexus.anthropic_skills_mapper import search_anthropic_cybersec_skills
        hits = search_anthropic_cybersec_skills(base["query_hint"], limit=2)
        base["recommended_anthropic_skills"] = [
            {"slug": h["slug"], "domain": h["domain"], "attck_techniques": h["attck_techniques"], "safety_posture": h["safety_posture"]}
            for h in hits
        ]
    except Exception:
        base["recommended_anthropic_skills"] = []
    return base


def analyze_http_exchange_passively(
    *,
    method: str = "GET",
    url: str,
    request_headers: list[tuple[str, str]] | dict[str, str] | None = None,
    request_body: str = "",
    status_code: int = 200,
    response_headers: list[tuple[str, str]] | dict[str, str] | None = None,
    response_body: str = "",
    record_in_kb: bool = True,
) -> dict[str, Any]:
    """
    Run deterministic zero-traffic passive HTTP checks adapted from `PassiveAiScannerHeuristics.kt`
    + passive posture/JS extractors. Never transmits any network traffic.
    """
    req_hdrs: list[tuple[str, str]] = (
        list(request_headers.items()) if isinstance(request_headers, dict) else [(str(k), str(v)) for k, v in (request_headers or [])]
    )
    resp_hdrs: list[tuple[str, str]] = (
        list(response_headers.items()) if isinstance(response_headers, dict) else [(str(k), str(v)) for k, v in (response_headers or [])]
    )

    parsed_u = urllib.parse.urlparse(url)
    host = (parsed_u.hostname or "unknown.local").lower()
    endpoint = parsed_u.path or "/"
    query_params = urllib.parse.parse_qsl(parsed_u.query, keep_blank_values=True)
    body_params: list[tuple[str, str]] = []
    ct_req = next((v for k, v in req_hdrs if k.lower() == "content-type"), "")
    if "application/x-www-form-urlencoded" in ct_req.lower() and request_body:
        body_params = urllib.parse.parse_qsl(request_body, keep_blank_values=True)
    all_params = query_params + body_params

    findings: list[dict[str, Any]] = []

    def _add(title: str, severity: str, cwe: str, vuln_class: str, detail: str, confidence: int) -> None:
        strix_map = _map_passive_signal_to_strix(cwe, vuln_class)
        findings.append({
            "title": title,
            "severity": severity.lower(),
            "cwe": cwe,
            "vuln_class": vuln_class,
            "endpoint": endpoint,
            "detail": detail,
            "confidence": confidence,
            "passive_only": True,
            **strix_map,
        })

    # 1. HTTP Request Smuggling Desync Indicators (CL.TE or conflicting duplicate Content-Length)
    cls_vals = [v.strip() for k, v in req_hdrs if k.lower() == "content-length"]
    tes_vals = [v.strip() for k, v in req_hdrs if k.lower() == "transfer-encoding"]
    distinct_cl = list(dict.fromkeys(cls_vals))
    has_cl_te = bool(cls_vals) and any("chunked" in tv.lower() for tv in tes_vals)
    has_dup_cl = len(cls_vals) > 1 and len(distinct_cl) > 1
    if has_cl_te or has_dup_cl:
        parts_sm = ["Potential HTTP request smuggling desync indicators in captured headers."]
        if has_cl_te:
            parts_sm.append("Content-Length co-present with Transfer-Encoding: chunked.")
        if has_dup_cl:
            parts_sm.append(f"Conflicting duplicate Content-Length headers: {', '.join(distinct_cl)}.")
        _add("HTTP Request Smuggling Desync Indicators", "medium", "CWE-444", "http_request_smuggling", " ".join(parts_sm), 90)

    # 2. State-Changing Cookie-Auth CSRF Posture
    meth_up = (method or "GET").upper()
    has_auth_hdr = any(k.lower() in _AUTH_HEADER_NAMES for k, _ in req_hdrs)
    cookie_hdr = next((v for k, v in req_hdrs if k.lower() == "cookie"), "")
    set_cookies = [v for k, v in resp_hdrs if k.lower() == "set-cookie"]
    if meth_up in ("POST", "PUT", "PATCH", "DELETE") and not has_auth_hdr and cookie_hdr and _AUTH_COOKIE_HINT_RE.search(cookie_hdr):
        has_tok_param = any(_CSRF_TOKEN_RE.search(pk) for pk, _ in all_params)
        has_tok_hdr = any(_CSRF_TOKEN_RE.search(hk) for hk, _ in req_hdrs)
        origin_v = next((v for k, v in req_hdrs if k.lower() == "origin"), "")
        referer_v = next((v for k, v in req_hdrs if k.lower() == "referer"), "")
        samesite_ok = any(
            _AUTH_COOKIE_HINT_RE.search(sc) and "samesite" in sc.lower() and ("strict" in sc.lower() or "lax" in sc.lower())
            for sc in set_cookies
        )
        if not has_tok_param and not has_tok_hdr and not origin_v.strip() and not referer_v.strip() and not samesite_ok:
            _add(
                "Potential CSRF on State-Changing Cookie-Auth Endpoint",
                "low",
                "CWE-352",
                "csrf",
                "State-changing cookie-authenticated request lacks anti-CSRF token header/param, Origin/Referer validation signal, and SameSite=Strict/Lax.",
                85,
            )

    # 3. Serialized Data Deserialization Surface
    ser_param = next(
        (
            pk for pk, pv in all_params
            if _SERIALIZED_NAME_RE.search(pk) and len(pv) >= 24 and (pv.startswith("rO0AB") or "aced0005" in pv.lower())
        ),
        None,
    )
    body_ser = (
        ("java-serialized" in ct_req.lower() or "octet-stream" in ct_req.lower() or request_body.lstrip().startswith("rO0AB"))
        and ("rO0AB" in request_body or "aced0005" in request_body.lower())
    )
    if ser_param is not None or body_ser:
        _add(
            "Serialized Object Deserialization Surface Detected",
            "info",
            "CWE-502",
            "deserialization_surface",
            f"Java serialized stream marker (rO0AB/aced0005) observed in {'parameter ' + ser_param if ser_param else 'request body'}.",
            90,
        )

    # 4. Unrestricted Executable File Upload Reflection
    if "multipart/form-data" in ct_req.lower() and 200 <= int(status_code) <= 299:
        fn_m = _MULTIPART_FILENAME_RE.search(request_body or "")
        if fn_m:
            fname = fn_m.group(1)
            ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
            loc_hdr = next((v for k, v in resp_hdrs if k.lower() == "location"), "")
            if ext in _DANGEROUS_UPLOAD_EXTS and (fname.lower() in loc_hdr.lower() or fname.lower() in (response_body or "").lower()):
                _add(
                    "Executable Multipart File Upload Accepted & Reflected",
                    "medium",
                    "CWE-434",
                    "unrestricted_file_upload",
                    f"Multipart upload with dangerous extension '{fname}' returned HTTP {status_code} and referenced the filename in response/Location.",
                    90,
                )

    # 5. Passive Set-Cookie Hardening, CORS Credential Reflection & Verbose Stack Error Leak
    for sc in set_cookies:
        cname = sc.split("=", 1)[0].strip()
        if _AUTH_COOKIE_HINT_RE.search(cname) and "httponly" not in sc.lower():
            _add(
                f"Session Cookie '{cname}' Missing HttpOnly Flag",
                "low",
                "CWE-1004",
                "cookie_missing_httponly",
                f"Set-Cookie for '{cname}' lacks HttpOnly, allowing same-origin JS read if an XSS primitive exists.",
                90,
            )

    acao = next((v.strip() for k, v in resp_hdrs if k.lower() == "access-control-allow-origin"), "")
    acac = next((v.strip().lower() for k, v in resp_hdrs if k.lower() == "access-control-allow-credentials"), "")
    req_origin = next((v.strip() for k, v in req_hdrs if k.lower() == "origin"), "")
    if acac == "true" and acao and (acao == "*" or (req_origin and acao.lower() == req_origin.lower())):
        _add(
            "Permissive CORS Origin Reflection with Credentials",
            "medium",
            "CWE-942",
            "cors_credential_reflection",
            f"Response reflects Access-Control-Allow-Origin='{acao}' alongside Access-Control-Allow-Credentials=true.",
            90,
        )

    err_m = _STACK_ERROR_RE.search(response_body or "")
    if err_m:
        _add(
            "Verbose Backend Stack Trace / Database Error Leak",
            "low",
            "CWE-209",
            "verbose_error_disclosure",
            f"Passive response body contains internal diagnostic signature: '{err_m.group(1)[:80]}'.",
            90,
        )

    js_endpoints = extract_js_endpoints(response_body)
    suppress_llm = any(int(f["confidence"]) >= LOCAL_FINDING_SKIP_CONFIDENCE for f in findings)

    if record_in_kb:
        techs = {
            v.strip()
            for k, v in resp_hdrs
            if k.lower() in ("server", "x-powered-by") and v.strip()
        }
        GLOBAL_SCAN_KB.record_tech_stack(host, techs)
        auth_cookies = {sc.split("=", 1)[0].strip() for sc in set_cookies if _AUTH_COOKIE_HINT_RE.search(sc.split("=", 1)[0])}
        GLOBAL_SCAN_KB.record_auth_info(
            host,
            has_session_cookies=bool(auth_cookies or _AUTH_COOKIE_HINT_RE.search(cookie_hdr)),
            has_auth_header=has_auth_hdr,
            has_api_key=any(k.lower() == "x-api-key" for k, _ in req_hdrs),
            auth_cookie_names=auth_cookies,
        )
        for f in findings:
            GLOBAL_SCAN_KB.record_vuln_signal(
                endpoint=f"{host}{endpoint}",
                vuln_class=f["vuln_class"],
                severity=f["severity"],
                confidence=int(f["confidence"]),
                source="passive_burpai_heuristics",
                evidence=f["detail"][:240],
            )

    return {
        "host": host,
        "endpoint": endpoint,
        "method": meth_up,
        "status_code": int(status_code),
        "findings": findings,
        "findings_count": len(findings),
        "js_endpoints_extracted": js_endpoints,
        "suppress_llm_call": suppress_llm,
        "skip_confidence_threshold": LOCAL_FINDING_SKIP_CONFIDENCE,
    }


# ==============================================================================
# 4. SCHEMA-VERSIONED HTTP CONTEXT ENVELOPE (`ContextCollector.kt`)
# ==============================================================================

def truncate_http_message_body(raw_http: str, max_body_chars: int) -> str:
    sep = "\r\n\r\n" if "\r\n\r\n" in raw_http else ("\n\n" if "\n\n" in raw_http else "")
    if not sep:
        return raw_http[:max_body_chars]
    hdr, body = raw_http.split(sep, 1)
    if len(body) <= max_body_chars:
        return raw_http
    return f"{hdr}{sep}{body[:max_body_chars]}\n...[TRUNCATED_{len(body) - max_body_chars}_CHARS]"


class HttpContextCollector:
    """
    Captures HTTP request/response pairs into a deterministic sorted-key `HttpContextEnvelope`,
    applies PRIV-05 redaction in mandatory `Host:`-first order, and runs `SecretTripwire`.
    """

    @staticmethod
    def build_context_envelope(
        exchanges: list[dict[str, Any]],
        *,
        privacy_mode: PrivacyMode | str = PrivacyMode.BALANCED,
        salt: str = "strix-burpai-context-v1",
        session_id: str = "none",
        max_request_body_chars: int = DEFAULT_REQUEST_BODY_MAX_CHARS,
        max_response_body_chars: int = DEFAULT_RESPONSE_BODY_MAX_CHARS,
    ) -> dict[str, Any]:
        pm = privacy_mode if isinstance(privacy_mode, PrivacyMode) else PrivacyMode.from_string(privacy_mode)
        policy = RedactionPolicy.from_mode(pm)
        captured_items: list[dict[str, Any]] = []
        agg_counts = {"cookies_stripped": 0, "tokens_redacted": 0, "hosts_anonymized": 0}

        for item in (exchanges or []):
            raw_url = str(item.get("url") or "")
            own_host = (urllib.parse.urlparse(raw_url).hostname or str(item.get("host") or "")).lower()
            req_trunc = truncate_http_message_body(str(item.get("request") or ""), max_request_body_chars)
            resp_trunc = truncate_http_message_body(str(item.get("response") or ""), max_response_body_chars)

            req_red = HttpPrivacyRedactor.apply(req_trunc, policy, own_host=own_host, salt=salt)
            resp_red = HttpPrivacyRedactor.apply(resp_trunc, policy, own_host=own_host, salt=salt)
            url_red = HttpPrivacyRedactor.apply(raw_url, policy, own_host=own_host, salt=salt)["redacted_text"]

            for ck in agg_counts:
                agg_counts[ck] += req_red["counts"][ck] + resp_red["counts"][ck]

            captured_items.append({
                "request": req_red["redacted_text"],
                "response": resp_red["redacted_text"],
                "statusCode": int(item.get("status_code") or 0),
                "url": url_red,
            })

        envelope_obj = {
            "items": captured_items,
            "itemCount": len(captured_items),
            "privacyMode": pm.value,
            "redactionCounts": agg_counts,
            "schemaVersion": "1.1-strix-burpai",
            "sourceProvenance": {"repo": BURP_AI_SOURCE_REPO, "commit": BURP_AI_COMMIT_SHA, "license": BURP_AI_LICENSE},
        }
        canonical_json = json.dumps(envelope_obj, sort_keys=True, separators=(",", ":"))
        sha256_hex = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

        tw_scan = SecretTripwire.scan(canonical_json)
        gate_dec = SecretTripwire.gate_decision(tw_scan)
        audit_ev = SecretTripwire.build_no_leak_audit_payload(tw_scan, path="passive_scanner", session_id=session_id) if tw_scan.matched else None

        return {
            "envelope": envelope_obj,
            "canonical_sha256": sha256_hex,
            "tripwire": {
                "matched": tw_scan.matched,
                "gate_decision": dataclasses.asdict(gate_dec),
                "no_leak_audit_event": audit_ev,
            },
        }


# ==============================================================================
# 5. SHARED SCAN KNOWLEDGE BASE & PER-REQUEST EGRESS / MCP SEC-TIER GATES
# ==============================================================================

class SharedScanKnowledgeBase:
    """Thread-safe passive intelligence cache adapted from `ScanKnowledgeBase.kt`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tech_by_host: dict[str, set[str]] = {}
        self._auth_by_host: dict[str, dict[str, Any]] = {}
        self._signals_by_ep: dict[str, list[dict[str, Any]]] = {}
        self._last_updated_ms: int = 0

    def record_tech_stack(self, host: str, technologies: set[str] | list[str]) -> None:
        clean = {str(t).strip().lower() for t in (technologies or []) if str(t).strip()}
        if not clean:
            return
        with self._lock:
            self._tech_by_host.setdefault(host.lower(), set()).update(clean)
            self._last_updated_ms = int(time.time() * 1000)

    def record_auth_info(
        self,
        host: str,
        *,
        has_session_cookies: bool = False,
        has_auth_header: bool = False,
        has_api_key: bool = False,
        auth_cookie_names: set[str] | None = None,
    ) -> None:
        with self._lock:
            prev = self._auth_by_host.get(host.lower(), {})
            prev_cookies = set(prev.get("auth_cookie_names") or [])
            prev_cookies.update(auth_cookie_names or set())
            self._auth_by_host[host.lower()] = {
                "has_session_cookies": bool(prev.get("has_session_cookies") or has_session_cookies),
                "has_auth_header": bool(prev.get("has_auth_header") or has_auth_header),
                "has_api_key": bool(prev.get("has_api_key") or has_api_key),
                "auth_cookie_names": sorted(prev_cookies),
            }
            self._last_updated_ms = int(time.time() * 1000)

    def record_vuln_signal(
        self,
        *,
        endpoint: str,
        vuln_class: str,
        severity: str,
        confidence: int,
        source: str,
        evidence: str = "",
    ) -> None:
        ep_key = re.sub(r"/\d+(?=/|$)", "/{id}", (endpoint or "/").lower())
        with self._lock:
            bucket = self._signals_by_ep.setdefault(ep_key, [])
            if not any(s["vuln_class"] == vuln_class and s["source"] == source for s in bucket):
                bucket.append({
                    "endpoint": ep_key,
                    "vuln_class": vuln_class,
                    "severity": severity,
                    "confidence": confidence,
                    "source": source,
                    "evidence": evidence,
                    "timestamp_ms": int(time.time() * 1000),
                })
                if len(bucket) > MAX_SIGNALS_PER_ENDPOINT:
                    bucket.pop(0)
            self._last_updated_ms = int(time.time() * 1000)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "hosts_tracked": len(set(self._tech_by_host) | set(self._auth_by_host)),
                "tech_stack_by_host": {h: sorted(ts) for h, ts in self._tech_by_host.items()},
                "auth_patterns_by_host": dict(self._auth_by_host),
                "vuln_signals_by_endpoint": {ep: list(sigs) for ep, sigs in self._signals_by_ep.items()},
                "total_signals": sum(len(v) for v in self._signals_by_ep.values()),
                "last_updated_ms": self._last_updated_ms,
            }


GLOBAL_SCAN_KB = SharedScanKnowledgeBase()
_HYDRATED_PROJECT_RUNS_LOCK = threading.Lock()
_HYDRATED_PROJECT_RUNS: set[tuple[str, str]] = set()


def hydrate_scan_kb_from_project_store(
    store: Any | None,
    scan_kb: SharedScanKnowledgeBase | None = None,
) -> dict[str, Any]:
    """
    Read-only hydration of `SharedScanKnowledgeBase` (`GLOBAL_SCAN_KB`) from an existing
    project store's captured domain intelligence, HTTP response headers/cookies, tech stack,
    and validated HTTP findings (zero network I/O, idempotent per `(project_id, run_id)`).
    """
    kb = scan_kb if scan_kb is not None else GLOBAL_SCAN_KB
    if store is None:
        return kb.snapshot()
    try:
        proj = store.load_project() or {}
    except Exception:
        proj = {}
    pid = str(proj.get("project_id") or "")
    rid = str(store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    seed = str((proj.get("manifest") or {}).get("seed_url") or proj.get("seed_url") or "")
    pdom = str((proj.get("manifest") or {}).get("primary_domain") or proj.get("primary_domain") or "").strip().lower()
    host = (urllib.parse.urlparse(seed).hostname or pdom or "").strip().lower()
    if not host and not pid:
        return kb.snapshot()

    cache_k = (pid, rid)
    if kb is GLOBAL_SCAN_KB and pid:
        with _HYDRATED_PROJECT_RUNS_LOCK:
            if cache_k in _HYDRATED_PROJECT_RUNS and kb.snapshot()["hosts_tracked"] > 0:
                return kb.snapshot()

    di = {}
    try:
        di = (
            (store.load_run_dataset(rid, "nexus_domain_intelligence", None) if (rid and hasattr(store, "load_run_dataset")) else None)
            or store.load_dataset("nexus_domain_intelligence", {})
            or {}
        )
    except Exception:
        di = {}
    if not di and getattr(store, "project_dir", None):
        ws_di = Path(store.project_dir) / "workspace_inject" / "domain_intelligence.json"
        if ws_di.is_file():
            try:
                di = json.loads(ws_di.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                di = {}

    if isinstance(di, dict) and host:
        techs = [str(t).strip() for t in (di.get("technologies") or di.get("cdn_waf") or []) if str(t).strip()]
        if techs:
            kb.record_tech_stack(host, techs)
        live_hdrs = di.get("live_headers") if isinstance(di.get("live_headers"), dict) else {}
        live_status = int(di.get("live_http_status") or 0)
        if live_hdrs or live_status:
            eff_url = seed if seed.startswith(("http://", "https://")) else f"https://{host}/"
            res_p = analyze_http_exchange_passively(
                url=eff_url,
                method="GET",
                request_headers={},
                status_code=live_status or 200,
                response_headers={str(k): str(v) for k, v in live_hdrs.items()},
                response_body="",
                record_in_kb=(kb is GLOBAL_SCAN_KB),
            )
            if kb is not GLOBAL_SCAN_KB:
                for sig in (res_p.get("signals") or []):
                    kb.record_vuln_signal(
                        endpoint="/",
                        vuln_class=str(sig.get("check_id") or "passive_header"),
                        severity=str(sig.get("severity") or "info").lower(),
                        confidence=int(sig.get("confidence") or 80),
                        source="burp_ai_passive_intel",
                        evidence=str(sig.get("title") or "")[:120],
                    )
        auth_surfs = [str(a).lower() for a in (di.get("auth_surfaces") or []) if a]
        if auth_surfs or host:
            kb.record_auth_info(
                host,
                has_session_cookies=any("cookie" in a or "session" in a or "login" in a for a in auth_surfs),
                has_auth_header=any("bearer" in a or "jwt" in a or "oauth" in a or "auth" in a for a in auth_surfs),
                has_api_key=any("api_key" in a or "apikey" in a or "x-api" in a for a in auth_surfs),
            )

    try:
        p08 = (
            (store.load_run_dataset(rid, "p08_validated_findings", None) if (rid and hasattr(store, "load_run_dataset")) else None)
            or store.load_dataset("p08_validated_findings", {})
            or {}
        )
    except Exception:
        p08 = {}
    for f in list((p08.get("all_findings") if isinstance(p08, dict) else None) or [])[:40]:
        if not isinstance(f, dict):
            continue
        ep = str(f.get("endpoint") or f.get("affected_endpoint") or "/").strip() or "/"
        sev = str(f.get("severity") or "info").lower()
        vcls = str(f.get("methodology_id") or f.get("category") or f.get("cwe") or "passive_finding").strip()
        title = str(f.get("title") or "")[:120]
        if vcls and title:
            kb.record_vuln_signal(
                endpoint=ep if ep.startswith("/") else f"/{ep.split('/')[-1]}",
                vuln_class=vcls,
                severity=sev,
                confidence=80,
                source=f"project:{pid or 'active'}",
                evidence=HttpPrivacyRedactor.apply(title, PrivacyMode.STRICT)["redacted_text"],
            )

    if kb is GLOBAL_SCAN_KB and pid:
        with _HYDRATED_PROJECT_RUNS_LOCK:
            _HYDRATED_PROJECT_RUNS.add(cache_k)
    return kb.snapshot()


class AiAccessRefusedError(RuntimeError):
    """Policy refusal (never retried by HTTP circuit breakers), adapted from `ProviderEgressGate.kt`."""


class ProviderEgressGate:
    """Per-request uncached AI provider egress policy check (`ProviderEgressGate.kt`)."""

    def __init__(self, policy_fn: Callable[[str], str | None]) -> None:
        self._policy_fn = policy_fn

    def check_or_raise(self, backend_id: str) -> None:
        refusal = self._policy_fn(backend_id)
        if refusal is not None:
            raise AiAccessRefusedError(refusal)


class SecTier(str, enum.Enum):
    AUTO = "AUTO"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    BLOCKED = "BLOCKED"


class McpToolSecTierGate:
    """Headless MCP tool security-tier approval gate adapted from `ToolApprovalGate.kt`."""

    READ_ONLY_PREFIXES = (
        "strix_kb_",
        "strix_methodology_",
        "strix_route_skills",
        "strix_vrt_lookup",
        "strix_cve_lookup",
        "strix_dual_kb_query",
        "strix_kali_tools_discover",
        "strix_select_tools",
        "strix_plan_finding_investigation",
        "strix_check_missing_tools",
        "strix_optimize_tool_parameters",
        "strix_classify_tool_error",
        "strix_tool_effectiveness_summary",
        "strix_get_domain_intelligence",
        "strix_get_specialist_dispatch_plan",
        "strix_get_specialist_context",
        "strix_check_methodology_coverage",
        "strix_check_budget_and_depth",
        "ctf_query_",
        "ctf_discover_",
        "ctf_analyze_",
        "ctf_inspect_artifact_deep",
        "ctf_retrieve_",
        "ctf_status",
        "ctf100_status",
        "ctf100_query_",
        "ctf100_re_pwn_triage",
        "strix_mob_",
        # Offline / local read-only 20-tool ecosystem static & KB analyzers (network probes stay APPROVAL_REQUIRED)
        "strix_eco_semgrep_scan",
        "strix_eco_bandit_sast",
        "strix_eco_trivy_vuln_scan",
        "strix_eco_osv_sca_scan",
        "strix_eco_gitleaks_audit",
        "strix_eco_trufflehog_audit",
        "strix_eco_checkov_iac_scan",
        "strix_eco_hadolint_dockerfile",
        "strix_eco_kubesec_manifest",
        "strix_eco_mobile_masvs_inspect",
        "strix_eco_jwt_security_audit",
        "strix_eco_sarif_correlate",
        "strix_eco_mcp_security_audit",
        "strix_eco_knowledge_navigator",
    )

    @classmethod
    def classify_tool(cls, tool_name: str) -> SecTier:
        tn = (tool_name or "").strip()
        if not tn:
            return SecTier.BLOCKED
        if tn.startswith(cls.READ_ONLY_PREFIXES):
            return SecTier.AUTO
        if tn.startswith(("strix_", "ctf_", "ctf100_")):
            return SecTier.APPROVAL_REQUIRED
        return SecTier.BLOCKED

    @classmethod
    def evaluate(cls, tool_name: str, *, operator_approved: bool = False) -> dict[str, Any]:
        tier = cls.classify_tool(tool_name)
        allowed = (tier == SecTier.AUTO) or (tier == SecTier.APPROVAL_REQUIRED and operator_approved)
        return {
            "tool_name": tool_name,
            "sec_tier": tier.value,
            "allowed": allowed,
            "decision": "AUTO_APPROVED" if tier == SecTier.AUTO else ("OPERATOR_APPROVED" if allowed else "DENIED_FAIL_CLOSED"),
        }

    @classmethod
    def scrub_mcp_response(cls, resp: dict[str, Any], mode: PrivacyMode = PrivacyMode.BALANCED) -> dict[str, Any]:
        """Scrub outbound MCP tool result content blocks cleanly without corrupting JSON structure."""
        if not isinstance(resp, dict):
            return resp
        content = resp.get("content")
        if not isinstance(content, list):
            return resp

        def _scrub_json_node(node: Any) -> Any:
            if isinstance(node, str):
                return HttpPrivacyRedactor.apply(node, mode).get("redacted_text", node)
            if isinstance(node, list):
                return [_scrub_json_node(x) for x in node]
            if isinstance(node, dict):
                return {k: _scrub_json_node(v) for k, v in node.items()}
            return node

        changed = False
        new_content: list[Any] = []
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str) and item["text"]:
                raw_txt = item["text"]
                red_txt = raw_txt
                s_strip = raw_txt.lstrip()
                if s_strip.startswith(("{", "[")):
                    try:
                        parsed = json.loads(raw_txt)
                        scrubbed = _scrub_json_node(parsed)
                        cand_txt = json.dumps(scrubbed, indent=2)
                        if scrubbed != parsed:
                            red_txt = cand_txt
                    except Exception:
                        red_txt = HttpPrivacyRedactor.apply(raw_txt, mode).get("redacted_text", raw_txt)
                else:
                    red_txt = HttpPrivacyRedactor.apply(raw_txt, mode).get("redacted_text", raw_txt)
                if red_txt != raw_txt:
                    item = {**item, "text": red_txt}
                    changed = True
            new_content.append(item)
        return {**resp, "content": new_content} if changed else resp
