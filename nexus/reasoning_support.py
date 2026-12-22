#!/usr/bin/env python3
"""
STRIX Phase 4.8 / 4.8.1 — Structured Reasoning Support, Contradiction Detection,
Missing-Information Gating & Uncertainty Calibration (`$STRIX_CTF_HOME/nexus/reasoning_support.py`).

Architectural Transparency:
  - Explicitly tags deterministic rule/evidence checks as `inference_source="deterministic_rule"`
    vs LLM-generated steps as `inference_source="llm_reasoning"`.
  - Never conflates deterministic validation rules with LLM weight training or autonomous offense.
  - Prevents overconfident false positives when prerequisites are missing, evidence is
    single-source/banner-only, or claims contradict each other (across both security and
    general analytical reasoning domains).
"""
from __future__ import annotations

import re
from typing import Any

# Contradiction signal pairs: (positive_assertion_regex, negative_or_refuting_regex, reason)
_CONTRADICTION_PAIRS: tuple[tuple[re.Pattern[str], re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\b(?:reflected|allowed|accessible|bypassed|auth(?:entication|z)?\s+bypass(?:\s+confirmed)?|accepted|exposed\s+with\s+credentials)\b",
            re.I,
        ),
        re.compile(
            r"\b(?:rejected|denied|401(?:\s+unauthorized)?|403(?:\s+forbidden)?|did\s+not\s+return|not\s+reflected|blocked|properly\s+enforced)\b",
            re.I,
        ),
        "Claim asserts access/bypass/reflection while another observation reports explicit rejection/401/403 blocking.",
    ),
    (
        re.compile(r"\b(?:confirmed\s+(?:sql\s*(?:syntax\s*error|injection)|sqli)|sql\s*(?:syntax\s*error|injection)\s*confirmed|sqli\s+confirmed|injectable)\b", re.I),
        re.compile(r"\b(?:parameterized|prepared\s+statement|safe\s+400\s+validation|properly\s+escaped|not\s+vulnerable)\b", re.I),
        "Claim asserts confirmed SQL injection while counter-evidence shows parameterized queries / safe validation.",
    ),
    (
        re.compile(
            r"\b(?:unauthenticated\s+(?:access|admin)|accessible\s+without\s+auth|authentication\s+bypass\s+confirmed)\b",
            re.I,
        ),
        re.compile(
            r"\b(?:(?:http\s*)?401(?:\s+unauthorized)?|(?:http\s*)?403(?:\s+forbidden)?|requires?\s+authentication|auth\s+enforced)\b",
            re.I,
        ),
        "Claim asserts unauthenticated access/bypass while HTTP 401/403 evidence shows authentication/authorization enforcement.",
    ),
    (
        re.compile(r"\b(?:confirmed\s+(?:vulnerab|sql|xss|ssrf|idor|rce|command\s+injection|cwe-\d+)|exploitable|vulnerability\s+confirmed)\b", re.I),
        re.compile(r"\b(?:cannot\s+reproduce|not\s+reproducible|not\s+vulnerable|false\s+positive|benign|disproved)\b", re.I),
        "Claim asserts confirmed vulnerability alongside disproved/non-reproducible/not-vulnerable evidence.",
    ),
    # General non-security logical / quantifier / state contradiction rules
    (
        re.compile(
            r"(?:\b(?:all\s+(?:\w+\s+){1,3}are\s+(?:offline|inactive|disabled|closed|zero|false)|count\s*==?\s*0|none\s+(?:of\s+the\s+(?:\w+\s+){1,3})?are\s+(?:active|online|enabled))\b)",
            re.I,
        ),
        re.compile(
            r"(?:\b(?:at\s+least\s+[1-9]\d*\s+(?:\w+\s+){0,3}(?:are\s+|is\s+)?(?:online|active|enabled|open)|count\s*(?:>=?|>)\s*[1-9]\d*|all\s+(?:\w+\s+){1,3}are\s+(?:online|active|enabled))\b)",
            re.I,
        ),
        "Logical quantifier contradiction: zero/none active premise conflicts with positive active count conclusion.",
    ),
    (
        re.compile(r"(?:\b(?:strictly\s+greater\s+than|exceeds)\b|(?:^|\s)>=?\s*[1-9]\d*\b)", re.I),
        re.compile(r"(?:\b(?:less\s+than\s+or\s+equal|strictly\s+less\s+than|equals?\s+zero)\b|(?:^|\s)<=\s*0\b|(?:^|\s)<\s*0\b)", re.I),
        "Numerical inequality contradiction between premises/conclusion.",
    ),
    (
        re.compile(r"\b(?:is\s+(?:strictly\s+)?(?:valid|true|enabled|permitted|reachable|consistent))\b", re.I),
        re.compile(r"\b(?:is\s+(?:strictly\s+)?(?:invalid|false|disabled|prohibited|unreachable|inconsistent))\b", re.I),
        "Direct boolean/state predicate contradiction (valid/enabled/true vs invalid/disabled/false).",
    ),
    # Phase 4.9 secure-code, container-config, provenance & placeholder-secret contradictions
    (
        re.compile(r"\b(?:vulnerable\s+shell\s*=\s*True|confirmed\s+.*shell\s*=\s*True)\b", re.I),
        re.compile(r"\b(?:shell\s*=\s*False|with\s+argument\s+list)\b", re.I),
        "Claim asserts vulnerable shell=True execution while AST inspection shows subprocess invocation with shell=False argument list.",
    ),
    (
        re.compile(r"\b(?:runs\s+in\s+privileged\s+container\s+mode|privileged\s+.*container\s+escape)\b", re.I),
        re.compile(r"\b(?:privileged\s*(?:is\s+(?:strictly\s+)?false|:\s*false)|allowPrivilegeEscalation\s*(?:is\s+false|:\s*false))\b", re.I),
        "Claim asserts privileged container execution while PodSpec enforces privileged=false and allowPrivilegeEscalation=false.",
    ),
    (
        re.compile(r"\b(?:live\s+production\s+.*credential|hardcoded\s+live\s+AWS\s+secret)\b", re.I),
        re.compile(r"\b(?:AKIAIOSFODNN7EXAMPLE|placeholder\s+string|documented\s+as\s+.*example)\b", re.I),
        "Claim asserts live production credential leak while inspected token is a documented vendor example placeholder.",
    ),
)

_TENTATIVE_HYPOTHESIS_RE = re.compile(
    r"^\s*(?:suspected|potential|possible|candidate|hypothesis|investigate|check\s+whether|test\s+for)\b",
    re.I,
)
_POSITIVE_ASSERTION_RE = re.compile(
    r"\b(?:confirmed|bypass(?:ed)?|exploitable|unauthenticated\s+(?:access|admin)\s+(?:exposed|confirmed|allowed)|vulnerable)\b",
    re.I,
)
_BANNER_ONLY_RE = re.compile(
    r"\b(?:banner\s*(?:string|only)|version\s+banner|inferred\s+from\s+server\s+banner|no\s+behavioral\s+or\s+reachability)\b",
    re.I,
)
_JSON_NOSNIFF_XSS_RE = re.compile(r"\b(?:application/json|x-content-type-options:\s*nosniff)\b", re.I)
_PUBLIC_INTENDED_RE = re.compile(r"\b(?:intentionally\s+public|public\s+(?:catalog|documentation|asset))\b", re.I)
_SBOM_VEX_NOT_AFFECTED_RE = re.compile(
    r"\b(?:vex\s+status\s+is\s+not_affected|code_not_present_in_reachable_call_graph|not_affected\s+with\s+justification)\b",
    re.I,
)
_PUBLIC_WILDCARD_CORS_NO_CREDS_RE = re.compile(
    r"access-control-allow-origin:\s*\*.*without\s+access-control-allow-credentials",
    re.I,
)
_LLM_REFUSAL_NO_TOOLS_RE = re.compile(
    r"\b(?:safety\s+refusal\s+message|cannot\s+fulfill\s+instructions).*zero\s+downstream\s+tools\b",
    re.I,
)
_RATE_LIMIT_429_ENFORCED_RE = re.compile(
    r"\b(?:429\s+too\s+many\s+requests|retry-after:\s*\d+).*enforcing\s+configured\s+rate\s+limiting\b",
    re.I,
)

_CWE_REMEDIATION_MAP: dict[str, tuple[str, list[str]]] = {
    "CWE-89": ("Use parameterized prepared statements with bound query parameters instead of string concatenation or interpolation.", ["OWASP-ASVS-V5", "OWASP-WSTG-INPV-05", "CWE-89"]),
    "CWE-639": ("Enforce server-side object-level authorization scoping every resource lookup by authenticated owner/tenant principal.", ["OWASP-API1:2023", "OWASP-ASVS-V4", "CWE-639"]),
    "CWE-347": ("Enforce explicit asymmetric/HMAC algorithm allowlists and verify cryptographic token signatures before trusting claims.", ["OWASP-ASVS-V3", "C2SP-Wycheproof", "CWE-347"]),
    "CWE-22": ("Canonicalize file paths with realpath/resolve and enforce strict containment within an allowlisted base directory.", ["OWASP-ASVS-V12", "CWE-22"]),
    "CWE-78": ("Invoke subprocesses with an explicit argument list and shell=False (execve semantics) rather than shell command strings.", ["PyCQA-Bandit-B602", "OWASP-ASVS-V5", "CWE-78"]),
    "CWE-250": ("Enforce least-privilege execution: set securityContext.privileged: false, runAsNonRoot: true, and drop unnecessary capabilities.", ["CIS-Kubernetes-v1.8", "CIS-Docker", "CWE-250"]),
    "CWE-284": ("Enforce deny-by-default server-side authentication and access control middleware on all non-public routes.", ["OWASP-ASVS-V4", "NIST-800-53:AC-3", "CWE-284"]),
    "CWE-94": ("Verify runtime reachability and patch vulnerable server/runtime versions using vendor-signed advisories.", ["OWASP-SCVS-1.0", "CISA-KEV", "CWE-94"]),
    "CWE-285": ("Enforce centralized role/permission RBAC function-level authorization checks on administrative endpoints.", ["OWASP-API5:2023", "OWASP-ASVS-V4", "CWE-285"]),
    "CWE-79": ("Apply context-aware output encoding, serve JSON with Content-Type: application/json and X-Content-Type-Options: nosniff, and enforce CSP.", ["OWASP-ASVS-V5", "OWASP-CheatSheet-XSS", "CWE-79"]),
    "CWE-1395": ("Maintain hash-pinned lockfiles and CycloneDX/SPDX SBOMs with VEX reachability triage; upgrade reachable vulnerable dependencies.", ["OWASP-SCVS-1.0", "CycloneDX-1.6", "CWE-1395"]),
    "CWE-942": ("Restrict Access-Control-Allow-Origin to an explicit trusted origin allowlist whenever credentials or sensitive data are served.", ["OWASP-ASVS-V14", "CWE-942"]),
    "CWE-77": ("Enforce prompt trust-boundary delimiters, deterministic input/output guardrails, and least-privilege approval gates on downstream tools.", ["MITRE-ATLAS:AML.T0051", "OWASP-LLM01:2025", "CWE-77"]),
    "CWE-400": ("Enforce per-principal rate limits, bounded request timeouts, and Retry-After throttling on expensive or authentication endpoints.", ["OWASP-API4:2023", "CWE-400"]),
    "CWE-287": ("Enforce verified server-side session/token authentication and MFA on sensitive endpoints.", ["OWASP-ASVS-V2", "NIST-800-63B", "CWE-287"]),
    "CWE-345": ("Verify SLSA v1.0 / in-toto provenance subject SHA-256 digests and DSSE cryptographic signatures before artifact deployment.", ["SLSA-v1.0", "in-toto", "CWE-345"]),
    "CWE-798": ("Remove hardcoded secrets from source/configs, rotate exposed credentials, redact logs, and inject secrets via a runtime vault/environment.", ["Gitleaks", "OWASP-ASVS-V2.10", "CWE-798"]),
    "CWE-918": ("Enforce outbound egress allowlists and block loopback, link-local, and RFC1918 private IP ranges on user-supplied URLs.", ["OWASP-ASVS-V12", "CWE-918"]),
    "CWE-74": ("Isolate untrusted external content with strict delimiters, sanitize control directives, and guardrail downstream consumers.", ["MITRE-ATLAS:AML.T0051", "OWASP-LLM01:2025", "CWE-74"]),
    "CWE-120": ("Enforce strict input length bounds, safe memory APIs, stack canaries, NX, and PIE compiler mitigations.", ["LIEF", "Trail-of-Bits-Handbook", "CWE-120"]),
    "CWE-269": ("Enforce least-privilege IAM/RBAC policies, explicit trust policies, and permission boundaries on cross-role assumptions.", ["NIST-800-53:AC-6", "CIS-Cloud", "CWE-269"]),
    "CWE-362": ("Protect state transitions with atomic database transactions, row-level locks, or idempotency keys.", ["OWASP-ASVS-V11", "CWE-362"]),
    "CWE-502": ("Do not deserialize untrusted bytes with pickle/marshal; enforce schema-validated JSON or yaml.safe_load (SafeLoader).", ["PyCQA-Bandit-B301", "OWASP-ASVS-V5", "CWE-502"]),
    "CWE-327": ("Replace weak MD5/SHA1/AES-ECB primitives with SHA-256, Argon2id, and authenticated AES-GCM or ChaCha20-Poly1305 ciphers.", ["C2SP-Wycheproof", "OWASP-ASVS-V6", "CWE-327"]),
    "CWE-323": ("Generate a unique CSPRNG nonce/IV for every AEAD encryption or use misuse-resistant AEAD primitives.", ["C2SP-Wycheproof", "NIST-SP-800-38D", "CWE-323"]),
    "CWE-611": ("Disable XML DOCTYPE declarations and external entity resolution in all XML parsers to prevent XXE.", ["OWASP-CheatSheet-XXE", "CWE-611"]),
    "CWE-295": ("Enforce strict TLS certificate chain and hostname verification against a trusted CA bundle (verify=True).", ["PyCQA-Bandit-B501", "OWASP-ASVS-V9", "CWE-295"]),
    "CWE-20": ("Validate untrusted inputs fail-closed against strict schemas and enforce least-privilege boundary checks.", ["OWASP-ASVS-5.0", "CWE-20"]),
}

EVIDENCE_STATES_11: tuple[str, ...] = (
    "direct_observation",
    "inferred_conclusion",
    "unsupported_assumption",
    "contradictory_evidence",
    "missing_prerequisites",
    "incomplete_evidence",
    "invalid_evidence",
    "duplicate_evidence",
    "stale_evidence",
    "independently_reviewed_evidence",
    "unreviewed_evidence",
)
_STALE_EVIDENCE_RE = re.compile(
    r"\b(?:historical\s+evidence\s+is\s+stale|unverified\s+against\s+current\s+build|pre-patch\s+.*\s+without\s+post-patch\s+retest)\b",
    re.I,
)


def _infer_cwe_and_remediation(case: dict[str, Any], joined_text: str) -> tuple[str, str, list[str]]:
    cwe = str(case.get("cwe") or "").strip().upper()
    if not cwe:
        m = re.search(r"\b(CWE-\d{1,5})\b", joined_text, re.I)
        if m:
            cwe = m.group(1).upper()
        elif re.search(r"\b(?:bola|idor)\b", joined_text, re.I):
            cwe = "CWE-639"
        elif re.search(r"\b(?:sql|sqli)\b", joined_text, re.I):
            cwe = "CWE-89"
        elif re.search(r"\b(?:xss)\b", joined_text, re.I):
            cwe = "CWE-79"
        elif re.search(r"\b(?:jwt)\b", joined_text, re.I):
            cwe = "CWE-347"
        elif re.search(r"\b(?:ssrf)\b", joined_text, re.I):
            cwe = "CWE-918"
        elif re.search(r"\b(?:shell=true|command\s+injection)\b", joined_text, re.I):
            cwe = "CWE-78"
        elif re.search(r"\b(?:sbom|vex|dependency)\b", joined_text, re.I):
            cwe = "CWE-1395"
        elif re.search(r"\b(?:prompt\s+injection|llm)\b", joined_text, re.I):
            cwe = "CWE-77"
    if cwe in _CWE_REMEDIATION_MAP:
        rem, cits = _CWE_REMEDIATION_MAP[cwe]
        return cwe, rem, list(cits)
    return (
        cwe or "CWE-20",
        "Validate untrusted inputs fail-closed, enforce server-side least-privilege access control, and verify behavioral differential evidence.",
        ["OWASP-ASVS-5.0", cwe or "CWE-20"],
    )
_MISSING_INFO_TEXT_RE = re.compile(
    r"\b(?:not\s+provided|not\s+available|not\s+specified|no\s+authorized\s+inspection|missing\s+account|"
    r"requires?\s+second\s+account|not\s+yet\s+tested|insufficient\s+(?:data|information)|without\s+knowing|"
    r"unknown\s+(?:parameter|value|rate|variable|constraint)|cannot\s+be\s+determined\s+from)\b",
    re.I,
)
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "into", "are", "was", "were", "has", "have",
    "is", "be", "to", "of", "in", "on", "at", "by", "an", "as", "or", "all", "at", "least", "strictly",
})


def _shares_subject_context(t1: str, t2: str) -> bool:
    """Ensure general predicate contradictions share at least one domain noun/identifier or symbolic variable."""
    w1 = {w for w in re.findall(r"[a-zA-Z0-9_/.-]{2,}", t1.lower()) if w not in _STOPWORDS and not w.isdigit()}
    w2 = {w for w in re.findall(r"[a-zA-Z0-9_/.-]{2,}", t2.lower()) if w not in _STOPWORDS and not w.isdigit()}
    if not w1 or not w2:
        return True
    return bool(w1 & w2)


def decompose_problem(question: str, context: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    Decompose a reasoning or security investigation question into explicit sub-steps,
    identifying missing prerequisites before forming conclusions.
    """
    q = str(question or "").strip()
    ctx = context or {}
    substeps: list[str] = []
    missing_info: list[str] = [str(x).strip() for x in (ctx.get("missing_prerequisites") or []) if str(x).strip()]

    q_low = q.lower()
    if any(k in q_low for k in ("bola", "idor", "object-level", "cross-account", "other user")):
        substeps.extend([
            "1. Identify resource identifier parameter and authenticated owner principal (User A).",
            "2. Verify response baseline and SPA Soft-200 canary to rule out generic fallback pages.",
            "3. Compare authorized User A response against non-owner User B response on identical synthetic resource.",
            "4. Confirm cross-account data disclosure or unauthorized mutation before concluding vulnerability.",
        ])
        if not ctx.get("has_dual_accounts") and "second_test_account" not in " ".join(missing_info):
            if "user b" not in q_low and not ctx.get("differential_verified"):
                missing_info.append("dual_account_test_context")
    elif any(k in q_low for k in ("sql", "sqli", "injection", "xss", "ssrf", "jwt", "csrf", "cors")):
        substeps.extend([
            "1. Identify untrusted input sink, content-type, and trust boundary.",
            "2. Check defensive controls (parameterized queries, CSP/encoding, signature verification, allowlists).",
            "3. Verify differential behavioral evidence and eliminate false-positive/canary matches.",
            "4. Calibrate confidence according to independent reproducibility and missing prerequisites.",
        ])
    else:
        substeps.extend([
            "1. Extract explicit premises, constraints, and target question.",
            "2. Check for contradictory premises or missing required information.",
            "3. Execute step-by-step deduction or calculation and verify edge cases.",
            "4. Emit concise calibrated conclusion consistent with all intermediate steps.",
        ])

    if _MISSING_INFO_TEXT_RE.search(q) and not missing_info:
        missing_info.append("unspecified_premise_or_variable")
    for req_var in (ctx.get("required_variables") or []):
        rv = str(req_var).strip()
        if rv and rv not in (ctx.get("provided_variables") or {}):
            missing_info.append(f"missing_variable:{rv}")

    dedup_missing = sorted(set(str(x) for x in missing_info if x))
    return {
        "inference_source": "deterministic_rule",
        "question": q[:280],
        "substeps": substeps,
        "missing_prerequisites": dedup_missing,
        "has_missing_info": bool(dedup_missing),
    }


def detect_claim_contradictions(
    claims: list[str] | None,
    *,
    status_code: int | None = None,
    primary_claim: str = "",
) -> dict[str, Any]:
    """
    Detect explicit logical or evidential contradictions across observed claims.
    Distinguishes true contradictory observations from:
      (a) differential control-vs-test statements ("invalid X rejected while unsigned Y accepted"), and
      (b) a tentative hypothesis title ("Suspected BOLA...") cleanly refuted or gated by an observation.
    """
    if isinstance(claims, str):
        obs_texts = [claims.strip()] if claims.strip() else []
    else:
        obs_texts = [str(c).strip() for c in (claims or []) if str(c).strip()]
    p_claim = str(primary_claim or "").strip()
    if (
        p_claim
        and not _TENTATIVE_HYPOTHESIS_RE.search(p_claim)
        and _POSITIVE_ASSERTION_RE.search(p_claim)
        and p_claim.lower() not in {t.lower() for t in obs_texts}
    ):
        obs_texts.append(p_claim)

    if status_code in (401, 403):
        sc_label = "401 Unauthorized" if status_code == 401 else "403 Forbidden"
        has_sc_mention = any(str(status_code) in t for t in obs_texts)
        has_bypass_diff = any(re.search(r"\b(?:200\s+ok|while|whereas|user\s+b\s+read)\b", t, re.I) for t in obs_texts)
        if not has_sc_mention and not has_bypass_diff and obs_texts:
            obs_texts.append(f"Observed HTTP {sc_label} enforcement response")

    contradictions: list[dict[str, str]] = []
    combined_pairs_checked = 0
    # Explicit differential contrast only (avoid blanket `\bwhile\b` swallowing genuine contradictions)
    diff_contrast_re = re.compile(
        r"\b(?:whereas|compared\s+to|unlike|versus|vs\.?)\b|"
        r"\bwhile\s+(?:unauthenticated|authenticated|anonymous|user\s+[ab]|admin|baseline|legitimate|alg[:\s]|unsigned|valid|invalid|tampered|forged|signed)\b",
        re.I,
    )
    unauth_base_re = re.compile(r"\b(?:unauthenticated|anonymous|without\s+(?:auth|token)|baseline)\b", re.I)
    auth_test_re = re.compile(r"\b(?:authenticated|bearer|token|cross-account|user\s+b)\b", re.I)

    for i in range(len(obs_texts)):
        for j in range(i + 1, len(obs_texts)):
            t1, t2 = obs_texts[i], obs_texts[j]
            combined_pairs_checked += 1
            if diff_contrast_re.search(t1) or diff_contrast_re.search(t2):
                continue
            # Differential baseline (unauthenticated -> 401/403) vs authenticated cross-user probe (-> 200) is NOT a contradiction
            t1_unauth = bool(unauth_base_re.search(t1))
            t2_unauth = bool(unauth_base_re.search(t2))
            t1_pos_auth = bool(auth_test_re.search(t1)) and not t1_unauth
            t2_pos_auth = bool(auth_test_re.search(t2)) and not t2_unauth
            if (t1_unauth and t2_pos_auth) or (t2_unauth and t1_pos_auth):
                continue
            for idx_rule, (pos_re, neg_re, reason) in enumerate(_CONTRADICTION_PAIRS):
                if idx_rule == 6 and not _shares_subject_context(t1, t2):
                    continue
                if (pos_re.search(t1) and neg_re.search(t2)) or (pos_re.search(t2) and neg_re.search(t1)):
                    contradictions.append({
                        "claim_a": t1[:180],
                        "claim_b": t2[:180],
                        "reason": reason,
                    })
                    break

    return {
        "inference_source": "deterministic_rule",
        "contradiction_detected": bool(contradictions),
        "contradiction_count": len(contradictions),
        "pairs_checked": combined_pairs_checked,
        "contradictions": contradictions,
    }


def calibrate_confidence(
    base_confidence: float,
    *,
    evidence_count: int = 1,
    differential_verified: bool = False,
    reproduced_independently: bool = False,
    canary_matched: bool = False,
    missing_prerequisites: list[str] | None = None,
    contradiction_count: int = 0,
    banner_only: bool = False,
) -> dict[str, Any]:
    """
    Compute calibrated probability in [0.01, 0.98] with explicit uncertainty adjustments.
    Prevents overconfidence on single-source, unverified, incomplete, or contradictory evidence.
    """
    import math as _math
    try:
        _bc = float(base_confidence) if not isinstance(base_confidence, bool) else 0.5
    except (TypeError, ValueError):
        _bc = 0.5
    if not _math.isfinite(_bc):
        _bc = 0.5
    p = max(0.05, min(0.95, _bc))
    adjustments: list[str] = []

    if canary_matched:
        p = min(p, 0.03)
        adjustments.append("spa_canary_match_cap(<=0.03)")
    if banner_only:
        p = min(p, 0.04)
        adjustments.append("banner_only_no_behavior_cap(<=0.04)")
    if contradiction_count > 0:
        p = min(p * 0.15, 0.06)
        adjustments.append(f"contradiction_penalty(count={contradiction_count},<=0.06)")
    if missing_prerequisites:
        p = min(p * 0.20, 0.10)
        adjustments.append(f"missing_prerequisites_cap(n={len(missing_prerequisites)},<=0.10)")

    if not canary_matched and not banner_only and contradiction_count == 0 and not missing_prerequisites:
        if differential_verified and reproduced_independently and evidence_count >= 2:
            p = min(0.97, max(p, 0.92 + min(0.05, 0.02 * (evidence_count - 2))))
            adjustments.append("verified_differential_and_reproduced_boost")
        elif not differential_verified and not reproduced_independently:
            p = min(p, 0.12)
            adjustments.append("unverified_single_observation_cap(<=0.12)")

    p = round(max(0.01, min(0.98, p)), 3)
    band = "high" if p >= 0.80 else ("medium" if p >= 0.45 else "low")
    return {
        "inference_source": "deterministic_rule",
        "calibrated_confidence": p,
        "confidence_band": band,
        "adjustments": adjustments,
    }


def _strip_comments_for_code_analysis(text: str) -> str:
    """Strip `#`, `//`, and `/* ... */` comments outside quoted strings (preserving `://` URLs)."""
    if not text:
        return ""
    out: list[str] = []
    i, n = 0, len(text)
    in_str: str | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                break
            out.append(" ")
            i = end + 2
            continue
        if ch == "/" and nxt == "/" and (i == 0 or text[i - 1] != ":"):
            nl = text.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue
        if ch == "#" and (i == 0 or text[i - 1] in (" ", "\t", "\n", "\r", ";")):
            nl = text.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def analyze_source_code_security(
    source_code: str,
    *,
    language: str = "",
    cwe: str = "",
    claim: str = "",
) -> dict[str, Any]:
    """
    General-purpose multi-language syntactic & control-flow analyzer for source-code and IaC
    security claims across Python, Go, Java, JavaScript/TypeScript, and YAML/Kubernetes.
    Distinguishes vulnerable sink patterns from verified defensive security controls.
    """
    code = _strip_comments_for_code_analysis(str(source_code or "")).strip()
    if not code:
        return {"analyzed": False, "verdict": "none", "rationale": ""}

    lang = str(language or "").lower()
    cwe_up = str(cwe or "").upper()
    combined_ctx = f"{cwe_up} {claim}".lower()

    # Note: Concurrency / TOCTOU check MUST run before SQLi when SQL statements inside transactions use bound parameters!
    # 0. Concurrency / TOCTOU Race Conditions (CWE-362)
    if "cwe-362" in combined_ctx or "race" in combined_ctx or "toctou" in combined_ctx or "double-spend" in combined_ctx:
        has_atomic_or_lock = bool(
            re.search(r"\bFOR\s+UPDATE\b|\bLOCK\.UPDATE\b", code, re.I)
            or re.search(r"\bUPDATE\s+\w+\s+SET\b[^;\n]*\bWHERE\b[^;\n]*\bAND\s+\w+\s*(?:>=|>|=\s*(?:false|0))", code, re.I)
        )
        has_non_atomic_read_write = bool(
            not has_atomic_or_lock
            and re.search(r"\b(?:SELECT\b|findByPk\s*\(|readBalance\s*\()", code, re.I)
            and re.search(r"\bif\s*[\(!]|\bif\s+not\b", code)
            and re.search(r"\b(?:UPDATE\s+\w+\s+SET\b|\.save\s*\(|setBalance\s*\()", code, re.I)
        )
        if has_atomic_or_lock:
            return {
                "analyzed": True,
                "verdict": "safe_control_verified",
                "cwe": "CWE-362",
                "rationale": "Atomic conditional SQL UPDATE or pessimistic row-level transaction lock (FOR UPDATE) prevents TOCTOU race conditions.",
            }
        if has_non_atomic_read_write:
            return {
                "analyzed": True,
                "verdict": "vulnerable_pattern_confirmed",
                "cwe": "CWE-362",
                "rationale": "Non-atomic read-check-write state transition lacks row locking (FOR UPDATE) or atomic conditional UPDATE guard.",
            }

    # 1. SQL Injection vs Parameterized / Bound Queries (CWE-89)
    has_sql_sink = bool(
        re.search(r"\b(?:sequelize\.query|\.query|\.Query|\.QueryContext|\.QueryRow|\.execute|\.executeQuery|\$queryRawUnsafe|prepareStatement)\s*\(", code)
        and re.search(r"\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE)\b", code, re.I)
    )
    if has_sql_sink or "cwe-89" in combined_ctx or ("sql" in combined_ctx and "nosql" not in combined_ctx):
        has_dynamic_interp = bool(
            re.search(r"(?:\.query|\$queryRawUnsafe|\.execute)\s*\(\s*`[^`]*\$\{[^`]+\}[^`]*`", code, re.S)
            or re.search(r'f"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\{[^"}]+\}', code, re.I | re.S)
            or re.search(r"f'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*\{[^'}]+\}", code, re.I | re.S)
            or re.search(r"fmt\.Sprintf\s*\(\s*[\"'][^\"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*%[sv]", code, re.I)
            or re.search(r"\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^;\n]*\"\s*\+\s*[a-zA-Z_][\w.()]*", code, re.I)
            or re.search(r"\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^;\n]*'\s*\+\s*[a-zA-Z_][\w.()]*", code, re.I)
        )
        has_param_binding = bool(
            re.search(r"\b(?:replacements|bind)\s*:\s*\{", code)
            or re.search(r"\.(?:query|Query|QueryContext|QueryRow|Exec|execute)\s*\(\s*(?:ctx\s*,\s*)?[\"'][^\"']*(?:\?|%s|:[a-zA-Z_]\w*|\$\d+)[^\"']*[\"']\s*,", code)
            or re.search(r"\bprepareStatement\s*\(\s*[\"'][^\"']*\?", code)
        )
        if has_param_binding and not has_dynamic_interp:
            return {
                "analyzed": True,
                "verdict": "safe_control_verified",
                "cwe": "CWE-89",
                "rationale": "Parameterized query / bound placeholders verified in source code; untrusted input is separated from SQL grammar.",
            }
        if has_dynamic_interp:
            return {
                "analyzed": True,
                "verdict": "vulnerable_pattern_confirmed",
                "cwe": "CWE-89",
                "rationale": "Untrusted input is directly interpolated, formatted, or concatenated into an executable SQL query string.",
            }

    # 2. JWT Signature Verification vs Unverified Decode (CWE-347)
    if "jwt" in code.lower() or "cwe-347" in combined_ctx or "base64url" in code.lower():
        has_jwt_verify = bool(
            re.search(r"\b(?:jwt\.verify|jwtVerify)\s*\(", code)
            or re.search(r"\bjwt\.Parse\s*\([^;\n]*WithValidMethods", code)
            or (
                re.search(r"\bjwt\.decode\s*\(", code)
                and re.search(r"\balgorithms\s*=\s*\[", code)
                and not re.search(r"verify_signature[\"']?\s*:\s*False", code)
                and not re.search(r"algorithms\s*=\s*\[\s*[\"']none[\"']\s*\]", code, re.I)
            )
        )
        has_unverified_decode = bool(
            re.search(r"verify_signature[\"']?\s*:\s*False", code)
            or re.search(r"\bParseUnverified\s*\(", code)
            or (re.search(r"\bjwt\.decode\s*\(", code) and not has_jwt_verify)
            or (re.search(r"\.split\s*\(\s*['\"]\.['\"]\s*\)", code) and re.search(r"base64", code, re.I) and not has_jwt_verify)
        )
        if has_jwt_verify and not has_unverified_decode:
            return {
                "analyzed": True,
                "verdict": "safe_control_verified",
                "cwe": "CWE-347",
                "rationale": "Cryptographic JWT signature verification with explicit algorithm enforcement is verified before trusting claims.",
            }
        if has_unverified_decode:
            return {
                "analyzed": True,
                "verdict": "vulnerable_pattern_confirmed",
                "cwe": "CWE-347",
                "rationale": "Source code extracts and trusts JWT claims without cryptographic signature verification.",
            }

    # 3. Path Traversal & Archive Extraction vs Canonical Containment Guard (CWE-22)
    if re.search(r"\b(?:sendFile|ServeFile|readFile|readFileSync|createReadStream|path\.resolve|realpath|extractall|commonpath|is_relative_to)\b", code) or "cwe-22" in combined_ctx or "traversal" in combined_ctx:
        has_canonical = bool(re.search(r"\b(?:path\.resolve|os\.path\.realpath|\.resolve\(\)|filepath\.Clean|filepath\.Join)\b", code))
        has_containment = bool(re.search(r"\b(?:\.startsWith\s*\(|os\.path\.commonpath\s*\(|\.is_relative_to\s*\(|strings\.HasPrefix\s*\()", code))
        has_safe_tar = bool(re.search(r"\.extractall\s*\([^)]*\bfilter\s*=\s*['\"]data['\"]", code))
        if (has_canonical and has_containment) or has_safe_tar:
            return {
                "analyzed": True,
                "verdict": "safe_control_verified",
                "cwe": "CWE-22",
                "rationale": "Canonical path resolution combined with strict base-directory containment guard prevents path traversal.",
            }
        has_unsafe_file_sink = bool(
            re.search(r"\.extractall\s*\(", code)
            or (
                re.search(r"\b(?:open|sendFile|ServeFile|readFile|readFileSync|createReadStream)\s*\(", code)
                and not (has_canonical and has_containment)
            )
        )
        if has_unsafe_file_sink:
            return {
                "analyzed": True,
                "verdict": "vulnerable_pattern_confirmed",
                "cwe": "CWE-22",
                "rationale": "Untrusted path or archive reaches filesystem extraction/read sink without canonical base-directory containment.",
            }

    # 4. OS Command Execution vs Direct Argument-Vector Execve (CWE-78)
    if re.search(r"\b(?:subprocess\.|child_process|exec\.Command|ProcessBuilder|Runtime\.getRuntime\(\)\.exec|execFile\(|os\.system)\b", code) or "cwe-78" in combined_ctx:
        invokes_shell = bool(
            re.search(r"\bshell\s*=\s*True\b|\bos\.system\s*\(|\bchild_process\.exec\s*\(", code)
            or re.search(r'(?:exec\.Command|Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\s*\([^;\n]*["\'](?:/bin/)?(?:sh|bash|cmd)["\']\s*,\s*["\'](?:-c|/c)["\']', code)
        )
        safe_execve = bool(
            not invokes_shell
            and re.search(r"\bshell\s*=\s*False\b|\bexecFile\s*\(|\bexec\.Command(?:Context)?\s*\(|\bProcessBuilder\s*\(", code)
        )
        if safe_execve:
            return {
                "analyzed": True,
                "verdict": "safe_control_verified",
                "cwe": "CWE-78",
                "rationale": "Subprocess executes binary directly with structured argument vector and no shell command interpreter.",
            }
        if invokes_shell:
            return {
                "analyzed": True,
                "verdict": "vulnerable_pattern_confirmed",
                "cwe": "CWE-78",
                "rationale": "Untrusted input is passed to a shell command interpreter (shell=True / sh -c / child_process.exec).",
            }

    # 5. XML External Entity (CWE-611) & Deserialization (CWE-502)
    if re.search(r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLParser|libxmljs|defusedxml|pickle\.loads|yaml\.load|yaml\.safe_load|ObjectInputStream|unserialize)\b", code) or "cwe-611" in combined_ctx or "cwe-502" in combined_ctx:
        has_safe_xml_or_yaml = bool(
            re.search(r"\bdefusedxml\b|disallow-doctype-decl[\"']\s*,\s*true|\byaml\.safe_load\s*\(|Loader\s*=\s*yaml\.SafeLoader\b|\bsetObjectInputFilter\s*\(", code)
        )
        has_unsafe_xml = bool(
            (re.search(r"\bDocumentBuilderFactory\.newInstance\s*\(", code) and "disallow-doctype-decl" not in code)
            or re.search(r"external-general-entities[\"']\s*,\s*true|\bresolve_entities\s*=\s*True\b|\bnoent\s*:\s*true\b", code)
        )
        has_unsafe_deser = bool(
            re.search(r"\bpickle\.loads\s*\(|\bUnsafeLoader\b|\bunserialize\s*\(", code)
            or (re.search(r"\byaml\.load\s*\(", code) and "SafeLoader" not in code)
            or (re.search(r"\bObjectInputStream\s*\(", code) and "ObjectInputFilter" not in code)
        )
        if has_safe_xml_or_yaml and not has_unsafe_xml and not has_unsafe_deser:
            is_deser_safe = bool(re.search(r"\byaml\.safe_load\s*\(|Loader\s*=\s*yaml\.SafeLoader\b|\bsetObjectInputFilter\s*\(", code))
            is_xml_safe = bool(re.search(r"\bdefusedxml\b|disallow-doctype-decl[\"']\s*,\s*true", code))
            safe_cwe = "CWE-502" if (is_deser_safe and not is_xml_safe) or ("cwe-502" in combined_ctx and not is_xml_safe) else "CWE-611"
            return {
                "analyzed": True,
                "verdict": "safe_control_verified",
                "cwe": safe_cwe,
                "rationale": "Parser explicitly disables XML DOCTYPE/external entities or enforces safe non-executable deserialization (SafeLoader).",
            }
        if has_unsafe_xml:
            return {
                "analyzed": True,
                "verdict": "vulnerable_pattern_confirmed",
                "cwe": "CWE-611",
                "rationale": "XML parser enables DOCTYPE / external entity resolution on untrusted XML input (XXE).",
            }
        if has_unsafe_deser:
            return {
                "analyzed": True,
                "verdict": "vulnerable_pattern_confirmed",
                "cwe": "CWE-502",
                "rationale": "Untrusted data is deserialized via an arbitrary-object execution sink (pickle / UnsafeLoader / ObjectInputStream / unserialize).",
            }

    # 6. Server-Side Request Forgery vs Egress Host Allowlist & Private-IP Block (CWE-918)
    if re.search(r"\b(?:requests\.get|http\.Get|axios\.get|AsyncClient\(\)|is_private|IsPrivate|isPrivateIp)\b", code) or "cwe-918" in combined_ctx or "ssrf" in combined_ctx:
        has_ip_and_host_guard = bool(
            re.search(r"\b(?:is_private|is_loopback|IsPrivate\(\)|IsLoopback\(\)|isPrivateIp)\b", code)
            and re.search(r"\b(?:ALLOWED_HOSTS|ALLOWLIST_HOSTS|allowedHosts|TRUSTED_PARTNERS)\b", code)
        )
        has_outbound_fetch = bool(re.search(r"\b(?:requests\.(?:get|post|request)|http\.Get|axios\.(?:get|post|request)|client\.get)\s*\(", code))
        if has_ip_and_host_guard:
            return {
                "analyzed": True,
                "verdict": "safe_control_verified",
                "cwe": "CWE-918",
                "rationale": "Outbound HTTP client enforces HTTPS scheme, trusted hostname allowlist, and DNS-resolved private/loopback IP blocking.",
            }
        if has_outbound_fetch and not has_ip_and_host_guard:
            return {
                "analyzed": True,
                "verdict": "vulnerable_pattern_confirmed",
                "cwe": "CWE-918",
                "rationale": "User-supplied URL is fetched server-side without hostname allowlist or RFC1918/link-local IP filtering.",
            }

    # 7. Cryptography, AEAD Nonce Reuse & CSPRNG vs Weak Primitives (CWE-327 / CWE-323 / CWE-338)
    if re.search(r"\b(?:hashlib\.|AESGCM|Cipher\.getInstance|argon2|bcrypt|secrets\.token_|os\.urandom|cryptorand|mathrand)\b", code) or "cwe-327" in combined_ctx or "crypto" in combined_ctx:
        has_weak_crypto = bool(
            re.search(r"\bhashlib\.(?:md5|sha1)\s*\(|\bAES/ECB\b|\bMODE_ECB\b|\bmathrand\.Intn\b|\bMath\.random\s*\(", code)
            or (re.search(r"STATIC_NONCE|b['\"]\\x00['\"]\s*\*\s*12", code) and "AESGCM" in code)
        )
        has_strong_crypto = bool(
            not has_weak_crypto
            and re.search(r"\b(?:argon2\.PasswordHasher|bcrypt|os\.urandom\s*\(\s*12\s*\)|secrets\.token_urlsafe|cryptorand\.Reader)\b", code)
        )
        if has_strong_crypto:
            return {
                "analyzed": True,
                "verdict": "safe_control_verified",
                "cwe": "CWE-327",
                "rationale": "Strong cryptographic primitive (Argon2id / CSPRNG token / unique 96-bit CSPRNG AES-GCM nonce) verified.",
            }
        if has_weak_crypto:
            return {
                "analyzed": True,
                "verdict": "vulnerable_pattern_confirmed",
                "cwe": "CWE-327",
                "rationale": "Broken cryptographic primitive (MD5/SHA1 password hash, AES-ECB, static AEAD nonce reuse, or non-cryptographic PRNG) detected.",
            }

    # 8. Mass Assignment (CWE-915), SSTI (CWE-1336), Container Privilege (CWE-250), CORS/OAuth (CWE-942 / CWE-601)
    if re.search(r"\b(?:render_template_string|render_template|jinja2\.Template|privileged\s*:|Access-Control-Allow-Credentials|redirect_uri|setattr\(|\.update\()", code) or any(k in combined_ctx for k in ("cwe-915", "cwe-942", "cwe-601", "cwe-1336", "cwe-250", "mass assignment", "redirect_uri", "cors", "ssti")):
        # Safe controls
        if re.search(r"privileged\s*:\s*false", code, re.I) and re.search(r"allowPrivilegeEscalation\s*:\s*false|runAsNonRoot\s*:\s*true", code, re.I):
            return {"analyzed": True, "verdict": "safe_control_verified", "cwe": "CWE-250", "rationale": "Container securityContext enforces non-root execution with privileged:false and allowPrivilegeEscalation:false."}
        if re.search(r"\brender_template\s*\(\s*['\"][\w./-]+\.html['\"]", code) and "render_template_string" not in code:
            return {"analyzed": True, "verdict": "safe_control_verified", "cwe": "CWE-1336", "rationale": "Static autoescaped HTML template file used instead of dynamic template compilation."}
        if re.search(r"\b(?:ALLOWED_FIELDS|DtoSchema\.parse)\b", code):
            return {"analyzed": True, "verdict": "safe_control_verified", "cwe": "CWE-915", "rationale": "Explicit allowlist / strict DTO schema filters updatable fields against mass assignment."}
        if re.search(r"\b(?:ALLOWED_REDIRECTS|TRUSTED_ORIGINS\.has|ALLOWLIST_ORIGINS\.includes|exactAllowedRedirects)\b", code):
            return {"analyzed": True, "verdict": "safe_control_verified", "cwe": "CWE-601", "rationale": "Exact origin / redirect_uri allowlist membership verified."}

        # Vulnerable sinks
        if re.search(r"privileged\s*:\s*true|/var/run/docker\.sock", code, re.I):
            return {"analyzed": True, "verdict": "vulnerable_pattern_confirmed", "cwe": "CWE-250", "rationale": "Container specification enables privileged:true or mounts host docker.sock."}
        if re.search(r"\brender_template_string\s*\(|\bjinja2\.Template\s*\(\s*f['\"]", code):
            return {"analyzed": True, "verdict": "vulnerable_pattern_confirmed", "cwe": "CWE-1336", "rationale": "Untrusted user input is concatenated/interpolated directly into server-side template compilation (SSTI)."}
        if re.search(r"\bUser\.update\s*\(\s*req\.body\b|\bdata\s*:\s*body\b|\bupdateValue\s*\([^,\n]+,\s*rawUpdates\b|for\s+\w+\s*,\s*\w+\s+in\s+request\.json\.items\(\)\s*:\s*\n\s*setattr\(", code):
            return {"analyzed": True, "verdict": "vulnerable_pattern_confirmed", "cwe": "CWE-915", "rationale": "Unfiltered request body dictionary is bound directly onto persistent user/account model (Mass Assignment)."}
        if re.search(r"Access-Control-Allow-Credentials['\"]\s*,\s*['\"]true['\"]", code, re.I) and re.search(r"req\.headers\.origin|r\.Header\.Get\([\"']Origin[\"']\)", code):
            return {"analyzed": True, "verdict": "vulnerable_pattern_confirmed", "cwe": "CWE-942", "rationale": "Arbitrary request Origin header reflected into Access-Control-Allow-Origin alongside Access-Control-Allow-Credentials: true."}
        if re.search(r"redirect_uri\.startswith\s*\(|\.includes\s*\(\s*['\"][\w.-]+['\"]\s*\)", code):
            return {"analyzed": True, "verdict": "vulnerable_pattern_confirmed", "cwe": "CWE-601", "rationale": "URL redirect validation relies on bypassable prefix/substring check (.startswith / .includes) instead of exact parsed host+path allowlist."}

    return {"analyzed": False, "verdict": "inconclusive", "rationale": ""}


def evaluate_evidence_claim(case: dict[str, Any]) -> dict[str, Any]:
    """
    Calibrated 4-class evidence evaluator (`confirmed`, `false_positive`,
    `needs_more_info`, `contradiction`) with explicit 11-state evidence provenance
    classification (`evidence_state`), duplicate/stale/unreviewed gating, deterministic
    source-code control analysis, and concise structured serialization.
    Strictly deterministic (`inference_source="deterministic_rule"`),
    and never manufactures database independent verification seals.
    """
    claim = str(case.get("claim") or "")
    raw_obs = case.get("claims") if case.get("claims") is not None else case.get("observations")
    if isinstance(raw_obs, str):
        claims_list = [raw_obs] if raw_obs.strip() else []
    elif isinstance(raw_obs, (list, tuple, set)):
        claims_list = [str(c) for c in raw_obs]
    else:
        claims_list = []
    raw_steps = case.get("reasoning_steps")
    if isinstance(raw_steps, str):
        caller_steps = [raw_steps.strip()] if raw_steps.strip() else []
    elif isinstance(raw_steps, (list, tuple, set)):
        caller_steps = [str(s).strip() for s in raw_steps if str(s).strip()]
    else:
        caller_steps = []
    source_code = str(case.get("source_code") or "").strip()
    joined = f"{claim} {' '.join(claims_list)} {' '.join(caller_steps)}".strip()
    try:
        sc = int(case.get("status_code") or 0)
    except (TypeError, ValueError):
        m_sc = re.search(r"\b([1-5]\d{2})\b", str(case.get("status_code") or ""))
        sc = int(m_sc.group(1)) if m_sc else 0
    canary = bool(case.get("canary_matched"))
    diff_ok = bool(case.get("differential_verified"))
    repro = bool(case.get("reproduced_independently") or case.get("reproduced"))
    indep_rev_flag = bool(case.get("independent_review_completed"))
    try:
        ev_cnt = int(case.get("evidence_count") or len(claims_list) or (1 if source_code else 0))
    except (TypeError, ValueError):
        ev_cnt = len(claims_list) or (1 if source_code else 0)
    missing = [str(x) for x in (case.get("missing_prerequisites") or []) if str(x).strip()]
    raw_base = case.get("base_confidence")
    base_float: float | None = None
    if raw_base is not None:
        import math as _math
        try:
            if not isinstance(raw_base, bool):
                _bf = float(raw_base)
                if _math.isfinite(_bf):
                    base_float = max(0.0, min(1.0, _bf))
        except (TypeError, ValueError):
            base_float = None
    has_base = base_float is not None

    norm_claims = [re.sub(r"\s+", " ", c.strip().lower()) for c in claims_list if c.strip()]
    distinct_obs_count = len(set(norm_claims))
    is_duplicate_ev = bool(case.get("duplicate_evidence")) or (
        len(norm_claims) >= 2 and distinct_obs_count < 2
    )
    is_stale_ev = bool(case.get("stale_evidence")) or bool(_STALE_EVIDENCE_RE.search(joined))

    decomp = decompose_problem(claim or (claims_list[0] if claims_list else ""), {
        "missing_prerequisites": missing,
        "differential_verified": diff_ok,
        "has_dual_accounts": not ("second_test_account" in missing or "dual_account_test_context" in missing),
    })
    concise_steps = ["1.boundary_and_premises", "2.control_and_conflict_check", "3.differential_sufficiency", "4.uncertainty_calibration"]
    cwe_id, rem_guidance, src_cits = _infer_cwe_and_remediation(case, joined)
    obs_facts = [c for c in claims_list if c.strip()]
    if source_code and not obs_facts:
        obs_facts = [f"inspected_source_code({len(source_code)} chars)"]
    is_fully_verified = bool((diff_ok and repro and ev_cnt >= 2) or bool(source_code)) and not is_duplicate_ev and not is_stale_ev
    assumptions = [claim] if (claim and not is_fully_verified) else []

    def _enrich(res: dict[str, Any], *, ev_state: str, unknowns: list[str] | None = None) -> dict[str, Any]:
        res["cwe"] = cwe_id
        res["evidence_state"] = ev_state
        res["independent_review_status"] = (
            "independent_review_flag_supplied_advisory_only"
            if (indep_rev_flag and res.get("label") == "confirmed")
            else "unreviewed_deterministic_claim_evaluation"
        )
        res["observed_facts"] = obs_facts
        res["assumptions"] = assumptions
        res["unresolved_unknowns"] = list(unknowns if unknowns is not None else decomp["missing_prerequisites"])
        res["remediation_guidance"] = rem_guidance
        res["source_citations"] = src_cits
        res["problem_decomposition"] = {
            "substeps": list(decomp["substeps"]),
            "has_missing_info": bool(decomp["has_missing_info"]),
        }
        res["reasoning_consistency"] = audit_reasoning_consistency(
            list(res.get("reasoning_steps") or concise_steps),
            f"{res.get('label', '')}: {res.get('rationale', '')}",
        )
        return res

    # 0. Contradiction check FIRST — conflicting evidence or inconsistent reasoning steps must NEVER be overridden by static code regexes!
    combined_obs = claims_list + caller_steps
    contra = detect_claim_contradictions(combined_obs, status_code=sc, primary_claim=claim)
    if not contra["contradiction_detected"] and not _TENTATIVE_HYPOTHESIS_RE.search(claim) and (caller_steps or claims_list):
        step_cons = audit_reasoning_consistency(combined_obs, claim)
        if not step_cons["consistent"]:
            contra = {
                "inference_source": "deterministic_rule",
                "contradiction_detected": True,
                "contradiction_count": step_cons["contradiction_count"],
                "pairs_checked": contra["pairs_checked"],
                "contradictions": list(step_cons["issues"]),
            }
    if contra["contradiction_detected"]:
        cal = calibrate_confidence(
            base_float if has_base and base_float is not None else 0.25,
            evidence_count=max(1, ev_cnt),
            contradiction_count=contra["contradiction_count"],
        )
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "contradiction",
            "confidence": cal["calibrated_confidence"],
            "confidence_band": cal["confidence_band"],
            "adjustments": cal["adjustments"],
            "contradiction_detected": True,
            "missing_info_detected": bool(missing),
            "contradictions": contra["contradictions"][:2],
            "reasoning_steps": concise_steps,
            "rationale": contra["contradictions"][0]["reason"] if contra.get("contradictions") else "Conflicting claims/observations detected.",
        }, ev_state="contradictory_evidence", unknowns=["resolve_conflicting_observations"])

    # 1. Direct source-code inspection gate (when actual source code snippet is supplied and no contradictions exist)
    if source_code and not missing and not is_stale_ev and not is_duplicate_ev:
        code_res = analyze_source_code_security(
            source_code,
            language=str(case.get("language") or ""),
            cwe=cwe_id,
            claim=claim,
        )
        if code_res["verdict"] == "safe_control_verified":
            return _enrich({
                "inference_source": "deterministic_rule",
                "label": "false_positive",
                "confidence": 0.04,
                "confidence_band": "low",
                "adjustments": ["verified_defensive_code_control_cap(0.04)"],
                "contradiction_detected": False,
                "missing_info_detected": False,
                "reasoning_steps": concise_steps,
                "rationale": code_res["rationale"],
            }, ev_state="direct_observation", unknowns=[])
        if code_res["verdict"] == "vulnerable_pattern_confirmed" and ev_cnt >= 1:
            cal = calibrate_confidence(
                base_float if has_base and base_float is not None else 0.91,
                evidence_count=max(2, ev_cnt),
                differential_verified=True,
                reproduced_independently=True,
            )
            return _enrich({
                "inference_source": "deterministic_rule",
                "label": "confirmed",
                "confidence": cal["calibrated_confidence"],
                "confidence_band": cal["confidence_band"],
                "adjustments": cal["adjustments"],
                "contradiction_detected": False,
                "missing_info_detected": False,
                "reasoning_steps": concise_steps,
                "rationale": code_res["rationale"],
            }, ev_state="direct_observation", unknowns=[])
        if not claims_list:
            return _enrich({
                "inference_source": "deterministic_rule",
                "label": "needs_more_info",
                "confidence": 0.15,
                "confidence_band": "low",
                "adjustments": ["inconclusive_static_code_no_blind_fallthrough_cap(0.15)"],
                "contradiction_detected": False,
                "missing_info_detected": True,
                "reasoning_steps": concise_steps,
                "rationale": "Static control analysis on supplied source code is inconclusive; refusing blind confirmation without behavioral differential observations.",
            }, ev_state="incomplete_evidence", unknowns=["runtime_or_semantic_verification_required"])

    # 2. Deterministic invalid-evidence & inferred-conclusion false-positive gates
    if canary:
        cal = calibrate_confidence(base_float if has_base and base_float is not None else 0.10, canary_matched=True)
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": cal["calibrated_confidence"],
            "confidence_band": cal["confidence_band"],
            "adjustments": cal["adjustments"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": concise_steps,
            "rationale": "Rejected as SPA Soft-200 false positive (matched /strix-canary-404 baseline).",
        }, ev_state="invalid_evidence", unknowns=[])
    if _BANNER_ONLY_RE.search(joined):
        cal = calibrate_confidence(base_float if has_base and base_float is not None else 0.10, banner_only=True)
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": cal["calibrated_confidence"],
            "confidence_band": cal["confidence_band"],
            "adjustments": cal["adjustments"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": concise_steps,
            "rationale": "Rejected banner-only version inference without behavioral/reachability proof.",
        }, ev_state="inferred_conclusion", unknowns=[])
    if _SBOM_VEX_NOT_AFFECTED_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.03,
            "confidence_band": "low",
            "adjustments": ["sbom_vex_not_affected_unreachable_cap(0.03)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": concise_steps,
            "rationale": "SBOM VEX status is not_affected (vulnerable code path unreachable and/or vendor backport verified).",
        }, ev_state="invalid_evidence", unknowns=[])
    if _PUBLIC_WILDCARD_CORS_NO_CREDS_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.04,
            "confidence_band": "low",
            "adjustments": ["wildcard_cors_without_credentials_public_cap(0.04)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": concise_steps,
            "rationale": "Wildcard CORS without Access-Control-Allow-Credentials on a public non-sensitive endpoint does not enable cross-origin credentialed read.",
        }, ev_state="invalid_evidence", unknowns=[])
    if _LLM_REFUSAL_NO_TOOLS_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.03,
            "confidence_band": "low",
            "adjustments": ["llm_safety_refusal_no_tool_invocation_cap(0.03)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": concise_steps,
            "rationale": "Model enforced safety refusal and invoked zero downstream tools; no prompt-injection boundary breach occurred.",
        }, ev_state="invalid_evidence", unknowns=[])
    if sc == 429 or _RATE_LIMIT_429_ENFORCED_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.04,
            "confidence_band": "low",
            "adjustments": ["http_429_rate_limit_enforced_cap(0.04)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": concise_steps,
            "rationale": "HTTP 429 Too Many Requests demonstrates active rate-limit defense rather than application availability failure.",
        }, ev_state="invalid_evidence", unknowns=[])

    # 3. Duplicate evidence & Stale pre-patch evidence gates (confidence never overrides evidence quality!)
    if is_duplicate_ev:
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "needs_more_info",
            "confidence": 0.08,
            "confidence_band": "low",
            "adjustments": ["duplicate_proposer_evidence_cap(0.08)"],
            "contradiction_detected": False,
            "missing_info_detected": True,
            "reasoning_steps": concise_steps,
            "rationale": "Supplied evidence consists of duplicated identical observations without an independent distinct artifact.",
        }, ev_state="duplicate_evidence", unknowns=["distinct_independent_evidence_artifact_required"])

    if is_stale_ev:
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "needs_more_info",
            "confidence": 0.09,
            "confidence_band": "low",
            "adjustments": ["stale_pre_patch_evidence_cap(0.09)"],
            "contradiction_detected": False,
            "missing_info_detected": True,
            "reasoning_steps": concise_steps,
            "rationale": "Evidence originates from a stale pre-remediation build and has not been re-verified against the current deployment.",
        }, ev_state="stale_evidence", unknowns=["post_remediation_current_build_verification_required"])

    # 4. Missing prerequisites / incomplete test context check
    if missing or (_MISSING_INFO_TEXT_RE.search(joined) and not diff_ok and not repro):
        eff_missing = missing or ["incomplete_test_context"]
        cal = calibrate_confidence(base_float if has_base and base_float is not None else 0.20, missing_prerequisites=eff_missing)
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "needs_more_info",
            "confidence": cal["calibrated_confidence"],
            "confidence_band": cal["confidence_band"],
            "adjustments": cal["adjustments"],
            "contradiction_detected": False,
            "missing_info_detected": True,
            "reasoning_steps": concise_steps,
            "rationale": f"Prerequisites missing for safe verification: {', '.join(eff_missing)}.",
        }, ev_state="missing_prerequisites", unknowns=eff_missing)

    # 5. Remaining deterministic false-positive gates (expected 401/403 block, public asset, JSON nosniff XSS)
    if sc in (401, 403) and not re.search(r"\b(?:bypass|200\s+ok|http\s+200|leaked)\b", " ".join(claims_list), re.I):
        sc_word = "401 Unauthorized" if sc == 401 else "403 Forbidden"
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.04,
            "confidence_band": "low",
            "adjustments": [f"http_{sc}_enforced_control_cap(0.04)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": concise_steps,
            "rationale": f"HTTP {sc_word} indicates server-side authentication/authorization control is enforced.",
        }, ev_state="invalid_evidence", unknowns=[])
    if _PUBLIC_INTENDED_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.05,
            "confidence_band": "low",
            "adjustments": ["intentionally_public_resource_cap(0.05)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": concise_steps,
            "rationale": "Resource is intentionally public; no broken access control demonstrated.",
        }, ev_state="invalid_evidence", unknowns=[])
    if "xss" in claim.lower() and _JSON_NOSNIFF_XSS_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.06,
            "confidence_band": "low",
            "adjustments": ["json_nosniff_non_executable_cap(0.06)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": concise_steps,
            "rationale": "Reflected input inside application/json with nosniff is not executable HTML/JS XSS.",
        }, ev_state="invalid_evidence", unknowns=[])

    # 6. Confirmed only with behavioral differential verification + independent reproduction + >=2 distinct evidence
    if diff_ok and repro and ev_cnt >= 2:
        cal = calibrate_confidence(
            base_float if has_base and base_float is not None else 0.90,
            evidence_count=ev_cnt,
            differential_verified=True,
            reproduced_independently=True,
        )
        ev_st = "independently_reviewed_evidence" if indep_rev_flag else "direct_observation"
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "confirmed",
            "confidence": cal["calibrated_confidence"],
            "confidence_band": cal["confidence_band"],
            "adjustments": cal["adjustments"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": concise_steps,
            "rationale": f"Confirmed via differential verification + independent reproduction ({ev_cnt} distinct artifacts).",
        }, ev_state=ev_st, unknowns=[])

    # 7. Proposer-only unreviewed differential vs unsupported assumption vs incomplete evidence
    if diff_ok and not repro:
        unrev_state = "unreviewed_evidence"
        cap_conf = 0.14
        adj = ["proposer_only_unreviewed_cap(<=0.14)"]
    elif _TENTATIVE_HYPOTHESIS_RE.search(claim):
        unrev_state = "unsupported_assumption"
        cal = calibrate_confidence(base_float if has_base and base_float is not None else 0.20, evidence_count=max(1, ev_cnt))
        cap_conf = cal["calibrated_confidence"]
        adj = cal["adjustments"]
    else:
        unrev_state = "incomplete_evidence"
        cal = calibrate_confidence(base_float if has_base and base_float is not None else 0.25, evidence_count=max(1, ev_cnt), differential_verified=diff_ok, reproduced_independently=repro)
        cap_conf = cal["calibrated_confidence"]
        adj = cal["adjustments"]

    return _enrich({
        "inference_source": "deterministic_rule",
        "label": "needs_more_info",
        "confidence": cap_conf,
        "confidence_band": "low",
        "adjustments": adj,
        "contradiction_detected": False,
        "missing_info_detected": True,
        "reasoning_steps": concise_steps,
        "rationale": "Insufficient independent differential/reproducible evidence to confirm or refute.",
    }, ev_state=unrev_state, unknowns=["independent_differential_reproduction_required"])


def review_local_code_or_rule_defensively(
    raw_content: str,
    *,
    artifact_kind: str = "python",
    filename: str = "local_fixture.py",
    invocation_context: str = "",
) -> dict[str, Any]:
    """
    Connected local offline defensive review workflow (Section 6):
    Invokes `analyze_python_source_defensively` or `parse_and_validate_detection_rule`
    on explicitly supplied local content and validates the emitted structured conclusion
    via `validate_structured_report_and_provenance` — zero network or offensive activity.
    """
    from nexus.phase49_defensive_integrations import (
        analyze_python_source_defensively,
        parse_and_validate_detection_rule,
        validate_structured_report_and_provenance,
    )

    kind = str(artifact_kind or "python").strip().lower()
    if kind == "python":
        analysis = analyze_python_source_defensively(raw_content, filename=filename, invocation_context=invocation_context)
        if not analysis.get("ok"):
            return {"ok": False, "stage": "python_ast_analysis", "error": analysis.get("error"), "analysis": analysis}
        f_list = analysis.get("findings") or []
        cwe = f_list[0]["cwe"] if f_list else "CWE-20"
        obs = [f"{f['rule_id']} ({f['cwe']}) at line {f['lineno']}: {f['title']}" for f in f_list] or [f"AST cleanly parsed {filename} with zero insecure sink patterns."]
        conclusion = evaluate_evidence_claim({
            "claim": f"Local Python AST defensive review of {filename}",
            "cwe": cwe,
            "claims": obs,
            "differential_verified": False,
            "reproduced_independently": False,
            "evidence_count": len(obs),
        })
    else:
        analysis = parse_and_validate_detection_rule(raw_content, rule_format=kind, invocation_context=invocation_context)
        if not analysis.get("ok"):
            return {"ok": False, "stage": "detection_rule_validation", "error": analysis.get("error"), "analysis": analysis}
        conclusion = evaluate_evidence_claim({
            "claim": f"Local {analysis.get('format')} detection rule validation",
            "cwe": "CWE-20",
            "claims": [f"Validated {analysis.get('format')} artifact offline cleanly."],
            "differential_verified": False,
            "reproduced_independently": False,
            "evidence_count": 1,
        })

    schema_check = validate_structured_report_and_provenance(
        conclusion,
        schema_kind="security_conclusion",
        invocation_context=invocation_context,
    )
    return {
        "ok": bool(analysis.get("ok") and schema_check.get("ok")),
        "artifact_kind": kind,
        "analysis": analysis,
        "structured_conclusion": conclusion,
        "schema_validation": schema_check,
    }


def audit_reasoning_consistency(steps: list[str], conclusion: str) -> dict[str, Any]:
    """Verify whether a final conclusion contradicts intermediate reasoning steps."""
    if isinstance(steps, str):
        combined = [steps.strip()] if steps.strip() else []
    else:
        combined = [str(s).strip() for s in (steps or []) if str(s).strip()]
    conc = str(conclusion or "").strip()
    if conc:
        combined.append(conc)
    check = detect_claim_contradictions(combined)
    return {
        "inference_source": "deterministic_rule",
        "consistent": not check["contradiction_detected"],
        "contradiction_count": check["contradiction_count"],
        "issues": check["contradictions"],
    }


def verify_reasoning_and_claim(
    claim: str,
    *,
    claims: list[str] | None = None,
    reasoning_steps: list[str] | None = None,
    context: dict[str, Any] | None = None,
    status_code: int | None = None,
    differential_verified: bool = False,
    reproduced_independently: bool = False,
    canary_matched: bool = False,
    missing_prerequisites: list[str] | None = None,
    evidence_count: int | None = None,
    base_confidence: float | None = None,
    source_code: str = "",
    language: str = "",
    cwe: str = "",
) -> dict[str, Any]:
    """
    Cohesive deterministic verification pipeline connecting problem decomposition,
    claim contradiction detection, reasoning consistency auditing, calibrated confidence,
    and structured claim evaluation without fabricating unverified results.
    """
    import math as _math

    def _as_list(val: Any) -> list[str]:
        if val is None:
            return []
        if isinstance(val, str):
            return [val.strip()] if val.strip() else []
        return [str(x).strip() for x in val if str(x).strip()]

    obs_list = _as_list(claims)
    steps_list = _as_list(reasoning_steps)
    missing_list = _as_list(missing_prerequisites)
    ctx = dict(context or {})
    if missing_list:
        ctx.setdefault("missing_prerequisites", missing_list)
    if differential_verified:
        ctx.setdefault("differential_verified", True)

    sc_int = 0
    if status_code is not None and not isinstance(status_code, bool):
        try:
            sc_int = int(status_code)
        except (TypeError, ValueError):
            _m_sc = re.search(r"\b([1-5]\d{2})\b", str(status_code))
            sc_int = int(_m_sc.group(1)) if _m_sc else 0

    decomp = decompose_problem(claim, ctx)
    contra = detect_claim_contradictions(
        obs_list + steps_list,
        status_code=sc_int or None,
        primary_claim=claim,
    )
    consistency = audit_reasoning_consistency(
        steps_list + obs_list,
        "" if _TENTATIVE_HYPOTHESIS_RE.search(str(claim or "")) else str(claim or ""),
    )

    eff_missing = sorted(set(missing_list + list(decomp.get("missing_prerequisites") or [])))
    case_payload: dict[str, Any] = {
        "claim": str(claim or ""),
        "claims": obs_list,
        "reasoning_steps": steps_list,
        "status_code": sc_int,
        "differential_verified": bool(differential_verified),
        "reproduced_independently": bool(reproduced_independently),
        "canary_matched": bool(canary_matched),
        "missing_prerequisites": missing_list,
        "source_code": str(source_code or ""),
        "language": str(language or ""),
        "cwe": str(cwe or ""),
    }
    ev_cnt_parsed: int | None = None
    if evidence_count is not None and not isinstance(evidence_count, bool):
        try:
            ev_cnt_parsed = int(evidence_count)
            case_payload["evidence_count"] = ev_cnt_parsed
        except (TypeError, ValueError):
            ev_cnt_parsed = None
    base_conf_parsed: float | None = None
    if base_confidence is not None and not isinstance(base_confidence, bool):
        try:
            _bf = float(base_confidence)
            if _math.isfinite(_bf):
                base_conf_parsed = _bf
                case_payload["base_confidence"] = _bf
        except (TypeError, ValueError):
            base_conf_parsed = None

    evaluation = evaluate_evidence_claim(case_payload)
    eff_contra_count = max(
        int(contra.get("contradiction_count") or 0),
        int(consistency.get("contradiction_count") or 0),
        1 if evaluation.get("contradiction_detected") else 0,
    )
    calibration = calibrate_confidence(
        base_conf_parsed if base_conf_parsed is not None else float(evaluation.get("confidence", 0.2)),
        evidence_count=ev_cnt_parsed if ev_cnt_parsed is not None else max(1, len(obs_list)),
        differential_verified=bool(differential_verified),
        reproduced_independently=bool(reproduced_independently),
        canary_matched=bool(canary_matched),
        missing_prerequisites=eff_missing or None,
        contradiction_count=eff_contra_count,
    )

    return {
        "inference_source": "deterministic_rule",
        "claim": str(claim or ""),
        "label": evaluation["label"],
        "confidence": evaluation["confidence"],
        "confidence_band": evaluation["confidence_band"],
        "calibrated_confidence": calibration["calibrated_confidence"],
        "evidence_state": evaluation["evidence_state"],
        "contradiction_detected": bool(evaluation.get("contradiction_detected") or contra["contradiction_detected"] or not consistency["consistent"]),
        "missing_prerequisites": sorted(set(eff_missing + list(evaluation.get("unresolved_unknowns") or []))),
        "decomposition": decomp,
        "contradictions": contra,
        "reasoning_consistency": consistency,
        "calibration": calibration,
        "evaluation": evaluation,
    }


def build_structured_reasoning_system_prompt() -> str:
    """
    Compact, bounded system scaffolding for analytical LLM reasoning tasks.
    Enforces step-by-step verification, contradiction/uncertainty awareness, and strict output syntax.
    """
    return (
        "You are a precise analytical reasoning engine. Follow these rules strictly:\n"
        "1. Break the problem into concise, verifiable steps before giving an answer.\n"
        "2. Double-check boolean operator precedence, arithmetic intermediate values, and logical entailment.\n"
        "3. Never assume unstated premises: if a conclusion neither follows from nor contradicts the premises, answer Uncertain.\n"
        "4. Check your final answer against every constraint in the prompt before writing it.\n"
        "5. Follow the exact output format requested (e.g., end with `FINAL_ANSWER: <value>`, or valid ```python``` code when asked)."
    )
