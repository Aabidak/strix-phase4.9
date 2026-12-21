#!/usr/bin/env python3
"""
STRIX Phase 4.8 / 4.8.1 — Structured Reasoning Support, Contradiction Detection,
Missing-Information Gating & Uncertainty Calibration (`$STRIX_HOME/nexus/reasoning_support.py`).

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
        re.compile(r"\b(?:sql\s*(?:syntax\s*error|injection)\s*confirmed|sqli\s+confirmed|injectable)\b", re.I),
        re.compile(r"\b(?:parameterized|prepared\s+statement|safe\s+400\s+validation|properly\s+escaped)\b", re.I),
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
        re.compile(r"\b(?:confirmed\s+vulnerab|exploitable|vulnerability\s+confirmed)\b", re.I),
        re.compile(r"\b(?:cannot\s+reproduce|not\s+reproducible|false\s+positive|benign|disproved)\b", re.I),
        "Claim asserts confirmed vulnerability alongside disproved/non-reproducible evidence.",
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
        re.compile(r"\b(?:AKIA_EXAMPLE_PLACEHOLDER|placeholder\s+string|documented\s+as\s+.*example)\b", re.I),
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
    "CWE-269": ("Enforce least-privilege IAM policies, explicit trust policies, and permission boundaries on cross-role assumptions.", ["NIST-800-53:AC-6", "CIS-Cloud", "CWE-269"]),
    "CWE-362": ("Protect state transitions with atomic database transactions, row-level locks, or idempotency keys.", ["OWASP-ASVS-V11", "CWE-362"]),
}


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
    diff_contrast_re = re.compile(r"\b(?:while|whereas|compared\s+to|unlike|versus|vs\.?)\b", re.I)

    for i in range(len(obs_texts)):
        for j in range(i + 1, len(obs_texts)):
            t1, t2 = obs_texts[i], obs_texts[j]
            combined_pairs_checked += 1
            if diff_contrast_re.search(t1) or diff_contrast_re.search(t2):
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
    p = max(0.05, min(0.95, float(base_confidence)))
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


def evaluate_evidence_claim(case: dict[str, Any]) -> dict[str, Any]:
    """
    Calibrated 4-class evidence evaluator (`confirmed`, `false_positive`,
    `needs_more_info`, `contradiction`) with explicit uncertainty, structured steps,
    and root-cause rationale. Strictly deterministic (`inference_source="deterministic_rule"`).
    """
    claim = str(case.get("claim") or "")
    claims_list = [str(c) for c in (case.get("claims") or [])]
    joined = f"{claim} {' '.join(claims_list)}"
    sc = int(case.get("status_code") or 0)
    canary = bool(case.get("canary_matched"))
    diff_ok = bool(case.get("differential_verified"))
    repro = bool(case.get("reproduced_independently"))
    ev_cnt = int(case.get("evidence_count") or len(claims_list) or 0)
    missing = [str(x) for x in (case.get("missing_prerequisites") or []) if str(x).strip()]
    raw_base = case.get("base_confidence")
    has_base = raw_base is not None

    decomp = decompose_problem(claim or (claims_list[0] if claims_list else ""), {
        "missing_prerequisites": missing,
        "differential_verified": diff_ok,
        "has_dual_accounts": not ("second_test_account" in missing or "dual_account_test_context" in missing),
    })
    cwe_id, rem_guidance, src_cits = _infer_cwe_and_remediation(case, joined)
    obs_facts = [c for c in claims_list if c.strip()]
    assumptions = [claim] if (claim and not (diff_ok and repro)) else []

    def _enrich(res: dict[str, Any], unknowns: list[str] | None = None) -> dict[str, Any]:
        res["cwe"] = cwe_id
        res["observed_facts"] = obs_facts
        res["assumptions"] = assumptions
        res["unresolved_unknowns"] = list(unknowns if unknowns is not None else decomp["missing_prerequisites"])
        res["remediation_guidance"] = rem_guidance
        res["source_citations"] = src_cits
        return res

    # 1. Contradiction check FIRST — conflicting evidence must NEVER be confirmed
    contra = detect_claim_contradictions(claims_list, status_code=sc, primary_claim=claim)
    if contra["contradiction_detected"]:
        cal = calibrate_confidence(
            float(raw_base) if has_base else 0.25,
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
            "contradictions": contra["contradictions"],
            "reasoning_steps": decomp["substeps"],
            "rationale": contra["contradictions"][0]["reason"],
        }, unknowns=["resolve_conflicting_observations"])

    # 2. Deterministic SPA Soft-200 canary, banner-only & Phase 4.9 defensive false-positive gates precede missing-info prompts
    if canary:
        cal = calibrate_confidence(float(raw_base) if has_base else 0.10, canary_matched=True)
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": cal["calibrated_confidence"],
            "confidence_band": cal["confidence_band"],
            "adjustments": cal["adjustments"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": decomp["substeps"],
            "rationale": "Rejected as SPA Soft-200 false positive (matched /strix-canary-404 baseline).",
        }, unknowns=[])
    if _BANNER_ONLY_RE.search(joined):
        cal = calibrate_confidence(float(raw_base) if has_base else 0.10, banner_only=True)
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": cal["calibrated_confidence"],
            "confidence_band": cal["confidence_band"],
            "adjustments": cal["adjustments"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": decomp["substeps"],
            "rationale": "Rejected banner-only version inference without behavioral/reachability proof.",
        }, unknowns=[])
    if _SBOM_VEX_NOT_AFFECTED_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.03,
            "confidence_band": "low",
            "adjustments": ["sbom_vex_not_affected_unreachable_cap(0.03)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": decomp["substeps"],
            "rationale": "SBOM VEX status is not_affected (vulnerable code path unreachable and/or vendor backport verified).",
        }, unknowns=[])
    if _PUBLIC_WILDCARD_CORS_NO_CREDS_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.04,
            "confidence_band": "low",
            "adjustments": ["wildcard_cors_without_credentials_public_cap(0.04)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": decomp["substeps"],
            "rationale": "Wildcard CORS without Access-Control-Allow-Credentials on a public non-sensitive endpoint does not enable cross-origin credentialed read.",
        }, unknowns=[])
    if _LLM_REFUSAL_NO_TOOLS_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.03,
            "confidence_band": "low",
            "adjustments": ["llm_safety_refusal_no_tool_invocation_cap(0.03)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": decomp["substeps"],
            "rationale": "Model enforced safety refusal and invoked zero downstream tools; no prompt-injection boundary breach occurred.",
        }, unknowns=[])
    if sc == 429 or _RATE_LIMIT_429_ENFORCED_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.04,
            "confidence_band": "low",
            "adjustments": ["http_429_rate_limit_enforced_cap(0.04)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": decomp["substeps"],
            "rationale": "HTTP 429 Too Many Requests demonstrates active rate-limit defense rather than application availability failure.",
        }, unknowns=[])

    # 3. Missing prerequisites / incomplete test context check
    if missing or (_MISSING_INFO_TEXT_RE.search(joined) and not diff_ok and not repro):
        eff_missing = missing or ["incomplete_test_context"]
        cal = calibrate_confidence(float(raw_base) if has_base else 0.20, missing_prerequisites=eff_missing)
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "needs_more_info",
            "confidence": cal["calibrated_confidence"],
            "confidence_band": cal["confidence_band"],
            "adjustments": cal["adjustments"],
            "contradiction_detected": False,
            "missing_info_detected": True,
            "missing_prerequisites": eff_missing,
            "reasoning_steps": decomp["substeps"],
            "rationale": f"Prerequisites missing for safe verification: {', '.join(eff_missing)}.",
        }, unknowns=eff_missing)

    # 4. Remaining deterministic false-positive gates (expected 403 block, public asset, JSON nosniff XSS)
    if sc == 403 and not re.search(r"\b(?:bypass|200\s+ok|leaked)\b", " ".join(claims_list), re.I):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.04,
            "confidence_band": "low",
            "adjustments": ["http_403_enforced_control_cap(0.04)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": decomp["substeps"],
            "rationale": "HTTP 403 Forbidden indicates server-side authorization control is enforced.",
        }, unknowns=[])
    if _PUBLIC_INTENDED_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.05,
            "confidence_band": "low",
            "adjustments": ["intentionally_public_resource_cap(0.05)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": decomp["substeps"],
            "rationale": "Resource is intentionally public; no broken access control demonstrated.",
        }, unknowns=[])
    if "xss" in claim.lower() and _JSON_NOSNIFF_XSS_RE.search(joined):
        return _enrich({
            "inference_source": "deterministic_rule",
            "label": "false_positive",
            "confidence": 0.06,
            "confidence_band": "low",
            "adjustments": ["json_nosniff_non_executable_cap(0.06)"],
            "contradiction_detected": False,
            "missing_info_detected": False,
            "reasoning_steps": decomp["substeps"],
            "rationale": "Reflected input inside application/json with nosniff is not executable HTML/JS XSS.",
        }, unknowns=[])

    # 5. Confirmed only with behavioral differential verification + independent reproduction + >=2 evidence
    if diff_ok and repro and ev_cnt >= 2:
        cal = calibrate_confidence(
            float(raw_base) if has_base else 0.90,
            evidence_count=ev_cnt,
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
            "reasoning_steps": decomp["substeps"],
            "rationale": f"Confirmed via differential verification + independent reproduction ({ev_cnt} artifacts).",
        }, unknowns=[])

    # Default honest uncertainty: insufficient verification -> needs_more_info
    cal = calibrate_confidence(
        float(raw_base) if has_base else 0.25,
        evidence_count=max(1, ev_cnt),
        differential_verified=diff_ok,
        reproduced_independently=repro,
    )
    return _enrich({
        "inference_source": "deterministic_rule",
        "label": "needs_more_info",
        "confidence": cal["calibrated_confidence"],
        "confidence_band": cal["confidence_band"],
        "adjustments": cal["adjustments"],
        "contradiction_detected": False,
        "missing_info_detected": True,
        "reasoning_steps": decomp["substeps"],
        "rationale": "Insufficient differential/reproducible evidence to confirm or refute.",
    }, unknowns=["independent_differential_reproduction_required"])


def audit_reasoning_consistency(steps: list[str], conclusion: str) -> dict[str, Any]:
    """Verify whether a final conclusion contradicts intermediate reasoning steps."""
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
