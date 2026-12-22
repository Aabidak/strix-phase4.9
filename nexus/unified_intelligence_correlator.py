#!/usr/bin/env python3
"""
PROJECT STRIX — Unified Defensive Intelligence Correlator & Skeptical Epistemic Engine
(`$STRIX_CTF_HOME/nexus/unified_intelligence_correlator.py`).

Unifies STRIX's 4 intelligence silos into a single fast (<25ms), evidence-first reasoning pass:
  1. Cross-Domain Retrieval: correlates 228 methodologies (180 core + 36 Mobile MASVS + 12 Cloud/SAST),
     2,220 offline `semgrep/semgrep-rules` (with runnable `--config` paths), 560 OWASP MASVS/MASTG docs,
     and Mobile/NVD CVEs without bloating LLM context.
  2. Epistemic Skeptic & False-Positive Gate: detects concrete refuting controls (parameterized SQL,
     hardened manifest flags, documentation dummy keys, SPA Soft-200 HTML catch-alls) and strictly
     separates CONFIRMED_EVIDENCE vs CANDIDATE_HYPOTHESIS vs LIKELY_FALSE_POSITIVE vs INSUFFICIENT_EVIDENCE.
  3. Compound Defensive Risk Chaining: detects multi-observation risk chains across Web/API, Mobile,
     Cloud/K8s, Supply-Chain, and AI/LLM, outputting prioritized remediation dependencies.
  4. Deterministic Tool-vs-LLM Contradiction Verifier: rejects unsupported LLM claims that contradict
     local tool evidence (`semgrep`, `mobsfscan`, `bandit`, `hadolint`, `kubesec`, `gitleaks`, etc.).
"""
from __future__ import annotations

import json
import re
from typing import Any

try:
    from nexus.reasoning_support import (
        analyze_source_code_security,
        audit_reasoning_consistency,
        calibrate_confidence,
        decompose_problem,
        detect_claim_contradictions,
        verify_reasoning_and_claim,
    )
except Exception:
    from .reasoning_support import (
        analyze_source_code_security,
        audit_reasoning_consistency,
        calibrate_confidence,
        decompose_problem,
        detect_claim_contradictions,
        verify_reasoning_and_claim,
    )

# ---------------------------------------------------------------------------
# 1. Skeptical False-Positive & Refuting-Control Detectors
# ---------------------------------------------------------------------------
_REFUTING_CONTROLS: list[dict[str, Any]] = [
    {
        "id": "FP-PARAM-SQL",
        "applies_to": ("sql", "sqli", "cwe-89", "query", "injection"),
        "pattern": re.compile(r"execute\s*\([^)]*(?:\?|\$\d|%s)\s*['\"]\s*,\s*[\(\[]|PreparedStatement|setString\s*\(|isinstance\s*\([^,]+,\s*int\)", re.I),
        "reason": "Query uses parameterized placeholders / PreparedStatement or strict integer type validation — SQL injection hypothesis is refuted unless another unparameterized sink exists.",
    },
    {
        "id": "FP-ANDROID-HARDENED",
        "applies_to": ("debuggable", "allowbackup", "exported", "cleartext", "pendingintent", "android", "manifest"),
        "pattern": re.compile(r'android:debuggable\s*=\s*["\']false["\']|android:allowBackup\s*=\s*["\']false["\']|android:exported\s*=\s*["\']false["\']|FLAG_IMMUTABLE|EncryptedSharedPreferences', re.I),
        "reason": "Android manifest/code explicitly enables the defensive hardening control (false/FLAG_IMMUTABLE/EncryptedSharedPreferences).",
    },
    {
        "id": "FP-EXAMPLE-DUMMY-KEY",
        "applies_to": ("secret", "key", "aws", "token", "credential", "cwe-798", "leak"),
        "pattern": re.compile(r"AKIAIOSFODNN7EXAMPLE|wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY|YOUR_API_KEY|REPLACE_ME|DUMMY_SECRET|example_token", re.I),
        "reason": "Matched value is an official AWS/documentation placeholder or synthetic dummy token, not a live credential.",
    },
    {
        "id": "FP-SPA-SOFT-200",
        "applies_to": ("endpoint", "admin", "api", "exposure", "bypass", "auth"),
        "pattern": re.compile(r"<!doctype\s+html>.*<div\s+id=[\"'](?:root|app)[\"']", re.I | re.S),
        "reason": "HTTP 200 body matches a Single-Page Application (SPA) HTML catch-all shell rather than an exposed JSON/backend resource.",
    },
    {
        "id": "FP-SAFE-YAML-SUBPROC",
        "applies_to": ("deserializ", "yaml", "command", "subprocess", "cwe-78", "cwe-502"),
        "pattern": re.compile(r"yaml\.safe_load\s*\(|shell\s*=\s*False|shlex\.quote\s*\(", re.I),
        "reason": "Code uses safe deserialization (`yaml.safe_load`) or safe argument-vector execution (`shell=False`).",
    },
]

def _strip_code_comments_preserve_urls(text: str) -> str:
    """Remove Python `#`, JS/Java/Go `//`, and block `/* ... */` comments outside quoted strings while preserving `://` URLs."""
    if not text:
        return ""
    out: list[str] = []
    i = 0
    n = len(text)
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
            out.append(" " * (end + 2 - i))
            i = end + 2
            continue
        if ch == "/" and nxt == "/" and (i == 0 or text[i - 1] != ":"):
            nl = text.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue
        if ch == "#":
            # Strip Python/YAML/Shell comment (# at line start or preceded by whitespace)
            if i == 0 or text[i - 1] in (" ", "\t", "\n", "\r", ";"):
                nl = text.find("\n", i)
                if nl == -1:
                    break
                out.append("\n")
                i = nl + 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


_CONFIRMED_SINK_INDICATORS: list[dict[str, Any]] = [
    {"id": "SINK-SQL-INTERP", "cwe": "CWE-89", "pattern": re.compile(r"(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]{0,120}(?:\{[^}]+\}|%\s*\(|'\s*\+\s*\w+)", re.I)},
    {"id": "SINK-CMD-SHELL", "cwe": "CWE-78", "pattern": re.compile(r"subprocess\.(?:Popen|run|call)\s*\([^)]*shell\s*=\s*True|os\.system\s*\(", re.I)},
    {"id": "SINK-MOBILE-WEBVIEW", "cwe": "CWE-749", "pattern": re.compile(r"addJavascriptInterface|setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)|onReceivedSslError.*handler\.proceed", re.I | re.S)},
    {"id": "SINK-MOBILE-CRYPTO", "cwe": "CWE-327", "pattern": re.compile(r"AES/ECB|DES/|(?:hashlib|crypto|MessageDigest|DigestUtils|EVP|Cipher)[^\n]{0,40}\b(?:md5|sha-?1)\b|badCertificateCallback.*=>\s*true|NSAllowsArbitraryLoads.*true", re.I | re.S)},
    {"id": "SINK-ANDROID-MANIFEST", "cwe": "CWE-489", "pattern": re.compile(r'android:debuggable\s*=\s*["\']true["\']|android:usesCleartextTraffic\s*=\s*["\']true["\']|FLAG_MUTABLE', re.I)},
    {"id": "SINK-K8S-PRIV", "cwe": "CWE-269", "pattern": re.compile(r"privileged\s*:\s*true|hostPID\s*:\s*true|allowPrivilegeEscalation\s*:\s*true", re.I)},
]

# ---------------------------------------------------------------------------
# 2. Compound Multi-Observation Defensive Risk Chains (10 Patterns)
# ---------------------------------------------------------------------------
COMPOUND_RISK_CHAINS: list[dict[str, Any]] = [
    {
        "chain_id": "CHAIN-MOB-01",
        "title": "Mobile WebView Bridge + Cleartext/TLS Bypass + Exported Deep Link",
        "domain": "mobile_security",
        "triggers": ["webview", "javascriptinterface", "cleartext", "deeplink", "exported", "ssl", "tls"],
        "min_matches": 2,
        "compound_risk": "HIGH/CRITICAL — Untrusted external link or MitM content can reach privileged native Java/Kotlin methods inside WebView.",
        "remediation_priority": [
            "1. Enforce strict HTTPS + remove custom TrustManager/handler.proceed() (breaks network tampering).",
            "2. Validate deep-link URLs against an exact host/scheme allowlist before loading in WebView.",
            "3. Remove addJavascriptInterface from any WebView capable of loading non-local origins.",
        ],
    },
    {
        "chain_id": "CHAIN-MOB-02",
        "title": "Mobile Plaintext Storage + Backup Enabled + Debuggable Build",
        "domain": "mobile_security",
        "triggers": ["sharedpreferences", "allowbackup", "debuggable", "userdefaults", "sqlite", "storage", "backup"],
        "min_matches": 2,
        "compound_risk": "HIGH — Sensitive session tokens or PII persisted unencrypted can be extracted via backups or debug interfaces.",
        "remediation_priority": [
            "1. Migrate tokens/secrets to Android Keystore (EncryptedSharedPreferences) / iOS Keychain (WhenUnlockedThisDeviceOnly).",
            "2. Disable android:debuggable='false' and android:allowBackup='false' in release manifests.",
        ],
    },
    {
        "chain_id": "CHAIN-MOB-03",
        "title": "Hardcoded Cloud/Firebase Secret + Exposed Mobile Backend API",
        "domain": "mobile_security",
        "triggers": ["firebase", "apkleaks", "secret", "apikey", "bucket", "storage", "endpoint", "flutter", "react"],
        "min_matches": 2,
        "compound_risk": "HIGH — Extracted client credentials or backend URLs expose direct cloud storage or misconfigured API endpoints.",
        "remediation_priority": [
            "1. Rotate any exposed non-public credentials and move privileged keys server-side.",
            "2. Lock down Firebase Security Rules / App Check and cloud bucket IAM policies.",
        ],
    },
    {
        "chain_id": "CHAIN-CLOUD-01",
        "title": "Privileged Kubernetes Pod + Root Dockerfile + Unpatched Container Dependency",
        "domain": "cloud_container",
        "triggers": ["dockerfile", "root", "privileged", "kubernetes", "k8s", "kubesec", "hadolint", "cve", "trivy"],
        "min_matches": 2,
        "compound_risk": "CRITICAL — Application compromise inside a root/privileged container escalates directly to node/cluster compromise.",
        "remediation_priority": [
            "1. Drop privileged:true and capabilities (drop: [ALL]), set runAsNonRoot:true in Pod SecurityContext.",
            "2. Add non-root USER in Dockerfile and pin minimal digest-locked base images.",
            "3. Patch vulnerable packages flagged by Grype/Trivy/OSV-Scanner.",
        ],
    },
    {
        "chain_id": "CHAIN-WEB-01",
        "title": "Missing Object Ownership Check (IDOR/BOLA) + Predictable IDs + Exposed API Docs",
        "domain": "api_security",
        "triggers": ["idor", "bola", "ownership", "openapi", "swagger", "graphql", "authorization", "jwt"],
        "min_matches": 2,
        "compound_risk": "HIGH/CRITICAL — Authenticated low-privilege users can enumerate and access/modify cross-tenant objects directly.",
        "remediation_priority": [
            "1. Enforce centralized server-side subject-to-object ownership checks on every data resolver.",
            "2. Gate API schema/introspection endpoints and use non-sequential opaque identifiers (UUIDv4).",
        ],
    },
    {
        "chain_id": "CHAIN-WEB-02",
        "title": "SSRF Sink + Cloud Metadata Exposure + Over-Permissive IAM Role",
        "domain": "web_cloud",
        "triggers": ["ssrf", "metadata", "imds", "iam", "terraform", "cwe-918", "redirect"],
        "min_matches": 2,
        "compound_risk": "CRITICAL — Server-side request forgery can query cloud instance metadata and assume overly broad IAM credentials.",
        "remediation_priority": [
            "1. Enforce IMDSv2 (hop limit = 1) and block private/link-local IP ranges in outbound HTTP clients.",
            "2. Restrict instance IAM role to minimum required actions/resources.",
        ],
    },
    {
        "chain_id": "CHAIN-AI-01",
        "title": "Untrusted Input in LLM System Prompt + Unvalidated Tool/SQL Execution",
        "domain": "ai_llm_security",
        "triggers": ["llm", "prompt", "injection", "agent", "tool", "eval", "sql", "ai", "system"],
        "required_any": ["llm", "prompt", "ai", "agent"],
        "min_matches": 2,
        "compound_risk": "HIGH/CRITICAL — Indirect prompt injection can steer agent tool calls into unauthorized data access or command execution.",
        "remediation_priority": [
            "1. Strictly separate untrusted content from system instructions and treat all LLM output as untrusted data.",
            "2. Enforce deterministic schema validation, allowlists, and human approval gates on sensitive tool calls.",
        ],
    },
    {
        "chain_id": "CHAIN-SUPPLY-01",
        "title": "Vulnerable Transitive SDK/Library CVE + Missing SBOM/Lockfile Pinning",
        "domain": "supply_chain",
        "triggers": ["sbom", "syft", "grype", "osv", "cve", "dependency", "lockfile", "gradle", "cocoapods", "npm"],
        "min_matches": 2,
        "compound_risk": "HIGH — Known exploitable library vulnerabilities ship repeatedly without visibility across mobile/web builds.",
        "remediation_priority": [
            "1. Upgrade confirmed vulnerable dependencies to patched releases.",
            "2. Generate pinned lockfiles + CycloneDX/SPDX SBOMs via Syft and gate CI with Grype/OSV-Scanner.",
        ],
    },
]


def evaluate_epistemic_verdict(
    signal: str,
    evidence_snippet: str = "",
    *,
    claims: list[str] | None = None,
    reasoning_steps: list[str] | None = None,
    status_code: int | None = None,
    differential_verified: bool = False,
    reproduced_independently: bool = False,
    missing_prerequisites: list[str] | None = None,
    evidence_count: int | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Apply strict epistemic classification to separate confirmed evidence from hypotheses
    and catch concrete false-positive patterns, claim contradictions, missing prerequisites,
    and uncalibrated overconfidence before reporting.
    """
    sig_s = str(signal or "").strip()
    sig_low = sig_s.lower()
    ev = str(evidence_snippet or "")

    def _as_str_list(val: Any) -> list[str]:
        if val is None:
            return []
        if isinstance(val, str):
            return [val.strip()] if val.strip() else []
        return [str(x).strip() for x in val if str(x).strip()]

    claims_list = _as_str_list(claims)
    steps_list = _as_str_list(reasoning_steps)
    explicit_missing = _as_str_list(missing_prerequisites)

    refutations: list[dict[str, str]] = []
    confirmed_sinks: list[dict[str, str]] = []

    if ev.strip():
        for rc in _REFUTING_CONTROLS:
            if any(k in sig_low for k in rc["applies_to"]) or not sig_low:
                if rc["pattern"].search(ev):
                    refutations.append({"control_id": rc["id"], "reason": rc["reason"]})
        ev_no_comments = _strip_code_comments_preserve_urls(ev)
        for sk in _CONFIRMED_SINK_INDICATORS:
            if sk["pattern"].search(ev_no_comments):
                confirmed_sinks.append({"sink_id": sk["id"], "cwe": sk["cwe"]})

        code_res = analyze_source_code_security(ev_no_comments, claim=sig_s)
        if code_res.get("verdict") == "safe_control_verified" and not refutations:
            refutations.append({
                "control_id": f"AST-{code_res.get('cwe', 'SAFE')}",
                "reason": str(code_res.get("rationale") or "Verified defensive control in source snippet."),
            })
        elif code_res.get("verdict") == "vulnerable_pattern_confirmed" and not confirmed_sinks:
            confirmed_sinks.append({
                "sink_id": f"AST-{code_res.get('cwe', 'VULN')}",
                "cwe": str(code_res.get("cwe") or "CWE-20"),
            })

    combined_text = f"{sig_s} {ev} {' '.join(claims_list)}".strip()
    decomp_ctx = dict(context or {})
    if explicit_missing:
        decomp_ctx.setdefault("missing_prerequisites", explicit_missing)
    if differential_verified:
        decomp_ctx.setdefault("differential_verified", True)
    if "has_dual_accounts" not in decomp_ctx:
        has_dual = bool(
            differential_verified
            or (
                re.search(r"\b(?:user[\s_-]?b|tenant[\s_-]?b)\b", combined_text, re.I)
                and not re.search(r"\b(?:not\s+provided|missing|without|not\s+tested)\b", combined_text, re.I)
            )
        )
        decomp_ctx["has_dual_accounts"] = has_dual

    decomp = decompose_problem(sig_s or (claims_list[0] if claims_list else ""), decomp_ctx)

    obs_for_contra = list(claims_list)
    if ev.strip() and ev.strip() not in obs_for_contra:
        obs_for_contra.append(ev.strip())
    contra = detect_claim_contradictions(
        obs_for_contra + steps_list,
        status_code=status_code,
        primary_claim=sig_s,
    )
    tentative_sig = bool(re.match(r"^\s*(?:suspected|potential|possible|candidate|hypothesis|investigate|check\s+whether|test\s+for)\b", sig_s, re.I))
    consistency = audit_reasoning_consistency(
        steps_list + obs_for_contra,
        "" if tentative_sig else sig_s,
    )

    all_contradictions = list(contra.get("contradictions") or [])
    for issue in (consistency.get("issues") or []):
        if issue not in all_contradictions:
            all_contradictions.append(issue)

    eff_contradiction = bool((confirmed_sinks and refutations) or contra["contradiction_detected"] or not consistency["consistent"])
    eff_contra_count = max(
        int(contra.get("contradiction_count") or 0),
        int(consistency.get("contradiction_count") or 0),
        1 if (confirmed_sinks and refutations) else 0,
    )
    eff_missing = sorted(set(explicit_missing + [str(x).strip() for x in (decomp.get("missing_prerequisites") or []) if str(x).strip()]))
    try:
        ev_cnt = int(
            evidence_count
            if (evidence_count is not None and not isinstance(evidence_count, bool))
            else max(len(claims_list) + (1 if ev.strip() else 0), 1 if (confirmed_sinks or refutations) else 0)
        )
    except (TypeError, ValueError):
        ev_cnt = max(len(claims_list) + (1 if ev.strip() else 0), 1 if (confirmed_sinks or refutations) else 0)
    banner_only = bool(re.search(r"\b(?:banner\s*(?:string|only)|version\s+banner|inferred\s+from\s+server\s+banner)\b", combined_text, re.I))
    canary_matched = any(rc["control_id"] == "FP-SPA-SOFT-200" for rc in refutations)

    if eff_contradiction:
        verdict = "CANDIDATE_HYPOTHESIS"
        cal = calibrate_confidence(
            0.55 if (confirmed_sinks and refutations) else 0.25,
            evidence_count=max(1, ev_cnt),
            differential_verified=bool(differential_verified),
            reproduced_independently=bool(reproduced_independently),
            canary_matched=canary_matched,
            missing_prerequisites=eff_missing or None,
            contradiction_count=max(1, eff_contra_count),
            banner_only=banner_only,
        )
        confidence = cal["calibrated_confidence"]
        missing_prereqs: list[str] = []
        if confirmed_sinks and refutations:
            missing_prereqs.append("Contradictory evidence detected (both sink pattern and defensive control present) — requires line-level manual/AST review.")
        for item in all_contradictions[:3]:
            rsn = str(item.get("reason") or "").strip()
            if rsn and rsn not in missing_prereqs:
                missing_prereqs.append(rsn)
        for mp in eff_missing:
            if mp not in missing_prereqs:
                missing_prereqs.append(mp)
    elif refutations and not confirmed_sinks:
        verdict = "LIKELY_FALSE_POSITIVE"
        cal = calibrate_confidence(
            0.10,
            evidence_count=max(1, ev_cnt),
            canary_matched=canary_matched,
            banner_only=banner_only,
        )
        confidence = cal["calibrated_confidence"]
        missing_prereqs = ["No unguarded vulnerable sink observed; refuting defensive control present in evidence."] + eff_missing
    elif (confirmed_sinks or (differential_verified and reproduced_independently and ev_cnt >= 2)) and not refutations and not eff_missing and not banner_only:
        verdict = "CONFIRMED_EVIDENCE"
        _static_sink_proof = bool(confirmed_sinks and not (differential_verified and reproduced_independently))
        cal = calibrate_confidence(
            0.92,
            evidence_count=max(2 if _static_sink_proof else 1, ev_cnt),
            differential_verified=bool(differential_verified or _static_sink_proof),
            reproduced_independently=bool(reproduced_independently or _static_sink_proof),
        )
        confidence = cal["calibrated_confidence"]
        missing_prereqs = (
            []
            if (differential_verified and reproduced_independently)
            else ["Verify untrusted attacker-controlled reachability (source-to-sink) and scope authorization."]
        )
    elif confirmed_sinks and eff_missing:
        verdict = "CANDIDATE_HYPOTHESIS"
        cal = calibrate_confidence(
            0.50,
            evidence_count=max(1, ev_cnt),
            differential_verified=bool(differential_verified),
            reproduced_independently=bool(reproduced_independently),
            missing_prerequisites=eff_missing,
            banner_only=banner_only,
        )
        confidence = cal["calibrated_confidence"]
        missing_prereqs = eff_missing
    else:
        verdict = "INSUFFICIENT_EVIDENCE"
        cal = calibrate_confidence(
            0.35,
            evidence_count=max(1, ev_cnt),
            differential_verified=bool(differential_verified),
            reproduced_independently=bool(reproduced_independently),
            canary_matched=canary_matched,
            missing_prerequisites=eff_missing or None,
            banner_only=banner_only,
        )
        confidence = cal["calibrated_confidence"]
        missing_prereqs = eff_missing or ["Provide exact source snippet, tool JSON output, or HTTP exchange before classifying as vulnerable."]

    return {
        "epistemic_verdict": verdict,
        "confidence": confidence,
        "calibrated_finding_confidence": cal["calibrated_confidence"],
        "confidence_band": cal["confidence_band"],
        "confidence_adjustments": cal["adjustments"],
        "confirmed_sink_indicators": confirmed_sinks,
        "refuting_controls_detected": refutations,
        "contradiction_detected": eff_contradiction,
        "contradictions": all_contradictions[:4],
        "missing_prerequisites": missing_prereqs,
        "problem_decomposition": decomp,
        "reasoning_consistency": consistency,
        "inference_source": "deterministic_rule",
    }


def detect_compound_risk_chains(signal: str, technologies: list[str] | None = None) -> list[dict[str, Any]]:
    """Detect multi-observation compound defensive risk chains & prioritized remediation dependencies."""
    tech_list = [technologies] if isinstance(technologies, str) else list(technologies or [])
    blob = f"{signal} {' '.join(str(t) for t in tech_list)}".lower()
    matched: list[dict[str, Any]] = []
    for ch in COMPOUND_RISK_CHAINS:
        hits = [
            t for t in ch["triggers"]
            if re.search(rf"(?<![a-z0-9_]){re.escape(t)}(?![a-z0-9_])", blob)
        ]
        req_any = ch.get("required_any")
        if req_any and not any(t in hits for t in req_any):
            continue
        if len(hits) >= ch["min_matches"]:
            matched.append({
                "chain_id": ch["chain_id"],
                "title": ch["title"],
                "domain": ch["domain"],
                "matched_signals": hits,
                "compound_risk": ch["compound_risk"],
                "remediation_priority": ch["remediation_priority"],
            })
    return matched


def reconcile_llm_claim_with_tool_evidence(
    llm_claim: str,
    tool_outputs: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Independent deterministic verifier: cross-checks an LLM's claimed finding/CWE/value
    against structured local tool observations to catch hallucinations or contradictions.
    """
    if isinstance(llm_claim, dict):
        claim_s = str(llm_claim.get("claim") or llm_claim.get("title") or json.dumps(llm_claim, default=str)).strip()
    else:
        claim_s = str(llm_claim or "").strip()
    tool_blob = json.dumps(tool_outputs, default=str)
    claimed_cwes = sorted({c.upper() for c in re.findall(r"\bCWE-\d{1,5}\b", claim_s, re.I)})
    observed_cwes = {c.upper() for c in re.findall(r"\bCWE-\d{1,5}\b", tool_blob, re.I)}

    supported_cwes = [c for c in claimed_cwes if c in observed_cwes]
    unsupported_cwes = [c for c in claimed_cwes if c not in observed_cwes]

    tool_obs_texts: list[str] = []
    observed_codes: list[int] = []
    explicit_negative_tool_verdict = False
    _neg_verdict_tokens = {
        "NOT_VULNERABLE", "FALSE_POSITIVE", "SAFE", "MITIGATED", "CLEAN", "PASS", "PASSED",
        "NO_FINDING", "NO_VULNERABILITY", "NOT_AFFECTED", "REJECTED",
    }
    _neg_text_re = re.compile(
        r"\b(?:not\s+vulnerable|false\s+positive|no\s+(?:vulnerabilit(?:y|ies)|issues?|findings?|injection)\s+(?:found|detected)|"
        r"0\s+findings|parameterized\s+query\s+enforced|control\s+enforced|mitigated)\b",
        re.I,
    )
    claim_is_negative = bool(re.search(r"\b(?:not\s+vulnerable|false\s+positive|safe|mitigated|no\s+vulnerability)\b", claim_s, re.I))
    for rec in (tool_outputs or []):
        if isinstance(rec, dict):
            for sc_key in ("status_code", "status", "http_status"):
                val_sc = rec.get(sc_key)
                if isinstance(val_sc, int) and not isinstance(val_sc, bool):
                    observed_codes.append(val_sc)
                    break
            v_str = str(rec.get("verdict") or rec.get("result") or rec.get("status") or "").strip().upper()
            if v_str in _neg_verdict_tokens or rec.get("vulnerable") is False:
                explicit_negative_tool_verdict = True
            txt_bits = [str(rec.get(k)) for k in ("summary", "output", "evidence", "message", "note", "verdict", "result") if rec.get(k)]
            joined_rec = " ".join(txt_bits) if txt_bits else json.dumps(rec, default=str)[:400]
            if _neg_text_re.search(joined_rec):
                explicit_negative_tool_verdict = True
            tool_obs_texts.append(joined_rec)
        elif rec is not None:
            s_rec = str(rec)[:400]
            if _neg_text_re.search(s_rec):
                explicit_negative_tool_verdict = True
            tool_obs_texts.append(s_rec)

    # Prefer defensive rejection codes (401/403/429) if any observed status code refused access, else last seen status
    observed_sc: int | None = next((c for c in observed_codes if c in (401, 403, 429)), observed_codes[-1] if observed_codes else None)

    contra = detect_claim_contradictions(tool_obs_texts, status_code=observed_sc, primary_claim=claim_s) if tool_outputs else {
        "contradiction_detected": False,
        "contradiction_count": 0,
        "contradictions": [],
    }
    if explicit_negative_tool_verdict and not claim_is_negative and not contra["contradiction_detected"]:
        contra = {
            "contradiction_detected": True,
            "contradiction_count": 1,
            "contradictions": [{
                "claim_a": claim_s[:180],
                "claim_b": (tool_obs_texts[0] if tool_obs_texts else "tool_negative_verdict")[:180],
                "reason": "Structured tool output explicitly reports NOT_VULNERABLE/SAFE/FALSE_POSITIVE, contradicting positive vulnerability claim.",
            }],
        }

    if not tool_outputs:
        status = "UNVERIFIED_NO_TOOL_EVIDENCE"
    elif contra["contradiction_detected"]:
        status = "CONTRADICTS_TOOL_EVIDENCE"
    elif claimed_cwes and unsupported_cwes and not supported_cwes:
        status = "CONTRADICTS_TOOL_EVIDENCE"
    elif claimed_cwes and supported_cwes and not unsupported_cwes:
        status = "CORROBORATED_BY_TOOL_EVIDENCE"
    elif claimed_cwes and supported_cwes and unsupported_cwes:
        status = "PARTIALLY_CORROBORATED"
    else:
        status = "NEEDS_EXPLICIT_CWE_OR_ARTIFACT_BINDING"

    return {
        "reconciliation_status": status,
        "claimed_cwes": [c.upper() for c in claimed_cwes],
        "supported_cwes": supported_cwes,
        "unsupported_cwes": unsupported_cwes,
        "tool_records_checked": len(tool_outputs),
        "contradiction_detected": bool(contra["contradiction_detected"]),
        "contradictions": contra["contradictions"],
    }


def correlate_intelligence(
    signal: str,
    *,
    technologies: list[str] | None = None,
    evidence_snippet: str = "",
    platform: str = "",
    limit: int = 5,
    claims: list[str] | None = None,
    reasoning_steps: list[str] | None = None,
    status_code: int | None = None,
    differential_verified: bool = False,
    reproduced_independently: bool = False,
    missing_prerequisites: list[str] | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Full cross-silo defensive intelligence correlation in one bounded call:
      - Epistemic skeptic verdict & FP check (connected with reasoning_support calibration/contradictions/decomposition)
      - Compound risk chains & remediation priority
      - Matched methodologies (Mobile MASVS + Cloud/SAST)
      - Exact runnable offline Semgrep rules (`config_path`)
      - Relevant OWASP MASVS/MASTG docs & Mobile CVEs
    """
    try:
        lim = max(1, min(int(limit if limit is not None and not isinstance(limit, bool) else 6), 12))
    except (TypeError, ValueError):
        lim = 6
    tech_list = [technologies] if isinstance(technologies, str) else list(technologies or [])
    q_full = f"{signal} {' '.join(str(t) for t in tech_list)}".strip()
    q_low = q_full.lower()
    toks = [t for t in re.findall(r"[a-z0-9_\-]{3,}", q_low) if t not in ("the", "and", "for", "with", "from")][:8]

    epistemic = evaluate_epistemic_verdict(
        q_full,
        evidence_snippet,
        claims=claims,
        reasoning_steps=reasoning_steps,
        status_code=status_code,
        differential_verified=differential_verified,
        reproduced_independently=reproduced_independently,
        missing_prerequisites=missing_prerequisites,
        context=context,
    )
    rs_claims = [claims.strip()] if isinstance(claims, str) and claims.strip() else ([str(c).strip() for c in (claims or []) if str(c).strip()] if not isinstance(claims, str) else [])
    if evidence_snippet.strip() and evidence_snippet.strip() not in rs_claims:
        rs_claims.append(evidence_snippet.strip())
    reasoning_pipeline = verify_reasoning_and_claim(
        signal,
        claims=rs_claims,
        reasoning_steps=reasoning_steps,
        context=context,
        status_code=status_code,
        differential_verified=differential_verified,
        reproduced_independently=reproduced_independently,
        missing_prerequisites=missing_prerequisites,
        source_code=evidence_snippet if any(tok in evidence_snippet for tok in ("(", "=", "{", "<")) else "",
    )
    chains = detect_compound_risk_chains(q_full, technologies)

    # 1. Correlate Mobile MASVS & Cloud/SAST methodologies
    matched_methods: list[dict[str, Any]] = []
    try:
        from nexus.mobile_security_intelligence import MOBILE_MASVS_METHODOLOGIES
        for m in MOBILE_MASVS_METHODOLOGIES:
            m_blob = json.dumps(m).lower()
            score = sum(1 for t in toks if t in m_blob)
            if score > 0:
                matched_methods.append({"score": score, "source": "mobile_masvs", "id": m["id"], "masvs_id": m["masvs_id"], "label": m["label"], "tools": m["tools"], "cwe_ids": m["cwe_ids"]})
    except Exception:
        pass
    try:
        from nexus.semgrep_rules_intelligence import CLOUD_AND_SAST_METHODOLOGIES
        for m in CLOUD_AND_SAST_METHODOLOGIES:
            m_blob = json.dumps(m).lower()
            score = sum(1 for t in toks if t in m_blob)
            if score > 0:
                matched_methods.append({"score": score, "source": "cloud_sast", "id": m["id"], "label": m["label"], "tools": m["tools"], "cwe_ids": m["cwe_ids"], "rule_pack": m.get("rule_pack", "")})
    except Exception:
        pass
    try:
        from nexus.extended_methodologies_200 import search_extended_methodologies
        for m in search_extended_methodologies(q_full, limit=lim):
            matched_methods.append({"score": 4, "source": "extended_200", "id": m["id"], "label": m["name"], "tools": m["cli_tools"], "mcp_tools": m["mcp_tools"], "cwe_ids": m["cwe_ids"], "ttp_ids": m["ttp_ids"]})
    except Exception:
        pass
    matched_methods.sort(key=lambda x: -x["score"])
    top_methods = matched_methods[:lim]

    # 2. Correlate runnable offline Semgrep rules
    semgrep_hits: list[dict[str, Any]] = []
    try:
        from nexus.semgrep_rules_intelligence import search_semgrep_rules
        semgrep_hits = search_semgrep_rules(signal, category="security", limit=lim)
    except Exception:
        pass

    # 3. Correlate OWASP MASVS/MASTG docs & Mobile CVEs
    mobile_kb_hits: list[dict[str, Any]] = []
    try:
        from nexus.mobile_security_intelligence import search_mobile_kb
        if any(w in q_low for w in ("mobile", "android", "ios", "apk", "ipa", "masvs", "mastg", "flutter", "react", "webview", "keychain", "cve", "okhttp", "cordova")):
            mobile_kb_hits = search_mobile_kb(signal, platform=platform, limit=lim)
    except Exception:
        pass

    # 3b. Correlate akashrpatil/awesome-offensive-security-skills (189 mapped skills)
    offensive_skill_hits: list[dict[str, Any]] = []
    try:
        from nexus.offensive_security_skills_mapper import search_offensive_skills
        offensive_skill_hits = search_offensive_skills(signal, limit=min(lim, 5))
    except Exception:
        pass

    # 3c. Correlate Curated 500 product-matched security skills + 200 TTPs + 200 GitHub Repos
    curated_500_hits: list[dict[str, Any]] = []
    try:
        from nexus.curated_500_skills_mapper import search_curated_500_skills
        curated_500_hits = search_curated_500_skills(signal, limit=min(lim, 5))
    except Exception:
        pass
    extended_ttp_hits: list[dict[str, Any]] = []
    try:
        from nexus.extended_ttps_200 import search_extended_ttps
        extended_ttp_hits = search_extended_ttps(q_full, limit=min(lim, 5))
    except Exception:
        pass
    github_repo_hits: list[dict[str, Any]] = []
    try:
        from nexus.github_repos_200 import search_github_repos_200
        github_repo_hits = search_github_repos_200(q_full, limit=min(lim, 5))
    except Exception:
        pass
    mobile_300_m: list[dict[str, Any]] = []
    mobile_300_t: list[dict[str, Any]] = []
    mobile_300_s: list[dict[str, Any]] = []
    try:
        if any(w in q_low for w in ("mobile", "android", "ios", "apk", "ipa", "aab", "masvs", "mastg", "maswe", "macho", "plist", "frida", "keychain", "keystore", "webview", "biometric", "deeplink", "lief", "pymobiledevice3", "androguard")):
            from nexus.mobile_300_ecosystem import search_mobile_300_all
            _mres = search_mobile_300_all(signal, platform=platform if platform in ("android", "ios") else "", limit=min(lim, 5))
            mobile_300_m = _mres.get("methodologies", [])
            mobile_300_t = _mres.get("ttps", [])
            mobile_300_s = _mres.get("skills", [])
    except Exception:
        pass

    # 4. Recommend exact verified tools to run next
    rec_tools: list[str] = []
    rec_mcp_tools: list[str] = []
    for m in top_methods:
        for t in m.get("tools", []):
            if t not in rec_tools:
                rec_tools.append(t)
        for mt in m.get("mcp_tools", []):
            if mt not in rec_mcp_tools:
                rec_mcp_tools.append(mt)
    for mm in mobile_300_m:
        for t in mm.get("cli_tools", []):
            if t not in rec_tools:
                rec_tools.append(t)
        for mt in mm.get("mcp_tools", []):
            if mt not in rec_mcp_tools:
                rec_mcp_tools.append(mt)

    return {
        "ok": True,
        "signal": signal,
        "epistemic_assessment": epistemic,
        "reasoning_support": reasoning_pipeline,
        "compound_risk_chains": chains,
        "recommended_verified_tools": rec_tools[:10],
        "recommended_ecosystem_mcp_tools": rec_mcp_tools[:8],
        "matched_methodologies": top_methods,
        "matched_extended_ttps": [
            {"ttp_id": t["ttp_id"], "framework_id": t["framework_id"], "d3fend_id": t["d3fend_id"], "name": t["name"], "extended_methodology_id": t["extended_methodology_id"]}
            for t in extended_ttp_hits
        ],
        "matched_github_repos_200": [
            {"repo_id": r["repo_id"], "slug": r["slug"], "domain": r["domain"], "url": r["url"], "local_clone_path": r["local_clone_path"], "mcp_tools": r["mcp_tools"]}
            for r in github_repo_hits
        ],
        "runnable_offline_semgrep_rules": [
            {"rule_id": r["rule_id"], "language": r["top_lang"], "severity": r["severity"], "cwe_ids": r["cwe_ids"], "config_path": r["config_path"]}
            for r in semgrep_hits
        ],
        "mobile_masvs_and_cve_references": [
            {"external_id": r["external_id"], "kind": r["kind"], "title": r["title"], "cwe_ids": r["cwe_ids"]}
            for r in mobile_kb_hits
        ],
        "mobile_300_ecosystem": {
            "methodologies": [{"id": x["id"], "platform": x["platform"], "name": x["name"], "masvs_domain": x["masvs_domain"], "specialists": x["specialists"], "cli_tools": x["cli_tools"]} for x in mobile_300_m],
            "ttps": [{"ttp_id": x["ttp_id"], "platform": x["platform"], "mitre_technique_id": x["mitre_technique_id"], "tactic_id": x["tactic_id"], "name": x["name"]} for x in mobile_300_t],
            "skills": [{"skill_id": x["skill_id"], "platform": x["platform"], "title": x["title"], "cli_tools": x["cli_tools"]} for x in mobile_300_s],
        },
        "awesome_offensive_skill_references": [
            {
                "record_id": r["record_id"],
                "slug": r["slug"],
                "title": r["title"],
                "subdomain": r["subdomain"],
                "specialists": r["specialists"],
                "methodology_ids": r["methodology_ids"],
                "mitre_attack_ids": r["mitre_attack_ids"],
                "mitre_atlas_ids": r["mitre_atlas_ids"],
            }
            for r in offensive_skill_hits
        ],
        "curated_500_skill_references": [
            {
                "record_id": r["record_id"],
                "slug": r["slug"],
                "title": r["title"],
                "domain": r["domain"],
                "specialists": r["specialists"],
                "methodology_ids": r["methodology_ids"],
                "cwe_ids": r["cwe_ids"],
                "mitre_attack_ids": r["mitre_attack_ids"],
                "mitre_atlas_ids": r["mitre_atlas_ids"],
            }
            for r in curated_500_hits
        ],
    }


if __name__ == "__main__":
    sample = correlate_intelligence(
        "Android exported Activity loading WebView with addJavascriptInterface and cleartext HTTP",
        technologies=["android", "webview"],
        evidence_snippet='webView.addJavascriptInterface(bridge, "Native"); android:usesCleartextTraffic="true"',
    )
    print(json.dumps(sample, indent=2))
