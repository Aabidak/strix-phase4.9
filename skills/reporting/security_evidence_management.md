---
name: security_evidence_management
description: Standardized evidence-based finding lifecycle (DISCOVERED -> INVESTIGATING -> VALIDATING -> CONFIRMED/UNVERIFIED/FALSE POSITIVE), mandatory 9-field evidence dossiers, automated secret/PII redaction, and SHA-256 integrity archiving for Bug Bounty and Enterprise VAPT.
category: reporting
tags: [evidence, redaction, lifecycle, sha256, triage, verification, compliance]
---

# Security Evidence Management & Finding Verification Lifecycle

## 1. Mandatory Finding Lifecycle State Machine

Every potential security observation MUST progress sequentially through the evidence-based lifecycle. No raw scanner alert may jump directly to `CONFIRMED`:

```
DISCOVERED -> INVESTIGATING -> VALIDATING -> CONFIRMED | UNVERIFIED | FALSE POSITIVE
```

1. **DISCOVERED:** Initial signal observed by reconnaissance, static analysis, or manual inspection. Recorded with source tool/agent and target endpoint.
2. **INVESTIGATING:** Scope verified against `ScopeManifest` / `ProgramProfile` (exclusions take precedence; newly discovered subdomains are never auto-authorized). Root-cause hypothesis formulated.
3. **VALIDATING:** Controlled, non-destructive live verification executed (including SPA Soft-200 canary comparison, counterevidence checks, and role-boundary differential checks).
4. **Terminal States:**
   - **CONFIRMED:** Independently reproduced live with unambiguous server-side/client-side evidence, counterevidence ruling out false positives, and in-scope verification.
   - **UNVERIFIED:** Partial signal or auth/environment barrier prevented full confirmation (recorded transparently with exact limitations; never inflated to Confirmed).
   - **FALSE POSITIVE:** Disproved by canary baseline, behavioral testing, or benign design (e.g., public client keys, SPA catch-all HTML 200, version-only banner without reachability).

## 2. Mandatory 9-Field Finding Schema

Every finding persisted in SQLite, Markdown/HTML/PDF/CSV/JSON reports, and the Excel workbook MUST contain:

1. **Affected Asset:** Host, service, or application identifier within approved scope.
2. **Endpoint:** Exact HTTP method and normalized path (or file/component location).
3. **Testing Methodology:** Specific OWASP WSTG / ASVS / API Top 10 / CWE verification procedure applied.
4. **Reproduction Conditions:** Prerequisites (role, test account, headers, state, sandbox preconditions) and step-by-step non-destructive reproduction steps.
5. **Sanitized Evidence:** Verbatim request/response excerpts scrubbed of all secrets, JWTs, session cookies, API keys, private keys, and PII.
6. **Technical Explanation:** Exact root cause in code, configuration, or trust boundary.
7. **Security Impact:** Concrete technical and business impact (never speculative worst-case inflation).
8. **Confidence:** Evidence-backed confidence rating (`High`, `Medium-High`, `Medium`, `Low`).
9. **Remediation:** Actionable engineering fix and post-patch verification criteria.

## 3. Redaction & Chain-of-Custody Standards

- Redact `Authorization`, `Cookie`, `Set-Cookie`, JWT tokens, API keys (`sk_live_`, `ghp_`, `AKIA`, etc.), private keys, and PII BEFORE writing any file to disk.
- Hash every archived evidence file with **SHA-256** and record the hash, UTC timestamp, tool source, and finding ID in the project's isolated SQLite audit store.
- Maintain strict client isolation: never reuse or cross-link evidence, tokens, or target artifacts across projects.
