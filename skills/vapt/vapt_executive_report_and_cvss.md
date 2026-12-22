---
name: vapt_executive_report_and_cvss
description: Professional VAPT triage and reporting standard with CVSS v3.1 scoring, CWE/OWASP mapping, false-positive filtering, secret redaction, and remediation roadmaps
---

# VAPT Executive Reporting & CVSS Triage Standard

Produce decision-ready, audit-grade VAPT reports that separate confirmed exploitable vulnerabilities from defense-in-depth hardening items with zero noise.

## 1. Strict 4-Gate Anti-False-Positive & 4-Tier Finding Classification
Every candidate MUST pass **4 Gates** before `TIER 1 — CONFIRMED` status: (1) **Deterministic 2× live reproduction**, (2) **Canary & Baseline Differential Check** (requesting `/strix-canary-404-check-98765` + `/api/strix-canary-404-check-98765` to eliminate SPA soft-200 HTML catch-all and generic WAF false positives), (3) **Compensating control & real server-side impact verification**, and (4) **Adversarial counterevidence check**.

- **TIER 1 — `CONFIRMED` (`VERDICT: YES — CONFIRMED LIVE`)**: Passed all 4 anti-FP gates, backed by exact URL/endpoint or `file:line`, verbatim non-destructive request/response proof, Canary differential proof, clear root cause, and concrete business impact. File via `create_vulnerability_report` with **ZERO hedging words** (*may*, *might*, *possibly*, *maybe*, *could potentially*, *if vulnerable*).
- **TIER 2 — `POSSIBLE` (`VERDICT: POSSIBLE — PARTIAL PROOF`)**: Genuine live security-relevant anomaly observed (e.g., differential error/timing oracle, partial bypass stopped by WAF, missing auth middleware before 422 validation), but full verification was blocked by WAF, MFA, or missing role. **Do NOT file as Confirmed Critical/High** — log in `create_note` prefixed **`[TIER 2: POSSIBLE]`** and document in the dedicated `TIER 2 — POSSIBLE FINDINGS` section with observed signal, blocker, and exact check needed to confirm or dismiss.
- **TIER 3 — `MAYBE / NEEDS REVIEW` (`VERDICT: MAYBE — HYPOTHESIS / UNCONFIRMED`)**: Unverified leads, invite-only/SSO-gated surfaces without credentials, or blind OOB cues without callback confirmation. Log in `create_note` prefixed **`[TIER 3: MAYBE]`** and isolate under `TIER 3 — MAYBE / NEEDS MANUAL REVIEW`.
- **TIER 4 — `INFORMATIONAL & HARDENING` (`VERDICT: INFO — HARDENING / EXPOSURE`)**: Verified live attack-surface intel and defense-in-depth hardening items (asset/subdomain inventory, missing HSTS/CSP/Referrer-Policy, SPF/DMARC/CAA, TLS ciphers, public non-secret client keys). Never inflate severity.

## 2. Required Structure for Every Confirmed Finding
- **Title & Unique ID** (e.g., `VAPT-001: Cross-Tenant BOLA on Invoice Export Endpoint`)
- **Severity & CVSS v3.1 Vector** (e.g., `High — 8.1 — CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`)
- **Classification**: Exact `CWE-XXX`, `OWASP Top 10 / API Top 10 / ASVS v5`, and `MITRE ATT&CK` tactic where relevant
- **Affected Asset / Location**: Exact endpoint/method or `file:line`
- **Root Cause, Counterevidence & Impact**: Concise technical cause, Canary/baseline differential proving it is NOT a false positive, and concrete business/data impact
- **Redacted Evidence & Step-by-Step PoC ("What to Add & Where")**:
  - **Prerequisites**: Exact role/account/tool (`curl`, Burp Repeater, Browser)
  - **What to Add & Where**: Exact URL, HTTP method, exact `Header` / `Cookie` / `Query Param` / `JSON Body Field` / `UI Field`, and exact payload value to add or modify (tokens/secrets redacted as `<USER_A_JWT>`)
  - **Numbered Steps (`Step 1` → `Step N`)**: Explicit action-by-action reproduction detailing what to add, where to put it, what to send, and the exact expected vs observed vulnerable response
  - **Runnable PoC Script**: Copy-pasteable `curl` or `python3` command/script (`poc_script_code`)
- **Concrete Remediation**: Actionable code/config fix plus automated regression test criteria

## 3. Enterprise Executive Summary & SLA Remediation Roadmap
- Present full-domain scope, asset/subdomain inventory, API auth matrix, severity counts (`Critical / High / Medium / Low / Info`), separate **4-Tier Registers (`CONFIRMED` / `POSSIBLE` / `MAYBE` / `INFORMATIONAL`)**, top systemic root causes, and a prioritized SLA roadmap: **P0 (24–72h)**, **P1 (7–14d)**, **P2 (30d)**, **P3 (60–90d)**.
