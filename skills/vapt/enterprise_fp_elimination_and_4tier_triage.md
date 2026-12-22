---
name: enterprise_fp_elimination_and_4tier_triage
description: Strict 4-Gate Anti-False-Positive Engine (including SPA soft-200 canary proof) and 4-Tier Finding Classification (CONFIRMED, POSSIBLE, MAYBE, INFO) with P0-P3 remediation SLAs
---

# 4-Gate Anti-False-Positive Engine & 4-Tier Enterprise Triage

## 1. Mandatory 4-Gate False-Positive Elimination Engine
Every candidate MUST pass **all 4 gates** before filing via `create_vulnerability_report`:

1. **Gate 1 — Deterministic 2× Live Repro:** Reproduce twice independently with identical anomalous server behavior. Reject transient 502/503/504/429 timeouts and raw unverified scanner hits (`nuclei`/`nikto`/`sqlmap`/`dalfox`).
2. **Gate 2 — Canary & Baseline Differential (SPA Soft-200 Killer):** Run `strix-posture-audit --diff <candidate_url>` (or compare against `/workspace/recon/04_canary_baselines.json` using `/strix-canary-404-check-98765` & `/api/strix-canary-404-check-98765`).
   - If candidate returns `HTTP 200 text/html` (`<!doctype html>`, `<div id="root">`, SPA shell) or generic WAF/redirect HTML matching the canary → **IMMEDIATELY REJECT AS FALSE POSITIVE**.
   - Auth/IDOR/BFLA claims require Unauth vs Owner (`User A`) vs Cross-User (`User B`) differential proof showing **real structured backend data or verified server-side state mutation** (confirmed by follow-up `GET`).
3. **Gate 3 — Compensating Control & Server-Side Impact:** Confirm the server-side boundary truly failed (not client-only UI rendering, not public-by-design data, not neutralized by `HttpOnly`/CSP/RLS). Never report public client identifiers (Firebase web `apiKey`, Stripe `pk_live_*`, reCAPTCHA site keys, analytics IDs) as High/Critical secret leaks.
4. **Gate 4 — Adversarial Counterevidence & Routing:** Actively try to disprove every candidate.
   - Disproved → drop & log `[FALSE POSITIVE ELIMINATED]` via `create_note`.
   - Real live anomaly, blocked proof → **Tier 2 (`POSSIBLE`)**.
   - Untested/gated/blind lead → **Tier 3 (`MAYBE`)**.
   - Verified attack-surface intel / hardening → **Tier 4 (`INFO`)**.
   - Passed all 4 gates → **Tier 1 (`CONFIRMED`)**.

## 2. Strict 4-Tier Output Separation
- **TIER 1 — `CONFIRMED` (`VERDICT: YES — CONFIRMED LIVE`):** File via `create_vulnerability_report` with **zero hedging words** (*if/may/might/possibly/maybe/appears to*), exact `CWE-XXX`, OWASP/ASVS category, all 8 CVSS v3.1 metrics, Canary differential + `counterevidence`, Step-by-Step **"What to Add & Where"** PoC, runnable `poc_script_code`, and remediation.
- **TIER 2 — `POSSIBLE` (`VERDICT: POSSIBLE — PARTIAL PROOF`):** Real live anomaly observed, full proof blocked (WAF/MFA/missing role). Log via `create_note` titled **`[TIER 2: POSSIBLE] <title>`** (never inflate into Confirmed Critical/High) stating observed signal + snippet, exact blocker, and exact check to settle.
- **TIER 3 — `MAYBE` (`VERDICT: MAYBE — UNCONFIRMED`):** Credential-gated surfaces or blind hypotheses. Log via `create_note` titled **`[TIER 3: MAYBE] <title>`**.
- **TIER 4 — `INFO` (`VERDICT: INFO — HARDENING / EXPOSURE`):** Verified subdomains, tech banners, missing headers/CSP/HSTS, SPF/DMARC/CAA, TLS ciphers. Log via `create_note` titled **`[TIER 4: INFO] <title>`** (or file strictly at `info`/`low`).

## 3. Post-Scan Independent Live Verification & Exhaustion Protocol (`FindingVerifier-Agent`)
Before `finish_scan`, spawn an independent **`FindingVerifier-Agent`** to re-test EVERY candidate and filed finding live:
- **Reproduced Live (2× + Canary Pass):** Stamp **`[LIVE VERIFIED: VALID & AUTHENTIC]`** via `create_note` and report **`VERDICT: YES — CONFIRMED LIVE (VALID, AUTHENTIC & INDEPENDENTLY VERIFIED)`** with verbatim live proof.
- **Failed Initial Repro → Exhaust All Applicable Angles:** Systematically test fresh sessions/roles (`Unauth`/`User A`/`User B`), alternate HTTP methods & `Content-Type`s, parameter placements, encodings, sibling API versions (`/v1`/`/v2`), staging/QA hosts, and headless browser DOM verification within authorized scope.
- **Transparent Final Verdict:** If confirmed via a valid alternate angle → update PoC and mark **VALID & AUTHENTIC**. If ALL angles are exhausted without live reproduction → explicitly report every method tried and exact responses under **`[EXHAUSTED — NOT REPRODUCED / FP]`** (or demote to `[TIER 2: POSSIBLE]` if a real partial anomaly remains).

## 4. Remediation SLA Matrix
- **P0 (24–72h):** Confirmed Critical/High (auth bypass, RCE, SQLi, cross-tenant BOLA/BFLA, live backend secrets).
- **P1 (7–14d):** Confirmed Medium (XSS, CSRF, SSRF, billing/logic flaws, exposed `.js.map` sourcemaps).
- **P2 (30d):** Confirmed Low, Tier 2 manual confirmation, rate limits, CORS/CSP/header hardening.
- **P3 (60–90d):** Architectural zero-trust controls, Tier 4 hygiene, CI/CD security regression tests.
