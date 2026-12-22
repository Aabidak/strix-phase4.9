---
name: bug_bounty_report_and_triage_mastery
description: High-acceptance bug bounty reporting standard for HackerOne, Bugcrowd, Intigriti, and YesWeHack covering root-cause clarity, CVSS v3.1, minimal redacted evidence, and fixes
---

# Bug Bounty Report & Triage Mastery

Write clear, concise, triager-friendly vulnerability reports that minimize back-and-forth, prevent invalid/informative closures, and accelerate remediation.

## 1. Pre-Submission Quality Gate (Decisive Proof, Zero Hedging)
- Confirm the asset and bug class are **explicitly in scope** under the program policy.
- **Test and reproduce it live yourself** using **only your own authorized test accounts** and verify the root cause (not a transient error or client-side-only UI glitch).
- **Zero hedging on confirmed reports:** Start every confirmed finding with **`VERDICT: YES — CONFIRMED LIVE`** and state directly what was tested and verified — **never** write *"if"*, *"may"*, *"might"*, *"possibly"*, or *"maybe"*.
- **If uncertain or blocked:** Do NOT file a speculative vulnerability report — mark it **`VERDICT: UNCONFIRMED / UNCERTAIN`** in notes/summary, explaining what was tried, why it is unclear, and what is needed to confirm.
- Redact all real tokens, cookies, API keys, passwords, and unrelated PII from every request, response, and screenshot.

## 2. Winning Report Structure
1. **Crisp Title**: `[Vulnerability Class] in [Exact Endpoint/Component] allows [Concrete Impact]` (e.g., *Cross-Tenant BOLA in `GET /api/v1/schools/{id}/roster` Exposes Other Organizations' Records*).
2. **Summary & Root Cause (2–4 sentences)**: Exact endpoint/parameter, missing server-side check, and why it occurs.
3. **Security Impact & CVSS v3.1 Vector**: Realistic worst-case impact on confidentiality, integrity, or availability — no exaggeration.
4. **Step-by-Step Reproducible PoC ("What to Add & Where")**:
   - **What to Add & Where**: Exact URL, HTTP method, exact `Header` / `Cookie` / `Query Param` / `JSON Body Field` / `UI Input`, and exact payload to add or change (using `Account A` / `Account B` with real tokens redacted as `<ACCOUNT_A_JWT>`).
   - **Numbered Steps (`Step 1`, `Step 2`, `Step 3`, ...)**: Explicit click-by-click / Burp-Repeater / `curl` instructions showing exactly what to put where, what to send, and the verbatim observed request/response proving expected vs actual vulnerable behavior, plus a copy-pasteable `curl`/`python3` PoC script.
5. **Concrete Remediation**: Specific server-side fix (query scoping, schema allowlist, signature verification, header config) and regression test check.
