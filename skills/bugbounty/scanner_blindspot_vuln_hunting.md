---
name: scanner_blindspot_vuln_hunting
description: High-reasoning bug bounty vulnerability hunting methodology prioritizing flaws scanners commonly miss (IDOR/BOLA, BFLA, business logic, race conditions, auth/authz, cache/HTTP behavior, file uploads, API security, XSS/SQLi/SSRF safe validation) with Dalfox, FFUF, GF, Nuclei, and Caido/Autorize/Param Miner workflows
---

# Advanced Vulnerability Hunting: Scanner-Blindspot & Specialist Methodologies

Give maximum analytical priority to **high-impact vulnerabilities that automated scanners routinely miss**, while using precision CLI tools (`ffuf`, `dalfox`, `gf`, `nuclei`) and Caido proxy workflows (`Autorize`, `ParamFinder`, `QuickSSRF`) strictly within program rate limits.

## 1. Priority Tier 1 — High-Reasoning Vulnerabilities Scanners Miss
1. **IDOR / BOLA (OWASP API1 / CWE-639)**:
   - Bootstrap two isolated authorized test accounts (`User A` & `User B`) and capture both sessions/tokens in `SHARED AUTH CONTEXT`.
   - Systematically replay `User A` endpoints with `User B` tokens (following the `Autorize` Burp/Caido differential-replay methodology) across object reads, writes, deletes, nested sub-resources, batch endpoints, CSV/PDF exports, and async job status IDs.
2. **BFLA & Privilege Escalation (OWASP API5 / CWE-285)**:
   - Replay admin, staff, moderator, school/org-manager, and internal API routes mined from JS bundles using standard-user credentials and unauthenticated requests; test HTTP method overrides (`PATCH`/`PUT`/`DELETE` vs `GET`).
3. **Business Logic & State-Machine Flaws (CWE-840)**:
   - Audit multi-step workflows (checkout, subscriptions, coupons/trials, plan upgrades/downgrades, invites, onboarding, account deletion): check step skipping, negative/zero quantities, currency/country mismatches, quota bypasses, and stale-state replay.
4. **Race-Condition & Concurrency Indicators (CWE-362)**:
   - Identify non-idempotent state transitions (coupon/invite redemption, credit transfers, trial activation, MFA verification, email change) and run small, controlled synchronized concurrent bursts (single-packet / HTTP/2 multiplexing within program rules) to detect TOCTOU windows safely.
5. **Authentication & Session Weaknesses (CWE-287 / CWE-384 / CWE-613)**:
   - Audit JWT verification, algorithm/key confusion, cross-subdomain SSO token reuse, OAuth `state`/PKCE/`redirect_uri` handling, password-reset token lifecycle, MFA bypass/rate-limits, and session invalidation after logout or password change.
6. **Authorization & Multi-Tenant Isolation**:
   - Check mass assignment (`role`, `plan`, `org_id`, `tenant_id`, `verified`), cross-tenant search/lookup/autocomplete leaks, and QA/staging-to-production token acceptance.

## 2. Priority Tier 2 — Controlled Technical Verification
7. **File Upload Security (CWE-434)**: Verify server-side MIME/magic-byte enforcement, extension/polyglot validation, SVG/HTML content-disposition (`Content-Disposition: attachment` + isolated storage domain), filename path normalization, and presigned storage URL scoping.
8. **Cache & HTTP Behavior (CWE-444 / CWE-525)**: Following PortSwigger `Param Miner` / `doesitcache` methodology, inspect unkeyed headers (`X-Forwarded-Host`, `X-Original-URL`), cache-control on authenticated API responses, web cache deception path suffixes, and CDN-to-origin parsing consistency.
9. **API Security (REST, GraphQL, WebSocket/SSE)**: Audit schema drift (`/v1` vs `/v2`), GraphQL introspection/depth/batching/field-level authz, WebSocket `Origin` + message-level authorization, and excessive data exposure (OWASP API3).
10. **XSS Safe Validation (`dalfox`, `gf`)**: Filter reflected/DOM sinks from JS intelligence (`dangerouslySetInnerHTML`, `postMessage`, URL fragments) and verify context-aware escaping with harmless, non-intrusive canary proofs — never report unchained Self-XSS.
11. **SSRF Safe Validation (`QuickSSRF` / Interactsh)**: Inspect URL fetchers, avatar imports, webhooks, and PDF generators with authorized out-of-band DNS/HTTP canary callbacks; confirm server-side egress controls without accessing sensitive cloud metadata secrets.
12. **SQL / NoSQL Injection Safe Validation**: Verify strict query parameterization across search, sort, filter, and JSON body operators using non-destructive error/boolean/timing differentials — never run destructive queries or dump user tables.

## 3. Tool Discipline & Reference Attribution
- Use `ffuf` and `nuclei` ONLY with targeted wordlists/templates matched to the observed stack and throttled to program `max_requests_per_second`.
- Consult `strix-kb search` (indexing OWASP WSTG, OWASP API Top 10, Bugcrowd VRT, MITRE CWE/CAPEC, and PortSwigger/HackTricks defensive methodology references) for root-cause verification and accurate CWE/VRT classification.
