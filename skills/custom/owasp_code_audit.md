---
name: owasp-code-audit
description: >-
  Structured defensive source-code vulnerability audit covering OWASP Top 10 (Web, API,
  and LLM 2025). Use when the user asks to audit a repository or codebase for security
  vulnerabilities, review authentication/authorization logic, check for injection or SSRF
  flaws, or perform a white-box security review.
---

# OWASP Source-Code Security Audit

Perform a methodical, evidence-backed security code review focused on high-impact vulnerabilities and low false positives.

## Workflow

1. **Map Architecture & Entry Points**
   - Identify frameworks, languages, routing tables, middleware, auth guards, database layers, and external HTTP/IPC clients.
   - List all untrusted input surfaces: HTTP params/headers/body, cookies/JWTs, file uploads, webhooks, WebSockets, CLI args, and LLM/RAG inputs.

2. **Check High-Impact Vulnerability Classes**
   - **Broken Access Control & IDOR (CWE-639 / CWE-862):** Trace every state-changing and sensitive read endpoint to confirm both authentication *and* object-level ownership/role checks (especially multi-tenant IDs and GraphQL resolvers).
   - **Authentication & Session Management (CWE-287 / CWE-384):** Check password hashing (Argon2/bcrypt), JWT verification (`alg: none`, secret strength, signature enforcement, `exp`/`aud`/`iss`), CSRF protection, cookie flags (`HttpOnly`, `Secure`, `SameSite`), and reset-token entropy/expiry.
   - **Injection Sinks (CWE-89, CWE-78, CWE-79, CWE-94):** Trace untrusted inputs into raw SQL queries, OS shell calls, template engines (`innerHTML`, `dangerouslySetInnerHTML`, Jinja/EJS unescaped blocks), LDAP/NoSQL queries, and dynamic `eval`/deserialization.
   - **SSRF & Path Traversal (CWE-918 / CWE-22):** Inspect server-side URL fetchers (redirects, cloud metadata `169.254.169.254`, private IP ranges) and file path joins (`../`, symlink handling, zip-slip).
   - **Business Logic & Race Conditions (CWE-362 / CWE-840):** Check balance/coupon/quota operations for missing DB transactions, locks, or idempotency keys, and verify server-side price/role validation.
   - **AI / LLM Security (OWASP LLM Top 10 2025):** If the repo integrates LLMs, check prompt construction boundaries, improper output handling (`LLM05`), excessive tool agency (`LLM06`), system prompt/secret exposure (`LLM07`), and PII filtering in logs.

3. **Verify Source-to-Sink Reachability**
   - For each candidate issue, confirm whether middleware, validators, ORM parameterization, or framework defaults already neutralize it. Discard non-exploitable false positives.

4. **Deliver Structured Audit Report**
   - Group confirmed findings by severity (**Critical / High / Medium / Low / Info**).
   - For each finding include: **Title**, **CWE**, **File & Line Links**, **Data-Flow / Root Cause**, **Impact**, and a **Minimal Secure Patch**.
