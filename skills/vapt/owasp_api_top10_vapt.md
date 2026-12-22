---
name: owasp_api_top10_vapt
description: Complete OWASP API Security Top 10 (API1-API10) defensive VAPT audit methodology with verification checks and concrete API hardening remediations
---

# OWASP API Security Top 10 VAPT Audit

Verify every REST, GraphQL, and RPC API surface against all ten OWASP API Security Top 10 categories.

## 1. Authorization & Object Controls (API1, API3, API5)
- **API1 — BOLA / IDOR (CWE-639)**: Check every path/query/body object identifier (`/users/{id}`, `/orders/{id}`, `/files/{id}`) enforces ownership/tenant binding server-side across all HTTP verbs.
- **API3 — BOPLA (CWE-915 / CWE-213)**: Check responses don't return excess fields (password hashes, internal flags, PII, tokens) and inputs reject unallowed privileged properties (`role`, `isAdmin`, `plan`, `tenantId`, `verified`).
- **API5 — BFLA (CWE-862)**: Verify administrative, export, impersonation, and bulk endpoints reject standard-user tokens regardless of HTTP method (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`).

## 2. Auth, Rate Limits & Business Flows (API2, API4, API6)
- **API2 — Broken Authentication (CWE-287)**: Audit JWT signature verification (`alg`, `kid`, `jku`, `iss`, `aud`, `exp`), refresh token rotation/revocation, API key scoping, and OAuth/OIDC flows.
- **API4 — Unrestricted Resource Consumption (CWE-770)**: Verify pagination caps (`limit`/`pageSize`), payload size limits, GraphQL query depth/complexity limits, and per-user/IP rate limits.
- **API6 — Unrestricted Access to Sensitive Business Flows (CWE-799)**: Verify coupon redemption, referrals, bookings, signups, and exports enforce server-side quotas, idempotency, and anti-automation controls.

## 3. Server Boundaries, Posture & Inventory (API7, API8, API9, API10)
- **API7 — SSRF (CWE-918)**: Inspect webhook URLs, file/avatar fetchers, PDF/preview generators, and import endpoints for outbound allowlists and private/link-local IP blocking (`169.254.169.254`, RFC1918, IPv6 ULA).
- **API8 — Security Misconfiguration**: Check CORS policies, TLS/headers, verbose errors, HTTP verb tampering, and debug routes.
- **API9 — Improper Inventory Management**: Check for shadowed/deprecated API versions (`/api/v1` vs `/api/v2`), staging endpoints, and undocumented routes lacking current auth middleware.
- **API10 — Unsafe Consumption of APIs**: Verify third-party webhook HMAC signatures, schema validation on external responses, and bounded timeouts/redirects.
