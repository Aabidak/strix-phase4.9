---
name: cors_csp_security_headers_audit
description: Defensive browser-isolation and HTTP security header audit covering CORS misconfigurations, CSP bypasses, HSTS, cookie flags, clickjacking, and CDN header drift
---

# CORS, CSP & HTTP Security Headers Audit

Audit browser security boundaries across web frontends, API subdomains, and CDN/edge configurations (Cloudflare, CloudFront, Nginx).

## 1. CORS Policy Verification (CWE-942)
- Check whether `Access-Control-Allow-Origin` reflects arbitrary `Origin` headers, trusts `Origin: null`, or uses flawed suffix/prefix regex matching (e.g., `evil-example.com` or `example.com.evil.com`).
- Prioritize impact: CORS reflection is high-severity only when paired with `Access-Control-Allow-Credentials: true` on cookie- or NTLM-authenticated endpoints returning sensitive data (or exposing internal/non-public state); distinguish public unauthenticated endpoints to avoid false positives.
- Verify `Vary: Origin` is present whenever `Access-Control-Allow-Origin` varies dynamically to prevent CDN cache poisoning.

## 2. Content-Security-Policy & Clickjacking (CWE-693 / CWE-1021)
- Inspect `Content-Security-Policy` for missing policy, `unsafe-inline` / `unsafe-eval`, overly broad wildcards (`https:`, `*.cloudfront.net`, `*.googleapis.com`), missing `object-src 'none'`, and missing `base-uri 'self'`.
- Verify framing protection via CSP `frame-ancestors 'none'` / `'self'` (preferred over legacy `X-Frame-Options`).

## 3. Transport, Cookie & Isolation Posture
- Verify `Strict-Transport-Security: max-age=31536000; includeSubDomains`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Permissions-Policy`.
- Inspect every session/auth cookie for `HttpOnly`, `Secure`, `SameSite=Lax|Strict`, tight `Domain` scoping (avoid overly broad parent-domain cookies when untrusted subdomains exist), and `__Host-` prefix where feasible.
- Check for header drift between main web app (`app.*`) and API subdomain (`api.*`), especially on error responses (`4xx`/`5xx`).
