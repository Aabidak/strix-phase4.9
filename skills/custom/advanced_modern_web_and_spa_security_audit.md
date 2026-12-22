---
name: advanced_modern_web_and_spa_security_audit
description: Defensive security architecture audit for modern SPAs, SSR frameworks, GraphQL, WebSockets, CORS/CSP headers, postMessage handlers, and cookie/token hygiene
---

# Advanced Modern Web, SPA & API Surface Security Audit

Audit client-server trust boundaries across modern web applications (React, Next.js, Vue, Angular, SvelteKit), REST/GraphQL APIs, and real-time channels.

## 1. Client Bundle & Public Surface Hygiene
- Inspect compiled JavaScript bundles, source maps (`*.js.map`), environment loaders (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`), and HTML hydration payloads (`__NEXT_DATA__`, `__NUXT__`) for accidentally bundled private API keys, internal hostnames, admin flags, or sensitive PII (CWE-200, CWE-798).
- Verify source maps are stripped from public production CDNs or restricted to private error-tracking uploads.

## 2. Browser Security Controls & Headers
- **Content Security Policy (CWE-79)**: Verify strict nonce- or hash-based `Content-Security-Policy` without `'unsafe-inline'`, `'unsafe-eval'`, or broad wildcards (`https:`), plus `frame-ancestors` clickjacking protection.
- **CORS Configuration (CWE-942)**: Confirm `Access-Control-Allow-Origin` uses a strict static allowlist — never reflects arbitrary `Origin` headers or trusts `null` / weak regexes alongside `Access-Control-Allow-Credentials: true`.
- **Cross-Origin Isolation & Cookies**: Audit `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cross-Origin-Opener-Policy`, and session cookies (`HttpOnly`, `Secure`, `SameSite=Lax|Strict`, `__Host-` prefix).
- **`postMessage` & DOM Sinks (CWE-346 / CWE-79)**: Verify every `window.addEventListener("message", ...)` checks exact `event.origin` before acting, and audit any `dangerouslySetInnerHTML`, `v-html`, `innerHTML`, or `javascript:` URL sinks for strict DOMPurify sanitization and URL scheme allowlists (`https:`, `http:`, `mailto:`).

## 3. GraphQL & Real-Time Channels
- **GraphQL Hardening**: Verify production introspection and GraphiQL/Playground are disabled or restricted, query depth/complexity limits and pagination caps are enforced, batching abuse is bounded, and every resolver enforces authorization (not just the root query).
- **WebSockets & SSE**: Verify handshake `Origin` validation, per-connection authentication, re-validation on token expiry/revocation, and per-channel/room authorization checks.

## 4. Defensive Remediations
- Store session credentials in `HttpOnly; Secure; SameSite=Lax` cookies rather than `localStorage` where possible.
- Enforce strict origin allowlists across CORS, WebSockets, and `postMessage` handlers.
- Enable GraphQL query-depth limiting, cost analysis, and persisted queries in production.
