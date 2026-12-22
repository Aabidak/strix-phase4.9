---
name: spa_js_bundle_and_secrets_audit
description: Defensive VAPT audit for modern React, Next.js, and Vite SPAs covering exposed source maps, client-bundled secrets, hidden API routes, token storage, and DOM sinks
---

# Modern SPA & JavaScript Bundle Security Audit

Inspect client-side single-page applications (React, Next.js, Vue, Angular, Vite) for information disclosure, client-enforced security assumptions, and DOM vulnerabilities.

## 1. Bundle, Source Map & Configuration Exposure (CWE-200 / CWE-798)
- Check whether production serves `.js.map` source maps, unminified dev builds, or exposed build manifests revealing internal architecture or comments.
- Audit bundled JS chunks for hardcoded privileged keys (private cloud keys, database URIs, Stripe secret keys `sk_live_`, webhook secrets, internal admin tokens) — distinguish truly privileged secrets from intentionally public client identifiers (e.g., Stripe publishable keys `pk_`, Firebase web config, Google OAuth client IDs) to avoid false positives.
- Extract referenced backend API base URLs, subdomains, feature flags, and administrative route paths to feed server-side authorization verification.

## 2. Client-Side Enforcement & Storage Risks (CWE-602 / CWE-922)
- Identify routes, buttons, or plan features gated purely by client-side role/subscription checks (`user.role === 'admin'`, `isPro`) and verify whether the corresponding backend API enforces the same policy server-side.
- Inspect where session tokens/JWTs are stored (`localStorage` / `sessionStorage` vs `HttpOnly` cookies) and evaluate XSS blast radius accordingly.

## 3. DOM XSS, Open Redirects & Third-Party Scripts (CWE-79 / CWE-601)
- Trace user-controlled sources (`location.search`, `location.hash`, `postMessage`, API data) to dangerous sinks (`dangerouslySetInnerHTML`, `innerHTML`, `eval`, `window.location`, `href` with `javascript:` scheme).
- Audit `window.addEventListener("message", ...)` handlers for strict `event.origin` verification.
- Verify external scripts use pinned versions, Subresource Integrity (`integrity=`), and strict CSP rules.
