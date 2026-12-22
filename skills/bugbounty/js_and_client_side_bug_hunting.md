---
name: js_and_client_side_bug_hunting
description: Client-side vulnerability hunting methodology covering JS bundle mining, DOM XSS source-to-sink tracing, postMessage origin validation, CSWSH, and client-side auth flows
---

# JavaScript & Client-Side Vulnerability Hunting

Systematically analyze modern SPA bundles, browser storage, cross-window messaging, and client-side routing for high-signal security weaknesses.

## 1. Bundle, Chunk & Route Intelligence
- Enumerate entry bundles, lazy-loaded chunks, service workers, and build manifests to map every frontend route, backend API host, GraphQL operation, WebSocket URL, and feature flag.
- Check for accidentally published `.js.map` source maps or truly privileged hardcoded secrets (excluding intentionally public publishable/analytics keys).

## 2. High-Signal Client-Side Vulnerability Classes
- **DOM XSS Source-to-Sink Tracing (CWE-79)**: Trace untrusted sources (`location.search`, `location.hash`, `document.referrer`, `window.name`, `postMessage`, API fields) to unsafe sinks (`innerHTML`, `outerHTML`, `dangerouslySetInnerHTML`, `v-html`, `eval`, `Function`, `location.href` with `javascript:`).
- **`postMessage` Flaws (CWE-345)**: Inspect `window.addEventListener("message", ...)` listeners for missing or flawed `event.origin` checks (e.g., `.includes()` or unanchored regexes) and inspect `postMessage(..., "*")` calls leaking sensitive tokens or PII.
- **Cross-Site WebSocket Hijacking (CSWSH, CWE-1385)**: Verify cookie-authenticated WebSocket handshakes enforce strict `Origin` allowlists.
- **Client-Side Prototype Pollution & Gadget Review (CWE-1321)**: Inspect custom query-string parsers and deep-merge helpers for unguarded `__proto__`/`constructor`/`prototype` keys.
- **OAuth / Redirect Validation (CWE-601)**: Audit `returnUrl`, `next`, `redirect_uri`, and callback handlers for strict same-origin or exact allowlist enforcement.
