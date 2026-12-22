---
name: js_endpoint_and_sourcemap_intelligence
description: "Static JavaScript bundle, source-map, hidden API route, and client-side configuration extraction using jsluice and strix-js-intel."
source_repo: BishopFox/jsluice + cloudflare/security-audit-skill
source_url: https://github.com/BishopFox/jsluice
version: "2026-12-04"
license: "MIT"
agent: "Application Agent"
bug_bounty_role: "JavaScript Intelligence Agent"
category: "A. Reconnaissance Intelligence"
---

> **[STRIX SAFETY & PROVENANCE POLICY]** Strictly authorized scope only. Verify target and category via `bounty_scope.py` (`ScopeManifest`) before any active request. Never override `~/.strix/enterprise/safety.py`, never test third-party assets, never perform DoS, persistence, credential theft, stealth/evasion, or automatic report submission.

- **Source:** `BishopFox/jsluice + cloudflare/security-audit-skill` (https://github.com/BishopFox/jsluice)
- **License:** `MIT` | **Version:** `2026-12-04`
- **STRIX Agent:** `Application Agent` (JavaScript Intelligence Agent)
- **Triggers:** `js_assets, spa, client_web, bugbounty, api`

---

# JavaScript Endpoint, Source-Map & Configuration Intelligence

Activate automatically whenever JavaScript bundles, SPA chunks (`/_next/static/`, `/assets/*.js`), or `.js.map` files are discovered on an authorized target.

## Methodology
1. **Static Extraction:** Run `jsluice urls` and `jsluice secrets` (plus `~/.strix/sandbox/strix-js-intel`) against downloaded in-scope JS bundles without sending intrusive traffic.
2. **Hidden Route Correlation:** Extract internal API prefixes (`/api/v2/`, `/graphql`, `/internal/`, `/admin/`), feature flags, and WebSocket/RPC endpoints; filter strictly through `bounty_scope.verify_target_in_scope()`.
3. **Source-Map Inspection:** Check whether public `.js.map` files expose original source routes, client authorization assumptions, or undocumented parameters.
4. **Secret Verification Hygiene:** Separate public publishable client keys (Stripe `pk_`, Firebase web config — usually FP/info) from truly sensitive credentials; redact all secrets immediately before logging.
