---
name: cache_cors_and_header_analysis
description: "Defensive verification of credentialed CORS origin reflection, cache-key isolation, web cache deception, and cross-origin boundary headers."
source_repo: OWASP/wstg + OWASP/CheatSheetSeries
source_url: https://github.com/OWASP/CheatSheetSeries
version: "2026-12-04"
license: "CC-BY-SA-4.0"
agent: "Application Agent"
bug_bounty_role: "Application Security Research Agent"
category: "B. Web Application Security"
---

> **[STRIX SAFETY & PROVENANCE POLICY]** Strictly authorized scope only. Verify target and category via `bounty_scope.py` (`ScopeManifest`) before any active request. Never override `~/.strix/enterprise/safety.py`, never test third-party assets, never perform DoS, persistence, credential theft, stealth/evasion, or automatic report submission.

- **Source:** `OWASP/wstg + OWASP/CheatSheetSeries` (https://github.com/OWASP/CheatSheetSeries)
- **License:** `CC-BY-SA-4.0` | **Version:** `2026-12-04`
- **STRIX Agent:** `Application Agent` (Application Security Research Agent)
- **Triggers:** `cache_cors, cors, client_web, web, bugbounty`

---

# Cache Behavior, CORS Misconfiguration & Header Boundary Analysis

## Verification Checklist (Non-Destructive)
1. **Credentialed CORS Audit:** Test authenticated sensitive endpoints for untrusted `Origin` reflection paired with `Access-Control-Allow-Credentials: true` (or `null` origin trust / weak regex suffix matching). Never report `ACAO: *` without credentials on public data.
2. **Web Cache Deception Check:** On isolated test accounts only, inspect `Cache-Control`, `Vary`, `Age`, and CDN cache headers (`X-Cache`, `CF-Cache-Status`) on authenticated profile/API responses to verify sensitive responses are marked `private, no-store`.
3. **Cache-Key & Unkeyed Header Inspection:** Check safely with unique benign cache-buster query strings so shared production user caches are never polluted.
4. **Evidence & Impact:** Demonstrate concrete authenticated data exposure or cross-origin read impact; route bare header hygiene to TIER 4 INFO.
