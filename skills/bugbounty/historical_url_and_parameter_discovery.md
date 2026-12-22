---
name: historical_url_and_parameter_discovery
description: "Passive historical endpoint aggregation (gau/paramspider), URL deduplication (uro), and authorized hidden parameter discovery (arjun)."
source_repo: lc/gau + s0md3v/uro + s0md3v/Arjun + projectdiscovery/alterx
source_url: https://github.com/lc/gau
version: "2026-12-04"
license: "MIT / GPL-3.0"
agent: "Recon Agent"
bug_bounty_role: "Bug Bounty Recon Agent"
category: "A. Reconnaissance Intelligence"
---

> **[STRIX SAFETY & PROVENANCE POLICY]** Strictly authorized scope only. Verify target and category via `bounty_scope.py` (`ScopeManifest`) before any active request. Never override `~/.strix/enterprise/safety.py`, never test third-party assets, never perform DoS, persistence, credential theft, stealth/evasion, or automatic report submission.

- **Source:** `lc/gau + s0md3v/uro + s0md3v/Arjun + projectdiscovery/alterx` (https://github.com/lc/gau)
- **License:** `MIT / GPL-3.0` | **Version:** `2026-12-04`
- **STRIX Agent:** `Recon Agent` (Bug Bounty Recon Agent)
- **Triggers:** `historical_urls, hidden_params, recon, bugbounty, api`

---

# Historical URL Correlation & Hidden Parameter Discovery

Activate when historical archive URLs, legacy API versions, or sparse parameter surfaces are discovered on an authorized domain.

## Methodology
1. **Passive Archive Gathering:** Collect historical endpoints passively with `gau` / `paramspider` and deduplicate noisy static assets with `uro`.
2. **Scope Verification Gate:** Filter EVERY discovered host and URL through `bounty_scope.verify_target_in_scope()` before probing liveness with low-rate `httpx`.
3. **Pattern Classification:** Categorize interesting endpoints with `gf` (auth, redirect, ssrf, idor, upload, api-version) to prioritize manual hypothesis testing over blind scanning.
4. **Controlled Parameter Discovery:** On high-value in-scope endpoints (under program RPS caps), verify undocumented query/JSON parameters (`debug`, `role`, `account_id`, `redirect_uri`, `include`) with `arjun`.
