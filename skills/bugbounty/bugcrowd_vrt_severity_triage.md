---
name: bugcrowd_vrt_severity_triage
description: "Official Bugcrowd Vulnerability Rating Taxonomy (VRT P1-P5) severity classification, CWE mapping, and out-of-scope filtering for bug bounty submissions."
source_repo: bugcrowd/vulnerability-rating-taxonomy
source_url: https://github.com/bugcrowd/vulnerability-rating-taxonomy
version: "75f888a997a1"
license: "Apache-2.0"
agent: "Reporting Agent"
bug_bounty_role: "Bug Bounty Reporting Agent"
category: "H. Reporting and Risk Intelligence"
---

> **[STRIX SAFETY & PROVENANCE POLICY]** Strictly authorized scope only. Verify target and category via `bounty_scope.py` (`ScopeManifest`) before any active request. Never override `~/.strix/enterprise/safety.py`, never test third-party assets, never perform DoS, persistence, credential theft, stealth/evasion, or automatic report submission.

- **Source:** `bugcrowd/vulnerability-rating-taxonomy` (https://github.com/bugcrowd/vulnerability-rating-taxonomy)
- **License:** `Apache-2.0` | **Version:** `75f888a997a1`
- **STRIX Agent:** `Reporting Agent` (Bug Bounty Reporting Agent)
- **Triggers:** `bugbounty, reporting, risk, cvss, triage`

---

# Bugcrowd VRT Severity Triage & Submission Qualification

Use the official Bugcrowd VRT taxonomy indexed in `~/.strix/bounty-memory/strix_bounty_memory.db` (`strix-bounty-memory vrt "<term>"`).

## Triage Workflow
1. **Scope & Eligibility First:** Confirm the affected asset and vulnerability category pass `bounty_scope.verify_target_in_scope()` and `check_category_in_scope()`.
2. **Exact VRT Classification:** Map the confirmed issue to its most specific VRT leaf node (`P1` Critical, `P2` High, `P3` Medium, `P4` Low, `P5` Informational) and cross-check its CWE via `strix-kb lookup <CWE-ID>`.
3. **False-Positive & Downgrade Checks:** Eliminate P5/informational noise (missing headers without impact, self-XSS, public client-side API keys, SPA soft-200 pages, theoretical rate-limit findings).
4. **Human-Gated Reporting:** Generate a sanitized submission draft via `bounty_reporter.generate_bounty_report()` (automatic submission is permanently disabled).
