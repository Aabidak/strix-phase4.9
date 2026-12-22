---
name: bounty_scope_and_safe_reporting
description: "End-to-end scope manifest enforcement, sanitized evidence redaction, isolated client memory storage, and human-approved bug bounty report generation."
source_repo: PROJECT STRIX Bug Bounty Engine (bounty_scope + bounty_reporter)
source_url: local://~/.strix/bounty_reporter.py
version: "2026-12-04"
license: "Local / Apache-2.0"
agent: "Reporting Agent"
bug_bounty_role: "Bug Bounty Reporting Agent"
category: "H. Reporting and Risk Intelligence"
---

> **[STRIX SAFETY & PROVENANCE POLICY]** Strictly authorized scope only. Verify target and category via `bounty_scope.py` (`ScopeManifest`) before any active request. Never override `~/.strix/enterprise/safety.py`, never test third-party assets, never perform DoS, persistence, credential theft, stealth/evasion, or automatic report submission.

- **Source:** `PROJECT STRIX Bug Bounty Engine (bounty_scope + bounty_reporter)` (local://~/.strix/bounty_reporter.py)
- **License:** `Local / Apache-2.0` | **Version:** `2026-12-04`
- **STRIX Agent:** `Reporting Agent` (Bug Bounty Reporting Agent)
- **Triggers:** `bugbounty, reporting, scope, validation`

---

# Bug Bounty Scope Governance & Sanitized Report Generation

## Mandatory Operating Rules
1. **Explicit Scope Manifest:** Initialize every program with `strix-bounty-scope create` and verify every host with `strix-bounty-scope check` before active requests.
2. **Emergency Stop & Approval Gate:** Honor `~/.strix/EMERGENCY_STOP` immediately and require explicit human approval before any intrusive validation.
3. **Isolated Client Memory:** Record investigated findings strictly under `program_id` in `bounty_memory.py` — never mix client engagement data across programs.
4. **12-Section Submission Format:** Generate reports through `bounty_reporter.generate_bounty_report()` (Title, Summary, Affected Asset, Endpoint, Category + VRT, Severity/CVSS, CWE, Reproduction Steps, Redacted Evidence, Actual Impact, Technical Explanation, Remediation). Never submit automatically without human approval.
