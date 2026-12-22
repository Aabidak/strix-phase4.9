---
name: submission_quality_and_dedup_engine
description: Seven-gate bug bounty report quality verification, duplicate detection, sensitive-evidence sanitization, Bugcrowd VRT/CVSS calibration, and human-approval-only submission workflow
---

# Report Quality, Duplicate Detection & Submission Intelligence Engine

Produce triage-ready, high-signal bug bounty reports that respect reviewer time, protect sensitive data, and **never submit automatically without explicit human approval**.

## 1. Mandatory 7-Gate Pre-Submission Check (`strix-bounty check-report`)
Before recommending any finding for submission, verify ALL 7 gates:
1. **Reproducible?** Independently reproduced `>= 2` times with exact minimal steps and counterevidence checked (confirming not a cached artifact, SPA soft-200, or client-only illusion).
2. **Strictly In Scope?** Verified `IN_SCOPE` against the official `ProgramProfile` (exclusions checked first).
3. **Accepted Vulnerability Category?** Confirmed allowed by program rules and calibrated against the official Bugcrowd VRT (`P1`–`P4`) + CWE.
4. **Clear Demonstrated Impact?** Concrete, verified security impact (unauthorized data access, privilege escalation, state manipulation, account takeover) — no theoretical "may allow" filler or raw scanner alerts.
5. **Sufficient & Sanitized Evidence?** Includes minimal HTTP request/response excerpts and exact parameters with ALL credentials, Bearer tokens, session cookies, API keys, and PII strictly redacted (`<REDACTED_...>`).
6. **Not a Duplicate?** Run `strix-bounty check-duplicate --program <slug> --finding <json>` to verify structural fingerprint (`normalized_endpoint + CWE + parameter + category`) and semantic similarity against previously logged submissions and scan history.
7. **Follows Program Requirements?** Matches the program's required format, severity rubric, PoC expectations, and remediation section.

## 2. Human-Approval-Only Policy
- Generate drafts locally with `strix-bounty generate-report --program <slug> --finding <json>` (saved under `~/.strix/bugbounty/submissions/<slug>/`).
- `auto_submit_allowed` is permanently `False`. Present the finalized Markdown report and 7-gate verdict to the human researcher for explicit review and manual submission.
