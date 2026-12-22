---
name: race_condition_and_state_integrity
description: "Hypothesis-driven assessment of state-machine invariants, single-use token replay, idempotency enforcement, and low-rate concurrency windows."
source_repo: OWASP/wstg + cloudflare/security-audit-skill
source_url: https://github.com/OWASP/wstg
version: "2026-12-04"
license: "CC-BY-SA-4.0 / MIT"
agent: "Application Agent"
bug_bounty_role: "Business Logic Research Agent"
category: "B. Web Application Security"
---

> **[STRIX SAFETY & PROVENANCE POLICY]** Strictly authorized scope only. Verify target and category via `bounty_scope.py` (`ScopeManifest`) before any active request. Never override `~/.strix/enterprise/safety.py`, never test third-party assets, never perform DoS, persistence, credential theft, stealth/evasion, or automatic report submission.

- **Source:** `OWASP/wstg + cloudflare/security-audit-skill` (https://github.com/OWASP/wstg)
- **License:** `CC-BY-SA-4.0 / MIT` | **Version:** `2026-12-04`
- **STRIX Agent:** `Application Agent` (Business Logic Research Agent)
- **Triggers:** `business_logic, payment, race_condition, multi_role, bugbounty`

---

# Race-Condition & Workflow State-Integrity Assessment

## Controlled Assessment Methodology
1. **Identify Single-Use / State-Gated Flows:** Coupon redemption, referral credits, email/MFA verification, invite acceptance, balance transfers, and multi-step checkout transitions.
2. **Human Approval & Rate Limits:** Confirm `bounty_scope` permits controlled concurrency testing on dedicated researcher-owned test accounts; never perform load/stress testing or DoS.
3. **Invariant Verification:** Check server-side enforcement of idempotency keys, atomic database constraints (`SELECT ... FOR UPDATE` / unique constraints), step-order state tokens, and positive-quantity/server-calculated pricing.
4. **Multi-Role Boundary Verification:** When multiple roles exist (user/moderator/admin/tenant), verify state-changing endpoints enforce role and tenant binding on every transition.
