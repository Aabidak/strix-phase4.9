---
name: bug_bounty_scope_and_recon_methodology
description: Authorized bug bounty program scope governance, target prioritization, low-noise asset differentiation, and overlooked-surface discovery methodology
---

# Bug Bounty Scope Governance & Recon Methodology

Maximize valid, non-duplicate security findings while strictly honoring bug bounty program rules of engagement, Safe Harbor policies, and rate limits.

## 1. Program Policy & Scope Verification (First Step Always)
- Read the exact **In-Scope** assets, **Out-of-Scope** exclusions, excluded vulnerability classes (e.g., missing headers, self-XSS, rate-limiting on non-sensitive forms, theoretical clickjacking), and required custom headers/user-agents before sending any request.
- Test exclusively with **your own authorized test accounts** (Account A & Account B); never access, modify, or enumerate real customer data.
- Respect strict rate limits and stop immediately if automated checks trigger WAF blocks or service degradation.

## 2. Finding Overlooked, High-Signal Surfaces (Avoiding Duplicates)
- Prioritize surfaces with lower researcher saturation over heavily tested main login pages:
  - Newly deployed features, beta/staging subdomains explicitly in scope, secondary product portals, and mobile/partner APIs.
  - Undocumented backend routes, feature flags, and deprecated API versions (`/v1` vs `/v2`) extracted from frontend JS bundles and client apps.
  - Complex stateful workflows: team/org invitations, role transitions, CSV/PDF exports, webhooks, SSO/OAuth account linking, and billing/plan changes.
- Maintain a structured asset inventory recording every host, auth model, role, and tested endpoint so you never miss edge cases.
