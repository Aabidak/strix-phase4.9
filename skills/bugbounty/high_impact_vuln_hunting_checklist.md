---
name: high_impact_vuln_hunting_checklist
description: High-severity vulnerability hunting matrix covering BOLA/IDOR, multi-tenant isolation, BFLA, SSRF, business logic, race conditions, OAuth/SSO, and cache flaws
---

# High-Impact Vulnerability Hunting Matrix

Focus assessment effort systematically on vulnerability classes that represent real security impact and high remediation priority.

## 1. Access Control & Multi-Tenant Bugs (Top Yield)
- **BOLA / IDOR (CWE-639)**: Compare every object ID (numeric, UUID, slug, secondary export/file ID) between two authorized test accounts (`Account A` vs `Account B`) across all HTTP methods (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`).
- **BFLA (CWE-862)**: Test whether standard, viewer, or demo roles can invoke admin, billing, org-setup, moderation, or bulk-export endpoints directly on the backend API.
- **BOPLA / Mass Assignment (CWE-915)**: Inspect response DTOs for unintended sensitive fields and check whether write endpoints reject privileged attributes (`role`, `org_id`, `plan`, `verified`, `is_admin`).

## 2. Business Logic, Billing & Concurrency
- **State-Machine & Workflow Integrity (CWE-840)**: Verify multi-step flows (signup → verify → onboard → checkout → activate) cannot skip mandatory validation steps or retain elevated entitlements after downgrade/demo exit.
- **Concurrency / TOCTOU (CWE-362)**: Audit single-use resources (coupons, referrals, credits, invite tokens, trial activations, withdrawals) for atomic server-side locking and idempotency enforcement.

## 3. Server-Side & Edge Trust Boundaries
- **SSRF (CWE-918)**: Review URL-fetching features (webhooks, imports, avatar fetchers, PDF/link previews) for redirect handling, DNS rebinding, and private/metadata IP blocking.
- **Web Cache Poisoning / Deception (CWE-444 / CWE-525)**: Verify unkeyed headers aren't reflected into cached responses and authenticated dynamic responses never cache on static-looking paths.
- **Injection & Deserialization**: Audit complex filters, search/sort parameters, template renderers, SQL/NoSQL queries, and file upload parsers for strict parameterization and allowlisting.
