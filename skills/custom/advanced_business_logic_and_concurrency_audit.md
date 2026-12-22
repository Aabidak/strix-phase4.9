---
name: advanced_business_logic_and_concurrency_audit
description: Defensive review of business logic invariants, state machines, TOCTOU/race conditions, idempotency, transactional locking, and financial or quota integrity
---

# Advanced Business Logic & Concurrency Integrity Audit

Identify design-level flaws where valid inputs violate domain invariants, skip state transitions, or corrupt shared state under concurrent execution (OWASP A06:2025 / CWE-362, CWE-367, CWE-840).

## 1. Concurrency & Race-Condition Root-Cause Checks (CWE-362 / CWE-367)
- **Check-Then-Act (TOCTOU) Anti-Patterns**: Inspect any read-modify-write sequence on balances, credits, inventory, seat limits, promo/coupon redemptions, invite tokens, password resets, or MFA attempts that executes outside an atomic database operation.
- **Missing Database Isolation & Row Locks**: Verify financial or quota deductions use atomic conditional updates (`UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1`) or explicit row-level locking (`SELECT ... FOR UPDATE`) inside a single transaction.
- **Missing Idempotency Keys**: Ensure payment webhooks, checkout endpoints, payouts, and transfer APIs require and deduplicate client/provider idempotency keys with a `UNIQUE` database constraint.

## 2. State-Machine & Workflow Integrity (CWE-840)
- **Step-Skipping**: Confirm multi-step flows (onboarding, email verification, KYC, checkout, approval workflows) validate the persisted server-side state on every step rather than trusting client-supplied step numbers, hidden fields, or cookies.
- **Numeric & Boundary Validation**: Check for negative quantities, zero/sub-cent amounts, floating-point rounding drift (enforce integer minor units or `Decimal`), currency mismatch between pricing and settlement, and integer overflow/underflow.
- **Limit & Quota Enforcement**: Verify rate limits, daily quotas, trial limits, and seat counts are enforced atomically on the server and cannot be bypassed via case variations, Unicode normalization, alias emails, or concurrent bursts.

## 3. Defensive Remediations
- Move all state invariants into atomic SQL constraints (`CHECK (balance >= 0)`, `UNIQUE (user_id, coupon_code)`), optimistic concurrency version columns, or serializable/row-locked transactions.
- Enforce server-side state machines with explicit allowed transitions (`ALLOWED_TRANSITIONS[current_state]`).
- Use exact decimal/integer minor-unit arithmetic for all monetary and quota calculations.
- Add concurrent integration tests (parallel worker pool) verifying single-use enforcement and zero negative balances.
