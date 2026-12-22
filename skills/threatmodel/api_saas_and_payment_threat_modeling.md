---
name: api_saas_and_payment_threat_modeling
description: Specialized threat modeling for modern React/SPA + REST/GraphQL APIs, multi-tenant SaaS workspaces, demo/trial state transitions, and Stripe/Razorpay payment flows
---

# API, Multi-Tenant SaaS & Payment Threat Modeling

Model the highest-impact threat classes specific to modern SPA + API SaaS applications (such as multi-role portals, school/org dashboards, demo modes, certificate verification, and billing).

## 1. SPA + API Trust-Boundary Threats
- **Frontend vs Backend Enforcement Split**: Assume an attacker ignores the React UI entirely and calls `api.*` directly with arbitrary HTTP verbs, headers, and JSON fields.
- **Public Verification & Enumeration Endpoints**: Public routes like `/verify/:code` or `/certificates/:code` must use high-entropy unguessable identifiers, strict rate limiting, and minimal PII exposure.

## 2. Multi-Tenant & Role/Demo State Threats
- **Demo / Sandbox Escape**: Audit endpoints like `/demo/status`, `/demo/switch-view`, and `/demo/switch-plan` to verify demo sessions cannot leak into production tenants, grant real paid entitlements, or elevate into real admin roles.
- **Horizontal & Vertical Boundaries**: Model every cross-org / cross-school / cross-student object reference (BOLA), privileged attribute tampering (`plan`, `role`, `org_id`, `is_admin` — BOPLA), and admin/roster/setup action (BFLA).

## 3. Checkout, Subscription & Webhook Threats
- Model checkout creation, coupon/discount application, plan upgrades/downgrades, webhook delivery (`Stripe-Signature` / `X-Razorpay-Signature`), replay attacks, and concurrent redemption race conditions.
- Require server-side price lookup, cryptographic webhook verification on raw body, idempotency keys, and database-enforced subscription state machines.
