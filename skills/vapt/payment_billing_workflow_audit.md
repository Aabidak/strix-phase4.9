---
name: payment_billing_workflow_audit
description: Defensive VAPT checklist for Stripe, Razorpay, and SaaS billing flows covering server-side pricing, webhook HMAC verification, idempotency, and state integrity
---

# Payment, Checkout & Billing Workflow Audit

Audit payment integrations (Stripe, Razorpay, PayPal, Braintree) and subscription state machines for business-logic, cryptographic, and concurrency flaws (CWE-840 / CWE-345 / CWE-362).

## 1. Server-Side Price & Plan Integrity
- Confirm checkout session creation derives price, currency, tax, and discount strictly from server-side product/plan catalogs — never trusting client-submitted `amount`, `price`, `currency`, `discount_percent`, or `plan_id` overrides.
- Verify quantity bounds (reject negative, zero, NaN, floating-point, or integer-overflow quantities).
- Confirm currency conversions and fractional units (paise/cents) match consistently between order creation and payment capture.

## 2. Webhook Authenticity & Replay Protection
- Verify payment webhooks (`Stripe-Signature`, `X-Razorpay-Signature`) validate the HMAC signature over the **raw request body** using constant-time comparison and enforce timestamp tolerance against replay attacks.
- Confirm webhook handlers verify the payment `status` (`captured`/`succeeded`), `amount`, `currency`, and `order_id` match the pending database order before granting entitlements.
- Ensure client-side success callbacks (`/checkout/success?session_id=...`) never activate subscriptions without server-to-server verification or signed webhook confirmation.

## 3. Idempotency, Coupons & Concurrency Controls
- Verify order capture, credit top-ups, wallet transfers, refunds, and coupon/promo redemptions enforce database-level unique constraints, transactions, or row locks (`SELECT ... FOR UPDATE`) to prevent double-spend or concurrent race conditions (CWE-362).
- Verify downgrade/cancellation/trial flows revoke premium entitlements cleanly and prevent repeated trial abuse.
