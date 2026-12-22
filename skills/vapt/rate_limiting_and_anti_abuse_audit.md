---
name: rate_limiting_and_anti_abuse_audit
description: Defensive verification of rate limiting, brute-force/OTP protections, password-reset integrity, X-Forwarded-For trust boundaries, and anti-automation controls
---

# Rate Limiting, Brute-Force & Anti-Abuse Audit

Assess whether authentication, verification, and resource-intensive endpoints withstand automated abuse while staying strictly within non-destructive VAPT test bounds.

## 1. Authentication, OTP & Password Reset Protections (CWE-307 / CWE-640)
- Verify rate limiting and progressive backoff/lockout protect login, registration, MFA/OTP verification, magic links, and password reset endpoints.
- Confirm OTPs/reset tokens have sufficient cryptographic entropy, short expiration windows (e.g., 5–15 minutes), single-use invalidation, and attempt ceilings (e.g., max 5 tries before token invalidation).
- Verify password reset and login responses prevent account enumeration (consistent status codes, messages, and response timing, CWE-204) and never accept untrusted `Host` / `X-Forwarded-Host` headers when constructing reset URLs (CWE-640).

## 2. Rate-Limit Bypass & Proxy Trust Boundaries (CWE-290 / CWE-770)
- Check whether rate limiters key solely on spoofable headers (`X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP`) when the origin accepts direct traffic or fails to strip untrusted client headers at the trusted reverse proxy.
- Verify rate limits apply consistently across equivalent routes (case variants, trailing slashes, alternate API versions `/v1` vs `/v2`, GraphQL batching/aliasing).
- Verify per-account/per-token limits complement IP limits so distributed requests cannot brute-force a single victim account or OTP.

## 3. Resource & Cost-Exhaustion Guards
- Verify expensive operations (email/SMS dispatch, PDF generation, search, AI/LLM endpoints, file uploads) enforce strict authentication, per-user quotas, payload size limits, and CAPTCHA/bot challenges where appropriate.
