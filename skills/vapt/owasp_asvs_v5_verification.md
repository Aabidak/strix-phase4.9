---
name: owasp_asvs_v5_verification
description: OWASP ASVS (Level 1/2/3) defensive verification checklist spanning architecture, auth, sessions, access control, validation, crypto, error handling, and APIs
---

# OWASP ASVS Verification Checklist

Systematically verify application controls against OWASP Application Security Verification Standard (ASVS) requirements and classify gaps by assurance level (L1 baseline, L2 standard, L3 high-assurance).

## 1. Architecture, Design & Trust Boundaries (V1)
- Identify all trust boundaries (browser ↔ edge/CDN ↔ API ↔ microservices ↔ DB/storage) and confirm authentication/validation occurs at every server-side boundary.
- Confirm internal/admin interfaces, debug endpoints, metrics (`/metrics`, `/actuator`, `/swagger`, `/graphql` introspection) are disabled or strictly restricted in production.

## 2. Authentication & Session Management (V2 / V3)
- Password policy enforces length/breach checks (NIST SP 800-63B) and uses modern memory-hard KDFs (`Argon2id`, `scrypt`, `bcrypt`).
- Rate limiting and anti-automation guard login, OTP, MFA, and password reset endpoints without creating user-enumeration oracles (CWE-204 / CWE-307).
- Sessions rotate IDs on login/privilege change, invalidate server-side on logout/password reset, and set `HttpOnly`, `Secure`, and appropriate `SameSite` attributes.

## 3. Access Control & Input Validation (V4 / V5)
- Enforce deny-by-default server-side authorization checks for every resource and action (CWE-862 / CWE-639).
- Validate all inputs with strict server-side schema allowlists (types, bounds, formats, enums) and parameterized queries/context-aware output encoding.
- Protect state-changing cookie-authenticated endpoints against CSRF (CWE-352) via anti-CSRF tokens or strict `SameSite` + custom header/Origin verification.

## 4. Cryptography, Error Handling & Data Protection (V6 / V7 / V8)
- Verify TLS 1.2+/1.3 with strong cipher suites, HSTS, and authenticated encryption (AES-GCM / ChaCha20-Poly1305) for sensitive data at rest.
- Confirm error responses never leak stack traces, SQL errors, internal paths, or secret material (CWE-209), while security events (auth failures, role changes) are logged with redaction (CWE-532).
- Verify sensitive responses disable unsafe caching (`Cache-Control: no-store`).
