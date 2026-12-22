---
name: identity_and_ad_hygiene_audit
description: Defensive red/purple-team audit of enterprise identity systems, SSO/OIDC, Active Directory tiering, delegation hygiene, service principals, and MFA enforcement
---

# Identity, SSO & Active Directory Hygiene Audit

Assess identity and access infrastructure for privilege-escalation paths, stale trust relationships, and weak authentication controls (CWE-287 / CWE-269 / CWE-732).

## 1. Identity & SSO Control Plane Review
- Verify phishing-resistant MFA (FIDO2/WebAuthn) is enforced for all privileged administrators, engineering, CI/CD, and cloud console accounts — with no legacy/basic-auth or fallback bypasses.
- Inspect OAuth/OIDC/SAML federation configs for strict redirect URI allowlists, audience/issuer validation, signed assertions, and short token lifetimes.
- Audit break-glass accounts, conditional access policies, and session revocation latency when users are offboarded or downgraded.

## 2. Directory & Role Delegation Hygiene
- Check for broken administrative tiering (privileged admins logging into lower-trust hosts or sharing credentials across prod/dev).
- Review overly broad directory ACLs, unconstrained/misconfigured delegation, nested group sprawl, and unrotated service principal / machine credentials.
- Identify dormant accounts, orphaned API keys, and non-human identities lacking scoped permissions or automated rotation.

## 3. Concrete Defensive Hardening
- Enforce strict least-privilege RBAC/JIT (Just-In-Time) elevation for administrative roles.
- Replace static service credentials with short-lived OIDC/workload federation tokens.
- Enable centralized identity audit logging (impossible travel, anomalous role grants, new OAuth app consents, token-refresh anomalies).
