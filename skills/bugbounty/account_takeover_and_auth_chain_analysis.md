---
name: account_takeover_and_auth_chain_analysis
description: Analytical authentication and account-takeover security review covering password reset integrity, OAuth/SSO account linking, MFA recovery, JWTs, and session lifecycle
---

# Account Takeover & Authentication Chain Analysis

Audit every authentication, recovery, and account-linking flow for flaws that could allow unauthorized account access across authorized test accounts (CWE-287 / CWE-640 / CWE-384).

## 1. Password Reset, Magic Link & Verification Flows
- Verify reset/verification tokens are high-entropy CSPRNG values, short-lived, single-use, bound to the specific user/email, and invalidated immediately upon use or new request.
- Check that reset links derive their domain strictly from server-side configuration — never trusting client-controlled `Host`, `X-Forwarded-Host`, or `Origin` headers (CWE-640).
- Verify response bodies and redirect headers never leak reset tokens, verification codes, or session secrets via `Referer` headers or API responses.

## 2. OAuth / SSO & Account-Linking Boundaries
- Check **Pre-Account Takeover / Email Collision**: Verify whether registering an unverified email/password account before a victim signs in with Google/Microsoft OAuth merges accounts without verifying email ownership.
- Verify OAuth `state` (CSRF binding), PKCE (`code_verifier`), exact `redirect_uri` allowlisting, and strict `iss`/`aud`/`email_verified` claim checks on ID tokens.

## 3. Session Lifecycle, JWT & MFA Enforcement
- Verify password change, email change, MFA enablement, and logout revoke **all** existing sessions and refresh tokens server-side.
- Verify MFA enrollment/verification cannot be bypassed by replaying pre-MFA session tokens directly against authenticated API endpoints, and confirm OTP/MFA attempts are strictly rate-limited and capped per token.
- Inspect JWTs for algorithm enforcement (reject `none`, reject RS256→HS256 confusion), signature verification on every backend service, and expiration (`exp`/`nbf`) checks.
