---
name: advanced_cryptography_and_session_audit
description: Defensive cryptography, JWT/OAuth2/OIDC validation, password storage, CSPRNG, TLS, key lifecycle, and session management audit
---

# Advanced Cryptography, Auth & Session Management Audit

Audit cryptographic primitives, token verification, session lifecycles, and key management for correctness and resistance to implementation weaknesses (OWASP A04/A07:2025; CWE-327, CWE-328, CWE-330, CWE-347, CWE-613, CWE-798).

## 1. JWT / JOSE & OAuth2 / OIDC Verification Invariants
- **Strict Algorithm Pinning (CWE-347)**: Verification code must pass an explicit algorithm allowlist (`algorithms=["RS256"]` or `["EdDSA"]`), reject `alg: none`, and never mix asymmetric public keys with symmetric `HS256` verification.
- **Header & Key Trust**: Never fetch `jku` / `x5u` URLs from untrusted token headers, never interpolate `kid` into filesystem paths or SQL queries, and pin JWKS endpoints strictly to trusted identity providers.
- **Claim Validation**: Enforce `exp`, `nbf`, `iss`, and `aud` checks on every token; verify short access-token TTLs and refresh-token rotation with reuse detection.
- **OAuth2 / OIDC Hardening**: Enforce PKCE (`S256`), cryptographic `state` and `nonce` binding, exact `redirect_uri` string matching (no open prefixes/wildcards), and verified email checks before linking third-party accounts.

## 2. Password Storage, Randomness & Primitives
- **Password Hashing (CWE-916)**: Require Argon2id (preferred), scrypt, or bcrypt with strong cost parameters. Flag plaintext, MD5, SHA-1, or unsalted SHA-256 password hashes.
- **CSPRNG Usage (CWE-330)**: All session IDs, CSRF tokens, password-reset tokens, API keys, and nonces must be generated with cryptographically secure randomness (`secrets`, `crypto.randomBytes`, `crypto/rand`, `SecureRandom`) — never `Math.random()`, `random.random()`, or timestamps.
- **Authenticated Encryption & Constant-Time Checks**: Require AEAD modes (`AES-256-GCM`, `ChaCha20-Poly1305`) with unique nonces; flag ECB mode, static IVs, unauthenticated CBC, and non-constant-time secret comparisons (`==` instead of `hmac.compare_digest` / `crypto.timingSafeEqual`).

## 3. Session Lifecycle & Account Recovery
- Verify session IDs regenerate on login and privilege changes (preventing session fixation, CWE-384).
- Confirm logout, password change, and MFA disablement revoke active server-side sessions and refresh tokens.
- Verify password-reset tokens are high-entropy, single-use, short-lived (<= 15–30 min), stored hashed in the database, and never leaked via `Referer` headers or host-header-poisoned reset links.
