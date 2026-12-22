---
name: cryptography_pki_and_secrets_mgmt
description: Defensive cryptography, PKI, TLS/mTLS, KMS/Vault secret lifecycle, AEAD encryption, password hashing, and randomness audit
---

# Cryptography, PKI & Secrets Management Audit

Review cryptographic implementations, certificate/PKI infrastructure, and secret management practices for weak algorithms, improper modes, and key-lifecycle flaws (CWE-327 / CWE-328 / CWE-330 / CWE-798).

## 1. Algorithms, Modes & Randomness
- **Symmetric Encryption**: Require AEAD modes (`AES-256-GCM`, `ChaCha20-Poly1305`) with unique nonces per key — flag ECB, unauthenticated CBC (padding oracle risk), RC4, DES/3DES, and static IVs.
- **Hashing & Passwords**: Require `Argon2id`, `scrypt`, or `bcrypt` (cost >= 12) for passwords; `SHA-256`/`SHA-3`/`HMAC-SHA256` with constant-time comparison (`hmac.compare_digest`) for integrity/tokens; flag MD5/SHA-1 for security decisions.
- **Randomness**: Confirm session IDs, OTPs, reset tokens, and CSRF tokens use OS CSPRNGs (`secrets`, `crypto.randomBytes`, `crypto/rand`), never `Math.random()` or `random.random()`.

## 2. PKI, TLS & Secret Lifecycle
- Verify TLS 1.2+/1.3 with AEAD/PFS cipher suites, valid certificate chains, automated short-lived cert renewal (ACME), and HSTS.
- Confirm all secrets reside in dedicated secret managers (Vault, AWS Secrets Manager, GCP Secret Manager, KMS envelope encryption) with strict IAM scoping, audit logging, and automated rotation — zero hardcoded secrets in source code, Docker images, or client bundles.
