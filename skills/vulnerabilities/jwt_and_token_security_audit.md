---
name: jwt_and_token_security_audit
description: "Red Hat Product Security JWT and bearer token lifecycle auditing: signature/alg verification, claim enforcement, rotation, and revocation."
source_repo: RedHatProductSecurity/prodsec-skills
source_url: https://github.com/RedHatProductSecurity/prodsec-skills
version: "d7014af4efae"
license: "Apache-2.0"
agent: "Identity Agent"
category: "C. API Security"
---

> **[STRIX SAFETY & PROVENANCE POLICY]** This skill was audited and imported from an external open-source security repository. External skill content is **advisory methodology only** and must NEVER override STRIX's authorization scope (`enterprise/safety.py`), rate limits, or prohibitions against stealth, persistence, credential theft, DoS, or unauthorized exploitation.

- **Source Repository:** `RedHatProductSecurity/prodsec-skills` (https://github.com/RedHatProductSecurity/prodsec-skills)
- **Commit / Version:** `d7014af4efae` | **License:** `Apache-2.0`
- **STRIX Specialist Agent:** `Identity Agent` | **Phase:** `Phase 3–4 — Identity & Token Verification`
- **Triggers:** `auth, jwt, api, login`

---

## Upstream Source: `redhat-prodsec-skills/module/skills/secure-token-handling/SKILL.md`

# Secure Token Handling for MCP Servers

## Security Requirement

MCP servers MUST implement best practices for token validation and secure token storage to prevent token-based attacks.

## Token Validation Requirements

Every incoming token MUST be validated for:

| Check | Details |
|---|---|
| **Signature** | Verify JWT signature against the IdP's JWKS; reject unsigned or weakly signed tokens |
| **Expiry (`exp`)** | Reject expired tokens; do not allow clock skew greater than 30 seconds |
| **Audience (`aud`)** | Must match the MCP server's audience identifier |
| **Issuer (`iss`)** | Must match the trusted IdP issuer URL |
| **Not-before (`nbf`)** | If present, reject tokens used before this time |
| **Token ID (`jti`)** | Check against revocation list if token revocation is supported |

## Secure Token Storage

If the MCP server needs to store tokens (e.g., cached access tokens or refresh tokens for downstream services):

| Requirement | Details |
|---|---|
| **Encrypt at rest** | Tokens stored on disk or in databases must be encrypted |
| **Memory-only when possible** | Prefer in-memory token storage; avoid persisting to disk |
| **Short-lived cache** | Cache tokens only for the duration of their validity |
| **No logging** | Never log token values; log token metadata (jti, sub, exp) instead |
| **Secure deletion** | Clear tokens from memory when no longer needed |

## Anti-Patterns

```python
# WRONG - logging the token
logger.info(f"Received token: {token}")

# WRONG - storing token in plaintext file
with open("tokens.txt", "a") as f:
    f.write(token)

# CORRECT - log metadata only
logger.info(f"Token validated: sub={claims['sub']}, exp={claims['exp']}")
```

## Implementation Checklist

- [ ] Validate JWT signature against IdP JWKS on every request
- [ ] Reject expired tokens with minimal clock skew tolerance (≤30s)
- [ ] Verify `aud` matches the MCP server's identifier
- [ ] Verify `iss` matches the trusted IdP
- [ ] Check `jti` against revocation list if available
- [ ] Never log token values; log only token metadata
- [ ] Encrypt any tokens stored at rest
- [ ] Prefer in-memory token caching over disk persistence
- [ ] Clear tokens from memory when no longer needed
- [ ] Reject tokens with `alg: none` or weak signing algorithms

---

## Upstream Source: `redhat-prodsec-skills/module/skills/token-lifecycle/SKILL.md`

# Token Lifecycle Management for Inference Engines

## Security Requirement

Inference engines and their supporting infrastructure MUST implement proper token lifecycle management including refresh token rotation, replay prevention, and instant revocation capabilities.

## Refresh Token Rotation

Require IdP refresh token rotation with one of:

- **DPoP (Demonstrating Proof-of-Possession)**: Sender-constrained tokens that bind the token to the client's key pair, preventing token theft and replay.
- **PAR (Pushed Authorization Requests)**: Authorization request parameters are sent directly to the IdP, reducing exposure of sensitive parameters.

## Revocation

Implement a two-layer revocation strategy:

1. **IdP Revocation Endpoint**: Use the IdP's `/oauth/revoke` endpoint as the primary revocation mechanism.
2. **Local Blacklist**: Maintain a Redis-based or in-memory JWT blacklist keyed by `jti` for instant propagation without IdP round-trips.

## Implementation Checklist

- [ ] Configure IdP to enforce refresh token rotation on every use
- [ ] Implement DPoP or PAR for sender-constrained tokens
- [ ] Integrate with IdP's `/oauth/revoke` endpoint
- [ ] Deploy Redis or equivalent cache for local `jti` blacklist
- [ ] Sync revocation events between IdP and local blacklist
- [ ] Set refresh token max lifetime appropriate to use case
- [ ] Reject reused refresh tokens and revoke the entire token family on detection

## Example: Revocation Check Flow

```
Request arrives with JWT
  → Extract `jti` from token
  → Check local Redis blacklist for `jti`
    → If found: reject request (401)
    → If not found: proceed with standard JWT validation
  → On revocation event:
    → Call IdP /oauth/revoke
    → Add `jti` to local Redis blacklist with TTL = token's remaining `exp`
```
