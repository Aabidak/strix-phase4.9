---
name: adversarial_attack_chains_and_chokepoints
description: Deep adversary attack-tree synthesis, compound vulnerability chaining, assumed-breach blast-radius modeling, invariant-breaking analysis, and kill-chain chokepoint elimination for Strix threat modeling
---

# Adversarial Attack Chains, Invariant Breaking & Chokepoint Modeling

Go far beyond flat vulnerability checklists. Think like both a **nation-state / tier-1 red-team operator** and a **principal security architect** by modeling multi-step exploit chains, assumed-breach blast radii, and structural chokepoints.

---

## 1. Security Invariant Extraction & Falsification
For every critical subsystem, write explicit, testable invariants and systematically try to break each one:
- **Authentication Invariants:** Token signature & `alg`/`kid`/`jku` pinning, audience/issuer binding, session invalidation on logout/password reset, MFA step-up binding (cannot skip step 2 by reusing step-1 token), OAuth `state`/PKCE/`redirect_uri` exact matching.
- **Authorization & Tenant Isolation Invariants:** Every read/write/export/search/WebSocket/background-job checks BOTH role capability AND object-to-tenant ownership server-side (never trusting client `tenant_id`, `org_id`, `role`, `plan`, or `is_admin` fields).
- **State Machine & Concurrency Invariants:** Multi-step workflows (checkout, coupon redemption, credit transfer, password reset, invite acceptance) enforce atomic DB transactions, idempotency keys, and server-side state transitions—resistant to TOCTOU/race conditions (`CWE-362`), step skipping, and replay.
- **Parser & Boundary Differential Invariants:** Reverse proxy/CDN/WAF and backend agree on path normalization (`/admin` vs `/%61dmin`, `..;/`), HTTP framing (CL.TE / TE.CL / H2 downgrade), JSON duplicate keys, Unicode normalization, Content-Type handling, and URL parsing (SSRF IPv6/octal/DNS-rebinding).

## 2. Formal Compound Attack Chains (Low + Medium -> Critical)
Explicitly construct and evaluate multi-hop chains rather than treating findings in isolation:
- **Chain Pattern A (Client-Side -> Full ATO):** Open Redirect / Subdomain Takeover / Permissive `postMessage` + OAuth `redirect_uri` wildcard or CSRF -> Session/Token Theft -> Full Account Takeover.
- **Chain Pattern B (Info Leak -> Cross-Tenant Breach):** Unauthenticated GraphQL Introspection / JS Bundle Route Leak + Predictable/Leaked UUID + Missing Object Ownership Check (BOLA) -> Mass Cross-Tenant PII Exfiltration.
- **Chain Pattern C (Parser/Upload -> RCE/Cloud Takeover):** Unrestricted File Upload / SVG / PDF / ImageMagick / SSRF -> Internal Service / Cloud IMDS (`169.254.169.254`) -> Short-Lived IAM Role Credentials -> Full Infrastructure Compromise.
- **Chain Pattern D (Cache/Proxy -> Mass Session Hijack):** Web Cache Deception / Unkeyed Header Poisoning (`X-Forwarded-Host`, `X-Original-URL`) + Authenticated Profile/Token Endpoint -> Cross-User Credential/PII Exposure.
- **Chain Pattern E (Logic/Race -> Financial/Quota Bypass):** Parallel Concurrent Requests (`HTTP/2 single-packet attack`) on Wallet/Coupon/Trial/Quota Endpoint + Missing Row Lock -> Unlimited Balance / Free Paid Tier.
- **Chain Pattern F (Indirect Prompt Injection -> Agent Exfiltration):** Untrusted Web/Repo/Ticket Content -> LLM Context Poisoning -> Excessive Tool Agency (`curl`/`bash`/email/webhook tool) -> Secret Exfiltration or Unauthorized State Mutation.

## 3. Assumed-Breach Blast-Radius Analysis
Assume each trust zone is compromised one at a time and map the **maximum reachable blast radius**:
1. **Compromised Standard User Account:** Can they enumerate other users/tenants, escalate roles, abuse internal APIs, or exhaust shared compute/storage?
2. **Compromised Frontend / Third-Party CDN Script:** Are session tokens `HttpOnly` + `SameSite`, is CSP strict (`nonce`/`strict-dynamic`), and are sensitive actions re-authenticated?
3. **Compromised Edge / Public Web Pod:** Can it pivot laterally to internal DBs, Redis without auth, Kubernetes API, or cloud control plane via over-scoped IAM role?
4. **Compromised CI/CD Runner or Dependency:** Are build tokens short-lived OIDC-scoped, artifacts signed (SLSA/Sigstore), and production secrets isolated from PR builds?

## 4. Kill-Chain Chokepoint Analysis
Identify **defensive chokepoints**—single architectural controls placed at graph bottlenecks that neutralize multiple attack paths simultaneously:
- Example chokepoints: Database Row-Level Security (RLS) enforced via signed session context; Centralized AuthZ Policy Engine (OPA/Cedar) in API gateway/middleware; Short-lived asymmetric mTLS/SPIFFE workload identities; Outbound egress proxy with strict domain allowlist + IMDSv2 hop-limit=1; Strict Content-Security-Policy + `HttpOnly` cookies; Human-in-the-loop (HITL) approval gates for destructive agent tools.
- Document every chokepoint with: `Chokepoint Control | Attack Tree Branches Severed | Implementation Pattern | Verification Test`.
