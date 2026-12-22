---
name: stride_and_dfd_threat_modeling
description: Structured STRIDE + Data Flow Diagram (DFD) and trust-boundary threat modeling formatted to satisfy Strix Threat Model sections cleanly on the first save
---

# STRIDE & Trust-Boundary Threat Modeling (DFD)

Build a complete, high-signal threat model that maps every component, data flow, trust boundary, and threat category — formatted to align cleanly with Strix's Threat Model artifact structure.

## 1. Required Threat Model Sections (Always Include All Four)
1. **Overview**: System purpose, tech stack (frontend, API, auth/IdP, DB, CDN/WAF, third-party integrations), crown-jewel assets, and in-scope targets.
2. **Trust Boundaries and Assumptions**: Explicit actors (Anonymous, Standard User, Demo User, Tenant Admin, Super Admin, Webhook/Service Principal), trust boundaries (Browser ↔ CDN/Edge ↔ API ↔ DB/Storage ↔ Third-Party), and key security assumptions to verify.
3. **Attack Surface and Attacker Stories**: Concrete endpoints/surfaces paired with STRIDE threat scenarios and realistic attacker stories (who, entry point, broken invariant, impact).
4. **Severity Calibration**: Clear criteria mapping Critical / High / Medium / Low / Informational to business impact (e.g., cross-tenant data exposure or auth bypass = Critical/High; missing defense-in-depth header = Low/Info).

## 2. STRIDE Per-Element Verification Matrix
- **Spoofing (Auth)**: Can an actor forge identity, JWTs, OAuth state, demo tokens, or webhook signatures?
- **Tampering (Integrity)**: Can client payloads alter prices, plans, roles, tenant IDs, or cached responses?
- **Repudiation (Auditability)**: Are admin actions, auth events, and billing changes logged with non-spoofable actor/IP attribution?
- **Information Disclosure (Confidentiality)**: Can BOLA/IDOR, verbose errors, source maps, CORS, or public storage leak PII/secrets?
- **Denial of Service (Availability)**: Are expensive endpoints, auth/OTP, pagination, and uploads bounded by rate/size limits?
- **Elevation of Privilege (Authorization)**: Can demo/standard users reach admin/school/org endpoints or switch plans/roles server-side?

## 3. Architectural Countermeasures
- Tie every top threat to a concrete structural control (deny-by-default RBAC/RLS, strict DTO allowlists, HMAC signature verification, origin lockdown, and automated regression tests).
