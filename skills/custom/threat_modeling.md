---
name: threat-modeling
description: >-
  Conduct structured STRIDE and trust-boundary threat modeling for web applications,
  APIs, cloud services, and AI/LLM systems. Use when the user asks to threat model an
  architecture, map an attack surface, review system design security, or identify trust
  boundaries and architectural mitigations.
---

# STRIDE & Trust-Boundary Threat Modeling

Produce a concise, actionable architectural threat model grounded in the actual codebase or design specification.

## Steps

1. **System Decomposition**
   - Identify **Assets** (credentials, PII, financial state, API keys, model prompts, internal services).
   - Identify **Actors & Privilege Levels** (anonymous, authenticated user, tenant admin, service account, CI/CD, LLM/agent).
   - Draw a Mermaid `flowchart LR` Data Flow Diagram (DFD) marking **Trust Boundaries** (e.g., Internet → Edge/API Gateway, App → Database, App → External APIs, App → LLM, LLM → Tools).

2. **STRIDE Analysis Per Boundary**
   Evaluate each trust boundary systematically:
   - **Spoofing:** Identity verification, token/mTLS enforcement, webhook signature checks.
   - **Tampering:** Input integrity, parameter signing, SQL/command/prompt separation, CI artifact integrity.
   - **Repudiation:** Audit logging of privileged actions, tamper-evident trails, PII-filtered logs.
   - **Information Disclosure:** Error verbosity, IDOR/cross-tenant leaks, secret storage, cache headers, system prompt leakage.
   - **Denial of Service:** Rate limiting, body/query size caps, regex/GraphQL depth limits, LLM token/cost ceilings (`LLM10`).
   - **Elevation of Privilege:** Least privilege, RBAC/ABAC enforcement, sandbox isolation, human-in-the-loop gates for destructive actions (`LLM06`).

3. **Prioritize & Recommend Mitigations**
   - Rank top threats by **Likelihood × Impact**.
   - Provide concrete, architecture-specific controls (least privilege, defense-in-depth, output validation, rate limiting, observability) tied directly to the components in the DFD.
