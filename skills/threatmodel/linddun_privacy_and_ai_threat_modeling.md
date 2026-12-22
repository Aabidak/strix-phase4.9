---
name: linddun_privacy_and_ai_threat_modeling
description: Privacy threat modeling with LINDDUN plus OWASP LLM and Agentic AI trust-boundary threat modeling (prompt injection, RAG isolation, excessive agency, data leakage)
---

# LINDDUN Privacy & AI/LLM Threat Modeling

Extend security threat modeling to cover user data privacy risks (LINDDUN) and modern AI/LLM/Agentic application trust boundaries (OWASP LLM Top 10).

## 1. LINDDUN Privacy Threat Categories
- **L — Linkability**: Can two public endpoints, telemetry IDs, or export records be correlated to link anonymous activity to a real user?
- **I — Identifiability**: Do public verification pages, sequential IDs, error messages, or API responses expose names, emails, or student/minor PII unnecessarily?
- **N — Non-repudiation**: Are sensitive user actions appropriately bounded so sensitive claims cannot be misused or exposed?
- **D — Detectability**: Do registration/login/reset/lookup responses reveal whether a specific person/email exists in the platform (account enumeration)?
- **D — Disclosure of Information**: Is PII encrypted in transit/at rest, minimized in API DTOs, excluded from logs, and scoped by tenant/role?
- **U — Unawareness & N — Non-compliance**: Are retention periods, deletion/export rights, consent boundaries, and third-party data processors (analytics, AI APIs, messaging) documented and enforced?

## 2. AI / LLM & Agentic System Threat Boundaries
- **Untrusted Input vs System Instructions**: Model direct and indirect prompt injection (via user chat, uploaded documents, web fetches, or DB/RAG records).
- **RAG & Multi-Tenant Context Isolation**: Verify vector/search queries enforce strict `tenant_id` / ACL filtering *before* retrieval so cross-tenant chunks never enter model context.
- **Excessive Agency & Output Handling**: Enforce least-privilege tool allowlists, human confirmation for state-changing/privileged actions, output sanitization (XSS/SQLi/SSRF), and per-user token/rate budgets.
