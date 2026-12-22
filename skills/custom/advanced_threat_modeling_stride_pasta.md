---
name: advanced_threat_modeling_stride_pasta
description: Comprehensive architectural threat modeling using STRIDE, trust-boundary decomposition, data-flow diagrams (DFD), attack trees, and prioritized mitigation matrices
---

# Advanced Threat Modeling (STRIDE, Trust Boundaries & Attack Trees)

Perform deep, structured threat modeling before or alongside security assessments to prioritize engineering defenses where risk is highest.

## 1. System Decomposition & Data-Flow Mapping
1. **Enumerate Assets**: Crown-jewel data (PII, credentials, payment data, signing keys, tenant data), critical services, and external integrations.
2. **Identify Principals & Entry Points**: Unauthenticated internet users, standard tenant users, tenant admins, internal staff, CI/CD runners, webhooks, third-party SaaS callbacks, and background workers.
3. **Map Trust Boundaries**: Every transition where privilege, network zone, or execution context changes (Browser ↔ Edge/WAF, API Gateway ↔ Internal Microservices, App ↔ Database/Cache, App ↔ Third-Party APIs, LLM ↔ Tool Execution).

## 2. Per-Boundary STRIDE Analysis
For each trust boundary and data flow, evaluate:
- **Spoofing**: Can a caller forge identity, session, webhook signature, or service-to-service credential?
- **Tampering**: Can payloads, headers, cookies, storage objects, queue messages, or build artifacts be modified in transit or at rest?
- **Repudiation**: Are sensitive mutations, privilege changes, and failed auth events logged immutably with actor, timestamp, and correlation ID?
- **Information Disclosure**: Can error responses, caches, logs, telemetry, client bundles, or mis-scoped queries expose data across users or tenants?
- **Denial of Service**: Can unauthenticated or low-cost requests trigger expensive queries, unbounded file parsing, regex backtracking (ReDoS), or token/compute exhaustion?
- **Elevation of Privilege**: Can a lower-privileged principal reach admin functions, cross-tenant objects, cloud IAM roles, or host/container boundaries?

## 3. Prioritization & Deliverable Structure
- Rank threats by **Impact × Likelihood × Reachability** (unauthenticated internet-facing flows first).
- Map every threat to an existing control or a concrete architectural mitigation (preventive, detective, and containment controls) with clear owners and verification tests.
