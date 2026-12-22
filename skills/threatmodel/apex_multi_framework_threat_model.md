---
name: apex_multi_framework_threat_model
description: Ultra-advanced 9-framework enterprise threat modeling engine (STRIDE-LM, PASTA 7-stage, MITRE ATT&CK/ATLAS, OWASP Web/API/ASVS/LLM/Agentic, LINDDUN GO, CWE/CAPEC, formal AND/OR Attack Trees, and CVSS/Chokepoint calibration) fully aligned with Strix save_threat_model and Phase-4 empirical verification
---

# Apex Multi-Framework Threat Modeling Engine (Enterprise / Red-Team Grade)

Produce a **principal-architect & adversary-grade threat model** grounded strictly in real discovered evidence (reconnaissance outputs, live endpoints, JS bundles, OpenAPI/GraphQL schemas, source code, IAM/cloud metadata, or architecture docs). Never fabricate endpoints, components, or vulnerabilities—label unverified hypotheses explicitly as `[HYPOTHESIS]` until empirically tested.

Reference local threat catalogs when available on host (`~/.strix/threat-models/catalogs/`: `owasp_pytm_threats.json` [115 STRIDE/CWE/CAPEC rules], `mitre_atlas.yaml`, `owasp-llm-top10-2025/`, `owasp_api_top10_2023.md`, `owasp_threat_modeling_cheatsheet.md`, `owasp-threat-model-library/`).

---

## Mandatory Strix Output Structure (Exact Headings for `save_threat_model`)

Always structure the threat model with these **exact four top-level sections** so Strix parses and saves cleanly on the first call, while embedding deep technical rigor inside each section:

1. `## Overview`
2. `## Trust Boundaries and Assumptions`
3. `## Attack Surface and Attacker Stories`
4. `## Severity Calibration`

---

## Section 1 — `## Overview` (PASTA Stages 1–3 + System Decomposition)

Include all of the following:
1. **Business & Security Objectives (PASTA Stage 1):** Core business functions, compliance/regulatory constraints (PCI-DSS, GDPR, HIPAA, SOC 2, ISO 27001), and unacceptable worst-case failure modes.
2. **Crown-Jewel Asset Inventory & Data Classification:**
   - Table with columns: `Asset ID | Asset Name | Classification (Public/Internal/Confidential/Restricted) | Storage/Transit Location | CIA+P Impact (C/I/A/Privacy) | Abuse Value`.
   - Cover credentials/tokens/signing keys, PII/PHI, multi-tenant customer data, billing/ledger state, admin/CI secrets, proprietary models/system prompts, and internal control planes.
3. **Architecture & Technology Stack Fingerprint (PASTA Stage 2):**
   - Exact observed stack: Edge/CDN/WAF, Frontend/SPA/Mobile, API Gateways (REST/GraphQL/gRPC/WebSockets/SSE), Identity Provider (JWT/OAuth2/OIDC/SAML/MFA/Sessions), Datastores (SQL/NoSQL/Redis/Object Storage/Vector DB), Async Workers/Queues, Cloud/K8s/CI-CD, Third-Party Webhooks/Payment/AI Providers.
4. **Multi-Level Data Flow Diagram (Mermaid `flowchart LR`):**
   - Explicitly number every **External Entity (`EE-xx`)**, **Process (`P-xx`)**, **Data Store (`DS-xx`)**, **Data Flow (`DF-xx`: protocol, auth, data class)**, and **Trust Boundary (`TB-xx`)** using Mermaid `subgraph` blocks.

---

## Section 2 — `## Trust Boundaries and Assumptions` (Zero-Trust & Invariant Analysis)

1. **Actor & Privilege Tier Matrix:**
   - Enumerate every actor (`Anonymous Internet`, `Unverified/Trial/Demo User`, `Authenticated Standard User`, `Cross-Tenant Peer`, `Tenant Admin`, `Platform Super-Admin`, `External Webhook/Partner`, `Internal Microservice / Worker`, `CI/CD Pipeline`, `AI Agent / Tool Runtime`).
   - Specify exact authentication mechanism, token/cookie scope, and authorization enforcement point for each actor.
2. **Trust Boundary Table (`TB-01` .. `TB-N`):**
   - Columns: `Boundary ID | Crossing Components | Data Flows | AuthN/AuthZ Control | Validation/Crypto Control | Failure Mode if Bypassed`.
   - Always include implicit/often-missed boundaries: Browser DOM ↔ JS Third-Party Scripts, Edge/CDN/Proxy ↔ Origin (smuggling/cache-key differential), API ↔ DB (tenant isolation/RLS), App ↔ Cloud Metadata/Internal VPC (SSRF), App ↔ Webhook Sender (HMAC/replay), App ↔ LLM/RAG ↔ Tools (indirect prompt injection / excessive agency).
3. **Critical Security Invariants & Assumptions to Verify:**
   - State every security invariant as a falsifiable claim (`INV-01`: *"Tenant A JWT can never read/write Tenant B records even via direct UUID, batch API, GraphQL nested resolver, export job, or WebSocket channel"*).
   - Mark each invariant: `Verified`, `Hypothesis (Must Test)`, or `Violated`.

---

## Section 3 — `## Attack Surface and Attacker Stories` (STRIDE-LM + ATT&CK/ATLAS + Attack Trees + LINDDUN)

### 3.1 Entry-Point & Attack Surface Inventory
- Categorize every discovered surface: Auth/Session/MFA/OAuth, Object/Function AuthZ (BOLA/BFLA/Mass Assignment), Input/Parser/Injection/SSRF/File Upload, Client-Side/DOM/CORS/CSP/PostMessage, Real-Time (WebSocket/SSE/GraphQL Subscriptions), Business Logic/Billing/Race Conditions, Infrastructure/Cloud/K8s/Subdomains/TLS, Privacy (LINDDUN), and AI/LLM/MCP surfaces.

### 3.2 Deep Threat Register (`T-01` .. `T-N`)
For every high-signal threat, provide a structured entry covering:
- **Threat ID & Title**
- **Target Component / Boundary / Data Flow** (`P-xx`, `TB-xx`, `DF-xx`)
- **Framework Mapping:**
  - `STRIDE-LM`: Spoofing / Tampering / Repudiation / Info Disclosure / DoS / EoP / **Lateral Movement**
  - `CWE` & `CAPEC` IDs (e.g., `CWE-639 / CAPEC-1`, `CWE-918 / CAPEC-664`, `CWE-362 / CAPEC-26`)
  - `OWASP`: Web / API Top 10 / ASVS v5 / LLM Top 10 (2025)
  - `MITRE`: ATT&CK (`Txxxx.xxx`) and/or ATLAS (`AML.Txxxx`)
  - `LINDDUN` (where PII/privacy applies): Linking, Identifying, Non-repudiation, Detecting, Data Disclosure, Unawareness, Non-compliance
- **Adversary Story (Attacker-Centric):** *As a [Actor], I exploit [Entry Point / Broken Invariant] via [Concrete Mechanism] to achieve [Technical & Business Impact].*
- **Preconditions & Kill-Chain Prerequisites**
- **Inherent Risk (`Likelihood × Impact`) & Residual Risk**
- **Verification Test Case (Strix Phase-4 Hook):** Exact non-destructive test/probe to confirm or refute `[HYPOTHESIS]` + required counterevidence to eliminate false positives.
- **Architectural Countermeasure & Detection Rule:** Concrete defense-in-depth fix (code/config/schema/policy) + log/SIEM alert signal.

### 3.3 Formal Compound Attack Trees (Mermaid `flowchart TD` with `[AND]` / `[OR]` Gates)
- Build at least **2–4 formal attack trees** for the highest-impact adversary goals relevant to the target:
  1. **Account Takeover / Identity Compromise**
  2. **Cross-Tenant Data Exfiltration / Privilege Escalation**
  3. **Remote Code Execution / Cloud IAM Takeover / Payment Bypass**
  4. **AI/Agent Goal Hijack & Tool Exfiltration** (if LLM/RAG/Agent components exist)
- Explicitly highlight **compound chains** (Low + Medium → Critical) and **Chokepoint Controls** (single controls that cut 3+ branches simultaneously).

### 3.4 Privacy Threat Analysis (LINDDUN GO — When User/PII Data Exists)
- Evaluate account enumeration/linking (`L`), deanonymization (`I`), audit/receipt non-repudiation (`Nr`), existence inference via timing/error oracle (`D`), excessive PII in API responses/logs/caches (`Dd`), consent/tracking transparency (`U`), and retention/deletion compliance (`Nc`).

---

## Section 4 — `## Severity Calibration` (Quantitative Risk & Prioritization)

1. **Target-Specific CVSS v3.1 & Business Impact Calibration Table:**
   - **Critical (9.0–10.0):** Unauthenticated RCE, Auth bypass / Mass ATO, Cross-tenant read/write of confidential PII/financial data, Cloud IAM/root takeover, Direct payment/ledger manipulation.
   - **High (7.0–8.9):** Authenticated BOLA/BFLA on sensitive objects, Stored XSS in admin/privileged context, SSRF to internal metadata/services, Privilege escalation (User → Admin), Leaked production secrets/DB creds.
   - **Medium (4.0–6.9):** Scoped CSRF/CORS misconfig with state/data impact, Missing rate-limits on OTP/auth/expensive flows, Business-logic abuse with bounded impact, Information disclosure of internal topology/tokens.
   - **Low (0.1–3.9):** Defense-in-depth gaps with high preconditions, minor metadata leaks, missing non-critical hardening headers.
   - **Informational (0.0):** Architectural observations, verified controls, attack-surface inventory notes.
2. **Prioritized Chokepoint Mitigation Roadmap:**
   - Group remediations into **P0 (Immediate / 24–72h)**, **P1 (Short-Term / Sprint)**, and **P2 (Architectural Hardening)** ranked by **Risk Reduction per Engineering Effort** (prioritizing chokepoints that break entire attack trees).
3. **Living Threat Model Lifecycle (`amend_threat_model`):**
   - After Phase-4 specialist testing completes, call `amend_threat_model` to mark every threat ID (`T-01`..`T-N`) as `CONFIRMED (Linked to Finding)`, `REFUTED (Verified Mitigated with Evidence)`, or `REQUIRES CREDENTIALS/INTERNAL ACCESS`.
