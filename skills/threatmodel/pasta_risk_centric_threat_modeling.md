---
name: pasta_risk_centric_threat_modeling
description: Seven-stage PASTA (Process for Attack Simulation and Threat Analysis) risk-centric threat modeling aligning business impact, architecture decomposition, and countermeasures
---

# PASTA Risk-Centric Threat Modeling

Apply the 7-stage PASTA methodology to connect business risk directly to technical architecture and prioritized engineering controls.

## 1. Stages 1–3: Business Context & Architecture Decomposition
- **Stage 1 — Define Objectives**: Identify primary business workflows (onboarding, subscriptions, school/org management, certificates, payments), compliance obligations (GDPR/PCI/SOC 2), and unacceptable business impacts.
- **Stage 2 — Define Technical Scope**: Inventory all in-scope frontends, APIs, subdomains, databases, queues, identity providers, and external dependencies.
- **Stage 3 — Application Decomposition**: Map entry points, data stores, privilege levels, state transitions, and trust boundaries across every workflow.

## 2. Stages 4–6: Threat, Vulnerability & Attack-Path Analysis
- **Stage 4 — Threat Analysis**: Profile realistic threat actors (unauthenticated opportunistic, malicious authenticated user/competitor, compromised tenant user, automated credential stuffer) and map relevant MITRE ATT&CK / OWASP threat patterns.
- **Stage 5 — Weakness & Control Mapping**: Correlate discovered endpoints and architecture patterns with missing or weak controls (CWE-639, CWE-862, CWE-915, CWE-287, CWE-840, CWE-942).
- **Stage 6 — Attack Modeling**: Trace concrete end-to-end abuse paths from entry point to crown-jewel asset, noting preconditions and existing compensating controls.

## 3. Stage 7: Risk & Impact Analysis
- Rank scenarios by **Likelihood × Business Impact**, separate verified gaps from theoretical risks, and deliver a sequenced mitigation roadmap (immediate config/code fixes vs longer-term architectural hardening).
