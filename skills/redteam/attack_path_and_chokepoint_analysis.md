---
name: attack_path_and_chokepoint_analysis
description: Adversary-perspective attack-path and choke-point modeling (MITRE ATT&CK) to identify multi-hop exposure chains, crown-jewel reachability, and high-leverage architectural mitigations
---

# Attack-Path & Choke-Point Analysis (Red/Purple Team Methodology)

Evaluate how discrete weaknesses combine across trust boundaries from external exposure to high-value assets ("crown jewels"), then prioritize architectural choke points that eliminate entire attack paths.

## 1. Crown-Jewel & Trust-Boundary Mapping
- Enumerate critical assets: production databases, payment/billing systems, identity providers (IdP/SSO/AD), CI/CD signing keys, cloud root/org accounts, and customer PII stores.
- Map every trust boundary separating external surfaces from crown jewels (Edge/CDN → Web/API → Internal Services → Identity/IAM → Data Plane).

## 2. Multi-Hop Path Analysis (MITRE ATT&CK Alignment)
- Trace realistic, strictly analytical chains rather than isolated single bugs:
  - **Initial Exposure (TA0001)**: Unauthenticated API flaws, misconfigured SSO/OAuth, exposed staging/dev assets, or public storage/CI artifacts.
  - **Credential & Identity Pivot (TA0006 / TA0004)**: Over-scoped tokens, shared service accounts, long-lived API keys, or missing MFA/tier separation.
  - **Internal Reachability (TA0008)**: Flat network paths from web/app tiers to admin panels, databases, metadata endpoints, or internal queues.
  - **Impact & Data Exposure (TA0009 / TA0040)**: Bulk export endpoints, cross-tenant data access, or unencrypted backups.

## 3. Choke-Point Prioritization & Remediation
- Identify **high-leverage choke points** where a single defensive control breaks multiple chains (e.g., enforcing phishing-resistant MFA, short-lived workload identities, strict tenant RLS, network egress/east-west segmentation, and IMDSv2).
- Document each validated path with exact assets/CWEs, MITRE ATT&CK Technique IDs, blast radius, and prioritized architectural fixes.
