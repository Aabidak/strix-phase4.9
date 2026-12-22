---
name: threat_hunting_mitre_attack
description: Hypothesis-driven defensive threat hunting across endpoint, identity, API, and cloud telemetry mapped to MITRE ATT&CK tactics and techniques
---

# Hypothesis-Driven Threat Hunting (MITRE ATT&CK)

Proactively hunt across logs and telemetry to uncover stealthy, unalerted adversary activity or lingering misconfigurations before they escalate into major incidents.

## 1. Hypothesis Formulation
- Anchor every hunt to a concrete MITRE ATT&CK technique, crown-jewel asset, and available data source (e.g., *"Are any API tokens or service principals accessing resources from anomalous ASNs or unusual hours?"* — `T1550` / `T1078`).
- Define expected benign baselines upfront to filter routine operational noise efficiently.

## 2. Core Hunt Focus Areas
- **Identity & Token Abuse (`T1078`, `T1528`, `T1550`)**: Rare user-agent/IP pairs on refresh tokens, new OAuth app grants with broad scopes, dormant admin accounts suddenly active.
- **API & Data Exfiltration Patterns (`T1530`, `T1048`)**: Sequential ID enumeration patterns, unusual spike in export/download volume per user, anomalous GraphQL/REST pagination bursts.
- **Cloud & Container Drift (`T1098`, `T1610`)**: Containers spawning unexpected shells/network tools, outbound connections to uncommon IPs/ports, IAM role assumptions from outside CI/CD runners.

## 3. Operationalizing Hunt Outputs
- Convert every validated hunt query into an automated SIEM detection rule, update telemetry collection where visibility gaps appeared, and remediate any newly discovered exposure or policy weakness.
