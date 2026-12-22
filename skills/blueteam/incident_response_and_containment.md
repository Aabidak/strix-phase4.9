---
name: incident_response_and_containment
description: NIST SP 800-61 incident response lifecycle covering triage, scoping, safe containment, credential/session eradication, recovery verification, and post-incident review
---

# Incident Response & Containment Playbook (NIST SP 800-61)

Execute disciplined, evidence-preserving incident response from initial detection through verified recovery and systemic remediation.

## 1. Triage & Scoping
- Classify incident category (account compromise, web/API intrusion, leaked credentials, cloud IAM abuse, ransomware/malware, data exposure) and severity based on confirmed blast radius.
- Preserve volatile and immutable evidence before disruptive actions (cloud audit logs, WAF/access logs, container/VM snapshots, memory/process state).

## 2. Containment & Eradication
- **Identity Compromise**: Revoke active sessions and refresh tokens, disable/rotate compromised passwords/API keys/service principals, remove unauthorized OAuth grants or MFA devices, and enforce fresh MFA re-enrollment.
- **Application / Cloud Compromise**: Isolate affected workloads via Security Groups/NetworkPolicies, block malicious egress/ingress at WAF/edge, patch the verified root-cause vulnerability, and rotate all secrets accessible to the affected host/container.
- **Never Destroy Evidence Prematurely**: Snapshot affected instances/containers prior to termination or rebuild from known-good immutable images.

## 3. Recovery & Post-Incident Hardening
- Rebuild compromised compute from verified IaC/golden images, monitor closely for re-entry indicators, and validate service integrity.
- Deliver a blameless post-incident review with UTC timeline, root cause (CWE), detection gaps, and tracked engineering/detection action items.
