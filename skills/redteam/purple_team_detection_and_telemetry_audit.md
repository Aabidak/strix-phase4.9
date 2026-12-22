---
name: purple_team_detection_and_telemetry_audit
description: Purple-team MITRE ATT&CK telemetry, SIEM detection coverage, alert fidelity, and incident-response readiness audit
---

# Purple-Team Detection & Telemetry Coverage Audit

Measure whether high-impact adversary behaviors across web, API, identity, and cloud layers generate reliable, actionable telemetry and alerts for defenders (CWE-778).

## 1. Telemetry & Audit-Log Coverage Verification
- **Application & API Layer**: Confirm structured logging of auth successes/failures, MFA resets, password changes, privilege/role updates, API key creation, bulk data exports, and payment/webhook verification failures — with sensitive tokens/PII strictly redacted (CWE-532).
- **Identity & Cloud Layer**: Confirm immutable audit logging (CloudTrail, GCP Audit Logs, Entra ID Sign-in/Audit Logs, Kubernetes API audit logs) forwarded to a tamper-resistant central SIEM with adequate retention.
- **Edge & Network Layer**: Verify WAF/CDN logs capture real client IP, TLS fingerprint/user-agent, status codes, and rate-limit triggers.

## 2. MITRE ATT&CK Detection-Gap Mapping
- Map every confirmed or high-risk VAPT/Red-Team scenario to current detection rules:
  - Credential stuffing / OTP brute-force (`T1110`)
  - Suspicious token/session reuse or impossible travel (`T1550`)
  - Privilege/role escalation or IAM policy mutation (`T1098`)
  - Anomalous bulk API scraping / cross-tenant access bursts (`T1530`)
  - Outbound SSRF / metadata service access attempts (`T1552.005`)
- Classify each control as **Prevented**, **Detected (Alerted)**, **Logged Only**, or **Blind Spot**.

## 3. Concrete Detection-Engineering Remediations
- Deliver ready-to-implement SIEM alert criteria (threshold, grouping key, severity, false-positive suppression) and concise Incident Response containment playbooks for every identified blind spot.
