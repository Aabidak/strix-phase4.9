---
name: soc_alert_triage_and_siem_rules
description: Defensive SOC alert triage, SIEM/Sigma/KQL detection engineering, correlation rule design, false-positive tuning, and MITRE ATT&CK coverage verification
---

# SOC Alert Triage & SIEM Detection Engineering

Design high-signal SIEM detections and execute structured SOC alert triage to identify real security incidents rapidly while minimizing alert fatigue.

## 1. Structured Alert Triage Workflow
- **Validate Context First**: Correlate user/host identity, asset criticality, expected change windows, source IP reputation/ASN, geo/impossible travel, and recent parent/child process or API call chains.
- **Separate Benign from Suspicious**: Confirm whether observed activity matches authorized admin/CI automation, vulnerability scanners, or anomalous out-of-band behavior.
- **Escalate With Evidence**: Document exact timestamps (UTC), affected hosts/accounts, redacted log excerpts, MITRE ATT&CK technique IDs, and immediate containment recommendations.

## 2. High-Fidelity SIEM Rule Design (Sigma / KQL / SPL)
- Target attacker-invariant behaviors over brittle static IOCs:
  - Identity anomalies: MFA method registration/reset followed by privileged API access (`T1098`), impossible travel, token replay across distinct ASNs (`T1550`).
  - Cloud & CI/CD: IAM privilege policy changes, public bucket ACL modifications, new long-lived access keys, unauthorized workflow secret reads.
  - Web & API: Credential-stuffing bursts, high-volume 403/404 enumeration followed by 200 on sensitive export/admin paths, anomalous bulk data access.
- Include explicit allowlists/suppression criteria, dynamic baselines, severity tiers, and automated enrichment fields in every rule.

## 3. Continuous Tuning & Coverage Tracking
- Track alert true-positive rate, mean time to acknowledge/triage (MTTA), and recurring false-positive sources to iteratively refine rule logic.
