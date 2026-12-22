---
name: threat_hunting_cloud_and_identity
description: Defensive threat hunting across AWS CloudTrail, GCP Audit Logs, Azure/Entra ID, Kubernetes audit logs, and CI/CD pipelines for IAM abuse, token theft, and drift
---

# Threat Hunting: Cloud, Kubernetes & Identity Telemetry

Proactively hunt across cloud control planes, IdP logs, and Kubernetes audit streams for unauthorized privilege changes, credential abuse, and workload anomalies.

## 1. Cloud & Identity Hunt Hypotheses
- **IAM & Privilege Persistence (`T1098`, `T1136`)**: Unexpected `CreateAccessKey`, `PutRolePolicy`, `UpdateAssumeRolePolicy`, new OAuth app consents, or new MFA device enrollments outside change windows.
- **Workload Credential Theft (`T1552.005`)**: Instance/pod IAM role credentials used from an external IP/ASN outside the cloud provider's VPC/NAT range.
- **CI/CD & Supply-Chain Drift (`T1195`)**: Workflow modifications reading production secrets, unexpected runner registrations, or unsigned container images deployed outside normal release pipelines.
- **Kubernetes Runtime Anomalies (`T1610`)**: `kubectl exec` into production pods by non-standard principals, secret-listing bursts (`list secrets` across namespaces), or pods mounting host filesystems.

## 2. Turning Hunts into Guardrails
- Pair every hunt finding with both a preventive guardrail (SCP, admission policy, OIDC repo scoping) and a durable SIEM detection rule.
