---
name: cloud_iam_privilege_path_audit
description: Defensive audit of AWS, GCP, Azure IAM and Kubernetes RBAC privilege-escalation paths, cross-account trusts, metadata exposure, and workload identity isolation
---

# Cloud IAM & Kubernetes Privilege-Path Audit

Systematically review cloud IAM policies, trust relationships, and Kubernetes RBAC configurations for unintended privilege escalation and excessive blast radius (CWE-269 / CWE-732 / CWE-918).

## 1. IAM Policy & Trust-Boundary Inspection
- Flag wildcard permissions (`*:*`, `iam:PassRole`, `sts:AssumeRole` on `*`, `roles/owner`, `roles/editor`, `Contributor`/`Owner` at subscription scope) attached to application workloads or CI runners.
- Audit cross-account and OIDC trust policies (e.g., GitHub Actions / GitLab CI OIDC) for overly broad `sub` claims (missing repo/branch/environment constraints).
- Verify cloud metadata protections: AWS IMDSv2 enforced (`HttpTokens=required`, hop limit `1`), GCP metadata-concealment / Workload Identity, and Azure Managed Identity least-privilege scoping.

## 2. Storage, Secrets & Container Runtime Boundaries
- Audit object storage buckets (S3/GCS/Azure Blob) for public access blocks, bucket policy scope, encryption, and presigned URL TTLs.
- Verify Kubernetes RBAC avoids cluster-admin bindings on workload service accounts, disables automounting default service-account tokens where unneeded, and enforces Pod Security Standards (non-root, no privileged containers, no hostPath/hostNetwork).

## 3. Remediations & Guardrails
- Apply organization-level Service Control Policies (SCPs) / Organization Policies / Permission Boundaries.
- Migrate CI/CD and workloads to short-lived OIDC federated credentials scoped to exact repositories and environments.
- Continuously monitor IAM policy mutations via CloudTrail / Cloud Audit Logs / Azure Activity Logs.
