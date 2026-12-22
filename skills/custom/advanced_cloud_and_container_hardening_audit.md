---
name: advanced_cloud_and_container_hardening_audit
description: Defensive cloud, Kubernetes, Docker, and IaC (Terraform/Helm) hardening audit covering least-privilege IAM, IMDSv2, container isolation, network policies, and secret hygiene
---

# Advanced Cloud, Container & IaC Hardening Audit

Audit cloud infrastructure, container definitions, Kubernetes manifests, and Infrastructure-as-Code (Terraform, CloudFormation, Helm, Dockerfiles) for least-privilege and defense-in-depth controls (CWE-250, CWE-269, CWE-732).

## 1. Container & Dockerfile Hardening
- Verify images run as a dedicated non-root `USER` (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`).
- Confirm all Linux capabilities are dropped (`capabilities.drop: ["ALL"]`) and `privileged: true`, `hostNetwork`, `hostPID`, `hostIPC`, and Docker socket mounts (`/var/run/docker.sock`) are avoided.
- Verify base images are minimal (distroless/slim) and pinned to immutable SHA-256 digests rather than mutable `:latest` tags.
- Ensure build stages do not bake `.env` files, SSH keys, or registry tokens into image layers or build args (`ARG`).

## 2. Kubernetes Security Posture
- Audit RBAC `Role`/`ClusterRole` bindings for overly broad wildcards (`*` on `verbs`, `resources`, `secrets`, `pods/exec`, `impersonate`).
- Verify `automountServiceAccountToken: false` on pods that do not call the Kubernetes API.
- Check for default-deny `NetworkPolicy` ingress/egress rules isolating namespaces and blocking direct egress to cloud metadata IPs (`169.254.169.254`).
- Confirm secrets are managed via External Secrets / CSI KMS providers with encryption at rest rather than plaintext Git manifests.

## 3. Cloud IAM, Storage & Metadata Controls (AWS / GCP / Azure)
- **Metadata Service Hardening**: Enforce AWS IMDSv2 (`HttpTokens: required`, `HttpPutResponseHopLimit: 1`), GCP metadata headers, and scoped workload identities (IRSA / Workload Identity Federation).
- **Least-Privilege IAM**: Flag wildcard actions (`iam:*`, `s3:*`, `*:*`), overly broad trust policies, cross-account assume-role gaps, and long-lived static access keys.
- **Storage & Network Exposure**: Verify S3/GCS/Blob buckets enforce public-access blocks, encryption at rest, TLS-only transport, and private VPC endpoints for internal databases and caches (Redis, Postgres, Elasticsearch).
- **SSRF Egress Controls**: Verify any outbound HTTP fetcher validates DNS resolution against private/link-local/loopback CIDR deny-lists (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`) after resolution and disables unsafe redirects.
