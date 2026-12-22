---
name: cloud_and_kubernetes_threat_modeling
description: Cloud-native threat modeling across AWS/GCP/Azure IAM, CDN/edge-to-origin trust boundaries, VPC networking, Kubernetes clusters, CI/CD pipelines, and secret stores
---

# Cloud-Native & Kubernetes Threat Modeling

Model architectural trust boundaries and failure modes across cloud infrastructure, container orchestration, and automated delivery pipelines.

## 1. Edge, Network & Compute Boundaries
- **CDN/WAF ↔ Origin Trust**: Model direct-to-origin IP bypass, untrusted `X-Forwarded-For` / `Host` header spoofing, and CDN cache poisoning / cache deception.
- **Workload & Metadata Isolation**: Model SSRF-to-IMDS credential exposure (require IMDSv2 / Workload Identity), overly broad VM/pod IAM roles, and east-west lateral reachability to databases, caches, and internal admin services.

## 2. Kubernetes & Supply-Chain Boundaries
- **Cluster Control Plane & RBAC**: Model compromised pod → service account token → K8s API privilege escalation, overly permissive `ClusterRoleBindings`, hostPath/privileged container escapes, and missing `NetworkPolicy` isolation.
- **CI/CD & Artifact Integrity**: Model untrusted PR workflow execution, unpinned third-party Actions/base images, leaked build secrets, and unsigned container images deployed to production.

## 3. High-Leverage Cloud Mitigations
- Organization SCPs/Org Policies, least-privilege OIDC workload federation, default-deny NetworkPolicies, origin mTLS lockdown, immutable signed artifacts, and centralized CloudTrail/Audit logging.
