---
name: lateral_movement_and_segmentation_audit
description: Assume-breach internal network segmentation, zero-trust east-west boundary, egress control, and admin-plane isolation audit
---

# Assume-Breach Lateral Movement & Segmentation Audit

Evaluate blast radius under an assume-breach model: if a single internet-facing service or developer workstation is compromised, verify which internal systems, data stores, and management planes are reachable.

## 1. East-West Segmentation & Admin-Plane Isolation
- Inspect whether web/application tiers can directly reach databases, caches (Redis/Memcached), internal queues, metrics/logging stacks, or admin control planes without authentication and network allowlisting.
- Verify production, staging, and development environments are strictly isolated at the VPC/subnet, IAM, and secret-store layers (no shared DBs, shared signing keys, or cross-env network peering).
- Confirm internal RPC/microservice APIs authenticate callers cryptographically (mTLS / SPIFFE / signed service JWTs) rather than trusting source IP or internal network placement (CWE-284).

## 2. Egress Filtering & Data-Plane Guardrails
- Check whether application servers and build runners restrict outbound egress to required destinations only, reducing SSRF and unauthorized data-egress risk.
- Verify internal management ports (SSH, RDP, database ports, Docker/Kubelet APIs, internal dashboards) are never exposed to untrusted subnets or the public internet.

## 3. Concrete Zero-Trust Remediations
- Enforce default-deny NetworkPolicies / Security Groups with explicit service-to-service allowlists.
- Require strong service authentication (mTLS or scoped OIDC) on every internal API and cache/broker.
- Separate admin/bastion access behind zero-trust identity-aware proxies with hardware MFA and full session auditing.
