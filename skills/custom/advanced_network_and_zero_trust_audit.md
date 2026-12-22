---
name: advanced_network_and_zero_trust_audit
description: Defensive network segmentation, reverse proxy, load balancer, HTTP parser alignment, mTLS, and zero-trust architecture audit
---

# Advanced Network, Reverse-Proxy & Zero-Trust Architecture Audit

Audit network edges, reverse proxies (Nginx, Envoy, HAProxy, Cloudflare, ALB), service-to-service auth, and protocol boundaries for parser discrepancies and lateral-movement gaps.

## 1. Reverse-Proxy & Edge-to-Origin Alignment
- **Trusted Proxy Headers**: Verify the backend only trusts `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Real-IP` from explicitly configured trusted proxy CIDRs — never directly from untrusted clients (prevents IP-based rate-limit bypass, SSRF/host-header reset link poisoning, and audit-log spoofing).
- **Path Normalization & Routing Consistency**: Audit URL routing rules between edge proxies and application frameworks (`/admin` vs `/ADMIN`, trailing slashes, dot-segments, encoded slashes `%2f`) to prevent ACL mismatches (CWE-436).
- **HTTP Request Smuggling / Desync Hardening**: Confirm strict RFC-compliant HTTP/1.1 & HTTP/2 handling across front-end/back-end hops (rejecting ambiguous `Content-Length` + `Transfer-Encoding`, normalizing HTTP/2→HTTP/1.1 downgrades, disabling unsafe hop-by-hop header forwarding).

## 2. Zero-Trust & Service-to-Service Security
- Verify internal microservices authenticate callers via **mTLS** or short-lived signed service tokens (SPIFFE/SPIRE, OIDC JWTs) rather than trusting flat internal network IPs alone.
- Audit firewall/security-group rules and egress policies: verify management ports (SSH, RDP, Docker API, Kubernetes API, admin panels, DB ports) are restricted to VPN/bastion/private CIDRs.
- Confirm outbound egress filtering blocks unnecessary internet access and internal metadata/RFC1918 ranges from web-facing workloads.
