---
name: external_perimeter_exposure_audit
description: Defensive external attack-surface and perimeter hygiene assessment covering shadow assets, subdomain takeover risks, DNS/email posture, and exposed dev/admin interfaces
---

# External Perimeter & Attack-Surface Exposure Audit

Perform authorized external perimeter inventory to identify forgotten, misconfigured, or over-exposed internet-facing assets before adversaries do.

## 1. Asset & Subdomain Hygiene
- Inventory all authorized domains, subdomains, IP ranges, TLS certificates (CT logs), and cloud edge endpoints.
- Identify shadow IT, unmaintained staging/dev/qa environments (`dev.*`, `staging.*`, `test.*`, `old.*`), and origin IPs accidentally reachable directly behind Cloudflare/CDNs (origin-bypass risk).
- Check CNAME/NS records for dangling references pointing to unclaimed third-party SaaS/cloud providers (subdomain takeover risk, CWE-284 / CWE-350).

## 2. Exposed Services & Email/DNS Security Posture
- Verify unnecessary administrative interfaces, CI/CD portals, Grafana/Kibana/Prometheus dashboards, Swagger/OpenAPI docs, and version-control metadata (`.git`, `.env`, backups) are not publicly exposed.
- Audit domain email authentication posture (`SPF`, `DKIM`, `DMARC` policy enforcement `p=quarantine`/`p=reject`) and DNSSEC / CAA certificate issuance restrictions.

## 3. Concrete Perimeter Hardening
- Lock origin web servers strictly to CDN/edge IP ranges + authenticated origin pulls (mTLS).
- Decommission stale subdomains/CNAMEs and gate non-production environments behind VPN or zero-trust SSO access (e.g., Cloudflare Access / IAP).
- Enforce `DMARC` reporting & rejection plus `CAA` DNS records limiting authorized CAs.
