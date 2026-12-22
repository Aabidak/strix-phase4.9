---
name: advanced_attack_surface_and_asset_inventory
description: Authorized passive and low-noise attack surface mapping, asset inventory, technology fingerprinting, DNS/TLS hygiene, and shadow-API discovery
---

# Advanced Authorized Attack Surface Mapping & Asset Inventory

Build a complete, accurate inventory of authorized in-scope assets, exposed services, shadow endpoints, and configuration hygiene before targeted defensive auditing.

## 1. Scope Discipline & Safe Discovery Rules
- Operate strictly on explicitly authorized root domains, IPs, and repositories.
- Prefer passive intelligence (Certificate Transparency logs, DNS records, OpenAPI/Swagger specs, sitemaps, `robots.txt`, `.well-known/` manifests) and low-rate HTTP probing over noisy scanning.

## 2. Asset & Endpoint Inventory Checklist
- **DNS & Domain Hygiene**: Check SPF/DKIM/DMARC records, dangling CNAMEs (CWE-350 / subdomain takeover hygiene), exposed staging/dev hosts, and wildcard DNS behavior.
- **TLS & Transport Posture**: Inspect certificate validity, SAN entries, TLS 1.2/1.3 enforcement, HSTS (`max-age`, `includeSubDomains`), and HTTP→HTTPS redirects.
- **Web & API Surface Mapping**:
  - Inventory live hosts, HTTP status codes, redirects, response headers (`Server`, `X-Powered-By`, `CSP`, `CORS`, cookie flags), and framework fingerprints.
  - Catalog documented and undocumented API routes from OpenAPI/Swagger (`/openapi.json`, `/swagger.json`, `/docs`), GraphQL endpoints, `.well-known/openid-configuration`, `security.txt`, and public client-side route tables.
  - Flag exposed operational endpoints (`/metrics`, `/actuator`, `/healthz`, `/debug`, `/admin`, `/graphql`, backup archives) for access-control verification.

## 3. Structured Inventory Output
Record every discovered host and endpoint in a normalized table: `Host / URL | Method | Auth Required | Tech / Framework | Sensitivity | Follow-Up Audit Priority`.
