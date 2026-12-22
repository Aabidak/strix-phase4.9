---
name: recon_asset_and_historical_endpoint_intel
description: Intelligent asset discovery, ASN/DNS permutation, and historical endpoint/parameter pipeline using OWASP Amass v5 (OAM) + ProjectDiscovery (subfinder, chaos, alterx, uncover, dnsx, naabu, katana, asnmap) plus gau, waybackurls, paramspider, uro, and strict bug bounty scope filtering
---

# Reconnaissance Specialization: Asset Discovery & Historical Endpoint Intelligence

Perform disciplined, scope-verified reconnaissance tailored for authorized bug bounty programs. **Never assume that an asset discovered through reconnaissance is automatically in scope.**

## 1. Mandatory Pre-Recon Scope Gate
- Load the official program profile before running any active tool (`strix-bounty program show <slug>`).
- Verify authorized wildcard domains, explicit exclusions, rate limits (`max_requests_per_second`), custom headers, and automation policy.
- Pipe EVERY passive discovery list through `strix-bounty program filter-recon <slug> <file>` before active DNS resolution, port scanning, or HTTP crawling.

## 2. Passive & Infrastructure Discovery Pipeline (OWASP Amass v5 + ProjectDiscovery + ASN)
1. **ASN & Network Ownership (`amass` + `asnmap`)**: Map authorized organization names, root domains, OAM relations, and IP blocks (`amass subs -summary -dir <oam_dir>`) to verify hosting ownership and separate third-party SaaS from first-party infrastructure.
2. **Passive Subdomain Aggregation (`subfinder` + `amass enum -rigid` + `chaos`)**: Combine certificate transparency logs, OWASP Amass v5 passive OAM graph enumeration (`amass enum -rigid -nocolor -timeout 2 -dir /workspace/recon/amass_oam -d <domain>` followed by `amass subs -names -ip -nocolor -dir /workspace/recon/amass_oam -d <domain>`), passive DNS sources, and the ProjectDiscovery Chaos dataset (when `PDCP_API_KEY` is configured) into a unified candidate set.
3. **External Exposure Queries (`uncover`)**: Query authorized search engines (when configured) strictly restricted to in-scope domains/ASNs to surface overlooked staging, partner, or legacy hosts.
4. **Smart Permutation & DNS Validation (`alterx` → `dnsx`)**: Generate context-aware subdomain permutations (`qa-`, `staging-`, `api-v2-`, region prefixes) from confirmed naming patterns and resolve strictly in-scope candidates with `dnsx` (filtering wildcard DNS).
5. **Controlled Port & Service Inventory (`naabu` → `httpx`)**: Within program rate limits, identify non-standard web/API ports (`8443`, `8080`, `9000`, `3000`) on in-scope hosts and fingerprint live HTTP services, status codes, titles, technologies, and CDN/WAF edges with `httpx`.

## 3. Historical Endpoint & Parameter Intelligence Pipeline
1. **Active + Historical URL Harvesting (`katana`, `gau`, `waybackurls`)**:
   - Crawl live in-scope web apps and JS references with `katana` (respecting rate limits and exclusions).
   - Harvest archived endpoints, retired API versions (`/v1`, `/beta`, `/legacy`), and forgotten callback URLs with `gau` and `waybackurls`.
2. **Parameter Extraction & Deduplication (`paramspider`, `uro`, `gf`)**:
   - Extract parameterized URLs with `paramspider` and collapse noisy duplicates / static asset clutter with `uro`.
   - Categorize high-signal candidate parameters with `gf` / pattern filters (redirect URLs, object IDs, file paths, webhook URLs, auth tokens, debug flags) for targeted manual & specialist verification.
3. **Diffing New vs. Historical Surfaces**:
   - Flag endpoints that still return `200`/`401`/`403`/`405` on legacy routes or staging hosts (`qa-*` vs prod) as high-priority low-duplicate research targets.

## 4. Evidence & Handoff
- Save all filtered in-scope inventories to `/workspace/recon/` and record verbatim host/endpoint counts via `create_note` and `record_coverage`.
- Hand off live JS URLs to the JavaScript & Hidden API Intelligence specialist and live API endpoints to the Access-Control / API specialists.
