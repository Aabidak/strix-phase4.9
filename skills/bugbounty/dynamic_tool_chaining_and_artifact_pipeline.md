---
name: dynamic_tool_chaining_and_artifact_pipeline
description: Heavy-duty 74-tool Kali & ProjectDiscovery pipeline powered by 4 pre-installed sandbox accelerators (strix-recon-pipeline, strix-js-intel, strix-posture-audit, strix-gap-audit) with target-adaptive routing and WAF-aware throttling
---

# Heavy-Duty 74-Tool Kali Pipeline & Sandbox Accelerators

Automate mechanical discovery upfront in Stage A–B using the 4 pre-installed accelerators so Wave 1+ specialist subagents dedicate 90% of their turns to deep auth, multi-tenant authorization, business logic, and API verification.

## 1. Five Pre-Installed Sandbox Accelerators (`/usr/local/bin/`)
1. `strix-recon-pipeline <domain_or_url> /workspace/recon` — Parallel `subfinder`/`assetfinder`/`findomain`/`amass`, `dnsx`, `dig` (TXT/MX/CAA/DMARC), `cdncheck`, `httpx`, `tlsx`, automatic **SPA Soft-200 Canary baselining (`04_canary_baselines.json`)**, `katana`/`gau`/`waybackurls` (`uro`), `.js.map` checks → `00_INTEL_SUMMARY.md`.
2. `strix-js-intel /workspace/recon <target_url>` — Downloads JS bundles, auto-unpacks verified `.js.map` sourcemaps to `/workspace/sourcemap-src/`, extracts REST/GraphQL/WS/cloud URLs, DOM sinks, role/tenant flags & auto-filters public client keys → `07_js_intelligence.md` + `07_api_endpoints.txt`.
3. `strix-posture-audit /workspace/recon` — Audits HSTS/CSP/headers, cookie flags & safe CORS across all live hosts → `08_posture_audit.md`. Also provides `strix-posture-audit --diff <candidate_url>` for automated **Gate 1 + Gate 2 Canary Soft-200 FP rejection**.
4. `strix-api-audit --spec <openapi_url_or_file>` (audits OpenAPI/Swagger schemas for unauthenticated routes & sensitive DTO fields → `10_api_schema_audit.md`) and `strix-api-audit --jwt <token>` (offline JWT defensive hygiene check).
5. `strix-gap-audit /workspace/recon` — Reconciles live hosts, Canary/posture coverage, unpacked sourcemaps, and high-value routes → `09_ZERO_GAP_AUDIT.md`.

## 2. Full Verified Enterprise Sandbox Tool Inventory (86+ Tools + 9 Python Libs)
- **Recon / DNS / ASN / TLS:** `subfinder`, `amass`, `assetfinder`, `findomain`, `alterx`, `dnsx`, `massdns`, `dnsrecon`, `fierce`, `dig`, `whois`, `mtr`, `ipcalc`, `cdncheck`, `asnmap`, `mapcidr`, `httpx`, `httprobe`, `tlsx`, `testssl`, `sslscan`, `sslyze`, `whatweb`, `wafw00f`, `ssh-audit`
- **Ports / Protocols / Services / API:** `naabu`, `nmap`, `rustscan`, `masscan`, `tshark`, `socat`, `nc`, `grpcurl`, `nghttp`, `http` (`httpie`), `redis-cli`, `psql`, `mysql`, `smbclient`, `ldapsearch`
- **Crawl / Fuzz / Params:** `katana`, `gospider`, `hakrawler`, `gau`, `waybackurls`, `uro`, `anew`, `qsreplace`, `unfurl`, `ffuf`, `feroxbuster`, `gobuster`, `dirsearch`, `wfuzz`, `arjun`, `paramspider` + `/usr/share/seclists/`
- **Audit / SBOM / CVE / SAST / Hardening:** `nuclei`, `nikto`, `wpscan`, `dalfox`, `xsstrike`, `sqlmap`, `commix`, `jwt_tool`, `interactsh-client`, `caido-cli`, headless browser, `syft` (SBOM), `grype` (CVE/SCA), `trivy`, `opengrep`, `bandit`, `pip-audit`, `gitleaks`, `trufflehog`, `checksec`, `lynis`, `exiftool`, `pdfinfo`, `jq`, `yq`, `rg`, `fd`, `python3` (`httpx`, `aiohttp`, `bs4`, `pyjwt`, `cryptography`, `dnspython`, `pyyaml`, `websockets`, `lxml`), `node`

## 3. Target-Adaptive Routing & WAF-Safe Execution
- **Read Shared Artifacts First:** Every subagent reads `00_INTEL_SUMMARY.md`, `04_canary_baselines.json`, `07_js_intelligence.md`, `08_posture_audit.md`, and `list_notes` before sending requests.
- **Activate Only Applicable Stacks:** Run `wpscan` only if CMS detected; run `redis-cli`/`psql`/`mysql`/`smbclient`/`ldapsearch` only on discovered open ports; run `exiftool` on upload/media handlers; mark inapplicable branches `skipped` with proof.
- **Rate-Adaptive Execution:** Inspect `02_dns_and_cdn.txt` & `wafw00f` first; if WAF/CDN or `429` appears, drop concurrency (`-t 10`, `-rate 15`) and target high-signal routes rather than noisy floods.
- **Cross-Tool Triangulation:** Never report raw `nuclei`/`nikto`/`sqlmap`/`dalfox`/`ffuf` output without live manual reproduction and `strix-posture-audit --diff`.
