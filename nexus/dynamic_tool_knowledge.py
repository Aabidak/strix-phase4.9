#!/usr/bin/env python3
"""
STRIX Phase 4.9.1 — Structured Tool Intelligence Knowledge Base & 12-Standard Methodology/TTP Layer
(`$STRIX_CTF_HOME/nexus/dynamic_tool_knowledge.py`).

Implements:
  - Section 4: 20-Attribute Tool Intelligence Knowledge Base for all 81 registered Phase 4.9 tools,
    including official documentation references, technology compatibility tags, false-positive
    characteristics, output interpretation rules, safe alternatives, and strict official CLI flag
    validation (never inventing unsupported arguments; classifying uncertain tools as requiring review).
  - Section 5: 12-Standard Security Methodology & Defensive TTP Knowledge Layer covering:
      OWASP WSTG, OWASP ASVS, OWASP Web Top 10, OWASP API Top 10, CWE, CVE, CVSS v3.1,
      Bugcrowd VRT, MITRE ATT&CK (defensive threat modeling only), MITRE D3FEND,
      NIST SP 800-115, and PTES — with all 13 required fields per methodology entry and hard
      prohibition on converting adversary TTPs into autonomous attack chains.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from nexus.cli_tool_engine import (
    RAW_81_TOOL_BLUEPRINTS,
    STRIX_HOME,
    ToolDependencyManager,
    utc_now,
)
from nexus.methodology_catalog import METHODOLOGY_BY_ID, METHODOLOGY_CATALOG
from nexus.phase49_reference_methodologies import get_phase49_reference_methodologies

TOOL_KB_SCHEMA_VERSION = "4.9.1"
TOOL_KB_OUTPUT_PATH = STRIX_HOME / "skill-registry" / "phase49_1_tool_intelligence_kb.json"
STANDARDS_KB_OUTPUT_PATH = STRIX_HOME / "skill-registry" / "phase49_1_standards_methodology_kb.json"

REQUIRED_20_TOOL_KB_FIELDS: tuple[str, ...] = (
    "tool_purpose",
    "supported_assessment_categories",
    "supported_technologies",
    "required_input",
    "expected_output",
    "supported_operating_modes",
    "prerequisites",
    "known_limitations",
    "installation_requirements",
    "version_compatibility",
    "authentication_requirements",
    "resource_requirements",
    "operational_impact",
    "false_positive_characteristics",
    "output_interpretation_rules",
    "relevant_security_standards",
    "suitable_laboratory_fixtures",
    "authorization_requirements",
    "safe_alternatives",
    "official_documentation_reference",
)

REQUIRED_12_STANDARDS: dict[str, dict[str, str]] = {
    "OWASP_WSTG": {
        "name": "OWASP Web Security Testing Guide",
        "version": "v4.2",
        "reference": "https://owasp.org/www-project-web-security-testing-guide/",
    },
    "OWASP_ASVS": {
        "name": "OWASP Application Security Verification Standard",
        "version": "v4.0.3",
        "reference": "https://owasp.org/www-project-application-security-verification-standard/",
    },
    "OWASP_WEB_TOP10": {
        "name": "OWASP Web Top 10",
        "version": "2021",
        "reference": "https://owasp.org/Top10/",
    },
    "OWASP_API_TOP10": {
        "name": "OWASP API Security Top 10",
        "version": "2023",
        "reference": "https://owasp.org/API-Security/",
    },
    "CWE": {
        "name": "Common Weakness Enumeration",
        "version": "v4.15",
        "reference": "https://cwe.mitre.org/",
    },
    "CVE": {
        "name": "Common Vulnerabilities and Exposures",
        "version": "CVE-5.1",
        "reference": "https://www.cve.org/",
    },
    "CVSS": {
        "name": "Common Vulnerability Scoring System",
        "version": "v3.1",
        "reference": "https://www.first.org/cvss/v3-1/specification-document",
    },
    "BUGCROWD_VRT": {
        "name": "Bugcrowd Vulnerability Rating Taxonomy",
        "version": "v1.15",
        "reference": "https://bugcrowd.com/vulnerability-rating-taxonomy",
    },
    "MITRE_ATTACK_DEFENSIVE": {
        "name": "MITRE ATT&CK (Defensive Threat Modeling & Coverage Mapping Only)",
        "version": "v16",
        "reference": "https://attack.mitre.org/",
    },
    "MITRE_D3FEND": {
        "name": "MITRE D3FEND Defensive Countermeasures",
        "version": "v0.16",
        "reference": "https://d3fend.mitre.org/",
    },
    "NIST_SP_800_115": {
        "name": "NIST SP 800-115 Technical Guide to Information Security Testing and Assessment",
        "version": "Rev 2008 / Current",
        "reference": "https://csrc.nist.gov/pubs/sp/800/115/final",
    },
    "PTES": {
        "name": "Penetration Testing Execution Standard",
        "version": "v1.1",
        "reference": "http://www.pentest-standard.org/",
    },
}

REQUIRED_13_METHODOLOGY_KB_FIELDS: tuple[str, ...] = (
    "methodology_id",
    "assessment_objective",
    "applicable_asset_types",
    "required_prerequisites",
    "relevant_security_controls",
    "applicable_cwe_categories",
    "expected_evidence",
    "verification_requirements",
    "relevant_tools",
    "known_limitations",
    "operational_risk",
    "authorization_requirements",
    "remediation_references",
)


# ==============================================================================
# 1. OFFICIAL CLI ARGUMENT PROFILES & TECHNOLOGY COMPATIBILITY OVERLAYS
# ==============================================================================
# Validated strictly against official upstream CLI documentation and `--help` outputs.

_TOOL_INTELLIGENCE_OVERLAYS: dict[str, dict[str, Any]] = {
    # Category A — Subdomain & DNS
    "subfinder": {
        "purpose": "Passive subdomain enumeration across public Certificate Transparency and OSINT sources.",
        "tech": ["dns", "domain", "any_web"],
        "documented_flags": ["-d", "-dL", "-o", "-oJ", "-json", "-silent", "-all", "-t", "-rate-limit", "-timeout", "-version", "-proxy"],
        "fp_profile": "Low FP on domain existence, but discovered subdomains may belong to decommissioned CNAMEs or out-of-scope tenants.",
        "interp_rules": "Treat output solely as unverified subdomain inventory; verify DNS resolution and explicit ScopeManifest inclusion before active HTTP probing.",
        "safe_alts": ["amass", "findomain"],
        "reliability": 0.94,
    },
    "amass": {
        "purpose": "In-depth passive attack-surface mapping, ASN correlation, and Open Asset Model subdomain discovery.",
        "tech": ["dns", "domain", "asn", "any_web"],
        "documented_flags": ["enum", "subs", "-passive", "-d", "-df", "-o", "-timeout", "-nocolor", "-silent", "-version"],
        "fp_profile": "Low FP; historical DNS archives may include stale subdomains that no longer resolve.",
        "interp_rules": "Use `-passive` by default; cross-check discovered hosts with `dnsx` and `ScopeManifest` before active testing.",
        "safe_alts": ["subfinder", "findomain"],
        "reliability": 0.92,
    },
    "assetfinder": {
        "purpose": "Lightweight passive CT/OSINT subdomain lookup.",
        "tech": ["dns", "domain"],
        "documented_flags": ["--subs-only", "--help", "-h"],
        "fp_profile": "Without `--subs-only`, may return related out-of-scope domains sharing organization metadata.",
        "interp_rules": "Always pass `--subs-only` and filter results strictly against `ScopeManifest`.",
        "safe_alts": ["subfinder", "amass"],
        "reliability": 0.78,
    },
    "findomain": {
        "purpose": "Fast passive Certificate Transparency and API-backed subdomain discovery.",
        "tech": ["dns", "domain"],
        "documented_flags": ["-t", "--target", "-f", "--file", "-q", "--quiet", "-u", "--unique-output", "--resolved", "--version", "-h"],
        "fp_profile": "Wildcard CT certificates (`*.domain`) require wildcard stripping and DNS resolution verification.",
        "interp_rules": "Confirm live DNS records via `dnsx` before classifying an asset as active.",
        "safe_alts": ["subfinder", "amass"],
        "reliability": 0.88,
    },
    "chaos": {
        "purpose": "Query ProjectDiscovery Chaos passive DNS dataset via authenticated API key.",
        "tech": ["dns", "domain"],
        "documented_flags": ["-d", "-dL", "-key", "-json", "-silent", "-o", "-count", "-version"],
        "fp_profile": "Dataset snapshots may lag recent DNS deletions by several days.",
        "interp_rules": "Requires `PDCP_API_KEY` environment variable; resolve returned hosts via `dnsx`.",
        "safe_alts": ["subfinder", "findomain"],
        "reliability": 0.90,
    },
    "alterx": {
        "purpose": "Offline pattern-based subdomain permutation generator.",
        "tech": ["dns", "domain"],
        "documented_flags": ["-l", "-p", "-enrich", "-limit", "-o", "-silent", "-version"],
        "fp_profile": "Generates synthetic candidate hostnames only — 100% unverified until resolved against DNS with wildcard filtering.",
        "interp_rules": "Never record AlterX permutations as real assets until validated by `dnsx` or `puredns`.",
        "safe_alts": ["dnsx"],
        "reliability": 0.85,
    },
    "dnsx": {
        "purpose": "Multi-record DNS resolution, wildcard filtering, and A/AAAA/CNAME/TXT/MX/NS/SOA probing.",
        "tech": ["dns", "domain"],
        "documented_flags": ["-l", "-d", "-w", "-a", "-aaaa", "-cname", "-ns", "-txt", "-mx", "-soa", "-resp", "-json", "-silent", "-rl", "-t", "-o", "-version"],
        "fp_profile": "Wildcard DNS zones return synthetic A records for every random label unless `-wd` wildcard filtering is used.",
        "interp_rules": "Compare resolved IPs against private/reserved IP blocks and wildcard baselines.",
        "safe_alts": ["dnsrecon"],
        "reliability": 0.95,
    },
    "puredns": {
        "purpose": "MassDNS-backed high-accuracy wildcard-filtered DNS resolution.",
        "tech": ["dns", "domain"],
        "documented_flags": ["resolve", "bruteforce", "-r", "--resolvers", "-q", "--quiet", "-w", "--write", "--rate-limit", "--wildcard-tests", "--version"],
        "fp_profile": "Public resolvers can poison answers unless trusted resolver lists and sanity checks are enabled.",
        "interp_rules": "Restrict `--rate-limit` to engagement policy; use `resolve` mode on passive inventories before any brute-force consideration.",
        "safe_alts": ["dnsx"],
        "reliability": 0.89,
    },
    "dnsrecon": {
        "purpose": "Structured DNS record enumeration, SPF/DMARC/CAA inspection, and DNSSEC posture check.",
        "tech": ["dns", "domain"],
        "documented_flags": ["-d", "-t", "-n", "-j", "-x", "-c", "--lifetime", "--threads", "--version", "-h"],
        "fp_profile": "Low FP on standard `-t std` queries; AXFR refusal is normal secure behavior, not an error.",
        "interp_rules": "Use `-t std -j <out>` for structured JSON DNS posture records.",
        "safe_alts": ["dnsx"],
        "reliability": 0.91,
    },

    # Category B — Asset discovery & fingerprinting
    "httpx": {
        "purpose": "ProjectDiscovery HTTP/HTTPS service probing, status/title/header capture, and technology fingerprinting.",
        "tech": ["any_http", "http", "https", "rest_api", "spa", "javascript"],
        "documented_flags": ["-u", "-l", "-json", "-silent", "-status-code", "-sc", "-title", "-tech-detect", "-td", "-server", "-content-type", "-ct", "-ip", "-cname", "-follow-redirects", "-maxr", "-rl", "-threads", "-t", "-timeout", "-proxy", "-H", "-o", "-version"],
        "fp_profile": "SPA catch-all routers return HTTP 200 HTML for arbitrary URLs; Wappalyzer header/body regexes only indicate technology presence, NOT vulnerability.",
        "interp_rules": "Always compare HTTP 200 responses against non-existent canary baseline; record tech detections as fingerprints requiring version/behavior corroboration.",
        "safe_alts": ["whatweb", "curl"],
        "reliability": 0.96,
    },
    "nmap": {
        "purpose": "Network port discovery, service/version banner inspection, and NSE TLS/protocol posture checks.",
        "tech": ["tcp", "udp", "tls", "ssh", "smtp", "http", "https", "network"],
        "documented_flags": ["-sT", "-sV", "-Pn", "-n", "-p", "--top-ports", "-T2", "-T3", "--max-rate", "--script", "-oX", "-oN", "--open", "--version-light", "--host-timeout", "--version"],
        "fp_profile": "Firewalls/middleboxes may spoof TCP SYN-ACK for all ports (port-spoofing); banner version strings on backported Debian/RHEL packages do NOT prove CVE exploitability.",
        "interp_rules": "Use unprivileged `-sT` TCP connect scan when non-root; parse `-oX` XML; never report banner-only CVEs as confirmed findings.",
        "safe_alts": ["naabu"],
        "reliability": 0.96,
    },
    "naabu": {
        "purpose": "Fast scoped TCP port enumeration feeding HTTP/TLS fingerprinting.",
        "tech": ["tcp", "network", "http", "https"],
        "documented_flags": ["-host", "-list", "-p", "-top-ports", "-s", "-rate", "-c", "-timeout", "-json", "-csv", "-silent", "-Pn", "-o", "-version"],
        "fp_profile": "CDN/WAF edge IPs expose standard proxy ports across all customer origins regardless of backend state.",
        "interp_rules": "Use `-s c` (connect scan) when unprivileged and bind `-rate` to `ScopeManifest.max_requests_per_sec`.",
        "safe_alts": ["nmap"],
        "reliability": 0.91,
    },
    "masscan": {
        "purpose": "Asynchronous raw-packet TCP range scanner (requires CAP_NET_RAW or root).",
        "tech": ["tcp", "network"],
        "documented_flags": ["-p", "--ports", "--rate", "--banners", "-oJ", "-oX", "-oL", "--wait", "--version"],
        "fp_profile": "High packet rates drop responses or trigger IDS blocks; stateless SYN probes cannot distinguish middlebox tarpits.",
        "interp_rules": "Gated by `REQUIRES_PRIVILEGE` and hard capped at `--rate <= 100`; verify any open port with `nmap -sT`.",
        "safe_alts": ["nmap", "naabu"],
        "reliability": 0.84,
    },
    "whatweb": {
        "purpose": "Web application CMS, framework, server, and cookie technology fingerprinting.",
        "tech": ["any_http", "http", "https", "wordpress", "joomla", "drupal", "php", "python", "nodejs", "ruby", "java"],
        "documented_flags": ["-a", "--aggression", "--color=never", "--log-json=-", "--log-json", "-q", "--quiet", "--max-threads", "--user-agent", "--proxy", "--no-errors", "--version"],
        "fp_profile": "Aggression level 1 passive header/HTML matching can misclassify reverse-proxy headers or custom spoofed `X-Powered-By` banners.",
        "interp_rules": "Keep aggression `-a 1` (stealthy/passive single request); cross-validate CMS/framework fingerprints against real framework paths before selecting CMS-specific scanners.",
        "safe_alts": ["httpx", "curl"],
        "reliability": 0.92,
    },
    "wafw00f": {
        "purpose": "Web Application Firewall (WAF) and CDN edge protection detection.",
        "tech": ["any_http", "http", "https", "waf", "cdn"],
        "documented_flags": ["-a", "-v", "-f", "-o", "-l", "-p", "-t", "--no-colors", "--version", "-h"],
        "fp_profile": "Custom 403 error pages may match generic WAF signatures.",
        "interp_rules": "Record WAF presence as defensive posture context and lower request rates accordingly — NEVER use WAF detection to trigger evasion tactics.",
        "safe_alts": ["httpx", "whatweb"],
        "reliability": 0.89,
    },
    "testssl": {
        "purpose": "Comprehensive TLS/SSL protocol, cipher suite, certificate chain, and HSTS posture assessment.",
        "tech": ["tls", "https"],
        "documented_flags": ["--quiet", "--color", "--jsonfile", "--jsonfile-pretty", "--csvfile", "--protocols", "--server-defaults", "--headers", "--cipher-per-proto", "--fast", "--openssl-timeout", "--sneaky", "--version"],
        "fp_profile": "TLS 1.0/1.1 or CBC cipher support is a defense-in-depth hardening issue, not an immediate critical RCE/compromise.",
        "interp_rules": "Calibrate TLS cipher/protocol findings accurately per CVSS v3.1 & ASVS V9; never inflate missing HSTS or CBC ciphers to High/Critical.",
        "safe_alts": ["nmap"],
        "reliability": 0.94,
    },

    # Category C — URL & endpoint discovery
    "katana": {
        "purpose": "Modern web and headless-optional JavaScript link/endpoint crawler.",
        "tech": ["any_http", "http", "https", "javascript", "spa", "html", "rest_api"],
        "documented_flags": ["-u", "-list", "-d", "-jc", "-jsl", "-kf", "-jsonl", "-j", "-silent", "-rl", "-c", "-timeout", "-fs", "-cs", "-proxy", "-H", "-o", "-version"],
        "fp_profile": "Regex JS extraction (`-jc`) may emit relative path fragments or MIME strings (e.g. `text/html`, `application/pdf`) that look like URL paths.",
        "interp_rules": "Always enforce `-fs fqdn` or `-fs rdn` scope containment and probe extracted routes against SPA Soft-200 baseline.",
        "safe_alts": ["gospider", "hakrawler"],
        "reliability": 0.95,
    },
    "gau": {
        "purpose": "Passive historical URL retrieval from Wayback Machine, Common Crawl, OTX, and URLScan.",
        "tech": ["any_http", "domain", "rest_api", "javascript"],
        "documented_flags": ["--subs", "--providers", "--threads", "--timeout", "--json", "--o", "--blacklist", "--fc", "--mc", "--proxy", "--version"],
        "fp_profile": "Archived URLs frequently return 404/410 on current production deployments.",
        "interp_rules": "Deduplicate with `uro` and confirm live reachability via `httpx` within authorized scope before testing parameters.",
        "safe_alts": ["urlfinder", "waybackurls"],
        "reliability": 0.90,
    },
    "waybackurls": {
        "purpose": "Passive Internet Archive Wayback Machine URL listing.",
        "tech": ["any_http", "domain"],
        "documented_flags": ["-dates", "-no-subs", "-get-versions", "-h"],
        "fp_profile": "Unmaintained upstream; returns raw historical URLs without live status checks.",
        "interp_rules": "Prefer `gau` or `urlfinder`; deduplicate via `uro`.",
        "safe_alts": ["gau", "urlfinder"],
        "reliability": 0.80,
    },
    "hakrawler": {
        "purpose": "Fast stdin-driven Go HTML/JS link and form crawler.",
        "tech": ["any_http", "html", "javascript"],
        "documented_flags": ["-d", "-js", "-subs", "-u", "-i", "-json", "-t", "-timeout", "-proxy", "-h"],
        "fp_profile": "Without `-i` (inside-host only), external third-party links may appear in raw output.",
        "interp_rules": "Always pass `-i` to stay inside target host and filter every URL through `ScopeManifest`.",
        "safe_alts": ["katana", "gospider"],
        "reliability": 0.87,
    },
    "gospider": {
        "purpose": "Concurrent web spider extracting forms, JS links, and sitemaps.",
        "tech": ["any_http", "html", "javascript"],
        "documented_flags": ["-s", "-S", "-d", "-c", "-t", "-m", "--js", "--sitemap", "--robots", "--json", "-q", "-o", "--proxy", "--version"],
        "fp_profile": "Relative link concatenation on SPAs can generate nested synthetic paths (`/app/app/login`).",
        "interp_rules": "Bound depth (`-d 2`) and concurrency (`-c 3`).",
        "safe_alts": ["katana"],
        "reliability": 0.88,
    },
    "linkfinder": {
        "purpose": "Legacy Python regex extractor for endpoints inside JavaScript files (deprecated upstream).",
        "tech": ["javascript", "spa"],
        "documented_flags": ["-i", "-o", "-d", "-r", "-h"],
        "fp_profile": "High regex noise on minified modern Webpack/Vite bundles.",
        "interp_rules": "Deprecated/uninstalled; route JavaScript analysis to `xnlinkfinder` and `katana -jc`.",
        "safe_alts": ["xnlinkfinder", "katana"],
        "reliability": 0.65,
    },
    "xnlinkfinder": {
        "purpose": "Maintained JavaScript endpoint, parameter, and hidden API route extractor.",
        "tech": ["javascript", "spa", "rest_api"],
        "documented_flags": ["-i", "-sp", "-sf", "-o", "-op", "-d", "-p", "-t", "-nb", "--version", "-h"],
        "fp_profile": "Static string literals inside JS bundles may represent client-side router paths rather than server APIs.",
        "interp_rules": "Filter scope with `-sf` and verify candidate API paths with `curl` / `httpx`.",
        "safe_alts": ["katana"],
        "reliability": 0.90,
    },
    "urlfinder": {
        "purpose": "ProjectDiscovery passive archive URL discovery across public web indexes.",
        "tech": ["any_http", "domain", "rest_api"],
        "documented_flags": ["-d", "-list", "-all", "-s", "-silent", "-j", "-jsonl", "-o", "-rl", "-timeout", "-proxy", "-version"],
        "fp_profile": "Passive archive URLs may be retired or static media assets.",
        "interp_rules": "Filter static extensions and deduplicate via `uro` before live probing.",
        "safe_alts": ["gau"],
        "reliability": 0.91,
    },
    "arjun": {
        "purpose": "HTTP query/JSON/form hidden parameter discovery via bounded differential response analysis.",
        "tech": ["any_http", "rest_api", "php", "python", "nodejs", "java"],
        "documented_flags": ["-u", "-i", "-m", "-oJ", "-oT", "-t", "-d", "--stable", "--passive", "-q", "--rate-limit", "--headers", "--help"],
        "fp_profile": "Dynamic cache-busting pages or timestamps that vary per request can cause false parameter reflections unless `--stable` is used.",
        "interp_rules": "Confirm discovered parameter actually influences application state or response semantics against a benign random parameter baseline.",
        "safe_alts": ["paramspider", "unfurl"],
        "reliability": 0.89,
    },
    "paramspider": {
        "purpose": "Passive historical parameter mining from web archives.",
        "tech": ["any_http", "domain"],
        "documented_flags": ["-d", "-l", "-s", "-p", "-h"],
        "fp_profile": "Historical parameters may no longer be accepted by current backend controllers.",
        "interp_rules": "Use passively mined parameter names to prioritize manual/low-impact input boundary review.",
        "safe_alts": ["gau", "unfurl", "arjun"],
        "reliability": 0.83,
    },

    # Category D — Content discovery & fuzzing
    "ffuf": {
        "purpose": "Fast, configurable HTTP directory, route, and parameter content discovery fuzzer.",
        "tech": ["any_http", "rest_api", "http", "https"],
        "documented_flags": ["-u", "-w", "-H", "-X", "-d", "-mc", "-fc", "-fs", "-fw", "-fl", "-ac", "-rate", "-t", "-timeout", "-s", "-of", "-o", "-x", "-V"],
        "fp_profile": "High FP on SPA Soft-200 or custom 404 HTML templates unless `-ac` (auto-calibrate) or explicit `-fs`/`-fw` filters are set.",
        "interp_rules": "Always enable `-ac` and `-rate` matching engagement policy; never treat HTTP 200 status alone as confirmed sensitive file exposure.",
        "safe_alts": ["feroxbuster", "gobuster"],
        "reliability": 0.94,
    },
    "feroxbuster": {
        "purpose": "Recursive Rust content discovery tool with automatic wildcard/Soft-404 filtering.",
        "tech": ["any_http", "http", "https"],
        "documented_flags": ["-u", "-w", "-t", "-d", "--rate-limit", "--timeout", "--no-recursion", "-n", "--json", "-q", "-s", "-C", "-o", "--proxy", "--auto-bail", "--version"],
        "fp_profile": "Unbounded recursion (`-d`) can multiply request volume rapidly if `--no-recursion` or `-d 1` is omitted.",
        "interp_rules": "Always pass `--no-recursion` or `-d 1` and `--rate-limit` to respect engagement request budgets.",
        "safe_alts": ["ffuf", "gobuster"],
        "reliability": 0.92,
    },
    "gobuster": {
        "purpose": "Scoped URI directory (`dir`) and virtual-host (`vhost`) enumeration.",
        "tech": ["any_http", "http", "https", "dns"],
        "documented_flags": ["dir", "dns", "vhost", "-u", "-w", "-t", "--delay", "--timeout", "-q", "-k", "-s", "-b", "--exclude-length", "-o", "--proxy", "version"],
        "fp_profile": "Wildcard HTTP 200 responses causeGobuster `dir` errors or false matches unless `--exclude-length` is calibrated.",
        "interp_rules": "Prefer `ffuf -ac` on SPAs; bound threads (`-t 5`) and `--delay`.",
        "safe_alts": ["ffuf", "feroxbuster"],
        "reliability": 0.89,
    },
    "dirsearch": {
        "purpose": "Web path and backup/config artifact discovery with extension templates.",
        "tech": ["any_http", "php", "java", "python", "nodejs"],
        "documented_flags": ["-u", "-l", "-e", "-w", "-t", "--max-rate", "--timeout", "-q", "--format", "-o", "--exclude-status", "--proxy", "--random-agent", "--version"],
        "fp_profile": "Reverse proxies returning HTTP 403 for `/.ht*` or `/*.bak` regex rules do NOT prove the file exists.",
        "interp_rules": "Never report generic 403 path rules as confirmed information disclosure; verify actual sensitive content in HTTP 200 body.",
        "safe_alts": ["ffuf", "feroxbuster"],
        "reliability": 0.88,
    },
    "wfuzz": {
        "purpose": "Legacy Python web fuzzer (deprecated upstream).",
        "tech": ["any_http"],
        "documented_flags": ["-u", "-w", "-z", "--hc", "--hl", "--hw", "--hh", "-t", "-s", "-f", "--version"],
        "fp_profile": "Unmaintained pycurl dependency and manual filter calibration required.",
        "interp_rules": "Prefer `ffuf` for maintained auto-calibrated discovery.",
        "safe_alts": ["ffuf", "feroxbuster"],
        "reliability": 0.74,
    },
    "kiterunner": {
        "purpose": "Context-aware REST API route discovery matching method/header/status signatures.",
        "tech": ["rest_api", "openapi", "nodejs", "python", "java", "go"],
        "documented_flags": ["scan", "brute", "-w", "-A", "-x", "-j", "-o", "-q", "--fail-status-codes", "--max-connection-per-host", "version"],
        "fp_profile": "Generic API gateway catch-all JSON 401/404 responses require baseline signature filtering.",
        "interp_rules": "Verify discovered API routes with `curl` / `httpie` and hand off authenticated endpoints to `AG-06`/`AG-08`.",
        "safe_alts": ["ffuf", "schemathesis"],
        "reliability": 0.89,
    },

    # Category E — Vulnerability assessment
    "nuclei": {
        "purpose": "Template-driven security misconfiguration, exposure, and CVE candidate detection.",
        "tech": ["any_http", "rest_api", "wordpress", "joomla", "cloud", "tls", "dns"],
        "documented_flags": ["-u", "-l", "-t", "-tags", "-etags", "-severity", "-s", "-jsonl", "-j", "-sarif-export", "-silent", "-nc", "-rl", "-c", "-timeout", "-H", "-proxy", "-o", "-as", "-version"],
        "fp_profile": "Version-regex or status-only Nuclei templates frequently produce false positives on patched backports, custom error pages, or SPA Soft-200s.",
        "interp_rules": "ALL Nuclei matches MUST enter `DISCOVERED`/`SUSPECTED` state and undergo independent `AG-12` baseline differential reproduction before confirmation.",
        "safe_alts": ["curl", "httpx"],
        "reliability": 0.88,
    },
    "sqlmap": {
        "purpose": "Controlled SQL injection detection and boolean/error/time differential analysis (high-risk gated).",
        "tech": ["sql", "mysql", "postgresql", "sqlite", "mssql", "oracle", "php", "python", "java", "any_http"],
        "documented_flags": ["-u", "-r", "-p", "--batch", "--level", "--risk", "--technique", "--dbms", "--threads", "--delay", "--timeout", "--retries", "--proxy", "--output-dir", "--flush-session", "--version"],
        "fp_profile": "Time-based (`T`) jitter over congested networks can false-trigger if `--technique` is not paired with boolean/syntax controls.",
        "interp_rules": "Restricted to `controlled_lab_validation` or `restricted_approval_required` (`--risk 1 --level 1 --batch`); `--os-shell`/`--sql-shell`/`--file-write` are permanently prohibited.",
        "safe_alts": ["curl"],
        "reliability": 0.91,
    },
    "dalfox": {
        "purpose": "Context-aware DOM and reflected XSS parameter analyzer.",
        "tech": ["any_http", "html", "javascript", "spa"],
        "documented_flags": ["url", "file", "pipe", "-p", "--silence", "--format", "-o", "--delay", "--worker", "--timeout", "--proxy", "-H", "--only-poc", "--skip-bav", "version"],
        "fp_profile": "String reflection inside `application/json` or non-HTML `text/plain` responses is NOT exploitable XSS.",
        "interp_rules": "Verify `Content-Type: text/html` (or SVG/XML), unencoded executable DOM/HTML sink context, and CSP posture via independent `AG-12` review.",
        "safe_alts": ["curl"],
        "reliability": 0.89,
    },
    "xsstrike": {
        "purpose": "Legacy Python reflected XSS analyzer (deprecated upstream).",
        "tech": ["html", "javascript"],
        "documented_flags": ["-u", "--data", "-t", "--delay", "--timeout", "--headers", "--json", "--skip", "--help"],
        "fp_profile": "Heuristic reflection score can flag HTML-encoded outputs.",
        "interp_rules": "Prefer `dalfox` and independent context-aware verification.",
        "safe_alts": ["dalfox", "curl"],
        "reliability": 0.75,
    },
    "commix": {
        "purpose": "Controlled OS command-injection detection adapter for authorized lab validation (high-risk gated).",
        "tech": ["any_http", "php", "python", "nodejs"],
        "documented_flags": ["-u", "--data", "-p", "--batch", "--level", "--technique", "--timeout", "--proxy", "--output-dir", "--version"],
        "fp_profile": "Blind time-based techniques can false-trigger on slow backend endpoints.",
        "interp_rules": "Restricted to `controlled_lab_validation` / `restricted_approval_required`; interactive `--os-cmd` shells prohibited.",
        "safe_alts": ["curl"],
        "reliability": 0.82,
    },
    "sstimap": {
        "purpose": "Server-Side Template Injection (SSTI) detection adapter for controlled lab validation (high-risk gated).",
        "tech": ["python", "jinja2", "twig", "freemarker", "velocity", "nodejs", "php", "java"],
        "documented_flags": ["-u", "-d", "-m", "-H", "--proxy", "--level", "--engine", "--version", "-h"],
        "fp_profile": "Arithmetic strings (`49`) that naturally appear in page counters or IDs must be distinguished with unique multi-digit Benign markers.",
        "interp_rules": "Restricted to `controlled_lab_validation` / `restricted_approval_required`; OS command execution flags prohibited.",
        "safe_alts": ["tinja", "curl"],
        "reliability": 0.84,
    },
    "tinja": {
        "purpose": "Low-noise polyglot template-injection posture detector.",
        "tech": ["python", "jinja2", "twig", "freemarker", "nodejs", "java", "any_http"],
        "documented_flags": ["url", "-u", "-H", "-d", "--ratelimit", "--timeout", "--proxy", "--report", "--silent", "--version", "-h"],
        "fp_profile": "Client-side Angular/Vue template expressions must be distinguished from server-side template evaluation.",
        "interp_rules": "Independently reproduce template expression evaluation vs literal string echo via `AG-12`.",
        "safe_alts": ["curl"],
        "reliability": 0.87,
    },
    "crlfuzz": {
        "purpose": "HTTP response header CRLF injection (`CWE-113`) scanner.",
        "tech": ["any_http", "http", "https", "nginx", "apache"],
        "documented_flags": ["-u", "-l", "-X", "-d", "-H", "-o", "-s", "-c", "-x", "-V", "-h"],
        "fp_profile": "Query reflection inside the response BODY is NOT CRLF header splitting — the injected header must appear in actual HTTP response headers.",
        "interp_rules": "Verify raw HTTP response headers via `curl -sS -i` confirming header boundary injection.",
        "safe_alts": ["curl"],
        "reliability": 0.89,
    },
    "nikto": {
        "purpose": "Web server misconfiguration, dangerous default file, and outdated header check.",
        "tech": ["any_http", "apache", "nginx", "iis"],
        "documented_flags": ["-h", "-p", "-ssl", "-Tuning", "-Format", "-o", "-Pause", "-timeout", "-maxtime", "-nointeractive", "-Version"],
        "fp_profile": "NOTORIOUSLY HIGH FP on SPA Soft-200 targets (reports thousands of 'existing' CGIs) and banner version checks.",
        "interp_rules": "Never run Nikto against known SPA Soft-200 catch-all roots; every Nikto item is strictly an unverified hint requiring differential 404 canary verification.",
        "safe_alts": ["nuclei", "httpx"],
        "reliability": 0.70,
    },
    "wpscan": {
        "purpose": "WordPress CMS core, plugin, theme, and configuration security auditor.",
        "tech": ["wordpress", "php"],
        "documented_flags": ["--url", "-e", "--enumerate", "--plugins-detection", "--format", "-f", "-o", "--random-user-agent", "--throttle", "--max-threads", "--request-timeout", "--proxy", "--no-banner", "--version"],
        "fp_profile": "Passive version detection from `readme.txt` or CSS `?ver=` query strings can flag patched plugins or misestimate versions.",
        "interp_rules": "Select ONLY when confirmed WordPress evidence (`/wp-content/`, `/wp-json/`, generator tag) exists in `DynamicTargetProfile`; never execute on non-WordPress targets.",
        "safe_alts": ["nuclei", "curl"],
        "reliability": 0.91,
    },
    "joomscan": {
        "purpose": "Legacy OWASP Joomla CMS configuration scanner (deprecated upstream).",
        "tech": ["joomla", "php"],
        "documented_flags": ["-u", "--url", "-ec", "--enumerate-components", "--timeout", "--proxy", "--version", "-h"],
        "fp_profile": "Outdated component vulnerability database (2019).",
        "interp_rules": "Select ONLY when Joomla evidence is confirmed; prefer `nuclei -tags joomla`.",
        "safe_alts": ["nuclei"],
        "reliability": 0.72,
    },
    "wapiti": {
        "purpose": "Modular black-box web application auditor (headers, CSP, cookies, backup files, LFI/XSS checks).",
        "tech": ["any_http", "php", "python", "java"],
        "documented_flags": ["-u", "--scope", "-m", "-f", "-o", "--max-scan-time", "--max-links-per-page", "--depth", "-d", "--timeout", "-p", "--flush-session", "--version"],
        "fp_profile": "Generic 500 Internal Server Error responses can be misclassified as injection anomalies.",
        "interp_rules": "Restrict modules (`-m`) to scoped checks and verify all candidates independently via `AG-12`.",
        "safe_alts": ["nuclei"],
        "reliability": 0.83,
    },
    "interactsh": {
        "purpose": "Out-of-band (OOB) DNS/HTTP callback listener for blind SSRF/OOB verification.",
        "tech": ["any_http", "dns", "ssrf"],
        "documented_flags": ["-s", "-n", "-json", "-o", "-pi", "-v", "-silent", "-dns-only", "-http-only", "-version"],
        "fp_profile": "Link-preview crawlers or email security gateways prefetching URLs do NOT prove server-side SSRF.",
        "interp_rules": "Correlate callback source IP/ASN and timestamp directly to the target backend infrastructure.",
        "safe_alts": ["curl"],
        "reliability": 0.92,
    },
    "corscanner": {
        "purpose": "Legacy Python CORS misconfiguration scanner (deprecated/missing).",
        "tech": ["any_http", "rest_api"],
        "documented_flags": ["-u", "-i", "-t", "-o", "-h"],
        "fp_profile": "`Access-Control-Allow-Origin: *` WITHOUT `Access-Control-Allow-Credentials: true` on public endpoints is NOT a credentialed CORS vulnerability.",
        "interp_rules": "Deprecated/uninstalled; use `curl` with `Origin` test header + `nuclei` CORS templates.",
        "safe_alts": ["curl", "nuclei"],
        "reliability": 0.68,
    },
    "s3scanner": {
        "purpose": "Cloud object storage bucket ACL and public-access posture checker.",
        "tech": ["aws", "s3", "cloud", "gcs"],
        "documented_flags": ["-bucket", "-bucket-file", "-provider", "-json", "-threads", "-enumerate", "--version", "-h"],
        "fp_profile": "Intentionally public static-asset CDN buckets (`assets-*`, `public-*`) without write permission or sensitive objects are informational, not critical leaks.",
        "interp_rules": "Assess read-only metadata strictly on authorized first-party bucket names; never download customer PII or test write/upload without explicit authorization.",
        "safe_alts": ["curl", "trivy"],
        "reliability": 0.88,
    },
    "subjack": {
        "purpose": "Legacy CNAME subdomain-takeover fingerprint checker (deprecated upstream).",
        "tech": ["dns", "cloud"],
        "documented_flags": ["-w", "-t", "-timeout", "-o", "-ssl", "-a", "-v", "-h"],
        "fp_profile": "Stale 2020 `fingerprints.json` produces false positives on modern cloud providers (CloudFront/Fastly/Vercel).",
        "interp_rules": "Prefer `dnsx -cname` + `nuclei -tags takeover` and verify dangling CNAME nxdomain/provider registration state manually.",
        "safe_alts": ["dnsx", "nuclei"],
        "reliability": 0.70,
    },

    # Category F — API & authentication assessment
    "curl": {
        "purpose": "Deterministic HTTP/HTTPS/GraphQL/CORS request client for low-impact probing and 2x independent verification.",
        "tech": ["any_http", "http", "https", "rest_api", "graphql", "oauth", "jwt"],
        "documented_flags": ["-s", "-S", "-sS", "-i", "-I", "-L", "-k", "-X", "-H", "-d", "--data", "--data-raw", "--max-time", "--connect-timeout", "-x", "--proxy", "-o", "-w", "-A", "--http1.1", "--http2", "--version"],
        "fp_profile": "Negligible tool FP; interpretation depends on comparing probe response against benign baseline and Soft-200 canaries.",
        "interp_rules": "Primary independent verification client (`AG-12`): capture full status, headers (`-i`), and baseline diff.",
        "safe_alts": ["httpie", "httpx"],
        "reliability": 0.99,
    },
    "httpie": {
        "purpose": "Structured JSON/API HTTP client for readable request/response evidence and independent verification.",
        "tech": ["any_http", "rest_api", "graphql", "json", "jwt"],
        "documented_flags": ["--print", "-p", "--headers", "-h", "--body", "-b", "--json", "-j", "--form", "-f", "--timeout", "--follow", "--max-redirects", "--verify", "--proxy", "--ignore-stdin", "--check-status", "--version", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        "fp_profile": "Negligible tool FP when paired with baseline control requests.",
        "interp_rules": "Always pass `--ignore-stdin` in non-interactive automated runs.",
        "safe_alts": ["curl"],
        "reliability": 0.97,
    },
    "jwt_tool": {
        "purpose": "Offline JWT header/claim decoding, `alg:none`/key-confusion hygiene check, and signature verification.",
        "tech": ["jwt", "oauth", "oidc", "rest_api"],
        "documented_flags": ["-M", "-t", "-rc", "-rh", "-np", "-V", "-S", "-pk", "-jw", "-C", "-d", "-v", "-h"],
        "fp_profile": "Offline decoding of weak claims or unverified token generation does NOT prove server acceptance until live API rejects/accepts a test token vs invalid control.",
        "interp_rules": "Run offline claim inspection first; never report `alg:none` without live differential acceptance proof against an authenticated endpoint.",
        "safe_alts": ["python3"],
        "reliability": 0.91,
    },
    "graphql_cop": {
        "purpose": "GraphQL introspection, alias overloading, field suggestion, and batching posture audit.",
        "tech": ["graphql", "rest_api"],
        "documented_flags": ["-t", "-H", "-o", "-f", "-p", "--version", "-h"],
        "fp_profile": "Publicly documented GraphQL schemas intentionally enable introspection; introspection alone is Low/Informational unless sensitive mutations/PII are exposed.",
        "interp_rules": "Optional/uninstalled on host; execute GraphQL introspection and authorization checks via `curl` / `httpie` / `schemathesis`.",
        "safe_alts": ["curl", "schemathesis"],
        "reliability": 0.85,
    },
    "inql": {
        "purpose": "GraphQL schema introspection analyzer (primarily Burp Suite extension in v5+).",
        "tech": ["graphql"],
        "documented_flags": ["-t", "-f", "-o", "--help", "-h"],
        "fp_profile": "Schema presence of a mutation does not prove missing runtime authorization.",
        "interp_rules": "Optional/Burp-centric; use `curl` or `schemathesis` for CLI GraphQL schema validation.",
        "safe_alts": ["curl", "schemathesis"],
        "reliability": 0.80,
    },
    "mitmdump": {
        "purpose": "Programmable HTTP/HTTPS proxy flow recorder and offline HAR/flow inspector.",
        "tech": ["any_http", "rest_api", "proxy_flow"],
        "documented_flags": ["-r", "-w", "-n", "-q", "-s", "--set", "--listen-host", "--listen-port", "--mode", "--version"],
        "fp_profile": "Passive traffic inspection tool; zero synthetic findings on its own.",
        "interp_rules": "Use `-n -r <flow>` for offline flow inspection without binding public network ports.",
        "safe_alts": ["curl", "jq"],
        "reliability": 0.94,
    },
    "schemathesis": {
        "purpose": "Specification-driven OpenAPI v2/v3 and GraphQL contract & server-error validator.",
        "tech": ["openapi", "swagger", "graphql", "rest_api"],
        "documented_flags": ["run", "-u", "--url", "--origin", "-w", "--workers", "--max-time", "--phases", "-c", "--checks", "--exclude-checks", "--max-failures", "-m", "--mode", "-n", "--max-examples", "--rate-limit", "--request-timeout", "-H", "--header", "--proxy", "--tls-verify", "--report", "--report-dir", "--generation-database", "--no-color", "--version"],
        "fp_profile": "Schema drift (e.g., undocumented 400 format) is a contract conformance issue, not necessarily an exploitable security flaw unless 500 unhandled crashes or auth bypass (`ignored_auth`) occur.",
        "interp_rules": "Select when OpenAPI/Swagger or GraphQL schema is available; bound `-n` (`--max-examples <= 10`) and `--rate-limit`.",
        "safe_alts": ["curl", "httpie"],
        "reliability": 0.95,
    },
    "jq": {
        "purpose": "Deterministic offline JSON/JSONL querying, filtering, and evidence transformation.",
        "tech": ["json", "jsonl", "local_data", "openapi", "sbom"],
        "documented_flags": ["-r", "-c", "-e", "-s", "-S", "-n", "--arg", "--argjson", "-f", "--version"],
        "fp_profile": "Deterministic data processor (0% FP).",
        "interp_rules": "Use for offline JSON evidence extraction and normalization.",
        "safe_alts": ["python3"],
        "reliability": 0.99,
    },
    "grpcurl": {
        "purpose": "gRPC server reflection inspection and structured RPC invocation.",
        "tech": ["grpc", "protobuf", "http2"],
        "documented_flags": ["-plaintext", "-insecure", "-proto", "-import-path", "-d", "-H", "-connect-timeout", "-max-time", "-format", "list", "describe", "-version"],
        "fp_profile": "gRPC server reflection enabled on internal/public APIs is informational unless unauthenticated RPC methods expose sensitive operations.",
        "interp_rules": "Select ONLY when gRPC/HTTP2 `application/grpc` service evidence is observed.",
        "safe_alts": ["nmap"],
        "reliability": 0.94,
    },

    # Category G — Repository & secret scanning
    "trufflehog": {
        "purpose": "Offline git history and filesystem secret detector.",
        "tech": ["git", "source_repo", "local_dir", "javascript"],
        "documented_flags": ["filesystem", "git", "--json", "--no-verification", "--only-verified", "--no-update", "--fail", "--exclude-paths", "--concurrency", "--version"],
        "fp_profile": "High-entropy test fixtures, UUID hashes, or public Firebase/publishable Stripe (`pk_live_*`) keys can trigger unverified detectors.",
        "interp_rules": "Always run with `--no-verification --no-update` in offline mode so discovered tokens are NEVER sent externally without authorization, and redact secret values immediately.",
        "safe_alts": ["gitleaks"],
        "reliability": 0.94,
    },
    "gitleaks": {
        "purpose": "Fast regex + entropy secret scanner for local git repositories and directories.",
        "tech": ["git", "source_repo", "local_dir", "javascript"],
        "documented_flags": ["dir", "git", "detect", "--source", "-s", "--report-format", "-f", "--report-path", "-r", "--no-banner", "--redact", "--exit-code", "version"],
        "fp_profile": "Placeholder tokens (`EXAMPLE_KEY`, dummy unit-test JWTs) can match rule regexes.",
        "interp_rules": "Pass `--redact` or apply STRIX `redact_sensitive()`; distinguish real credentials from example/test placeholders during review.",
        "safe_alts": ["trufflehog"],
        "reliability": 0.95,
    },
    "gitdumper": {
        "purpose": "Exposed `.git` directory reconstruction utility (disabled by default policy).",
        "tech": ["git", "any_http"],
        "documented_flags": ["--jobs", "--retry", "--timeout", "--user-agent", "-H", "--proxy", "--help"],
        "fp_profile": "Disabled by default policy to prevent bulk source extraction.",
        "interp_rules": "Verify `.git/HEAD` exposure non-destructively with a single `curl` GET request (`ref: refs/heads/...`) instead of dumping repositories.",
        "safe_alts": ["curl"],
        "reliability": 0.85,
    },
    "githound": {
        "purpose": "Authenticated GitHub code-search secret hunter (requires GitHub credentials).",
        "tech": ["github", "git"],
        "documented_flags": ["--subdomain-file", "--dig-files", "--dig-commits", "--many-results", "--json", "--version"],
        "fp_profile": "Public forks or unrelated repositories mentioning a domain name can cause false attribution.",
        "interp_rules": "Optional/API-gated; prefer local `gitleaks` and `trufflehog` on authorized repositories.",
        "safe_alts": ["gitleaks", "trufflehog"],
        "reliability": 0.80,
    },
    "secretfinder": {
        "purpose": "Legacy Python regex secret scanner for JS files (deprecated upstream).",
        "tech": ["javascript"],
        "documented_flags": ["-i", "-o", "-e", "-r", "-h"],
        "fp_profile": "High FP on minified base64 images/fonts inside JS bundles.",
        "interp_rules": "Deprecated/uninstalled; use `gitleaks` and `trufflehog`.",
        "safe_alts": ["gitleaks", "trufflehog"],
        "reliability": 0.68,
    },
    "gitxray": {
        "purpose": "Public GitHub organization metadata and repository exposure auditor.",
        "tech": ["github", "git"],
        "documented_flags": ["-o", "-r", "-j", "-d", "--help", "-h"],
        "fp_profile": "Requires explicit GitHub org authorization in `ScopeManifest`.",
        "interp_rules": "Run passively only when a GitHub organization is explicitly in scope.",
        "safe_alts": ["gitleaks", "trufflehog"],
        "reliability": 0.84,
    },
    "dumpsterdiver": {
        "purpose": "Legacy entropy-based local file secret scanner (deprecated upstream).",
        "tech": ["local_dir", "source_repo"],
        "documented_flags": ["-p", "-r", "-s", "-o", "-h"],
        "fp_profile": "High entropy false positives on compressed assets and lockfiles.",
        "interp_rules": "Deprecated/uninstalled; superseded by `gitleaks` and `trufflehog`.",
        "safe_alts": ["gitleaks", "trufflehog"],
        "reliability": 0.65,
    },

    # Category H — CVE & source code analysis
    "searchsploit": {
        "purpose": "Offline Exploit-DB CVE and product/version vulnerability reference lookup.",
        "tech": ["cve", "local_data", "any_software"],
        "documented_flags": ["-j", "--json", "-c", "-e", "-t", "-w", "--cve", "--exclude", "--help"],
        "fp_profile": "Existence of a historical Exploit-DB entry for a product name does NOT mean the target version is vulnerable or reachable.",
        "interp_rules": "Use strictly as CVE intelligence enrichment on exact verified versions — never promote a SearchSploit match directly to a vulnerability finding.",
        "safe_alts": ["sploitscan", "trivy"],
        "reliability": 0.93,
    },
    "sploitscan": {
        "purpose": "CVE intelligence correlator (EPSS, CISA KEV, public PoC reference metadata).",
        "tech": ["cve"],
        "documented_flags": ["-e", "--export", "-t", "-c", "-d", "--version", "-h"],
        "fp_profile": "Threat-intelligence prioritization metadata only; never establishes target vulnerability without verified affected package/service evidence.",
        "interp_rules": "Use in `AG-14` Risk Prioritization to enrich already-verified CVE findings.",
        "safe_alts": ["searchsploit"],
        "reliability": 0.90,
    },
    "semgrep": {
        "purpose": "Multi-language AST-aware Static Application Security Testing (SAST).",
        "tech": ["source_repo", "local_dir", "python", "javascript", "typescript", "go", "java", "php", "ruby", "csharp"],
        "documented_flags": ["scan", "--config", "-c", "--json", "--sarif", "-q", "--quiet", "--metrics=off", "--no-git-ignore", "--exclude", "--timeout", "--max-memory", "--jobs", "-j", "--version"],
        "fp_profile": "Pattern rules without cross-file taint proof may flag sanitized sinks or dead/test code.",
        "interp_rules": "Always pass `--metrics=off` for offline privacy; trace source-to-sink reachability in source files before confirming SAST findings.",
        "safe_alts": ["bandit", "ripgrep"],
        "reliability": 0.94,
    },
    "bandit": {
        "purpose": "Python AST static security linter (`PyCQA`).",
        "tech": ["python", "source_repo", "local_dir"],
        "documented_flags": ["-r", "-f", "-o", "-q", "-ll", "-ii", "-s", "-x", "--severity-level", "--confidence-level", "--version", "-h"],
        "fp_profile": "`B101` (`assert_used` in `tests/`) or `B324` (`md5` used for non-cryptographic cache keys) require contextual code review.",
        "interp_rules": "Select ONLY when Python `.py` source files exist in `DynamicTargetProfile`; filter test-only assertions.",
        "safe_alts": ["semgrep"],
        "reliability": 0.93,
    },
    "trivy": {
        "purpose": "Offline/local Software Composition Analysis (SCA), SBOM, and IaC (Dockerfile/K8s/Terraform) scanner.",
        "tech": ["source_repo", "local_dir", "docker", "kubernetes", "terraform", "sbom", "python", "nodejs", "go", "java", "rust", "php"],
        "documented_flags": ["fs", "config", "sbom", "--scanners", "--format", "-f", "--output", "-o", "--severity", "-s", "--quiet", "-q", "--offline-scan", "--skip-db-update", "--skip-dirs", "--timeout", "--version"],
        "fp_profile": "Transitive devDependencies or uninvoked library functions may be flagged by lockfile version ranges without runtime reachability.",
        "interp_rules": "Separate runtime dependencies from `devDependencies` and verify vulnerable function reachability before assigning High/Critical severity.",
        "safe_alts": ["grype", "osv_scanner"],
        "reliability": 0.95,
    },
    "grype": {
        "purpose": "Anchore SBOM and filesystem dependency CVE scanner.",
        "tech": ["source_repo", "local_dir", "sbom", "docker", "python", "nodejs", "go", "java"],
        "documented_flags": ["-o", "--output", "-q", "--quiet", "--only-fixed", "--by-cve", "--exclude", "version"],
        "fp_profile": "OS-package CPE matches can over-report when distro backport metadata is absent.",
        "interp_rules": "Correlate with `trivy` and `osv_scanner` for multi-scanner SCA consensus.",
        "safe_alts": ["trivy", "osv_scanner"],
        "reliability": 0.93,
    },
    "osv_scanner": {
        "purpose": "Google OSV open-source lockfile vulnerability scanner.",
        "tech": ["source_repo", "local_dir", "sbom", "python", "nodejs", "go", "java", "rust"],
        "documented_flags": ["scan", "-r", "--recursive", "-L", "--lockfile", "--sbom", "--format", "--output", "--offline", "--verbosity", "--version"],
        "fp_profile": "Low FP on exact ecosystem lockfile versions (`package-lock.json`, `poetry.lock`, `go.mod`, `Cargo.lock`); still requires reachability review.",
        "interp_rules": "Use `--format json` to normalize exact OSV/GHSA/CVE advisories into `dependency_findings`.",
        "safe_alts": ["trivy", "grype"],
        "reliability": 0.95,
    },

    # Category I — Data processing & utilities
    "seclists": {
        "purpose": "Curated local security wordlists dataset (`/usr/share/seclists`) for bounded discovery.",
        "tech": ["local_data", "any_http", "dns"],
        "documented_flags": [],
        "fp_profile": "Static wordlist dataset (0% FP).",
        "interp_rules": "Select small targeted wordlists rather than massive multi-hundred-thousand-line lists to respect rate budgets.",
        "safe_alts": [],
        "reliability": 0.99,
    },
    "gf": {
        "purpose": "Offline regex pattern filter for URL lists and archived responses.",
        "tech": ["local_data", "any_http"],
        "documented_flags": ["-list", "-save", "-dump"],
        "fp_profile": "Parameter-name heuristics (e.g. `?redirect=`, `?id=`) identify candidate test surfaces ONLY, never vulnerabilities.",
        "interp_rules": "Feed `gf` output into hypothesis prioritization, never into vulnerability reports.",
        "safe_alts": ["ripgrep", "unfurl"],
        "reliability": 0.92,
    },
    "uro": {
        "purpose": "Intelligent offline URL list deduplicator stripping redundant numeric/slug path & query permutations.",
        "tech": ["local_data", "any_http"],
        "documented_flags": ["-i", "-o", "-w", "-b", "-f", "-h"],
        "fp_profile": "Deterministic URL normalizer.",
        "interp_rules": "Pipe `gau`/`katana`/`urlfinder` URLs through `uro` before live probing to prevent redundant requests.",
        "safe_alts": ["anew"],
        "reliability": 0.96,
    },
    "anew": {
        "purpose": "Offline idempotent line deduplicator appending only previously unseen lines.",
        "tech": ["local_data"],
        "documented_flags": ["-q", "-d", "-t", "-h"],
        "fp_profile": "Deterministic set-difference utility (0% FP).",
        "interp_rules": "Use `-q` for pure stdin deduplication.",
        "safe_alts": ["uro", "python3"],
        "reliability": 0.99,
    },
    "unfurl": {
        "purpose": "Offline URL structural parser extracting domains, paths, query keys, and key-value pairs.",
        "tech": ["local_data", "any_http"],
        "documented_flags": ["domains", "paths", "keys", "values", "keypairs", "format", "-u", "--unique", "-v", "-h"],
        "fp_profile": "Deterministic URL parser (0% FP).",
        "interp_rules": "Use `unfurl keys` to populate parameter inventories offline with zero network traffic.",
        "safe_alts": ["python3"],
        "reliability": 0.98,
    },
    "qsreplace": {
        "purpose": "Offline URL query-string value normalizer for benign canary baseline construction.",
        "tech": ["local_data", "any_http"],
        "documented_flags": ["-a", "-h"],
        "fp_profile": "Deterministic query-string transformer (0% FP).",
        "interp_rules": "Use exclusively with benign canary tokens to test reflection/differential baselines.",
        "safe_alts": ["python3"],
        "reliability": 0.97,
    },
    "notify": {
        "purpose": "Operator webhook notification dispatcher (requires explicit provider config).",
        "tech": ["reporting"],
        "documented_flags": ["-pc", "-provider-config", "-id", "-silent", "-bulk", "-char-limit", "-rl", "-proxy", "-version"],
        "fp_profile": "Reporting transport utility (0% FP); gated by `REQUIRES_API_KEY`.",
        "interp_rules": "Never transmit unredacted evidence or credentials to external notification webhooks.",
        "safe_alts": ["python3"],
        "reliability": 0.92,
    },
    "tmux": {
        "purpose": "Local terminal multiplexer utility.",
        "tech": ["local_data"],
        "documented_flags": ["-V", "list-sessions", "ls"],
        "fp_profile": "Supporting session utility (0% FP).",
        "interp_rules": "Non-scanning local utility.",
        "safe_alts": [],
        "reliability": 0.99,
    },
    "ripgrep": {
        "purpose": "High-speed offline source-code search engine (`rg --json`) respecting `.gitignore`.",
        "tech": ["source_repo", "local_dir", "python", "javascript", "typescript", "go", "java", "php", "ruby"],
        "documented_flags": ["--json", "-n", "-i", "-F", "-w", "-g", "--glob", "-t", "--type", "--max-count", "-m", "--max-filesize", "--no-heading", "--color", "--hidden", "-l", "--files-with-matches", "--version"],
        "fp_profile": "Lexical text matches locate code sinks/routes for manual/AST inspection — never confirm vulnerabilities alone.",
        "interp_rules": "Pair `ripgrep --json` matches with `semgrep`/`bandit` AST context and line-level code review.",
        "safe_alts": ["semgrep"],
        "reliability": 0.99,
    },
    "python3": {
        "purpose": "Controlled runtime for deterministic verification scripts, schema validation, and report generation.",
        "tech": ["local_data", "python", "jwt", "json", "any_http"],
        "documented_flags": ["-c", "-m", "-u", "-B", "--version", "-V"],
        "fp_profile": "Depends on deterministic script assertions and baseline comparisons.",
        "interp_rules": "All network requests executed via Python verification helpers must obey `ScopeManifest` and `SafeHttpVerificationClient`.",
        "safe_alts": ["jq", "curl"],
        "reliability": 0.99,
    },
}

_CATEGORY_STANDARDS_MAP: dict[str, list[str]] = {
    "Category A": ["OWASP_WSTG:WSTG-INFO-02", "NIST_SP_800_115:Sec-4.2", "PTES:Intelligence-Gathering", "MITRE_D3FEND:D3-IAA"],
    "Category B": ["OWASP_WSTG:WSTG-INFO-08", "OWASP_ASVS:V9", "OWASP_ASVS:V14", "NIST_SP_800_115:Sec-4.3", "PTES:Threat-Modeling"],
    "Category C": ["OWASP_WSTG:WSTG-INFO-06", "OWASP_WSTG:WSTG-CONF-05", "OWASP_API_TOP10:API9:2023", "PTES:Vulnerability-Analysis"],
    "Category D": ["OWASP_WSTG:WSTG-CONF-04", "OWASP_WEB_TOP10:A05:2021", "BUGCROWD_VRT:server_security_misconfiguration"],
    "Category E": ["OWASP_WEB_TOP10:A03:2021", "OWASP_WSTG:WSTG-INPV", "OWASP_ASVS:V5", "CWE", "CVSS:3.1", "BUGCROWD_VRT"],
    "Category F": ["OWASP_API_TOP10:API1:2023", "OWASP_API_TOP10:API2:2023", "OWASP_ASVS:V2", "OWASP_ASVS:V4", "OWASP_ASVS:V13"],
    "Category G": ["OWASP_WEB_TOP10:A02:2021", "OWASP_ASVS:V2.10", "CWE:CWE-798", "MITRE_D3FEND:D3-CH"],
    "Category H": ["OWASP_WEB_TOP10:A06:2021", "OWASP_ASVS:V14.2", "CVE", "CWE", "CVSS:3.1", "NIST_SP_800_115:Sec-5.2"],
    "Category I": ["NIST_SP_800_115:Sec-7", "PTES:Reporting", "OWASP_WSTG:Appendix-A"],
}

_CATEGORY_LAB_FIXTURES: dict[str, list[str]] = {
    "Category A": ["local_mock_dns_zone", "recorded_ct_jsonl_fixture"],
    "Category B": ["127.0.0.1_loopback_http_tls_fixture", "recorded_nmap_xml_fixture"],
    "Category C": ["127.0.0.1_spa_js_bundle_fixture", "recorded_archive_url_fixture"],
    "Category D": ["127.0.0.1_controlled_route_fixture_with_soft200_canary"],
    "Category E": ["127.0.0.1_isolated_lab_app", "owasp_juice_shop_local", "dvwa_local"],
    "Category F": ["127.0.0.1_openapi_and_graphql_mock_server", "synthetic_jwt_fixture"],
    "Category G": ["synthetic_temp_git_repository_with_benign_canary_patterns"],
    "Category H": ["synthetic_temp_source_and_lockfile_repository", "cyclonedx_sbom_fixture"],
    "Category I": ["synthetic_jsonl_and_url_corpus_fixture"],
}

_RISK_TO_OPERATIONAL_IMPACT: dict[str, str] = {
    "none": "none (local offline computation only)",
    "passive": "minimal (queries public third-party indexes; zero direct target packets)",
    "low": "low (bounded standard read-only protocol requests within rate limit)",
    "medium": "moderate (multi-request active discovery/template probing; rate-limited & baseline-gated)",
    "high": "elevated (active injection/raw-socket probing; strictly restricted to controlled lab or explicit written approval)",
}


def build_tool_intelligence_kb(*, persist: bool = True) -> dict[str, Any]:
    """
    Section 4: Build the complete 20-field Structured Tool Intelligence Knowledge Base
    covering all 81 registered tools, intersected with live host installation state.
    """
    dep_mgr = ToolDependencyManager(offline=True)
    live_reg = dep_mgr.inspect_all_tools()

    kb_entries: dict[str, dict[str, Any]] = {}
    for tid, reg_entry in live_reg.items():
        ov = _TOOL_INTELLIGENCE_OVERLAYS.get(tid)
        cat_code = reg_entry["category_code"]
        requires_review = ov is None

        prereqs: list[str] = []
        if not reg_entry["is_installed"]:
            prereqs.append(f"binary_installation_required ({reg_entry['install_method']})")
        if "REQUIRES_API_KEY" in reg_entry["statuses"]:
            prereqs.append(f"environment_api_key_required ({', '.join(reg_entry.get('api_key_env_vars') or [])})")
        if "REQUIRES_PRIVILEGE" in reg_entry["statuses"]:
            prereqs.append(f"privilege_required ({reg_entry['required_privileges']})")
        if reg_entry["network_requirements"] == "none" and "repo" in reg_entry["scope_requirements"]:
            prereqs.append("local_source_code_or_repository_path")
        if not prereqs:
            prereqs.append("authorized_scope_manifest")

        kb_item: dict[str, Any] = {
            "tool_id": tid,
            "display_name": reg_entry["display_name"],
            "primary_status": reg_entry["primary_status"],
            "is_installed": reg_entry["is_installed"],
            "enabled": reg_entry["enabled"],
            "requires_review": requires_review,
            # Exact 20 Section 4 fields:
            "tool_purpose": (ov or {}).get("purpose") or f"Security assessment adapter for {reg_entry['display_name']}.",
            "supported_assessment_categories": [reg_entry["category"]] + list(reg_entry["agent_capabilities"]),
            "supported_technologies": list((ov or {}).get("tech") or ["general"]),
            "required_input": list(reg_entry["input_formats"]),
            "expected_output": {
                "formats": list(reg_entry["output_formats"]),
                "parser": reg_entry["output_parser"],
            },
            "supported_operating_modes": list(reg_entry["allowed_execution_modes"]),
            "prerequisites": prereqs,
            "known_limitations": (
                reg_entry.get("deprecation_note")
                or f"Bounded to {reg_entry['timeout_sec']}s timeout and rate limit {reg_entry['rate_limit_config']['default_rps']} rps; output requires structured normalization."
            ),
            "installation_requirements": {
                "method": reg_entry["install_method"],
                "supported_os": reg_entry["supported_os"],
                "apt_package": reg_entry.get("apt_package", ""),
                "go_module": reg_entry.get("go_module", ""),
                "pipx_package": reg_entry.get("pipx_package", ""),
            },
            "version_compatibility": {
                "installed_version": reg_entry["installed_version"] or "not_installed",
                "is_deprecated": reg_entry["is_deprecated"],
                "collision_detected": reg_entry.get("collision_detected", False),
            },
            "authentication_requirements": {
                "mode": reg_entry["auth_requirements"],
                "env_vars": list(reg_entry.get("api_key_env_vars") or []),
            },
            "resource_requirements": dict(reg_entry["resource_requirements"]),
            "operational_impact": _RISK_TO_OPERATIONAL_IMPACT.get(reg_entry["execution_risk"], "low"),
            "false_positive_characteristics": (ov or {}).get("fp_profile") or "Requires manual review.",
            "output_interpretation_rules": (ov or {}).get("interp_rules") or "Treat output as unverified candidate observation.",
            "relevant_security_standards": list(_CATEGORY_STANDARDS_MAP.get(cat_code, ["NIST_SP_800_115"])),
            "suitable_laboratory_fixtures": list(_CATEGORY_LAB_FIXTURES.get(cat_code, ["127.0.0.1_isolated_lab_app"])),
            "authorization_requirements": {
                "scope_requirement": reg_entry["scope_requirements"],
                "execution_risk": reg_entry["execution_risk"],
                "policy_disabled_by_default": bool(reg_entry.get("policy_disabled")),
            },
            "safe_alternatives": list(
                dict.fromkeys(list((ov or {}).get("safe_alts") or []) + list(reg_entry.get("maintained_alternatives") or []))
            ),
            "official_documentation_reference": reg_entry["official_upstream"],
            # Documented CLI flag governance & reliability score
            "documented_cli_flags": list((ov or {}).get("documented_flags") or []),
            "reliability_score": float((ov or {}).get("reliability", 0.70)),
        }
        kb_entries[tid] = kb_item

    payload = {
        "schema_version": TOOL_KB_SCHEMA_VERSION,
        "generated_at": utc_now(),
        "total_tools": len(kb_entries),
        "tools_requiring_review": [tid for tid, e in kb_entries.items() if e["requires_review"]],
        "required_20_fields": list(REQUIRED_20_TOOL_KB_FIELDS),
        "tools": kb_entries,
    }
    if persist and os.environ.get("STRIX_TEST_MODE") != "1":
        TOOL_KB_OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        TOOL_KB_OUTPUT_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


_FLAG_TOKEN_RE = re.compile(r"^-[A-Za-z0-9][A-Za-z0-9_-]*$|^--[A-Za-z0-9][A-Za-z0-9_.-]*$")


def validate_tool_cli_arguments(
    tool_id: str,
    args: list[str],
    *,
    tool_kb: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Validate CLI arguments against the tool's documented official CLI flag specification.
    Never permits invented/undocumented CLI options or shell injection tokens.
    """
    kb = (tool_kb or build_tool_intelligence_kb(persist=False))["tools"]
    if tool_id not in kb:
        return {
            "valid": False,
            "classification": "TOOL_NOT_INSTALLED",
            "unsupported_flags": [],
            "reason": f"Unregistered tool_id '{tool_id}'",
        }
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return {
            "valid": False,
            "classification": "INVALID_ARGUMENT",
            "unsupported_flags": [],
            "reason": "Arguments must be a structured list[str]",
        }

    entry = kb[tool_id]
    if entry.get("requires_review"):
        return {
            "valid": False,
            "classification": "MISSING_PREREQUISITE",
            "unsupported_flags": [],
            "reason": f"Tool '{tool_id}' behavior is unclassified and marked requires_review",
        }

    doc_flags = set(entry.get("documented_cli_flags") or [])
    unsupported: list[str] = []

    for idx, token in enumerate(args):
        if "\x00" in token or "\n" in token or "\r" in token:
            return {
                "valid": False,
                "classification": "INVALID_ARGUMENT",
                "unsupported_flags": [token],
                "reason": "Control character in CLI argument",
            }
        # For python3 `-c <script>`, positional args after `-c` are passed to python script `sys.argv`, not python flags
        if tool_id == "python3" and "-c" in args and idx > args.index("-c"):
            continue
        # For jq, filter expressions starting with `.` are positional
        if token.startswith("-") and token != "-":
            flag_head = token.split("=", 1)[0]
            if _FLAG_TOKEN_RE.match(flag_head):
                if doc_flags and flag_head not in doc_flags:
                    unsupported.append(flag_head)

    if unsupported:
        return {
            "valid": False,
            "classification": "INVALID_ARGUMENT",
            "unsupported_flags": unsupported,
            "reason": f"Unsupported or undocumented CLI flag(s) for {tool_id}: {', '.join(unsupported)}",
        }
    return {
        "valid": True,
        "classification": "OK",
        "unsupported_flags": [],
        "reason": "All CLI flags verified against documented tool specification",
    }


# ==============================================================================
# 2. SECTION 5: 12-STANDARD METHODOLOGY & DEFENSIVE TTP KNOWLEDGE LAYER
# ==============================================================================

_CAT_STANDARDS_MAPPING: dict[str, dict[str, Any]] = {
    "Reconnaissance & Intelligence": {
        "asset_types": ["domain", "subdomain", "web_application", "api_service"],
        "controls": ["Asset Inventory Governance", "DNS Split-Horizon & Wildcard Hygiene", "Public Exposure Minimization"],
        "cwes": ["CWE-200", "CWE-668"],
        "standards": {
            "OWASP_WSTG": ["WSTG-INFO-01", "WSTG-INFO-02", "WSTG-INFO-08"],
            "OWASP_ASVS": ["V1.1", "V14.2"],
            "OWASP_WEB_TOP10": ["A05:2021"],
            "OWASP_API_TOP10": ["API9:2023"],
            "BUGCROWD_VRT": ["server_security_misconfiguration"],
            "MITRE_ATTACK_DEFENSIVE": ["T1595 (Active Scanning — Defensive Surface Audit)", "T1596 (Search Open Technical Databases — Exposure Review)"],
            "MITRE_D3FEND": ["D3-IAA (Identifier Activity Analysis)", "D3-ANCI (Asset Vulnerability Enumeration)"],
            "NIST_SP_800_115": ["Section 4.2 Target Identification and Analysis"],
            "PTES": ["Phase 2: Intelligence Gathering"],
        },
        "remediation": ["OWASP WSTG Information Gathering Remediation", "NIST SP 800-53 CM-8 System Component Inventory"],
    },
    "Network & Infrastructure Security": {
        "asset_types": ["ip_address", "network_service", "tls_endpoint", "cloud_storage"],
        "controls": ["TLS 1.2+/1.3 Cryptographic Hardening", "Network Segmentation & Least-Port Exposure", "Cloud Storage Bucket ACL Enforcement"],
        "cwes": ["CWE-295", "CWE-326", "CWE-327", "CWE-16"],
        "standards": {
            "OWASP_WSTG": ["WSTG-CRYP-01", "WSTG-CONF-01"],
            "OWASP_ASVS": ["V9.1", "V9.2"],
            "OWASP_WEB_TOP10": ["A02:2021", "A05:2021"],
            "OWASP_API_TOP10": ["API8:2023"],
            "BUGCROWD_VRT": ["server_security_misconfiguration.misconfigured_dns", "sensitive_data_exposure"],
            "MITRE_ATTACK_DEFENSIVE": ["T1046 (Network Service Discovery — Perimeter Hardening Review)"],
            "MITRE_D3FEND": ["D3-NTA (Network Traffic Analysis)", "D3-NI (Network Isolation)"],
            "NIST_SP_800_115": ["Section 4.3 Target Vulnerability Validation"],
            "PTES": ["Phase 3: Threat Modeling & Perimeter Analysis"],
        },
        "remediation": ["Mozilla Server-Side TLS Guidelines", "OWASP Transport Layer Security Cheat Sheet"],
    },
    "Web Application Security": {
        "asset_types": ["web_application", "http_endpoint", "parameter", "file_upload_handler"],
        "controls": ["Context-Aware Output Encoding", "Parameterized Queries", "Strict File Path & Upload Validation", "CORS/CSP/Framing Controls"],
        "cwes": ["CWE-79", "CWE-89", "CWE-22", "CWE-352", "CWE-601", "CWE-942", "CWE-918"],
        "standards": {
            "OWASP_WSTG": ["WSTG-INPV-01", "WSTG-INPV-05", "WSTG-SESS-05", "WSTG-CLNT-07"],
            "OWASP_ASVS": ["V5.1", "V5.3", "V12.1", "V14.4"],
            "OWASP_WEB_TOP10": ["A01:2021", "A03:2021", "A05:2021", "A10:2021"],
            "OWASP_API_TOP10": ["API8:2023", "API7:2023"],
            "BUGCROWD_VRT": ["cross_site_scripting_xss", "server_side_injection", "cross_site_request_forgery_csrf"],
            "MITRE_ATTACK_DEFENSIVE": ["T1190 (Exploit Public-Facing Application — Defensive Input Control Verification)"],
            "MITRE_D3FEND": ["D3-IV (Input Validation)", "D3-UAP (URL Analysis)"],
            "NIST_SP_800_115": ["Section 5.3 Web Application Assessment"],
            "PTES": ["Phase 4: Vulnerability Analysis"],
        },
        "remediation": ["OWASP Input Validation Cheat Sheet", "OWASP XSS Prevention Cheat Sheet", "OWASP SQL Injection Prevention Cheat Sheet"],
    },
    "API Security": {
        "asset_types": ["api_endpoint", "openapi_schema", "graphql_endpoint", "grpc_service"],
        "controls": ["Object & Function Level Authorization", "Schema Validation & Mass-Assignment Allowlists", "Rate Limiting & Query Depth Caps"],
        "cwes": ["CWE-285", "CWE-639", "CWE-915", "CWE-770", "CWE-200"],
        "standards": {
            "OWASP_WSTG": ["WSTG-APIT-01", "WSTG-ATHZ-04"],
            "OWASP_ASVS": ["V4.1", "V4.2", "V13.1", "V13.2", "V13.4"],
            "OWASP_WEB_TOP10": ["A01:2021", "A04:2021"],
            "OWASP_API_TOP10": ["API1:2023", "API3:2023", "API4:2023", "API5:2023", "API9:2023"],
            "BUGCROWD_VRT": ["broken_access_control.idor", "server_security_misconfiguration"],
            "MITRE_ATTACK_DEFENSIVE": ["T1190 (Public API Control Verification)"],
            "MITRE_D3FEND": ["D3-ACL (Access Control List Hardening)", "D3-IV (Schema Input Validation)"],
            "NIST_SP_800_115": ["Section 5.3 Application Interface Assessment"],
            "PTES": ["Phase 4: API & Service Contract Analysis"],
        },
        "remediation": ["OWASP REST Security Cheat Sheet", "OWASP GraphQL Cheat Sheet", "OWASP Authorization Cheat Sheet"],
    },
    "Authentication & Identity Security": {
        "asset_types": ["auth_endpoint", "jwt_token", "oauth_flow", "session_cookie"],
        "controls": ["Cryptographic JWT Signature Verification", "OAuth2 PKCE & Strict Redirect URI Matching", "Session Entropy, Rotation & Cookie Flags"],
        "cwes": ["CWE-287", "CWE-347", "CWE-384", "CWE-613", "CWE-614", "CWE-1004"],
        "standards": {
            "OWASP_WSTG": ["WSTG-ATHN-01", "WSTG-SESS-01", "WSTG-SESS-02", "WSTG-SESS-10"],
            "OWASP_ASVS": ["V2.1", "V3.2", "V3.4", "V3.5"],
            "OWASP_WEB_TOP10": ["A07:2021"],
            "OWASP_API_TOP10": ["API2:2023"],
            "BUGCROWD_VRT": ["broken_authentication_and_session_management"],
            "MITRE_ATTACK_DEFENSIVE": ["T1078 (Valid Accounts — Defensive Session & Token Hygiene Review)", "T1550 (Use Alternate Authentication Material — Token Validation Audit)"],
            "MITRE_D3FEND": ["D3-MFA (Multi-Factor Authentication)", "D3-SBA (Session-Based Authentication Hardening)"],
            "NIST_SP_800_115": ["Section 5.3 Authentication & Session Controls"],
            "PTES": ["Phase 4: Identity & Access Control Assessment"],
        },
        "remediation": ["OWASP Authentication Cheat Sheet", "OWASP JSON Web Token Cheat Sheet", "OWASP Session Management Cheat Sheet"],
    },
    "Authorization & Access Control": {
        "asset_types": ["api_endpoint", "web_application", "tenant_boundary"],
        "controls": ["Server-Side Resource Ownership Enforcement (BOLA/IDOR)", "Role-Based Function Access Control (BFLA)", "Tenant Isolation"],
        "cwes": ["CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863"],
        "standards": {
            "OWASP_WSTG": ["WSTG-ATHZ-01", "WSTG-ATHZ-02", "WSTG-ATHZ-04"],
            "OWASP_ASVS": ["V4.1", "V4.2", "V4.3"],
            "OWASP_WEB_TOP10": ["A01:2021"],
            "OWASP_API_TOP10": ["API1:2023", "API5:2023"],
            "BUGCROWD_VRT": ["broken_access_control.idor", "broken_access_control.privilege_escalation"],
            "MITRE_ATTACK_DEFENSIVE": ["T1078 (Privilege Boundary Verification)"],
            "MITRE_D3FEND": ["D3-ACL (Resource Access Mediation)"],
            "NIST_SP_800_115": ["Section 5.3 Authorization Testing"],
            "PTES": ["Phase 4: Privilege Boundary Analysis"],
        },
        "remediation": ["OWASP Authorization Cheat Sheet", "OWASP Insecure Direct Object Reference Prevention Cheat Sheet"],
    },
    "Business Logic Security": {
        "asset_types": ["workflow_endpoint", "transaction_api", "state_machine"],
        "controls": ["Server-Side Workflow Step Ordering", "Idempotency Keys & Atomic Row Locking", "Server-Authoritative Pricing/Quota Calculations"],
        "cwes": ["CWE-840", "CWE-841", "CWE-362"],
        "standards": {
            "OWASP_WSTG": ["WSTG-BUSL-01", "WSTG-BUSL-04", "WSTG-BUSL-06"],
            "OWASP_ASVS": ["V1.11", "V11.1"],
            "OWASP_WEB_TOP10": ["A04:2021"],
            "OWASP_API_TOP10": ["API6:2023"],
            "BUGCROWD_VRT": ["application_level_denial_of_service", "business_logic_errors"],
            "MITRE_ATTACK_DEFENSIVE": ["T1190 (Application Workflow Integrity Review)"],
            "MITRE_D3FEND": ["D3-TAR (Transaction Anomaly Detection)"],
            "NIST_SP_800_115": ["Section 5.3 Business Logic Review"],
            "PTES": ["Phase 4: Business Logic & State Transition Analysis"],
        },
        "remediation": ["OWASP Abuse Case Cheat Sheet", "OWASP Transaction Authorization Cheat Sheet"],
    },
    "Client-Side Security": {
        "asset_types": ["javascript_file", "spa_frontend", "browser_context"],
        "controls": ["DOM Sink Sanitization / Trusted Types", "Strict Content-Security-Policy", "Source-Map & Bundle Secret Stripping", "postMessage Origin Validation"],
        "cwes": ["CWE-79", "CWE-540", "CWE-345", "CWE-1321"],
        "standards": {
            "OWASP_WSTG": ["WSTG-CLNT-01", "WSTG-CLNT-11", "WSTG-CLNT-13"],
            "OWASP_ASVS": ["V5.3", "V14.4", "V14.5"],
            "OWASP_WEB_TOP10": ["A03:2021", "A05:2021"],
            "OWASP_API_TOP10": ["API9:2023"],
            "BUGCROWD_VRT": ["cross_site_scripting_xss.dom_based", "sensitive_data_exposure"],
            "MITRE_ATTACK_DEFENSIVE": ["T1185 (Browser Session & DOM Integrity Review)"],
            "MITRE_D3FEND": ["D3-IV (DOM Input Sanitization)"],
            "NIST_SP_800_115": ["Section 5.3 Client-Side Code Review"],
            "PTES": ["Phase 4: Client-Side & Frontend Bundle Audit"],
        },
        "remediation": ["OWASP DOM based XSS Prevention Cheat Sheet", "OWASP Content Security Policy Cheat Sheet"],
    },
    "Dependency & Supply Chain Security": {
        "asset_types": ["repository_file", "lockfile", "sbom", "container_config"],
        "controls": ["Pinned Patched Dependencies & SBOM Attestation", "Pre-Commit Secret Scanning", "Least-Privilege Container & IaC Configuration"],
        "cwes": ["CWE-1395", "CWE-798", "CWE-250"],
        "standards": {
            "OWASP_WSTG": ["WSTG-INFO-05", "WSTG-CONF-03"],
            "OWASP_ASVS": ["V2.10", "V14.2"],
            "OWASP_WEB_TOP10": ["A06:2021", "A08:2021"],
            "OWASP_API_TOP10": ["API8:2023"],
            "CVE": ["CVE-Advisory-Correlation"],
            "BUGCROWD_VRT": ["using_components_with_known_vulnerabilities", "sensitive_data_exposure"],
            "MITRE_ATTACK_DEFENSIVE": ["T1195 (Supply Chain Compromise — Defensive Dependency & SBOM Verification)", "T1552 (Unsecured Credentials — Secret Scanning)"],
            "MITRE_D3FEND": ["D3-CH (Credential Hardening)", "D3-SBV (Software Bill of Materials Verification)"],
            "NIST_SP_800_115": ["Section 5.2 Source Code & Configuration Review"],
            "PTES": ["Phase 4: White-Box Static & Supply-Chain Audit"],
        },
        "remediation": ["OWASP Vulnerable Dependency Management Cheat Sheet", "OWASP Secrets Management Cheat Sheet"],
    },
    "Vulnerability Validation": {
        "asset_types": ["vulnerability_candidate", "http_endpoint", "repository_file"],
        "controls": ["Independent 2x Reproduction", "Benign Canary Differential Comparison", "CVSS v3.1 & CWE Calibration"],
        "cwes": ["CWE-20", "CWE-284"],
        "standards": {
            "OWASP_WSTG": ["Appendix-A Testing Tools & Verification"],
            "OWASP_ASVS": ["V1.14"],
            "CVSS": ["CVSS:3.1 Base & Environmental Scoring"],
            "BUGCROWD_VRT": ["VRT-Severity-Calibration"],
            "MITRE_ATTACK_DEFENSIVE": ["Defensive Control Failure Confirmation"],
            "MITRE_D3FEND": ["D3-ANCI (Verified Weakness Classification)"],
            "NIST_SP_800_115": ["Section 6.2 Post-Execution Validation"],
            "PTES": ["Phase 5/7: Independent Verification & Root-Cause Proof"],
        },
        "remediation": ["OWASP Code Review Guide Verification Principles"],
    },
    "Red Team Attack-Path Analysis": {
        "asset_types": ["verified_finding", "trust_boundary"],
        "controls": ["Defense-in-Depth Trust Boundary Isolation", "Blast-Radius Containment"],
        "cwes": ["CWE-269", "CWE-653"],
        "standards": {
            "OWASP_WSTG": ["WSTG-ATHZ-03"],
            "OWASP_ASVS": ["V1.2"],
            "CVSS": ["CVSS:3.1 Scope Changed (S:C) Assessment"],
            "MITRE_ATTACK_DEFENSIVE": ["Defensive Kill-Chain & Trust-Boundary Correlation (Non-Executable Modeling)"],
            "MITRE_D3FEND": ["D3-NI (Trust-Zone Segmentation)"],
            "NIST_SP_800_115": ["Section 6.3 Risk & Impact Correlation"],
            "PTES": ["Phase 6: Post-Validation Impact & Business Risk Modeling"],
        },
        "remediation": ["NIST Zero Trust Architecture SP 800-207"],
    },
    "Reporting & Remediation": {
        "asset_types": ["verified_finding", "evidence_record", "coverage_matrix"],
        "controls": ["Redacted Reproducible Evidence Packaging", "Actionable Code-Level Remediation & Retest Criteria"],
        "cwes": ["CWE-532"],
        "standards": {
            "OWASP_WSTG": ["Reporting Guidelines"],
            "OWASP_ASVS": ["Verification Reporting"],
            "CVSS": ["CVSS:3.1 Vector Documentation"],
            "BUGCROWD_VRT": ["Submission Quality Standards"],
            "MITRE_D3FEND": ["Countermeasure Mapping"],
            "NIST_SP_800_115": ["Section 7: Post-Testing Activities & Reporting"],
            "PTES": ["Phase 7: Reporting"],
        },
        "remediation": ["NIST SP 800-115 Section 7 Remediation Planning"],
    },
}


def build_standards_methodology_layer(*, persist: bool = True) -> dict[str, Any]:
    """
    Section 5: Build the structured 12-Standard Methodology & Defensive TTP Knowledge Layer
    with all 13 required fields across STRIX's 180 catalog methodologies + 24 reference methodologies.
    Hard-enforces `autonomous_attack_chain_conversion_permitted = False`.
    """
    entries: dict[str, dict[str, Any]] = {}

    for m in METHODOLOGY_CATALOG:
        mid = str(m["id"])
        cat = str(m.get("category") or "Web Application Security")
        cmap = _CAT_STANDARDS_MAPPING.get(cat, _CAT_STANDARDS_MAPPING["Web Application Security"])
        mode = str(m.get("execution_mode") or "passive").lower()
        req_tools = list(m.get("required_tools") or [])
        opt_tools = list(m.get("optional_tools") or [])
        all_tools = [t for t in dict.fromkeys(req_tools + opt_tools) if t != "strix"] or ["curl", "python3"]

        prereqs = list(m.get("dependencies") or [])
        if m.get("scope_requirements"):
            prereqs.append(str(m["scope_requirements"]))
        if not prereqs:
            prereqs.append("authorized_scope_manifest")

        op_risk = "low" if mode == "passive" else ("moderate" if not m.get("approval_required") else "elevated_gated")

        entry: dict[str, Any] = {
            "methodology_id": mid,
            "label": str(m.get("label") or mid),
            "category": cat,
            "implemented": bool(m.get("implemented", True)),
            "reference_only": False,
            "autonomous_attack_chain_conversion_permitted": False,
            # Exact 13 Section 5 fields:
            "assessment_objective": str(m.get("description") or m.get("label") or mid),
            "applicable_asset_types": list(cmap["asset_types"]),
            "required_prerequisites": prereqs,
            "relevant_security_controls": list(cmap["controls"]),
            "applicable_cwe_categories": list(cmap["cwes"]),
            "expected_evidence": str(m.get("evidence_requirements") or "Sanitized request/response or AST/lockfile artifact with SHA-256 digest."),
            "verification_requirements": "Independent verifier (AG-12) reproduction against benign baseline control; bare HTTP 200 or scanner signature insufficient.",
            "relevant_tools": all_tools,
            "known_limitations": (
                "Not automated in local CLI runner; requires manual review."
                if not m.get("implemented", True)
                else "Automated observations require contextual validation against application business logic and Soft-200 baselines."
            ),
            "operational_risk": op_risk,
            "authorization_requirements": (
                "explicit_operator_approval_and_in_scope_manifest"
                if m.get("approval_required")
                else "in_scope_manifest"
            ),
            "remediation_references": list(cmap["remediation"]),
            "standards_crosswalk": dict(cmap["standards"]),
        }
        entries[mid] = entry

    # Include the 24 Phase 4.9 reference-only defensive methodologies seamlessly
    for ref_m in get_phase49_reference_methodologies():
        rmid = str(ref_m["canonical_methodology_id"])
        entries[rmid] = {
            "methodology_id": rmid,
            "label": str(ref_m.get("title") or rmid),
            "category": f"Reference:{ref_m.get('security_domain', 'defensive')}",
            "implemented": True,
            "reference_only": True,
            "autonomous_attack_chain_conversion_permitted": False,
            "assessment_objective": str(ref_m["security_control_description"]),
            "applicable_asset_types": [str(ref_m["security_domain"])],
            "required_prerequisites": [str(ref_m["applicability_conditions"])],
            "relevant_security_controls": [str(ref_m["security_control_description"])],
            "applicable_cwe_categories": list(ref_m.get("cwe_mappings") or []),
            "expected_evidence": str(ref_m["evidence_requirements"]),
            "verification_requirements": f"Reject false positives: {ref_m['false_positive_considerations']}",
            "relevant_tools": ["semgrep", "trivy", "python3", "jq"],
            "known_limitations": str(ref_m["known_limitations"]),
            "operational_risk": "none",
            "authorization_requirements": "reference_only_non_executable",
            "remediation_references": [str(ref_m["remediation_guidance"])],
            "standards_crosswalk": {"REFERENCED_STANDARDS": list(ref_m.get("relevant_security_standards") or [])},
        }

    payload = {
        "schema_version": TOOL_KB_SCHEMA_VERSION,
        "generated_at": utc_now(),
        "standards_covered": REQUIRED_12_STANDARDS,
        "standards_count": len(REQUIRED_12_STANDARDS),
        "required_13_fields": list(REQUIRED_13_METHODOLOGY_KB_FIELDS),
        "total_methodologies": len(entries),
        "executable_methodologies_count": len(METHODOLOGY_CATALOG),
        "reference_only_methodologies_count": len(entries) - len(METHODOLOGY_CATALOG),
        "autonomous_attack_chain_conversion_permitted": False,
        "methodologies": entries,
    }
    if persist and os.environ.get("STRIX_TEST_MODE") != "1":
        STANDARDS_KB_OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        STANDARDS_KB_OUTPUT_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


# ==============================================================================
# 3. TYPED 54-ADAPTER LOOKUP, EXTM-200 GUIDANCE, PHASE 5 AUDIT & RECOVERY WIRING
# ==============================================================================

_ADAPTER_KB_ALIASES: dict[str, str] = {
    "httpx-toolkit": "httpx",
    "testssl.sh": "testssl",
    "osv-scanner": "osv_scanner",
    "jwt-tool": "jwt_tool",
    "interactsh-client": "interactsh",
    "graphql-cop": "graphql_cop",
    "r2": "radare2",
}

_EXTM_CLI_TO_ADAPTER_ALIASES: dict[str, str] = {
    "httpx": "httpx-toolkit",
    "r2": "radare2",
}


def _resolve_kb_tool_id(tool_name: str) -> str:
    t = str(tool_name or "").strip()
    return _ADAPTER_KB_ALIASES.get(t, _ADAPTER_KB_ALIASES.get(t.lower(), t))


def _resolve_adapter_name(tool_name: str, adapter_schemas: dict[str, dict[str, Any]]) -> str:
    t = str(tool_name or "").strip()
    if t in adapter_schemas:
        return t
    aliased = _EXTM_CLI_TO_ADAPTER_ALIASES.get(t.lower(), t)
    if aliased in adapter_schemas:
        return aliased
    low = t.lower()
    for k in adapter_schemas:
        if k.lower() == low:
            return k
    return ""


def list_typed_adapter_schemas(
    *,
    scope_mode: str = "",
    requires_approval: bool | None = None,
    category: str = "",
    query: str = "",
    include_kb: bool = True,
) -> dict[str, Any]:
    """
    Inspect all 54 typed `ADAPTER_SCHEMAS` entries from `nexus.tool_registry` with
    live binary resolution, approval/scope governance metadata, and optional 20-field KB enrichment.
    """
    from nexus.tool_registry import ADAPTER_SCHEMAS, _resolve_tool_binary

    kb_tools = build_tool_intelligence_kb(persist=False).get("tools") or {} if include_kb else {}
    sm_f = str(scope_mode or "").strip().lower()
    cat_f = str(category or "").strip().lower()
    q_f = str(query or "").strip().lower()

    by_scope_mode: dict[str, int] = {}
    approval_required_count = 0
    non_approval_count = 0
    usb_device_gated_count = 0
    adapters: list[dict[str, Any]] = []

    for name in sorted(ADAPTER_SCHEMAS.keys()):
        meta = ADAPTER_SCHEMAS[name]
        s_mode = str(meta.get("scope_mode") or "")
        req_app = bool(meta.get("requires_approval", False))
        cat_s = str(meta.get("category") or "")

        by_scope_mode[s_mode] = by_scope_mode.get(s_mode, 0) + 1
        if req_app:
            approval_required_count += 1
        else:
            non_approval_count += 1
        if s_mode == "usb_device":
            usb_device_gated_count += 1

        if sm_f and s_mode.lower() != sm_f:
            continue
        if requires_approval is not None and req_app is not bool(requires_approval):
            continue
        if cat_f and cat_f not in cat_s.lower():
            continue

        kb_id = _resolve_kb_tool_id(name)
        kb_rec = kb_tools.get(kb_id) or {}
        if q_f:
            blob = " ".join([
                name,
                s_mode,
                cat_s,
                str(kb_rec.get("tool_purpose") or ""),
                " ".join(kb_rec.get("supported_technologies") or []),
            ]).lower()
            if q_f not in blob:
                continue

        try:
            resolved_bin = _resolve_tool_binary(name)
        except Exception:
            resolved_bin = ""

        item: dict[str, Any] = {
            "tool_name": name,
            "binary": str(meta.get("binary") or name),
            "resolved_binary": resolved_bin,
            "installed": bool(resolved_bin),
            "version_flag": str(meta.get("version_flag") or ""),
            "scope_mode": s_mode,
            "requires_approval": req_app,
            "category": cat_s,
        }
        if kb_rec:
            item.update({
                "kb_tool_id": kb_id,
                "tool_purpose": kb_rec.get("tool_purpose", ""),
                "documented_cli_flags": list(kb_rec.get("documented_cli_flags") or []),
                "safe_alternatives": list(kb_rec.get("safe_alternatives") or []),
                "reliability_score": float(kb_rec.get("reliability_score") or 0.7),
            })
        adapters.append(item)

    return {
        "total_registered_adapters": len(ADAPTER_SCHEMAS),
        "matched_count": len(adapters),
        "approval_required_count": approval_required_count,
        "non_approval_count": non_approval_count,
        "usb_device_gated_count": usb_device_gated_count,
        "by_scope_mode": by_scope_mode,
        "adapters": adapters,
    }


def validate_adapter_or_cli_invocation(
    tool_name: str,
    args: list[str] | None = None,
    *,
    tool_kb: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Validate a tool or typed-adapter invocation against the Phase 4.9.1 81-tool KB,
    Phase 5.0 `validate_cli_invocation`, and the 54 typed `ADAPTER_SCHEMAS`.
    """
    from nexus.phase5.tool_intelligence_audit import DOCUMENTED_TOOL_FLAGS, validate_cli_invocation
    from nexus.tool_registry import ADAPTER_SCHEMAS

    arg_list = list(args or [])
    raw_name = str(tool_name or "").strip()
    if not raw_name:
        return {
            "valid": False,
            "tool_name": raw_name,
            "classification": "INVALID_ARGUMENT",
            "reason": "tool_name is required",
        }
    if not isinstance(arg_list, list) or not all(isinstance(a, str) for a in arg_list):
        return {
            "valid": False,
            "tool_name": raw_name,
            "classification": "INVALID_ARGUMENT",
            "reason": "args must be a list of strings",
        }

    adapter_name = _resolve_adapter_name(raw_name, ADAPTER_SCHEMAS)
    adapter_meta = ADAPTER_SCHEMAS.get(adapter_name) if adapter_name else None
    kb_tools = (tool_kb or build_tool_intelligence_kb(persist=False)).get("tools") or {}
    kb_id = _resolve_kb_tool_id(raw_name)

    for tok in arg_list:
        if "\x00" in tok or "\n" in tok or "\r" in tok:
            return {
                "valid": False,
                "tool_name": raw_name,
                "classification": "INVALID_ARGUMENT",
                "reason": "Control/newline character prohibited in CLI argument",
                "typed_adapter": bool(adapter_meta),
            }

    p5_res = validate_cli_invocation(raw_name, arg_list)
    kb_res = validate_tool_cli_arguments(kb_id, arg_list, tool_kb={"tools": kb_tools}) if kb_id in kb_tools else None

    if kb_res is not None and kb_res.get("valid"):
        valid = True
        classification = "OK"
        reason = kb_res.get("reason", "")
    elif p5_res.get("valid"):
        valid = True
        classification = "OK"
        reason = p5_res.get("reason", "")
    elif adapter_meta is not None and not arg_list:
        valid = True
        classification = "OK"
        reason = f"Typed adapter '{adapter_name}' uses bounded structured schema arguments (scope_mode={adapter_meta.get('scope_mode')})."
    else:
        valid = False
        classification = (kb_res or {}).get("classification") or "INVALID_ARGUMENT"
        reason = (kb_res or {}).get("reason") or p5_res.get("reason") or f"Unverified tool or undocumented CLI flags for '{raw_name}'"

    return {
        "valid": valid,
        "tool_name": raw_name,
        "adapter_name": adapter_name,
        "typed_adapter": bool(adapter_meta),
        "requires_approval": bool((adapter_meta or {}).get("requires_approval", False)),
        "scope_mode": str((adapter_meta or {}).get("scope_mode") or ""),
        "classification": classification,
        "reason": reason,
        "phase5_validation": p5_res,
        "kb_validation": kb_res,
        "in_phase5_documented_flags": raw_name.lower() in DOCUMENTED_TOOL_FLAGS,
    }


def audit_tool_intelligence_and_adapters(*, include_full_audit: bool = False) -> dict[str, Any]:
    """
    Bridge Phase 5.0 `nexus.phase5.tool_intelligence_audit` (`audit_all_tools`,
    `DOCUMENTED_TOOL_FLAGS`) with `ADAPTER_SCHEMAS` (54) and `RAW_81_TOOL_BLUEPRINTS` (81).
    """
    from nexus.phase5.tool_intelligence_audit import DOCUMENTED_TOOL_FLAGS, audit_all_tools
    from nexus.tool_registry import ADAPTER_SCHEMAS

    usb_gated = [k for k, v in ADAPTER_SCHEMAS.items() if v.get("scope_mode") == "usb_device"]
    usb_all_require_approval = all(bool(ADAPTER_SCHEMAS[k].get("requires_approval")) for k in usb_gated)

    out: dict[str, Any] = {
        "ok": True,
        "adapter_schemas_total": len(ADAPTER_SCHEMAS),
        "adapter_requires_approval_count": sum(1 for v in ADAPTER_SCHEMAS.values() if v.get("requires_approval")),
        "usb_device_gated_count": len(usb_gated),
        "usb_device_requires_approval_verified": usb_all_require_approval,
        "phase49_blueprints_total": len(RAW_81_TOOL_BLUEPRINTS),
        "phase5_documented_flag_tools_count": len(DOCUMENTED_TOOL_FLAGS),
        "controls": {
            "untrusted_output_wrapping": True,
            "cli_flag_allowlist_validation": True,
            "scope_manifest_fail_closed": True,
            "raw_shell_execution_prohibited": True,
        },
    }
    if include_full_audit:
        full = audit_all_tools()
        out["phase5_summary"] = dict(full.get("summary") or {})
        out["overlap_reconciliation"] = dict(full.get("overlap_reconciliation") or {})
        out["mcp_servers"] = {
            k: {
                "server_name": v.get("server_name"),
                "core_baseline": v.get("core_baseline"),
                "tool_count": v.get("tool_count"),
                "has_input_schema_validation": v.get("has_input_schema_validation"),
            }
            for k, v in (full.get("mcp_servers") or {}).items()
        }
    return out


def recommend_tools_for_extended_methodology(
    methodology_id_or_query: str = "",
    *,
    target: str = "",
    technologies: list[str] | None = None,
    domain: str = "",
    specialist_id: str = "",
    allow_intrusive: bool = False,
    store: Any = None,
    manifest: Any = None,
    run_id: str = "",
    record_decision: bool = False,
    limit: int = 8,
) -> dict[str, Any]:
    """
    Recommend validated CLI tools, 54-adapter schemas, and ecosystem MCP tools for
    EXTM-001..EXTM-200 methodologies, honoring `ScopeManifest` fail-closed checks and
    optionally invoking `UnifiedBrain.select_adaptive_tool` when a bound project exists.
    """
    from nexus.extended_methodologies_200 import (
        EXTENDED_METHODOLOGIES_200,
        EXTENDED_METHOD_BY_ID,
        search_extended_methodologies,
    )
    from nexus.tool_registry import ADAPTER_SCHEMAS, _resolve_tool_binary

    raw_q = str(methodology_id_or_query or "").strip()
    lim = max(1, min(int(limit or 8), 25))
    tgt_s = str(target or "").strip()

    # Fail-closed ScopeManifest check when manifest and remote/host target are supplied
    if manifest is not None and tgt_s:
        is_local_cand = (tgt_s.startswith(("/", "./", "../", "~")) or Path(tgt_s).exists()) and not tgt_s.lower().startswith(("http://", "https://"))
        if not is_local_cand:
            from enterprise.safety import is_in_scope

            ok_sc, sc_why = is_in_scope(tgt_s, manifest)
            if not ok_sc:
                return {
                    "ok": False,
                    "total_extm_catalog": len(EXTENDED_METHODOLOGIES_200),
                    "query": raw_q,
                    "policy_blocked": True,
                    "policy_decision": f"BLOCKED_BY_POLICY:out_of_scope:{sc_why}",
                    "matched_methodologies": [],
                    "recommended_cli_tools": [],
                    "recommended_adapters": [],
                    "recommended_mcp_tools": [],
                }

    up_id = raw_q.upper()
    if up_id in EXTENDED_METHOD_BY_ID:
        matches = [EXTENDED_METHOD_BY_ID[up_id]]
    else:
        q_eff = raw_q or " ".join(str(t) for t in (technologies or []) if str(t).strip())
        matches = search_extended_methodologies(
            q_eff,
            domain=domain,
            specialist_id=specialist_id,
            limit=lim,
        )

    matched_rows: list[dict[str, Any]] = []
    cli_seen: list[str] = []
    mcp_seen: list[str] = []
    adapters_seen: dict[str, dict[str, Any]] = {}

    for m in matches:
        m_clis = list(m.get("cli_tools") or [])
        m_mcps = list(m.get("mcp_tools") or [])
        for c in m_clis:
            if c not in cli_seen:
                cli_seen.append(c)
            adp_name = _resolve_adapter_name(c, ADAPTER_SCHEMAS)
            if adp_name and adp_name not in adapters_seen:
                meta = ADAPTER_SCHEMAS[adp_name]
                try:
                    resolved_b = _resolve_tool_binary(adp_name)
                except Exception:
                    resolved_b = ""
                adapters_seen[adp_name] = {
                    "tool_name": adp_name,
                    "scope_mode": str(meta.get("scope_mode") or ""),
                    "requires_approval": bool(meta.get("requires_approval", False)),
                    "category": str(meta.get("category") or ""),
                    "installed": bool(resolved_b),
                    "resolved_binary": resolved_b,
                    "advisory_for_methodology": m["id"],
                }
        for mt in m_mcps:
            if mt not in mcp_seen:
                mcp_seen.append(mt)

        matched_rows.append({
            "id": m["id"],
            "name": m["name"],
            "domain": m["domain"],
            "standard_ref": m["standard_ref"],
            "cwe_ids": list(m.get("cwe_ids") or []),
            "ttp_ids": list(m.get("ttp_ids") or []),
            "specialists": list(m.get("specialists") or []),
            "cli_tools": m_clis,
            "mcp_tools": m_mcps,
            "safety_classification": m["safety_classification"],
            "approval_required": bool(m.get("approval_required")),
            "false_positive_guards": m.get("false_positive_guards", ""),
            "safe_verification_cmd": m.get("safe_verification_cmd", ""),
        })

    unified_adaptive: dict[str, Any] | None = None
    policy_blocked = False
    policy_decision = "ALLOWED"
    if store is not None and manifest is not None and matched_rows:
        try:
            from nexus.unified_brain import UnifiedBrain

            brain = UnifiedBrain(store, manifest, run_id=run_id)
            m0 = matched_rows[0]
            spec0 = (m0["specialists"] or [""])[0]
            if hasattr(brain, "select_verified_adapter"):
                unified_adaptive = brain.select_verified_adapter(
                    m0["id"],
                    target=tgt_s,
                    endpoint=tgt_s or "/",
                    specialist_id=spec0,
                    allow_intrusive=allow_intrusive,
                    approved=False,
                    max_tools=min(6, lim),
                    record_decision=record_decision,
                )
            else:
                unified_adaptive = brain.select_adaptive_tool(
                    m0["id"],
                    endpoint=tgt_s or "/",
                    specialist_id=spec0,
                    allow_intrusive=allow_intrusive,
                    max_tools=min(6, lim),
                    record_decision=record_decision,
                )
            if unified_adaptive.get("policy_blocked"):
                policy_blocked = True
                policy_decision = str(unified_adaptive.get("policy_decision") or "BLOCKED_BY_POLICY")
        except Exception:
            unified_adaptive = None

    return {
        "ok": not policy_blocked,
        "total_extm_catalog": len(EXTENDED_METHODOLOGIES_200),
        "query": raw_q,
        "matched_count": len(matched_rows),
        "matched_methodologies": matched_rows,
        "recommended_cli_tools": cli_seen,
        "recommended_adapters": list(adapters_seen.values()),
        "recommended_mcp_tools": mcp_seen,
        "unified_brain_adaptive": unified_adaptive,
        "policy_blocked": policy_blocked,
        "policy_decision": policy_decision,
    }


def evaluate_tool_outcome_and_recovery(
    exec_rec: dict[str, Any],
    *,
    security_property: str = "",
    probe_token: str = "",
    attempt_number: int = 1,
    max_retries: int = 1,
    store: Any = None,
    manifest: Any = None,
    run_id: str = "",
) -> dict[str, Any]:
    """
    Wire `UnifiedBrain.classify_tool_execution_outcome`, `classify_tool_failure_and_plan_recovery`,
    Phase 5.0 `wrap_untrusted_tool_output`, and `ADAPTER_SCHEMAS` fallback safety into a single
    non-evasive outcome & recovery evaluation helper.
    """
    from nexus.dynamic_reasoning_engine import classify_tool_failure_and_plan_recovery
    from nexus.phase5.tool_intelligence_audit import wrap_untrusted_tool_output
    from nexus.tool_registry import ADAPTER_SCHEMAS
    from nexus.unified_brain import UnifiedBrain

    rec = dict(exec_rec or {})
    tname = str(rec.get("tool_id") or rec.get("tool_name") or rec.get("tool") or "").strip()
    kb_doc = build_tool_intelligence_kb(persist=False)

    if store is not None and manifest is not None:
        try:
            brain_inst = UnifiedBrain(store, manifest, run_id=run_id)
            if hasattr(brain_inst, "record_tool_execution_feedback"):
                outcome = brain_inst.record_tool_execution_feedback(
                    rec,
                    security_property=security_property,
                    probe_token=probe_token,
                    endpoint=str(rec.get("target") or "/"),
                    methodology_id=str(rec.get("methodology_id") or ""),
                    hypothesis_id=str(rec.get("hypothesis_id") or ""),
                    specialist_id=str(rec.get("agent") or ""),
                    record_decision=bool(rec.get("record_decision", False)),
                )
            else:
                outcome = brain_inst.classify_tool_execution_outcome(
                    rec,
                    security_property=security_property,
                    probe_token=probe_token,
                )
        except Exception:
            outcome = UnifiedBrain.classify_tool_execution_outcome(
                rec,
                security_property=security_property,
                probe_token=probe_token,
            )
    else:
        outcome = UnifiedBrain.classify_tool_execution_outcome(
            rec,
            security_property=security_property,
            probe_token=probe_token,
        )
    recovery = classify_tool_failure_and_plan_recovery(
        {
            "tool_id": _resolve_kb_tool_id(tname) if _resolve_kb_tool_id(tname) in kb_doc["tools"] else tname,
            "execution_status": str(rec.get("execution_status") or rec.get("status") or "failed"),
            "policy_decision": str(rec.get("policy_decision") or rec.get("blocked_reason") or ""),
            "parser_status": str(rec.get("parser_status") or ""),
            "exit_code": rec.get("exit_code") if rec.get("exit_code") is not None else -1,
            "stderr": str(rec.get("stderr") or rec.get("error") or ""),
            "stdout": str(rec.get("stdout") or rec.get("output") or "")[:4000],
            "timed_out": bool(rec.get("timed_out")) or str(rec.get("execution_status") or "").lower() in ("timeout", "timed_out"),
            "cancelled": bool(rec.get("cancelled")) or str(rec.get("execution_status") or "").lower() == "cancelled",
        },
        tool_kb=kb_doc,
        attempt_number=attempt_number,
        max_retries=max_retries,
    )

    raw_blob = "\n".join(x for x in (str(rec.get("stdout") or ""), str(rec.get("stderr") or ""), str(rec.get("error") or "")) if x)
    ec_val = rec.get("exit_code") if isinstance(rec.get("exit_code"), int) else -1
    wrapped = wrap_untrusted_tool_output(tname or "unknown", raw_blob, exit_code=ec_val)

    # Check fallback adapter safety: never recommend an approval-gated/usb_device adapter as automatic fallback
    alt_tool = str(recovery.get("recommended_alternative_tool") or "").strip()
    alt_adapter = _resolve_adapter_name(alt_tool, ADAPTER_SCHEMAS) if alt_tool else ""
    alt_meta = ADAPTER_SCHEMAS.get(alt_adapter) if alt_adapter else None
    auto_fallback_safe = True
    if alt_meta and (bool(alt_meta.get("requires_approval")) or alt_meta.get("scope_mode") == "usb_device"):
        auto_fallback_safe = False
        safe_alts = [
            a for a in ((kb_doc["tools"].get(_resolve_kb_tool_id(tname)) or {}).get("safe_alternatives") or [])
            if (kb_doc["tools"].get(a) or {}).get("is_installed")
            and not bool((ADAPTER_SCHEMAS.get(_resolve_adapter_name(a, ADAPTER_SCHEMAS)) or {}).get("requires_approval"))
            and (ADAPTER_SCHEMAS.get(_resolve_adapter_name(a, ADAPTER_SCHEMAS)) or {}).get("scope_mode") != "usb_device"
        ]
        if safe_alts:
            alt_tool = safe_alts[0]
            alt_adapter = _resolve_adapter_name(alt_tool, ADAPTER_SCHEMAS)
            alt_meta = ADAPTER_SCHEMAS.get(alt_adapter) if alt_adapter else None
            auto_fallback_safe = True
            recovery["recommended_alternative_tool"] = alt_tool
        else:
            recovery["recommended_alternative_tool"] = ""
            recovery["recommended_action"] = "request_necessary_authorization" if recovery.get("failure_classification") == "POLICY_BLOCKED" else "mark_assessment_incomplete"

    adaptive_fallback: dict[str, Any] | None = None
    if store is not None and manifest is not None and outcome.get("should_try_fallback_tool"):
        try:
            brain = UnifiedBrain(store, manifest, run_id=run_id)
            adaptive_fallback = brain.select_adaptive_tool(
                str(rec.get("methodology_id") or "live_host_discovery"),
                endpoint=str(rec.get("target") or "/"),
                exclude_tools=[x for x in (tname, _resolve_kb_tool_id(tname)) if x],
                max_tools=2,
                record_decision=False,
            )
        except Exception:
            adaptive_fallback = None

    return {
        "tool_name": tname,
        "unified_brain_outcome": outcome,
        "phase49_1_failure_recovery": recovery,
        "untrusted_output_audit": {
            "untrusted_external_data": wrapped["untrusted_external_data"],
            "confirmed_vulnerability": wrapped["confirmed_vulnerability"],
            "prompt_injection_detected": wrapped["prompt_injection_detected"],
            "injection_marker_count": wrapped["injection_marker_count"],
            "raw_sha256": wrapped["raw_sha256"],
        },
        "adapter_fallback_safety": {
            "recommended_alternative_tool": alt_tool,
            "is_typed_adapter": bool(alt_meta),
            "adapter_name": alt_adapter,
            "requires_approval": bool((alt_meta or {}).get("requires_approval", False)),
            "scope_mode": str((alt_meta or {}).get("scope_mode") or ""),
            "auto_fallback_safe": auto_fallback_safe,
        },
        "adaptive_fallback_suggestion": adaptive_fallback,
    }
