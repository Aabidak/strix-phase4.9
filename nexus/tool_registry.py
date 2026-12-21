#!/usr/bin/env python3
"""
STRIX NEXUS — Unified Internal Tool & Capability Intelligence Registry (Section 12).

Maintains verified capability metadata for actual installed tools (host & Strix sandbox):
  official_source, version, purpose, supported_arguments, input_schema, output_schema,
  dependencies, capabilities, limitations, applicable_agents, phases, resource_cost,
  and security_restrictions — without inventing unsupported flags.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import urllib.parse
from pathlib import Path
from typing import Any

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_SAFE_URL_RE = re.compile(r"^https?://[A-Za-z0-9._:-]+(?:/[^\s'\"<>]*)?$", re.I)
_SAFE_DNS_TYPES = frozenset({"A", "AAAA", "NS", "MX", "TXT", "CAA", "CNAME", "SOA"})

# Authoritative verified execution adapter schemas (15 host adapters: 14 read-only/defensive + 1 human-approval-gated posture check)
ADAPTER_SCHEMAS: dict[str, dict[str, Any]] = {
    "dig": {"binary": "dig", "version_flag": "-v", "scope_mode": "host", "requires_approval": False, "category": "DNS Intelligence"},
    "openssl": {"binary": "openssl", "version_flag": "version", "scope_mode": "host", "requires_approval": False, "category": "TLS Posture"},
    "semgrep": {"binary": "semgrep", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "SAST"},
    "gitleaks": {"binary": "gitleaks", "version_flag": "version", "scope_mode": "local_dir", "requires_approval": False, "category": "Secret Scanning"},
    "trivy": {"binary": "trivy", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "SCA & IaC"},
    "osv-scanner": {"binary": "osv-scanner", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "SCA"},
    "httpx-toolkit": {"binary": "/usr/bin/httpx-toolkit", "version_flag": "-version", "scope_mode": "url", "requires_approval": False, "category": "HTTP Probing"},
    "jsluice": {"binary": "jsluice", "version_flag": "--help", "scope_mode": "local_or_stdin", "requires_approval": False, "category": "JS Intelligence"},
    "katana": {"binary": "katana", "version_flag": "-version", "scope_mode": "url", "requires_approval": False, "category": "Bounded Crawl"},
    "subfinder": {"binary": "subfinder", "version_flag": "-version", "scope_mode": "public_domain", "requires_approval": False, "category": "Passive Subdomain OSINT"},
    "amass": {"binary": "amass", "version_flag": "-version", "scope_mode": "public_domain", "requires_approval": False, "category": "Passive Attack-Surface & OAM Subdomain Mapping"},
    "dnsx": {"binary": "dnsx", "version_flag": "-version", "scope_mode": "host", "requires_approval": False, "category": "DNS Resolution"},
    "whatweb": {"binary": "/usr/bin/whatweb", "version_flag": "--version", "scope_mode": "url", "requires_approval": False, "category": "Passive Tech Fingerprinting"},
    "wafw00f": {"binary": "/usr/bin/wafw00f", "version_flag": "--version", "scope_mode": "url", "requires_approval": False, "category": "WAF Edge Detection"},
    "nuclei": {"binary": "nuclei", "version_flag": "-version", "scope_mode": "url", "requires_approval": True, "category": "Read-Only Posture Templates (Approval Gated)"},
}


def _isolated_env() -> dict[str, str]:
    """Minimal process-isolated environment for child tools (strips all LLM/API credentials, preserves STRIX egress proxy)."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "$HOME"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    for pk in (
        "STRIX_EGRESS_PROXY",
        "STRIX_DOCKER_EGRESS_PROXY",
        "STRIX_EGRESS_UNIX_SOCK",
        "STRIX_NETNS_ENFORCED",
        "DOCKER_HOST",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
    ):
        val = os.environ.get(pk)
        if val:
            env[pk] = val
    return env

TOOL_CATALOG: list[dict[str, Any]] = [
    {
        "name": "strix",
        "location": "host",
        "binary": str(Path(os.environ.get("STRIX_HOME") or Path.home() / ".strix-phase49") / "bin/strix"),
        "official_source": "https://github.com/usestrix/strix",
        "purpose": "Autonomous multi-agent security assessment engine with browser, proxy, and Docker sandbox.",
        "question_answered": "Which server-side security controls fail across discovered web/API/code surfaces?",
        "supported_arguments": ["-t/--target", "-m/--scan-mode", "--skills", "--instruction-file", "--workspace-file", "-r/--resume", "-n/--non-interactive", "--profile", "--program", "--passive-only", "--report"],
        "input_schema": {"target": "URL|domain|IP|repo_path", "workspace_files": "scope_manifest.json,nexus_brief.md"},
        "output_schema": {"artifacts": ["vulnerabilities.json", "run.json", "findings.sarif", "coverage.json", "penetration_test_report.md"]},
        "inputs": ["target URL/domain/repo", "--workspace-file", "--instruction-file", "--skills"],
        "outputs": ["vulnerabilities.json", "run.json", "findings.sarif", "coverage.json", "penetration_test_report.md"],
        "dependencies": ["docker", "python3", "strix-router.service"],
        "capabilities": ["web_testing", "api_testing", "browser_verification", "code_audit", "evidence_capture"],
        "applicable_agents": ["Agent 01", "Agent 04", "Agent 06", "Agent 07", "Agent 08", "Agent 09", "Agent 12"],
        "phases": ["P06", "P08"],
        "resource_cost": "Medium-High (LLM + Docker)",
        "limits": "Respects --max-turns, scope_manifest.json, rate limits, and human approval gate.",
        "security_restrictions": "Strictly bound by ScopeManifest & ProgramProfile; no DoS, persistence, or out-of-scope probing.",
        "limitations": "Requires explicit scope and controlled test accounts for authenticated role testing.",
    },
    {
        "name": "strix-recon-pipeline",
        "location": "sandbox",
        "binary": "/usr/local/bin/strix-recon-pipeline",
        "official_source": "PROJECT STRIX Sandbox Accelerator (subfinder/httpx/dnsx/tlsx/cdncheck)",
        "purpose": "Parallel subdomain discovery, DNS/SPF/DMARC/CAA, CDN check, HTTP/TLS probing, and SPA Soft-200 Canary baselining.",
        "question_answered": "What live in-scope hosts exist and which ones return SPA Soft-200 HTML catch-alls?",
        "supported_arguments": ["<target_domain_or_url>", "<output_dir>"],
        "input_schema": {"target": "authorized_domain_or_url", "output_dir": "filesystem_path"},
        "output_schema": {"files": ["00_INTEL_SUMMARY.md", "01_subdomains.txt", "02_dns_and_cdn.txt", "03_live_hosts.jsonl", "04_canary_baselines.json"]},
        "inputs": ["domain or URL", "output_dir"],
        "outputs": ["00_INTEL_SUMMARY.md", "01_subdomains.txt", "02_dns_and_cdn.txt", "03_live_hosts.jsonl", "04_canary_baselines.json"],
        "dependencies": ["subfinder", "dnsx", "httpx", "tlsx", "cdncheck"],
        "capabilities": ["passive_osint", "dns_intelligence", "http_probing", "canary_baselining"],
        "applicable_agents": ["Agent 02", "Agent 03"],
        "phases": ["P02", "P03"],
        "resource_cost": "Low-Medium",
        "limits": "Bounded per-tool timeouts (45-90s); caps canary checks at 40 live hosts.",
        "security_restrictions": "Discovered subdomains are NEVER auto-authorized; read-only probing only.",
        "limitations": "Passive OSINT sources are skipped on localhost/private targets.",
    },
    {
        "name": "strix-js-intel",
        "location": "sandbox",
        "binary": "/usr/local/bin/strix-js-intel",
        "official_source": "PROJECT STRIX Sandbox Accelerator",
        "purpose": "Frontend JS bundle fetcher, automatic .js.map sourcemap unpacker, API/DOM sink extractor, and public-key FP filter.",
        "question_answered": "Which backend APIs, cloud references, DOM sinks, roles, and sourcemaps are exposed by frontend JS?",
        "supported_arguments": ["<recon_dir>", "<target_url>"],
        "input_schema": {"recon_dir": "filesystem_path", "target_url": "in_scope_url"},
        "output_schema": {"files": ["07_js_intelligence.md", "07_api_endpoints.txt", "/workspace/sourcemap-src/"]},
        "inputs": ["recon_dir", "target_url"],
        "outputs": ["07_js_intelligence.md", "07_api_endpoints.txt", "/workspace/sourcemap-src/"],
        "dependencies": ["python3", "curl"],
        "capabilities": ["js_bundle_analysis", "sourcemap_unpacking", "api_route_extraction", "public_key_fp_filtering"],
        "applicable_agents": ["Agent 05", "Agent 04", "Agent 06"],
        "phases": ["P03", "P04"],
        "resource_cost": "Low",
        "limits": "Max 40 JS bundles, 4MB per bundle.",
        "security_restrictions": "Read-only static asset inspection within authorized origin.",
        "limitations": "Static extraction; dynamic runtime routes still require authenticated browser inspection.",
    },
    {
        "name": "strix-posture-audit",
        "location": "sandbox",
        "binary": "/usr/local/bin/strix-posture-audit",
        "official_source": "PROJECT STRIX Sandbox Accelerator",
        "purpose": "Audits HSTS/CSP/headers, cookie flags, safe CORS reflection, and Gate 1+2 Canary differential (--diff).",
        "question_answered": "Are headers/cookies/CORS hardened, and is a candidate HTTP 200 distinct from the 404/SPA canary?",
        "supported_arguments": ["<recon_dir_or_url>", "--diff <candidate_url>"],
        "input_schema": {"target": "url_or_recon_dir", "diff_url": "optional_candidate_url"},
        "output_schema": {"files": ["08_posture_audit.json", "08_posture_audit.md"], "diff_verdict": "PASS|REJECT"},
        "inputs": ["recon_dir or URL", "--diff <candidate_url>"],
        "outputs": ["08_posture_audit.json", "08_posture_audit.md", "PASS/REJECT differential JSON"],
        "dependencies": ["python3"],
        "capabilities": ["header_audit", "cookie_audit", "cors_reflection_check", "spa_canary_diff"],
        "applicable_agents": ["Agent 04", "Agent 10", "Agent 12", "Agent 15"],
        "phases": ["P05", "P08"],
        "resource_cost": "Very Low",
        "limits": "Read-only GET probes; up to 35 hosts.",
        "security_restrictions": "Non-destructive HTTP GET only; never modifies target state.",
        "limitations": "Unauthenticated by default; authenticated checks require controlled test session headers.",
    },
    {
        "name": "strix-api-audit",
        "location": "sandbox",
        "binary": "/usr/local/bin/strix-api-audit",
        "official_source": "PROJECT STRIX Sandbox Accelerator",
        "purpose": "OpenAPI/Swagger schema auditor (missing security schemes & sensitive DTO fields) and offline JWT hygiene analyzer.",
        "question_answered": "Which API routes lack declared auth or accept privileged DTO fields, and are JWT headers/claims hardened?",
        "supported_arguments": ["--spec <path_or_url>", "--jwt <token>"],
        "input_schema": {"spec": "openapi_json_or_yaml", "jwt": "optional_jwt_string"},
        "output_schema": {"files": ["10_api_schema_audit.md"], "jwt_hygiene": "json"},
        "inputs": ["--spec <path_or_url>", "--jwt <token>"],
        "outputs": ["10_api_schema_audit.md", "JWT hygiene JSON"],
        "dependencies": ["python3", "pyyaml"],
        "capabilities": ["openapi_schema_audit", "dto_mass_assignment_surface", "offline_jwt_analysis"],
        "applicable_agents": ["Agent 06", "Agent 07", "Agent 08"],
        "phases": ["P04", "P06"],
        "resource_cost": "Very Low",
        "limits": "Offline JWT decoding; spec fetch ignores HTML fallbacks.",
        "security_restrictions": "Offline/read-only analysis; never submits destructive writes.",
        "limitations": "Schema absence of security does not prove broken runtime auth — live verification required.",
    },
    {
        "name": "strix-gap-audit",
        "location": "sandbox",
        "binary": "/usr/local/bin/strix-gap-audit",
        "official_source": "PROJECT STRIX Sandbox Accelerator",
        "purpose": "Zero-gap artifact & live-host coverage reconciliation auditor.",
        "question_answered": "Are any discovered hosts, sourcemaps, Canary baselines, or high-value routes untested?",
        "supported_arguments": ["<recon_dir>"],
        "input_schema": {"recon_dir": "filesystem_path"},
        "output_schema": {"files": ["09_ZERO_GAP_AUDIT.md"], "gap_summary": "json"},
        "inputs": ["recon_dir"],
        "outputs": ["09_ZERO_GAP_AUDIT.md", "gap JSON summary"],
        "dependencies": ["python3"],
        "capabilities": ["coverage_gap_detection", "artifact_reconciliation"],
        "applicable_agents": ["Agent 01", "Agent 15", "Agent 16"],
        "phases": ["P11", "P12"],
        "resource_cost": "Very Low",
        "limits": "Local filesystem reconciliation only.",
        "security_restrictions": "Zero network activity; local audit only.",
        "limitations": "Must be paired with persistent SQLite testing_history and coverage gaps.",
    },
    {
        "name": "dig",
        "location": "host",
        "binary": "dig",
        "official_source": "ISC BIND dnsutils",
        "purpose": "Passive DNS record inspection (A, NS, MX, TXT, SPF, DMARC, CAA).",
        "question_answered": "What DNS infrastructure and email authentication policies protect the domain?",
        "supported_arguments": ["+short", "<domain>", "<record_type>"],
        "input_schema": {"domain": "hostname", "record_type": "A|AAAA|NS|MX|TXT|CAA"},
        "output_schema": {"records": "list[str]"},
        "inputs": ["domain", "record_type"],
        "outputs": ["DNS RR lines"],
        "dependencies": ["bind9-dnsutils"],
        "capabilities": ["passive_dns_lookup", "spf_dmarc_caa_check"],
        "applicable_agents": ["Agent 02", "Agent 03"],
        "phases": ["P01", "P02"],
        "resource_cost": "Negligible",
        "limits": "12s timeout per query.",
        "security_restrictions": "Passive DNS resolution only; no zone-transfer abuse.",
        "limitations": "Does not enumerate unlisted subdomains.",
    },
    {
        "name": "syft / grype / trivy / opengrep / bandit",
        "location": "sandbox",
        "binary": "trivy",
        "official_source": "Anchore / Aqua Security / Opengrep / PyCQA",
        "purpose": "SBOM generation, CVE/SCA dependency scanning, IaC misconfiguration, and white-box SAST.",
        "question_answered": "Which verified vulnerable dependencies, IaC flaws, or source-to-sink code bugs exist?",
        "supported_arguments": ["fs", "config", "--format json", "--severity"],
        "input_schema": {"path": "authorized_local_repo_or_iac_dir"},
        "output_schema": {"sbom": "json", "findings": "sarif_or_json"},
        "inputs": ["repository path / container / IaC directory"],
        "outputs": ["SBOM JSON", "SARIF / CVE tables"],
        "dependencies": ["trivy", "syft", "grype", "opengrep", "bandit"],
        "capabilities": ["sbom", "sca_cve", "iac_audit", "sast"],
        "applicable_agents": ["Agent 10", "Agent 11"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low-Medium",
        "limits": "Static read-only analysis.",
        "security_restrictions": "Runs only on explicitly authorized local code/IaC paths.",
        "limitations": "Requires reachability confirmation before confirming exploitability.",
    },
    {
        "name": "grpcurl / tlsx / testssl / ssh-audit",
        "location": "sandbox",
        "binary": "tlsx",
        "official_source": "FullStory / ProjectDiscovery / drwetter / jtesta",
        "purpose": "gRPC reflection inspection, TLS certificate/cipher posture, and SSH cryptographic hardening.",
        "question_answered": "Are gRPC schemas, TLS ciphers, or SSH endpoints weakly configured?",
        "supported_arguments": ["-u <host:port>", "-json", "-silent"],
        "input_schema": {"host": "authorized_host", "port": "approved_port"},
        "output_schema": {"tls_posture": "jsonl", "cipher_audit": "json"},
        "inputs": ["approved host:port"],
        "outputs": ["JSONL / structured posture reports"],
        "dependencies": ["tlsx", "grpcurl", "ssh-audit"],
        "capabilities": ["tls_posture", "grpc_inspection", "ssh_crypto_audit"],
        "applicable_agents": ["Agent 03", "Agent 10"],
        "phases": ["P02", "P05"],
        "resource_cost": "Low",
        "limits": "Strict scope allowlist; no brute-forcing.",
        "security_restrictions": "Read-only handshake/reflection checks within explicit IP/domain scope.",
        "limitations": "Requires network reachability to target port.",
    },
    {
        "name": "strix-bb-js-intel / jsluice / xnLinkFinder / sourcemapper / getJS",
        "location": "sandbox",
        "binary": "/usr/local/bin/strix-bb-js-intel",
        "purpose": "Dedicated Bug Bounty JS & Hidden API Intelligence (AST URL/secret extraction, sourcemap reconstruction, parameter mining, SHA-256 secret redaction).",
        "question_answered": "Which hidden API routes, DTO parameters, auth touchpoints, exposed sourcemaps, and redacted secret indicators exist in client JS?",
        "inputs": ["local JS directory or bundle", "--program <slug>"],
        "outputs": ["JSON catalog (api_routes, parameters, sourcemap_refs, auth_touchpoints, redacted secret_indicators)"],
        "phases": ["P03", "P04"],
        "resource_cost": "Low",
        "limits": "Read-only static analysis; auto-redacts all secret indicators.",
        "security_restrictions": "Never exercises discovered credentials without explicit written authorization.",
        "limitations": "Static JS analysis; dynamic authenticated flows still verified live.",
    },
    {
        "name": "chaos / uncover / gf / osv-scanner",
        "location": "sandbox",
        "binary": "/usr/local/bin/osv-scanner",
        "purpose": "Bug Bounty passive asset discovery (Chaos/Uncover), historical URL/parameter classification (GF), and Google OSV dependency vulnerability scanning (OSV-Scanner v2.7.1).",
        "question_answered": "What additional passive in-scope assets, high-signal parameter classes, and OSV dependency CVEs exist?",
        "inputs": ["in-scope domain list / URL corpus / lockfile directory"],
        "outputs": ["Filtered asset/URL lists, OSV JSON vulnerability inventory"],
        "phases": ["P02", "P04", "P05", "P06"],
        "resource_cost": "Low",
        "limits": "Strictly filtered through ProgramProfile scope before active probing.",
        "security_restrictions": "Passive discovery & offline SCA only; zero brute-forcing.",
        "limitations": "Chaos/Uncover benefit from optional API keys; OSV requires authorized lockfile/repo access.",
    },
    {
        "name": "openssl",
        "location": "host",
        "binary": "openssl",
        "official_source": "OpenSSL Project",
        "purpose": "Read-only TLS certificate chain, protocol, and expiry inspection.",
        "question_answered": "Is the TLS certificate valid, unexpired, and using modern cipher suites?",
        "supported_arguments": ["s_client", "-connect <host:port>", "-servername <host>"],
        "input_schema": {"host": "authorized_hostname", "port": "int"},
        "output_schema": {"cert_info": "str"},
        "inputs": ["authorized host", "port"],
        "outputs": ["TLS certificate metadata"],
        "dependencies": ["openssl"],
        "capabilities": ["tls_certificate_audit"],
        "applicable_agents": ["Agent 03", "Agent 10"],
        "phases": ["P02", "P05"],
        "resource_cost": "Negligible",
        "limits": "10s timeout; read-only TLS handshake only.",
        "security_restrictions": "Strict ScopeManifest check before connecting.",
        "limitations": "Requires TCP reachability to target TLS port.",
    },
    {
        "name": "semgrep",
        "location": "host",
        "binary": "semgrep",
        "official_source": "Semgrep Inc. (LGPL-2.1)",
        "purpose": "Defensive static application security testing (SAST) on authorized local source directories.",
        "question_answered": "Which OWASP/CWE source-code vulnerability patterns exist in the local repository?",
        "supported_arguments": ["scan", "--config", "auto", "--json", "--quiet", "<local_dir>"],
        "input_schema": {"local_dir": "existing_local_directory"},
        "output_schema": {"results": "list[dict]"},
        "inputs": ["authorized local repo path"],
        "outputs": ["Semgrep JSON findings"],
        "dependencies": ["semgrep"],
        "capabilities": ["sast", "code_audit"],
        "applicable_agents": ["Agent 10", "Agent 11"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low-Medium",
        "limits": "Local filesystem only; 60s timeout.",
        "security_restrictions": "Strictly local directory inspection; zero remote network traffic.",
        "limitations": "Static analysis only; requires triage for reachability.",
    },
    {
        "name": "gitleaks",
        "location": "host",
        "binary": "gitleaks",
        "official_source": "Gitleaks (MIT)",
        "purpose": "Defensive secret and credential leak detection in authorized local repositories.",
        "question_answered": "Are hardcoded API keys, tokens, or private keys present in local source files?",
        "supported_arguments": ["detect", "--source", "<local_dir>", "--no-git", "--report-format", "json"],
        "input_schema": {"local_dir": "existing_local_directory"},
        "output_schema": {"leaks": "list[dict]"},
        "inputs": ["authorized local repo path"],
        "outputs": ["Redacted secret findings JSON"],
        "dependencies": ["gitleaks"],
        "capabilities": ["secret_scanning", "code_audit"],
        "applicable_agents": ["Agent 10", "Agent 15"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low",
        "limits": "Local filesystem only; all matched secrets redacted before storage.",
        "security_restrictions": "Strictly local read-only scanning; never logs raw secret values.",
        "limitations": "Pattern/entropy based; verify test fixtures vs live credentials.",
    },
    {
        "name": "trivy",
        "location": "host",
        "binary": "trivy",
        "official_source": "Aqua Security (Apache-2.0)",
        "purpose": "Defensive SCA dependency CVE, SBOM, and IaC misconfiguration scanner on local directories.",
        "question_answered": "Which known CVEs or IaC misconfigurations exist in local dependencies and manifests?",
        "supported_arguments": ["fs", "--format", "json", "--quiet", "<local_dir>"],
        "input_schema": {"local_dir": "existing_local_directory"},
        "output_schema": {"Results": "list[dict]"},
        "inputs": ["authorized local repo/IaC directory"],
        "outputs": ["Trivy JSON findings"],
        "dependencies": ["trivy"],
        "capabilities": ["sca_cve", "iac_audit", "sbom"],
        "applicable_agents": ["Agent 10", "Agent 11"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low-Medium",
        "limits": "Local filesystem only; 60s timeout.",
        "security_restrictions": "Strictly local read-only scanning.",
        "limitations": "Depends on local vulnerability DB freshness.",
    },
    {
        "name": "osv-scanner",
        "location": "host",
        "binary": "osv-scanner",
        "official_source": "Google OSV (Apache-2.0)",
        "purpose": "Defensive open-source dependency vulnerability lookup against OSV database for local lockfiles.",
        "question_answered": "Which lockfile dependencies match known OSV advisories?",
        "supported_arguments": ["scan", "--format", "json", "-r", "<local_dir>"],
        "input_schema": {"local_dir": "existing_local_directory"},
        "output_schema": {"results": "list[dict]"},
        "inputs": ["authorized local repo path"],
        "outputs": ["OSV JSON results"],
        "dependencies": ["osv-scanner"],
        "capabilities": ["sca_cve"],
        "applicable_agents": ["Agent 10", "Agent 11"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low",
        "limits": "Local lockfile inspection; 45s timeout.",
        "security_restrictions": "Strictly local read-only lockfile scanning.",
        "limitations": "Covers lockfiles/manifests supported by OSV.",
    },
    {
        "name": "httpx-toolkit",
        "location": "host",
        "binary": "/usr/bin/httpx-toolkit",
        "official_source": "ProjectDiscovery httpx (Kali package httpx-toolkit)",
        "purpose": "Explicit ProjectDiscovery HTTPX binary (resolved via /usr/bin/httpx-toolkit to avoid Python httpx CLI collision).",
        "question_answered": "Which authorized endpoints respond over HTTP/HTTPS and what status/title/tech headers do they return?",
        "supported_arguments": ["-version", "-silent", "-json", "-status-code", "-title", "-tech-detect"],
        "input_schema": {"url": "authorized_url"},
        "output_schema": {"jsonl": "dict"},
        "inputs": ["authorized URL"],
        "outputs": ["HTTP metadata JSONL"],
        "dependencies": ["httpx-toolkit"],
        "capabilities": ["http_probing", "tech_fingerprinting"],
        "applicable_agents": ["Agent 02", "Agent 03"],
        "phases": ["P02", "P03"],
        "resource_cost": "Low",
        "limits": "Always invoked via explicit /usr/bin/httpx-toolkit path; never overwrites Python /usr/bin/httpx.",
        "security_restrictions": "Strict ScopeManifest & rate-limit enforcement.",
        "limitations": "Use explicit identifier 'httpx-toolkit' (not ambiguous 'httpx').",
    },
    {
        "name": "python-httpx",
        "location": "host",
        "binary": "/usr/bin/httpx",
        "official_source": "Encode Python HTTPX CLI (/usr/bin/httpx)",
        "purpose": "Python HTTPX CLI preserved intact so existing Python applications and scripts are never broken.",
        "question_answered": "Standard Python HTTPX command-line HTTP client.",
        "supported_arguments": ["--help", "<URL>"],
        "input_schema": {"url": "url"},
        "output_schema": {"response": "text"},
        "inputs": ["URL"],
        "outputs": ["HTTP response"],
        "dependencies": ["python3"],
        "capabilities": ["python_http_client"],
        "applicable_agents": ["Agent 04"],
        "phases": ["P03"],
        "resource_cost": "Negligible",
        "limits": "Distinct from ProjectDiscovery httpx-toolkit.",
        "security_restrictions": "Preserved untouched for Python compatibility.",
        "limitations": "Not compatible with ProjectDiscovery -l/-json/-status-code flags.",
    },
    {
        "name": "detect-secrets",
        "location": "host",
        "binary": "detect-secrets",
        "official_source": "Yelp detect-secrets (Apache-2.0, pipx under kali)",
        "purpose": "Defensive entropy & pattern-based secret scanner for local repositories (safe alternative to gitleaks).",
        "question_answered": "Do local files contain high-entropy or patterned secrets?",
        "supported_arguments": ["--version", "scan", "<local_dir>"],
        "input_schema": {"local_dir": "existing_local_directory"},
        "output_schema": {"results": "dict"},
        "inputs": ["local directory"],
        "outputs": ["JSON secret scan report"],
        "dependencies": ["python3"],
        "capabilities": ["secret_scanning", "code_audit"],
        "applicable_agents": ["Agent 10", "Agent 15"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low",
        "limits": "Local filesystem only.",
        "security_restrictions": "Read-only local scanning; redacts secrets.",
        "limitations": "Static pattern/entropy matching.",
    },
    {
        "name": "vol",
        "location": "host",
        "binary": "vol",
        "official_source": "Volatility Foundation Volatility 3 (pipx under kali)",
        "purpose": "Defensive memory forensics framework for analyzing memory images.",
        "question_answered": "What processes, sockets, and artifacts exist in a forensic memory capture?",
        "supported_arguments": ["-h", "-f <memory_image>", "<plugin>"],
        "input_schema": {"image_path": "local_memory_dump"},
        "output_schema": {"artifacts": "table_or_json"},
        "inputs": ["local memory dump"],
        "outputs": ["Forensic artifact tables"],
        "dependencies": ["python3"],
        "capabilities": ["memory_forensics", "dfir"],
        "applicable_agents": ["Agent 10", "Agent 15"],
        "phases": ["P10"],
        "resource_cost": "Medium",
        "limits": "Offline forensic image analysis only.",
        "security_restrictions": "Read-only local artifact analysis.",
        "limitations": "Requires OS symbol tables for target kernel.",
    },
    {
        "name": "checksec",
        "location": "host",
        "binary": "checksec",
        "official_source": "Kali checksec package (/usr/bin/checksec)",
        "purpose": "Defensive binary hardening auditor (RELRO, Canary, NX, PIE, Fortify).",
        "question_answered": "Are local compiled binaries built with standard memory-safety mitigations?",
        "supported_arguments": ["--version", "--file=<binary>"],
        "input_schema": {"binary_path": "local_elf_file"},
        "output_schema": {"mitigations": "json_or_text"},
        "inputs": ["local ELF binary"],
        "outputs": ["Hardening mitigation report"],
        "dependencies": ["readelf"],
        "capabilities": ["binary_hardening_audit"],
        "applicable_agents": ["Agent 10"],
        "phases": ["P05"],
        "resource_cost": "Negligible",
        "limits": "Read-only ELF header inspection.",
        "security_restrictions": "Strictly static local inspection.",
        "limitations": "Checks compiler hardening flags only.",
    },
    {
        "name": "holehe",
        "location": "host",
        "binary": "holehe",
        "official_source": "megadose/holehe (GPL-3.0, pipx under kali)",
        "purpose": "Passive OSINT email registration checker for authorized exposure reviews.",
        "question_answered": "Which public services reflect an authorized organization's test email exposure?",
        "supported_arguments": ["--help", "<email>"],
        "input_schema": {"email": "authorized_email"},
        "output_schema": {"services": "list"},
        "inputs": ["authorized email"],
        "outputs": ["OSINT service exposure list"],
        "dependencies": ["python3"],
        "capabilities": ["osint"],
        "applicable_agents": ["Agent 02"],
        "phases": ["P02"],
        "resource_cost": "Low",
        "limits": "Rate-limited passive OSINT only.",
        "security_restrictions": "Strictly authorized OSINT scope.",
        "limitations": "Subject to third-party rate limits.",
    },
    {
        "name": "maigret",
        "location": "host",
        "binary": "maigret",
        "official_source": "soxoj/maigret (MIT, pipx under kali)",
        "purpose": "Passive OSINT username footprint analyzer for authorized investigations.",
        "question_answered": "Where does a target public handle appear across public platforms?",
        "supported_arguments": ["--version", "--help"],
        "input_schema": {"username": "handle"},
        "output_schema": {"profiles": "json"},
        "inputs": ["public handle"],
        "outputs": ["OSINT footprint report"],
        "dependencies": ["python3"],
        "capabilities": ["osint"],
        "applicable_agents": ["Agent 02"],
        "phases": ["P02"],
        "resource_cost": "Low",
        "limits": "Passive OSINT only.",
        "security_restrictions": "Strictly authorized OSINT scope.",
        "limitations": "Requires external network access.",
    },
    {
        "name": "whatweb",
        "location": "host",
        "binary": "/usr/bin/whatweb",
        "official_source": "Morningstar Security WhatWeb",
        "purpose": "Read-only passive web technology, framework, and HTTP header fingerprinting (aggression level 1).",
        "question_answered": "Which web frameworks, servers, and technologies power the authorized target?",
        "supported_arguments": ["--aggression=1", "--no-errors", "--color=never", "--log-json=-", "<url>"],
        "input_schema": {"url": "authorized_url"},
        "output_schema": {"json": "list[dict]"},
        "inputs": ["authorized URL"],
        "outputs": ["Structured technology fingerprints JSON"],
        "dependencies": ["whatweb"],
        "capabilities": ["tech_fingerprinting", "web_recon"],
        "applicable_agents": ["Agent 02", "Agent 10"],
        "phases": ["P02", "P05"],
        "resource_cost": "Very Low",
        "limits": "Passive single-request mode (aggression=1); 15s timeout.",
        "security_restrictions": "Strict ScopeManifest enforcement; read-only HTTP GET only.",
        "limitations": "Single-page passive fingerprint only.",
    },
    {
        "name": "wafw00f",
        "location": "host",
        "binary": "/usr/bin/wafw00f",
        "official_source": "EnableSecurity WAFW00F",
        "purpose": "Read-only Web Application Firewall (WAF) and CDN edge posture detection.",
        "question_answered": "Is the authorized web application protected by a WAF or CDN edge layer?",
        "supported_arguments": ["-T", "8", "--no-colors", "-f", "json", "-o", "-", "<url>"],
        "input_schema": {"url": "authorized_url"},
        "output_schema": {"json": "list[dict]"},
        "inputs": ["authorized URL"],
        "outputs": ["WAF detection JSON"],
        "dependencies": ["wafw00f"],
        "capabilities": ["waf_detection", "infra_posture"],
        "applicable_agents": ["Agent 10", "Agent 02"],
        "phases": ["P02", "P05"],
        "resource_cost": "Very Low",
        "limits": "Bounded 8s timeout; read-only edge detection.",
        "security_restrictions": "Strict ScopeManifest enforcement.",
        "limitations": "Detects known WAF signatures only.",
    },
    # ---- Expanded Cloud, Container & Kubernetes Profiles (Additive) ----
    {
        "name": "prowler",
        "location": "host",
        "binary": "prowler",
        "official_source": "prowler-cloud/prowler (Apache-2.0)",
        "purpose": "Read-only AWS/Azure/GCP/Kubernetes cloud posture & CIS benchmark auditor.",
        "question_answered": "Which cloud IAM, storage, encryption, or network posture controls fail CIS benchmarks?",
        "supported_arguments": ["aws", "azure", "gcp", "kubernetes", "--output-formats", "json-ocsf"],
        "input_schema": {"provider": "aws|azure|gcp|kubernetes", "profile": "authorized_cloud_profile"},
        "output_schema": {"findings": "json-ocsf"},
        "inputs": ["Authorized read-only cloud credentials"],
        "outputs": ["Structured cloud misconfiguration findings"],
        "dependencies": ["prowler"],
        "capabilities": ["cloud_posture_audit", "k8s_posture_audit", "cis_compliance"],
        "applicable_agents": ["Agent 10", "Agent 11"],
        "phases": ["P05"],
        "resource_cost": "Medium",
        "limits": "Read-only cloud API calls; bounded per-service timeout.",
        "security_restrictions": "Requires explicit authorized cloud account/profile; zero mutations.",
        "limitations": "Requires provider-specific read-only credentials.",
    },
    {
        "name": "checkov",
        "location": "host",
        "binary": "checkov",
        "official_source": "bridgecrewio/checkov (Apache-2.0)",
        "purpose": "Static Infrastructure-as-Code (Terraform, CloudFormation, Kubernetes, Dockerfile, Helm) security scanner.",
        "question_answered": "Which IaC templates contain misconfigured IAM, public exposure, or missing encryption?",
        "supported_arguments": ["-d", "<path>", "-o", "json", "--quiet"],
        "input_schema": {"directory": "local_iac_path"},
        "output_schema": {"results": "json"},
        "inputs": ["Local IaC directory or manifest"],
        "outputs": ["Static IaC policy check results JSON"],
        "dependencies": ["checkov"],
        "capabilities": ["iac_static_audit", "k8s_manifest_audit", "dockerfile_audit"],
        "applicable_agents": ["Agent 10", "Agent 11"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Strictly offline static filesystem scan.",
        "security_restrictions": "Read-only local source inspection; no network access required.",
        "limitations": "Static manifest inspection only; does not verify live cluster state.",
    },
    {
        "name": "kube-bench",
        "location": "host",
        "binary": "kube-bench",
        "official_source": "aquasecurity/kube-bench (Apache-2.0)",
        "purpose": "CIS Kubernetes Benchmark node and control-plane configuration checker.",
        "question_answered": "Does the authorized Kubernetes cluster comply with CIS hardening benchmarks?",
        "supported_arguments": ["run", "--json"],
        "input_schema": {"targets": "master|node|etcd|policies"},
        "output_schema": {"controls": "json"},
        "inputs": ["Authorized cluster config/node"],
        "outputs": ["CIS Kubernetes benchmark JSON"],
        "dependencies": ["kube-bench"],
        "capabilities": ["k8s_cis_benchmark", "container_host_audit"],
        "applicable_agents": ["Agent 10", "Agent 11"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Read-only host/kubeconfig checks.",
        "security_restrictions": "Authorized cluster targets only; zero cluster mutations.",
        "limitations": "Requires authorized cluster or node access.",
    },
    {
        "name": "kube-hunter",
        "location": "host",
        "binary": "kube-hunter",
        "official_source": "aquasecurity/kube-hunter (Apache-2.0)",
        "purpose": "Read-only Kubernetes cluster attack-surface discovery & exposure scanner.",
        "question_answered": "Are Kubernetes APIs, kubelet, or dashboard ports exposed without proper RBAC?",
        "supported_arguments": ["--remote", "<host>", "--report", "json"],
        "input_schema": {"remote": "authorized_k8s_host"},
        "output_schema": {"vulnerabilities": "json"},
        "inputs": ["Authorized Kubernetes host/CIDR"],
        "outputs": ["Kubernetes exposure JSON"],
        "dependencies": ["kube-hunter"],
        "capabilities": ["k8s_exposure_audit", "cluster_recon"],
        "applicable_agents": ["Agent 10", "Agent 11"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Passive/non-active mode by default unless approved.",
        "security_restrictions": "Strictly bound by ScopeManifest; active mode requires approval.",
        "limitations": "Network reachability to cluster endpoints required.",
    },
    {
        "name": "docker-bench-security",
        "location": "host",
        "binary": "docker-bench-security",
        "official_source": "docker/docker-bench-security (Apache-2.0)",
        "purpose": "CIS Docker Benchmark host, daemon, and container runtime security checker.",
        "question_answered": "Are Docker daemon and container runtime settings hardened per CIS Docker Benchmark?",
        "supported_arguments": ["-l", "<logfile>"],
        "input_schema": {"scope": "authorized_docker_host"},
        "output_schema": {"checks": "json_or_log"},
        "inputs": ["Authorized Docker host"],
        "outputs": ["CIS Docker hardening audit log"],
        "dependencies": ["docker-bench-security"],
        "capabilities": ["docker_cis_benchmark", "container_host_audit"],
        "applicable_agents": ["Agent 10", "Agent 11"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Read-only configuration inspection.",
        "security_restrictions": "Authorized Docker hosts only; never mutates containers.",
        "limitations": "Checks host daemon configuration only.",
    },
    # ---- Expanded CTF, Reverse Engineering & Forensics Profiles (Static/Isolated Only) ----
    {
        "name": "ghidra",
        "location": "host",
        "binary": "ghidra",
        "official_source": "NationalSecurityAgency/ghidra (Apache-2.0)",
        "purpose": "Static binary disassembly and decompilation framework (headless analyzer for isolated artifacts).",
        "question_answered": "What static control flow, unsafe sinks, or hardcoded logic exist inside an authorized binary artifact?",
        "supported_arguments": ["analyzeHeadless", "<project_dir>", "<project_name>", "-import", "<binary>"],
        "input_schema": {"binary_path": "local_artifact_path"},
        "output_schema": {"decompilation": "text_or_json"},
        "inputs": ["Local binary artifact"],
        "outputs": ["Static disassembly & decompilation"],
        "dependencies": ["ghidra"],
        "capabilities": ["static_reverse_engineering", "binary_decompilation", "ctf_re"],
        "applicable_agents": ["Agent 10"],
        "phases": ["P05"],
        "resource_cost": "High",
        "limits": "Strictly static analysis; NEVER executes untrusted binaries on the host.",
        "security_restrictions": "Read-only static analysis on authorized local artifacts only.",
        "limitations": "Requires JVM memory budget for large binaries.",
    },
    {
        "name": "radare2",
        "location": "host",
        "binary": "radare2",
        "official_source": "radareorg/radare2 (LGPL-3.0)",
        "purpose": "Scriptable static binary analysis, symbol inspection, and disassembly engine.",
        "question_answered": "Which symbols, imports, strings, and disassembly functions appear in a local binary?",
        "supported_arguments": ["-q", "-c", "aaa; afl; ii; iz", "<binary>"],
        "input_schema": {"binary_path": "local_artifact_path"},
        "output_schema": {"analysis": "json_or_text"},
        "inputs": ["Local binary artifact"],
        "outputs": ["Functions, imports, and strings analysis"],
        "dependencies": ["radare2"],
        "capabilities": ["static_reverse_engineering", "binary_inspection", "ctf_re"],
        "applicable_agents": ["Agent 10"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Read-only static inspection; never executes untrusted binaries on host.",
        "security_restrictions": "Strictly static analysis inside isolated artifact dir.",
        "limitations": "Complex obfuscated binaries may require manual review.",
    },
    {
        "name": "gdb",
        "location": "host",
        "binary": "gdb",
        "official_source": "GNU Project Debugger (GPL-3.0)",
        "purpose": "Binary debugger for isolated sandbox/CTF debugging of authorized test binaries.",
        "question_answered": "How does a controlled binary behave at specific instruction/memory boundaries inside an isolated sandbox?",
        "supported_arguments": ["--batch", "-ex", "info functions", "<binary>"],
        "input_schema": {"binary_path": "sandbox_binary_path"},
        "output_schema": {"debug_output": "text"},
        "inputs": ["Authorized CTF/test binary"],
        "outputs": ["Debugger symbol/register output"],
        "dependencies": ["gdb"],
        "capabilities": ["binary_debugging", "ctf_pwn", "ctf_re"],
        "applicable_agents": ["Agent 10"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Static symbol inspection on host; dynamic execution ONLY inside isolated Docker --network none sandbox.",
        "security_restrictions": "NEVER execute untrusted binaries directly on host.",
        "limitations": "Dynamic execution requires isolated sandbox.",
    },
    {
        "name": "binwalk",
        "location": "host",
        "binary": "binwalk",
        "official_source": "ReFirmLabs/binwalk (MIT)",
        "purpose": "Static firmware and binary file signature/embedded-filesystem analyzer.",
        "question_answered": "What embedded filesystems, archives, or signatures exist inside a firmware or forensic image?",
        "supported_arguments": ["-B", "<artifact>"],
        "input_schema": {"artifact_path": "local_file"},
        "output_schema": {"signatures": "text"},
        "inputs": ["Local firmware or binary file"],
        "outputs": ["Embedded signature table"],
        "dependencies": ["binwalk"],
        "capabilities": ["firmware_analysis", "digital_forensics", "ctf_forensics"],
        "applicable_agents": ["Agent 10"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Read-only signature scan by default; extraction strictly inside temp dir.",
        "security_restrictions": "Never executes extracted artifacts on host.",
        "limitations": "Encrypted firmware segments require separate key analysis.",
    },
    {
        "name": "pwntools",
        "location": "host",
        "binary": "python3",
        "official_source": "Gallopsled/pwntools (MIT)",
        "purpose": "ELF/binary metadata inspection and isolated CTF protocol helper library.",
        "question_answered": "What ELF protections, GOT/PLT entries, and binary metadata exist in an authorized CTF artifact?",
        "supported_arguments": ["-c", "import pwn; print(pwn.ELF('<binary>').checksec())"],
        "input_schema": {"binary_path": "local_elf_artifact"},
        "output_schema": {"elf_metadata": "text"},
        "inputs": ["Authorized local CTF ELF binary"],
        "outputs": ["ELF checksec & symbol metadata"],
        "dependencies": ["python3"],
        "capabilities": ["binary_hardening_audit", "ctf_pwn"],
        "applicable_agents": ["Agent 10"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Isolated CTF node only; never run against unauthorized targets.",
        "security_restrictions": "Strictly confined to isolated CTF workspace.",
        "limitations": "Requires pwntools Python package when installed.",
    },
    # ---- Expanded Active Directory & Network Assessment Profiles (Authorized Scope Only) ----
    {
        "name": "netexec",
        "location": "host",
        "binary": "netexec",
        "official_source": "Pennyw0rth/NetExec (BSD-2-Clause)",
        "purpose": "Authorized Active Directory, SMB, LDAP, and WinRM security posture enumeration.",
        "question_answered": "Are SMB signing, LDAP signing, or authorized AD identity controls misconfigured?",
        "supported_arguments": ["smb", "<target>", "--gen-relay-list"],
        "input_schema": {"protocol": "smb|ldap|winrm", "target": "authorized_internal_ip"},
        "output_schema": {"results": "text"},
        "inputs": ["Authorized internal AD/SMB target"],
        "outputs": ["SMB/LDAP security posture report"],
        "dependencies": ["netexec"],
        "capabilities": ["ad_posture_audit", "smb_security", "network_service_audit"],
        "applicable_agents": ["Agent 02", "Agent 10"],
        "phases": ["P02", "P05"],
        "resource_cost": "Low-Medium",
        "limits": "Read-only enumeration by default; credentialed or intrusive modules require explicit approval.",
        "security_restrictions": "Strictly bound by ScopeManifest & internal engagement authorization; zero brute force.",
        "limitations": "Requires authorized internal network reachability.",
    },
    {
        "name": "smbmap",
        "location": "host",
        "binary": "smbmap",
        "official_source": "ShawnDEvans/smbmap (GPL-3.0)",
        "purpose": "Read-only SMB share permission and guest-access auditor for authorized internal scopes.",
        "question_answered": "Which SMB shares permit unauthorized anonymous or overly permissive read/write access?",
        "supported_arguments": ["-H", "<target>"],
        "input_schema": {"host": "authorized_internal_ip"},
        "output_schema": {"shares": "text"},
        "inputs": ["Authorized SMB host"],
        "outputs": ["SMB share permissions table"],
        "dependencies": ["smbmap"],
        "capabilities": ["smb_security", "ad_posture_audit"],
        "applicable_agents": ["Agent 02", "Agent 10"],
        "phases": ["P02", "P05"],
        "resource_cost": "Low",
        "limits": "Read-only share listing; bounded timeout.",
        "security_restrictions": "Strictly authorized internal scope only; never modifies shares.",
        "limitations": "Requires TCP/445 reachability.",
    },
    {
        "name": "enum4linux-ng",
        "location": "host",
        "binary": "enum4linux-ng",
        "official_source": "cddmp/enum4linux-ng (GPL-3.0)",
        "purpose": "Structured SMB/RPC/LDAP enumeration for authorized Active Directory assessments.",
        "question_answered": "What domain policies, shares, and RPC/SMB metadata are exposed on an authorized Windows/Samba host?",
        "supported_arguments": ["-A", "-oJ", "-", "<target>"],
        "input_schema": {"host": "authorized_internal_ip"},
        "output_schema": {"enumeration": "json"},
        "inputs": ["Authorized internal AD/SMB host"],
        "outputs": ["Structured SMB/RPC/LDAP JSON"],
        "dependencies": ["enum4linux-ng"],
        "capabilities": ["ad_posture_audit", "smb_security", "identity_analysis"],
        "applicable_agents": ["Agent 02", "Agent 10"],
        "phases": ["P02", "P05"],
        "resource_cost": "Low",
        "limits": "Read-only enumeration; bounded timeout.",
        "security_restrictions": "Strictly bound by ScopeManifest.",
        "limitations": "Requires authorized internal network reachability.",
    },
    {
        "name": "ldapsearch",
        "location": "host",
        "binary": "ldapsearch",
        "official_source": "OpenLDAP ldapsearch",
        "purpose": "Read-only LDAP rootDSE and directory security configuration checker.",
        "question_answered": "Does the authorized directory server permit anonymous binds or cleartext LDAP without StartTLS?",
        "supported_arguments": ["-x", "-H", "ldap://<target>", "-s", "base", "-b", "", "namingContexts"],
        "input_schema": {"target": "authorized_ldap_host"},
        "output_schema": {"ldif": "text"},
        "inputs": ["Authorized LDAP server"],
        "outputs": ["rootDSE / LDAP security posture LDIF"],
        "dependencies": ["ldapsearch"],
        "capabilities": ["ad_posture_audit", "identity_analysis", "tls_audit"],
        "applicable_agents": ["Agent 02", "Agent 10"],
        "phases": ["P02", "P05"],
        "resource_cost": "Very Low",
        "limits": "Read-only base scope query; 10s timeout.",
        "security_restrictions": "Strictly authorized internal scope only.",
        "limitations": "Requires LDAP/LDAPS reachability.",
    },
    {
        "name": "amass",
        "location": "host_and_sandbox",
        "binary": "/usr/bin/amass",
        "official_source": "https://github.com/owasp-amass/amass",
        "purpose": "OWASP Amass v5 Open Asset Model (OAM) passive subdomain, DNS, ASN, and attack-surface mapping engine.",
        "question_answered": "Which subdomains, DNS relations, and ASN/netblock assets belong to the authorized root domain without expanding out of scope?",
        "supported_arguments": ["enum", "subs", "assoc", "track", "viz", "-d", "-rigid", "-nocolor", "-timeout", "-dir", "-names", "-ip", "-summary", "-list", "-version"],
        "input_schema": {"target": "authorized_public_domain", "amass_mode": "enum|list_sources"},
        "output_schema": {"subdomains_oam": [{"host": "fqdn", "ips": ["ip"], "source": "amass_oam", "in_scope": True}]},
        "inputs": ["Authorized root domain (-d)", "Temporary isolated OAM graph directory (-dir)"],
        "outputs": ["Scope-tagged subdomain & IP inventory JSON", "OAM relation triples"],
        "dependencies": ["amass"],
        "capabilities": ["passive_osint", "subdomain_discovery", "asn_intelligence", "dns_intelligence", "oam_asset_graph"],
        "applicable_agents": ["Agent 02", "Agent 03"],
        "phases": ["P02", "P03"],
        "resource_cost": "Low-Medium",
        "limits": "Passive default mode with `-rigid` scope lock and 1-minute idle cap (`-timeout 1`); active `-brute`/`-active` disabled in defensive adapter.",
        "security_restrictions": "Discovered hosts are NEVER auto-authorized; every returned FQDN is tagged via ScopeManifest.is_in_scope().",
        "limitations": "Skipped on localhost and raw IP targets.",
    },
]


def _probe_version(binary_path: str, tool_name: str) -> str:
    """Query actual executable version safely without shell=True."""
    schema = ADAPTER_SCHEMAS.get(tool_name)
    flag_candidates = [schema["version_flag"]] if schema else []
    if tool_name in ("strix", "semgrep", "trivy", "osv-scanner"):
        flag_candidates.append("--version")
    elif tool_name in ("httpx-toolkit", "katana", "subfinder", "amass", "dnsx", "nuclei"):
        flag_candidates.append("-version")
    else:
        flag_candidates.extend(["version", "--version", "-v"])
    for flag in dict.fromkeys(flag_candidates):
        try:
            proc = subprocess.run([binary_path, flag], capture_output=True, text=True, timeout=4, check=False, env=_isolated_env())
            raw = _ANSI_RE.sub("", (proc.stdout or proc.stderr or "")).strip()
            lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
            for line in lines:
                if re.search(r"(?i)(?:version|v\d+\.\d+|\d+\.\d+\.\d+)", line) and not line.lower().startswith(("usage:", "unknown flag", "error:")):
                    return line[:90]
            for line in lines:
                if not set(line) <= set(" _/\\|()-`'.,") and not line.lower().startswith(("usage:", "unknown flag", "error:")):
                    return line[:90]
        except Exception:
            continue
    return "installed"


def inspect_registry() -> list[dict[str, Any]]:
    """Return unified tool registry with honest host executable & version verification (reusing fresh tool_health cache when available)."""
    cached_versions: dict[str, str] = {}
    if TOOL_HEALTH_PATH.is_file():
        try:
            th_d = json.loads(TOOL_HEALTH_PATH.read_text(encoding="utf-8"))
            for t in (th_d.get("tools") or []):
                if t.get("operational_status") == "working" and t.get("version"):
                    cached_versions[str(t["name"]).lower()] = str(t["version"])
        except Exception:
            pass
    out = []
    seen_names: set[str] = set()
    for entry in TOOL_CATALOG:
        rec = dict(entry)
        seen_names.add(entry["name"].lower())
        if entry["location"] == "host":
            b = shutil.which(entry["binary"]) or (entry["binary"] if Path(entry["binary"]).is_file() else "")
            rec["available"] = bool(b)
            rec["resolved_path"] = b or ""
            if b:
                probe_bin = str(Path(os.environ.get("STRIX_HOME") or Path.home() / ".strix-phase49") / "bin/strix.real") if entry["name"] == "strix" else b
                rec["version"] = cached_versions.get(entry["name"].lower()) or _probe_version(probe_bin, entry["name"])
            else:
                rec["version"] = "missing"
        else:
            b = shutil.which(entry["binary"]) or ""
            rec["available"] = bool(b)
            rec["resolved_path"] = b or f"sandbox_only:{entry['binary']}"
            rec["version"] = (cached_versions.get(entry["name"].lower()) or _probe_version(b, entry["name"])) if b else "sandbox_only_unverified_from_host"
        out.append(rec)

    # Merge verified host security tools from ~/.strix/skill-registry/bounty_tools_inventory.json (re-verifying real PATH!)
    inv_p = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent)) / "skill-registry" / "bounty_tools_inventory.json"
    if inv_p.is_file():
        try:
            for item in json.loads(inv_p.read_text(encoding="utf-8")):
                tname = str(item.get("tool") or "").strip()
                if not tname or tname.lower() in seen_names:
                    continue
                seen_names.add(tname.lower())
                tpath = _resolve_tool_binary(tname) or shutil.which(tname) or ""
                if not tpath and item.get("path") and Path(str(item["path"])).is_file():
                    tpath = str(item["path"])
                avail = bool(tpath)
                ver_clean = (cached_versions.get(("httpx-toolkit" if tname == "httpx" else tname).lower()) or _probe_version(tpath, "httpx-toolkit" if tname == "httpx" else tname)) if avail else "missing"
                out.append({
                    "name": tname,
                    "location": "host",
                    "binary": tpath or tname,
                    "resolved_path": tpath,
                    "available": avail,
                    "official_source": str(item.get("url") or item.get("repo") or ""),
                    "version": ver_clean,
                    "purpose": f"{item.get('category', 'Security Tool')} ({item.get('repo', tname)})",
                    "question_answered": f"Catalogued {item.get('category', 'security')} tool.",
                    "supported_arguments": ["--help (verify per tool)"],
                    "input_schema": {"target": "authorized_scope_asset_or_file"},
                    "output_schema": {"output": "stdout_or_jsonl"},
                    "inputs": ["authorized target / artifact"],
                    "outputs": ["CLI / JSON output"],
                    "dependencies": [tname],
                    "capabilities": [str(item.get("category", "security")).lower().replace(" ", "_")],
                    "applicable_agents": [str(item.get("agent") or "Agent 02")],
                    "phases": ["P02", "P03", "P04", "P06"],
                    "resource_cost": "Low-Medium",
                    "limits": "Rate-limited & scoped by ScopeManifest",
                    "security_restrictions": "Requires explicit authorization & defensive adapter before execution.",
                    "limitations": "Host CLI tool; only allowlisted defensive adapters execute automatically.",
                })
        except Exception:
            pass
    return out


def select_tools_for_question(phase_id: str, feature_tags: set[str], completed_tools: set[str]) -> list[dict[str, Any]]:
    """Select verified available defensive tools for the current phase & observed features."""
    verified = {t["name"]: t for t in inspect_registry()}
    chosen = []
    for t in TOOL_CATALOG:
        if phase_id not in t["phases"]:
            continue
        if t["name"] in completed_tools:
            continue
        if not verified.get(t["name"], {}).get("available"):
            continue
        if t["name"] in ("semgrep", "gitleaks", "trivy", "osv-scanner") and not (feature_tags & {"code_repo", "local_repo", "iac"}):
            continue
        chosen.append(verified[t["name"]])
    return chosen


def _resolve_tool_binary(tool_name: str) -> str:
    """Resolve verified host executable path safely (avoiding Kali /usr/bin/httpx Python collision)."""
    if tool_name in ("httpx", "httpx-toolkit"):
        if Path("/usr/bin/httpx-toolkit").is_file():
            return "/usr/bin/httpx-toolkit"
        return shutil.which("httpx-toolkit") or ""
    schema = ADAPTER_SCHEMAS.get(tool_name)
    cand = schema["binary"] if schema else tool_name
    if cand.startswith("/") and Path(cand).is_file():
        return cand
    return shutil.which(cand) or ""


def run_verified_defensive_tool(
    tool_name: str,
    target: str,
    *,
    record_type: str = "A",
    port: int = 443,
    stdin_text: str | None = None,
    jsluice_mode: str = "urls",
    amass_mode: str = "enum",
    approved: bool = False,
    persist_evidence: bool = True,
    store: Any | None = None,
    manifest: Any | None = None,
    exec_id: str = "DEF-TOOL",
    phase_id: str = "P05",
    run_id: str = "",
    timeout: int = 30,
) -> dict[str, Any]:
    """
    Execute an allowlisted defensive/read-only host tool safely:
      - Executable & version verification
      - Argument schema validation (shell=False, no user-injected flags)
      - Deterministic ScopeManifest & rate/concurrency limit enforcement
      - Human approval enforcement for nuclei
      - Process isolation (start_new_session=True, sanitized credential-free env, timeouts)
      - Structured output parsing, redaction, SHA-256 evidence persistence & SQLite audit logging
    """
    from enterprise.safety import check_emergency_stop, is_in_scope, is_ip_address, redact_sensitive, verify_target_consistency
    if store is not None and hasattr(store, "project_dir") and check_emergency_stop(store.project_dir):
        return {"ok": False, "tool": tool_name, "error": "emergency_stop_active"}
    if manifest is not None and tool_name not in ("semgrep", "gitleaks", "trivy", "osv-scanner", "jsluice") and not (tool_name == "amass" and amass_mode == "oam_self_test"):
        cli_t = (os.environ.get("STRIX_CLI_TARGET", "") or getattr(manifest, "cli_target", "")).strip()
        if cli_t:
            ok_con, inc_con = verify_target_consistency(
                cli_t,
                manifest=manifest,
                observed_target=target,
                component=f"tool_registry:{tool_name}",
                project_dir=(store.project_dir if (store is not None and hasattr(store, "project_dir")) else None),
            )
            if not ok_con:
                return {"ok": False, "tool": tool_name, "error": f"TARGET_SCOPE_MISMATCH:{inc_con.get('reason')}", "mismatch": inc_con}
    from enterprise.state import new_id, utc_now

    canon_name = "httpx-toolkit" if tool_name == "httpx" else tool_name
    if canon_name not in ADAPTER_SCHEMAS:
        return {"ok": False, "tool": tool_name, "error": f"tool_not_in_defensive_allowlist:{tool_name}"}

    schema = ADAPTER_SCHEMAS[canon_name]
    bin_path = _resolve_tool_binary(canon_name)
    if not bin_path:
        return {"ok": False, "tool": canon_name, "error": "executable_not_found"}

    # Human approval gate for tools marked requires_approval=True (e.g. nuclei)
    if schema.get("requires_approval"):
        is_approved = bool(approved) or (store is not None and store.is_phase_approved("P06"))
        if not is_approved:
            return {
                "ok": False,
                "tool": canon_name,
                "requires_human_approval": True,
                "error": f"human_approval_required_for_{canon_name}",
            }

    max_rps = max(1, min(10, int(getattr(manifest, "max_requests_per_sec", 5) or 5)))
    max_conc = max(1, min(5, int(getattr(manifest, "max_concurrency", 2) or 2)))

    cmd: list[str]
    proc_input: str | None = None
    tmp_js_file: Path | None = None
    tmp_amass_dir: Path | None = None
    if canon_name == "dig":
        host = target.strip().lower()
        rtype = record_type.strip().upper()
        if not _SAFE_HOST_RE.match(host) or rtype not in _SAFE_DNS_TYPES:
            return {"ok": False, "tool": canon_name, "error": "invalid_dns_arguments"}
        if manifest is not None:
            ok_sc, reason = is_in_scope(host, manifest)
            if not ok_sc:
                return {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
        cmd = [bin_path, "+short", rtype, host]
    elif canon_name == "dnsx":
        host = target.strip().lower()
        if not _SAFE_HOST_RE.match(host):
            return {"ok": False, "tool": canon_name, "error": "invalid_dns_arguments"}
        if manifest is not None:
            ok_sc, reason = is_in_scope(host, manifest)
            if not ok_sc:
                return {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
        cmd = [bin_path, "-silent", "-json", "-a", "-aaaa", "-cname", "-mx", "-txt", "-rl", str(max_rps)]
        proc_input = host + "\n"
    elif canon_name == "openssl":
        host = target.strip().lower()
        if not _SAFE_HOST_RE.match(host) or not (1 <= int(port) <= 65535):
            return {"ok": False, "tool": canon_name, "error": "invalid_tls_arguments"}
        if manifest is not None:
            ok_sc, reason = is_in_scope(host, manifest)
            if not ok_sc:
                return {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
        cmd = [bin_path, "s_client", "-connect", f"{host}:{int(port)}", "-servername", host]
        proc_input = ""
    elif canon_name == "httpx-toolkit":
        url = target.strip()
        if not _SAFE_URL_RE.match(url):
            return {"ok": False, "tool": canon_name, "error": "invalid_url_argument"}
        if manifest is not None:
            ok_sc, reason = is_in_scope(url, manifest)
            if not ok_sc:
                return {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
        cmd = [
            bin_path, "-u", url, "-json", "-silent", "-status-code", "-title",
            "-tech-detect", "-content-length", "-rl", str(max_rps), "-timeout", "8", "-no-color", "-duc",
        ]
        if os.environ.get("STRIX_EGRESS_PROXY", "").strip():
            cmd.extend(["-http-proxy", os.environ["STRIX_EGRESS_PROXY"].strip()])
    elif canon_name == "katana":
        url = target.strip()
        if not _SAFE_URL_RE.match(url):
            return {"ok": False, "tool": canon_name, "error": "invalid_url_argument"}
        if manifest is not None:
            ok_sc, reason = is_in_scope(url, manifest)
            if not ok_sc:
                return {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
        cmd = [
            bin_path, "-u", url, "-d", "2", "-fs", "fqdn", "-jc", "-silent", "-j",
            "-rl", str(max_rps), "-c", str(max_conc), "-timeout", "8", "-ct", "12",
            "-ef", "png,jpg,jpeg,gif,svg,css,woff,woff2,ico", "-nc", "-duc",
        ]
        if os.environ.get("STRIX_EGRESS_PROXY", "").strip():
            cmd.extend(["-proxy", os.environ["STRIX_EGRESS_PROXY"].strip()])
    elif canon_name == "subfinder":
        host = target.strip().lower()
        if not _SAFE_HOST_RE.match(host):
            return {"ok": False, "tool": canon_name, "error": "invalid_domain_argument"}
        if is_ip_address(host) or host in ("localhost", "127.0.0.1"):
            return {"ok": True, "tool": canon_name, "binary": bin_path, "version": _probe_version(bin_path, canon_name), "items_count": 0, "parsed": [], "skipped": "passive_osint_skipped_for_ip_or_localhost"}
        if manifest is not None:
            ok_sc, reason = is_in_scope(host, manifest)
            if not ok_sc:
                return {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
        cmd = [bin_path, "-d", host, "-silent", "-json", "-timeout", "10", "-nc", "-duc"]
    elif canon_name == "amass":
        import tempfile as _tempfile
        tmp_amass_dir = Path(_tempfile.mkdtemp(prefix="strix_amass_oam_"))
        if amass_mode == "oam_self_test":
            cmd = [bin_path, "subs", "-names", "-nocolor", "-dir", str(tmp_amass_dir)]
        else:
            host = target.strip().lower()
            if not _SAFE_HOST_RE.match(host):
                shutil.rmtree(tmp_amass_dir, ignore_errors=True)
                return {"ok": False, "tool": canon_name, "error": "invalid_domain_argument"}
            if is_ip_address(host) or host in ("localhost", "127.0.0.1"):
                shutil.rmtree(tmp_amass_dir, ignore_errors=True)
                return {"ok": True, "tool": canon_name, "binary": bin_path, "version": _probe_version(bin_path, canon_name), "items_count": 0, "parsed": [], "skipped": "passive_osint_skipped_for_ip_or_localhost"}
            if manifest is not None:
                ok_sc, reason = is_in_scope(host, manifest)
                if not ok_sc:
                    shutil.rmtree(tmp_amass_dir, ignore_errors=True)
                    return {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
            cmd = [bin_path, "enum", "-rigid", "-nocolor", "-timeout", "1", "-dir", str(tmp_amass_dir), "-d", host]
    elif canon_name == "jsluice":
        import tempfile as _tempfile
        mode_clean = "secrets" if jsluice_mode == "secrets" else "urls"
        if stdin_text is not None:
            tf = _tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False)
            tf.write(stdin_text)
            tf.close()
            tmp_js_file = Path(tf.name)
            cmd = [bin_path, mode_clean, str(tmp_js_file)]
        else:
            local_f = Path(target).expanduser().resolve()
            if not local_f.is_file():
                return {"ok": False, "tool": canon_name, "error": f"local_file_or_stdin_required:{target}"}
            cmd = [bin_path, mode_clean, str(local_f)]
    elif canon_name == "whatweb":
        url = target.strip()
        if not _SAFE_URL_RE.match(url):
            return {"ok": False, "tool": canon_name, "error": "invalid_url_argument"}
        if manifest is not None:
            ok_sc, reason = is_in_scope(url, manifest)
            if not ok_sc:
                return {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
        cmd = [
            bin_path, "--aggression=1", "--no-errors", "--color=never",
            "--open-timeout=8", "--read-timeout=10", "--max-redirects=3",
            "--log-json=-",
        ]
        if os.environ.get("STRIX_EGRESS_PROXY", "").strip():
            _ww_proxy = os.environ["STRIX_EGRESS_PROXY"].strip().removeprefix("http://").removeprefix("https://").rstrip("/")
            if _ww_proxy:
                cmd.extend(["--proxy", _ww_proxy])
        cmd.append(url)
    elif canon_name == "wafw00f":
        url = target.strip()
        if not _SAFE_URL_RE.match(url):
            return {"ok": False, "tool": canon_name, "error": "invalid_url_argument"}
        if manifest is not None:
            ok_sc, reason = is_in_scope(url, manifest)
            if not ok_sc:
                return {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
        cmd = [bin_path, "-T", "8", "--no-colors", "-f", "json", "-o", "-"]
        if os.environ.get("STRIX_EGRESS_PROXY", "").strip():
            cmd.extend(["-p", os.environ["STRIX_EGRESS_PROXY"].strip()])
        cmd.append(url)
    elif canon_name == "nuclei":
        url = target.strip()
        if not _SAFE_URL_RE.match(url):
            return {"ok": False, "tool": canon_name, "error": "invalid_url_argument"}
        if manifest is not None:
            ok_sc, reason = is_in_scope(url, manifest)
            if not ok_sc:
                return {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
        tpl_root = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent)) / "skill-sources" / "nuclei-templates"
        curated_tpls = [
            tpl_root / "http" / "misconfiguration" / "http-missing-security-headers.yaml",
            tpl_root / "http" / "exposures" / "apis" / "openapi.yaml",
            tpl_root / "http" / "exposures" / "apis" / "swagger-api.yaml",
        ]
        existing_tpls = [str(p) for p in curated_tpls if p.is_file()]
        cmd = [bin_path, "-u", url]
        if existing_tpls:
            for tp in existing_tpls:
                cmd.extend(["-t", tp])
        else:
            cmd.extend(["-tags", "headers,cors,misconfig"])
        cmd.extend([
            "-severity", "info,low,medium,high", "-jsonl", "-silent", "-nc", "-duc",
            "-rl", str(max_rps), "-c", str(max_conc), "-timeout", "5", "-retries", "0", "-mhe", "3",
        ])
        if os.environ.get("STRIX_EGRESS_PROXY", "").strip():
            cmd.extend(["-proxy", os.environ["STRIX_EGRESS_PROXY"].strip(), "-proxy-internal"])
    else:
        local_dir = Path(target).expanduser().resolve()
        if not local_dir.is_dir():
            return {"ok": False, "tool": canon_name, "error": f"local_directory_required:{target}"}
        if canon_name == "semgrep":
            cmd = [bin_path, "scan", "--config", "auto", "--json", "--quiet", "--metrics=off", str(local_dir)]
        elif canon_name == "gitleaks":
            cmd = [bin_path, "detect", "--source", str(local_dir), "--no-git", "--report-format", "json", "--report-path", "-", "--exit-code", "0"]
        elif canon_name == "trivy":
            cmd = [bin_path, "fs", "--scanners", "misconfig,secret", "--format", "json", "--quiet", str(local_dir)]
        else:
            cmd = [bin_path, "scan", "--format", "json", "-r", str(local_dir)]

    t0 = utc_now()
    try:
        eff_cmd = list(cmd)
        eff_env = _isolated_env()
        egress_unix = os.environ.get("STRIX_EGRESS_UNIX_SOCK", "").strip()
        if (
            egress_unix
            and Path(egress_unix).exists()
            and canon_name in ("httpx-toolkit", "katana", "whatweb", "wafw00f", "nuclei", "subfinder", "amass", "dnsx", "dig", "openssl")
        ):
            from nexus.netns_sandbox import build_netns_wrapped_command, is_netns_isolation_available
            if is_netns_isolation_available():
                eff_cmd, netns_env = build_netns_wrapped_command(eff_cmd, egress_unix)
                eff_env.update(netns_env)
        run_kwargs: dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "timeout": timeout,
            "check": False,
            "env": eff_env,
            "start_new_session": True,
        }
        if proc_input is not None:
            run_kwargs["input"] = proc_input
        else:
            run_kwargs["stdin"] = subprocess.DEVNULL
        proc = subprocess.run(eff_cmd, **run_kwargs)
        t1 = utc_now()
        clean_out_raw = _ANSI_RE.sub("", proc.stdout or "")
        raw_out = redact_sensitive(clean_out_raw)
        raw_err = redact_sensitive(_ANSI_RE.sub("", proc.stderr or ""))

        def _redact_obj(val: Any) -> Any:
            if isinstance(val, str):
                return redact_sensitive(val)
            if isinstance(val, list):
                return [_redact_obj(v) for v in val]
            if isinstance(val, dict):
                return {k: _redact_obj(v) for k, v in val.items()}
            return val

        parsed: Any = raw_out.splitlines()
        findings_count = 0
        if canon_name in ("semgrep", "gitleaks", "trivy", "osv-scanner") and clean_out_raw.strip():
            try:
                jdata = _redact_obj(json.loads(clean_out_raw))
                parsed = jdata
                if canon_name == "semgrep" and isinstance(jdata, dict):
                    findings_count = len(jdata.get("results") or [])
                elif canon_name == "gitleaks" and isinstance(jdata, list):
                    findings_count = len(jdata)
                elif canon_name == "trivy" and isinstance(jdata, dict):
                    findings_count = sum(len(r.get("Vulnerabilities") or []) + len(r.get("Misconfigurations") or []) for r in (jdata.get("Results") or []))
                elif canon_name == "osv-scanner" and isinstance(jdata, dict):
                    findings_count = sum(len(p.get("vulnerabilities") or []) for r in (jdata.get("results") or []) for p in (r.get("packages") or []))
            except json.JSONDecodeError:
                parsed = {"raw_lines": raw_out.splitlines()[:50]}
        elif canon_name in ("httpx-toolkit", "katana", "subfinder", "dnsx", "jsluice", "nuclei"):
            jsonl_items: list[dict[str, Any]] = []
            for ln in clean_out_raw.splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    obj = _redact_obj(json.loads(ln))
                    if not isinstance(obj, dict):
                        continue
                    # Enforce post-discovery scope filtering on katana & subfinder!
                    if canon_name == "katana" and manifest is not None:
                        ep_u = str((obj.get("request") or {}).get("endpoint") or obj.get("url") or "")
                        if ep_u:
                            ok_sc, _ = is_in_scope(ep_u, manifest)
                            if not ok_sc:
                                continue
                    elif canon_name == "subfinder" and manifest is not None:
                        h_found = str(obj.get("host") or "")
                        ok_sc, why_sc = is_in_scope(h_found, manifest)
                        obj["in_scope"] = ok_sc
                        obj["scope_reason"] = why_sc
                    jsonl_items.append(obj)
                except json.JSONDecodeError:
                    continue
            parsed = jsonl_items
            findings_count = len(jsonl_items)
        elif canon_name == "amass":
            if amass_mode == "oam_self_test":
                import sqlite3 as _sqlite3
                oam_entities: list[str] = []
                oam_edges: list[str] = []
                db_p = tmp_amass_dir / "asset.db" if tmp_amass_dir is not None else None
                if db_p is not None and db_p.is_file():
                    _con = _sqlite3.connect(f"file:{db_p}?mode=ro", uri=True)
                    try:
                        oam_entities = [r[0] for r in _con.execute("SELECT name FROM entity_type_lu ORDER BY name").fetchall()]
                        oam_edges = [r[0] for r in _con.execute("SELECT name FROM edge_type_lu ORDER BY name").fetchall()]
                    finally:
                        _con.close()
                parsed = {"mode": "oam_self_test", "oam_db_initialized": bool(db_p and db_p.is_file()), "entity_types": oam_entities, "edge_types": oam_edges}
                findings_count = len(oam_entities)
            else:
                host_q = target.strip().lower()
                am_hosts: dict[str, list[str]] = {}
                # 1. Query OAM graph via `amass subs -names -ip -nocolor -dir <oam_dir> -d <host>`
                if tmp_amass_dir is not None and tmp_amass_dir.is_dir():
                    try:
                        subs_proc = subprocess.run(
                            [bin_path, "subs", "-ip", "-nocolor", "-dir", str(tmp_amass_dir), "-d", host_q],
                            capture_output=True, text=True, timeout=min(10, max(3, timeout // 2)),
                            check=False, env=eff_env, stdin=subprocess.DEVNULL,
                        )
                        subs_out = _ANSI_RE.sub("", subs_proc.stdout or "")
                        for sln in subs_out.splitlines():
                            sln = sln.strip()
                            if not sln or " " not in sln and not sln.endswith(host_q):
                                if sln.endswith(host_q) and _SAFE_HOST_RE.match(sln):
                                    am_hosts.setdefault(sln.lower(), [])
                                continue
                            parts = sln.split()
                            cand_h = parts[0].strip().lower().rstrip(".")
                            if _SAFE_HOST_RE.match(cand_h) and (cand_h == host_q or cand_h.endswith("." + host_q)):
                                ips = [ip.strip() for ip in (parts[1].split(",") if len(parts) > 1 else []) if ip.strip()]
                                cur_ips = am_hosts.setdefault(cand_h, [])
                                for ip in ips:
                                    if ip not in cur_ips:
                                        cur_ips.append(ip)
                    except Exception:
                        pass
                # 2. Also extract `(FQDN)` triples emitted directly by Amass v5 `enum` stdout
                for eln in clean_out_raw.splitlines():
                    for m_fq in re.finditer(r"\b([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)\s+\(FQDN\)", eln):
                        fq = m_fq.group(1).lower().rstrip(".")
                        if fq == host_q or fq.endswith("." + host_q):
                            am_hosts.setdefault(fq, [])
                am_items: list[dict[str, Any]] = []
                for fq_h in sorted(am_hosts.keys()):
                    item_d: dict[str, Any] = {"host": fq_h, "ips": am_hosts[fq_h], "source": "amass_oam"}
                    if manifest is not None:
                        ok_sc, why_sc = is_in_scope(fq_h, manifest)
                        item_d["in_scope"] = ok_sc
                        item_d["scope_reason"] = why_sc
                    am_items.append(item_d)
                parsed = am_items
                findings_count = len(am_items)
        elif canon_name == "dig":
            parsed = [ln.strip() for ln in raw_out.splitlines() if ln.strip()]
            findings_count = len(parsed)
        elif canon_name == "whatweb":
            ww_items: list[dict[str, Any]] = []
            for ln in clean_out_raw.splitlines():
                ln = ln.strip()
                if not ln.startswith(("{", "[")):
                    continue
                try:
                    obj = _redact_obj(json.loads(ln))
                    if isinstance(obj, list):
                        ww_items.extend(x for x in obj if isinstance(x, dict))
                    elif isinstance(obj, dict):
                        ww_items.append(obj)
                except json.JSONDecodeError:
                    continue
            parsed = ww_items
            findings_count = sum(len((x.get("plugins") or {})) for x in ww_items) if ww_items else 0
        elif canon_name == "wafw00f":
            try:
                jstart = clean_out_raw.find("[")
                jdata = _redact_obj(json.loads(clean_out_raw[jstart:] if jstart >= 0 else clean_out_raw))
                parsed = jdata if isinstance(jdata, list) else [jdata]
                findings_count = len(parsed)
            except Exception:
                parsed = {"raw_lines": raw_out.splitlines()[:30]}
                findings_count = 0

        out_path = ""
        ev_id = ""
        ev_sha = ""
        if store is not None:
            log_dir = store.project_dir / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            lp = log_dir / f"{exec_id}_{canon_name}.txt"
            if isinstance(parsed, (dict, list)) and canon_name in (
                "semgrep", "gitleaks", "trivy", "osv-scanner", "httpx-toolkit", "katana",
                "subfinder", "amass", "dnsx", "jsluice", "nuclei", "whatweb", "wafw00f",
            ):
                payload_text = redact_sensitive(json.dumps(parsed, indent=2, default=str))
            else:
                payload_text = raw_out + ("\n" + raw_err if raw_err else "")
            lp.write_text(payload_text, encoding="utf-8")
            out_path = str(lp)
            pid = manifest.project_id if manifest is not None else (store.load_project() or {}).get("project_id", "PRJ")
            eff_run = run_id or str((store.load_dataset("active_run_meta", {}) or {}).get("run_id") or "")
            store.record_tool_log(
                pid, exec_id, phase_id, canon_name, redact_sensitive(" ".join(cmd)),
                proc.returncode, t0, t1, out_path, f"rc={proc.returncode}, items={findings_count}",
                run_id=eff_run,
            )
            if persist_evidence and payload_text.strip():
                ev_dir = store.project_dir / "evidence"
                ev_dir.mkdir(parents=True, exist_ok=True)
                ev_id = new_id("EV-TOOL")
                ev_path = ev_dir / f"{ev_id}_{canon_name}.txt"
                ev_body = (
                    f"EVIDENCE_ID: {ev_id}\nRUN_ID: {eff_run or 'N/A'}\nTOOL: {canon_name}\nCOMMAND: {redact_sensitive(' '.join(cmd))}\n"
                    f"TIMESTAMP: {t1}\nTARGET: {target}\nITEMS: {findings_count}\n---\n{payload_text[:20000]}\n"
                )
                ev_path.write_text(ev_body, encoding="utf-8")
                ev_sha = hashlib.sha256(ev_body.encode("utf-8")).hexdigest()
                ep_path = urllib.parse.urlparse(target).path or "/" if target.startswith(("http://", "https://")) else "/"
                store.record_evidence({
                    "evidence_id": ev_id,
                    "project_id": pid,
                    "run_id": eff_run,
                    "finding_id": "",
                    "phase_id": phase_id,
                    "target": target,
                    "endpoint": ep_path,
                    "http_method": "CLI",
                    "tool_used": canon_name,
                    "validation_result": f"rc={proc.returncode}, items={findings_count}",
                    "file_path": str(ev_path),
                    "sha256": ev_sha,
                    "timestamp": t1,
                    "metadata": {"exec_id": exec_id, "run_id": eff_run, "schema_category": schema["category"]},
                })

        return {
            "ok": True,
            "tool": canon_name,
            "binary": bin_path,
            "version": _probe_version(bin_path, canon_name),
            "command": cmd,
            "returncode": proc.returncode,
            "items_count": findings_count,
            "parsed": parsed,
            "log_path": out_path,
            "evidence_id": ev_id,
            "evidence_sha256": ev_sha,
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "tool": canon_name, "error": f"timeout_after_{timeout}s"}
    except Exception as exc:
        return {"ok": False, "tool": canon_name, "error": f"{type(exc).__name__}: {exc}"}
    finally:
        if tmp_js_file is not None:
            try:
                tmp_js_file.unlink(missing_ok=True)
            except Exception:
                pass
        if tmp_amass_dir is not None:
            try:
                shutil.rmtree(tmp_amass_dir, ignore_errors=True)
            except Exception:
                pass


# ==============================================================================
# TOOLCHAIN HEALTH & SELF-DIAGNOSTIC SUBSYSTEM
# ==============================================================================
import datetime as _dt

TOOL_HEALTH_PATH = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent)) / "skill-registry" / "tool_health.json"

# Canonical 24 security tools audited explicitly in the Capability Matrix (Part 9)
PART9_AUDIT_TOOLS: tuple[str, ...] = (
    "nmap", "nuclei", "nikto", "sqlmap", "ffuf", "arjun", "dalfox",
    "katana", "httpx-toolkit", "subfinder", "amass", "dnsx", "naabu",
    "feroxbuster", "gobuster", "whatweb", "wafw00f", "jsluice",
    "semgrep", "gitleaks", "trivy", "osv-scanner", "openssl", "burpsuite",
)

# Policy-restricted / approval-required active or offensive tools (NEVER auto-executed in Layer 1 defensive workers)
APPROVAL_RESTRICTED_TOOLS: frozenset[str] = frozenset({
    "nmap", "nuclei", "nikto", "sqlmap", "ffuf", "arjun", "dalfox",
    "naabu", "feroxbuster", "gobuster", "burpsuite",
})

# Adapters verified live by automated acceptance tests
TESTED_ADAPTER_TOOLS: frozenset[str] = frozenset({
    "dig", "openssl", "semgrep", "gitleaks", "trivy", "osv-scanner",
    "httpx-toolkit", "jsluice", "katana", "subfinder", "amass", "dnsx",
    "whatweb", "wafw00f", "nuclei",
    "strix-recon-pipeline", "strix-js-intel", "strix-posture-audit",
})

SAFE_ALTERNATIVES: dict[str, list[str]] = {
    "httpx": ["httpx-toolkit"],
    "gitleaks": ["detect-secrets", "trivy"],
    "detect-secrets": ["gitleaks", "trivy"],
    "trivy": ["osv-scanner"],
    "osv-scanner": ["trivy"],
    "semgrep": ["gitleaks", "detect-secrets"],
    "openssl": ["python3"],
    "dig": ["python3"],
    "trufflehog": ["gitleaks", "detect-secrets"],
    "grype": ["trivy", "osv-scanner"],
}


def _classify_install_source(resolved_path: str, symlink_dest: str, location: str) -> str:
    target_str = symlink_dest or resolved_path
    if "/root/" in target_str:
        return "root-user-space (/root/.local/bin)"
    if "$HOME/.local/share/pipx/" in target_str or "$HOME/.local/bin/" in resolved_path:
        if str(Path(os.environ.get("STRIX_HOME") or Path.home() / ".strix-phase49") / "") in target_str:
            return "strix-managed (~/.strix/)"
        if "/usr/bin/" in target_str:
            return "kali-apt (/usr/bin via ~/.local/bin shim)"
        return "pipx-kali (~/.local/bin)"
    if str(Path(os.environ.get("STRIX_HOME") or Path.home() / ".strix-phase49") / "") in target_str:
        return "strix-managed (~/.strix/)"
    if resolved_path.startswith(("/usr/bin/", "/usr/sbin/", "/bin/")):
        return "kali-apt (/usr/bin)"
    if resolved_path.startswith("/usr/local/bin/"):
        return "local-system (/usr/local/bin)"
    if location == "sandbox":
        return "sandbox-only"
    return "uninstalled"


def _find_broken_symlink_for_name(tool_name: str) -> tuple[str, str]:
    """Check PATH directories for a dangling or root-inaccessible symlink matching tool_name."""
    for d in ("$HOME/.local/bin", "/usr/local/bin", "/usr/bin", "/usr/sbin"):
        cand = Path(d) / tool_name
        if cand.is_symlink():
            dest = os.readlink(cand)
            if not cand.exists():
                return str(cand), dest
    return "", ""


def verify_tool_health(entry: dict[str, Any]) -> dict[str, Any]:
    """
    Perform real, non-intrusive health verification of a single tool as the current user (kali).
    Returns complete health schema: operational_status, permission_status, symlink_destination,
    path_resolution, version, missing_dependencies, safe_alternative, and last_health_check.
    """
    now = _dt.datetime.now(_dt.timezone.utc).isoformat()
    name = str(entry.get("name") or "").strip()
    binary = str(entry.get("binary") or name).strip()
    location = str(entry.get("location") or "host")
    deps = list(entry.get("dependencies") or [])

    path_resolution = shutil.which(name) or ""
    if binary.startswith("/") and Path(binary).exists():
        resolved = binary
    elif name == "httpx-toolkit" and Path("/usr/bin/httpx-toolkit").is_file():
        resolved = "/usr/bin/httpx-toolkit"
    elif name == "python-httpx" and Path("/usr/bin/httpx").is_file():
        resolved = "/usr/bin/httpx"
    else:
        resolved = shutil.which(binary) or path_resolution or ""

    symlink_dest = ""
    broken_link_path = ""
    if resolved and Path(resolved).is_symlink():
        try:
            symlink_dest = os.readlink(resolved)
        except OSError:
            symlink_dest = ""
    elif not resolved:
        broken_link_path, symlink_dest = _find_broken_symlink_for_name(name)

    missing_deps = [d for d in deps if d != name and not shutil.which(d) and d not in ("python3", "bind9-dnsutils")]

    operational_status = "missing"
    permission_status = "missing"
    version = "missing"
    error_detail = ""
    available = False

    if location == "sandbox" and not resolved:
        # Check verified STRIX sandbox scripts via nexus.docker_adapters before marking unverified
        adapter_key = name.split("/")[0].strip()
        try:
            from nexus.docker_adapters import DOCKER_ADAPTER_SPECS, inspect_adapter_help
            if adapter_key in DOCKER_ADAPTER_SPECS:
                aspec = DOCKER_ADAPTER_SPECS[adapter_key]
                script_p = Path(str(aspec.get("script") or ""))
                if script_p.is_file():
                    h = inspect_adapter_help(adapter_key, in_docker=False, timeout=8)
                    if h.get("ok"):
                        resolved = str(script_p)
                        operational_status = "working"
                        permission_status = "executable"
                        version = f"strix-sandbox-adapter ({script_p.name})"
                        error_detail = ""
                        available = True
                    else:
                        resolved = str(script_p)
                        operational_status = "broken"
                        permission_status = "executable" if os.access(script_p, os.X_OK) else "not_executable"
                        version = "adapter_help_failed"
                        error_detail = f"Sandbox script help probe failed (rc={h.get('returncode')})"
        except Exception:
            pass
        if not available and operational_status == "missing":
            operational_status = "unverified"
            permission_status = "sandbox_only"
            version = "sandbox_only_unverified_from_host"
            error_detail = "Container-only binary; not installed on host PATH"
    elif broken_link_path and "/root/" in symlink_dest:
        operational_status = "inaccessible"
        permission_status = "root_inaccessible"
        version = "inaccessible"
        resolved = broken_link_path
        error_detail = f"Symlink {broken_link_path} -> {symlink_dest} is blocked by /root (0700) permissions for user kali"
    elif broken_link_path:
        operational_status = "broken"
        permission_status = "missing"
        version = "broken_symlink"
        resolved = broken_link_path
        error_detail = f"Broken symlink {broken_link_path} -> {symlink_dest} (target does not exist)"
    elif resolved:
        if not os.access(resolved, os.X_OK):
            operational_status = "inaccessible"
            permission_status = "not_executable"
            version = "not_executable"
            error_detail = f"File exists at {resolved} but lacks execute permission for user kali"
        else:
            permission_status = "accessible"
            probe_bin = str(Path(os.environ.get("STRIX_HOME") or Path.home() / ".strix-phase49") / "bin/strix.real") if name == "strix" else resolved
            # Detect httpx collision if ambiguous 'httpx' resolves to Python httpx
            if name == "httpx" and resolved == "/usr/bin/httpx":
                operational_status = "broken"
                version = "python-httpx-collision"
                error_detail = "Ambiguous 'httpx' resolves to Python HTTPX CLI (/usr/bin/httpx); use explicit 'httpx-toolkit' (/usr/bin/httpx-toolkit)"
            else:
                try:
                    # Run harmless version/help probe to confirm binary executes cleanly without ImportError/missing .so
                    probe_flag = "--version" if name in ("strix", "semgrep", "trivy", "osv-scanner", "detect-secrets", "checksec", "maigret") else (
                        "-version" if name in ("httpx-toolkit", "katana", "subfinder", "amass", "dnsx", "nuclei", "naabu") else (
                            "-v" if name == "dig" else ("version" if name == "openssl" else "--help")
                        )
                    )
                    pr = subprocess.run([probe_bin, probe_flag], capture_output=True, text=True, timeout=5, check=False, env=_isolated_env())
                    combined = _ANSI_RE.sub("", (pr.stdout or "") + "\n" + (pr.stderr or "")).strip()
                    low = combined.lower()
                    if any(bad in low for bad in ("traceback (most recent call last)", "modulenotfounderror", "importerror", "cannot open shared object", "bad interpreter", "exec format error", "segmentation fault")):
                        operational_status = "broken"
                        version = "runtime_error"
                        error_detail = (combined.splitlines()[-1] if combined else f"rc={pr.returncode}")[:180]
                    else:
                        operational_status = "working"
                        available = True
                        version = _probe_version(probe_bin, name)
                except subprocess.TimeoutExpired:
                    operational_status = "unverified"
                    version = "probe_timeout"
                    error_detail = "Version/help probe timed out after 5s"
                except PermissionError as pe:
                    operational_status = "inaccessible"
                    permission_status = "not_executable"
                    error_detail = str(pe)[:160]
                except Exception as exc:
                    operational_status = "broken"
                    error_detail = f"{type(exc).__name__}: {exc}"[:160]

    # Pick first working safe alternative (if tool itself is not working)
    safe_alt = ""
    if operational_status != "working":
        for cand in SAFE_ALTERNATIVES.get(name, []):
            if cand == "httpx-toolkit" and Path("/usr/bin/httpx-toolkit").is_file():
                safe_alt = "httpx-toolkit (/usr/bin/httpx-toolkit)"
                break
            elif shutil.which(cand):
                safe_alt = f"{cand} ({shutil.which(cand)})"
                break

    schema_meta = ADAPTER_SCHEMAS.get(name)
    docker_integrated = name in ("strix-recon-pipeline", "strix-js-intel", "strix-posture-audit")
    if schema_meta:
        adapter_status = "verified_adapter_approval_gated" if schema_meta.get("requires_approval") else "verified_adapter_readonly"
    elif docker_integrated:
        adapter_status = "verified_docker_adapter"
    elif location == "sandbox":
        adapter_status = "sandbox_only"
    elif name in APPROVAL_RESTRICTED_TOOLS:
        adapter_status = "policy_restricted_manual_or_sandbox_only"
    else:
        adapter_status = "catalogued_not_auto_executed"

    is_installed = bool(resolved and not broken_link_path)
    is_exec = bool(is_installed and os.access(resolved, os.X_OK))
    is_operational = operational_status == "working"
    is_integrated = bool(schema_meta or docker_integrated)
    is_approval_req = bool((schema_meta and schema_meta.get("requires_approval")) or name in APPROVAL_RESTRICTED_TOOLS)
    is_tested = bool(name in TESTED_ADAPTER_TOOLS and (is_operational or docker_integrated))
    is_unavail = not is_operational and not docker_integrated

    return {
        "name": name,
        "executable": resolved or binary,
        "resolved_path": resolved,
        "version": version,
        "installation_source": _classify_install_source(resolved, symlink_dest, location),
        "adapter_status": adapter_status,
        "installed": is_installed,
        "is_executable": is_exec,
        "operational": is_operational,
        "registered": True,
        "integrated": is_integrated,
        "tested": is_tested,
        "approval_required": is_approval_req,
        "unavailable": is_unavail,
        "dependencies": deps,
        "missing_dependencies": missing_deps,
        "available": available,
        "operational_status": operational_status,
        "permission_status": permission_status,
        "symlink_destination": symlink_dest,
        "path_resolution": path_resolution or "(not on PATH)",
        "associated_agents": list(entry.get("applicable_agents") or []),
        "supported_arguments": list(entry.get("supported_arguments") or []),
        "last_health_check": now,
        "error_detail": error_detail,
        "safe_alternative": safe_alt,
    }


def run_toolchain_health_audit(persist: bool = True) -> dict[str, Any]:
    """
    Audit every STRIX-registered tool plus any broken /usr/local/bin -> /root/* symlinks
    under the normal kali user account and persist to ~/.strix/skill-registry/tool_health.json.
    """
    now = _dt.datetime.now(_dt.timezone.utc).isoformat()
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()

    for e in TOOL_CATALOG:
        entries.append(e)
        seen.add(e["name"].lower())

    inv_p = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent)) / "skill-registry" / "bounty_tools_inventory.json"
    if inv_p.is_file():
        try:
            for item in json.loads(inv_p.read_text(encoding="utf-8")):
                tname = str(item.get("tool") or "").strip()
                if not tname or tname.lower() in seen:
                    continue
                # Normalize ambiguous httpx inventory entry to explicit httpx-toolkit
                if tname.lower() == "httpx":
                    continue
                seen.add(tname.lower())
                entries.append({
                    "name": tname,
                    "location": "host",
                    "binary": tname,
                    "dependencies": [tname],
                    "applicable_agents": [str(item.get("agent") or "Agent 02")],
                    "supported_arguments": ["--help"],
                })
        except Exception:
            pass

    # Ensure all 24 canonical Part 9 tools are explicitly audited (never omitted!)
    for p9_tool in PART9_AUDIT_TOOLS:
        if p9_tool.lower() not in seen:
            seen.add(p9_tool.lower())
            entries.append({
                "name": p9_tool,
                "location": "host",
                "binary": "/usr/bin/httpx-toolkit" if p9_tool == "httpx-toolkit" else p9_tool,
                "dependencies": [p9_tool],
                "applicable_agents": ["Manual / Policy-Restricted"] if p9_tool in APPROVAL_RESTRICTED_TOOLS else ["Agent 02"],
                "supported_arguments": ["--help"],
            })

    # Also detect any /usr/local/bin symlinks pointing into /root/* that are NOT shadowed by a working ~/.local/bin replacement
    ulb = Path("/usr/local/bin")
    if ulb.is_dir():
        for item in sorted(ulb.iterdir(), key=lambda x: x.name):
            if not item.is_symlink():
                continue
            dest = os.readlink(item)
            if "/root/" in dest and item.name.lower() not in seen:
                seen.add(item.name.lower())
                entries.append({
                    "name": item.name,
                    "location": "host",
                    "binary": item.name,
                    "dependencies": [item.name],
                    "applicable_agents": ["Unassigned (Kali /usr/local/bin)"],
                    "supported_arguments": ["--help"],
                })

    records = [verify_tool_health(e) for e in entries]
    counts = {"working": 0, "broken": 0, "missing": 0, "inaccessible": 0, "unverified": 0}
    for r in records:
        st = r["operational_status"]
        counts[st] = counts.get(st, 0) + 1

    report = {
        "generated_at": now,
        "user": os.environ.get("USER", "kali"),
        "total_tools": len(records),
        "summary": counts,
        "tools": records,
    }
    if persist:
        TOOL_HEALTH_PATH.parent.mkdir(parents=True, exist_ok=True)
        TOOL_HEALTH_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def load_cached_tool_health(max_age_seconds: int = 3600) -> dict[str, Any]:
    """Load persisted tool_health.json if fresh & complete, or run a fresh audit if missing/stale."""
    if TOOL_HEALTH_PATH.is_file():
        try:
            data = json.loads(TOOL_HEALTH_PATH.read_text(encoding="utf-8"))
            gen_at = str(data.get("generated_at") or "")
            tool_names = {str(t.get("name") or "") for t in (data.get("tools") or [])}
            all_adapters_present = all(k in tool_names for k in ADAPTER_SCHEMAS)
            if gen_at and all_adapters_present:
                dt_gen = _dt.datetime.fromisoformat(gen_at.replace("Z", "+00:00"))
                age = (_dt.datetime.now(_dt.timezone.utc) - dt_gen).total_seconds()
                if 0 <= age <= max_age_seconds:
                    return data
        except Exception:
            pass
    return run_toolchain_health_audit(persist=True)


def preflight_check_tools(
    tool_names: list[str],
    *,
    store: Any | None = None,
    bus: Any | None = None,
    kg: Any | None = None,
    agent_name: str = "Agent 01 — Chief Assessment Orchestrator",
    task_id: str = "",
) -> dict[str, Any]:
    """
    Automatic pre-flight tool health gate run BEFORE an agent executes a task:
      1. Verifies each required tool live.
      2. Records failures & missing dependencies.
      3. Identifies working safe alternatives (if available).
      4. Notifies orchestrator (KnowledgeGraph + CoverageGap + nexus_tool_health_failures).
      5. Prevents false success reporting when required tools are unavailable without alternatives.
    """
    catalog_map = {e["name"]: e for e in TOOL_CATALOG}
    checked: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    alternatives_available: dict[str, str] = {}

    for tname in tool_names:
        norm_name = "httpx-toolkit" if tname == "httpx" else tname
        entry = catalog_map.get(norm_name, {"name": norm_name, "location": "host", "binary": norm_name, "dependencies": [norm_name]})
        res = verify_tool_health(entry)
        checked.append(res)
        if res["operational_status"] != "working":
            failures.append(res)
            if res.get("safe_alternative"):
                alternatives_available[norm_name] = res["safe_alternative"]

    if failures:
        existing_fails = store.load_dataset("nexus_tool_health_failures", []) if store is not None else []
        for f in failures:
            rec = {
                "timestamp": f["last_health_check"],
                "task_id": task_id,
                "agent": agent_name,
                "tool": f["name"],
                "operational_status": f["operational_status"],
                "permission_status": f["permission_status"],
                "error_detail": f["error_detail"],
                "missing_dependencies": f["missing_dependencies"],
                "safe_alternative": f["safe_alternative"],
            }
            existing_fails.append(rec)
            if bus is not None:
                bus.record_coverage_gap(
                    area=f"Tool Health ({agent_name})",
                    target_ref=f["name"],
                    reason=f"Tool '{f['name']}' unavailable ({f['operational_status']} / {f['permission_status']}): {f['error_detail'] or 'not operational'}",
                    recommended_action=f"Use safe alternative: {f['safe_alternative']}" if f["safe_alternative"] else f"Install or repair '{f['name']}' under user kali.",
                )
            if kg is not None:
                kg.record_decision(
                    "ToolHealth-PreFlight",
                    agent_name,
                    f"Required tool '{f['name']}' failed pre-flight ({f['operational_status']})",
                    f"Permissions={f['permission_status']}; missing_deps={f['missing_dependencies']}; safe_alt={f['safe_alternative'] or 'None'}",
                    "Fallback to verified safe alternative" if f["safe_alternative"] else "BLOCK task (prevent false success reporting)",
                    f["error_detail"] or "Tool failed live pre-flight verification.",
                )
        if store is not None:
            store.save_dataset("nexus_tool_health_failures", existing_fails)

    unrecoverable = [f["name"] for f in failures if not f.get("safe_alternative")]
    return {
        "ok": len(failures) == 0,
        "can_proceed_with_alternative": len(failures) > 0 and len(unrecoverable) == 0,
        "blocked": len(unrecoverable) > 0,
        "checked": checked,
        "failures": failures,
        "alternatives": alternatives_available,
        "unrecoverable_tools": unrecoverable,
    }
