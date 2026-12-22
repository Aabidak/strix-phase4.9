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
import signal
import subprocess
import urllib.parse
from pathlib import Path
from typing import Any

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_SAFE_URL_RE = re.compile(r"^https?://[A-Za-z0-9._:-]+(?:/[^\s'\"<>]*)?$", re.I)
_SAFE_DNS_TYPES = frozenset({"A", "AAAA", "NS", "MX", "TXT", "CAA", "CNAME", "SOA"})

# Authoritative verified execution adapter schemas (54 host adapters)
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
    "bandit": {"binary": "$STRIX_CTF_HOME/tools-venv/bin/bandit", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "Python SAST"},
    "checkov": {"binary": "~/.local/bin/checkov", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "IaC Compliance Audit"},
    "detect-secrets": {"binary": "detect-secrets", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "Secret Scanning"},
    "yara": {"binary": "/usr/bin/yara", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "Static Signature Matching"},
    "radare2": {"binary": "/usr/bin/radare2", "version_flag": "-v", "scope_mode": "local_dir", "requires_approval": False, "category": "Static Binary Analysis"},
    "binwalk": {"binary": "/usr/bin/binwalk", "version_flag": "--help", "scope_mode": "local_dir", "requires_approval": False, "category": "Firmware & Polyglot Inspection"},
    "vol": {"binary": "~/.local/bin/vol", "version_flag": "-h", "scope_mode": "local_dir", "requires_approval": False, "category": "Memory Forensics"},
    "exiftool": {"binary": "/usr/bin/exiftool", "version_flag": "-ver", "scope_mode": "local_dir", "requires_approval": False, "category": "Metadata Forensics"},
    "tshark": {"binary": "/usr/bin/tshark", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "Offline PCAP Analysis"},
    "jadx": {"binary": "/usr/bin/jadx", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "Android Static Decompilation"},
    "apktool": {"binary": "/usr/bin/apktool", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "APK Resource & Smali Decoding"},
    "aapt2": {"binary": "/usr/bin/aapt2", "version_flag": "version", "scope_mode": "local_dir", "requires_approval": False, "category": "APK Manifest Inspection"},
    "apksigner": {"binary": "/usr/bin/apksigner", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "APK Signature Verification"},
    "quark": {"binary": "/usr/bin/quark", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "Android Behavioral Bytecode Audit"},
    "d2j-dex2jar": {"binary": "/usr/bin/d2j-dex2jar", "version_flag": "--help", "scope_mode": "local_dir", "requires_approval": False, "category": "Android DEX to JAR Analysis"},
    "apkleaks": {"binary": "$STRIX_CTF_HOME/mobile-tools-venv/bin/apkleaks", "version_flag": "-v", "scope_mode": "local_dir", "requires_approval": False, "category": "APK Endpoint & Secret Scanning"},
    "androguard": {"binary": "$STRIX_CTF_HOME/mobile-tools-venv/bin/androguard", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "APK/AXML/DEX Structural Analysis"},
    "rabin2": {"binary": "/usr/bin/rabin2", "version_flag": "-v", "scope_mode": "local_dir", "requires_approval": False, "category": "ELF/Mach-O Binary Hardening Audit"},
    "apkid": {"binary": "$STRIX_CTF_HOME/mobile-tools-venv/bin/apkid", "version_flag": "-v", "scope_mode": "local_dir", "requires_approval": False, "category": "APK Packer & Obfuscator Detection"},
    "bundletool": {"binary": "$STRIX_CTF_HOME/bin-tools/bundletool", "version_flag": "version", "scope_mode": "local_dir", "requires_approval": False, "category": "Android App Bundle (.aab) Inspection"},
    "hadolint": {"binary": "$STRIX_CTF_HOME/bin-tools/hadolint", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "Dockerfile Security Linting"},
    "kubesec": {"binary": "$STRIX_CTF_HOME/bin-tools/kubesec", "version_flag": "version", "scope_mode": "local_dir", "requires_approval": False, "category": "Kubernetes Manifest Risk Audit"},
    "syft": {"binary": "syft", "version_flag": "version", "scope_mode": "local_dir", "requires_approval": False, "category": "SBOM Generation (SPDX/CycloneDX)"},
    "grype": {"binary": "grype", "version_flag": "version", "scope_mode": "local_dir", "requires_approval": False, "category": "SBOM & Container CVE Scanning"},
    "trufflehog": {"binary": "trufflehog", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "Deep Secret & Credential Audit"},
    "tlsx": {"binary": "tlsx", "version_flag": "-version", "scope_mode": "host", "requires_approval": False, "category": "TLS/X.509 Certificate & Cipher Audit"},
    "ssh-audit": {"binary": "ssh-audit", "version_flag": "-h", "scope_mode": "host", "requires_approval": False, "category": "SSH Cryptographic Posture Audit"},
    "sslyze": {"binary": "sslyze", "version_flag": "-h", "scope_mode": "host", "requires_approval": False, "category": "SSL/TLS Configuration Analysis"},
    "schemathesis": {"binary": "~/.local/bin/schemathesis", "version_flag": "--version", "scope_mode": "url", "requires_approval": True, "category": "OpenAPI/GraphQL Schema Fuzzing (Approval Gated)"},
    "mobsfscan": {"binary": "$STRIX_CTF_HOME/tools-venv/bin/mobsfscan", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "Android/iOS MASVS SAST (Semgrep+libsast)"},
    "pymobiledevice3": {"binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "tools-venv/bin/pymobiledevice3"), "version_flag": "version", "scope_mode": "usb_device", "requires_approval": True, "category": "iOS Device/AFC/Backup Inspection (Approval Gated)"},
    "lief": {"binary": "$STRIX_CTF_HOME/bin-tools/lief", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "Mach-O & ELF Binary Hardening Inspector"},
    "biplist": {"binary": "$STRIX_CTF_HOME/bin-tools/biplist", "version_flag": "--version", "scope_mode": "local_dir", "requires_approval": False, "category": "iOS Binary/XML Plist & Entitlements Inspector"},
    "rizin": {"binary": "/usr/bin/rizin", "version_flag": "-v", "scope_mode": "local_dir", "requires_approval": False, "category": "Mach-O/ELF Static Reverse Engineering"},
    "frida": {"binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/frida"), "version_flag": "--version", "scope_mode": "usb_device", "requires_approval": True, "category": "Mobile Dynamic Instrumentation (Approval Gated)"},
    "frida-ps": {"binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/frida-ps"), "version_flag": "--version", "scope_mode": "usb_device", "requires_approval": True, "category": "Mobile Process Enumeration (Approval Gated)"},
    "frida-trace": {"binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/frida-trace"), "version_flag": "--version", "scope_mode": "usb_device", "requires_approval": True, "category": "ObjC/Swift/JNI API Tracer (Approval Gated)"},
    "objection": {"binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/objection"), "version_flag": "version", "scope_mode": "usb_device", "requires_approval": True, "category": "Android/iOS Runtime Exploration (Approval Gated)"},
    "adb": {"binary": "/usr/bin/adb", "version_flag": "version", "scope_mode": "usb_device", "requires_approval": True, "category": "Android Debug Bridge (Approval Gated)"},
}


def _isolated_env() -> dict[str, str]:
    """Minimal process-isolated environment for child tools (strips all LLM/API credentials, preserves STRIX egress proxy)."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "~"),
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
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin/strix"),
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
    {
        "name": "bandit",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "tools-venv/bin/bandit"),
        "official_source": "https://github.com/PyCQA/bandit",
        "purpose": "Python AST static security analyzer emitting structured JSON/CWE findings.",
        "question_answered": "Which Python source files contain unsafe sinks, weak crypto, or injection patterns?",
        "supported_arguments": ["-f", "json", "-q", "-r"],
        "input_schema": {"target": "local_python_path"},
        "output_schema": {"results": [{"test_id": "str", "issue_severity": "str", "issue_cwe": {"id": "int"}}]},
        "inputs": ["local Python file or directory"],
        "outputs": ["JSON SAST findings with CWE identifiers"],
        "dependencies": ["bandit"],
        "capabilities": ["python_sast", "cwe_mapping", "code_audit"],
        "applicable_agents": ["Agent 04", "Agent 12"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low",
        "limits": "Read-only static Python AST analysis.",
        "security_restrictions": "Operates strictly on local authorized source code.",
        "limitations": "Python source only.",
    },
    {
        "name": "yara",
        "location": "host",
        "binary": "/usr/bin/yara",
        "official_source": "https://github.com/VirusTotal/yara",
        "purpose": "Pattern-matching rule engine for static binary, artifact, and malware triage.",
        "question_answered": "Which static signatures or markers match a binary or artifact?",
        "supported_arguments": ["-r", "-s", "--version"],
        "input_schema": {"rule_file": "path", "target": "local_path"},
        "output_schema": {"matches": ["rule_name target_path"]},
        "inputs": ["YARA rule file", "local artifact or directory"],
        "outputs": ["Matched rule names and offsets"],
        "dependencies": ["yara"],
        "capabilities": ["signature_matching", "forensics", "reverse_engineering"],
        "applicable_agents": ["Agent 12"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low",
        "limits": "Static read-only file scanning.",
        "security_restrictions": "Never executes scanned files.",
        "limitations": "Requires rule files.",
    },
    {
        "name": "exiftool",
        "location": "host",
        "binary": "/usr/bin/exiftool",
        "official_source": "https://github.com/exiftool/exiftool",
        "purpose": "Read-only metadata extraction for images, PDFs, Office docs, and media artifacts.",
        "question_answered": "What hidden metadata, author, or comment tags exist in media artifacts?",
        "supported_arguments": ["-j", "-s3", "-ver"],
        "input_schema": {"target": "local_file"},
        "output_schema": {"metadata": "dict"},
        "inputs": ["local image/document/media file"],
        "outputs": ["Structured JSON metadata"],
        "dependencies": ["exiftool"],
        "capabilities": ["metadata_forensics", "steganography"],
        "applicable_agents": ["Agent 02", "Agent 12"],
        "phases": ["P03", "P05"],
        "resource_cost": "Low",
        "limits": "Read-only metadata inspection.",
        "security_restrictions": "Never modifies input files.",
        "limitations": "Metadata inspection only.",
    },
    {
        "name": "tshark",
        "location": "host",
        "binary": "/usr/bin/tshark",
        "official_source": "https://github.com/wireshark/wireshark",
        "purpose": "Headless network packet capture analyzer for offline PCAP/PCAPNG forensics.",
        "question_answered": "What protocols, headers, and cleartext payloads exist inside a PCAP?",
        "supported_arguments": ["-r", "-Y", "-T", "fields", "-e", "--version"],
        "input_schema": {"pcap_path": "local_pcap_file"},
        "output_schema": {"fields": ["str"]},
        "inputs": ["local PCAP/PCAPNG file"],
        "outputs": ["Dissected packet fields/JSON"],
        "dependencies": ["tshark"],
        "capabilities": ["pcap_analysis", "network_forensics"],
        "applicable_agents": ["Agent 03", "Agent 12"],
        "phases": ["P04", "P05"],
        "resource_cost": "Low-Medium",
        "limits": "Offline capture reading (`-r`) only in defensive adapter.",
        "security_restrictions": "Never performs live promiscuous sniffing without explicit authorization.",
        "limitations": "Encrypted traffic requires key material.",
    },
    {
        "name": "jadx",
        "location": "host",
        "binary": "/usr/bin/jadx",
        "official_source": "https://github.com/skylot/jadx",
        "purpose": "Headless Android DEX/APK to Java static decompiler.",
        "question_answered": "What Java classes, endpoints, and logic exist inside an Android DEX/APK?",
        "supported_arguments": ["-d", "--version"],
        "input_schema": {"apk_or_dex_path": "local_file"},
        "output_schema": {"java_sources": ["path"]},
        "inputs": ["local APK or DEX file"],
        "outputs": ["Decompiled Java source directory"],
        "dependencies": ["jadx", "java"],
        "capabilities": ["android_static_analysis", "reverse_engineering"],
        "applicable_agents": ["Agent 05", "Agent 12"],
        "phases": ["P05", "P06"],
        "resource_cost": "Medium",
        "limits": "Static decompilation into isolated temp output directory.",
        "security_restrictions": "Never executes Android bytecode.",
        "limitations": "Obfuscated bytecode may require manual review.",
    },
    {
        "name": "apktool",
        "location": "host",
        "binary": "/usr/bin/apktool",
        "official_source": "https://github.com/iBotPeaches/Apktool",
        "purpose": "Decode Android APK resources, AndroidManifest.xml, network_security_config.xml, and Smali bytecode.",
        "question_answered": "What permissions, exported IPC components, debug flags, and resources exist in an APK?",
        "supported_arguments": ["d", "-f", "-o", "--version"],
        "input_schema": {"apk_path": "local_apk"},
        "output_schema": {"decoded_dir": "path"},
        "inputs": ["local APK file"],
        "outputs": ["Decoded AndroidManifest.xml, res/, smali/"],
        "dependencies": ["apktool", "java"],
        "capabilities": ["android_manifest_audit", "ipc_audit", "resource_decoding"],
        "applicable_agents": ["Agent 05", "Agent 12"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low-Medium",
        "limits": "Read-only static decoding into isolated output directory.",
        "security_restrictions": "Never executes APK code.",
        "limitations": "APK format only.",
    },
    {
        "name": "aapt2",
        "location": "host",
        "binary": "/usr/bin/aapt2",
        "official_source": "https://android.googlesource.com/platform/frameworks/base",
        "purpose": "Inspect Android APK badging, permissions, SDK targets, and binary XML manifest trees.",
        "question_answered": "What targetSdk, permissions, and exported manifest attributes are declared in an APK?",
        "supported_arguments": ["dump", "badging", "xmltree", "permissions", "version"],
        "input_schema": {"apk_path": "local_apk"},
        "output_schema": {"badging_text": "str"},
        "inputs": ["local APK file"],
        "outputs": ["Structured manifest & permission summary"],
        "dependencies": ["aapt2"],
        "capabilities": ["android_manifest_audit", "permissions_audit"],
        "applicable_agents": ["Agent 05", "Agent 12"],
        "phases": ["P03", "P05"],
        "resource_cost": "Low",
        "limits": "Read-only inspection.",
        "security_restrictions": "Operates strictly on local APK files.",
        "limitations": "Android APK/AAB metadata only.",
    },
    {
        "name": "apksigner",
        "location": "host",
        "binary": "/usr/bin/apksigner",
        "official_source": "https://android.googlesource.com/platform/tools/apksig",
        "purpose": "Verify APK Signature Schemes (v1/v2/v3/v4) and inspect signing certificate strength.",
        "question_answered": "Is the APK signed with modern v2/v3+ schemes and non-debug release certificates?",
        "supported_arguments": ["verify", "--verbose", "--print-certs", "--version"],
        "input_schema": {"apk_path": "local_apk"},
        "output_schema": {"verified": "bool", "schemes": ["v1", "v2", "v3"]},
        "inputs": ["local APK file"],
        "outputs": ["Signature verification status and certificate fingerprints"],
        "dependencies": ["apksigner", "java"],
        "capabilities": ["android_signing_audit", "masvs_code"],
        "applicable_agents": ["Agent 12"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Read-only `verify` subcommand only.",
        "security_restrictions": "Never signs or modifies APKs.",
        "limitations": "Android APK only.",
    },
    {
        "name": "quark",
        "location": "host",
        "binary": "/usr/bin/quark",
        "official_source": "https://github.com/quark-engine/quark-engine",
        "purpose": "Behavioral Dalvik/APK bytecode analysis detecting insecure API sequences and CWE/OWASP patterns.",
        "question_answered": "Which dangerous multi-API call chains exist in an Android APK?",
        "supported_arguments": ["-a", "-r", "-s", "--version"],
        "input_schema": {"apk_path": "local_apk"},
        "output_schema": {"crimes": ["dict"]},
        "inputs": ["local APK file"],
        "outputs": ["Behavioral security rule matches"],
        "dependencies": ["quark"],
        "capabilities": ["android_behavioral_audit", "masvs_analysis"],
        "applicable_agents": ["Agent 05", "Agent 12"],
        "phases": ["P05", "P06"],
        "resource_cost": "Medium",
        "limits": "Static bytecode analysis only.",
        "security_restrictions": "Never executes target APK.",
        "limitations": "Android DEX/APK only.",
    },
    {
        "name": "d2j-dex2jar",
        "location": "host",
        "binary": "/usr/bin/d2j-dex2jar",
        "official_source": "https://github.com/pxb1988/dex2jar",
        "purpose": "Convert Android DEX bytecode into standard JVM JAR archives for secondary static inspection.",
        "question_answered": "What JVM bytecode classes are packaged inside an Android DEX/APK?",
        "supported_arguments": ["-o", "--force", "--help"],
        "input_schema": {"dex_or_apk": "local_file"},
        "output_schema": {"jar_path": "path"},
        "inputs": ["local DEX or APK file"],
        "outputs": ["Converted JAR archive"],
        "dependencies": ["d2j-dex2jar", "java"],
        "capabilities": ["android_static_analysis", "reverse_engineering"],
        "applicable_agents": ["Agent 05", "Agent 12"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Read-only conversion to temp directory.",
        "security_restrictions": "Never executes output JAR.",
        "limitations": "Static conversion utility.",
    },
    {
        "name": "apkleaks",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "mobile-tools-venv/bin/apkleaks"),
        "official_source": "https://github.com/dwisiswant0/apkleaks",
        "purpose": "Scan Android APKs for hardcoded API endpoints, Firebase URLs, URIs, and secret tokens.",
        "question_answered": "What hardcoded endpoints, cloud buckets, or secrets are embedded in an APK?",
        "supported_arguments": ["-f", "-o", "--json", "--version"],
        "input_schema": {"apk_path": "local_apk"},
        "output_schema": {"leaks": "dict"},
        "inputs": ["local APK file"],
        "outputs": ["Structured JSON URI & secret findings"],
        "dependencies": ["apkleaks", "jadx"],
        "capabilities": ["mobile_secret_scanning", "endpoint_extraction", "masvs_crypto"],
        "applicable_agents": ["Agent 02", "Agent 05", "Agent 12"],
        "phases": ["P03", "P05"],
        "resource_cost": "Low-Medium",
        "limits": "Read-only static APK scanning.",
        "security_restrictions": "Never sends requests to discovered endpoints automatically; redact secrets before reporting.",
        "limitations": "Android APK only.",
    },
    {
        "name": "androguard",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "mobile-tools-venv/bin/androguard"),
        "official_source": "https://github.com/androguard/androguard",
        "purpose": "Programmatic Android APK/AXML/DEX parser for manifests, certificates, permissions, and call graphs.",
        "question_answered": "What exact manifest structure, exported components, and API references exist in an APK?",
        "supported_arguments": ["axml", "arsc", "analyze", "--version"],
        "input_schema": {"apk_path": "local_apk"},
        "output_schema": {"manifest_xml": "str"},
        "inputs": ["local APK/AXML/DEX file"],
        "outputs": ["Decoded AXML/ARSC and structural metadata"],
        "dependencies": ["androguard"],
        "capabilities": ["android_manifest_audit", "dex_analysis", "masvs_platform"],
        "applicable_agents": ["Agent 05", "Agent 12"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low-Medium",
        "limits": "Read-only static parsing.",
        "security_restrictions": "Never executes Android bytecode.",
        "limitations": "Android format only.",
    },
    {
        "name": "rabin2",
        "location": "host",
        "binary": "/usr/bin/rabin2",
        "official_source": "https://github.com/radareorg/radare2",
        "purpose": "Inspect ELF (.so) and Mach-O mobile binaries for PIE, NX, Stack Canaries, RELRO, ARC, and imports.",
        "question_answered": "Do native Android/iOS/Flutter binaries enable required memory-safety compiler mitigations?",
        "supported_arguments": ["-I", "-i", "-z", "-j", "-v"],
        "input_schema": {"binary_path": "local_elf_or_macho"},
        "output_schema": {"info": "dict"},
        "inputs": ["local ELF .so or iOS Mach-O binary"],
        "outputs": ["JSON binary hardening & import metadata"],
        "dependencies": ["rabin2"],
        "capabilities": ["binary_hardening_audit", "masvs_code", "ios_macho_audit"],
        "applicable_agents": ["Agent 12"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Read-only static binary header inspection.",
        "security_restrictions": "Never executes target binaries.",
        "limitations": "Static metadata only.",
    },
    {
        "name": "apkid",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "mobile-tools-venv/bin/apkid"),
        "official_source": "https://github.com/rednaga/APKiD",
        "purpose": "Identify Android APK/DEX compilers, packers, obfuscators, and anti-VM/anti-debug protections.",
        "question_answered": "Which compiler, obfuscator, packer, or anti-analysis controls are present in an APK?",
        "supported_arguments": ["-j", "--version"],
        "input_schema": {"apk_path": "local_apk"},
        "output_schema": {"files": [{"filename": "str", "matches": "dict"}]},
        "inputs": ["local APK/DEX file"],
        "outputs": ["Structured JSON compiler/packer/obfuscator matches"],
        "dependencies": ["apkid"],
        "capabilities": ["android_obfuscation_audit", "masvs_resilience"],
        "applicable_agents": ["Agent 05", "Agent 12"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Read-only static YARA-DEX analysis.",
        "security_restrictions": "Never executes target APK.",
        "limitations": "Android APK/DEX only.",
    },
    {
        "name": "bundletool",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/bundletool"),
        "official_source": "https://github.com/google/bundletool",
        "purpose": "Official Google CLI to inspect Android App Bundles (.aab), manifests, resources, and split APKs.",
        "question_answered": "What manifest attributes, modules, and split APKs exist inside a Play Store .aab bundle?",
        "supported_arguments": ["dump", "manifest", "resources", "config", "version"],
        "input_schema": {"aab_path": "local_aab"},
        "output_schema": {"manifest_xml": "str"},
        "inputs": ["local .aab bundle"],
        "outputs": ["Manifest XML, config JSON, or extracted APKs"],
        "dependencies": ["java", "bundletool"],
        "capabilities": ["android_aab_audit", "masvs_platform"],
        "applicable_agents": ["Agent 05", "Agent 12"],
        "phases": ["P03", "P05"],
        "resource_cost": "Low",
        "limits": "Read-only dump/inspection mode.",
        "security_restrictions": "Operates strictly on local .aab files.",
        "limitations": "Android App Bundle format.",
    },
    {
        "name": "hadolint",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/hadolint"),
        "official_source": "https://github.com/hadolint/hadolint",
        "purpose": "Static Dockerfile security and best-practice linter with JSON/SARIF output.",
        "question_answered": "Does a Dockerfile run as root, pull unpinned tags, or introduce shell injection risks?",
        "supported_arguments": ["-f", "json", "--version"],
        "input_schema": {"dockerfile": "local_file"},
        "output_schema": {"issues": [{"code": "str", "level": "str", "message": "str"}]},
        "inputs": ["local Dockerfile"],
        "outputs": ["JSON/SARIF lint & security findings"],
        "dependencies": ["hadolint"],
        "capabilities": ["container_iac_audit", "dockerfile_lint"],
        "applicable_agents": ["Agent 10", "Agent 12"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Read-only static Dockerfile AST linting.",
        "security_restrictions": "Never builds or runs containers.",
        "limitations": "Dockerfiles only.",
    },
    {
        "name": "kubesec",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/kubesec"),
        "official_source": "https://github.com/controlplaneio/kubesec",
        "purpose": "Security risk analysis and scoring for Kubernetes Pod/Deployment/StatefulSet YAML manifests.",
        "question_answered": "Do Kubernetes manifests grant privileged containers, hostPID, or dangerous capabilities?",
        "supported_arguments": ["scan", "version"],
        "input_schema": {"yaml_path": "local_k8s_yaml"},
        "output_schema": {"score": "int", "scoring": "dict"},
        "inputs": ["local Kubernetes YAML"],
        "outputs": ["JSON risk score and remediation advice"],
        "dependencies": ["kubesec"],
        "capabilities": ["kubernetes_iac_audit", "cloud_security"],
        "applicable_agents": ["Agent 10", "Agent 12"],
        "phases": ["P05"],
        "resource_cost": "Low",
        "limits": "Read-only static YAML scoring.",
        "security_restrictions": "Never contacts live clusters.",
        "limitations": "Kubernetes resource YAML only.",
    },
    {
        "name": "syft",
        "location": "host",
        "binary": "syft",
        "official_source": "https://github.com/anchore/syft",
        "purpose": "Generate SPDX/CycloneDX Software Bill of Materials (SBOM) from repos, containers, and lockfiles.",
        "question_answered": "What exact third-party packages and versions are bundled in an app or container?",
        "supported_arguments": ["dir:", "-o", "json", "-q", "version"],
        "input_schema": {"target": "local_dir_or_image"},
        "output_schema": {"artifacts": [{"name": "str", "version": "str", "type": "str"}]},
        "inputs": ["local directory or container archive"],
        "outputs": ["JSON/CycloneDX/SPDX SBOM"],
        "dependencies": ["syft"],
        "capabilities": ["sbom_generation", "supply_chain_audit"],
        "applicable_agents": ["Agent 10", "Agent 12"],
        "phases": ["P03", "P05"],
        "resource_cost": "Low-Medium",
        "limits": "Read-only package cataloging.",
        "security_restrictions": "Local filesystem/archive only.",
        "limitations": "Cataloging only (pair with grype/osv-scanner for CVEs).",
    },
    {
        "name": "grype",
        "location": "host",
        "binary": "grype",
        "official_source": "https://github.com/anchore/grype",
        "purpose": "Vulnerability scanner for containers, filesystems, and Syft SBOMs.",
        "question_answered": "Which CVEs affect packages cataloged in a project directory or SBOM?",
        "supported_arguments": ["sbom:", "dir:", "-o", "json", "version"],
        "input_schema": {"target": "local_dir_or_sbom"},
        "output_schema": {"matches": ["dict"]},
        "inputs": ["local directory or SBOM JSON"],
        "outputs": ["Structured CVE vulnerability JSON"],
        "dependencies": ["grype"],
        "capabilities": ["sca_cve_scanning", "supply_chain_audit"],
        "applicable_agents": ["Agent 10", "Agent 12"],
        "phases": ["P05"],
        "resource_cost": "Low-Medium",
        "limits": "Read-only SCA correlation.",
        "security_restrictions": "Never alters scanned targets.",
        "limitations": "Requires updated local Grype vulnerability DB.",
    },
    {
        "name": "trufflehog",
        "location": "host",
        "binary": "trufflehog",
        "official_source": "https://github.com/trufflesecurity/trufflehog",
        "purpose": "Deep secret detection across git repositories, filesystems, and decoded mobile/web bundles.",
        "question_answered": "Are leaked API keys, private keys, or cloud credentials present in source or artifacts?",
        "supported_arguments": ["filesystem", "git", "--no-verification", "--no-update", "--json", "--version"],
        "input_schema": {"target": "local_dir"},
        "output_schema": {"findings": ["dict"]},
        "inputs": ["local directory or git repo"],
        "outputs": ["NDJSON secret findings (redacted before display)"],
        "dependencies": ["trufflehog"],
        "capabilities": ["secret_scanning", "credential_hygiene"],
        "applicable_agents": ["Agent 04", "Agent 12"],
        "phases": ["P05"],
        "resource_cost": "Low-Medium",
        "limits": "Always run with `--no-verification` unless explicitly authorized for live key checks.",
        "security_restrictions": "Redact all discovered secrets before output.",
        "limitations": "High-entropy patterns require triage.",
    },
    {
        "name": "tlsx",
        "location": "host",
        "binary": "tlsx",
        "official_source": "https://github.com/projectdiscovery/tlsx",
        "purpose": "Fast TLS/X.509 certificate, SAN, cipher suite, and TLS version posture analyzer.",
        "question_answered": "What TLS versions, weak ciphers, and certificate SANs are exposed by an authorized host?",
        "supported_arguments": ["-u", "-json", "-san", "-cn", "-tls-version", "-version"],
        "input_schema": {"host": "authorized_host"},
        "output_schema": {"tls_version": "str", "subject_an": ["str"]},
        "inputs": ["authorized hostname:port"],
        "outputs": ["Structured JSON TLS posture"],
        "dependencies": ["tlsx"],
        "capabilities": ["tls_posture", "certificate_audit"],
        "applicable_agents": ["Agent 03", "Agent 10"],
        "phases": ["P03", "P04"],
        "resource_cost": "Low",
        "limits": "Read-only TLS handshake inspection.",
        "security_restrictions": "Authorized ScopeManifest hosts only.",
        "limitations": "TLS endpoints only.",
    },
    {
        "name": "ssh-audit",
        "location": "host",
        "binary": "ssh-audit",
        "official_source": "https://github.com/jtesta/ssh-audit",
        "purpose": "Read-only SSH server & client cryptographic algorithm, KEX, host-key, and banner posture audit.",
        "question_answered": "Does an authorized SSH service expose weak KEX, CBC ciphers, or Terrapin-vulnerable algorithms?",
        "supported_arguments": ["-j", "-p", "-h"],
        "input_schema": {"host": "authorized_host"},
        "output_schema": {"kex": ["dict"], "enc": ["dict"], "cves": ["dict"]},
        "inputs": ["authorized host"],
        "outputs": ["Structured JSON SSH cryptographic audit"],
        "dependencies": ["ssh-audit"],
        "capabilities": ["ssh_posture", "infrastructure_audit"],
        "applicable_agents": ["Agent 03", "Agent 10"],
        "phases": ["P04"],
        "resource_cost": "Low",
        "limits": "Passive banner & KEX negotiation only; zero auth brute-forcing.",
        "security_restrictions": "Authorized ScopeManifest hosts only.",
        "limitations": "SSH services only.",
    },
    {
        "name": "sslyze",
        "location": "host",
        "binary": "sslyze",
        "official_source": "https://github.com/nabla-c0d3/sslyze",
        "purpose": "Deep TLS/SSL configuration scanner checking certificate chains, OCSP, HSTS, and cipher hygiene.",
        "question_answered": "Does an authorized TLS endpoint have chain issues, weak protocols, or missing HSTS?",
        "supported_arguments": ["--json_out", "-h"],
        "input_schema": {"host": "authorized_host"},
        "output_schema": {"server_scan_results": ["dict"]},
        "inputs": ["authorized host:port"],
        "outputs": ["Structured JSON TLS scan results"],
        "dependencies": ["sslyze"],
        "capabilities": ["tls_posture", "crypto_audit"],
        "applicable_agents": ["Agent 03", "Agent 10"],
        "phases": ["P04"],
        "resource_cost": "Low-Medium",
        "limits": "Read-only TLS probing.",
        "security_restrictions": "Authorized ScopeManifest hosts only.",
        "limitations": "TLS endpoints only.",
    },
    {
        "name": "schemathesis",
        "location": "host",
        "binary": "~/.local/bin/schemathesis",
        "official_source": "https://github.com/schemathesis/schemathesis",
        "purpose": "Property-based OpenAPI & GraphQL specification conformance and edge-case validator.",
        "question_answered": "Do authorized API endpoints violate their OpenAPI/GraphQL schema or trigger 500 errors?",
        "supported_arguments": ["run", "--checks", "--max-examples", "--version"],
        "input_schema": {"schema_url_or_file": "openapi_or_graphql"},
        "output_schema": {"junit_or_json": "report"},
        "inputs": ["OpenAPI/Swagger or GraphQL schema"],
        "outputs": ["Schema conformance & server-error report"],
        "dependencies": ["schemathesis"],
        "capabilities": ["api_schema_audit", "openapi_validation"],
        "applicable_agents": ["Agent 06", "Agent 12"],
        "phases": ["P06"],
        "resource_cost": "Medium",
        "limits": "Approval-gated with strict --max-examples & rate limits.",
        "security_restrictions": "Authorized ScopeManifest APIs only; human approval required.",
        "limitations": "Requires valid OpenAPI/GraphQL schema.",
    },
    {
        "name": "mobsfscan",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "tools-venv/bin/mobsfscan"),
        "official_source": "https://github.com/MobSF/mobsfscan",
        "purpose": "Static security code scanner for Android (Java/Kotlin/XML) and iOS (Swift/Objective-C/Plist) mapped to OWASP MASVS & CWE.",
        "question_answered": "Which insecure mobile crypto, storage, WebView, ATS, or manifest patterns exist in mobile source code?",
        "supported_arguments": ["--json", "--sarif", "--version"],
        "input_schema": {"target": "local_mobile_source_dir"},
        "output_schema": {"results": "dict"},
        "inputs": ["local Android/iOS source directory"],
        "outputs": ["JSON/SARIF OWASP MASVS + CWE findings"],
        "dependencies": ["mobsfscan", "semgrep"],
        "capabilities": ["mobile_sast", "android_sast", "ios_sast", "masvs_mapping"],
        "applicable_agents": ["Agent 04", "Agent 05", "Agent 12"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low-Medium",
        "limits": "Read-only static source/manifest analysis.",
        "security_restrictions": "Operates strictly on local authorized source trees.",
        "limitations": "Source & XML/Plist files (pair with jadx/apktool for APKs).",
    },
    {
        "name": "pymobiledevice3",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "tools-venv/bin/pymobiledevice3"),
        "official_source": "https://github.com/doronz88/pymobiledevice3",
        "purpose": "Pure-Python iOS device inspection suite (lockdown, syslog, crashlogs, AFC containers, backups) without native libimobiledevice build deps.",
        "question_answered": "Which iOS container artifacts, crash logs, entitlements, or backup cleartext secrets are exposed?",
        "supported_arguments": ["version", "lockdown", "apps", "crash", "syslog", "backup2"],
        "input_schema": {"target": "usb_device_or_backup_dir"},
        "output_schema": {"results": "json_or_text"},
        "inputs": ["paired iOS UDID or local iOS backup directory"],
        "outputs": ["iOS property lists, installed app metadata, crash logs, backup inventories"],
        "dependencies": ["python3", "pymobiledevice3"],
        "capabilities": ["ios_device_inspection", "ios_syslog_crashlog_audit", "ios_backup_afc_audit"],
        "applicable_agents": ["Agent 05", "Agent 10", "Agent 12"],
        "phases": ["P02", "P05", "P07"],
        "resource_cost": "Low",
        "limits": "USB hardware/backup actions require authorized lab approval.",
        "security_restrictions": "Explicit device pairing & approval required for live iOS device access.",
        "limitations": "Live device commands require USB-connected paired iOS hardware.",
    },
    {
        "name": "lief",
        "location": "host",
        "binary": "$STRIX_CTF_HOME/bin-tools/lief",
        "official_source": "https://github.com/lief-project/LIEF",
        "purpose": "Offline Mach-O & ELF binary hardening auditor checking PIE, stack canaries, NX, RELRO, ObjC ARC, FairPlay cryptid, and RPATHs.",
        "question_answered": "Are iOS Mach-O binaries or Android JNI .so libraries missing PIE, ARC, stack canaries, RELRO, or FairPlay encryption?",
        "supported_arguments": ["--version", "--inspect"],
        "input_schema": {"target": "local_binary_path"},
        "output_schema": {"is_pie": "bool", "stack_canary": "bool", "objc_arc": "bool", "cryptid": "int"},
        "inputs": ["local Mach-O, ELF, or JNI .so binary"],
        "outputs": ["JSON binary hardening flags"],
        "dependencies": ["python3", "lief"],
        "capabilities": ["macho_binary_hardening_audit", "native_so_macho_audit", "binary_hardening_symbols_audit"],
        "applicable_agents": ["Agent 05", "Agent 10", "Agent 12"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low",
        "limits": "Offline read-only static binary header inspection.",
        "security_restrictions": "Local authorized files only.",
        "limitations": "Does not decompile logic (pair with rabin2/radare2/rizin/jadx).",
    },
    {
        "name": "biplist",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/biplist"),
        "official_source": "https://github.com/wooster/biplist",
        "purpose": "Offline iOS binary and XML property list parser for Info.plist, ATS, URL schemes, and mobileprovision inspection.",
        "question_answered": "Does Info.plist disable ATS, declare hijackable custom URL schemes, or expose sensitive keys?",
        "supported_arguments": ["--version", "--inspect"],
        "input_schema": {"target": "local_plist_path"},
        "output_schema": {"plist": "dict"},
        "inputs": ["local .plist file"],
        "outputs": ["Normalized JSON property list"],
        "dependencies": ["python3", "biplist"],
        "capabilities": ["plist_entitlements_audit", "ios_binary_plist_audit"],
        "applicable_agents": ["Agent 04", "Agent 05", "Agent 10"],
        "phases": ["P02", "P05"],
        "resource_cost": "Low",
        "limits": "Offline static property list decoding only.",
        "security_restrictions": "Local authorized files only.",
        "limitations": "Property list parser only.",
    },
    {
        "name": "rizin",
        "location": "host",
        "binary": "/usr/bin/rizin",
        "official_source": "https://github.com/rizinorg/rizin",
        "purpose": "Static reverse-engineering framework for Android native JNI (.so) and iOS Mach-O binaries.",
        "question_answered": "What unsafe native symbols, ObjC classes, or hardcoded keys reside inside Mach-O/ELF binaries?",
        "supported_arguments": ["-v", "-q", "-c"],
        "input_schema": {"target": "local_binary_path"},
        "output_schema": {"results": "json_or_text"},
        "inputs": ["local Mach-O or ELF file"],
        "outputs": ["Disassembly, cross-references, and symbols"],
        "dependencies": ["rizin"],
        "capabilities": ["binary_disassembly", "native_so_macho_audit", "macho_binary_hardening_audit"],
        "applicable_agents": ["Agent 05", "Agent 10"],
        "phases": ["P05", "P06"],
        "resource_cost": "Low-Medium",
        "limits": "Read-only static binary inspection.",
        "security_restrictions": "Local authorized files only.",
        "limitations": "Native binary layer only.",
    },
    {
        "name": "frida",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/frida"),
        "official_source": "https://github.com/frida/frida",
        "purpose": "Dynamic binary instrumentation engine for authorized mobile lab verification of pinning, crypto, and auth flows.",
        "question_answered": "Can runtime controls (pinning, biometric binding, root/jailbreak checks) be bypassed under authorized lab conditions?",
        "supported_arguments": ["--version", "-U", "-n", "-l"],
        "input_schema": {"target": "usb_device_and_app_id"},
        "output_schema": {"results": "text"},
        "inputs": ["Android/iOS lab device + app package/bundle ID"],
        "outputs": ["Hook trace & verification logs"],
        "dependencies": ["python3", "frida"],
        "capabilities": ["runtime_dynamic_hooking", "runtime_api_tracing"],
        "applicable_agents": ["Agent 05", "Agent 07", "Agent 12"],
        "phases": ["P06", "P07"],
        "resource_cost": "Medium",
        "limits": "Strictly gated for authorized lab or scoped devices.",
        "security_restrictions": "Human approval required; never attach to unauthorized devices.",
        "limitations": "Requires USB/ADB/frida-server in lab.",
    },
    {
        "name": "frida-ps",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/frida-ps"),
        "official_source": "https://github.com/frida/frida",
        "purpose": "Enumerate running Android/iOS processes and installed bundle identifiers on authorized lab devices.",
        "question_answered": "Which target processes and bundle IDs are running on the authorized test device?",
        "supported_arguments": ["--version", "-U", "-a", "-i"],
        "input_schema": {"target": "usb_device"},
        "output_schema": {"results": "text"},
        "inputs": ["authorized USB device"],
        "outputs": ["PID & bundle identifier table"],
        "dependencies": ["python3", "frida"],
        "capabilities": ["runtime_process_enumeration", "mobile_process_audit"],
        "applicable_agents": ["Agent 02", "Agent 05"],
        "phases": ["P02", "P06"],
        "resource_cost": "Low",
        "limits": "Requires authorized lab approval.",
        "security_restrictions": "Scoped/lab device only.",
        "limitations": "Requires frida-server on target device.",
    },
    {
        "name": "frida-trace",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/frida-trace"),
        "official_source": "https://github.com/frida/frida",
        "purpose": "Dynamically trace Objective-C, Swift, C, and JNI methods across mobile applications.",
        "question_answered": "Which Crypto/Keychain/NSURLSession/JNI functions fire during target authentication workflows?",
        "supported_arguments": ["--version", "-U", "-m", "-i"],
        "input_schema": {"target": "usb_device_and_method_glob"},
        "output_schema": {"results": "text"},
        "inputs": ["authorized lab device + target class/symbol filter"],
        "outputs": ["Method invocation trace"],
        "dependencies": ["python3", "frida"],
        "capabilities": ["runtime_api_tracing", "ios_objc_swift_hook", "android_jni_hook"],
        "applicable_agents": ["Agent 05", "Agent 07", "Agent 12"],
        "phases": ["P06", "P07"],
        "resource_cost": "Medium",
        "limits": "Requires authorized lab approval.",
        "security_restrictions": "Scoped/lab device only.",
        "limitations": "Requires frida-server on target device.",
    },
    {
        "name": "objection",
        "location": "host",
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/objection"),
        "official_source": "https://github.com/sensepost/objection",
        "purpose": "Frida-powered runtime mobile exploration toolkit for iOS Keychain, Android Keystore, SQLite, and UI hierarchy checks.",
        "question_answered": "Does the running app store sensitive tokens in NSUserDefaults, Keychain, SharedPreferences, or unpinned HTTP?",
        "supported_arguments": ["version", "--gadget", "explore"],
        "input_schema": {"target": "app_bundle_id"},
        "output_schema": {"results": "text"},
        "inputs": ["authorized iOS/Android app + lab device"],
        "outputs": ["Keychain/Keystore/Storage/Pinning audit output"],
        "dependencies": ["python3", "frida", "objection"],
        "capabilities": ["runtime_dynamic_hooking", "ios_keychain_runtime_audit", "android_keystore_runtime_audit"],
        "applicable_agents": ["Agent 05", "Agent 07", "Agent 12"],
        "phases": ["P06", "P07"],
        "resource_cost": "Medium",
        "limits": "Requires authorized lab approval.",
        "security_restrictions": "Scoped/lab device only.",
        "limitations": "Requires frida-server or embedded FridaGadget.",
    },
    {
        "name": "adb",
        "location": "host",
        "binary": "/usr/bin/adb",
        "official_source": "https://developer.android.com/tools/adb",
        "purpose": "Android Debug Bridge for authorized emulator/device logcat, package permissions, backup, and exported component testing.",
        "question_answered": "Can exported components be invoked via am/dumpsys, or does logcat/backup leak sensitive tokens?",
        "supported_arguments": ["version", "devices", "shell", "logcat"],
        "input_schema": {"target": "android_device_serial"},
        "output_schema": {"results": "text"},
        "inputs": ["authorized Android device/emulator serial"],
        "outputs": ["dumpsys/logcat/component output"],
        "dependencies": ["adb"],
        "capabilities": ["android_device_inspection", "exported_component_lab_test"],
        "applicable_agents": ["Agent 04", "Agent 05", "Agent 08", "Agent 12"],
        "phases": ["P06", "P07"],
        "resource_cost": "Low",
        "limits": "Requires authorized lab approval.",
        "security_restrictions": "Authorized emulator/lab device only.",
        "limitations": "Requires connected Android target.",
    },
]


GUI_NO_EXEC_PROBE_BINARIES: set[str] = {
    "ghidra", "ghidrarun", "burpsuite", "zaproxy", "zap", "wireshark",
    "maltego", "cutter", "jd-gui", "edb", "dbeaver", "zenmap",
    "legion", "bloodhound", "armitage", "sparta", "king-phisher",
    "autopsy", "imhex", "gnuradio-companion", "pulseview", "urh",
}


def _safe_gui_dpkg_version(tool_name: str) -> str:
    pkg = os.path.basename(tool_name).lower()
    try:
        pr = subprocess.run(
            ["dpkg-query", "-W", "-f=${Version}\n", pkg],
            capture_output=True, text=True, timeout=2.0, check=False,
        )
        ver = (pr.stdout or "").strip()
        if pr.returncode == 0 and ver:
            return f"{pkg} {ver} (headless-safe dpkg)"
    except Exception:
        pass
    return f"{pkg} installed (GUI launcher — no-exec probe)"


def _headless_isolated_env() -> dict[str, str]:
    env = dict(_isolated_env())
    for k in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"):
        env.pop(k, None)
    env["QT_QPA_PLATFORM"] = "offscreen"
    # Prevent slow external version checks / telemetry blocking offline health probes
    env["BC_SKIP_MAPPING"] = "TRUE"
    env["CHECKOV_NO_BANNER"] = "1"
    env["DISABLE_VERSION_CHECK"] = "1"
    env["SEMGREP_SEND_METRICS"] = "off"
    env["DO_NOT_TRACK"] = "1"
    env["NO_UPDATE_NOTIFIER"] = "1"
    return env


_BAD_VERSION_SUBSTRINGS: tuple[str, ...] = (
    "usage:",
    "unknown flag",
    "unknown shorthand flag",
    "unrecognized argument",
    "unsupportedprotocol",
    "_curses.error",
    "could not find terminfo",
    "no help topic",
    "version unknown",
    "terminal features will not be available",
    "no such file or directory",
    "traceback (most recent call last)",
    "^^^^^^^^",
    "error:",
)


def _extract_version_line(raw: str) -> str:
    lines = [ln.strip() for ln in _ANSI_RE.sub("", raw or "").splitlines() if ln.strip()]
    for line in lines:
        low = line.lower()
        if any(b in low for b in _BAD_VERSION_SUBSTRINGS) or low.startswith("warning:"):
            continue
        if re.search(r"(?i)(?:version|v\d+\.\d+|\d+\.\d+\.\d+)", line):
            return line[:90]
    for line in lines:
        low = line.lower()
        if any(b in low for b in _BAD_VERSION_SUBSTRINGS) or low.startswith("warning:"):
            continue
        if not set(line) <= set(" _/\\|()-`'.,"):
            return line[:90]
    return ""


def _probe_version(binary_path: str, tool_name: str) -> str:
    """Query actual executable version safely without shell=True and never launching GUI apps."""
    base_bin = os.path.basename(binary_path).lower()
    if base_bin in GUI_NO_EXEC_PROBE_BINARIES or tool_name.lower() in GUI_NO_EXEC_PROBE_BINARIES:
        return _safe_gui_dpkg_version(tool_name or base_bin)
    schema = ADAPTER_SCHEMAS.get(tool_name)
    flag_candidates = [schema["version_flag"]] if schema else []
    if tool_name in ("strix", "semgrep", "trivy", "osv-scanner", "objection", "checkov") or tool_name.startswith("frida"):
        flag_candidates.append("--version")
    elif tool_name in ("httpx-toolkit", "katana", "subfinder", "amass", "dnsx", "nuclei"):
        flag_candidates.append("-version")
    else:
        flag_candidates.extend(["--version", "-v", "version"])
    env = _headless_isolated_env()
    for flag in dict.fromkeys(flag_candidates):
        try:
            proc = subprocess.run([binary_path, flag], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=4, check=False, env=env)
            ver = _extract_version_line(proc.stdout or proc.stderr or "")
            if ver:
                return ver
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
            b = _which_preferring_userspace(entry["binary"]) or (entry["binary"] if Path(entry["binary"]).is_file() else "")
            rec["available"] = bool(b)
            rec["resolved_path"] = b or ""
            if b:
                probe_bin = __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin/strix.real") if entry["name"] == "strix" else b
                rec["version"] = cached_versions.get(entry["name"].lower()) or _probe_version(probe_bin, entry["name"])
            else:
                rec["version"] = "missing"
        else:
            b = _which_preferring_userspace(entry["binary"])
            rec["available"] = bool(b)
            rec["resolved_path"] = b or f"sandbox_only:{entry['binary']}"
            rec["version"] = (cached_versions.get(entry["name"].lower()) or _probe_version(b, entry["name"])) if b else "sandbox_only_unverified_from_host"
        out.append(rec)

    # Merge verified host security tools from ~/.strix/skill-registry/bounty_tools_inventory.json (re-verifying real PATH!)
    inv_p = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "skill-registry" / "bounty_tools_inventory.json"
    if inv_p.is_file():
        try:
            for item in json.loads(inv_p.read_text(encoding="utf-8")):
                tname = str(item.get("tool") or "").strip()
                if not tname or tname.lower() in seen_names:
                    continue
                seen_names.add(tname.lower())
                tpath = _resolve_tool_binary(tname) or _which_preferring_userspace(tname)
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


_USERSPACE_BIN_DIRS: tuple[str, ...] = (
    __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "tools-venv/bin"),
    __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "mobile-tools-venv/bin"),
    __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools"),
    "~/.local/bin",
    "~/.pdtm/go/bin",
    "~/go/bin",
)


def _which_preferring_userspace(cmd: str) -> str:
    """Resolve an executable in user-owned STRIX/Kali dirs before system PATH."""
    if not cmd:
        return ""
    if cmd.startswith("/"):
        p = Path(cmd)
        return str(p) if p.is_file() and os.access(p, os.X_OK) else ""
    extra_path = os.pathsep.join([*_USERSPACE_BIN_DIRS, os.environ.get("PATH", "")])
    return shutil.which(cmd, path=extra_path) or shutil.which(cmd) or ""


def _resolve_tool_binary(tool_name: str) -> str:
    """Resolve verified host executable path safely (avoiding Kali /usr/bin/httpx Python collision)."""
    if tool_name in ("httpx", "httpx-toolkit"):
        if Path("/usr/bin/httpx-toolkit").is_file():
            return "/usr/bin/httpx-toolkit"
        return _which_preferring_userspace("httpx-toolkit")
    schema = ADAPTER_SCHEMAS.get(tool_name)
    cand = schema["binary"] if schema else tool_name
    if cand.startswith("/") and Path(cand).is_file():
        return cand
    return _which_preferring_userspace(cand)


def _is_blocked_local_artifact_path(p: Path) -> bool:
    """Reject sensitive host credential or OS virtual filesystem paths for local artifact adapters."""
    home = Path.home()
    strix_dir = STRIX_DIR if "STRIX_DIR" in globals() else (home / ".strix")
    blocked_exact = {Path("/"), Path("/etc"), Path("/proc"), Path("/sys"), Path("/dev"), Path("/root")}
    blocked_prefixes = (
        "/etc/", "/proc/", "/sys/", "/dev/", "/root",
        str(home / ".ssh"), str(home / ".gnupg"), str(home / ".aws"),
        str(strix_dir / "auth_profiles"), str(strix_dir / "strix_config.json"),
        str(strix_dir / "cli-config.json"), str(strix_dir / ".env"),
    )
    sp = str(p)
    return p in blocked_exact or any(sp == b or sp.startswith(b.rstrip("/") + "/") for b in blocked_prefixes)


def _find_default_yara_rule() -> Path | None:
    strix_dir = STRIX_DIR if "STRIX_DIR" in globals() else (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))))
    for cand in (
        strix_dir / "research" / "ctf_eval_workspace" / "fixtures" / "sample_rule.yar",
        Path("/usr/share/imhex/yara/advanced_analysis/cryptography.yar"),
        Path("/usr/share/imhex/yara/advanced_analysis/compiler.yar"),
    ):
        if cand.is_file():
            return cand
    return None


def _build_remaining_adapter_cmd(
    canon_name: str,
    bin_path: str,
    target: str,
    *,
    port: int = 443,
    manifest: Any | None = None,
    tmp_cleanup: list[Path] | None = None,
) -> tuple[list[str] | None, dict[str, Any] | None]:
    """Build verified, read-only CLI argv for the remaining 40 ADAPTER_SCHEMAS entries."""
    import tempfile as _tempfile
    from enterprise.safety import is_in_scope

    # 1. Host-scoped TLS/SSH diagnostic adapters
    if canon_name in ("tlsx", "ssh-audit", "sslyze"):
        host = target.strip().lower()
        pnum = int(port)
        if not _SAFE_HOST_RE.match(host) or not (1 <= pnum <= 65535):
            return None, {"ok": False, "tool": canon_name, "error": "invalid_host_or_port"}
        if manifest is not None:
            ok_sc, reason = is_in_scope(host, manifest)
            if not ok_sc:
                return None, {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
        if canon_name == "tlsx":
            return [bin_path, "-u", host, "-p", str(pnum), "-json", "-silent"], None
        if canon_name == "ssh-audit":
            return [bin_path, "-j", "-p", str(pnum), host], None
        return [bin_path, "--json_out=-", f"{host}:{pnum}"], None

    # 2. Approval-gated API schema runner
    if canon_name == "schemathesis":
        url = target.strip()
        if not _SAFE_URL_RE.match(url):
            return None, {"ok": False, "tool": canon_name, "error": "invalid_url_argument"}
        if manifest is not None:
            ok_sc, reason = is_in_scope(url, manifest)
            if not ok_sc:
                return None, {"ok": False, "tool": canon_name, "error": f"scope_blocked:{reason}"}
        return [bin_path, "run", "--checks", "not_a_server_error", "--max-examples=5", url], None

    # 3. Approval-gated USB device discovery / metadata adapters (never auto-run)
    usb_cmds: dict[str, list[str]] = {
        "adb": [bin_path, "devices", "-l"],
        "frida-ps": [bin_path, "-U"],
        "pymobiledevice3": [bin_path, "usbmux", "list"],
        "frida": [bin_path, "--version"],
        "frida-trace": [bin_path, "--version"],
        "objection": [bin_path, "version"],
    }
    if canon_name in usb_cmds:
        return usb_cmds[canon_name], None

    # 4. Local file / directory static adapters
    local_target = Path(target).expanduser().resolve()
    if not local_target.exists():
        return None, {"ok": False, "tool": canon_name, "error": f"local_path_required:{target}"}
    if _is_blocked_local_artifact_path(local_target):
        return None, {"ok": False, "tool": canon_name, "error": f"blocked_sensitive_path:{local_target}"}

    file_or_dir_cmds: dict[str, list[str]] = {
        "osv-scanner": [bin_path, "scan", "source", "--format", "json", *(["-r"] if local_target.is_dir() else []), str(local_target)],
        "bandit": [bin_path, *(["-r"] if local_target.is_dir() else []), str(local_target), "-f", "json", "-q"],
        "checkov": [bin_path, "-d" if local_target.is_dir() else "-f", str(local_target), "-o", "json", "--quiet", "--compact"],
        "detect-secrets": [bin_path, "scan", str(local_target)],
        "trufflehog": [bin_path, "filesystem", str(local_target), "--no-verification", "--json"],
        "syft": [bin_path, str(local_target), "-o", "json"],
        "grype": [bin_path, f"dir:{local_target}" if local_target.is_dir() else str(local_target), "-o", "json"],
        "mobsfscan": [bin_path, "--json", "--no-fail", str(local_target)],
        "apkid": [bin_path, "-j", str(local_target)],
        "exiftool": [bin_path, "-j", str(local_target)],
    }
    if canon_name in file_or_dir_cmds:
        return file_or_dir_cmds[canon_name], None

    if not local_target.is_file():
        return None, {"ok": False, "tool": canon_name, "error": f"local_file_required:{target}"}

    file_only_cmds: dict[str, list[str]] = {
        "hadolint": [bin_path, "--no-fail", "--format", "json", str(local_target)],
        "kubesec": [bin_path, "scan", str(local_target)],
        "tshark": [bin_path, "-r", str(local_target), "-q", "-z", "io,phs"],
        "binwalk": [bin_path, str(local_target)],
        "vol": [bin_path, "-q", "-f", str(local_target), "banners"],
        "radare2": [bin_path, "-2", "-q", "-c", "iIj;aaa;afl", str(local_target)],
        "rabin2": [bin_path, "-Ij", str(local_target)],
        "rizin": [bin_path, "-2", "-q", "-c", "iIj", str(local_target)],
        "lief": [bin_path, "--inspect", str(local_target)],
        "biplist": [bin_path, "--inspect", str(local_target)],
        "aapt2": [bin_path, "dump", "badging", str(local_target)],
        "apksigner": [bin_path, "verify", "--verbose", str(local_target)],
        "androguard": [bin_path, "apkid", str(local_target)],
        "bundletool": [bin_path, "dump", "manifest", f"--bundle={local_target}"],
        "quark": [bin_path, "-a", str(local_target), "-s"],
    }
    if canon_name in file_only_cmds:
        return file_only_cmds[canon_name], None

    if canon_name == "yara":
        yar_rule = _find_default_yara_rule()
        if yar_rule is None:
            return None, {"ok": False, "tool": canon_name, "error": "yara_rules_file_not_found"}
        return [bin_path, str(yar_rule), str(local_target)], None

    if canon_name == "apktool":
        td = Path(_tempfile.mkdtemp(prefix="strix_apktool_"))
        if tmp_cleanup is not None:
            tmp_cleanup.append(td)
        return [bin_path, "d", "-f", "-o", str(td / "out"), str(local_target)], None

    if canon_name == "jadx":
        td = Path(_tempfile.mkdtemp(prefix="strix_jadx_"))
        if tmp_cleanup is not None:
            tmp_cleanup.append(td)
        return [bin_path, "-d", str(td), "--no-res", str(local_target)], None

    if canon_name == "apkleaks":
        tf = _tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        tf.close()
        tp = Path(tf.name)
        if tmp_cleanup is not None:
            tmp_cleanup.append(tp)
        return [bin_path, "-f", str(local_target), "--json", "-o", str(tp)], None

    if canon_name == "d2j-dex2jar":
        tf = _tempfile.NamedTemporaryFile("w", suffix=".jar", delete=False)
        tf.close()
        tp = Path(tf.name)
        if tmp_cleanup is not None:
            tmp_cleanup.append(tp)
        return [bin_path, "-f", "-o", str(tp), str(local_target)], None

    return None, {"ok": False, "tool": canon_name, "error": f"unsupported_adapter:{canon_name}"}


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
    canon_name = "httpx-toolkit" if tool_name == "httpx" else tool_name
    schema_pre = ADAPTER_SCHEMAS.get(canon_name) or {}
    scope_mode_pre = str(schema_pre.get("scope_mode") or "url")
    if manifest is not None and not (canon_name == "amass" and amass_mode == "oam_self_test"):
        cli_t = (os.environ.get("STRIX_CLI_TARGET", "") or getattr(manifest, "cli_target", "")).strip()
        if cli_t:
            obs_t = "" if scope_mode_pre in ("local_dir", "local_or_stdin", "usb_device") else target
            ok_con, inc_con = verify_target_consistency(
                cli_t,
                manifest=manifest,
                observed_target=obs_t,
                component=f"tool_registry:{tool_name}",
                project_dir=(store.project_dir if (store is not None and hasattr(store, "project_dir")) else None),
            )
            if not ok_con:
                return {"ok": False, "tool": tool_name, "error": f"TARGET_SCOPE_MISMATCH:{inc_con.get('reason')}", "mismatch": inc_con}
    from enterprise.state import new_id, utc_now

    if canon_name not in ADAPTER_SCHEMAS:
        return {"ok": False, "tool": tool_name, "error": f"tool_not_in_defensive_allowlist:{tool_name}"}

    schema = ADAPTER_SCHEMAS[canon_name]
    bin_path = _resolve_tool_binary(canon_name)
    if not bin_path:
        return {"ok": False, "tool": canon_name, "error": "executable_not_found"}

    # Human approval gate for tools marked requires_approval=True (e.g. nuclei, schemathesis, usb_device)
    if schema.get("requires_approval"):
        # USB device instrumentation (frida/adb/objection/pymobiledevice3) ALWAYS requires explicit per-call approval=True.
        allow_phase_p06 = schema.get("scope_mode") != "usb_device"
        is_approved = bool(approved) or (allow_phase_p06 and store is not None and store.is_phase_approved("P06"))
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
    tmp_cleanup: list[Path] = []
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
            cmd = [bin_path, "enum", "-rigid", "-silent", "-nocolor", "-timeout", "1", "-dir", str(tmp_amass_dir), "-d", host]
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
            if _is_blocked_local_artifact_path(local_f):
                return {"ok": False, "tool": canon_name, "error": f"blocked_sensitive_path:{local_f}"}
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
            bin_path, "-q", "--aggression=1", "--no-errors", "--color=never",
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
        tpl_root = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "skill-sources" / "nuclei-templates"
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
    elif canon_name in ("semgrep", "gitleaks", "trivy"):
        local_dir = Path(target).expanduser().resolve()
        if not local_dir.is_dir():
            return {"ok": False, "tool": canon_name, "error": f"local_directory_required:{target}"}
        if _is_blocked_local_artifact_path(local_dir):
            return {"ok": False, "tool": canon_name, "error": f"blocked_sensitive_path:{local_dir}"}
        if canon_name == "semgrep":
            cmd = [bin_path, "scan", "--config", "auto", "--json", "--quiet", "--metrics=off", str(local_dir)]
        elif canon_name == "gitleaks":
            cmd = [bin_path, "detect", "--source", str(local_dir), "--no-git", "--report-format", "json", "--report-path", "-", "--exit-code", "0"]
        else:
            cmd = [bin_path, "fs", "--scanners", "misconfig,secret", "--format", "json", "--quiet", str(local_dir)]
    else:
        built_cmd, build_err = _build_remaining_adapter_cmd(
            canon_name,
            bin_path,
            target,
            port=port,
            manifest=manifest,
            tmp_cleanup=tmp_cleanup,
        )
        if build_err is not None:
            return build_err
        cmd = built_cmd or []

    t0 = utc_now()
    try:
        eff_cmd = list(cmd)
        eff_env = _isolated_env()
        if canon_name == "amass":
            # Ensure local Amass v5 engine API (127.0.0.1:4000) never routes through HTTP_PROXY
            for _npk in ("NO_PROXY", "no_proxy"):
                _cur_np = eff_env.get(_npk, "")
                _np_parts = [x.strip() for x in _cur_np.split(",") if x.strip()]
                for _lh in ("localhost", "127.0.0.1"):
                    if _lh not in _np_parts:
                        _np_parts.append(_lh)
                eff_env[_npk] = ",".join(_np_parts)
        egress_unix = os.environ.get("STRIX_EGRESS_UNIX_SOCK", "").strip()
        if (
            egress_unix
            and Path(egress_unix).exists()
            and canon_name in (
                "httpx-toolkit", "katana", "whatweb", "wafw00f", "nuclei",
                "subfinder", "amass", "dnsx", "dig", "openssl",
                "tlsx", "ssh-audit", "sslyze", "schemathesis",
            )
        ):
            from nexus.netns_sandbox import build_netns_wrapped_command, is_netns_isolation_available
            if is_netns_isolation_available():
                eff_cmd, netns_env = build_netns_wrapped_command(eff_cmd, egress_unix)
                eff_env.update(netns_env)
        run_fn = subprocess.run
        if getattr(run_fn, "__module__", "") != "subprocess":
            proc = run_fn(
                eff_cmd,
                input=proc_input,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=eff_env,
                start_new_session=True,
            )
        else:
            popen_kwargs: dict[str, Any] = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "text": True,
                "env": eff_env,
                "start_new_session": True,
                "stdin": subprocess.PIPE if proc_input is not None else subprocess.DEVNULL,
            }
            popen_proc = subprocess.Popen(eff_cmd, **popen_kwargs)
            try:
                p_out, p_err = popen_proc.communicate(input=proc_input, timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    pgid = os.getpgid(popen_proc.pid)
                    os.killpg(pgid, signal.SIGTERM)
                    try:
                        popen_proc.communicate(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        os.killpg(pgid, signal.SIGKILL)
                        popen_proc.communicate(timeout=1.0)
                except Exception:
                    try:
                        popen_proc.kill()
                        popen_proc.communicate(timeout=1.0)
                    except Exception:
                        pass
                raise
            proc = subprocess.CompletedProcess(eff_cmd, int(popen_proc.returncode or 0), p_out or "", p_err or "")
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
        if canon_name in (
            "semgrep", "gitleaks", "trivy", "osv-scanner", "bandit", "checkov",
            "detect-secrets", "hadolint", "kubesec", "exiftool", "apkid",
            "rabin2", "mobsfscan", "ssh-audit", "sslyze", "syft", "grype",
        ) and clean_out_raw.strip():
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
                elif canon_name == "bandit" and isinstance(jdata, dict):
                    findings_count = len(jdata.get("results") or [])
                elif canon_name == "detect-secrets" and isinstance(jdata, dict):
                    findings_count = sum(len(v) for v in (jdata.get("results") or {}).values() if isinstance(v, list))
                elif isinstance(jdata, list):
                    findings_count = len(jdata)
                elif isinstance(jdata, dict):
                    findings_count = len(jdata)
            except json.JSONDecodeError:
                parsed = {"raw_lines": raw_out.splitlines()[:50]}
        elif canon_name in ("httpx-toolkit", "katana", "subfinder", "dnsx", "jsluice", "nuclei", "tlsx", "trufflehog"):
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
                # 1. Query OAM graph via `amass subs -names -ip -nocolor` (default engine DB + temp dir DB if present)
                _subs_cmds: list[list[str]] = [
                    [bin_path, "subs", "-names", "-ip", "-nocolor", "-d", host_q],
                ]
                if tmp_amass_dir is not None and (tmp_amass_dir / "asset.db").is_file():
                    _subs_cmds.append([bin_path, "subs", "-names", "-ip", "-nocolor", "-dir", str(tmp_amass_dir), "-d", host_q])
                for _scmd in _subs_cmds:
                    try:
                        subs_proc = subprocess.run(
                            _scmd,
                            capture_output=True, text=True, timeout=min(10, max(3, timeout // 2)),
                            check=False, env=eff_env, stdin=subprocess.DEVNULL,
                        )
                        subs_out = _ANSI_RE.sub("", subs_proc.stdout or "")
                        for sln in subs_out.splitlines():
                            sln = sln.strip()
                            if not sln:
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
                # 1b. Parse Amass v5 session-*.log JSONL relationship events for exact session discoveries
                if tmp_amass_dir is not None and tmp_amass_dir.is_dir():
                    for _slog in sorted(tmp_amass_dir.glob("session-*.log")):
                        try:
                            for _sl in _slog.read_text(encoding="utf-8", errors="ignore").splitlines():
                                _sl = _sl.strip()
                                if not _sl.startswith("{"):
                                    continue
                                _ev = json.loads(_sl)
                                _frm = str(_ev.get("from") or "").strip().lower().rstrip(".")
                                _to = str(_ev.get("to") or "").strip().lower().rstrip(".")
                                for _cand in (_frm, _to):
                                    if _cand and _SAFE_HOST_RE.match(_cand) and (_cand == host_q or _cand.endswith("." + host_q)):
                                        am_hosts.setdefault(_cand, [])
                                if _frm in am_hosts and _to and is_ip_address(_to):
                                    if _to not in am_hosts[_frm]:
                                        am_hosts[_frm].append(_to)
                        except Exception:
                            continue
                # 2. Also extract `(FQDN)` triples or plain FQDNs emitted directly by Amass v5 stdout
                for eln in clean_out_raw.splitlines():
                    for m_fq in re.finditer(r"\b([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)\s+\(FQDN\)", eln):
                        fq = m_fq.group(1).lower().rstrip(".")
                        if fq == host_q or fq.endswith("." + host_q):
                            am_hosts.setdefault(fq, [])
                    _tok0 = eln.strip().split()[0].lower().rstrip(".") if eln.strip() else ""
                    if _tok0 and _SAFE_HOST_RE.match(_tok0) and (_tok0 == host_q or _tok0.endswith("." + host_q)):
                        am_hosts.setdefault(_tok0, [])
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

        err_low = raw_err.lower()
        usage_crash = any(
            sig in err_low
            for sig in ("traceback (most recent call last)", "unrecognized argument", "unknown flag", "invalid option")
        )
        ok_status = (proc.returncode == 0 or (canon_name in ("bandit", "checkov", "gitleaks", "hadolint", "yara", "trivy", "semgrep", "kubesec") and proc.returncode == 1)) and not usage_crash
        return {
            "ok": bool(ok_status),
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
            **({"error": raw_err[:240] or f"exit_code_{proc.returncode}"} if not ok_status else {}),
        }
    except subprocess.TimeoutExpired:
        if store is not None:
            try:
                pid = manifest.project_id if manifest is not None else (store.load_project() or {}).get("project_id", "PRJ")
                eff_run = run_id or str((store.load_dataset("active_run_meta", {}) or {}).get("run_id") or "")
                store.record_tool_log(pid, exec_id, phase_id, canon_name, redact_sensitive(" ".join(cmd)), 124, t0, utc_now(), "", f"timeout_after_{timeout}s", run_id=eff_run)
            except Exception:
                pass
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
        for _tc in tmp_cleanup:
            try:
                if _tc.is_dir():
                    shutil.rmtree(_tc, ignore_errors=True)
                else:
                    _tc.unlink(missing_ok=True)
            except Exception:
                pass


# ==============================================================================
# TOOLCHAIN HEALTH & SELF-DIAGNOSTIC SUBSYSTEM
# ==============================================================================
import datetime as _dt

TOOL_HEALTH_PATH = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "skill-registry" / "tool_health.json"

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
    "bandit", "checkov", "detect-secrets", "yara", "radare2",
    "binwalk", "vol", "exiftool", "tshark", "jadx",
    "apktool", "aapt2", "apksigner", "quark", "d2j-dex2jar",
    "apkleaks", "androguard", "rabin2",
    "apkid", "bundletool", "hadolint", "kubesec",
    "syft", "grype", "trufflehog", "tlsx", "ssh-audit", "sslyze", "schemathesis", "mobsfscan",
    "lief", "biplist", "rizin",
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
    "prowler": ["checkov", "trivy"],
    "kube-bench": ["checkov", "kubesec"],
    "kube-hunter": ["kubesec", "trivy"],
    "docker-bench-security": ["hadolint", "trivy"],
    "angr": ["radare2", "ghidra"],
    "angr-mcp": ["radare2", "ghidra"],
}


def _classify_install_source(resolved_path: str, symlink_dest: str, location: str) -> str:
    target_str = symlink_dest or resolved_path
    if "/root/" in target_str:
        return "root-user-space (/root/.local/bin)"
    if "~/.local/share/pipx/" in target_str or "~/.local/bin/" in resolved_path:
        if "$STRIX_CTF_HOME/" in target_str:
            return "strix-managed (~/.strix/)"
        if "/usr/bin/" in target_str:
            return "kali-apt (/usr/bin via ~/.local/bin shim)"
        return "pipx-kali (~/.local/bin)"
    if "$STRIX_CTF_HOME/" in target_str:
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
    for d in ("~/.local/bin", "/usr/local/bin", "/usr/bin", "/usr/sbin"):
        cand = Path(d) / tool_name
        if cand.is_symlink():
            dest = os.readlink(cand)
            if not cand.exists():
                return str(cand), dest
    return "", ""


def _is_dependency_satisfied(dep: str, tool_name: str = "") -> bool:
    """Verify binary, systemd --user unit, or Python module dependencies cleanly."""
    d = str(dep or "").strip()
    if not d or d == tool_name or d in ("python3", "bind9-dnsutils"):
        return True
    if _which_preferring_userspace(d):
        return True
    if d.endswith(".service"):
        unit_dirs = (
            Path.home() / ".config" / "systemd" / "user" / d,
            Path("/etc/systemd/system") / d,
            Path("/lib/systemd/system") / d,
        )
        if any(p.is_file() for p in unit_dirs):
            return True
        return False
    if d == "pyyaml":
        import importlib.util as _iu
        if _iu.find_spec("yaml") is not None:
            return True
        if (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "tools-venv/lib").is_dir() and any((__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "tools-venv/lib").glob("python*/site-packages/yaml")):
            return True
    return False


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

    path_resolution = _which_preferring_userspace(name)
    if binary.startswith("/") and Path(binary).exists():
        resolved = binary
        path_resolution = path_resolution or resolved
    elif name == "httpx-toolkit" and Path("/usr/bin/httpx-toolkit").is_file():
        resolved = "/usr/bin/httpx-toolkit"
        path_resolution = path_resolution or resolved
    elif name == "python-httpx" and Path("/usr/bin/httpx").is_file():
        resolved = "/usr/bin/httpx"
        path_resolution = path_resolution or resolved
    elif name == "checksec" and Path("/usr/bin/checksec").is_file():
        resolved = "/usr/bin/checksec"
        path_resolution = resolved
    else:
        resolved = _which_preferring_userspace(binary) or path_resolution or ""
        if not resolved and "/" in binary:
            resolved = _which_preferring_userspace(os.path.basename(binary))
        if not resolved and "/" in name:
            for part in name.split("/"):
                cand = _which_preferring_userspace(part.strip())
                if cand:
                    resolved = cand
                    break

    symlink_dest = ""
    broken_link_path = ""
    if resolved and Path(resolved).is_symlink():
        try:
            symlink_dest = os.readlink(resolved)
        except OSError:
            symlink_dest = ""
    elif not resolved:
        broken_link_path, symlink_dest = _find_broken_symlink_for_name(name)

    missing_deps = [d for d in deps if not _is_dependency_satisfied(d, name)]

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
                        permission_status = "executable" if os.access(script_p, os.X_OK) else "not_executable"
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
            probe_bin = __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin/strix.real") if name == "strix" else resolved
            # Detect httpx collision if ambiguous 'httpx' resolves to Python httpx
            if name == "httpx" and resolved == "/usr/bin/httpx":
                operational_status = "broken"
                version = "python-httpx-collision"
                error_detail = "Ambiguous 'httpx' resolves to Python HTTPX CLI (/usr/bin/httpx); use explicit 'httpx-toolkit' (/usr/bin/httpx-toolkit)"
            elif os.path.basename(probe_bin).lower() in GUI_NO_EXEC_PROBE_BINARIES or name.lower() in GUI_NO_EXEC_PROBE_BINARIES:
                operational_status = "working"
                available = True
                version = _safe_gui_dpkg_version(name or probe_bin)
            else:
                try:
                    # Run harmless version/help probe to confirm binary executes cleanly without ImportError/missing .so
                    _schema_vflag = str((ADAPTER_SCHEMAS.get(name) or {}).get("version_flag") or "").strip()
                    if _schema_vflag:
                        probe_flag = _schema_vflag
                    else:
                        probe_flag = "--version" if (name in ("strix", "semgrep", "trivy", "osv-scanner", "detect-secrets", "checksec", "maigret", "objection", "checkov") or name.startswith("frida")) else (
                            "-version" if name in ("httpx-toolkit", "katana", "subfinder", "amass", "dnsx", "nuclei", "naabu") else (
                                "-v" if name == "dig" else ("version" if name == "openssl" else "--help")
                            )
                        )
                    probe_timeout = 25 if name in ("checkov", "semgrep", "schemathesis", "mobsfscan", "trufflehog", "prowler") else 10
                    pr = subprocess.run([probe_bin, probe_flag], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=probe_timeout, check=False, env=_headless_isolated_env())
                    combined = _ANSI_RE.sub("", (pr.stdout or "") + "\n" + (pr.stderr or "")).strip()
                    low = combined.lower()
                    if any(bad in low for bad in ("traceback (most recent call last)", "modulenotfounderror", "importerror", "cannot open shared object", "bad interpreter", "exec format error", "segmentation fault")):
                        operational_status = "broken"
                        version = "runtime_error"
                        error_detail = (combined.splitlines()[-1] if combined else f"rc={pr.returncode}")[:180]
                    else:
                        operational_status = "working"
                        available = True
                        reused_ver = _extract_version_line(pr.stdout or pr.stderr or "") if probe_flag in ("--version", "-version", "-v", "version") else ""
                        version = reused_ver or _probe_version(probe_bin, name)
                except subprocess.TimeoutExpired:
                    operational_status = "unverified"
                    version = "probe_timeout"
                    error_detail = f"Version/help probe timed out after {probe_timeout}s"
                except PermissionError as pe:
                    operational_status = "inaccessible"
                    permission_status = "not_executable"
                    error_detail = str(pe)[:160]
                except Exception as exc:
                    operational_status = "broken"
                    error_detail = f"{type(exc).__name__}: {exc}"[:160]

    # Always resolve configured safe fallback alternative when declared in SAFE_ALTERNATIVES
    safe_alt = ""
    for cand in SAFE_ALTERNATIVES.get(name, []):
        if cand == "httpx-toolkit" and Path("/usr/bin/httpx-toolkit").is_file():
            safe_alt = "httpx-toolkit (/usr/bin/httpx-toolkit)"
            break
        else:
            cand_path = _which_preferring_userspace(cand)
            if cand_path:
                safe_alt = f"{cand} ({cand_path})"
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

    inv_p = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "skill-registry" / "bounty_tools_inventory.json"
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

    # Also detect any /usr/local/bin symlinks pointing into /root/* that are NOT shadowed by a working userspace replacement
    ulb = Path("/usr/local/bin")
    if ulb.is_dir():
        for item in sorted(ulb.iterdir(), key=lambda x: x.name):
            if not item.is_symlink():
                continue
            dest = os.readlink(item)
            if "/root/" in dest and item.name.lower() not in seen:
                if _which_preferring_userspace(item.name):
                    continue
                seen.add(item.name.lower())
                entries.append({
                    "name": item.name,
                    "location": "host",
                    "binary": item.name,
                    "dependencies": [item.name],
                    "applicable_agents": ["Unassigned (Kali /usr/local/bin)"],
                    "supported_arguments": ["--help"],
                })

    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=6) as pool:
        records = list(pool.map(verify_tool_health, entries))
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


# ==============================================================================
# PHASE 4.9 UNIFIED 81-TOOL REGISTRY BRIDGE (SINGLE SOURCE OF TRUTH)
# ==============================================================================

def get_phase49_cli_tool_registry(*, force_refresh: bool = False) -> dict[str, Any]:
    """Return the centralized schema-versioned 81-tool Phase 4.9 CLI registry report."""
    from nexus.cli_tool_engine import ToolDependencyManager

    mgr = ToolDependencyManager(offline=True)
    if force_refresh:
        mgr.inspect_all_tools(force_refresh=True)
    return mgr.generate_dependency_report(persist=False)


def get_phase49_tool_entry(tool_id: str) -> dict[str, Any] | None:
    """Return the 23-field Phase 4.9 registry entry for `tool_id`."""
    from nexus.cli_tool_engine import ToolDependencyManager

    reg = ToolDependencyManager(offline=True).inspect_all_tools()
    return reg.get(str(tool_id or "").strip().lower())


def validate_phase49_tool_registry() -> dict[str, Any]:
    """Validate the centralized 81-tool registry against Phase 4.9 schema v4.9.0."""
    from nexus.cli_tool_engine import validate_registry_schema

    return validate_registry_schema(get_phase49_cli_tool_registry())
