#!/usr/bin/env python3
"""
STRIX — Dynamic Kali Tool Intelligence & Finding-Driven Deep Investigation Engine
(`$STRIX_CTF_HOME/nexus/kali_tool_intelligence.py`).

Preserves STRIX's Native-First architecture (`$STRIX_CTF_HOME/bin/strix.real` remains
the sole authoritative orchestrator) while turning the installed Kali Linux environment
into a live, dynamically discovered, evidence-driven security research toolkit:

  1. Dynamic Kali Tool Discovery: inspects actual installed executables, dpkg package
     metadata, versions, broken symlinks, capabilities, input/output formats, and STRIX
     integration status across all 14 security categories (never assumes a tool exists).
  2. Missing Dependency Advisor & Safe Installer: verifies Kali apt availability without
     overwriting configs, installing duplicates, or executing untrusted scripts.
  3. Dynamic Multi-Tool Selection & Out-of-the-Box Reasoning: compares actually installed
     tools for a task/methodology/finding/tech stack and recommends complementary combos.
  4. Real Scoped Tool Execution & 12-Field Evidence Ledger: executes actual installed
     binaries with strict ScopeManifest, ProgramProfile, Approval Policy, Duplicate
     Suppression, Secret Redaction, SHA-256 Evidence, and EMERGENCY_STOP enforcement.
  5. Tool-to-Tool Intelligence & Bounded Finding-Driven Investigation: tool outputs feed
     subsequent scoped tools, and every meaningful finding generates hypotheses, selects
     complementary installed Kali tools, investigates related surfaces, and uncovers
     additional weaknesses within configurable depth/request/time budgets.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
from pathlib import Path
from typing import Any

from enterprise.safety import (
    ScopeManifest,
    check_emergency_stop,
    is_in_scope,
    normalize_host,
    redact_sensitive,
)
from enterprise.state import AssessmentStateStore, new_id, utc_now
from nexus.config_manager import load_config
from nexus.methodology_catalog import METHODOLOGY_BY_ID
from nexus.tool_registry import ADAPTER_SCHEMAS, _isolated_env

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
INVENTORY_CACHE_PATH = STRIX_HOME / "run" / "kali_tool_inventory.json"
INSTALL_AUDIT_LOG = STRIX_HOME / "logs" / "tool_install_audit.jsonl"

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_URL_RE = re.compile(r"https?://[A-Za-z0-9._:-]+(?:/[^\s'\"<>)]*)?", re.I)
_API_PATH_RE = re.compile(r"""['"`](/(?:api|v[1-9]|graphql|internal|admin|auth|oauth|debug|config|metrics|swagger|openapi)[A-Za-z0-9_./{}-]{0,90})['"`]""", re.I)
_JS_PATH_RE = re.compile(r"""(?:src|href)\s*=\s*['"]([^'"]+\.js(?:\?[^'"]*)?)['"]""", re.I)
_PARAM_NAME_RE = re.compile(r"""(?:[?&]|name\s*=\s*['"])([A-Za-z_][A-Za-z0-9_.-]{0,36})(?:=|['"])""")

# Authoritative capability knowledge for Kali Linux security tools across all 14 categories.
# Discovery ALWAYS probes the real filesystem/PATH/version — this metadata never assumes installation.
KALI_TOOL_SIGNATURES: dict[str, dict[str, Any]] = {
    # 1. Reconnaissance & OSINT / 2. DNS & Subdomain Discovery
    "subfinder": {
        "categories": ["reconnaissance_osint", "dns_subdomain"],
        "capabilities": ["passive_subdomain_discovery", "osint_enum"],
        "input_formats": ["domain", "domain_list"],
        "output_formats": ["text", "jsonl"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "subfinder",
        "dependencies": ["network"],
    },
    "amass": {
        "categories": ["reconnaissance_osint", "dns_subdomain"],
        "capabilities": ["passive_subdomain_discovery", "oam_asset_graph", "asn_intel", "dns_enum"],
        "input_formats": ["domain"],
        "output_formats": ["text", "oam_graph"],
        "subcommands": ["enum", "subs", "assoc", "track", "viz"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "amass",
        "dependencies": ["network"],
    },
    "assetfinder": {
        "categories": ["reconnaissance_osint", "dns_subdomain"],
        "capabilities": ["passive_subdomain_discovery"],
        "input_formats": ["domain"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "read_only",
        "apt_package": "assetfinder",
        "dependencies": ["network"],
    },
    "theHarvester": {
        "categories": ["reconnaissance_osint"],
        "capabilities": ["osint_enum", "email_harvest", "subdomain_osint"],
        "input_formats": ["domain"],
        "output_formats": ["text", "json", "xml"],
        "version_args": ["--help"],
        "approval_level": "read_only",
        "apt_package": "theharvester",
        "dependencies": ["python3"],
    },
    "whois": {
        "categories": ["reconnaissance_osint"],
        "capabilities": ["domain_intel", "asn_intel"],
        "input_formats": ["domain", "ip"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "whois",
        "dependencies": [],
    },
    "dig": {
        "categories": ["dns_subdomain", "reconnaissance_osint"],
        "capabilities": ["dns_resolution", "dns_records", "spf_dmarc_caa", "dnssec_check"],
        "input_formats": ["hostname", "record_type"],
        "output_formats": ["text"],
        "version_args": ["-v"],
        "approval_level": "read_only",
        "apt_package": "bind9-dnsutils",
        "dependencies": [],
    },
    "dnsx": {
        "categories": ["dns_subdomain"],
        "capabilities": ["dns_resolution", "dns_records", "bulk_dns_validation"],
        "input_formats": ["hostname", "host_list"],
        "output_formats": ["text", "jsonl"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "dnsx",
        "dependencies": [],
    },
    "host": {
        "categories": ["dns_subdomain"],
        "capabilities": ["dns_resolution"],
        "input_formats": ["hostname"],
        "output_formats": ["text"],
        "version_args": ["-V"],
        "approval_level": "read_only",
        "apt_package": "bind9-host",
        "dependencies": [],
    },
    "dnsrecon": {
        "categories": ["dns_subdomain"],
        "capabilities": ["dns_enum", "dns_records", "zone_transfer_check"],
        "input_formats": ["domain"],
        "output_formats": ["text", "json", "xml"],
        "version_args": ["--version"],
        "approval_level": "active_safe",
        "apt_package": "dnsrecon",
        "dependencies": ["python3"],
    },
    "fierce": {
        "categories": ["dns_subdomain"],
        "capabilities": ["dns_enum", "active_subdomain_discovery"],
        "input_formats": ["domain"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "active_safe",
        "apt_package": "fierce",
        "dependencies": ["python3"],
    },
    # 3. HTTP Probing & Crawling
    "httpx-toolkit": {
        "categories": ["http_probing_crawling", "web_application", "api_security"],
        "capabilities": ["http_probing", "live_host_detection", "tech_fingerprint", "status_headers", "title_extract"],
        "input_formats": ["url", "host_list"],
        "output_formats": ["jsonl", "text"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "httpx-toolkit",
        "dependencies": [],
    },
    "httpx": {
        "categories": ["http_probing_crawling"],
        "capabilities": ["http_probing", "http_client"],
        "input_formats": ["url"],
        "output_formats": ["text", "json"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "python3-httpx",
        "dependencies": [],
    },
    "katana": {
        "categories": ["http_probing_crawling", "web_application", "javascript_analysis"],
        "capabilities": ["web_crawling", "endpoint_discovery", "js_endpoint_crawl", "form_extraction"],
        "input_formats": ["url", "url_list"],
        "output_formats": ["jsonl", "text"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "katana",
        "dependencies": [],
    },
    "gospider": {
        "categories": ["http_probing_crawling", "javascript_analysis"],
        "capabilities": ["web_crawling", "endpoint_discovery", "js_link_extraction"],
        "input_formats": ["url"],
        "output_formats": ["text", "json"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "gospider",
        "dependencies": [],
    },
    "hakrawler": {
        "categories": ["http_probing_crawling"],
        "capabilities": ["web_crawling", "endpoint_discovery"],
        "input_formats": ["url_stdin"],
        "output_formats": ["text", "json"],
        "version_args": ["-h"],
        "approval_level": "read_only",
        "apt_package": "hakrawler",
        "dependencies": [],
    },
    "gau": {
        "categories": ["http_probing_crawling", "reconnaissance_osint"],
        "capabilities": ["historical_urls", "endpoint_discovery"],
        "input_formats": ["domain"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "gau",
        "dependencies": ["network"],
    },
    "waybackurls": {
        "categories": ["http_probing_crawling", "reconnaissance_osint"],
        "capabilities": ["historical_urls"],
        "input_formats": ["domain"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "read_only",
        "apt_package": "waybackurls",
        "dependencies": ["network"],
    },
    "curl": {
        "categories": ["http_probing_crawling", "web_application", "api_security", "auth_session"],
        "capabilities": ["http_probing", "header_inspection", "cors_check", "cookie_check", "api_probe", "differential_verification"],
        "input_formats": ["url", "headers", "body"],
        "output_formats": ["http_headers", "body", "json"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "curl",
        "dependencies": [],
    },
    # 4. Port & Service Enumeration
    "nmap": {
        "categories": ["port_service_enum", "network_security"],
        "capabilities": ["port_scan", "service_version_detection", "tls_cipher_enum", "script_posture"],
        "input_formats": ["host", "cidr"],
        "output_formats": ["text", "xml", "greppable"],
        "version_args": ["--version"],
        "approval_level": "active_safe",
        "apt_package": "nmap",
        "dependencies": [],
    },
    "naabu": {
        "categories": ["port_service_enum", "network_security"],
        "capabilities": ["port_scan", "fast_port_discovery"],
        "input_formats": ["host", "host_list"],
        "output_formats": ["text", "jsonl"],
        "version_args": ["-version"],
        "approval_level": "active_safe",
        "apt_package": "naabu",
        "dependencies": [],
    },
    "masscan": {
        "categories": ["port_service_enum", "network_security"],
        "capabilities": ["high_speed_port_scan"],
        "input_formats": ["ip", "cidr"],
        "output_formats": ["text", "json", "xml"],
        "version_args": ["--version"],
        "approval_level": "intrusive",
        "apt_package": "masscan",
        "dependencies": [],
    },
    # 5. Web Application Testing & 6. API Security
    "whatweb": {
        "categories": ["web_application", "http_probing_crawling"],
        "capabilities": ["tech_fingerprint", "framework_detection", "server_header_fingerprint"],
        "input_formats": ["url"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "whatweb",
        "dependencies": ["ruby"],
    },
    "wafw00f": {
        "categories": ["web_application", "network_security"],
        "capabilities": ["waf_detection", "cdn_detection"],
        "input_formats": ["url"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "wafw00f",
        "dependencies": ["python3"],
    },
    "ffuf": {
        "categories": ["web_application", "api_security"],
        "capabilities": ["content_discovery", "endpoint_fuzzing", "parameter_discovery", "vhost_discovery"],
        "input_formats": ["url_template", "wordlist"],
        "output_formats": ["json", "csv", "text"],
        "version_args": ["-V"],
        "approval_level": "active_safe",
        "apt_package": "ffuf",
        "dependencies": ["wordlist"],
    },
    "feroxbuster": {
        "categories": ["web_application"],
        "capabilities": ["content_discovery", "recursive_dir_enum"],
        "input_formats": ["url", "wordlist"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "active_safe",
        "apt_package": "feroxbuster",
        "dependencies": ["wordlist"],
    },
    "gobuster": {
        "categories": ["web_application", "dns_subdomain"],
        "capabilities": ["content_discovery", "dns_enum", "vhost_discovery"],
        "input_formats": ["url", "wordlist"],
        "output_formats": ["text"],
        "version_args": ["version"],
        "approval_level": "active_safe",
        "apt_package": "gobuster",
        "dependencies": ["wordlist"],
    },
    "dirsearch": {
        "categories": ["web_application"],
        "capabilities": ["content_discovery", "backup_file_discovery"],
        "input_formats": ["url"],
        "output_formats": ["json", "csv", "text"],
        "version_args": ["--version"],
        "approval_level": "active_safe",
        "apt_package": "dirsearch",
        "dependencies": ["python3"],
    },
    "wfuzz": {
        "categories": ["web_application", "api_security"],
        "capabilities": ["parameter_fuzzing", "content_discovery"],
        "input_formats": ["url_template", "wordlist"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "intrusive",
        "apt_package": "wfuzz",
        "dependencies": ["python3"],
    },
    "arjun": {
        "categories": ["api_security", "web_application"],
        "capabilities": ["parameter_discovery", "hidden_param_enum"],
        "input_formats": ["url"],
        "output_formats": ["json", "text"],
        "version_args": ["--help"],
        "approval_level": "active_safe",
        "apt_package": "arjun",
        "dependencies": ["python3"],
    },
    "paramspider": {
        "categories": ["api_security", "reconnaissance_osint"],
        "capabilities": ["parameter_discovery", "historical_params"],
        "input_formats": ["domain"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "read_only",
        "apt_package": "paramspider",
        "dependencies": ["python3"],
    },
    "kiterunner": {
        "categories": ["api_security"],
        "capabilities": ["api_route_discovery", "openapi_bruteforce"],
        "input_formats": ["url", "wordlist"],
        "output_formats": ["json", "text"],
        "version_args": ["version"],
        "approval_level": "active_safe",
        "apt_package": "kiterunner",
        "dependencies": [],
    },
    "dalfox": {
        "categories": ["web_application", "vulnerability_scanning"],
        "capabilities": ["xss_analysis", "parameter_reflection_check"],
        "input_formats": ["url", "url_list"],
        "output_formats": ["json", "text"],
        "version_args": ["--help"],
        "approval_level": "intrusive",
        "apt_package": "dalfox",
        "dependencies": [],
    },
    "sqlmap": {
        "categories": ["web_application", "vulnerability_scanning"],
        "capabilities": ["sqli_verification", "database_injection_check"],
        "input_formats": ["url", "http_request"],
        "output_formats": ["text", "csv"],
        "version_args": ["--version"],
        "approval_level": "intrusive",
        "apt_package": "sqlmap",
        "dependencies": ["python3"],
    },
    "nikto": {
        "categories": ["web_application", "vulnerability_scanning"],
        "capabilities": ["web_server_misconfig", "header_audit", "known_path_check"],
        "input_formats": ["url", "host"],
        "output_formats": ["json", "xml", "text"],
        "version_args": ["-Version"],
        "approval_level": "active_safe",
        "apt_package": "nikto",
        "dependencies": ["perl"],
    },
    "wpscan": {
        "categories": ["web_application", "vulnerability_scanning"],
        "capabilities": ["wordpress_audit", "cms_plugin_vuln"],
        "input_formats": ["url"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "active_safe",
        "apt_package": "wpscan",
        "dependencies": ["ruby"],
    },
    # 7. JavaScript Analysis
    "jsluice": {
        "categories": ["javascript_analysis", "api_security"],
        "capabilities": ["js_url_extraction", "js_secret_extraction", "api_route_extraction"],
        "input_formats": ["js_file", "stdin"],
        "output_formats": ["jsonl"],
        "version_args": ["--help"],
        "approval_level": "read_only",
        "apt_package": "jsluice",
        "dependencies": [],
    },
    # 8. Auth & Session Assessment
    "jwt_tool": {
        "categories": ["auth_session", "api_security"],
        "capabilities": ["jwt_inspection", "jwt_tamper_check"],
        "input_formats": ["jwt_token"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "active_safe",
        "apt_package": "jwt-tool",
        "dependencies": ["python3"],
    },
    "hydra": {
        "categories": ["auth_session", "network_security"],
        "capabilities": ["auth_rate_limit_check", "credential_policy_test"],
        "input_formats": ["service_target"],
        "output_formats": ["text", "json"],
        "version_args": ["-h"],
        "approval_level": "intrusive",
        "apt_package": "hydra",
        "dependencies": [],
    },
    # 9. Network Security & 10. TLS Assessment
    "openssl": {
        "categories": ["tls_assessment", "network_security"],
        "capabilities": ["tls_handshake", "cert_inspection", "cipher_check"],
        "input_formats": ["host_port", "cert_file"],
        "output_formats": ["text"],
        "version_args": ["version"],
        "approval_level": "read_only",
        "apt_package": "openssl",
        "dependencies": [],
    },
    "testssl": {
        "categories": ["tls_assessment"],
        "capabilities": ["tls_protocol_audit", "cipher_suite_audit", "tls_vuln_check", "hsts_check"],
        "input_formats": ["host_port", "url"],
        "output_formats": ["json", "csv", "text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "testssl.sh",
        "dependencies": ["openssl"],
    },
    "sslscan": {
        "categories": ["tls_assessment"],
        "capabilities": ["tls_protocol_audit", "cipher_suite_audit", "cert_inspection"],
        "input_formats": ["host_port"],
        "output_formats": ["xml", "text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "sslscan",
        "dependencies": [],
    },
    "sslyze": {
        "categories": ["tls_assessment"],
        "capabilities": ["tls_protocol_audit", "cert_validation", "cipher_suite_audit"],
        "input_formats": ["host_port"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "sslyze",
        "dependencies": ["python3"],
    },
    "ssh-audit": {
        "categories": ["network_security"],
        "capabilities": ["ssh_crypto_audit", "ssh_config_check"],
        "input_formats": ["host_port"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "ssh-audit",
        "dependencies": ["python3"],
    },
    "smbclient": {
        "categories": ["network_security"],
        "capabilities": ["smb_share_check"],
        "input_formats": ["host"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "active_safe",
        "apt_package": "smbclient",
        "dependencies": [],
    },
    "ldapsearch": {
        "categories": ["network_security", "auth_session"],
        "capabilities": ["ldap_bind_check"],
        "input_formats": ["host"],
        "output_formats": ["ldif", "text"],
        "version_args": ["-VV"],
        "approval_level": "active_safe",
        "apt_package": "ldap-utils",
        "dependencies": [],
    },
    # 11. Vulnerability Scanning
    "nuclei": {
        "categories": ["vulnerability_scanning", "web_application", "api_security", "tls_assessment"],
        "capabilities": ["template_vuln_scan", "misconfig_scan", "exposed_panel_scan", "cve_check"],
        "input_formats": ["url", "url_list"],
        "output_formats": ["jsonl", "text"],
        "version_args": ["-version"],
        "approval_level": "active_safe",
        "apt_package": "nuclei",
        "dependencies": ["nuclei-templates"],
    },
    # 12. Source-Code Analysis & 13. Dependency / Container Analysis
    "gitleaks": {
        "categories": ["source_code_analysis"],
        "capabilities": ["secret_scanning", "credential_leak_detection"],
        "input_formats": ["local_dir", "git_repo"],
        "output_formats": ["json", "sarif"],
        "version_args": ["version"],
        "approval_level": "local_static",
        "apt_package": "gitleaks",
        "dependencies": [],
    },
    "trufflehog": {
        "categories": ["source_code_analysis"],
        "capabilities": ["secret_scanning", "credential_leak_detection"],
        "input_formats": ["local_dir", "git_repo"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "trufflehog",
        "dependencies": [],
    },
    "semgrep": {
        "categories": ["source_code_analysis"],
        "capabilities": ["sast_analysis", "owasp_code_audit", "taint_analysis"],
        "input_formats": ["local_dir", "source_file"],
        "output_formats": ["json", "sarif", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "semgrep",
        "dependencies": ["python3"],
    },
    "bandit": {
        "categories": ["source_code_analysis"],
        "capabilities": ["python_sast_analysis"],
        "input_formats": ["local_dir"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "bandit",
        "dependencies": ["python3"],
    },
    "checkov": {
        "categories": ["source_code_analysis", "dependency_container"],
        "capabilities": ["iac_security_scan", "cloud_config_audit"],
        "input_formats": ["local_dir"],
        "output_formats": ["json", "sarif"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "checkov",
        "dependencies": ["python3"],
    },
    "trivy": {
        "categories": ["dependency_container", "source_code_analysis"],
        "capabilities": ["sca_vuln_scan", "iac_security_scan", "container_image_scan", "secret_scanning", "sbom"],
        "input_formats": ["local_dir", "container_image", "lockfile"],
        "output_formats": ["json", "sarif", "table"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "trivy",
        "dependencies": [],
    },
    "osv-scanner": {
        "categories": ["dependency_container"],
        "capabilities": ["sca_vuln_scan", "lockfile_cve_check"],
        "input_formats": ["local_dir", "lockfile"],
        "output_formats": ["json", "table"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "osv-scanner",
        "dependencies": [],
    },
    "syft": {
        "categories": ["dependency_container", "reporting_evidence"],
        "capabilities": ["sbom_generation", "dependency_inventory"],
        "input_formats": ["local_dir", "container_image"],
        "output_formats": ["json", "spdx", "cyclonedx"],
        "version_args": ["version"],
        "approval_level": "local_static",
        "apt_package": "syft",
        "dependencies": [],
    },
    "grype": {
        "categories": ["dependency_container"],
        "capabilities": ["sca_vuln_scan", "container_image_scan"],
        "input_formats": ["local_dir", "sbom", "container_image"],
        "output_formats": ["json", "table"],
        "version_args": ["version"],
        "approval_level": "local_static",
        "apt_package": "grype",
        "dependencies": [],
    },
    # 14. Reporting & Evidence Processing
    "jq": {
        "categories": ["reporting_evidence"],
        "capabilities": ["json_processing", "evidence_parsing"],
        "input_formats": ["json", "jsonl"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "jq",
        "dependencies": [],
    },
    "git": {
        "categories": ["reporting_evidence", "source_code_analysis"],
        "capabilities": ["repo_inspection", "diff_audit"],
        "input_formats": ["git_repo"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "git",
        "dependencies": [],
    },
    # 15. Extended High-Signal Recon, API, GraphQL, JS, Cloud & Verification Tools
    "interactsh-client": {
        "categories": ["vulnerability_scanning", "web_application"],
        "capabilities": ["oob_verification", "blind_ssrf_confirm", "oast_telemetry"],
        "input_formats": ["oast_server"],
        "output_formats": ["json", "text"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "interactsh-client",
        "dependencies": ["network"],
    },
    "schemathesis": {
        "categories": ["api_security", "web_application"],
        "capabilities": ["openapi_schema_audit", "graphql_schema_audit", "property_based_api_testing"],
        "input_formats": ["openapi_spec", "url"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "active_authorized",
        "apt_package": "schemathesis",
        "dependencies": ["python3"],
    },
    "grpcurl": {
        "categories": ["api_security"],
        "capabilities": ["grpc_reflection", "grpc_service_enum"],
        "input_formats": ["host_port", "proto"],
        "output_formats": ["json", "text"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "",
        "dependencies": ["network"],
    },
    "graphql-cop": {
        "categories": ["api_security"],
        "capabilities": ["graphql_audit", "introspection_check", "batching_check"],
        "input_formats": ["url"],
        "output_formats": ["json", "text"],
        "version_args": ["-h"],
        "approval_level": "active_authorized",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "clairvoyance": {
        "categories": ["api_security"],
        "capabilities": ["graphql_schema_audit", "field_suggestion_check"],
        "input_formats": ["url"],
        "output_formats": ["json"],
        "version_args": ["--help"],
        "approval_level": "active_authorized",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "wscat": {
        "categories": ["api_security", "web_application"],
        "capabilities": ["websocket_inspection", "cswsh_check"],
        "input_formats": ["ws_url"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "active_authorized",
        "apt_package": "",
        "dependencies": ["nodejs"],
    },
    "mitmdump": {
        "categories": ["auth_session", "api_security"],
        "capabilities": ["http_proxy_capture", "session_diff_replay"],
        "input_formats": ["http_flow"],
        "output_formats": ["flow", "text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "mitmproxy",
        "dependencies": ["python3"],
    },
    "xnLinkFinder": {
        "categories": ["javascript_analysis", "http_probing_crawling"],
        "capabilities": ["js_endpoint_extraction", "parameter_discovery", "link_discovery"],
        "input_formats": ["url", "local_dir"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "read_only",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "sourcemapper": {
        "categories": ["javascript_analysis", "source_code_analysis"],
        "capabilities": ["sourcemap_unpacking", "frontend_source_audit"],
        "input_formats": ["url", "local_file"],
        "output_formats": ["local_dir"],
        "version_args": ["-h"],
        "approval_level": "read_only",
        "apt_package": "",
        "dependencies": [],
    },
    "mantra": {
        "categories": ["javascript_analysis", "source_code_analysis"],
        "capabilities": ["js_secret_detection", "api_key_audit"],
        "input_formats": ["url_list"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "read_only",
        "apt_package": "",
        "dependencies": [],
    },
    "retire": {
        "categories": ["javascript_analysis", "dependency_container"],
        "capabilities": ["js_library_cve_audit", "sca_vuln_scan"],
        "input_formats": ["local_dir"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": ["nodejs"],
    },
    "git-dumper": {
        "categories": ["source_code_analysis", "web_application"],
        "capabilities": ["exposed_git_audit"],
        "input_formats": ["url"],
        "output_formats": ["local_dir"],
        "version_args": ["--help"],
        "approval_level": "active_authorized",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "kxss": {
        "categories": ["web_application"],
        "capabilities": ["reflected_char_probe", "xss_triage"],
        "input_formats": ["url_list"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "active_authorized",
        "apt_package": "",
        "dependencies": ["network"],
    },
    "corsy": {
        "categories": ["web_application"],
        "capabilities": ["cors_posture_audit"],
        "input_formats": ["url", "url_list"],
        "output_formats": ["json", "text"],
        "version_args": ["-h"],
        "approval_level": "read_only",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "wcvs": {
        "categories": ["web_application"],
        "capabilities": ["web_cache_audit", "cache_deception_check"],
        "input_formats": ["url"],
        "output_formats": ["json", "text"],
        "version_args": ["--help"],
        "approval_level": "active_authorized",
        "apt_package": "",
        "dependencies": ["network"],
    },
    "nomore403": {
        "categories": ["web_application", "auth_session"],
        "capabilities": ["access_control_header_audit", "proxy_normalization_check"],
        "input_formats": ["url"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "active_authorized",
        "apt_package": "",
        "dependencies": ["network"],
    },
    "crlfuzz": {
        "categories": ["web_application"],
        "capabilities": ["crlf_header_audit"],
        "input_formats": ["url", "url_list"],
        "output_formats": ["text"],
        "version_args": ["-V"],
        "approval_level": "active_authorized",
        "apt_package": "crlfuzz",
        "dependencies": ["network"],
    },
    "smuggler": {
        "categories": ["web_application"],
        "capabilities": ["http_desync_check"],
        "input_formats": ["url"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "restricted_approval",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "sstimap": {
        "categories": ["web_application"],
        "capabilities": ["ssti_detection"],
        "input_formats": ["url"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "active_authorized",
        "apt_package": "sstimap",
        "dependencies": ["python3"],
    },
    "subzy": {
        "categories": ["dns_subdomain", "reconnaissance_osint"],
        "capabilities": ["subdomain_takeover_audit"],
        "input_formats": ["domain_list"],
        "output_formats": ["json", "text"],
        "version_args": ["--help"],
        "approval_level": "read_only",
        "apt_package": "",
        "dependencies": ["network"],
    },
    "subjack": {
        "categories": ["dns_subdomain", "reconnaissance_osint"],
        "capabilities": ["subdomain_takeover_audit"],
        "input_formats": ["domain_list"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "read_only",
        "apt_package": "subjack",
        "dependencies": ["network"],
    },
    "alterx": {
        "categories": ["dns_subdomain", "reconnaissance_osint"],
        "capabilities": ["subdomain_permutation"],
        "input_formats": ["domain_list"],
        "output_formats": ["text"],
        "version_args": ["-version"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": [],
    },
    "puredns": {
        "categories": ["dns_subdomain"],
        "capabilities": ["wildcard_filtered_dns_resolve"],
        "input_formats": ["domain_list"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "read_only",
        "apt_package": "",
        "dependencies": ["network"],
    },
    "cdncheck": {
        "categories": ["reconnaissance_osint", "network_security"],
        "capabilities": ["cdn_waf_origin_classification"],
        "input_formats": ["ip_list", "host_list"],
        "output_formats": ["jsonl", "text"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "",
        "dependencies": ["network"],
    },
    "asnmap": {
        "categories": ["reconnaissance_osint", "network_security"],
        "capabilities": ["asn_cidr_mapping"],
        "input_formats": ["domain", "ip", "asn"],
        "output_formats": ["jsonl", "text"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "",
        "dependencies": ["network"],
    },
    "mapcidr": {
        "categories": ["network_security", "reconnaissance_osint"],
        "capabilities": ["cidr_scope_expansion"],
        "input_formats": ["cidr"],
        "output_formats": ["text"],
        "version_args": ["-version"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": [],
    },
    "urlfinder": {
        "categories": ["http_probing_crawling", "reconnaissance_osint"],
        "capabilities": ["passive_url_discovery"],
        "input_formats": ["domain"],
        "output_formats": ["jsonl", "text"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "",
        "dependencies": ["network"],
    },
    "uro": {
        "categories": ["http_probing_crawling", "reporting_evidence"],
        "capabilities": ["url_deduplication", "noise_filtering"],
        "input_formats": ["url_list"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "local_static",
        "apt_package": "uro",
        "dependencies": ["python3"],
    },
    "anew": {
        "categories": ["reporting_evidence", "http_probing_crawling"],
        "capabilities": ["line_deduplication", "pipeline_merge"],
        "input_formats": ["text"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": [],
    },
    "gf": {
        "categories": ["http_probing_crawling", "reporting_evidence"],
        "capabilities": ["pattern_triage", "param_classification"],
        "input_formats": ["url_list", "text"],
        "output_formats": ["text"],
        "version_args": ["-list"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": [],
    },
    "qsreplace": {
        "categories": ["http_probing_crawling", "web_application"],
        "capabilities": ["query_param_templating"],
        "input_formats": ["url_list"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "local_static",
        "apt_package": "qsreplace",
        "dependencies": [],
    },
    "unfurl": {
        "categories": ["http_probing_crawling", "reporting_evidence"],
        "capabilities": ["url_component_extraction"],
        "input_formats": ["url_list"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": [],
    },
    "gowitness": {
        "categories": ["http_probing_crawling", "reconnaissance_osint"],
        "capabilities": ["visual_http_triage", "screenshot_capture"],
        "input_formats": ["url", "url_list"],
        "output_formats": ["sqlite", "png"],
        "version_args": ["version"],
        "approval_level": "read_only",
        "apt_package": "gowitness",
        "dependencies": ["chromium"],
    },
    "rustscan": {
        "categories": ["port_service_enum"],
        "capabilities": ["fast_port_discovery"],
        "input_formats": ["host", "ip"],
        "output_formats": ["text", "greppable"],
        "version_args": ["--version"],
        "approval_level": "active_authorized",
        "apt_package": "rustscan",
        "dependencies": ["nmap"],
    },
    "cloud_enum": {
        "categories": ["reconnaissance_osint", "dependency_container"],
        "capabilities": ["cloud_storage_posture_audit"],
        "input_formats": ["keyword"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "read_only",
        "apt_package": "cloud-enum",
        "dependencies": ["python3"],
    },
    "s3scanner": {
        "categories": ["reconnaissance_osint", "dependency_container"],
        "capabilities": ["s3_bucket_acl_audit"],
        "input_formats": ["bucket_list"],
        "output_formats": ["json", "text"],
        "version_args": ["--help"],
        "approval_level": "read_only",
        "apt_package": "s3scanner",
        "dependencies": ["network"],
    },
    "zaproxy": {
        "categories": ["web_application", "vulnerability_scanning"],
        "capabilities": ["dast_proxy_audit", "openapi_scan"],
        "input_formats": ["url", "openapi_spec"],
        "output_formats": ["json", "html"],
        "version_args": [],
        "approval_level": "active_authorized",
        "apt_package": "zaproxy",
        "dependencies": ["java"],
    },
    "ROPgadget": {
        "categories": ["source_code_analysis"],
        "capabilities": ["static_binary_gadget_audit"],
        "input_formats": ["local_binary"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "ropgadget",
        "dependencies": ["python3"],
    },
    "ropper": {
        "categories": ["source_code_analysis"],
        "capabilities": ["static_binary_gadget_audit"],
        "input_formats": ["local_binary"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "ropper",
        "dependencies": ["python3"],
    },
    # --- Mobile App Testing (Android / iOS / Flutter / React Native / MASVS) ---
    "jadx": {
        "categories": ["source_code_analysis", "vulnerability_scanning"],
        "capabilities": ["android_dex_decompile", "mobile_static_audit"],
        "input_formats": ["apk", "dex", "aar"],
        "output_formats": ["java_source", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "jadx",
        "dependencies": ["java"],
    },
    "apktool": {
        "categories": ["source_code_analysis", "vulnerability_scanning"],
        "capabilities": ["apk_resource_decode", "manifest_smali_audit"],
        "input_formats": ["apk"],
        "output_formats": ["smali", "xml"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "apktool",
        "dependencies": ["java"],
    },
    "smali": {
        "categories": ["source_code_analysis"],
        "capabilities": ["dalvik_assemble"],
        "input_formats": ["smali"],
        "output_formats": ["dex"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "libsmali-java",
        "dependencies": ["java"],
    },
    "baksmali": {
        "categories": ["source_code_analysis"],
        "capabilities": ["dalvik_disassemble"],
        "input_formats": ["dex"],
        "output_formats": ["smali"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "libsmali-java",
        "dependencies": ["java"],
    },
    "aapt": {
        "categories": ["source_code_analysis"],
        "capabilities": ["apk_manifest_dump", "android_permission_audit"],
        "input_formats": ["apk"],
        "output_formats": ["text"],
        "version_args": ["version"],
        "approval_level": "local_static",
        "apt_package": "aapt",
        "dependencies": [],
    },
    "aapt2": {
        "categories": ["source_code_analysis"],
        "capabilities": ["apk_resource_dump"],
        "input_formats": ["apk"],
        "output_formats": ["text"],
        "version_args": ["version"],
        "approval_level": "local_static",
        "apt_package": "aapt",
        "dependencies": [],
    },
    "apksigner": {
        "categories": ["auth_session", "source_code_analysis"],
        "capabilities": ["apk_signature_scheme_verify"],
        "input_formats": ["apk"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "apksigner",
        "dependencies": ["java"],
    },
    "zipalign": {
        "categories": ["source_code_analysis"],
        "capabilities": ["apk_alignment_verify"],
        "input_formats": ["apk"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "local_static",
        "apt_package": "zipalign",
        "dependencies": [],
    },
    "d2j-dex2jar": {
        "categories": ["source_code_analysis"],
        "capabilities": ["dex_to_jar_conversion"],
        "input_formats": ["dex", "apk"],
        "output_formats": ["jar"],
        "version_args": ["--help"],
        "approval_level": "local_static",
        "apt_package": "dex2jar",
        "dependencies": ["java"],
    },
    "quark": {
        "categories": ["source_code_analysis", "vulnerability_scanning"],
        "capabilities": ["android_behavioral_bytecode_audit"],
        "input_formats": ["apk"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "quark-engine",
        "dependencies": ["python3"],
    },
    "apkleaks": {
        "categories": ["source_code_analysis", "reconnaissance_osint"],
        "capabilities": ["apk_secret_uri_extraction"],
        "input_formats": ["apk"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": ["python3", "jadx"],
    },
    "apkid": {
        "categories": ["source_code_analysis"],
        "capabilities": ["apk_packer_compiler_fingerprint"],
        "input_formats": ["apk", "dex"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "bundletool": {
        "categories": ["source_code_analysis"],
        "capabilities": ["android_aab_inspection"],
        "input_formats": ["aab"],
        "output_formats": ["text"],
        "version_args": ["version"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": ["java"],
    },
    "androguard": {
        "categories": ["source_code_analysis"],
        "capabilities": ["axml_dex_structural_analysis"],
        "input_formats": ["apk", "dex", "axml"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "mobsfscan": {
        "categories": ["source_code_analysis", "vulnerability_scanning"],
        "capabilities": ["mobile_source_sast", "masvs_pattern_audit"],
        "input_formats": ["local_repo"],
        "output_formats": ["json", "sarif", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "frida": {
        "categories": ["vulnerability_scanning", "auth_session"],
        "capabilities": ["mobile_dynamic_instrumentation"],
        "input_formats": ["process", "package_id"],
        "output_formats": ["text", "json"],
        "version_args": ["--version"],
        "approval_level": "active_authorized",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "frida-ps": {
        "categories": ["reconnaissance_osint"],
        "capabilities": ["mobile_process_enumeration"],
        "input_formats": ["device"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "active_authorized",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "objection": {
        "categories": ["vulnerability_scanning", "auth_session"],
        "capabilities": ["frida_runtime_exploration"],
        "input_formats": ["package_id"],
        "output_formats": ["text"],
        "version_args": ["version"],
        "approval_level": "active_authorized",
        "apt_package": "",
        "dependencies": ["python3", "frida"],
    },
    "adb": {
        "categories": ["reconnaissance_osint", "vulnerability_scanning"],
        "capabilities": ["android_debug_bridge_audit"],
        "input_formats": ["device"],
        "output_formats": ["text"],
        "version_args": ["version"],
        "approval_level": "active_authorized",
        "apt_package": "adb",
        "dependencies": [],
    },
    "keytool": {
        "categories": ["auth_session", "source_code_analysis"],
        "capabilities": ["apk_cert_keystore_inspect"],
        "input_formats": ["keystore", "pem", "rsa"],
        "output_formats": ["text"],
        "version_args": ["-help"],
        "approval_level": "local_static",
        "apt_package": "openjdk-21-jre-headless",
        "dependencies": ["java"],
    },
    # --- Web / CMS / Secrets Additions ---
    "joomscan": {
        "categories": ["web_application", "vulnerability_scanning"],
        "capabilities": ["joomla_cms_fingerprint", "component_vuln_audit"],
        "input_formats": ["url"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "active_authorized",
        "apt_package": "joomscan",
        "dependencies": ["network"],
    },
    "DumpsterDiver": {
        "categories": ["source_code_analysis", "reconnaissance_osint"],
        "capabilities": ["entropy_secret_hunting"],
        "input_formats": ["local_repo", "file"],
        "output_formats": ["json", "text"],
        "version_args": ["-h"],
        "approval_level": "local_static",
        "apt_package": "dumpsterdiver",
        "dependencies": ["python3"],
    },
    # --- CTF / Binary Reversing / Forensics / Memory / Crypto ---
    "radare2": {
        "categories": ["source_code_analysis", "vulnerability_scanning"],
        "capabilities": ["binary_disassembly", "native_so_macho_audit"],
        "input_formats": ["local_binary", "elf", "so", "macho"],
        "output_formats": ["json", "text"],
        "version_args": ["-v"],
        "approval_level": "local_static",
        "apt_package": "radare2",
        "dependencies": [],
    },
    "rabin2": {
        "categories": ["source_code_analysis"],
        "capabilities": ["binary_hardening_symbols_audit"],
        "input_formats": ["local_binary", "elf", "so", "macho"],
        "output_formats": ["json", "text"],
        "version_args": ["-v"],
        "approval_level": "local_static",
        "apt_package": "radare2",
        "dependencies": [],
    },
    "binwalk": {
        "categories": ["source_code_analysis", "reconnaissance_osint"],
        "capabilities": ["firmware_embedded_file_carving"],
        "input_formats": ["binary", "firmware", "image"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "local_static",
        "apt_package": "binwalk",
        "dependencies": [],
    },
    "steghide": {
        "categories": ["source_code_analysis", "reporting_evidence"],
        "capabilities": ["steganography_payload_extract"],
        "input_formats": ["image", "audio"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "steghide",
        "dependencies": [],
    },
    "pngcheck": {
        "categories": ["source_code_analysis", "reporting_evidence"],
        "capabilities": ["png_chunk_integrity_audit"],
        "input_formats": ["png"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "local_static",
        "apt_package": "pngcheck",
        "dependencies": [],
    },
    "foremost": {
        "categories": ["source_code_analysis", "reporting_evidence"],
        "capabilities": ["forensic_file_carving"],
        "input_formats": ["binary", "disk_image"],
        "output_formats": ["text"],
        "version_args": ["-V"],
        "approval_level": "local_static",
        "apt_package": "foremost",
        "dependencies": [],
    },
    "fls": {
        "categories": ["source_code_analysis", "reporting_evidence"],
        "capabilities": ["filesystem_inode_listing"],
        "input_formats": ["disk_image"],
        "output_formats": ["text"],
        "version_args": ["-V"],
        "approval_level": "local_static",
        "apt_package": "sleuthkit",
        "dependencies": [],
    },
    "yara": {
        "categories": ["source_code_analysis", "vulnerability_scanning"],
        "capabilities": ["yara_binary_pattern_matching"],
        "input_formats": ["yara_rule", "file"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "yara",
        "dependencies": [],
    },
    "exiftool": {
        "categories": ["reconnaissance_osint", "reporting_evidence"],
        "capabilities": ["media_asset_metadata_audit"],
        "input_formats": ["file", "image", "pdf"],
        "output_formats": ["json", "text"],
        "version_args": ["-ver"],
        "approval_level": "local_static",
        "apt_package": "libimage-exiftool-perl",
        "dependencies": [],
    },
    "checksec": {
        "categories": ["source_code_analysis"],
        "capabilities": ["elf_mitigation_verify"],
        "input_formats": ["elf", "local_binary"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "checksec",
        "dependencies": [],
    },
    "patchelf": {
        "categories": ["source_code_analysis"],
        "capabilities": ["elf_interpreter_rpath_inspect"],
        "input_formats": ["elf"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "patchelf",
        "dependencies": [],
    },
    "vol": {
        "categories": ["source_code_analysis", "reporting_evidence"],
        "capabilities": ["memory_dump_forensics"],
        "input_formats": ["memory_dump"],
        "output_formats": ["json", "text"],
        "version_args": ["-h"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "zsteg": {
        "categories": ["source_code_analysis", "reporting_evidence"],
        "capabilities": ["png_bmp_lsb_stego_audit"],
        "input_formats": ["png", "bmp"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "ruby",
        "dependencies": [],
    },
    "tesseract": {
        "categories": ["reporting_evidence", "reconnaissance_osint"],
        "capabilities": ["ocr_image_text_extraction"],
        "input_formats": ["image"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "tesseract-ocr",
        "dependencies": [],
    },
    "hashid": {
        "categories": ["auth_session", "reporting_evidence"],
        "capabilities": ["hash_algorithm_identification"],
        "input_formats": ["hash_string"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "hashid",
        "dependencies": ["python3"],
    },
    "tshark": {
        "categories": ["network_security", "reporting_evidence"],
        "capabilities": ["pcap_protocol_dissection"],
        "input_formats": ["pcap", "pcapng"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "tshark",
        "dependencies": [],
    },
    "tcpdump": {
        "categories": ["network_security"],
        "capabilities": ["pcap_filter_inspect"],
        "input_formats": ["pcap"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "tcpdump",
        "dependencies": [],
    },
    "gdb": {
        "categories": ["source_code_analysis"],
        "capabilities": ["controlled_sandbox_debug_inspect"],
        "input_formats": ["elf", "local_binary"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "restricted_approval",
        "apt_package": "gdb",
        "dependencies": [],
    },
    # --- Additional iOS & Cross-Platform Mobile Security Tools ---
    "pymobiledevice3": {
        "categories": ["mobile_security", "reconnaissance_osint"],
        "capabilities": ["ios_device_inspection", "ios_syslog_crashlog_audit", "ios_backup_afc_audit"],
        "input_formats": ["udid", "local_backup", "ipa"],
        "output_formats": ["json", "text"],
        "version_args": ["version"],
        "approval_level": "restricted_approval",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "frida-ps": {
        "categories": ["mobile_security"],
        "capabilities": ["runtime_process_enumeration", "mobile_process_audit", "runtime_dynamic_hooking"],
        "input_formats": ["usb_device", "package_name"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "restricted_approval",
        "apt_package": "",
        "dependencies": ["python3", "frida"],
    },
    "frida-trace": {
        "categories": ["mobile_security"],
        "capabilities": ["runtime_api_tracing", "ios_objc_swift_hook", "android_jni_hook", "runtime_dynamic_hooking"],
        "input_formats": ["usb_device", "package_name"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "restricted_approval",
        "apt_package": "",
        "dependencies": ["python3", "frida"],
    },
    "lief": {
        "categories": ["mobile_security", "source_code_analysis"],
        "capabilities": ["macho_binary_hardening_audit", "native_so_macho_audit", "binary_hardening_symbols_audit"],
        "input_formats": ["macho", "elf", "so"],
        "output_formats": ["json"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "biplist": {
        "categories": ["mobile_security", "source_code_analysis"],
        "capabilities": ["plist_entitlements_audit", "ios_binary_plist_audit", "apk_manifest_audit"],
        "input_formats": ["plist", "mobileprovision"],
        "output_formats": ["json"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "",
        "dependencies": ["python3"],
    },
    "rizin": {
        "categories": ["mobile_security", "source_code_analysis"],
        "capabilities": ["binary_disassembly", "native_so_macho_audit", "macho_binary_hardening_audit"],
        "input_formats": ["macho", "elf", "so"],
        "output_formats": ["json", "text"],
        "version_args": ["-v"],
        "approval_level": "local_static",
        "apt_package": "rizin",
        "dependencies": [],
    },
    # --- Kali Top 100+ Web Application Security Tools (normalized catalog integration) ---
    "findomain": {
        "categories": ["reconnaissance_osint", "dns_subdomain"],
        "capabilities": ["passive_subdomain_discovery", "ct_log_enum"],
        "input_formats": ["domain"],
        "output_formats": ["text", "json"],
        "version_args": ["-V"],
        "approval_level": "read_only",
        "apt_package": "findomain",
        "dependencies": [],
    },
    "chaos": {
        "categories": ["reconnaissance_osint", "dns_subdomain"],
        "capabilities": ["passive_subdomain_discovery", "dataset_subdomain_lookup"],
        "input_formats": ["domain"],
        "output_formats": ["text", "json"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "chaos",
        "dependencies": [],
    },
    "shuffledns": {
        "categories": ["dns_subdomain"],
        "capabilities": ["dns_resolution", "wildcard_filtering", "massdns_wrapper"],
        "input_formats": ["domain", "wordlist"],
        "output_formats": ["text", "json"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "shuffledns",
        "dependencies": ["massdns"],
    },
    "massdns": {
        "categories": ["dns_subdomain", "reconnaissance_osint"],
        "capabilities": ["high_speed_dns_resolution", "dns_records"],
        "input_formats": ["domain_list"],
        "output_formats": ["text", "json"],
        "version_args": ["--help"],
        "approval_level": "read_only",
        "apt_package": "massdns",
        "dependencies": [],
    },
    "dnsenum": {
        "categories": ["dns_subdomain", "reconnaissance_osint"],
        "capabilities": ["dns_records", "zone_transfer_check", "reverse_lookup"],
        "input_formats": ["domain"],
        "output_formats": ["text", "xml"],
        "version_args": ["--help"],
        "approval_level": "read_only",
        "apt_package": "dnsenum",
        "dependencies": [],
    },
    "tlsx": {
        "categories": ["tls_assessment"],
        "capabilities": ["tls_protocol_audit", "cert_inspection", "san_extraction"],
        "input_formats": ["host", "url"],
        "output_formats": ["json", "text"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "tlsx",
        "dependencies": [],
    },
    "testssl.sh": {
        "categories": ["tls_assessment"],
        "capabilities": ["tls_protocol_audit", "cipher_suite_audit", "hsts_check"],
        "input_formats": ["host", "url"],
        "output_formats": ["json", "csv", "text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "testssl.sh",
        "dependencies": [],
    },
    "linkfinder": {
        "categories": ["javascript_analysis", "web_application"],
        "capabilities": ["js_url_extraction", "js_endpoint_parsing"],
        "input_formats": ["url", "file"],
        "output_formats": ["text", "html"],
        "version_args": ["-h"],
        "approval_level": "local_static",
        "apt_package": "linkfinder",
        "dependencies": [],
    },
    "secretfinder": {
        "categories": ["javascript_analysis", "source_code_analysis"],
        "capabilities": ["js_secret_extraction", "api_key_regex_audit"],
        "input_formats": ["url", "file"],
        "output_formats": ["text", "html"],
        "version_args": ["-h"],
        "approval_level": "local_static",
        "apt_package": "secretfinder",
        "dependencies": [],
    },
    "getJS": {
        "categories": ["javascript_analysis", "http_probing_crawling"],
        "capabilities": ["js_bundle_discovery", "js_url_extraction"],
        "input_formats": ["url"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "read_only",
        "apt_package": "getJS",
        "dependencies": [],
    },
    "dirb": {
        "categories": ["web_application"],
        "capabilities": ["directory_fuzzing", "legacy_content_discovery"],
        "input_formats": ["url", "wordlist"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "restricted_approval",
        "apt_package": "dirb",
        "dependencies": [],
    },
    "patator": {
        "categories": ["auth_session", "web_application"],
        "capabilities": ["http_form_rate_limit_check", "controlled_auth_bruteforce"],
        "input_formats": ["url", "wordlist"],
        "output_formats": ["text", "csv"],
        "version_args": ["--help"],
        "approval_level": "restricted_approval",
        "apt_package": "patator",
        "dependencies": [],
    },
    "xsstrike": {
        "categories": ["vulnerability_scanning", "web_application"],
        "capabilities": ["xss_analysis", "waf_payload_analysis", "dom_xss_check"],
        "input_formats": ["url"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "restricted_approval",
        "apt_package": "xsstrike",
        "dependencies": [],
    },
    "commix": {
        "categories": ["vulnerability_scanning", "web_application"],
        "capabilities": ["command_injection_verification"],
        "input_formats": ["url", "request"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "restricted_approval",
        "apt_package": "commix",
        "dependencies": [],
    },
    "tinja": {
        "categories": ["web_application", "vulnerability_scanning"],
        "capabilities": ["ssti_detection", "csti_detection"],
        "input_formats": ["url"],
        "output_formats": ["text", "json"],
        "version_args": ["-h"],
        "approval_level": "restricted_approval",
        "apt_package": "tinja",
        "dependencies": [],
    },
    "droopescan": {
        "categories": ["vulnerability_scanning", "web_application"],
        "capabilities": ["drupal_silverstripe_cms_audit"],
        "input_formats": ["url"],
        "output_formats": ["text", "json"],
        "version_args": ["--help"],
        "approval_level": "restricted_approval",
        "apt_package": "droopescan",
        "dependencies": [],
    },
    "wapiti": {
        "categories": ["vulnerability_scanning", "web_application"],
        "capabilities": ["blackbox_web_vuln_audit", "xss_sqli_xxe_checks"],
        "input_formats": ["url"],
        "output_formats": ["json", "html", "xml"],
        "version_args": ["--version"],
        "approval_level": "restricted_approval",
        "apt_package": "wapiti",
        "dependencies": [],
    },
    "skipfish": {
        "categories": ["vulnerability_scanning", "web_application"],
        "capabilities": ["active_web_crawl_and_security_probe"],
        "input_formats": ["url"],
        "output_formats": ["html", "text"],
        "version_args": ["-h"],
        "approval_level": "restricted_approval",
        "apt_package": "skipfish",
        "dependencies": [],
    },
    "cadaver": {
        "categories": ["web_application", "vulnerability_scanning"],
        "capabilities": ["webdav_method_exposure_verification"],
        "input_formats": ["url"],
        "output_formats": ["text"],
        "version_args": ["--version"],
        "approval_level": "restricted_approval",
        "apt_package": "cadaver",
        "dependencies": [],
    },
    "davtest": {
        "categories": ["web_application", "vulnerability_scanning"],
        "capabilities": ["webdav_upload_execution_check"],
        "input_formats": ["url"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "restricted_approval",
        "apt_package": "davtest",
        "dependencies": [],
    },
    "corscanner": {
        "categories": ["web_application", "api_security"],
        "capabilities": ["cors_check", "fast_cors_misconfig_audit"],
        "input_formats": ["url"],
        "output_formats": ["json", "text"],
        "version_args": ["-h"],
        "approval_level": "read_only",
        "apt_package": "corscanner",
        "dependencies": [],
    },
    "dotdotpwn": {
        "categories": ["vulnerability_scanning", "web_application"],
        "capabilities": ["path_traversal_verification", "lfi_verification"],
        "input_formats": ["url", "host"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "restricted_approval",
        "apt_package": "dotdotpwn",
        "dependencies": [],
    },
    "h2csmuggler": {
        "categories": ["web_application"],
        "capabilities": ["h2c_upgrade_smuggling_audit", "reverse_proxy_acl_bypass"],
        "input_formats": ["url"],
        "output_formats": ["text"],
        "version_args": ["-h"],
        "approval_level": "restricted_approval",
        "apt_package": "h2csmuggler",
        "dependencies": [],
    },
    "Web-Cache-Vulnerability-Scanner": {
        "categories": ["web_application"],
        "capabilities": ["cache_poisoning_audit", "cache_deception_check"],
        "input_formats": ["url"],
        "output_formats": ["json", "text"],
        "version_args": ["-h"],
        "approval_level": "restricted_approval",
        "apt_package": "Web-Cache-Vulnerability-Scanner",
        "dependencies": [],
    },
    "http": {
        "categories": ["api_security", "http_probing_crawling"],
        "capabilities": ["api_probe", "json_rest_header_verification"],
        "input_formats": ["url", "json"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "httpie",
        "dependencies": [],
    },
    "inql": {
        "categories": ["api_security"],
        "capabilities": ["graphql_schema_introspection", "graphql_query_template_gen"],
        "input_formats": ["url", "json"],
        "output_formats": ["json", "text"],
        "version_args": ["-h"],
        "approval_level": "read_only",
        "apt_package": "inql",
        "dependencies": [],
    },
    "mitmproxy": {
        "categories": ["api_security", "auth_session", "web_application"],
        "capabilities": ["http_traffic_interception", "tls_proxy_inspection"],
        "input_formats": ["url", "flow"],
        "output_formats": ["flow", "har", "text"],
        "version_args": ["--version"],
        "approval_level": "restricted_approval",
        "apt_package": "mitmproxy",
        "dependencies": [],
    },
    "burpsuite": {
        "categories": ["vulnerability_scanning", "reconnaissance_osint"],
        "capabilities": ["manual_intercepting_web_proxy"],
        "input_formats": ["url"],
        "output_formats": ["xml", "text"],
        "version_args": ["--version"],
        "approval_level": "restricted_approval",
        "apt_package": "burpsuite",
        "dependencies": [],
    },
    "git-hound": {
        "categories": ["source_code_analysis", "reconnaissance_osint"],
        "capabilities": ["github_recon_secret_pattern_audit"],
        "input_formats": ["domain", "repo"],
        "output_formats": ["text"],
        "version_args": ["--help"],
        "approval_level": "read_only",
        "apt_package": "git-hound",
        "dependencies": [],
    },
    "dumpsterdiver": {
        "categories": ["source_code_analysis", "reconnaissance_osint"],
        "capabilities": ["high_entropy_secret_hunting", "local_bundle_secret_audit"],
        "input_formats": ["directory", "file"],
        "output_formats": ["json", "text"],
        "version_args": ["-h"],
        "approval_level": "local_static",
        "apt_package": "dumpsterdiver",
        "dependencies": [],
    },
    "searchsploit": {
        "categories": ["vulnerability_scanning", "reporting_evidence"],
        "capabilities": ["offline_cve_exploit_lookup"],
        "input_formats": ["query", "nmap_xml"],
        "output_formats": ["json", "text"],
        "version_args": ["--help"],
        "approval_level": "local_static",
        "apt_package": "searchsploit",
        "dependencies": [],
    },
    "sploitscan": {
        "categories": ["vulnerability_scanning", "reporting_evidence"],
        "capabilities": ["cve_epss_kev_correlation"],
        "input_formats": ["cve"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "read_only",
        "apt_package": "sploitscan",
        "dependencies": [],
    },
    "rg": {
        "categories": ["source_code_analysis", "reporting_evidence"],
        "capabilities": ["fast_static_regex_code_search"],
        "input_formats": ["directory", "file"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "ripgrep",
        "dependencies": [],
    },
    "notify": {
        "categories": ["reporting_evidence"],
        "capabilities": ["operator_finding_alert_formatting"],
        "input_formats": ["text", "json"],
        "output_formats": ["text"],
        "version_args": ["-version"],
        "approval_level": "read_only",
        "apt_package": "notify",
        "dependencies": [],
    },
    "tmux": {
        "categories": ["reporting_evidence"],
        "capabilities": ["isolated_session_execution_support"],
        "input_formats": ["text"],
        "output_formats": ["text"],
        "version_args": ["-V"],
        "approval_level": "local_static",
        "apt_package": "tmux",
        "dependencies": [],
    },
    "python3": {
        "categories": ["reporting_evidence", "web_application", "api_security"],
        "capabilities": ["poc_reproduction", "differential_verification", "evidence_normalization"],
        "input_formats": ["file", "json", "url"],
        "output_formats": ["json", "text"],
        "version_args": ["--version"],
        "approval_level": "local_static",
        "apt_package": "python3",
        "dependencies": [],
    },
}

# Sandbox helper scripts installed inside STRIX
_SANDBOX_TOOLS: dict[str, dict[str, Any]] = {
    "strix-recon-pipeline": {
        "categories": ["reconnaissance_osint", "dns_subdomain", "http_probing_crawling"],
        "capabilities": ["passive_subdomain_discovery", "dns_resolution", "http_probing", "canary_baselining"],
        "input_formats": ["domain", "url"],
        "output_formats": ["jsonl", "json", "markdown"],
        "approval_level": "read_only",
    },
    "strix-js-intel": {
        "categories": ["javascript_analysis", "api_security"],
        "capabilities": ["js_url_extraction", "sourcemap_unpacking", "api_route_extraction"],
        "input_formats": ["url", "recon_dir"],
        "output_formats": ["markdown", "text"],
        "approval_level": "read_only",
    },
    "strix-posture-audit": {
        "categories": ["web_application", "auth_session", "reporting_evidence"],
        "capabilities": ["header_inspection", "cookie_check", "cors_check", "spa_canary_diff"],
        "input_formats": ["url"],
        "output_formats": ["json", "markdown"],
        "approval_level": "read_only",
    },
    "strix-api-audit": {
        "categories": ["api_security", "auth_session"],
        "capabilities": ["openapi_audit", "jwt_inspection", "dto_mass_assignment_surface"],
        "input_formats": ["openapi_spec", "jwt_token"],
        "output_formats": ["json", "markdown"],
        "approval_level": "read_only",
    },
    "strix-gap-audit": {
        "categories": ["reporting_evidence"],
        "capabilities": ["coverage_gap_detection", "artifact_reconciliation"],
        "input_formats": ["recon_dir"],
        "output_formats": ["json", "markdown"],
        "approval_level": "local_static",
    },
}


# ==============================================================================
# 1. DYNAMIC KALI TOOL DISCOVERY
# ==============================================================================

def _clean_version_line(raw: str) -> str:
    txt = _ANSI_RE.sub("", raw or "")
    for line in txt.splitlines():
        s = line.strip()
        if not s:
            continue
        if len(s) >= 3 and not s.startswith(("___", "---", "===", "|", "\\", "/")):
            return s[:110]
    return ""


_GUI_NO_EXEC_BINARIES: set[str] = {
    "ghidra", "ghidrarun", "burpsuite", "zaproxy", "zap", "wireshark",
    "maltego", "cutter", "jd-gui", "edb", "dbeaver", "zenmap",
    "legion", "bloodhound", "armitage", "sparta", "king-phisher",
}


def _probe_binary_version(exe: str, version_args: list[str], timeout: float = 2.5) -> tuple[bool, str]:
    base = os.path.basename(exe).lower()
    if base in _GUI_NO_EXEC_BINARIES:
        try:
            dp = subprocess.run(
                ["dpkg-query", "-W", "-f=${Version}\n", base],
                capture_output=True, text=True, timeout=2.0, check=False,
            )
            ver = (dp.stdout or "").strip()
            if dp.returncode == 0 and ver:
                return True, f"{base} {ver} (dpkg, GUI probe skipped)"
        except Exception:
            pass
        return True, f"{base} installed (GUI launcher — no-exec probe)"
    try:
        env = dict(_isolated_env())
        for k in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"):
            env.pop(k, None)
        env["QT_QPA_PLATFORM"] = "offscreen"
        proc = subprocess.run(
            [exe, *version_args],
            input="",
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        ver = _clean_version_line(combined)
        ok = (proc.returncode == 0) or bool(ver)
        return ok, ver
    except subprocess.TimeoutExpired:
        return True, "installed (version probe timed out)"
    except PermissionError:
        return False, "permission_denied"
    except Exception as exc:
        return False, str(exc)[:100]


def _batch_dpkg_packages(paths: list[str]) -> dict[str, str]:
    """Resolve Debian/Kali package ownership for installed binaries in one fast dpkg -S call."""
    real_paths = [p for p in paths if p and p.startswith("/usr/")]
    if not real_paths or not shutil.which("dpkg"):
        return {}
    mapping: dict[str, str] = {}
    try:
        proc = subprocess.run(
            ["dpkg", "-S", *real_paths[:120]],
            capture_output=True,
            text=True,
            timeout=4.0,
            env=_isolated_env(),
        )
        for line in (proc.stdout or "").splitlines():
            if ":" in line:
                pkg, fpath = line.split(":", 1)
                mapping[fpath.strip()] = pkg.strip()
    except Exception:
        pass
    return mapping


def _discover_extra_kali_packages() -> list[dict[str, str]]:
    """Dynamically discover additional installed Kali security tools via dpkg-query (not hardcoded)."""
    if not shutil.which("dpkg-query"):
        return []
    known = set(KALI_TOOL_SIGNATURES.keys())
    extras: list[dict[str, str]] = []
    sec_kw = re.compile(
        r"(?:kali-tools|scanner|audit|recon|fuzzer|sqli|xss|ssrf|jwt|oauth|graphql|dns|ssl|tls|nmap|nikto|nuclei|hydra|burp|zap|proxy|mitm|pcap|wireshark|tshark|responder|crackmap|netexec|impacket|bloodhound|metasploit|msfconsole|sherlock|maltego|recon-ng|spiderfoot|cadaver|davtest|commix|xsser|skipfish|wapiti|arachni|whatweb|wpscan|joomscan|droopescan)",
        re.I,
    )
    try:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${binary:Summary}\n"],
            capture_output=True,
            text=True,
            timeout=3.5,
            env=_isolated_env(),
        )
        for line in (proc.stdout or "").splitlines():
            parts = line.split("\t", 2)
            if len(parts) < 2:
                continue
            pkg, ver = parts[0].strip(), parts[1].strip()
            summary = parts[2].strip() if len(parts) > 2 else ""
            if pkg in known or pkg.startswith(("lib", "python3-", "fonts-", "kali-themes", "kali-wallpapers")):
                continue
            if sec_kw.search(pkg):
                exe = shutil.which(pkg)
                if exe and os.access(exe, os.X_OK):
                    extras.append({"name": pkg, "executable": exe, "version": ver, "package": pkg, "summary": summary[:120]})
                    if len(extras) >= 25:
                        break
    except Exception:
        pass
    return extras


SANDBOX_INVENTORY_CACHE_PATH = STRIX_HOME / "run" / "sandbox_tool_inventory_cache.json"

# Exact verified proxy flags for tools running inside the `--network none` Docker sandbox
# (where HTTP_PROXY points to the local socat/egress_guard bridge).
SANDBOX_PROXY_FLAGS: dict[str, str] = {
    "curl": 'uses $HTTP_PROXY automatically (or -x "$HTTP_PROXY")',
    "python3": "uses $HTTP_PROXY / urllib / requests automatically",
    "httpx": '-proxy "$HTTP_PROXY"',
    "httpx-toolkit": '-proxy "$HTTP_PROXY" (binary in sandbox is `httpx`)',
    "katana": '-proxy "$HTTP_PROXY"',
    "nuclei": '-proxy "$HTTP_PROXY"',
    "whatweb": '--proxy "${HTTP_PROXY#http://}" (strip http:// prefix; ignores env var)',
    "gau": '--proxy "$HTTP_PROXY" (requires explicit flag; no -silent)',
    "waybackurls": 'uses $HTTP_PROXY',
    "ffuf": '-x "$HTTP_PROXY"',
    "gobuster": '--proxy "$HTTP_PROXY"',
    "feroxbuster": '--proxy "$HTTP_PROXY"',
    "dirsearch": '--proxy="$HTTP_PROXY"',
    "arjun": "uses $HTTP_PROXY automatically",
    "dalfox": '--proxy "$HTTP_PROXY"',
    "sqlmap": '--proxy="$HTTP_PROXY"',
    "nikto": '-useproxy "$HTTP_PROXY"',
    "wpscan": '--proxy "$HTTP_PROXY"',
    "wafw00f": '-p "$HTTP_PROXY"',
    "subfinder": "uses $HTTP_PROXY (passive OSINT)",
    "amass": "uses $HTTP_PROXY (passive OAM OSINT, -rigid scope-locked)",
    "jsluice": "local file/stdin analyzer (no direct egress needed)",
    "gitleaks": "local repository/file analyzer",
    "trufflehog": "local repository/file analyzer",
    "trivy": "local FS/image analyzer",
    "opengrep": "local SAST analyzer",
    "caido-cli": "built-in intercepting proxy",
    "jwt_tool": '-pr "$HTTP_PROXY"',
}

# Sandbox alias mapping when host binary name differs from sandbox binary name
_SANDBOX_NAME_ALIASES: dict[str, tuple[str, ...]] = {
    "httpx": ("httpx", "httpx-toolkit"),
    "httpx-toolkit": ("httpx", "httpx-toolkit"),
    "testssl": ("testssl.sh", "testssl"),
    "testssl.sh": ("testssl.sh", "testssl"),
    "kiterunner": ("kiterunner", "kr"),
    "radare2": ("radare2", "r2"),
    "vol": ("vol", "volatility3"),
    "DumpsterDiver": ("DumpsterDiver", "dumpsterdiver"),
    "dumpsterdiver": ("DumpsterDiver", "dumpsterdiver"),
    "corsy": ("corsy", "corscanner"),
    "corscanner": ("corsy", "corscanner"),
    "wcvs": ("wcvs", "Web-Cache-Vulnerability-Scanner"),
    "Web-Cache-Vulnerability-Scanner": ("wcvs", "Web-Cache-Vulnerability-Scanner"),
    "linkfinder": ("linkfinder", "linkfinder.py"),
    "secretfinder": ("secretfinder", "SecretFinder.py"),
    "burpsuite": ("burpsuite",),
}


def _resolve_active_sandbox_image(image: str = "") -> str:
    """Resolve the active STRIX Docker sandbox image from arg, env, or ~/.strix/cli-config.json."""
    if image and image.strip():
        return image.strip()
    env_img = os.environ.get("STRIX_IMAGE", "").strip()
    if env_img:
        return env_img
    cfg = STRIX_HOME / "cli-config.json"
    if cfg.is_file():
        try:
            d = json.loads(cfg.read_text(encoding="utf-8", errors="ignore"))
            cfg_img = str(((d.get("env") or {}).get("STRIX_IMAGE")) or "").strip()
            if cfg_img:
                return cfg_img
        except Exception:
            pass
    return "ghcr.io/usestrix/strix-sandbox:1.4.2"


def discover_sandbox_tools(
    *,
    image: str = "",
    force_refresh: bool = False,
    use_cache_max_age_sec: int = 3600,
) -> dict[str, Any]:
    """
    Inspect the ACTUAL Docker sandbox image (`STRIX_IMAGE` or `ghcr.io/usestrix/strix-sandbox:1.4.2`)
    so native `strix.real` agents only get advertised tools that actually exist in their
    execution environment, with real executable paths and verified proxy flags.
    """
    eff_image = _resolve_active_sandbox_image(image)
    if not force_refresh and SANDBOX_INVENTORY_CACHE_PATH.is_file():
        try:
            age = time.time() - SANDBOX_INVENTORY_CACHE_PATH.stat().st_mtime
            if age <= use_cache_max_age_sec:
                cached = json.loads(SANDBOX_INVENTORY_CACHE_PATH.read_text(encoding="utf-8"))
                if isinstance(cached, dict) and cached.get("image") == eff_image and cached.get("binaries"):
                    return cached
        except Exception:
            pass

    alias_names = {a for vals in _SANDBOX_NAME_ALIASES.values() for a in vals}
    probe_names = sorted(
        set(KALI_TOOL_SIGNATURES.keys())
        | set(_SANDBOX_TOOLS.keys())
        | alias_names
        | {
            "httpx", "testssl.sh", "opengrep", "caido-cli", "jwt_tool", "agent-browser",
            "python3", "java", "curl", "masscan", "amass", "assetfinder", "waybackurls",
            "gau", "gobuster", "feroxbuster", "dalfox", "wpscan", "john", "socat",
            "linkfinder", "kr", "r2", "volatility3", "dumpsterdiver", "corscanner",
        }
    )
    script = "for t in " + " ".join(probe_names) + '; do p=$(command -v "$t" 2>/dev/null || true); [ -n "$p" ] && printf "%s=%s\\n" "$t" "$p"; done; true'
    binaries: dict[str, str] = {}
    probe_ok = False
    probe_env = dict(os.environ)
    for _pk in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
        probe_env.pop(_pk, None)
    try:
        proc = subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "--entrypoint", "/bin/bash", eff_image, "-lc", script],
            capture_output=True,
            text=True,
            timeout=12,
            env=probe_env,
        )
        if proc.returncode == 0:
            probe_ok = True
            for ln in proc.stdout.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    if k.strip() and v.strip():
                        binaries[k.strip()] = v.strip()
    except Exception:
        probe_ok = False

    payload = {
        "discovered_at": utc_now(),
        "image": eff_image,
        "probe_ok": probe_ok,
        "count": len(binaries),
        "binaries": binaries,
    }
    if probe_ok and binaries:
        try:
            SANDBOX_INVENTORY_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
            SANDBOX_INVENTORY_CACHE_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        except Exception:
            pass
    return payload


def discover_kali_tools(
    *,
    force_refresh: bool = False,
    use_cache_max_age_sec: int = 3600,
    persist: bool = True,
) -> dict[str, Any]:
    """
    Dynamically inspect BOTH the host Kali environment AND the Docker execution sandbox.
    Clearly distinguishes sandbox-available vs host-only tools, executable paths, versions,
    capabilities, proxy flags, and STRIX integration status.
    """
    eff_image = _resolve_active_sandbox_image()
    if not force_refresh and INVENTORY_CACHE_PATH.is_file():
        try:
            age = time.time() - INVENTORY_CACHE_PATH.stat().st_mtime
            if age <= use_cache_max_age_sec:
                cached = json.loads(INVENTORY_CACHE_PATH.read_text(encoding="utf-8"))
                if (
                    isinstance(cached, dict)
                    and cached.get("tools")
                    and "sandbox_functional" in (cached.get("summary") or {})
                    and str((cached.get("summary") or {}).get("sandbox_image") or "") == eff_image
                    and set(KALI_TOOL_SIGNATURES.keys()).issubset(
                        {str(t.get("name") or "") for t in (cached.get("tools") or []) if isinstance(t, dict)}
                    )
                ):
                    return cached
        except Exception:
            pass

    from concurrent.futures import ThreadPoolExecutor

    sandbox_inv = discover_sandbox_tools(image=eff_image, force_refresh=force_refresh)
    sb_bins: dict[str, str] = dict(sandbox_inv.get("binaries") or {})

    # 1. Inspect known security tool signatures in parallel (cuts cold scan from ~7.4s -> <0.8s)
    host_extra_dirs = (
        str(STRIX_HOME / "bin-tools"),
        str(STRIX_HOME / "mobile-tools-venv" / "bin"),
        str(STRIX_HOME / "tools-venv" / "bin"),
        str(STRIX_HOME / "research" / "ctf_eval_workspace" / ".gems" / "bin"),
        str(Path.home() / ".local" / "bin"),
        "/usr/bin",
        "/usr/sbin",
        "/usr/local/bin",
        str(Path.home() / "go" / "bin"),
    )
    host_search_path = ":".join([*host_extra_dirs, os.environ.get("PATH", "")])

    def _inspect_one_sig(item: tuple[str, dict[str, Any]]) -> tuple[dict[str, Any], str]:
        name, sig = item
        exe = shutil.which(name, path=host_search_path) or ""
        if not exe:
            for cand_dir in host_extra_dirs:
                cand = Path(cand_dir) / name
                if cand.is_symlink() or cand.exists():
                    exe = str(cand)
                    break

        installed = False
        functional = False
        status = "missing"
        version = ""
        error_detail = ""
        found_exe = ""

        if exe:
            p = Path(exe)
            if p.is_symlink() and not p.exists():
                status = "inaccessible" if str(os.readlink(exe)).startswith("/root") else "broken"
                error_detail = f"broken_or_inaccessible_symlink -> {os.readlink(exe)}"
            elif not os.access(exe, os.X_OK):
                status = "inaccessible"
                error_detail = "not_executable_by_current_user"
            else:
                installed = True
                found_exe = exe
                ok_v, ver_txt = _probe_binary_version(exe, list(sig.get("version_args") or ["--version"]), timeout=10.0)
                version = ver_txt
                if ok_v:
                    functional = True
                    status = "functional"
                else:
                    status = "broken"
                    error_detail = ver_txt or "version_check_failed"

        try:
            from nexus.kali_web_100_catalog import WEB_TOOL_BY_ID
        except Exception:
            WEB_TOOL_BY_ID = {}
        _NATIVE_CLI_SET = {
            "curl", "nmap", "naabu", "ffuf", "arjun", "nikto", "testssl",
            "sslscan", "dalfox", "sqlmap", "jq", "git",
            *WEB_TOOL_BY_ID.keys(),
        }
        if name in ADAPTER_SCHEMAS:
            integ = "adapter_integrated"
        elif name in _NATIVE_CLI_SET:
            integ = "native_cli"
        else:
            integ = "discovered_cli" if functional else "not_integrated"

        rec = {
            "name": name,
            "installed": installed,
            "functional": functional,
            "status": status,
            "executable": exe,
            "version": version,
            "package": "",
            "categories": list(sig["categories"]),
            "capabilities": list(sig["capabilities"]),
            "input_formats": list(sig["input_formats"]),
            "output_formats": list(sig["output_formats"]),
            "dependencies": list(sig.get("dependencies") or []),
            "approval_level": str(sig.get("approval_level") or "read_only"),
            "strix_integration": integ,
            "apt_package": str(sig.get("apt_package") or name),
            "error_detail": error_detail,
        }
        return rec, found_exe

    discovered: list[dict[str, Any]] = []
    exe_paths: list[str] = []
    sorted_items = sorted(KALI_TOOL_SIGNATURES.items())
    with ThreadPoolExecutor(max_workers=12) as pool:
        for rec, fexe in pool.map(_inspect_one_sig, sorted_items):
            discovered.append(rec)
            if fexe:
                exe_paths.append(fexe)

    # 2. Inspect STRIX sandbox helper scripts on disk
    sandbox_dir = STRIX_HOME / "sandbox"
    for sname, ssig in _SANDBOX_TOOLS.items():
        sp = sandbox_dir / sname
        ok_s = sp.is_file()
        discovered.append({
            "name": sname,
            "installed": ok_s,
            "functional": ok_s,
            "status": "functional" if ok_s else "missing",
            "executable": str(sp) if ok_s else "",
            "version": "strix-sandbox-helper/2.0" if ok_s else "",
            "package": "strix-sandbox",
            "categories": list(ssig["categories"]),
            "capabilities": list(ssig["capabilities"]),
            "input_formats": list(ssig["input_formats"]),
            "output_formats": list(ssig["output_formats"]),
            "dependencies": ["python3"],
            "approval_level": str(ssig["approval_level"]),
            "strix_integration": "sandbox_integrated",
            "apt_package": "",
            "error_detail": "" if ok_s else "sandbox_script_missing",
        })

    # 3. Enrich with real dpkg package info in one batch
    pkg_map = _batch_dpkg_packages(exe_paths)
    for t in discovered:
        if t["executable"] in pkg_map and not t["package"]:
            t["package"] = pkg_map[t["executable"]]
        elif t["installed"] and not t["package"]:
            if "/go/bin/" in t["executable"] or "/.local/bin/" in t["executable"]:
                t["package"] = "user-local-install"

    # 4. Dynamically discover extra installed Kali security binaries beyond the core signature map
    existing_names = {t["name"] for t in discovered}
    for ex in _discover_extra_kali_packages():
        if ex["name"] in existing_names:
            continue
        discovered.append({
            "name": ex["name"],
            "installed": True,
            "functional": True,
            "status": "functional",
            "executable": ex["executable"],
            "version": ex["version"],
            "package": ex["package"],
            "categories": ["reconnaissance_osint", "vulnerability_scanning"],
            "capabilities": ["kali_security_cli"],
            "input_formats": ["target"],
            "output_formats": ["text"],
            "dependencies": [],
            "approval_level": "active_safe",
            "strix_integration": "discovered_cli",
            "apt_package": ex["package"],
            "error_detail": "",
            "summary": ex.get("summary", ""),
        })

    # Enrich EVERY discovered tool with real sandbox vs host availability + verified proxy flag
    for t in discovered:
        tname = t["name"]
        sb_cands = _SANDBOX_NAME_ALIASES.get(tname, (tname,))
        sb_exe = ""
        sb_cmd_name = tname
        for c_nm in sb_cands:
            if c_nm in sb_bins:
                sb_exe = sb_bins[c_nm]
                sb_cmd_name = c_nm
                break
        sb_ok = bool(sb_exe)
        host_ok = bool(t.get("functional"))
        if sb_ok and host_ok:
            exec_env = "sandbox_and_host"
        elif sb_ok:
            exec_env = "sandbox_only"
        elif host_ok:
            exec_env = "host_only"
        else:
            exec_env = "missing"
        t["sandbox_installed"] = sb_ok
        t["sandbox_executable"] = sb_exe
        t["sandbox_command"] = sb_cmd_name if sb_ok else ""
        t["execution_environment"] = exec_env
        t["proxy_flag"] = SANDBOX_PROXY_FLAGS.get(tname) or SANDBOX_PROXY_FLAGS.get(sb_cmd_name) or ""

    # Build category breakdown & summary (distinguishing sandbox-runnable vs host-only!)
    by_cat: dict[str, list[str]] = {}
    sandbox_by_cat: dict[str, list[str]] = {}
    for t in discovered:
        if t["functional"]:
            for c in t["categories"]:
                by_cat.setdefault(c, []).append(t["name"])
        if t.get("sandbox_installed"):
            for c in t["categories"]:
                sandbox_by_cat.setdefault(c, []).append(t.get("sandbox_command") or t["name"])

    summary = {
        "total_cataloged": len(discovered),
        "installed": sum(1 for t in discovered if t["installed"]),
        "functional": sum(1 for t in discovered if t["functional"]),
        "sandbox_image": sandbox_inv.get("image", ""),
        "sandbox_functional": sum(1 for t in discovered if t.get("sandbox_installed")),
        "sandbox_binaries_total": len(sb_bins),
        "host_only_functional": sum(1 for t in discovered if t.get("execution_environment") == "host_only"),
        "missing": sum(1 for t in discovered if t["status"] == "missing"),
        "broken": sum(1 for t in discovered if t["status"] == "broken"),
        "inaccessible": sum(1 for t in discovered if t["status"] == "inaccessible"),
        "integrated": sum(1 for t in discovered if t["functional"] and t["strix_integration"] in ("adapter_integrated", "sandbox_integrated", "native_cli")),
        "categories_covered": len(by_cat),
    }

    payload = {
        "discovered_at": utc_now(),
        "host_os": "kali-linux",
        "sandbox_image": sandbox_inv.get("image", ""),
        "summary": summary,
        "by_category": {k: sorted(set(v)) for k, v in sorted(by_cat.items())},
        "sandbox_by_category": {k: sorted(set(v)) for k, v in sorted(sandbox_by_cat.items())},
        "tools": discovered,
    }
    if persist:
        try:
            INVENTORY_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
            INVENTORY_CACHE_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        except Exception:
            pass
    return payload


# ==============================================================================
# 2. MISSING DEPENDENCY DETECTION & SAFE PACKAGE INSTALLER
# ==============================================================================

def _check_apt_candidate(pkg_name: str) -> dict[str, Any]:
    if not pkg_name or not shutil.which("apt-cache"):
        return {"available_in_kali_repo": False, "candidate_version": ""}
    try:
        proc = subprocess.run(
            ["apt-cache", "policy", pkg_name],
            capture_output=True,
            text=True,
            timeout=4.0,
            env=_isolated_env(),
        )
        out = proc.stdout or ""
        m = re.search(r"Candidate:\s*(\S+)", out)
        cand = m.group(1).strip() if m else ""
        avail = bool(cand and cand != "(none)")
        return {"available_in_kali_repo": avail, "candidate_version": cand if avail else ""}
    except Exception:
        return {"available_in_kali_repo": False, "candidate_version": ""}


def inspect_missing_dependencies(
    methodology_ids: list[str] | None = None,
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Identify missing or non-functional tools needed by methodologies & check Kali apt availability."""
    inv = inventory or discover_kali_tools()
    by_name = {t["name"]: t for t in (inv.get("tools") or [])}

    missing_items: list[dict[str, Any]] = []
    seen_tools: set[str] = set()

    # Check methodology requirements
    mids = methodology_ids or list(METHODOLOGY_BY_ID.keys())
    tool_to_meths: dict[str, list[str]] = {}
    for mid in mids:
        m = METHODOLOGY_BY_ID.get(mid)
        if not m:
            continue
        for req_t in (m.get("required_tools") or []):
            tool_to_meths.setdefault(str(req_t), []).append(mid)

    # Include missing tools from both methodologies and core Kali inventory
    for tname, tinfo in by_name.items():
        if tinfo.get("functional"):
            continue
        if tname in seen_tools:
            continue
        seen_tools.add(tname)
        apt_pkg = str(tinfo.get("apt_package") or tname)
        apt_info = _check_apt_candidate(apt_pkg) if apt_pkg else {"available_in_kali_repo": False, "candidate_version": ""}
        missing_items.append({
            "tool": tname,
            "status": tinfo.get("status", "missing"),
            "affected_methodologies": tool_to_meths.get(tname, [])[:10],
            "categories": tinfo.get("categories") or [],
            "apt_package": apt_pkg,
            "available_in_kali_repo": apt_info["available_in_kali_repo"],
            "candidate_version": apt_info["candidate_version"],
            "install_command": f"sudo apt-get install -y {apt_pkg}" if apt_info["available_in_kali_repo"] else f"Verify official distribution for {tname}",
            "safe_alternative": _find_functional_alternative(tinfo, by_name),
        })

    return {
        "checked_at": utc_now(),
        "missing_count": len(missing_items),
        "installable_via_kali_apt": sum(1 for x in missing_items if x["available_in_kali_repo"]),
        "missing_tools": missing_items,
    }


def _find_functional_alternative(tinfo: dict[str, Any], by_name: dict[str, dict[str, Any]]) -> str:
    caps = set(tinfo.get("capabilities") or [])
    for alt_name, alt in by_name.items():
        if alt_name == tinfo.get("name") or not alt.get("functional"):
            continue
        if caps & set(alt.get("capabilities") or []):
            return alt_name
    return ""


def install_missing_tool_safe(
    tool_name: str,
    *,
    dry_run: bool = True,
) -> dict[str, Any]:
    """
    Safely verify & optionally install a missing Kali repository tool.
    - Never installs duplicates if already functional.
    - Never installs arbitrary untrusted scripts or unknown packages.
    - Never overwrites working configurations or disables apt safeguards.
    """
    tname = str(tool_name or "").strip()
    if tname not in KALI_TOOL_SIGNATURES:
        return {"ok": False, "status": "rejected_untrusted", "reason": f"Tool '{tname}' is not in the verified Kali tool registry."}

    inv = discover_kali_tools(force_refresh=True)
    by_name = {t["name"]: t for t in inv["tools"]}
    cur = by_name.get(tname)
    if cur and cur.get("functional"):
        return {
            "ok": True,
            "status": "already_installed",
            "tool": tname,
            "executable": cur["executable"],
            "version": cur["version"],
            "reason": "Skipped duplicate install — tool is already installed and functional.",
        }

    apt_pkg = str(KALI_TOOL_SIGNATURES[tname].get("apt_package") or tname)
    apt_info = _check_apt_candidate(apt_pkg)
    if not apt_info["available_in_kali_repo"]:
        return {
            "ok": False,
            "status": "unavailable_in_repo",
            "tool": tname,
            "apt_package": apt_pkg,
            "reason": f"Package '{apt_pkg}' not found in configured Kali APT repositories.",
        }

    cmd = ["sudo", "-n", "apt-get", "install", "-y", "--no-install-recommends", apt_pkg]
    if dry_run:
        return {
            "ok": True,
            "status": "dry_run_ready",
            "tool": tname,
            "apt_package": apt_pkg,
            "candidate_version": apt_info["candidate_version"],
            "command": " ".join(cmd),
            "note": "Dry-run verified Kali repository compatibility; pass dry_run=False with permitted sudo to install.",
        }

    # Execute guarded APT install only when permitted (non-interactive sudo -n prevents hanging)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=_isolated_env())
    except Exception as exc:
        return {"ok": False, "status": "install_error", "tool": tname, "error": str(exc)}

    if proc.returncode != 0:
        return {
            "ok": False,
            "status": "install_not_permitted_or_failed",
            "tool": tname,
            "exit_code": proc.returncode,
            "stderr": (proc.stderr or "")[:400],
        }

    # Re-discover & verify executable + version
    inv_after = discover_kali_tools(force_refresh=True)
    after = next((t for t in inv_after["tools"] if t["name"] == tname), None)
    rec = {
        "timestamp": utc_now(),
        "tool": tname,
        "apt_package": apt_pkg,
        "ok": bool(after and after.get("functional")),
        "executable": (after or {}).get("executable", ""),
        "version": (after or {}).get("version", ""),
    }
    try:
        INSTALL_AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with INSTALL_AUDIT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    except Exception:
        pass
    return {"status": "installed_and_verified" if rec["ok"] else "installed_unverified", **rec}


# ==============================================================================
# 3. DYNAMIC MULTI-TOOL SELECTION & OUT-OF-THE-BOX REASONING
# ==============================================================================

_TASK_TO_CAPABILITIES: list[tuple[re.Pattern[str], list[str], list[str]]] = [
    (re.compile(r"\b(subdomain|domain|osint|recon|dns|spf|dmarc|caa|zone)\b", re.I),
     ["passive_subdomain_discovery", "dns_resolution", "dns_records", "spf_dmarc_caa"],
     ["subdomain_discovery", "dns_enumeration", "dns_misconfiguration_assessment"]),
    (re.compile(r"\b(live|http|probe|tech|fingerprint|waf|cdn|server|header|cors|cookie|csp)\b", re.I),
     ["http_probing", "tech_fingerprint", "framework_detection", "waf_detection", "header_inspection", "cors_check", "cookie_check"],
     ["live_host_discovery", "technology_fingerprinting", "waf_identification", "security_headers", "cors_analysis"]),
    (re.compile(r"\b(crawl|endpoint|route|spider|discover|directory|backup|content|hidden)\b", re.I),
     ["web_crawling", "endpoint_discovery", "content_discovery", "historical_urls"],
     ["web_crawling", "endpoint_discovery", "hidden_api_discovery"]),
    (re.compile(r"\b(js|javascript|bundle|sourcemap|webpack|react|vue|angular|spa|dom)\b", re.I),
     ["js_url_extraction", "js_secret_extraction", "sourcemap_unpacking", "web_crawling"],
     ["javascript_intelligence", "js_source_analysis", "sourcemap_exposure", "dom_security_analysis", "hidden_api_discovery"]),
    (re.compile(r"\b(api|rest|graphql|openapi|swagger|param|parameter|bola|idor|bfla|mass\s*assign)\b", re.I),
     ["api_route_extraction", "parameter_discovery", "openapi_audit", "api_probe", "http_probing"],
     ["rest_api_discovery", "api_security", "api_schema_analysis", "parameter_validation", "mass_assignment"]),
    (re.compile(r"\b(tls|ssl|cert|cipher|https|hsts)\b", re.I),
     ["tls_protocol_audit", "cipher_suite_audit", "tls_handshake", "cert_inspection"],
     ["tls_ssl_configuration", "certificate_validation"]),
    (re.compile(r"\b(port|service|network|nmap|ssh|smb|ldap)\b", re.I),
     ["port_scan", "service_version_detection", "ssh_crypto_audit"],
     ["port_service_assessment", "service_version_identification", "network_service_exposure"]),
    (re.compile(r"\b(sqli|sql\s*inject|xss|cross[- ]site|ssrf|ssti|xxe|lfi|rfi|cmdi|vuln|cve|misconfig|nikto|nuclei)\b", re.I),
     ["template_vuln_scan", "web_server_misconfig", "differential_verification", "xss_analysis", "sqli_verification"],
     ["owasp_top10", "sql_injection", "reflected_xss", "ssrf_assessment", "info_disclosure"]),
    (re.compile(r"\b(auth|login|session|jwt|oauth|oidc|sso|token|password|account)\b", re.I),
     ["jwt_inspection", "cookie_check", "header_inspection", "differential_verification"],
     ["auth_security", "session_security", "cookie_security", "jwt_configuration", "oauth_configuration"]),
    (re.compile(r"\b(code|repo|source|sast|secret|credential|dependency|lockfile|package|docker|container|iac|k8s|sbom)\b", re.I),
     ["secret_scanning", "sast_analysis", "sca_vuln_scan", "iac_security_scan", "sbom_generation"],
     ["secret_scanning", "dependency_vuln_analysis", "lockfile_analysis", "container_config_assessment"]),
    (re.compile(r"\b(mobile|android|ios|apk|ipa|aab|macho|mach-o|plist|keychain|keystore|frida|objection|jadx|apktool|masvs|mastg|webview|deeplink|biometric|mobileprovision|swift|kotlin|objc)\b", re.I),
     ["apk_manifest_audit", "apk_decompilation", "mobile_sast", "ios_device_inspection", "macho_binary_hardening_audit", "plist_entitlements_audit"],
     ["apk_secret_endpoint_scan", "apk_packer_obfuscation_detect", "native_so_macho_audit", "runtime_dynamic_hooking", "ios_binary_plist_audit"]),
    (re.compile(r"\b(smuggl\w*|h2c|cache[- ]?poison\w*|cache[- ]?decept\w*|hop[- ]?by[- ]?hop)\b", re.I),
     ["h2c_upgrade_smuggling_audit", "reverse_proxy_acl_bypass", "cache_poisoning_audit", "cache_deception_check", "http_probing"],
     ["http_request_smuggling", "cache_poisoning_assessment"]),
    (re.compile(r"\b(graphql|inql|grpc|grpcurl|protobuf|introspect\w*)\b", re.I),
     ["graphql_discovery", "graphql_schema_introspection", "graphql_query_template_gen", "graphql_security", "grpc_reflection_audit"],
     ["graphql_discovery", "graphql_authorization", "api_schema_analysis"]),
    (re.compile(r"\b(ssti|csti|template[- ]?inject\w*|crlf|header[- ]?inject\w*|travers\w*|dotdotpwn|webdav|davtest|cadaver)\b", re.I),
     ["ssti_detection", "csti_detection", "crlf_injection_check", "command_injection_verification", "path_traversal_verification", "webdav_method_exposure_verification"],
     ["template_injection_detection", "crlf_injection", "command_injection_detection", "path_traversal", "file_upload_security"]),
    (re.compile(r"\b(takeover|subjack|s3|bucket|cors\w*|cms|wordpress|wpscan|joomla|joomscan|drupal|droopescan)\b", re.I),
     ["subdomain_takeover_check", "s3_bucket_audit", "cors_check", "fast_cors_misconfig_audit", "wordpress_security", "joomla_cms_audit", "drupal_silverstripe_cms_audit"],
     ["subdomain_takeover", "cloud_storage_exposure", "cors_analysis", "api_cors_configuration"]),
    (re.compile(r"\b(exploitdb|searchsploit|sploitscan|epss|kev|cve[- ]?corr\w*)\b", re.I),
     ["offline_cve_exploit_lookup", "cve_epss_kev_correlation"],
     ["validation_cve_mapping", "report_cve_mapping", "report_risk_prioritization"]),
]


_TOOL_PRIOR_ALIASES: dict[str, tuple[str, ...]] = {
    "httpx-toolkit": ("httpx",),
    "httpx": ("httpx-toolkit",),
    "testssl": ("testssl.sh",),
    "testssl.sh": ("testssl",),
    "jwt_tool": ("jwt-tool",),
    "jwt-tool": ("jwt_tool",),
    "osv-scanner": ("osv_scanner",),
    "osv_scanner": ("osv-scanner",),
}


def _lookup_kali_tool_multiplier(tool_rec: dict[str, Any], tool_mults: dict[str, float]) -> float:
    """Resolve Layer C tool prior multiplier [0.70, 1.30] across host, sandbox, and alias identifiers."""
    if not tool_mults or not isinstance(tool_rec, dict):
        return 1.0
    raw_names: list[str] = []
    for k in ("name", "sandbox_command"):
        v = str(tool_rec.get(k) or "").strip()
        if v and v not in raw_names:
            raw_names.append(v)
    expanded: list[str] = []
    for nm in raw_names:
        for cand in (
            nm,
            nm.lower(),
            *(_TOOL_PRIOR_ALIASES.get(nm) or ()),
            *(_TOOL_PRIOR_ALIASES.get(nm.lower()) or ()),
            nm.replace("-", "_"),
            nm.replace("_", "-"),
        ):
            if cand and cand not in expanded:
                expanded.append(cand)
    for cand in expanded:
        if cand in tool_mults:
            try:
                return round(max(0.70, min(1.30, float(tool_mults[cand]))), 3)
            except (TypeError, ValueError):
                return 1.0
    return 1.0


def _load_historical_tool_multipliers(
    technologies: list[str] | None = None,
    *,
    memory_path: Path | str | None = None,
) -> dict[str, float]:
    """
    Load Layer C `tool_multipliers` [0.70, 1.30] while respecting test isolation
    (`STRIX_TEST_MODE=1`, `STRIX_TEST_ISOLATION=1`, or isolated `STRIX_PROJECTS_ROOT`)
    unless `memory_path` or `STRIX_GLOBAL_MEMORY_PATH` is explicitly provided.
    """
    explicit_mem = str(memory_path).strip() if memory_path is not None else os.environ.get("STRIX_GLOBAL_MEMORY_PATH", "").strip()
    if os.environ.get("STRIX_DISABLE_GLOBAL_LEARNING", "").strip().lower() in ("1", "true", "yes") and memory_path is None:
        return {}
    proj_root_env = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
    is_isolated_proj_root = False
    if proj_root_env:
        try:
            is_isolated_proj_root = not str(Path(proj_root_env).resolve()).startswith(str(STRIX_HOME.resolve()))
        except Exception:
            is_isolated_proj_root = False
    if not explicit_mem and (
        os.environ.get("STRIX_TEST_MODE", "").strip() == "1"
        or os.environ.get("STRIX_TEST_ISOLATION", "").strip() == "1"
        or is_isolated_proj_root
    ):
        return {}
    try:
        from nexus.memory import ThreeLayerMemory

        priors = ThreeLayerMemory.get_historical_priors(
            tech_stack=list(technologies) if technologies else None,
            memory_path=explicit_mem or None,
        )
        raw_mults = priors.get("tool_multipliers") or {}
        if not isinstance(raw_mults, dict):
            return {}
        return {
            str(k): round(max(0.70, min(1.30, float(v))), 3)
            for k, v in raw_mults.items()
            if isinstance(v, (int, float))
        }
    except Exception:
        return {}


def select_tools_for_task(
    *,
    task: str = "",
    methodology_id: str = "",
    methodology_ids: list[str] | None = None,
    technologies: list[str] | None = None,
    endpoint: str = "",
    auth_context: str = "",
    prior_findings: list[dict[str, Any]] | None = None,
    conflicting_results: list[str] | None = None,
    coverage_gaps: list[str] | None = None,
    allow_intrusive: bool = False,
    is_local_target: bool = False,
    max_tools: int = 6,
    environment: str = "all",
    inventory: dict[str, Any] | None = None,
    active_specialist_tools: list[str] | None = None,
    memory_path: Path | str | None = None,
) -> dict[str, Any]:
    """
    Dynamically compare installed Kali tools and select the optimal complementary subset
    for a specific methodology(s), task, technology stack, or prior finding evidence.
    When `environment='sandbox'`, strictly filters to tools verified installed inside the
    Docker sandbox and attaches exact proxy flags so agents never receive unexecutable host-only binaries.
    """
    inv = inventory or discover_kali_tools()
    tools = inv.get("tools") or []
    by_name = {t["name"]: t for t in tools}
    tool_mults = _load_historical_tool_multipliers(technologies, memory_path=memory_path)

    eff_mids: list[str] = []
    if methodology_id:
        eff_mids.append(methodology_id.strip())
    for mid_i in (methodology_ids or []):
        m_clean = str(mid_i or "").strip()
        if m_clean and m_clean not in eff_mids:
            eff_mids.append(m_clean)
    eff_primary_mid = eff_mids[0] if eff_mids else ""
    meths_resolved = [METHODOLOGY_BY_ID[m] for m in eff_mids if m in METHODOLOGY_BY_ID]
    meth = meths_resolved[0] if meths_resolved else None

    signal_parts = [
        task,
        " ".join(eff_mids),
        " ".join(str(m.get("label") or "") + " " + str(m.get("category") or "") + " " + str(m.get("description") or "") for m in meths_resolved[:4]),
        " ".join(technologies or []),
        endpoint,
        auth_context,
        " ".join(str(f.get("title") or "") + " " + str(f.get("evidence") or "")[:120] for f in (prior_findings or [])[:6]),
        " ".join(conflicting_results or []),
        " ".join(coverage_gaps or []),
    ]
    signal_blob = " ".join(p for p in signal_parts if p).strip()

    desired_caps: list[str] = []
    proposed_meths: list[str] = []
    for rx, caps, meths in _TASK_TO_CAPABILITIES:
        if rx.search(signal_blob):
            desired_caps.extend(caps)
            proposed_meths.extend(meths)

    if not desired_caps:
        desired_caps = ["http_probing", "tech_fingerprint", "header_inspection", "web_crawling"]
        proposed_meths = ["live_host_discovery", "technology_fingerprinting", "security_headers", "web_crawling"]

    desired_cap_set = set(desired_caps)
    req_meth_tools = {str(x) for m_obj in meths_resolved for x in (m_obj.get("required_tools") or [])}
    opt_meth_tools = {str(x) for m_obj in meths_resolved for x in (m_obj.get("optional_tools") or [])}

    # Technology-specific out-of-the-box boosts (strictly grounded in observed technology/endpoint evidence)
    tech_low = " ".join(technologies or []).lower()
    ep_low = str(endpoint or "").lower()
    task_low = str(task or "").lower()
    has_wp_evidence = "wordpress" in tech_low or "wp-content" in ep_low or "wp-json" in ep_low
    has_joomla_evidence = "joomla" in tech_low
    has_grpc_evidence = any(k in tech_low or k in ep_low for k in ("grpc", "protobuf"))
    has_python_evidence = "python" in tech_low or ep_low.endswith(".py") or (is_local_target and not tech_low)

    extra_boosts: dict[str, tuple[int, str]] = {}
    if has_wp_evidence:
        extra_boosts["wpscan"] = (18, "Confirmed WordPress technology evidence — CMS-specific audit adds high value")
    if any(k in tech_low for k in ("react", "next", "vue", "angular", "webpack", "spa", "javascript")) or ".js" in ep_low:
        extra_boosts["jsluice"] = (14, "SPA/JavaScript surface detected — AST extraction uncovers hidden API routes & secrets")
        extra_boosts["xnlinkfinder"] = (14, "JavaScript endpoint & parameter extraction")
        extra_boosts["katana"] = (10, "SPA/JS crawl complements static bundle parsing")
    if any(k in f"{tech_low} {ep_low}" for k in ("openapi", "swagger")) or "openapi" in task_low:
        extra_boosts["schemathesis"] = (24, "OpenAPI/Swagger specification detected — schema-driven API conformance validation")
    if any(k in signal_blob.lower() for k in ("/api", "graphql", "swagger", "openapi", "json")):
        extra_boosts["arjun"] = (10, "API surface detected — hidden parameter discovery complements endpoint crawling")
        extra_boosts["curl"] = (12, "Precise HTTP differential & header/CORS/verb verification")
    if any(k in f"{task_low} {tech_low}" for k in ("tls", "ssl", "cipher", "certificate", "hsts")):
        extra_boosts["testssl"] = (24, "TLS/SSL service identified — protocol, cipher suite & cryptographic posture audit")
        extra_boosts["nmap"] = (12, "TLS cipher enumeration & transport service verification")
    if conflicting_results:
        extra_boosts["curl"] = (18, "Conflicting scanner outputs require direct raw HTTP differential verification")
        extra_boosts["strix-posture-audit"] = (12, "Canary differential eliminates SPA Soft-200 conflicts")
    if is_local_target:
        for st in ("gitleaks", "trivy", "semgrep", "osv-scanner"):
            extra_boosts[st] = (14, "Local repository/filesystem target enables static secret/SCA/SAST analysis")
        if has_python_evidence:
            extra_boosts["bandit"] = (15, "Local Python repository detected — AST security analysis")

    scored: list[tuple[float, dict[str, Any], list[str], float]] = []
    skipped: list[dict[str, str]] = []

    for t in tools:
        tname = t["name"]
        # Phase 4.9.1 Section 6 guard: avoid unrelated technology-specific tools without matching observed tech evidence
        if tname == "wpscan" and not has_wp_evidence:
            skipped.append({"tool": tname, "reason": "missing_observed_technology_evidence:wordpress", "alternative": "whatweb"})
            continue
        if tname == "joomscan" and not has_joomla_evidence:
            skipped.append({"tool": tname, "reason": "missing_observed_technology_evidence:joomla", "alternative": "whatweb"})
            continue
        if tname == "grpcurl" and not has_grpc_evidence:
            skipped.append({"tool": tname, "reason": "missing_observed_technology_evidence:grpc", "alternative": "curl"})
            continue
        if tname == "bandit" and not has_python_evidence:
            skipped.append({"tool": tname, "reason": "missing_observed_technology_evidence:python", "alternative": "semgrep"})
            continue
        tcaps = set(t.get("capabilities") or [])
        overlap = sorted(tcaps & desired_cap_set)
        is_explicit = tname in req_meth_tools or tname in opt_meth_tools or tname in extra_boosts

        if not overlap and not is_explicit:
            continue

        if environment == "sandbox":
            if not t.get("sandbox_installed"):
                skipped.append({
                    "tool": tname,
                    "reason": f"host_only_not_in_sandbox (execution_environment={t.get('execution_environment', 'host_only')})",
                    "alternative": _find_functional_alternative(t, by_name),
                })
                continue
        elif not t.get("functional"):
            skipped.append({
                "tool": tname,
                "reason": f"status={t.get('status')} ({t.get('error_detail') or 'not installed'})",
                "alternative": _find_functional_alternative(t, by_name),
            })
            continue

        if t.get("approval_level") in ("intrusive", "restricted_approval") and not allow_intrusive:
            skipped.append({
                "tool": tname,
                "reason": "approval_required (intrusive tool requires explicit operator approval policy)",
                "alternative": "curl" if "http" in " ".join(t.get("categories") or []) else "",
            })
            continue

        # Avoid running local-only static scanners on remote URLs unless explicitly queried (e.g. offline ExploitDB)
        if (
            not is_local_target
            and t.get("approval_level") == "local_static"
            and "offline_cve_exploit_lookup" not in tcaps
            and not any(k in signal_blob.lower() for k in ("local_dir", "local repo", "source code", "lockfile", "dockerfile", "container image", "iac"))
        ):
            continue

        score = len(overlap) * 10
        reasons: list[str] = []
        if overlap:
            reasons.append(f"matches capabilities: {', '.join(overlap[:4])}")
        if tname in req_meth_tools:
            score += 20
            reasons.append(f"required by methodology '{methodology_id}'")
        elif tname in opt_meth_tools:
            score += 10
            reasons.append(f"recommended for methodology '{methodology_id}'")
        if tname in extra_boosts:
            pts, r_txt = extra_boosts[tname]
            score += pts
            reasons.append(r_txt)
        if t.get("strix_integration") in ("adapter_integrated", "sandbox_integrated"):
            score += 6
            reasons.append(f"native STRIX integration ({t['strix_integration']})")
        if tname == "httpx" and by_name.get("httpx-toolkit", {}).get("functional"):
            # Prefer Kali's ProjectDiscovery httpx-toolkit over Python httpx CLI
            score -= 8
        prior_mult = _lookup_kali_tool_multiplier(t, tool_mults)
        eff_score: int | float = round(float(score) * prior_mult, 3) if prior_mult != 1.0 else score
        if prior_mult != 1.0:
            reasons.append(f"Layer C historical prior x{prior_mult}")
        scored.append((eff_score, t, reasons, prior_mult))

    scored.sort(key=lambda x: (-x[0], x[1]["name"]))

    # Select complementary tools (avoid picking redundant tools covering identical capabilities)
    selected: list[dict[str, Any]] = []
    covered_caps: set[str] = set()
    for score, t, reasons, prior_mult in scored:
        if len(selected) >= max_tools:
            break
        tcaps = set(t.get("capabilities") or [])
        new_caps = tcaps - covered_caps
        if selected and not new_caps and t["name"] not in req_meth_tools and t["name"] not in extra_boosts:
            skipped.append({
                "tool": t["name"],
                "reason": f"redundant_capability (already covered by {', '.join(s['name'] for s in selected[:3])})",
                "alternative": selected[0]["name"],
            })
            continue
        if active_specialist_tools and (t["name"] in set(active_specialist_tools) or str(t.get("sandbox_command") or "") in set(active_specialist_tools)):
            skipped.append({"tool": t["name"], "name": t["name"], "reason": "duplicate_specialist_work_already_active"})
            continue
        covered_caps.update(tcaps)
        exec_cost = "low" if t.get("approval_level", "read_only") in ("read_only", "passive", "low") else ("medium" if t.get("approval_level") in ("active_low", "medium") else "high")
        exp_val = round(min(1.0, max(0.1, float(score) / 100.0)), 2)
        selected.append({
            "name": (t.get("sandbox_command") or t["name"]) if environment == "sandbox" else t["name"],
            "host_name": t["name"],
            "sandbox_command": t.get("sandbox_command", ""),
            "sandbox_executable": t.get("sandbox_executable", ""),
            "execution_environment": t.get("execution_environment", "host_only"),
            "proxy_flag": t.get("proxy_flag", ""),
            "version": t.get("version", ""),
            "executable": (t.get("sandbox_executable") or t.get("executable", "")) if environment == "sandbox" else t.get("executable", ""),
            "categories": t.get("categories") or [],
            "capabilities": t.get("capabilities") or [],
            "input_formats": t.get("input_formats") or [],
            "output_formats": t.get("output_formats") or [],
            "approval_level": t.get("approval_level", "read_only"),
            "strix_integration": t.get("strix_integration", "discovered_cli"),
            "score": score,
            "historical_prior_multiplier": prior_mult,
            "expected_value": exp_val,
            "execution_cost": exec_cost,
            "why_selected": "; ".join(reasons),
        })

    # Order complementary chain: recon/dns -> http/tech -> crawl/js -> api/param -> posture/vuln/static
    _STAGE_ORDER = {
        "reconnaissance_osint": 1,
        "dns_subdomain": 1,
        "port_service_enum": 2,
        "http_probing_crawling": 3,
        "tls_assessment": 4,
        "javascript_analysis": 5,
        "api_security": 6,
        "web_application": 7,
        "auth_session": 8,
        "vulnerability_scanning": 9,
        "source_code_analysis": 5,
        "dependency_container": 6,
        "reporting_evidence": 10,
    }
    chain = sorted(selected, key=lambda s: min((_STAGE_ORDER.get(c, 5) for c in (s["categories"] or ["web_application"])), default=5))

    # Phase 4.9.1 Section 4 & 7: Enrich selected tools with 8-factor normalized KB scoring & official doc metadata
    p491_scoring: list[dict[str, Any]] = []
    try:
        from nexus.dynamic_tool_knowledge import build_tool_intelligence_kb

        kb_tools = build_tool_intelligence_kb(persist=False).get("tools") or {}
        alias_kb = {"httpx-toolkit": "httpx", "testssl.sh": "testssl", "osv-scanner": "osv_scanner", "jwt-tool": "jwt_tool"}
        for idx_s, s_item in enumerate(selected):
            raw_hn = str(s_item.get("host_name") or s_item.get("name") or "")
            kb_id = alias_kb.get(raw_hn, raw_hn)
            kb_rec = kb_tools.get(kb_id) or {}
            obj_rel = round(min(1.0, max(0.35, float(s_item.get("score") or 20) / 50.0)), 3)
            tech_comp = 1.0 if raw_hn in extra_boosts else (0.78 if technologies else 0.65)
            ev_q = 0.85 if (technologies or endpoint) else 0.55
            info_g = round(max(0.40, 0.95 - idx_s * 0.08), 3)
            rel_s = float(kb_rec.get("reliability_score") or 0.85)
            res_c = 0.15 if s_item.get("execution_cost") == "low" else (0.45 if s_item.get("execution_cost") == "medium" else 0.75)
            op_r = 0.10 if s_item.get("approval_level") in ("read_only", "passive", "local_static") else 0.35
            raw_norm_s = 0.28 * obj_rel + 0.24 * tech_comp + 0.14 * ev_q + 0.18 * info_g + 0.16 * rel_s - 0.10 * res_c - 0.16 * op_r
            prior_mult_s = float(s_item.get("historical_prior_multiplier", 1.0))
            norm_s = round(max(0.0, min(1.0, raw_norm_s * prior_mult_s)), 4)
            s_item["decision_score_normalized"] = norm_s
            if kb_rec:
                s_item["official_documentation_reference"] = kb_rec.get("official_documentation_reference", "")
                s_item["false_positive_characteristics"] = kb_rec.get("false_positive_characteristics", {})
            p491_scoring.append({
                "tool": s_item["name"],
                "kb_tool_id": kb_id,
                "decision_score": norm_s,
                "historical_prior_multiplier": prior_mult_s,
                "factors": {
                    "objective_relevance": obj_rel,
                    "technology_compatibility": tech_comp,
                    "evidence_quality": ev_q,
                    "expected_information_gain": info_g,
                    "tool_reliability": rel_s,
                    "resource_cost": res_c,
                    "operational_risk": op_r,
                    "redundancy": 0.0,
                },
            })
    except Exception:
        pass

    return {
        "methodology_id": eff_primary_mid,
        "methodology_ids": eff_mids,
        "environment": environment,
        "task": task,
        "historical_priors_applied": bool(tool_mults),
        "selected_count": len(selected),
        "selected_tools": selected,
        "complementary_chain": [s["name"] for s in chain],
        "skipped_tools": skipped[:15],
        "proposed_methodologies": list(dict.fromkeys([m for m in proposed_meths if m in METHODOLOGY_BY_ID]))[:12],
        "phase49_1_decision_scoring": p491_scoring,
        "reasoning_summary": (
            f"Selected {len(selected)} complementary {environment}-verified tool(s) ({', '.join(s['name'] for s in chain)}) "
            f"out of {inv['summary'].get('sandbox_functional', 0) if environment == 'sandbox' else inv['summary']['functional']} functional tools; "
            f"skipped {len(skipped)} unavailable/redundant/gated tool(s)."
        ),
    }


# ==============================================================================
# 4. REAL SCOPED KALI TOOL EXECUTION & 12-FIELD EVIDENCE LEDGER
# ==============================================================================

def _make_exec_dedup_key(project_id: str, run_id: str, tool_name: str, target: str, options: dict[str, Any], methodology_id: str) -> str:
    canonical = json.dumps({
        "p": project_id,
        "r": run_id,
        "t": tool_name.lower().strip(),
        "tgt": target.strip().rstrip("/"),
        "o": options,
        "m": methodology_id,
    }, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


def _archive_tool_evidence(
    store: AssessmentStateStore,
    *,
    project_id: str,
    run_id: str,
    tool_name: str,
    target: str,
    endpoint: str,
    command: str,
    exit_code: int,
    status: str,
    stdout: str,
    stderr: str,
    finding_id: str = "",
) -> tuple[str, str, str]:
    ev_id = new_id("EV-TOOL")
    safe_t = re.sub(r"[^A-Za-z0-9._-]+", "_", tool_name)[:32]
    ev_dir = store.project_dir / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    out_file = ev_dir / f"tool_{safe_t}_{ev_id}.txt"
    body = redact_sensitive(
        f"# STRIX Dynamic Tool Execution Evidence\n"
        f"evidence_id: {ev_id}\n"
        f"tool: {tool_name}\n"
        f"target: {target}\n"
        f"endpoint: {endpoint}\n"
        f"command: {command}\n"
        f"exit_code: {exit_code}\n"
        f"status: {status}\n"
        f"timestamp: {utc_now()}\n\n"
        f"--- STDOUT ---\n{(stdout or '')[:120000]}\n\n"
        f"--- STDERR ---\n{(stderr or '')[:20000]}\n"
    )
    out_file.write_text(body, encoding="utf-8")
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    store.record_evidence({
        "evidence_id": ev_id,
        "project_id": project_id,
        "run_id": run_id,
        "finding_id": finding_id,
        "phase_id": "P06",
        "target": target,
        "endpoint": endpoint or "/",
        "http_method": "TOOL_CLI",
        "tool_used": tool_name,
        "validation_result": status,
        "file_path": str(out_file),
        "sha256": digest,
        "timestamp": utc_now(),
    })
    return ev_id, str(out_file), digest


def _parse_tool_output(tool_name: str, target: str, stdout: str, stderr: str) -> dict[str, Any]:
    """Parse real CLI output from installed Kali tools into normalized structured intelligence."""
    artifacts: dict[str, Any] = {
        "live_urls": [],
        "technologies": [],
        "endpoints": [],
        "api_routes": [],
        "js_files": [],
        "parameters": [],
        "headers": {},
        "dns_records": [],
        "misconfigurations": [],
        "candidate_findings": [],
        "parse_error": "",
    }
    clean_out = _ANSI_RE.sub("", stdout or "").strip()
    if not clean_out:
        return artifacts

    base_p = urllib.parse.urlparse(target) if "://" in target else None
    base_origin = f"{base_p.scheme}://{base_p.netloc}" if (base_p and base_p.scheme and base_p.netloc) else target

    if tool_name == "httpx-toolkit":
        parsed_any = False
        for line in clean_out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
                parsed_any = True
                u = str(d.get("url") or d.get("input") or "")
                if u:
                    artifacts["live_urls"].append(u)
                for tc in (d.get("tech") or []):
                    if tc and str(tc) not in artifacts["technologies"]:
                        artifacts["technologies"].append(str(tc))
                if d.get("webserver") and str(d["webserver"]) not in artifacts["technologies"]:
                    artifacts["technologies"].append(str(d["webserver"]))
                if isinstance(d.get("header"), dict):
                    artifacts["headers"].update({k.lower(): str(v) for k, v in d["header"].items()})
            except Exception:
                if line.startswith(("http://", "https://")):
                    artifacts["live_urls"].append(line.split()[0])
                    parsed_any = True
        if not parsed_any:
            artifacts["parse_error"] = "httpx_json_parse_failed"

    elif tool_name == "whatweb":
        # whatweb --log-json=- outputs JSON array or JSON lines
        try:
            raw_json = clean_out
            if raw_json.startswith("["):
                arr = json.loads(raw_json)
            else:
                arr = [json.loads(ln) for ln in raw_json.splitlines() if ln.strip().startswith("{")]
            for item in arr:
                if not isinstance(item, dict):
                    continue
                if item.get("target"):
                    artifacts["live_urls"].append(str(item["target"]))
                plugins = item.get("plugins") or {}
                for pname, pval in plugins.items():
                    if pname in ("IP", "Country", "Title", "HTTPServer", "X-Powered-By", "Cookies", "Strict-Transport-Security", "UncommonHeaders"):
                        if pname in ("HTTPServer", "X-Powered-By") and isinstance(pval, dict):
                            for sv in (pval.get("string") or []):
                                if sv and str(sv) not in artifacts["technologies"]:
                                    artifacts["technologies"].append(str(sv))
                    elif pname not in artifacts["technologies"]:
                        artifacts["technologies"].append(pname)
        except Exception:
            # Fallback to bracketed plugin parsing from standard text output
            for m in re.findall(r"([A-Za-z0-9._-]+)\[([^\]]{1,80})\]", clean_out):
                if m[0] not in ("IP", "Country", "Title") and m[0] not in artifacts["technologies"]:
                    artifacts["technologies"].append(m[0])

    elif tool_name == "katana":
        for line in clean_out.splitlines():
            s = line.strip()
            if not s:
                continue
            u = ""
            if s.startswith("{"):
                try:
                    d = json.loads(s)
                    u = str((d.get("request") or {}).get("endpoint") or d.get("endpoint") or d.get("url") or "")
                except Exception:
                    continue
            elif s.startswith(("http://", "https://")):
                u = s.split()[0]
            if not u:
                continue
            p = urllib.parse.urlparse(u)
            ep = p.path or "/"
            if ep not in artifacts["endpoints"]:
                artifacts["endpoints"].append(ep)
            if ep.endswith(".js") and u not in artifacts["js_files"]:
                artifacts["js_files"].append(u)
            if any(k in ep.lower() for k in ("/api", "/v1", "/v2", "/graphql", "/internal", "/admin", "/debug", "/config", "/swagger", "/openapi")):
                if ep not in artifacts["api_routes"]:
                    artifacts["api_routes"].append(ep)
            if p.query:
                for qk in urllib.parse.parse_qs(p.query).keys():
                    if qk not in artifacts["parameters"]:
                        artifacts["parameters"].append(qk)

    elif tool_name == "jsluice":
        for line in clean_out.splitlines():
            s = line.strip()
            if not s.startswith("{"):
                continue
            try:
                d = json.loads(s)
            except Exception:
                continue
            u = str(d.get("url") or "")
            if u:
                if u.startswith("/"):
                    if u not in artifacts["endpoints"]:
                        artifacts["endpoints"].append(u)
                    if any(k in u.lower() for k in ("/api", "/v1", "/v2", "/graphql", "/internal", "/admin", "/debug", "/config", "/auth")):
                        if u not in artifacts["api_routes"]:
                            artifacts["api_routes"].append(u)
                elif u.startswith(("http://", "https://")):
                    p = urllib.parse.urlparse(u)
                    if p.path and p.path not in artifacts["endpoints"]:
                        artifacts["endpoints"].append(p.path)
            if d.get("kind") and d.get("data"):
                artifacts["candidate_findings"].append({
                    "title": f"JS Secret / Sensitive Pattern ({d.get('kind')})",
                    "severity": "medium",
                    "cwe": "CWE-200",
                    "target": base_origin,
                    "endpoint": str(d.get("filename") or "/"),
                    "evidence": redact_sensitive(json.dumps(d)[:320]),
                    "tool_used": "jsluice",
                    "methodology_id": "client_side_secrets_detection",
                    "live_verified": False,
                })

    elif tool_name == "curl":
        # Parse `curl -sS -i` headers + body
        parts = re.split(r"\r?\n\r?\n", clean_out, maxsplit=1)
        hdr_block = parts[0] if parts else ""
        body_block = parts[1] if len(parts) > 1 else ""
        status_code = 0
        for hline in hdr_block.splitlines():
            if hline.upper().startswith("HTTP/"):
                m_st = re.search(r"HTTP/\S+\s+(\d{3})", hline)
                if m_st:
                    status_code = int(m_st.group(1))
            elif ":" in hline:
                hk, hv = hline.split(":", 1)
                artifacts["headers"][hk.strip().lower()] = hv.strip()

        hdrs = artifacts["headers"]
        if hdrs.get("server"):
            artifacts["technologies"].append(hdrs["server"])
        if hdrs.get("x-powered-by"):
            artifacts["technologies"].append(hdrs["x-powered-by"])

        for js_rel in _JS_PATH_RE.findall(body_block):
            full_js = urllib.parse.urljoin(target, js_rel)
            if full_js not in artifacts["js_files"]:
                artifacts["js_files"].append(full_js)
        for api_ep in _API_PATH_RE.findall(body_block):
            if api_ep not in artifacts["api_routes"]:
                artifacts["api_routes"].append(api_ep)
            if api_ep not in artifacts["endpoints"]:
                artifacts["endpoints"].append(api_ep)
        for pn in _PARAM_NAME_RE.findall(body_block):
            if pn not in artifacts["parameters"]:
                artifacts["parameters"].append(pn)

        # Security posture checks on real HTTP response
        ep_path = (base_p.path or "/") if base_p else "/"
        if status_code == 200:
            if "content-security-policy" not in hdrs:
                artifacts["misconfigurations"].append("Missing Content-Security-Policy header")
            if hdrs.get("access-control-allow-origin") == "*" and hdrs.get("access-control-allow-credentials", "").lower() == "true":
                artifacts["misconfigurations"].append("Wildcard CORS with Access-Control-Allow-Credentials: true")
                artifacts["candidate_findings"].append({
                    "title": f"Permissive CORS With Credentials on {ep_path}",
                    "severity": "high",
                    "cwe": "CWE-942",
                    "target": base_origin,
                    "endpoint": ep_path,
                    "evidence": f"GET {target} returned HTTP {status_code} with Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true",
                    "tool_used": "curl",
                    "methodology_id": "cors_analysis",
                    "live_verified": True,
                })
            elif hdrs.get("access-control-allow-origin") == "*":
                artifacts["misconfigurations"].append("Wildcard Access-Control-Allow-Origin: *")
            sc = hdrs.get("set-cookie", "")
            if sc and ("httponly" not in sc.lower()):
                artifacts["misconfigurations"].append("Set-Cookie missing HttpOnly flag")
                artifacts["candidate_findings"].append({
                    "title": f"Session Cookie Missing HttpOnly Attribute on {ep_path}",
                    "severity": "medium",
                    "cwe": "CWE-1004",
                    "target": base_origin,
                    "endpoint": ep_path,
                    "evidence": f"GET {target} returned HTTP {status_code} Set-Cookie without HttpOnly: {redact_sensitive(sc[:140])}",
                    "tool_used": "curl",
                    "methodology_id": "cookie_security",
                    "live_verified": True,
                })
            low_b = body_block.lower()
            if any(k in low_b for k in ("debug_mode", "stack trace", "traceback (most recent call last)", "internal_config", "db_host", "admin_debug")):
                artifacts["candidate_findings"].append({
                    "title": f"Sensitive Internal Configuration / Debug Disclosure on {ep_path}",
                    "severity": "medium",
                    "cwe": "CWE-200",
                    "target": base_origin,
                    "endpoint": ep_path,
                    "evidence": f"GET {target} returned HTTP {status_code} exposing internal debug/config indicators: {redact_sensitive(body_block[:260])}",
                    "tool_used": "curl",
                    "methodology_id": "info_disclosure",
                    "live_verified": True,
                })
            if ".js.map" in body_block or "sourceMappingURL=" in body_block:
                artifacts["candidate_findings"].append({
                    "title": f"JavaScript Source Map Reference Exposed on {ep_path}",
                    "severity": "low",
                    "cwe": "CWE-540",
                    "target": base_origin,
                    "endpoint": ep_path,
                    "evidence": f"GET {target} returned HTTP {status_code} referencing source map (.js.map / sourceMappingURL).",
                    "tool_used": "curl",
                    "methodology_id": "sourcemap_exposure",
                    "live_verified": True,
                })

    elif tool_name == "gitleaks":
        try:
            leaks = json.loads(clean_out) if clean_out.startswith("[") else []
            for lk in leaks[:30]:
                if not isinstance(lk, dict):
                    continue
                artifacts["candidate_findings"].append({
                    "title": f"Potential Secret Detected by Gitleaks ({lk.get('RuleID', 'secret')})",
                    "severity": "high",
                    "cwe": "CWE-798",
                    "target": target,
                    "endpoint": str(lk.get("File") or "/"),
                    "parameter": f"line:{lk.get('StartLine', 0)}",
                    "evidence": redact_sensitive(f"gitleaks rule={lk.get('RuleID')} file={lk.get('File')}:{lk.get('StartLine')} desc={lk.get('Description')}"),
                    "tool_used": "gitleaks",
                    "methodology_id": "secret_scanning",
                    "live_verified": True,
                })
        except Exception as exc:
            artifacts["parse_error"] = f"gitleaks_json_error:{exc}"

    elif tool_name == "trivy":
        try:
            td = json.loads(clean_out)
            for res in (td.get("Results") or []):
                tfile = str(res.get("Target") or "/")
                for v in (res.get("Vulnerabilities") or [])[:20]:
                    artifacts["candidate_findings"].append({
                        "title": f"Vulnerable Dependency {v.get('PkgName')} {v.get('InstalledVersion')} ({v.get('VulnerabilityID')})",
                        "severity": str(v.get("Severity") or "medium").lower(),
                        "cwe": (v.get("CweIDs") or ["CWE-1035"])[0],
                        "cve": str(v.get("VulnerabilityID") or "") if str(v.get("VulnerabilityID") or "").startswith("CVE-") else "",
                        "target": target,
                        "endpoint": tfile,
                        "evidence": f"trivy fs found {v.get('VulnerabilityID')} in {v.get('PkgName')}@{v.get('InstalledVersion')} (fixed: {v.get('FixedVersion', 'N/A')})",
                        "tool_used": "trivy",
                        "methodology_id": "dependency_vuln_analysis",
                        "live_verified": True,
                    })
                for mc in (res.get("Misconfigurations") or [])[:20]:
                    artifacts["candidate_findings"].append({
                        "title": f"IaC Misconfiguration: {mc.get('Title') or mc.get('ID')}",
                        "severity": str(mc.get("Severity") or "medium").lower(),
                        "cwe": "CWE-16",
                        "target": target,
                        "endpoint": tfile,
                        "evidence": f"trivy config {mc.get('ID')}: {mc.get('Description', '')[:200]}",
                        "tool_used": "trivy",
                        "methodology_id": "cloud_config_review",
                        "live_verified": True,
                    })
        except Exception as exc:
            artifacts["parse_error"] = f"trivy_json_error:{exc}"

    elif tool_name in ("dig", "dnsx"):
        for line in clean_out.splitlines():
            s = line.strip()
            if s:
                artifacts["dns_records"].append(s[:160])

    elif tool_name in ("subfinder", "amass"):
        subs_found: list[str] = []
        data_sources: list[str] = []
        for line in clean_out.splitlines():
            s = line.strip()
            if not s:
                continue
            # Amass v5 OAM relation triples: `sub.example.com (FQDN) --> a_record --> 1.2.3.4 (IPAddress)`
            if "(FQDN)" in s or "(ASN)" in s or "(Netblock)" in s:
                artifacts["dns_records"].append(s[:180])
                for m_fq in re.finditer(r"\b([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)\s+\(FQDN\)", s):
                    fq = m_fq.group(1).lower().rstrip(".")
                    if fq not in subs_found:
                        subs_found.append(fq)
            elif re.match(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$", s.split()[0]):
                cand_fq = s.split()[0].lower().rstrip(".")
                if "." in cand_fq and cand_fq not in subs_found:
                    subs_found.append(cand_fq)
                artifacts["dns_records"].append(s[:160])
            elif tool_name == "amass" and not s.startswith((".", "+", "&", "8", "W", "#", "o", ":", "v5", "OWASP", "In-depth", "Data Source", "-")) and re.match(r"^[A-Za-z0-9][A-Za-z0-9_.\s-]{1,60}$", s):
                data_sources.append(s)
        artifacts["subdomains"] = subs_found
        if data_sources:
            artifacts["data_sources"] = data_sources

    return artifacts


def execute_kali_tool(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
    tool_name: str,
    target: str,
    *,
    run_id: str = "",
    agent: str = "native_strix",
    methodology_id: str = "",
    options: dict[str, Any] | None = None,
    program_obj: Any | None = None,
    allow_intrusive: bool = False,
    timeout: int = 35,
    parent_finding_id: str = "",
    depth: int = 0,
    suppress_duplicates: bool = True,
    inventory: dict[str, Any] | None = None,
    enable_fallback: bool = False,
    use_cache: bool = False,
    bypass_cache: bool = False,
    cache_ttl_sec: int = 600,
    auth_context: str = "",
    rate_limiter: Any | None = None,
    domain_intel: dict[str, Any] | None = None,
    _attempted_tools: set[str] | None = None,
) -> dict[str, Any]:
    """
    Execute a REAL installed Kali security tool with strict ScopeManifest, ProgramProfile,
    Approval Policy, Duplicate Suppression, Per-Run TTL Cache, Error Classification & Safe
    Fallback Chains, Adaptive Rate Limiting, EMERGENCY_STOP, Redaction, and 12-Field SQLite Ledger.
    Never simulates tool execution. Never marks non-zero exit / empty output / parse failure as success.
    """
    from nexus.execution_intelligence import (
        GLOBAL_RUN_TOOL_CACHE,
        classify_tool_error,
        compute_tool_cache_key,
        optimize_tool_parameters,
        select_safe_fallback_tool,
    )

    opts = dict(options or {})
    inv = inventory or discover_kali_tools()
    by_name = {t["name"]: t for t in (inv.get("tools") or [])}
    tmeta = by_name.get(tool_name)
    started_at = utc_now()
    t0 = time.monotonic()
    param_opt: dict[str, Any] | None = None
    if domain_intel:
        _rl_st = rate_limiter.get_target_state(target) if (rate_limiter is not None and hasattr(rate_limiter, "get_target_state")) else {}
        param_opt = optimize_tool_parameters(
            tool_name,
            domain_intel=domain_intel,
            waf_vendor=str(_rl_st.get("waf_vendor") or ""),
            rate_limited=bool(_rl_st.get("consecutive_throttles", 0) > 0),
            base_timeout=timeout,
        )
        if "crawl_depth" not in opts and param_opt.get("parameters", {}).get("crawl_depth"):
            opts["crawl_depth"] = param_opt["parameters"]["crawl_depth"]
    dedup_key = (
        compute_tool_cache_key(
            project_id=manifest.project_id,
            run_id=run_id,
            tool_name=tool_name,
            target=target,
            options=opts,
            auth_context=auth_context,
            methodology_id=methodology_id,
        )
        if (use_cache and run_id)
        else _make_exec_dedup_key(manifest.project_id, run_id, tool_name, target, opts, methodology_id)
    )

    def _finish(
        *,
        status: str,
        exit_code: int,
        command: str,
        scope_verified: bool,
        scope_reason: str,
        stdout: str = "",
        stderr: str = "",
        parsed: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
        completed_at = utc_now()
        p_obj = parsed or {}
        findings = list(p_obj.get("candidate_findings") or [])
        ep_u = urllib.parse.urlparse(target).path if "://" in target else target
        ev_id, ev_path, sha = _archive_tool_evidence(
            store,
            project_id=manifest.project_id,
            run_id=run_id,
            tool_name=tool_name,
            target=target,
            endpoint=ep_u or "/",
            command=redact_sensitive(command),
            exit_code=exit_code,
            status=status,
            stdout=stdout,
            stderr=stderr,
            finding_id=parent_finding_id,
        )
        out_sum = redact_sensitive((stdout or "").strip()[:600])
        err_sum = redact_sensitive((stderr or "").strip()[:400])
        rec = {
            "exec_id": new_id("TEX"),
            "project_id": manifest.project_id,
            "run_id": run_id,
            "tool_name": tool_name,
            "tool_version": str((tmeta or {}).get("version") or ""),
            "agent": agent,
            "command": redact_sensitive(command),
            "target": target,
            "scope_verified": scope_verified,
            "scope_reason": scope_reason,
            "input_options": opts,
            "started_at": started_at,
            "completed_at": completed_at,
            "duration_ms": dur_ms,
            "exit_code": exit_code,
            "execution_status": status,
            "output_summary": out_sum,
            "stderr_summary": err_sum,
            "evidence_id": ev_id,
            "evidence_path": ev_path,
            "sha256": sha,
            "methodology_id": methodology_id,
            "findings_produced": [f.get("title", "") for f in findings],
            "followup_tasks_generated": [],
            "parent_finding_id": parent_finding_id,
            "depth": depth,
            "dedup_key": dedup_key,
            "parsed": p_obj,
        }
        store.record_dynamic_tool_execution(rec)
        if hasattr(store, "log_tool"):
            store.log_tool(
                manifest.project_id,
                rec["exec_id"],
                "P06",
                tool_name,
                rec["command"],
                exit_code,
                started_at,
                completed_at,
                ev_path,
                f"status={status} findings={len(findings)}",
                run_id=run_id,
            )
        return rec

    # 1. Emergency Stop check
    if check_emergency_stop(store.project_dir):
        return _finish(status="blocked_emergency_stop", exit_code=-2, command=f"{tool_name} (aborted)", scope_verified=False, scope_reason="emergency_stop_active")

    # 1b. Fail-closed CLI flag / control-character injection guard (CWE-88)
    _tgt_raw = str(target or "").strip()
    _ep_opt_raw = str(opts.get("endpoint") or "")
    if (
        not _tgt_raw
        or _tgt_raw.startswith("-")
        or any(ch in _tgt_raw for ch in ("\x00", "\r", "\n"))
        or _ep_opt_raw.strip().startswith("-")
        or any(ch in _ep_opt_raw for ch in ("\x00", "\r", "\n"))
    ):
        return _finish(
            status="blocked_scope",
            exit_code=-3,
            command=f"{tool_name} (BLOCKED — invalid target/option prefix)",
            scope_verified=False,
            scope_reason="argument_injection_or_control_char_blocked",
            stderr="Blocked target or endpoint starting with '-' or containing control characters.",
        )

    # 2. Scope & Authorization verification (local dir vs network target)
    is_local_fs = bool(opts.get("local_path")) or (not target.startswith(("http://", "https://")) and Path(target).exists())
    scope_ok = False
    scope_reason = ""
    if is_local_fs:
        tp = Path(opts.get("local_path") or target).expanduser().resolve()
        from nexus.tool_registry import _is_blocked_local_artifact_path
        if _is_blocked_local_artifact_path(tp):
            scope_ok = False
            scope_reason = f"blocked_sensitive_path:{tp}"
        elif tp.exists():
            scope_ok = True
            scope_reason = f"authorized_local_path:{tp}"
        else:
            scope_ok = False
            scope_reason = "local_path_not_found"
    else:
        _passive_tools = {"subfinder", "amass", "assetfinder", "dig", "whois"}
        _t_caps = set((KALI_TOOL_SIGNATURES.get(tool_name) or {}).get("capabilities") or [])
        _is_passive_disc = (
            (tool_name in _passive_tools or "passive_subdomain_discovery" in _t_caps)
            and not bool(opts.get("active_probe"))
        )
        if _is_passive_disc:
            from enterprise.safety import classify_operation_scope
            _pcls = classify_operation_scope(target, manifest, operation_type="passive_discovery", program_obj=program_obj)
            scope_ok = bool(_pcls["allowed"])
            scope_reason = str(_pcls["reason"])
        else:
            scope_ok, scope_reason = is_in_scope(target, manifest)
            if scope_ok and program_obj is not None and hasattr(program_obj, "validate_asset"):
                pv = program_obj.validate_asset(target)
                if not pv.get("in_scope"):
                    scope_ok = False
                    scope_reason = f"program_out_of_scope:{pv.get('decision', 'BLOCKED')}"

    if not scope_ok:
        return _finish(
            status="blocked_scope",
            exit_code=-3,
            command=f"{tool_name} {target} (BLOCKED — 0 commands executed)",
            scope_verified=False,
            scope_reason=scope_reason,
            stderr=f"Scope enforcement blocked target '{target}': {scope_reason}",
        )

    def _try_fallback(failed_rec: dict[str, Any]) -> dict[str, Any]:
        err_cls = classify_tool_error(
            tool_name=tool_name,
            exit_code=int(failed_rec.get("exit_code") or 1),
            stdout=str(failed_rec.get("output_summary") or ""),
            stderr=str(failed_rec.get("stderr_summary") or ""),
            status=str(failed_rec.get("execution_status") or ""),
            parse_error=str((failed_rec.get("parsed") or {}).get("parse_error") or ""),
        )
        failed_rec["error_classification"] = err_cls
        if not enable_fallback:
            return failed_rec
        tried = set(_attempted_tools or set())
        tried.add(tool_name)
        fb = select_safe_fallback_tool(
            tool_name,
            err_cls,
            inventory=inv,
            requires_auth=bool(opts.get("headers") or auth_context),
            allow_intrusive=allow_intrusive,
            attempted_tools=tried,
        )
        fb_tool = fb.get("selected")
        if not fb_tool:
            failed_rec["fallback_recovery"] = {"attempted": True, "recovered": False, "reason": fb.get("reason")}
            return failed_rec
        rec_fb = execute_kali_tool(
            store,
            manifest,
            fb_tool,
            target,
            run_id=run_id,
            agent=agent,
            methodology_id=methodology_id,
            options=opts,
            program_obj=program_obj,
            allow_intrusive=allow_intrusive,
            timeout=timeout,
            parent_finding_id=parent_finding_id,
            depth=depth,
            suppress_duplicates=suppress_duplicates,
            inventory=inv,
            enable_fallback=True,
            use_cache=use_cache,
            bypass_cache=bypass_cache,
            cache_ttl_sec=cache_ttl_sec,
            auth_context=auth_context,
            rate_limiter=rate_limiter,
            domain_intel=domain_intel,
            _attempted_tools=tried,
        )
        rec_fb["fallback_recovery"] = {
            "attempted": True,
            "recovered": str(rec_fb.get("execution_status") or "").lower() in ("success", "succeeded", "completed"),
            "original_tool": tool_name,
            "original_error_class": err_cls.get("error_class"),
            "fallback_tool": fb_tool,
            "reason": fb.get("reason"),
        }
        return rec_fb

    # 3. Verify tool is actually installed & functional
    if not tmeta or not tmeta.get("functional") or not tmeta.get("executable"):
        rec_unavail = _finish(
            status="tool_unavailable",
            exit_code=-4,
            command=f"{tool_name} (not functional)",
            scope_verified=True,
            scope_reason=scope_reason,
            stderr=f"Tool '{tool_name}' is not installed or not functional on this host.",
        )
        return _try_fallback(rec_unavail)

    # 4. Approval policy gate for intrusive tools
    if tmeta.get("approval_level") == "intrusive" and not allow_intrusive:
        return _finish(
            status="blocked_approval",
            exit_code=-5,
            command=f"{tool_name} {target} (BLOCKED — approval required)",
            scope_verified=True,
            scope_reason=scope_reason,
            stderr=f"Intrusive tool '{tool_name}' requires explicit operator approval policy.",
        )

    # 5. Per-run TTL cache check (strictly isolated to `run_id`) or duplicate suppression check
    if use_cache and run_id:
        cached = GLOBAL_RUN_TOOL_CACHE.get(
            store=store,
            project_id=manifest.project_id,
            run_id=run_id,
            cache_key=dedup_key,
            ttl_sec=cache_ttl_sec,
            bypass_cache=bypass_cache,
        )
        if cached is not None:
            if param_opt is not None:
                cached["parameter_optimization"] = param_opt
            return cached
    elif suppress_duplicates and store.has_dynamic_tool_dedup(manifest.project_id, dedup_key, run_id=run_id):
        return {
            "exec_id": "",
            "tool_name": tool_name,
            "target": target,
            "scope_verified": True,
            "execution_status": "duplicate_suppressed",
            "dedup_key": dedup_key,
            "parsed": {},
            "findings_produced": [],
        }

    # 5b. Honor shared adaptive TargetRateLimiter before network execution
    if rate_limiter is not None and hasattr(rate_limiter, "acquire"):
        rate_limiter.acquire(target)

    # 6. Build exact safe argv for the real installed Kali executable
    exe = tmeta["executable"]
    stdin_data: str | None = None
    argv: list[str] = []

    if tool_name == "httpx-toolkit":
        argv = [exe, "-u", target, "-silent", "-json", "-status-code", "-title", "-tech-detect", "-web-server", "-timeout", str(min(timeout, 15))]
    elif tool_name == "whatweb":
        # Note: Kali WhatWeb 0.6.4 has a Ruby closed-stream bug on `--log-json=-`; standard text mode exits 0 cleanly
        argv = [exe, "--color=never", "--no-errors", "-a", "1", target]
    elif tool_name == "wafw00f":
        argv = [exe, target, "-f", "json", "-o", "-"]
    elif tool_name == "katana":
        depth_arg = str(int(opts.get("crawl_depth") or 2))
        argv = [exe, "-u", target, "-d", depth_arg, "-jc", "-silent", "-jsonl", "-timeout", str(min(timeout, 15)), "-ct", str(min(timeout, 25))]
    elif tool_name == "jsluice":
        mode_js = str(opts.get("mode") or "urls")
        if mode_js not in ("urls", "secrets"):
            mode_js = "urls"
        if opts.get("stdin_content") is not None:
            import tempfile as _tf_jsl
            _js_tmp_dir = _tf_jsl.mkdtemp(prefix="strix_kali_jsluice_")
            _js_tmp_file = Path(_js_tmp_dir) / "bundle.js"
            _js_tmp_file.write_text(str(opts["stdin_content"]), encoding="utf-8")
            opts["_tmp_amass_oam_dir"] = _js_tmp_dir
            argv = [exe, mode_js, str(_js_tmp_file)]
        elif is_local_fs:
            argv = [exe, mode_js, str(Path(opts.get("local_path") or target).resolve())]
        else:
            argv = [exe, mode_js]
            stdin_data = ""
    elif tool_name == "curl":
        http_method = str(opts.get("method") or "GET").upper()
        if http_method not in ("GET", "HEAD", "OPTIONS"):
            http_method = "GET"
        argv = [exe, "-sS", "-i", "-k", "-X", http_method, "--max-time", str(min(timeout, 15)), "-A", "STRIX-Authorized-Assessment/2.0"]
        for hk, hv in (opts.get("headers") or {}).items():
            argv.extend(["-H", f"{hk}: {hv}"])
        argv.append(target)
    elif tool_name == "dig":
        host_only, _, _ = normalize_host(target)
        rtype = str(opts.get("record_type") or "A").upper()
        argv = [exe, "+short", "+time=4", "+tries=1", host_only, rtype]
    elif tool_name == "dnsx":
        host_only, _, _ = normalize_host(target)
        argv = [exe, "-silent", "-a", "-aaaa", "-cname", "-resp"]
        stdin_data = host_only + "\n"
    elif tool_name == "gitleaks":
        lpath = str(Path(opts.get("local_path") or target).resolve())
        argv = [exe, "detect", "--source", lpath, "--no-git", "--report-format", "json", "--report-path", "/dev/stdout", "--exit-code", "0"]
    elif tool_name == "trivy":
        lpath = str(Path(opts.get("local_path") or target).resolve())
        trivy_db_cached = (Path.home() / ".cache" / "trivy" / "db" / "trivy.db").is_file()
        scanners = str(opts.get("scanners") or ("vuln,misconfig,secret" if trivy_db_cached else "misconfig,secret"))
        argv = [exe, "fs", "--scanners", scanners, "--format", "json", "--quiet"]
        if trivy_db_cached:
            argv.append("--skip-db-update")
        elif "vuln" not in scanners:
            argv.append("--offline-scan")
        argv.append(lpath)
    elif tool_name == "semgrep":
        lpath = str(Path(opts.get("local_path") or target).resolve())
        argv = [exe, "scan", "--config", "auto", "--json", "--quiet", lpath]
    elif tool_name == "nmap":
        host_only, _, _ = normalize_host(target)
        ports = str(opts.get("ports") or "80,443,8080,8443")
        argv = [exe, "-sT", "-Pn", "-p", ports, "--open", "-T3", host_only]
    elif tool_name == "sslscan":
        host_only, _, _ = normalize_host(target)
        argv = [exe, "--no-colour", host_only]
    elif tool_name == "subfinder":
        _, root_d, _ = normalize_host(target)
        argv = [exe, "-d", root_d, "-silent", "-timeout", str(min(timeout, 20))]
    elif tool_name == "amass":
        import tempfile as _tf_amass
        _am_oam_dir = _tf_amass.mkdtemp(prefix="strix_kali_amass_oam_")
        opts["_tmp_amass_oam_dir"] = _am_oam_dir
        if opts.get("oam_self_test"):
            argv = [exe, "subs", "-names", "-nocolor", "-dir", _am_oam_dir]
        else:
            _, root_d, _ = normalize_host(target)
            argv = [exe, "enum", "-rigid", "-silent", "-nocolor", "-timeout", "1", "-dir", _am_oam_dir, "-d", root_d]
    # Phase 4.7 GAP-07: Selective priority tool wrappers (bounded, schema-validated, scope/policy gated)
    elif tool_name == "osv-scanner":
        lpath = str(Path(opts.get("local_path") or target).resolve())
        argv = [exe, "--format", "json", lpath]
    elif tool_name == "trufflehog":
        lpath = str(Path(opts.get("local_path") or target).resolve())
        argv = [exe, "filesystem", "--json", "--no-update", lpath]
    elif tool_name == "testssl":
        host_only, _, _ = normalize_host(target)
        argv = [exe, "--quiet", "--fast", "--color", "0", host_only]
    elif tool_name == "ldapsearch":
        host_only, _, _ = normalize_host(target)
        argv = [exe, "-x", "-H", f"ldap://{host_only}", "-l", str(min(timeout, 10)), "-s", "base", "-b", "", "namingContexts"]
    elif tool_name == "arjun" and allow_intrusive:
        argv = [exe, "-u", target, "--stable", "-t", "2", "-T", str(min(timeout, 12))]
    elif tool_name == "ffuf" and allow_intrusive and opts.get("wordlist"):
        wl_p = str(Path(str(opts["wordlist"])).resolve())
        argv = [exe, "-u", target, "-w", wl_p, "-mc", "200,204,301,302,307,401,403", "-t", "2", "-rate", "5", "-maxtime", str(min(timeout, 15)), "-s", "-json"]
    elif tool_name == "nuclei" and (allow_intrusive or opts.get("nuclei_safe_tags")):
        tags = str(opts.get("nuclei_safe_tags") or "tech,misconfig,exposure")
        argv = [exe, "-u", target, "-tags", tags, "-silent", "-jsonl", "-rl", "5", "-timeout", str(min(timeout, 10))]
    else:
        return _finish(
            status="unsupported_direct_exec",
            exit_code=-6,
            command=f"{tool_name} {target}",
            scope_verified=True,
            scope_reason=scope_reason,
            stderr=f"Tool '{tool_name}' is discovered for native strix.real agents; no direct host wrapper configured.",
        )

    cmd_str = " ".join(argv)
    eff_argv = list(argv)
    eff_env = _isolated_env()
    if tool_name == "amass":
        for _npk in ("NO_PROXY", "no_proxy"):
            _cur_np = eff_env.get(_npk, "")
            _np_parts = [x.strip() for x in _cur_np.split(",") if x.strip()]
            for _lh in ("localhost", "127.0.0.1"):
                if _lh not in _np_parts:
                    _np_parts.append(_lh)
            eff_env[_npk] = ",".join(_np_parts)
    is_network_tool = tool_name not in ("gitleaks", "trivy", "semgrep", "osv-scanner", "trufflehog", "jsluice") and not (tool_name == "amass" and opts.get("oam_self_test"))
    egress_unix = os.environ.get("STRIX_EGRESS_UNIX_SOCK", "").strip()
    netns_required = os.environ.get("STRIX_NETNS_ENFORCED", "0").strip() == "1"
    post_run_no_net = os.environ.get("STRIX_POST_RUN_NO_NET", "0").strip() == "1"

    exec_env_info: dict[str, Any] = {
        "execution_environment": "host_local_static" if not is_network_tool else "host_direct_local_lab",
        "netns_enforced": False,
        "netns_verified": False,
        "host_netns_inode": "",
        "child_netns_inode": "",
        "child_interfaces": "",
        "egress_unix_sock": egress_unix if (egress_unix and Path(egress_unix).exists()) else "",
    }
    netns_meta_path: Path | None = None

    if is_network_tool:
        if post_run_no_net:
            return _finish(
                status="blocked_post_run_no_guard",
                exit_code=-5,
                command=f"{cmd_str} (BLOCKED — post-run network execution forbidden after egress guard cleanup)",
                scope_verified=True,
                scope_reason="post_run_no_egress_guard",
                stderr="Post-run network execution blocked: egress guard already cleaned up.",
            )
        if egress_unix and Path(egress_unix).exists():
            from nexus.netns_sandbox import (
                build_netns_wrapped_command,
                get_process_netns_inode,
                is_netns_isolation_available,
            )
            if is_netns_isolation_available():
                import tempfile as _tf_ns
                fd_m, m_str = _tf_ns.mkstemp(prefix="strix_netns_meta_", suffix=".txt")
                os.close(fd_m)
                netns_meta_path = Path(m_str)
                exec_env_info["host_netns_inode"] = get_process_netns_inode()
                eff_argv, netns_env = build_netns_wrapped_command(eff_argv, egress_unix, meta_file=str(netns_meta_path))
                eff_env.update(netns_env)
                exec_env_info["execution_environment"] = "host_netns_unshare"
                exec_env_info["netns_enforced"] = True
            elif netns_required:
                return _finish(
                    status="blocked_no_netns",
                    exit_code=-5,
                    command=f"{cmd_str} (BLOCKED — unshare -Urn unavailable while STRIX_NETNS_ENFORCED=1)",
                    scope_verified=True,
                    scope_reason="netns_required_unavailable",
                    stderr="Network namespace enforcement required but unshare -Urn is unavailable.",
                )
        elif netns_required:
            return _finish(
                status="blocked_no_egress_guard",
                exit_code=-5,
                command=f"{cmd_str} (BLOCKED — STRIX_EGRESS_UNIX_SOCK missing while STRIX_NETNS_ENFORCED=1)",
                scope_verified=True,
                scope_reason="egress_unix_sock_missing",
                stderr="Network-capable host tool blocked: STRIX_EGRESS_UNIX_SOCK is missing or closed.",
            )
    try:
        proc = subprocess.run(
            eff_argv,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=eff_env,
            start_new_session=True,
        )
    except subprocess.TimeoutExpired as te:
        if opts.get("_tmp_amass_oam_dir"):
            shutil.rmtree(str(opts.pop("_tmp_amass_oam_dir")), ignore_errors=True)
        if netns_meta_path and netns_meta_path.exists():
            try: netns_meta_path.unlink()
            except OSError: pass
        return _try_fallback(_finish(
            status="timeout",
            exit_code=124,
            command=cmd_str,
            scope_verified=True,
            scope_reason=scope_reason,
            stdout=str(te.stdout or ""),
            stderr=f"Tool timed out after {timeout}s",
        ))
    except Exception as exc:
        if opts.get("_tmp_amass_oam_dir"):
            shutil.rmtree(str(opts.pop("_tmp_amass_oam_dir")), ignore_errors=True)
        if netns_meta_path and netns_meta_path.exists():
            try: netns_meta_path.unlink()
            except OSError: pass
        return _try_fallback(_finish(
            status="failed",
            exit_code=1,
            command=cmd_str,
            scope_verified=True,
            scope_reason=scope_reason,
            stderr=str(exc),
        ))

    if netns_meta_path and netns_meta_path.exists():
        try:
            for ln in netns_meta_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                k_m, sep_m, v_m = ln.strip().partition("=")
                if sep_m:
                    if k_m == "netns":
                        exec_env_info["child_netns_inode"] = v_m
                    elif k_m == "ifaces":
                        exec_env_info["child_interfaces"] = v_m
            h_ino = exec_env_info["host_netns_inode"]
            c_ino = exec_env_info["child_netns_inode"]
            c_if = exec_env_info["child_interfaces"]
            exec_env_info["netns_verified"] = bool(
                h_ino and c_ino and c_ino != h_ino and c_ino.startswith("net:[") and c_if.strip() == "lo"
            )
        except Exception:
            pass
        finally:
            try: netns_meta_path.unlink()
            except OSError: pass

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    _oam_entity_types: list[str] = []
    if tool_name == "amass" and opts.get("_tmp_amass_oam_dir"):
        _am_dir_p = Path(str(opts.pop("_tmp_amass_oam_dir")))
        try:
            if _am_dir_p.is_dir():
                _adb = _am_dir_p / "asset.db"
                if _adb.is_file() and opts.get("oam_self_test"):
                    import sqlite3 as _sq3
                    _c_oam = _sq3.connect(f"file:{_adb}?mode=ro", uri=True)
                    try:
                        _oam_entity_types = [r[0] for r in _c_oam.execute("SELECT name FROM entity_type_lu ORDER BY name").fetchall()]
                    finally:
                        _c_oam.close()
                elif not opts.get("oam_self_test"):
                    _, _root_d_am, _ = normalize_host(target)
                    _extra_lines: list[str] = []
                    _subs_cmds = [[exe, "subs", "-names", "-ip", "-nocolor", "-d", _root_d_am]]
                    if _adb.is_file():
                        _subs_cmds.append([exe, "subs", "-names", "-ip", "-nocolor", "-dir", str(_am_dir_p), "-d", _root_d_am])
                    for _scmd in _subs_cmds:
                        _subs_p = subprocess.run(
                            _scmd,
                            capture_output=True, text=True, timeout=min(10, max(3, timeout // 2)),
                            env=eff_env, stdin=subprocess.DEVNULL,
                        )
                        if (_subs_p.stdout or "").strip():
                            _extra_lines.append(_subs_p.stdout.strip())
                    # Also parse Amass v5 session-*.log JSONL relationship events
                    for _slog in sorted(_am_dir_p.glob("session-*.log")):
                        try:
                            for _sl in _slog.read_text(encoding="utf-8", errors="ignore").splitlines():
                                _sl = _sl.strip()
                                if not _sl.startswith("{"):
                                    continue
                                _ev = json.loads(_sl)
                                for _cand in (str(_ev.get("from") or ""), str(_ev.get("to") or "")):
                                    _c = _cand.strip().lower().rstrip(".")
                                    if _c and (_c == _root_d_am or _c.endswith("." + _root_d_am)):
                                        _extra_lines.append(_c)
                        except Exception:
                            continue
                    if _extra_lines:
                        stdout = (stdout + "\n" + "\n".join(_extra_lines)).strip()
        except Exception:
            pass
        finally:
            shutil.rmtree(_am_dir_p, ignore_errors=True)
    parsed = _parse_tool_output(tool_name, target, stdout, stderr)
    if tool_name == "amass" and opts.get("oam_self_test"):
        parsed["oam_entity_types"] = _oam_entity_types
    parsed["execution_env"] = exec_env_info
    eff_scope_reason = scope_reason
    if exec_env_info["netns_verified"]:
        eff_scope_reason = f"{scope_reason}|netns_verified:{exec_env_info['child_netns_inode']}(lo_only)"
        cmd_str = f"[unshare -Urn {exec_env_info['child_netns_inode']}] {cmd_str}"
    elif exec_env_info["netns_enforced"]:
        eff_scope_reason = f"{scope_reason}|netns_enforced_unverified"

    # Strictly distinguish tool execution failure / empty output / parse failure from success!
    if proc.returncode != 0:
        exec_status = "failed"
    elif parsed.get("parse_error"):
        exec_status = "parse_error"
    elif not stdout.strip() and tool_name not in ("gitleaks", "jsluice"):
        exec_status = "empty_output"
    else:
        exec_status = "success"

    res_rec = _finish(
        status=exec_status,
        exit_code=proc.returncode,
        command=cmd_str,
        scope_verified=True,
        scope_reason=eff_scope_reason,
        stdout=stdout,
        stderr=stderr,
        parsed=parsed,
    )
    if param_opt is not None:
        res_rec["parameter_optimization"] = param_opt
    if rate_limiter is not None and hasattr(rate_limiter, "observe_response"):
        _st_code = int(parsed.get("status_code") or 0)
        res_rec["rate_limit_state"] = rate_limiter.observe_response(
            target,
            status_code=_st_code,
            headers=parsed.get("headers") if isinstance(parsed.get("headers"), dict) else None,
            body=stdout[:4000],
            stderr=stderr[:2000],
            latency_ms=float(res_rec.get("duration_ms") or 0.0),
        )
    if exec_status == "success":
        if use_cache and run_id:
            GLOBAL_RUN_TOOL_CACHE.put(run_id=run_id, cache_key=dedup_key, record=res_rec)
        return res_rec
    return _try_fallback(res_rec)


# ==============================================================================
# 5. FINDING-DRIVEN DEEP INVESTIGATION PLANNER & MULTI-STAGE ORCHESTRATOR
# ==============================================================================

def plan_finding_investigation(
    finding: dict[str, Any],
    *,
    inventory: dict[str, Any] | None = None,
    technologies: list[str] | None = None,
    allow_intrusive: bool = False,
    depth: int = 1,
) -> dict[str, Any]:
    """
    Analyze a discovered finding/candidate and dynamically plan deeper multi-tool
    investigation tasks: hypotheses, complementary installed Kali tools, additional
    methodologies, STRIX skills, and related endpoints/components to inspect.
    """
    inv = inventory or discover_kali_tools()
    fid = str(finding.get("id") or new_id("FND"))
    title = str(finding.get("title") or "Security Candidate")
    target = str(finding.get("affected_url") or finding.get("target") or "")
    endpoint = str(finding.get("endpoint") or "/")
    param = str(finding.get("parameter") or "")
    evidence = str(finding.get("evidence") or finding.get("description") or "")
    cwe = str(finding.get("cwe") or "").upper()
    blob = f"{title} {cwe} {endpoint} {param} {evidence}".lower()

    host, root, base_url = normalize_host(target) if target else ("", "", "")
    is_local = bool(target and not target.startswith(("http://", "https://")) and Path(target).exists())

    hypotheses: list[str] = []
    related_endpoints: list[str] = []
    followup_specs: list[dict[str, Any]] = []

    # 1. JS bundle / Source map / SPA exposure -> extract hidden APIs, secrets, configs
    if any(k in blob for k in (".js", "javascript", "sourcemap", "source map", "bundle", "webpack", "cwe-540")):
        hypotheses.append("Client-side JS bundles or source maps may reference undocumented internal API routes, debug endpoints, admin paths, or hardcoded client secrets.")
        related_endpoints.extend(["/api/v1/config", "/api/v1/internal/config", "/swagger.json", "/openapi.json", "/.well-known/openid-configuration"])
        sel = select_tools_for_task(task="javascript bundle secret and hidden API route extraction", methodology_id="javascript_intelligence", technologies=technologies, endpoint=endpoint, prior_findings=[finding], allow_intrusive=allow_intrusive, inventory=inv)
        followup_specs.append({
            "title": f"Deep JS Route & Secret Extraction from {endpoint}",
            "hypothesis": hypotheses[-1],
            "methodology_id": "hidden_api_discovery",
            "assigned_specialist_id": "AG-05",
            "agent": "Frontend-JS-Team-Lead",
            "selected_tools": sel["complementary_chain"][:4],
            "action_kind": "js_deep_extract",
            "related_endpoints": related_endpoints[:4],
        })

    # 2. API / OpenAPI / GraphQL / Internal Endpoint -> inspect sibling routes, CORS, error disclosure, params
    if any(k in blob for k in ("/api", "graphql", "openapi", "swagger", "json", "endpoint", "parameter", "idor", "bola", "bfla", "mass assignment")):
        hypotheses.append("Discovered API route may share middleware, missing auth checks, verbose debug/error responses, or permissive CORS across sibling API paths.")
        ep_prefix = "/".join(endpoint.strip("/").split("/")[:2])
        sibs = [f"/{ep_prefix}/config", f"/{ep_prefix}/debug", f"/{ep_prefix}/health", f"/{ep_prefix}/users", "/openapi.json"] if ep_prefix else ["/api/v1/config", "/openapi.json"]
        related_endpoints.extend(sibs)
        sel = select_tools_for_task(task="API security posture, hidden parameters, sibling routes and error disclosure", methodology_id="api_security", technologies=technologies, endpoint=endpoint, prior_findings=[finding], allow_intrusive=allow_intrusive, inventory=inv)
        followup_specs.append({
            "title": f"API Sibling Route, Header & Parameter Investigation around {endpoint}",
            "hypothesis": hypotheses[-1],
            "methodology_id": "api_security",
            "assigned_specialist_id": "AG-06",
            "agent": "API-Team-Lead",
            "selected_tools": sel["complementary_chain"][:4],
            "action_kind": "api_sibling_inspect",
            "related_endpoints": sibs[:5],
        })

    # 3. CORS / Headers / Cookies / Auth / Session -> inspect auth endpoints, cookie scope & CORS reflection
    if any(k in blob for k in ("cors", "cookie", "httponly", "samesite", "header", "csp", "session", "auth", "jwt", "oauth", "cwe-942", "cwe-1004", "cwe-614")):
        hypotheses.append("Weak header, CORS, or cookie controls on one endpoint often indicate broader session/token boundary weaknesses across login, profile, and API endpoints.")
        sibs = ["/login", "/auth/login", "/api/v1/profile", "/api/v1/session", "/.well-known/openid-configuration"]
        related_endpoints.extend(sibs)
        sel = select_tools_for_task(task="authentication, cookie security, CORS origin reflection and session posture", methodology_id="session_security", technologies=technologies, endpoint=endpoint, prior_findings=[finding], allow_intrusive=allow_intrusive, inventory=inv)
        followup_specs.append({
            "title": f"Auth, Session Cookie & CORS Boundary Deep Check ({host or endpoint})",
            "hypothesis": hypotheses[-1],
            "methodology_id": "cors_analysis" if "cors" in blob else "session_security",
            "assigned_specialist_id": "AG-07",
            "agent": "Auth-Session-Team-Lead",
            "selected_tools": sel["complementary_chain"][:4],
            "action_kind": "posture_auth_inspect",
            "related_endpoints": sibs[:4],
        })

    # 4. Info Disclosure / Debug / Config / Error -> inspect adjacent debug/config/manifest endpoints + crawl
    if any(k in blob for k in ("debug", "config", "disclosure", "stack trace", "error", "manifest", "cwe-200", "cwe-209")):
        hypotheses.append("Debug or configuration disclosure suggests exposed sibling diagnostic endpoints, build metadata, or unhardened API routes.")
        sibs = ["/debug", "/metrics", "/api/v1/internal/config", "/package.json", "/robots.txt"]
        related_endpoints.extend(sibs)
        sel = select_tools_for_task(task="crawl and inspect adjacent debug, config, and error disclosure endpoints", methodology_id="info_disclosure", technologies=technologies, endpoint=endpoint, prior_findings=[finding], allow_intrusive=allow_intrusive, inventory=inv)
        followup_specs.append({
            "title": f"Adjacent Diagnostic & Configuration Surface Investigation ({endpoint})",
            "hypothesis": hypotheses[-1],
            "methodology_id": "info_disclosure",
            "assigned_specialist_id": "AG-10-C",
            "agent": "Secrets-Exposure-Subagent",
            "selected_tools": sel["complementary_chain"][:4],
            "action_kind": "adjacent_surface_inspect",
            "related_endpoints": sibs[:5],
        })

    # 5. Local source code / secret / dependency / IaC finding -> run complementary static scanners
    if is_local or any(k in blob for k in ("secret", "gitleaks", "trivy", "dependency", "cve-", "lockfile", "dockerfile", "cwe-798")):
        hypotheses.append("A leaked credential or vulnerable dependency often coexists with additional hardcoded secrets, insecure IaC settings, or vulnerable transitive packages.")
        sel = select_tools_for_task(task="local source code secret scanning, dependency SCA, and IaC security audit", methodology_id="dependency_vuln_analysis", technologies=technologies, prior_findings=[finding], is_local_target=True, inventory=inv)
        followup_specs.append({
            "title": f"Complementary Static Secret, Dependency & IaC Investigation ({endpoint})",
            "hypothesis": hypotheses[-1],
            "methodology_id": "dependency_vuln_analysis" if "gitleaks" in blob or "secret" in blob else "secret_scanning",
            "assigned_specialist_id": "AG-10-B",
            "agent": "SupplyChain-Deps-Lockfile-Subagent",
            "selected_tools": sel["complementary_chain"][:4],
            "action_kind": "local_static_complementary",
            "related_endpoints": [target],
        })

    # 6. Universal fallback: always ensure EVERY meaningful finding gets at least 1 complementary tool-driven investigation!
    if not followup_specs:
        hypotheses.append(f"Initial observation '{title}' on '{endpoint}' warrants complementary HTTP differential inspection, crawling, and technology correlation to uncover related weaknesses.")
        sel = select_tools_for_task(task=f"investigate finding {title} on {endpoint}", methodology_id=str(finding.get("methodology_id") or "owasp_top10"), technologies=technologies, endpoint=endpoint, prior_findings=[finding], allow_intrusive=allow_intrusive, is_local_target=is_local, inventory=inv)
        followup_specs.append({
            "title": f"Complementary Multi-Tool Investigation for {title[:60]}",
            "hypothesis": hypotheses[-1],
            "methodology_id": str(finding.get("methodology_id") or "owasp_top10"),
            "assigned_specialist_id": "AG-12",
            "agent": "Verification-Team-Lead",
            "selected_tools": sel["complementary_chain"][:4],
            "action_kind": "general_differential_inspect",
            "related_endpoints": [endpoint, "/robots.txt"],
        })

    # Extract recommended methodologies & skills dynamically
    rec_meths = list(dict.fromkeys(fs["methodology_id"] for fs in followup_specs if fs.get("methodology_id")))
    all_sel_tools = list(dict.fromkeys(t for fs in followup_specs for t in (fs.get("selected_tools") or [])))

    return {
        "parent_finding_id": fid,
        "depth": depth,
        "affected_host": host or target,
        "root_domain": root,
        "endpoint": endpoint,
        "parameter": param,
        "hypotheses": hypotheses,
        "selected_followup_tools": all_sel_tools,
        "recommended_methodologies": rec_meths,
        "related_endpoints": list(dict.fromkeys(related_endpoints))[:10],
        "followup_tasks": followup_specs,
    }


class DynamicInvestigationOrchestrator:
    """
    Bounded, scope-locked, evidence-driven Kali tool orchestrator supporting:
      - Tool-to-tool intelligence chaining (each tool's real parsed output feeds the next)
      - Multi-stage finding-driven deep investigation (findings dynamically select
        complementary installed Kali tools & uncover additional related weaknesses)
      - Hard stopping controls: max_depth, max_followups_per_finding, max_total_executions,
        time_budget_sec, duplicate_suppression, ScopeManifest & EMERGENCY_STOP.
    """

    def __init__(
        self,
        store: AssessmentStateStore,
        manifest: ScopeManifest,
        *,
        run_id: str = "",
        program_obj: Any | None = None,
        allow_intrusive: bool = False,
        max_depth: int | None = None,
        max_followups_per_finding: int | None = None,
        max_total_executions: int = 30,
        time_budget_sec: int | None = None,
        inventory: dict[str, Any] | None = None,
    ) -> None:
        cfg = load_config()
        di = dict(cfg.get("deep_investigation") or {})
        self.store = store
        self.manifest = manifest
        self.run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
        self.program_obj = program_obj
        self.allow_intrusive = bool(allow_intrusive)
        self.max_depth = int(max_depth if max_depth is not None else di.get("max_depth", 3))
        self.max_followups_per_finding = int(max_followups_per_finding if max_followups_per_finding is not None else di.get("max_followups_per_finding", 6))
        self.max_total_executions = int(max_total_executions)
        self.time_budget_sec = int(time_budget_sec if time_budget_sec is not None else di.get("time_budget_sec", 180))
        self.inventory = inventory or discover_kali_tools()
        self._start_t = time.monotonic()
        self._exec_count = 0
        self._seen_finding_keys: set[str] = set()
        self.executions: list[dict[str, Any]] = []
        self.tasks: list[dict[str, Any]] = []
        self.discovered_findings: list[dict[str, Any]] = []
        self.known_technologies: list[str] = []
        self.known_endpoints: list[str] = []
        self.known_js_files: list[str] = []
        self.remaining_opportunities: list[dict[str, Any]] = []

    def _within_budget(self) -> bool:
        if check_emergency_stop(self.store.project_dir):
            return False
        if self._exec_count >= self.max_total_executions:
            return False
        if (time.monotonic() - self._start_t) >= self.time_budget_sec:
            return False
        return True

    def _register_finding(self, f: dict[str, Any], *, parent_id: str = "", depth: int = 0) -> dict[str, Any] | None:
        key = f"{str(f.get('target', '')).lower()}|{str(f.get('endpoint', '')).lower()}|{str(f.get('title', '')).lower()}"
        if key in self._seen_finding_keys:
            return None
        self._seen_finding_keys.add(key)
        rec = dict(f)
        rec.setdefault("id", new_id("DYN-FND"))
        rec["parent_finding_id"] = parent_id
        rec["investigation_depth"] = depth
        rec["run_id"] = self.run_id
        self.discovered_findings.append(rec)
        return rec

    def _run_tool(
        self,
        tool_name: str,
        target: str,
        *,
        agent: str,
        methodology_id: str,
        options: dict[str, Any] | None = None,
        parent_finding_id: str = "",
        depth: int = 0,
    ) -> dict[str, Any]:
        if not self._within_budget():
            return {"execution_status": "budget_reached", "parsed": {}, "findings_produced": []}
        res = execute_kali_tool(
            self.store,
            self.manifest,
            tool_name,
            target,
            run_id=self.run_id,
            agent=agent,
            methodology_id=methodology_id,
            options=options,
            program_obj=self.program_obj,
            allow_intrusive=self.allow_intrusive,
            parent_finding_id=parent_finding_id,
            depth=depth,
            suppress_duplicates=True,
            inventory=self.inventory,
        )
        if res.get("execution_status") not in ("duplicate_suppressed",):
            self._exec_count += 1
            self.executions.append(res)
        p = res.get("parsed") or {}
        for t in (p.get("technologies") or []):
            if t not in self.known_technologies:
                self.known_technologies.append(t)
        for ep in (p.get("endpoints") or []) + (p.get("api_routes") or []):
            if ep not in self.known_endpoints:
                self.known_endpoints.append(ep)
        for js in (p.get("js_files") or []):
            if js not in self.known_js_files:
                self.known_js_files.append(js)
        return res

    def run_tool_to_tool_discovery(self, target: str) -> dict[str, Any]:
        """
        Evidence-driven tool-to-tool workflow on an authorized URL or local directory:
        Each tool's real parsed output dynamically feeds the next relevant installed tool!
        """
        is_local = not target.startswith(("http://", "https://")) and Path(target).exists()
        new_findings: list[dict[str, Any]] = []

        if is_local:
            sel = select_tools_for_task(task="local codebase secret scanning and dependency vulnerability audit", is_local_target=True, inventory=self.inventory)
            for tname in sel["complementary_chain"]:
                if tname not in ("gitleaks", "trivy", "semgrep"):
                    continue
                if not self._within_budget():
                    break
                r = self._run_tool(tname, target, agent="Supply-Chain & SAST Specialist", methodology_id="secret_scanning" if tname == "gitleaks" else "dependency_vuln_analysis", options={"local_path": target}, depth=0)
                for cf in (r.get("parsed") or {}).get("candidate_findings") or []:
                    nf = self._register_finding(cf, depth=0)
                    if nf:
                        new_findings.append(nf)
            return {
                "target": target,
                "mode": "local_static",
                "executions": len(self.executions),
                "findings": new_findings,
            }

        # Remote authorized HTTP/HTTPS target: live probe -> tech -> crawl -> JS extract -> posture
        # Stage 1: httpx-toolkit (or curl fallback) -> confirms live URL & headers
        sel1 = select_tools_for_task(task="live http probing and technology fingerprinting", methodology_id="live_host_discovery", inventory=self.inventory)
        live_urls: list[str] = []
        if "httpx-toolkit" in sel1["complementary_chain"]:
            r1 = self._run_tool("httpx-toolkit", target, agent="Recon & Surface Specialist", methodology_id="live_host_discovery", depth=0)
            live_urls.extend((r1.get("parsed") or {}).get("live_urls") or [])
        r_curl = self._run_tool("curl", target, agent="Recon & Surface Specialist", methodology_id="security_headers", depth=0)
        for cf in (r_curl.get("parsed") or {}).get("candidate_findings") or []:
            nf = self._register_finding(cf, depth=0)
            if nf:
                new_findings.append(nf)
        if not live_urls and r_curl.get("execution_status") == "success":
            live_urls.append(target)

        # Stage 2: Feed live URL into whatweb (tech fingerprinting) + katana (bounded crawl)
        for lu in live_urls[:2]:
            if not self._within_budget():
                break
            sel2 = select_tools_for_task(task="technology detection and web crawling", methodology_id="web_crawling", technologies=self.known_technologies, inventory=self.inventory)
            if "whatweb" in sel2["complementary_chain"]:
                self._run_tool("whatweb", lu, agent="Recon & Surface Specialist", methodology_id="technology_fingerprinting", depth=0)
            if "katana" in sel2["complementary_chain"]:
                self._run_tool("katana", lu, agent="Web Discovery Specialist", methodology_id="web_crawling", options={"crawl_depth": 2}, depth=0)

        # Stage 3: Feed discovered JS files into jsluice (real JS AST URL & secret extraction!)
        for js_u in list(self.known_js_files)[:3]:
            if not self._within_budget():
                break
            r_js_fetch = self._run_tool("curl", js_u, agent="Client-Side JS Specialist", methodology_id="javascript_intelligence", depth=0)
            for cf in (r_js_fetch.get("parsed") or {}).get("candidate_findings") or []:
                nf = self._register_finding(cf, depth=0)
                if nf:
                    new_findings.append(nf)
            # Read archived JS body and pass to real jsluice binary!
            if r_js_fetch.get("evidence_path") and Path(r_js_fetch["evidence_path"]).is_file():
                ev_txt = Path(r_js_fetch["evidence_path"]).read_text(encoding="utf-8", errors="ignore")
                body_part = ev_txt.split("--- STDOUT ---", 1)[-1].split("--- STDERR ---", 1)[0]
                if "\r\n\r\n" in body_part:
                    js_body = body_part.split("\r\n\r\n", 1)[1]
                elif "\n\n" in body_part:
                    js_body = body_part.split("\n\n", 1)[1]
                else:
                    js_body = body_part
                if js_body.strip():
                    for jmode in ("urls", "secrets"):
                        r_jl = self._run_tool("jsluice", js_u, agent="Client-Side JS Specialist", methodology_id="hidden_api_discovery", options={"mode": jmode, "stdin_content": js_body[:80000]}, depth=0)
                        for cf in (r_jl.get("parsed") or {}).get("candidate_findings") or []:
                            nf = self._register_finding(cf, depth=0)
                            if nf:
                                new_findings.append(nf)

        # Stage 4: Feed discovered API/interesting routes into scoped HTTP posture/disclosure inspection
        base_p = urllib.parse.urlparse(target)
        base_origin = f"{base_p.scheme}://{base_p.netloc}"
        for ep in list(self.known_endpoints)[:6]:
            if not self._within_budget():
                break
            if not ep.startswith("/"):
                continue
            if ep == "/" or ep.endswith(".js"):
                continue
            ep_url = base_origin + ep
            r_ep = self._run_tool("curl", ep_url, agent="API & Web Specialist", methodology_id="api_security", depth=0)
            for cf in (r_ep.get("parsed") or {}).get("candidate_findings") or []:
                nf = self._register_finding(cf, depth=0)
                if nf:
                    new_findings.append(nf)

        return {
            "target": target,
            "mode": "web_api_dynamic",
            "technologies": list(self.known_technologies),
            "endpoints": list(self.known_endpoints),
            "js_files": list(self.known_js_files),
            "executions": len(self.executions),
            "findings": new_findings,
        }

    def investigate_findings_dynamically(self, initial_findings: list[dict[str, Any]]) -> dict[str, Any]:
        """
        Multi-stage finding-driven deep investigation loop:
        Each finding triggers hypothesis generation, dynamic Kali tool selection,
        real scoped follow-up execution, and new finding discovery across depth 1..max_depth.
        """
        queue: list[tuple[dict[str, Any], int]] = []
        for f in initial_findings:
            reg = self._register_finding(f, parent_id=str(f.get("parent_finding_id") or ""), depth=int(f.get("investigation_depth") or 0))
            if reg:
                queue.append((reg, 1))
            else:
                queue.append((dict(f), 1))

        seen_task_keys: set[str] = set()
        followups_by_parent: dict[str, int] = {}

        while queue and self._within_budget():
            cur_finding, depth = queue.pop(0)
            if depth > self.max_depth:
                self.remaining_opportunities.append({
                    "parent_finding_id": cur_finding.get("id", ""),
                    "reason": f"max_depth={self.max_depth} reached",
                    "title": cur_finding.get("title", ""),
                })
                continue

            pfid = str(cur_finding.get("id") or "")
            if followups_by_parent.get(pfid, 0) >= self.max_followups_per_finding:
                continue

            plan = plan_finding_investigation(
                cur_finding,
                inventory=self.inventory,
                technologies=self.known_technologies,
                allow_intrusive=self.allow_intrusive,
                depth=depth,
            )

            target_base = str(cur_finding.get("affected_url") or cur_finding.get("target") or self.manifest.seed_url)
            is_local = not target_base.startswith(("http://", "https://")) and Path(target_base).exists()
            bp = urllib.parse.urlparse(target_base) if not is_local else None
            origin = f"{bp.scheme}://{bp.netloc}" if (bp and bp.scheme and bp.netloc) else target_base

            for spec in plan["followup_tasks"]:
                if not self._within_budget():
                    self.remaining_opportunities.append({
                        "parent_finding_id": pfid,
                        "title": spec["title"],
                        "methodology_id": spec["methodology_id"],
                        "selected_tools": spec["selected_tools"],
                        "reason": "execution_or_time_budget_reached",
                    })
                    continue
                if followups_by_parent.get(pfid, 0) >= self.max_followups_per_finding:
                    break

                tdedup = hashlib.sha256(f"{self.manifest.project_id}|{self.run_id}|{spec['action_kind']}|{origin}|{','.join(spec.get('related_endpoints') or [])}".encode()).hexdigest()[:20]
                if tdedup in seen_task_keys:
                    continue
                seen_task_keys.add(tdedup)
                followups_by_parent[pfid] = followups_by_parent.get(pfid, 0) + 1

                task_rec = self.store.upsert_tool_investigation_task({
                    "task_id": new_id("INV"),
                    "project_id": self.manifest.project_id,
                    "run_id": self.run_id,
                    "parent_finding_id": pfid,
                    "depth": depth,
                    "title": spec["title"],
                    "hypothesis": spec["hypothesis"],
                    "target": origin,
                    "subdomain": plan["affected_host"],
                    "endpoint": cur_finding.get("endpoint", "/"),
                    "parameter": cur_finding.get("parameter", ""),
                    "selected_tools": spec["selected_tools"],
                    "methodology_id": spec["methodology_id"],
                    "agent": spec["agent"],
                    "status": "running",
                    "dedup_key": tdedup,
                })

                newly_found_ids: list[str] = []
                executed_any = False

                if spec["action_kind"] == "local_static_complementary" and is_local:
                    for tname in spec["selected_tools"]:
                        if tname not in ("gitleaks", "trivy", "semgrep"):
                            continue
                        r = self._run_tool(tname, target_base, agent=spec["agent"], methodology_id=spec["methodology_id"], options={"local_path": target_base}, parent_finding_id=pfid, depth=depth)
                        if r.get("execution_status") not in ("duplicate_suppressed", "budget_reached"):
                            executed_any = True
                        for cf in (r.get("parsed") or {}).get("candidate_findings") or []:
                            nf = self._register_finding(cf, parent_id=pfid, depth=depth)
                            if nf:
                                newly_found_ids.append(nf["id"])
                                if depth < self.max_depth:
                                    queue.append((nf, depth + 1))
                elif not is_local:
                    # Execute real complementary follow-up tools on related endpoints + discovered JS/routes
                    targets_to_check: list[str] = []
                    for ep in (spec.get("related_endpoints") or []) + list(self.known_endpoints)[:4]:
                        if ep.startswith(("http://", "https://")):
                            targets_to_check.append(ep)
                        elif ep.startswith("/"):
                            targets_to_check.append(origin + ep)
                    targets_to_check = list(dict.fromkeys(targets_to_check))[:5]

                    for tgt_u in targets_to_check:
                        if not self._within_budget():
                            break
                        opts_c = {"headers": {"Origin": "https://untrusted-audit-check.invalid"}} if spec["action_kind"] == "posture_auth_inspect" else {}
                        r = self._run_tool("curl", tgt_u, agent=spec["agent"], methodology_id=spec["methodology_id"], options=opts_c, parent_finding_id=pfid, depth=depth)
                        if r.get("execution_status") not in ("duplicate_suppressed", "budget_reached"):
                            executed_any = True
                        p = r.get("parsed") or {}
                        for cf in (p.get("candidate_findings") or []):
                            nf = self._register_finding(cf, parent_id=pfid, depth=depth)
                            if nf:
                                newly_found_ids.append(nf["id"])
                                if depth < self.max_depth:
                                    queue.append((nf, depth + 1))
                        # If follow-up discovered new JS files, run jsluice on them!
                        for njs in (p.get("js_files") or [])[:2]:
                            r_j = self._run_tool("curl", njs, agent=spec["agent"], methodology_id="javascript_intelligence", parent_finding_id=pfid, depth=depth)
                            if r_j.get("evidence_path") and Path(r_j["evidence_path"]).is_file():
                                ev_t = Path(r_j["evidence_path"]).read_text(encoding="utf-8", errors="ignore")
                                b_part = ev_t.split("--- STDOUT ---", 1)[-1].split("--- STDERR ---", 1)[0]
                                js_b = b_part.split("\n\n", 1)[1] if "\n\n" in b_part else b_part
                                if js_b.strip():
                                    r_jl = self._run_tool("jsluice", njs, agent=spec["agent"], methodology_id="hidden_api_discovery", options={"mode": "urls", "stdin_content": js_b[:60000]}, parent_finding_id=pfid, depth=depth)
                                    for aep in ((r_jl.get("parsed") or {}).get("api_routes") or [])[:3]:
                                        a_url = origin + aep
                                        r_a = self._run_tool("curl", a_url, agent=spec["agent"], methodology_id="api_security", parent_finding_id=pfid, depth=depth)
                                        for cf2 in ((r_a.get("parsed") or {}).get("candidate_findings") or []):
                                            nf2 = self._register_finding(cf2, parent_id=pfid, depth=depth)
                                            if nf2:
                                                newly_found_ids.append(nf2["id"])
                                                if depth < self.max_depth:
                                                    queue.append((nf2, depth + 1))

                task_rec["status"] = "completed" if executed_any else "dedup_or_queued_for_native"
                task_rec["outcome"] = (
                    f"Executed follow-up investigation with {', '.join(spec['selected_tools'])}; discovered {len(newly_found_ids)} new candidate(s)."
                    if executed_any
                    else f"Follow-up planned for native strix.real ({', '.join(spec['selected_tools'])})."
                )
                task_rec["findings_discovered"] = newly_found_ids
                task_rec["completed_at"] = utc_now()
                self.store.upsert_tool_investigation_task(task_rec)
                self.tasks.append(task_rec)

        return self.build_snapshot(persist=True)

    def build_snapshot(self, *, persist: bool = True) -> dict[str, Any]:
        all_execs = self.store.get_dynamic_tool_executions(project_id=self.manifest.project_id, limit=250)
        all_tasks = self.store.get_tool_investigation_tasks(project_id=self.manifest.project_id, limit=250)
        snap = {
            "generated_at": utc_now(),
            "project_id": self.manifest.project_id,
            "run_id": self.run_id,
            "engine_authority": "native_strix ($STRIX_CTF_HOME/bin/strix.real)",
            "inventory_summary": self.inventory.get("summary") or {},
            "by_category": self.inventory.get("by_category") or {},
            "metrics": {
                "total_executions": len(all_execs),
                "completed_executions": sum(1 for e in all_execs if e.get("execution_status") == "success"),
                "failed_executions": sum(1 for e in all_execs if e.get("execution_status") in ("failed", "timeout", "parse_error", "empty_output")),
                "blocked_executions": sum(1 for e in all_execs if str(e.get("execution_status") or "").startswith("blocked_")),
                "running_executions": sum(1 for e in all_execs if e.get("execution_status") == "running"),
                "investigation_tasks_total": len(all_tasks),
                "investigation_tasks_completed": sum(1 for t in all_tasks if t.get("status") == "completed"),
                "findings_discovered_total": len(self.discovered_findings),
                "new_followup_findings": sum(1 for f in self.discovered_findings if int(f.get("investigation_depth") or 0) > 0),
                "max_depth_reached": max((int(t.get("depth") or 0) for t in all_tasks), default=0),
                "remaining_opportunities": len(self.remaining_opportunities),
            },
            "agent_tool_assignments": _build_agent_tool_assignments(all_execs),
            "followup_tools_selected": sorted({tool for t in all_tasks for tool in (t.get("selected_tools") or [])}),
            "executions": all_execs[:120],
            "investigation_tasks": all_tasks[:120],
            "discovered_findings": self.discovered_findings[:100],
            "remaining_opportunities": self.remaining_opportunities[:40],
        }
        if persist:
            if self.run_id and hasattr(self.store, "save_run_dataset"):
                self.store.save_run_dataset(self.run_id, "dynamic_tool_intelligence", snap)
            self.store.save_dataset("dynamic_tool_intelligence", snap)
        return snap


def _build_agent_tool_assignments(execs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_agent: dict[str, dict[str, Any]] = {}
    for e in execs:
        ag = str(e.get("agent") or "native_strix")
        rec = by_agent.setdefault(ag, {"agent": ag, "tools": [], "completed": 0, "failed": 0, "findings": 0})
        tn = str(e.get("tool_name") or "")
        if tn and tn not in rec["tools"]:
            rec["tools"].append(tn)
        st = str(e.get("execution_status") or "")
        if st == "success":
            rec["completed"] += 1
        elif st in ("failed", "timeout", "parse_error", "empty_output"):
            rec["failed"] += 1
        rec["findings"] += len(e.get("findings_produced") or [])
    return sorted(by_agent.values(), key=lambda x: -(x["completed"] + x["failed"]))


def build_kali_tool_brief_section(inventory: dict[str, Any]) -> list[str]:
    """Generate compact, sandbox-accurate tool intelligence & exact `call_mcp` cheat-sheet for native `strix.real`."""
    s = inventory.get("summary") or {}
    sb_by_cat = inventory.get("sandbox_by_category") or {}
    sb_tools_flat = sorted({t for tl in sb_by_cat.values() for t in tl})
    sb_cnt = int(s.get("sandbox_binaries_total") or s.get("sandbox_functional") or len(sb_tools_flat))
    lines = [
        f"## Dynamic Kali Tool Intelligence ({sb_cnt} sandbox tools verified | {s.get('functional', 0)} host tools cataloged)",
        "- **Sandbox Binaries Ready (`exec_command`):** " + (", ".join(f"`{t}`" for t in sb_tools_flat[:24]) or "`curl`, `python3`, `httpx`, `katana`, `nuclei`, `sqlmap`, `ffuf`, `arjun`, `jsluice`, `whatweb`, `gau`, `subfinder`, `nmap`, `trivy`, `gitleaks`") + " (full list in `/workspace/kali_tool_inventory.json`).",
        "- **Mandatory Sandbox Proxy Flags (`--network none` egress bridge):** `curl`/`python3`/`arjun` use `$HTTP_PROXY` automatically; `httpx`/`katana`/`nuclei` use `-proxy \"$HTTP_PROXY\"`; `ffuf` uses `-x \"$HTTP_PROXY\"`; `gau` uses `--proxy \"$HTTP_PROXY\"` (no `-silent`); `whatweb` uses `--proxy \"${HTTP_PROXY#http://}\"` (strip `http://`, no `--max-time`/`--timeout`).",
        "- **On-Demand MCP (`strix-tool-intelligence`) via `call_mcp`:**",
        "  - `strix_select_tools(task=..., methodology_id=..., technologies=[...], endpoint=..., environment=\"sandbox\")` → pick complementary sandbox binaries & proxy flags.",
        "  - `strix_plan_finding_investigation(title=..., target=..., endpoint=..., parameter=..., evidence=...)` → correlate candidate against live KnowledgeGraph & get follow-up hypotheses/tools.",
        "  - `strix_kali_tools_discover(environment=\"sandbox\", category=...)` / `strix_check_missing_tools(methodology_ids=[...])`.",
        "",
    ]
    return lines


_KNOWN_CLI_TOOL_RE = re.compile(
    r"(?:^|[;&|(\s])(?:/[\w./-]+/)?(httpx-toolkit|httpx|whatweb|wafw00f|katana|gospider|hakrawler|jsluice|"
    r"subfinder|amass|assetfinder|dnsx|dig|host|whois|dnsrecon|fierce|nmap|naabu|masscan|"
    r"ffuf|feroxbuster|gobuster|dirsearch|wfuzz|arjun|paramspider|dalfox|sqlmap|nikto|wpscan|"
    r"nuclei|openssl|testssl(?:\.sh)?|sslscan|sslyze|ssh-audit|gitleaks|trufflehog|semgrep|"
    r"trivy|osv-scanner|syft|grype|curl|strix-recon-pipeline|strix-js-intel|strix-posture-audit|"
    r"strix-api-audit|strix-gap-audit)\b",
    re.I,
)
_EXIT_CODE_RE = re.compile(r"Process exited with code\s+(-?\d+)")
_WALL_TIME_RE = re.compile(r"Wall time:\s*([0-9.]+)\s*seconds")


def reconcile_native_tool_executions(
    store: AssessmentStateStore,
    manifest: ScopeManifest,
    native_run_dir: str | Path,
    *,
    run_id: str = "",
) -> dict[str, Any]:
    """
    Reconcile REAL native `strix.real` MCP (`call_mcp`) and Kali CLI (`exec_command`) invocations
    from `strix_runs/<run>/.state/agents.db` directly into SQLite `dynamic_tool_executions`,
    `tool_investigation_tasks`, and SHA-256 `evidence_records` so the Control Center displays
    the EXACT same verified execution history as native artifacts (zero fabrication!).
    """
    import sqlite3 as _sq

    rdir = Path(native_run_dir).expanduser()
    adb = rdir / ".state" / "agents.db"
    if not adb.is_file() or adb.stat().st_size < 4096:
        return {"reconciled": False, "reason": "missing_native_agents_db", "mcp_calls": [], "cli_executions": [], "followup_tasks": []}

    eff_run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
    agent_names: dict[str, str] = {}
    aj = rdir / ".state" / "agents.json"
    if aj.is_file():
        try:
            agent_names = dict((json.loads(aj.read_text(encoding="utf-8", errors="ignore")) or {}).get("names") or {})
        except Exception:
            agent_names = {}

    inv = discover_kali_tools()
    ver_by_tool = {t["name"].lower(): str(t.get("version") or "") for t in (inv.get("tools") or [])}

    conn = None
    try:
        conn = _sq.connect(f"file:{adb}?mode=ro", uri=True, timeout=2.0)
        rows = conn.execute("SELECT id, session_id, message_data, created_at FROM agent_messages ORDER BY id ASC").fetchall()
    except Exception as exc:
        return {"reconciled": False, "reason": str(exc), "mcp_calls": [], "cli_executions": [], "followup_tasks": []}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    calls_by_id: dict[str, dict[str, Any]] = {}
    outputs_by_id: dict[str, dict[str, Any]] = {}
    ordered_call_ids: list[str] = []

    for msg_id, sess_id, raw, ts in rows:
        try:
            d = json.loads(raw)
        except Exception:
            continue
        mtype = d.get("type")
        cid = str(d.get("call_id") or "")
        if mtype == "function_call" and cid:
            calls_by_id[cid] = {
                "msg_id": msg_id,
                "session_id": sess_id,
                "agent": str(agent_names.get(sess_id) or sess_id or "native_strix"),
                "name": str(d.get("name") or ""),
                "arguments_raw": str(d.get("arguments") or ""),
                "ts": str(ts or utc_now()),
            }
            ordered_call_ids.append(cid)
        elif mtype == "function_call_output" and cid:
            outputs_by_id[cid] = {
                "output": str(d.get("output") or ""),
                "ts": str(ts or utc_now()),
            }

    mcp_calls: list[dict[str, Any]] = []
    cli_execs: list[dict[str, Any]] = []
    planned_investigations: list[dict[str, Any]] = []

    for idx, cid in enumerate(ordered_call_ids):
        c = calls_by_id[cid]
        o = outputs_by_id.get(cid) or {}
        fn = c["name"]
        raw_out = o.get("output", "")
        try:
            arg_obj = json.loads(c["arguments_raw"]) if c["arguments_raw"].strip().startswith("{") else {}
        except Exception:
            arg_obj = {}

        # 1. Native MCP tool invocation (`call_mcp`)
        if fn == "call_mcp":
            conn_name = str(arg_obj.get("connection") or "")
            inner_tool = str(arg_obj.get("tool") or "")
            inner_args = arg_obj.get("arguments") if isinstance(arg_obj.get("arguments"), dict) else {}
            if not inner_tool:
                continue
            exec_id = f"NMCP-{hashlib.sha256(f'{eff_run_id}|{cid}'.encode()).hexdigest()[:12].upper()}"
            raw_l = raw_out.lstrip()
            is_err = (
                "'isError': True" in raw_out
                or '"isError": true' in raw_out
                or raw_l.startswith(("Error", "Tool call_mcp failed", "Invalid arguments", "Unknown MCP", "No MCP connections", "Tool intelligence error"))
            )
            st = "failed" if is_err else "success"
            ev_id, ev_path, sha = _archive_tool_evidence(
                store,
                project_id=manifest.project_id,
                run_id=eff_run_id,
                tool_name=f"mcp:{conn_name}:{inner_tool}",
                target=str(inner_args.get("target") or manifest.seed_url),
                endpoint=str(inner_args.get("endpoint") or "/"),
                command=f"call_mcp(connection={conn_name}, tool={inner_tool}, arguments={json.dumps(inner_args)[:400]})",
                exit_code=1 if is_err else 0,
                status=st,
                stdout=raw_out,
                stderr="",
            )
            rec = {
                "exec_id": exec_id,
                "project_id": manifest.project_id,
                "run_id": eff_run_id,
                "tool_name": inner_tool,
                "tool_version": f"mcp:{conn_name}",
                "agent": c["agent"],
                "command": redact_sensitive(f"call_mcp({conn_name}/{inner_tool}, {json.dumps(inner_args)[:300]})"),
                "target": str(inner_args.get("target") or manifest.seed_url),
                "scope_verified": True,
                "scope_reason": "native_mcp_intelligence",
                "input_options": inner_args,
                "started_at": c["ts"],
                "completed_at": o.get("ts") or c["ts"],
                "duration_ms": 0.0,
                "exit_code": 1 if is_err else 0,
                "execution_status": st,
                "output_summary": redact_sensitive(raw_out[:600]),
                "stderr_summary": "",
                "evidence_id": ev_id,
                "evidence_path": ev_path,
                "sha256": sha,
                "methodology_id": str(inner_args.get("methodology_id") or ""),
                "findings_produced": [],
                "followup_tasks_generated": [],
                "parent_finding_id": str(inner_args.get("title") or "")[:64] if inner_tool == "strix_plan_finding_investigation" else "",
                "depth": 1 if inner_tool == "strix_plan_finding_investigation" else 0,
                "dedup_key": hashlib.sha256(f"native_mcp|{eff_run_id}|{cid}".encode()).hexdigest()[:24],
            }
            store.record_dynamic_tool_execution(rec)
            mcp_calls.append(rec)

            if inner_tool == "strix_plan_finding_investigation" and not is_err:
                planned_investigations.append({
                    "call_index": idx,
                    "exec_id": exec_id,
                    "agent": c["agent"],
                    "args": inner_args,
                    "raw_out": raw_out,
                    "ts": c["ts"],
                })

        # 2. Native Kali CLI execution (`exec_command` / `shell`)
        elif fn in ("exec_command", "shell"):
            cmd = str(arg_obj.get("cmd") or arg_obj.get("command") or "").strip()
            if not cmd:
                continue
            matched_tools: list[str] = []
            try:
                from nexus.tool_activity_telemetry import extract_cli_tools_from_command as _dyn_extract_cli
                matched_tools = [t for t in _dyn_extract_cli(cmd) if t and t != "shell"]
            except Exception:
                matched_tools = []
            if not matched_tools:
                matched_tools = list(dict.fromkeys(m.group(1).lower() for m in _KNOWN_CLI_TOOL_RE.finditer(cmd)))
            if not matched_tools:
                continue
            primary_tool = matched_tools[0]
            m_rc = _EXIT_CODE_RE.search(raw_out)
            rc = int(m_rc.group(1)) if m_rc else (0 if raw_out.strip() else -1)
            m_wt = _WALL_TIME_RE.search(raw_out)
            dur_ms = round(float(m_wt.group(1)) * 1000.0, 2) if m_wt else 0.0

            urls_in_cmd = _URL_RE.findall(cmd)
            tgt_u = urls_in_cmd[0] if urls_in_cmd else manifest.seed_url
            sc_ok, sc_rsn = is_in_scope(tgt_u, manifest)
            out_body = raw_out.split("Output:\n", 1)[1] if "Output:\n" in raw_out else raw_out
            if rc != 0:
                exec_st = "failed"
            elif not out_body.strip():
                exec_st = "empty_output"
            else:
                exec_st = "success"

            # Detect whether this CLI call occurred AFTER a finding investigation plan (follow-up depth >= 1)
            parent_fid = ""
            depth_val = 0
            for pi in planned_investigations:
                if idx > pi["call_index"]:
                    parent_fid = str(pi["args"].get("title") or pi["exec_id"])[:64]
                    depth_val = 1

            exec_id = f"NCLI-{hashlib.sha256(f'{eff_run_id}|{cid}'.encode()).hexdigest()[:12].upper()}"
            ep_path = urllib.parse.urlparse(tgt_u).path if "://" in tgt_u else "/"
            ev_id, ev_path, sha = _archive_tool_evidence(
                store,
                project_id=manifest.project_id,
                run_id=eff_run_id,
                tool_name=primary_tool,
                target=tgt_u,
                endpoint=ep_path or "/",
                command=redact_sensitive(cmd[:600]),
                exit_code=rc,
                status=exec_st,
                stdout=out_body,
                stderr="",
                finding_id=parent_fid,
            )
            rec = {
                "exec_id": exec_id,
                "project_id": manifest.project_id,
                "run_id": eff_run_id,
                "tool_name": primary_tool,
                "tool_version": ver_by_tool.get(primary_tool, "native_sandbox"),
                "agent": c["agent"],
                "command": redact_sensitive(cmd[:600]),
                "target": tgt_u,
                "scope_verified": bool(sc_ok),
                "scope_reason": sc_rsn,
                "input_options": {"all_tools_in_cmd": matched_tools, "native_call_id": cid},
                "started_at": c["ts"],
                "completed_at": o.get("ts") or c["ts"],
                "duration_ms": dur_ms,
                "exit_code": rc,
                "execution_status": exec_st,
                "output_summary": redact_sensitive(out_body.strip()[:600]),
                "stderr_summary": "",
                "evidence_id": ev_id,
                "evidence_path": ev_path,
                "sha256": sha,
                "methodology_id": "",
                "findings_produced": [],
                "followup_tasks_generated": [],
                "parent_finding_id": parent_fid,
                "depth": depth_val,
                "dedup_key": hashlib.sha256(f"native_cli|{eff_run_id}|{cid}".encode()).hexdigest()[:24],
                "_call_index": idx,
            }
            store.record_dynamic_tool_execution(rec)
            cli_execs.append(rec)

    # 3. Correlate `strix_plan_finding_investigation` calls with real subsequent native CLI follow-ups & native findings
    native_vuln_titles: list[dict[str, str]] = []
    vj = rdir / "vulnerabilities.json"
    if vj.is_file():
        try:
            vdata = json.loads(vj.read_text(encoding="utf-8", errors="ignore"))
            vlist = vdata if isinstance(vdata, list) else (vdata.get("vulnerabilities") or [])
            for v in vlist:
                if isinstance(v, dict):
                    native_vuln_titles.append({
                        "id": str(v.get("id") or ""),
                        "title": str(v.get("title") or ""),
                        "endpoint": str(v.get("endpoint") or ""),
                    })
        except Exception:
            native_vuln_titles = []

    followup_tasks: list[dict[str, Any]] = []
    for pi in planned_investigations:
        subsequent = [ce for ce in cli_execs if ce.get("_call_index", 0) > pi["call_index"]]
        # Extract planned tools from output text if JSON is embedded
        planned_tools: list[str] = []
        try:
            m_js = re.search(r"\"selected_followup_tools\"\s*:\s*(\[[^\]]*\])", pi["raw_out"])
            if m_js:
                planned_tools = json.loads(m_js.group(1))
        except Exception:
            planned_tools = []
        ran_tools = sorted({ce["tool_name"] for ce in subsequent})
        pi_title_l = str(pi["args"].get("title") or "").lower()
        related_findings = [
            f"{v['id']}: {v['title']}" if v["id"] else v["title"]
            for v in native_vuln_titles
            if v["title"] and v["title"].lower() != pi_title_l
        ][:8]
        pi_eid = pi["exec_id"]
        tid = f"NINV-{hashlib.sha256(f'{eff_run_id}|{pi_eid}'.encode()).hexdigest()[:10].upper()}"
        ft = store.upsert_tool_investigation_task({
            "task_id": tid,
            "project_id": manifest.project_id,
            "run_id": eff_run_id,
            "parent_finding_id": str(pi["args"].get("title") or pi["exec_id"])[:80],
            "parent_exec_id": pi["exec_id"],
            "depth": 1,
            "title": f"Native Finding-Driven Investigation: {str(pi['args'].get('title') or 'Candidate')[:80]}",
            "hypothesis": f"Triggered by native agent {pi['agent']} via call_mcp(strix_plan_finding_investigation) on {pi['args'].get('endpoint', '/')}",
            "target": str(pi["args"].get("target") or manifest.seed_url),
            "subdomain": normalize_host(str(pi["args"].get("target") or manifest.seed_url))[0],
            "endpoint": str(pi["args"].get("endpoint") or "/"),
            "parameter": str(pi["args"].get("parameter") or ""),
            "selected_tools": list(dict.fromkeys(planned_tools + ran_tools)),
            "methodology_id": "",
            "agent": pi["agent"],
            "status": "completed" if subsequent else "planned_by_native",
            "outcome": (
                f"Native agents executed {len(subsequent)} subsequent Kali tool call(s) ({', '.join(ran_tools)}) after planning."
                if subsequent
                else "Planned via strix_plan_finding_investigation; no subsequent CLI follow-up recorded."
            ),
            "findings_discovered": related_findings,
            "dedup_key": tid,
            "created_at": pi["ts"],
            "completed_at": subsequent[-1]["completed_at"] if subsequent else "",
        })
        followup_tasks.append(ft)

    return {
        "reconciled": True,
        "native_run_dir": str(rdir),
        "mcp_calls_count": len(mcp_calls),
        "cli_executions_count": len(cli_execs),
        "followup_tasks_count": len(followup_tasks),
        "mcp_calls": mcp_calls,
        "cli_executions": cli_execs,
        "followup_tasks": followup_tasks,
    }


def get_tool_intelligence_dashboard_snapshot(
    store: AssessmentStateStore | None,
    *,
    category: str = "",
    status: str = "",
    q: str = "",
) -> dict[str, Any]:
    """Unified payload for Control Center Dynamic Tool Intelligence view (`/api/tool-intelligence`)."""
    inv = discover_kali_tools()
    missing_info = inspect_missing_dependencies(inventory=inv)
    all_tools = list(inv.get("tools") or [])

    cat_f = category.strip().lower()
    st_f = status.strip().lower()
    q_f = q.strip().lower()
    filtered_tools = []
    for t in all_tools:
        if cat_f and cat_f not in [c.lower() for c in (t.get("categories") or [])]:
            continue
        if st_f and str(t.get("status") or "").lower() != st_f:
            continue
        if q_f:
            hay = " ".join([
                str(t.get("name") or ""),
                str(t.get("version") or ""),
                str(t.get("package") or ""),
                " ".join(t.get("categories") or []),
                " ".join(t.get("capabilities") or []),
                str(t.get("strix_integration") or ""),
            ]).lower()
            if q_f not in hay:
                continue
        filtered_tools.append(t)

    proj_id = ""
    execs: list[dict[str, Any]] = []
    tasks: list[dict[str, Any]] = []
    saved_snap: dict[str, Any] = {}
    if store is not None:
        proj = store.load_project() or {}
        proj_id = str(proj.get("project_id") or "")
        if hasattr(store, "get_dynamic_tool_executions"):
            execs = store.get_dynamic_tool_executions(project_id=proj_id, limit=150)
        if hasattr(store, "get_tool_investigation_tasks"):
            tasks = store.get_tool_investigation_tasks(project_id=proj_id, limit=150)
        saved_snap = store.load_dataset("dynamic_tool_intelligence", {}) or {}
        # Also include native_run_telemetry tools invoked by strix.real
        nat_tel = store.load_dataset("native_run_telemetry", {}) or {}
        nat_tools = nat_tel.get("tools_invoked") or []
    else:
        nat_tools = []

    selected_tools = sorted({e.get("tool_name", "") for e in execs if e.get("tool_name")} | {t for tk in tasks for t in (tk.get("selected_tools") or [])})
    metrics = {
        "installed_tools": inv["summary"]["installed"],
        "functional_tools": inv["summary"]["functional"],
        "missing_tools": inv["summary"]["missing"],
        "integrated_tools": inv["summary"]["integrated"],
        "selected_tools_count": len(selected_tools),
        "running_executions": sum(1 for e in execs if e.get("execution_status") == "running"),
        "completed_executions": sum(1 for e in execs if e.get("execution_status") == "success"),
        "failed_executions": sum(1 for e in execs if e.get("execution_status") in ("failed", "timeout", "parse_error", "empty_output")),
        "blocked_executions": sum(1 for e in execs if str(e.get("execution_status") or "").startswith("blocked_")),
        "findings_discovered": sum(len(e.get("findings_produced") or []) for e in execs),
        "investigation_tasks": len(tasks),
        "followup_tools_count": len({t for tk in tasks for t in (tk.get("selected_tools") or [])}),
        "remaining_opportunities": len(saved_snap.get("remaining_opportunities") or []),
    }

    try:
        from nexus.cli_tool_engine import get_phase49_cli_tool_dashboard_snapshot
        p49_snap = get_phase49_cli_tool_dashboard_snapshot(store)
    except Exception:
        p49_snap = {}

    return {
        "project_id": proj_id,
        "discovered_at": inv.get("discovered_at", ""),
        "summary": inv.get("summary") or {},
        "metrics": metrics,
        "phase49_cli_tool_engine": p49_snap,
        "categories": sorted((inv.get("by_category") or {}).keys()),
        "tools": filtered_tools,
        "missing_dependencies": missing_info.get("missing_tools") or [],
        "selected_tools": selected_tools,
        "native_tools_invoked": nat_tools,
        "agent_tool_assignments": _build_agent_tool_assignments(execs),
        "executions": execs,
        "investigation_tasks": tasks,
        "remaining_opportunities": saved_snap.get("remaining_opportunities") or [],
    }


# ==============================================================================
# PHASE 4.7 GAP-01 — BOUNDED HTTP/API VERIFICATION CLIENT & REVIEWED VARIANTS
# ==============================================================================

from dataclasses import dataclass as _kti_dc, field as _kti_field
import urllib.error as _kti_uerr
import urllib.parse as _kti_uparse
import urllib.request as _kti_ureq

_FORBIDDEN_DESTRUCTIVE_TERMS = (
    "drop table", "rm -rf", "mkfs", "dd if=", "shutdown", "reboot",
    "format c:", ":(){:|:&};:", "ransom", "exfiltrate", "reverse_shell",
    "bash -i", "nc -e", "powershell -enc", "mimikatz", "dump_lsass",
)
_ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@_kti_dc
class ReviewedVerificationVariant:
    """
    Phase 4.7 GAP-01 Section 5.3 — Reviewed, allowlisted bounded verification test spec.
    Imported knowledge, Markdown examples, and shell scripts are reference material only
    and can NEVER enter execution directly; only reviewed structured variants execute.
    """
    test_id: str
    vuln_category: str
    target_component: str
    preconditions: list[str] = _kti_field(default_factory=list)
    required_auth_context: str = "anonymous"  # anonymous | user_a | user_b | admin
    allowed_http_method: str = "GET"
    parameterized_input: dict[str, Any] = _kti_field(default_factory=dict)  # query, headers, json_body, raw_body, probe_token
    expected_observation: str = ""
    benign_control: dict[str, Any] | None = None
    evidence_requirements: list[str] = _kti_field(default_factory=lambda: ["redacted_http_exchange", "sha256_evidence_file"])
    request_budget: int = 3
    timeout_sec: float = 10.0
    cleanup_requirements: dict[str, Any] | None = None  # optional {"method": "DELETE", "path": "...", "auth_context": "..."}
    risk_classification: str = "low_read_only"  # low_read_only | bounded_validation | state_changing_fixture
    provenance: str = "unified_brain_reviewed"
    verification_criteria: str = ""
    reviewed: bool = True
    allow_state_changing: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "test_id": self.test_id,
            "vuln_category": self.vuln_category,
            "target_component": self.target_component,
            "preconditions": list(self.preconditions),
            "required_auth_context": self.required_auth_context,
            "allowed_http_method": self.allowed_http_method.upper(),
            "parameterized_input": dict(self.parameterized_input),
            "expected_observation": self.expected_observation,
            "benign_control": dict(self.benign_control) if isinstance(self.benign_control, dict) else None,
            "evidence_requirements": list(self.evidence_requirements),
            "request_budget": int(self.request_budget),
            "timeout_sec": float(self.timeout_sec),
            "cleanup_requirements": dict(self.cleanup_requirements) if isinstance(self.cleanup_requirements, dict) else None,
            "risk_classification": self.risk_classification,
            "provenance": self.provenance,
            "verification_criteria": self.verification_criteria,
            "reviewed": bool(self.reviewed),
            "allow_state_changing": bool(self.allow_state_changing),
        }


def validate_verification_variant(variant: ReviewedVerificationVariant | dict[str, Any]) -> dict[str, Any]:
    """Fail-closed review gate ensuring no unreviewed, arbitrary-script, or destructive check can execute."""
    d = variant.to_dict() if isinstance(variant, ReviewedVerificationVariant) else dict(variant or {})
    reasons: list[str] = []
    if not str(d.get("test_id") or "").strip():
        reasons.append("missing_test_id")
    if not str(d.get("target_component") or "").strip():
        reasons.append("missing_target_component")
    if not bool(d.get("reviewed", False)):
        reasons.append("variant_not_reviewed")
    if str(d.get("provenance") or "").lower().startswith(("raw_imported_script", "untrusted_shell")):
        reasons.append("raw_imported_script_execution_forbidden")
    meth = str(d.get("allowed_http_method") or "GET").upper()
    if meth not in _ALLOWED_HTTP_METHODS:
        reasons.append(f"disallowed_http_method:{meth}")
    if meth in _STATE_CHANGING_METHODS and not bool(d.get("allow_state_changing", False)):
        reasons.append(f"state_changing_method_requires_explicit_policy:{meth}")
    if int(d.get("request_budget") or 0) <= 0 or int(d.get("request_budget") or 0) > 25:
        reasons.append("request_budget_out_of_bounds_1_to_25")
    if float(d.get("timeout_sec") or 0) <= 0 or float(d.get("timeout_sec") or 0) > 30.0:
        reasons.append("timeout_out_of_bounds_0_to_30s")
    payload_str = json.dumps(d.get("parameterized_input") or {}, sort_keys=True).lower()
    if len(payload_str) > 65536:
        reasons.append("request_payload_exceeds_64kb_limit")
    for bad in _FORBIDDEN_DESTRUCTIVE_TERMS:
        if bad in payload_str:
            reasons.append(f"destructive_pattern_blocked:{bad}")
    return {"valid": len(reasons) == 0, "reasons": reasons}


import http.client as _kti_hclient
import ssl as _kti_ssl


class _StrictScopeNoRedirect(_kti_ureq.HTTPRedirectHandler):
    """Disable urllib auto-redirects so EVERY hop is validated against ScopeManifest."""
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _verify_connected_peer_socket(sock: Any, host: str, allow_private_peer: bool) -> None:
    """Post-connect getpeername() defense-in-depth check closing residual TOCTOU when pre-flight DNS was unpinned."""
    import ipaddress as _kti_ip
    raw_h = str(host or "").strip()
    clean_h = (_kti_uparse.urlsplit(f"//{raw_h}").hostname or raw_h).strip("[]").lower()
    if not clean_h or clean_h == "localhost":
        return
    try:
        _kti_ip.ip_address(clean_h)
        return  # Literal IP already validated by ScopeManifest
    except ValueError:
        pass
    try:
        peer = sock.getpeername()
        peer_str = str(peer[0]).split("%", 1)[0] if isinstance(peer, tuple) and peer else ""
        if not peer_str:
            return
        raw_ip = _kti_ip.ip_address(peer_str)
        addr = getattr(raw_ip, "ipv4_mapped", None) or raw_ip
        if addr.is_link_local:
            sock.close()
            raise OSError(f"post_connect_link_local_blocked:{clean_h}->{addr}")
        if not allow_private_peer and (addr.is_loopback or addr.is_private or addr.is_reserved or addr.is_multicast):
            sock.close()
            raise OSError(f"post_connect_private_peer_blocked:{clean_h}->{addr}")
    except OSError:
        raise
    except Exception:
        return


def _connect_pinned_socket_candidates(pinned_ip: str, fallback_host: str, port: int, timeout: Any, source_address: Any = None) -> Any:
    import socket as _s
    cands = [x.strip() for x in str(pinned_ip or "").split(",") if x.strip()] or [fallback_host]
    last_exc: OSError | None = None
    for cip in cands:
        try:
            return _s.create_connection((cip, port), timeout, source_address)
        except OSError as ce:
            last_exc = ce
    raise (last_exc or OSError("pinned_connect_failed"))


class _PinnedIPHTTPConnection(_kti_hclient.HTTPConnection):
    """Connects TCP socket strictly to pre-validated IP(s), eliminating DNS rebinding TOCTOU with IPv4/IPv6 failover."""
    def __init__(self, host: str, *args: Any, pinned_ip: str = "", allow_private_peer: bool = False, **kwargs: Any) -> None:
        super().__init__(host, *args, **kwargs)
        self._pinned_ip = pinned_ip
        self._allow_private_peer = allow_private_peer

    def connect(self) -> None:
        self.sock = _connect_pinned_socket_candidates(self._pinned_ip, self.host, self.port, self.timeout, self.source_address)
        _verify_connected_peer_socket(self.sock, self.host, self._allow_private_peer)
        if getattr(self, "_tunnel_host", None):
            self._tunnel()


class _PinnedIPHTTPSConnection(_kti_hclient.HTTPSConnection):
    """Connects TCP socket strictly to pre-validated IP(s) while preserving TLS SNI & hostname verification."""
    def __init__(self, host: str, *args: Any, pinned_ip: str = "", allow_private_peer: bool = False, **kwargs: Any) -> None:
        super().__init__(host, *args, **kwargs)
        self._pinned_ip = pinned_ip
        self._allow_private_peer = allow_private_peer

    def connect(self) -> None:
        raw_sock = _connect_pinned_socket_candidates(self._pinned_ip, self.host, self.port, self.timeout, self.source_address)
        _verify_connected_peer_socket(raw_sock, self.host, self._allow_private_peer)
        server_hostname = self._tunnel_host if getattr(self, "_tunnel_host", None) else self.host
        if getattr(self, "_tunnel_host", None):
            self.sock = raw_sock
            self._tunnel()
            raw_sock = self.sock
        ctx = getattr(self, "_context", None) or _kti_ssl.create_default_context()
        self.sock = ctx.wrap_socket(raw_sock, server_hostname=server_hostname)


def _build_pinned_opener(pinned_ip: str, *, allow_private_peer: bool = False) -> _kti_ureq.OpenerDirector:
    class _PinnedHTTPHandler(_kti_ureq.HTTPHandler):
        def http_open(self, req: Any) -> Any:
            return self.do_open(
                lambda host, **kw: _PinnedIPHTTPConnection(host, pinned_ip=pinned_ip, allow_private_peer=allow_private_peer, **kw),
                req,
            )

    class _PinnedHTTPSHandler(_kti_ureq.HTTPSHandler):
        def https_open(self, req: Any) -> Any:
            return self.do_open(
                lambda host, **kw: _PinnedIPHTTPSConnection(host, pinned_ip=pinned_ip, allow_private_peer=allow_private_peer, **kw),
                req,
            )

    return _kti_ureq.build_opener(_PinnedHTTPHandler(), _PinnedHTTPSHandler(), _StrictScopeNoRedirect())


def _origin_tuple_for_url(u: str) -> tuple[str, str, int]:
    sp = _kti_uparse.urlsplit(str(u or ""))
    sch = (sp.scheme or "http").lower()
    hst = (sp.hostname or "").lower()
    prt = sp.port or (443 if sch == "https" else 80)
    return sch, hst, int(prt)


_SENSITIVE_REDIRECT_HEADER_NAMES = frozenset({
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
})


class SafeHttpVerificationClient:
    """
    Phase 4.7 GAP-01 — Scope-enforced, bounded HTTP/API verification client.
    Supports GET/HEAD/OPTIONS/POST/PUT/PATCH/DELETE with per-hop redirect scope validation,
    isolated AuthSessionManager headers, request/response size bounds, rate limits, budgets,
    credential redaction, deterministic cleanup, and SHA-256 evidence archiving.
    """

    MAX_REQUEST_BYTES = 65536
    MAX_RESPONSE_BYTES = 524288
    MAX_REDIRECT_HOPS = 5

    def __init__(
        self,
        store: AssessmentStateStore,
        manifest: ScopeManifest,
        *,
        run_id: str = "",
        auth_sessions: dict[str, dict[str, str]] | None = None,
        max_requests: int = 25,
        min_interval_sec: float = 0.0,
    ):
        self.store = store
        self.manifest = manifest
        self.run_id = run_id
        self.auth_sessions: dict[str, dict[str, str]] = {
            str(k): dict(v) for k, v in (auth_sessions or {}).items() if isinstance(v, dict)
        }
        self.max_requests = max(1, int(max_requests))
        self.min_interval_sec = max(0.0, float(min_interval_sec))
        self.requests_sent = 0
        self._last_req_ts = 0.0

    def _resolve_auth_headers(self, auth_context_ref: str) -> dict[str, str]:
        ref = str(auth_context_ref or "anonymous").strip()
        if ref in ("", "anonymous", "unauthenticated", "none"):
            return {}
        if ref in self.auth_sessions:
            return dict(self.auth_sessions[ref])
        return {}

    def _build_url(self, path_or_url: str, query: dict[str, Any] | None = None) -> str:
        raw = str(path_or_url or "/").strip()
        if raw.startswith(("http://", "https://")):
            url = raw
        else:
            url = f"{self.manifest.seed_url.rstrip('/')}/{raw.lstrip('/')}"
        if query:
            parsed = _kti_uparse.urlsplit(url)
            q_pairs = _kti_uparse.parse_qsl(parsed.query, keep_blank_values=True)
            for qk, qv in query.items():
                q_pairs.append((str(qk), str(qv)))
            url = _kti_uparse.urlunsplit((
                parsed.scheme, parsed.netloc, parsed.path,
                _kti_uparse.urlencode(q_pairs), "",
            ))
        return url

    def send_request(
        self,
        *,
        method: str = "GET",
        path_or_url: str = "/",
        query: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        raw_body: str | bytes | None = None,
        auth_context_ref: str = "anonymous",
        timeout_sec: float = 10.0,
        follow_redirects: bool = True,
        role: str = "probe",
        agent: str = "UnifiedBrain:HttpVerifier",
        methodology_id: str = "",
        probe_token: str = "",
        security_property: str = "",
        allow_state_changing: bool = False,
    ) -> dict[str, Any]:
        from nexus.vulnerability_intelligence import HttpResponseAnalyzer, HttpResponseRecord, _sanitize_headers

        eff_method = str(method or "GET").upper()
        exec_id = new_id("TEX")
        started_at = utc_now()

        if check_emergency_stop(self.store.project_dir):
            return {"ok": False, "exec_id": exec_id, "blocked": True, "canonical_outcome": "OUT_OF_SCOPE", "reason": "emergency_stop_active"}
        if eff_method not in _ALLOWED_HTTP_METHODS:
            return {"ok": False, "exec_id": exec_id, "blocked": True, "canonical_outcome": "PREREQUISITE_MISSING", "reason": f"disallowed_method:{eff_method}"}
        if eff_method in _STATE_CHANGING_METHODS and not allow_state_changing:
            return {"ok": False, "exec_id": exec_id, "blocked": True, "canonical_outcome": "PREREQUISITE_MISSING", "reason": f"state_changing_not_authorized:{eff_method}"}
        if self.requests_sent >= self.max_requests:
            return {"ok": False, "exec_id": exec_id, "blocked": True, "canonical_outcome": "RATE_LIMITED", "reason": f"request_budget_exhausted:{self.requests_sent}/{self.max_requests}"}

        target_url = self._build_url(path_or_url, query=query)
        ok_sc, sc_why = is_in_scope(target_url, self.manifest)
        if not ok_sc:
            return {"ok": False, "exec_id": exec_id, "blocked": True, "canonical_outcome": "OUT_OF_SCOPE", "reason": f"scope_blocked:{sc_why}", "sanitized_url": redact_sensitive(target_url)}

        def _resolve_and_validate_dns_url(url_to_check: str) -> tuple[bool, str, str]:
            _h = (_kti_uparse.urlsplit(url_to_check).hostname or "").strip().lower()
            if not _h:
                return True, "", ""
            import ipaddress as _kti_ip
            import socket as _kti_sock
            _clean_h = _h.strip("[]")
            try:
                _lit_ip = _kti_ip.ip_address(_clean_h)
                return True, "", str(_lit_ip)  # Explicit IP literal already passed ScopeManifest check
            except ValueError:
                pass
            if _clean_h == "localhost":
                return True, "", "127.0.0.1"
            _is_lab_mode = getattr(self.manifest, "authorization_mode", "operator") == "lab"
            _auth_subs = {str(x).strip().lower().split(":", 1)[0] for x in (getattr(self.manifest, "authorized_subdomains", None) or [])}
            _prim_dom = str(getattr(self.manifest, "primary_domain", "") or "").strip().lower().split(":", 1)[0]
            _allow_local_suffix = (
                _clean_h.endswith((".local", ".localhost", ".internal", ".test", ".example", ".invalid"))
                and ("127.0.0.1" in _auth_subs or "localhost" in _auth_subs or _prim_dom in ("127.0.0.1", "localhost"))
            )
            _v4_ips: list[str] = []
            _v6_ips: list[str] = []
            try:
                _infos = _kti_sock.getaddrinfo(_clean_h, None, type=_kti_sock.SOCK_STREAM)
                for _inf in _infos[:12]:
                    _ip_s = _inf[4][0].split("%", 1)[0]
                    _raw_addr = _kti_ip.ip_address(_ip_s)
                    _addr = getattr(_raw_addr, "ipv4_mapped", None) or _raw_addr
                    # Link-local / cloud IMDS (169.254.0.0/16, fe80::/10) is ALWAYS blocked for non-literal hostnames (even in lab mode!)
                    if _addr.is_link_local:
                        return False, f"dns_rebinding_private_ip_blocked:{_clean_h}->{_addr}", ""
                    if not _is_lab_mode and not _allow_local_suffix:
                        if _addr.is_loopback or _addr.is_private or _addr.is_reserved or _addr.is_multicast:
                            return False, f"dns_rebinding_private_ip_blocked:{_clean_h}->{_addr}", ""
                    if _raw_addr.version == 4:
                        if _ip_s not in _v4_ips:
                            _v4_ips.append(_ip_s)
                    else:
                        if _ip_s not in _v6_ips:
                            _v6_ips.append(_ip_s)
            except OSError:
                return True, "", ""
            return True, "", ",".join(_v4_ips + _v6_ips)

        # DNS rebinding guard + socket-level IP pinning on initial target URL
        ok_dns, dns_why, cur_pinned_ip = _resolve_and_validate_dns_url(target_url)
        if not ok_dns:
            return {
                "ok": False,
                "exec_id": exec_id,
                "blocked": True,
                "canonical_outcome": "OUT_OF_SCOPE",
                "reason": dns_why,
                "sanitized_url": redact_sensitive(target_url),
            }

        body_bytes: bytes | None = None
        req_headers = {"User-Agent": "STRIX-Authorized-Verification/4.7"}
        req_headers.update(self._resolve_auth_headers(auth_context_ref))
        for hk, hv in (headers or {}).items():
            req_headers[str(hk)] = str(hv)
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif raw_body is not None:
            body_bytes = raw_body if isinstance(raw_body, bytes) else str(raw_body).encode("utf-8")
        if body_bytes is not None and len(body_bytes) > self.MAX_REQUEST_BYTES:
            return {"ok": False, "exec_id": exec_id, "blocked": True, "canonical_outcome": "PREREQUISITE_MISSING", "reason": "request_body_exceeds_64kb"}

        initial_origin = _origin_tuple_for_url(target_url)
        hop_headers = dict(req_headers)
        cur_url = target_url
        cur_method = eff_method
        cur_body = body_bytes
        redirect_chain: list[dict[str, Any]] = []
        status_code = 0
        resp_hdrs_raw: dict[str, list[str]] = {}
        resp_body_bytes = b""
        exit_code = 0
        err_msg = ""
        t0 = time.monotonic()

        for hop in range(self.MAX_REDIRECT_HOPS + 1):
            if self.min_interval_sec > 0 and self._last_req_ts > 0:
                wait_s = self.min_interval_sec - (time.monotonic() - self._last_req_ts)
                if wait_s > 0:
                    time.sleep(min(wait_s, 2.0))
            self._last_req_ts = time.monotonic()
            self.requests_sent += 1
            _cur_h = (_kti_uparse.urlsplit(cur_url).hostname or "").strip("[]").lower()
            _cur_subs = {str(x).strip().lower().split(":", 1)[0] for x in (getattr(self.manifest, "authorized_subdomains", None) or [])}
            _cur_prim = str(getattr(self.manifest, "primary_domain", "") or "").strip().lower().split(":", 1)[0]
            _cur_local_sfx = (
                _cur_h.endswith((".local", ".localhost", ".internal", ".test", ".example", ".invalid"))
                and ("127.0.0.1" in _cur_subs or "localhost" in _cur_subs or _cur_prim in ("127.0.0.1", "localhost"))
            )
            _cur_allow_priv = (
                getattr(self.manifest, "authorization_mode", "operator") == "lab"
                or _cur_h in ("localhost", "127.0.0.1", "::1")
                or _cur_local_sfx
            )
            opener = _build_pinned_opener(cur_pinned_ip, allow_private_peer=_cur_allow_priv)
            req = _kti_ureq.Request(cur_url, data=cur_body, headers=hop_headers, method=cur_method)
            try:
                with opener.open(req, timeout=max(1.0, min(float(timeout_sec), 30.0))) as r:
                    status_code = int(r.status)
                    resp_hdrs_raw = {}
                    for hk, hv in r.headers.items():
                        resp_hdrs_raw.setdefault(hk.lower(), []).append(hv)
                    resp_body_bytes = r.read(self.MAX_RESPONSE_BYTES)
            except _kti_uerr.HTTPError as he:
                status_code = int(he.code)
                resp_hdrs_raw = {}
                for hk, hv in (he.headers.items() if he.headers else []):
                    resp_hdrs_raw.setdefault(hk.lower(), []).append(hv)
                try:
                    resp_body_bytes = he.read(self.MAX_RESPONSE_BYTES)
                except Exception:
                    resp_body_bytes = b""
            except Exception as exc:
                exit_code = 7
                err_msg = str(exc)
                break

            if status_code in (301, 302, 303, 307, 308):
                loc = (resp_hdrs_raw.get("location") or [""])[0].strip()
                next_url = _kti_uparse.urljoin(cur_url, loc) if loc else ""
                hop_entry: dict[str, Any] = {"status_code": status_code, "location": redact_sensitive(next_url or loc)}
                redirect_chain.append(hop_entry)
                if not follow_redirects or not next_url or hop >= self.MAX_REDIRECT_HOPS:
                    break
                ok_hop, hop_why = is_in_scope(next_url, self.manifest)
                if not ok_hop:
                    # Strictly block out-of-scope redirect escape!
                    timing_ms = round((time.monotonic() - t0) * 1000.0, 2)
                    return {
                        "ok": False,
                        "exec_id": exec_id,
                        "blocked": True,
                        "redirect_scope_blocked": True,
                        "canonical_outcome": "OUT_OF_SCOPE",
                        "reason": f"redirect_escaped_scope:{hop_why}",
                        "redirect_chain": redirect_chain,
                        "timing_ms": timing_ms,
                    }
                ok_hdns, hdns_why, next_pinned_ip = _resolve_and_validate_dns_url(next_url)
                if not ok_hdns:
                    timing_ms = round((time.monotonic() - t0) * 1000.0, 2)
                    return {
                        "ok": False,
                        "exec_id": exec_id,
                        "blocked": True,
                        "redirect_scope_blocked": True,
                        "canonical_outcome": "OUT_OF_SCOPE",
                        "reason": hdns_why,
                        "redirect_chain": redirect_chain,
                        "timing_ms": timing_ms,
                    }
                next_origin = _origin_tuple_for_url(next_url)
                if next_origin != initial_origin or (initial_origin[0] == "https" and next_origin[0] != "https"):
                    stripped_any = False
                    for _hk in list(hop_headers.keys()):
                        if _hk.lower() in _SENSITIVE_REDIRECT_HEADER_NAMES:
                            hop_headers.pop(_hk, None)
                            stripped_any = True
                    if stripped_any:
                        hop_entry["credentials_stripped_cross_origin"] = True
                cur_url = next_url
                cur_pinned_ip = next_pinned_ip
                if status_code in (301, 302, 303):
                    cur_method = "GET"
                    cur_body = None
                continue
            break

        timing_ms = round((time.monotonic() - t0) * 1000.0, 2)
        completed_at = utc_now()
        clean_hdrs, cookies_meta = _sanitize_headers(resp_hdrs_raw)
        sanitized_body = redact_sensitive(resp_body_bytes.decode("utf-8", errors="ignore"))
        sanitized_req_hdrs, _ = _sanitize_headers(req_headers)
        ev_payload = json.dumps({
            "exec_id": exec_id,
            "role": role,
            "auth_context_ref": auth_context_ref,
            "request": {
                "method": eff_method,
                "url": redact_sensitive(target_url),
                "headers": sanitized_req_hdrs,
                "body_preview": redact_sensitive((body_bytes or b"").decode("utf-8", errors="ignore")[:2048]),
            },
            "response": {
                "status_code": status_code,
                "headers": clean_hdrs,
                "redirect_chain": redirect_chain,
                "cookie_metadata": cookies_meta,
                "timing_ms": timing_ms,
                "response_size": len(resp_body_bytes),
                "body": sanitized_body,
            },
            "error": err_msg,
        }, indent=2)
        ev_dir = self.store.project_dir / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_id = new_id("EV-HTTP")
        ev_path = ev_dir / f"{ev_id}_{exec_id}.json"
        ev_tmp = ev_dir / f".{ev_id}_{exec_id}.{os.getpid()}.tmp"
        with ev_tmp.open("w", encoding="utf-8") as _efh:
            _efh.write(ev_payload)
            _efh.flush()
            os.fsync(_efh.fileno())
        os.replace(ev_tmp, ev_path)
        ev_sha = hashlib.sha256(ev_payload.encode("utf-8")).hexdigest()

        ep_path = _kti_uparse.urlsplit(target_url).path or "/"
        rec = HttpResponseRecord(
            http_method=eff_method,
            sanitized_url=redact_sensitive(target_url),
            status_code=status_code,
            headers=clean_hdrs,
            redirect_chain=redirect_chain,
            timing_ms=timing_ms,
            response_size=len(resp_body_bytes),
            content_type=clean_hdrs.get("content-type", ""),
            sanitized_body=sanitized_body,
            cookie_metadata=cookies_meta,
            auth_context_ref=auth_context_ref,
            exec_id=exec_id,
            role=role,
            exit_code=exit_code,
            evidence_hash=ev_sha,
            evidence_path=str(ev_path),
        )
        analysis = HttpResponseAnalyzer.analyze(
            rec,
            probe_token=probe_token,
            security_property=security_property,
        )
        if err_msg and status_code == 0:
            analysis["canonical_outcome"] = "TARGET_UNAVAILABLE" if "timed out" in err_msg.lower() or "refused" in err_msg.lower() else "EXECUTION_FAILED"
            analysis["outcome_class"] = "network_failure" if analysis["canonical_outcome"] == "TARGET_UNAVAILABLE" else "execution_failure"
            analysis["proves_absence_of_issue"] = False
            analysis["detail"] = f"HTTP transport error: {err_msg}"
            rec.execution_outcome = analysis["canonical_outcome"]

        # Persist tamper-evident evidence & dynamic_tool_execution record
        self.store.record_evidence({
            "evidence_id": ev_id,
            "project_id": self.manifest.project_id,
            "run_id": self.run_id,
            "finding_id": "",
            "phase_id": "P06",
            "target": redact_sensitive(target_url),
            "endpoint": ep_path,
            "http_method": eff_method,
            "tool_used": "SafeHttpVerificationClient",
            "validation_result": f"{analysis['canonical_outcome']} (HTTP {status_code}, {timing_ms}ms)",
            "file_path": str(ev_path),
            "sha256": ev_sha,
            "timestamp": completed_at,
        })
        self.store.record_dynamic_tool_execution({
            "exec_id": exec_id,
            "project_id": self.manifest.project_id,
            "run_id": self.run_id,
            "tool_name": "safe_http_verifier",
            "tool_version": "4.7",
            "agent": agent,
            "command": f"{eff_method} {redact_sensitive(target_url)} [auth={auth_context_ref}]",
            "target": redact_sensitive(target_url),
            "scope_verified": True,
            "scope_reason": sc_why,
            "input_options": {"method": eff_method, "role": role, "auth_context_ref": auth_context_ref},
            "started_at": started_at,
            "completed_at": completed_at,
            "duration_ms": int(timing_ms),
            "exit_code": exit_code,
            "execution_status": "success" if exit_code == 0 else "failed",
            "output_summary": sanitized_body[:600],
            "stderr_summary": err_msg[:400],
            "evidence_id": ev_id,
            "evidence_path": str(ev_path),
            "sha256": ev_sha,
            "methodology_id": methodology_id,
            "findings_produced": [],
            "followup_tasks_generated": [],
            "parent_finding_id": "",
            "depth": 1,
            "dedup_key": f"http:{eff_method}:{target_url}:{auth_context_ref}:{role}:{exec_id}",
            "parsed": rec.to_dict(body_preview_len=800),
        })

        return {
            "ok": exit_code == 0,
            "exec_id": exec_id,
            "evidence_id": ev_id,
            "evidence_path": str(ev_path),
            "evidence_sha256": ev_sha,
            "response_record": rec,
            "response_dict": rec.to_dict(),
            "analysis": analysis,
            "canonical_outcome": analysis["canonical_outcome"],
        }

    def execute_variant(
        self,
        variant: ReviewedVerificationVariant | dict[str, Any],
        *,
        agent: str = "UnifiedBrain:HttpVerifier",
        methodology_id: str = "",
    ) -> dict[str, Any]:
        """Execute a reviewed verification variant with optional benign control & deterministic cleanup."""
        v_obj = variant if isinstance(variant, ReviewedVerificationVariant) else ReviewedVerificationVariant(**{
            k: v for k, v in (variant or {}).items()
            if k in ReviewedVerificationVariant.__dataclass_fields__
        })
        chk = validate_verification_variant(v_obj)
        if not chk["valid"]:
            return {
                "ok": False,
                "blocked": True,
                "test_id": v_obj.test_id,
                "canonical_outcome": "PREREQUISITE_MISSING",
                "validation_errors": chk["reasons"],
            }

        pin = v_obj.parameterized_input or {}
        cleanup_res = None
        try:
            probe_res = self.send_request(
                method=v_obj.allowed_http_method,
                path_or_url=v_obj.target_component,
                query=pin.get("query") if isinstance(pin.get("query"), dict) else None,
                headers=pin.get("headers") if isinstance(pin.get("headers"), dict) else None,
                json_body=pin.get("json_body"),
                raw_body=pin.get("raw_body"),
                auth_context_ref=v_obj.required_auth_context,
                timeout_sec=v_obj.timeout_sec,
                follow_redirects=bool(pin.get("follow_redirects", True)),
                role="probe",
                agent=agent,
                methodology_id=methodology_id or v_obj.vuln_category,
                probe_token=str(pin.get("probe_token") or ""),
                security_property=v_obj.vuln_category,
                allow_state_changing=v_obj.allow_state_changing,
            )
            ctrl_res = None
            if isinstance(v_obj.benign_control, dict) and not probe_res.get("blocked"):
                bc = v_obj.benign_control
                ctrl_res = self.send_request(
                    method=str(bc.get("method") or v_obj.allowed_http_method),
                    path_or_url=str(bc.get("path_or_url") or v_obj.target_component),
                    query=bc.get("query") if isinstance(bc.get("query"), dict) else None,
                    headers=bc.get("headers") if isinstance(bc.get("headers"), dict) else None,
                    json_body=bc.get("json_body"),
                    raw_body=bc.get("raw_body"),
                    auth_context_ref=str(bc.get("auth_context_ref") or v_obj.required_auth_context),
                    timeout_sec=v_obj.timeout_sec,
                    role="benign_control",
                    agent=agent,
                    methodology_id=methodology_id or v_obj.vuln_category,
                    allow_state_changing=bool(bc.get("allow_state_changing", v_obj.allow_state_changing)),
                )
        finally:
            if isinstance(v_obj.cleanup_requirements, dict) and v_obj.cleanup_requirements.get("path"):
                cl = v_obj.cleanup_requirements
                cleanup_res = self.send_request(
                    method=str(cl.get("method") or "DELETE"),
                    path_or_url=str(cl["path"]),
                    auth_context_ref=str(cl.get("auth_context_ref") or v_obj.required_auth_context),
                    timeout_sec=min(v_obj.timeout_sec, 10.0),
                    role="cleanup",
                    agent=agent,
                    methodology_id="cleanup",
                    allow_state_changing=True,
                )

        return {
            "ok": bool(probe_res.get("ok")),
            "test_id": v_obj.test_id,
            "variant": v_obj.to_dict(),
            "probe_result": probe_res,
            "benign_control_result": ctrl_res,
            "cleanup_result": cleanup_res,
            "canonical_outcome": probe_res.get("canonical_outcome", "INCONCLUSIVE"),
            "auto_confirmed": False,
        }


def get_kali_web_100_snapshot(*, force_refresh: bool = False) -> dict[str, Any]:
    """Return normalized Top 100+ Kali Web catalog validation merged with live discovery status."""
    from nexus.kali_web_100_catalog import validate_kali_web_100_inventory

    web_inv = validate_kali_web_100_inventory(force_refresh=force_refresh)
    disc = discover_kali_tools(force_refresh=force_refresh)
    by_name = {
        str(t.get("name") or ""): t
        for t in (disc.get("tools") or [])
        if isinstance(t, dict)
    }
    web_tools_enriched: list[dict[str, Any]] = []
    for item in web_inv.get("tools") or []:
        tid = str(item.get("tool_id") or "")
        krec = by_name.get(tid) or {}
        merged = dict(item)
        merged["in_kali_tool_signatures"] = tid in KALI_TOOL_SIGNATURES
        merged["strix_integration"] = str(krec.get("strix_integration") or ("native_cli" if item.get("functional") else "not_integrated"))
        merged["kali_version"] = str(krec.get("version") or item.get("version") or "")
        web_tools_enriched.append(merged)
    return {
        "schema_version": "kali-web-100-snapshot-v1",
        "summary": {
            "total_tools": int(web_inv.get("total_tools", 0)),
            "installed_count": int(web_inv.get("installed_count", 0)),
            "functional_count": int(web_inv.get("functional_count", 0)),
            "missing_count": len(web_inv.get("missing_tools") or []),
            "non_functional_count": len(web_inv.get("non_functional_tools") or []),
            "all_in_kali_signatures": all(tid in KALI_TOOL_SIGNATURES for tid in (it.get("tool_id") for it in web_inv.get("tools") or [])),
            "distinct_specialists_mapped": int(web_inv.get("distinct_specialists_mapped", 0)),
            "distinct_methodologies_mapped": int(web_inv.get("distinct_methodologies_mapped", 0)),
            "kali_discovery_summary": dict(disc.get("summary") or {}),
        },
        "missing_tools": list(web_inv.get("missing_tools") or []),
        "non_functional_tools": list(web_inv.get("non_functional_tools") or []),
        "invalid_agent_mappings": list(web_inv.get("invalid_agent_mappings") or []),
        "invalid_methodology_mappings": list(web_inv.get("invalid_methodology_mappings") or []),
        "by_domain": dict(web_inv.get("by_domain") or {}),
        "tools": web_tools_enriched,
    }
