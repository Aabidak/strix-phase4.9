#!/usr/bin/env python3
"""
STRIX Phase 4.9 — Unified CLI Security Tool Integration Engine
(`$STRIX_CTF_HOME/nexus/cli_tool_engine.py`).

Implements:
  - Section 3 & 5: Centralized 81-Tool Schema-Versioned Registry (v4.9.0) with all 23 fields.
  - Section 4: Dedicated Dependency & Compatibility Manager (9 statuses, offline detection,
    ProjectDiscovery httpx vs Python httpx collision resolver, safe non-root user-space installer).
  - Section 6: Specialist Agent Capability Mapping across the 62 real STRIX specialists.
  - Section 7: Unified Structured-Argv Execution Framework (shell=False, isolated env, explicit cwd,
    RLIMIT bounds, process-group cancellation & cleanup, bounded output, secret redaction,
    untrusted output tagging, SHA-256 raw output preservation).
  - Section 8: 5-Mode Engagement Policy & Scope Enforcement (offline_analysis, passive_discovery,
    authorized_low_impact, controlled_lab_validation, restricted_approval_required).
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import os
import re
import resource
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from enterprise.safety import (
    ScopeManifest,
    check_emergency_stop,
    is_in_scope,
    is_passive_reference_service,
    redact_sensitive,
    within_testing_window,
)
from enterprise.state import AssessmentStateStore, new_id, utc_now
from nexus.cli_tool_parsers import (
    REGISTERED_PARSER_NAMES,
    extract_shared_entities_from_bundle,
    parse_and_normalize_tool_output,
    strip_ansi,
)
from nexus.specialist_registry import (
    SPECIALIST_REGISTRY_BY_ID,
    UNIFIED_SPECIALIST_TEAMS,
    resolve_specialist_id,
)
from nexus.tool_registry import ADAPTER_SCHEMAS, _isolated_env, _resolve_tool_binary, run_verified_defensive_tool

REGISTRY_SCHEMA_VERSION = "4.9.0"
STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
USER_BIN_TOOLS_DIR = STRIX_HOME / "bin-tools"
TOOLS_VENV_BIN_DIR = STRIX_HOME / "tools-venv" / "bin"
LOCAL_BIN_DIR = Path.home() / ".local" / "bin"
GO_BIN_DIR = Path.home() / "go" / "bin"

MANIFEST_OUTPUT_PATH = STRIX_HOME / "skill-registry" / "phase49_cli_tool_manifest.json"
RUNTIME_INSPECT_CACHE_PATH = STRIX_HOME / "skill-registry" / "phase49_tool_inspect_cache.json"
DEPENDENCY_REPORT_PATH = STRIX_HOME / "skill-registry" / "phase49_dependency_report.json"
AGENT_MAPPING_REPORT_PATH = STRIX_HOME / "skill-registry" / "phase49_agent_tool_mapping.json"
INSTALL_AUDIT_LOG_PATH = STRIX_HOME / "logs" / "phase49_tool_install_audit.jsonl"

TOOL_STATUSES: tuple[str, ...] = (
    "INSTALLED",
    "MISSING",
    "INCOMPATIBLE",
    "DEPRECATED",
    "INSTALLATION_FAILED",
    "OPTIONAL",
    "REQUIRES_API_KEY",
    "REQUIRES_PRIVILEGE",
    "DISABLED_BY_POLICY",
)

ENGAGEMENT_MODES: tuple[str, ...] = (
    "offline_analysis",
    "passive_discovery",
    "authorized_low_impact",
    "controlled_lab_validation",
    "restricted_approval_required",
)

REQUIRED_23_TOOL_FIELDS: tuple[str, ...] = (
    "tool_id",
    "display_name",
    "category",
    "executable_path",
    "installed_version",
    "supported_os",
    "install_method",
    "official_upstream",
    "input_formats",
    "output_formats",
    "agent_capabilities",
    "required_privileges",
    "network_requirements",
    "auth_requirements",
    "execution_risk",
    "scope_requirements",
    "timeout_sec",
    "resource_requirements",
    "rate_limit_config",
    "output_parser",
    "health_check",
    "cancellation_support",
    "enabled",
)

TOOL_CATEGORIES: dict[str, str] = {
    "Category A": "Subdomain and DNS discovery",
    "Category B": "Asset discovery and fingerprinting",
    "Category C": "URL and endpoint discovery",
    "Category D": "Content discovery and fuzzing",
    "Category E": "Vulnerability assessment",
    "Category F": "API and authentication assessment",
    "Category G": "Repository and secret scanning",
    "Category H": "CVE and source code analysis",
    "Category I": "Data processing and supporting utilities",
}

# ==============================================================================
# SECTION 6: LOGICAL CAPABILITY MATRIX MAPPED TO REAL STRIX AGENT IDS (62 AGENTS)
# ==============================================================================

SECTION6_CAPABILITY_MATRIX: dict[str, dict[str, Any]] = {
    "passive_recon": {
        "label": "Passive recon",
        "primary_tools": ["subfinder", "amass"],
        "secondary_tools": ["assetfinder", "findomain", "chaos"],
        "assigned_agents": ["AG-02", "AG-02-A", "AG-02-E"],
    },
    "dns_analysis": {
        "label": "DNS analysis",
        "primary_tools": ["dnsx", "dnsrecon"],
        "secondary_tools": ["puredns", "alterx"],
        "assigned_agents": ["AG-02-A", "AG-03", "AG-03-C"],
    },
    "http_fingerprinting": {
        "label": "HTTP fingerprinting",
        "primary_tools": ["httpx", "whatweb"],
        "secondary_tools": ["wafw00f"],
        "assigned_agents": ["AG-02", "AG-02-B", "AG-02-C"],
    },
    "network_assessment": {
        "label": "Network assessment",
        "primary_tools": ["nmap"],
        "secondary_tools": ["naabu", "masscan"],
        "assigned_agents": ["AG-03", "AG-03-A"],
    },
    "tls_assessment": {
        "label": "TLS assessment",
        "primary_tools": ["testssl"],
        "secondary_tools": ["nmap"],
        "assigned_agents": ["AG-03", "AG-03-B"],
    },
    "web_crawling": {
        "label": "Web crawling",
        "primary_tools": ["katana"],
        "secondary_tools": ["hakrawler", "gospider"],
        "assigned_agents": ["AG-02", "AG-02-D", "AG-05"],
    },
    "historical_url_analysis": {
        "label": "Historical URL analysis",
        "primary_tools": ["gau", "waybackurls"],
        "secondary_tools": ["urlfinder"],
        "assigned_agents": ["AG-02-E", "AG-02"],
    },
    "javascript_analysis": {
        "label": "JavaScript analysis",
        "primary_tools": ["linkfinder", "xnlinkfinder"],
        "secondary_tools": ["secretfinder"],
        "assigned_agents": ["AG-05", "AG-05-A", "AG-05-C"],
    },
    "parameter_analysis": {
        "label": "Parameter analysis",
        "primary_tools": ["arjun", "paramspider"],
        "secondary_tools": ["unfurl", "qsreplace"],
        "assigned_agents": ["AG-02-D", "AG-04-A", "AG-06-A", "AG-06-C"],
    },
    "content_discovery": {
        "label": "Content discovery",
        "primary_tools": ["ffuf", "feroxbuster"],
        "secondary_tools": ["gobuster", "dirsearch", "wfuzz", "seclists"],
        "assigned_agents": ["AG-02-D", "AG-04", "AG-04-B"],
    },
    "api_assessment": {
        "label": "API assessment",
        "primary_tools": ["schemathesis", "curl"],
        "secondary_tools": ["httpie", "kiterunner", "grpcurl", "mitmdump"],
        "assigned_agents": ["AG-06", "AG-06-A", "AG-06-B", "AG-06-C", "AG-06-E", "AG-04-C"],
    },
    "graphql_assessment": {
        "label": "GraphQL assessment",
        "primary_tools": ["graphql_cop", "inql"],
        "secondary_tools": ["curl"],
        "assigned_agents": ["AG-06-D", "AG-06"],
    },
    "jwt_assessment": {
        "label": "JWT assessment",
        "primary_tools": ["jwt_tool"],
        "secondary_tools": ["python3"],
        "assigned_agents": ["AG-07", "AG-07-C", "AG-06-B"],
    },
    "general_vulnerability_assessment": {
        "label": "General vulnerability assessment",
        "primary_tools": ["nuclei"],
        "secondary_tools": ["nikto", "wapiti", "interactsh"],
        "assigned_agents": ["AG-04", "AG-04-E", "AG-11-C"],
    },
    "sql_injection_assessment": {
        "label": "SQL injection assessment",
        "primary_tools": ["sqlmap"],
        "secondary_tools": ["curl", "python3"],
        "assigned_agents": ["AG-11", "AG-11-A"],
    },
    "xss_assessment": {
        "label": "XSS assessment",
        "primary_tools": ["dalfox"],
        "secondary_tools": ["xsstrike"],
        "assigned_agents": ["AG-04-D", "AG-05", "AG-05-B"],
    },
    "template_injection_assessment": {
        "label": "Template injection assessment",
        "primary_tools": ["sstimap", "tinja"],
        "secondary_tools": ["curl", "python3"],
        "assigned_agents": ["AG-11-B", "AG-11"],
    },
    "command_injection_assessment": {
        "label": "Command injection assessment",
        "primary_tools": ["commix"],
        "secondary_tools": ["curl", "python3"],
        "assigned_agents": ["AG-11-B", "AG-11"],
    },
    "http_configuration_assessment": {
        "label": "HTTP configuration assessment",
        "primary_tools": ["corscanner", "crlfuzz"],
        "secondary_tools": ["curl"],
        "assigned_agents": ["AG-04-E", "AG-04"],
    },
    "cms_assessment": {
        "label": "CMS assessment",
        "primary_tools": ["wpscan", "joomscan"],
        "secondary_tools": ["nuclei"],
        "assigned_agents": ["AG-04-E", "AG-04"],
    },
    "cloud_configuration_assessment": {
        "label": "Cloud configuration assessment",
        "primary_tools": ["s3scanner"],
        "secondary_tools": ["trivy"],
        "assigned_agents": ["AG-10", "AG-10-A"],
    },
    "dns_takeover_assessment": {
        "label": "DNS takeover assessment",
        "primary_tools": ["subjack"],
        "secondary_tools": ["dnsx"],
        "assigned_agents": ["AG-02-A"],
    },
    "repository_security": {
        "label": "Repository security",
        "primary_tools": ["gitleaks", "trufflehog"],
        "secondary_tools": ["gitdumper", "githound", "gitxray", "dumpsterdiver"],
        "assigned_agents": ["AG-10", "AG-10-C"],
    },
    "source_code_security": {
        "label": "Source code security",
        "primary_tools": ["semgrep", "bandit"],
        "secondary_tools": ["ripgrep"],
        "assigned_agents": ["AG-10", "AG-10-B"],
    },
    "dependency_security": {
        "label": "Dependency security",
        "primary_tools": ["trivy", "grype"],
        "secondary_tools": ["osv_scanner"],
        "assigned_agents": ["AG-10", "AG-10-B"],
    },
    "cve_intelligence": {
        "label": "CVE intelligence",
        "primary_tools": ["searchsploit", "sploitscan"],
        "secondary_tools": ["jq", "python3"],
        "assigned_agents": ["AG-14", "AG-14-A"],
    },
    "evidence_processing": {
        "label": "Evidence processing",
        "primary_tools": ["jq", "uro", "anew"],
        "secondary_tools": ["python3", "gf", "tmux"],
        "assigned_agents": ["AG-13", "AG-13-A", "AG-13-B", "AG-14-B", "AG-15", "AG-15-A"],
    },
    "independent_verification": {
        "label": "Independent verification",
        "primary_tools": ["curl", "httpie"],
        "secondary_tools": ["python3", "httpx"],
        "assigned_agents": ["AG-12", "AG-12-A", "AG-12-B", "AG-12-C", "AG-07-A", "AG-07-B", "AG-08", "AG-08-A", "AG-08-B", "AG-08-C", "AG-09", "AG-09-A", "AG-09-B", "AG-09-C"],
    },
    "reporting": {
        "label": "Reporting",
        "primary_tools": ["python3", "jq"],
        "secondary_tools": ["notify"],
        "assigned_agents": ["AG-01", "AG-16", "AG-16-A", "AG-16-B"],
    },
}


# ==============================================================================
# SECTION 3 & 5: COMPLETE 81-TOOL BLUEPRINT DEFINITIONS
# ==============================================================================

def _spec(
    tool_id: str,
    display_name: str,
    category: str,
    *,
    candidates: list[str],
    install_method: str,
    official_upstream: str,
    input_formats: list[str],
    output_formats: list[str],
    capabilities: list[str],
    execution_risk: str = "low",
    scope_requirements: str = "authorized_domain_or_url",
    network_requirements: str = "outbound_scoped",
    auth_requirements: str = "none",
    required_privileges: str = "unprivileged",
    timeout_sec: int = 90,
    memory_mb: int = 512,
    cpu_cores: int = 1,
    max_rps: int = 10,
    output_parser: str = "plain_text",
    health_args: list[str] | None = None,
    enabled: bool = True,
    is_deprecated: bool = False,
    deprecation_note: str = "",
    maintained_alternatives: list[str] | None = None,
    api_key_env_vars: list[str] | None = None,
    optional_tool: bool = False,
    policy_disabled: bool = False,
    allowed_modes: list[str] | None = None,
    go_module: str = "",
    pipx_package: str = "",
    apt_package: str = "",
) -> dict[str, Any]:
    if allowed_modes is None:
        if network_requirements == "none":
            allowed_modes = [
                "offline_analysis",
                "passive_discovery",
                "authorized_low_impact",
                "controlled_lab_validation",
                "restricted_approval_required",
            ]
        elif execution_risk == "passive":
            allowed_modes = [
                "passive_discovery",
                "authorized_low_impact",
                "controlled_lab_validation",
                "restricted_approval_required",
            ]
        elif execution_risk == "low":
            allowed_modes = [
                "authorized_low_impact",
                "controlled_lab_validation",
                "restricted_approval_required",
            ]
        elif execution_risk == "medium":
            allowed_modes = [
                "controlled_lab_validation",
                "restricted_approval_required",
            ]
        else:  # high / intrusive
            allowed_modes = [
                "controlled_lab_validation",
                "restricted_approval_required",
            ]

    return {
        "tool_id": tool_id,
        "display_name": display_name,
        "category": f"{category} — {TOOL_CATEGORIES[category]}",
        "category_code": category,
        "executable_path": "",
        "installed_version": "",
        "supported_os": ["linux"],
        "install_method": install_method,
        "official_upstream": official_upstream,
        "input_formats": input_formats,
        "output_formats": output_formats,
        "agent_capabilities": capabilities,
        "required_privileges": required_privileges,
        "network_requirements": network_requirements,
        "auth_requirements": auth_requirements,
        "execution_risk": execution_risk,
        "scope_requirements": scope_requirements,
        "timeout_sec": int(timeout_sec),
        "resource_requirements": {"max_memory_mb": int(memory_mb), "cpu_cores": int(cpu_cores), "max_output_kb": 2048},
        "rate_limit_config": {"default_rps": int(max_rps), "respect_scope_budget": True},
        "output_parser": output_parser,
        "health_check": {"method": "cli_flag", "args": list(health_args or ["--version"])},
        "cancellation_support": True,
        "enabled": bool(enabled and not policy_disabled),
        # Extended compatibility & installer metadata
        "candidate_binaries": list(candidates),
        "is_deprecated": bool(is_deprecated),
        "deprecation_note": deprecation_note,
        "maintained_alternatives": list(maintained_alternatives or []),
        "api_key_env_vars": list(api_key_env_vars or []),
        "optional_tool": bool(optional_tool),
        "policy_disabled": bool(policy_disabled),
        "allowed_execution_modes": list(allowed_modes),
        "go_module": go_module,
        "pipx_package": pipx_package,
        "apt_package": apt_package,
    }


RAW_81_TOOL_BLUEPRINTS: list[dict[str, Any]] = [
    # --------------------------------------------------------------------------
    # Category A — Subdomain and DNS discovery (9 tools)
    # --------------------------------------------------------------------------
    _spec(
        "subfinder", "Subfinder", "Category A",
        candidates=["subfinder"], install_method="apt_or_go",
        official_upstream="https://github.com/projectdiscovery/subfinder",
        input_formats=["domain", "domain_list"], output_formats=["jsonl", "plain_text"],
        capabilities=["passive_recon"], execution_risk="passive",
        scope_requirements="authorized_root_domain", network_requirements="passive_osint",
        output_parser="projectdiscovery_jsonl", health_args=["-version"], apt_package="subfinder",
    ),
    _spec(
        "amass", "OWASP Amass", "Category A",
        candidates=["amass"], install_method="apt_or_go",
        official_upstream="https://github.com/owasp-amass/amass",
        input_formats=["domain"], output_formats=["plain_text", "json"],
        capabilities=["passive_recon"], execution_risk="passive",
        scope_requirements="authorized_root_domain", network_requirements="passive_osint",
        timeout_sec=180, memory_mb=1024, output_parser="plain_text", health_args=["-version"], apt_package="amass",
    ),
    _spec(
        "assetfinder", "Assetfinder", "Category A",
        candidates=["assetfinder"], install_method="apt_or_go",
        official_upstream="https://github.com/tomnomnom/assetfinder",
        input_formats=["domain"], output_formats=["plain_text"],
        capabilities=["passive_recon"], execution_risk="passive",
        scope_requirements="authorized_root_domain", network_requirements="passive_osint",
        output_parser="plain_text", health_args=["--help"], apt_package="assetfinder",
        is_deprecated=True, deprecation_note="Upstream repository archived/unmaintained since 2020; functional for passive CT lookups.",
        maintained_alternatives=["subfinder", "amass"],
    ),
    _spec(
        "findomain", "Findomain", "Category A",
        candidates=["findomain"], install_method="apt_or_release_binary",
        official_upstream="https://github.com/Findomain/Findomain",
        input_formats=["domain", "domain_list"], output_formats=["plain_text"],
        capabilities=["passive_recon"], execution_risk="passive",
        scope_requirements="authorized_root_domain", network_requirements="passive_osint",
        output_parser="plain_text", health_args=["--version"], apt_package="findomain",
    ),
    _spec(
        "chaos", "Chaos Client", "Category A",
        candidates=["chaos", "chaos-client"], install_method="go_install",
        official_upstream="https://github.com/projectdiscovery/chaos-client",
        input_formats=["domain"], output_formats=["jsonl", "plain_text"],
        capabilities=["passive_recon"], execution_risk="passive",
        scope_requirements="authorized_root_domain", network_requirements="passive_osint",
        auth_requirements="api_key_required", api_key_env_vars=["PDCP_API_KEY", "CHAOS_KEY"],
        output_parser="projectdiscovery_jsonl", health_args=["-version"],
        go_module="github.com/projectdiscovery/chaos-client/cmd/chaos@latest",
    ),
    _spec(
        "alterx", "AlterX", "Category A",
        candidates=["alterx", __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/alterx")], install_method="go_install",
        official_upstream="https://github.com/projectdiscovery/alterx",
        input_formats=["domain", "subdomain_list"], output_formats=["plain_text"],
        capabilities=["dns_analysis"], execution_risk="passive",
        scope_requirements="authorized_root_domain", network_requirements="none",
        output_parser="plain_text", health_args=["-version"],
        go_module="github.com/projectdiscovery/alterx/cmd/alterx@latest",
    ),
    _spec(
        "dnsx", "DNSx", "Category A",
        candidates=["dnsx"], install_method="apt_or_go",
        official_upstream="https://github.com/projectdiscovery/dnsx",
        input_formats=["hostname", "host_list"], output_formats=["jsonl", "plain_text"],
        capabilities=["dns_analysis", "dns_takeover_assessment"], execution_risk="low",
        scope_requirements="authorized_domain_or_subdomain",
        output_parser="projectdiscovery_jsonl", health_args=["-version"], apt_package="dnsx",
    ),
    _spec(
        "puredns", "PureDNS", "Category A",
        candidates=["puredns", __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/puredns")], install_method="go_install",
        official_upstream="https://github.com/d3mondev/puredns",
        input_formats=["domain", "host_list"], output_formats=["plain_text"],
        capabilities=["dns_analysis"], execution_risk="medium",
        scope_requirements="authorized_domain_or_subdomain",
        output_parser="plain_text", health_args=["--version"],
        go_module="github.com/d3mondev/puredns/v2@latest",
    ),
    _spec(
        "dnsrecon", "DNSRecon", "Category A",
        candidates=["dnsrecon"], install_method="apt",
        official_upstream="https://github.com/darkoperator/dnsrecon",
        input_formats=["domain"], output_formats=["json", "xml", "csv", "plain_text"],
        capabilities=["dns_analysis"], execution_risk="low",
        scope_requirements="authorized_domain_or_subdomain",
        output_parser="json", health_args=["--version"], apt_package="dnsrecon",
    ),

    # --------------------------------------------------------------------------
    # Category B — Asset discovery and fingerprinting (7 tools)
    # --------------------------------------------------------------------------
    _spec(
        "httpx", "httpx (ProjectDiscovery)", "Category B",
        candidates=["/usr/bin/httpx-toolkit", "httpx-toolkit", "httpx"],
        install_method="apt_or_go",
        official_upstream="https://github.com/projectdiscovery/httpx",
        input_formats=["url", "host_list"], output_formats=["jsonl", "plain_text", "csv"],
        capabilities=["http_fingerprinting", "independent_verification"], execution_risk="low",
        scope_requirements="authorized_url_or_host",
        output_parser="projectdiscovery_jsonl", health_args=["-version"], apt_package="httpx-toolkit",
    ),
    _spec(
        "nmap", "Nmap", "Category B",
        candidates=["nmap"], install_method="apt",
        official_upstream="https://nmap.org/",
        input_formats=["ip", "hostname", "cidr"], output_formats=["xml", "plain_text"],
        capabilities=["network_assessment", "tls_assessment"], execution_risk="low",
        scope_requirements="authorized_host_or_ip", timeout_sec=180,
        output_parser="nmap_xml", health_args=["--version"], apt_package="nmap",
    ),
    _spec(
        "naabu", "Naabu", "Category B",
        candidates=["naabu"], install_method="apt_or_go",
        official_upstream="https://github.com/projectdiscovery/naabu",
        input_formats=["ip", "hostname", "host_list"], output_formats=["jsonl", "plain_text", "csv"],
        capabilities=["network_assessment"], execution_risk="low",
        scope_requirements="authorized_host_or_ip",
        output_parser="projectdiscovery_jsonl", health_args=["-version"], apt_package="naabu",
    ),
    _spec(
        "masscan", "Masscan", "Category B",
        candidates=["masscan"], install_method="apt",
        official_upstream="https://github.com/robertdavidgraham/masscan",
        input_formats=["ip", "cidr"], output_formats=["json", "xml", "plain_text"],
        capabilities=["network_assessment"], execution_risk="high",
        required_privileges="cap_net_raw_or_root",
        scope_requirements="authorized_ip_or_cidr", max_rps=50,
        output_parser="json", health_args=["--version"], apt_package="masscan",
    ),
    _spec(
        "whatweb", "WhatWeb", "Category B",
        candidates=["whatweb"], install_method="apt",
        official_upstream="https://github.com/urbanadventurer/WhatWeb",
        input_formats=["url", "host_list"], output_formats=["json", "xml", "plain_text"],
        capabilities=["http_fingerprinting"], execution_risk="low",
        scope_requirements="authorized_url_or_host",
        output_parser="whatweb_json", health_args=["--version"], apt_package="whatweb",
    ),
    _spec(
        "wafw00f", "Wafw00f", "Category B",
        candidates=["wafw00f"], install_method="apt_or_pipx",
        official_upstream="https://github.com/EnableSecurity/wafw00f",
        input_formats=["url"], output_formats=["json", "csv", "plain_text"],
        capabilities=["http_fingerprinting"], execution_risk="low",
        scope_requirements="authorized_url_or_host",
        output_parser="plain_text", health_args=["--version"], apt_package="wafw00f",
    ),
    _spec(
        "testssl", "testssl.sh", "Category B",
        candidates=["testssl", "testssl.sh"], install_method="apt",
        official_upstream="https://github.com/drwetter/testssl.sh",
        input_formats=["host_port", "url"], output_formats=["json", "csv", "plain_text"],
        capabilities=["tls_assessment"], execution_risk="low",
        scope_requirements="authorized_host_or_url", timeout_sec=180,
        output_parser="testssl_json", health_args=["--version"], apt_package="testssl.sh",
    ),

    # --------------------------------------------------------------------------
    # Category C — URL and endpoint discovery (10 tools)
    # --------------------------------------------------------------------------
    _spec(
        "katana", "Katana", "Category C",
        candidates=["katana"], install_method="apt_or_go",
        official_upstream="https://github.com/projectdiscovery/katana",
        input_formats=["url", "url_list"], output_formats=["jsonl", "plain_text"],
        capabilities=["web_crawling"], execution_risk="low",
        scope_requirements="authorized_url", timeout_sec=120,
        output_parser="projectdiscovery_jsonl", health_args=["-version"], apt_package="katana",
    ),
    _spec(
        "gau", "GAU (GetAllUrls)", "Category C",
        candidates=["gau", __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/gau")], install_method="go_install",
        official_upstream="https://github.com/lc/gau",
        input_formats=["domain"], output_formats=["plain_text", "json"],
        capabilities=["historical_url_analysis"], execution_risk="passive",
        scope_requirements="authorized_root_domain", network_requirements="passive_osint",
        output_parser="plain_text", health_args=["--version"],
        go_module="github.com/lc/gau/v2/cmd/gau@latest",
    ),
    _spec(
        "waybackurls", "Waybackurls", "Category C",
        candidates=["waybackurls"], install_method="go_install",
        official_upstream="https://github.com/tomnomnom/waybackurls",
        input_formats=["domain_stdin"], output_formats=["plain_text"],
        capabilities=["historical_url_analysis"], execution_risk="passive",
        scope_requirements="authorized_root_domain", network_requirements="passive_osint",
        output_parser="plain_text", health_args=["-h"],
        is_deprecated=True, deprecation_note="Upstream unmaintained since 2019; functional for Wayback CDX queries.",
        maintained_alternatives=["gau", "urlfinder"],
    ),
    _spec(
        "hakrawler", "Hakrawler", "Category C",
        candidates=["hakrawler"], install_method="apt_or_go",
        official_upstream="https://github.com/hakluke/hakrawler",
        input_formats=["url_stdin"], output_formats=["plain_text", "jsonl"],
        capabilities=["web_crawling"], execution_risk="low",
        scope_requirements="authorized_url",
        output_parser="plain_text", health_args=["-h"], apt_package="hakrawler",
    ),
    _spec(
        "gospider", "GoSpider", "Category C",
        candidates=["gospider"], install_method="apt_or_go",
        official_upstream="https://github.com/jaeles-project/gospider",
        input_formats=["url", "url_list"], output_formats=["jsonl", "plain_text"],
        capabilities=["web_crawling"], execution_risk="low",
        scope_requirements="authorized_url",
        output_parser="plain_text", health_args=["--version"], apt_package="gospider",
    ),
    _spec(
        "linkfinder", "LinkFinder", "Category C",
        candidates=["linkfinder", "linkfinder.py"], install_method="git_venv",
        official_upstream="https://github.com/GerbenJavado/LinkFinder",
        input_formats=["url", "js_file"], output_formats=["plain_text"],
        capabilities=["javascript_analysis"], execution_risk="low",
        scope_requirements="authorized_url_or_local_file",
        output_parser="plain_text", health_args=["-h"],
        is_deprecated=True, deprecation_note="Upstream unmaintained since 2020 (legacy jsbeautifier regex); superseded by xnLinkFinder/katana/jsluice.",
        maintained_alternatives=["xnlinkfinder", "katana"],
        optional_tool=True,
    ),
    _spec(
        "xnlinkfinder", "xnLinkFinder", "Category C",
        candidates=["xnLinkFinder", "xnlinkfinder"], install_method="pipx",
        official_upstream="https://github.com/xnl-h4ck3r/xnLinkFinder",
        input_formats=["url", "js_file", "dir"], output_formats=["plain_text"],
        capabilities=["javascript_analysis"], execution_risk="low",
        scope_requirements="authorized_url_or_local_file",
        output_parser="plain_text", health_args=["--version"],
        pipx_package="git+https://github.com/xnl-h4ck3r/xnLinkFinder.git",
    ),
    _spec(
        "urlfinder", "URLFinder", "Category C",
        candidates=["urlfinder", "$STRIX_CTF_HOME/bin-tools/urlfinder"], install_method="go_install",
        official_upstream="https://github.com/projectdiscovery/urlfinder",
        input_formats=["domain"], output_formats=["jsonl", "plain_text"],
        capabilities=["historical_url_analysis"], execution_risk="passive",
        scope_requirements="authorized_root_domain", network_requirements="passive_osint",
        output_parser="plain_text", health_args=["-version"],
        go_module="github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest",
    ),
    _spec(
        "arjun", "Arjun", "Category C",
        candidates=["arjun"], install_method="apt_or_pipx",
        official_upstream="https://github.com/s0md3v/Arjun",
        input_formats=["url", "url_list"], output_formats=["json", "plain_text"],
        capabilities=["parameter_analysis"], execution_risk="low",
        scope_requirements="authorized_url",
        output_parser="json", health_args=["--help"], apt_package="arjun",
    ),
    _spec(
        "paramspider", "ParamSpider", "Category C",
        candidates=["paramspider"], install_method="apt_or_pipx",
        official_upstream="https://github.com/devanshbatham/ParamSpider",
        input_formats=["domain"], output_formats=["plain_text"],
        capabilities=["parameter_analysis"], execution_risk="passive",
        scope_requirements="authorized_root_domain", network_requirements="passive_osint",
        output_parser="plain_text", health_args=["-h"], apt_package="paramspider",
    ),

    # --------------------------------------------------------------------------
    # Category D — Content discovery and fuzzing (6 tools)
    # --------------------------------------------------------------------------
    _spec(
        "ffuf", "FFUF", "Category D",
        candidates=["ffuf"], install_method="apt_or_go",
        official_upstream="https://github.com/ffuf/ffuf",
        input_formats=["url_template", "wordlist"], output_formats=["json", "csv", "plain_text"],
        capabilities=["content_discovery"], execution_risk="medium",
        scope_requirements="authorized_url", max_rps=15,
        output_parser="ffuf_json", health_args=["-V"], apt_package="ffuf",
        allowed_modes=["authorized_low_impact", "controlled_lab_validation", "restricted_approval_required"],
    ),
    _spec(
        "feroxbuster", "Feroxbuster", "Category D",
        candidates=["feroxbuster"], install_method="apt_or_cargo",
        official_upstream="https://github.com/epi052/feroxbuster",
        input_formats=["url", "wordlist"], output_formats=["jsonl", "plain_text"],
        capabilities=["content_discovery"], execution_risk="medium",
        scope_requirements="authorized_url", max_rps=15,
        output_parser="feroxbuster_jsonl", health_args=["--version"], apt_package="feroxbuster",
        allowed_modes=["authorized_low_impact", "controlled_lab_validation", "restricted_approval_required"],
    ),
    _spec(
        "gobuster", "Gobuster", "Category D",
        candidates=["gobuster"], install_method="apt_or_go",
        official_upstream="https://github.com/OJ/gobuster",
        input_formats=["url", "domain", "wordlist"], output_formats=["plain_text"],
        capabilities=["content_discovery"], execution_risk="medium",
        scope_requirements="authorized_url_or_domain", max_rps=15,
        output_parser="plain_text", health_args=["--version"], apt_package="gobuster",
        allowed_modes=["authorized_low_impact", "controlled_lab_validation", "restricted_approval_required"],
    ),
    _spec(
        "dirsearch", "Dirsearch", "Category D",
        candidates=["dirsearch"], install_method="apt_or_pipx",
        official_upstream="https://github.com/maurosoria/dirsearch",
        input_formats=["url", "url_list"], output_formats=["json", "csv", "plain_text"],
        capabilities=["content_discovery"], execution_risk="medium",
        scope_requirements="authorized_url", max_rps=15,
        output_parser="plain_text", health_args=["--version"], apt_package="dirsearch",
        allowed_modes=["authorized_low_impact", "controlled_lab_validation", "restricted_approval_required"],
    ),
    _spec(
        "wfuzz", "Wfuzz", "Category D",
        candidates=["wfuzz"], install_method="apt",
        official_upstream="https://github.com/xmendez/wfuzz",
        input_formats=["url_template", "wordlist"], output_formats=["json", "csv", "plain_text"],
        capabilities=["content_discovery"], execution_risk="medium",
        scope_requirements="authorized_url",
        output_parser="plain_text", health_args=["--version"], apt_package="wfuzz",
        is_deprecated=True, deprecation_note="Upstream unmaintained since 2020 (legacy pycurl bindings); prefer ffuf or feroxbuster.",
        maintained_alternatives=["ffuf", "feroxbuster"],
    ),
    _spec(
        "kiterunner", "Kiterunner", "Category D",
        candidates=["kiterunner", "kr"], install_method="release_binary_or_go",
        official_upstream="https://github.com/assetnote/kiterunner",
        input_formats=["url", "kite_routes"], output_formats=["json", "plain_text"],
        capabilities=["api_assessment", "content_discovery"], execution_risk="medium",
        scope_requirements="authorized_url",
        output_parser="plain_text", health_args=["version"],
        allowed_modes=["authorized_low_impact", "controlled_lab_validation", "restricted_approval_required"],
    ),

    # --------------------------------------------------------------------------
    # Category E — Vulnerability assessment (16 tools)
    # --------------------------------------------------------------------------
    _spec(
        "nuclei", "Nuclei", "Category E",
        candidates=["nuclei"], install_method="apt_or_go",
        official_upstream="https://github.com/projectdiscovery/nuclei",
        input_formats=["url", "url_list"], output_formats=["jsonl", "sarif", "plain_text"],
        capabilities=["general_vulnerability_assessment", "cms_assessment"], execution_risk="medium",
        scope_requirements="authorized_url", timeout_sec=180, max_rps=15,
        output_parser="nuclei_jsonl", health_args=["-version"], apt_package="nuclei",
        allowed_modes=["authorized_low_impact", "controlled_lab_validation", "restricted_approval_required"],
    ),
    _spec(
        "sqlmap", "SQLmap", "Category E",
        candidates=["sqlmap"], install_method="apt",
        official_upstream="https://github.com/sqlmapproject/sqlmap",
        input_formats=["url", "http_request_file"], output_formats=["plain_text", "csv"],
        capabilities=["sql_injection_assessment"], execution_risk="high",
        scope_requirements="authorized_url_explicit_approval", timeout_sec=180, max_rps=5,
        output_parser="plain_text", health_args=["--version"], apt_package="sqlmap",
    ),
    _spec(
        "dalfox", "Dalfox", "Category E",
        candidates=["dalfox"], install_method="apt_or_go",
        official_upstream="https://github.com/hahwul/dalfox",
        input_formats=["url", "url_list"], output_formats=["jsonl", "json", "plain_text"],
        capabilities=["xss_assessment"], execution_risk="medium",
        scope_requirements="authorized_url", max_rps=10,
        output_parser="dalfox_jsonl", health_args=["--help"], apt_package="dalfox",
    ),
    _spec(
        "xsstrike", "XSStrike", "Category E",
        candidates=["xsstrike"], install_method="apt",
        official_upstream="https://github.com/s0md3v/XSStrike",
        input_formats=["url"], output_formats=["plain_text"],
        capabilities=["xss_assessment"], execution_risk="medium",
        scope_requirements="authorized_url",
        output_parser="plain_text", health_args=["--help"], apt_package="xsstrike",
        is_deprecated=True, deprecation_note="Upstream minimally maintained since 2021; prefer Dalfox for modern DOM/context XSS.",
        maintained_alternatives=["dalfox"],
    ),
    _spec(
        "commix", "Commix", "Category E",
        candidates=["commix"], install_method="apt",
        official_upstream="https://github.com/commixproject/commix",
        input_formats=["url"], output_formats=["plain_text"],
        capabilities=["command_injection_assessment"], execution_risk="high",
        scope_requirements="authorized_url_explicit_approval", timeout_sec=180, max_rps=5,
        output_parser="plain_text", health_args=["--version"], apt_package="commix",
    ),
    _spec(
        "sstimap", "SSTImap", "Category E",
        candidates=["sstimap"], install_method="apt",
        official_upstream="https://github.com/vladko312/SSTImap",
        input_formats=["url"], output_formats=["plain_text"],
        capabilities=["template_injection_assessment"], execution_risk="high",
        scope_requirements="authorized_url_explicit_approval",
        output_parser="plain_text", health_args=["--version"], apt_package="sstimap",
    ),
    _spec(
        "tinja", "TInjA", "Category E",
        candidates=["tinja"], install_method="apt_or_go",
        official_upstream="https://github.com/Hackmanit/TInjA",
        input_formats=["url", "url_list"], output_formats=["json", "plain_text"],
        capabilities=["template_injection_assessment"], execution_risk="medium",
        scope_requirements="authorized_url_explicit_approval",
        output_parser="plain_text", health_args=["--version"], apt_package="tinja",
    ),
    _spec(
        "crlfuzz", "CRLFuzz", "Category E",
        candidates=["crlfuzz"], install_method="apt_or_go",
        official_upstream="https://github.com/dwisiswant0/crlfuzz",
        input_formats=["url", "url_list"], output_formats=["plain_text"],
        capabilities=["http_configuration_assessment"], execution_risk="low",
        scope_requirements="authorized_url",
        output_parser="plain_text", health_args=["-V"], apt_package="crlfuzz",
    ),
    _spec(
        "nikto", "Nikto", "Category E",
        candidates=["nikto"], install_method="apt",
        official_upstream="https://github.com/sullo/nikto",
        input_formats=["url", "host"], output_formats=["json", "xml", "csv", "plain_text"],
        capabilities=["general_vulnerability_assessment"], execution_risk="medium",
        scope_requirements="authorized_url", timeout_sec=180,
        output_parser="plain_text", health_args=["-Version"], apt_package="nikto",
    ),
    _spec(
        "wpscan", "WPScan", "Category E",
        candidates=["wpscan"], install_method="apt_or_gem",
        official_upstream="https://github.com/wpscanteam/wpscan",
        input_formats=["url"], output_formats=["json", "plain_text"],
        capabilities=["cms_assessment"], execution_risk="medium",
        auth_requirements="optional_api_key", api_key_env_vars=["WPSCAN_API_TOKEN"],
        scope_requirements="authorized_url", timeout_sec=180,
        output_parser="wpscan_json", health_args=["--version"], apt_package="wpscan",
    ),
    _spec(
        "joomscan", "OWASP JoomScan", "Category E",
        candidates=["joomscan"], install_method="apt",
        official_upstream="https://github.com/OWASP/joomscan",
        input_formats=["url"], output_formats=["plain_text"],
        capabilities=["cms_assessment"], execution_risk="low",
        scope_requirements="authorized_url",
        output_parser="plain_text", health_args=["--version"], apt_package="joomscan",
        is_deprecated=True, deprecation_note="Upstream unmaintained since 2019; prefer Nuclei Joomla templates.",
        maintained_alternatives=["nuclei"],
    ),
    _spec(
        "wapiti", "Wapiti", "Category E",
        candidates=["wapiti"], install_method="apt_or_pipx",
        official_upstream="https://github.com/wapiti-scanner/wapiti",
        input_formats=["url"], output_formats=["json", "xml", "plain_text"],
        capabilities=["general_vulnerability_assessment"], execution_risk="medium",
        scope_requirements="authorized_url", timeout_sec=180,
        output_parser="json", health_args=["--version"], apt_package="wapiti",
    ),
    _spec(
        "interactsh", "Interactsh Client", "Category E",
        candidates=["interactsh-client", "interactsh"], install_method="apt_or_go",
        official_upstream="https://github.com/projectdiscovery/interactsh",
        input_formats=["oob_session"], output_formats=["jsonl", "plain_text"],
        capabilities=["general_vulnerability_assessment"], execution_risk="low",
        scope_requirements="authorized_oob_callback",
        output_parser="projectdiscovery_jsonl", health_args=["-version"], apt_package="interactsh-client",
    ),
    _spec(
        "corscanner", "CORScanner", "Category E",
        candidates=["corscanner", "cors_scan.py"], install_method="git_venv",
        official_upstream="https://github.com/chenjj/CORScanner",
        input_formats=["url", "url_list"], output_formats=["json", "plain_text"],
        capabilities=["http_configuration_assessment"], execution_risk="low",
        scope_requirements="authorized_url",
        output_parser="json", health_args=["-h"],
        is_deprecated=True, deprecation_note="Upstream unmaintained since 2021; superseded by Nuclei CORS templates & STRIX SafeHttpVerificationClient.",
        maintained_alternatives=["nuclei", "curl"],
        optional_tool=True,
    ),
    _spec(
        "s3scanner", "S3Scanner", "Category E",
        candidates=["s3scanner"], install_method="apt_or_go",
        official_upstream="https://github.com/sa7mon/S3Scanner",
        input_formats=["bucket_name", "bucket_list"], output_formats=["json", "plain_text"],
        capabilities=["cloud_configuration_assessment"], execution_risk="low",
        scope_requirements="authorized_cloud_bucket",
        output_parser="s3scanner_json", health_args=["--version"], apt_package="s3scanner",
    ),
    _spec(
        "subjack", "Subjack", "Category E",
        candidates=["subjack"], install_method="apt_or_go",
        official_upstream="https://github.com/haccer/subjack",
        input_formats=["host_list"], output_formats=["json", "plain_text"],
        capabilities=["dns_takeover_assessment"], execution_risk="low",
        scope_requirements="authorized_domain_or_subdomain",
        output_parser="plain_text", health_args=["-h"], apt_package="subjack",
        is_deprecated=True, deprecation_note="Upstream archived/unmaintained since 2020 (stale fingerprints.json); prefer Nuclei takeover templates + DNSx.",
        maintained_alternatives=["nuclei", "dnsx"],
    ),

    # --------------------------------------------------------------------------
    # Category F — API and authentication assessment (9 tools)
    # --------------------------------------------------------------------------
    _spec(
        "curl", "cURL", "Category F",
        candidates=["curl"], install_method="apt",
        official_upstream="https://curl.se/",
        input_formats=["url"], output_formats=["plain_text", "json"],
        capabilities=[
            "api_assessment", "graphql_assessment", "http_configuration_assessment",
            "sql_injection_assessment", "template_injection_assessment",
            "command_injection_assessment", "independent_verification",
        ],
        execution_risk="low", scope_requirements="authorized_url",
        output_parser="plain_text", health_args=["--version"], apt_package="curl",
    ),
    _spec(
        "httpie", "HTTPie", "Category F",
        candidates=["http", "https", "httpie"], install_method="apt_or_pipx",
        official_upstream="https://github.com/httpie/cli",
        input_formats=["url"], output_formats=["plain_text", "json"],
        capabilities=["api_assessment", "independent_verification"], execution_risk="low",
        scope_requirements="authorized_url",
        output_parser="plain_text", health_args=["--version"], apt_package="httpie",
    ),
    _spec(
        "jwt_tool", "JWT Tool", "Category F",
        candidates=["jwt_tool", "~/.local/bin/jwt_tool", __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "tools/jwt_tool/jwt_tool.py")],
        install_method="git_venv",
        official_upstream="https://github.com/ticarpi/jwt_tool",
        input_formats=["jwt_token", "url"], output_formats=["plain_text"],
        capabilities=["jwt_assessment"], execution_risk="low",
        network_requirements="optional_outbound",
        scope_requirements="offline_token_or_authorized_url",
        output_parser="plain_text", health_args=["-h"],
        allowed_modes=[
            "offline_analysis", "passive_discovery", "authorized_low_impact",
            "controlled_lab_validation", "restricted_approval_required",
        ],
    ),
    _spec(
        "graphql_cop", "GraphQL Cop", "Category F",
        candidates=["graphql-cop", "graphql_cop", "graphql-cop.py"], install_method="git_venv",
        official_upstream="https://github.com/dolevf/graphql-cop",
        input_formats=["url"], output_formats=["json", "plain_text"],
        capabilities=["graphql_assessment"], execution_risk="low",
        scope_requirements="authorized_url",
        output_parser="json", health_args=["--version"],
        optional_tool=True,
    ),
    _spec(
        "inql", "InQL", "Category F",
        candidates=["inql"], install_method="burp_extension_or_pipx",
        official_upstream="https://github.com/doyensec/inql",
        input_formats=["graphql_url", "graphql_schema"], output_formats=["json", "plain_text"],
        capabilities=["graphql_assessment"], execution_risk="low",
        scope_requirements="authorized_url_or_schema",
        output_parser="json", health_args=["--help"],
        deprecation_note="InQL v5+ transitioned primarily to a Burp Suite extension; standalone CLI mode is legacy/optional.",
        maintained_alternatives=["graphql_cop", "curl", "schemathesis"],
        optional_tool=True,
    ),
    _spec(
        "mitmdump", "mitmdump (mitmproxy)", "Category F",
        candidates=["mitmdump"], install_method="apt_or_pipx",
        official_upstream="https://github.com/mitmproxy/mitmproxy",
        input_formats=["proxy_flow", "har"], output_formats=["plain_text"],
        capabilities=["api_assessment"], execution_risk="low",
        network_requirements="local_proxy_or_offline_flow",
        scope_requirements="authorized_traffic_flow",
        output_parser="plain_text", health_args=["--version"], apt_package="mitmproxy",
        allowed_modes=[
            "offline_analysis", "authorized_low_impact",
            "controlled_lab_validation", "restricted_approval_required",
        ],
    ),
    _spec(
        "schemathesis", "Schemathesis", "Category F",
        candidates=["schemathesis", "st"], install_method="pipx",
        official_upstream="https://github.com/schemathesis/schemathesis",
        input_formats=["openapi_schema_path_or_url", "graphql_url"], output_formats=["plain_text", "xml"],
        capabilities=["api_assessment"], execution_risk="medium",
        scope_requirements="authorized_url_or_local_schema", timeout_sec=180,
        output_parser="plain_text", health_args=["--version"],
        pipx_package="schemathesis",
        allowed_modes=["authorized_low_impact", "controlled_lab_validation", "restricted_approval_required"],
    ),
    _spec(
        "jq", "jq", "Category F",
        candidates=["jq"], install_method="apt",
        official_upstream="https://github.com/jqlang/jq",
        input_formats=["json", "jsonl"], output_formats=["json", "jsonl", "plain_text", "csv"],
        capabilities=["evidence_processing", "cve_intelligence", "reporting"], execution_risk="none",
        network_requirements="none", scope_requirements="local_data_only",
        output_parser="jq_json", health_args=["--version"], apt_package="jq",
    ),
    _spec(
        "grpcurl", "gRPCurl", "Category F",
        candidates=["grpcurl", __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/grpcurl")], install_method="go_install",
        official_upstream="https://github.com/fullstorydev/grpcurl",
        input_formats=["grpc_host_port", "proto_file"], output_formats=["json", "plain_text"],
        capabilities=["api_assessment"], execution_risk="low",
        scope_requirements="authorized_host_port",
        output_parser="json", health_args=["-version"],
        go_module="github.com/fullstorydev/grpcurl/cmd/grpcurl@latest",
    ),

    # --------------------------------------------------------------------------
    # Category G — Repository and secret scanning (7 tools)
    # --------------------------------------------------------------------------
    _spec(
        "trufflehog", "TruffleHog", "Category G",
        candidates=["trufflehog"], install_method="apt_or_go",
        official_upstream="https://github.com/trufflesecurity/trufflehog",
        input_formats=["local_dir", "git_repo_path"], output_formats=["jsonl", "plain_text"],
        capabilities=["repository_security"], execution_risk="none",
        network_requirements="none", scope_requirements="authorized_local_repo",
        output_parser="trufflehog_jsonl", health_args=["--version"], apt_package="trufflehog",
    ),
    _spec(
        "gitleaks", "Gitleaks", "Category G",
        candidates=["gitleaks"], install_method="apt_or_go",
        official_upstream="https://github.com/gitleaks/gitleaks",
        input_formats=["local_dir", "git_repo_path"], output_formats=["json", "sarif", "csv"],
        capabilities=["repository_security"], execution_risk="none",
        network_requirements="none", scope_requirements="authorized_local_repo",
        output_parser="gitleaks_json", health_args=["version"], apt_package="gitleaks",
    ),
    _spec(
        "gitdumper", "GitDumper", "Category G",
        candidates=["git-dumper", "gitdumper"], install_method="pipx",
        official_upstream="https://github.com/arthaud/git-dumper",
        input_formats=["url"], output_formats=["local_git_dir", "plain_text"],
        capabilities=["repository_security"], execution_risk="high",
        scope_requirements="authorized_url_explicit_approval",
        output_parser="plain_text", health_args=["--help"],
        pipx_package="git-dumper",
        policy_disabled=True,
        deprecation_note="Disabled by default policy to prevent unauthorized bulk repository extraction; enable only under controlled_lab_validation or restricted_approval_required.",
    ),
    _spec(
        "githound", "GitHound", "Category G",
        candidates=["git-hound", "githound"], install_method="go_install",
        official_upstream="https://github.com/tillson/git-hound",
        input_formats=["subdomain_list", "query"], output_formats=["json", "plain_text"],
        capabilities=["repository_security"], execution_risk="passive",
        network_requirements="passive_osint", auth_requirements="api_key_required",
        api_key_env_vars=["GITHOUND_GITHUB_TOKEN", "GITHUB_TOKEN"],
        scope_requirements="authorized_org_or_domain",
        output_parser="plain_text", health_args=["--version"],
        optional_tool=True,
    ),
    _spec(
        "secretfinder", "SecretFinder", "Category G",
        candidates=["secretfinder", "SecretFinder.py"], install_method="git_venv",
        official_upstream="https://github.com/m4ll0k/SecretFinder",
        input_formats=["url", "js_file"], output_formats=["plain_text"],
        capabilities=["javascript_analysis", "repository_security"], execution_risk="low",
        scope_requirements="authorized_url_or_local_file",
        output_parser="plain_text", health_args=["-h"],
        is_deprecated=True, deprecation_note="Upstream unmaintained since 2021; superseded by TruffleHog, Gitleaks, and jsluice secrets mode.",
        maintained_alternatives=["gitleaks", "trufflehog"],
        optional_tool=True,
    ),
    _spec(
        "gitxray", "Gitxray", "Category G",
        candidates=["gitxray"], install_method="apt_or_pipx",
        official_upstream="https://github.com/kulkansecurity/gitxray",
        input_formats=["github_org"], output_formats=["json", "plain_text"],
        capabilities=["repository_security"], execution_risk="passive",
        network_requirements="passive_osint", auth_requirements="optional_api_key",
        api_key_env_vars=["GITHUB_TOKEN"],
        scope_requirements="authorized_github_org",
        output_parser="json", health_args=["--help"], apt_package="gitxray",
    ),
    _spec(
        "dumpsterdiver", "DumpsterDiver", "Category G",
        candidates=["dumpsterdiver", "DumpsterDiver.py"], install_method="git_venv",
        official_upstream="https://github.com/securing/DumpsterDiver",
        input_formats=["local_dir"], output_formats=["json", "plain_text"],
        capabilities=["repository_security"], execution_risk="none",
        network_requirements="none", scope_requirements="authorized_local_repo",
        output_parser="json", health_args=["-h"],
        is_deprecated=True, deprecation_note="Upstream unmaintained since 2021; superseded by Gitleaks and TruffleHog v3.",
        maintained_alternatives=["gitleaks", "trufflehog"],
        optional_tool=True,
    ),

    # --------------------------------------------------------------------------
    # Category H — CVE and source code analysis (7 tools)
    # --------------------------------------------------------------------------
    _spec(
        "searchsploit", "SearchSploit", "Category H",
        candidates=["searchsploit"], install_method="apt",
        official_upstream="https://gitlab.com/exploit-database/exploitdb",
        input_formats=["cve_or_product_query", "nmap_xml"], output_formats=["json", "plain_text"],
        capabilities=["cve_intelligence"], execution_risk="none",
        network_requirements="none", scope_requirements="local_cve_db_only",
        output_parser="searchsploit_json", health_args=["--help"], apt_package="exploitdb",
    ),
    _spec(
        "sploitscan", "SploitScan", "Category H",
        candidates=["sploitscan"], install_method="apt_or_pipx",
        official_upstream="https://github.com/xaitax/SploitScan",
        input_formats=["cve_id"], output_formats=["json", "csv", "plain_text"],
        capabilities=["cve_intelligence"], execution_risk="passive",
        network_requirements="passive_osint", scope_requirements="cve_lookup_only",
        output_parser="sploitscan_json", health_args=["--version"], apt_package="sploitscan",
    ),
    _spec(
        "semgrep", "Semgrep", "Category H",
        candidates=["semgrep", __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "tools-venv/bin/semgrep"), __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "tools-venv/bin/pysemgrep")],
        install_method="venv_or_pipx",
        official_upstream="https://github.com/semgrep/semgrep",
        input_formats=["local_dir", "source_file"], output_formats=["json", "sarif", "plain_text"],
        capabilities=["source_code_security"], execution_risk="none",
        network_requirements="none", scope_requirements="authorized_local_repo", timeout_sec=180, memory_mb=1024,
        output_parser="semgrep_json", health_args=["--version"],
    ),
    _spec(
        "bandit", "Bandit", "Category H",
        candidates=["bandit", __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "tools-venv/bin/bandit")],
        install_method="venv_or_apt",
        official_upstream="https://github.com/PyCQA/bandit",
        input_formats=["local_dir", "python_file"], output_formats=["json", "sarif", "csv", "xml", "plain_text"],
        capabilities=["source_code_security"], execution_risk="none",
        network_requirements="none", scope_requirements="authorized_local_repo",
        output_parser="bandit_json", health_args=["--version"], apt_package="bandit",
    ),
    _spec(
        "trivy", "Trivy", "Category H",
        candidates=["trivy"], install_method="apt_or_release_binary",
        official_upstream="https://github.com/aquasecurity/trivy",
        input_formats=["local_dir", "sbom", "iac_dir"], output_formats=["json", "sarif", "plain_text"],
        capabilities=["dependency_security", "cloud_configuration_assessment"], execution_risk="none",
        network_requirements="none", scope_requirements="authorized_local_repo", timeout_sec=180, memory_mb=1024,
        output_parser="trivy_json", health_args=["--version"], apt_package="trivy",
    ),
    _spec(
        "grype", "Grype", "Category H",
        candidates=["grype", "~/.local/bin/grype"],
        install_method="release_binary",
        official_upstream="https://github.com/anchore/grype",
        input_formats=["local_dir", "sbom"], output_formats=["json", "sarif", "plain_text"],
        capabilities=["dependency_security"], execution_risk="none",
        network_requirements="none", scope_requirements="authorized_local_repo", timeout_sec=180, memory_mb=1024,
        output_parser="grype_json", health_args=["version"],
    ),
    _spec(
        "osv_scanner", "OSV-Scanner", "Category H",
        candidates=["osv-scanner", "$STRIX_CTF_HOME/bin-tools/osv-scanner"],
        install_method="go_or_release_binary",
        official_upstream="https://github.com/google/osv-scanner",
        input_formats=["local_dir", "lockfile", "sbom"], output_formats=["json", "sarif", "plain_text"],
        capabilities=["dependency_security"], execution_risk="passive",
        network_requirements="passive_osint", scope_requirements="authorized_local_repo",
        output_parser="osv_scanner_json", health_args=["--version"],
    ),

    # --------------------------------------------------------------------------
    # Category I — Data processing and supporting utilities (10 tools)
    # --------------------------------------------------------------------------
    _spec(
        "seclists", "SecLists Wordlists", "Category I",
        candidates=["/usr/share/seclists"],
        install_method="apt",
        official_upstream="https://github.com/danielmiessler/SecLists",
        input_formats=["wordlist_category"], output_formats=["plain_text"],
        capabilities=["content_discovery"], execution_risk="none",
        network_requirements="none", scope_requirements="local_dataset_only",
        output_parser="plain_text", health_args=["--help"], apt_package="seclists",
    ),
    _spec(
        "gf", "GF (Grep Patterns Wrapper)", "Category I",
        candidates=["gf", "$STRIX_CTF_HOME/bin-tools/gf"],
        install_method="go_install",
        official_upstream="https://github.com/tomnomnom/gf",
        input_formats=["plain_text_stdin", "file_list"], output_formats=["plain_text"],
        capabilities=["evidence_processing"], execution_risk="none",
        network_requirements="none", scope_requirements="local_data_only",
        output_parser="plain_text", health_args=["-list"],
        go_module="github.com/tomnomnom/gf@latest",
    ),
    _spec(
        "uro", "Uro (URL Deduplicator)", "Category I",
        candidates=["uro"], install_method="apt_or_pipx",
        official_upstream="https://github.com/s0md3v/uro",
        input_formats=["url_list_stdin", "file"], output_formats=["plain_text"],
        capabilities=["evidence_processing"], execution_risk="none",
        network_requirements="none", scope_requirements="local_data_only",
        output_parser="plain_text", health_args=["-h"], apt_package="uro",
    ),
    _spec(
        "anew", "Anew", "Category I",
        candidates=["anew", __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/anew")],
        install_method="go_install",
        official_upstream="https://github.com/tomnomnom/anew",
        input_formats=["plain_text_stdin"], output_formats=["plain_text"],
        capabilities=["evidence_processing"], execution_risk="none",
        network_requirements="none", scope_requirements="local_data_only",
        output_parser="plain_text", health_args=["-h"],
        go_module="github.com/tomnomnom/anew@latest",
    ),
    _spec(
        "unfurl", "Unfurl", "Category I",
        candidates=["unfurl", __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/unfurl")],
        install_method="go_install",
        official_upstream="https://github.com/tomnomnom/unfurl",
        input_formats=["url_list_stdin"], output_formats=["plain_text", "json"],
        capabilities=["parameter_analysis"], execution_risk="none",
        network_requirements="none", scope_requirements="local_data_only",
        output_parser="plain_text", health_args=["-h"],
        go_module="github.com/tomnomnom/unfurl@latest",
    ),
    _spec(
        "qsreplace", "Qsreplace", "Category I",
        candidates=["qsreplace"], install_method="apt_or_go",
        official_upstream="https://github.com/tomnomnom/qsreplace",
        input_formats=["url_list_stdin"], output_formats=["plain_text"],
        capabilities=["parameter_analysis"], execution_risk="none",
        network_requirements="none", scope_requirements="local_data_only",
        output_parser="plain_text", health_args=["-h"], apt_package="qsreplace",
        go_module="github.com/tomnomnom/qsreplace@latest",
    ),
    _spec(
        "notify", "Notify", "Category I",
        candidates=["notify", __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/notify")],
        install_method="go_install",
        official_upstream="https://github.com/projectdiscovery/notify",
        input_formats=["plain_text_stdin"], output_formats=["plain_text"],
        capabilities=["reporting"], execution_risk="low",
        auth_requirements="api_key_required", api_key_env_vars=["NOTIFY_PROVIDER_CONFIG"],
        network_requirements="outbound_webhook_optional", scope_requirements="operator_webhook_only",
        output_parser="plain_text", health_args=["-version"],
        go_module="github.com/projectdiscovery/notify/cmd/notify@latest",
        optional_tool=True,
    ),
    _spec(
        "tmux", "Tmux", "Category I",
        candidates=["tmux"], install_method="apt",
        official_upstream="https://github.com/tmux/tmux",
        input_formats=["terminal_session"], output_formats=["plain_text"],
        capabilities=["evidence_processing"], execution_risk="none",
        network_requirements="none", scope_requirements="local_session_only",
        output_parser="plain_text", health_args=["-V"], apt_package="tmux",
    ),
    _spec(
        "ripgrep", "Ripgrep (rg)", "Category I",
        candidates=["rg", "ripgrep", __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools/rg")],
        install_method="apt_deb_userspace",
        official_upstream="https://github.com/BurntSushi/ripgrep",
        input_formats=["local_dir", "file"], output_formats=["jsonl", "plain_text"],
        capabilities=["source_code_security"], execution_risk="none",
        network_requirements="none", scope_requirements="authorized_local_repo",
        output_parser="ripgrep_jsonl", health_args=["--version"], apt_package="ripgrep",
    ),
    _spec(
        "python3", "Python 3 Runtime", "Category I",
        candidates=["/usr/bin/python3", "python3"],
        install_method="apt",
        official_upstream="https://www.python.org/",
        input_formats=["script_args", "json", "plain_text"], output_formats=["json", "plain_text"],
        capabilities=[
            "jwt_assessment", "sql_injection_assessment", "template_injection_assessment",
            "command_injection_assessment", "cve_intelligence", "evidence_processing",
            "independent_verification", "reporting",
        ],
        execution_risk="low", network_requirements="optional_outbound",
        scope_requirements="controlled_script_within_scope",
        output_parser="plain_text", health_args=["--version"], apt_package="python3",
        allowed_modes=[
            "offline_analysis", "passive_discovery", "authorized_low_impact",
            "controlled_lab_validation", "restricted_approval_required",
        ],
    ),
]


# ==============================================================================
# SECTION 4 & 5: DEPENDENCY & COMPATIBILITY MANAGER + REGISTRY VALIDATOR
# ==============================================================================

_VERSION_TOKEN_RE = re.compile(r"\bv?(\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9._-]+)?)\b")


def _search_paths() -> list[Path]:
    dirs = [
        USER_BIN_TOOLS_DIR,
        LOCAL_BIN_DIR,
        GO_BIN_DIR,
        TOOLS_VENV_BIN_DIR,
        Path("/usr/local/bin"),
        Path("/usr/bin"),
        Path("/bin"),
        Path("/usr/sbin"),
    ]
    out: list[Path] = []
    for d in dirs:
        if d.is_dir() and d not in out:
            out.append(d)
    return out


def probe_httpx_identity(binary_path: str | Path) -> dict[str, Any]:
    """
    Distinguish ProjectDiscovery `httpx` (`httpx-toolkit`) from Python `httpx` CLI package.
    Never confuses Python HTTPX (`python3-httpx` / `pip install httpx[cli]`) with ProjectDiscovery `httpx`.
    """
    bp = Path(binary_path)
    if not bp.exists() or not os.access(bp, os.X_OK):
        return {"exists": False, "identity": "missing", "is_projectdiscovery": False, "version": ""}

    env = _isolated_env()
    combined = ""
    for flag in ("-version", "--version", "-h"):
        try:
            proc = subprocess.run(
                [str(bp), flag],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=4.0,
                env=env,
                shell=False,
            )
            out = strip_ansi((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            combined += "\n" + out
            low = out.lower()
            if "projectdiscovery" in low or "httpx-toolkit" in bp.name.lower() or "-tech-detect" in low or "-silent" in low:
                m = _VERSION_TOKEN_RE.search(out)
                return {
                    "exists": True,
                    "identity": "projectdiscovery_httpx",
                    "is_projectdiscovery": True,
                    "version": m.group(1) if m else "installed",
                    "evidence": out[:240],
                }
            if "commandline client for httpx" in low or "next-generation http client" in low or ("usage: httpx [options] url" in low and "--http2" in low):
                m = _VERSION_TOKEN_RE.search(out)
                return {
                    "exists": True,
                    "identity": "python_httpx_package",
                    "is_projectdiscovery": False,
                    "version": m.group(1) if m else "unknown",
                    "evidence": out[:240],
                }
        except Exception as exc:
            combined += f"\n{exc}"

    low_all = combined.lower()
    if "usage: httpx" in low_all and "-tech-detect" not in low_all:
        return {
            "exists": True,
            "identity": "python_httpx_package",
            "is_projectdiscovery": False,
            "version": "",
            "evidence": combined.strip()[:240],
        }
    return {
        "exists": True,
        "identity": "unknown",
        "is_projectdiscovery": False,
        "version": "",
        "evidence": combined.strip()[:240],
    }


def detect_tool_version(binary_path: str | Path, health_args: list[str] | None = None) -> tuple[bool, str]:
    """Safely probe an executable's version or health without shell interpolation."""
    bp = Path(binary_path)
    if bp.is_dir():
        # Dataset directory e.g. /usr/share/seclists
        try:
            has_items = any(bp.iterdir())
            return (True, "dataset-installed") if has_items else (False, "")
        except OSError:
            return False, ""
    if not bp.is_file():
        return False, ""

    env = _isolated_env()
    env["PATH"] = ":".join(str(p) for p in _search_paths())
    cmd_prefix = [str(bp)]
    if bp.suffix == ".py" and not os.access(bp, os.X_OK):
        cmd_prefix = ["/usr/bin/python3", str(bp)]

    probe_arg_sets: list[list[str]] = []
    if health_args:
        probe_arg_sets.append(list(health_args))
    for fallback in (["--version"], ["-version"], ["version"], ["-V"], ["-h"], ["--help"]):
        if fallback not in probe_arg_sets:
            probe_arg_sets.append(fallback)

    for args in probe_arg_sets[:4]:
        try:
            proc = subprocess.run(
                cmd_prefix + args,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5.0,
                env=env,
                shell=False,
            )
            out = strip_ansi((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            if out or proc.returncode == 0:
                m = _VERSION_TOKEN_RE.search(out)
                if m:
                    return True, m.group(1)
                first_line = next((ln.strip() for ln in out.splitlines() if ln.strip()), "")
                low_fl = first_line.lower()
                if any(bad in low_fl for bad in ("flag provided but not defined", "unknown command", "unrecognized arguments", "invalid option", "usage:", "usage of", "format urls", "<no version set>")):
                    # Probe embedded Go buildinfo version if available
                    go_bin = shutil.which("go")
                    if go_bin:
                        try:
                            gm = subprocess.run([go_bin, "version", "-m", str(bp)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3.0, shell=False)
                            mm = re.search(r"^\s*mod\s+\S+\s+(v?\d+\.\d+[^\s]*)", gm.stdout or "", re.M)
                            if mm:
                                return True, mm.group(1).lstrip("v")
                        except Exception:
                            pass
                    return True, "cli-verified"
                return True, (first_line[:48] if first_line else "installed")
        except subprocess.TimeoutExpired:
            continue
        except OSError:
            return False, ""
    return os.access(bp, os.X_OK), "installed" if os.access(bp, os.X_OK) else ""


def _has_cap_net_raw(binary_path: str) -> bool:
    if os.geteuid() == 0:
        return True
    getcap = shutil.which("getcap")
    if not getcap or not binary_path:
        return False
    try:
        proc = subprocess.run([getcap, binary_path], capture_output=True, text=True, timeout=3.0, shell=False)
        return "cap_net_raw" in (proc.stdout or "").lower()
    except Exception:
        return False


_INSPECT_CACHE_LOCK = threading.Lock()
_INSPECT_CACHE_DATA: tuple[float, dict[str, dict[str, Any]]] | None = None


class ToolDependencyManager:
    """
    Section 4 Dedicated Dependency & Compatibility Manager:
      - Offline detection & version resolution across all 81 tools.
      - Distinguishes ProjectDiscovery httpx vs Python httpx CLI collision.
      - Classifies across the 9 required statuses.
      - Supports safe user-space installation (official Go modules, pipx, signed APT .deb extraction)
        with zero root privileges, zero blind remote scripts, and zero duplicate installs.
    """

    def __init__(self, *, offline: bool = True) -> None:
        self.offline = bool(offline)
        self._install_failures: dict[str, str] = {}

    def classify_binary_candidate(self, tool_id: str, binary_path: str | Path) -> str:
        """Explicitly classify a specific binary path for a tool_id (including httpx collision checks)."""
        bp = Path(binary_path)
        if not bp.exists():
            return "MISSING"
        if tool_id == "httpx":
            ident = probe_httpx_identity(bp)
            return "INSTALLED" if ident.get("is_projectdiscovery") else "INCOMPATIBLE"
        ok, _ver = detect_tool_version(bp)
        return "INSTALLED" if ok else "INCOMPATIBLE"

    def _resolve_candidates(self, bp: dict[str, Any]) -> tuple[str, str, list[str]]:
        """Return (resolved_path, version, incompatible_paths)."""
        tid = bp["tool_id"]
        sdirs = _search_paths()
        checked: list[Path] = []
        incompatible: list[str] = []

        for cand in bp["candidate_binaries"]:
            cp = Path(cand)
            if cp.is_absolute():
                checked.append(cp)
            else:
                for d in sdirs:
                    p = d / cand
                    if p not in checked:
                        checked.append(p)
                w = shutil.which(cand)
                if w:
                    wp = Path(w)
                    if wp not in checked:
                        checked.append(wp)

        resolved_path = ""
        resolved_ver = ""

        for p in checked:
            if not p.exists():
                continue
            if tid == "httpx":
                ident = probe_httpx_identity(p)
                if not ident["is_projectdiscovery"]:
                    incompatible.append(str(p))
                    continue
                if not resolved_path:
                    resolved_path = str(p)
                    resolved_ver = str(ident.get("version") or "installed")
                continue

            if tid == "schemathesis" and p.name == "st":
                # Verify `st` is actually schemathesis and not st-term
                ok, ver = detect_tool_version(p, ["--version"])
                if not ok or "schemathesis" not in ver.lower():
                    try:
                        pr = subprocess.run([str(p), "--version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3.0, shell=False)
                        if "schemathesis" not in ((pr.stdout or "") + (pr.stderr or "")).lower():
                            incompatible.append(str(p))
                            continue
                    except Exception:
                        continue

            ok, ver = detect_tool_version(p, bp["health_check"]["args"])
            if ok:
                resolved_path = str(p)
                resolved_ver = ver
                break
            else:
                incompatible.append(str(p))

        return resolved_path, resolved_ver, incompatible

    def inspect_all_tools(self, *, force_refresh: bool = False) -> dict[str, dict[str, Any]]:
        """Discover and classify all 81 registered tools in parallel without executing remote calls."""
        global _INSPECT_CACHE_DATA
        if not force_refresh and not self._install_failures:
            with _INSPECT_CACHE_LOCK:
                if _INSPECT_CACHE_DATA is not None and (time.monotonic() - _INSPECT_CACHE_DATA[0]) < 120.0:
                    return json.loads(json.dumps(_INSPECT_CACHE_DATA[1]))
                for cache_p in (RUNTIME_INSPECT_CACHE_PATH, MANIFEST_OUTPUT_PATH):
                    if not cache_p.is_file():
                        continue
                    try:
                        age_s = time.time() - cache_p.stat().st_mtime
                        if 0 <= age_s < 3600.0:
                            disk_doc = json.loads(cache_p.read_text(encoding="utf-8"))
                            disk_tools = disk_doc.get("tools")
                            if isinstance(disk_tools, dict) and len(disk_tools) == len(RAW_81_TOOL_BLUEPRINTS):
                                _INSPECT_CACHE_DATA = (time.monotonic(), disk_tools)
                                return json.loads(json.dumps(disk_tools))
                    except Exception:
                        pass

        import concurrent.futures as _cf

        def _inspect_one(raw: dict[str, Any]) -> tuple[str, dict[str, Any]]:
            entry = json.loads(json.dumps(raw))
            tid = entry["tool_id"]
            exe_path, ver, incompat_paths = self._resolve_candidates(entry)
            entry["executable_path"] = exe_path
            entry["installed_version"] = ver
            entry["incompatible_candidates"] = incompat_paths
            entry["collision_detected"] = bool(incompat_paths)

            is_installed = bool(exe_path)
            statuses: list[str] = []

            if tid in self._install_failures and not is_installed:
                statuses.append("INSTALLATION_FAILED")
                entry["installation_error"] = self._install_failures[tid]

            if is_installed:
                statuses.append("INSTALLED")
            elif incompat_paths:
                statuses.append("INCOMPATIBLE")
            else:
                statuses.append("MISSING")

            if entry.get("policy_disabled"):
                statuses.append("DISABLED_BY_POLICY")
                entry["enabled"] = False
            elif not is_installed:
                entry["enabled"] = False

            if entry.get("is_deprecated"):
                statuses.append("DEPRECATED")

            api_vars = entry.get("api_key_env_vars") or []
            if entry.get("auth_requirements") == "api_key_required":
                has_key = any(bool(os.environ.get(v, "").strip()) for v in api_vars)
                if not has_key:
                    statuses.append("REQUIRES_API_KEY")

            if entry.get("required_privileges") == "cap_net_raw_or_root":
                if not (is_installed and _has_cap_net_raw(exe_path)):
                    statuses.append("REQUIRES_PRIVILEGE")

            if entry.get("optional_tool"):
                statuses.append("OPTIONAL")

            if entry.get("policy_disabled"):
                primary_status = "DISABLED_BY_POLICY"
            elif tid in self._install_failures and not is_installed:
                primary_status = "INSTALLATION_FAILED"
            elif not is_installed and incompat_paths:
                primary_status = "INCOMPATIBLE"
            elif not is_installed:
                primary_status = "MISSING"
            elif "REQUIRES_API_KEY" in statuses:
                primary_status = "REQUIRES_API_KEY"
            elif "REQUIRES_PRIVILEGE" in statuses:
                primary_status = "REQUIRES_PRIVILEGE"
            elif "DEPRECATED" in statuses:
                primary_status = "DEPRECATED"
            else:
                primary_status = "INSTALLED"

            entry["primary_status"] = primary_status
            entry["statuses"] = list(dict.fromkeys(statuses))
            entry["is_installed"] = is_installed
            entry["integration_status"] = (
                "integrated_ready"
                if (is_installed and entry["enabled"] and primary_status in ("INSTALLED", "DEPRECATED"))
                else ("integrated_gated" if is_installed else "registered_unavailable")
            )
            return tid, entry

        with _cf.ThreadPoolExecutor(max_workers=8, thread_name_prefix="strix-p49-probe") as pool:
            pairs = list(pool.map(_inspect_one, RAW_81_TOOL_BLUEPRINTS))

        registry = {tid: entry for tid, entry in pairs}
        if not self._install_failures:
            with _INSPECT_CACHE_LOCK:
                _INSPECT_CACHE_DATA = (time.monotonic(), json.loads(json.dumps(registry)))
                if os.environ.get("STRIX_TEST_MODE") != "1":
                    try:
                        RUNTIME_INSPECT_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
                        tmp_p = RUNTIME_INSPECT_CACHE_PATH.with_suffix(".tmp")
                        tmp_p.write_text(json.dumps({"tools": registry}) + "\n", encoding="utf-8")
                        tmp_p.replace(RUNTIME_INSPECT_CACHE_PATH)
                    except Exception:
                        pass
        return registry

    def install_tool_safe(
        self,
        tool_id: str,
        *,
        dry_run: bool = False,
        allow_network: bool = True,
    ) -> dict[str, Any]:
        """
        Safely install a registered missing tool using trusted official package sources
        in user space (no root, no blind shell scripts, no system package overwrites).
        """
        reg = self.inspect_all_tools()
        if tool_id not in reg:
            return {
                "ok": False,
                "tool_id": tool_id,
                "status": "rejected_unregistered",
                "message": f"Tool '{tool_id}' is not in the authorized 81-tool STRIX Phase 4.9 registry.",
            }
        entry = reg[tool_id]
        if entry["is_installed"]:
            return {
                "ok": True,
                "tool_id": tool_id,
                "status": "already_installed",
                "executable_path": entry["executable_path"],
                "installed_version": entry["installed_version"],
                "message": f"{entry['display_name']} is already installed at {entry['executable_path']}.",
            }
        if entry.get("is_deprecated"):
            return {
                "ok": False,
                "tool_id": tool_id,
                "status": "DEPRECATED",
                "maintained_alternatives": entry.get("maintained_alternatives") or [],
                "message": (
                    f"{entry['display_name']} is deprecated upstream ({entry.get('deprecation_note')}). "
                    f"Use maintained alternatives: {', '.join(entry.get('maintained_alternatives') or [])}."
                ),
            }
        if not allow_network or self.offline:
            return {
                "ok": False,
                "tool_id": tool_id,
                "status": "offline_blocked",
                "message": "Offline mode enabled; network installation skipped.",
            }

        USER_BIN_TOOLS_DIR.mkdir(parents=True, exist_ok=True)
        LOCAL_BIN_DIR.mkdir(parents=True, exist_ok=True)

        cmd: list[str] = []
        env = _isolated_env()
        env["PATH"] = ":".join(str(p) for p in _search_paths())
        method_used = ""

        if entry.get("go_module") and shutil.which("go"):
            method_used = "go_install"
            env["GOBIN"] = str(USER_BIN_TOOLS_DIR)
            env["GOPATH"] = str(Path.home() / "go")
            cmd = [shutil.which("go") or "/usr/bin/go", "install", entry["go_module"]]
        elif entry.get("pipx_package") and shutil.which("pipx"):
            method_used = "pipx"
            cmd = [shutil.which("pipx") or "/usr/bin/pipx", "install", entry["pipx_package"]]
        elif entry.get("install_method") == "apt_deb_userspace" and entry.get("apt_package") and shutil.which("apt-get") and shutil.which("dpkg-deb"):
            method_used = "apt_deb_userspace"
            cmd = ["apt-get", "download", entry["apt_package"]]
        else:
            msg = (
                f"No non-root automated user-space installer configured for '{tool_id}' "
                f"(official upstream: {entry['official_upstream']}, method: {entry['install_method']})."
            )
            return {"ok": False, "tool_id": tool_id, "status": "manual_or_privileged_required", "message": msg}

        if dry_run:
            return {"ok": True, "tool_id": tool_id, "status": "dry_run_ready", "method": method_used, "argv": cmd}

        t0 = time.monotonic()
        sha256_verified = ""
        try:
            if method_used == "apt_deb_userspace":
                with tempfile.TemporaryDirectory(prefix=f"strix_deb_{tool_id}_") as td:
                    td_p = Path(td)
                    dl = subprocess.run(cmd, cwd=str(td_p), env=env, capture_output=True, text=True, timeout=90.0, shell=False)
                    if dl.returncode != 0:
                        err = f"apt-get download failed: {(dl.stderr or dl.stdout).strip()[:300]}"
                        self._install_failures[tool_id] = err
                        self._audit_install(tool_id, method_used, False, err)
                        return {"ok": False, "tool_id": tool_id, "status": "INSTALLATION_FAILED", "message": err}
                    debs = list(td_p.glob("*.deb"))
                    if not debs:
                        err = "No .deb artifact produced by apt-get download"
                        self._install_failures[tool_id] = err
                        return {"ok": False, "tool_id": tool_id, "status": "INSTALLATION_FAILED", "message": err}
                    deb_file = debs[0]
                    actual_sha = hashlib.sha256(deb_file.read_bytes()).hexdigest()
                    # Verify against official APT cache SHA256 record
                    ac = subprocess.run(["apt-cache", "show", entry["apt_package"]], capture_output=True, text=True, timeout=10.0, shell=False)
                    expected_shas = re.findall(r"^SHA256:\s*([0-9a-f]{64})\s*$", ac.stdout or "", re.M | re.I)
                    if expected_shas and actual_sha.lower() not in {s.lower() for s in expected_shas}:
                        err = f"APT SHA256 integrity mismatch for {deb_file.name}: {actual_sha}"
                        self._install_failures[tool_id] = err
                        self._audit_install(tool_id, method_used, False, err)
                        return {"ok": False, "tool_id": tool_id, "status": "INSTALLATION_FAILED", "message": err}
                    sha256_verified = actual_sha
                    ext_dir = td_p / "extracted"
                    ext_dir.mkdir()
                    ex = subprocess.run(["dpkg-deb", "-x", str(deb_file), str(ext_dir)], capture_output=True, text=True, timeout=30.0, shell=False)
                    if ex.returncode != 0:
                        err = f"dpkg-deb extraction failed: {(ex.stderr or '').strip()[:300]}"
                        self._install_failures[tool_id] = err
                        return {"ok": False, "tool_id": tool_id, "status": "INSTALLATION_FAILED", "message": err}
                    copied = []
                    for cand_bin in (ext_dir / "usr" / "bin").glob("*"):
                        if cand_bin.is_file():
                            dst = USER_BIN_TOOLS_DIR / cand_bin.name
                            shutil.copy2(cand_bin, dst)
                            os.chmod(dst, 0o755)
                            sym = LOCAL_BIN_DIR / cand_bin.name
                            if not sym.exists():
                                sym.symlink_to(dst)
                            copied.append(str(dst))
                    if not copied:
                        err = "Extracted .deb did not contain usr/bin executable"
                        self._install_failures[tool_id] = err
                        return {"ok": False, "tool_id": tool_id, "status": "INSTALLATION_FAILED", "message": err}
            else:
                proc = subprocess.run(
                    cmd,
                    cwd=str(STRIX_HOME),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=180.0,
                    shell=False,
                )
                if proc.returncode != 0:
                    err = redact_sensitive(((proc.stderr or "") + "\n" + (proc.stdout or "")).strip())[:400]
                    self._install_failures[tool_id] = err
                    self._audit_install(tool_id, method_used, False, err)
                    return {
                        "ok": False,
                        "tool_id": tool_id,
                        "status": "INSTALLATION_FAILED",
                        "method": method_used,
                        "message": f"Installation of {tool_id} via {method_used} failed: {err}",
                    }
                if method_used == "go_install":
                    for cand in entry["candidate_binaries"]:
                        bname = Path(cand).name
                        built = USER_BIN_TOOLS_DIR / bname
                        if built.is_file():
                            sym = LOCAL_BIN_DIR / bname
                            if not sym.exists():
                                sym.symlink_to(built)
                            sha256_verified = hashlib.sha256(built.read_bytes()).hexdigest()
        except Exception as exc:
            err = redact_sensitive(str(exc))[:400]
            self._install_failures[tool_id] = err
            self._audit_install(tool_id, method_used, False, err)
            return {"ok": False, "tool_id": tool_id, "status": "INSTALLATION_FAILED", "message": err}

        dur_ms = round((time.monotonic() - t0) * 1000.0, 1)
        updated = self.inspect_all_tools(force_refresh=True)[tool_id]
        if not updated["is_installed"]:
            err = f"Package command exited 0 but executable for '{tool_id}' was not found on PATH."
            self._install_failures[tool_id] = err
            self._audit_install(tool_id, method_used, False, err)
            return {"ok": False, "tool_id": tool_id, "status": "INSTALLATION_FAILED", "message": err}

        self._install_failures.pop(tool_id, None)
        self._audit_install(tool_id, method_used, True, f"Installed at {updated['executable_path']} ({updated['installed_version']})", sha256=sha256_verified)
        return {
            "ok": True,
            "tool_id": tool_id,
            "status": "INSTALLED",
            "method": method_used,
            "executable_path": updated["executable_path"],
            "installed_version": updated["installed_version"],
            "sha256": sha256_verified,
            "duration_ms": dur_ms,
        }

    def _audit_install(self, tool_id: str, method: str, ok: bool, detail: str, *, sha256: str = "") -> None:
        if os.environ.get("STRIX_TEST_MODE") == "1":
            return
        INSTALL_AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        rec = {
            "timestamp": utc_now(),
            "tool_id": tool_id,
            "method": method,
            "ok": ok,
            "sha256": sha256,
            "detail": redact_sensitive(detail),
        }
        with INSTALL_AUDIT_LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")

    def generate_dependency_report(self, *, persist: bool = True) -> dict[str, Any]:
        reg = self.inspect_all_tools()
        status_counts = {st: 0 for st in TOOL_STATUSES}
        primary_status_counts = {st: 0 for st in TOOL_STATUSES}
        by_category: dict[str, dict[str, int]] = {}

        for tid, t in reg.items():
            pst = t["primary_status"]
            primary_status_counts[pst] = primary_status_counts.get(pst, 0) + 1
            for st in t["statuses"]:
                if st in status_counts:
                    status_counts[st] += 1
            cat = t["category"]
            c_rec = by_category.setdefault(cat, {"total": 0, "installed": 0, "missing": 0, "deprecated": 0, "restricted": 0})
            c_rec["total"] += 1
            if t["is_installed"]:
                c_rec["installed"] += 1
            else:
                c_rec["missing"] += 1
            if t["is_deprecated"]:
                c_rec["deprecated"] += 1
            if t["execution_risk"] in ("high", "medium") or t.get("policy_disabled") or "REQUIRES_PRIVILEGE" in t["statuses"]:
                c_rec["restricted"] += 1

        report = {
            "schema_version": REGISTRY_SCHEMA_VERSION,
            "generated_at": utc_now(),
            "offline_check": self.offline,
            "summary": {
                "total_requested": len(RAW_81_TOOL_BLUEPRINTS),
                "total_registered": len(reg),
                "total_installed": sum(1 for t in reg.values() if t["is_installed"]),
                "total_missing": sum(1 for t in reg.values() if not t["is_installed"]),
                "total_enabled": sum(1 for t in reg.values() if t["enabled"]),
                "total_disabled": sum(1 for t in reg.values() if not t["enabled"]),
                "total_deprecated": sum(1 for t in reg.values() if t["is_deprecated"]),
                "total_restricted": sum(
                    1
                    for t in reg.values()
                    if t["execution_risk"] == "high"
                    or t.get("policy_disabled")
                    or "REQUIRES_PRIVILEGE" in t["statuses"]
                    or "REQUIRES_API_KEY" in t["statuses"]
                ),
                "httpx_collision_detected": bool(reg["httpx"].get("collision_detected")),
                "httpx_resolved_executable": reg["httpx"].get("executable_path", ""),
                "httpx_incompatible_binaries": reg["httpx"].get("incompatible_candidates", []),
            },
            "primary_status_counts": primary_status_counts,
            "status_tag_counts": status_counts,
            "by_category": by_category,
            "tools": reg,
        }
        if persist and os.environ.get("STRIX_TEST_MODE") != "1":
            MANIFEST_OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
            MANIFEST_OUTPUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            DEPENDENCY_REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return report


def validate_registry_schema(registry_payload: dict[str, Any]) -> dict[str, Any]:
    """Validate centralized 81-tool registry schema version and all 23 mandatory fields per entry."""
    errors: list[str] = []
    if registry_payload.get("schema_version") != REGISTRY_SCHEMA_VERSION:
        errors.append(f"Unexpected schema_version: {registry_payload.get('schema_version')}")

    tools = registry_payload.get("tools")
    if not isinstance(tools, dict):
        return {"valid": False, "errors": ["Registry 'tools' field must be a dict keyed by tool_id."]}

    if len(tools) != 81:
        errors.append(f"Expected 81 registered tools, found {len(tools)}")

    seen_ids: set[str] = set()
    for tid, entry in tools.items():
        if tid in seen_ids:
            errors.append(f"Duplicate tool_id: {tid}")
        seen_ids.add(tid)
        for req_field in REQUIRED_23_TOOL_FIELDS:
            if req_field not in entry:
                errors.append(f"{tid}: missing required field '{req_field}'")
        if entry.get("tool_id") != tid:
            errors.append(f"{tid}: tool_id mismatch '{entry.get('tool_id')}'")
        if not isinstance(entry.get("supported_os"), list) or not entry.get("supported_os"):
            errors.append(f"{tid}: supported_os must be a non-empty list")
        if not isinstance(entry.get("input_formats"), list) or not entry.get("input_formats"):
            errors.append(f"{tid}: input_formats must be a non-empty list")
        if not isinstance(entry.get("output_formats"), list) or not entry.get("output_formats"):
            errors.append(f"{tid}: output_formats must be a non-empty list")
        if not isinstance(entry.get("agent_capabilities"), list) or not entry.get("agent_capabilities"):
            errors.append(f"{tid}: agent_capabilities must be a non-empty list")
        for cap in (entry.get("agent_capabilities") or []):
            if cap not in SECTION6_CAPABILITY_MATRIX:
                errors.append(f"{tid}: unknown capability '{cap}'")
        if entry.get("output_parser") not in REGISTERED_PARSER_NAMES:
            errors.append(f"{tid}: unregistered output_parser '{entry.get('output_parser')}'")
        if entry.get("primary_status") not in TOOL_STATUSES:
            errors.append(f"{tid}: invalid primary_status '{entry.get('primary_status')}'")
        if not isinstance(entry.get("timeout_sec"), int) or entry.get("timeout_sec", 0) <= 0:
            errors.append(f"{tid}: timeout_sec must be a positive integer")
        if not isinstance(entry.get("cancellation_support"), bool):
            errors.append(f"{tid}: cancellation_support must be bool")
        if not isinstance(entry.get("enabled"), bool):
            errors.append(f"{tid}: enabled must be bool")

    return {"valid": len(errors) == 0, "tool_count": len(tools), "errors": errors}


def build_agent_tool_mapping_report(
    registry: dict[str, dict[str, Any]] | None = None,
    *,
    persist: bool = True,
) -> dict[str, Any]:
    """
    Section 6 Audit: Map the 81 registered CLI tools & 29 logical capabilities onto the
    actual 62 registered STRIX specialists (`AG-01`..`AG-16` + `AG-02-A`..`AG-16-B`).
    """
    reg = registry or ToolDependencyManager(offline=True).inspect_all_tools()

    # Map tool aliases in specialist_registry (e.g. httpx-toolkit -> httpx, testssl.sh -> testssl)
    alias_to_tid = {
        "httpx-toolkit": "httpx",
        "testssl.sh": "testssl",
        "osv-scanner": "osv_scanner",
        "git-dumper": "gitdumper",
        "git-hound": "githound",
        "graphql-cop": "graphql_cop",
        "interactsh-client": "interactsh",
        "rg": "ripgrep",
    }

    agents_summary: dict[str, dict[str, Any]] = {}
    agents_without_tools: list[str] = []

    for aid, spec in SPECIALIST_REGISTRY_BY_ID.items():
        raw_tools = list(spec.get("preferred_tools") or spec.get("available_tools") or [])
        norm_tools: list[str] = []
        installed_for_agent: list[str] = []
        for rt in raw_tools:
            tid = alias_to_tid.get(rt, rt)
            if tid not in norm_tools:
                norm_tools.append(tid)
            if tid in reg and reg[tid]["is_installed"] and tid not in installed_for_agent:
                installed_for_agent.append(tid)
            elif rt in ("dig", "host", "jsluice") and shutil.which(rt) and rt not in installed_for_agent:
                installed_for_agent.append(rt)

        caps_for_agent = [
            cap_id
            for cap_id, cmeta in SECTION6_CAPABILITY_MATRIX.items()
            if aid in cmeta["assigned_agents"]
        ]
        if not norm_tools:
            agents_without_tools.append(aid)

        agents_summary[aid] = {
            "agent_id": aid,
            "agent_name": spec["agent_name"],
            "team_id": spec["team_id"],
            "is_subagent": bool(spec.get("is_subagent")),
            "specialty": spec["specialty"],
            "assigned_capabilities": caps_for_agent,
            "configured_tools": norm_tools,
            "installed_tools": installed_for_agent,
            "methodology_count": len(spec.get("relevant_methodology_ids") or []),
        }

    tools_without_capabilities = [
        tid for tid, t in reg.items() if not (t.get("agent_capabilities") or [])
    ]

    # Identify capabilities where NO primary tool is currently installed on host
    unsupported_or_degraded_capabilities: list[dict[str, Any]] = []
    for cap_id, cmeta in SECTION6_CAPABILITY_MATRIX.items():
        prim_inst = [t for t in cmeta["primary_tools"] if reg.get(t, {}).get("is_installed")]
        sec_inst = [t for t in cmeta["secondary_tools"] if reg.get(t, {}).get("is_installed")]
        if not prim_inst:
            unsupported_or_degraded_capabilities.append({
                "capability": cap_id,
                "primary_tools": cmeta["primary_tools"],
                "installed_primary": prim_inst,
                "installed_secondary_fallbacks": sec_inst,
                "status": "fallback_only" if sec_inst else "unsupported_missing_binaries",
            })

    # Document intentional hierarchical overlap (Team Lead + its own specialized Subagents)
    hierarchical_shared_mappings: list[dict[str, Any]] = []
    for cap_id, cmeta in SECTION6_CAPABILITY_MATRIX.items():
        leads = [a for a in cmeta["assigned_agents"] if not SPECIALIST_REGISTRY_BY_ID.get(a, {}).get("is_subagent")]
        subs = [a for a in cmeta["assigned_agents"] if SPECIALIST_REGISTRY_BY_ID.get(a, {}).get("is_subagent")]
        if leads and subs:
            hierarchical_shared_mappings.append({
                "capability": cap_id,
                "team_leads": leads,
                "specialist_subagents": subs,
                "coordination_rule": "Team Lead delegates to leaf subagents via specialists_are_compatible() + scheduler dedup_key suppression.",
            })

    # Verify independent verification team (AG-12 + subagents) has installed verification tools
    verif_agents = ["AG-12", "AG-12-A", "AG-12-B", "AG-12-C", "AG-15", "AG-15-A"]
    missing_verif_caps = [
        va for va in verif_agents if not agents_summary.get(va, {}).get("installed_tools")
    ]

    report = {
        "schema_version": REGISTRY_SCHEMA_VERSION,
        "generated_at": utc_now(),
        "total_registered_agents": len(SPECIALIST_REGISTRY_BY_ID),
        "total_team_leads": len(UNIFIED_SPECIALIST_TEAMS),
        "total_subagents": len(SPECIALIST_REGISTRY_BY_ID) - len(UNIFIED_SPECIALIST_TEAMS),
        "total_correctly_mapped_agents": len(SPECIALIST_REGISTRY_BY_ID) - len(agents_without_tools),
        "total_unmapped_agents": len(agents_without_tools),
        "capabilities_total": len(SECTION6_CAPABILITY_MATRIX),
        "capability_matrix": SECTION6_CAPABILITY_MATRIX,
        "agents": agents_summary,
        "gap_analysis": {
            "agents_without_tools": agents_without_tools,
            "tools_without_assigned_capabilities": tools_without_capabilities,
            "degraded_or_fallback_capabilities": unsupported_or_degraded_capabilities,
            "duplicate_or_hierarchical_responsibilities": hierarchical_shared_mappings,
            "redundant_agent_mappings": [],
            "missing_verification_capabilities": missing_verif_caps,
        },
    }
    if persist and os.environ.get("STRIX_TEST_MODE") != "1":
        AGENT_MAPPING_REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
        AGENT_MAPPING_REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


# ==============================================================================
# SECTION 7 & 8: 5-MODE POLICY GATE & UNIFIED STRUCTURED-ARGV EXECUTOR
# ==============================================================================

# Permanently prohibited destructive / DoS / OS-shell / persistence / credential-flooding flags
PROHIBITED_ARGUMENT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^--os-(?:shell|pwn|bof|cmd|smbrelay)$", re.I), "unrestricted_os_exploitation_prohibited"),
    (re.compile(r"^--(?:sql-shell|priv-esc|file-write|file-dest)$", re.I), "unauthorized_exploitation_or_write_prohibited"),
    (re.compile(r"^--(?:flood|dos|stress|nuke|rm-rf)$", re.I), "denial_of_service_or_destructive_flag_prohibited"),
    (re.compile(r"[\x00]"), "nul_byte_in_argument_prohibited"),
)

_SHELL_WRAPPER_BINARIES: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh"})


@dataclass
class CancellationToken:
    """Cooperative + preemptive process-group cancellation token for tool executions."""
    reason: str = ""
    _event: threading.Event = field(default_factory=threading.Event)

    def cancel(self, reason: str = "operator_cancelled") -> None:
        self.reason = reason
        self._event.set()

    @property
    def is_cancelled(self) -> bool:
        return self._event.is_set()


class TokenBucketRateLimiter:
    """Thread-safe per-project request/execution rate limiter."""

    def __init__(self, rate_per_sec: float = 5.0) -> None:
        self.rate = max(0.2, float(rate_per_sec))
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def acquire(self, cancel_token: CancellationToken | None = None) -> bool:
        with self._lock:
            now = time.monotonic()
            wait_s = max(0.0, self._next_allowed - now)
            interval = 1.0 / self.rate
            self._next_allowed = max(now, self._next_allowed) + interval
        if wait_s > 0:
            deadline = time.monotonic() + min(wait_s, 5.0)
            while time.monotonic() < deadline:
                if cancel_token and cancel_token.is_cancelled:
                    return False
                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        return not (cancel_token and cancel_token.is_cancelled)


class ToolPolicyEnforcer:
    """
    Section 8 Scope & 5-Mode Engagement Policy Gate.
    Separates execution into:
      1. offline_analysis
      2. passive_discovery
      3. authorized_low_impact
      4. controlled_lab_validation
      5. restricted_approval_required
    """

    def __init__(
        self,
        manifest: ScopeManifest,
        *,
        project_dir: Path | None = None,
        max_executions_budget: int = 500,
    ) -> None:
        self.manifest = manifest
        self.project_dir = project_dir
        self.max_executions_budget = max(1, int(max_executions_budget))
        self.executions_used = 0
        self._budget_lock = threading.Lock()

    def validate_dns_and_ip(self, target: str, execution_mode: str) -> tuple[bool, str]:
        """Validate target hostname DNS resolution and enforce private/reserved/IMDS IP restrictions."""
        raw = str(target or "").strip()
        if not raw:
            return False, "empty_target"

        parsed = urllib.parse.urlsplit(raw if "://" in raw else f"http://{raw}")
        host = (parsed.hostname or "").strip().strip("[]").lower()
        if not host:
            return False, "unparseable_target_host"

        # Check allowed protocol schemes if URL has explicit scheme
        if "://" in raw:
            scheme = parsed.scheme.lower()
            allowed_schemes = [s.lower() for s in (self.manifest.approved_schemes or ["http", "https"])]
            if scheme not in allowed_schemes:
                return False, f"protocol_not_allowed:{scheme}"

        # Determine if loopback/local-lab is explicitly authorized by ScopeManifest
        approved_cidrs = []
        for r in (self.manifest.approved_ip_ranges or []):
            try:
                approved_cidrs.append(ipaddress.ip_network(r, strict=False))
            except ValueError:
                pass
        prim = (self.manifest.primary_domain or "").strip().lower().split(":", 1)[0]
        subs = {s.strip().lower().split(":", 1)[0] for s in (self.manifest.authorized_subdomains or [])}
        loopback_explicitly_authorized = (
            prim in ("127.0.0.1", "localhost", "::1")
            or "127.0.0.1" in subs
            or "localhost" in subs
            or any(ipaddress.ip_address("127.0.0.1") in net for net in approved_cidrs if net.version == 4)
        )
        is_lab = (
            execution_mode == "controlled_lab_validation"
            or self.manifest.environment == "local-lab"
            or getattr(self.manifest, "authorization_mode", "") == "lab"
        )

        def _check_ip_obj(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, label: str) -> tuple[bool, str]:
            mapped = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
            # Cloud IMDS / link-local (169.254.0.0/16, fe80::/10) is ALWAYS blocked
            if mapped.is_link_local:
                return False, f"link_local_imds_blocked:{label}->{mapped}"
            if any(mapped in net for net in approved_cidrs if net.version == mapped.version):
                return True, "explicit_approved_ip_range"
            if mapped.is_loopback:
                if loopback_explicitly_authorized:
                    return True, "loopback_explicitly_authorized"
                return False, f"loopback_not_authorized:{label}->{mapped}"
            if mapped.is_private or mapped.is_reserved or mapped.is_multicast:
                if is_lab and loopback_explicitly_authorized and str(mapped).startswith("127."):
                    return True, "lab_loopback_authorized"
                return False, f"private_or_reserved_ip_blocked:{label}->{mapped}"
            return True, "public_ip_ok"

        try:
            lit_ip = ipaddress.ip_address(host)
            return _check_ip_obj(lit_ip, host)
        except ValueError:
            pass

        if host == "localhost":
            return _check_ip_obj(ipaddress.ip_address("127.0.0.1"), "localhost")

        # Offline or synthetic `.example` / `.test` non-resolvable test domains: check scope first
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for inf in infos[:10]:
                ip_s = inf[4][0].split("%", 1)[0]
                ip_obj = ipaddress.ip_address(ip_s)
                ok_ip, why_ip = _check_ip_obj(ip_obj, host)
                if not ok_ip:
                    return False, why_ip
        except OSError:
            # DNS unresolvable at preflight is allowed to fail honestly during tool execution if domain itself is in scope
            pass
        return True, "dns_and_ip_validated"

    def validate_redirect_destination(self, redirect_url: str, execution_mode: str = "authorized_low_impact") -> tuple[bool, str]:
        """Validate an HTTP redirect destination against ScopeManifest & DNS/private-IP guards."""
        ok_sc, why_sc = is_in_scope(redirect_url, self.manifest)
        if not ok_sc:
            return False, f"redirect_out_of_scope:{why_sc}"
        return self.validate_dns_and_ip(redirect_url, execution_mode)

    def evaluate(
        self,
        tool_entry: dict[str, Any],
        argv: list[str],
        *,
        target: str,
        execution_mode: str,
        cwd: Path,
        approval_confirmed: bool = False,
        consume_budget: bool = True,
    ) -> tuple[bool, str]:
        """
        Comprehensive pre-execution authorization & policy check.
        Returns `(allowed: bool, reason: str)`. Never allows policy bypass.
        """
        # 1. Emergency stop check
        if self.project_dir and check_emergency_stop(self.project_dir):
            return False, "policy_blocked:emergency_stop_active"

        # 2. Validate engagement mode
        if execution_mode not in ENGAGEMENT_MODES:
            return False, f"policy_blocked:invalid_execution_mode:{execution_mode}"

        # 3. Validate structured argv (no shell interpolation, no shell wrappers, no prohibited flags)
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            return False, "policy_blocked:argv_must_be_nonempty_string_list"

        exe_base = Path(argv[0]).name.lower()
        if exe_base in _SHELL_WRAPPER_BINARIES:
            return False, f"policy_blocked:shell_wrapper_prohibited:{exe_base}"

        for arg in argv:
            if "\n" in arg or "\r" in arg:
                return False, "policy_blocked:multiline_control_char_in_argv"
            for pat, reason in PROHIBITED_ARGUMENT_PATTERNS:
                if pat.search(arg):
                    return False, f"policy_blocked:{reason}:{arg[:40]}"
            # Masscan rate cap enforcement
            if tool_entry["tool_id"] == "masscan" and arg.startswith("--rate"):
                parts = arg.split("=", 1)
                if len(parts) == 2 and parts[1].isdigit() and int(parts[1]) > 100:
                    return False, "policy_blocked:masscan_rate_exceeds_safe_cap"

        if tool_entry["tool_id"] == "masscan" and "--rate" in argv:
            idx = argv.index("--rate")
            if idx + 1 < len(argv) and argv[idx + 1].isdigit() and int(argv[idx + 1]) > 100:
                return False, "policy_blocked:masscan_rate_exceeds_safe_cap"

        # 4. Working directory validation
        if not isinstance(cwd, Path) or not cwd.is_dir():
            return False, "policy_blocked:invalid_working_directory"

        # 5. Tool enabled & policy check
        if tool_entry.get("policy_disabled") and execution_mode not in ("controlled_lab_validation", "restricted_approval_required"):
            return False, f"policy_blocked:tool_disabled_by_policy:{tool_entry['tool_id']}"
        if not tool_entry.get("enabled") and not tool_entry.get("policy_disabled"):
            return False, f"policy_blocked:tool_not_enabled_or_missing:{tool_entry['tool_id']}"

        # 6. Prevent automatic escalation from passive_discovery / offline_analysis into active/intrusive tools!
        allowed_modes = tool_entry.get("allowed_execution_modes") or []
        if execution_mode not in allowed_modes:
            return False, f"policy_blocked:mode_{execution_mode}_disallows_tool_{tool_entry['tool_id']}_risk_{tool_entry['execution_risk']}"

        # 7. High-risk / restricted operations require explicit approval or controlled lab validation
        if tool_entry["execution_risk"] == "high":
            if execution_mode == "controlled_lab_validation":
                # Controlled lab validation MUST target local-lab / loopback only!
                ok_lab, why_lab = self.validate_dns_and_ip(target, execution_mode)
                if not ok_lab or "loopback" not in why_lab and self.manifest.environment != "local-lab":
                    return False, f"policy_blocked:high_risk_tool_outside_controlled_lab:{why_lab}"
            elif execution_mode == "restricted_approval_required":
                if not (approval_confirmed and self.manifest.allow_intrusive_testing and self.manifest.authorization_confirmed):
                    return False, "policy_blocked:restricted_approval_required_not_granted"
            else:
                return False, f"policy_blocked:high_risk_tool_blocked_in_{execution_mode}"

        # 8. Testing window check for network-capable modes
        net_req = tool_entry.get("network_requirements", "outbound_scoped")
        if net_req != "none" and execution_mode != "offline_analysis":
            ok_win, win_why = within_testing_window(self.manifest.testing_window_utc)
            if not ok_win:
                return False, f"policy_blocked:outside_testing_window:{self.manifest.testing_window_utc}:{win_why}"

        # 9. Offline mode strictly blocks network-only tools AND any remote network URL target
        if execution_mode == "offline_analysis":
            if net_req in ("outbound_scoped", "passive_osint", "outbound_webhook_optional"):
                return False, f"policy_blocked:network_tool_disallowed_in_offline_mode:{tool_entry['tool_id']}"
            if str(target or "").strip().lower().startswith(("http://", "https://", "ws://", "wss://", "grpc://")):
                return False, f"policy_blocked:remote_url_target_disallowed_in_offline_mode:{tool_entry['tool_id']}"

        # 10. Target Scope & DNS/IP Validation
        if net_req == "none" or (
            net_req in ("optional_outbound", "local_proxy_or_offline_flow")
            and (execution_mode == "offline_analysis" or not target or Path(str(target)).exists() or not str(target).startswith(("http://", "https://")))
        ):
            # Local repo / data file validation: prevent scanning unauthorized system dirs like /etc or /root
            if target and (str(target).startswith("/") or Path(str(target)).exists()):
                rp = Path(str(target)).resolve()
                forbidden_prefixes = ("/etc", "/root", "/proc", "/sys", "/boot", "/var/lib/docker")
                if any(str(rp) == fp or str(rp).startswith(fp + "/") for fp in forbidden_prefixes):
                    return False, f"policy_blocked:unauthorized_local_filesystem_target:{rp}"
        else:
            if not self.manifest.authorization_confirmed and execution_mode not in ("passive_discovery",):
                return False, "policy_blocked:authorization_not_confirmed_in_scope_manifest"
            ok_scope, scope_why = is_in_scope(target, self.manifest)
            if not ok_scope:
                # Check if passive OSINT tool querying passive reference service
                if execution_mode == "passive_discovery" and self.manifest.passive_discovery_allowed:
                    ok_pr, pr_why = is_passive_reference_service(target, method="GET")
                    if not ok_pr:
                        return False, f"policy_blocked:out_of_scope:{scope_why}"
                else:
                    return False, f"policy_blocked:out_of_scope:{scope_why}"

            ok_dns, dns_why = self.validate_dns_and_ip(target, execution_mode)
            if not ok_dns:
                return False, f"policy_blocked:{dns_why}"

        # 11. Request / Execution budget check
        if consume_budget:
            with self._budget_lock:
                if self.executions_used >= self.max_executions_budget:
                    return False, f"policy_blocked:execution_budget_exhausted:{self.max_executions_budget}"
                self.executions_used += 1

        return True, f"allowed:{execution_mode}"


class UnifiedToolExecutor:
    """
    Section 7 Centralized CLI Tool Execution Interface.
    All agent tool invocations pass through this executor:
      - Structured argument arrays (`shell=False` always).
      - Policy & scope validation via `ToolPolicyEnforcer`.
      - Process-group isolation, resource limits, timeout, and cancellation cleanup.
      - Bounded stdout/stderr capture & secret redaction.
      - Untrusted external output envelope (never executes commands found in output).
      - Automatic 12-record parsing & 13-entity SQLite persistence.
    """

    def __init__(
        self,
        store: AssessmentStateStore,
        manifest: ScopeManifest,
        *,
        run_id: str = "",
        dependency_manager: ToolDependencyManager | None = None,
        max_executions_budget: int = 500,
        max_concurrency: int | None = None,
        max_output_bytes: int = 2 * 1024 * 1024,
    ) -> None:
        self.store = store
        self.manifest = manifest
        self.run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
        self.dep_manager = dependency_manager or ToolDependencyManager(offline=True)
        self.registry = self.dep_manager.inspect_all_tools()
        self.adapter_schemas: dict[str, dict[str, Any]] = dict(ADAPTER_SCHEMAS)
        self.policy = ToolPolicyEnforcer(
            manifest,
            project_dir=store.project_dir,
            max_executions_budget=max_executions_budget,
        )
        conc = max(1, int(max_concurrency if max_concurrency is not None else (manifest.max_concurrency or 3)))
        self._semaphore = threading.Semaphore(conc)
        self._rate_limiter = TokenBucketRateLimiter(rate_per_sec=float(manifest.max_requests_per_sec or 5))
        self.max_output_bytes = max(4096, int(max_output_bytes))
        self._running_lock = threading.Lock()
        self._running_execs: dict[str, dict[str, Any]] = {}

    @property
    def running_count(self) -> int:
        with self._running_lock:
            return len(self._running_execs)

    def list_supported_adapters(
        self,
        *,
        scope_mode: str = "",
        include_approval_gated: bool = True,
        check_availability: bool = False,
    ) -> list[dict[str, Any]]:
        """Return normalized metadata for all 54 typed ADAPTER_SCHEMAS entries."""
        sm_filter = str(scope_mode or "").strip().lower()
        items: list[dict[str, Any]] = []
        for name in sorted(self.adapter_schemas):
            schema = self.adapter_schemas[name]
            sm = str(schema.get("scope_mode") or "")
            req_app = bool(schema.get("requires_approval"))
            if sm_filter and sm.lower() != sm_filter:
                continue
            if not include_approval_gated and req_app:
                continue
            rec: dict[str, Any] = {
                "tool_name": name,
                "binary": str(schema.get("binary") or name),
                "version_flag": str(schema.get("version_flag") or "--version"),
                "scope_mode": sm,
                "requires_approval": req_app,
                "category": str(schema.get("category") or ""),
            }
            if check_availability:
                bp = _resolve_tool_binary(name)
                rec["available"] = bool(bp)
                rec["resolved_path"] = bp
            items.append(rec)
        return items

    def _validate_adapter_policy(
        self,
        canon_name: str,
        schema: dict[str, Any],
        *,
        target: str,
        execution_mode: str,
        approved: bool,
        stdin_text: str | None = None,
        amass_mode: str = "enum",
        consume_budget: bool = True,
    ) -> tuple[bool, str, bool]:
        """Fail-closed policy, ScopeManifest, approval, and budget gate for typed adapters."""
        if self.store.project_dir and check_emergency_stop(self.store.project_dir):
            return False, "policy_blocked:emergency_stop_active", False

        if execution_mode not in ENGAGEMENT_MODES:
            return False, f"policy_blocked:invalid_execution_mode:{execution_mode}", False

        scope_mode = str(schema.get("scope_mode") or "")
        req_app = bool(schema.get("requires_approval"))
        if req_app:
            if execution_mode in ("offline_analysis", "passive_discovery"):
                return (
                    False,
                    f"policy_blocked:approval_gated_adapter_disallowed_in_{execution_mode}:{canon_name}",
                    True,
                )
            if not approved:
                return False, f"policy_blocked:human_approval_required:{canon_name}", True

        if scope_mode == "usb_device":
            if not self.manifest.authorization_confirmed:
                return False, "policy_blocked:authorization_not_confirmed_in_scope_manifest", req_app
            ok_win, win_why = within_testing_window(self.manifest.testing_window_utc)
            if not ok_win:
                return False, f"policy_blocked:outside_testing_window:{self.manifest.testing_window_utc}:{win_why}", req_app
            raw_dev = str(target or "").strip()
            if not raw_dev or raw_dev.lower().startswith(("http://", "https://")) or any(
                c in raw_dev for c in (";", "|", "&", "$", "`", "\n", "\r", "\x00")
            ):
                return False, f"policy_blocked:invalid_usb_device_target:{raw_dev}", req_app
        elif scope_mode in ("url", "host", "public_domain"):
            is_amass_oam = canon_name == "amass" and amass_mode == "oam_self_test"
            if not is_amass_oam:
                if execution_mode == "offline_analysis":
                    return False, f"policy_blocked:network_adapter_disallowed_in_offline_mode:{canon_name}", False
                if not self.manifest.authorization_confirmed and execution_mode != "passive_discovery":
                    return False, "policy_blocked:authorization_not_confirmed_in_scope_manifest", False
                ok_win, win_why = within_testing_window(self.manifest.testing_window_utc)
                if not ok_win:
                    return False, f"policy_blocked:outside_testing_window:{self.manifest.testing_window_utc}:{win_why}", False
                ok_sc, sc_why = is_in_scope(target, self.manifest)
                if not ok_sc:
                    return False, f"policy_blocked:out_of_scope:{sc_why}", False
                if scope_mode in ("url", "host"):
                    ok_dns, dns_why = self.policy.validate_dns_and_ip(target, execution_mode)
                    if not ok_dns:
                        return False, f"policy_blocked:{dns_why}", False
        elif scope_mode in ("local_dir", "local_or_stdin"):
            if not (canon_name == "jsluice" and stdin_text is not None):
                raw_t = str(target or "").strip()
                if not raw_t:
                    return False, "policy_blocked:empty_local_target", False
                rp = str(Path(raw_t).expanduser().resolve())
                home = Path.home()
                strix_dir = STRIX_HOME
                forbidden_prefixes = (
                    "/etc", "/root", "/proc", "/sys", "/boot", "/var/lib/docker", "/dev",
                    str(home / ".ssh"), str(home / ".gnupg"), str(home / ".aws"),
                    str(strix_dir / "auth_profiles"), str(strix_dir / "strix_config.json"),
                    str(strix_dir / "cli-config.json"), str(strix_dir / ".env"),
                )
                if rp == "/" or any(rp == fp or rp.startswith(fp + "/") for fp in forbidden_prefixes):
                    return False, f"policy_blocked:unauthorized_local_filesystem_target:{rp}", False

        if consume_budget:
            with self.policy._budget_lock:
                if self.policy.executions_used >= self.policy.max_executions_budget:
                    return False, f"policy_blocked:execution_budget_exhausted:{self.policy.max_executions_budget}", False
                self.policy.executions_used += 1

        return True, f"allowed_adapter:{execution_mode}", False

    @staticmethod
    def _classify_outcome_safe(
        exec_rec: dict[str, Any],
        *,
        security_property: str = "",
        probe_token: str = "",
    ) -> dict[str, Any]:
        try:
            from nexus.unified_brain import UnifiedBrain

            return UnifiedBrain.classify_tool_execution_outcome(
                exec_rec,
                security_property=security_property,
                probe_token=probe_token,
            )
        except Exception as exc:
            return {
                "canonical_outcome": "EXECUTION_FAILED",
                "outcome_class": "execution_failure",
                "proves_absence_of_issue": False,
                "should_try_fallback_tool": False,
                "http_status": None,
                "detail": f"Outcome classification fallback: {exc}",
            }

    def execute_adapter(
        self,
        tool_name: str,
        target: str,
        *,
        agent_id: str = "AG-01",
        execution_mode: str = "authorized_low_impact",
        approved: bool = False,
        record_type: str = "A",
        port: int = 443,
        stdin_text: str | None = None,
        jsluice_mode: str = "urls",
        amass_mode: str = "enum",
        timeout_sec: float | None = None,
        methodology_id: str = "",
        phase_id: str = "P05",
        cancel_token: CancellationToken | None = None,
        suppress_duplicates: bool = False,
        security_property: str = "",
        probe_token: str = "",
        classify_outcome: bool = True,
    ) -> dict[str, Any]:
        """
        Execute any of the 54 typed ADAPTER_SCHEMAS via `run_verified_defensive_tool`
        with fail-closed ScopeManifest + approval enforcement, normalized SQLite
        evidence/execution persistence, and UnifiedBrain outcome classification.
        """
        exec_id = new_id("EXEC")
        started_at = utc_now()
        canon_agent = resolve_specialist_id(agent_id, default=agent_id or "AG-01")
        raw_name = str(tool_name or "").strip()
        canon_name = "httpx-toolkit" if raw_name == "httpx" else raw_name

        if canon_name not in self.adapter_schemas:
            out_unk = self._record_terminal(
                exec_id=exec_id,
                tool_id=raw_name,
                tool_version="",
                agent_id=canon_agent,
                argv=[raw_name, str(target or "")],
                target=str(target or ""),
                execution_mode=execution_mode,
                started_at=started_at,
                duration_ms=0.0,
                exit_code=-1,
                execution_status="policy_blocked",
                policy_decision=f"policy_blocked:unknown_adapter:{raw_name}",
                scope_verified=False,
                raw_stdout="",
                raw_stderr=f"Unknown adapter schema: {raw_name}",
                parser_format="plain_text",
                methodology_id=methodology_id,
                cancelled=False,
            )
            out_unk.update({
                "policy_blocked": True,
                "blocked": True,
                "adapter_name": raw_name,
                "scope_mode": "",
                "requires_approval": False,
                "requires_human_approval": False,
                "adapter_result": {"ok": False, "tool": raw_name, "error": f"tool_not_in_defensive_allowlist:{raw_name}"},
            })
            if classify_outcome:
                out_unk["outcome_classification"] = self._classify_outcome_safe(
                    out_unk, security_property=security_property, probe_token=probe_token
                )
            return out_unk

        schema = self.adapter_schemas[canon_name]
        scope_mode = str(schema.get("scope_mode") or "")
        req_app = bool(schema.get("requires_approval"))

        allowed, pol_reason, needs_app = self._validate_adapter_policy(
            canon_name,
            schema,
            target=str(target or ""),
            execution_mode=execution_mode,
            approved=approved,
            stdin_text=stdin_text,
            amass_mode=amass_mode,
            consume_budget=True,
        )
        if not allowed:
            err_rc = -5 if needs_app else -3
            out_blk = self._record_terminal(
                exec_id=exec_id,
                tool_id=canon_name,
                tool_version="",
                agent_id=canon_agent,
                argv=[canon_name, str(target or "")],
                target=str(target or ""),
                execution_mode=execution_mode,
                started_at=started_at,
                duration_ms=0.0,
                exit_code=err_rc,
                execution_status="policy_blocked",
                policy_decision=pol_reason,
                scope_verified=False,
                raw_stdout="",
                raw_stderr=pol_reason,
                parser_format="tool_specific",
                methodology_id=methodology_id,
                cancelled=False,
            )
            out_blk.update({
                "policy_blocked": True,
                "blocked": True,
                "adapter_name": canon_name,
                "scope_mode": scope_mode,
                "requires_approval": req_app,
                "requires_human_approval": needs_app,
                "adapter_result": {
                    "ok": False,
                    "tool": canon_name,
                    "requires_human_approval": needs_app,
                    "error": pol_reason,
                },
            })
            if classify_outcome:
                out_blk["outcome_classification"] = self._classify_outcome_safe(
                    out_blk, security_property=security_property, probe_token=probe_token
                )
            return out_blk

        if cancel_token and cancel_token.is_cancelled:
            out_can = self._record_terminal(
                exec_id=exec_id,
                tool_id=canon_name,
                tool_version="",
                agent_id=canon_agent,
                argv=[canon_name, str(target or "")],
                target=str(target or ""),
                execution_mode=execution_mode,
                started_at=started_at,
                duration_ms=0.0,
                exit_code=-15,
                execution_status="cancelled",
                policy_decision=pol_reason,
                scope_verified=True,
                raw_stdout="",
                raw_stderr=f"Cancelled prior to start: {cancel_token.reason}",
                parser_format="tool_specific",
                methodology_id=methodology_id,
                cancelled=True,
            )
            out_can.update({
                "adapter_name": canon_name,
                "scope_mode": scope_mode,
                "requires_approval": req_app,
                "requires_human_approval": False,
                "adapter_result": {"ok": False, "tool": canon_name, "error": "cancelled"},
            })
            if classify_outcome:
                out_can["outcome_classification"] = self._classify_outcome_safe(
                    out_can, security_property=security_property, probe_token=probe_token
                )
            return out_can

        dedup_key = hashlib.sha256(
            json.dumps(
                {
                    "adapter": canon_name,
                    "target": str(target or ""),
                    "mode": execution_mode,
                    "record_type": record_type,
                    "port": int(port),
                    "jsluice_mode": jsluice_mode,
                    "amass_mode": amass_mode,
                    "stdin": bool(stdin_text),
                },
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()[:24]

        if suppress_duplicates and self.store.has_dynamic_tool_dedup(self.manifest.project_id, dedup_key, run_id=self.run_id):
            return {
                "ok": False,
                "exec_id": exec_id,
                "tool_id": canon_name,
                "tool_name": canon_name,
                "adapter_name": canon_name,
                "scope_mode": scope_mode,
                "requires_approval": req_app,
                "requires_human_approval": False,
                "agent_id": canon_agent,
                "target": redact_sensitive(str(target or "")),
                "execution_mode": execution_mode,
                "execution_status": "duplicate_suppressed",
                "policy_decision": "duplicate_suppressed",
                "dedup_key": dedup_key,
                "untrusted_external_data": True,
            }

        is_network_adapter = scope_mode in ("url", "host", "public_domain") and not (
            canon_name == "amass" and amass_mode == "oam_self_test"
        )
        if is_network_adapter and execution_mode != "offline_analysis":
            if not self._rate_limiter.acquire(cancel_token):
                out_rl_can = self._record_terminal(
                    exec_id=exec_id,
                    tool_id=canon_name,
                    tool_version="",
                    agent_id=canon_agent,
                    argv=[canon_name, str(target or "")],
                    target=str(target or ""),
                    execution_mode=execution_mode,
                    started_at=started_at,
                    duration_ms=0.0,
                    exit_code=-15,
                    execution_status="cancelled",
                    policy_decision=pol_reason,
                    scope_verified=True,
                    raw_stdout="",
                    raw_stderr="Cancelled while waiting for rate-limit token",
                    parser_format="tool_specific",
                    methodology_id=methodology_id,
                    dedup_key=dedup_key,
                    cancelled=True,
                )
                out_rl_can.update({
                    "adapter_name": canon_name,
                    "scope_mode": scope_mode,
                    "requires_approval": req_app,
                    "requires_human_approval": False,
                })
                return out_rl_can

        eff_timeout = max(1, int(round(float(timeout_sec if timeout_sec is not None else 30))))
        # Local-dir & validated usb_device adapters have already passed _validate_adapter_policy (incl. authorization_confirmed,
        # testing window, forbidden-path checks, and requires_approval). Avoid false third-party URL mismatch inside
        # verify_target_consistency when CLI target/seed_url is an HTTP(S) URL.
        eff_manifest: Any = self.manifest
        cli_or_seed = (
            os.environ.get("STRIX_CLI_TARGET", "")
            or getattr(self.manifest, "cli_target", "")
            or getattr(self.manifest, "seed_url", "")
        ).strip().lower()
        if scope_mode == "local_dir":
            if cli_or_seed.startswith(("http://", "https://")) and Path(str(target or "")).expanduser().exists():
                eff_manifest = None
        elif scope_mode == "usb_device" and approved:
            eff_manifest = None

        t0 = time.monotonic()
        with self._semaphore:
            with self._running_lock:
                self._running_execs[exec_id] = {
                    "tool_id": canon_name,
                    "pid": 0,
                    "agent_id": canon_agent,
                    "started_at": started_at,
                }
            try:
                adp_res = run_verified_defensive_tool(
                    canon_name,
                    str(target or ""),
                    record_type=record_type,
                    port=int(port),
                    stdin_text=stdin_text,
                    jsluice_mode=jsluice_mode,
                    amass_mode=amass_mode,
                    approved=approved,
                    persist_evidence=False,
                    store=self.store,
                    manifest=eff_manifest,
                    exec_id=exec_id,
                    phase_id=phase_id,
                    run_id=self.run_id,
                    timeout=eff_timeout,
                )
            finally:
                with self._running_lock:
                    self._running_execs.pop(exec_id, None)

        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
        timed_out = False
        raw_stdout = ""
        raw_stderr = ""
        exit_code = 0
        exec_status = "success"
        scope_verified = True
        final_pol = pol_reason
        argv = list(adp_res.get("command") or [canon_name, str(target or "")])
        tool_ver = str(adp_res.get("version") or "")

        if not adp_res.get("ok"):
            err_s = str(adp_res.get("error") or "adapter_execution_failed")
            raw_stderr = err_s
            if adp_res.get("requires_human_approval") or "human_approval_required" in err_s:
                exec_status = "policy_blocked"
                final_pol = f"policy_blocked:{err_s}"
                scope_verified = False
                exit_code = -5
            elif any(k in err_s for k in ("scope_blocked", "TARGET_SCOPE_MISMATCH", "blocked_sensitive_path", "emergency_stop")):
                exec_status = "policy_blocked"
                final_pol = f"policy_blocked:{err_s}"
                scope_verified = False
                exit_code = -3
            elif err_s == "executable_not_found":
                exec_status = "failed_missing_tool"
                final_pol = "missing_or_incompatible:MISSING"
                scope_verified = False
                exit_code = 127
            elif err_s.startswith("timeout_after_"):
                exec_status = "timeout"
                timed_out = True
                exit_code = 124
            else:
                exec_status = "failed"
                exit_code = 1
        else:
            exit_code = int(adp_res.get("returncode", 0))
            log_p = str(adp_res.get("log_path") or "").strip()
            if log_p and Path(log_p).is_file():
                try:
                    raw_stdout = Path(log_p).read_text(encoding="utf-8", errors="ignore")[: self.max_output_bytes]
                except OSError:
                    raw_stdout = ""
            parsed_val = adp_res.get("parsed")
            if not raw_stdout and parsed_val is not None:
                if isinstance(parsed_val, (dict, list)):
                    raw_stdout = json.dumps(parsed_val, default=str)[: self.max_output_bytes]
                else:
                    raw_stdout = str(parsed_val)[: self.max_output_bytes]
            if exit_code == 0 or (
                canon_name in ("bandit", "checkov", "gitleaks", "hadolint", "yara")
                and exit_code == 1
                and isinstance(parsed_val, (dict, list))
            ):
                exec_status = "success"
            else:
                exec_status = "failed"
                if not raw_stderr:
                    raw_stderr = f"Adapter '{canon_name}' exited with code {exit_code}"

        term_res = self._record_terminal(
            exec_id=exec_id,
            tool_id=canon_name,
            tool_version=tool_ver,
            agent_id=canon_agent,
            argv=argv,
            target=str(target or ""),
            execution_mode=execution_mode,
            started_at=started_at,
            duration_ms=dur_ms,
            exit_code=exit_code,
            execution_status=exec_status,
            policy_decision=final_pol,
            scope_verified=scope_verified,
            raw_stdout=raw_stdout,
            raw_stderr=raw_stderr,
            parser_format="tool_specific",
            methodology_id=methodology_id,
            dedup_key=dedup_key,
            cancelled=False,
            timed_out=timed_out,
        )
        term_res.update({
            "policy_blocked": bool(term_res.get("execution_status") == "policy_blocked" or adp_res.get("blocked")),
            "blocked": bool(term_res.get("execution_status") == "policy_blocked" or adp_res.get("blocked")),
            "adapter_name": canon_name,
            "scope_mode": scope_mode,
            "requires_approval": req_app,
            "requires_human_approval": bool(adp_res.get("requires_human_approval")),
            "parsed": adp_res.get("parsed"),
            "items_count": int(adp_res.get("items_count") or 0),
            "adapter_result": adp_res,
        })
        if classify_outcome:
            outcome = self._classify_outcome_safe(
                term_res,
                security_property=security_property,
                probe_token=probe_token,
            )
            term_res["outcome_classification"] = outcome
            term_res["phase49_1_failure_recovery"] = outcome.get("phase49_1_failure_recovery")
        return term_res

    def create_scheduler(
        self,
        *,
        scheduler_id: str = "",
        max_workers: int | None = None,
        max_resource_units: int = 6,
        max_project_executions: int = 200,
    ) -> Any:
        """Instantiate a ToolExecutionScheduler bound to this UnifiedToolExecutor."""
        from nexus.cli_tool_scheduler import ToolExecutionScheduler

        eff_workers = max(1, int(max_workers if max_workers is not None else (self.manifest.max_concurrency or 3)))
        return ToolExecutionScheduler(
            self.store,
            self,
            scheduler_id=scheduler_id,
            max_workers=eff_workers,
            max_resource_units=max_resource_units,
            max_project_executions=max_project_executions,
        )

    def create_verification_engine(self) -> Any:
        """Instantiate a Phase49VerificationEngine bound to this executor's store and ScopeManifest."""
        from nexus.cli_tool_scheduler import Phase49VerificationEngine

        return Phase49VerificationEngine(self.store, self.manifest, run_id=self.run_id)

    def execute_scheduled_batch(
        self,
        jobs: list[dict[str, Any]],
        *,
        scheduler_id: str = "",
        max_workers: int | None = None,
        max_resource_units: int = 6,
        timeout_sec: float = 120.0,
        classify_outcomes: bool = True,
    ) -> dict[str, Any]:
        """
        Schedule and run a dependency-aware batch of CLI tools and/or typed
        ADAPTER_SCHEMAS via ToolExecutionScheduler with deadlock detection,
        concurrency caps, honest counters, and outcome classification.
        """
        sched = self.create_scheduler(
            scheduler_id=scheduler_id,
            max_workers=max_workers,
            max_resource_units=max_resource_units,
        )
        submitted_ids: list[str] = []
        for idx, spec in enumerate(jobs or []):
            if not isinstance(spec, dict):
                continue
            tid = str(spec.get("tool_id") or spec.get("tool_name") or "").strip()
            if not tid:
                continue
            canon_tid = "httpx-toolkit" if tid == "httpx" else tid
            job_kind = str(spec.get("job_kind") or "").strip().lower()
            if not job_kind:
                if bool(spec.get("use_adapter")) or (tid not in self.registry and canon_tid in self.adapter_schemas):
                    job_kind = "adapter"
                else:
                    job_kind = "cli"
            if job_kind == "adapter":
                job = sched.submit_adapter_job(
                    tool_name=canon_tid,
                    target=str(spec.get("target") or ""),
                    agent_id=str(spec.get("agent_id") or "AG-01"),
                    execution_mode=str(spec.get("execution_mode") or "authorized_low_impact"),
                    approved=bool(spec.get("approved") if "approved" in spec else spec.get("approval_confirmed", False)),
                    dependencies=list(spec.get("dependencies") or []),
                    priority=int(spec.get("priority", 50)),
                    max_retries=int(spec.get("max_retries", 0)),
                    timeout_sec=spec.get("timeout_sec"),
                    stdin_data=spec.get("stdin_data") or spec.get("stdin_text"),
                    methodology_id=str(spec.get("methodology_id") or ""),
                    job_id=str(spec.get("job_id") or f"JOB-{idx + 1:03d}"),
                    allow_duplicate=bool(spec.get("allow_duplicate", False)),
                    adapter_options=dict(spec.get("adapter_options") or {}),
                )
            else:
                job = sched.submit_job(
                    tool_id=tid,
                    args=list(spec.get("args") or []),
                    target=str(spec.get("target") or ""),
                    agent_id=str(spec.get("agent_id") or "AG-01"),
                    execution_mode=str(spec.get("execution_mode") or "authorized_low_impact"),
                    dependencies=list(spec.get("dependencies") or []),
                    priority=int(spec.get("priority", 50)),
                    max_retries=int(spec.get("max_retries", 0)),
                    timeout_sec=spec.get("timeout_sec"),
                    stdin_data=spec.get("stdin_data"),
                    expected_format=spec.get("expected_format"),
                    methodology_id=str(spec.get("methodology_id") or ""),
                    approval_confirmed=bool(spec.get("approval_confirmed", False)),
                    cwd=spec.get("cwd"),
                    job_id=str(spec.get("job_id") or f"JOB-{idx + 1:03d}"),
                    allow_duplicate=bool(spec.get("allow_duplicate", False)),
                )
            submitted_ids.append(job.job_id)

        summary = sched.run_until_complete(timeout_sec=timeout_sec)
        outcomes: dict[str, dict[str, Any]] = {}
        results_by_job: dict[str, dict[str, Any]] = {}
        for jid in submitted_ids:
            jobj = sched._jobs.get(jid)
            if jobj is None:
                continue
            jres = dict(jobj.result) if isinstance(jobj.result, dict) else {}
            if not jres:
                jres = {
                    "ok": False,
                    "job_id": jid,
                    "tool_id": jobj.tool_id,
                    "tool": jobj.tool_id,
                    "target": jobj.target,
                    "agent_id": jobj.agent_id,
                    "execution_status": jobj.status,
                    "status": jobj.status,
                    "error": jobj.error_reason,
                    "reason": jobj.error_reason,
                    "policy_blocked": jobj.status in ("policy_blocked", "blocked_dependency"),
                    "blocked": jobj.status in ("policy_blocked", "blocked_dependency"),
                    "exit_code": -3 if jobj.status == "policy_blocked" else 1,
                }
            else:
                jres.setdefault("job_id", jid)
                jres.setdefault("agent_id", jobj.agent_id)
                jres.setdefault("tool", jobj.tool_id)
                jres.setdefault("status", jobj.status)
                jres.setdefault(
                    "ok",
                    bool(
                        jobj.status == "completed"
                        and str(jres.get("execution_status") or "").lower() in ("success", "completed")
                    ),
                )
            if classify_outcomes:
                existing_oc = jres.get("outcome_classification")
                oc = existing_oc if isinstance(existing_oc, dict) else self._classify_outcome_safe({
                    **jres,
                    "tool_id": jobj.tool_id,
                    "execution_status": jres.get("execution_status") or jobj.status,
                    "policy_decision": jres.get("policy_decision") or jobj.error_reason,
                    "stderr": jres.get("stderr") or jobj.error_reason,
                })
                outcomes[jid] = oc
                jres["outcome_classification"] = oc
            results_by_job[jid] = jres
        summary["results"] = results_by_job
        summary["outcome_classifications"] = outcomes
        return summary

    def execute(
        self,
        tool_id: str,
        args: list[str],
        *,
        target: str,
        agent_id: str,
        execution_mode: str = "authorized_low_impact",
        cwd: Path | str | None = None,
        timeout_sec: float | None = None,
        stdin_data: str | None = None,
        expected_format: str | None = None,
        methodology_id: str = "",
        approval_confirmed: bool = False,
        cancel_token: CancellationToken | None = None,
        suppress_duplicates: bool = False,
    ) -> dict[str, Any]:
        exec_id = new_id("EXEC")
        started_at = utc_now()
        canon_agent = resolve_specialist_id(agent_id, default=agent_id or "AG-01")
        work_dir = Path(cwd).resolve() if cwd else self.store.project_dir.resolve()

        if tool_id not in self.registry:
            canon_adp = "httpx-toolkit" if tool_id == "httpx" else str(tool_id or "").strip()
            if canon_adp in self.adapter_schemas:
                if not isinstance(args, list) or not all(isinstance(x, str) for x in args):
                    return self._record_terminal(
                        exec_id=exec_id,
                        tool_id=canon_adp,
                        tool_version="",
                        agent_id=canon_agent,
                        argv=[canon_adp],
                        target=target,
                        execution_mode=execution_mode,
                        started_at=started_at,
                        duration_ms=0.0,
                        exit_code=-1,
                        execution_status="policy_blocked",
                        policy_decision="policy_blocked:args_must_be_list_of_strings",
                        scope_verified=False,
                        raw_stdout="",
                        raw_stderr="Structured argument list required (no shell string).",
                        parser_format=expected_format or "tool_specific",
                        methodology_id=methodology_id,
                        cancelled=False,
                    )
                for arg in args:
                    if "\n" in arg or "\r" in arg:
                        return self._record_terminal(
                            exec_id=exec_id,
                            tool_id=canon_adp,
                            tool_version="",
                            agent_id=canon_agent,
                            argv=[canon_adp] + list(args),
                            target=target,
                            execution_mode=execution_mode,
                            started_at=started_at,
                            duration_ms=0.0,
                            exit_code=-1,
                            execution_status="policy_blocked",
                            policy_decision="policy_blocked:multiline_control_char_in_argv",
                            scope_verified=False,
                            raw_stdout="",
                            raw_stderr="Control character in argv.",
                            parser_format=expected_format or "tool_specific",
                            methodology_id=methodology_id,
                            cancelled=False,
                        )
                    for pat, reason in PROHIBITED_ARGUMENT_PATTERNS:
                        if pat.search(arg):
                            return self._record_terminal(
                                exec_id=exec_id,
                                tool_id=canon_adp,
                                tool_version="",
                                agent_id=canon_agent,
                                argv=[canon_adp] + list(args),
                                target=target,
                                execution_mode=execution_mode,
                                started_at=started_at,
                                duration_ms=0.0,
                                exit_code=-1,
                                execution_status="policy_blocked",
                                policy_decision=f"policy_blocked:{reason}:{arg[:40]}",
                                scope_verified=False,
                                raw_stdout="",
                                raw_stderr=f"Prohibited argument: {reason}",
                                parser_format=expected_format or "tool_specific",
                                methodology_id=methodology_id,
                                cancelled=False,
                            )
                return self.execute_adapter(
                    canon_adp,
                    target,
                    agent_id=agent_id,
                    execution_mode=execution_mode,
                    approved=approval_confirmed,
                    timeout_sec=timeout_sec,
                    stdin_text=stdin_data,
                    methodology_id=methodology_id,
                    cancel_token=cancel_token,
                    suppress_duplicates=suppress_duplicates,
                )
            return self._record_terminal(
                exec_id=exec_id,
                tool_id=tool_id,
                tool_version="",
                agent_id=canon_agent,
                argv=[tool_id] + list(args or []),
                target=target,
                execution_mode=execution_mode,
                started_at=started_at,
                duration_ms=0.0,
                exit_code=-1,
                execution_status="policy_blocked",
                policy_decision="policy_blocked:unregistered_tool",
                scope_verified=False,
                raw_stdout="",
                raw_stderr=f"Unregistered tool_id: {tool_id}",
                parser_format="plain_text",
                methodology_id=methodology_id,
                cancelled=False,
            )

        t_entry = self.registry[tool_id]
        exe_path = t_entry.get("executable_path") or ""
        t_ver = t_entry.get("installed_version") or ""

        if not isinstance(args, list) or not all(isinstance(x, str) for x in args):
            return self._record_terminal(
                exec_id=exec_id,
                tool_id=tool_id,
                tool_version=t_ver,
                agent_id=canon_agent,
                argv=[exe_path or tool_id],
                target=target,
                execution_mode=execution_mode,
                started_at=started_at,
                duration_ms=0.0,
                exit_code=-1,
                execution_status="policy_blocked",
                policy_decision="policy_blocked:args_must_be_list_of_strings",
                scope_verified=False,
                raw_stdout="",
                raw_stderr="Structured argument list required (no shell string).",
                parser_format=expected_format or t_entry["output_parser"],
                methodology_id=methodology_id,
                cancelled=False,
            )

        if not exe_path or not t_entry.get("is_installed"):
            return self._record_terminal(
                exec_id=exec_id,
                tool_id=tool_id,
                tool_version="",
                agent_id=canon_agent,
                argv=[tool_id] + args,
                target=target,
                execution_mode=execution_mode,
                started_at=started_at,
                duration_ms=0.0,
                exit_code=127,
                execution_status="failed_missing_tool",
                policy_decision=f"missing_or_incompatible:{t_entry.get('primary_status')}",
                scope_verified=False,
                raw_stdout="",
                raw_stderr=f"Tool '{tool_id}' is not installed (status={t_entry.get('primary_status')}).",
                parser_format=expected_format or t_entry["output_parser"],
                methodology_id=methodology_id,
                cancelled=False,
            )

        if exe_path.endswith(".py") and not os.access(exe_path, os.X_OK):
            full_argv = ["/usr/bin/python3", exe_path] + list(args)
        elif Path(exe_path).is_dir():
            # Dataset directory such as /usr/share/seclists -> list top-level entries safely via python3
            full_argv = [
                "/usr/bin/python3",
                "-c",
                "import os,sys; print('\\n'.join(sorted(os.listdir(sys.argv[1]))[:50]))",
                exe_path,
            ]
        else:
            full_argv = [exe_path] + list(args)

        dedup_key = hashlib.sha256(
            json.dumps(
                {"tool": tool_id, "argv": full_argv, "target": target, "mode": execution_mode, "stdin": bool(stdin_data)},
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()[:24]

        if suppress_duplicates and self.store.has_dynamic_tool_dedup(self.manifest.project_id, dedup_key, run_id=self.run_id):
            return {
                "exec_id": exec_id,
                "tool_id": tool_id,
                "tool_name": tool_id,
                "agent_id": canon_agent,
                "target": redact_sensitive(target),
                "execution_mode": execution_mode,
                "execution_status": "duplicate_suppressed",
                "policy_decision": "duplicate_suppressed",
                "dedup_key": dedup_key,
                "untrusted_external_data": True,
            }

        allowed, policy_reason = self.policy.evaluate(
            t_entry,
            full_argv,
            target=target,
            execution_mode=execution_mode,
            cwd=work_dir,
            approval_confirmed=approval_confirmed,
        )
        if not allowed:
            return self._record_terminal(
                exec_id=exec_id,
                tool_id=tool_id,
                tool_version=t_ver,
                agent_id=canon_agent,
                argv=full_argv,
                target=target,
                execution_mode=execution_mode,
                started_at=started_at,
                duration_ms=0.0,
                exit_code=-1,
                execution_status="policy_blocked",
                policy_decision=policy_reason,
                scope_verified=False,
                raw_stdout="",
                raw_stderr=policy_reason,
                parser_format=expected_format or t_entry["output_parser"],
                methodology_id=methodology_id,
                dedup_key=dedup_key,
                cancelled=False,
            )

        if cancel_token and cancel_token.is_cancelled:
            return self._record_terminal(
                exec_id=exec_id,
                tool_id=tool_id,
                tool_version=t_ver,
                agent_id=canon_agent,
                argv=full_argv,
                target=target,
                execution_mode=execution_mode,
                started_at=started_at,
                duration_ms=0.0,
                exit_code=-15,
                execution_status="cancelled",
                policy_decision=policy_reason,
                scope_verified=True,
                raw_stdout="",
                raw_stderr=f"Cancelled prior to start: {cancel_token.reason}",
                parser_format=expected_format or t_entry["output_parser"],
                methodology_id=methodology_id,
                dedup_key=dedup_key,
                cancelled=True,
            )

        eff_timeout = float(timeout_sec if timeout_sec is not None else t_entry.get("timeout_sec", 90))
        eff_timeout = max(0.2, min(eff_timeout, 600.0))

        # Rate limit for network-capable executions
        if t_entry.get("network_requirements") != "none" and execution_mode != "offline_analysis":
            if not self._rate_limiter.acquire(cancel_token):
                return self._record_terminal(
                    exec_id=exec_id,
                    tool_id=tool_id,
                    tool_version=t_ver,
                    agent_id=canon_agent,
                    argv=full_argv,
                    target=target,
                    execution_mode=execution_mode,
                    started_at=started_at,
                    duration_ms=0.0,
                    exit_code=-15,
                    execution_status="cancelled",
                    policy_decision=policy_reason,
                    scope_verified=True,
                    raw_stdout="",
                    raw_stderr="Cancelled while waiting for rate-limit token",
                    parser_format=expected_format or t_entry["output_parser"],
                    methodology_id=methodology_id,
                    dedup_key=dedup_key,
                    cancelled=True,
                )

        env = _isolated_env()
        env["PATH"] = ":".join(str(p) for p in _search_paths())
        # Inject only tool-specific authorized API keys if present in host env (never logged!)
        for k_env in (t_entry.get("api_key_env_vars") or []):
            if os.environ.get(k_env):
                env[k_env] = os.environ[k_env]

        cpu_cap = max(5, int(eff_timeout) + 10)
        fsize_cap = 64 * 1024 * 1024  # 64 MiB max file write per child process

        def _preexec_limits() -> None:
            try:
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_cap, cpu_cap + 5))
            except Exception:
                pass
            try:
                resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_cap, fsize_cap))
            except Exception:
                pass

        t0 = time.monotonic()
        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        out_truncated = False
        err_truncated = False
        timed_out = False
        was_cancelled = False
        exit_code = -1

        with self._semaphore:
            proc = subprocess.Popen(
                full_argv,
                cwd=str(work_dir),
                env=env,
                stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
                preexec_fn=_preexec_limits,
            )
            with self._running_lock:
                self._running_execs[exec_id] = {"tool_id": tool_id, "pid": proc.pid, "agent_id": canon_agent, "started_at": started_at}

            def _drain(pipe: Any, sink: list[bytes], is_err: bool) -> None:
                nonlocal out_truncated, err_truncated
                total = 0
                try:
                    while True:
                        chunk = pipe.read(16384)
                        if not chunk:
                            break
                        if total < self.max_output_bytes:
                            keep = chunk[: self.max_output_bytes - total]
                            sink.append(keep)
                            total += len(keep)
                            if len(keep) < len(chunk):
                                if is_err:
                                    err_truncated = True
                                else:
                                    out_truncated = True
                        else:
                            if is_err:
                                err_truncated = True
                            else:
                                out_truncated = True
                except Exception:
                    pass
                finally:
                    try:
                        pipe.close()
                    except Exception:
                        pass

            t_out = threading.Thread(target=_drain, args=(proc.stdout, stdout_chunks, False), daemon=True)
            t_err = threading.Thread(target=_drain, args=(proc.stderr, stderr_chunks, True), daemon=True)
            t_out.start()
            t_err.start()

            if stdin_data is not None and proc.stdin is not None:
                try:
                    proc.stdin.write(stdin_data.encode("utf-8", errors="ignore"))
                except BrokenPipeError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except Exception:
                        pass

            try:
                deadline = t0 + eff_timeout
                while proc.poll() is None:
                    if cancel_token and cancel_token.is_cancelled:
                        was_cancelled = True
                        self._terminate_process_group(proc)
                        break
                    if self.store.project_dir and check_emergency_stop(self.store.project_dir):
                        was_cancelled = True
                        self._terminate_process_group(proc)
                        break
                    if time.monotonic() >= deadline:
                        timed_out = True
                        self._terminate_process_group(proc)
                        break
                    time.sleep(0.03)
                try:
                    exit_code = proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    self._terminate_process_group(proc, force_only=True)
                    exit_code = -9
            finally:
                t_out.join(timeout=2.0)
                t_err.join(timeout=2.0)
                with self._running_lock:
                    self._running_execs.pop(exec_id, None)

        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
        raw_out_str = b"".join(stdout_chunks).decode("utf-8", errors="replace")
        raw_err_str = b"".join(stderr_chunks).decode("utf-8", errors="replace")
        if out_truncated:
            raw_err_str += f"\n[STRIX: stdout truncated at {self.max_output_bytes} bytes]"
        if err_truncated:
            raw_err_str += f"\n[STRIX: stderr truncated at {self.max_output_bytes} bytes]"

        if was_cancelled:
            exec_status = "cancelled"
        elif timed_out:
            exec_status = "timeout"
        elif exit_code == 0:
            exec_status = "success"
        else:
            # Note: gitleaks returns exit code 1 when leaks are detected with valid JSON output!
            if tool_id == "gitleaks" and exit_code == 1 and raw_out_str.strip().startswith("["):
                exec_status = "success"
            elif tool_id == "bandit" and exit_code == 1 and raw_out_str.strip().startswith("{"):
                exec_status = "success"
            elif tool_id == "ripgrep" and exit_code == 1 and not raw_err_str.strip():
                # ripgrep exit code 1 means 0 matches (not an execution crash)
                exec_status = "success"
            else:
                exec_status = "failed"

        return self._record_terminal(
            exec_id=exec_id,
            tool_id=tool_id,
            tool_version=t_ver,
            agent_id=canon_agent,
            argv=full_argv,
            target=target,
            execution_mode=execution_mode,
            started_at=started_at,
            duration_ms=dur_ms,
            exit_code=exit_code,
            execution_status=exec_status,
            policy_decision=policy_reason,
            scope_verified=True,
            raw_stdout=raw_out_str,
            raw_stderr=raw_err_str,
            parser_format=expected_format or t_entry["output_parser"],
            methodology_id=methodology_id,
            dedup_key=dedup_key,
            cancelled=was_cancelled,
            timed_out=timed_out,
        )

    @staticmethod
    def _terminate_process_group(proc: subprocess.Popen[Any], *, force_only: bool = False) -> None:
        try:
            pgid = os.getpgid(proc.pid)
        except ProcessLookupError:
            return
        try:
            if not force_only:
                os.killpg(pgid, signal.SIGTERM)
                deadline = time.monotonic() + 0.6
                while proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.03)
            if proc.poll() is None:
                os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                proc.kill()
            except Exception:
                pass

    def _record_terminal(
        self,
        *,
        exec_id: str,
        tool_id: str,
        tool_version: str,
        agent_id: str,
        argv: list[str],
        target: str,
        execution_mode: str,
        started_at: str,
        duration_ms: float,
        exit_code: int,
        execution_status: str,
        policy_decision: str,
        scope_verified: bool,
        raw_stdout: str,
        raw_stderr: str,
        parser_format: str,
        methodology_id: str = "",
        dedup_key: str = "",
        cancelled: bool = False,
        timed_out: bool = False,
    ) -> dict[str, Any]:
        completed_at = utc_now()
        redacted_stdout = redact_sensitive(raw_stdout)
        redacted_stderr = redact_sensitive(raw_stderr)
        redacted_target = redact_sensitive(str(target or ""))
        redacted_argv = [redact_sensitive(a) for a in argv]
        cmd_display = " ".join(redacted_argv)

        # Preserve raw redacted tool output separately from normalized records (Section 9)
        ev_dir = self.store.project_dir / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_id = new_id("EV-CLI")
        raw_path = ev_dir / f"{ev_id}_{exec_id}_raw.json"
        raw_envelope = {
            "evidence_id": ev_id,
            "exec_id": exec_id,
            "project_id": self.manifest.project_id,
            "run_id": self.run_id,
            "tool_id": tool_id,
            "tool_version": tool_version,
            "agent_id": agent_id,
            "execution_mode": execution_mode,
            "policy_decision": policy_decision,
            "argv": redacted_argv,
            "target": redacted_target,
            "started_at": started_at,
            "completed_at": completed_at,
            "duration_ms": duration_ms,
            "exit_code": exit_code,
            "execution_status": execution_status,
            "untrusted_external_data": True,
            "do_not_execute_embedded_commands": True,
            "raw_stdout": redacted_stdout,
            "raw_stderr": redacted_stderr,
        }
        raw_bytes = (json.dumps(raw_envelope, indent=2) + "\n").encode("utf-8")
        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        raw_path.write_bytes(raw_bytes)

        interrupted = bool(cancelled or timed_out)
        parsed = parse_and_normalize_tool_output(
            redacted_stdout,
            source_tool=tool_id,
            expected_format=parser_format,
            target=redacted_target,
            raw_stderr=redacted_stderr,
            exit_code=exit_code,
            interrupted=interrupted,
            evidence_meta={
                "evidence_id": ev_id,
                "exec_id": exec_id,
                "tool_id": tool_id,
                "agent_id": agent_id,
                "sha256": raw_sha256,
                "file_path": str(raw_path),
            },
        )
        parser_status = parsed["parser_status"]
        bundle = parsed["records"]
        record_counts = parsed["record_counts"]

        # Persist evidence record, normalized records, shared entities, and execution ledger
        self.store.record_evidence({
            "evidence_id": ev_id,
            "project_id": self.manifest.project_id,
            "run_id": self.run_id,
            "finding_id": "",
            "phase_id": "P06",
            "target": redacted_target,
            "endpoint": redacted_target[:180],
            "http_method": "CLI",
            "tool_used": tool_id,
            "validation_result": f"{execution_status} (exit={exit_code}, parser={parser_status}, {duration_ms}ms)",
            "file_path": str(raw_path),
            "sha256": raw_sha256,
            "timestamp": completed_at,
            "metadata": {
                "exec_id": exec_id,
                "agent_id": agent_id,
                "tool_version": tool_version,
                "execution_mode": execution_mode,
                "untrusted_external_data": True,
            },
        })

        self.store.record_normalized_tool_records(
            exec_id=exec_id,
            tool_id=tool_id,
            agent_id=agent_id,
            bundle=bundle,
            project_id=self.manifest.project_id,
            run_id=self.run_id,
        )

        shared_entities: list[dict[str, Any]] = []
        if execution_status == "success":
            shared_entities = extract_shared_entities_from_bundle(
                bundle,
                tool_id=tool_id,
                agent_id=agent_id,
                execution_id=exec_id,
                run_id=self.run_id,
            )
            if shared_entities:
                self.store.upsert_shared_entities(
                    shared_entities,
                    project_id=self.manifest.project_id,
                    run_id=self.run_id,
                )

        cand_titles = [c.get("title", "") for c in (bundle.get("vulnerability_candidates") or []) if c.get("title")]

        self.store.record_dynamic_tool_execution({
            "exec_id": exec_id,
            "project_id": self.manifest.project_id,
            "run_id": self.run_id,
            "tool_name": tool_id,
            "tool_version": tool_version,
            "agent": agent_id,
            "command": cmd_display,
            "target": redacted_target,
            "scope_verified": scope_verified,
            "scope_reason": policy_decision,
            "input_options": {"argv": redacted_argv, "execution_mode": execution_mode},
            "started_at": started_at,
            "completed_at": completed_at,
            "duration_ms": duration_ms,
            "exit_code": exit_code,
            "execution_status": execution_status,
            "output_summary": redacted_stdout[:1000],
            "stderr_summary": redacted_stderr[:600],
            "evidence_id": ev_id,
            "evidence_path": str(raw_path),
            "sha256": raw_sha256,
            "methodology_id": methodology_id,
            "findings_produced": cand_titles,
            "followup_tasks_generated": [],
            "parent_finding_id": "",
            "depth": 0,
            "dedup_key": dedup_key,
            "execution_mode": execution_mode,
            "policy_decision": policy_decision,
            "parser_status": parser_status,
            "raw_output_path": str(raw_path),
            "raw_output_sha256": raw_sha256,
            "normalized_record_counts": record_counts,
            "cancelled": cancelled,
            "untrusted_output_tagged": True,
        })

        return {
            "ok": execution_status == "success",
            "exec_id": exec_id,
            "project_id": self.manifest.project_id,
            "run_id": self.run_id,
            "tool_id": tool_id,
            "tool_name": tool_id,
            "tool_version": tool_version,
            "agent_id": agent_id,
            "argv": redacted_argv,
            "target": redacted_target,
            "execution_mode": execution_mode,
            "policy_decision": policy_decision,
            "scope_verified": scope_verified,
            "started_at": started_at,
            "completed_at": completed_at,
            "duration_ms": duration_ms,
            "exit_code": exit_code,
            "execution_status": execution_status,
            "cancelled": cancelled,
            "timed_out": timed_out,
            "parser_status": parser_status,
            "evidence_id": ev_id,
            "raw_output_path": str(raw_path),
            "raw_output_sha256": raw_sha256,
            "normalized_records": bundle,
            "normalized_record_counts": record_counts,
            "shared_entities_upserted": len(shared_entities),
            "untrusted_external_data": True,
            "stdout": redacted_stdout,
            "stderr": redacted_stderr,
        }


# ==============================================================================
# SECTION 13 & 14: DB-BACKED DASHBOARD SNAPSHOT & 10-TABLE REPORTING BUILDER
# ==============================================================================

def get_phase49_cli_tool_dashboard_snapshot(
    store: AssessmentStateStore | None,
    *,
    live_running_count: int = 0,
    force_refresh_registry: bool = False,
) -> dict[str, Any]:
    """
    Section 13 Dashboard & HUD Integration payload.
    Computes all 17 required metrics strictly from live SQLite DB records + verified 81-tool registry.
    Zero simulated progress or invented success percentages.
    """
    mgr = ToolDependencyManager(offline=True)
    reg = mgr.inspect_all_tools(force_refresh=force_refresh_registry)
    amap = build_agent_tool_mapping_report(reg, persist=False)

    project_id = ""
    execs: list[dict[str, Any]] = []
    ev_rows: list[dict[str, Any]] = []
    ver_rows: list[dict[str, Any]] = []
    entity_counts: dict[str, int] = {}
    run_findings_count = 0

    if store is not None:
        proj = store.load_project() or {}
        project_id = str(proj.get("project_id") or store.project_dir.name)
        if hasattr(store, "get_dynamic_tool_executions"):
            execs = store.get_dynamic_tool_executions(project_id=project_id, limit=500)
        if hasattr(store, "get_evidence"):
            ev_rows = store.get_evidence()
        elif hasattr(store, "get_evidence_records"):
            ev_rows = store.get_evidence_records(limit=1000)
        if hasattr(store, "get_verification_records"):
            ver_rows = store.get_verification_records(project_id=project_id, limit=1000)
        if hasattr(store, "get_shared_entity_counts"):
            entity_counts = store.get_shared_entity_counts(project_id=project_id)
        try:
            with store._conn() as c:
                row_rf = c.execute(
                    "SELECT COUNT(*) AS cnt FROM run_findings WHERE project_id=?",
                    (project_id,),
                ).fetchone()
                if row_rf:
                    run_findings_count = int(row_rf["cnt"])
        except Exception:
            run_findings_count = 0

    running_db = sum(1 for e in execs if e.get("execution_status") == "running")
    completed_execs = sum(1 for e in execs if e.get("execution_status") == "success")
    failed_execs = sum(
        1
        for e in execs
        if e.get("execution_status") in ("failed", "timeout", "failed_missing_tool", "parse_error", "empty_output")
    )
    cancelled_execs = sum(
        1 for e in execs if e.get("execution_status") == "cancelled" or bool(e.get("cancelled"))
    )
    policy_blocked_execs = sum(
        1
        for e in execs
        if e.get("execution_status") == "policy_blocked"
        or str(e.get("execution_status") or "").startswith("blocked_")
    )
    parser_failures = sum(
        1
        for e in execs
        if e.get("parser_status") == "parser_failure" or e.get("execution_status") == "parse_error"
    )
    total_duration_ms = round(sum(float(e.get("duration_ms") or 0.0) for e in execs), 2)

    # Build per-agent activity strictly from DB execution records
    by_agent: dict[str, dict[str, Any]] = {}
    for e in execs:
        ag = str(e.get("agent") or "native_strix")
        a_rec = by_agent.setdefault(
            ag,
            {
                "agent_id": ag,
                "tools_used": [],
                "completed_executions": 0,
                "failed_executions": 0,
                "cancelled_executions": 0,
                "policy_blocked_executions": 0,
                "duration_ms": 0.0,
            },
        )
        tnm = str(e.get("tool_name") or "")
        if tnm and tnm not in a_rec["tools_used"]:
            a_rec["tools_used"].append(tnm)
        st = str(e.get("execution_status") or "")
        if st == "success":
            a_rec["completed_executions"] += 1
        elif st == "cancelled" or e.get("cancelled"):
            a_rec["cancelled_executions"] += 1
        elif st == "policy_blocked" or st.startswith("blocked_"):
            a_rec["policy_blocked_executions"] += 1
        elif st in ("failed", "timeout", "failed_missing_tool", "parse_error", "empty_output"):
            a_rec["failed_executions"] += 1
        a_rec["duration_ms"] = round(a_rec["duration_ms"] + float(e.get("duration_ms") or 0.0), 2)

    indep_verified_cnt = sum(
        1
        for v in ver_rows
        if bool(v.get("independent_verified"))
        or (
            str(v.get("resulting_state") or "").upper() in ("VERIFIED", "SUBMISSION_READY", "CONFIRMED")
            and str(v.get("verifier_agent") or "") != str(v.get("original_agent") or "")
        )
    )
    vuln_cand_cnt = max(
        int(entity_counts.get("vulnerability_candidates", 0)),
        run_findings_count,
    )

    counters_17 = {
        "total_registered_tools": len(reg),
        "installed_tools": sum(1 for t in reg.values() if t["is_installed"]),
        "missing_tools": sum(1 for t in reg.values() if not t["is_installed"]),
        "enabled_tools": sum(1 for t in reg.values() if t["enabled"]),
        "disabled_tools": sum(1 for t in reg.values() if not t["enabled"]),
        "running_tools": int(live_running_count) + running_db,
        "completed_executions": completed_execs,
        "failed_executions": failed_execs,
        "cancelled_executions": cancelled_execs,
        "policy_blocked_executions": policy_blocked_execs,
        "parser_failures": parser_failures,
        "tool_execution_duration_ms": total_duration_ms,
        "agent_to_tool_mapping_count": amap["total_correctly_mapped_agents"],
        "active_agents_count": len(by_agent),
        "evidence_records_count": len(ev_rows),
        "vulnerability_candidates_count": vuln_cand_cnt,
        "independently_verified_findings_count": indep_verified_cnt,
    }

    try:
        from nexus.dynamic_reasoning_engine import get_phase49_1_reasoning_dashboard_snapshot

        reasoning_snap = get_phase49_1_reasoning_dashboard_snapshot(store)
    except Exception:
        reasoning_snap = {}

    try:
        from nexus.kali_web_100_catalog import get_kali_web_100_summary

        web_100_snap = get_kali_web_100_summary()
    except Exception:
        web_100_snap = {}

    return {
        "schema_version": REGISTRY_SCHEMA_VERSION,
        "generated_at": utc_now(),
        "project_id": project_id,
        "counters": counters_17,
        "adapter_schemas_count": len(ADAPTER_SCHEMAS),
        "kali_web_100": web_100_snap,
        "agent_to_tool_mapping": amap["agents"],
        "capability_matrix": amap["capability_matrix"],
        "agent_activity": sorted(
            by_agent.values(),
            key=lambda r: -(r["completed_executions"] + r["failed_executions"]),
        ),
        "shared_entity_counts": entity_counts,
        "phase49_1_dynamic_reasoning": reasoning_snap,
        "tools": reg,
        "recent_executions": execs[:100],
    }


def build_phase49_reporting_tables(
    store: AssessmentStateStore,
    *,
    regression_results: list[dict[str, Any]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """
    Section 14 Reporting & Excel Integration: Build all 10 required sanitized tables
    with tool versions, execution IDs, timestamps, and verification references.
    """
    mgr = ToolDependencyManager(offline=True)
    reg = mgr.inspect_all_tools()
    amap = build_agent_tool_mapping_report(reg, persist=False)

    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or store.project_dir.name)
    execs = store.get_dynamic_tool_executions(project_id=pid, limit=500) if hasattr(store, "get_dynamic_tool_executions") else []
    ev_rows = store.get_evidence() if hasattr(store, "get_evidence") else []
    ver_rows = store.get_verification_records(project_id=pid, limit=500) if hasattr(store, "get_verification_records") else []
    shared_ents = store.get_shared_entities(project_id=pid, limit=500) if hasattr(store, "get_shared_entities") else []
    err_records = store.get_normalized_tool_records(project_id=pid, record_type="execution_errors", limit=500) if hasattr(store, "get_normalized_tool_records") else []

    # 1. Tool inventory
    t_inventory = [
        {
            "tool_id": tid,
            "display_name": t["display_name"],
            "category": t["category"],
            "installed_version": t["installed_version"] or "N/A",
            "executable_path": t["executable_path"] or "NOT_INSTALLED",
            "execution_risk": t["execution_risk"],
            "output_parser": t["output_parser"],
            "official_upstream": t["official_upstream"],
        }
        for tid, t in reg.items()
    ]

    # 2. Tool installation status
    t_install_status = [
        {
            "tool_id": tid,
            "display_name": t["display_name"],
            "primary_status": t["primary_status"],
            "all_statuses": ", ".join(t["statuses"]),
            "enabled": "Yes" if t["enabled"] else "No",
            "install_method": t["install_method"],
            "is_deprecated": "Yes" if t["is_deprecated"] else "No",
            "maintained_alternatives": ", ".join(t.get("maintained_alternatives") or []),
            "notes": redact_sensitive(t.get("deprecation_note") or ""),
        }
        for tid, t in reg.items()
    ]

    # 3. Agent-to-tool mapping
    t_agent_map = [
        {
            "agent_id": aid,
            "agent_name": info["agent_name"],
            "team_id": info["team_id"],
            "specialty": info["specialty"],
            "capabilities": ", ".join(info["assigned_capabilities"]),
            "configured_tools": ", ".join(info["configured_tools"]),
            "installed_tools": ", ".join(info["installed_tools"]),
        }
        for aid, info in amap["agents"].items()
    ]

    # 4. Tool execution history
    t_exec_history = [
        {
            "exec_id": str(e.get("exec_id") or ""),
            "tool_name": str(e.get("tool_name") or ""),
            "tool_version": str(e.get("tool_version") or ""),
            "agent": str(e.get("agent") or ""),
            "execution_mode": str(e.get("execution_mode") or "authorized_low_impact"),
            "target": redact_sensitive(str(e.get("target") or "")),
            "execution_status": str(e.get("execution_status") or ""),
            "exit_code": e.get("exit_code", -1),
            "parser_status": str(e.get("parser_status") or "ok"),
            "duration_ms": float(e.get("duration_ms") or 0.0),
            "started_at": str(e.get("started_at") or ""),
            "completed_at": str(e.get("completed_at") or ""),
            "evidence_id": str(e.get("evidence_id") or ""),
            "sha256": str(e.get("sha256") or "")[:24],
        }
        for e in execs
    ]

    # 5. Tool errors
    t_errors = [
        {
            "record_id": r["record_id"],
            "exec_id": r["exec_id"],
            "tool_id": r["tool_id"],
            "agent_id": r["agent_id"],
            "error_type": str((r.get("payload") or {}).get("error_type") or "execution_error"),
            "detail": redact_sensitive(str((r.get("payload") or {}).get("detail") or "")),
            "timestamp": r["created_at"],
        }
        for r in err_records
    ]
    for e in execs:
        if e.get("execution_status") in ("failed", "timeout", "failed_missing_tool", "cancelled") and not any(
            er["exec_id"] == e.get("exec_id") for er in t_errors
        ):
            t_errors.append({
                "record_id": f"ERR-{e.get('exec_id')}",
                "exec_id": str(e.get("exec_id") or ""),
                "tool_id": str(e.get("tool_name") or ""),
                "agent_id": str(e.get("agent") or ""),
                "error_type": str(e.get("execution_status") or "failed"),
                "detail": redact_sensitive(str(e.get("stderr_summary") or "")),
                "timestamp": str(e.get("completed_at") or ""),
            })

    # 6. Scope decisions
    t_scope_decisions = [
        {
            "exec_id": str(e.get("exec_id") or ""),
            "tool_name": str(e.get("tool_name") or ""),
            "agent": str(e.get("agent") or ""),
            "target": redact_sensitive(str(e.get("target") or "")),
            "execution_mode": str(e.get("execution_mode") or ""),
            "scope_verified": "Yes" if e.get("scope_verified") else "No",
            "policy_decision": redact_sensitive(str(e.get("policy_decision") or e.get("scope_reason") or "")),
            "timestamp": str(e.get("started_at") or ""),
        }
        for e in execs
    ]

    # 7. Evidence provenance
    t_provenance = [
        {
            "canonical_id": ent["canonical_id"],
            "entity_type": ent["entity_type"],
            "canonical_value": redact_sensitive(str(ent["canonical_value"]))[:180],
            "discovered_by_tools": ", ".join((ent.get("provenance") or {}).get("tools") or []),
            "discovered_by_agents": ", ".join((ent.get("provenance") or {}).get("agents") or []),
            "execution_ids": ", ".join((ent.get("provenance") or {}).get("execution_ids") or []),
            "first_seen_at": ent.get("first_seen_at", ""),
            "last_seen_at": ent.get("last_seen_at", ""),
        }
        for ent in shared_ents
    ]
    if not t_provenance and ev_rows:
        t_provenance = [
            {
                "canonical_id": str(ev.get("evidence_id") or ""),
                "entity_type": "evidence_record",
                "canonical_value": redact_sensitive(str(ev.get("target") or "")),
                "discovered_by_tools": str(ev.get("tool_used") or ""),
                "discovered_by_agents": "STRIX",
                "execution_ids": str((ev.get("metadata") or {}).get("exec_id") if isinstance(ev.get("metadata"), dict) else ""),
                "first_seen_at": str(ev.get("timestamp") or ""),
                "last_seen_at": str(ev.get("timestamp") or ""),
            }
            for ev in ev_rows[:200]
        ]

    # 8. Verification status
    t_verification = [
        {
            "verification_id": str(v.get("verification_id") or ""),
            "target_id": str(v.get("target_id") or ""),
            "original_agent": str(v.get("original_agent") or ""),
            "verifier_agent": str(v.get("verifier_agent") or ""),
            "independent_verified": "Yes" if v.get("independent_verified") else "No",
            "resulting_state": str(v.get("resulting_state") or v.get("verdict") or ""),
            "seal_sha256": str(v.get("seal_sha256") or "")[:24],
            "notes": redact_sensitive(str(v.get("notes") or v.get("false_positive_reason") or ""))[:200],
            "created_at": str(v.get("created_at") or ""),
        }
        for v in ver_rows
    ]

    # 9. Coverage gaps
    t_coverage_gaps: list[dict[str, Any]] = []
    for deg in amap["gap_analysis"]["degraded_or_fallback_capabilities"]:
        t_coverage_gaps.append({
            "gap_type": "capability_tool_availability",
            "area": deg["capability"],
            "status": deg["status"],
            "missing_primary": ", ".join(deg["primary_tools"]),
            "available_fallbacks": ", ".join(deg["installed_secondary_fallbacks"]) or "None",
        })
    for tid, t in reg.items():
        if not t["is_installed"] or not t["enabled"]:
            t_coverage_gaps.append({
                "gap_type": "tool_unavailable_or_gated",
                "area": f"{tid} ({t['category_code']})",
                "status": t["primary_status"],
                "missing_primary": tid,
                "available_fallbacks": ", ".join(t.get("maintained_alternatives") or []) or "See category peers",
            })

    # 10. Regression test results
    reg_rows = list(regression_results or [])
    if not reg_rows:
        reg_file = STRIX_HOME / "skill-registry" / "phase49_regression_results.json"
        if reg_file.is_file():
            try:
                loaded_reg = json.loads(reg_file.read_text(encoding="utf-8"))
                reg_rows = list(loaded_reg.get("suites") or [])
            except Exception:
                reg_rows = []

    return {
        "tool_inventory": t_inventory,
        "tool_installation_status": t_install_status,
        "agent_to_tool_mapping": t_agent_map,
        "tool_execution_history": t_exec_history,
        "tool_errors": t_errors,
        "scope_decisions": t_scope_decisions,
        "evidence_provenance": t_provenance,
        "verification_status": t_verification,
        "coverage_gaps": t_coverage_gaps,
        "regression_test_results": reg_rows,
    }
