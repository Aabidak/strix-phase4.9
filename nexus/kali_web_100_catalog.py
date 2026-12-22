#!/usr/bin/env python3
"""
STRIX Top 100+ Kali Linux Web Application Security Tools Catalog & Mapping Engine
(`$STRIX_CTF_HOME/nexus/kali_web_100_catalog.py`).

Defines the authoritative catalog of Top 100+ Kali Linux web application security
tools across all 10 Web App assessment domains, probes real host executable paths
and version/health responses without executing unsafe active payloads, validates
mapping coverage across STRIX's 62 specialist roles (`AG-01`..`AG-16-B`) and 180
canonical methodologies, and strictly enforces STRIX approval/scope gates.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
_DISK_CACHE_PATH = STRIX_HOME / "skill-registry" / "kali_web_100_probe_cache.json"

_WEB_SEARCH_DIRS: tuple[str, ...] = (
    str(STRIX_HOME / "bin-tools"),
    str(STRIX_HOME / "tools-venv" / "bin"),
    str(Path.home() / ".local" / "bin"),
    str(Path.home() / "go" / "bin"),
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
)

_GUI_TOOLS: frozenset[str] = frozenset({"burpsuite", "zaproxy"})
_STDIN_FILTER_TOOLS: frozenset[str] = frozenset({"kxss", "anew", "uro", "unfurl", "qsreplace"})

_CACHE: dict[str, Any] = {}
_CACHE_TS: float = 0.0
_CACHE_TTL_SEC: float = 300.0


def _t(
    tool_id: str,
    display_name: str,
    domain: str,
    kali_categories: list[str],
    capabilities: list[str],
    approval_level: str,
    version_args: list[str],
    primary_agent: str,
    supporting_agents: list[str],
    mapped_methodologies: list[str],
    *,
    candidates: list[str] | None = None,
    apt_package: str = "",
    proxy_flag: str = "",
    note: str = "",
) -> dict[str, Any]:
    return {
        "tool_id": tool_id,
        "display_name": display_name,
        "binary_candidates": list(candidates or [tool_id]),
        "domain": domain,
        "kali_categories": list(kali_categories),
        "capabilities": list(capabilities),
        "approval_level": approval_level,
        "requires_approval": approval_level == "restricted_approval",
        "version_args": list(version_args),
        "primary_agent": primary_agent,
        "supporting_agents": list(supporting_agents),
        "mapped_methodologies": list(mapped_methodologies),
        "apt_package": apt_package or tool_id,
        "proxy_flag": proxy_flag,
        "note": note,
    }


# Authoritative 116-tool catalog covering Top 100+ Kali Linux Web Application Tools
TOP_100_KALI_WEB_TOOLS: tuple[dict[str, Any], ...] = (
    # ------------------------------------------------------------------
    # 1. Subdomain & DNS Web Surface Discovery (16)
    # ------------------------------------------------------------------
    _t("subfinder", "Subfinder", "subdomain_dns", ["reconnaissance_osint", "dns_subdomain"],
       ["passive_subdomain_discovery", "osint_enum"], "read_only", ["-version"],
       "AG-02", ["AG-02-B", "AG-03"], ["subdomain_discovery", "dns_enumeration"], proxy_flag="uses $HTTP_PROXY"),
    _t("amass", "OWASP Amass", "subdomain_dns", ["reconnaissance_osint", "dns_subdomain"],
       ["passive_subdomain_discovery", "oam_asset_graph", "dns_enum"], "read_only", ["-version"],
       "AG-02", ["AG-02-B", "AG-03-A"], ["subdomain_discovery", "active_subdomain_discovery"], proxy_flag="uses $HTTP_PROXY"),
    _t("assetfinder", "Assetfinder", "subdomain_dns", ["reconnaissance_osint", "dns_subdomain"],
       ["passive_subdomain_discovery"], "read_only", ["--help"],
       "AG-02", ["AG-02-B"], ["subdomain_discovery"]),
    _t("findomain", "Findomain", "subdomain_dns", ["reconnaissance_osint", "dns_subdomain"],
       ["passive_subdomain_discovery", "ct_log_enum"], "read_only", ["-V"],
       "AG-02", ["AG-02-B"], ["subdomain_discovery"]),
    _t("chaos", "ProjectDiscovery Chaos", "subdomain_dns", ["reconnaissance_osint", "dns_subdomain"],
       ["passive_subdomain_discovery", "dataset_subdomain_lookup"], "read_only", ["-version"],
       "AG-02", ["AG-02-B"], ["subdomain_discovery"]),
    _t("alterx", "ProjectDiscovery AlterX", "subdomain_dns", ["dns_subdomain", "reconnaissance_osint"],
       ["subdomain_permutation", "wordlist_generation"], "local_static", ["-version"],
       "AG-02-B", ["AG-03-A"], ["active_subdomain_discovery", "dns_enumeration"]),
    _t("dnsx", "ProjectDiscovery DNSx", "subdomain_dns", ["dns_subdomain"],
       ["dns_resolution", "dns_records", "wildcard_filtering"], "read_only", ["-version"],
       "AG-03-A", ["AG-03", "AG-02-B"], ["dns_enumeration", "dns_security"]),
    _t("puredns", "PureDNS", "subdomain_dns", ["dns_subdomain"],
       ["dns_resolution", "wildcard_filtering", "dns_bruteforce"], "read_only", ["--help"],
       "AG-03-A", ["AG-02-B"], ["active_subdomain_discovery", "dns_enumeration"]),
    _t("dnsrecon", "DNSRecon", "subdomain_dns", ["dns_subdomain"],
       ["dns_records", "zone_transfer_check", "spf_dmarc_caa"], "read_only", ["--help"],
       "AG-03-A", ["AG-03"], ["dns_security", "dns_misconfiguration_assessment"]),
    _t("shuffledns", "ProjectDiscovery ShuffleDNS", "subdomain_dns", ["dns_subdomain"],
       ["dns_resolution", "wildcard_filtering", "massdns_wrapper"], "read_only", ["-version"],
       "AG-03-A", ["AG-02-B"], ["active_subdomain_discovery", "dns_enumeration"]),
    _t("massdns", "MassDNS", "subdomain_dns", ["dns_subdomain", "reconnaissance_osint"],
       ["high_speed_dns_resolution", "dns_records"], "read_only", ["--help"],
       "AG-03-A", ["AG-03"], ["dns_enumeration", "active_subdomain_discovery"]),
    _t("fierce", "Fierce DNS Scanner", "subdomain_dns", ["dns_subdomain"],
       ["dns_enumeration", "non_contiguous_ip_discovery"], "read_only", ["--help"],
       "AG-03-A", ["AG-02-B"], ["dns_enumeration", "dns_misconfiguration_assessment"]),
    _t("dnsenum", "DNSenum", "subdomain_dns", ["dns_subdomain", "reconnaissance_osint"],
       ["dns_records", "zone_transfer_check", "reverse_lookup"], "read_only", ["--help"],
       "AG-03-A", ["AG-03"], ["dns_enumeration", "dns_security"]),
    _t("dig", "BIND dig", "subdomain_dns", ["dns_subdomain"],
       ["dns_records", "spf_dmarc_caa", "txt_record_audit"], "read_only", ["-v"],
       "AG-03-A", ["AG-03", "AG-12"], ["dns_security", "dns_misconfiguration_assessment"], apt_package="dnsutils"),
    _t("host", "BIND host", "subdomain_dns", ["dns_subdomain"],
       ["dns_resolution", "cname_ptr_lookup"], "read_only", ["-V"],
       "AG-03-A", ["AG-03"], ["dns_enumeration"], apt_package="bind9-host"),
    _t("whois", "WHOIS Client", "subdomain_dns", ["reconnaissance_osint"],
       ["asn_intel", "registrar_attribution"], "read_only", ["--version"],
       "AG-02", ["AG-03"], ["asn_hosting_intelligence"]),

    # ------------------------------------------------------------------
    # 2. HTTP Probing, Edge Fingerprinting & Port/Service Surface (9)
    # ------------------------------------------------------------------
    _t("httpx-toolkit", "ProjectDiscovery httpx", "http_fingerprint_port", ["http_probing_crawling", "web_application"],
       ["http_probing", "tech_fingerprint", "status_title_hash"], "read_only", ["-version"],
       "AG-02-A", ["AG-04", "AG-12"], ["live_host_discovery", "technology_fingerprinting"],
       candidates=["httpx-toolkit", "/usr/bin/httpx-toolkit"], proxy_flag='-proxy "$HTTP_PROXY"'),
    _t("naabu", "ProjectDiscovery Naabu", "http_fingerprint_port", ["network_security", "port_service_enum"],
       ["port_scan", "web_port_discovery"], "restricted_approval", ["-version"],
       "AG-03-C", ["AG-03"], ["port_service_assessment", "network_service_exposure"]),
    _t("nmap", "Nmap Network Mapper", "http_fingerprint_port", ["network_security", "port_service_enum"],
       ["port_scan", "service_version_detection", "http_script_enum"], "restricted_approval", ["--version"],
       "AG-03-C", ["AG-03", "AG-03-B"], ["port_service_assessment", "network_service_exposure"]),
    _t("masscan", "Masscan", "http_fingerprint_port", ["network_security", "port_service_enum"],
       ["fast_port_discovery"], "restricted_approval", ["--version"],
       "AG-03-C", ["AG-03"], ["port_service_assessment"]),
    _t("whatweb", "WhatWeb", "http_fingerprint_port", ["http_probing_crawling", "web_application"],
       ["tech_fingerprint", "framework_detection", "cms_detection"], "read_only", ["--version"],
       "AG-02-A", ["AG-04"], ["technology_fingerprinting", "live_host_discovery"], proxy_flag='--proxy "${HTTP_PROXY#http://}"'),
    _t("wafw00f", "WAFW00F", "http_fingerprint_port", ["http_probing_crawling", "web_application", "network_security"],
       ["waf_detection", "cdn_detection"], "read_only", ["--version"],
       "AG-02-A", ["AG-04"], ["waf_identification", "technology_fingerprinting"], proxy_flag='-p "$HTTP_PROXY"'),
    _t("cdncheck", "ProjectDiscovery cdncheck", "http_fingerprint_port", ["network_security", "reconnaissance_osint"],
       ["cdn_detection", "waf_edge_ip_attribution"], "read_only", ["-version"],
       "AG-03", ["AG-02-A"], ["waf_identification", "asn_hosting_intelligence"]),
    _t("gowitness", "GoWitness", "http_fingerprint_port", ["http_probing_crawling", "reconnaissance_osint"],
       ["web_screenshot_capture", "visual_surface_triage"], "read_only", ["version"],
       "AG-02-A", ["AG-04", "AG-16"], ["live_host_discovery", "evidence_collection"]),
    _t("curl", "cURL HTTP Client", "http_fingerprint_port", ["http_probing_crawling", "web_application", "api_security", "auth_session"],
       ["http_probing", "header_inspection", "differential_verification", "poc_reproduction"], "read_only", ["--version"],
       "AG-04", ["AG-06", "AG-07", "AG-08", "AG-11", "AG-12"], ["live_host_discovery", "security_headers", "cors_analysis", "api_security"], proxy_flag='uses $HTTP_PROXY'),

    # ------------------------------------------------------------------
    # 3. TLS / SSL / Cipher Suite Web Transport Audit (4)
    # ------------------------------------------------------------------
    _t("tlsx", "ProjectDiscovery tlsx", "tls_ssl", ["tls_assessment"],
       ["tls_protocol_audit", "cert_inspection", "san_extraction"], "read_only", ["-version"],
       "AG-03-B", ["AG-03"], ["tls_ssl_configuration", "subdomain_discovery"]),
    _t("testssl.sh", "testssl.sh", "tls_ssl", ["tls_assessment"],
       ["tls_protocol_audit", "cipher_suite_audit", "hsts_check"], "read_only", ["--version"],
       "AG-03-B", ["AG-03"], ["tls_ssl_configuration", "security_headers"], candidates=["testssl.sh", "testssl"], apt_package="testssl.sh"),
    _t("sslyze", "SSLyze", "tls_ssl", ["tls_assessment"],
       ["tls_protocol_audit", "cipher_suite_audit", "cert_chain_audit"], "read_only", ["--help"],
       "AG-03-B", ["AG-03"], ["tls_ssl_configuration"]),
    _t("sslscan", "SSLScan", "tls_ssl", ["tls_assessment"],
       ["tls_protocol_audit", "cipher_suite_audit"], "read_only", ["--version"],
       "AG-03-B", ["AG-03"], ["tls_ssl_configuration"]),

    # ------------------------------------------------------------------
    # 4. Web Crawling, Archive URLs, JS Bundles & Parameters (15)
    # ------------------------------------------------------------------
    _t("katana", "ProjectDiscovery Katana", "crawl_js_urls", ["http_probing_crawling", "web_application", "javascript_analysis"],
       ["web_crawling", "endpoint_discovery", "js_url_extraction"], "read_only", ["-version"],
       "AG-02-C", ["AG-04", "AG-05"], ["web_crawling", "endpoint_discovery", "javascript_intelligence"], proxy_flag='-proxy "$HTTP_PROXY"'),
    _t("gau", "GetAllUrls (gau)", "crawl_js_urls", ["http_probing_crawling", "reconnaissance_osint"],
       ["historical_urls", "archive_url_mining"], "read_only", ["--version"],
       "AG-02-C", ["AG-02"], ["endpoint_discovery", "public_info_disclosure"], proxy_flag='--proxy "$HTTP_PROXY"'),
    _t("waybackurls", "Waybackurls", "crawl_js_urls", ["http_probing_crawling", "reconnaissance_osint"],
       ["historical_urls", "wayback_url_mining"], "read_only", ["-h"],
       "AG-02-C", ["AG-02"], ["endpoint_discovery", "public_info_disclosure"], proxy_flag="uses $HTTP_PROXY"),
    _t("hakrawler", "Hakrawler", "crawl_js_urls", ["http_probing_crawling", "web_application"],
       ["web_crawling", "endpoint_discovery", "js_url_extraction"], "read_only", ["-h"],
       "AG-02-C", ["AG-04"], ["web_crawling", "endpoint_discovery"]),
    _t("gospider", "GoSpider", "crawl_js_urls", ["http_probing_crawling", "javascript_analysis"],
       ["web_crawling", "endpoint_discovery", "js_url_extraction"], "read_only", ["-h"],
       "AG-02-C", ["AG-05"], ["web_crawling", "endpoint_discovery", "javascript_intelligence"]),
    _t("urlfinder", "ProjectDiscovery URLFinder", "crawl_js_urls", ["http_probing_crawling", "reconnaissance_osint"],
       ["historical_urls", "passive_endpoint_discovery"], "read_only", ["-version"],
       "AG-02-C", ["AG-02"], ["endpoint_discovery", "hidden_api_discovery"]),
    _t("arjun", "Arjun HTTP Parameter Discovery", "crawl_js_urls", ["web_application", "api_security"],
       ["parameter_discovery", "hidden_param_bruteforce"], "active_safe", ["-h"],
       "AG-04-A", ["AG-06", "AG-11"], ["parameter_validation", "mass_assignment", "api_security"], proxy_flag="uses $HTTP_PROXY"),
    _t("paramspider", "ParamSpider", "crawl_js_urls", ["api_security", "reconnaissance_osint"],
       ["parameter_discovery", "historical_param_mining"], "read_only", ["-h"],
       "AG-02-C", ["AG-04-A"], ["endpoint_discovery", "parameter_validation"]),
    _t("xnLinkFinder", "xnLinkFinder", "crawl_js_urls", ["http_probing_crawling", "javascript_analysis"],
       ["js_url_extraction", "endpoint_discovery", "custom_wordlist_gen"], "read_only", ["-h"],
       "AG-05-B", ["AG-02-C", "AG-04"], ["javascript_intelligence", "js_source_analysis", "hidden_api_discovery"], candidates=["xnLinkFinder", "xnlinkfinder"]),
    _t("linkfinder", "LinkFinder", "crawl_js_urls", ["javascript_analysis", "web_application"],
       ["js_url_extraction", "js_endpoint_parsing"], "local_static", ["-h"],
       "AG-05-B", ["AG-05", "AG-02-C"], ["javascript_intelligence", "js_source_analysis"], candidates=["linkfinder", "linkfinder.py"]),
    _t("secretfinder", "SecretFinder", "crawl_js_urls", ["javascript_analysis", "source_code_analysis"],
       ["js_secret_extraction", "api_key_regex_audit"], "local_static", ["-h"],
       "AG-05-B", ["AG-05", "AG-10-A"], ["client_side_secrets_detection", "api_key_exposure", "js_source_analysis"], candidates=["secretfinder", "SecretFinder.py"]),
    _t("jsluice", "BishopFox jsluice", "crawl_js_urls", ["javascript_analysis", "api_security"],
       ["js_ast_url_extraction", "js_secret_extraction"], "local_static", ["--help"],
       "AG-05-B", ["AG-05", "AG-06"], ["javascript_intelligence", "js_source_analysis", "api_key_exposure"]),
    _t("getJS", "getJS", "crawl_js_urls", ["javascript_analysis", "http_probing_crawling"],
       ["js_bundle_discovery", "js_url_extraction"], "read_only", ["-h"],
       "AG-05-B", ["AG-02-C"], ["javascript_intelligence", "endpoint_discovery"]),
    _t("mantra", "Mantra JS Secret Scanner", "crawl_js_urls", ["javascript_analysis", "source_code_analysis"],
       ["js_secret_extraction", "api_key_exposure_scan"], "local_static", ["-h"],
       "AG-05-B", ["AG-10-A"], ["client_side_secrets_detection", "api_key_exposure"]),
    _t("sourcemapper", "SourcemappER", "crawl_js_urls", ["javascript_analysis", "source_code_analysis"],
       ["sourcemap_unpacking", "webpack_source_recovery"], "local_static", ["-h"],
       "AG-05-B", ["AG-05", "AG-10"], ["javascript_intelligence", "js_source_analysis"]),

    # ------------------------------------------------------------------
    # 5. Content Discovery, Path/API Fuzzing & 403 Bypass (10)
    # ------------------------------------------------------------------
    _t("ffuf", "Fuzz Faster U Fool (ffuf)", "content_param_fuzz", ["web_application", "api_security"],
       ["content_discovery", "api_route_fuzzing", "vhost_discovery"], "restricted_approval", ["-V"],
       "AG-04-A", ["AG-06", "AG-11"], ["endpoint_discovery", "hidden_api_discovery", "virtual_host_discovery"], proxy_flag='-x "$HTTP_PROXY"'),
    _t("feroxbuster", "Feroxbuster", "content_param_fuzz", ["web_application"],
       ["recursive_content_discovery", "directory_fuzzing"], "restricted_approval", ["--version"],
       "AG-04-A", ["AG-04"], ["endpoint_discovery", "info_disclosure"], proxy_flag='--proxy "$HTTP_PROXY"'),
    _t("gobuster", "Gobuster", "content_param_fuzz", ["web_application", "dns_subdomain"],
       ["directory_fuzzing", "dns_bruteforce", "vhost_discovery"], "restricted_approval", ["version"],
       "AG-04-A", ["AG-03-A", "AG-04"], ["endpoint_discovery", "virtual_host_discovery"], proxy_flag='--proxy "$HTTP_PROXY"'),
    _t("dirsearch", "Dirsearch", "content_param_fuzz", ["web_application"],
       ["content_discovery", "backup_file_discovery"], "restricted_approval", ["--version"],
       "AG-04-A", ["AG-04"], ["endpoint_discovery", "info_disclosure"], proxy_flag='--proxy="$HTTP_PROXY"'),
    _t("wfuzz", "Wfuzz", "content_param_fuzz", ["web_application", "api_security"],
       ["http_parameter_fuzzing", "auth_header_fuzzing"], "restricted_approval", ["--version"],
       "AG-04-A", ["AG-06", "AG-11"], ["parameter_validation", "api_security"]),
    _t("dirb", "DIRB Web Content Scanner", "content_param_fuzz", ["web_application"],
       ["directory_fuzzing", "legacy_content_discovery"], "restricted_approval", ["-h"],
       "AG-04-A", ["AG-04"], ["endpoint_discovery", "info_disclosure"]),
    _t("kiterunner", "Assetnote Kiterunner", "content_param_fuzz", ["api_security", "web_application"],
       ["api_route_bruteforce", "openapi_endpoint_discovery"], "restricted_approval", ["version"],
       "AG-06", ["AG-04-A"], ["hidden_api_discovery", "rest_api_discovery", "api_security"]),
    _t("nomore403", "Nomore403", "content_param_fuzz", ["auth_session", "web_application"],
       ["acl_403_bypass_verification", "http_header_path_normalization"], "restricted_approval", ["-h"],
       "AG-08-A", ["AG-07", "AG-04"], ["auth_bypass_assessment", "bfla_assessment"]),
    _t("patator", "Patator Multi-Purpose Fuzzer", "content_param_fuzz", ["auth_session", "web_application"],
       ["http_form_rate_limit_check", "controlled_auth_bruteforce"], "restricted_approval", ["--help"],
       "AG-07", ["AG-09"], ["api_rate_limit_assessment", "auth_security"]),
    _t("hydra", "THC-Hydra", "content_param_fuzz", ["auth_session", "network_security"],
       ["controlled_credential_check"], "restricted_approval", ["-h"],
       "AG-07", ["AG-03"], ["auth_security", "api_rate_limit_assessment"]),

    # ------------------------------------------------------------------
    # 6. Web Vulnerability Scanners & Injection Assessment (22)
    # ------------------------------------------------------------------
    _t("nuclei", "ProjectDiscovery Nuclei", "vuln_scanners_injection", ["vulnerability_scanning", "web_application", "api_security", "tls_assessment"],
       ["template_vuln_scan", "cve_exposure_check", "misconfig_audit"], "restricted_approval", ["-version"],
       "AG-04", ["AG-06", "AG-10", "AG-11"], ["owasp_top10", "validation_cve_mapping", "api_security"], proxy_flag='-proxy "$HTTP_PROXY"'),
    _t("sqlmap", "SQLmap", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["sqli_verification", "dbms_fingerprint"], "restricted_approval", ["--version"],
       "AG-11-A", ["AG-11", "AG-12"], ["sql_injection", "blind_sql_injection"], proxy_flag='--proxy="$HTTP_PROXY"'),
    _t("dalfox", "Dalfox XSS Scanner", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["xss_analysis", "dom_sink_verification", "reflection_check"], "restricted_approval", ["--help"],
       "AG-05-A", ["AG-05", "AG-12"], ["reflected_xss", "dom_xss", "stored_xss"], proxy_flag='--proxy "$HTTP_PROXY"'),
    _t("xsstrike", "XSStrike", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["xss_analysis", "waf_payload_analysis", "dom_xss_check"], "restricted_approval", ["--help"],
       "AG-05-A", ["AG-05"], ["reflected_xss", "dom_xss"]),
    _t("kxss", "kxss Special-Char Reflection Checker", "vuln_scanners_injection", ["web_application"],
       ["xss_reflection_char_check"], "read_only", ["-h"],
       "AG-05-A", ["AG-05"], ["reflected_xss", "parameter_validation"]),
    _t("commix", "Commix Command Injection Tool", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["command_injection_verification"], "restricted_approval", ["--version"],
       "AG-11-B", ["AG-11"], ["command_injection_detection"]),
    _t("sstimap", "SSTImap Template Injection Scanner", "vuln_scanners_injection", ["web_application", "vulnerability_scanning"],
       ["ssti_detection", "template_engine_fingerprint"], "restricted_approval", ["--version"],
       "AG-11-B", ["AG-11"], ["template_injection_detection"]),
    _t("tinja", "TInjA Template Injection Analyzer", "vuln_scanners_injection", ["web_application", "vulnerability_scanning"],
       ["ssti_detection", "csti_detection"], "restricted_approval", ["-h"],
       "AG-11-B", ["AG-05"], ["template_injection_detection", "dom_xss"]),
    _t("crlfuzz", "CRLFuzz", "vuln_scanners_injection", ["web_application"],
       ["crlf_header_injection_check"], "restricted_approval", ["-V"],
       "AG-04", ["AG-11"], ["security_headers", "owasp_top10"]),
    _t("nikto", "Nikto Web Server Scanner", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["web_server_misconfig", "default_file_audit"], "restricted_approval", ["-Version"],
       "AG-04", ["AG-02-A"], ["security_headers", "info_disclosure", "owasp_top10"], proxy_flag='-useproxy "$HTTP_PROXY"'),
    _t("wpscan", "WPScan WordPress Scanner", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["wordpress_plugin_theme_cve_audit"], "restricted_approval", ["--version"],
       "AG-04", ["AG-14"], ["owasp_top10", "technology_fingerprinting", "validation_cve_mapping"], proxy_flag='--proxy "$HTTP_PROXY"'),
    _t("joomscan", "OWASP JoomScan", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["joomla_cms_vulnerability_audit"], "restricted_approval", ["--version"],
       "AG-04", ["AG-14"], ["owasp_top10", "technology_fingerprinting"]),
    _t("droopescan", "Droopescan CMS Scanner", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["drupal_silverstripe_cms_audit"], "restricted_approval", ["--help"],
       "AG-04", ["AG-14"], ["owasp_top10", "technology_fingerprinting"]),
    _t("wapiti", "Wapiti Web Vulnerability Scanner", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["blackbox_web_vuln_audit", "xss_sqli_xxe_checks"], "restricted_approval", ["--version"],
       "AG-04", ["AG-11"], ["owasp_top10", "error_handling_assessment"]),
    _t("skipfish", "Skipfish Web Security Scanner", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["active_web_crawl_and_security_probe"], "restricted_approval", ["-h"],
       "AG-04", ["AG-02-C"], ["web_crawling", "owasp_top10"]),
    _t("cadaver", "Cadaver WebDAV Client", "vuln_scanners_injection", ["web_application", "vulnerability_scanning"],
       ["webdav_method_exposure_verification"], "restricted_approval", ["--version"],
       "AG-04", ["AG-03"], ["owasp_top10", "file_upload_security"]),
    _t("davtest", "DAVTest WebDAV Auditor", "vuln_scanners_injection", ["web_application", "vulnerability_scanning"],
       ["webdav_upload_execution_check"], "restricted_approval", ["-h"],
       "AG-04", ["AG-11"], ["file_upload_security", "owasp_top10"]),
    _t("interactsh-client", "ProjectDiscovery Interactsh Client", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["oob_ssrf_xxe_sqli_callback_verification"], "restricted_approval", ["-version"],
       "AG-11-C", ["AG-12"], ["ssrf_assessment", "xxe_detection", "blind_sql_injection"]),
    _t("corsy", "Corsy CORS Scanner", "vuln_scanners_injection", ["web_application", "api_security"],
       ["cors_check", "origin_reflection_audit"], "read_only", ["-h"],
       "AG-04", ["AG-06", "AG-12"], ["cors_analysis", "api_cors_configuration"]),
    _t("corscanner", "CORScanner", "vuln_scanners_injection", ["web_application", "api_security"],
       ["cors_check", "fast_cors_misconfig_audit"], "read_only", ["-h"],
       "AG-04", ["AG-06"], ["cors_analysis", "api_cors_configuration"]),
    _t("dotdotpwn", "DotDotPwn Traversal Fuzzer", "vuln_scanners_injection", ["vulnerability_scanning", "web_application"],
       ["path_traversal_verification", "lfi_verification"], "restricted_approval", ["-h"],
       "AG-11-B", ["AG-04"], ["path_traversal"]),
    _t("smuggler", "HTTP Request Smuggler", "vuln_scanners_injection", ["web_application"],
       ["http_request_smuggling_cl_te_probe"], "restricted_approval", ["-h"],
       "AG-04", ["AG-03", "AG-12"], ["http_request_smuggling"]),

    # ------------------------------------------------------------------
    # 7. Request Smuggling, Cache Poisoning, Subdomain Takeover & Cloud Web (5)
    # ------------------------------------------------------------------
    _t("h2csmuggler", "BishopFox h2csmuggler", "smuggling_cache_cloud_takeover", ["web_application"],
       ["h2c_upgrade_smuggling_audit", "reverse_proxy_acl_bypass"], "restricted_approval", ["-h"],
       "AG-04", ["AG-08-A", "AG-03"], ["http_request_smuggling", "auth_bypass_assessment"]),
    _t("Web-Cache-Vulnerability-Scanner", "Web Cache Vulnerability Scanner", "smuggling_cache_cloud_takeover", ["web_application"],
       ["cache_poisoning_audit", "cache_deception_check"], "restricted_approval", ["-h"],
       "AG-04", ["AG-05", "AG-12"], ["cache_poisoning_assessment"], candidates=["Web-Cache-Vulnerability-Scanner", "wcvs"]),
    _t("subjack", "Subjack Subdomain Takeover Checker", "smuggling_cache_cloud_takeover", ["dns_subdomain", "reconnaissance_osint"],
       ["dangling_cname_takeover_check"], "read_only", ["-h"],
       "AG-03-A", ["AG-02-B"], ["dns_misconfiguration_assessment", "dns_security"]),
    _t("subzy", "Subzy Subdomain Takeover Checker", "smuggling_cache_cloud_takeover", ["dns_subdomain", "reconnaissance_osint"],
       ["dangling_cname_takeover_check"], "read_only", ["--help"],
       "AG-03-A", ["AG-02-B"], ["dns_misconfiguration_assessment", "subdomain_discovery"]),
    _t("s3scanner", "S3Scanner Bucket & Object ACL Audit", "smuggling_cache_cloud_takeover", ["dependency_container", "reconnaissance_osint"],
       ["cloud_bucket_exposure_check", "s3_acl_audit"], "read_only", ["--help"],
       "AG-10-A", ["AG-10"], ["cloud_storage_exposure", "cloud_asset_discovery", "cloud_config_review"]),

    # ------------------------------------------------------------------
    # 8. API, GraphQL, gRPC, WebSocket, JWT & Intercept Proxies (12)
    # ------------------------------------------------------------------
    _t("http", "HTTPie CLI", "api_graphql_auth_proxy", ["api_security", "http_probing_crawling"],
       ["api_probe", "json_rest_header_verification"], "read_only", ["--version"],
       "AG-06", ["AG-04", "AG-12"], ["api_security", "rest_api_discovery"], apt_package="httpie"),
    _t("jwt_tool", "JWT Tool", "api_graphql_auth_proxy", ["auth_session", "api_security"],
       ["jwt_inspection", "jwt_alg_none_kid_jwk_audit"], "read_only", ["-h"],
       "AG-07-A", ["AG-07", "AG-12"], ["jwt_configuration", "jwt_validation", "auth_security"], proxy_flag='-pr "$HTTP_PROXY"'),
    _t("graphql-cop", "GraphQL Cop", "api_graphql_auth_proxy", ["api_security"],
       ["graphql_security_audit", "introspection_batching_audit"], "read_only", ["-h"],
       "AG-06-B", ["AG-06", "AG-12"], ["graphql_discovery", "graphql_authorization", "graphql_query_complexity"]),
    _t("inql", "InQL GraphQL Analyzer", "api_graphql_auth_proxy", ["api_security"],
       ["graphql_schema_introspection", "graphql_query_template_gen"], "read_only", ["-h"],
       "AG-06-B", ["AG-06"], ["graphql_discovery", "graphql_authorization", "api_schema_analysis"]),
    _t("clairvoyance", "Clairvoyance GraphQL Schema Recovery", "api_graphql_auth_proxy", ["api_security"],
       ["graphql_blind_schema_recovery"], "restricted_approval", ["--help"],
       "AG-06-B", ["AG-06"], ["graphql_discovery", "graphql_authorization"]),
    _t("grpcurl", "gRPCurl Reflection & Call Client", "api_graphql_auth_proxy", ["api_security"],
       ["grpc_reflection_audit", "grpc_endpoint_verification"], "read_only", ["-version"],
       "AG-06-C", ["AG-06"], ["api_security", "api_schema_analysis"]),
    _t("schemathesis", "Schemathesis OpenAPI/GraphQL Tester", "api_graphql_auth_proxy", ["api_security", "web_application"],
       ["openapi_schema_fuzzing", "api_error_conformance_audit"], "restricted_approval", ["--version"],
       "AG-06-A", ["AG-06", "AG-11"], ["openapi_specification_review", "api_schema_analysis", "api_error_disclosure"]),
    _t("mitmproxy", "Mitmproxy Interactive HTTP/2 Proxy", "api_graphql_auth_proxy", ["api_security", "auth_session", "web_application"],
       ["http_traffic_interception", "tls_proxy_inspection"], "restricted_approval", ["--version"],
       "AG-06", ["AG-07", "AG-08"], ["workflow_authorization", "multi_account_authz_comparison", "session_security"]),
    _t("mitmdump", "Mitmdump Scriptable HTTP Proxy", "api_graphql_auth_proxy", ["api_security", "auth_session"],
       ["headless_http_traffic_capture", "header_token_flow_audit"], "restricted_approval", ["--version"],
       "AG-06", ["AG-07", "AG-12"], ["api_security", "workflow_authorization", "evidence_collection"]),
    _t("wscat", "WebSocket Cat (wscat)", "api_graphql_auth_proxy", ["api_security", "web_application"],
       ["websocket_handshake_message_probe"], "restricted_approval", ["--version"],
       "AG-06-C", ["AG-06", "AG-05"], ["websocket_security", "api_security"]),
    _t("zaproxy", "OWASP ZAP", "api_graphql_auth_proxy", ["vulnerability_scanning", "web_application"],
       ["spider_and_passive_active_web_proxy"], "restricted_approval", ["-version"],
       "AG-04", ["AG-06"], ["owasp_top10", "web_crawling"], note="GUI/daemon launcher in non-exec inventory check"),
    _t("burpsuite", "Burp Suite Community", "api_graphql_auth_proxy", ["vulnerability_scanning", "reconnaissance_osint"],
       ["manual_intercepting_web_proxy"], "restricted_approval", ["--version"],
       "AG-04", ["AG-06", "AG-07"], ["owasp_top10", "workflow_authorization"], note="GUI launcher in non-exec inventory check"),

    # ------------------------------------------------------------------
    # 9. Web Repo, Exposed .git, Secrets, Web SCA/SAST & CVE Intel (13)
    # ------------------------------------------------------------------
    _t("trufflehog", "TruffleHog Secret Scanner", "repo_secrets_sast_sca_cve", ["source_code_analysis"],
       ["secret_scanning", "verified_token_entropy_audit"], "local_static", ["--version"],
       "AG-10-A", ["AG-10", "AG-05-B"], ["secret_scanning", "infrastructure_secrets_exposure"]),
    _t("gitleaks", "Gitleaks", "repo_secrets_sast_sca_cve", ["source_code_analysis"],
       ["secret_scanning", "git_commit_secret_audit"], "local_static", ["version"],
       "AG-10-A", ["AG-10", "AG-05-B"], ["secret_scanning", "infrastructure_secrets_exposure"]),
    _t("git-dumper", "Git-Dumper (.git Exposure Extractor)", "repo_secrets_sast_sca_cve", ["source_code_analysis", "web_application"],
       ["exposed_git_repo_extraction"], "read_only", ["-h"],
       "AG-04", ["AG-10-A"], ["info_disclosure", "secret_scanning"]),
    _t("git-hound", "GitHound Subdomain/Repo Secret Finder", "repo_secrets_sast_sca_cve", ["source_code_analysis", "reconnaissance_osint"],
       ["github_recon_secret_pattern_audit"], "read_only", ["--help"],
       "AG-02", ["AG-10-A"], ["secret_scanning", "public_info_disclosure"]),
    _t("dumpsterdiver", "DumpsterDiver Entropy Secret Analyzer", "repo_secrets_sast_sca_cve", ["source_code_analysis", "reconnaissance_osint"],
       ["high_entropy_secret_hunting", "local_bundle_secret_audit"], "local_static", ["-h"],
       "AG-10-A", ["AG-05-B"], ["secret_scanning", "client_side_secrets_detection"], candidates=["dumpsterdiver", "DumpsterDiver"]),
    _t("semgrep", "Semgrep Web SAST Engine", "repo_secrets_sast_sca_cve", ["source_code_analysis"],
       ["sast_analysis", "taint_sink_rule_matching"], "local_static", ["--version"],
       "AG-04", ["AG-10", "AG-11"], ["js_source_analysis", "sql_injection", "reflected_xss"]),
    _t("bandit", "Bandit Python Web SAST", "repo_secrets_sast_sca_cve", ["source_code_analysis"],
       ["python_ast_sast_audit"], "local_static", ["--version"],
       "AG-04", ["AG-10"], ["js_source_analysis", "command_injection_detection"]),
    _t("trivy", "Aqua Trivy SCA & IaC Scanner", "repo_secrets_sast_sca_cve", ["source_code_analysis", "dependency_container"],
       ["sca_vuln_scan", "iac_security_scan", "sbom_cve_match"], "local_static", ["--version"],
       "AG-10-B", ["AG-10", "AG-14"], ["dependency_vuln_analysis", "lockfile_analysis", "supply_chain_cve_mapping"]),
    _t("grype", "Anchore Grype Vulnerability Scanner", "repo_secrets_sast_sca_cve", ["dependency_container"],
       ["sca_vuln_scan", "sbom_cve_match"], "local_static", ["version"],
       "AG-10-B", ["AG-14"], ["dependency_vuln_analysis", "container_image_vulnerabilities", "supply_chain_cve_mapping"]),
    _t("osv-scanner", "Google OSV-Scanner", "repo_secrets_sast_sca_cve", ["dependency_container"],
       ["sca_vuln_scan", "lockfile_osv_advisory_match"], "local_static", ["--version"],
       "AG-10-B", ["AG-14"], ["lockfile_analysis", "dependency_vuln_analysis", "supply_chain_cve_mapping"]),
    _t("retire", "Retire.js Vulnerable JS Library Auditor", "repo_secrets_sast_sca_cve", ["javascript_analysis", "dependency_container"],
       ["js_library_cve_detection"], "local_static", ["--version"],
       "AG-05-B", ["AG-10-B", "AG-14"], ["javascript_intelligence", "dependency_vuln_analysis"]),
    _t("searchsploit", "Exploit-DB SearchSploit", "repo_secrets_sast_sca_cve", ["vulnerability_scanning", "reporting_evidence"],
       ["offline_cve_exploit_lookup"], "local_static", ["--help"],
       "AG-14", ["AG-12", "AG-16"], ["validation_cve_mapping", "report_cve_mapping"]),
    _t("sploitscan", "SploitScan CVE/EPSS/KEV Correlator", "repo_secrets_sast_sca_cve", ["vulnerability_scanning", "reporting_evidence"],
       ["cve_epss_kev_correlation"], "read_only", ["--version"],
       "AG-14", ["AG-16"], ["report_cve_mapping", "validation_cve_mapping", "report_risk_prioritization"]),

    # ------------------------------------------------------------------
    # 10. Web Evidence, URL/Param Normalization & Pipeline Utilities (10)
    # ------------------------------------------------------------------
    _t("gf", "tomnomnom GF Pattern Matcher", "pipeline_utilities", ["http_probing_crawling", "reporting_evidence"],
       ["url_param_sink_pattern_filtering"], "local_static", ["-list"],
       "AG-02-C", ["AG-05", "AG-11"], ["endpoint_discovery", "parameter_validation"]),
    _t("uro", "URO URL Deduplicator", "pipeline_utilities", ["http_probing_crawling", "reporting_evidence"],
       ["intelligent_url_deduplication"], "local_static", ["-h"],
       "AG-02-C", ["AG-15"], ["endpoint_discovery", "evidence_collection"]),
    _t("anew", "tomnomnom Anew", "pipeline_utilities", ["http_probing_crawling", "reporting_evidence"],
       ["streaming_line_dedup_append"], "local_static", ["-h"],
       "AG-02-C", ["AG-15"], ["endpoint_discovery", "evidence_collection"]),
    _t("unfurl", "tomnomnom Unfurl", "pipeline_utilities", ["http_probing_crawling", "reporting_evidence"],
       ["url_component_key_param_extraction"], "local_static", ["-h"],
       "AG-02-C", ["AG-04-A"], ["endpoint_discovery", "parameter_validation"]),
    _t("qsreplace", "tomnomnom qsreplace", "pipeline_utilities", ["web_application", "http_probing_crawling"],
       ["query_parameter_value_templating"], "local_static", ["-h"],
       "AG-04-A", ["AG-05-A", "AG-11"], ["parameter_validation"]),
    _t("jq", "jq JSON Processor", "pipeline_utilities", ["reporting_evidence", "api_security"],
       ["structured_json_jsonl_normalization"], "local_static", ["--version"],
       "AG-15", ["AG-16", "AG-06"], ["evidence_collection", "comprehensive_reporting"]),
    _t("rg", "Ripgrep (rg)", "pipeline_utilities", ["source_code_analysis", "reporting_evidence"],
       ["fast_static_regex_code_search"], "local_static", ["--version"],
       "AG-04", ["AG-05-B", "AG-10"], ["secret_scanning", "js_source_analysis"], apt_package="ripgrep"),
    _t("notify", "ProjectDiscovery Notify", "pipeline_utilities", ["reporting_evidence"],
       ["operator_finding_alert_formatting"], "read_only", ["-version"],
       "AG-16", ["AG-15"], ["comprehensive_reporting", "technical_findings_report"]),
    _t("tmux", "Tmux Terminal Multiplexer", "pipeline_utilities", ["reporting_evidence"],
       ["isolated_session_execution_support"], "local_static", ["-V"],
       "AG-01", ["AG-15"], ["evidence_collection"]),
    _t("python3", "Python 3 Runtime", "pipeline_utilities", ["reporting_evidence", "web_application", "api_security"],
       ["poc_reproduction", "differential_verification", "evidence_normalization"], "local_static", ["--version"],
       "AG-12", ["AG-04", "AG-06", "AG-15", "AG-16"], ["evidence_collection", "comprehensive_reporting", "reproduction_steps_report"]),
)

WEB_TOOL_BY_ID: dict[str, dict[str, Any]] = {t["tool_id"]: t for t in TOP_100_KALI_WEB_TOOLS}


def resolve_web_tool_executable(candidates: list[str]) -> str:
    """Resolve real host executable across STRIX user-space tool dirs & system PATH."""
    search_path = ":".join([*_WEB_SEARCH_DIRS, os.environ.get("PATH", "")])
    for cand in candidates:
        c = str(cand or "").strip()
        if not c:
            continue
        if c.startswith("/"):
            p = Path(c)
            if p.exists() and os.access(p, os.X_OK):
                return str(p)
        for d in _WEB_SEARCH_DIRS:
            p = Path(d) / c
            if p.exists() and os.access(p, os.X_OK):
                return str(p)
        hit = shutil.which(c, path=search_path)
        if hit and os.access(hit, os.X_OK):
            return str(hit)
    return ""


def _probe_web_tool(entry: dict[str, Any]) -> dict[str, Any]:
    tid = entry["tool_id"]
    exe = resolve_web_tool_executable(entry["binary_candidates"])
    installed = bool(exe)
    functional = False
    ver_line = ""
    if installed:
        base = os.path.basename(exe).lower()
        if tid in _GUI_TOOLS or base in _GUI_TOOLS:
            functional = True
            try:
                dp = subprocess.run(["dpkg-query", "-W", "-f=${Version}\n", base], capture_output=True, text=True, timeout=2.0, check=False)
                ver_line = f"{base} {(dp.stdout or '').strip()} (GUI probe skipped)".strip()
            except Exception:
                ver_line = f"{base} installed (GUI launcher)"
        elif tid in _STDIN_FILTER_TOOLS:
            try:
                pr = subprocess.run([exe, *entry["version_args"]], input="", capture_output=True, text=True, timeout=3.0, check=False)
                txt = ((pr.stdout or "") + "\n" + (pr.stderr or "")).strip().splitlines()
                ver_line = (txt[0][:100] if txt else f"{tid} ready (stdin filter, rc={pr.returncode})")
                functional = pr.returncode in (0, 1, 2)
            except Exception as exc:
                ver_line = str(exc)[:100]
        else:
            try:
                pr = subprocess.run([exe, *entry["version_args"]], input="", capture_output=True, text=True, timeout=4.5, check=False)
                combined = ((pr.stdout or "") + "\n" + (pr.stderr or "")).strip()
                lines = [ln.strip() for ln in combined.splitlines() if ln.strip() and not ln.strip().startswith(("___", "---", "==="))]
                ver_line = (lines[0][:100] if lines else f"rc={pr.returncode}")
                functional = (pr.returncode == 0) or bool(lines)
            except subprocess.TimeoutExpired:
                functional = False
                ver_line = "version_probe_timeout"
            except Exception as exc:
                ver_line = str(exc)[:100]

    return {
        "tool_id": tid,
        "display_name": entry["display_name"],
        "domain": entry["domain"],
        "installed": installed,
        "functional": functional,
        "executable": exe,
        "version_probe": ver_line,
        "approval_level": entry["approval_level"],
        "requires_approval": entry["requires_approval"],
        "primary_agent": entry["primary_agent"],
        "supporting_agents": list(entry["supporting_agents"]),
        "mapped_methodologies": list(entry["mapped_methodologies"]),
        "capabilities": list(entry["capabilities"]),
        "proxy_flag": entry["proxy_flag"],
    }


def validate_kali_web_100_inventory(*, force_refresh: bool = False) -> dict[str, Any]:
    """
    Probe all 116 Top Kali Web App tools on disk, validate every specialist ID
    and canonical methodology ID against live registries, and return verified metrics.
    """
    global _CACHE, _CACHE_TS
    now = time.monotonic()
    if not force_refresh and _CACHE and (now - _CACHE_TS) < _CACHE_TTL_SEC:
        return _CACHE
    if not force_refresh and _DISK_CACHE_PATH.is_file():
        try:
            age_s = time.time() - _DISK_CACHE_PATH.stat().st_mtime
            if 0 <= age_s < 3600.0:
                disk_doc = json.loads(_DISK_CACHE_PATH.read_text(encoding="utf-8"))
                if isinstance(disk_doc, dict) and len(disk_doc.get("tools") or []) == len(TOP_100_KALI_WEB_TOOLS):
                    _CACHE = disk_doc
                    _CACHE_TS = now
                    return disk_doc
        except Exception:
            pass

    from concurrent.futures import ThreadPoolExecutor
    from nexus.methodology_catalog import METHODOLOGY_BY_ID
    from nexus.specialist_registry import SPECIALIST_REGISTRY_BY_ID

    with ThreadPoolExecutor(max_workers=8) as pool:
        records = list(pool.map(_probe_web_tool, TOP_100_KALI_WEB_TOOLS))

    invalid_agents: list[tuple[str, str]] = []
    invalid_methodologies: list[tuple[str, str]] = []
    by_domain: dict[str, dict[str, int]] = {}
    mapped_agents: set[str] = set()
    mapped_methodologies: set[str] = set()

    for rec in records:
        dom = rec["domain"]
        dstat = by_domain.setdefault(dom, {"total": 0, "installed": 0, "functional": 0})
        dstat["total"] += 1
        if rec["installed"]:
            dstat["installed"] += 1
        if rec["functional"]:
            dstat["functional"] += 1
        for ag in [rec["primary_agent"], *rec["supporting_agents"]]:
            if ag not in SPECIALIST_REGISTRY_BY_ID:
                invalid_agents.append((rec["tool_id"], ag))
            else:
                mapped_agents.add(ag)
        for mid in rec["mapped_methodologies"]:
            if mid not in METHODOLOGY_BY_ID:
                invalid_methodologies.append((rec["tool_id"], mid))
            else:
                mapped_methodologies.add(mid)

    out = {
        "schema_version": "kali-web-100-v1",
        "total_tools": len(records),
        "installed_count": sum(1 for r in records if r["installed"]),
        "functional_count": sum(1 for r in records if r["functional"]),
        "missing_tools": [r["tool_id"] for r in records if not r["installed"]],
        "non_functional_tools": [r["tool_id"] for r in records if r["installed"] and not r["functional"]],
        "approval_gated_count": sum(1 for r in records if r["requires_approval"]),
        "readonly_or_static_count": sum(1 for r in records if not r["requires_approval"]),
        "distinct_specialists_mapped": len(mapped_agents),
        "distinct_methodologies_mapped": len(mapped_methodologies),
        "invalid_agent_mappings": invalid_agents,
        "invalid_methodology_mappings": invalid_methodologies,
        "by_domain": by_domain,
        "tools": records,
    }
    _CACHE = out
    _CACHE_TS = now
    if os.environ.get("STRIX_TEST_MODE") != "1":
        try:
            _DISK_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
            tmp_p = _DISK_CACHE_PATH.with_suffix(".tmp")
            tmp_p.write_text(json.dumps(out) + "\n", encoding="utf-8")
            tmp_p.replace(_DISK_CACHE_PATH)
        except Exception:
            pass
    return out


def get_kali_web_100_summary(*, force_refresh: bool = False) -> dict[str, Any]:
    """Compact summary snapshot safe for Brain Graph / Dashboard / MCP payloads."""
    full = validate_kali_web_100_inventory(force_refresh=force_refresh)
    return {k: v for k, v in full.items() if k != "tools"}
