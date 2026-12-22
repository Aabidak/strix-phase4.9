#!/usr/bin/env python3
"""
STRIX — Comprehensive 11-Category Red Team Assessment Methodology Catalog & Preset Definitions.

Single authoritative catalog defining all 180 selectable Red Team security checks across
11 professional operational categories, with strict execution honesty:
  - Every entry carries all 12 required operational metadata fields:
    id, category, description, assessment_type, agents, required_tools/optional_tools,
    dependencies, scope_requirements, approval_required, execution_handler/task_types,
    evidence_requirements, and implemented/availability status.
  - Checks backed by real STRIX CollaborationBus handlers & verified tools map directly
    to REGISTERED_TASK_HANDLERS.
  - Checks without an automated execution engine in STRIX are explicitly marked
    `implemented=False` (`NOT IMPLEMENTED`) so operators are NEVER misled into
    believing an unimplemented check is operational.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

# Exact registered CollaborationBus defensive handlers in nexus/agents.py
REGISTERED_TASK_HANDLERS: set[str] = {
    "run_recon_intelligence",
    "audit_network_and_tls",
    "analyze_javascript_intelligence",
    "model_application_architecture",
    "audit_discovered_api_routes",
    "audit_identity_and_auth",
    "evaluate_role_and_object_boundaries",
    "analyze_business_logic_workflows",
    "audit_infrastructure_posture",
    "retrieve_kb_guidance",
    "run_local_sast_sca",
    "run_controlled_live_validation",
    "classify_vrt_and_risk",
    "run_offline_independent_review",
    "correlate_validated_findings",
    "archive_evidence",
    "finalize_bounty_and_reporting",
    "run_active_subdomain_discovery",
    "analyze_asn_hosting_intel",
    "probe_virtual_hosts",
    "audit_port_configuration",
    "audit_ssh_configuration",
    "audit_ftp_configuration",
    "audit_smtp_configuration",
    "audit_firewall_posture",
    "audit_cloud_storage_exposure",
    "review_network_segmentation",
    "audit_lfi_surface",
    "audit_rfi_surface",
    "audit_command_injection_surface",
    "audit_template_injection_surface",
    "audit_xml_security_posture",
    "audit_xxe_controls",
    "audit_http_smuggling_posture",
    "audit_cache_poisoning_posture",
    "audit_websocket_security",
    "audit_graphql_complexity",
    "audit_mfa_configuration",
    "audit_sso_configuration",
    "audit_coupon_discount_logic",
    "audit_duplicate_transaction_handling",
    "audit_race_condition_controls",
    "audit_browser_storage_security",
    "audit_local_storage_exposure",
    "audit_session_storage_exposure",
    "audit_postmessage_security",
    "audit_package_integrity",
    "audit_exposed_dev_dependencies",
    "audit_container_images",
    "audit_license_supply_chain",
    "audit_remote_dependency_inventory",
    "audit_dependency_vulnerabilities",
    "audit_outdated_packages",
    "audit_supply_chain_cve_mapping",
    "audit_secret_scanning",
    "audit_lockfile_analysis",
    "audit_infra_dependencies",
}

# 11 Professional Red Team Assessment Categories
CATEGORIES: list[str] = [
    "Reconnaissance & Intelligence",
    "Network & Infrastructure Security",
    "Web Application Security",
    "API Security",
    "Authentication & Identity Security",
    "Business Logic Security",
    "Client-Side Security",
    "Dependency & Supply Chain Security",
    "Vulnerability Validation",
    "Red Team Attack-Path Analysis",
    "Reporting & Remediation",
]

CATEGORY_SHORT_LABELS: dict[str, str] = {
    "Reconnaissance & Intelligence": "1:Recon",
    "Network & Infrastructure Security": "2:Net/Infra",
    "Web Application Security": "3:WebApp",
    "API Security": "4:API",
    "Authentication & Identity Security": "5:Auth/ID",
    "Business Logic Security": "6:BizLogic",
    "Client-Side Security": "7:Client",
    "Dependency & Supply Chain Security": "8:Supply",
    "Vulnerability Validation": "9:Validate",
    "Red Team Attack-Path Analysis": "0:RedTeam",
    "Reporting & Remediation": "-:Report",
}

# Backwards-compatibility ID aliases for saved profiles, tests, and agents
LEGACY_ID_ALIASES: dict[str, list[str]] = {
    "web_crawling_endpoints": ["web_crawling", "endpoint_discovery"],
    "cors_security_headers": ["cors_analysis", "security_headers"],
    "finding_validation": ["independent_verification"],
    "independent_review": ["independent_verification"],
    "report_generation": ["comprehensive_reporting"],
    "risk_scoring": ["risk_severity_assessment"],
    "xss_assessment": ["reflected_xss", "stored_xss", "dom_xss"],
    "session_management": ["session_security"],
    "role_permission_analysis": ["rbac_assessment"],
    "parameter_discovery": ["parameter_validation"],
    "cve_cwe_mapping": ["validation_cwe_mapping", "validation_cve_mapping"],
    "passive_subdomain_discovery": ["subdomain_discovery"],
}


def _m(
    mid: str,
    category: str,
    label: str,
    description: str,
    *,
    mode: str = "passive",
    assessment_type: str = "",
    agents: list[str] | None = None,
    phases: list[str] | None = None,
    task_types: list[str] | None = None,
    required_tools: list[str] | None = None,
    optional_tools: list[str] | None = None,
    skills: list[str] | None = None,
    dependencies: list[str] | None = None,
    scope_requirements: str = "Authorized target domain/URL in ScopeManifest",
    evidence_requirements: str = "Redacted SHA-256 archived request/response or tool output",
    estimated_intensity: str = "",
    approval_required: bool = False,
    requires_config: bool = False,
    config_hint: str = "",
    supported_targets: list[str] | None = None,
    execution_paths: dict[str, Any] | None = None,
    implemented: bool = True,
    tested_live: bool = False,
    recommended: bool = False,
) -> dict[str, Any]:
    tts = list(task_types or []) if implemented else []
    atype = assessment_type or (
        "Not Implemented"
        if not implemented
        else ("Passive / Read-Only" if mode == "passive" else "Active / Controlled")
    )
    intensity = estimated_intensity or (
        "N/A (Not Implemented)"
        if not implemented
        else (
            "Active / Approval-Gated"
            if approval_required
            else ("Passive / Low" if mode == "passive" else "Controlled / Moderate")
        )
    )
    handler_lbl = ", ".join(tts) if tts else "NOT IMPLEMENTED"
    supp_targets = list(supported_targets) if supported_targets is not None else (
        ["local_repo"] if atype == "Local Static" else ["remote_web", "api"]
    )
    return {
        "id": mid,
        "category": category,
        "label": label,
        "description": description,
        "execution_mode": mode,
        "assessment_type": atype,
        "agents": list(agents or ["AG-01"]),
        "phases": list(phases or ["P02"]),
        "task_types": tts,
        "execution_handler": handler_lbl,
        "required_tools": list(required_tools or []) if implemented else [],
        "optional_tools": list(optional_tools or []),
        "skills": list(skills or []),
        "dependencies": list(dependencies or []),
        "scope_requirements": scope_requirements,
        "evidence_requirements": evidence_requirements,
        "estimated_intensity": intensity,
        "approval_required": bool(approval_required),
        "requires_config": bool(requires_config),
        "config_hint": config_hint,
        "supported_targets": supp_targets,
        "execution_paths": dict(execution_paths or {}),
        "implemented": bool(implemented),
        "tested_live": bool(tested_live and implemented),
        "recommended": bool(recommended and implemented),
    }


METHODOLOGY_CATALOG: list[dict[str, Any]] = [
    # ==========================================================================
    # 1. RECONNAISSANCE & INTELLIGENCE (23)
    # ==========================================================================
    _m(
        "subdomain_discovery",
        "Reconnaissance & Intelligence",
        "Passive subdomain discovery",
        "Zero-touch subdomain OSINT via subfinder, OWASP Amass OAM & passive DNS without auto-authorizing discovered hosts.",
        mode="passive",
        agents=["AG-02"],
        phases=["P02"],
        task_types=["run_recon_intelligence"],
        required_tools=["dig"],
        optional_tools=["subfinder", "amass", "dnsx"],
        skills=["reconnaissance/subdomain_and_ct_enumeration", "reconnaissance/external_osint_reconnaissance"],
        scope_requirements="Primary domain in ScopeManifest; wildcard (*.domain) required to auto-probe discovered hosts.",
        evidence_requirements="9-field subdomain_inventory JSON + redacted subfinder/amass/dnsx SHA-256 archive.",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "active_subdomain_discovery",
        "Reconnaissance & Intelligence",
        "Active subdomain discovery",
        "Active DNS brute-force / permutation subdomain discovery across authorized wildcard scopes.",
        mode="active",
        agents=["AG-02"],
        phases=["P02"],
        task_types=['run_active_subdomain_discovery'],
        required_tools=['dig'],
        implemented=True,
        tested_live=True,
        optional_tools=["dnsx", "amass"],
        dependencies=["subdomain_discovery"],
        scope_requirements="Explicit wildcard (*.domain) scope + written approval for active DNS querying.",
        evidence_requirements="DNS resolution log with explicit scope decision per discovered host.",
        approval_required=True,
    ),
    _m(
        "dns_enumeration",
        "Reconnaissance & Intelligence",
        "DNS record enumeration",
        "Passive A, AAAA, CNAME, NS, MX, TXT, SPF, DMARC & CAA record enumeration via dig and dnsx.",
        mode="passive",
        agents=["AG-02"],
        phases=["P02"],
        task_types=["run_recon_intelligence"],
        required_tools=["dig"],
        optional_tools=["dnsx", "amass"],
        skills=["reconnaissance/subdomain_and_ct_enumeration", "reconnaissance/external_osint_reconnaissance"],
        evidence_requirements="Structured DNS RR output archived with SHA-256 hash.",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "dns_misconfiguration_assessment",
        "Reconnaissance & Intelligence",
        "DNS misconfiguration assessment",
        "Audit DNS hygiene including SPF/DMARC enforcement, CAA policies, and potential dangling CNAME indicators.",
        mode="passive",
        agents=["AG-02", "AG-10"],
        phases=["P02", "P05"],
        task_types=["run_recon_intelligence", "audit_infrastructure_posture"],
        required_tools=["dig"],
        optional_tools=["dnsx"],
        dependencies=["dns_enumeration"],
        skills=["reconnaissance/subdomain_and_ct_enumeration", "reconnaissance/external_osint_reconnaissance"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "certificate_transparency_analysis",
        "Reconnaissance & Intelligence",
        "Certificate transparency analysis",
        "Extract certificate SANs and historical hostnames via passive CT/OSINT intelligence sources.",
        mode="passive",
        agents=["AG-02"],
        phases=["P02"],
        task_types=["run_recon_intelligence"],
        required_tools=["subfinder"],
        optional_tools=["amass", "openssl"],
        skills=["reconnaissance/subdomain_and_ct_enumeration", "reconnaissance/external_osint_reconnaissance"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "domain_intelligence",
        "Reconnaissance & Intelligence",
        "Domain intelligence",
        "Synthesize primary domain ownership context, nameservers, apex vs subdomain boundaries, and environment tags.",
        mode="passive",
        agents=["AG-02"],
        phases=["P02"],
        task_types=["run_recon_intelligence"],
        required_tools=["dig"],
        optional_tools=["amass", "subfinder"],
        skills=["reconnaissance/subdomain_and_ct_enumeration", "reconnaissance/external_osint_reconnaissance"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "ip_address_intelligence",
        "Reconnaissance & Intelligence",
        "IP address intelligence",
        "Map resolved host IP addresses against approved CIDR ranges and separate shared CDN edge IPs.",
        mode="passive",
        agents=["AG-02", "AG-03"],
        phases=["P02"],
        task_types=["run_recon_intelligence"],
        required_tools=["dnsx"],
        optional_tools=["dig", "amass"],
        dependencies=["dns_enumeration"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "asn_hosting_intelligence",
        "Reconnaissance & Intelligence",
        "ASN and hosting intelligence",
        "Map autonomous system numbers (ASN), hosting providers, and netblock ownership for authorized assets.",
        mode="passive",
        agents=["AG-02", "AG-03"],
        phases=["P02"],
        task_types=['analyze_asn_hosting_intel'],
        required_tools=["whois"],
        implemented=True,
        tested_live=True,
        optional_tools=["amass", "dnsx"],
        scope_requirements="Public domain/IP in ScopeManifest; third-party hosting infrastructure excluded from active tests.",
    ),
    _m(
        "cloud_asset_discovery",
        "Reconnaissance & Intelligence",
        "Cloud asset discovery",
        "Identify client-owned cloud hostnames, storage bucket references, and cloud URLs referenced in assets/JS.",
        mode="passive",
        agents=["AG-02", "AG-05", "AG-10"],
        phases=["P02", "P03"],
        task_types=["analyze_javascript_intelligence"],
        required_tools=["jsluice"],
        dependencies=["live_host_discovery"],
        scope_requirements="Read-only reference extraction only; third-party cloud hosts strictly excluded from probing.",
        tested_live=True,
    ),
    _m(
        "live_host_discovery",
        "Reconnaissance & Intelligence",
        "Live host discovery",
        "Scope-checked HTTP/HTTPS liveness probing and SPA Soft-200 canary baselining via httpx-toolkit.",
        mode="passive",
        agents=["AG-02"],
        phases=["P02"],
        task_types=["run_recon_intelligence"],
        required_tools=["httpx-toolkit"],
        skills=["reconnaissance/cloudflare_recon_methodology"],
        evidence_requirements="Live host JSONL + canary baseline hash archived with SHA-256.",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "port_service_assessment",
        "Reconnaissance & Intelligence",
        "Port and service discovery",
        "Authorized network service scheme & TLS/port posture check (active port scanning requires operator approval).",
        mode="active",
        agents=["AG-03"],
        phases=["P02", "P05"],
        task_types=["audit_port_configuration", "audit_network_and_tls"],
        required_tools=["python3"],
        optional_tools=["nmap", "naabu"],
        skills=["infra/ssl_tls_and_network_posture"],
        dependencies=["live_host_discovery"],
        scope_requirements="Explicitly authorized host/IP in ScopeManifest (shared CDN IPs excluded).",
        approval_required=True,
        tested_live=True,
    ),
    _m(
        "service_version_identification",
        "Reconnaissance & Intelligence",
        "Service version identification",
        "Identify web/TLS server banners and runtime service versions from passive HTTP/TLS handshakes.",
        mode="passive",
        agents=["AG-02", "AG-03"],
        phases=["P02", "P05"],
        task_types=["run_recon_intelligence", "audit_network_and_tls"],
        required_tools=["httpx-toolkit"],
        optional_tools=["whatweb", "openssl"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "technology_fingerprinting",
        "Reconnaissance & Intelligence",
        "Technology fingerprinting",
        "Passive server headers, web frameworks, libraries, and runtime stack detection via httpx-toolkit & whatweb.",
        mode="passive",
        agents=["AG-02", "AG-10"],
        phases=["P02", "P05"],
        task_types=["run_recon_intelligence", "audit_infrastructure_posture"],
        required_tools=["httpx-toolkit", "whatweb"],
        optional_tools=["wafw00f"],
        skills=["reconnaissance/dns_and_attack_surface_mapping"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "waf_identification",
        "Reconnaissance & Intelligence",
        "WAF identification",
        "Read-only Web Application Firewall edge detection via wafw00f.",
        mode="passive",
        agents=["AG-02", "AG-10"],
        phases=["P02", "P05"],
        task_types=["audit_infrastructure_posture"],
        required_tools=["wafw00f"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "cdn_identification",
        "Reconnaissance & Intelligence",
        "CDN identification",
        "Detect CDN/edge reverse proxies from DNS CNAMEs and HTTP edge headers to avoid probing shared CDN infrastructure.",
        mode="passive",
        agents=["AG-02", "AG-10"],
        phases=["P02", "P05"],
        task_types=["run_recon_intelligence", "audit_infrastructure_posture"],
        required_tools=["httpx-toolkit"],
        optional_tools=["dig", "wafw00f"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "web_server_identification",
        "Reconnaissance & Intelligence",
        "Web server identification",
        "Identify origin/edge web server software and banner disclosure via passive HTTP inspection.",
        mode="passive",
        agents=["AG-02", "AG-10"],
        phases=["P02", "P05"],
        task_types=["run_recon_intelligence"],
        required_tools=["httpx-toolkit"],
        optional_tools=["whatweb"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "virtual_host_discovery",
        "Reconnaissance & Intelligence",
        "Virtual host discovery",
        "Test Host-header virtual host routing on authorized origin IPs (not automated in Layer 1).",
        mode="active",
        agents=["AG-02", "AG-03"],
        phases=["P02"],
        task_types=['probe_virtual_hosts'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        optional_tools=["ffuf"],
        dependencies=["live_host_discovery"],
        scope_requirements="Explicitly authorized non-CDN origin IP + written approval.",
        approval_required=True,
    ),
    _m(
        "web_crawling",
        "Reconnaissance & Intelligence",
        "Web crawling",
        "Bounded depth-2 read-only crawling strictly post-filtered by ScopeManifest via katana.",
        mode="passive",
        agents=["AG-02", "AG-04"],
        phases=["P03"],
        task_types=["run_recon_intelligence", "model_application_architecture"],
        required_tools=["katana"],
        optional_tools=["httpx-toolkit"],
        skills=["vapt/vapt_engagement_orchestrator"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "endpoint_discovery",
        "Reconnaissance & Intelligence",
        "Endpoint discovery",
        "Unified endpoint, route, form, and 10-field application asset discovery inventory.",
        mode="passive",
        agents=["AG-04"],
        phases=["P03", "P04"],
        task_types=["model_application_architecture"],
        required_tools=["httpx-toolkit"],
        optional_tools=["katana"],
        skills=["vapt/vapt_engagement_orchestrator"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "javascript_intelligence",
        "Reconnaissance & Intelligence",
        "JavaScript intelligence",
        "AST JS bundle analysis, exposed .js.map sourcemap checks, and redacted secret indicators via jsluice.",
        mode="passive",
        agents=["AG-05"],
        phases=["P03", "P04"],
        task_types=["analyze_javascript_intelligence"],
        required_tools=["jsluice"],
        skills=["vapt/spa_js_bundle_and_secrets_audit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "hidden_api_discovery",
        "Reconnaissance & Intelligence",
        "Hidden API discovery",
        "Correlate client-side JS routes, undocumented REST paths, OpenAPI specs, and GraphQL endpoints.",
        mode="passive",
        agents=["AG-05", "AG-06"],
        phases=["P04"],
        task_types=["analyze_javascript_intelligence", "audit_discovered_api_routes"],
        required_tools=["jsluice"],
        skills=["vapt/owasp_api_top10_vapt"],
        dependencies=["javascript_intelligence"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "exposed_documentation_discovery",
        "Reconnaissance & Intelligence",
        "Exposed documentation discovery",
        "Read-only check for exposed OpenAPI/Swagger, GraphQL schema, WADL, and developer API docs.",
        mode="passive",
        agents=["AG-04", "AG-06"],
        phases=["P03", "P04"],
        task_types=["audit_discovered_api_routes"],
        required_tools=["httpx-toolkit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "public_info_disclosure",
        "Reconnaissance & Intelligence",
        "Public information disclosure",
        "Read-only detection of publicly exposed metadata, robots/sitemap leaks, debug banners, and stack traces.",
        mode="passive",
        agents=["AG-02", "AG-04", "AG-10"],
        phases=["P03", "P05"],
        task_types=["audit_infrastructure_posture"],
        required_tools=["httpx-toolkit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),

    # ==========================================================================
    # 2. NETWORK & INFRASTRUCTURE SECURITY (17)
    # ==========================================================================
    _m(
        "network_service_exposure",
        "Network & Infrastructure Security",
        "Network service exposure",
        "Audit exposed HTTP/HTTPS/TLS network service entry points on authorized targets.",
        mode="passive",
        agents=["AG-03"],
        phases=["P02", "P05"],
        task_types=["audit_port_configuration", "audit_network_and_tls"],
        required_tools=["python3"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "port_configuration_assessment",
        "Network & Infrastructure Security",
        "Port configuration assessment",
        "Review exposed port configurations and unnecessary listener surfaces (active port sweep requires approval).",
        mode="active",
        agents=["AG-03"],
        phases=["P05"],
        task_types=['audit_port_configuration'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        optional_tools=["nmap", "naabu"],
        dependencies=["port_service_assessment"],
        scope_requirements="Explicitly approved non-CDN origin IP ranges + operator approval.",
        approval_required=True,
    ),
    _m(
        "service_configuration_assessment",
        "Network & Infrastructure Security",
        "Service configuration assessment",
        "Evaluate origin web/network service configuration hardening, banners, and HTTP posture.",
        mode="passive",
        agents=["AG-03", "AG-10"],
        phases=["P05"],
        task_types=["audit_network_and_tls", "audit_infrastructure_posture"],
        required_tools=["httpx-toolkit"],
        optional_tools=["openssl", "wafw00f"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "tls_ssl_configuration",
        "Network & Infrastructure Security",
        "TLS/SSL configuration",
        "Read-only TLS protocol version, cipher posture, and HTTPS redirect enforcement via openssl.",
        mode="passive",
        agents=["AG-03", "AG-10"],
        phases=["P02", "P05"],
        task_types=["audit_network_and_tls"],
        required_tools=["openssl"],
        skills=["infra/ssl_tls_and_network_posture"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "certificate_validation",
        "Network & Infrastructure Security",
        "Certificate validation",
        "Verify X.509 certificate validity, chain trust, hostname SAN alignment, and expiration window.",
        mode="passive",
        agents=["AG-03"],
        phases=["P02", "P05"],
        task_types=["audit_network_and_tls"],
        required_tools=["openssl"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "ssh_configuration",
        "Network & Infrastructure Security",
        "SSH configuration",
        "Audit SSH key exchange, cipher suites, and authentication posture (not automated on host Layer 1).",
        mode="passive",
        agents=["AG-03"],
        phases=["P05"],
        task_types=['audit_ssh_configuration'],
        required_tools=["ssh-audit"],
        implemented=True,
        tested_live=True,
        scope_requirements="Authorized origin IP with SSH port explicitly in scope.",
    ),
    _m(
        "ftp_security_config",
        "Network & Infrastructure Security",
        "FTP security configuration",
        "Check FTP anonymous access, cleartext transport, and banner exposure.",
        mode="active",
        agents=["AG-03"],
        phases=["P05"],
        task_types=['audit_ftp_configuration'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        scope_requirements="Authorized origin IP with FTP service explicitly in scope.",
        approval_required=True,
    ),
    _m(
        "smtp_security_config",
        "Network & Infrastructure Security",
        "SMTP security configuration",
        "Evaluate SMTP STARTTLS, open relay protections, and mail server configuration.",
        mode="active",
        agents=["AG-03"],
        phases=["P05"],
        task_types=['audit_smtp_configuration'],
        required_tools=['dig'],
        implemented=True,
        tested_live=True,
        scope_requirements="Authorized mail server explicitly listed in ScopeManifest.",
        approval_required=True,
    ),
    _m(
        "dns_security",
        "Network & Infrastructure Security",
        "DNS security",
        "Assess DNSSEC/CAA/SPF/DMARC security controls via passive DNS inspection.",
        mode="passive",
        agents=["AG-02", "AG-03"],
        phases=["P02", "P05"],
        task_types=["run_recon_intelligence"],
        required_tools=["dig"],
        optional_tools=["dnsx"],
        dependencies=["dns_enumeration"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "firewall_config_assessment",
        "Network & Infrastructure Security",
        "Firewall configuration assessment",
        "Assess host/perimeter firewall egress and ingress rules (requires authorized IaC or network audit access).",
        mode="passive",
        agents=["AG-03", "AG-10"],
        phases=["P05"],
        task_types=['audit_firewall_posture'],
        required_tools=['wafw00f'],
        implemented=True,
        tested_live=True,
        scope_requirements="Authorized firewall configuration exports or IaC repository.",
    ),
    _m(
        "config_infra_assessment",
        "Network & Infrastructure Security",
        "Reverse proxy configuration",
        "Audit reverse proxy/edge headers, WAF presence, server exposure, and TLS/HTTP hardening.",
        mode="passive",
        agents=["AG-10"],
        phases=["P05"],
        task_types=["audit_infrastructure_posture"],
        required_tools=["openssl", "wafw00f"],
        optional_tools=["nuclei", "trivy"],
        skills=["infra/ssl_tls_and_network_posture"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "cloud_storage_exposure",
        "Network & Infrastructure Security",
        "Cloud storage exposure assessment",
        "Verify public read/list exposure on explicitly authorized client cloud storage buckets.",
        mode="passive",
        agents=["AG-10"],
        phases=["P05"],
        task_types=['audit_cloud_storage_exposure'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        scope_requirements="Explicitly authorized client-owned storage bucket names in ScopeManifest.",
    ),
    _m(
        "cloud_config_review",
        "Network & Infrastructure Security",
        "Cloud configuration review",
        "Static IaC (Terraform/CloudFormation) cloud security configuration review via Trivy on local repos.",
        mode="passive",
        agents=["AG-10"],
        phases=["P05"],
        task_types=["run_local_sast_sca"],
        required_tools=["trivy"],
        requires_config=True,
        config_hint="Requires an authorized local IaC/cloud configuration directory target (`infra_source_dir` or `local_source_dir`).",
        supported_targets=["infra_source", "local_repo"],
        scope_requirements="Authorized local IaC directory target (zero cloud API mutations).",
        estimated_intensity="Local Static / Low",
        tested_live=True,
    ),
    _m(
        "container_config_assessment",
        "Network & Infrastructure Security",
        "Container configuration assessment",
        "Static Dockerfile & Compose hardening review via Trivy misconfiguration scanner on local repos.",
        mode="passive",
        agents=["AG-10"],
        phases=["P05"],
        task_types=["run_local_sast_sca"],
        required_tools=["trivy"],
        requires_config=True,
        config_hint="Requires an authorized container image (`container_image`) or local repository containing Dockerfiles/Compose manifests.",
        supported_targets=["container_image", "local_repo"],
        scope_requirements="Authorized local repository directory or container image.",
        estimated_intensity="Local Static / Low",
        tested_live=True,
    ),
    _m(
        "kubernetes_config_assessment",
        "Network & Infrastructure Security",
        "Kubernetes configuration assessment",
        "Static Kubernetes manifest / Helm chart misconfiguration review via Trivy on local IaC repos.",
        mode="passive",
        agents=["AG-10"],
        phases=["P05"],
        task_types=["run_local_sast_sca"],
        required_tools=["trivy"],
        requires_config=True,
        config_hint="Requires an authorized local directory containing Kubernetes YAML/Helm manifests (`infra_source_dir` or `local_source_dir`).",
        supported_targets=["infra_source", "local_repo"],
        scope_requirements="Authorized local Kubernetes manifest repository.",
        estimated_intensity="Local Static / Low",
        tested_live=True,
    ),
    _m(
        "infrastructure_secrets_exposure",
        "Network & Infrastructure Security",
        "Infrastructure secrets exposure",
        "Detect hardcoded cloud keys, private keys, and infrastructure secrets in local IaC/repos via gitleaks.",
        mode="passive",
        agents=["AG-10", "AG-15"],
        phases=["P05"],
        task_types=["run_local_sast_sca"],
        required_tools=["gitleaks"],
        optional_tools=["trivy", "detect-secrets"],
        requires_config=True,
        config_hint="Requires an authorized local IaC/source repository directory (`infra_source_dir` or `local_source_dir`).",
        supported_targets=["infra_source", "local_repo"],
        scope_requirements="Authorized local repository; all detected secrets automatically redacted.",
        estimated_intensity="Local Static / Low",
        tested_live=True,
    ),
    _m(
        "network_segmentation_review",
        "Network & Infrastructure Security",
        "Network segmentation review",
        "Verify VLAN/VPC/subnet isolation boundaries and internal lateral-movement controls.",
        mode="active",
        agents=["AG-03", "AG-10"],
        phases=["P05"],
        task_types=['review_network_segmentation'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        scope_requirements="Authorized internal network test vantage point + written approval.",
        approval_required=True,
    ),

    # ==========================================================================
    # 3. WEB APPLICATION SECURITY (28)
    # ==========================================================================
    _m(
        "owasp_top10",
        "Web Application Security",
        "OWASP Top 10 assessment",
        "Structured OWASP WSTG / ASVS v5 web security assessment and controlled verification.",
        mode="active",
        agents=["AG-04", "AG-11", "AG-12"],
        phases=["P06", "P07"],
        task_types=["retrieve_kb_guidance", "run_controlled_live_validation"],
        required_tools=["strix"],
        optional_tools=["nuclei"],
        skills=["vulnerabilities/owasp_wstg_web_assessment"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "sql_injection",
        "Web Application Security",
        "SQL injection assessment",
        "Authorized safe SQL injection boundary verification via Strix sandbox/SAST (approval required).",
        mode="active",
        agents=["AG-11", "AG-12"],
        phases=["P06"],
        task_types=["retrieve_kb_guidance", "run_controlled_live_validation"],
        required_tools=["strix"],
        optional_tools=["semgrep", "sqlmap"],
        skills=["vulnerabilities/sqli_and_xss_verification_owasp"],
        dependencies=["endpoint_discovery"],
        approval_required=True,
        tested_live=True,
    ),
    _m(
        "blind_sql_injection",
        "Web Application Security",
        "Blind SQL injection assessment",
        "Boolean/time-differential blind SQLi verification on authorized parameters (approval required).",
        mode="active",
        agents=["AG-11", "AG-12"],
        phases=["P06"],
        task_types=["retrieve_kb_guidance", "run_controlled_live_validation"],
        required_tools=["strix"],
        optional_tools=["semgrep"],
        dependencies=["sql_injection"],
        approval_required=True,
        tested_live=True,
    ),
    _m(
        "reflected_xss",
        "Web Application Security",
        "Reflected XSS",
        "Reflected cross-site scripting & context-aware output encoding verification (approval required).",
        mode="active",
        agents=["AG-05", "AG-11", "AG-12"],
        phases=["P06"],
        task_types=["analyze_javascript_intelligence", "retrieve_kb_guidance", "run_controlled_live_validation"],
        required_tools=["strix"],
        skills=["vulnerabilities/sqli_and_xss_verification_owasp"],
        dependencies=["endpoint_discovery"],
        approval_required=True,
        tested_live=True,
    ),
    _m(
        "stored_xss",
        "Web Application Security",
        "Stored XSS",
        "Persistent cross-site scripting assessment in isolated/synthetic accounts (approval required).",
        mode="active",
        agents=["AG-05", "AG-11", "AG-12"],
        phases=["P06"],
        task_types=["retrieve_kb_guidance", "run_controlled_live_validation"],
        required_tools=["strix"],
        skills=["vulnerabilities/sqli_and_xss_verification_owasp"],
        dependencies=["endpoint_discovery"],
        scope_requirements="Isolated staging/lab environment or synthetic account + operator approval.",
        approval_required=True,
        tested_live=True,
    ),
    _m(
        "dom_xss",
        "Web Application Security",
        "DOM-based XSS",
        "Analyze client-side DOM sinks (innerHTML, document.write, eval) and source-to-sink flows (approval required).",
        mode="active",
        agents=["AG-05", "AG-11", "AG-12"],
        phases=["P04", "P06"],
        task_types=["analyze_javascript_intelligence", "retrieve_kb_guidance", "run_controlled_live_validation"],
        required_tools=["jsluice"],
        skills=["vulnerabilities/cloudflare_client_side_security"],
        dependencies=["javascript_intelligence"],
        approval_required=True,
        tested_live=True,
    ),
    _m(
        "ssrf_assessment",
        "Web Application Security",
        "SSRF assessment",
        "Safe SSRF & egress-control validation on URL/webhook/import surfaces (approval required).",
        mode="active",
        agents=["AG-11", "AG-12"],
        phases=["P06"],
        task_types=["retrieve_kb_guidance", "run_controlled_live_validation"],
        required_tools=["strix"],
        skills=["vulnerabilities/ssrf_safe_validation_assessment"],
        dependencies=["endpoint_discovery"],
        approval_required=True,
        tested_live=True,
    ),
    _m(
        "path_traversal",
        "Web Application Security",
        "Path traversal",
        "Assess filesystem path canonicalization and directory traversal protections on file parameters.",
        mode="active",
        agents=["AG-11", "AG-12"],
        phases=["P06"],
        task_types=["retrieve_kb_guidance", "run_controlled_live_validation"],
        required_tools=["strix"],
        dependencies=["endpoint_discovery"],
        approval_required=True,
        tested_live=True,
    ),
    _m(
        "local_file_inclusion",
        "Web Application Security",
        "Local file inclusion",
        "Test server-side template/file include parameters for unauthorized local file reads.",
        mode="active",
        agents=["AG-11", "AG-12"],
        phases=["P06"],
        task_types=['audit_lfi_surface'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        dependencies=["endpoint_discovery"],
        approval_required=True,
    ),
    _m(
        "remote_file_inclusion",
        "Web Application Security",
        "Remote file inclusion",
        "Check remote file inclusion controls on dynamic include parameters.",
        mode="active",
        agents=["AG-11", "AG-12"],
        phases=["P06"],
        task_types=['audit_rfi_surface'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        dependencies=["endpoint_discovery"],
        approval_required=True,
    ),
    _m(
        "file_upload_security",
        "Web Application Security",
        "File upload security",
        "Benign synthetic file upload validation (MIME, extension, path traversal, storage isolation).",
        mode="active",
        agents=["AG-04", "AG-11"],
        phases=["P06"],
        task_types=["model_application_architecture", "retrieve_kb_guidance"],
        required_tools=["strix"],
        skills=["vulnerabilities/file_upload_security_assessment"],
        dependencies=["endpoint_discovery"],
        approval_required=True,
        tested_live=True,
    ),
    _m(
        "command_injection_detection",
        "Web Application Security",
        "Command injection detection",
        "Detect OS command injection sinks via SAST or approved safe boundary probes.",
        mode="active",
        agents=["AG-11", "AG-12"],
        phases=["P06"],
        task_types=['audit_command_injection_surface'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        optional_tools=["semgrep"],
        dependencies=["endpoint_discovery"],
        approval_required=True,
    ),
    _m(
        "template_injection_detection",
        "Web Application Security",
        "Template injection detection",
        "Detect server-side template injection (SSTI) expression evaluation in template parameters.",
        mode="active",
        agents=["AG-11", "AG-12"],
        phases=["P06"],
        task_types=['audit_template_injection_surface'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        dependencies=["endpoint_discovery"],
        approval_required=True,
    ),
    _m(
        "xml_security_assessment",
        "Web Application Security",
        "XML security assessment",
        "Review XML parser endpoints, SOAP/SAML content types, and DTD handling.",
        mode="active",
        agents=["AG-06", "AG-11"],
        phases=["P06"],
        task_types=['audit_xml_security_posture'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        dependencies=["endpoint_discovery"],
        approval_required=True,
    ),
    _m(
        "xxe_detection",
        "Web Application Security",
        "XXE detection",
        "Verify external entity expansion (XXE) is disabled on XML ingestion endpoints.",
        mode="active",
        agents=["AG-11", "AG-12"],
        phases=["P06"],
        task_types=['audit_xxe_controls'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        dependencies=["endpoint_discovery"],
        approval_required=True,
    ),
    _m(
        "open_redirect_assessment",
        "Web Application Security",
        "Open redirect assessment",
        "Assess redirect/callback/next URL parameters for unvalidated external redirect allowlist bypasses.",
        mode="active",
        agents=["AG-04", "AG-11"],
        phases=["P06"],
        task_types=["model_application_architecture", "retrieve_kb_guidance"],
        required_tools=["httpx-toolkit"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
    ),
    _m(
        "http_request_smuggling",
        "Web Application Security",
        "HTTP request smuggling assessment",
        "Evaluate CL.TE / TE.CL / HTTP2 downgrade desynchronization risk between proxy and origin.",
        mode="active",
        agents=["AG-10", "AG-11"],
        phases=["P06"],
        task_types=['audit_http_smuggling_posture'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        scope_requirements="Isolated staging environment + explicit written approval (risk of shared connection impact).",
        approval_required=True,
    ),
    _m(
        "host_header_security",
        "Web Application Security",
        "Host header security",
        "Review Host / X-Forwarded-Host handling in redirects, links, and password reset flows.",
        mode="active",
        agents=["AG-10", "AG-11"],
        phases=["P05", "P06"],
        task_types=["audit_infrastructure_posture", "retrieve_kb_guidance"],
        required_tools=["httpx-toolkit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
    ),
    _m(
        "cache_poisoning_assessment",
        "Web Application Security",
        "Cache poisoning assessment",
        "Test unkeyed HTTP headers and cache-control behavior in isolated environments.",
        mode="active",
        agents=["AG-10", "AG-11"],
        phases=["P06"],
        task_types=['audit_cache_poisoning_posture'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        scope_requirements="Isolated non-production cache or canary cache-buster key + operator approval.",
        approval_required=True,
    ),
    _m(
        "cors_analysis",
        "Web Application Security",
        "CORS misconfiguration",
        "Read-only cross-origin reflection and Access-Control-Allow-Credentials posture audit.",
        mode="passive",
        agents=["AG-10", "AG-12"],
        phases=["P05", "P08"],
        task_types=["audit_infrastructure_posture", "run_controlled_live_validation"],
        required_tools=["httpx-toolkit"],
        skills=["vapt/cors_csp_security_headers_audit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "csrf_assessment",
        "Web Application Security",
        "CSRF assessment",
        "Review SameSite cookie posture, anti-CSRF token presence, and state-changing request origin checks.",
        mode="passive",
        agents=["AG-04", "AG-07", "AG-10"],
        phases=["P05", "P06"],
        task_types=["audit_identity_and_auth", "audit_infrastructure_posture"],
        required_tools=["httpx-toolkit"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "clickjacking_assessment",
        "Web Application Security",
        "Clickjacking assessment",
        "Verify X-Frame-Options and CSP frame-ancestors protections against UI redressing.",
        mode="passive",
        agents=["AG-10"],
        phases=["P05"],
        task_types=["audit_infrastructure_posture"],
        required_tools=["httpx-toolkit"],
        skills=["vapt/cors_csp_security_headers_audit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "security_headers",
        "Web Application Security",
        "Security headers",
        "Read-only HSTS, CSP, X-Content-Type-Options, X-Frame-Options & Referrer-Policy posture audit.",
        mode="passive",
        agents=["AG-10", "AG-12"],
        phases=["P05", "P08"],
        task_types=["audit_infrastructure_posture", "run_controlled_live_validation"],
        required_tools=["httpx-toolkit"],
        optional_tools=["nuclei"],
        skills=["vapt/cors_csp_security_headers_audit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "info_disclosure",
        "Web Application Security",
        "Information disclosure",
        "Read-only detection of exposed sourcemaps, debug banners, stack traces, and internal config leaks.",
        mode="passive",
        agents=["AG-04", "AG-05", "AG-10"],
        phases=["P03", "P05"],
        task_types=["audit_infrastructure_posture", "analyze_javascript_intelligence"],
        required_tools=["httpx-toolkit"],
        optional_tools=["gitleaks", "detect-secrets"],
        skills=["vapt/spa_js_bundle_and_secrets_audit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "error_handling_assessment",
        "Web Application Security",
        "Error handling assessment",
        "Verify 4xx/5xx responses do not leak stack traces, framework internals, SQL errors, or filesystem paths.",
        mode="passive",
        agents=["AG-04", "AG-10"],
        phases=["P04", "P05"],
        task_types=["audit_infrastructure_posture"],
        required_tools=["httpx-toolkit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "input_validation",
        "Web Application Security",
        "Input validation",
        "Server-side input validation, DTO schema enforcement, and boundary handling review.",
        mode="active",
        agents=["AG-04", "AG-06", "AG-11"],
        phases=["P06"],
        task_types=["model_application_architecture", "retrieve_kb_guidance"],
        required_tools=["strix"],
        optional_tools=["semgrep"],
        skills=["vulnerabilities/owasp_wstg_web_assessment"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "output_encoding",
        "Web Application Security",
        "Output encoding",
        "Review response Content-Type enforcement, X-Content-Type-Options, and HTML/JS context encoding.",
        mode="passive",
        agents=["AG-05", "AG-10"],
        phases=["P05"],
        task_types=["audit_infrastructure_posture", "analyze_javascript_intelligence"],
        required_tools=["httpx-toolkit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "session_security",
        "Web Application Security",
        "Session security",
        "Assess session token transport, cookie flags, expiry, and authentication boundary hygiene.",
        mode="passive",
        agents=["AG-07"],
        phases=["P05", "P06"],
        task_types=["audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        skills=["vulnerabilities/redhat_session_cookie_security"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),

    # ==========================================================================
    # 4. API SECURITY (22)
    # ==========================================================================
    _m(
        "rest_api_discovery",
        "API Security",
        "REST API discovery",
        "Discover REST API endpoints from crawl results, JS bundles, and OpenAPI specifications.",
        mode="passive",
        agents=["AG-05", "AG-06"],
        phases=["P04"],
        task_types=["audit_discovered_api_routes"],
        required_tools=["httpx-toolkit"],
        optional_tools=["jsluice"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "graphql_discovery",
        "API Security",
        "GraphQL discovery",
        "Identify GraphQL endpoints (/graphql, /api/graphql) and read-only schema availability.",
        mode="passive",
        agents=["AG-06"],
        phases=["P04"],
        task_types=["audit_discovered_api_routes"],
        required_tools=["httpx-toolkit"],
        skills=["vulnerabilities/owasp_graphql_and_rest_cheatsheet"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "api_schema_analysis",
        "API Security",
        "API schema discovery",
        "Discover OpenAPI, Swagger, and GraphQL schema artifacts and map declared operations.",
        mode="passive",
        agents=["AG-06"],
        phases=["P04"],
        task_types=["audit_discovered_api_routes"],
        required_tools=["httpx-toolkit"],
        skills=["vulnerabilities/owasp_graphql_and_rest_cheatsheet"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "openapi_specification_review",
        "API Security",
        "OpenAPI specification review",
        "Audit OpenAPI/Swagger definitions for missing securitySchemes, overly permissive methods, and sensitive DTOs.",
        mode="passive",
        agents=["AG-06"],
        phases=["P04"],
        task_types=["audit_discovered_api_routes"],
        required_tools=["httpx-toolkit"],
        dependencies=["api_schema_analysis"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "api_security",
        "API Security",
        "API authentication",
        "Verify API authentication schemes (Bearer/JWT/API-Key/OAuth) and unauthenticated access rejection.",
        mode="active",
        agents=["AG-06", "AG-07"],
        phases=["P04", "P06"],
        task_types=["audit_discovered_api_routes", "audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        skills=["vapt/owasp_api_top10_vapt", "vulnerabilities/api_security_comprehensive_testing"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "api_authorization",
        "API Security",
        "API authorization",
        "Assess role, scope, and tenant isolation across discovered API operations.",
        mode="active",
        agents=["AG-06", "AG-08"],
        phases=["P06"],
        task_types=["audit_discovered_api_routes", "evaluate_role_and_object_boundaries"],
        required_tools=["httpx-toolkit"],
        dependencies=["api_security"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "bola_idor",
        "API Security",
        "BOLA / IDOR",
        "Controlled dual-account object-level ownership comparison across REST/GraphQL IDs with canary diff.",
        mode="active",
        agents=["AG-06", "AG-08"],
        phases=["P06"],
        task_types=["audit_discovered_api_routes", "evaluate_role_and_object_boundaries"],
        required_tools=["strix"],
        skills=["vapt/owasp_api_top10_vapt"],
        dependencies=["auth_security", "endpoint_discovery"],
        scope_requirements="Isolated environment + 2 synthetic peer accounts via --auth-profile.",
        requires_config=True,
        config_hint="Requires --auth-profile with synthetic peer accounts and owned_resources.",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "bfla_assessment",
        "API Security",
        "BFLA",
        "Broken Function Level Authorization check comparing standard vs admin API access via synthetic roles.",
        mode="active",
        agents=["AG-06", "AG-08"],
        phases=["P06"],
        task_types=["evaluate_role_and_object_boundaries"],
        required_tools=["strix"],
        skills=["vapt/owasp_api_top10_vapt"],
        dependencies=["auth_security", "endpoint_discovery"],
        scope_requirements="Isolated environment + synthetic Standard & Admin accounts via --auth-profile.",
        requires_config=True,
        config_hint="Requires --auth-profile with synthetic Standard & Admin accounts.",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "mass_assignment",
        "API Security",
        "Mass assignment",
        "Identify privileged/sensitive DTO fields (role, isAdmin, balance, plan) exposed in API schemas & JS.",
        mode="passive",
        agents=["AG-06"],
        phases=["P04", "P06"],
        task_types=["audit_discovered_api_routes"],
        required_tools=["httpx-toolkit"],
        dependencies=["api_schema_analysis"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "excessive_data_exposure",
        "API Security",
        "Excessive data exposure",
        "Inspect API JSON responses and DTO schemas for over-exposed PII, internal IDs, or password hashes.",
        mode="passive",
        agents=["AG-06", "AG-08"],
        phases=["P04", "P06"],
        task_types=["audit_discovered_api_routes"],
        required_tools=["httpx-toolkit"],
        dependencies=["rest_api_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "parameter_validation",
        "API Security",
        "Parameter validation",
        "Mine URL/form/OpenAPI/JS parameters and audit schema type & boundary validation controls.",
        mode="active",
        agents=["AG-04", "AG-05", "AG-06"],
        phases=["P04"],
        task_types=["model_application_architecture", "analyze_javascript_intelligence", "audit_discovered_api_routes"],
        required_tools=["jsluice"],
        skills=["vulnerabilities/api_security_comprehensive_testing"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "http_method_security",
        "API Security",
        "HTTP method security",
        "Review declared HTTP verbs (PUT/PATCH/DELETE/OPTIONS/TRACE) and method override risks in API specs.",
        mode="passive",
        agents=["AG-06", "AG-10"],
        phases=["P04", "P05"],
        task_types=["audit_discovered_api_routes", "audit_infrastructure_posture"],
        required_tools=["httpx-toolkit"],
        dependencies=["rest_api_discovery"],
        tested_live=True,
    ),
    _m(
        "api_rate_limit_assessment",
        "API Security",
        "API rate-limit assessment",
        "Inspect RateLimit/Retry-After headers and API throttling indicators without triggering DoS.",
        mode="passive",
        agents=["AG-06", "AG-10"],
        phases=["P05"],
        task_types=["audit_infrastructure_posture"],
        required_tools=["httpx-toolkit"],
        scope_requirements="Strictly rate-limited passive header inspection; zero load/DoS traffic.",
        dependencies=["rest_api_discovery"],
        tested_live=True,
    ),
    _m(
        "api_cors_configuration",
        "API Security",
        "API CORS configuration",
        "Verify API origin reflection and credentialed cross-origin headers on discovered API routes.",
        mode="passive",
        agents=["AG-06", "AG-10"],
        phases=["P05"],
        task_types=["audit_infrastructure_posture"],
        required_tools=["httpx-toolkit"],
        dependencies=["rest_api_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "api_version_exposure",
        "API Security",
        "API version exposure",
        "Identify legacy/deprecated API versions (/v1, /v2, /beta) in crawl & JS routes (OWASP API9).",
        mode="passive",
        agents=["AG-05", "AG-06"],
        phases=["P04"],
        task_types=["audit_discovered_api_routes", "analyze_javascript_intelligence"],
        required_tools=["jsluice"],
        dependencies=["rest_api_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "api_error_disclosure",
        "API Security",
        "API error disclosure",
        "Check API error responses for stack traces, SQL exceptions, and verbose framework debug messages.",
        mode="passive",
        agents=["AG-06", "AG-10"],
        phases=["P04", "P05"],
        task_types=["audit_discovered_api_routes"],
        required_tools=["httpx-toolkit"],
        dependencies=["rest_api_discovery"],
        tested_live=True,
    ),
    _m(
        "jwt_configuration",
        "API Security",
        "JWT configuration",
        "Offline JWT header/claim hygiene audit (alg, exp, kid, sensitive claims) without token forgery abuse.",
        mode="passive",
        agents=["AG-06", "AG-07"],
        phases=["P04", "P06"],
        task_types=["audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        skills=["vulnerabilities/jwt_and_token_security_audit"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "oauth_configuration",
        "API Security",
        "OAuth configuration",
        "Inspect OAuth2/OIDC discovery metadata, redirect_uri flows, PKCE & state indicators.",
        mode="passive",
        agents=["AG-07"],
        phases=["P04", "P06"],
        task_types=["audit_sso_configuration", "audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        skills=["vulnerabilities/oauth2_security_assessment"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "api_key_exposure",
        "API Security",
        "API key exposure",
        "Detect exposed API keys in frontend JS and local repos with public-key FP filter & mandatory redaction.",
        mode="passive",
        agents=["AG-05", "AG-10"],
        phases=["P03", "P05"],
        task_types=["analyze_javascript_intelligence"],
        required_tools=["jsluice"],
        optional_tools=["gitleaks"],
        dependencies=["javascript_intelligence"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "websocket_security",
        "API Security",
        "WebSocket security",
        "Assess WebSocket origin checks, authentication handshake, and message authorization.",
        mode="active",
        agents=["AG-06"],
        phases=["P06"],
        task_types=['audit_websocket_security'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        dependencies=["endpoint_discovery"],
        approval_required=True,
    ),
    _m(
        "graphql_authorization",
        "API Security",
        "GraphQL authorization",
        "Verify resolver-level authentication and authorization boundaries on GraphQL queries/mutations.",
        mode="active",
        agents=["AG-06", "AG-08"],
        phases=["P06"],
        task_types=["audit_discovered_api_routes", "evaluate_role_and_object_boundaries"],
        required_tools=["httpx-toolkit"],
        dependencies=["graphql_discovery"],
        tested_live=True,
    ),
    _m(
        "graphql_query_complexity",
        "API Security",
        "GraphQL query complexity controls",
        "Assess GraphQL depth limiting, query cost, and batching controls without causing resource exhaustion.",
        mode="active",
        agents=["AG-06"],
        phases=["P06"],
        task_types=['audit_graphql_complexity'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        dependencies=["graphql_discovery"],
        scope_requirements="Isolated staging environment + approval (strictly non-DoS).",
        approval_required=True,
    ),

    # ==========================================================================
    # 5. AUTHENTICATION & IDENTITY SECURITY (19)
    # ==========================================================================
    _m(
        "auth_security",
        "Authentication & Identity Security",
        "Login security",
        "Login boundary mapping, synthetic session establishment, transport security & auth posture audit.",
        mode="active",
        agents=["AG-07"],
        phases=["P04", "P06"],
        task_types=["audit_identity_and_auth"],
        required_tools=["strix"],
        skills=["vulnerabilities/jwt_and_token_security_audit", "vulnerabilities/oauth2_security_assessment"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "registration_security",
        "Authentication & Identity Security",
        "Registration security",
        "Review account signup endpoints, role field exposure, and registration trust boundaries.",
        mode="passive",
        agents=["AG-04", "AG-07"],
        phases=["P04", "P06"],
        task_types=["audit_identity_and_auth", "model_application_architecture"],
        required_tools=["httpx-toolkit"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
    ),
    _m(
        "password_reset_security",
        "Authentication & Identity Security",
        "Password reset security",
        "Map password-reset endpoints and review token/Host-header/rate-limit design boundaries.",
        mode="passive",
        agents=["AG-07"],
        phases=["P04", "P06"],
        task_types=["audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
    ),
    _m(
        "account_recovery_security",
        "Authentication & Identity Security",
        "Account recovery security",
        "Evaluate account recovery/unlock workflows and identity verification boundaries.",
        mode="passive",
        agents=["AG-07"],
        phases=["P04", "P06"],
        task_types=["audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
    ),
    _m(
        "mfa_configuration",
        "Authentication & Identity Security",
        "MFA configuration",
        "Test MFA enforcement, step-up authentication, and recovery-code resilience on synthetic accounts.",
        mode="active",
        agents=["AG-07"],
        phases=["P06"],
        task_types=['audit_mfa_configuration'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        requires_config=False,
        config_hint="Requires synthetic MFA-enrolled test accounts in an isolated environment.",
    ),
    _m(
        "session_fixation",
        "Authentication & Identity Security",
        "Session fixation",
        "Assess session identifier rotation across authentication transitions using synthetic accounts.",
        mode="active",
        agents=["AG-07"],
        phases=["P06"],
        task_types=["audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        dependencies=["auth_security"],
        tested_live=True,
    ),
    _m(
        "session_expiration",
        "Authentication & Identity Security",
        "Session expiration",
        "Review cookie Max-Age/Expires and JWT exp claims for bounded session lifetimes.",
        mode="passive",
        agents=["AG-07"],
        phases=["P05", "P06"],
        task_types=["audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "session_invalidation",
        "Authentication & Identity Security",
        "Session invalidation",
        "Verify logout/revocation behavior and server-side session invalidation hygiene.",
        mode="active",
        agents=["AG-07"],
        phases=["P06"],
        task_types=["audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        dependencies=["auth_security"],
        tested_live=True,
    ),
    _m(
        "cookie_security",
        "Authentication & Identity Security",
        "Cookie security",
        "Read-only Set-Cookie HttpOnly, Secure, SameSite, Path, and Domain attribute verification.",
        mode="passive",
        agents=["AG-07", "AG-10"],
        phases=["P05"],
        task_types=["audit_identity_and_auth", "audit_infrastructure_posture"],
        required_tools=["httpx-toolkit"],
        skills=["vulnerabilities/redhat_session_cookie_security"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "jwt_validation",
        "Authentication & Identity Security",
        "JWT validation",
        "Analyze JWT signature algorithm, expiry, issuer/audience claims, and token exposure boundaries.",
        mode="passive",
        agents=["AG-07"],
        phases=["P05", "P06"],
        task_types=["audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        skills=["vulnerabilities/jwt_and_token_security_audit"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "oauth_security",
        "Authentication & Identity Security",
        "OAuth security",
        "Audit OAuth2/OIDC client flows, scope minimization, state/nonce CSRF defenses, and callback handling.",
        mode="passive",
        agents=["AG-07"],
        phases=["P05", "P06"],
        task_types=["audit_sso_configuration", "audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        skills=["vulnerabilities/oauth2_security_assessment"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
    ),
    _m(
        "sso_configuration",
        "Authentication & Identity Security",
        "SSO configuration",
        "Review SAML/OIDC federation, IdP assertion validation, and tenant SSO binding.",
        mode="passive",
        agents=["AG-07"],
        phases=["P06"],
        task_types=['audit_sso_configuration'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        requires_config=False,
        config_hint="Requires authorized SSO/SAML test IdP configuration.",
    ),
    _m(
        "auth_bypass_assessment",
        "Authentication & Identity Security",
        "Authentication bypass assessment",
        "Verify protected routes reject unauthenticated/malformed credential requests (canary-verified, 0 SPA FP).",
        mode="active",
        agents=["AG-07", "AG-08"],
        phases=["P06"],
        task_types=["audit_identity_and_auth", "evaluate_role_and_object_boundaries"],
        required_tools=["strix"],
        dependencies=["auth_security"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "account_enumeration",
        "Authentication & Identity Security",
        "Account enumeration",
        "Review login/reset/registration error parity for user existence disclosure indicators.",
        mode="active",
        agents=["AG-07"],
        phases=["P06"],
        task_types=["audit_identity_and_auth"],
        required_tools=["httpx-toolkit"],
        dependencies=["auth_security"],
        tested_live=True,
    ),
    _m(
        "rbac_assessment",
        "Authentication & Identity Security",
        "Role-based access control",
        "Model RBAC/ABAC trust boundaries, unauthenticated route exposure, and role-ownership matrices.",
        mode="passive",
        agents=["AG-08"],
        phases=["P04", "P06"],
        task_types=["evaluate_role_and_object_boundaries"],
        required_tools=["httpx-toolkit"],
        skills=["vapt/multi_tenant_saas_isolation_audit"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "horizontal_authz",
        "Authentication & Identity Security",
        "Horizontal privilege boundaries",
        "Controlled dual-account peer/tenant isolation verification using synthetic User A & User B.",
        mode="active",
        agents=["AG-08"],
        phases=["P06"],
        task_types=["evaluate_role_and_object_boundaries"],
        required_tools=["strix"],
        skills=["vapt/multi_tenant_saas_isolation_audit"],
        dependencies=["auth_security", "endpoint_discovery"],
        scope_requirements="Isolated environment + 2 synthetic standard accounts via --auth-profile.",
        requires_config=True,
        config_hint="Requires --auth-profile with 2 synthetic standard accounts (User A & User B).",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "vertical_authz",
        "Authentication & Identity Security",
        "Vertical privilege boundaries",
        "Controlled privilege separation & admin BFLA verification using synthetic Standard & Admin roles.",
        mode="active",
        agents=["AG-08"],
        phases=["P06"],
        task_types=["evaluate_role_and_object_boundaries"],
        required_tools=["strix"],
        skills=["vapt/owasp_api_top10_vapt"],
        dependencies=["auth_security", "endpoint_discovery"],
        scope_requirements="Isolated environment + synthetic Standard & Admin accounts via --auth-profile.",
        requires_config=True,
        config_hint="Requires --auth-profile with synthetic Standard & Admin accounts.",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "multi_account_authz_comparison",
        "Authentication & Identity Security",
        "Multi-account authorization comparison",
        "Cross-matrix response differential across synthetic standard, peer tenant, and admin sessions.",
        mode="active",
        agents=["AG-08"],
        phases=["P06"],
        task_types=["evaluate_role_and_object_boundaries"],
        required_tools=["strix"],
        dependencies=["auth_security", "endpoint_discovery"],
        scope_requirements="Isolated environment + multi-role synthetic --auth-profile.",
        requires_config=True,
        config_hint="Requires --auth-profile with multiple synthetic identities.",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "privileged_endpoint_access",
        "Authentication & Identity Security",
        "Privileged endpoint access",
        "Verify admin/internal/management endpoints strictly enforce server-side privilege checks (403/401).",
        mode="active",
        agents=["AG-08"],
        phases=["P06"],
        task_types=["evaluate_role_and_object_boundaries"],
        required_tools=["httpx-toolkit"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),

    # ==========================================================================
    # 6. BUSINESS LOGIC SECURITY (14)
    # ==========================================================================
    _m(
        "workflow_authorization",
        "Business Logic Security",
        "Workflow authorization",
        "Model multi-step user journeys and verify server-side authorization at every workflow step.",
        mode="active",
        agents=["AG-09"],
        phases=["P04", "P06", "P07"],
        task_types=["analyze_business_logic_workflows"],
        required_tools=["strix"],
        skills=["vulnerabilities/business_logic_testing_methodology"],
        dependencies=["endpoint_discovery"],
        scope_requirements="Use isolated environments and synthetic accounts for state-changing tests.",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "transaction_integrity",
        "Business Logic Security",
        "Transaction integrity",
        "Analyze financial/order transaction endpoints for server-side total, currency, and ownership integrity.",
        mode="active",
        agents=["AG-09"],
        phases=["P04", "P06"],
        task_types=["analyze_business_logic_workflows"],
        required_tools=["strix"],
        skills=["vapt/payment_billing_workflow_audit"],
        dependencies=["endpoint_discovery"],
        scope_requirements="Isolated sandbox + synthetic test accounts only.",
        tested_live=True,
        approval_required=True,
    ),

    _m(
        "price_manipulation_assessment",
        "Business Logic Security",
        "Price manipulation assessment",
        "Identify client-supplied price/amount/subtotal parameters in checkout/order APIs.",
        mode="active",
        agents=["AG-09"],
        phases=["P06"],
        task_types=["analyze_business_logic_workflows"],
        required_tools=["strix"],
        skills=["vapt/payment_billing_workflow_audit"],
        dependencies=["endpoint_discovery"],
        scope_requirements="Isolated sandbox + synthetic test accounts only.",
        approval_required=True,
        tested_live=True,
    ),
    _m(
        "quantity_validation",
        "Business Logic Security",
        "Quantity validation",
        "Evaluate cart/order quantity bounds (negative, zero, overflow) in isolated test environments.",
        mode="active",
        agents=["AG-09"],
        phases=["P06"],
        task_types=["analyze_business_logic_workflows"],
        required_tools=["strix"],
        dependencies=["endpoint_discovery"],
        scope_requirements="Isolated sandbox + synthetic test accounts only.",
        approval_required=True,
        tested_live=True,
    ),
    _m(
        "coupon_discount_logic",
        "Business Logic Security",
        "Coupon and discount logic",
        "Assess promo code stacking, reuse, and discount calculation workflow rules.",
        mode="active",
        agents=["AG-09"],
        phases=["P06"],
        task_types=['audit_coupon_discount_logic'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        scope_requirements="Isolated sandbox + synthetic test accounts + approval.",
        approval_required=True,
    ),
    _m(
        "subscription_logic",
        "Business Logic Security",
        "Subscription logic",
        "Review tier entitlement, downgrade/upgrade, and billing-state transition enforcement.",
        mode="active",
        agents=["AG-09"],
        phases=["P06"],
        task_types=["analyze_business_logic_workflows"],
        required_tools=["strix"],
        dependencies=["endpoint_discovery"],
        scope_requirements="Isolated sandbox + synthetic test accounts only.",
        tested_live=True,
        approval_required=True,
    ),

    _m(
        "payment_workflow_validation",
        "Business Logic Security",
        "Payment workflow validation",
        "Audit checkout-to-webhook settlement state machines (never exercising live third-party payment gateways).",
        mode="active",
        agents=["AG-09"],
        phases=["P06"],
        task_types=["analyze_business_logic_workflows"],
        required_tools=["strix"],
        skills=["vapt/payment_billing_workflow_audit"],
        dependencies=["endpoint_discovery"],
        scope_requirements="Isolated sandbox / test-mode billing only; live payment gateways strictly excluded.",
        tested_live=True,
        approval_required=True,
    ),

    _m(
        "account_ownership_validation",
        "Business Logic Security",
        "Account ownership validation",
        "Verify account profile, email, and ownership mutation endpoints enforce authenticated subject binding.",
        mode="active",
        agents=["AG-08", "AG-09"],
        phases=["P06"],
        task_types=["analyze_business_logic_workflows", "evaluate_role_and_object_boundaries"],
        required_tools=["strix"],
        dependencies=["endpoint_discovery"],
        scope_requirements="Isolated environment + synthetic accounts (--auth-profile).",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "duplicate_transaction_handling",
        "Business Logic Security",
        "Duplicate transaction handling",
        "Review idempotency keys and replay protection on sensitive state-changing transactions.",
        mode="active",
        agents=["AG-09"],
        phases=["P06"],
        task_types=['audit_duplicate_transaction_handling'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        scope_requirements="Isolated sandbox + synthetic accounts + approval.",
        approval_required=True,
    ),
    _m(
        "race_condition_assessment",
        "Business Logic Security",
        "Race-condition assessment",
        "Evaluate TOCTOU / concurrent request locking on quotas, redemptions, and transfers.",
        mode="active",
        agents=["AG-09"],
        phases=["P06"],
        task_types=['audit_race_condition_controls'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        scope_requirements="Isolated non-production environment + explicit approval.",
        approval_required=True,
    ),
    _m(
        "state_transition_validation",
        "Business Logic Security",
        "State transition validation",
        "Model multi-step state machines and verify step-skipping or invalid state transitions are rejected.",
        mode="active",
        agents=["AG-09"],
        phases=["P04", "P06"],
        task_types=["analyze_business_logic_workflows"],
        required_tools=["strix"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
        approval_required=True,
    ),

    _m(
        "approval_workflow_validation",
        "Business Logic Security",
        "Approval workflow validation",
        "Assess maker-checker, self-approval prevention, and workflow sign-off trust boundaries.",
        mode="active",
        agents=["AG-09"],
        phases=["P06"],
        task_types=["analyze_business_logic_workflows"],
        required_tools=["strix"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        approval_required=True,
    ),

    _m(
        "object_ownership_validation",
        "Business Logic Security",
        "Object ownership validation",
        "Verify domain objects (orders, invoices, documents) bind server-side ownership to the caller.",
        mode="active",
        agents=["AG-08", "AG-09"],
        phases=["P06"],
        task_types=["evaluate_role_and_object_boundaries", "analyze_business_logic_workflows"],
        required_tools=["strix"],
        dependencies=["endpoint_discovery"],
        scope_requirements="Isolated environment + synthetic peer accounts (--auth-profile).",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "business_logic",
        "Business Logic Security",
        "Business rule enforcement",
        "Synthesize application workflows, trust boundaries, quotas, and domain rule invariants.",
        mode="active",
        agents=["AG-09"],
        phases=["P04", "P06", "P07"],
        task_types=["analyze_business_logic_workflows"],
        required_tools=["strix"],
        skills=["vulnerabilities/business_logic_testing_methodology", "vapt/payment_billing_workflow_audit"],
        dependencies=["endpoint_discovery"],
        tested_live=True,
        recommended=True,
    ),

    # ==========================================================================
    # 7. CLIENT-SIDE SECURITY (13)
    # ==========================================================================
    _m(
        "js_source_analysis",
        "Client-Side Security",
        "JavaScript source analysis",
        "AST-based analysis of downloaded frontend JavaScript bundles for endpoints, sinks, and logic.",
        mode="passive",
        agents=["AG-05"],
        phases=["P03", "P04"],
        task_types=["analyze_javascript_intelligence"],
        required_tools=["jsluice"],
        skills=["vapt/spa_js_bundle_and_secrets_audit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "sourcemap_exposure",
        "Client-Side Security",
        "Source map exposure",
        "Detect exposed .js.map files and verify original TypeScript/JS source leakage (non-HTML validated).",
        mode="passive",
        agents=["AG-05"],
        phases=["P03", "P05"],
        task_types=["analyze_javascript_intelligence"],
        required_tools=["jsluice"],
        skills=["vapt/spa_js_bundle_and_secrets_audit"],
        dependencies=["javascript_intelligence"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "client_side_secrets_detection",
        "Client-Side Security",
        "Client-side secrets detection",
        "Scan client JS bundles for private tokens/keys with public-key FP filter and mandatory redaction.",
        mode="passive",
        agents=["AG-05", "AG-15"],
        phases=["P03", "P05"],
        task_types=["analyze_javascript_intelligence"],
        required_tools=["jsluice"],
        skills=["vapt/spa_js_bundle_and_secrets_audit"],
        dependencies=["javascript_intelligence"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "dom_security_analysis",
        "Client-Side Security",
        "DOM security analysis",
        "Identify dangerous DOM sinks (dangerouslySetInnerHTML, innerHTML, eval, location) in client bundles.",
        mode="passive",
        agents=["AG-05"],
        phases=["P03", "P04"],
        task_types=["analyze_javascript_intelligence"],
        required_tools=["jsluice"],
        skills=["vulnerabilities/cloudflare_client_side_security"],
        dependencies=["javascript_intelligence"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "browser_storage_security",
        "Client-Side Security",
        "Browser storage security",
        "Runtime browser inspection of sensitive tokens stored in browser storage APIs.",
        mode="passive",
        agents=["AG-05"],
        phases=["P05"],
        task_types=['audit_browser_storage_security'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        dependencies=["javascript_intelligence"],
    ),
    _m(
        "local_storage_exposure",
        "Client-Side Security",
        "Local storage exposure",
        "Inspect runtime localStorage keys for sensitive JWTs, PII, or session artifacts.",
        mode="passive",
        agents=["AG-05"],
        phases=["P05"],
        task_types=['audit_local_storage_exposure'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        dependencies=["javascript_intelligence"],
    ),
    _m(
        "session_storage_exposure",
        "Client-Side Security",
        "Session storage exposure",
        "Inspect runtime sessionStorage contents for unencrypted tokens or secrets.",
        mode="passive",
        agents=["AG-05"],
        phases=["P05"],
        task_types=['audit_session_storage_exposure'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        dependencies=["javascript_intelligence"],
    ),
    _m(
        "postmessage_security",
        "Client-Side Security",
        "PostMessage security",
        "Audit window.postMessage handlers for missing origin verification and DOM sinks.",
        mode="passive",
        agents=["AG-05"],
        phases=["P05"],
        task_types=['audit_postmessage_security'],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        dependencies=["javascript_intelligence"],
    ),
    _m(
        "csp_assessment",
        "Client-Side Security",
        "CSP assessment",
        "Audit Content-Security-Policy directives (unsafe-inline, unsafe-eval, wildcards, frame-ancestors).",
        mode="passive",
        agents=["AG-10"],
        phases=["P05"],
        task_types=["audit_infrastructure_posture"],
        required_tools=["httpx-toolkit"],
        skills=["vapt/cors_csp_security_headers_audit"],
        dependencies=["live_host_discovery"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "third_party_script_inventory",
        "Client-Side Security",
        "Third-party script inventory",
        "Catalog external script origins, SRI integrity attributes, and third-party supply-chain exposure.",
        mode="passive",
        agents=["AG-05"],
        phases=["P03", "P05"],
        task_types=["analyze_javascript_intelligence"],
        required_tools=["jsluice"],
        dependencies=["javascript_intelligence"],
        tested_live=True,
    ),
    _m(
        "frontend_dependency_analysis",
        "Client-Side Security",
        "Frontend dependency analysis",
        "Identify frontend frameworks, JS bundles, CDN libraries, source maps & public manifests on remote web targets, plus lockfile analysis when local source is authorized.",
        mode="passive",
        assessment_type="Remote Passive & Local Static",
        agents=["AG-05", "AG-10"],
        phases=["P03", "P05"],
        task_types=["audit_remote_dependency_inventory"],
        required_tools=["python3"],
        optional_tools=["osv-scanner", "trivy", "jsluice"],
        requires_config=False,
        supported_targets=["remote_web", "api", "local_repo"],
        execution_paths={
            "remote_web": "Inspect in-scope HTML, JS bundles, sourcemaps, CDN scripts & public manifests.",
            "local_repo": "Enumerate local frontend manifests & lockfiles via osv-scanner/trivy.",
        },
        scope_requirements="Authorized remote web target or local frontend repository.",
        estimated_intensity="Passive / Low",
        tested_live=True,
    ),
    _m(
        "client_side_route_discovery",
        "Client-Side Security",
        "Client-side route discovery",
        "Extract SPA router paths, hidden admin views, and feature-gated frontend routes from JS bundles.",
        mode="passive",
        agents=["AG-04", "AG-05"],
        phases=["P03", "P04"],
        task_types=["analyze_javascript_intelligence", "model_application_architecture"],
        required_tools=["jsluice"],
        dependencies=["javascript_intelligence"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "sensitive_data_in_frontend",
        "Client-Side Security",
        "Sensitive data in frontend bundles",
        "Check compiled client bundles for hardcoded staging URLs, internal emails, role flags, and credentials.",
        mode="passive",
        agents=["AG-05"],
        phases=["P03", "P05"],
        task_types=["analyze_javascript_intelligence"],
        required_tools=["jsluice"],
        dependencies=["javascript_intelligence"],
        tested_live=True,
        recommended=True,
    ),

    # ==========================================================================
    # 8. DEPENDENCY & SUPPLY CHAIN SECURITY (11)
    # ==========================================================================
    _m(
        "dependency_inventory",
        "Dependency & Supply Chain Security",
        "Dependency inventory",
        "Enumerate publicly observable dependencies (JS bundles, sourcemaps, exposed manifests, public SBOMs, headers) on remote web/API targets, and full manifests via osv-scanner/trivy on local repositories.",
        mode="passive",
        assessment_type="Remote Passive & Local Static",
        agents=["AG-05", "AG-10", "AG-11"],
        phases=["P05"],
        task_types=["audit_remote_dependency_inventory"],
        required_tools=["python3"],
        optional_tools=["osv-scanner", "trivy"],
        requires_config=False,
        supported_targets=["remote_web", "api", "local_repo"],
        execution_paths={
            "remote_web": "Passive discovery across in-scope HTML, JS bundles, sourcemaps, public package manifests, SBOMs & version disclosures.",
            "local_repo": "Full local repository package enumeration via osv-scanner & trivy.",
        },
        scope_requirements="Authorized remote web/API target or local repository directory.",
        estimated_intensity="Passive / Low",
        tested_live=True,
    ),
    _m(
        "dependency_vuln_analysis",
        "Dependency & Supply Chain Security",
        "Known vulnerable dependencies",
        "Identify known vulnerable dependency versions from publicly observable web assets (JS/manifests/SBOMs via osv-scanner & advisory database, requiring verified versions) and local lockfiles via trivy & osv-scanner.",
        mode="passive",
        assessment_type="Remote Passive & Local Static",
        agents=["AG-10", "AG-11", "AG-05"],
        phases=["P05"],
        task_types=["audit_dependency_vulnerabilities"],
        required_tools=["python3", "osv-scanner"],
        optional_tools=["trivy", "semgrep"],
        skills=["infra/tob_supply_chain_risk_auditor"],
        requires_config=False,
        supported_targets=["remote_web", "api", "local_repo"],
        execution_paths={
            "remote_web": "Extract confirmed/inferred dependency versions from public JS/manifests/SBOMs and evaluate against OSV/CVE advisories (never claiming vulnerable when version is unknown).",
            "local_repo": "Full local SCA/CVE scan across lockfiles & source manifests via trivy & osv-scanner.",
        },
        scope_requirements="Authorized remote web/API target or local source directory.",
        estimated_intensity="Passive / Low",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "outdated_package_detection",
        "Dependency & Supply Chain Security",
        "Outdated package detection",
        "Flag confirmed outdated or EoL packages with known security advisories in publicly observable web assets (JS/manifests/SBOMs) or authorized local manifests.",
        mode="passive",
        assessment_type="Remote Passive & Local Static",
        agents=["AG-10", "AG-11"],
        phases=["P05"],
        task_types=["audit_outdated_packages"],
        required_tools=["python3"],
        optional_tools=["osv-scanner"],
        requires_config=False,
        supported_targets=["remote_web", "api", "local_repo"],
        execution_paths={
            "remote_web": "Evaluate confirmed remote library/package versions against EoL and security-maintained baselines.",
            "local_repo": "Analyze local manifests & lockfiles for outdated packages via osv-scanner.",
        },
        scope_requirements="Authorized remote web/API target or local repository directory.",
        estimated_intensity="Passive / Low",
        tested_live=True,
    ),
    _m(
        "supply_chain_cve_mapping",
        "Dependency & Supply Chain Security",
        "CVE mapping",
        "Map confirmed discovered dependency versions (remote web JS/manifests/SBOMs or local SCA) to verified CVE/GHSA/OSV advisory identifiers with source URL and confidence metadata.",
        mode="passive",
        assessment_type="Remote Passive & Local Static",
        agents=["AG-10", "AG-11", "AG-14"],
        phases=["P05", "P09"],
        task_types=["audit_supply_chain_cve_mapping", "classify_vrt_and_risk"],
        required_tools=["python3", "osv-scanner"],
        optional_tools=["trivy"],
        requires_config=False,
        supported_targets=["remote_web", "api", "local_repo"],
        execution_paths={
            "remote_web": "Map confirmed/inferred remote dependency versions to verified CVE/GHSA/OSV records with source URL & evidence.",
            "local_repo": "Map local osv-scanner/trivy findings to verified CVE/GHSA/OSV records.",
        },
        scope_requirements="Authorized remote web/API target or local repository directory.",
        estimated_intensity="Passive / Low",
        tested_live=True,
    ),
    _m(
        "package_integrity_review",
        "Dependency & Supply Chain Security",
        "Package integrity review",
        "Verify Subresource Integrity (SRI), CDN version pinning, and insecure external asset loads on remote web targets, plus lockfile cryptographic hash integrity on local repositories.",
        mode="passive",
        assessment_type="Remote Passive & Local Static",
        agents=["AG-10", "AG-05"],
        phases=["P05"],
        task_types=["audit_package_integrity"],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        requires_config=False,
        supported_targets=["remote_web", "api", "local_repo"],
        execution_paths={
            "remote_web": "Audit external script/stylesheet SRI hashes, insecure HTTP loads, and unpinned CDN references.",
            "local_repo": "Verify cryptographic integrity hashes in local lockfiles.",
        },
        scope_requirements="Authorized remote web target or local repository directory.",
        estimated_intensity="Passive / Low",
    ),
    _m(
        "lockfile_analysis",
        "Dependency & Supply Chain Security",
        "Lockfile analysis",
        "Inspect local repository lockfiles (package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, go.sum, Cargo.lock) for integrity, transitive pins & vulnerabilities via osv-scanner.",
        mode="passive",
        assessment_type="Local Static",
        agents=["AG-10"],
        phases=["P05"],
        task_types=["audit_lockfile_analysis"],
        required_tools=["osv-scanner"],
        optional_tools=["trivy"],
        requires_config=True,
        config_hint="Requires an authorized local source repository directory (`local_source_dir`) containing lockfiles.",
        supported_targets=["local_repo"],
        execution_paths={
            "local_repo": "Parse repository lockfiles for dependency graph, hash pinning, and osv-scanner vulnerabilities.",
        },
        scope_requirements="Authorized local repository directory containing lockfiles.",
        estimated_intensity="Local Static / Low",
        tested_live=True,
    ),
    _m(
        "exposed_dev_dependencies",
        "Dependency & Supply Chain Security",
        "Exposed development dependencies",
        "Identify debug/dev-only packages, exposed manifests/SBOMs, sourcemaps, and development build markers shipped on public web endpoints or local build outputs.",
        mode="passive",
        assessment_type="Remote Passive & Local Static",
        agents=["AG-10", "AG-05"],
        phases=["P05"],
        task_types=["audit_exposed_dev_dependencies"],
        required_tools=["python3"],
        implemented=True,
        tested_live=True,
        requires_config=False,
        supported_targets=["remote_web", "api", "local_repo"],
        execution_paths={
            "remote_web": "Check publicly exposed manifests, SBOMs, lockfiles, sourcemaps, and dev-only build artifacts.",
            "local_repo": "Inspect local manifests and build bundles for shipped devDependencies.",
        },
        scope_requirements="Authorized remote web/API target or local repository directory.",
        estimated_intensity="Passive / Low",
    ),
    _m(
        "container_image_vulnerabilities",
        "Dependency & Supply Chain Security",
        "Container image vulnerabilities",
        "Scan authorized local container images or Dockerfiles for OS/package CVEs and hardening misconfigurations via trivy.",
        mode="passive",
        assessment_type="Container / Local Static",
        agents=["AG-10"],
        phases=["P05"],
        task_types=["audit_container_images"],
        required_tools=["trivy"],
        implemented=True,
        tested_live=True,
        optional_tools=["trivy"],
        requires_config=True,
        config_hint="Requires an authorized container image (`container_image`) or local directory (`local_source_dir`) containing Dockerfiles.",
        supported_targets=["container_image", "local_repo"],
        execution_paths={
            "container_image": "Scan authorized container image tag/tarball with trivy image.",
            "local_repo": "Audit local Dockerfiles & Compose manifests with trivy config & static checks.",
        },
        scope_requirements="Authorized container image tarball/tag or local Dockerfile directory.",
        estimated_intensity="Local Static / Low",
    ),
    _m(
        "infra_dependency_review",
        "Dependency & Supply Chain Security",
        "Infrastructure dependency review",
        "Scan Terraform modules, Docker base images, Kubernetes manifests, and IaC dependencies in authorized local infrastructure repositories via trivy.",
        mode="passive",
        assessment_type="Infrastructure Static",
        agents=["AG-10"],
        phases=["P05"],
        task_types=["audit_infra_dependencies"],
        required_tools=["trivy"],
        requires_config=True,
        config_hint="Requires an authorized local IaC/infrastructure directory (`infra_source_dir` or `local_source_dir`).",
        supported_targets=["infra_source", "local_repo"],
        execution_paths={
            "infra_source": "Audit Terraform/Kubernetes/Helm/Dockerfile IaC dependencies & base images via trivy config.",
            "local_repo": "Scan local repository IaC files via trivy config.",
        },
        scope_requirements="Authorized local IaC/infrastructure repository directory.",
        estimated_intensity="Local Static / Low",
        tested_live=True,
    ),
    _m(
        "secret_scanning",
        "Dependency & Supply Chain Security",
        "Secret scanning",
        "Passive read-only secret exposure scanning across publicly exposed in-scope web assets (JS, sourcemaps, HTML, public configs) and authorized local repositories via gitleaks & pattern classifiers (always auto-redacted; never uses discovered credentials).",
        mode="passive",
        assessment_type="Remote Passive & Local Static",
        agents=["AG-05", "AG-10", "AG-15"],
        phases=["P05"],
        task_types=["audit_secret_scanning"],
        required_tools=["python3", "gitleaks"],
        optional_tools=["trivy", "detect-secrets"],
        requires_config=False,
        supported_targets=["remote_web", "api", "local_repo"],
        execution_paths={
            "remote_web": "Passive read-only scan of discovered in-scope JS bundles, sourcemaps, HTML & public config files with gitleaks + secret classifier (strictly redacted; zero credential reuse).",
            "local_repo": "Full repository-wide gitleaks secret scan (strictly redacted).",
        },
        scope_requirements="Authorized remote web/API target or local repository; all secrets strictly redacted and never used automatically.",
        estimated_intensity="Passive / Low",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "license_supply_chain_inventory",
        "Dependency & Supply Chain Security",
        "License and supply-chain inventory",
        "Generate complete software license and CycloneDX SBOM supply-chain inventory from an authorized local source repository via trivy.",
        mode="passive",
        assessment_type="Local Static",
        agents=["AG-10"],
        phases=["P05"],
        task_types=["audit_license_supply_chain"],
        required_tools=["trivy"],
        implemented=True,
        tested_live=True,
        optional_tools=["trivy"],
        requires_config=True,
        config_hint="Requires an authorized local source repository directory (`local_source_dir`) for complete license & SBOM generation.",
        supported_targets=["local_repo"],
        execution_paths={
            "local_repo": "Parse local package manifests & generate CycloneDX SBOM + license inventory via trivy fs.",
        },
        scope_requirements="Authorized local source repository directory.",
        estimated_intensity="Local Static / Low",
    ),

    # ==========================================================================
    # 9. VULNERABILITY VALIDATION (11)
    # ==========================================================================
    _m(
        "finding_reproducibility",
        "Vulnerability Validation",
        "Finding reproducibility",
        "Independent 2x non-destructive live re-verification of candidate findings by AG-12.",
        mode="active",
        agents=["AG-12"],
        phases=["P08"],
        task_types=["run_controlled_live_validation"],
        required_tools=["python3"],
        optional_tools=["httpx-toolkit"],
        skills=["reporting/cloudflare_validation_and_reporting"],
        evidence_requirements="2x live response comparison + SHA-256 archived proof.",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "independent_verification",
        "Vulnerability Validation",
        "Independent verification",
        "10-point adversarial security reviewer (AG-15) audit verifying proof, scope & counterevidence.",
        mode="active",
        agents=["AG-12", "AG-15"],
        phases=["P08"],
        task_types=["run_controlled_live_validation", "run_offline_independent_review"],
        required_tools=["python3"],
        optional_tools=["httpx-toolkit"],
        skills=["reporting/cloudflare_validation_and_reporting"],
        tested_live=True,
        recommended=True,
    ),
    _m(
        "false_positive_verification",
        "Vulnerability Validation",
        "False-positive verification",
        "8-step deterministic FP filter (SPA Soft-200 canary, scope check, public-key filter, conflict rejection).",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-12", "AG-15"],
        phases=["P08"],
        task_types=["run_offline_independent_review"],
        skills=["vapt/enterprise_fp_elimination_and_4tier_triage"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "confidence_assessment",
        "Vulnerability Validation",
        "Confidence assessment",
        "Compute explainable heuristic confidence scores alongside mandatory reproducible evidence checks.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-15"],
        phases=["P08"],
        task_types=["run_offline_independent_review"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "evidence_completeness",
        "Vulnerability Validation",
        "Evidence completeness",
        "Verify every confirmed finding has redacted request/response proof and intact SHA-256 files.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-15", "AG-16"],
        phases=["P08", "P10"],
        task_types=["archive_evidence", "run_offline_independent_review"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "impact_validation",
        "Vulnerability Validation",
        "Impact validation",
        "Validate technical & business security impact strictly from observed proof (zero speculation).",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-14", "AG-15"],
        phases=["P08", "P09"],
        task_types=["run_offline_independent_review", "classify_vrt_and_risk"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "risk_severity_assessment",
        "Vulnerability Validation",
        "Severity assessment",
        "CVSS v3.1 scoring, coverage-aware posture grading, and business-risk severity classification.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-14"],
        phases=["P09"],
        task_types=["classify_vrt_and_risk"],
        skills=["vapt/vapt_executive_report_and_cvss"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "validation_cwe_mapping",
        "Vulnerability Validation",
        "CWE mapping",
        "Map every validated finding to canonical CWE weakness IDs and local MCP KB references.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-11", "AG-14"],
        phases=["P09"],
        task_types=["classify_vrt_and_risk"],
        skills=["vapt/vapt_executive_report_and_cvss"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "validation_cve_mapping",
        "Vulnerability Validation",
        "CVE mapping",
        "Correlate confirmed component/dependency findings against verified CVE identifiers.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-14"],
        phases=["P09"],
        task_types=["classify_vrt_and_risk"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "bugcrowd_vrt_classification",
        "Vulnerability Validation",
        "Bugcrowd VRT classification",
        "Classify validated findings against STRIX's 581-entry local Bugcrowd VRT database.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-14"],
        phases=["P09"],
        task_types=["classify_vrt_and_risk"],
        skills=["bugbounty/bug_bounty_report_and_triage_mastery"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "remediation_verification",
        "Vulnerability Validation",
        "Remediation verification",
        "Re-verify previously confirmed findings after patching to confirm effective remediation.",
        mode="active",
        agents=["AG-12", "AG-15"],
        phases=["P08", "P11"],
        task_types=["run_controlled_live_validation"],
        required_tools=["python3"],
        optional_tools=["httpx-toolkit"],
        dependencies=["finding_reproducibility"],
        tested_live=True,
    ),

    # ==========================================================================
    # 10. RED TEAM ATTACK-PATH ANALYSIS (10)
    # ==========================================================================
    _m(
        "external_attack_surface_mapping",
        "Red Team Attack-Path Analysis",
        "External attack-surface mapping",
        "Synthesize discovered domains, live hosts, APIs, JS bundles, and trust edges into the Knowledge Graph.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-02", "AG-04", "AG-13"],
        phases=["P03", "P04"],
        task_types=["model_application_architecture"],
        required_tools=["python3"],
        optional_tools=["subfinder", "httpx-toolkit", "katana"],
        dependencies=["live_host_discovery"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "identity_attack_surface_mapping",
        "Red Team Attack-Path Analysis",
        "Identity attack-surface mapping",
        "Map authentication endpoints, token flows, roles, and identity boundaries into the Target Graph.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-07", "AG-13"],
        phases=["P04", "P07"],
        task_types=["audit_identity_and_auth"],
        required_tools=["python3"],
        optional_tools=["httpx-toolkit", "katana", "jsluice"],
        dependencies=["endpoint_discovery"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "trust_boundary_analysis",
        "Red Team Attack-Path Analysis",
        "Trust-boundary analysis",
        "Identify client-to-API, proxy-to-origin, and cross-tenant trust boundaries from observed evidence.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-04", "AG-08", "AG-13"],
        phases=["P04", "P07"],
        task_types=["model_application_architecture"],
        dependencies=["endpoint_discovery"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "privilege_boundary_analysis",
        "Red Team Attack-Path Analysis",
        "Privilege-boundary analysis",
        "Map horizontal peer and vertical admin privilege boundaries from observed roles and endpoints.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-08", "AG-13"],
        phases=["P06", "P07"],
        task_types=["evaluate_role_and_object_boundaries"],
        dependencies=["endpoint_discovery"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "attack_path_correlation",
        "Red Team Attack-Path Analysis",
        "Attack-path correlation",
        "Evidence-based multi-step exploit chain synthesis distinguishing verified vs theoretical paths (AG-13).",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-13"],
        phases=["P08", "P09"],
        task_types=["correlate_validated_findings"],
        skills=["adversarial/cyber_kill_chain_and_attack_paths"],
        dependencies=["independent_verification"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "exposed_service_correlation",
        "Red Team Attack-Path Analysis",
        "Exposed service correlation",
        "Correlate exposed endpoints, TLS/infra posture, and discovered APIs into unified attack surfaces.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-03", "AG-13"],
        phases=["P08", "P09"],
        task_types=["correlate_validated_findings"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
    ),
    _m(
        "vulnerability_chaining_analysis",
        "Red Team Attack-Path Analysis",
        "Vulnerability chaining analysis",
        "Evaluate how confirmed findings chain (e.g., JS leak -> BOLA/BFLA -> privilege escalation) with strict evidence tags.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-13"],
        phases=["P08", "P09"],
        task_types=["correlate_validated_findings"],
        dependencies=["independent_verification"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "misconfiguration_correlation",
        "Red Team Attack-Path Analysis",
        "Misconfiguration correlation",
        "Group systemic header, CORS, cookie, and TLS misconfigurations by shared root cause.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-10", "AG-13"],
        phases=["P08", "P09"],
        task_types=["correlate_validated_findings"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
    ),
    _m(
        "risk_based_prioritization",
        "Red Team Attack-Path Analysis",
        "Risk-based prioritization",
        "Rank confirmed findings and attack paths by combined CVSS, exploitability, and asset criticality.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-13", "AG-14"],
        phases=["P09"],
        task_types=["classify_vrt_and_risk"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "business_impact_analysis",
        "Red Team Attack-Path Analysis",
        "Business impact analysis",
        "Translate confirmed technical findings into concrete confidentiality, integrity, and operational impact.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-14"],
        phases=["P09"],
        task_types=["classify_vrt_and_risk"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),

    # ==========================================================================
    # 11. REPORTING & REMEDIATION (12)
    # ==========================================================================
    _m(
        "executive_summary_report",
        "Reporting & Remediation",
        "Executive summary",
        "Generate coverage-aware Executive Summary (MD/HTML/PDF/CSV/JSON) with honest zero-finding interpretation.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-16"],
        phases=["P12"],
        task_types=["finalize_bounty_and_reporting"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "technical_findings_report",
        "Reporting & Remediation",
        "Technical findings",
        "Compile 9-field evidence-backed Full Technical VAPT Findings Report with KB citations.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-16"],
        phases=["P12"],
        task_types=["finalize_bounty_and_reporting"],
        dependencies=["evidence_collection"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "evidence_collection",
        "Reporting & Remediation",
        "Evidence collection",
        "Archive redacted request/response & tool evidence dossiers with verified SHA-256 chain-of-custody hashes.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-15", "AG-16"],
        phases=["P10"],
        task_types=["archive_evidence"],
        skills=["reporting/security_evidence_management"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "reproduction_steps_report",
        "Reporting & Remediation",
        "Reproduction steps",
        "Document safe, sanitized, reproducible verification steps for every confirmed vulnerability.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-12", "AG-16"],
        phases=["P12"],
        task_types=["finalize_bounty_and_reporting"],
        dependencies=["evidence_collection"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "report_risk_prioritization",
        "Reporting & Remediation",
        "Risk prioritization",
        "Produce SLA-tiered risk matrix separating CVSS technical severity from business risk.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-14", "AG-16"],
        phases=["P09", "P12"],
        task_types=["classify_vrt_and_risk", "finalize_bounty_and_reporting"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "remediation_recommendations",
        "Reporting & Remediation",
        "Remediation recommendations",
        "Prioritized remediation roadmap, verification criteria, and systemic architectural hardening guidance.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-14", "AG-16"],
        phases=["P09", "P12"],
        task_types=["classify_vrt_and_risk", "finalize_bounty_and_reporting"],
        skills=["vapt/vapt_executive_report_and_cvss"],
        dependencies=["risk_severity_assessment"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "owasp_mapping_report",
        "Reporting & Remediation",
        "OWASP mapping",
        "Map findings to OWASP Top 10 Web, OWASP API Top 10, and ASVS v5 verification categories.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-14", "AG-16"],
        phases=["P09", "P12"],
        task_types=["classify_vrt_and_risk"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "report_cwe_mapping",
        "Reporting & Remediation",
        "CWE mapping",
        "Include CWE taxonomy rollup across all enterprise reports and XLSX workbook sheets.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-14", "AG-16"],
        phases=["P09", "P12"],
        task_types=["classify_vrt_and_risk"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "report_cve_mapping",
        "Reporting & Remediation",
        "CVE mapping",
        "Include verified CVE/OSV advisory rollup in technical and dependency reporting deliverables.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-14", "AG-16"],
        phases=["P09", "P12"],
        task_types=["classify_vrt_and_risk"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
    ),
    _m(
        "bug_bounty_report_formatting",
        "Reporting & Remediation",
        "Bug bounty report formatting",
        "Run 7-gate Bug Bounty quality review and generate manual-review-only submission drafts (auto_submit=False).",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-16"],
        phases=["P12"],
        task_types=["finalize_bounty_and_reporting"],
        skills=["bugbounty/bug_bounty_report_and_triage_mastery"],
        dependencies=["evidence_collection"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
    _m(
        "retest_verification_report",
        "Reporting & Remediation",
        "Retest verification",
        "Generate bounded reassessment checklist and retest verification tracking records.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-12", "AG-16"],
        phases=["P11", "P12"],
        task_types=["finalize_bounty_and_reporting"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
    ),
    _m(
        "comprehensive_reporting",
        "Reporting & Remediation",
        "Final assessment report",
        "Generate 35-sheet Master XLSX Workbook, 15x5 Multi-Format Reports, and 13-section SVG Nexus Dashboard.",
        mode="passive",
        assessment_type="Analytical",
        agents=["AG-16"],
        phases=["P12"],
        task_types=["finalize_bounty_and_reporting"],
        skills=["vapt/vapt_executive_report_and_cvss"],
        dependencies=["evidence_collection"],
        estimated_intensity="Analytical / Zero-Traffic",
        tested_live=True,
        recommended=True,
    ),
]

# Phase 4.8: Methodology Quality & Skill-Link Integrity Normalization (preserves exact 180 IDs & 9-state contract)
_PHASE48_BROKEN_SKILL_FIXES: dict[str, str] = {
    "account_takeover_and_auth_chain_analysis": "bugbounty/account_takeover_and_auth_chain_analysis",
    "advanced_business_logic_and_concurrency_audit": "custom/advanced_business_logic_and_concurrency_audit",
    "advanced_cryptography_and_session_audit": "custom/advanced_cryptography_and_session_audit",
    "advanced_modern_web_and_spa_security_audit": "custom/advanced_modern_web_and_spa_security_audit",
    "api_security_comprehensive_testing": "vulnerabilities/api_security_comprehensive_testing",
    "api_security_testing": "custom/api_security_testing",
    "application_security_testing": "custom/application_security_testing",
    "business_logic_testing_methodology": "vulnerabilities/business_logic_testing_methodology",
}

_PHASE48_CATEGORY_DEFAULT_SKILLS: dict[str, list[str]] = {
    "Reconnaissance & Intelligence": ["reconnaissance/dns_and_attack_surface_mapping", "reconnaissance/external_osint_reconnaissance"],
    "Network & Infrastructure Security": ["infra/ssl_tls_and_network_posture", "infra/cloudflare_cloud_deployment_audit"],
    "Web Application Security": ["custom/application_security_testing", "vapt/owasp_asvs_v5_verification"],
    "API Security": ["vapt/owasp_api_top10_vapt", "vulnerabilities/api_security_comprehensive_testing"],
    "Authentication & Identity Security": ["bugbounty/account_takeover_and_auth_chain_analysis", "custom/advanced_cryptography_and_session_audit"],
    "Business Logic Security": ["vulnerabilities/business_logic_testing_methodology", "custom/advanced_business_logic_and_concurrency_audit"],
    "Client-Side Security": ["vulnerabilities/cloudflare_client_side_security", "vapt/cors_csp_security_headers_audit"],
    "Dependency & Supply Chain Security": ["appsec/devsecops_sbom_and_pipeline_hardening", "research/cve_kev_prioritization_research"],
    "Vulnerability Validation": ["vapt/enterprise_fp_elimination_and_4tier_triage", "vulnerabilities/anthropic_security_triage_and_review"],
    "Red Team Attack-Path Analysis": ["redteam/attack_path_and_chokepoint_analysis", "adversarial/cyber_kill_chain_and_attack_paths"],
    "Reporting & Remediation": ["reporting/cloudflare_validation_and_reporting", "reporting/security_evidence_management"],
}

_PHASE48_CATEGORY_FRAMEWORK_MAP: dict[str, tuple[list[str], list[str], str]] = {
    "Reconnaissance & Intelligence": (["CWE-200"], ["OWASP-WSTG-INFO", "NIST-800-53-CM-8"], "Minimize unnecessary external asset exposure, remove stale DNS/hosts, and disable verbose server banners."),
    "Network & Infrastructure Security": (["CWE-295", "CWE-16"], ["NIST-800-53-SC-8", "D3FEND-D3-NTF"], "Enforce TLS 1.2+/1.3, restrict exposed management ports, harden cloud/container IAM, and apply least-privilege network ACLs."),
    "Web Application Security": (["CWE-79", "CWE-89", "CWE-918"], ["OWASP-ASVS", "OWASP-WSTG", "NIST-800-53-SI-10"], "Enforce parameterized queries, context-aware output encoding, strict allowlists, and defense-in-depth HTTP security headers."),
    "API Security": (["CWE-639", "CWE-285", "CWE-915"], ["OWASP-API-2023", "OWASP-ASVS", "NIST-800-53-AC-3"], "Enforce server-side object/property/function authorization per request, strict schema validation, and explicit rate limiting."),
    "Authentication & Identity Security": (["CWE-287", "CWE-384", "CWE-347"], ["OWASP-ASVS-V2", "NIST-800-53-IA-2", "D3FEND-D3-MFA"], "Enforce MFA, cryptographic token/JWT signature & issuer verification, session rotation on login, and secure cookie flags."),
    "Business Logic Security": (["CWE-840", "CWE-362"], ["OWASP-WSTG-BUSL", "OWASP-ASVS-V11"], "Enforce server-side state-machine invariants, idempotency keys, atomic DB transactions, and authoritative pricing/quota checks."),
    "Client-Side Security": (["CWE-79", "CWE-942", "CWE-312"], ["OWASP-ASVS-V14", "OWASP-CS-CSP"], "Enforce strict Content-Security-Policy, remove client-side secrets/sourcemaps from production bundles, and sanitize DOM sinks."),
    "Dependency & Supply Chain Security": (["CWE-1357", "CWE-1104"], ["CISA-KEV", "NIST-800-53-SR-3", "NIST-800-53-SI-2"], "Maintain SBOMs, remediate known-exploited CVEs within SLA, pin verified dependency lockfiles, and scan secrets in CI."),
    "Vulnerability Validation": (["CWE-200"], ["OWASP-WSTG", "NIST-800-53-CA-2"], "Require differential behavioral evidence, SPA Soft-200 canary baselining, and independent AG-12 reproduction before confirmation."),
    "Red Team Attack-Path Analysis": (["CWE-269", "CWE-732"], ["MITRE-ATT&CK", "MITRE-D3FEND", "NIST-800-53-AC-6"], "Break multi-hop privilege chokepoints, enforce Tier-0 isolation, and apply least-privilege role boundaries across services."),
    "Reporting & Remediation": (["CWE-1059"], ["NIST-800-53-CA-5", "OWASP-ASVS"], "Map verified findings to CWE/CVSS/OWASP controls, group shared root causes, and track retest closure."),
}

for _m_item in METHODOLOGY_CATALOG:
    _raw_sk = list(_m_item.get("skills") or [])
    _fixed_sk: list[str] = []
    for _sk in _raw_sk:
        _mapped = _PHASE48_BROKEN_SKILL_FIXES.get(_sk, _sk)
        if _mapped not in _fixed_sk:
            _fixed_sk.append(_mapped)
    if not _fixed_sk:
        _fixed_sk = list(_PHASE48_CATEGORY_DEFAULT_SKILLS.get(str(_m_item.get("category") or ""), ["custom/application_security_testing"]))
    _m_item["skills"] = _fixed_sk
    _cwes, _frefs, _rem = _PHASE48_CATEGORY_FRAMEWORK_MAP.get(
        str(_m_item.get("category") or ""),
        (["CWE-693"], ["OWASP-ASVS"], "Apply defense-in-depth remediation verified by regression testing."),
    )
    _m_item.setdefault("cwe_ids", list(_cwes))
    _m_item.setdefault("framework_refs", list(_frefs))
    _m_item.setdefault("remediation_guidance", _rem)

METHODOLOGY_BY_ID: dict[str, dict[str, Any]] = {m["id"]: m for m in METHODOLOGY_CATALOG}
IMPLEMENTED_IDS: list[str] = [m["id"] for m in METHODOLOGY_CATALOG if m["implemented"]]
RECOMMENDED_IDS: list[str] = [m["id"] for m in METHODOLOGY_CATALOG if m["recommended"] and m["implemented"]]
PASSIVE_IDS: list[str] = [m["id"] for m in METHODOLOGY_CATALOG if m["execution_mode"] == "passive" and m["implemented"]]
ACTIVE_IDS: list[str] = [m["id"] for m in METHODOLOGY_CATALOG if m["execution_mode"] == "active" and m["implemented"]]
ALL_IDS: list[str] = [m["id"] for m in METHODOLOGY_CATALOG]


def _by_cats(*cat_names: str, passive_only: bool = False, include_approval: bool = True) -> list[str]:
    cs = set(cat_names)
    out = []
    for m in METHODOLOGY_CATALOG:
        if not m["implemented"]:
            continue
        if m["category"] not in cs:
            continue
        if passive_only and m["execution_mode"] != "passive":
            continue
        if not include_approval and m["approval_required"]:
            continue
        out.append(m["id"])
    return out


# 10 Professional Built-In Presets (Part 6)
BUILT_IN_PRESETS: dict[str, dict[str, Any]] = {
    "passive_recon": {
        "id": "passive_recon",
        "label": "Passive Reconnaissance",
        "mode": "passive",
        "description": "Zero-intrusive passive OSINT, DNS, CT, live hosts, tech stack, JS & endpoint mapping.",
        "selected_ids": _by_cats("Reconnaissance & Intelligence", passive_only=True) + [
            "external_attack_surface_mapping", "evidence_collection", "executive_summary_report", "comprehensive_reporting",
        ],
    },
    "external_attack_surface": {
        "id": "external_attack_surface",
        "label": "External Attack Surface",
        "mode": "passive",
        "description": "External domains, subdomains, TLS/certs, WAF/CDN, headers, CORS, JS routes & attack-surface map.",
        "selected_ids": sorted(set(
            _by_cats("Reconnaissance & Intelligence", "Network & Infrastructure Security", passive_only=True)
            + ["security_headers", "cors_analysis", "info_disclosure", "csp_assessment", "sourcemap_exposure", "client_side_secrets_detection"]
            + ["external_attack_surface_mapping", "exposed_service_correlation", "misconfiguration_correlation"]
            + ["evidence_collection", "executive_summary_report", "comprehensive_reporting"]
        )),
    },
    "web_app": {
        "id": "web_app",
        "label": "Web Application Assessment",
        "mode": "full",
        "description": "Comprehensive OWASP web security, headers/CORS/cookies, auth/session, client-side JS, validation & reporting.",
        "selected_ids": sorted(set(
            _by_cats("Reconnaissance & Intelligence", passive_only=True)
            + _by_cats("Web Application Security", include_approval=True)
            + _by_cats("Client-Side Security")
            + ["auth_security", "cookie_security", "session_expiration", "rbac_assessment"]
            + _by_cats("Vulnerability Validation")
            + _by_cats("Reporting & Remediation")
        )),
    },
    "api_security": {
        "id": "api_security",
        "label": "API Security Assessment",
        "mode": "full",
        "description": "REST/GraphQL/OpenAPI discovery, BOLA/IDOR, BFLA, mass assignment, JWT/OAuth, validation & reporting.",
        "selected_ids": sorted(set(
            ["live_host_discovery", "web_crawling", "endpoint_discovery", "javascript_intelligence", "hidden_api_discovery", "exposed_documentation_discovery"]
            + _by_cats("API Security")
            + ["auth_security", "jwt_validation", "oauth_security", "horizontal_authz", "vertical_authz", "multi_account_authz_comparison"]
            + _by_cats("Vulnerability Validation")
            + ["evidence_collection", "technical_findings_report", "remediation_recommendations", "comprehensive_reporting"]
        )),
    },
    "auth_assessment": {
        "id": "auth_assessment",
        "label": "Authentication Assessment",
        "mode": "full",
        "description": "Login, session lifecycle, cookies, JWT/OAuth, RBAC, horizontal/vertical privilege & identity boundaries.",
        "selected_ids": sorted(set(
            ["live_host_discovery", "endpoint_discovery", "javascript_intelligence"]
            + _by_cats("Authentication & Identity Security")
            + ["jwt_configuration", "oauth_configuration", "bola_idor", "bfla_assessment"]
            + ["identity_attack_surface_mapping", "privilege_boundary_analysis"]
            + _by_cats("Vulnerability Validation")
            + ["evidence_collection", "executive_summary_report", "technical_findings_report", "comprehensive_reporting"]
        )),
    },
    "infra_assessment": {
        "id": "infra_assessment",
        "label": "Infrastructure Assessment",
        "mode": "passive",
        "description": "Network exposure, TLS/SSL, X.509 certificates, DNS security, WAF/CDN, reverse proxy & local IaC audit.",
        "selected_ids": sorted(set(
            ["subdomain_discovery", "dns_enumeration", "dns_misconfiguration_assessment", "ip_address_intelligence", "live_host_discovery", "service_version_identification", "waf_identification", "cdn_identification", "web_server_identification"]
            + _by_cats("Network & Infrastructure Security", passive_only=True)
            + ["security_headers", "cors_analysis", "exposed_service_correlation", "misconfiguration_correlation"]
            + ["evidence_collection", "executive_summary_report", "remediation_recommendations", "comprehensive_reporting"]
        )),
    },
    "full_red_team": {
        "id": "full_red_team",
        "label": "Full Red Team Assessment",
        "mode": "full",
        "description": "All implemented STRIX methodologies across all 11 Red Team categories (approval & config gates enforced).",
        "selected_ids": list(IMPLEMENTED_IDS),
    },
    "bug_bounty": {
        "id": "bug_bounty",
        "label": "Bug Bounty Assessment",
        "mode": "full",
        "description": "High-signal recon, JS/sourcemaps, hidden APIs, BOLA/BFLA, business logic, exploit chains, VRT & bounty drafts.",
        "selected_ids": sorted(set(
            ["subdomain_discovery", "dns_enumeration", "certificate_transparency_analysis", "live_host_discovery", "technology_fingerprinting", "waf_identification", "web_crawling", "endpoint_discovery", "javascript_intelligence", "hidden_api_discovery", "exposed_documentation_discovery"]
            + ["owasp_top10", "sql_injection", "reflected_xss", "stored_xss", "dom_xss", "ssrf_assessment", "open_redirect_assessment", "cors_analysis", "info_disclosure"]
            + _by_cats("API Security")
            + ["auth_security", "jwt_validation", "oauth_security", "auth_bypass_assessment", "horizontal_authz", "vertical_authz", "bola_idor", "bfla_assessment"]
            + _by_cats("Business Logic Security", include_approval=False)
            + ["js_source_analysis", "sourcemap_exposure", "client_side_secrets_detection", "dom_security_analysis", "client_side_route_discovery"]
            + _by_cats("Vulnerability Validation")
            + _by_cats("Red Team Attack-Path Analysis")
            + ["evidence_collection", "reproduction_steps_report", "bug_bounty_report_formatting", "comprehensive_reporting"]
        )),
    },
    "supply_chain": {
        "id": "supply_chain",
        "label": "Dependency & Supply Chain Review",
        "mode": "passive",
        "description": "Local repository SCA, lockfiles, CVEs, secret scanning, IaC & frontend dependency analysis.",
        "selected_ids": sorted(set(
            _by_cats("Dependency & Supply Chain Security")
            + ["cloud_config_review", "container_config_assessment", "kubernetes_config_assessment", "infrastructure_secrets_exposure", "frontend_dependency_analysis"]
            + ["validation_cve_mapping", "validation_cwe_mapping", "risk_severity_assessment", "evidence_collection", "remediation_recommendations", "comprehensive_reporting"]
        )),
    },
    "custom": {
        "id": "custom",
        "label": "Custom Assessment",
        "mode": "full",
        "description": "Operator-customized methodology combination persisted across STRIX sessions.",
        "selected_ids": list(RECOMMENDED_IDS),
    },
}


# ==============================================================================
# MULTI-AGENT SPECIALIST TEAM BLUEPRINTS PER METHODOLOGY (EXISTING 16 AGENTS)
# ==============================================================================

AGENT_ID_TO_NAME: dict[str, str] = {
    "AG-01": "Agent 01 — Chief Assessment Orchestrator",
    "AG-02": "Agent 02 — Reconnaissance Intelligence",
    "AG-03": "Agent 03 — Network Intelligence",
    "AG-04": "Agent 04 — Application Architecture Intelligence",
    "AG-05": "Agent 05 — JavaScript Intelligence",
    "AG-06": "Agent 06 — API Security Intelligence",
    "AG-07": "Agent 07 — Identity Intelligence",
    "AG-08": "Agent 08 — Authorization Intelligence",
    "AG-09": "Agent 09 — Business Logic Intelligence",
    "AG-10": "Agent 10 — Infrastructure Intelligence",
    "AG-11": "Agent 11 — Vulnerability Research Intelligence",
    "AG-12": "Agent 12 — Validation Intelligence",
    "AG-13": "Agent 13 — Attack-Path Intelligence",
    "AG-14": "Agent 14 — Risk Intelligence",
    "AG-15": "Agent 15 — Independent Security Reviewer",
    "AG-16": "Agent 16 — Reporting Intelligence",
}


def _stage(
    stage_num: int,
    agent_id: str,
    role: str,
    task_type: str,
    depends_on_stage: int = 0,
    parallel_group: str = "",
) -> dict[str, Any]:
    return {
        "stage": stage_num,
        "agent_id": agent_id,
        "agent_name": AGENT_ID_TO_NAME.get(agent_id, agent_id),
        "role": role,
        "task_type": task_type,
        "depends_on_stage": depends_on_stage,
        "parallel_group": parallel_group or f"stage_{stage_num}",
    }


# Dedicated multi-agent team overrides for flagship vulnerability methodologies
SPECIALIST_TEAM_BLUEPRINTS: dict[str, list[dict[str, Any]]] = {
    # Web Application — SQL Injection (5-agent specialist team)
    "sql_injection": [
        _stage(1, "AG-04", "Endpoint & parameter analysis", "model_application_architecture", 0),
        _stage(2, "AG-06", "Input validation & schema analysis", "audit_discovered_api_routes", 1),
        _stage(3, "AG-11", "SQL injection surface & KB/SAST analysis", "retrieve_kb_guidance", 2),
        _stage(4, "AG-12", "Controlled SQLi verification (approval-gated)", "run_controlled_live_validation", 3),
        _stage(5, "AG-15", "Independent verification & FP review", "run_offline_independent_review", 4),
        _stage(6, "AG-16", "Evidence archiving & impact assessment", "archive_evidence", 5),
    ],
    "blind_sql_injection": [
        _stage(1, "AG-04", "Endpoint & parameter analysis", "model_application_architecture", 0),
        _stage(2, "AG-11", "Blind SQLi hypothesis & KB analysis", "retrieve_kb_guidance", 1),
        _stage(3, "AG-12", "Controlled verification (approval-gated)", "run_controlled_live_validation", 2),
        _stage(4, "AG-15", "Independent verification", "run_offline_independent_review", 3),
        _stage(5, "AG-16", "Evidence archiving & impact assessment", "archive_evidence", 4),
    ],
    # Web Application — XSS (Reflected / Stored / DOM)
    "reflected_xss": [
        _stage(1, "AG-04", "Endpoint & reflection parameter mapping", "model_application_architecture", 0),
        _stage(2, "AG-05", "Client-side output/sink analysis", "analyze_javascript_intelligence", 0),
        _stage(3, "AG-11", "XSS context & encoding hypothesis analysis", "retrieve_kb_guidance", 1),
        _stage(4, "AG-12", "Controlled XSS verification (approval-gated)", "run_controlled_live_validation", 3),
        _stage(5, "AG-15", "Independent review & evidence verification", "run_offline_independent_review", 4),
        _stage(6, "AG-16", "Evidence collection & impact assessment", "archive_evidence", 5),
    ],
    "stored_xss": [
        _stage(1, "AG-04", "Persistent input/sink workflow mapping", "model_application_architecture", 0),
        _stage(2, "AG-11", "Stored XSS context & CSP analysis", "retrieve_kb_guidance", 1),
        _stage(3, "AG-12", "Controlled verification (approval-gated)", "run_controlled_live_validation", 2),
        _stage(4, "AG-15", "Independent verification & FP audit", "run_offline_independent_review", 3),
        _stage(5, "AG-16", "Evidence archiving & impact assessment", "archive_evidence", 4),
    ],
    "dom_xss": [
        _stage(1, "AG-05", "JS bundle & DOM sink extraction", "analyze_javascript_intelligence", 0),
        _stage(2, "AG-10", "CSP & output header posture analysis", "audit_infrastructure_posture", 0),
        _stage(3, "AG-11", "DOM source-to-sink threat analysis", "retrieve_kb_guidance", 1),
        _stage(4, "AG-12", "Controlled verification (approval-gated)", "run_controlled_live_validation", 3),
        _stage(5, "AG-15", "Independent verification", "run_offline_independent_review", 4),
        _stage(6, "AG-16", "Evidence collection & impact assessment", "archive_evidence", 5),
    ],
    # Web Application — SSRF / Path Traversal / File Upload
    "ssrf_assessment": [
        _stage(1, "AG-04", "URL/webhook/import parameter discovery", "model_application_architecture", 0),
        _stage(2, "AG-06", "API outbound URL schema inspection", "audit_discovered_api_routes", 0),
        _stage(3, "AG-11", "SSRF egress-boundary threat analysis", "retrieve_kb_guidance", 1),
        _stage(4, "AG-12", "Controlled egress verification (approval-gated)", "run_controlled_live_validation", 3),
        _stage(5, "AG-15", "Independent verification", "run_offline_independent_review", 4),
        _stage(6, "AG-16", "Evidence archiving & impact assessment", "archive_evidence", 5),
    ],
    "path_traversal": [
        _stage(1, "AG-04", "File/path parameter surface discovery", "model_application_architecture", 0),
        _stage(2, "AG-11", "Path canonicalization & KB rule review", "retrieve_kb_guidance", 1),
        _stage(3, "AG-12", "Controlled verification (approval-gated)", "run_controlled_live_validation", 2),
        _stage(4, "AG-15", "Independent review", "run_offline_independent_review", 3),
        _stage(5, "AG-16", "Evidence collection & impact", "archive_evidence", 4),
    ],
    "file_upload_security": [
        _stage(1, "AG-04", "Upload endpoint & form discovery", "model_application_architecture", 0),
        _stage(2, "AG-10", "Storage & Content-Type header audit", "audit_infrastructure_posture", 0),
        _stage(3, "AG-11", "Upload validation & traversal threat analysis", "retrieve_kb_guidance", 1),
        _stage(4, "AG-15", "Independent review", "run_offline_independent_review", 3),
        _stage(5, "AG-16", "Evidence collection", "archive_evidence", 4),
    ],
    # API & Authorization — BOLA/IDOR & BFLA
    "bola_idor": [
        _stage(1, "AG-05", "JS route & object ID extraction", "analyze_javascript_intelligence", 0),
        _stage(2, "AG-06", "API object-resource inventory & schema audit", "audit_discovered_api_routes", 1),
        _stage(3, "AG-07", "Synthetic multi-account session validation", "audit_identity_and_auth", 1),
        _stage(4, "AG-08", "Dual-account horizontal BOLA/IDOR differential", "evaluate_role_and_object_boundaries", 3),
        _stage(5, "AG-12", "Live 2x controlled reproducibility check", "run_controlled_live_validation", 4),
        _stage(6, "AG-15", "Independent 10-pt review & evidence archiving", "run_offline_independent_review", 5),
    ],
    "bfla_assessment": [
        _stage(1, "AG-06", "Privileged/admin API route discovery", "audit_discovered_api_routes", 0),
        _stage(2, "AG-07", "Synthetic standard & admin session setup", "audit_identity_and_auth", 0),
        _stage(3, "AG-08", "Vertical privilege BFLA comparison", "evaluate_role_and_object_boundaries", 2),
        _stage(4, "AG-12", "Live 2x controlled verification", "run_controlled_live_validation", 3),
        _stage(5, "AG-15", "Independent review & FP elimination", "run_offline_independent_review", 4),
        _stage(6, "AG-16", "Evidence archiving & risk impact", "archive_evidence", 5),
    ],
    "horizontal_authz": [
        _stage(1, "AG-04", "Tenant/peer resource route discovery", "model_application_architecture", 0),
        _stage(2, "AG-07", "Synthetic peer session authentication", "audit_identity_and_auth", 1),
        _stage(3, "AG-08", "Peer tenant isolation comparison", "evaluate_role_and_object_boundaries", 2),
        _stage(4, "AG-12", "Live 2x controlled verification", "run_controlled_live_validation", 3),
        _stage(5, "AG-15", "Independent verification", "run_offline_independent_review", 4),
        _stage(6, "AG-16", "Evidence archiving", "archive_evidence", 5),
    ],
    "vertical_authz": [
        _stage(1, "AG-04", "Admin/privileged endpoint mapping", "model_application_architecture", 0),
        _stage(2, "AG-07", "Multi-role synthetic session setup", "audit_identity_and_auth", 1),
        _stage(3, "AG-08", "Vertical privilege boundary differential", "evaluate_role_and_object_boundaries", 2),
        _stage(4, "AG-12", "Live 2x controlled verification", "run_controlled_live_validation", 3),
        _stage(5, "AG-15", "Independent verification", "run_offline_independent_review", 4),
        _stage(6, "AG-16", "Evidence archiving", "archive_evidence", 5),
    ],
    # Business Logic
    "workflow_authorization": [
        _stage(1, "AG-04", "Multi-step journey & endpoint mapping", "model_application_architecture", 0),
        _stage(2, "AG-08", "Role/ownership boundary inspection", "evaluate_role_and_object_boundaries", 1),
        _stage(3, "AG-09", "Workflow state-transition rule analysis", "analyze_business_logic_workflows", 2),
        _stage(4, "AG-15", "Independent review", "run_offline_independent_review", 3),
        _stage(5, "AG-16", "Evidence archiving & impact", "archive_evidence", 4),
    ],
    # Network & TLS
    "tls_ssl_configuration": [
        _stage(1, "AG-02", "Live HTTPS host & SAN resolution", "run_recon_intelligence", 0),
        _stage(2, "AG-03", "TLS handshake, protocol & cipher audit", "audit_network_and_tls", 1),
        _stage(3, "AG-10", "HSTS & redirect hardening verification", "audit_infrastructure_posture", 1),
        _stage(4, "AG-15", "Independent verification", "run_offline_independent_review", 2),
        _stage(5, "AG-16", "Evidence archiving", "archive_evidence", 4),
    ],
    # Dependency & Supply Chain (Bounded Specialist Delegation: JS/Manifest/SBOM -> Vuln Intel -> CVE/VRT -> Independent Review -> Evidence)
    "dependency_inventory": [
        _stage(1, "AG-05", "JS bundle, sourcemap & third-party library discovery", "analyze_javascript_intelligence", 0),
        _stage(2, "AG-10", "Public manifest, SBOM & local dependency inventory", "audit_remote_dependency_inventory", 1),
        _stage(3, "AG-11", "Package identifier & version normalization", "retrieve_kb_guidance", 2),
        _stage(4, "AG-16", "SHA-256 inventory evidence archiving", "archive_evidence", 3),
    ],
    "dependency_vuln_analysis": [
        _stage(1, "AG-05", "JS & frontend dependency discovery", "audit_remote_dependency_inventory", 0),
        _stage(2, "AG-10", "Remote/local SCA & osv-scanner/trivy evaluation", "audit_dependency_vulnerabilities", 1),
        _stage(3, "AG-11", "Advisory & version-confidence correlation", "retrieve_kb_guidance", 2),
        _stage(4, "AG-14", "CVE/CVSS/VRT risk classification", "classify_vrt_and_risk", 3),
        _stage(5, "AG-15", "Independent verification & false-positive filter", "run_offline_independent_review", 4),
    ],
    "outdated_package_detection": [
        _stage(1, "AG-05", "Public JS/manifest dependency discovery", "audit_remote_dependency_inventory", 0),
        _stage(2, "AG-10", "Outdated & EoL package version audit", "audit_outdated_packages", 1),
        _stage(3, "AG-11", "Security advisory correlation", "retrieve_kb_guidance", 2),
        _stage(4, "AG-16", "Evidence archiving", "archive_evidence", 3),
    ],
    "supply_chain_cve_mapping": [
        _stage(1, "AG-10", "Confirmed dependency vulnerability extraction", "audit_dependency_vulnerabilities", 0),
        _stage(2, "AG-11", "CVE/GHSA/OSV advisory mapping", "audit_supply_chain_cve_mapping", 1),
        _stage(3, "AG-14", "CVSS/VRT severity normalization", "classify_vrt_and_risk", 2),
        _stage(4, "AG-15", "Evidence verification", "run_offline_independent_review", 3),
    ],
    "secret_scanning": [
        _stage(1, "AG-05", "In-scope JS, sourcemap & public asset collection", "analyze_javascript_intelligence", 0),
        _stage(2, "AG-10", "Passive gitleaks & pattern secret scan (auto-redacted)", "audit_secret_scanning", 1),
        _stage(3, "AG-15", "Secret exposure classification & synthetic-vs-sensitive review", "run_offline_independent_review", 2),
        _stage(4, "AG-16", "Redacted SHA-256 evidence archiving", "archive_evidence", 3),
    ],
}


def build_agent_team_for_methodology(m: dict[str, Any], *, max_agents: int = 5) -> list[dict[str, Any]]:
    """
    Build a structured multi-agent specialist team DAG for any implemented methodology,
    strictly using the existing 16-agent STRIX roster and respecting max_agents (1..6).
    Returns [] for NOT IMPLEMENTED methodologies (never fabricating teams for unimplemented checks!).
    """
    if not m.get("implemented", True):
        return []
    mid = m["id"]
    limit = max(1, min(6, int(max_agents or 5)))

    if mid in SPECIALIST_TEAM_BLUEPRINTS:
        return [dict(s) for s in SPECIALIST_TEAM_BLUEPRINTS[mid][:limit]]

    # Domain-aware specialist team synthesis across all 11 categories (3 to 5 agents)
    cat = m.get("category", "")
    primary_tt = (m.get("task_types") or ["run_recon_intelligence"])[0]
    lead_ag = (m.get("agents") or ["AG-02"])[0]
    team: list[dict[str, Any]] = []

    if m.get("is_extended"):
        src = str(m.get("catalog_source") or "")
        if src == "mobile_masvs":
            if m.get("execution_mode") == "active":
                team = [
                    _stage(1, lead_ag, f"{m['label']} static artifact analysis", "run_local_sast_sca", 0),
                    _stage(2, "AG-12", "Controlled runtime/policy verification (approval-gated)", primary_tt, 1),
                    _stage(3, "AG-15", "Independent verification & FP review", "run_offline_independent_review", 2),
                    _stage(4, "AG-16", "MASVS/MASTG evidence archiving", "archive_evidence", 3),
                ]
            else:
                team = [
                    _stage(1, lead_ag, f"{m['label']} static artifact & manifest audit", primary_tt, 0),
                    _stage(2, "AG-11", "MASTG rule & CWE correlation", "retrieve_kb_guidance", 1),
                    _stage(3, "AG-15", "Independent false-positive review", "run_offline_independent_review", 2),
                    _stage(4, "AG-16", "MASVS/MASTG evidence archiving", "archive_evidence", 3),
                ]
        else:
            if m.get("execution_mode") == "active":
                team = [
                    _stage(1, "AG-06", f"{m['label']} contract inspection", "audit_discovered_api_routes", 0),
                    _stage(2, "AG-12", "Controlled schema conformance check", primary_tt, 1),
                    _stage(3, "AG-15", "Independent verification & FP review", "run_offline_independent_review", 2),
                    _stage(4, "AG-16", "Evidence archiving", "archive_evidence", 3),
                ]
            else:
                team = [
                    _stage(1, lead_ag, f"{m['label']} offline/config audit", primary_tt, 0),
                    _stage(2, "AG-14", "CWE/CVE risk & impact classification", "classify_vrt_and_risk", 1),
                    _stage(3, "AG-15", "Independent triage & FP filter", "run_offline_independent_review", 2),
                    _stage(4, "AG-16", "Evidence archiving", "archive_evidence", 3),
                ]
        return team[:limit]

    if cat == "Reconnaissance & Intelligence":
        team = [
            _stage(1, lead_ag, f"{m['label']} discovery & probing", primary_tt, 0),
            _stage(2, "AG-04", "Attack-surface asset correlation", "model_application_architecture", 1),
            _stage(3, "AG-10", "Infrastructure/edge posture correlation", "audit_infrastructure_posture", 1),
            _stage(4, "AG-16", "Evidence archiving & inventory update", "archive_evidence", 2),
        ]
    elif cat == "Network & Infrastructure Security":
        team = [
            _stage(1, "AG-02", "Authorized host & DNS resolution", "run_recon_intelligence", 0),
            _stage(2, lead_ag, f"{m['label']} posture audit", primary_tt, 1),
            _stage(3, "AG-12", "Controlled live verification", "run_controlled_live_validation", 2),
            _stage(4, "AG-15", "Independent verification & FP filter", "run_offline_independent_review", 3),
            _stage(5, "AG-16", "Evidence archiving & impact", "archive_evidence", 4),
        ]
    elif cat == "Web Application Security":
        team = [
            _stage(1, "AG-04", "Endpoint & parameter surface mapping", "model_application_architecture", 0),
            _stage(2, lead_ag, f"{m['label']} control & posture analysis", primary_tt, 1),
            _stage(3, "AG-12", "Controlled live verification", "run_controlled_live_validation", 2),
            _stage(4, "AG-15", "Independent 10-pt review", "run_offline_independent_review", 3),
            _stage(5, "AG-16", "Evidence archiving & impact", "archive_evidence", 4),
        ]
    elif cat == "API Security":
        team = [
            _stage(1, "AG-05", "JS/client API route extraction", "analyze_javascript_intelligence", 0),
            _stage(2, "AG-06", f"{m['label']} schema & route audit", primary_tt, 1),
            _stage(3, "AG-08", "Role & object authorization review", "evaluate_role_and_object_boundaries", 2),
            _stage(4, "AG-15", "Independent verification", "run_offline_independent_review", 3),
            _stage(5, "AG-16", "Evidence archiving & impact", "archive_evidence", 4),
        ]
    elif cat == "Authentication & Identity Security":
        team = [
            _stage(1, "AG-04", "Identity & auth endpoint discovery", "model_application_architecture", 0),
            _stage(2, lead_ag, f"{m['label']} boundary assessment", primary_tt, 1),
            _stage(3, "AG-12", "Controlled live verification", "run_controlled_live_validation", 2),
            _stage(4, "AG-15", "Independent verification", "run_offline_independent_review", 3),
            _stage(5, "AG-16", "Evidence archiving", "archive_evidence", 4),
        ]
    elif cat == "Business Logic Security":
        team = [
            _stage(1, "AG-04", "Workflow & state endpoint mapping", "model_application_architecture", 0),
            _stage(2, "AG-09", f"{m['label']} workflow rule audit", primary_tt, 1),
            _stage(3, "AG-08", "Ownership & role boundary check", "evaluate_role_and_object_boundaries", 1),
            _stage(4, "AG-15", "Independent verification", "run_offline_independent_review", 2),
            _stage(5, "AG-16", "Evidence archiving & impact", "archive_evidence", 4),
        ]
    elif cat == "Client-Side Security":
        team = [
            _stage(1, "AG-05", f"{m['label']} JS/DOM/sourcemap analysis", primary_tt, 0),
            _stage(2, "AG-10", "CSP & client-header posture check", "audit_infrastructure_posture", 0),
            _stage(3, "AG-15", "Public-key FP filter & independent review", "run_offline_independent_review", 1),
            _stage(4, "AG-16", "Redacted evidence archiving", "archive_evidence", 3),
        ]
    elif cat == "Dependency & Supply Chain Security":
        team = [
            _stage(1, "AG-10", f"{m['label']} local static scan", primary_tt, 0),
            _stage(2, "AG-14", "CVE/CVSS/VRT risk classification", "classify_vrt_and_risk", 1),
            _stage(3, "AG-15", "Independent triage", "run_offline_independent_review", 2),
            _stage(4, "AG-16", "Evidence archiving", "archive_evidence", 3),
        ]
    elif cat == "Vulnerability Validation":
        team = [
            _stage(1, "AG-12", "Controlled 2x live reproducibility", "run_controlled_live_validation", 0),
            _stage(2, "AG-15", f"{m['label']} independent 10-pt review", primary_tt, 1),
            _stage(3, "AG-14", "CVSS/CWE/VRT classification", "classify_vrt_and_risk", 2),
            _stage(4, "AG-16", "Evidence integrity verification", "archive_evidence", 2),
        ]
    elif cat == "Red Team Attack-Path Analysis":
        team = [
            _stage(1, "AG-13", f"{m['label']} graph correlation", primary_tt, 0),
            _stage(2, "AG-14", "Risk & business impact scoring", "classify_vrt_and_risk", 1),
            _stage(3, "AG-15", "Evidence-based chain verification", "run_offline_independent_review", 1),
            _stage(4, "AG-16", "Attack-path evidence archiving", "archive_evidence", 2),
        ]
    else:  # Reporting & Remediation
        team = [
            _stage(1, "AG-14", "Risk & remediation synthesis", "classify_vrt_and_risk", 0),
            _stage(2, "AG-16", f"{m['label']} deliverable generation", primary_tt, 1),
            _stage(3, "AG-15", "Evidence & redaction QA sign-off", "archive_evidence", 1),
        ]

    # Deduplicate consecutive identical (agent_id, task_type) pairs while keeping order
    dedup: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for st in team:
        key = (st["agent_id"], st["task_type"])
        if key not in seen_pairs:
            seen_pairs.add(key)
            dedup.append(st)
    return dedup[:limit]


# Attach default 5-agent specialist teams directly to every catalog entry
for _entry in METHODOLOGY_CATALOG:
    _team = build_agent_team_for_methodology(_entry, max_agents=5)
    _entry["agent_team"] = _team
    if _team:
        _entry["team_agents"] = list(dict.fromkeys(s["agent_id"] for s in _team))
    else:
        _entry["team_agents"] = []


# ==============================================================================
# AUTHORITATIVE HANDLER CLASSIFICATION, NATIVE AUTHORITY & OUTCOME CONTRACTS
# ==============================================================================

HANDLER_CLASSIFICATION: dict[str, str] = {
    "evaluate_role_and_object_boundaries": "ACTIVE_SECURITY_TEST",
    "run_controlled_live_validation": "ACTIVE_SECURITY_TEST",
    "audit_infrastructure_posture": "ACTIVE_SECURITY_TEST",
    "run_recon_intelligence": "SURFACE_DISCOVERY",
    "model_application_architecture": "SURFACE_DISCOVERY",
    "run_active_subdomain_discovery": "SURFACE_DISCOVERY",
    "analyze_asn_hosting_intel": "SURFACE_DISCOVERY",
    "probe_virtual_hosts": "SURFACE_DISCOVERY",
    "audit_lfi_surface": "SURFACE_DISCOVERY",
    "audit_rfi_surface": "SURFACE_DISCOVERY",
    "audit_command_injection_surface": "SURFACE_DISCOVERY",
    "audit_template_injection_surface": "SURFACE_DISCOVERY",
    "audit_coupon_discount_logic": "SURFACE_DISCOVERY",
    "audit_duplicate_transaction_handling": "SURFACE_DISCOVERY",
    "audit_race_condition_controls": "SURFACE_DISCOVERY",
    "audit_network_and_tls": "CONFIGURATION_AUDIT",
    "audit_identity_and_auth": "CONFIGURATION_AUDIT",
    "audit_port_configuration": "CONFIGURATION_AUDIT",
    "audit_ssh_configuration": "CONFIGURATION_AUDIT",
    "audit_ftp_configuration": "CONFIGURATION_AUDIT",
    "audit_smtp_configuration": "CONFIGURATION_AUDIT",
    "audit_firewall_posture": "CONFIGURATION_AUDIT",
    "review_network_segmentation": "CONFIGURATION_AUDIT",
    "audit_xml_security_posture": "CONFIGURATION_AUDIT",
    "audit_xxe_controls": "CONFIGURATION_AUDIT",
    "audit_http_smuggling_posture": "CONFIGURATION_AUDIT",
    "audit_cache_poisoning_posture": "CONFIGURATION_AUDIT",
    "audit_websocket_security": "CONFIGURATION_AUDIT",
    "audit_graphql_complexity": "CONFIGURATION_AUDIT",
    "audit_mfa_configuration": "CONFIGURATION_AUDIT",
    "audit_sso_configuration": "CONFIGURATION_AUDIT",
    "audit_package_integrity": "CONFIGURATION_AUDIT",
    "audit_exposed_dev_dependencies": "CONFIGURATION_AUDIT",
    "audit_container_images": "CONFIGURATION_AUDIT",
    "audit_infra_dependencies": "CONFIGURATION_AUDIT",
    "audit_discovered_api_routes": "PASSIVE_ANALYSIS",
    "analyze_business_logic_workflows": "PASSIVE_ANALYSIS",
    "retrieve_kb_guidance": "PASSIVE_ANALYSIS",
    "audit_cloud_storage_exposure": "PASSIVE_ANALYSIS",
    "correlate_validated_findings": "PASSIVE_ANALYSIS",
    "audit_remote_dependency_inventory": "PASSIVE_ANALYSIS",
    "audit_dependency_vulnerabilities": "PASSIVE_ANALYSIS",
    "audit_outdated_packages": "PASSIVE_ANALYSIS",
    "audit_supply_chain_cve_mapping": "PASSIVE_ANALYSIS",
    "audit_secret_scanning": "PASSIVE_ANALYSIS",
    "analyze_javascript_intelligence": "STATIC_ANALYSIS",
    "run_local_sast_sca": "STATIC_ANALYSIS",
    "audit_lockfile_analysis": "STATIC_ANALYSIS",
    "audit_browser_storage_security": "STATIC_ANALYSIS",
    "audit_local_storage_exposure": "STATIC_ANALYSIS",
    "audit_session_storage_exposure": "STATIC_ANALYSIS",
    "audit_postmessage_security": "STATIC_ANALYSIS",
    "audit_license_supply_chain": "STATIC_ANALYSIS",
    "run_offline_independent_review": "REPORTING_ONLY",
    "classify_vrt_and_risk": "REPORTING_ONLY",
    "archive_evidence": "REPORTING_ONLY",
    "finalize_bounty_and_reporting": "REPORTING_ONLY",
}

NATIVE_STRIX_ACTIVE_METHODOLOGIES: frozenset[str] = frozenset({
    "owasp_top10", "sql_injection", "blind_sql_injection", "reflected_xss", "stored_xss", "dom_xss",
    "ssrf_assessment", "path_traversal", "local_file_inclusion", "remote_file_inclusion",
    "file_upload_security", "command_injection_detection", "template_injection_detection",
    "xml_security_assessment", "xxe_detection", "open_redirect_assessment", "http_request_smuggling",
    "host_header_security", "cache_poisoning_assessment", "csrf_assessment", "input_validation",
    "api_security", "mass_assignment", "excessive_data_exposure", "http_method_security",
    "api_rate_limit_assessment", "api_error_disclosure", "websocket_security", "graphql_authorization",
    "graphql_query_complexity", "password_reset_security", "account_recovery_security",
    "mfa_configuration", "session_fixation", "session_invalidation", "jwt_validation",
    "auth_bypass_assessment", "account_enumeration", "workflow_authorization", "transaction_integrity",
    "price_manipulation_assessment", "quantity_validation", "coupon_discount_logic", "subscription_logic",
    "payment_workflow_validation", "account_ownership_validation", "duplicate_transaction_handling",
    "race_condition_assessment", "state_transition_validation", "approval_workflow_validation", "business_logic",
})

RESTRICTED_OPERATION_METHODOLOGIES: frozenset[str] = frozenset({
    "stored_xss", "file_upload_security", "price_manipulation_assessment", "quantity_validation",
    "coupon_discount_logic", "duplicate_transaction_handling", "race_condition_assessment",
    "payment_workflow_validation", "subscription_logic", "transaction_integrity",
    "state_transition_validation", "approval_workflow_validation",
})

for _entry in METHODOLOGY_CATALOG:
    _mid = _entry["id"]
    _ph = (_entry.get("task_types") or [""])[0]
    _h_cls = HANDLER_CLASSIFICATION.get(_ph, "PASSIVE_ANALYSIS")
    _entry["handler_classification"] = _h_cls
    if _mid in NATIVE_STRIX_ACTIVE_METHODOLOGIES:
        _entry["execution_authority"] = "native_strix"
        _entry["test_classification"] = "ACTIVE_SECURITY_TEST"
    elif _h_cls == "REPORTING_ONLY":
        _entry["execution_authority"] = "reporting_pipeline"
        _entry["test_classification"] = "REPORTING_ONLY"
    else:
        _entry["execution_authority"] = "defensive_handler"
        _entry["test_classification"] = _h_cls

    if _mid in RESTRICTED_OPERATION_METHODOLOGIES:
        _entry["policy_tier"] = "restricted_approval"
    elif _entry["test_classification"] == "ACTIVE_SECURITY_TEST" or _entry.get("execution_mode") == "active":
        _entry["policy_tier"] = "routine_approved"
    else:
        _entry["policy_tier"] = "passive_readonly"

    _entry["evidence_proof_criteria"] = (
        "Native strix.real coverage.json verifiable outcome (reported/no_issue_found/ruled_out) with non-empty evidence or Caido HTTP exchange IDs."
        if _entry["execution_authority"] == "native_strix"
        else (
            "Reproducible HTTP/tool response archived with SHA-256 hash & verified output parser."
            if _entry["execution_authority"] == "defensive_handler"
            else "Verified artifact generation, 10-pt review log, or SHA-256 evidence manifest."
        )
    )
    _entry["outcome_distinction"] = {
        "vulnerable": "Reproducible evidence (2x verified or native Caido exchange) + AG-15 independent review confirming security boundary failure.",
        "not_vulnerable": "Target surface tested within scope and verified defensive control blocked/prevented the weakness.",
        "inconclusive": "Passive/surface indicator observed or target returned ambiguous/auth-gated response; requires further verification.",
        "not_tested": "Methodology not selected, prerequisite missing, out of scope, or awaiting operator approval.",
    }


# ==============================================================================
# RESTRICTED OPERATION REQUIREMENTS & 51 NATIVE-OWNED EXECUTION SPECIFICATIONS
# ==============================================================================

RESTRICTED_REQUIREMENTS_MAP: dict[str, dict[str, Any]] = {
    "stored_xss": {
        "approval_reason": "Persists input into shared application storage visible to other users or admins.",
        "required_test_data": "Isolated synthetic benign canary token (never destructive JS) in a dedicated test record.",
        "required_test_accounts": "Dedicated non-production synthetic user + reviewer accounts.",
        "isolated_env_requirement": "Staging, QA, or isolated test tenant required; clean up test records after verification.",
    },
    "file_upload_security": {
        "approval_reason": "Uploads test files to server/object storage and may trigger backend parsers or virus scanners.",
        "required_test_data": "Benign polyglot/extension metadata test files (<10KB, zero executable malware).",
        "required_test_accounts": "Authorized synthetic uploader account with dedicated sandbox bucket/folder.",
        "isolated_env_requirement": "Isolated staging/sandbox upload pipeline preferred.",
    },
    "price_manipulation_assessment": {
        "approval_reason": "Submits modified pricing parameters to checkout/order APIs (state-changing).",
        "required_test_data": "Synthetic test SKU/cart items with sandbox payment token ($0 test mode).",
        "required_test_accounts": "Dedicated sandbox customer test account.",
        "isolated_env_requirement": "Mandatory staging/sandbox checkout environment (never charge real cards or production inventory).",
    },
    "quantity_validation": {
        "approval_reason": "Submits boundary/negative/zero quantities to cart/order mutation endpoints.",
        "required_test_data": "Synthetic test SKU in sandbox cart.",
        "required_test_accounts": "Dedicated sandbox customer account.",
        "isolated_env_requirement": "Isolated staging/sandbox order flow.",
    },
    "coupon_discount_logic": {
        "approval_reason": "Redeems or replays promotional codes against state-changing cart/checkout endpoints.",
        "required_test_data": "Operator-supplied disposable test coupon/promo codes.",
        "required_test_accounts": "Two synthetic sandbox shopper accounts.",
        "isolated_env_requirement": "Isolated staging/sandbox promotional engine.",
    },
    "duplicate_transaction_handling": {
        "approval_reason": "Replays transactional requests to test Idempotency-Key and duplicate debit protections.",
        "required_test_data": "Synthetic sandbox transaction payload with test-mode payment instrument.",
        "required_test_accounts": "Dedicated sandbox buyer account.",
        "isolated_env_requirement": "Mandatory isolated staging/sandbox payment environment.",
    },
    "race_condition_assessment": {
        "approval_reason": "Sends synchronized concurrent state-changing requests (single-use quota/balance/redemption).",
        "required_test_data": "Disposable synthetic balance/quota/coupon test resource.",
        "required_test_accounts": "Dedicated sandbox test account with resettable quota.",
        "isolated_env_requirement": "Isolated staging/sandbox environment only; never run against production financial ledgers.",
    },
    "payment_workflow_validation": {
        "approval_reason": "Evaluates multi-step payment state transitions and callback/webhook integrity.",
        "required_test_data": "Payment-gateway test-mode card/token (e.g. Stripe test mode).",
        "required_test_accounts": "Dedicated sandbox buyer + merchant viewer accounts.",
        "isolated_env_requirement": "Mandatory sandbox/test-mode payment gateway.",
    },
    "subscription_logic": {
        "approval_reason": "Tests plan upgrade/downgrade/cancellation entitlement state transitions.",
        "required_test_data": "Sandbox subscription plan IDs and test billing cycle.",
        "required_test_accounts": "Dedicated sandbox tenant/subscriber account.",
        "isolated_env_requirement": "Isolated staging/sandbox billing environment.",
    },
    "transaction_integrity": {
        "approval_reason": "Verifies end-to-end atomic state integrity across transactional mutations.",
        "required_test_data": "Synthetic sandbox transaction objects.",
        "required_test_accounts": "Dedicated sandbox user accounts.",
        "isolated_env_requirement": "Isolated staging/sandbox environment.",
    },
    "state_transition_validation": {
        "approval_reason": "Tests out-of-order multi-step workflow transitions that mutate backend state.",
        "required_test_data": "Disposable synthetic workflow record/draft.",
        "required_test_accounts": "Dedicated sandbox workflow participant accounts.",
        "isolated_env_requirement": "Isolated staging/sandbox workflow environment.",
    },
    "approval_workflow_validation": {
        "approval_reason": "Tests maker-checker / multi-approver authorization state transitions.",
        "required_test_data": "Synthetic approval request item.",
        "required_test_accounts": "At least two synthetic accounts (requester + approver roles).",
        "isolated_env_requirement": "Isolated staging/sandbox tenant.",
    },
}

_NATIVE_CATEGORY_DEFAULT_SKILLS: dict[str, list[str]] = {
    "Web Application Security": ["application_security_testing", "advanced_modern_web_and_spa_security_audit"],
    "API Security": ["api_security_testing", "api_security_comprehensive_testing"],
    "Authentication & Identity Security": ["account_takeover_and_auth_chain_analysis", "advanced_cryptography_and_session_audit"],
    "Business Logic Security": ["business_logic_testing_methodology", "advanced_business_logic_and_concurrency_audit"],
    "Authorization & Access Control": ["advanced_access_control_audit"],
}

OPERATIONAL_CATEGORIES: dict[str, str] = {
    "passive_analysis": "Passive Analysis",
    "surface_discovery": "Surface Discovery",
    "configuration_auditing": "Configuration Auditing",
    "static_analysis": "Static Analysis",
    "active_testing": "Active Testing (Native STRIX / Controlled Validation)",
    "reporting_only": "Reporting & Correlation Only",
}

_SURFACE_DISCOVERY_HANDLERS: frozenset[str] = frozenset({
    "run_recon_intelligence",
    "run_active_subdomain_discovery",
    "probe_virtual_hosts",
    "analyze_asn_hosting_intel",
})
_SURFACE_DISCOVERY_IDS: frozenset[str] = frozenset({
    "endpoint_discovery",
    "hidden_api_discovery",
    "rest_api_discovery",
    "graphql_discovery",
    "exposed_documentation_discovery",
    "client_side_route_discovery",
    "cloud_asset_discovery",
    "third_party_script_inventory",
    "external_attack_surface_mapping",
    "identity_attack_surface_mapping",
})
_STATIC_ANALYSIS_HANDLERS: frozenset[str] = frozenset({
    "run_local_sast_sca",
    "audit_container_images",
    "audit_license_supply_chain",
    "audit_package_integrity",
    "audit_lockfile_analysis",
    "audit_infra_dependencies",
    "audit_remote_dependency_inventory",
    "audit_dependency_vulnerabilities",
    "audit_outdated_packages",
    "audit_supply_chain_cve_mapping",
    "audit_secret_scanning",
})
_CONFIG_AUDIT_HANDLERS: frozenset[str] = frozenset({
    "audit_infrastructure_posture",
    "audit_network_and_tls",
    "audit_firewall_posture",
    "audit_ssh_configuration",
    "audit_sso_configuration",
    "audit_cloud_storage_exposure",
    "audit_exposed_dev_dependencies",
    "audit_browser_storage_security",
    "audit_local_storage_exposure",
    "audit_session_storage_exposure",
    "audit_postmessage_security",
})
_REPORTING_ONLY_HANDLERS: frozenset[str] = frozenset({
    "archive_evidence",
    "classify_vrt_and_risk",
    "correlate_validated_findings",
    "finalize_bounty_and_reporting",
    "run_offline_independent_review",
})
_LOCAL_ACTIVE_CAPABLE_HANDLERS: frozenset[str] = frozenset({
    "run_controlled_live_validation",
    "run_active_subdomain_discovery",
    "probe_virtual_hosts",
    "audit_port_configuration",
    "audit_ftp_configuration",
    "audit_smtp_configuration",
    "review_network_segmentation",
})


def _classify_operational_metadata(entry: dict[str, Any]) -> tuple[str, str, bool]:
    """
    Deterministically classify every methodology into one of 6 honest operational categories:
      passive_analysis | surface_discovery | configuration_auditing |
      static_analysis  | active_testing    | reporting_only
    and accurately declare local handler capability vs. native strix.real active requirement.
    """
    mid = str(entry.get("id") or "")
    mode = str(entry.get("execution_mode") or "passive").lower()
    tts = list(entry.get("task_types") or [])
    primary_h = tts[0] if tts else ""
    atype = str(entry.get("assessment_type") or "")

    if primary_h in _REPORTING_ONLY_HANDLERS or (atype == "Analytical" and mode == "passive" and mid not in _SURFACE_DISCOVERY_IDS):
        return "reporting_only", "reporting_only", False

    if primary_h in _STATIC_ANALYSIS_HANDLERS or atype == "Local Static":
        return "static_analysis", "static_analysis", False

    if mode == "active":
        # Genuine active testing: distinguish whether local handler has controlled active capability
        # vs. passive/config/KB-only local handler requiring native strix.real for active verification.
        has_local_active = any(t in _LOCAL_ACTIVE_CAPABLE_HANDLERS for t in tts)
        if has_local_active:
            return "active_testing", "active_controlled_validation", False
        return "active_testing", "passive_or_config_only", True

    if primary_h in _SURFACE_DISCOVERY_HANDLERS or mid in _SURFACE_DISCOVERY_IDS:
        return "surface_discovery", "surface_discovery", False

    if primary_h in _CONFIG_AUDIT_HANDLERS or "config" in mid or "header" in mid or "cors" in mid or "csp" in mid or "cookie" in mid or "tls" in mid or "jwt_configuration" in mid:
        return "configuration_auditing", "configuration_auditing", False

    return "passive_analysis", "passive_analysis", False


for _entry in METHODOLOGY_CATALOG:
    _mid = _entry["id"]
    _op_cat, _local_cap, _req_native_act = _classify_operational_metadata(_entry)
    _entry["operational_category"] = _op_cat
    _entry["operational_category_label"] = OPERATIONAL_CATEGORIES[_op_cat]
    _entry["local_handler_capability"] = _local_cap
    _entry["requires_native_active_execution"] = bool(_req_native_act)
    if _op_cat == "static_analysis":
        _entry["assessment_type"] = "Local Static"
    elif _op_cat == "reporting_only":
        _entry["assessment_type"] = "Reporting / Analytical"
    elif _op_cat == "surface_discovery" and _entry.get("execution_mode") == "passive":
        _entry["assessment_type"] = "Surface Discovery"
    elif _op_cat == "configuration_auditing" and _entry.get("execution_mode") == "passive":
        _entry["assessment_type"] = "Configuration Audit"

    if _mid in RESTRICTED_OPERATION_METHODOLOGIES:
        _entry["approval_required"] = True
        _entry["allow_silent_passive_downgrade"] = False
        _entry["restricted_requirements"] = dict(RESTRICTED_REQUIREMENTS_MAP.get(_mid, {
            "approval_reason": "State-changing or potentially disruptive operation requiring explicit operator sign-off.",
            "required_test_data": "Synthetic non-production test data.",
            "required_test_accounts": "Dedicated synthetic sandbox accounts.",
            "isolated_env_requirement": "Isolated staging/sandbox environment.",
        }))
    else:
        _entry["allow_silent_passive_downgrade"] = True
        _entry["restricted_requirements"] = None

    if _entry.get("execution_authority") == "native_strix":
        _lead = (_entry.get("agents") or ["AG-01"])[0]
        _eff_skills = list(_entry.get("skills") or [])
        if not _eff_skills:
            _eff_skills = list(_NATIVE_CATEGORY_DEFAULT_SKILLS.get(_entry.get("category", ""), ["application_security_testing"]))
            _entry["skills"] = list(_eff_skills)
        _entry["native_execution_spec"] = {
            "native_agent_role": AGENT_ID_TO_NAME.get(_lead, _lead),
            "required_skills": _eff_skills,
            "recommended_tools": list(dict.fromkeys(list(_entry.get("required_tools") or []) + list(_entry.get("optional_tools") or []))),
            "prerequisites": list(_entry.get("dependencies") or []),
            "testing_directive": f"Execute controlled, in-scope assessment for {_entry['label']} ({_mid}) following /workspace/scope_manifest.json and record verifiable surface/outcome/evidence in native coverage.json.",
            "evidence_proof_rule": "Must record verifiable outcome (reported/no_issue_found/ruled_out) with concrete tool/HTTP evidence or Caido http_exchange_ids; bare mentions are rejected.",
            "allow_silent_passive_downgrade": bool(_entry.get("allow_silent_passive_downgrade", True)),
        }
    else:
        _entry["native_execution_spec"] = None


def get_reference_only_methodology_catalog() -> list[dict[str, Any]]:
    """
    Phase 4.9 Read-Only Reference Methodology Accessor.
    Strictly separated from the 180 executable methodologies in METHODOLOGY_BY_ID
    (executable=False, reference_only=True).
    """
    from nexus.phase49_reference_methodologies import get_phase49_reference_methodologies

    return get_phase49_reference_methodologies()


# ==============================================================================
# EXTENDED RUNTIME METHODOLOGY CATALOG (+36 MOBILE MASVS + 12 CLOUD/SAST = 228)
# ==============================================================================

_STAGE_BY_OP_CATEGORY: dict[str, str] = {
    "reporting_only": "reporting",
    "static_analysis": "static_analysis",
    "surface_discovery": "recon",
    "configuration_auditing": "configuration_audit",
    "active_testing": "active_validation",
    "passive_analysis": "passive_analysis",
}


def _apply_normalized_runtime_fields(
    entry: dict[str, Any],
    *,
    is_extended: bool = False,
    catalog_source: str = "core_180",
) -> dict[str, Any]:
    """Attach uniform normalized runtime fields (stage, modes, target_types, tools, passive/active, tier)."""
    exec_mode = str(entry.get("execution_mode") or "passive").strip().lower()
    if exec_mode not in ("passive", "active"):
        exec_mode = "passive"
    op_cat = str(entry.get("operational_category") or "passive_analysis")
    stage = str(entry.get("stage") or _STAGE_BY_OP_CATEGORY.get(op_cat, "passive_analysis"))
    target_types = list(dict.fromkeys(
        str(t).strip().lower()
        for t in (entry.get("target_types") or entry.get("supported_targets") or [])
        if str(t).strip()
    ))
    tools = list(dict.fromkeys(
        str(t).strip()
        for t in (list(entry.get("required_tools") or []) + list(entry.get("optional_tools") or []))
        if str(t).strip()
    ))
    entry["execution_mode"] = exec_mode
    entry["stage"] = stage
    entry["modes"] = ["passive", "full"] if exec_mode == "passive" else ["active", "full"]
    entry["passive"] = exec_mode == "passive"
    entry["active"] = exec_mode == "active"
    entry["target_types"] = target_types
    entry["supported_targets"] = list(target_types)
    entry["tools"] = tools
    entry["is_extended"] = bool(is_extended)
    entry["catalog_tier"] = "extended" if is_extended else "core"
    entry["catalog_source"] = catalog_source
    return entry


for _core_entry in METHODOLOGY_CATALOG:
    _apply_normalized_runtime_fields(_core_entry, is_extended=False, catalog_source="core_180")


EXTENDED_CATEGORIES: tuple[str, ...] = (
    "Mobile Application Security (OWASP MASVS)",
    "Cloud, Container & SAST Security",
)

SURFACE_TAGS_MOBILE: frozenset[str] = frozenset({
    "mobile", "apk", "aab", "ipa", "android", "ios", "flutter", "react_native",
    "masvs", "mastg", "mobile_app", "mobile_repo", "mobile_source",
})

SURFACE_TAGS_CLOUD_SAST: frozenset[str] = frozenset({
    "cloud", "sast", "source", "local_repo", "repo", "code", "iac",
    "terraform", "kubernetes", "k8s", "container", "container_image",
    "docker", "dockerfile", "infra", "infra_source", "supply_chain",
    "semgrep", "cloud_sast", "openapi", "api_contract",
})

_MOBILE_SURFACE_TOKENS_ALL: tuple[str, ...] = ("mobile", "apk", "ipa", "android", "ios")
_MOBILE_RUNTIME_DYNAMIC_IDS: frozenset[str] = frozenset({
    "masvs_auth_biometric_binding",
    "masvs_auth_stepup_backend_enforcement",
    "masvs_resilience_integrity_runtime_controls",
})
_MOBILE_OPTIONAL_TOOL_NAMES: frozenset[str] = frozenset({"keytool", "frida", "objection"})

_MASVS_DOMAIN_DEFAULTS: dict[str, dict[str, Any]] = {
    "MASVS-STORAGE": {
        "category": "Client-Side Security",
        "agents": ["AG-05", "AG-10"],
        "task_types": ["run_local_sast_sca"],
        "skills": ["appsec/mobile_app_owasp_masvs_audit", "custom/advanced_mobile_and_backend_api_audit", "research/semgrep_sast_rule_intelligence"],
    },
    "MASVS-CRYPTO": {
        "category": "Client-Side Security",
        "agents": ["AG-05", "AG-10"],
        "task_types": ["run_local_sast_sca"],
        "skills": ["appsec/mobile_app_owasp_masvs_audit", "appsec/cryptography_pki_and_secrets_mgmt", "custom/advanced_mobile_and_backend_api_audit"],
    },
    "MASVS-AUTH": {
        "category": "Authentication & Identity Security",
        "agents": ["AG-07", "AG-08"],
        "task_types": ["audit_identity_and_auth", "run_local_sast_sca"],
        "skills": ["appsec/mobile_app_owasp_masvs_audit", "custom/jwt_oauth_bypass", "custom/advanced_mobile_and_backend_api_audit"],
    },
    "MASVS-NETWORK": {
        "category": "Network & Infrastructure Security",
        "agents": ["AG-03", "AG-10"],
        "task_types": ["audit_network_and_tls", "run_local_sast_sca"],
        "skills": ["appsec/mobile_app_owasp_masvs_audit", "infra/ssl_tls_and_network_posture", "custom/advanced_mobile_and_backend_api_audit"],
    },
    "MASVS-PLATFORM": {
        "category": "Client-Side Security",
        "agents": ["AG-05", "AG-10"],
        "task_types": ["run_local_sast_sca"],
        "skills": ["appsec/mobile_app_owasp_masvs_audit", "custom/advanced_mobile_and_backend_api_audit", "research/semgrep_sast_rule_intelligence"],
    },
    "MASVS-CODE": {
        "category": "Client-Side Security",
        "agents": ["AG-05", "AG-10"],
        "task_types": ["run_local_sast_sca"],
        "skills": ["appsec/mobile_app_owasp_masvs_audit", "custom/advanced_mobile_and_backend_api_audit"],
    },
    "MASVS-RESILIENCE": {
        "category": "Client-Side Security",
        "agents": ["AG-05", "AG-10"],
        "task_types": ["run_local_sast_sca"],
        "skills": ["appsec/mobile_app_owasp_masvs_audit", "custom/advanced_mobile_and_backend_api_audit"],
    },
    "MASVS-PRIVACY": {
        "category": "Client-Side Security",
        "agents": ["AG-10", "AG-06"],
        "task_types": ["run_local_sast_sca"],
        "skills": ["appsec/mobile_app_owasp_masvs_audit", "custom/advanced_mobile_and_backend_api_audit"],
    },
}

_MASVS_ID_OVERRIDES: dict[str, dict[str, Any]] = {
    "masvs_crypto_hardcoded_keys": {
        "task_types": ["audit_secret_scanning", "run_local_sast_sca"],
    },
    "masvs_auth_oauth_pkce_sessions": {
        "task_types": ["audit_sso_configuration", "run_local_sast_sca"],
    },
    "masvs_code_sdk_dependency_cves": {
        "category": "Dependency & Supply Chain Security",
        "agents": ["AG-10", "AG-14"],
        "task_types": ["audit_dependency_vulnerabilities", "audit_supply_chain_cve_mapping"],
        "skills": ["appsec/mobile_app_owasp_masvs_audit", "appsec/devsecops_sbom_and_pipeline_hardening"],
    },
    "masvs_privacy_mobile_sbom_ci_secrets": {
        "category": "Dependency & Supply Chain Security",
        "agents": ["AG-10", "AG-14"],
        "task_types": ["audit_supply_chain_cve_mapping", "audit_secret_scanning"],
        "skills": ["appsec/mobile_app_owasp_masvs_audit", "appsec/devsecops_sbom_and_pipeline_hardening", "appsec/cryptography_pki_and_secrets_mgmt"],
    },
    "masvs_privacy_backend_cloud_exposure": {
        "category": "Network & Infrastructure Security",
        "agents": ["AG-10", "AG-06"],
        "task_types": ["audit_cloud_storage_exposure", "run_local_sast_sca"],
        "skills": ["appsec/mobile_app_owasp_masvs_audit", "infra/cloudflare_cloud_deployment_audit"],
    },
}

_CLOUD_SAST_SPEC_MAP: dict[str, dict[str, Any]] = {
    "cloud_dockerfile_root_and_supply_chain": {
        "category": "Network & Infrastructure Security",
        "mode": "passive",
        "assessment_type": "Local Static",
        "agents": ["AG-10"],
        "phases": ["P05"],
        "task_types": ["audit_container_images", "run_local_sast_sca"],
        "skills": ["infra/redhat_oci_container_and_tls", "custom/advanced_cloud_and_container_hardening_audit"],
        "target_types": ["cloud", "container", "container_image", "docker", "dockerfile", "iac", "source", "local_repo", "cloud_sast"],
        "framework_refs": ["CIS-Docker", "NIST-800-190", "OWASP-Docker-Top10"],
    },
    "cloud_k8s_privileged_pod_capabilities": {
        "category": "Network & Infrastructure Security",
        "mode": "passive",
        "assessment_type": "Local Static",
        "agents": ["AG-10"],
        "phases": ["P05"],
        "task_types": ["run_local_sast_sca", "audit_infra_dependencies"],
        "skills": ["infra/kubernetes_rbac_and_cis_audit", "custom/advanced_cloud_and_container_hardening_audit"],
        "target_types": ["cloud", "kubernetes", "k8s", "iac", "infra_source", "container", "source", "local_repo", "cloud_sast"],
        "framework_refs": ["CIS-Kubernetes", "NSA-CISA-K8s", "OWASP-Kubernetes-Top10"],
    },
    "cloud_terraform_iam_and_public_exposure": {
        "category": "Network & Infrastructure Security",
        "mode": "passive",
        "assessment_type": "Local Static",
        "agents": ["AG-10"],
        "phases": ["P05"],
        "task_types": ["run_local_sast_sca", "audit_infra_dependencies"],
        "skills": ["infra/terraform_iac_security_audit", "redteam/cloud_iam_privilege_path_audit"],
        "target_types": ["cloud", "iac", "terraform", "infra_source", "source", "local_repo", "cloud_sast"],
        "framework_refs": ["CIS-AWS-Benchmark", "NIST-800-53-AC-6", "OWASP-IaC"],
    },
    "supply_chain_sbom_cve_correlation": {
        "category": "Dependency & Supply Chain Security",
        "mode": "passive",
        "assessment_type": "Local Static",
        "agents": ["AG-10", "AG-14"],
        "phases": ["P05", "P09"],
        "task_types": ["audit_supply_chain_cve_mapping", "audit_dependency_vulnerabilities"],
        "skills": ["appsec/devsecops_sbom_and_pipeline_hardening", "infra/tob_supply_chain_risk_auditor"],
        "target_types": ["cloud", "sast", "source", "local_repo", "container", "iac", "supply_chain", "cloud_sast"],
        "framework_refs": ["NTIA-SBOM", "CISA-KEV", "SLSA", "NIST-800-53-SR-3"],
    },
    "supply_chain_deep_secret_and_git_history": {
        "category": "Dependency & Supply Chain Security",
        "mode": "passive",
        "assessment_type": "Local Static",
        "agents": ["AG-10"],
        "phases": ["P05"],
        "task_types": ["audit_secret_scanning", "run_local_sast_sca"],
        "skills": ["appsec/cryptography_pki_and_secrets_mgmt", "custom/static_and_secrets_scan"],
        "target_types": ["cloud", "sast", "source", "local_repo", "container", "iac", "supply_chain", "cloud_sast"],
        "framework_refs": ["OWASP-ASVS-V14", "NIST-800-53-IA-5"],
    },
    "sast_offline_python_injection_and_deser": {
        "category": "Web Application Security",
        "mode": "passive",
        "assessment_type": "Local Static",
        "agents": ["AG-11", "AG-10"],
        "phases": ["P05"],
        "task_types": ["run_local_sast_sca"],
        "skills": ["research/semgrep_sast_rule_intelligence", "custom/find_security_vulnerabilities_in_code", "custom/owasp_code_audit"],
        "target_types": ["sast", "source", "local_repo", "code", "cloud_sast"],
        "framework_refs": ["OWASP-ASVS-V5", "OWASP-Code-Review", "MITRE-CWE-Top25"],
    },
    "sast_offline_js_ts_xss_ssrf_proto": {
        "category": "Client-Side Security",
        "mode": "passive",
        "assessment_type": "Local Static",
        "agents": ["AG-05", "AG-11"],
        "phases": ["P05"],
        "task_types": ["run_local_sast_sca", "analyze_javascript_intelligence"],
        "skills": ["research/semgrep_sast_rule_intelligence", "custom/find_security_vulnerabilities_in_code", "bugbounty/source_code_to_live_correlation"],
        "target_types": ["sast", "source", "local_repo", "code", "cloud_sast"],
        "framework_refs": ["OWASP-ASVS-V5", "OWASP-DOM-XSS", "NIST-800-53-SI-10"],
    },
    "sast_offline_java_kotlin_android_sinks": {
        "category": "Web Application Security",
        "mode": "passive",
        "assessment_type": "Local Static",
        "agents": ["AG-11", "AG-10"],
        "phases": ["P05"],
        "task_types": ["run_local_sast_sca"],
        "skills": ["research/semgrep_sast_rule_intelligence", "appsec/mobile_app_owasp_masvs_audit", "custom/owasp_code_audit"],
        "target_types": ["sast", "source", "local_repo", "code", "cloud_sast"],
        "framework_refs": ["OWASP-ASVS-V5", "OWASP-MASVS-CODE", "NIST-800-53-SI-10"],
    },
    "sast_offline_ai_llm_prompt_and_agent_safety": {
        "category": "Web Application Security",
        "mode": "passive",
        "assessment_type": "Local Static",
        "agents": ["AG-11", "AG-04"],
        "phases": ["P05"],
        "task_types": ["run_local_sast_sca"],
        "skills": ["custom/advanced_ai_llm_app_security_audit", "agentic/redhat_tool_injection_prevention", "research/semgrep_sast_rule_intelligence"],
        "target_types": ["sast", "source", "local_repo", "code", "cloud_sast"],
        "framework_refs": ["OWASP-LLM-Top10", "MITRE-ATLAS", "NIST-AI-RMF"],
    },
    "infra_tls_x509_cipher_and_hsts_posture": {
        "category": "Network & Infrastructure Security",
        "mode": "passive",
        "assessment_type": "Configuration Audit",
        "agents": ["AG-03", "AG-10"],
        "phases": ["P02", "P05"],
        "task_types": ["audit_network_and_tls"],
        "skills": ["infra/ssl_tls_and_network_posture", "appsec/cryptography_pki_and_secrets_mgmt"],
        "target_types": ["cloud", "infra", "infra_source", "cloud_sast"],
        "framework_refs": ["NIST-800-52r2", "OWASP-ASVS-V9", "D3FEND-D3-NTF"],
    },
    "infra_ssh_kex_terrapin_crypto_audit": {
        "category": "Network & Infrastructure Security",
        "mode": "passive",
        "assessment_type": "Configuration Audit",
        "agents": ["AG-03", "AG-10"],
        "phases": ["P05"],
        "task_types": ["audit_ssh_configuration", "audit_network_and_tls"],
        "skills": ["infra/ssl_tls_and_network_posture", "blueteam/linux_and_host_hardening_cis"],
        "target_types": ["cloud", "infra", "infra_source", "container", "iac", "cloud_sast"],
        "framework_refs": ["CIS-Linux-SSH", "NIST-800-53-SC-8", "CVE-2023-48795"],
    },
    "api_schema_conformance_and_contract_fuzz": {
        "category": "API Security",
        "mode": "active",
        "assessment_type": "Active / Controlled",
        "approval_required": True,
        "agents": ["AG-06", "AG-12"],
        "phases": ["P04", "P06"],
        "task_types": ["audit_discovered_api_routes", "run_controlled_live_validation"],
        "skills": ["vapt/owasp_api_top10_vapt", "vulnerabilities/api_security_comprehensive_testing"],
        "target_types": ["cloud", "sast", "source", "local_repo", "openapi", "api_contract", "cloud_sast"],
        "framework_refs": ["OWASP-API-2023", "OpenAPI-3.x", "NIST-800-53-SI-10"],
    },
}


def _mobile_target_types_for_platform(platform: str) -> list[str]:
    p = str(platform or "cross_platform").strip().lower()
    if p == "android":
        return ["mobile", "apk", "aab", "android", "mobile_repo"]
    if p == "ios":
        return ["mobile", "ipa", "ios", "mobile_repo"]
    if p == "flutter":
        return ["mobile", "apk", "ipa", "flutter", "android", "ios", "mobile_repo"]
    if p == "react_native":
        return ["mobile", "apk", "ipa", "react_native", "android", "ios", "mobile_repo"]
    return ["mobile", "apk", "aab", "ipa", "android", "ios", "mobile_repo"]


def _finalize_extended_entry(
    entry: dict[str, Any],
    *,
    catalog_source: str,
    domain: str,
    extended_category: str,
    extra_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    _raw_sk = list(entry.get("skills") or [])
    _fixed_sk: list[str] = []
    for _sk in _raw_sk:
        _mapped = _PHASE48_BROKEN_SKILL_FIXES.get(_sk, _sk)
        if _mapped not in _fixed_sk:
            _fixed_sk.append(_mapped)
    if not _fixed_sk:
        _fixed_sk = list(_PHASE48_CATEGORY_DEFAULT_SKILLS.get(str(entry.get("category") or ""), ["custom/application_security_testing"]))
    entry["skills"] = _fixed_sk

    _cwes, _frefs, _rem = _PHASE48_CATEGORY_FRAMEWORK_MAP.get(
        str(entry.get("category") or ""),
        (["CWE-693"], ["OWASP-ASVS"], "Apply defense-in-depth remediation verified by regression testing."),
    )
    if not entry.get("cwe_ids"):
        entry["cwe_ids"] = list(_cwes)
    if not entry.get("framework_refs"):
        entry["framework_refs"] = list(_frefs)
    if not entry.get("remediation_guidance"):
        entry["remediation_guidance"] = _rem

    entry["domain"] = domain
    entry["extended_category"] = extended_category
    if extra_meta:
        entry.update(extra_meta)

    _ph = (entry.get("task_types") or [""])[0]
    _h_cls = HANDLER_CLASSIFICATION.get(_ph, "PASSIVE_ANALYSIS")
    entry["handler_classification"] = _h_cls
    entry["execution_authority"] = "defensive_handler"
    entry["test_classification"] = _h_cls
    if entry.get("approval_required"):
        entry["policy_tier"] = "routine_approved"
    else:
        entry["policy_tier"] = "passive_readonly"
    entry["evidence_proof_criteria"] = "Reproducible static/tool/protocol output archived with SHA-256 hash & verified output parser."
    entry["outcome_distinction"] = {
        "vulnerable": "Reproducible evidence + AG-15 independent review confirming security boundary failure.",
        "not_vulnerable": "Target artifact/surface inspected within scope and verified defensive control is properly enforced.",
        "inconclusive": "Static/config indicator observed or artifact incomplete; requires further verification.",
        "not_tested": "Methodology not selected, surface not present, out of scope, or awaiting operator approval.",
    }

    _op_cat, _local_cap, _req_native_act = _classify_operational_metadata(entry)
    entry["operational_category"] = _op_cat
    entry["operational_category_label"] = OPERATIONAL_CATEGORIES.get(_op_cat, "Static Analysis")
    entry["local_handler_capability"] = _local_cap
    entry["requires_native_active_execution"] = bool(_req_native_act)
    entry["allow_silent_passive_downgrade"] = True
    entry["restricted_requirements"] = None
    entry["native_execution_spec"] = None

    _apply_normalized_runtime_fields(entry, is_extended=True, catalog_source=catalog_source)
    _team = build_agent_team_for_methodology(entry, max_agents=5)
    entry["agent_team"] = _team
    entry["team_agents"] = list(dict.fromkeys(s["agent_id"] for s in _team)) if _team else []
    return entry


def _build_extended_methodology_catalog() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Normalize and merge all 36 MOBILE_MASVS + 12 CLOUD_AND_SAST methodologies with zero ID collisions."""
    from nexus.mobile_security_intelligence import MOBILE_MASVS_METHODOLOGIES
    from nexus.semgrep_rules_intelligence import CLOUD_AND_SAST_METHODOLOGIES

    seen_ids: set[str] = set(METHODOLOGY_BY_ID.keys())
    mobile_out: list[dict[str, Any]] = []
    cloud_sast_out: list[dict[str, Any]] = []

    for raw in MOBILE_MASVS_METHODOLOGIES:
        mid = str(raw.get("id") or "").strip()
        if not mid or mid in seen_ids:
            raise ValueError(f"Duplicate or empty mobile extended methodology ID: {mid!r}")
        seen_ids.add(mid)
        domain = str(raw.get("domain") or "MASVS-CODE")
        platform = str(raw.get("platform") or "cross_platform")
        defaults = _MASVS_DOMAIN_DEFAULTS.get(domain, _MASVS_DOMAIN_DEFAULTS["MASVS-CODE"])
        ovr = _MASVS_ID_OVERRIDES.get(mid, {})

        is_dynamic = mid in _MOBILE_RUNTIME_DYNAMIC_IDS
        mode = "active" if is_dynamic else "passive"
        approval_req = bool(is_dynamic)
        all_tools = list(dict.fromkeys(str(t) for t in (raw.get("tools") or []) if t))
        req_tools = [t for t in all_tools if t not in _MOBILE_OPTIONAL_TOOL_NAMES]
        if not req_tools:
            req_tools = ["semgrep"]
        opt_tools = [t for t in all_tools if t not in req_tools]
        target_types = _mobile_target_types_for_platform(platform)

        task_types = list(ovr.get("task_types") or defaults["task_types"])
        if is_dynamic and "run_controlled_live_validation" not in task_types:
            task_types = ["run_controlled_live_validation"] + task_types
        elif is_dynamic:
            task_types = ["run_controlled_live_validation"] + [t for t in task_types if t != "run_controlled_live_validation"]

        entry = _m(
            mid,
            str(ovr.get("category") or defaults["category"]),
            str(raw.get("label") or mid),
            (
                f"[{raw.get('masvs_id', domain)} | {platform}] "
                f"{raw.get('label', mid)} — {raw.get('evidence_requirements', '')}"
            ).strip(),
            mode=mode,
            assessment_type="Active / Controlled" if is_dynamic else "Local Static",
            agents=list(ovr.get("agents") or defaults["agents"]),
            phases=["P06", "P08"] if is_dynamic else ["P05"],
            task_types=task_types,
            required_tools=req_tools,
            optional_tools=opt_tools,
            skills=list(ovr.get("skills") or defaults["skills"]),
            dependencies=[],
            scope_requirements="Authorized mobile artifact (.apk/.aab/.ipa) or mobile source repository in ScopeManifest.",
            evidence_requirements=str(raw.get("evidence_requirements") or "Redacted SHA-256 archived mobile audit artifact."),
            approval_required=approval_req,
            requires_config=False,
            supported_targets=target_types,
            implemented=True,
            tested_live=False,
            recommended=not is_dynamic,
        )
        entry["cwe_ids"] = list(raw.get("cwe_ids") or [])
        entry["framework_refs"] = [str(raw.get("masvs_id") or domain)] + [str(r) for r in (raw.get("mastg_refs") or [])]
        entry["remediation_guidance"] = str(raw.get("remediation") or "")
        _finalize_extended_entry(
            entry,
            catalog_source="mobile_masvs",
            domain=domain,
            extended_category="Mobile Application Security (OWASP MASVS)",
            extra_meta={
                "masvs_id": str(raw.get("masvs_id") or ""),
                "mastg_refs": list(raw.get("mastg_refs") or []),
                "platform": platform,
            },
        )
        mobile_out.append(entry)

    for raw in CLOUD_AND_SAST_METHODOLOGIES:
        mid = str(raw.get("id") or "").strip()
        if not mid or mid in seen_ids:
            raise ValueError(f"Duplicate or empty cloud/SAST extended methodology ID: {mid!r}")
        seen_ids.add(mid)
        domain = str(raw.get("domain") or "Offline White-Box SAST")
        spec = _CLOUD_SAST_SPEC_MAP[mid]
        mode = str(spec["mode"])
        approval_req = bool(spec.get("approval_required", False))
        all_tools = list(dict.fromkeys(str(t) for t in (raw.get("tools") or []) if t))
        target_types = list(spec["target_types"])

        entry = _m(
            mid,
            str(spec["category"]),
            str(raw.get("label") or mid),
            (
                f"[{domain} | pack={raw.get('rule_pack', 'generic')}] "
                f"{raw.get('label', mid)} — {raw.get('evidence_requirements', '')}"
            ).strip(),
            mode=mode,
            assessment_type=str(spec["assessment_type"]),
            agents=list(spec["agents"]),
            phases=list(spec["phases"]),
            task_types=list(spec["task_types"]),
            required_tools=all_tools,
            optional_tools=[],
            skills=list(spec["skills"]),
            dependencies=[],
            scope_requirements="Authorized local repository, IaC/container artifact, or scoped service endpoint in ScopeManifest.",
            evidence_requirements=str(raw.get("evidence_requirements") or "Redacted SHA-256 archived SAST/IaC/container scan output."),
            approval_required=approval_req,
            requires_config=False,
            supported_targets=target_types,
            implemented=True,
            tested_live=False,
            recommended=not approval_req,
        )
        entry["cwe_ids"] = list(raw.get("cwe_ids") or [])
        entry["framework_refs"] = list(spec.get("framework_refs") or ["OWASP-ASVS"])
        entry["remediation_guidance"] = str(raw.get("remediation") or "")
        _finalize_extended_entry(
            entry,
            catalog_source="cloud_and_sast",
            domain=domain,
            extended_category="Cloud, Container & SAST Security",
            extra_meta={
                "rule_pack": str(raw.get("rule_pack") or "generic"),
            },
        )
        cloud_sast_out.append(entry)

    return mobile_out, cloud_sast_out


EXTENDED_MOBILE_METHODOLOGY_CATALOG, EXTENDED_CLOUD_SAST_METHODOLOGY_CATALOG = _build_extended_methodology_catalog()
EXTENDED_METHODOLOGY_CATALOG: list[dict[str, Any]] = (
    EXTENDED_MOBILE_METHODOLOGY_CATALOG + EXTENDED_CLOUD_SAST_METHODOLOGY_CATALOG
)
EXTENDED_METHODOLOGY_BY_ID: dict[str, dict[str, Any]] = {m["id"]: m for m in EXTENDED_METHODOLOGY_CATALOG}
EXTENDED_MOBILE_METHODOLOGY_IDS: frozenset[str] = frozenset(m["id"] for m in EXTENDED_MOBILE_METHODOLOGY_CATALOG)
EXTENDED_CLOUD_SAST_METHODOLOGY_IDS: frozenset[str] = frozenset(m["id"] for m in EXTENDED_CLOUD_SAST_METHODOLOGY_CATALOG)
EXTENDED_METHODOLOGY_IDS: frozenset[str] = frozenset(m["id"] for m in EXTENDED_METHODOLOGY_CATALOG)

FULL_METHODOLOGY_CATALOG: list[dict[str, Any]] = METHODOLOGY_CATALOG + EXTENDED_METHODOLOGY_CATALOG
FULL_METHODOLOGY_BY_ID: dict[str, dict[str, Any]] = {**METHODOLOGY_BY_ID, **EXTENDED_METHODOLOGY_BY_ID}
EXTENDED_IMPLEMENTED_IDS: list[str] = [m["id"] for m in EXTENDED_METHODOLOGY_CATALOG if m["implemented"]]
FULL_IMPLEMENTED_IDS: list[str] = [m["id"] for m in FULL_METHODOLOGY_CATALOG if m["implemented"]]
FULL_PASSIVE_IDS: list[str] = [m["id"] for m in FULL_METHODOLOGY_CATALOG if m["execution_mode"] == "passive" and m["implemented"]]
FULL_ACTIVE_IDS: list[str] = [m["id"] for m in FULL_METHODOLOGY_CATALOG if m["execution_mode"] == "active" and m["implemented"]]
FULL_ALL_IDS: list[str] = [m["id"] for m in FULL_METHODOLOGY_CATALOG]


_MOBILE_MARKER_FILES: frozenset[str] = frozenset({
    "AndroidManifest.xml", "Info.plist", "pubspec.yaml", "Podfile", "build.gradle", "build.gradle.kts",
})
_CONTAINER_MARKER_FILES: frozenset[str] = frozenset({
    "Dockerfile", "Containerfile", "docker-compose.yml", "docker-compose.yaml",
})
_IAC_MARKER_FILES: frozenset[str] = frozenset({
    "Chart.yaml", "deployment.yaml", "kustomization.yaml",
})


def _extract_surface_tokens(raw_surface: Any) -> set[str]:
    tokens: set[str] = set()
    if raw_surface is None:
        return tokens
    if isinstance(raw_surface, dict):
        for k, v in raw_surface.items():
            kl = str(k).strip().lower()
            if kl == "tokens" and isinstance(v, (list, tuple, set, frozenset)):
                tokens.update(str(x).strip().lower() for x in v if str(x).strip())
            elif v is True and kl:
                tokens.add(kl.replace("has_", ""))
            elif isinstance(v, str) and v.strip():
                tokens.update(p for p in re.split(r"[\s,;|+]+", v.strip().lower()) if p)
            elif isinstance(v, (list, tuple, set, frozenset)):
                for item in v:
                    tokens.update(_extract_surface_tokens(item))
        return tokens
    if isinstance(raw_surface, (list, tuple, set, frozenset)):
        for item in raw_surface:
            tokens.update(_extract_surface_tokens(item))
        return tokens
    for part in re.split(r"[\s,;|+]+", str(raw_surface).strip().lower()):
        if part:
            tokens.add(part)
    return tokens


def detect_target_surfaces(
    target: str = "",
    *,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    manifest: Any | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Detect target surface capabilities (mobile/apk/ipa, cloud/sast/source/iac/container, remote_web/api)
    from explicit `surface`, `target` path/URI, `manifest`, and `config` without polluting pure web runs.
    """
    tokens = _extract_surface_tokens(surface)

    # Normalize aliases inside explicit surface tokens
    if "masvs" in tokens or "mastg" in tokens or "mobile_app" in tokens:
        tokens.add("mobile")
    if "apk" in tokens or "aab" in tokens:
        tokens.update({"mobile", "android"})
    if "ipa" in tokens:
        tokens.update({"mobile", "ios"})
    if "flutter" in tokens or "react_native" in tokens:
        tokens.add("mobile")
    if "k8s" in tokens or "kubernetes" in tokens:
        tokens.update({"cloud", "iac", "kubernetes", "k8s"})
    if "terraform" in tokens:
        tokens.update({"cloud", "iac", "terraform"})
    if "docker" in tokens or "dockerfile" in tokens or "container_image" in tokens:
        tokens.update({"cloud", "container", "container_image"})
    if "infra_source" in tokens or "infra" in tokens:
        tokens.update({"cloud", "iac", "infra_source"})
    if "source" in tokens or "local_repo" in tokens or "repo" in tokens or "code" in tokens:
        tokens.update({"sast", "source", "local_repo"})
    if "cloud_sast" in tokens:
        tokens.update({"cloud", "sast", "source", "iac", "container"})

    tgt_candidates: list[str] = []
    if target:
        tgt_candidates.append(str(target).strip())

    if manifest is not None:
        if isinstance(manifest, dict):
            for k in ("seed_url", "target", "target_path", "primary_domain"):
                val = str(manifest.get(k) or "").strip()
                if val and not val.startswith(("http://", "https://")) and k == "primary_domain":
                    pass
                elif val:
                    tgt_candidates.append(val)
            for k in ("surface", "target_type", "target_types", "surfaces", "platform"):
                if manifest.get(k):
                    tokens.update(_extract_surface_tokens(manifest.get(k)))
        else:
            for attr in ("seed_url", "target_path"):
                val = str(getattr(manifest, attr, "") or "").strip()
                if val:
                    tgt_candidates.append(val)
            for attr in ("surface", "target_type", "target_types", "surfaces", "platform"):
                val = getattr(manifest, attr, None)
                if val:
                    tokens.update(_extract_surface_tokens(val))

    ext_cfg = (config or {}).get("external_inputs") or {}
    if isinstance(ext_cfg, dict):
        if str(ext_cfg.get("local_source_dir") or "").strip():
            src_d = str(ext_cfg.get("local_source_dir") or "").strip()
            tgt_candidates.append(src_d)
            tokens.update({"sast", "source", "local_repo"})
        if str(ext_cfg.get("container_image") or "").strip():
            tokens.update({"cloud", "container", "container_image"})
        if str(ext_cfg.get("infra_source_dir") or "").strip():
            tokens.update({"cloud", "iac", "infra_source"})
        if str(ext_cfg.get("mobile_artifact") or ext_cfg.get("apk_path") or ext_cfg.get("ipa_path") or "").strip():
            tgt_candidates.append(str(ext_cfg.get("mobile_artifact") or ext_cfg.get("apk_path") or ext_cfg.get("ipa_path") or "").strip())

    for cand in tgt_candidates:
        low = cand.lower()
        if low.startswith(("http://", "https://")):
            tokens.update({"remote_web", "api"})
            if low.endswith((".apk", ".aab")):
                tokens.update({"mobile", "apk", "android"})
            elif low.endswith(".ipa"):
                tokens.update({"mobile", "ipa", "ios"})
            continue
        if low.startswith(("s3://", "gs://", "arn:")):
            tokens.update({"cloud", "iac"})
            continue
        if low.endswith((".apk", ".aab", ".xapk", ".dex")):
            tokens.update({"mobile", "apk", "android"})
            continue
        if low.endswith(".ipa"):
            tokens.update({"mobile", "ipa", "ios"})
            continue
        if low.endswith((".tar", ".tar.gz", ".tgz", ".oci")) or os.path.basename(cand) in ("Dockerfile", "Containerfile"):
            tokens.update({"cloud", "container", "container_image"})
            continue
        if low.endswith((".tf", ".tfvars")):
            tokens.update({"cloud", "iac", "terraform", "infra_source", "sast", "source"})
            continue

        try:
            p = Path(cand).expanduser()
            if p.is_dir():
                tokens.update({"sast", "source", "local_repo"})
                try:
                    names = []
                    for idx_f, entry_p in enumerate(p.iterdir()):
                        names.append(entry_p.name)
                        if idx_f >= 80:
                            break
                    name_set = set(names)
                    if name_set & _MOBILE_MARKER_FILES or any(n.endswith((".apk", ".aab", ".ipa")) for n in names):
                        tokens.add("mobile")
                        if "AndroidManifest.xml" in name_set or "build.gradle" in name_set or "build.gradle.kts" in name_set or any(n.endswith((".apk", ".aab")) for n in names):
                            tokens.update({"apk", "android"})
                        if "Info.plist" in name_set or "Podfile" in name_set or any(n.endswith(".ipa") for n in names):
                            tokens.update({"ipa", "ios"})
                    if "android" in name_set and "ios" in name_set:
                        tokens.update({"mobile", "apk", "ipa", "android", "ios"})
                    if name_set & _CONTAINER_MARKER_FILES:
                        tokens.update({"cloud", "container", "container_image"})
                    if name_set & _IAC_MARKER_FILES or any(n.endswith((".tf", ".tfvars")) for n in names) or bool({"terraform", "k8s", "kubernetes", "helm"} & name_set):
                        tokens.update({"cloud", "iac", "infra_source"})
                except OSError:
                    pass
            elif p.is_file():
                tokens.update({"sast", "source"})
        except Exception:
            pass

    has_android = bool(tokens & {"apk", "aab", "android", "flutter", "react_native"})
    has_ios = bool(tokens & {"ipa", "ios", "flutter", "react_native"})
    has_mobile = bool(tokens & SURFACE_TAGS_MOBILE)
    if has_mobile and not has_android and not has_ios:
        # Generic "mobile" surface covers both Android and iOS MASVS checks
        tokens.update(_MOBILE_SURFACE_TOKENS_ALL)
        has_android = True
        has_ios = True

    has_container = bool(tokens & {"container", "container_image", "docker", "dockerfile"})
    has_iac = bool(tokens & {"iac", "terraform", "kubernetes", "k8s", "infra_source"})
    has_cloud = bool(tokens & {"cloud", "infra", "cloud_sast"} or has_container or has_iac)
    has_sast = bool(tokens & {"sast", "source", "local_repo", "code", "cloud_sast"})
    has_cloud_sast = bool(tokens & SURFACE_TAGS_CLOUD_SAST)
    has_web = bool(tokens & {"remote_web", "web", "api", "http", "https"})

    if has_mobile and not has_cloud_sast and not has_web:
        primary = "mobile"
    elif has_cloud_sast and not has_web and not has_mobile:
        primary = "cloud" if has_cloud and not has_sast else ("sast" if has_sast else "cloud")
    elif has_mobile and has_cloud_sast:
        primary = "mobile+cloud_sast"
    elif has_web:
        primary = "remote_web"
    elif has_mobile:
        primary = "mobile"
    elif has_cloud_sast:
        primary = "cloud_sast"
    else:
        primary = "unconfigured"

    return {
        "tokens": sorted(tokens),
        "has_mobile": has_mobile,
        "has_android": has_android,
        "has_ios": has_ios,
        "has_cloud_sast": has_cloud_sast,
        "has_cloud": has_cloud,
        "has_sast": has_sast,
        "has_container": has_container,
        "has_iac": has_iac,
        "has_web": has_web,
        "extended_surface_active": bool(has_mobile or has_cloud_sast),
        "primary_surface": primary,
    }


def filter_methodologies_by_surface(
    catalog: list[dict[str, Any]],
    *,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
    include_extended: bool | None = None,
    include_core: bool = True,
    manifest: Any | None = None,
    config: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """
    Filter a methodology catalog cleanly by target surface and `include_extended` policy:
      - Core 180 methodologies are preserved whenever `include_core=True`.
      - Extended 48 methodologies are EXCLUDED when `include_extended is False`.
      - When `include_extended is True` with no explicit narrow `surface`/`target`, ALL 48 extended are included.
      - When `surface` or `target` identifies mobile/apk/ipa or cloud/sast/source/iac/container,
        matching extended methodologies are included without polluting unrelated web runs.
    """
    surfaces = detect_target_surfaces(target=target, surface=surface, manifest=manifest, config=config)
    tok_set = set(surfaces["tokens"])
    explicit_all = bool(tok_set & {"all", "full", "*"})
    has_narrow_surface = bool(surface is not None or (include_extended is None and target and surfaces["extended_surface_active"]))

    out: list[dict[str, Any]] = []
    for m in catalog:
        is_ext = bool(m.get("is_extended") or m.get("id") in EXTENDED_METHODOLOGY_IDS)
        if not is_ext:
            if include_core:
                out.append(m)
            continue

        if include_extended is False:
            continue

        if include_extended is True and not has_narrow_surface:
            out.append(m)
            continue

        if explicit_all:
            out.append(m)
            continue

        if not surfaces["extended_surface_active"]:
            if include_extended is True and not surface:
                out.append(m)
            continue

        m_targets = {str(t).strip().lower() for t in (m.get("target_types") or m.get("supported_targets") or []) if str(t).strip()}
        if tok_set & m_targets:
            if m.get("catalog_source") == "mobile_masvs":
                if surfaces["has_android"] and not surfaces["has_ios"] and "android" not in m_targets:
                    continue
                if surfaces["has_ios"] and not surfaces["has_android"] and "ios" not in m_targets:
                    continue
            out.append(m)

    return out


def get_extended_methodology_catalog(
    *,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
    manifest: Any | None = None,
    config: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Return normalized copies of the 48 extended methodologies (36 MASVS + 12 Cloud/SAST), optionally surface-filtered."""
    if surface is None and not target and manifest is None and config is None:
        return [dict(m) for m in EXTENDED_METHODOLOGY_CATALOG]
    return [
        dict(m)
        for m in filter_methodologies_by_surface(
            EXTENDED_METHODOLOGY_CATALOG,
            surface=surface,
            target=target,
            include_extended=True if (surface is None and not target) else None,
            include_core=False,
            manifest=manifest,
            config=config,
        )
    ]


def get_full_runtime_methodology_catalog(
    *,
    include_extended: bool = True,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
    manifest: Any | None = None,
    config: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """
    Return the full runtime methodology catalog (180 core + 48 extended = 228 when `include_extended=True`).
    Core `METHODOLOGY_CATALOG` (180) remains strictly untouched for core-180 invariants.
    """
    if not include_extended:
        return [dict(m) for m in METHODOLOGY_CATALOG]
    if surface is None and not target and manifest is None and config is None:
        return [dict(m) for m in FULL_METHODOLOGY_CATALOG]
    return [
        dict(m)
        for m in filter_methodologies_by_surface(
            FULL_METHODOLOGY_CATALOG,
            surface=surface,
            target=target,
            include_extended=True,
            include_core=True,
            manifest=manifest,
            config=config,
        )
    ]


def get_runtime_methodology_by_id(methodology_id: str, *, include_extended: bool = True) -> dict[str, Any] | None:
    """Resolve a methodology entry from core (180) or full runtime catalog (228)."""
    mid = str(methodology_id or "").strip()
    if include_extended:
        return FULL_METHODOLOGY_BY_ID.get(mid)
    return METHODOLOGY_BY_ID.get(mid)


def get_methodology_catalog_counts(
    *,
    include_extended: bool = True,
    surface: str | list[str] | set[str] | tuple[str, ...] | dict[str, Any] | None = None,
    target: str = "",
) -> dict[str, int]:
    """Return authoritative methodology counts across core (180), extended (48), and full runtime (228)."""
    active_cat = get_full_runtime_methodology_catalog(
        include_extended=include_extended,
        surface=surface,
        target=target,
    )
    return {
        "core": len(METHODOLOGY_CATALOG),
        "extended": len(EXTENDED_METHODOLOGY_CATALOG),
        "mobile_masvs": len(EXTENDED_MOBILE_METHODOLOGY_CATALOG),
        "cloud_and_sast": len(EXTENDED_CLOUD_SAST_METHODOLOGY_CATALOG),
        "full_runtime": len(FULL_METHODOLOGY_CATALOG),
        "active_runtime": len(active_cat),
        "implemented_core": len(IMPLEMENTED_IDS),
        "implemented_extended": len(EXTENDED_IMPLEMENTED_IDS),
        "implemented_full": len(FULL_IMPLEMENTED_IDS),
        "reference_only": 24,
    }


