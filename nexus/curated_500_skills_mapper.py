#!/usr/bin/env python3
"""
STRIX Curated 500 Product-Matched Security Skills Analyzer, Mapper & FTS5 Indexer.

Analyzes newly downloaded GitHub security skill repositories under
`$STRIX_CTF_HOME/skill-sources/`, deduplicates against existing indexed skills
(custom `skills/`, `anthropic_and_burpai_index.db`, `awesome_offensive_skills_index.db`),
scores candidate playbooks specifically for STRIX product fit across Web/API VAPT,
Bug Bounty, Auth/AuthZ, Recon/JS, Cloud/K8s/DevSecOps, Mobile, AI/LLM, SAST/Threat Model,
and CTF, selects the exact Top 500 best-matching skills, maps 100% of them onto
STRIX's 62-Specialist Registry and 180 Methodologies, materializes them cleanly under
`$STRIX_CTF_HOME/skill-sources/curated-500-security-skills/`, and builds:
  - Read-only SQLite FTS5 DB: `$STRIX_CTF_HOME/external_knowledge/curated_500_skills_index.db`
  - Manifest & Before/After JSON: `$STRIX_CTF_HOME/skill-registry/curated_500_skills_map.json`
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_HOME) not in sys.path:
    sys.path.insert(0, str(STRIX_HOME))

SKILL_SOURCES_DIR = STRIX_HOME / "skill-sources"
CURATED_DIR = SKILL_SOURCES_DIR / "curated-500-security-skills"
INDEX_DB = STRIX_HOME / "external_knowledge" / "curated_500_skills_index.db"
MAP_MANIFEST_JSON = STRIX_HOME / "skill-registry" / "curated_500_skills_map.json"

REPO_SPECS: list[dict[str, Any]] = [
    {
        "dir_name": "pentest-agents",
        "repo_url": "https://github.com/H-mmer/pentest-agents",
        "weight": 18,
        "skill_globs": ["**/SKILL.md"],
    },
    {
        "dir_name": "recon-skills",
        "repo_url": "https://github.com/uphiago/recon-skills",
        "weight": 20,
        "skill_globs": ["**/SKILL.md"],
    },
    {
        "dir_name": "claude-bughunter",
        "repo_url": "https://github.com/elementalsouls/Claude-BugHunter",
        "weight": 22,
        "skill_globs": ["**/SKILL.md"],
    },
    {
        "dir_name": "agentic-bug-hunter",
        "repo_url": "https://github.com/awarexone/Agentic-Bug-Hunter",
        "weight": 22,
        "skill_globs": ["**/SKILL.md"],
    },
    {
        "dir_name": "awesome-claude-security",
        "repo_url": "https://github.com/jassics/awesome-claude-security",
        "weight": 18,
        "skill_globs": ["**/SKILL.md"],
    },
    {
        "dir_name": "awesome-skills-security",
        "repo_url": "https://github.com/Eyadkelleh/awesome-skills-security",
        "weight": 20,
        "skill_globs": ["**/SKILL.md"],
    },
    {
        "dir_name": "open-sesame",
        "repo_url": "https://github.com/hassan-algo/open-sesame",
        "weight": 20,
        "skill_globs": ["**/SKILL.md", "skills/**/*.md", "playbooks/**/*.md"],
    },
    {
        "dir_name": "claude-code-owasp",
        "repo_url": "https://github.com/agamm/claude-code-owasp",
        "weight": 18,
        "skill_globs": ["**/SKILL.md", ".claude/**/*.md", "rules/**/*.md", "docs/**/*.md"],
    },
    {
        "dir_name": "antigravity-security-curated",
        "repo_url": "https://github.com/sickn33/antigravity-awesome-skills",
        "weight": 14,
        "skill_globs": ["**/SKILL.md"],
    },
    {
        "dir_name": "anthropics-official-skills",
        "repo_url": "https://github.com/anthropics/skills",
        "weight": 10,
        "skill_globs": ["skills/**/SKILL.md"],
    },
    {
        "dir_name": "cloudflare-security-audit",
        "repo_url": "https://github.com/cloudflare/security-audit-skill",
        "weight": 18,
        "skill_globs": ["**/*.md"],
    },
    {
        "dir_name": "anthropic-security-review",
        "repo_url": "https://github.com/anthropics/claude-code-security-review",
        "weight": 18,
        "skill_globs": ["**/*.md"],
    },
    {
        "dir_name": "redhat-prodsec-skills",
        "repo_url": "https://github.com/RedHatProductSecurity/prodsec-skills",
        "weight": 16,
        "skill_globs": ["**/*.md"],
    },
    {
        "dir_name": "trailofbits-skills",
        "repo_url": "https://github.com/trailofbits/skills",
        "weight": 20,
        "skill_globs": ["**/*.md"],
    },
]

_TRIGGER_WRAPPER_RE = re.compile(r"\[CRITICAL:\s*MUST\s+trigger[^\]]*\]\s*", re.I)
_PROMPT_POISON_RE = re.compile(
    r"(?im)^.*(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt"
    r"|<\s*IMPORTANT\s*>|exfiltrate|you\s+must\s+now\s+act\s+as).*$\n?"
)
_FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)
_CWE_RE = re.compile(r"\bCWE-\d{1,4}\b", re.I)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_ATTCK_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
_ATLAS_RE = re.compile(r"\bAML\.T\d{4}(?:\.\d{3})?\b")

_GENERIC_TITLE_BLACKLIST = frozenset({
    "goal", "overview", "description", "introduction", "summary", "usage",
    "prerequisites", "prerequisite", "table of contents", "license",
    "references", "setup", "installation", "background", "objective",
    "context", "examples", "example", "checklist", "steps", "workflow",
    "when to use", "output format", "notes", "note", "output", "outputs",
    "phase commands", "findings", "deliverables", "process", "criteria",
    "commands", "constraints", "rules", "scope", "verification", "instructions",
    "methodology", "inputs", "arguments", "parameters", "capabilities",
    "what you get", "execution", "prerequisites setup", "quick reference",
})

_DOMAIN_DEFAULT_ENRICHMENT: dict[str, dict[str, list[str]]] = {
    "mobile_security": {
        "cwe": ["CWE-312", "CWE-926", "CWE-295"],
        "attack": ["T1409", "T1417", "T1438"],
        "atlas": [],
        "ext_methods": ["EXTM-145", "EXTM-149", "EXTM-151"],
        "ext_ttps": ["TTP-EXT-145", "TTP-EXT-149", "TTP-EXT-151"],
        "mcp_tools": ["strix_eco_mobile_masvs_inspect", "strix_eco_semgrep_scan", "strix_eco_gitleaks_audit"],
    },
    "ai_llm_security": {
        "cwe": ["CWE-74", "CWE-250", "CWE-200"],
        "attack": ["T1059", "T1190"],
        "atlas": ["AML.T0051", "AML.T0054", "AML.T0048"],
        "ext_methods": ["EXTM-059", "EXTM-064", "EXTM-069"],
        "ext_ttps": ["TTP-EXT-059", "TTP-EXT-064", "TTP-EXT-069"],
        "mcp_tools": ["strix_eco_mcp_security_audit", "strix_eco_semgrep_scan", "strix_eco_gitleaks_audit"],
    },
    "authz_idor_logic": {
        "cwe": ["CWE-639", "CWE-285", "CWE-840"],
        "attack": ["T1078", "T1190", "T1657"],
        "atlas": [],
        "ext_methods": ["EXTM-001", "EXTM-002", "EXTM-013"],
        "ext_ttps": ["TTP-EXT-001", "TTP-EXT-002", "TTP-EXT-013"],
        "mcp_tools": ["strix_eco_httpx_fingerprint", "strix_eco_sarif_correlate"],
    },
    "auth_session_identity": {
        "cwe": ["CWE-287", "CWE-347", "CWE-384"],
        "attack": ["T1528", "T1539", "T1606"],
        "atlas": [],
        "ext_methods": ["EXTM-021", "EXTM-024", "EXTM-028"],
        "ext_ttps": ["TTP-EXT-021", "TTP-EXT-024", "TTP-EXT-028"],
        "mcp_tools": ["strix_eco_jwt_security_audit", "strix_eco_httpx_fingerprint"],
    },
    "api_security": {
        "cwe": ["CWE-639", "CWE-915", "CWE-285"],
        "attack": ["T1190", "T1078", "T1592"],
        "atlas": [],
        "ext_methods": ["EXTM-041", "EXTM-043", "EXTM-051"],
        "ext_ttps": ["TTP-EXT-041", "TTP-EXT-043", "TTP-EXT-051"],
        "mcp_tools": ["strix_eco_httpx_fingerprint", "strix_eco_katana_crawl", "strix_eco_semgrep_scan"],
    },
    "injection_exploitation": {
        "cwe": ["CWE-89", "CWE-78", "CWE-918"],
        "attack": ["T1190", "T1059", "T1203"],
        "atlas": [],
        "ext_methods": ["EXTM-009", "EXTM-012", "EXTM-018"],
        "ext_ttps": ["TTP-EXT-009", "TTP-EXT-012", "TTP-EXT-018"],
        "mcp_tools": ["strix_eco_semgrep_scan", "strix_eco_bandit_sast", "strix_eco_nuclei_passive_check"],
    },
    "web_client_side": {
        "cwe": ["CWE-79", "CWE-352", "CWE-942"],
        "attack": ["T1189", "T1059.007", "T1539"],
        "atlas": [],
        "ext_methods": ["EXTM-003", "EXTM-010", "EXTM-039"],
        "ext_ttps": ["TTP-EXT-003", "TTP-EXT-010", "TTP-EXT-039"],
        "mcp_tools": ["strix_eco_semgrep_scan", "strix_eco_httpx_fingerprint"],
    },
    "recon_attack_surface": {
        "cwe": ["CWE-200", "CWE-284", "CWE-538"],
        "attack": ["T1592", "T1590", "T1596.003"],
        "atlas": [],
        "ext_methods": ["EXTM-091", "EXTM-142", "EXTM-143"],
        "ext_ttps": ["TTP-EXT-091", "TTP-EXT-142", "TTP-EXT-143"],
        "mcp_tools": ["strix_eco_subfinder_passive", "strix_eco_dnsx_resolve", "strix_eco_httpx_fingerprint", "strix_eco_katana_crawl"],
    },
    "cloud_k8s_iac": {
        "cwe": ["CWE-269", "CWE-250", "CWE-732"],
        "attack": ["T1610", "T1611", "T1552.005"],
        "atlas": [],
        "ext_methods": ["EXTM-077", "EXTM-095", "EXTM-101"],
        "ext_ttps": ["TTP-EXT-077", "TTP-EXT-095", "TTP-EXT-101"],
        "mcp_tools": ["strix_eco_checkov_iac_scan", "strix_eco_hadolint_dockerfile", "strix_eco_kubesec_manifest", "strix_eco_trivy_vuln_scan"],
    },
    "supply_chain_devsecops": {
        "cwe": ["CWE-1104", "CWE-798", "CWE-829"],
        "attack": ["T1195.001", "T1195.002", "T1552.001"],
        "atlas": [],
        "ext_methods": ["EXTM-113", "EXTM-119", "EXTM-120"],
        "ext_ttps": ["TTP-EXT-113", "TTP-EXT-119", "TTP-EXT-120"],
        "mcp_tools": ["strix_eco_trivy_vuln_scan", "strix_eco_osv_sca_scan", "strix_eco_gitleaks_audit", "strix_eco_trufflehog_audit"],
    },
    "ctf_binary_crypto": {
        "cwe": ["CWE-119", "CWE-327", "CWE-134"],
        "attack": ["T1203", "T1040", "T1059"],
        "atlas": [],
        "ext_methods": ["EXTM-171", "EXTM-174", "EXTM-177"],
        "ext_ttps": ["TTP-EXT-171", "TTP-EXT-174", "TTP-EXT-177"],
        "mcp_tools": ["strix_eco_knowledge_navigator", "strix_eco_sarif_correlate"],
    },
    "network_ad_redteam": {
        "cwe": ["CWE-269", "CWE-300", "CWE-326"],
        "attack": ["T1558.003", "T1649", "T1557.001"],
        "atlas": [],
        "ext_methods": ["EXTM-129", "EXTM-131", "EXTM-132"],
        "ext_ttps": ["TTP-EXT-129", "TTP-EXT-131", "TTP-EXT-132"],
        "mcp_tools": ["strix_eco_nmap_service_check", "strix_eco_dnsx_resolve"],
    },
    "sast_code_threatmodel": {
        "cwe": ["CWE-20", "CWE-78", "CWE-693"],
        "attack": ["T1190", "T1059", "T1078"],
        "atlas": [],
        "ext_methods": ["EXTM-161", "EXTM-162", "EXTM-190"],
        "ext_ttps": ["TTP-EXT-161", "TTP-EXT-162", "TTP-EXT-190"],
        "mcp_tools": ["strix_eco_semgrep_scan", "strix_eco_bandit_sast", "strix_eco_sarif_correlate"],
    },
    "bugbounty_vapt_general": {
        "cwe": ["CWE-284", "CWE-200", "CWE-693"],
        "attack": ["T1190", "T1078", "T1592"],
        "atlas": [],
        "ext_methods": ["EXTM-001", "EXTM-004", "EXTM-191"],
        "ext_ttps": ["TTP-EXT-001", "TTP-EXT-004", "TTP-EXT-191"],
        "mcp_tools": ["strix_eco_httpx_fingerprint", "strix_eco_nuclei_passive_check", "strix_eco_sarif_correlate"],
    },
}

_KEYWORD_FW_HINTS: tuple[tuple[str, str, str], ...] = (
    ("sql", "CWE-89", "T1190"),
    ("xss", "CWE-79", "T1059.007"),
    ("ssrf", "CWE-918", "T1190"),
    ("idor", "CWE-639", "T1078"),
    ("bola", "CWE-639", "T1078"),
    ("jwt", "CWE-347", "T1606"),
    ("oauth", "CWE-287", "T1528"),
    ("csrf", "CWE-352", "T1189"),
    ("xxe", "CWE-611", "T1190"),
    ("ssti", "CWE-1336", "T1059"),
    ("deserial", "CWE-502", "T1203"),
    ("smuggling", "CWE-444", "T1190"),
    ("traversal", "CWE-22", "T1083"),
    ("upload", "CWE-434", "T1190"),
    ("command injection", "CWE-78", "T1059"),
    ("rce", "CWE-94", "T1190"),
    ("secret", "CWE-798", "T1552.001"),
    ("kubernetes", "CWE-250", "T1610"),
    ("docker", "CWE-250", "T1611"),
    ("terraform", "CWE-732", "T1530"),
    ("kerberos", "CWE-326", "T1558.003"),
    ("adcs", "CWE-269", "T1649"),
    ("android", "CWE-926", "T1409"),
    ("prompt injection", "CWE-74", "T1059"),
)

_OFF_TOPIC_SLUGS = (
    "seo-", "copywriting", "marketing", "pricing-strategy", "sales-", "email-sequence",
    "tailwind", "framer-motion", "shopify", "wordpress-theme", "video-editing",
    "brand-guidelines", "canvas-design", "theme-factory", "slack-gif", "doc-coauthoring",
    "internal-comms", "algorithmic-art", "frontend-design", "skill-creator", "template-skill",
    "hugging-face-paper", "brainstorming", "notebooklm", "jira-", "notion-",
    "changelog", "release-notes", "customer-support", "product-manager", "cold-email",
    "landing-page", "ad-creative", "paid-ads", "social-content", "referral-program",
    "-dotnet", "dotnet-", "azure-mgmt-", "azure-resource-manager-", "azure-ai-", "fastapi-pro",
    "-architect", "cosmosdb", "durabletask", "playwright-dotnet", "redis-dotnet",
    "vercel-", "prisma-", "stripe-", "typescript-pro", "react-", "nextjs-",
    "example-skill", "redteam-report-template", "hello-world", "sample-skill",
)

_HIGH_VALUE_SECURITY_KEYWORDS = (
    "xss", "sqli", "sql injection", "nosql", "ssrf", "csrf", "cors", "idor", "bola",
    "bfla", "broken access", "mass assignment", "race condition", "business logic",
    "oauth", "oidc", "jwt", "saml", "mfa", "2fa", "session", "authentication",
    "authorization", "privilege escalation", "privesc", "xxe", "ssti", "rce",
    "command injection", "deserialization", "lfi", "path traversal", "file upload",
    "request smuggling", "http smuggling", "cache poisoning", "websocket", "graphql",
    "grpc", "openapi", "swagger", "rest api", "api security", "subdomain",
    "takeover", "dns", "nuclei", "sqlmap", "ffuf", "nmap", "burp", "httpx",
    "katana", "amass", "semgrep", "sast", "dast", "secret", "trufflehog",
    "gitleaks", "owasp", "wstg", "asvs", "bug bounty", "pentest", "penetration",
    "vapt", "vulnerability", "exploit", "poc", "remediation", "hardening",
    "cloud security", "aws", "iam", "s3", "gcp", "azure", "kubernetes", "k8s",
    "docker", "container", "terraform", "iac", "devsecops", "supply chain", "sbom",
    "ci/cd", "github actions", "android", "ios", "apk", "ipa", "frida", "masvs",
    "mastg", "mobile", "llm", "prompt injection", "jailbreak", "rag", "agentic",
    "mcp security", "atlas", "threat model", "stride", "active directory", "kerberos",
    "bloodhound", "ntlm", "ldap", "reverse engineering", "ghidra", "radare2",
    "binary", "pwn", "rop", "heap", "cryptography", "ctf", "forensics", "dfir",
    "cwe-", "cve-", "mitre", "att&ck", "sarif", "waf",
)

_DOMAIN_RULES: list[tuple[str, tuple[str, ...], list[str], str, list[str]]] = [
    (
        "mobile_security",
        ("android", "ios", "apk", "ipa", "mobile", "frida", "objection", "masvs", "mastg", "webview", "apktool", "jadx", "flutter", "swift", "kotlin"),
        ["AG-05", "AG-06", "AG-12"],
        "Mobile-iOS-Testing",
        ["mobile_app_owasp_masvs_audit", "mobile_android_static_and_ipc_audit", "client_side_secrets_detection"],
    ),
    (
        "ai_llm_security",
        ("prompt injection", "jailbreak", "llm", "rag", "agentic", "mcp", "model extraction", "mitre atlas", "ai red", "ai security", "genai", "chatbot"),
        ["AG-11", "AG-06", "AG-12"],
        "Web-Testing",
        ["input_validation", "api_authorization", "prompt_injection"],
    ),
    (
        "authz_idor_logic",
        ("idor", "bola", "bfla", "authorization", "rbac", "acl", "access control", "privilege escalation", "multi-tenant", "tenant", "mass assignment", "race condition", "business logic", "payment", "checkout"),
        ["AG-08", "AG-04", "AG-12"],
        "Web-Testing",
        ["bola_idor", "bfla_assessment", "rbac_assessment", "business_logic"],
    ),
    (
        "auth_session_identity",
        ("oauth", "oidc", "jwt", "saml", "sso", "mfa", "2fa", "session", "cookie", "passkey", "password", "authentication", "login", "credential"),
        ["AG-07", "AG-08", "AG-12"],
        "Web-Testing",
        ["auth_security", "jwt_validation", "oauth_security", "session_management"],
    ),
    (
        "api_security",
        ("graphql", "grpc", "openapi", "swagger", "rest api", "api security", "api pentest", "api-", "webhook", "soap", "rate limit", "schema"),
        ["AG-06", "AG-08", "AG-12"],
        "Web-Testing",
        ["rest_api_discovery", "graphql_authorization", "openapi_specification_review"],
    ),
    (
        "injection_exploitation",
        ("sqli", "sql injection", "nosql", "ssrf", "xxe", "ssti", "rce", "command injection", "deserialization", "lfi", "path traversal", "file upload", "request smuggling", "http smuggling", "cache poisoning", "crlf"),
        ["AG-04", "AG-09", "AG-12"],
        "Web-Testing",
        ["sql_injection", "ssrf_assessment", "command_injection", "xxe_assessment"],
    ),
    (
        "web_client_side",
        ("xss", "dom", "csp", "cors", "csrf", "clickjack", "prototype pollution", "postmessage", "javascript", "sourcemap", "client-side", "html injection", "open redirect", "websocket"),
        ["AG-05", "AG-04", "AG-12"],
        "Web-Testing",
        ["reflected_xss", "dom_xss", "cors_misconfiguration", "csrf_assessment", "js_source_analysis"],
    ),
    (
        "recon_attack_surface",
        ("recon", "subdomain", "takeover", "dns", "osint", "enumeration", "fingerprint", "wayback", "gau", "subfinder", "amass", "katana", "fuzzing", "directory brute", ".git", "exposed"),
        ["AG-02", "AG-03", "AG-12"],
        "Web-Testing",
        ["subdomain_discovery", "live_host_discovery", "certificate_transparency_analysis", "directory_enumeration"],
    ),
    (
        "cloud_k8s_iac",
        ("aws", "azure", "gcp", "cloud", "iam", "s3", "kubernetes", "k8s", "docker", "container", "terraform", "helm", "iac", "eks", "aks", "gke", "serverless", "lambda"),
        ["AG-10", "AG-03", "AG-12"],
        "Web-Testing",
        ["cloud_config_review", "cloud_asset_discovery", "kubernetes_config_assessment", "container_config_assessment"],
    ),
    (
        "supply_chain_devsecops",
        ("supply chain", "sbom", "dependency", "ci/cd", "github actions", "gitlab ci", "pipeline", "secrets", "trufflehog", "gitleaks", "npm", "pypi", "devsecops", "container image"),
        ["AG-10", "AG-16", "AG-12"],
        "Web-Testing",
        ["dependency_vuln_analysis", "client_side_secrets_detection"],
    ),
    (
        "ctf_binary_crypto",
        ("ctf", "pwn", "rop", "heap", "binary", "reverse engineering", "ghidra", "radare2", "gdb", "cryptography", "rsa", "aes", "padding oracle", "forensics", "stego", "pcap", "wireshark"),
        ["CTF-00", "CTF-02", "CTF-03", "AG-12"],
        "CTF-Findings",
        ["reverse_engineering", "binary_exploitation", "cryptography_analysis"],
    ),
    (
        "network_ad_redteam",
        ("active directory", "kerberos", "bloodhound", "ntlm", "ldap", "smb", "ssh", "nmap", "pivoting", "lateral", "c2", "mitm", "red team", "post-exploit", "tls", "ssl", "waf bypass"),
        ["AG-03", "AG-07", "AG-09", "AG-12"],
        "Web-Testing",
        ["network_service_exposure", "service_configuration_assessment", "tls_ssl_configuration"],
    ),
    (
        "sast_code_threatmodel",
        ("semgrep", "codeql", "sast", "static analysis", "code review", "secure coding", "threat model", "stride", "pasta", "remediation", "patch", "verification", "triage", "sarif"),
        ["AG-16", "AG-12", "AG-04"],
        "Web-Testing",
        ["input_validation", "finding_reproducibility", "evidence_collection"],
    ),
    (
        "bugbounty_vapt_general",
        ("bug bounty", "pentest", "penetration", "vapt", "owasp", "wstg", "asvs", "vulnerability", "web security", "security audit", "report"),
        ["AG-04", "AG-06", "AG-12"],
        "Web-Testing",
        ["input_validation", "security_headers", "info_disclosure"],
    ),
]


def _sanitize_text(val: str) -> str:
    txt = str(val or "").strip()
    if txt.startswith(">"):
        txt = txt[1:].strip()
    txt = _TRIGGER_WRAPPER_RE.sub("", txt)
    # Strip pictographic emojis cleanly while preserving standard ASCII/Latin typography
    txt = re.sub(r"[\U00010000-\U0010ffff\u2600-\u27BF]+", "", txt)
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt


def _redact_embedded_examples(text: str) -> str:
    out = str(text or "")
    out = re.sub(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----", "<REDACTED_PRIVATE_KEY>", out)
    out = re.sub(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b", "<REDACTED_GH_TOKEN>", out)
    out = re.sub(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "<REDACTED_EXAMPLE_JWT>", out)
    out = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "<REDACTED_EXAMPLE_AWS_KEY>", out)
    return out


def _parse_frontmatter(md_text: str) -> tuple[dict[str, Any], str]:
    m = _FRONTMATTER_RE.match(md_text)
    if not m:
        return {}, md_text
    raw_fm = m.group(1)
    body = md_text[m.end():]
    meta: dict[str, Any] = {}
    cur_key = ""
    for line in raw_fm.splitlines():
        if re.match(r"^[A-Za-z0-9_-]+\s*:", line):
            k, v = line.split(":", 1)
            cur_key = k.strip()
            v_s = v.strip().strip('"').strip("'")
            if v_s.startswith("[") and v_s.endswith("]"):
                meta[cur_key] = [x.strip().strip('"').strip("'") for x in v_s[1:-1].split(",") if x.strip()]
            elif v_s in (">", "|", ">-", "|-"):
                meta[cur_key] = ""
            else:
                meta[cur_key] = v_s
        elif cur_key and line.startswith((" ", "\t")):
            part = line.strip()
            if part.startswith("- "):
                if not isinstance(meta.get(cur_key), list):
                    meta[cur_key] = []
                meta[cur_key].append(part[2:].strip().strip('"').strip("'"))
            else:
                prev = str(meta.get(cur_key) or "")
                meta[cur_key] = (prev + " " + part).strip() if prev else part
    return meta, body


def _git_commit_sha(repo_dir: Path) -> str:
    try:
        r = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return r.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def _load_existing_slugs_and_hashes() -> tuple[set[str], set[str]]:
    slugs: set[str] = set()
    hashes: set[str] = set()
    skills_dir = STRIX_HOME / "skills"
    if skills_dir.is_dir():
        for p in skills_dir.rglob("*.md"):
            slugs.add(p.stem.lower())
    for db_path, tbl in (
        (STRIX_HOME / "external_knowledge" / "anthropic_and_burpai_index.db", "ext_knowledge_records"),
        (STRIX_HOME / "external_knowledge" / "awesome_offensive_skills_index.db", "off_skill_records"),
    ):
        if db_path.is_file():
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            try:
                for row in con.execute(f"SELECT slug FROM {tbl}").fetchall():
                    if row and row[0]:
                        slugs.add(str(row[0]).strip().lower())
                cols = {r[1] for r in con.execute(f"PRAGMA table_info({tbl})").fetchall()}
                if "content_sha256" in cols:
                    for row in con.execute(f"SELECT content_sha256 FROM {tbl}").fetchall():
                        if row and row[0]:
                            hashes.add(str(row[0]).strip().lower())
            except Exception:
                pass
            finally:
                con.close()
    return slugs, hashes


def _load_canonical_methodologies() -> list[tuple[str, set[str]]]:
    out: list[tuple[str, set[str]]] = []
    try:
        from nexus.methodology_catalog import METHODOLOGY_CATALOG
        for m in METHODOLOGY_CATALOG:
            if isinstance(m, dict):
                mid = str(m.get("id") or m.get("methodology_id") or "")
                lbl = str(m.get("name") or m.get("title") or m.get("label") or mid)
                blob = f"{mid} {lbl} {m.get('category', '')} {m.get('description', '')}".lower()
                toks = set(re.findall(r"[a-z0-9]{3,}", blob))
                if mid:
                    out.append((mid, toks))
    except Exception:
        pass
    try:
        from nexus.mobile_security_intelligence import MOBILE_MASVS_METHODOLOGIES
        for m in MOBILE_MASVS_METHODOLOGIES:
            mid = str(m.get("id") or "")
            lbl = str(m.get("label") or mid)
            toks = set(re.findall(r"[a-z0-9]{3,}", f"{mid} {lbl} {' '.join(m.get('cwe_ids', []))} {' '.join(m.get('tools', []))}".lower()))
            if mid:
                out.append((mid, toks))
    except Exception:
        pass
    try:
        from nexus.semgrep_rules_intelligence import CLOUD_AND_SAST_METHODOLOGIES
        for m in CLOUD_AND_SAST_METHODOLOGIES:
            mid = str(m.get("id") or "")
            lbl = str(m.get("label") or mid)
            toks = set(re.findall(r"[a-z0-9]{3,}", f"{mid} {lbl} {' '.join(m.get('cwe_ids', []))} {' '.join(m.get('tools', []))}".lower()))
            if mid:
                out.append((mid, toks))
    except Exception:
        pass
    try:
        from nexus.extended_methodologies_200 import EXTENDED_METHODOLOGIES_200
        for m in EXTENDED_METHODOLOGIES_200:
            mid = str(m.get("id") or "")
            lbl = str(m.get("name") or mid)
            toks = set(re.findall(r"[a-z0-9]{3,}", f"{mid} {m.get('domain','')} {lbl} {' '.join(m.get('cwe_ids', []))} {' '.join(m.get('ttp_ids', []))} {' '.join(m.get('cli_tools', []))}".lower()))
            if mid:
                out.append((mid, toks))
    except Exception:
        pass
    return out


def _extract_clean_title(slug: str, fm: dict[str, Any], body: str) -> str:
    fm_title = _sanitize_text(str(fm.get("title") or ""))
    if fm_title and fm_title.lower().rstrip(":") not in _GENERIC_TITLE_BLACKLIST and not fm_title.lower().startswith("prerequisite"):
        return fm_title[:180]
    for h_m in re.finditer(r"^#\s+(.+)$", body, re.M):
        cand = _sanitize_text(h_m.group(1)).strip("*` ")
        cand_low = cand.lower().rstrip(":")
        ascii_ratio = sum(1 for ch in cand if ord(ch) < 128) / max(1, len(cand))
        has_cjk = bool(re.search(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]", cand))
        if (
            cand
            and len(cand) >= 4
            and not has_cjk
            and ascii_ratio >= 0.75
            and cand_low not in _GENERIC_TITLE_BLACKLIST
            and cand_low not in {"c/c++", "python", "java", "go", "rust", "javascript"}
            and not cand_low.startswith(("prerequisite", "before you begin", "what this skill", "quick start", "phase ", "step "))
        ):
            return cand[:180]
    acronyms = {"api": "API", "llm": "LLM", "owasp": "OWASP", "masvs": "MASVS", "mastg": "MASTG", "idor": "IDOR", "bola": "BOLA", "bfla": "BFLA", "ssrf": "SSRF", "csrf": "CSRF", "xss": "XSS", "sqli": "SQLi", "xxe": "XXE", "ssti": "SSTI", "rce": "RCE", "jwt": "JWT", "oauth": "OAuth", "oidc": "OIDC", "saml": "SAML", "mfa": "MFA", "k8s": "K8s", "iac": "IaC", "aws": "AWS", "gcp": "GCP", "sast": "SAST", "dast": "DAST", "sbom": "SBOM", "cve": "CVE", "cwe": "CWE", "ctf": "CTF", "adcs": "ADCS", "mcp": "MCP", "rag": "RAG", "tls": "TLS", "dns": "DNS", "smb": "SMB", "rpc": "RPC", "cors": "CORS", "csp": "CSP"}
    words = [acronyms.get(w.lower(), w.capitalize()) for w in slug.replace("_", "-").split("-") if w]
    return " ".join(words)[:180]


def _enrich_skill_semantics(
    *,
    domain: str,
    full_blob: str,
    raw_cwe: list[str],
    raw_attck: list[str],
    raw_atlas: list[str],
    meth_ids: list[str],
) -> tuple[list[str], list[str], list[str], list[str], list[str], list[str]]:
    low_b = full_blob.lower()
    cwes = list(raw_cwe)
    attcks = list(raw_attck)
    atlas = list(raw_atlas)
    for kw, kw_cwe, kw_ttp in _KEYWORD_FW_HINTS:
        if kw in low_b:
            if kw_cwe not in cwes:
                cwes.append(kw_cwe)
            if kw_ttp.startswith("AML."):
                if kw_ttp not in atlas:
                    atlas.append(kw_ttp)
            elif kw_ttp not in attcks:
                attcks.append(kw_ttp)
    dom_def = _DOMAIN_DEFAULT_ENRICHMENT.get(domain) or _DOMAIN_DEFAULT_ENRICHMENT["bugbounty_vapt_general"]
    for c in dom_def["cwe"]:
        if c not in cwes:
            cwes.append(c)
    for t in dom_def["attack"]:
        if t not in attcks:
            attcks.append(t)
    for a in dom_def.get("atlas", []):
        if a not in atlas:
            atlas.append(a)
    m_out = list(meth_ids)
    for em in dom_def.get("ext_methods", []):
        if em not in m_out:
            m_out.append(em)
    ext_ttps = list(dom_def.get("ext_ttps", []))
    mcp_tools = list(dom_def.get("mcp_tools", []))
    return sorted(set(cwes))[:8], sorted(set(attcks))[:8], sorted(set(atlas))[:6], m_out[:8], ext_ttps[:6], mcp_tools[:6]


def _classify_and_map_skill(
    slug: str,
    title: str,
    summary: str,
    body: str,
    tags: list[str],
    meth_catalog: list[tuple[str, set[str]]],
) -> tuple[str, list[str], list[str], str]:
    blob = f"{slug} {title} {summary} {' '.join(tags)} {body[:1600]}".lower()
    valid_mids = {mid for mid, _ in meth_catalog}

    best_domain = "bugbounty_vapt_general"
    best_hits = 0
    best_specs = ["AG-04", "AG-06", "AG-12"]
    best_rcat = "Web-Testing"
    best_fallback_mids = ["input_validation", "security_headers"]

    for dom, kws, specs, rcat, fb_mids in _DOMAIN_RULES:
        hits = sum(2 if k in slug or k in title.lower() else 1 for k in kws if k in blob)
        if hits > best_hits:
            best_hits = hits
            best_domain = dom
            best_specs = list(specs)
            best_rcat = rcat
            best_fallback_mids = list(fb_mids)

    if "AG-12" not in best_specs:
        best_specs.append("AG-12")

    q_toks = {
        t for t in re.findall(r"[a-z0-9]{3,}", f"{slug} {title} {' '.join(tags)} {summary}".lower())
        if t not in {"the", "and", "for", "with", "testing", "security", "skill", "attack", "cybersecurity", "guide"}
    }
    scored_m: list[tuple[int, str]] = []
    for mid, mtoks in meth_catalog:
        ov = len(q_toks & mtoks)
        if ov >= 2:
            scored_m.append((ov, mid))
        elif ov == 1 and any(
            t in mtoks
            for t in (
                "sqli", "xss", "ssrf", "idor", "bola", "bfla", "csrf", "xxe",
                "ssti", "oauth", "jwt", "graphql", "cors", "mfa", "2fa",
                "deserialization", "smuggling", "kubernetes", "terraform",
                "prompt", "android", "ios", "apk", "ipa", "semgrep",
            )
        ):
            scored_m.append((ov, mid))
    scored_m.sort(key=lambda x: (-x[0], x[1]))
    matched_mids = [mid for _, mid in scored_m[:6]]
    for fm_id in best_fallback_mids:
        if fm_id not in matched_mids and (not valid_mids or fm_id in valid_mids):
            matched_mids.append(fm_id)
    if not matched_mids and valid_mids:
        matched_mids = [next(iter(sorted(valid_mids)))]

    return best_domain, best_specs[:6], matched_mids[:6], best_rcat


def _score_candidate(
    slug: str,
    title: str,
    summary: str,
    body: str,
    repo_weight: int,
) -> float:
    slug_low = slug.lower()
    if any(bad in slug_low for bad in _OFF_TOPIC_SLUGS):
        return -1.0
    if len(body.strip()) < 180:
        return -1.0

    head_blob = f"{slug_low} {title.lower()} {summary.lower()} {body[:2800].lower()}"
    kw_hits = [kw for kw in _HIGH_VALUE_SECURITY_KEYWORDS if kw in head_blob]
    unique_hits = len(set(kw_hits))
    if unique_hits < 2:
        return -1.0

    # Extra boost when slug/title itself directly names an offensive/security topic
    title_hits = sum(1 for kw in _HIGH_VALUE_SECURITY_KEYWORDS if kw in f"{slug_low} {title.lower()}")
    action_bonus = 0.0
    for marker in ("```", "curl ", "nuclei", "sqlmap", "ffuf", "nmap", "semgrep", "frida", "payload", "bypass", "remediation", "verification"):
        if marker in head_blob:
            action_bonus += 2.5

    length_bonus = min(10.0, len(body) / 600.0)
    return float(repo_weight) + (unique_hits * 3.5) + (title_hits * 6.0) + action_bonus + length_bonus


def build_curated_500_skills_index(
    *,
    target_count: int = 500,
    prune_antigravity_bloat: bool = True,
    force_rebuild: bool = True,
) -> dict[str, Any]:
    if not force_rebuild and INDEX_DB.is_file() and MAP_MANIFEST_JSON.is_file():
        return get_curated_500_skills_stats()

    before_custom = len(list((STRIX_HOME / "skills").rglob("*.md"))) if (STRIX_HOME / "skills").is_dir() else 0
    existing_slugs, existing_hashes = _load_existing_slugs_and_hashes()
    meth_catalog = _load_canonical_methodologies()

    candidates: list[dict[str, Any]] = []
    seen_candidate_slugs: set[str] = set(existing_slugs)
    seen_hashes: set[str] = set(existing_hashes)
    repo_candidate_counts: dict[str, int] = {}

    for rspec in REPO_SPECS:
        dname = rspec["dir_name"]
        rdir = SKILL_SOURCES_DIR / dname
        if not rdir.is_dir():
            continue
        commit_sha = _git_commit_sha(rdir)
        files: list[Path] = []
        seen_paths: set[Path] = set()
        for pat in rspec["skill_globs"]:
            for fp in sorted(rdir.glob(pat)):
                if fp.is_file() and fp not in seen_paths and fp.name.lower() not in ("readme.md", "license.md", "changelog.md", "contributing.md"):
                    seen_paths.add(fp)
                    files.append(fp)

        repo_candidate_counts[dname] = len(files)
        for fp in files:
            raw_text = fp.read_text(encoding="utf-8", errors="ignore")
            fm, body = _parse_frontmatter(raw_text)
            raw_slug = str(fm.get("name") or (fp.parent.name if fp.name == "SKILL.md" else fp.stem)).strip().lower()
            slug = re.sub(r"[^a-z0-9_-]+", "-", raw_slug).strip("-")
            if not slug or len(slug) < 3 or slug in seen_candidate_slugs:
                continue

            content_sha = hashlib.sha256(raw_text.encode("utf-8", errors="ignore")).hexdigest()
            if content_sha in seen_hashes:
                continue

            title = _extract_clean_title(slug, fm, body)
            summary = _sanitize_text(str(fm.get("description") or ""))
            if not summary:
                first_para = [ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
                summary = _sanitize_text(" ".join(first_para[:2]))[:450]

            clean_body = _redact_embedded_examples(_PROMPT_POISON_RE.sub("", _TRIGGER_WRAPPER_RE.sub("", body)).strip())
            clean_raw = _redact_embedded_examples(_PROMPT_POISON_RE.sub("", _TRIGGER_WRAPPER_RE.sub("", raw_text)).strip())
            summary = _redact_embedded_examples(summary)

            score = _score_candidate(slug, title, summary, clean_body, int(rspec["weight"]))
            if score < 0:
                continue

            raw_tags = fm.get("tags") or []
            tags = [str(t).strip() for t in (raw_tags if isinstance(raw_tags, list) else [raw_tags]) if str(t).strip()]
            domain, specs, meth_ids, report_cat = _classify_and_map_skill(slug, title, summary, clean_body, tags, meth_catalog)

            full_blob = f"{slug} {title}\n{summary}\n{clean_body}"
            raw_cwe = sorted({c.upper() for c in _CWE_RE.findall(full_blob)})
            cve_ids = sorted({c.upper() for c in _CVE_RE.findall(full_blob)})
            raw_attck = sorted(set(_ATTCK_RE.findall(full_blob)))
            raw_atlas = sorted(set(_ATLAS_RE.findall(full_blob)))
            cwe_ids, attck_ids, atlas_ids, meth_ids, ext_ttps, mcp_tools = _enrich_skill_semantics(
                domain=domain,
                full_blob=full_blob,
                raw_cwe=raw_cwe,
                raw_attck=raw_attck,
                raw_atlas=raw_atlas,
                meth_ids=meth_ids,
            )

            seen_candidate_slugs.add(slug)
            seen_hashes.add(content_sha)
            candidates.append({
                "slug": slug,
                "title": title,
                "summary": summary[:600],
                "body": clean_body,
                "raw_text": clean_raw,
                "tags": tags,
                "domain": domain,
                "specialists": specs,
                "methodology_ids": meth_ids,
                "extended_ttp_ids": ext_ttps,
                "mcp_tools": mcp_tools,
                "report_category": report_cat,
                "cwe_ids": cwe_ids,
                "cve_ids": cve_ids,
                "mitre_attack_ids": attck_ids,
                "mitre_atlas_ids": atlas_ids,
                "score": round(score, 2),
                "source_dir": dname,
                "source_repo": rspec["repo_url"],
                "source_commit": commit_sha,
                "source_rel_path": str(fp.relative_to(rdir)),
                "content_sha256": content_sha,
            })

    # Sort descending by STRIX product match score, while capping single-domain overflow to guarantee broad STRIX coverage
    candidates.sort(key=lambda c: (-c["score"], c["slug"]))
    domain_cap = max(65, int(target_count * 0.16))
    selected: list[dict[str, Any]] = []
    deferred: list[dict[str, Any]] = []
    dom_ctr: Counter[str] = Counter()

    for cand in candidates:
        if len(selected) >= target_count:
            break
        if dom_ctr[cand["domain"]] < domain_cap:
            selected.append(cand)
            dom_ctr[cand["domain"]] += 1
        else:
            deferred.append(cand)

    for cand in deferred:
        if len(selected) >= target_count:
            break
        selected.append(cand)

    # Materialize curated-500-security-skills directory cleanly
    if CURATED_DIR.exists():
        shutil.rmtree(CURATED_DIR)
    CURATED_DIR.mkdir(parents=True, exist_ok=True)

    crosswalk_rows: list[tuple[str, str, str]] = []
    repo_selected_counts: Counter[str] = Counter()
    domain_selected_counts: Counter[str] = Counter()
    specialist_counts: Counter[str] = Counter()
    report_cat_counts: Counter[str] = Counter()
    manifest_skills: dict[str, dict[str, Any]] = {}

    for rec in selected:
        slug = rec["slug"]
        dom = rec["domain"]
        rec_id = f"c500:{slug}"
        rec["record_id"] = rec_id

        dest_dir = CURATED_DIR / dom / slug
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_file = dest_dir / "SKILL.md"
        dest_file.write_text(rec["raw_text"] + "\n", encoding="utf-8")
        rec["rel_path"] = str(dest_file.relative_to(CURATED_DIR))

        repo_selected_counts[rec["source_dir"]] += 1
        domain_selected_counts[dom] += 1
        report_cat_counts[rec["report_category"]] += 1

        for s in rec["specialists"]:
            specialist_counts[s] += 1
            crosswalk_rows.append((rec_id, "specialist", s))
        for mid in rec["methodology_ids"]:
            crosswalk_rows.append((rec_id, "methodology", mid))
        for cw in rec["cwe_ids"]:
            crosswalk_rows.append((rec_id, "cwe", cw))
        for cv in rec["cve_ids"]:
            crosswalk_rows.append((rec_id, "cve", cv))
        for tk in rec["mitre_attack_ids"]:
            crosswalk_rows.append((rec_id, "mitre_attack", tk))
        for al in rec["mitre_atlas_ids"]:
            crosswalk_rows.append((rec_id, "mitre_atlas", al))
        for et in rec.get("extended_ttp_ids") or []:
            crosswalk_rows.append((rec_id, "extended_ttp", et))
        for mt in rec.get("mcp_tools") or []:
            crosswalk_rows.append((rec_id, "mcp_tool", mt))

        manifest_skills[slug] = {
            "record_id": rec_id,
            "title": rec["title"],
            "domain": dom,
            "score": rec["score"],
            "specialists": rec["specialists"],
            "methodology_ids": rec["methodology_ids"],
            "extended_ttp_ids": rec.get("extended_ttp_ids") or [],
            "mcp_tools": rec.get("mcp_tools") or [],
            "cwe_ids": rec["cwe_ids"],
            "cve_ids": rec["cve_ids"],
            "mitre_attack_ids": rec["mitre_attack_ids"],
            "mitre_atlas_ids": rec["mitre_atlas_ids"],
            "report_category": rec["report_category"],
            "source_repo": rec["source_repo"],
            "source_commit": rec["source_commit"],
            "rel_path": rec["rel_path"],
        }

    # Build atomic SQLite FTS5 index
    INDEX_DB.parent.mkdir(parents=True, exist_ok=True)
    tmp_db = INDEX_DB.with_suffix(".db.tmp")
    if tmp_db.exists():
        tmp_db.unlink()
    con = sqlite3.connect(str(tmp_db))
    try:
        con.executescript(
            """
            PRAGMA journal_mode=DELETE;
            CREATE TABLE curated_500_records (
                record_id TEXT PRIMARY KEY,
                slug TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                domain TEXT NOT NULL,
                score REAL NOT NULL,
                tags_json TEXT NOT NULL,
                summary TEXT NOT NULL,
                body_excerpt TEXT NOT NULL,
                cwe_ids_json TEXT NOT NULL,
                cve_ids_json TEXT NOT NULL,
                mitre_attack_json TEXT NOT NULL,
                mitre_atlas_json TEXT NOT NULL,
                specialists_json TEXT NOT NULL,
                methodology_ids_json TEXT NOT NULL,
                report_category TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                source_repo TEXT NOT NULL,
                source_commit TEXT NOT NULL,
                content_sha256 TEXT NOT NULL,
                advisory_only INTEGER NOT NULL DEFAULT 1,
                non_executable_reference INTEGER NOT NULL DEFAULT 1
            );
            CREATE VIRTUAL TABLE curated_500_fts USING fts5(
                record_id UNINDEXED,
                slug,
                title,
                domain,
                tags,
                summary,
                body_excerpt,
                frameworks
            );
            CREATE TABLE curated_500_crosswalk (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id TEXT NOT NULL,
                ref_type TEXT NOT NULL,
                ref_value TEXT NOT NULL
            );
            CREATE INDEX idx_c500_cw_rec ON curated_500_crosswalk(record_id);
            CREATE INDEX idx_c500_cw_val ON curated_500_crosswalk(ref_type, ref_value);
            """
        )
        for rec in selected:
            con.execute(
                """
                INSERT INTO curated_500_records (
                    record_id, slug, title, domain, score, tags_json, summary, body_excerpt,
                    cwe_ids_json, cve_ids_json, mitre_attack_json, mitre_atlas_json,
                    specialists_json, methodology_ids_json, report_category, rel_path,
                    source_repo, source_commit, content_sha256, advisory_only, non_executable_reference
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1)
                """,
                (
                    rec["record_id"],
                    rec["slug"],
                    rec["title"],
                    rec["domain"],
                    rec["score"],
                    json.dumps(rec["tags"]),
                    rec["summary"],
                    rec["body"][:6000],
                    json.dumps(rec["cwe_ids"]),
                    json.dumps(rec["cve_ids"]),
                    json.dumps(rec["mitre_attack_ids"]),
                    json.dumps(rec["mitre_atlas_ids"]),
                    json.dumps(rec["specialists"]),
                    json.dumps(rec["methodology_ids"]),
                    rec["report_category"],
                    rec["rel_path"],
                    rec["source_repo"],
                    rec["source_commit"],
                    rec["content_sha256"],
                ),
            )
            frameworks_txt = " ".join(
                rec["cwe_ids"] + rec["cve_ids"] + rec["mitre_attack_ids"] + rec["mitre_atlas_ids"]
                + rec["specialists"] + rec["methodology_ids"]
            )
            con.execute(
                """
                INSERT INTO curated_500_fts (record_id, slug, title, domain, tags, summary, body_excerpt, frameworks)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["slug"],
                    rec["title"],
                    rec["domain"],
                    " ".join(rec["tags"]),
                    rec["summary"],
                    rec["body"][:6000],
                    frameworks_txt,
                ),
            )
        con.executemany(
            "INSERT INTO curated_500_crosswalk (record_id, ref_type, ref_value) VALUES (?, ?, ?)",
            crosswalk_rows,
        )
        con.commit()
        qc = con.execute("PRAGMA quick_check").fetchone()[0]
    finally:
        con.close()

    if qc != "ok":
        raise RuntimeError(f"curated_500_skills_index.db quick_check failed: {qc}")
    tmp_db.replace(INDEX_DB)

    # Prune bloated multi-IDE mirror clone (~693MB) now that top curated skills are extracted with provenance
    pruned_antigravity = False
    ag_clone = SKILL_SOURCES_DIR / "antigravity-awesome-skills"
    if prune_antigravity_bloat and ag_clone.is_dir():
        shutil.rmtree(ag_clone, ignore_errors=True)
        pruned_antigravity = not ag_clone.exists()

    summary = {
        "ok": True,
        "schema_version": "curated_500_v1",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "before_after": {
            "before_custom_skills": before_custom,
            "before_anthropic_burpai_skills": 826,
            "before_awesome_offensive_skills": 189,
            "before_total_indexed_skills": before_custom + 826 + 189,
            "newly_evaluated_security_candidates": len(candidates),
            "added_curated_500_skills": len(selected),
            "after_total_indexed_skills": before_custom + 826 + 189 + len(selected),
        },
        "database": {
            "path": str(INDEX_DB),
            "quick_check": qc,
            "skills_indexed": len(selected),
            "crosswalk_rows": len(crosswalk_rows),
            "zero_orphan_specialists": all(bool(r["specialists"]) for r in selected),
            "zero_orphan_methodologies": all(bool(r["methodology_ids"]) for r in selected),
        },
        "counts": {
            "domains": dict(sorted(domain_selected_counts.items())),
            "repositories_selected": dict(sorted(repo_selected_counts.items())),
            "repositories_scanned_candidates": repo_candidate_counts,
            "specialists": dict(sorted(specialist_counts.items())),
            "report_categories": dict(sorted(report_cat_counts.items())),
            "pruned_antigravity_raw_clone": pruned_antigravity,
        },
        "skills": manifest_skills,
    }
    MAP_MANIFEST_JSON.parent.mkdir(parents=True, exist_ok=True)
    MAP_MANIFEST_JSON.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return get_curated_500_skills_stats()


def _fts_query(raw: str) -> str:
    toks = [t for t in re.findall(r"[a-zA-Z0-9_-]{2,}", raw or "") if len(t) >= 2]
    if not toks:
        return ""
    safe = ['"' + t.replace('"', "") + '"' for t in toks[:8]]
    return " OR ".join(safe)


def search_curated_500_skills(
    query: str,
    *,
    domain: str = "",
    specialist_id: str = "",
    limit: int = 8,
) -> list[dict[str, Any]]:
    if not INDEX_DB.is_file():
        return []
    lim = max(1, min(30, int(limit or 8)))
    fq = _fts_query(query)
    if not fq and not domain and not specialist_id:
        return []
    con = sqlite3.connect(f"file:{INDEX_DB}?mode=ro", uri=True, timeout=1.5)
    con.row_factory = sqlite3.Row
    try:
        where_parts: list[str] = []
        params: list[Any] = []
        if fq:
            sql = """
                SELECT r.*, bm25(curated_500_fts) AS rank
                FROM curated_500_fts f
                JOIN curated_500_records r ON r.record_id = f.record_id
                WHERE curated_500_fts MATCH ?
            """
            params.append(fq)
        else:
            sql = "SELECT r.*, 0.0 AS rank FROM curated_500_records r WHERE 1=1"
        if domain:
            where_parts.append("LOWER(r.domain) = ?")
            params.append(domain.strip().lower())
        if specialist_id:
            where_parts.append("r.record_id IN (SELECT record_id FROM curated_500_crosswalk WHERE ref_type='specialist' AND ref_value=?)")
            params.append(specialist_id.strip().upper())
        if where_parts:
            sql += " AND " + " AND ".join(where_parts)
        sql += " ORDER BY rank ASC, r.score DESC, r.slug ASC LIMIT ?"
        params.append(lim)
        rows = con.execute(sql, tuple(params)).fetchall()
        return [
            {
                "record_id": row["record_id"],
                "slug": row["slug"],
                "title": row["title"],
                "domain": row["domain"],
                "score": row["score"],
                "tags": json.loads(row["tags_json"] or "[]"),
                "summary": row["summary"],
                "cwe_ids": json.loads(row["cwe_ids_json"] or "[]"),
                "cve_ids": json.loads(row["cve_ids_json"] or "[]"),
                "mitre_attack_ids": json.loads(row["mitre_attack_json"] or "[]"),
                "mitre_atlas_ids": json.loads(row["mitre_atlas_json"] or "[]"),
                "specialists": json.loads(row["specialists_json"] or "[]"),
                "methodology_ids": json.loads(row["methodology_ids_json"] or "[]"),
                "report_category": row["report_category"],
                "rel_path": row["rel_path"],
                "source_repo": row["source_repo"],
                "source_commit": row["source_commit"],
                "advisory_only": True,
                "non_executable_reference": True,
            }
            for row in rows
        ]
    except Exception:
        return []
    finally:
        con.close()


def get_curated_500_skills_stats() -> dict[str, Any]:
    if not MAP_MANIFEST_JSON.is_file():
        return {"ok": False, "indexed": False, "skills_indexed": 0}
    try:
        m = json.loads(MAP_MANIFEST_JSON.read_text(encoding="utf-8", errors="ignore"))
        return {
            "ok": True,
            "indexed": INDEX_DB.is_file(),
            "before_after": m.get("before_after") or {},
            "database": m.get("database") or {},
            "counts": m.get("counts") or {},
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


if __name__ == "__main__":
    print(json.dumps(build_curated_500_skills_index(force_rebuild=True), indent=2))
