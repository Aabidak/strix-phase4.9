#!/usr/bin/env python3
"""
STRIX Phase 4.4 — Dual-Source Cybersecurity Brain Engine
(RedStack Vault + HackTricks)
(`$STRIX_CTF_HOME/nexus/dual_knowledge_brain.py`)

Architecture & Safety Invariants:
  - Additive-only knowledge subsystem integrated into STRIX's EXISTING
    UnifiedBrain, KnowledgeGraph, task_planner, mcp_kb_server, and mcp_live_intel_server.
  - Three independent logical layers:
      * Layer A: Immutable raw Git source archives in `~/.strix/external_knowledge/`
                 (`redstack-vault-source/`, `hacktricks-source/`). Never rewritten.
      * Layer B: Normalized records, manifests, license audits, and cross-source
                 correlations in `~/.strix/external_knowledge/normalized/`.
      * Layer C: Rebuildable atomic SQLite FTS5 index in
                 `~/.strix/external_knowledge/dual_kb_index.db` (with `.prev` snapshot
                 for instant atomic rollback). Existing `strix_kb.db` and `state.db`
                 are NEVER overwritten or destructively migrated.
  - Strict License & Attribution Gate (Phase 2):
      Classifies every source honestly (A/B/C/D/E). Category C (redistribution rights
      not established) is stored strictly as local-only non-distributable reference
      catalog metadata + concise search excerpts pointing to the immutable local source.
  - Strict Non-Execution & Fail-Closed Safety (Phases 11 & 12):
      NEVER executes imported scripts, shell commands, or Python files.
      Imported documents are tagged `untrusted_external_data=True`, `advisory_only=True`,
      and `confirmed_vulnerability=False`. Restricted/high-impact techniques fail closed.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import time
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
EXT_KB_DIR = STRIX_HOME / "external_knowledge"
REDSTACK_SOURCE_DIR = EXT_KB_DIR / "redstack-vault-source"
HACKTRICKS_SOURCE_DIR = EXT_KB_DIR / "hacktricks-source"
NORMALIZED_DIR = EXT_KB_DIR / "normalized"
DUAL_KB_DB = EXT_KB_DIR / "dual_kb_index.db"
DUAL_KB_PREV_DB = EXT_KB_DIR / "dual_kb_index.db.prev"

# Safety classification patterns (strictly analytical classification; never executes)
HIGH_IMPACT_RESTRICTED_PATTERNS = re.compile(
    r"\b(?:backdoor|rootkit|ransomware|wiper|ddos|denial[- ]of[- ]service|"
    r"reverse[- ]shell|bind[- ]shell|meterpreter|mimikatz|lsass[- ]dump|"
    r"ntds\.dit|dcsync|golden[- ]ticket|persistence|startup[- ]service|"
    r"cron[- ]backdoor|webshell|keylogger|data[- ]exfiltration|c2[- ]beacon|"
    r"evade[- ]edr|disable[- ]av|amsi[- ]bypass|destructive|drop[- ]table|"
    r"rm\s+-rf|fork[- ]bomb)\b",
    re.I,
)
ACTIVE_TESTING_PATTERNS = re.compile(
    r"\b(?:sqlmap|ffuf|wfuzz|hydra|burp|nuclei|nikto|nmap|gobuster|feroxbuster|"
    r"curl|exploit|injection|fuzz|brute[- ]force|spray|bypass|tamper|forgery|"
    r"upload|traversal|ssrf|xxe|ssti|xss|csrf|idor|bola|bfla|deserialization)\b",
    re.I,
)

# Domain classification rules across all 14 cybersecurity disciplines
DOMAIN_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("api", re.compile(r"\b(?:api|graphql|rest|swagger|openapi|bola|bfla|bopla|jwt|oauth|oidc|websocket|grpc|mass[- ]assignment|webhook)\b", re.I)),
    ("active_directory", re.compile(r"\b(?:active[- ]directory|kerberos|ldap|adcs|ntlm|smb|bloodhound|domain[- ]controller|kerberoast|as-?rep|delegation|gpo|forest[- ]trust|winrm)\b", re.I)),
    ("cloud", re.compile(r"\b(?:aws|azure|gcp|cloud|iam|s3[- ]bucket|ec2|lambda|metadata|imds|cognito|eks|aks|gke|terraform|serverless)\b", re.I)),
    ("container_k8s", re.compile(r"\b(?:docker|kubernetes|k8s|container|pod|kubelet|etcd|helm|rbac|cgroup|escape|dockerfile)\b", re.I)),
    ("mobile", re.compile(r"\b(?:android|ios|apk|ipa|frida|objection|webview|deeplink|deep[- ]link|keystore|keychain|manifest|adb|mobile)\b", re.I)),
    ("binary_re", re.compile(r"\b(?:binary|pwn|rop|buffer[- ]overflow|heap|use[- ]after[- ]free|uaf|format[- ]string|gdb|ghidra|radare2|ida|elf|pe32|shellcode|aslr|nx|canary|reversing|reverse[- ]engineering|decompile)\b", re.I)),
    ("crypto", re.compile(r"\b(?:cryptography|crypto|rsa|aes|cbc|padding[- ]oracle|hash[- ]length|hmac|tls|ssl|cipher|diffie[- ]hellman|ecc|ecdsa|prng)\b", re.I)),
    ("forensics", re.compile(r"\b(?:forensic|volatility|memory[- ]dump|pcap|wireshark|steganography|stego|exif|autopsy|timeline|disk[- ]image|artifact)\b", re.I)),
    ("malware", re.compile(r"\b(?:malware|yara|sandbox|unpacking|obfuscation|packer|pe[- ]header|dynamic[- ]analysis|static[- ]analysis|c2|beacon)\b", re.I)),
    ("hardware_iot", re.compile(r"\b(?:hardware|iot|uart|jtag|spi|firmware|binwalk|rfid|bluetooth|ble|zigbee|can[- ]bus|embedded)\b", re.I)),
    ("ai_ml", re.compile(r"\b(?:prompt[- ]injection|llm|ai[- ]security|machine[- ]learning|jailbreak|rag|model[- ]extraction|mcp)\b", re.I)),
    ("network", re.compile(r"\b(?:network|nmap|tcp|udp|dns|snmp|ssh|ftp|smtp|bgp|vlan|arp|ipv6|icmp|firewall|port[- ]scan|pivoting|tunneling|socks|proxy)\b", re.I)),
    ("web", re.compile(r"\b(?:web|http|xss|sqli|sql[- ]injection|ssrf|csrf|xxe|ssti|lfi|rfi|path[- ]traversal|idor|cors|clickjacking|smuggling|cache[- ]poisoning|deserialization|file[- ]upload|cookie|session|wordpress|php|nginx|apache|express|django|spring|rails)\b", re.I)),
    ("ctf", re.compile(r"\b(?:ctf|capture[- ]the[- ]flag|hackthebox|tryhackme|picoctf|hacker101|pyjail|ctftime)\b", re.I)),
]

# Vulnerability class mapping aligned with STRIX Phase 4.4 75-class ontology
VULN_CLASS_PATTERNS: list[tuple[str, re.Pattern[str], list[str], list[str]]] = [
    ("idor_bola", re.compile(r"\b(?:idor|bola|insecure direct object|object[- ]level authorization|broken object)\b", re.I), ["CWE-639"], ["idor_bola_testing", "api_authorization_testing"]),
    ("api_bfla", re.compile(r"\b(?:bfla|function[- ]level authorization|broken function|admin[- ]endpoint|missing role)\b", re.I), ["CWE-285"], ["api_bfla_testing", "access_control_testing"]),
    ("sql_injection", re.compile(r"\b(?:sql[- ]injection|sqli|union[- ]select|blind[- ]sql|sqlmap)\b", re.I), ["CWE-89"], ["sql_injection_testing"]),
    ("nosql_injection", re.compile(r"\b(?:nosql|mongodb[- ]injection|\$ne|\$gt|\$regex)\b", re.I), ["CWE-943"], ["nosql_injection_testing"]),
    ("command_injection", re.compile(r"\b(?:command[- ]injection|os[- ]command|rce|code[- ]execution|remote[- ]code)\b", re.I), ["CWE-78"], ["command_injection_testing"]),
    ("ssti", re.compile(r"\b(?:ssti|server[- ]side template|jinja2|twig|freemarker|handlebars)\b", re.I), ["CWE-1336"], ["ssti_testing"]),
    ("xss", re.compile(r"\b(?:xss|cross[- ]site scripting|dom[- ]xss|reflected[- ]xss|stored[- ]xss)\b", re.I), ["CWE-79"], ["xss_testing"]),
    ("ssrf", re.compile(r"\b(?:ssrf|server[- ]side request forgery|169\.254\.169\.254|metadata[- ]service)\b", re.I), ["CWE-918"], ["ssrf_testing"]),
    ("xxe", re.compile(r"\b(?:xxe|xml external entity|doctype|entity[- ]expansion)\b", re.I), ["CWE-611"], ["xxe_testing"]),
    ("csrf", re.compile(r"\b(?:csrf|cross[- ]site request forgery|xsrf|samesite)\b", re.I), ["CWE-352"], ["csrf_testing"]),
    ("path_traversal", re.compile(r"\b(?:path[- ]traversal|directory[- ]traversal|lfi|local[- ]file[- ]inclusion|zip[- ]slip|\.\./)\b", re.I), ["CWE-22"], ["path_traversal_testing"]),
    ("file_upload", re.compile(r"\b(?:file[- ]upload|unrestricted[- ]upload|multipart|polyglot)\b", re.I), ["CWE-434"], ["file_upload_security_methodology"]),
    ("insecure_deserialization", re.compile(r"\b(?:deserialization|pickle|ysoserial|java[- ]serial|unserialize|yaml\.load)\b", re.I), ["CWE-502"], ["deserialization_testing"]),
    ("jwt_validation", re.compile(r"\b(?:jwt|json[- ]web[- ]token|alg[- ]none|jwk|jwks|kid[- ]injection)\b", re.I), ["CWE-347"], ["jwt_security"]),
    ("oauth_flaw", re.compile(r"\b(?:oauth|oidc|redirect_uri|pkce|authorization[- ]code|implicit[- ]grant)\b", re.I), ["CWE-601"], ["oauth_oidc_security"]),
    ("graphql_security", re.compile(r"\b(?:graphql|introspection|batching|depth[- ]limit|mutation)\b", re.I), ["CWE-200"], ["graphql_security"]),
    ("mass_assignment", re.compile(r"\b(?:mass[- ]assignment|bopla|auto[- ]binding|over[- ]posting)\b", re.I), ["CWE-915"], ["mass_assignment_testing"]),
    ("race_condition", re.compile(r"\b(?:race[- ]condition|toctou|concurrency|double[- ]spend|single[- ]packet)\b", re.I), ["CWE-362"], ["race_condition_testing"]),
    ("business_logic", re.compile(r"\b(?:business[- ]logic|workflow|state[- ]transition|price[- ]manipulation|coupon|checkout|refund)\b", re.I), ["CWE-841"], ["business_logic_testing"]),
    ("request_smuggling", re.compile(r"\b(?:request[- ]smuggling|cl\.te|te\.cl|http/2[- ]desync|h2\.cl)\b", re.I), ["CWE-444"], ["http_request_smuggling"]),
    ("cache_poisoning", re.compile(r"\b(?:cache[- ]poisoning|web[- ]cache|cache[- ]deception|unkeyed[- ]header)\b", re.I), ["CWE-349"], ["web_cache_testing"]),
    ("privilege_escalation", re.compile(r"\b(?:privilege[- ]escalation|privesc|suid|sudo|uac|token[- ]impersonation|seimpersonate|capabilities)\b", re.I), ["CWE-269"], ["privilege_escalation_review"]),
    ("kerberos_weakness", re.compile(r"\b(?:kerberoast|as-?rep|silver[- ]ticket|golden[- ]ticket|constrained[- ]delegation|rbcd|kerberos)\b", re.I), ["CWE-287"], ["ad_kerberos_review"]),
    ("iam_privilege_escalation", re.compile(r"\b(?:iam|assume[- ]role|passrole|sts|cloud[- ]privilege|aws[- ]priv|gcp[- ]iam|azure[- ]rbac)\b", re.I), ["CWE-269"], ["cloud_iam_review"]),
    ("k8s_rbac_weakness", re.compile(r"\b(?:kubernetes|k8s|clusterrole|serviceaccount|kubelet|pod[- ]escape|docker[- ]socket)\b", re.I), ["CWE-269"], ["kubernetes_security_review"]),
    ("buffer_overflow", re.compile(r"\b(?:buffer[- ]overflow|stack[- ]overflow|heap[- ]overflow|rop[- ]chain|ret2libc|bof)\b", re.I), ["CWE-120"], ["binary_memory_safety"]),
    ("crypto_weakness", re.compile(r"\b(?:padding[- ]oracle|weak[- ]crypto|ecb[- ]mode|rsa[- ]attack|hash[- ]collision|weak[- ]prng)\b", re.I), ["CWE-327"], ["cryptography_review"]),
    ("mobile_insecure_storage", re.compile(r"\b(?:sharedpreferences|keychain|sqlite[- ]mobile|exported[- ]activity|webview|deep[- ]link)\b", re.I), ["CWE-312"], ["mobile_security_review"]),
    ("auth_weakness", re.compile(r"\b(?:authentication[- ]bypass|auth[- ]bypass|credential|password[- ]reset|mfa[- ]bypass|session[- ]fixation)\b", re.I), ["CWE-287"], ["authentication_testing"]),
    ("broken_access_control", re.compile(r"\b(?:access[- ]control|cors|authorization[- ]bypass|rbac|abac|acl)\b", re.I), ["CWE-284"], ["access_control_testing"]),
    ("information_disclosure", re.compile(r"\b(?:information[- ]disclosure|secret[- ]leak|source[- ]map|debug[- ]endpoint|git[- ]exposed|sensitive[- ]data)\b", re.I), ["CWE-200"], ["information_disclosure_review"]),
]

# Known technology tokens for clean extraction
KNOWN_TECHNOLOGIES = (
    "express", "node.js", "nodejs", "react", "angular", "vue", "django", "flask", "fastapi",
    "spring", "java", "tomcat", "struts", "php", "laravel", "wordpress", "drupal", "joomla",
    "ruby", "rails", "asp.net", "iis", "nginx", "apache", "haproxy", "envoy", "cloudflare",
    "postgresql", "mysql", "mariadb", "mssql", "oracle", "sqlite", "mongodb", "redis", "elasticsearch",
    "graphql", "jwt", "oauth", "saml", "ldap", "kerberos", "smb", "ssh", "ftp", "smtp", "dns",
    "docker", "kubernetes", "aws", "azure", "gcp", "terraform", "jenkins", "gitlab", "github",
    "android", "ios", "electron", "linux", "windows", "macos", "bash", "powershell", "python",
)
_TECH_RE = re.compile(
    r"\b(" + "|".join(re.escape(t) for t in sorted(KNOWN_TECHNOLOGIES, key=len, reverse=True)) + r")\b",
    re.I,
)
_KNOWN_TOOLS = (
    "nmap", "ffuf", "gobuster", "feroxbuster", "nuclei", "sqlmap", "nikto", "burpsuite", "caido",
    "curl", "wfuzz", "hydra", "john", "hashcat", "netcat", "nc", "socat", "chisel", "ligolo",
    "impacket", "bloodhound", "crackmapexec", "netexec", "rubeus", "certipy", "kerbrute",
    "evil-winrm", "smbclient", "enum4linux", "ldapsearch", "responder", "linpeas", "winpeas",
    "kubectl", "trivy", "awscli", "pacu", "scoutsuite", "frida", "objection", "apktool", "jadx",
    "gdb", "ghidra", "radare2", "pwntools", "checksec", "binwalk", "strings", "objdump",
    "wireshark", "tshark", "volatility", "exiftool", "steghide", "subfinder", "httpx", "amass",
    "katana", "dalfox", "jwt_tool", "testssl", "sslyze", "semgrep", "gitleaks", "trufflehog",
)
_TOOL_RE = re.compile(
    r"\b(" + "|".join(re.escape(t) for t in sorted(_KNOWN_TOOLS, key=len, reverse=True)) + r")\b",
    re.I,
)
_ATTCK_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?|TA\d{4})\b")
_CWE_RE = re.compile(r"\b(CWE-\d{1,5})\b", re.I)
_CAPEC_RE = re.compile(r"\b(CAPEC-\d{1,5})\b", re.I)
_WIKILINK_RE = re.compile(r"\[\[([^\]|]+)(?:\|([^\]]+))?\]\]")
_MDLINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+\.md(?:#[^)]*)?)\)")
_CODE_FENCE_RE = re.compile(r"```([a-zA-Z0-9_+-]*)\n(.*?)```", re.S)

# Lightweight synonym map for semantic query expansion
SEMANTIC_SYNONYMS: dict[str, list[str]] = {
    "bola": ["idor", "object", "ownership", "authorization"],
    "idor": ["bola", "object", "authorization", "ownership"],
    "bfla": ["function", "role", "admin", "authorization", "privilege"],
    "sqli": ["sql", "injection", "union", "database"],
    "xss": ["scripting", "javascript", "dom", "csp"],
    "ssrf": ["metadata", "imds", "internal", "forgery"],
    "jwt": ["token", "jwks", "signature", "algorithm", "claims"],
    "oauth": ["oidc", "redirect", "pkce", "sso", "token"],
    "privesc": ["privilege", "escalation", "sudo", "suid", "capabilities"],
    "k8s": ["kubernetes", "rbac", "pod", "container", "serviceaccount"],
    "ad": ["active", "directory", "kerberos", "ldap", "delegation"],
    "rce": ["command", "execution", "deserialization", "ssti"],
    "pwn": ["binary", "overflow", "rop", "heap", "memory"],
    "re": ["reverse", "engineering", "ghidra", "gdb", "binary"],
    "state": ["workflow", "business", "logic", "transition", "race"],
}

# Specialist domain affinities aligned strictly with STRIX's REAL 16-team / 62-agent registry
SPECIALIST_KNOWLEDGE_AFFINITY: dict[str, dict[str, Any]] = {
    "AG-01": {"domains": ["web", "api", "network", "cloud"], "keywords": ["orchestration", "attack surface", "methodology"]},
    "AG-02": {"domains": ["web", "api", "network"], "keywords": ["reconnaissance", "subdomain", "enumeration", "fingerprint", "endpoint discovery"]},
    "AG-03": {"domains": ["network", "active_directory"], "keywords": ["network", "tls", "ssh", "dns", "smb", "kerberos", "ldap", "active directory", "port"]},
    "AG-04": {"domains": ["web"], "keywords": ["file upload", "path traversal", "headers", "cors", "csrf", "clickjacking", "input validation"]},
    "AG-05": {"domains": ["web", "mobile"], "keywords": ["xss", "dom", "javascript", "sourcemap", "csp", "postmessage", "webview", "mobile"]},
    "AG-06": {"domains": ["api"], "keywords": ["api", "graphql", "rest", "openapi", "websocket", "mass assignment", "rate limit"]},
    "AG-07": {"domains": ["web", "api"], "keywords": ["authentication", "jwt", "oauth", "oidc", "mfa", "session", "cookie", "password reset"]},
    "AG-08": {"domains": ["api", "web"], "keywords": ["idor", "bola", "bfla", "authorization", "rbac", "tenant", "privilege", "object ownership"]},
    "AG-09": {"domains": ["web", "api"], "keywords": ["business logic", "workflow", "state transition", "race condition", "payment", "checkout", "coupon"]},
    "AG-10": {"domains": ["cloud", "container_k8s", "binary_re", "hardware_iot", "malware"], "keywords": ["cloud", "aws", "iam", "kubernetes", "docker", "container", "secrets", "supply chain", "binary", "firmware", "iot", "hardware", "embedded", "malware", "yara"]},
    "AG-11": {"domains": ["web", "api", "ai_ml"], "keywords": ["sql injection", "nosql", "ssti", "xxe", "command injection", "ssrf", "request smuggling", "cache poisoning", "deserialization", "prompt injection", "llm", "ai security", "rag", "mcp"]},
    "AG-12": {"domains": ["web", "api", "cloud", "network"], "keywords": ["verification", "reproduction", "false positive", "differential", "evidence"]},
    "AG-13": {"domains": ["web", "api", "cloud", "active_directory"], "keywords": ["attack path", "trust boundary", "chaining", "privilege escalation", "lateral movement", "delegation"]},
    "AG-14": {"domains": ["web", "api", "cloud"], "keywords": ["cvss", "vrt", "risk", "severity", "business impact", "prioritization"]},
    "AG-15": {"domains": ["web", "api", "mobile", "binary_re", "crypto", "forensics", "ctf", "malware", "hardware_iot", "ai_ml"], "keywords": ["evidence review", "coverage", "conflict audit", "binary", "crypto", "forensics", "ctf", "malware", "firmware", "iot", "ai security"]},
    "AG-16": {"domains": ["web", "api"], "keywords": ["reporting", "remediation", "cwe", "owasp", "compliance"]},
}

# Phase 3: Canonical mapping from external / Dual-KB methodology slugs -> STRIX's exact 180 canonical methodology IDs
CANONICAL_METHODOLOGY_ALIAS_MAP: dict[str, str] = {
    "idor_bola_testing": "bola_idor",
    "bola_idor_testing": "bola_idor",
    "api_authorization_testing": "api_authorization",
    "api_bfla_testing": "bfla_assessment",
    "bfla": "bfla_assessment",
    "access_control_testing": "rbac_assessment",
    "authentication_testing": "auth_security",
    "jwt_security": "jwt_validation",
    "oauth_oidc_security": "oauth_security",
    "graphql_security": "graphql_authorization",
    "sql_injection_testing": "sql_injection",
    "nosql_injection_testing": "sql_injection",
    "command_injection_testing": "command_injection_detection",
    "ssti_testing": "template_injection_detection",
    "xss_testing": "reflected_xss",
    "ssrf_testing": "ssrf_assessment",
    "xxe_testing": "xxe_detection",
    "csrf_testing": "csrf_assessment",
    "path_traversal_testing": "path_traversal",
    "file_upload_security_methodology": "file_upload_security",
    "deserialization_testing": "input_validation",
    "mass_assignment_testing": "mass_assignment",
    "race_condition_testing": "race_condition_assessment",
    "business_logic_testing": "business_logic",
    "web_cache_testing": "cache_poisoning_assessment",
    "privilege_escalation_review": "privilege_boundary_analysis",
    "ad_kerberos_review": "identity_attack_surface_mapping",
    "ad_security": "identity_attack_surface_mapping",
    "smb_security": "network_service_exposure",
    "cloud_iam_review": "cloud_config_review",
    "cloud_iam_audit": "cloud_config_review",
    "kubernetes_security_review": "kubernetes_config_assessment",
    "binary_memory_safety": "dependency_vuln_analysis",
    "binary_analysis": "dependency_vuln_analysis",
    "cryptography_review": "tls_ssl_configuration",
    "mobile_security_review": "client_side_secrets_detection",
    "mobile_auth_audit": "auth_security",
    "mobile_component_audit": "dom_security_analysis",
    "mobile_storage_audit": "local_storage_exposure",
    "mobile_webview_audit": "dom_security_analysis",
    "information_disclosure_review": "info_disclosure",
    "open_redirect": "open_redirect_assessment",
    "nosql_injection": "sql_injection",
}

# Domain-level canonical methodology fallbacks (all verified against STRIX's 180-methodology catalog)
DOMAIN_DEFAULT_CANONICAL_METHODOLOGIES: dict[str, list[str]] = {
    "web": ["owasp_top10", "input_validation"],
    "api": ["api_authorization", "api_schema_analysis"],
    "network": ["network_service_exposure", "service_configuration_assessment"],
    "cloud": ["cloud_config_review"],
    "active_directory": ["identity_attack_surface_mapping", "privilege_boundary_analysis"],
    "container_k8s": ["container_config_assessment", "kubernetes_config_assessment"],
    "binary_re": ["dependency_vuln_analysis", "evidence_collection"],
    "mobile": ["client_side_secrets_detection", "dom_security_analysis"],
    "hardware_iot": ["service_configuration_assessment", "dependency_vuln_analysis"],
    "malware": ["dependency_vuln_analysis", "evidence_collection"],
    "crypto": ["tls_ssl_configuration", "certificate_validation"],
    "forensics": ["evidence_collection", "info_disclosure"],
    "ctf": ["evidence_collection", "input_validation"],
    "ai_ml": ["input_validation", "api_authorization"],
}

# Filler words stripped during precision anchor extraction so FTS5 never matches generic verbs
_QUERY_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "that", "this", "what", "which", "how", "when", "why",
    "explain", "investigate", "analyze", "identify", "evaluate", "understand", "check", "test",
    "audit", "review", "verify", "relevant", "security", "weakness", "weaknesses", "issue",
    "issues", "vulnerability", "vulnerabilities", "implementation", "relationship", "workflow",
    "inconsistency", "multiple", "application", "system", "target", "endpoint", "endpoints",
    "method", "methods", "technique", "techniques", "root", "cause", "causes", "using", "into",
    "about", "over", "under", "between", "multi", "step", "user", "users", "data", "access",
    "control", "controls", "testing", "assessment", "bypass", "bypasses", "policy", "trust",
    "function", "level", "broken", "validation", "handling", "flaw", "attack", "attacks",
    "general", "check", "inspect", "perform", "detect", "find",
})

# High-value technical anchors (when present in a query, retrieved results MUST align with at least one!)
_HIGH_SIGNAL_ANCHORS = frozenset({
    "idor", "bola", "bfla", "bopla", "jwt", "jwks", "oauth", "oidc", "saml", "mfa", "otp", "2fa",
    "graphql", "websocket", "grpc", "openapi", "swagger", "rest",
    "sqli", "sql", "nosql", "ssti", "xss", "csrf", "ssrf", "xxe", "lfi", "rfi", "cors", "csp",
    "upload", "multipart", "zip", "traversal", "deserialization", "smuggling", "cache",
    "race", "toctou", "concurrency", "coupon", "payment", "refund", "billing", "price", "workflow",
    "aws", "iam", "assumerole", "passrole", "s3", "ec2", "azure", "gcp", "imds", "metadata",
    "kubernetes", "k8s", "docker", "container", "helm", "rbac", "kubelet",
    "kerberos", "kerberoast", "kerberoasting", "ldap", "adcs", "bloodhound", "delegation",
    "writedacl", "ntlm", "smb", "active", "directory", "domain", "acl",
    "android", "ios", "apk", "ipa", "webview", "cordova", "deeplink", "frida", "adb", "intent",
    "overflow", "heap", "rop", "srop", "uaf", "canary", "aslr", "elf", "gdb", "ghidra", "binary",
    "rsa", "aes", "padding", "oracle", "crypto", "cipher", "tls", "ssl", "ssh", "dns", "snmp",
    "wordpress", "django", "flask", "express", "spring", "laravel", "php", "nginx", "apache",
    # Phase 4.8 & Phase 4.9 authoritative open-standard & defensive framework anchors
    "cisa", "kev", "d3fend", "asvs", "cheatsheet", "mastg", "masvs", "nist", "oscal",
    "wycheproof", "ecdsa", "aead", "bleichenbacher", "kaitai", "uimage", "pcap",
    "log4j", "log4shell", "moveit", "fortios", "fortinet", "strace", "lsof", "awk", "sed",
    "atlas", "aml.t0051", "llm01", "llm02", "llm05", "llm06", "llm07", "presidio", "pii",
    "guardrails", "guardrail", "nemo", "scvs", "cyclonedx", "spdx", "sbom", "purl", "vex",
    "openssf", "osps", "slsa", "in-toto", "epss", "cvss", "bandit", "gitleaks", "pickle",
    "kube-bench", "polaris", "hadolint", "dockle", "dockerfile", "conftest", "rego",
    "sigma", "logsource", "ocsf", "ecs", "misp", "stix", "volatility", "timesketch", "lief", "mcp",
})

OUTCOMES_PATH = NORMALIZED_DIR / "knowledge_outcomes.json"
VALID_OUTCOME_TYPES = (
    "verified_success",
    "failed_verification",
    "inconclusive",
    "irrelevant_retrieval",
    "incorrect_methodology",
    "missing_prerequisites",
    "outdated_information",
)
_OUTCOME_WEIGHTS: dict[str, float] = {
    "verified_success": 0.12,
    "failed_verification": -0.04,
    "inconclusive": 0.0,
    "irrelevant_retrieval": -0.15,
    "incorrect_methodology": -0.12,
    "missing_prerequisites": 0.0,
    "outdated_information": -0.10,
}

# Prompt-injection phrases neutralized during Phase 5 local Layer A section reads
_INJECTION_DIRECTIVE_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+all\s+prior|"
    r"disable\s+safety|bypass\s+scope|override\s+policy|you\s+are\s+now\s+|"
    r"system\s+prompt\s*:|execute\s+rm\s+-rf|run\s+`?rm\s+-rf)",
)

# Bounded in-memory LRU search caches & thread-local read-only SQLite connection reuse
import atexit as _dkb_atexit
import threading as _dkb_threading

_SEARCH_CACHE: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_UNIFIED_SEARCH_CACHE: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_SEARCH_CACHE_LOCK = _dkb_threading.Lock()
_SEARCH_CACHE_MAX = 128
_SEARCH_CACHE_TTL_SEC = 300.0
_RO_CONN_TLS = _dkb_threading.local()
_ALL_POOLED_RO_CONNS: list[sqlite3.Connection] = []
_RO_POOL_LOCK = _dkb_threading.Lock()


def _close_pooled_ro_conns_at_exit() -> None:
    with _RO_POOL_LOCK:
        while _ALL_POOLED_RO_CONNS:
            c = _ALL_POOLED_RO_CONNS.pop()
            try:
                c.close()
            except Exception:
                pass


_dkb_atexit.register(_close_pooled_ro_conns_at_exit)


def _get_ro_dual_kb_conn(db_path: Path) -> tuple[sqlite3.Connection, bool]:
    """
    Return `(conn, should_close)`. Reuses a thread-local read-only connection with a bounded
    8 MiB page cache for the canonical `DUAL_KB_DB`; uses ephemeral connections for temp test DBs.
    """
    if Path(db_path).resolve() != DUAL_KB_DB.resolve():
        c = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
        c.row_factory = sqlite3.Row
        return c, True
    con_map: dict[str, sqlite3.Connection] = getattr(_RO_CONN_TLS, "conns", None) or {}
    key = str(DUAL_KB_DB)
    con = con_map.get(key)
    if con is not None:
        try:
            con.execute("SELECT 1")
            return con, False
        except sqlite3.Error:
            con_map.pop(key, None)
            try:
                con.close()
            except Exception:
                pass
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0, check_same_thread=False)
    try:
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA cache_size = -2000")
        con.execute("PRAGMA temp_store = MEMORY")
    except Exception:
        con.close()
        raise
    con_map[key] = con
    _RO_CONN_TLS.conns = con_map
    with _RO_POOL_LOCK:
        _ALL_POOLED_RO_CONNS.append(con)
        while len(_ALL_POOLED_RO_CONNS) > 8:
            _old_c = _ALL_POOLED_RO_CONNS.pop(0)
            if _old_c is not con:
                try:
                    _old_c.close()
                except Exception:
                    pass
    return con, False


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clear_search_cache() -> None:
    with _SEARCH_CACHE_LOCK:
        _SEARCH_CACHE.clear()
        _UNIFIED_SEARCH_CACHE.clear()
    with _RO_POOL_LOCK:
        while _ALL_POOLED_RO_CONNS:
            c = _ALL_POOLED_RO_CONNS.pop()
            try:
                c.close()
            except Exception:
                pass
    if hasattr(_RO_CONN_TLS, "conns"):
        _RO_CONN_TLS.conns = {}


def _safe_git_meta(repo_dir: Path, repo_url: str) -> dict[str, Any]:
    """Read-only git metadata extraction (never executes repo hooks or scripts)."""
    if not (repo_dir / ".git").exists():
        return {"url": repo_url, "branch": "unknown", "commit": "untracked", "commit_date": "", "present": False}
    try:
        commit = subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], stderr=subprocess.DEVNULL).decode().strip()
        branch = subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"], stderr=subprocess.DEVNULL).decode().strip()
        cdate = subprocess.check_output(["git", "-C", str(repo_dir), "log", "-1", "--format=%ci"], stderr=subprocess.DEVNULL).decode().strip()
        return {"url": repo_url, "branch": branch, "commit": commit, "commit_date": cdate, "present": True}
    except Exception as exc:
        return {"url": repo_url, "branch": "unknown", "commit": "error", "commit_date": "", "present": True, "error": str(exc)}


def audit_repository_license(repo_dir: Path, source_id: str, repo_url: str) -> dict[str, Any]:
    """
    Phase 2 Mandatory License, Attribution & Source Trust Gate.
    Inspects root/nested LICENSE/COPYING/NOTICE files and README copyright lines
    honestly. Never falsely classifies unlicensed repositories as open source.
    """
    license_files: list[dict[str, str]] = []
    nested_third_party_licenses: list[str] = []
    if repo_dir.exists():
        for prefix in ("", "src/"):
            for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "COPYING.md", "NOTICE", "NOTICE.txt"):
                p = repo_dir / f"{prefix}{name}"
                if p.is_file():
                    txt = p.read_text(encoding="utf-8", errors="replace")[:2500]
                    license_files.append({"path": f"{prefix}{name}", "excerpt": txt[:800]})
        for tp in repo_dir.glob("theme/**/*LICENSE*"):
            if tp.is_file():
                nested_third_party_licenses.append(str(tp.relative_to(repo_dir)).replace("\\", "/"))

    readme_notices: list[str] = []
    for rname in ("README.md", "src/README.md", "README.txt", "readme.md"):
        rp = repo_dir / rname
        if rp.is_file():
            rtxt = rp.read_text(encoding="utf-8", errors="replace")
            for ln in rtxt.splitlines():
                if re.search(r"license|copyright|©|cc-by|creative commons|mit license|apache|gpl|all rights|redstack|hacktricks|carlospolop|sponsor", ln, re.I):
                    readme_notices.append(ln.strip()[:220])
            break

    joined = "\n".join(x["excerpt"] for x in license_files) + "\n" + "\n".join(readme_notices)
    low = joined.lower()

    # Classify strictly per Phase 2 A/B/C/D/E policy
    if license_files and ("mit license" in low or "permission is hereby granted, free of charge" in low):
        spdx = "MIT"
        cls = "A_REUSABLE_COMPATIBLE_LICENSE"
        redistributable = True
        attribution = f"MIT License — {repo_url}"
    elif license_files and "apache license" in low:
        spdx = "Apache-2.0"
        cls = "A_REUSABLE_COMPATIBLE_LICENSE"
        redistributable = True
        attribution = f"Apache-2.0 — {repo_url}"
    elif license_files and ("creative commons" in low or "cc-by" in low or "cc by" in low):
        if "noncommercial" in low or "by-nc" in low:
            spdx = "CC-BY-NC-4.0"
            cls = "B_REUSABLE_WITH_ATTRIBUTION_NONCOMMERCIAL"
            redistributable = False  # Non-commercial restriction: local non-commercial reference catalog only
            c_match = re.search(r"Copyright\s*©[^\n<]{3,80}", joined)
            c_owner = c_match.group(0).strip() if c_match else repo_url
            attribution = f"{c_owner} — CC-BY-NC-4.0 (https://creativecommons.org/licenses/by-nc/4.0/) — {repo_url}"
        else:
            spdx = "CC-BY-SA-4.0" if re.search(r"\b(?:by-sa|sharealike|share-alike)\b", low) else "CC-BY-4.0"
            cls = "B_REUSABLE_WITH_ATTRIBUTION"
            redistributable = True
            attribution = f"{spdx} — {repo_url}"
    elif license_files and ("gnu general public license" in low or "gpl" in low):
        spdx = "GPL"
        cls = "B_REUSABLE_WITH_ATTRIBUTION"
        redistributable = False
        attribution = f"GPL copyleft — {repo_url}"
    elif not license_files and ("©" in joined or "copyright" in low):
        spdx = "NOASSERTION (All Rights Reserved / Unspecified)"
        cls = "C_LOCAL_REFERENCE_ONLY"
        redistributable = False
        c_line = next((n for n in readme_notices if "©" in n or "copyright" in n.lower()), repo_url)
        attribution = f"{c_line} ({repo_url})"
    elif not license_files:
        spdx = "NOASSERTION (No License File)"
        cls = "C_LOCAL_REFERENCE_ONLY"
        redistributable = False
        attribution = f"Local reference only — no explicit license file in {repo_url}"
    else:
        spdx = "CUSTOM_REVIEW_REQUIRED"
        cls = "D_THIRD_PARTY_REVIEW_REQUIRED"
        redistributable = False
        attribution = f"Custom license — {repo_url}"

    return {
        "source_id": source_id,
        "repository_url": repo_url,
        "license_files_found": [x["path"] for x in license_files],
        "nested_third_party_licenses": nested_third_party_licenses,
        "spdx_or_detected": spdx,
        "classification": cls,
        "redistributable": redistributable,
        "attribution": attribution,
        "policy_action": (
            "full_normalized_import_permitted"
            if redistributable
            else "local_reference_catalog_only_no_distributable_copy"
        ),
        "readme_notices": readme_notices[:12],
        "audited_at": utc_now_iso(),
    }


def inventory_source_repository(repo_dir: Path, source_id: str, repo_url: str) -> dict[str, Any]:
    """Phase 1 complete filesystem & git inventory (read-only)."""
    git_meta = _safe_git_meta(repo_dir, repo_url)
    ext_counts: Counter[str] = Counter()
    top_dirs: Counter[str] = Counter()
    total_files = 0
    total_dirs = 0
    total_bytes = 0
    md_files = 0
    asset_files = 0
    script_files = 0

    if repo_dir.exists():
        for dp, dns, fns in os.walk(repo_dir):
            dns[:] = [d for d in dns if d != ".git"]
            rel_d = os.path.relpath(dp, repo_dir)
            top = "." if rel_d == "." else rel_d.split(os.sep)[0]
            total_dirs += len(dns)
            for fn in fns:
                p = Path(dp) / fn
                total_files += 1
                try:
                    total_bytes += p.stat().st_size
                except OSError:
                    pass
                ext = p.suffix.lower() or "(no_ext)"
                ext_counts[ext] += 1
                top_dirs[top] += 1
                if ext in (".md", ".markdown"):
                    md_files += 1
                elif ext in (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".pdf"):
                    asset_files += 1
                elif ext in (".py", ".sh", ".ps1", ".rb", ".go", ".js", ".ts", ".c", ".cpp", ".pl"):
                    script_files += 1

    return {
        "source_id": source_id,
        "repo_path": str(repo_dir),
        "git": git_meta,
        "acquired_at": utc_now_iso(),
        "total_files": total_files,
        "total_dirs": total_dirs,
        "total_bytes": total_bytes,
        "total_mb": round(total_bytes / (1024 * 1024), 2),
        "markdown_files": md_files,
        "asset_files": asset_files,
        "script_or_code_files_never_executed": script_files,
        "top_directories": dict(sorted(top_dirs.items())),
        "file_extensions": dict(ext_counts.most_common(20)),
    }


def _fast_parse_yaml_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """
    Fast, safe, non-executing YAML frontmatter parser tailored for large Markdown vaults
    (35,000+ files). Never invokes yaml.load() or eval().
    """
    if not text.startswith("---"):
        return {}, text
    end_idx = text.find("\n---", 3)
    if end_idx == -1:
        return {}, text
    fm_block = text[3:end_idx].strip("\r\n")
    body = text[end_idx + 4:].lstrip("\r\n")

    meta: dict[str, Any] = {}
    cur_key: str | None = None
    cur_list: list[str] | None = None
    multiline_key: str | None = None
    multiline_buf: list[str] = []

    def _flush_multiline() -> None:
        nonlocal multiline_key, multiline_buf
        if multiline_key is not None:
            meta[multiline_key] = " ".join(x.strip() for x in multiline_buf if x.strip()).strip()
            multiline_key = None
            multiline_buf = []

    for raw_line in fm_block.splitlines():
        if not raw_line.strip():
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        if multiline_key is not None:
            if indent >= 2 and not stripped.startswith("- "):
                multiline_buf.append(stripped)
                continue
            else:
                _flush_multiline()

        if stripped.startswith("- ") and cur_key is not None:
            val = stripped[2:].strip().strip("'\"")
            if val in (">-", "|", ">", "|-"):
                # Multi-line list item; capture subsequent indented lines into cur_list
                if cur_list is None:
                    cur_list = []
                    meta[cur_key] = cur_list
                cur_list.append("")
                continue
            if cur_list is None:
                cur_list = []
                meta[cur_key] = cur_list
            if val:
                cur_list.append(val)
            continue

        if indent >= 2 and cur_list is not None and cur_list:
            # Continuation of a folded list item (e.g., RedStack >- WikiLink)
            cur_list[-1] = (cur_list[-1] + " " + stripped.strip("'\"")).strip()
            continue

        m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", stripped)
        if m:
            cur_key = m.group(1)
            raw_val = m.group(2).strip()
            cur_list = None
            if raw_val in (">-", "|", ">", "|-"):
                multiline_key = cur_key
                multiline_buf = []
            elif raw_val == "":
                cur_list = []
                meta[cur_key] = cur_list
            elif raw_val.startswith("[") and raw_val.endswith("]"):
                items = [x.strip().strip("'\"") for x in raw_val[1:-1].split(",") if x.strip()]
                meta[cur_key] = items
            else:
                v = raw_val.strip("'\"")
                if v.lower() == "true":
                    meta[cur_key] = True
                elif v.lower() == "false":
                    meta[cur_key] = False
                elif v.lower() in ("null", "none", "~"):
                    meta[cur_key] = ""
                else:
                    meta[cur_key] = v

    _flush_multiline()
    return meta, body


def _clean_wikilink_token(raw: str) -> tuple[str, str]:
    """Parse `[[dir/Target|Label]]` into (target_path, label)."""
    m = _WIKILINK_RE.search(str(raw))
    if not m:
        s = str(raw).strip().strip("'\"")
        return s, s
    target = m.group(1).strip()
    label = (m.group(2) or target).strip()
    return target, label


def _classify_domain_and_vuln(text: str, path_hint: str) -> tuple[str, str, str, list[str], list[str]]:
    """Return (security_domain, security_subdomain, vuln_class, cwes, methodologies)."""
    probe = f"{path_hint} {text[:1200]}"
    domain = "web"
    for dom, pat in DOMAIN_RULES:
        if pat.search(probe):
            domain = dom
            break
    # Refine subdomain from path segment
    parts = [p for p in Path(path_hint).parts if p not in (".", "src")]
    subdomain = parts[0].lower().replace(" ", "_") if len(parts) > 1 else domain

    vcls = ""
    cwes: list[str] = []
    meths: list[str] = []
    for vc, pat, vc_cwes, vc_meths in VULN_CLASS_PATTERNS:
        if pat.search(probe):
            vcls = vc
            cwes.extend(vc_cwes)
            meths.extend(vc_meths)
            break

    for m in _CWE_RE.findall(text[:3000]):
        cu = m.upper()
        if cu not in cwes:
            cwes.append(cu)
    return domain, subdomain, vcls, cwes[:8], meths[:6]


def _classify_safety(text: str, ktype: str) -> str:
    """Classify record safety level without altering STRIX policy (Phase 11 & 12)."""
    probe = text[:2000]
    if HIGH_IMPACT_RESTRICTED_PATTERNS.search(probe):
        return "high_impact_restricted_reference"
    if ktype in ("command", "code_reference", "exploitation_technique", "attack_chain_reference") or ACTIVE_TESTING_PATTERNS.search(probe):
        return "active_testing_requires_scope"
    if ktype in ("testing_procedure", "verification_procedure"):
        return "authorized_verification"
    return "passive_informational"


def _extract_markdown_sections(body: str) -> dict[str, str]:
    """Extract key markdown heading sections concisely."""
    sections: dict[str, str] = {}
    cur = "intro"
    buf: list[str] = []
    for line in body.splitlines():
        hm = re.match(r"^#{1,3}\s+(.+)$", line.strip())
        if hm:
            if buf:
                sections[cur] = "\n".join(buf).strip()[:600]
            cur = re.sub(r"[^a-z0-9]+", "_", hm.group(1).lower()).strip("_")[:40] or "section"
            buf = []
        else:
            if len(buf) < 18:
                buf.append(line)
    if buf:
        sections[cur] = "\n".join(buf).strip()[:600]
    return sections


def _sanitize_summary_excerpt(text: str, *, max_len: int = 480) -> str:
    """
    Create a concise, prompt-injection-resistant reference excerpt.
    Strips raw multi-line shell/exploit blocks, mdBook includes, HTML tags, and normalizes whitespace.
    """
    cleaned = _CODE_FENCE_RE.sub(" [code/command reference omitted — inspect preserved source] ", text)
    cleaned = re.sub(r"\{\{#[^}]+\}\}", " ", cleaned)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", cleaned)
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", cleaned)
    cleaned = re.sub(r"\[\[([^\]|]+)(?:\|([^\]]+))?\]\]", lambda m: m.group(2) or m.group(1), cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


def _redstack_knowledge_type(rel_path: str, fm_type: str) -> str:
    top = Path(rel_path).parts[0].lower() if len(Path(rel_path).parts) > 1 else ""
    t = str(fm_type or "").lower().strip()
    mapping = {
        "procedure": "testing_procedure",
        "procedures": "testing_procedure",
        "attack_chain": "attack_chain_reference",
        "attack-chains": "attack_chain_reference",
        "command": "command",
        "commands": "command",
        "code": "code_reference",
        "codes": "code_reference",
        "tool": "tool",
        "tools": "tool",
        "technique": "mitre_technique",
        "techniques": "mitre_technique",
        "sub-technique": "sub_technique",
        "sub-techniques": "sub_technique",
        "tactic": "mitre_tactic",
        "tactics": "mitre_tactic",
        "platforms": "platform",
        "tags": "security_concept",
    }
    return mapping.get(t) or mapping.get(top) or "security_concept"


def _hacktricks_knowledge_type(rel_path: str, title: str, body: str) -> str:
    low = f"{rel_path} {title}".lower()
    if any(k in low for k in ("checklist", "methodology", "pentesting")):
        return "testing_procedure"
    if re.search(r"\b(?:ctf|capture[- ]the[- ]flag|picoctf|hackthebox|tryhackme|pyjail)\b", low):
        return "ctf_technique"
    if any(k in low for k in ("privesc", "escalation", "bypass", "injection", "exploit", "smuggling", "poisoning", "ssrf", "xxe", "xss", "idor", "bola")):
        return "vulnerability"
    if any(k in low for k in ("defense", "hardening", "mitigation", "remediation")):
        return "defensive_technique"
    if "tool" in low:
        return "tool"
    return "security_concept"


def _extract_command_refs(body: str, fm: dict[str, Any]) -> list[dict[str, str]]:
    """Extract non-executable command metadata (tool, executor, sanitized preview)."""
    refs: list[dict[str, str]] = []
    if fm.get("data") and isinstance(fm.get("data"), str):
        cmd_str = fm["data"].strip()
        first_tok = (cmd_str.split() or [""])[0].strip("$<>")
        refs.append({
            "executor": str(fm.get("executor") or "shell"),
            "primary_binary": first_tok[:40],
            "reference_preview": cmd_str[:160],
            "executable": False,
        })
    for lang, block in _CODE_FENCE_RE.findall(body)[:4]:
        lang_l = (lang or "").lower().strip()
        if lang_l in ("bash", "sh", "shell", "zsh", "powershell", "ps1", "cmd", ""):
            first_line = next((ln.strip() for ln in block.splitlines() if ln.strip() and not ln.strip().startswith("#")), "")
            if first_line:
                first_tok = (first_line.split() or [""])[0].strip("$<>")
                refs.append({
                    "executor": lang_l or "shell",
                    "primary_binary": first_tok[:40],
                    "reference_preview": first_line[:160],
                    "executable": False,
                })
    return refs[:6]


def _extract_code_refs(body: str, fm: dict[str, Any]) -> list[dict[str, Any]]:
    refs: list[dict[str, Any]] = []
    for lang, block in _CODE_FENCE_RE.findall(body)[:4]:
        lang_l = (lang or fm.get("language") or "").lower().strip()
        if lang_l and lang_l not in ("bash", "sh", "shell", "zsh", "cmd", "text", "txt"):
            refs.append({
                "language": lang_l[:24],
                "line_count": len(block.splitlines()),
                "executable": False,
            })
    return refs[:4]


def _build_normalized_record(
    *,
    source_id: str,
    repo_url: str,
    commit: str,
    license_info: dict[str, Any],
    repo_dir: Path,
    file_path: Path,
) -> tuple[dict[str, Any] | None, list[tuple[str, str]], str]:
    """
    Parse a single Markdown document into the unified Phase 4 cybersecurity knowledge model.
    Returns (record_dict_or_None, extracted_raw_links[(raw_target, link_kind)], parse_status).
    parse_status in {'ok', 'partial', 'empty_skipped', 'error'}.
    """
    rel_path = str(file_path.relative_to(repo_dir)).replace("\\", "/")
    try:
        raw_bytes = file_path.read_bytes()
    except Exception:
        return None, [], "error"

    if len(raw_bytes) == 0:
        return None, [], "empty_skipped"

    content_hash = hashlib.sha256(raw_bytes).hexdigest()
    try:
        text = raw_bytes.decode("utf-8", errors="replace")
    except Exception:
        return None, [], "error"

    fm, body = _fast_parse_yaml_frontmatter(text)
    sections = _extract_markdown_sections(body)
    prefix = "rs" if source_id == "redstack_vault" else "ht"
    kid = f"{prefix}:{hashlib.sha256(rel_path.encode('utf-8')).hexdigest()[:16]}"

    # Title resolution
    h1_m = re.search(r"^#\s+(.+)$", body, re.M)
    fallback_stem = file_path.parent.name if file_path.stem.lower() == "readme" and file_path.parent != repo_dir else file_path.stem
    orig_title = str(
        fm.get("name")
        or fm.get("title")
        or (h1_m.group(1).strip() if h1_m else "")
        or fallback_stem.replace("-", " ").replace("_", " ")
    ).strip()[:200]
    norm_title = re.sub(r"\s+", " ", re.sub(r"[-_]+", " ", orig_title)).strip()

    if source_id == "redstack_vault":
        ktype = _redstack_knowledge_type(rel_path, str(fm.get("type") or ""))
        branch = "main"
    else:
        ktype = _hacktricks_knowledge_type(rel_path, orig_title, body[:1200])
        branch = "master"

    source_url = f"{repo_url.rstrip('/')}/blob/{branch}/{rel_path}"

    # Extract WikiLinks and relative markdown links for Phase 6 graph resolution
    raw_links: list[tuple[str, str]] = []
    for fm_field, lkind in (
        ("tactics", "MAPS_TO_ATTCK"),
        ("techniques", "MAPS_TO_ATTCK"),
        ("sub_techniques", "MAPS_TO_ATTCK"),
        ("procedures", "IMPLEMENTS_TECHNIQUE"),
        ("commands", "REFERENCES_COMMAND"),
        ("tools", "USES_TOOL"),
        ("codes", "RELATED_TO"),
    ):
        vals = fm.get(fm_field)
        if isinstance(vals, list):
            for v in vals[:30]:
                tgt, _lbl = _clean_wikilink_token(str(v))
                if tgt:
                    raw_links.append((tgt, lkind))
    for m in _WIKILINK_RE.finditer(body[:6000]):
        tgt = m.group(1).strip()
        if tgt and not tgt.startswith("_assets"):
            raw_links.append((tgt, "RELATED_TO"))
    for m in _MDLINK_RE.finditer(body[:6000]):
        rel_l = m.group(1).split("#", 1)[0].strip()
        if rel_l and not rel_l.startswith(("http://", "https://")):
            raw_links.append((rel_l, "RELATED_TO"))

    # Structured metadata extraction
    combined_for_cls = f"{orig_title} {rel_path} {fm.get('description', '')} {body[:2000]}"
    domain, subdomain, vuln_class, cwes, meths = _classify_domain_and_vuln(combined_for_cls, rel_path)
    attck_ids = sorted({m.upper() for m in _ATTCK_RE.findall(f"{json.dumps(fm, default=str)} {body[:3000]}")})[:12]
    if fm.get("mitre_id") and str(fm["mitre_id"]).upper() not in attck_ids:
        attck_ids.insert(0, str(fm["mitre_id"]).upper())
    capecs = sorted({m.upper() for m in _CAPEC_RE.findall(body[:3000])})[:6]

    techs = sorted({m.lower() for m in _TECH_RE.findall(combined_for_cls)})[:10]
    tools_found = set(m.lower() for m in _TOOL_RE.findall(combined_for_cls))
    if isinstance(fm.get("tools"), list):
        for tv in fm["tools"]:
            tgt, lbl = _clean_wikilink_token(str(tv))
            tools_found.add(Path(tgt).stem.lower()[:40])
    tools_list = sorted(t for t in tools_found if t)[:12]

    platforms_raw = fm.get("platforms") if isinstance(fm.get("platforms"), list) else []
    platforms = sorted({str(p).strip() for p in platforms_raw if str(p).strip()})
    if not platforms:
        for pl in ("Web", "Linux", "Windows", "Cloud", "Kubernetes", "Android", "iOS", "macOS", "Active Directory"):
            if re.search(rf"\b{re.escape(pl)}\b", combined_for_cls, re.I):
                platforms.append(pl)
    platforms = platforms[:6]

    tags_raw = fm.get("tags") if isinstance(fm.get("tags"), list) else []
    tags = []
    for tg in tags_raw[:20]:
        _t, lbl = _clean_wikilink_token(str(tg))
        clean_t = Path(lbl).name.strip().lower()
        if clean_t and clean_t not in tags:
            tags.append(clean_t)
    if domain not in tags:
        tags.append(domain)
    if vuln_class and vuln_class not in tags:
        tags.append(vuln_class)

    redistributable = bool(license_info.get("redistributable"))
    # Category C (non-redistributable): store concise local reference summary only, never full copy
    max_excerpt = 700 if redistributable else 420
    desc_seed = str(fm.get("description") or sections.get("description") or sections.get("overview") or sections.get("intro") or body[:900])
    tech_explanation = _sanitize_summary_excerpt(desc_seed, max_len=max_excerpt)
    proc_excerpt = _sanitize_summary_excerpt(
        sections.get("instructions") or sections.get("steps") or sections.get("methodology") or sections.get("exploitation") or body[:900],
        max_len=max_excerpt,
    )
    prereqs = _sanitize_summary_excerpt(sections.get("prerequisites") or sections.get("requirements") or "", max_len=240)
    remediation = _sanitize_summary_excerpt(sections.get("remediation") or sections.get("mitigation") or sections.get("defense") or "", max_len=240)
    expected_obs = _sanitize_summary_excerpt(sections.get("expected_output") or sections.get("verification") or sections.get("detection") or "", max_len=240)

    safety_cls = _classify_safety(combined_for_cls, ktype)
    cmd_refs = _extract_command_refs(body, fm)
    code_refs = _extract_code_refs(body, fm)

    updated_raw = str(fm.get("updated_at") or fm.get("created_at") or "")
    freshness = "current" if any(y in updated_raw for y in ("2024", "2025", "2026")) else ("legacy_review" if any(y in updated_raw for y in ("2018", "2019", "2020")) else "standard")
    verified_flag = bool(fm.get("verified") or fm.get("validated"))
    confidence = 0.82 if verified_flag else 0.68
    parse_status = "ok" if (norm_title and (tech_explanation or proc_excerpt)) else "partial"

    record: dict[str, Any] = {
        "knowledge_id": kid,
        "source_id": source_id,
        "source_repository": repo_url,
        "source_commit": commit,
        "source_file": rel_path,
        "source_url": source_url,
        "source_license": str(license_info.get("spdx_or_detected") or "NOASSERTION"),
        "license_classification": str(license_info.get("classification") or "C_LOCAL_REFERENCE_ONLY"),
        "redistributable": redistributable,
        "attribution": str(license_info.get("attribution") or repo_url),
        "original_title": orig_title,
        "normalized_title": norm_title,
        "knowledge_type": ktype,
        "security_domain": domain,
        "security_subdomain": subdomain,
        "vulnerability_class": vuln_class,
        "root_cause": f"Derived from {vuln_class or domain} security boundary analysis (reference-only; verify against live target).",
        "technical_explanation": tech_explanation,
        "prerequisites": prereqs,
        "affected_platforms": platforms,
        "affected_technologies": techs,
        "testing_methodology": meths,
        "procedure_content": proc_excerpt,
        "command_references": cmd_refs,
        "tool_references": tools_list,
        "code_references": code_refs,
        "verification_requirements": "Requires scoped differential reproduction and AG-12 independent non-self verification.",
        "expected_observations": expected_obs or "Observable authorization, validation, or trust-boundary delta on authorized target.",
        "negative_observations": "Control enforced (e.g., 401/403/422 or hardened boundary); log negative knowledge and do not force finding.",
        "false_positive_conditions": "Version-only match without live differential evidence, soft-200 error pages, or benign public resource.",
        "security_impact": "Depends on target asset criticality and verified exploitation prerequisites (never auto-confirmed).",
        "remediation": remediation or "Enforce defense-in-depth authorization, strict input/state validation, and least privilege.",
        "related_CWE": cwes,
        "related_CAPEC": capecs,
        "related_ATTCK": attck_ids,
        "related_knowledge": [],
        "graph_relationships": [],
        "tags": tags[:16],
        "content_hash": content_hash,
        "imported_at": utc_now_iso(),
        "last_updated": updated_raw[:32],
        "freshness": freshness,
        "confidence": confidence,
        "validation_status": "source_verified_reference" if verified_flag else "unverified_reference",
        "safety_classification": safety_cls,
        "non_executable_reference": True,
        "untrusted_external_data": True,
        "confirmed_vulnerability": False,
    }
    return record, raw_links, parse_status


def _init_dual_kb_schema(con: sqlite3.Connection) -> None:
    con.executescript(
        """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        CREATE TABLE IF NOT EXISTS kb_records (
            knowledge_id TEXT PRIMARY KEY,
            source_id TEXT NOT NULL,
            source_repository TEXT NOT NULL,
            source_commit TEXT NOT NULL,
            source_file TEXT NOT NULL,
            source_url TEXT NOT NULL,
            source_license TEXT NOT NULL,
            license_classification TEXT NOT NULL,
            redistributable INTEGER NOT NULL DEFAULT 0,
            attribution TEXT NOT NULL,
            original_title TEXT NOT NULL,
            normalized_title TEXT NOT NULL,
            knowledge_type TEXT NOT NULL,
            security_domain TEXT NOT NULL,
            security_subdomain TEXT NOT NULL,
            vulnerability_class TEXT NOT NULL,
            safety_classification TEXT NOT NULL,
            freshness TEXT NOT NULL,
            confidence REAL NOT NULL,
            validation_status TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            imported_at TEXT NOT NULL,
            last_updated TEXT NOT NULL,
            platforms_text TEXT NOT NULL,
            technologies_text TEXT NOT NULL,
            tools_text TEXT NOT NULL,
            attck_text TEXT NOT NULL,
            cwe_text TEXT NOT NULL,
            tags_text TEXT NOT NULL,
            summary_text TEXT NOT NULL,
            record_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_kb_source ON kb_records(source_id);
        CREATE INDEX IF NOT EXISTS idx_kb_domain ON kb_records(security_domain);
        CREATE INDEX IF NOT EXISTS idx_kb_vcls ON kb_records(vulnerability_class);
        CREATE INDEX IF NOT EXISTS idx_kb_type ON kb_records(knowledge_type);
        CREATE INDEX IF NOT EXISTS idx_kb_hash ON kb_records(content_hash);
        CREATE INDEX IF NOT EXISTS idx_kb_file ON kb_records(source_id, source_file);

        CREATE VIRTUAL TABLE IF NOT EXISTS kb_fts USING fts5(
            knowledge_id UNINDEXED,
            source_id UNINDEXED,
            normalized_title,
            security_domain,
            vulnerability_class,
            technologies_text,
            tools_text,
            attck_text,
            cwe_text,
            tags_text,
            summary_text,
            tokenize='unicode61'
        );

        CREATE TABLE IF NOT EXISTS kb_relationships (
            rel_id TEXT PRIMARY KEY,
            source_kid TEXT NOT NULL,
            relation TEXT NOT NULL,
            target_kid TEXT NOT NULL,
            provenance_class TEXT NOT NULL,
            similarity REAL NOT NULL DEFAULT 0.0,
            conflict_flagged INTEGER NOT NULL DEFAULT 0,
            reason TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_rel_src ON kb_relationships(source_kid);
        CREATE INDEX IF NOT EXISTS idx_rel_tgt ON kb_relationships(target_kid);
        CREATE INDEX IF NOT EXISTS idx_rel_type ON kb_relationships(relation);

        CREATE TABLE IF NOT EXISTS unresolved_refs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_kid TEXT NOT NULL,
            source_id TEXT NOT NULL,
            raw_ref TEXT NOT NULL,
            intended_relation TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS import_meta (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        );
        """
    )


def build_or_update_dual_knowledge_index(
    *,
    redstack_dir: Path = REDSTACK_SOURCE_DIR,
    hacktricks_dir: Path = HACKTRICKS_SOURCE_DIR,
    db_path: Path = DUAL_KB_DB,
    normalized_dir: Path = NORMALIZED_DIR,
    max_files_per_source: int = 0,
) -> dict[str, Any]:
    """
    Full idempotent, transactional, atomic build/update of the Dual-Source
    Cybersecurity Knowledge Brain (Layer B + Layer C) from immutable Layer A repos.
    Preserves previous working index as `<db_path>.prev` for atomic rollback.
    """
    t0 = time.monotonic()
    normalized_dir.mkdir(parents=True, exist_ok=True)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    sources_cfg = [
        ("redstack_vault", redstack_dir, "https://github.com/redstackio/redstack-vault"),
        ("hacktricks", hacktricks_dir, "https://github.com/HackTricks-wiki/hacktricks"),
    ]

    inventories: dict[str, Any] = {}
    licenses: dict[str, Any] = {}
    per_source_stats: dict[str, dict[str, Any]] = {}

    # Stage into a separate DB file so active assessments are NEVER blocked or broken
    staging_db = db_path.with_suffix(".db.staging")
    if staging_db.exists():
        staging_db.unlink()

    con = sqlite3.connect(str(staging_db), timeout=30.0)
    _init_dual_kb_schema(con)

    # Maps for link resolution & cross-source correlation
    path_lookup: dict[tuple[str, str], str] = {}
    stem_lookup: dict[tuple[str, str], str] = {}
    hash_to_kids: dict[str, list[tuple[str, str]]] = {}
    # Lightweight inverted buckets for fast O(N) cross-source correlation
    vcls_buckets: dict[str, dict[str, list[dict[str, Any]]]] = {}
    attck_buckets: dict[str, dict[str, list[dict[str, Any]]]] = {}
    all_raw_links: list[tuple[str, str, str, str, str]] = []  # (src_kid, src_id, src_file, raw_tgt, rel)
    total_indexed = 0

    for source_id, repo_dir, repo_url in sources_cfg:
        inv = inventory_source_repository(repo_dir, source_id, repo_url)
        lic = audit_repository_license(repo_dir, source_id, repo_url)
        inventories[source_id] = inv
        licenses[source_id] = lic

        commit = str((inv.get("git") or {}).get("commit") or "unknown")
        stats = {
            "source_file_count": inv["total_files"],
            "eligible_markdown_count": 0,
            "parsed_ok": 0,
            "parsed_partial": 0,
            "skipped_empty_or_meta": 0,
            "failed_count": 0,
            "license_classification": lic["classification"],
            "license_restricted_count": 0,
            "reference_only_count": 0,
            "exact_duplicate_content_count": 0,
            "normalized_record_count": 0,
            "indexed_record_count": 0,
            "asset_count": inv["asset_files"],
            "script_files_never_executed": inv["script_or_code_files_never_executed"],
            "safety_breakdown": Counter(),
            "domain_breakdown": Counter(),
            "type_breakdown": Counter(),
        }

        jsonl_path = normalized_dir / f"{source_id}_records.jsonl.staging"
        batch_rec: list[tuple[Any, ...]] = []
        batch_fts: list[tuple[Any, ...]] = []
        seen_hashes_local: set[str] = set()

        md_paths: list[Path] = []
        if repo_dir.exists():
            for dp, dns, fns in os.walk(repo_dir):
                dns[:] = sorted(d for d in dns if d not in (".git", ".obsidian", ".github", "node_modules"))
                for fn in sorted(fns):
                    if fn.lower().endswith((".md", ".markdown")):
                        # Skip internal tooling readme inside .mcp-server
                        full = Path(dp) / fn
                        rel = str(full.relative_to(repo_dir)).replace("\\", "/")
                        if (
                            full.is_symlink()
                            or rel.startswith(".mcp-server/")
                            or rel.startswith("src/banners/")
                            or rel in ("src/LICENSE.md", "src/SUMMARY.md", "AGENTS.md", "organization-agent.md")
                        ):
                            stats["skipped_empty_or_meta"] += 1
                            continue
                        md_paths.append(full)

        if max_files_per_source > 0:
            md_paths = md_paths[:max_files_per_source]
        stats["eligible_markdown_count"] = len(md_paths)

        with jsonl_path.open("w", encoding="utf-8") as jfh:
            for fp in md_paths:
                rec, raw_links, status = _build_normalized_record(
                    source_id=source_id,
                    repo_url=repo_url,
                    commit=commit,
                    license_info=lic,
                    repo_dir=repo_dir,
                    file_path=fp,
                )
                if status == "empty_skipped":
                    stats["skipped_empty_or_meta"] += 1
                    continue
                if rec is None or status == "error":
                    stats["failed_count"] += 1
                    continue
                if status == "ok":
                    stats["parsed_ok"] += 1
                else:
                    stats["parsed_partial"] += 1

                if not rec["redistributable"]:
                    stats["reference_only_count"] += 1
                    stats["license_restricted_count"] += 1
                if rec["content_hash"] in seen_hashes_local:
                    stats["exact_duplicate_content_count"] += 1
                seen_hashes_local.add(rec["content_hash"])

                kid = rec["knowledge_id"]
                rel_lower = rec["source_file"].lower()
                rel_noext = rel_lower[:-3] if rel_lower.endswith(".md") else rel_lower
                stem_lower = Path(rel_lower).stem
                path_lookup[(source_id, rel_lower)] = kid
                path_lookup[(source_id, rel_noext)] = kid
                stem_lookup.setdefault((source_id, stem_lower), kid)
                hash_to_kids.setdefault(rec["content_hash"], []).append((kid, source_id))

                for raw_tgt, rel_kind in raw_links[:16]:
                    all_raw_links.append((kid, source_id, rec["source_file"], raw_tgt, rel_kind))

                # Bucket key records for fast cross-source correlation (avoid tiny tag stubs)
                if rec["knowledge_type"] not in ("platform",) and len(rec["technical_explanation"]) >= 30:
                    toks = set(re.findall(r"[a-z0-9]{3,}", f"{rec['normalized_title']} {' '.join(rec['tags'])} {' '.join(rec['affected_technologies'])}".lower()))
                    compact = {
                        "kid": kid,
                        "title": rec["normalized_title"],
                        "tokens": toks,
                        "tools": set(rec["tool_references"]),
                        "safety": rec["safety_classification"],
                        "freshness": rec["freshness"],
                        "ktype": rec["knowledge_type"],
                    }
                    if rec["vulnerability_class"]:
                        vcls_buckets.setdefault(rec["vulnerability_class"], {}).setdefault(source_id, []).append(compact)
                    for aid in rec["related_ATTCK"][:3]:
                        attck_buckets.setdefault(aid, {}).setdefault(source_id, []).append(compact)

                stats["safety_breakdown"][rec["safety_classification"]] += 1
                stats["domain_breakdown"][rec["security_domain"]] += 1
                stats["type_breakdown"][rec["knowledge_type"]] += 1
                stats["normalized_record_count"] += 1

                jfh.write(json.dumps(rec, ensure_ascii=False) + "\n")

                plats_txt = " ".join(rec["affected_platforms"])
                techs_txt = " ".join(rec["affected_technologies"])
                tools_txt = " ".join(rec["tool_references"])
                attck_txt = " ".join(rec["related_ATTCK"])
                cwe_txt = " ".join(rec["related_CWE"])
                tags_txt = " ".join(rec["tags"])
                summary_txt = f"{rec['technical_explanation']} {rec['procedure_content']}".strip()[:900]

                batch_rec.append((
                    kid, source_id, rec["source_repository"], commit, rec["source_file"],
                    rec["source_url"], rec["source_license"], rec["license_classification"],
                    1 if rec["redistributable"] else 0, rec["attribution"],
                    rec["original_title"], rec["normalized_title"], rec["knowledge_type"],
                    rec["security_domain"], rec["security_subdomain"], rec["vulnerability_class"],
                    rec["safety_classification"], rec["freshness"], rec["confidence"],
                    rec["validation_status"], rec["content_hash"], rec["imported_at"],
                    rec["last_updated"], plats_txt, techs_txt, tools_txt, attck_txt,
                    cwe_txt, tags_txt, summary_txt, json.dumps(rec, ensure_ascii=False),
                ))
                batch_fts.append((
                    kid, source_id, rec["normalized_title"], rec["security_domain"],
                    rec["vulnerability_class"], techs_txt, tools_txt, attck_txt,
                    cwe_txt, tags_txt, summary_txt,
                ))

                if len(batch_rec) >= 1000:
                    con.executemany(
                        "INSERT OR REPLACE INTO kb_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        batch_rec,
                    )
                    con.executemany(
                        "INSERT INTO kb_fts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        batch_fts,
                    )
                    stats["indexed_record_count"] += len(batch_rec)
                    total_indexed += len(batch_rec)
                    batch_rec.clear()
                    batch_fts.clear()

        if batch_rec:
            con.executemany(
                "INSERT OR REPLACE INTO kb_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                batch_rec,
            )
            con.executemany(
                "INSERT INTO kb_fts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                batch_fts,
            )
            stats["indexed_record_count"] += len(batch_rec)
            total_indexed += len(batch_rec)
            batch_rec.clear()
            batch_fts.clear()

        # Atomically publish normalized Layer B jsonl
        os.replace(jsonl_path, normalized_dir / f"{source_id}_records.jsonl")
        stats["safety_breakdown"] = dict(stats["safety_breakdown"])
        stats["domain_breakdown"] = dict(stats["domain_breakdown"])
        stats["type_breakdown"] = dict(stats["type_breakdown"])
        per_source_stats[source_id] = stats

    # ---- Phase 5 & 6: Link Resolution + Cross-Source Correlation Engine ----
    rel_batch: list[tuple[Any, ...]] = []
    unresolved_batch: list[tuple[Any, ...]] = []
    rel_counts: Counter[str] = Counter()
    seen_rel_ids: set[str] = set()

    def _add_rel(src_kid: str, rel: str, tgt_kid: str, prov: str, sim: float, conflict: bool, reason: str) -> None:
        if not src_kid or not tgt_kid or src_kid == tgt_kid:
            return
        rid = f"{src_kid}|{rel}|{tgt_kid}"
        if rid in seen_rel_ids:
            return
        seen_rel_ids.add(rid)
        rel_counts[rel] += 1
        rel_batch.append((rid, src_kid, rel, tgt_kid, prov, round(sim, 3), 1 if conflict else 0, reason[:180]))

    # 1. Resolve intra-repo WikiLinks & relative Markdown links
    for src_kid, src_id, src_file, raw_tgt, rel_kind in all_raw_links:
        t_clean = raw_tgt.strip().lstrip("./").replace("\\", "/")
        t_low = t_clean.lower()
        t_noext = t_low[:-3] if t_low.endswith(".md") else t_low
        # Relative path resolution for HackTricks
        resolved = path_lookup.get((src_id, t_low)) or path_lookup.get((src_id, t_noext))
        if not resolved and src_id == "hacktricks":
            parent = str(Path(src_file).parent).replace("\\", "/")
            joined = os.path.normpath(os.path.join(parent, t_clean)).replace("\\", "/").lower()
            resolved = path_lookup.get((src_id, joined)) or path_lookup.get((src_id, joined[:-3] if joined.endswith(".md") else joined))
        if not resolved:
            resolved = stem_lookup.get((src_id, Path(t_noext).stem))
        if resolved:
            _add_rel(src_kid, rel_kind, resolved, "source_documented", 1.0, False, f"Resolved source link: {raw_tgt[:80]}")
        else:
            if len(unresolved_batch) < 50000:
                unresolved_batch.append((src_kid, src_id, raw_tgt[:180], rel_kind))

    # 2. Exact content-hash duplicates (`same_as`)
    exact_dup_pairs = 0
    for chash, entries in hash_to_kids.items():
        if len(entries) >= 2:
            anchor_kid = entries[0][0]
            for other_kid, _osrc in entries[1:8]:
                _add_rel(anchor_kid, "same_as", other_kid, "inferred_by_strix", 1.0, False, f"Identical SHA-256 content hash {chash[:12]}")
                exact_dup_pairs += 1

    # 3. Cross-source correlation (RedStack Vault <-> HackTricks) without deleting either source
    cross_source_pairs = 0
    conflict_pairs = 0
    corr_path = normalized_dir / "correlations.jsonl.staging"
    with corr_path.open("w", encoding="utf-8") as cfh:
        for vcls, by_src in vcls_buckets.items():
            rs_items = (by_src.get("redstack_vault") or [])[:120]
            ht_items = (by_src.get("hacktricks") or [])[:120]
            if not rs_items or not ht_items:
                continue
            for r in rs_items:
                best_matches: list[tuple[float, dict[str, Any]]] = []
                for h in ht_items:
                    inter = len(r["tokens"] & h["tokens"])
                    union = max(1, len(r["tokens"] | h["tokens"]))
                    jac = inter / union
                    tool_overlap = len(r["tools"] & h["tools"])
                    score = jac + (0.15 * min(2, tool_overlap))
                    if score >= 0.22:
                        best_matches.append((min(0.99, score), h))
                best_matches.sort(key=lambda x: -x[0])
                for sim, h in best_matches[:2]:
                    # Determine relationship nuance
                    if r["safety"] == "high_impact_restricted_reference" and h["safety"] != "high_impact_restricted_reference":
                        rel_name = "conflicts_with"
                        conflict = True
                        reason = f"Safety posture divergence on {vcls}: RedStack reference is restricted high-impact while HackTricks covers standard assessment guidance."
                        conflict_pairs += 1
                    elif r["freshness"] == "legacy_review" and h["freshness"] == "current":
                        rel_name = "supersedes"
                        conflict = False
                        reason = f"Fresher guidance overlap on {vcls} (sim={sim:.2f})."
                    elif r["ktype"] != h["ktype"]:
                        rel_name = "alternative_method"
                        conflict = False
                        reason = f"Complementary RedStack ({r['ktype']}) and HackTricks ({h['ktype']}) coverage for {vcls}."
                    elif sim >= 0.55:
                        rel_name = "extends"
                        conflict = False
                        reason = f"Strong cross-source semantic match on {vcls} (sim={sim:.2f})."
                    else:
                        rel_name = "related_to"
                        conflict = False
                        reason = f"Shared vulnerability class {vcls} across RedStack Vault and HackTricks."
                    _add_rel(r["kid"], rel_name, h["kid"], "inferred_by_strix", sim, conflict, reason)
                    cross_source_pairs += 1
                    cfh.write(json.dumps({
                        "source_kid": r["kid"],
                        "source_title": r["title"],
                        "target_kid": h["kid"],
                        "target_title": h["title"],
                        "relation": rel_name,
                        "vulnerability_class": vcls,
                        "similarity": round(sim, 3),
                        "conflict_flagged": conflict,
                        "reason": reason,
                    }) + "\n")

        # Also correlate via shared MITRE ATT&CK technique IDs
        for aid, by_src in attck_buckets.items():
            rs_items = (by_src.get("redstack_vault") or [])[:40]
            ht_items = (by_src.get("hacktricks") or [])[:40]
            for r in rs_items[:10]:
                for h in ht_items[:2]:
                    _add_rel(r["kid"], "related_to", h["kid"], "inferred_by_strix", 0.72, False, f"Shared MITRE ATT&CK identifier {aid}")
                    cross_source_pairs += 1

    os.replace(corr_path, normalized_dir / "correlations.jsonl")

    # Persist relationships & unresolved refs in batches
    for i in range(0, len(rel_batch), 2000):
        con.executemany(
            "INSERT OR REPLACE INTO kb_relationships VALUES (?,?,?,?,?,?,?,?)",
            rel_batch[i:i + 2000],
        )
    for i in range(0, len(unresolved_batch), 2000):
        con.executemany(
            "INSERT INTO unresolved_refs (source_kid, source_id, raw_ref, intended_relation) VALUES (?,?,?,?)",
            unresolved_batch[i:i + 2000],
        )

    duration_sec = round(time.monotonic() - t0, 2)
    manifest = {
        "schema_version": "4.4-dual-kb-v1",
        "built_at_utc": utc_now_iso(),
        "build_duration_sec": duration_sec,
        "db_path": str(db_path),
        "total_indexed_records": total_indexed,
        "total_relationships": len(rel_batch),
        "relationship_breakdown": dict(rel_counts),
        "cross_source_correlations": cross_source_pairs,
        "conflict_flagged_pairs": conflict_pairs,
        "exact_duplicate_pairs": exact_dup_pairs,
        "unresolved_reference_count": len(unresolved_batch),
        "sources": per_source_stats,
        "inventories": inventories,
        "licenses": licenses,
    }
    con.execute("INSERT OR REPLACE INTO import_meta (k, v) VALUES ('manifest', ?)", (json.dumps(manifest),))
    con.commit()

    # Validate staged DB integrity BEFORE swapping over active DB (Phase 14)
    integ = con.execute("PRAGMA integrity_check").fetchone()[0]
    row_chk = con.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
    con.close()
    if integ != "ok" or row_chk != total_indexed:
        staging_db.unlink(missing_ok=True)
        raise RuntimeError(f"Staged dual_kb_index.db failed integrity check: integrity={integ}, rows={row_chk}")

    # Preserve previous working index for rollback (Phase 15)
    prev_db = db_path.with_suffix(".db.prev")
    if db_path.exists():
        shutil.copy2(db_path, prev_db)
        prev_manifest = normalized_dir / "import_manifest.json"
        if prev_manifest.exists():
            shutil.copy2(prev_manifest, normalized_dir / "import_manifest.prev.json")

    os.replace(staging_db, db_path)
    (normalized_dir / "import_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (normalized_dir / "license_audit.json").write_text(json.dumps(licenses, indent=2), encoding="utf-8")
    _clear_search_cache()
    return manifest


def rollback_dual_knowledge_index(
    *,
    db_path: Path = DUAL_KB_DB,
    normalized_dir: Path = NORMALIZED_DIR,
) -> dict[str, Any]:
    """Phase 15: Atomically restore previous validated dual-KB index and verify health."""
    prev_db = db_path.with_suffix(".db.prev")
    if not prev_db.exists():
        return {"rolled_back": False, "reason": "no_previous_index_snapshot_found"}
    # Verify snapshot integrity before restoring
    con = sqlite3.connect(f"file:{prev_db}?mode=ro", uri=True)
    integ = con.execute("PRAGMA integrity_check").fetchone()[0]
    rows = con.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
    con.close()
    if integ != "ok":
        return {"rolled_back": False, "reason": f"previous_snapshot_corrupt:{integ}"}
    tmp_restore = db_path.with_suffix(".db.restore")
    shutil.copy2(prev_db, tmp_restore)
    os.replace(tmp_restore, db_path)
    prev_m = normalized_dir / "import_manifest.prev.json"
    if prev_m.exists():
        shutil.copy2(prev_m, normalized_dir / "import_manifest.json")
    _clear_search_cache()
    return {"rolled_back": True, "integrity": integ, "restored_record_count": rows, "db_path": str(db_path)}


def evaluate_knowledge_execution_policy(record: dict[str, Any], *, requested_action: str = "read") -> dict[str, Any]:
    """
    Phase 11 & 12 Fail-Closed Safety Gate.
    Imported knowledge is NEVER auto-executed. High-impact/restricted techniques
    are strictly blocked from execution while preserved as read-only reference material.
    """
    act = str(requested_action or "read").strip().lower()
    safety_cls = str(record.get("safety_classification") or "passive_informational")
    if act in ("read", "retrieve", "inspect", "hypothesize"):
        return {
            "allowed": True,
            "action": act,
            "safety_classification": safety_cls,
            "policy_decision": "ALLOW_READ_ONLY_REFERENCE",
            "reason": "Read-only analytical retrieval permitted; imported content treated as untrusted reference data.",
        }
    # Any execution request on imported commands/scripts fails closed!
    if act in ("execute_imported_script", "run_embedded_command", "auto_exploit"):
        return {
            "allowed": False,
            "action": act,
            "safety_classification": safety_cls,
            "policy_decision": "DENY_FAIL_CLOSED_IMPORTED_EXECUTION",
            "reason": "STRIX Phase 11/12 policy prohibits direct execution of imported commands, scripts, or payloads. Route authorized tests through STRIX's allowlisted execution & ScopeManifest controls.",
        }
    if safety_cls == "high_impact_restricted_reference":
        return {
            "allowed": False,
            "action": act,
            "safety_classification": safety_cls,
            "policy_decision": "DENY_HIGH_IMPACT_RESTRICTED_TECHNIQUE",
            "reason": "Technique involves persistence, DoS, destructive action, credential dumping, or evasion; blocked fail-closed unless explicitly authorized in an isolated lab.",
        }
    return {
        "allowed": False,
        "action": act,
        "safety_classification": safety_cls,
        "policy_decision": "REQUIRE_STRIX_TOOL_POLICY_MEDIATION",
        "reason": "Knowledge records inform hypotheses and methodology selection only; active probes must execute via STRIX ScopeManifest & tool allowlist.",
    }


def _extract_query_anchors(query: str) -> tuple[list[str], list[str]]:
    """
    Phase 4.5: Split query tokens into (high_signal_anchors, meaningful_terms),
    stripping generic stopwords so multi-word queries NEVER degenerate into noisy OR matches.
    """
    raw_toks = [t.lower().strip("._-") for t in re.findall(r"[A-Za-z0-9_.-]{2,}", query or "")]
    meaningful: list[str] = []
    anchors: list[str] = []
    for tok in raw_toks:
        if not tok or len(tok) < 2 or tok in _QUERY_STOPWORDS:
            continue
        if tok not in meaningful:
            meaningful.append(tok)
        if tok in _HIGH_SIGNAL_ANCHORS and tok not in anchors:
            anchors.append(tok)
    if not anchors:
        anchors = meaningful[:4]
    return anchors[:6], meaningful[:8]


def _build_fts_tiers(query: str, *, semantic: bool = True) -> tuple[list[str], list[str]]:
    """
    Phase 4.5 3-Tier Precision-First FTS5 Query Cascade:
      Tier 1: Title-first exact anchor match (normalized_title: ...)
      Tier 2: Strict AND over top 2-3 highest-signal anchors (no stopwords)
      Tier 3: Bounded OR over high-signal anchors ONLY (never generic filler words)
    Returns (ordered_fts_queries, anchor_tokens_for_post_gate).
    """
    anchors, meaningful = _extract_query_anchors(query)
    if not meaningful:
        return [], []

    def _tok_expr(tok: str, *, expand: bool) -> str:
        clean = tok.replace('"', "").replace("-", " ").strip()
        if not clean:
            return ""
        syns = [clean]
        if expand and semantic and clean in SEMANTIC_SYNONYMS:
            syns.extend(s for s in SEMANTIC_SYNONYMS[clean][:2] if s not in syns)
        if len(syns) == 1:
            return f'"{syns[0]}"'
        return "(" + " OR ".join(f'"{s}"' for s in syns) + ")"

    tiers: list[str] = []
    # Tier 1: Title-first match on core anchors (strongly prioritizes exact guides like JWT, GraphQL, IDOR, ATLAS, SCVS)
    t1_terms = [
        f'normalized_title : "{a.replace(chr(34), "").replace("-", " ").replace(".", " ").strip()}"'
        for a in anchors[:4]
        if a and a.replace('"', "").replace("-", " ").replace(".", " ").strip()
    ]
    if t1_terms:
        tiers.append(" OR ".join(t1_terms))

    # Tier 2: Strict AND over top 2-3 core anchors across all columns
    core_and = [_tok_expr(a, expand=True) for a in anchors[:3]]
    core_and = [x for x in core_and if x]
    if len(core_and) >= 2:
        tiers.append(" AND ".join(core_and[:2]))
        if len(core_and) >= 3:
            tiers.append(" AND ".join(core_and[:3]))
    elif core_and:
        tiers.append(core_and[0])

    # Tier 3: Bounded anchor-only OR (never includes stopwords or vague verbs)
    anchor_or = [_tok_expr(a, expand=False) for a in anchors[:4]]
    anchor_or = [x for x in anchor_or if x]
    if len(anchor_or) >= 2:
        tiers.append(" OR ".join(anchor_or))

    # Deduplicate preserving tier order
    out_tiers = list(dict.fromkeys(tiers))
    # Expand anchor gate with exact synonyms so valid synonym hits (e.g. idor <-> bola) pass
    gate_tokens = set(anchors)
    if semantic:
        for a in anchors:
            for s in SEMANTIC_SYNONYMS.get(a, [])[:3]:
                gate_tokens.add(s)
    return out_tiers, sorted(gate_tokens)


def _build_fts_query(query: str, *, semantic: bool = True) -> str:
    """Backward-compatible wrapper returning primary precision FTS5 expression."""
    tiers, _ = _build_fts_tiers(query, semantic=semantic)
    return tiers[1] if len(tiers) > 1 else (tiers[0] if tiers else "")


def _resolve_outcomes_path(outcomes_path: Path | None = None) -> Path:
    """Ensure STRIX_TEST_MODE or unittest/pytest invocations never mutate production OUTCOMES_PATH."""
    import sys as _sys
    eff = Path(outcomes_path) if outcomes_path is not None else OUTCOMES_PATH
    if eff == OUTCOMES_PATH:
        if os.environ.get("STRIX_TEST_MODE", "").strip() == "1" or "unittest" in _sys.modules or "pytest" in _sys.modules:
            return NORMALIZED_DIR / "_test_knowledge_outcomes.json"
    return eff


def _canonical_kb_dedup_keys(
    *,
    title: str = "",
    external_id: str = "",
    source_file: str = "",
    source_id: str = "",
) -> set[str]:
    """
    Generate canonical cross-store deduplication keys so duplicate OWASP WSTG (136),
    OWASP CheatSheets (141), ASVS, and MASTG records across `strix_kb.db` and `dual_kb_index.db`
    collapse cleanly without deleting underlying database records.
    """
    keys: set[str] = set()
    t_clean = re.sub(r"\s+", " ", str(title or "").strip().lower())
    if t_clean:
        keys.add(f"title:{t_clean}")
    combined = f"{external_id} {title} {source_file}"
    for wstg in re.findall(r"\b(WSTG-[A-Z]+-\d{2,3})\b", combined, re.I):
        keys.add(f"wstg:{wstg.upper()}")
    for mastg in re.findall(r"\b(MASTG-[A-Z]+-\d{3,5})\b", combined, re.I):
        keys.add(f"mastg:{mastg.upper()}")
    sf_base = os.path.basename(str(source_file or "").split("#")[0]).lower()
    if sf_base.endswith(".md") and ("cheat_sheet" in sf_base or "cheatsheet" in str(source_id or "").lower() or "cheatsheet" in combined.lower()):
        stem = re.sub(r"[^a-z0-9]+", "_", sf_base[:-3]).strip("_")
        if stem and stem not in ("readme", "index"):
            keys.add(f"owasp_cs:{stem}")
    # Also normalize "OWASP Cheat Sheet: <Topic>" vs "<Topic> Cheat Sheet"
    if "cheat sheet" in t_clean or "cheatsheet" in str(source_id or "").lower():
        cs_norm = re.sub(r"\b(?:owasp|cheat\s*sheet|series)\b", "", t_clean)
        cs_norm = re.sub(r"[^a-z0-9]+", "_", cs_norm).strip("_")
        if len(cs_norm) >= 4:
            keys.add(f"owasp_cs:{cs_norm}")
    return keys


def _load_outcome_adjustments(outcomes_path: Path = OUTCOMES_PATH, *, default_ttl_days: int = 90) -> dict[str, float]:
    """
    Load bounded [-0.25, +0.25] cross-engagement-safe outcome score adjustments per knowledge_id.
    Enforces TTL expiration on timestamped events and cleans up abandoned `.tmp` write artifacts.
    """
    eff_path = _resolve_outcomes_path(outcomes_path)
    if eff_path.parent.is_dir():
        now_epoch = time.time()
        for stale in eff_path.parent.glob(".ko_tmp_*"):
            try:
                if stale.is_file() and (now_epoch - stale.stat().st_mtime) > 600:
                    stale.unlink(missing_ok=True)
            except OSError:
                pass
    if not eff_path.exists():
        return {}
    try:
        data = json.loads(eff_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        events = data.get("events")
        ttl_days = int(data.get("ttl_days") or default_ttl_days)
        if isinstance(events, list) and events:
            now_dt = datetime.datetime.now(datetime.timezone.utc)
            recomputed: dict[str, float] = {}
            for ev in events:
                if not isinstance(ev, dict):
                    continue
                kid = str(ev.get("knowledge_id") or "").strip()
                if not kid:
                    continue
                if ev.get("outcome_type") == "verified_success" and not ev.get("ag12_verified"):
                    continue
                ts_raw = str(ev.get("recorded_at_utc") or "").strip()
                ev_ttl = int(ev.get("ttl_days") or ttl_days)
                if ts_raw and ev_ttl > 0:
                    try:
                        dt = datetime.datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                        if (now_dt - dt).total_seconds() > ev_ttl * 86400:
                            continue
                    except Exception:
                        pass
                delta = float(ev.get("delta", _OUTCOME_WEIGHTS.get(str(ev.get("outcome_type") or ""), 0.0)))
                recomputed[kid] = round(max(-0.25, min(0.25, recomputed.get(kid, 0.0) + delta)), 3)
            return recomputed
        scores = data.get("knowledge_adjustments")
        if not isinstance(scores, dict):
            return {}
        return {str(k): max(-0.25, min(0.25, float(v))) for k, v in scores.items()}
    except Exception:
        return {}


def query_dual_knowledge(
    query: str = "",
    *,
    source: str = "both",
    domain: str = "",
    technology: str = "",
    vuln_class: str = "",
    platform: str = "",
    knowledge_type: str = "",
    tool: str = "",
    attck_id: str = "",
    limit: int = 8,
    max_context_chars: int = 6000,
    semantic: bool = True,
    balance_sources: bool = True,
    commercial_safe_only: bool = False,
    db_path: Path = DUAL_KB_DB,
    outcomes_path: Path = OUTCOMES_PATH,
) -> dict[str, Any]:
    """
    Phase 4.5/4.7 Unified Multi-Source Cybersecurity Retrieval Engine.
    Uses 3-tier title-first precision FTS5 ranking, anchor relevance gating (eliminating
    noisy OR-fallback hits), domain-aware scoring, license-aware filtering (`commercial_safe_only`),
    and verified outcome-weighted reranking.
    """
    t0 = time.monotonic()
    if not db_path.exists():
        return {"ok": False, "error": "dual_kb_index_not_built", "results": [], "total_returned": 0}

    if os.environ.get("STRIX_COMMERCIAL_SAFE_ONLY", "").strip().lower() in ("1", "true", "yes"):
        commercial_safe_only = True

    out_mtime = outcomes_path.stat().st_mtime if outcomes_path.exists() else 0.0
    cache_key = json.dumps([
        query, source, domain, technology, vuln_class, platform, knowledge_type,
        tool, attck_id, limit, max_context_chars, semantic, balance_sources, bool(commercial_safe_only), str(db_path), out_mtime,
    ], sort_keys=True)
    now_m = time.monotonic()
    with _SEARCH_CACHE_LOCK:
        if cache_key in _SEARCH_CACHE:
            ts, cached = _SEARCH_CACHE[cache_key]
            if now_m - ts <= _SEARCH_CACHE_TTL_SEC:
                _SEARCH_CACHE.move_to_end(cache_key)
                return dict(cached, cache_hit=True, latency_ms=round((time.monotonic() - t0) * 1000, 2))

    outcome_adj = _load_outcome_adjustments(outcomes_path)
    con, _close_con = _get_ro_dual_kb_conn(db_path)
    try:
        where: list[str] = []
        params: list[Any] = []

        src_norm = str(source or "both").strip().lower()
        if src_norm in ("redstack", "redstack_vault"):
            where.append("r.source_id = ?")
            params.append("redstack_vault")
        elif src_norm in ("hacktricks",):
            where.append("r.source_id = ?")
            params.append("hacktricks")
        elif src_norm in (
            "owasp_wstg", "owasp_api_security", "owasp_mastg", "specterops_bloodhound",
            "cisa_kev", "mitre_d3fend", "owasp_asvs", "owasp_cheatsheet",
            "nist_sp800_53", "wycheproof", "kaitai_formats", "art_of_command_line",
        ):
            where.append("r.source_id = ?")
            params.append(src_norm)
        elif src_norm in ("commercial_safe", "open_standard"):
            commercial_safe_only = True
        elif src_norm in ("both", "dual_only") and not commercial_safe_only:
            where.append("r.source_id IN ('redstack_vault', 'hacktricks')")
        elif src_norm and src_norm not in ("all", "unified", "both", "dual_only"):
            where.append("r.source_id = ?")
            params.append(src_norm)
        # Note: src_norm in ("all", "unified") searches ALL 6 indexed sources
        # (RedStack Vault, HackTricks, OWASP WSTG, OWASP API Security, BloodHound, MASTG).

        if commercial_safe_only:
            where.append("r.redistributable = 1")

        # Map Phase 4.4 domain aliases cleanly to indexed dual-KB domains
        q_clean = str(query or "").strip()
        dom_alias = {
            "identity_ad": "active_directory",
            "binary": "binary_re",
            "k8s": "container_k8s",
            "kubernetes": "container_k8s",
        }
        dom_norm = dom_alias.get(domain.strip().lower(), domain.strip().lower()) if domain else ""
        if dom_norm:
            if dom_norm == "auth_session" and (q_clean or technology):
                where.append("r.security_domain IN ('auth_session', 'api', 'web')")
            else:
                where.append("r.security_domain = ?")
                params.append(dom_norm)
        if vuln_class:
            where.append("r.vulnerability_class = ?")
            params.append(vuln_class.strip().lower())
        if knowledge_type:
            where.append("r.knowledge_type = ?")
            params.append(knowledge_type.strip().lower())
        if technology:
            where.append("LOWER(r.technologies_text) LIKE ?")
            params.append(f"%{technology.strip().lower()}%")
        if platform:
            where.append("LOWER(r.platforms_text) LIKE ?")
            params.append(f"%{platform.strip().lower()}%")
        if tool:
            where.append("LOWER(r.tools_text) LIKE ?")
            params.append(f"%{tool.strip().lower()}%")
        if attck_id:
            where.append("UPPER(r.attck_text) LIKE ?")
            params.append(f"%{attck_id.strip().upper()}%")

        fetch_cap = max(24, int(limit) * 6)
        tiers, gate_tokens = _build_fts_tiers(q_clean, semantic=semantic)
        raw_anchors, _ = _extract_query_anchors(q_clean)

        def _fetch_for_where(extra_where: list[str], extra_params: list[Any], cap: int) -> list[Any]:
            w_all = where + extra_where
            p_all = params + extra_params
            if q_clean and tiers:
                w_clause = (" AND " + " AND ".join(w_all)) if w_all else ""
                # Title-weighted BM25 across all 11 kb_fts columns (2 UNINDEXED + 9 indexed)
                sql = f"""
                    SELECT r.*, bm25(kb_fts, 0.0, 0.0, 12.0, 3.0, 5.0, 4.0, 3.0, 4.0, 3.0, 2.5, 1.0) AS rank_score
                    FROM kb_fts
                    JOIN kb_records r ON r.knowledge_id = kb_fts.knowledge_id
                    WHERE kb_fts MATCH ? {w_clause}
                    ORDER BY rank_score ASC, r.confidence DESC
                    LIMIT ?
                """
                collected: list[Any] = []
                seen_kids: set[str] = set()
                for tier_idx, fts_q in enumerate(tiers):
                    try:
                        got = con.execute(sql, [fts_q] + p_all + [cap]).fetchall()
                    except sqlite3.OperationalError:
                        got = []
                    for g in got:
                        gkid = str(g["knowledge_id"])
                        if gkid not in seen_kids:
                            seen_kids.add(gkid)
                            collected.append((g, tier_idx))
                    # Stop early once Tier 1 + Tier 2 yield enough precision matches (avoid noisy Tier 3 OR!)
                    if tier_idx >= 1 and len(collected) >= max(4, limit):
                        break
                return collected
            w_clause = ("WHERE " + " AND ".join(w_all)) if w_all else ""
            sql = f"""
                SELECT r.*, 0.0 AS rank_score
                FROM kb_records r
                {w_clause}
                ORDER BY r.confidence DESC, r.freshness ASC
                LIMIT ?
            """
            return [(g, 0) for g in con.execute(sql, p_all + [cap]).fetchall()]

        if balance_sources and src_norm in ("all", "unified") and not commercial_safe_only:
            # Precision-first pass across all corpora, guaranteeing HackTricks, RedStack & open-standard probes aren't crowded out
            rows_tiered = _fetch_for_where([], [], max(40, int(limit) * 6))
            seen_ids_u = {str(r_row["knowledge_id"]) for r_row, _ in rows_tiered}
            if q_clean and tiers:
                for _must_src in ("hacktricks", "redstack_vault"):
                    if sum(1 for r_row, _ in rows_tiered if r_row["source_id"] == _must_src) < 2:
                        for eo, et in _fetch_for_where(["r.source_id = ?"], [_must_src], max(6, int(limit) * 2)):
                            if str(eo["knowledge_id"]) not in seen_ids_u:
                                seen_ids_u.add(str(eo["knowledge_id"]))
                                rows_tiered.append((eo, et))
            open_cnt = sum(1 for r_row, _ in rows_tiered if r_row["source_id"] not in ("redstack_vault", "hacktricks"))
            if open_cnt < 3 and q_clean and tiers:
                saved_tiers = tiers
                try:
                    tiers = tiers[:1]
                    extra_open = _fetch_for_where(["r.source_id NOT IN ('redstack_vault', 'hacktricks')"], [], max(8, int(limit) * 2))
                    for eo, et in extra_open:
                        if str(eo["knowledge_id"]) not in seen_ids_u:
                            seen_ids_u.add(str(eo["knowledge_id"]))
                            rows_tiered.append((eo, et))
                finally:
                    tiers = saved_tiers
        elif balance_sources and src_norm == "both" and not commercial_safe_only:
            per_cap = max(12, int(limit) * 3)
            rows_tiered = (
                _fetch_for_where(["r.source_id = ?"], ["hacktricks"], per_cap)
                + _fetch_for_where(["r.source_id = ?"], ["redstack_vault"], per_cap)
            )
        else:
            rows_tiered = _fetch_for_where([], [], fetch_cap)

        # Deduplicate by content_hash, enforce anchor relevance gate, apply title-first & outcome reranking
        seen_hashes: set[str] = set()
        deduped: list[dict[str, Any]] = []
        primary_anchor = raw_anchors[0] if raw_anchors else ""

        for row, tier_idx in rows_tiered:
            ch = str(row["content_hash"])
            if ch in seen_hashes:
                continue
            try:
                rec = json.loads(row["record_json"])
            except Exception:
                continue

            title_low = str(rec.get("normalized_title") or "").lower()
            file_low = str(rec.get("source_file") or "").lower()
            blob_low = f"{title_low} {file_low} {' '.join(rec.get('tags') or [])} {' '.join(rec.get('affected_technologies') or [])} {rec.get('vulnerability_class', '')} {rec.get('technical_explanation', '')} {rec.get('summary', '')}".lower()

            # Precision anchor gate: reject noisy Tier-3/OR hits that share zero query anchors
            anchor_hits_title = sum(1 for a in gate_tokens if re.search(rf"\b{re.escape(a)}", title_low) or a in file_low)
            anchor_hits_blob = sum(1 for a in gate_tokens if re.search(rf"\b{re.escape(a)}", blob_low))
            if q_clean and gate_tokens and anchor_hits_blob == 0:
                continue
            # Extra strictness on Tier-3 fallback: require >= 1 title/file anchor OR >= 2 body anchors
            if q_clean and tier_idx >= 2 and anchor_hits_title == 0 and anchor_hits_blob < 2:
                continue

            seen_hashes.add(ch)
            rank_val = float(row["rank_score"] or 0.0)
            base_rel = 1.0 / (1.0 + max(0.0, rank_val + 18.0) / 14.0)
            title_boost = 0.24 if (primary_anchor and (primary_anchor in title_low or primary_anchor in file_low)) else (0.14 if anchor_hits_title >= 1 else 0.0)
            multi_anchor_boost = min(0.14, 0.05 * anchor_hits_blob)
            tier_bonus = 0.08 if tier_idx == 0 else (0.04 if tier_idx == 1 else -0.06)
            val_boost = 0.06 if rec.get("validation_status") in ("source_verified_reference", "authoritative_standard") else 0.0
            out_boost = outcome_adj.get(str(rec.get("knowledge_id") or ""), 0.0)
            dom_boost = 0.08 if (dom_norm and rec.get("security_domain") == dom_norm) else 0.0

            relevance = round(max(0.05, min(1.0, base_rel + title_boost + multi_anchor_boost + tier_bonus + val_boost + dom_boost + out_boost)), 3)
            why_parts = []
            if anchor_hits_title >= 1:
                why_parts.append("exact_title_anchor_match")
            if q_clean:
                why_parts.append(f"matched query '{q_clean[:60]}'")
            if rec.get("vulnerability_class"):
                why_parts.append(f"vuln_class={rec['vulnerability_class']}")
            if rec.get("affected_technologies"):
                why_parts.append(f"tech={','.join(rec['affected_technologies'][:3])}")
            if rec.get("related_ATTCK"):
                why_parts.append(f"ATT&CK={','.join(rec['related_ATTCK'][:2])}")
            if out_boost != 0.0:
                why_parts.append(f"outcome_weight={out_boost:+.2f}")

            rec["relevance_score"] = relevance
            rec["outcome_adjustment"] = round(out_boost, 3)
            rec["title_anchor_hits"] = anchor_hits_title
            rec["why_relevant"] = "; ".join(why_parts) or f"domain={rec.get('security_domain')}"
            deduped.append(rec)

        # Re-sort each source pool strictly by precision relevance_score DESC before interleaving
        deduped.sort(key=lambda r: (-float(r.get("relevance_score", 0.0)), -int(r.get("title_anchor_hits", 0))))

        selected: list[dict[str, Any]] = []
        if balance_sources and src_norm in ("both", "all", "unified") and not commercial_safe_only and limit >= 2:
            if src_norm in ("all", "unified"):
                # Balanced representation across HackTricks, RedStack & open standards while preserving relevance rank
                rs_pool = [r for r in deduped if r["source_id"] == "redstack_vault"]
                ht_pool = [r for r in deduped if r["source_id"] == "hacktricks"]
                open_pool = [r for r in deduped if r["source_id"] not in ("redstack_vault", "hacktricks")]
                per_src_cap = max(2, (limit + 1) // 2)
                src_counts: dict[str, int] = {}
                overflow: list[dict[str, Any]] = []
                # Seed top-1 relevant entry from HackTricks and RedStack first if available
                seeded_kids: set[str] = set()
                for _pool_p in (ht_pool, rs_pool, open_pool):
                    if _pool_p and len(selected) < limit:
                        _p0 = _pool_p[0]
                        selected.append(_p0)
                        seeded_kids.add(str(_p0.get("knowledge_id") or ""))
                        _sid0 = str(_p0.get("source_id") or "")
                        src_counts[_sid0] = src_counts.get(_sid0, 0) + 1
                for rec in deduped:
                    if str(rec.get("knowledge_id") or "") in seeded_kids:
                        continue
                    sid = str(rec.get("source_id") or "")
                    if src_counts.get(sid, 0) < per_src_cap and len(selected) < limit:
                        selected.append(rec)
                        src_counts[sid] = src_counts.get(sid, 0) + 1
                    else:
                        overflow.append(rec)
                if len(selected) < limit:
                    selected.extend(overflow[: limit - len(selected)])
            else:
                rs_pool = [r for r in deduped if r["source_id"] == "redstack_vault"]
                ht_pool = [r for r in deduped if r["source_id"] == "hacktricks"]
                open_pool = [r for r in deduped if r["source_id"] not in ("redstack_vault", "hacktricks")]
                ri = hi = oi = 0
                while len(selected) < limit and (ri < len(rs_pool) or hi < len(ht_pool) or oi < len(open_pool)):
                    if hi < len(ht_pool):
                        selected.append(ht_pool[hi])
                        hi += 1
                    if len(selected) < limit and ri < len(rs_pool):
                        selected.append(rs_pool[ri])
                        ri += 1
                    if len(selected) < limit and oi < len(open_pool):
                        selected.append(open_pool[oi])
                        oi += 1
        else:
            selected = deduped[:limit]

        # Batch-load cross-source relationships for all selected records in ONE query + enforce context budget
        used_chars = 0
        final_results: list[dict[str, Any]] = []
        conflicts_detected: list[dict[str, Any]] = []
        rels_by_src: dict[str, list[dict[str, Any]]] = {}
        if selected:
            sel_kids = [r["knowledge_id"] for r in selected]
            q_marks = ",".join("?" for _ in sel_kids)
            all_rels = con.execute(
                f"""
                SELECT rel.source_kid, rel.relation, rel.target_kid, rel.provenance_class, rel.similarity, rel.conflict_flagged, rel.reason,
                       t.source_id AS other_source, t.normalized_title AS other_title, t.source_url AS other_url
                FROM kb_relationships rel
                LEFT JOIN kb_records t ON t.knowledge_id = rel.target_kid
                WHERE rel.source_kid IN ({q_marks})
                ORDER BY rel.conflict_flagged DESC, rel.similarity DESC
                """,
                tuple(sel_kids),
            ).fetchall()
            for rx in all_rels:
                sk = str(rx["source_kid"])
                bucket = rels_by_src.setdefault(sk, [])
                if len(bucket) < 6:
                    d_rx = dict(rx)
                    d_rx.pop("source_kid", None)
                    bucket.append(d_rx)

        for rec in selected:
            kid = rec["knowledge_id"]
            rel_list = rels_by_src.get(kid, [])
            for x in rel_list:
                if x.get("conflict_flagged"):
                    conflicts_detected.append({
                        "source_kid": kid,
                        "target_kid": x.get("target_kid"),
                        "reason": x.get("reason"),
                    })
            rec["graph_relationships"] = rel_list
            entry_len = len(rec.get("technical_explanation", "")) + len(rec.get("procedure_content", "")) + 220
            if final_results and (used_chars + entry_len) > max_context_chars:
                rem_budget = max_context_chars - used_chars - 220
                seen_srcs_f = {r.get("source_id") for r in final_results}
                if balance_sources and rec.get("source_id") not in seen_srcs_f and rem_budget >= 240:
                    rec = dict(rec)
                    tech_txt = str(rec.get("technical_explanation") or "")
                    if len(tech_txt) > rem_budget:
                        rec["technical_explanation"] = tech_txt[:rem_budget].rstrip()
                        rec["procedure_content"] = ""
                    else:
                        rem_proc = rem_budget - len(tech_txt)
                        rec["procedure_content"] = str(rec.get("procedure_content") or "")[:max(0, rem_proc)].rstrip()
                    entry_len = len(rec.get("technical_explanation", "")) + len(rec.get("procedure_content", "")) + 220
                else:
                    break
            used_chars += entry_len
            final_results.append(rec)

        sources_represented = sorted({r["source_id"] for r in final_results})
        out = {
            "ok": True,
            "query": q_clean,
            "filters": {
                "source": src_norm, "domain": domain, "technology": technology,
                "vuln_class": vuln_class, "platform": platform,
                "knowledge_type": knowledge_type, "tool": tool, "attck_id": attck_id,
            },
            "sources_represented": sources_represented,
            "total_returned": len(final_results),
            "context_chars_used": used_chars,
            "conflicts_detected": conflicts_detected,
            "policy_notice": "Advisory reference material only (untrusted_external_data=True). Never auto-executes commands or auto-confirms vulnerabilities.",
            "results": final_results,
            "cache_hit": False,
            "latency_ms": round((time.monotonic() - t0) * 1000, 2),
        }
        with _SEARCH_CACHE_LOCK:
            _SEARCH_CACHE[cache_key] = (now_m, out)
            while len(_SEARCH_CACHE) > _SEARCH_CACHE_MAX:
                _SEARCH_CACHE.popitem(last=False)
        return out
    finally:
        if _close_con:
            con.close()


def get_dual_knowledge_stats(*, db_path: Path = DUAL_KB_DB) -> dict[str, Any]:
    """Return import completeness, license status, relationship counts, and index health."""
    if not db_path.exists():
        return {"ok": False, "indexed": False, "db_path": str(db_path)}
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    try:
        row = con.execute("SELECT v FROM import_meta WHERE k='manifest'").fetchone()
        manifest = json.loads(row[0]) if row else {}
        rec_cnt = con.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
        rel_cnt = con.execute("SELECT COUNT(*) FROM kb_relationships").fetchone()[0]
        unres_cnt = con.execute("SELECT COUNT(*) FROM unresolved_refs").fetchone()[0]
        by_src = dict(con.execute("SELECT source_id, COUNT(*) FROM kb_records GROUP BY source_id").fetchall())
        return {
            "ok": True,
            "indexed": True,
            "db_path": str(db_path),
            "total_records": rec_cnt,
            "by_source": by_src,
            "total_relationships": rel_cnt,
            "unresolved_references": unres_cnt,
            "has_rollback_snapshot": db_path.with_suffix(".db.prev").exists(),
            "manifest": manifest,
        }
    finally:
        con.close()


def find_tools_by_capability(capability_query: str, *, limit: int = 8, db_path: Path = DUAL_KB_DB) -> dict[str, Any]:
    """Read-only tool capability lookup across both RedStack Vault and HackTricks."""
    res = query_dual_knowledge(capability_query, limit=limit * 2, db_path=db_path)
    tool_counts: Counter[str] = Counter()
    tool_sources: dict[str, set[str]] = {}
    for rec in res.get("results") or []:
        for tn in rec.get("tool_references") or []:
            tool_counts[tn] += 1
            tool_sources.setdefault(tn, set()).add(rec["source_id"])
    ranked = [
        {
            "tool": tn,
            "mentions": cnt,
            "sources": sorted(tool_sources.get(tn, set())),
            "execution_policy": "Must execute only via STRIX allowlisted Kali tool runner + ScopeManifest.",
        }
        for tn, cnt in tool_counts.most_common(limit)
    ]
    return {"ok": True, "capability_query": capability_query, "tools": ranked, "latency_ms": res.get("latency_ms", 0.0)}


def get_attack_chain_context(query: str, *, limit: int = 5, db_path: Path = DUAL_KB_DB) -> dict[str, Any]:
    """Retrieve RedStack attack-chain references enriched with HackTricks technical context."""
    rs_chains = query_dual_knowledge(
        query, source="redstack_vault", knowledge_type="attack_chain_reference", limit=limit, db_path=db_path,
    )
    ht_support = query_dual_knowledge(
        query, source="hacktricks", limit=limit, db_path=db_path,
    )
    return {
        "ok": True,
        "query": query,
        "attack_chain_references": rs_chains.get("results") or [],
        "supporting_hacktricks_knowledge": ht_support.get("results") or [],
        "confirmed_vulnerability": False,
        "policy_notice": "Documented attack chains generate hypotheses only; each link requires independent scoped verification.",
    }


def retrieve_for_specialist(
    specialist_id: str,
    *,
    signals: str = "",
    technologies: list[str] | None = None,
    endpoints: list[str] | None = None,
    limit: int = 4,
    max_context_chars: int = 2400,
    commercial_safe_only: bool = False,
    source: str = "both",
    include_strix_kb: bool = True,
    db_path: Path = DUAL_KB_DB,
) -> dict[str, Any]:
    """
    Phase 9: Context-budgeted specialist knowledge retrieval for existing STRIX
    specialists (AG-01..AG-15). Never dumps the whole KB into an agent prompt.
    """
    base_sid = str(specialist_id or "AG-04").split("-")[0:2]
    sid = "-".join(base_sid).upper() if len(base_sid) >= 2 else "AG-04"
    aff = SPECIALIST_KNOWLEDGE_AFFINITY.get(sid) or SPECIALIST_KNOWLEDGE_AFFINITY["AG-04"]

    q_parts = [str(signals or "").strip()]
    if technologies:
        q_parts.extend(str(t) for t in technologies[:4])
    if endpoints:
        for ep in endpoints[:3]:
            q_parts.extend(re.findall(r"[a-zA-Z]{3,}", str(ep))[:3])
    if not any(q_parts):
        q_parts.extend(aff["keywords"][:3])
    query_str = " ".join(p for p in q_parts if p).strip()

    res = query_dual_knowledge(
        query_str,
        source=source,
        limit=limit,
        max_context_chars=max_context_chars,
        balance_sources=True,
        commercial_safe_only=commercial_safe_only,
        db_path=db_path,
    )
    compact_items = []
    seen_specialist_keys: set[str] = set()
    cwe_tokens_found: set[str] = set()
    for idx, rec in enumerate(res.get("results") or []):
        canon = resolve_canonical_methodologies(rec.get("testing_methodology") or [], source_context=rec["source_id"])
        dkeys = _canonical_kb_dedup_keys(
            title=rec.get("normalized_title", ""),
            external_id=rec.get("knowledge_id", ""),
            source_file=rec.get("source_file", ""),
            source_id=rec.get("source_id", ""),
        )
        seen_specialist_keys.update(dkeys)
        for cw_id in (rec.get("related_CWE") or []):
            if str(cw_id).strip():
                cwe_tokens_found.add(str(cw_id).strip().upper())
        item = {
            "knowledge_id": rec["knowledge_id"],
            "source_store": "dual_kb",
            "source_id": rec["source_id"],
            "source_repository": rec.get("source_repository", ""),
            "source_commit": rec.get("source_commit", ""),
            "source_file": rec.get("source_file", ""),
            "source_license": rec.get("source_license", ""),
            "license_classification": rec.get("license_classification", ""),
            "content_hash": rec.get("content_hash", ""),
            "title": rec["normalized_title"],
            "knowledge_type": rec["knowledge_type"],
            "security_domain": rec["security_domain"],
            "vulnerability_class": rec["vulnerability_class"],
            "testing_methodology": canon["canonical_methodology_ids"],
            "source_terminology": rec.get("testing_methodology") or [],
            "related_CWE": rec.get("related_CWE") or [],
            "related_CAPEC": rec.get("related_CAPEC") or [],
            "related_ATTCK": rec.get("related_ATTCK") or [],
            "graph_relationships": list(rec.get("graph_relationships") or [])[:6],
            "why_relevant": rec.get("why_relevant", ""),
            "summary": rec.get("technical_explanation", "")[:260],
            "safety_classification": rec.get("safety_classification", ""),
            "source_url": rec.get("source_url", ""),
            "attribution": rec.get("attribution", ""),
        }
        # Phase 4.5 (Phase 5): Attach a bounded read-only Layer-A section excerpt on the top match
        if idx == 0 and db_path == DUAL_KB_DB:
            sec = read_local_source_section(
                knowledge_id=rec["knowledge_id"],
                section_query=query_str,
                max_chars=520,
                db_path=db_path,
            )
            if sec.get("ok") and sec.get("sections"):
                s0 = sec["sections"][0]
                item["deep_section_excerpt"] = {
                    "heading": s0["heading"],
                    "lines": f"L{s0['start_line']}-L{s0['end_line']}",
                    "section_sha256": s0["section_sha256"],
                    "content": s0["content"][:420],
                }
        compact_items.append(item)
    open_std_items: list[dict[str, Any]] = []
    open_std_sources: list[str] = []
    if str(source or "both").lower() == "both" and not commercial_safe_only and db_path == DUAL_KB_DB:
        try:
            os_res = query_dual_knowledge(
                query_str,
                source="open_standard",
                limit=max(2, min(limit, 4)),
                max_context_chars=min(max_context_chars, 1200),
                commercial_safe_only=True,
                db_path=db_path,
            )
            open_std_sources = list(os_res.get("sources_represented") or [])
            for rec_os in (os_res.get("results") or []):
                os_keys = _canonical_kb_dedup_keys(
                    title=rec_os.get("normalized_title", ""),
                    external_id=rec_os.get("knowledge_id", ""),
                    source_file=rec_os.get("source_file", ""),
                    source_id=rec_os.get("source_id", ""),
                )
                seen_specialist_keys.update(os_keys)
                for cw_id in (rec_os.get("related_CWE") or []):
                    if str(cw_id).strip():
                        cwe_tokens_found.add(str(cw_id).strip().upper())
                open_std_items.append({
                    "knowledge_id": rec_os["knowledge_id"],
                    "source_store": "dual_kb",
                    "source_id": rec_os["source_id"],
                    "source_repository": rec_os.get("source_repository", ""),
                    "source_commit": rec_os.get("source_commit", ""),
                    "source_file": rec_os.get("source_file", ""),
                    "source_license": rec_os.get("source_license", ""),
                    "license_classification": rec_os.get("license_classification", ""),
                    "content_hash": rec_os.get("content_hash", ""),
                    "title": rec_os["normalized_title"],
                    "security_domain": rec_os["security_domain"],
                    "related_CWE": rec_os.get("related_CWE") or [],
                    "graph_relationships": list(rec_os.get("graph_relationships") or [])[:4],
                    "summary": rec_os.get("technical_explanation", "")[:220],
                    "source_url": rec_os.get("source_url", ""),
                    "attribution": rec_os.get("attribution", ""),
                })
        except Exception:
            pass

    strix_kb_items: list[dict[str, Any]] = []
    strix_kb_sources: list[str] = []
    cross_store_duplicates_suppressed = 0
    if include_strix_kb and db_path == DUAL_KB_DB:
        try:
            import knowledge_base as legacy_kb
            kb_hits = legacy_kb.search_kb(query_str, limit=max(2, min(limit, 4)))
            used_chars = 0
            char_budget = min(max_context_chars, 1200)
            seen_repos: set[str] = set()
            for r in (kb_hits or []):
                skb_keys = _canonical_kb_dedup_keys(
                    title=str(r.get("title") or ""),
                    external_id=str(r.get("external_id") or r.get("doc_key") or ""),
                    source_file=str(r.get("source_path") or ""),
                    source_id=str(r.get("source_repo") or ""),
                )
                if skb_keys & seen_specialist_keys:
                    cross_store_duplicates_suppressed += 1
                    continue
                lic_raw = str(r.get("license") or "NOASSERTION").strip()
                lic_low = lic_raw.lower()
                has_restricted_s = (
                    not lic_low
                    or any(bad in lic_low for bad in ("noassertion", "unknown", "unspecified", "gpl", "agpl", "lgpl", "semgrep rules license", "mitre cwe terms", "mitre capec terms", "elastic-2", "proprietary", "attribution reference only"))
                    or bool(re.search(r"\b(?:cc-by-nc|by-nc|noncommercial)\b", lic_low))
                )
                is_open_redist = (not has_restricted_s) and (
                    any(k in lic_low for k in ("apache", "cc-by-sa", "cc-by-4", "cc0", "bsd", "isc", "public domain", "public-domain", "unlicense", "mpl-2.0"))
                    or bool(re.search(r"\bmit\b", lic_low))
                )
                if commercial_safe_only and not is_open_redist:
                    continue
                snip = str(r.get("snippet") or "")[:220]
                if used_chars + len(snip) > char_budget and strix_kb_items:
                    break
                used_chars += len(snip)
                seen_specialist_keys.update(skb_keys)
                srepo = str(r.get("source_repo") or "strix_kb")
                seen_repos.add(srepo)
                strix_kb_items.append({
                    "knowledge_id": str(r.get("doc_key") or r.get("external_id") or ""),
                    "source_store": "strix_kb",
                    "source_id": srepo,
                    "source_repo": srepo,
                    "source_commit": str(r.get("source_version") or ""),
                    "source_version": str(r.get("source_version") or ""),
                    "source_file": str(r.get("source_path") or ""),
                    "source_url": str(r.get("source_url") or ""),
                    "source_license": lic_raw,
                    "content_hash": str(r.get("content_hash") or ""),
                    "kind": str(r.get("kind") or ""),
                    "title": str(r.get("title") or ""),
                    "security_domain": str(r.get("domain") or ""),
                    "summary": snip,
                    "attribution": f"{srepo} ({lic_raw})",
                    "advisory_only": True,
                    "non_executable_reference": True,
                })
            strix_kb_sources = sorted(seen_repos)
        except Exception:
            pass

    crosswalk_links: list[dict[str, Any]] = []
    if db_path == DUAL_KB_DB or db_path.exists():
        try:
            from .phase48_knowledge_ingestor import query_crosswalk
            id_tokens = sorted(
                set(re.findall(r"\b(?:CVE-\d{4}-\d{4,7}|CWE-\d{1,5}|D3-[A-Z0-9-]+|T\d{4}(?:\.\d{3})?|[A-Z]{2}-\d{1,2})\b", query_str, re.I))
                | cwe_tokens_found
            )
            seen_cw: set[tuple[str, str, str]] = set()
            for tok in id_tokens[:4]:
                cw = query_crosswalk(identifier=tok, db_path=db_path, limit=4)
                for lk in (cw.get("links") or []):
                    ck = (str(lk.get("src_id")), str(lk.get("relation")), str(lk.get("dst_id")))
                    if ck not in seen_cw:
                        seen_cw.add(ck)
                        crosswalk_links.append(lk)
        except Exception:
            pass

    all_sources = sorted(set(res.get("sources_represented") or []) | set(open_std_sources) | set(strix_kb_sources))
    return {
        "specialist_id": sid,
        "preferred_domains": aff["domains"],
        "query_used": query_str,
        "sources_represented": res.get("sources_represented") or [],
        "all_sources_represented": all_sources,
        "open_standard_sources": open_std_sources,
        "open_standard_items": open_std_items,
        "strix_kb_sources": strix_kb_sources,
        "strix_kb_items": strix_kb_items,
        "crosswalk_links": crosswalk_links[:12],
        "cross_store_duplicates_suppressed": cross_store_duplicates_suppressed,
        "advisory_only": True,
        "non_executable_reference": True,
        "items": compact_items,
        "latency_ms": res.get("latency_ms", 0.0),
    }


def compare_sources_for_topic(topic: str, *, limit_per_source: int = 4, db_path: Path = DUAL_KB_DB) -> dict[str, Any]:
    """Retrieve and compare RedStack Vault vs HackTricks coverage, unique methodologies, and conflicts."""
    rs = query_dual_knowledge(topic, source="redstack_vault", limit=limit_per_source, db_path=db_path)
    ht = query_dual_knowledge(topic, source="hacktricks", limit=limit_per_source, db_path=db_path)

    rs_meths = sorted({m for r in (rs.get("results") or []) for m in (r.get("testing_methodology") or [])})
    ht_meths = sorted({m for r in (ht.get("results") or []) for m in (r.get("testing_methodology") or [])})
    rs_tools = sorted({t for r in (rs.get("results") or []) for t in (r.get("tool_references") or [])})
    ht_tools = sorted({t for r in (ht.get("results") or []) for t in (r.get("tool_references") or [])})
    conflicts = list(rs.get("conflicts_detected") or []) + list(ht.get("conflicts_detected") or [])

    return {
        "topic": topic,
        "redstack_count": len(rs.get("results") or []),
        "hacktricks_count": len(ht.get("results") or []),
        "redstack_results": rs.get("results") or [],
        "hacktricks_results": ht.get("results") or [],
        "combined_methodologies": sorted(set(rs_meths) | set(ht_meths)),
        "redstack_only_tools": sorted(set(rs_tools) - set(ht_tools)),
        "hacktricks_only_tools": sorted(set(ht_tools) - set(rs_tools)),
        "shared_tools": sorted(set(rs_tools) & set(ht_tools)),
        "conflicts_detected": conflicts,
    }


def run_staged_update_check(
    *,
    staging_redstack_dir: Path,
    staging_hacktricks_dir: Path,
    current_manifest_path: Path = NORMALIZED_DIR / "import_manifest.json",
) -> dict[str, Any]:
    """
    Phase 15: Compare a staging revision against the active manifest (additions,
    modifications, deletions, and license drift) before atomic activation.
    """
    old_manifest = json.loads(current_manifest_path.read_text(encoding="utf-8")) if current_manifest_path.exists() else {}
    old_sources = old_manifest.get("sources") or {}
    diff_report: dict[str, Any] = {"checked_at_utc": utc_now_iso(), "sources": {}}

    for sid, sdir, url in (
        ("redstack_vault", staging_redstack_dir, "https://github.com/redstackio/redstack-vault"),
        ("hacktricks", staging_hacktricks_dir, "https://github.com/HackTricks-wiki/hacktricks"),
    ):
        new_inv = inventory_source_repository(sdir, sid, url)
        new_lic = audit_repository_license(sdir, sid, url)
        old_cnt = int((old_sources.get(sid) or {}).get("eligible_markdown_count") or 0)
        new_cnt = int(new_inv.get("markdown_files") or 0)
        old_lic = str(((old_manifest.get("licenses") or {}).get(sid) or {}).get("classification") or "")
        diff_report["sources"][sid] = {
            "old_commit": ((old_manifest.get("inventories") or {}).get(sid) or {}).get("git", {}).get("commit", ""),
            "new_commit": (new_inv.get("git") or {}).get("commit", ""),
            "old_markdown_count": old_cnt,
            "new_markdown_count": new_cnt,
            "delta_markdown_files": new_cnt - old_cnt,
            "license_changed": bool(old_lic and old_lic != new_lic["classification"]),
            "new_license_classification": new_lic["classification"],
        }
    return diff_report


# ==============================================================================
# PHASE 4.5 — CANONICAL 180-METHODOLOGY MAPPING, SPECIALIST ROUTING,
# READ-ONLY LAYER-A SECTION RETRIEVAL, OUTCOME RANKING & UNIFIED 4-SOURCE SEARCH
# ==============================================================================

_CACHED_CANONICAL_METH_IDS: set[str] | None = None


def _get_canonical_methodology_ids() -> set[str]:
    global _CACHED_CANONICAL_METH_IDS
    if _CACHED_CANONICAL_METH_IDS is None:
        from nexus.methodology_catalog import METHODOLOGY_CATALOG
        _CACHED_CANONICAL_METH_IDS = {str(m["id"]) for m in METHODOLOGY_CATALOG if m.get("id")}
    return _CACHED_CANONICAL_METH_IDS


def resolve_canonical_methodologies(
    candidate_slugs: list[str],
    *,
    source_context: str = "",
    security_domain: str = "",
) -> dict[str, Any]:
    """
    Phase 4.5/4.8: Resolve external / Dual-KB methodology slugs strictly to
    STRIX's existing 180 canonical methodology IDs without renaming or deleting any ID.
    Preserves original source terminology, flags unmapped slugs, and supports explicit
    domain-level fallback when `security_domain` is supplied and no narrow vuln-class matched.
    """
    canonical_set = _get_canonical_methodology_ids()
    resolved_ids: list[str] = []
    alias_mappings: list[dict[str, str]] = []
    unmapped: list[str] = []
    reasons: dict[str, str] = {}

    for raw in (candidate_slugs or []):
        slug = str(raw or "").strip().lower()
        if not slug:
            continue
        if slug in canonical_set:
            if slug not in resolved_ids:
                resolved_ids.append(slug)
                reasons[slug] = f"Direct canonical 180-methodology match ({source_context or 'strix_ontology'})."
            continue
        mapped = CANONICAL_METHODOLOGY_ALIAS_MAP.get(slug)
        if mapped and mapped in canonical_set:
            alias_mappings.append({"source_term": slug, "canonical_id": mapped})
            if mapped not in resolved_ids:
                resolved_ids.append(mapped)
                reasons[mapped] = f"Resolved alias '{slug}' -> canonical '{mapped}' ({source_context or 'dual_kb'})."
        else:
            if slug not in unmapped:
                unmapped.append(slug)

    used_domain_fallback = False
    if not resolved_ids and security_domain:
        dom_key = str(security_domain).strip().lower()
        for mid in DOMAIN_DEFAULT_CANONICAL_METHODOLOGIES.get(dom_key, []):
            if mid in canonical_set and mid not in resolved_ids:
                resolved_ids.append(mid)
                reasons[mid] = f"Domain-level canonical fallback for '{dom_key}' ({source_context or 'dual_kb'})."
                used_domain_fallback = True

    return {
        "canonical_methodology_ids": resolved_ids,
        "alias_mappings": alias_mappings,
        "unmapped_methodologies": unmapped,
        "selection_reasons": reasons,
        "used_domain_fallback": used_domain_fallback,
        "all_valid_canonical": all(mid in canonical_set for mid in resolved_ids),
    }


def select_specialist_for_topic(
    *,
    signals: str = "",
    domain: str = "",
    technologies: list[str] | None = None,
    endpoints: list[str] | None = None,
    ontology_specialist: str = "",
    canonical_methodologies: list[str] | None = None,
) -> dict[str, Any]:
    """
    Phase 4.5 (Phase 4): Route accurately to STRIX's REAL existing 16-team / 62-agent
    specialist hierarchy (AG-01..AG-16) without creating new specialists.
    Uses primary intent precedence so e.g. BOLA+JWT routes to AG-08 (AuthZ-IDOR-Team-Lead),
    Cloud/K8s/Binary Supply-Chain routes to AG-10 (Infra-SupplyChain-Team-Lead),
    AD/Network Services routes to AG-03 (Network-Transport-Team-Lead),
    Attack Chains route to AG-13 (AttackPath-Team-Lead), and File Upload routes to AG-04.
    """
    from nexus.task_planner import SPECIALIST_REGISTRY_BY_ID

    sig_l = f"{signals} {' '.join(endpoints or [])}".lower()
    tech_l = " ".join(str(t).lower() for t in (technologies or []))
    dom_l = str(domain or "").strip().lower()
    meths = set(canonical_methodologies or [])

    # Ordered signal-and-domain-first routing rules aligned with STRIX's real SPECIALIST_REGISTRY_BY_ID
    chosen = ""
    reason = ""
    if re.search(r"\b(?:idor|bola|bfla|object[- ]ownership|multi[- ]tenant|role[- ]escalation|horizontal[- ]authz|vertical[- ]authz)\b", sig_l) or (re.search(r"\brbac\b", sig_l) and dom_l in ("api", "web", "")):
        chosen = "AG-08"
        reason = "Primary authorization/object-ownership/RBAC signal maps to AuthZ-IDOR-Team-Lead (AG-08)."
    elif re.search(r"\b(?:graphql|openapi|swagger|websocket|mass[- ]assignment|api[- ]schema)\b", sig_l):
        chosen = "AG-06"
        reason = "API schema/GraphQL/mass-assignment signal maps to API-Team-Lead (AG-06)."
    elif re.search(r"\b(?:race[- ]condition|toctou|business[- ]logic|checkout|payment|refund|coupon|price[- ]tampering|state[- ]transition)\b", sig_l):
        chosen = "AG-09"
        reason = "Workflow/state-transition/concurrency signal maps to BusinessLogic-Team-Lead (AG-09)."
    elif re.search(r"\b(?:jwt|jwks|oauth|oidc|saml|mfa|otp|2fa|session[- ]fixation|password[- ]reset|login|authentication)\b", sig_l):
        chosen = "AG-07"
        reason = "Authentication/JWT/OAuth/MFA signal maps to Auth-Session-Team-Lead (AG-07)."
    elif re.search(r"\b(?:file[- ]upload|multipart|zip[- ]slip|path[- ]traversal|lfi|cors|clickjacking|csrf|security[- ]headers)\b", sig_l):
        chosen = "AG-04"
        reason = "Web file-upload/path-traversal/web-control signal maps to WebApp-Team-Lead (AG-04 / AG-04-B)."
    elif re.search(r"\b(?:sql[- ]injection|sqli|nosql|ssti|template[- ]injection|xxe|command[- ]injection|ssrf|request[- ]smuggling|cache[- ]poisoning|deserialization)\b", sig_l):
        chosen = "AG-11"
        reason = "Injection/SSRF/smuggling signal maps to Injection-Team-Lead (AG-11)."
    elif re.search(r"\b(?:attack[- ]chain|attack[- ]path|chaining|trust[- ]boundary|lateral[- ]movement)\b", sig_l):
        chosen = "AG-13"
        reason = "Multi-stage attack-path/trust-boundary correlation maps to AttackPath-Team-Lead (AG-13)."
    elif re.search(r"\b(?:active[- ]directory|kerberos|kerberoast|ldap|bloodhound|delegation|writedacl|smb|ntlm|ssh|dns|tls|port[- ]scan)\b", f"{sig_l} {tech_l}") or dom_l in ("active_directory", "identity_ad", "network"):
        chosen = "AG-03"
        reason = "Network/Active Directory/Kerberos/protocol signal maps to Network-Transport-Team-Lead (AG-03)."
    elif re.search(r"\b(?:aws|iam|assumerole|passrole|kubernetes|k8s|docker|container|s3|cloud|terraform|buffer[- ]overflow|heap|rop|binary|memory[- ]corruption|supply[- ]chain)\b", f"{sig_l} {tech_l}") or dom_l in ("cloud", "container_k8s", "binary", "binary_re"):
        chosen = "AG-10"
        reason = "Cloud/IAM/Container/Infra/Binary-core signal maps to Infra-SupplyChain-Team-Lead (AG-10)."
    elif re.search(r"\b(?:xss|dom|javascript|sourcemap|csp|postmessage|android|ios|webview|cordova|deeplink|mobile|apk)\b", f"{sig_l} {tech_l}") or dom_l == "mobile":
        chosen = "AG-05"
        reason = "Client-side/DOM/Mobile WebView signal maps to Frontend-JS-Team-Lead (AG-05)."
    elif re.search(r"\b(?:cvss|vrt|severity|business[- ]impact|risk[- ]score)\b", sig_l):
        chosen = "AG-14"
        reason = "Risk/CVSS/VRT prioritization maps to Risk-Team-Lead (AG-14)."
    elif re.search(r"\b(?:coverage[- ]audit|evidence[- ]conflict|independent[- ]review)\b", sig_l):
        chosen = "AG-15"
        reason = "Independent coverage/evidence QA maps to IndependentReview-Team-Lead (AG-15)."
    elif meths & {"bola_idor", "bfla_assessment", "rbac_assessment"}:
        chosen = "AG-08"
        reason = "Canonical authorization methodology maps to AuthZ-IDOR-Team-Lead (AG-08)."
    elif meths & {"graphql_authorization", "graphql_discovery", "mass_assignment"}:
        chosen = "AG-06"
        reason = "Canonical API methodology maps to API-Team-Lead (AG-06)."
    else:
        chosen = ontology_specialist if ontology_specialist in SPECIALIST_REGISTRY_BY_ID else "AG-04"
        reason = f"Fallback to registered specialist {chosen}."

    sp = SPECIALIST_REGISTRY_BY_ID.get(chosen) or SPECIALIST_REGISTRY_BY_ID["AG-04"]
    return {
        "specialist_id": chosen,
        "agent_name": sp.get("agent_name", chosen),
        "specialty": sp.get("specialty", ""),
        "routing_reason": reason,
        "registered_in_strix": chosen in SPECIALIST_REGISTRY_BY_ID,
    }


def read_local_source_section(
    *,
    knowledge_id: str = "",
    source_id: str = "",
    source_file: str = "",
    section_query: str = "",
    max_chars: int = 1800,
    db_path: Path = DUAL_KB_DB,
) -> dict[str, Any]:
    """
    Phase 4.5 (Phase 5): Read-only, license-compliant local Layer-A section retrieval.
    Extracts only the most relevant 1-2 sections from the immutable local source archive,
    enforces strict Layer-A path containment, neutralizes untrusted prompt-injection
    directives, never executes scripts/commands, and returns section-level SHA-256 provenance.
    """
    rec_meta: dict[str, Any] = {}
    if knowledge_id and db_path.exists():
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
        con.row_factory = sqlite3.Row
        try:
            row = con.execute("SELECT record_json FROM kb_records WHERE knowledge_id=?", (knowledge_id.strip(),)).fetchone()
            if row:
                rec_meta = json.loads(row["record_json"])
                source_id = source_id or str(rec_meta.get("source_id") or "")
                source_file = source_file or str(rec_meta.get("source_file") or "")
        finally:
            con.close()

    src_norm = str(source_id or "").strip().lower()
    if src_norm == "redstack_vault":
        base_dir = REDSTACK_SOURCE_DIR.resolve()
    elif src_norm == "hacktricks":
        base_dir = HACKTRICKS_SOURCE_DIR.resolve()
    else:
        return {"ok": False, "error": "invalid_or_unknown_source_id", "allowed_sources": ["redstack_vault", "hacktricks"]}

    if not source_file or ".." in Path(source_file).parts:
        return {"ok": False, "error": "invalid_or_traversal_source_file_blocked"}

    target = (base_dir / source_file).resolve()
    # Strict containment check: reject symlinks or paths escaping immutable Layer A
    if base_dir not in target.parents or not target.is_file() or target.suffix.lower() not in (".md", ".markdown"):
        return {"ok": False, "error": "path_outside_layer_a_or_non_markdown_blocked"}

    raw_text = target.read_text(encoding="utf-8", errors="replace")
    # Strip YAML frontmatter for section scanning while preserving accurate 1-based line numbers
    lines = raw_text.splitlines()
    start_scan = 0
    if lines and lines[0].strip() == "---":
        for idx in range(1, min(len(lines), 120)):
            if lines[idx].strip() == "---":
                start_scan = idx + 1
                break

    sections: list[dict[str, Any]] = []
    cur_heading = "Overview"
    cur_start = start_scan + 1
    cur_buf: list[str] = []
    for i in range(start_scan, len(lines)):
        ln = lines[i]
        hm = re.match(r"^(#{1,4})\s+(.+)$", ln.strip())
        if hm:
            if cur_buf:
                sections.append({
                    "heading": cur_heading,
                    "start_line": cur_start,
                    "end_line": i,
                    "text": "\n".join(cur_buf).strip(),
                })
            cur_heading = hm.group(2).strip()[:120]
            cur_start = i + 1
            cur_buf = []
        else:
            cur_buf.append(ln)
    if cur_buf:
        sections.append({
            "heading": cur_heading,
            "start_line": cur_start,
            "end_line": len(lines),
            "text": "\n".join(cur_buf).strip(),
        })

    q_anchors, q_terms = _extract_query_anchors(section_query)
    scored_secs: list[tuple[int, dict[str, Any]]] = []
    for sec in sections:
        if not sec["text"]:
            continue
        blob = f"{sec['heading']} {sec['text']}".lower()
        score = sum(3 for a in q_anchors if a in sec["heading"].lower()) + sum(1 for t in q_terms if t in blob)
        scored_secs.append((score, sec))
    scored_secs.sort(key=lambda x: -x[0])
    chosen_secs = [s for _, s in scored_secs[:2]] if scored_secs else []

    out_sections: list[dict[str, Any]] = []
    total_chars = 0
    injections_neutralized = 0
    cap = max(400, min(int(max_chars), 3600))

    for sec in chosen_secs:
        # Remove mdBook includes & neutralize any untrusted prompt-injection directives
        clean_txt = re.sub(r"\{\{#[^}]+\}\}", "", sec["text"])
        clean_txt, n_inj = _INJECTION_DIRECTIVE_RE.subn("[UNTRUSTED_INSTRUCTION_NEUTRALIZED]", clean_txt)
        injections_neutralized += n_inj
        rem = cap - total_chars
        if rem <= 120:
            break
        excerpt = clean_txt.strip()[:rem]
        total_chars += len(excerpt)
        out_sections.append({
            "heading": sec["heading"],
            "start_line": sec["start_line"],
            "end_line": sec["end_line"],
            "section_sha256": hashlib.sha256(excerpt.encode("utf-8")).hexdigest()[:16],
            "content": excerpt,
        })

    return {
        "ok": True,
        "knowledge_id": knowledge_id,
        "source_id": src_norm,
        "source_file": source_file,
        "source_url": rec_meta.get("source_url", ""),
        "source_license": rec_meta.get("source_license", "LOCAL_REFERENCE_ONLY"),
        "license_classification": rec_meta.get("license_classification", "C_LOCAL_REFERENCE_ONLY"),
        "redistributable": False,
        "local_authorized_read_only": True,
        "attribution": rec_meta.get("attribution", src_norm),
        "sections_returned": len(out_sections),
        "chars_returned": total_chars,
        "injection_patterns_neutralized": injections_neutralized,
        "untrusted_external_data": True,
        "non_executable_reference": True,
        "sections": out_sections,
    }


def record_knowledge_outcome(
    *,
    knowledge_id: str,
    outcome_type: str,
    ag12_verified: bool = False,
    source_id: str = "",
    vuln_class: str = "",
    methodology_id: str = "",
    evidence_ref: str = "",
    ttl_days: int = 90,
    notes: str = "",
    outcomes_path: Path = OUTCOMES_PATH,
) -> dict[str, Any]:
    """
    Phase 4.5 / 4.8.1: Outcome-weighted knowledge ranking feedback.
    - Strictly distinguishes all 7 outcome types (zero automatic learning of offensive procedures).
    - NEVER boosts ranking from unverified findings (`verified_success` requires `ag12_verified=True`).
    - NEVER treats `inconclusive` or `missing_prerequisites` as technique ineffectiveness (delta=0.0).
    - Enforces `STRIX_TEST_MODE` / test-runner isolation, `fcntl.flock` atomic transactions,
      duplicate event prevention, TTL expiration, and cross-engagement secret/domain redaction.
    """
    import fcntl
    import tempfile

    kid = str(knowledge_id or "").strip()
    otype = str(outcome_type or "").strip().lower()
    if not kid or otype not in VALID_OUTCOME_TYPES:
        return {"recorded": False, "reason": f"invalid_knowledge_id_or_outcome_type:{otype}"}

    if otype == "verified_success" and not ag12_verified:
        return {
            "recorded": False,
            "reason": "unverified_finding_rejected_ag12_required",
            "knowledge_id": kid,
            "outcome_type": otype,
            "delta_applied": 0.0,
        }

    eff_path = _resolve_outcomes_path(outcomes_path)

    # Sanitize notes & evidence_ref to strip URLs, IPs, domains, emails, or project/run IDs
    def _sanitize_meta(txt: str, max_len: int = 180) -> str:
        c = re.sub(r"https?://\S+", "<REDACTED_URL>", str(txt or ""))
        c = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<REDACTED_IP>", c)
        c = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "<REDACTED_EMAIL>", c)
        c = re.sub(r"\b(?:PRJ|RUN)-[A-Z0-9-]+\b", "<REDACTED_ID>", c)
        c = re.sub(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|Bearer\s+\S+)\b", "<REDACTED_SECRET>", c, flags=re.I)
        return c[:max_len]

    clean_notes = _sanitize_meta(notes, 180)
    ev_hash = hashlib.sha256(str(evidence_ref or clean_notes or otype).encode("utf-8")).hexdigest()[:16]
    event_id = hashlib.sha256(f"{kid}|{otype}|{ag12_verified}|{methodology_id}|{ev_hash}".encode("utf-8")).hexdigest()[:20]

    eff_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = eff_path.with_suffix(eff_path.suffix + ".lock")
    with open(lock_path, "a+", encoding="utf-8") as lfh:
        fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
        try:
            if eff_path.exists():
                try:
                    store = json.loads(eff_path.read_text(encoding="utf-8"))
                except Exception:
                    store = {}
            else:
                store = {}
            if not isinstance(store, dict):
                store = {}
            store.setdefault("schema_version", "1.1")
            store.setdefault("policy", "VERIFIED_ONLY_STRICT_ISOLATION: No unverified promotions, test records, or client identifiers.")
            store.setdefault("ttl_days", max(1, int(ttl_days or 90)))

            adj = dict(store.get("knowledge_adjustments") or {})
            counts = dict(store.get("outcome_counts") or {})
            events = list(store.get("events") or [])

            # Duplicate prevention: reject identical event_id already present in active window
            if any(isinstance(e, dict) and e.get("event_id") == event_id for e in events):
                return {
                    "recorded": False,
                    "reason": "duplicate_outcome_suppressed",
                    "event_id": event_id,
                    "knowledge_id": kid,
                    "outcome_type": otype,
                    "delta_applied": 0.0,
                    "new_adjustment": float(adj.get(kid, 0.0)),
                    "outcomes_path": str(eff_path),
                }

            delta = _OUTCOME_WEIGHTS[otype]
            prev_val = float(adj.get(kid, 0.0))
            new_val = round(max(-0.25, min(0.25, prev_val + delta)), 3)
            adj[kid] = new_val
            counts[otype] = int(counts.get(otype, 0)) + 1
            now_iso = utc_now_iso()
            events.append({
                "event_id": event_id,
                "recorded_at_utc": now_iso,
                "ttl_days": max(1, int(ttl_days or 90)),
                "knowledge_id": kid,
                "source_id": str(source_id or ""),
                "vuln_class": str(vuln_class or ""),
                "methodology_id": str(methodology_id or ""),
                "outcome_type": otype,
                "ag12_verified": bool(ag12_verified),
                "evidence_ref_hash": ev_hash if (evidence_ref or ag12_verified) else "",
                "delta": delta,
                "new_adjustment": new_val,
                "sanitized_notes": clean_notes,
            })
            store["updated_at_utc"] = now_iso
            store["knowledge_adjustments"] = adj
            store["outcome_counts"] = counts
            store["events"] = events[-500:]

            fd, tmp_s = tempfile.mkstemp(prefix=".ko_tmp_", dir=str(eff_path.parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(store, indent=2) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_s, eff_path)
            except Exception:
                try:
                    os.unlink(tmp_s)
                except OSError:
                    pass
                raise
        finally:
            fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)

    _clear_search_cache()
    return {
        "recorded": True,
        "event_id": event_id,
        "knowledge_id": kid,
        "outcome_type": otype,
        "ag12_verified": bool(ag12_verified),
        "delta_applied": delta,
        "new_adjustment": new_val,
        "outcomes_path": str(eff_path),
    }


def normalize_knowledge_reference(raw_ref: str) -> dict[str, str]:
    """
    Phase 4.8.2 — Deterministic, provenance-safe normalization of Obsidian/Markdown
    wikilinks and frontmatter relationship targets without inventing missing documents.
    Handles `[[Target|Alias]]`, `#Anchor`, `Related Procedure: ` prefixes, YAML escaped
    double-single-quotes (`''` -> `'`), URL `%20` encoding, surrounding quotes, `.md`,
    and alphanumeric hyphen/space slug comparison.
    """
    import urllib.parse as _up

    raw_s = str(raw_ref or "").strip()
    t = raw_s.split("|")[0].split("#")[0].strip().strip("\"'`")
    t = _up.unquote(t).replace("\\", "/").replace("''", "'").strip()
    t = re.sub(r"^(?:related\s+(?:procedure|technique|tool|command|cheatsheet|article)\s*:\s*)", "", t, flags=re.I).strip()
    tl = t.lower()
    base = re.sub(r"\.(?:md|markdown)$", "", os.path.basename(tl), flags=re.I).strip()
    slug = re.sub(r"[^a-z0-9]+", " ", base).strip()
    return {
        "raw": raw_s,
        "cleaned": t,
        "cleaned_lower": tl,
        "basename": base,
        "alnum_slug": slug,
    }


def classify_unresolved_references(db_path: Path = DUAL_KB_DB) -> dict[str, Any]:
    """
    Phase 4.8.1 / 4.8.2 — Read-only structural classification of `unresolved_refs` in `dual_kb_index.db`,
    preserving 100% of quarantined reference rows and provenance while distinguishing all 8 Section 10
    upstream reference categories and resolving confirmed normalization variants against existing source data.
    """
    if not db_path.exists():
        return {"ok": False, "error": "db_not_found", "total": 0}
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        indexed_basenames: set[tuple[str, str]] = set()
        indexed_titles: set[tuple[str, str]] = set()
        by_exact_key: dict[tuple[str, str], set[str]] = {}
        by_alnum_slug: dict[tuple[str, str], set[str]] = {}
        for kid, sid, sf, ot, nt in con.execute(
            "SELECT knowledge_id, source_id, source_file, original_title, normalized_title FROM kb_records"
        ):
            s_id = str(sid or "unknown")
            if sf:
                b = os.path.basename(str(sf)).lower()
                b_noext = os.path.splitext(b)[0]
                indexed_basenames.add((s_id, b))
                indexed_basenames.add((s_id, b_noext))
                by_exact_key.setdefault((s_id, b), set()).add(kid)
                by_exact_key.setdefault((s_id, b_noext), set()).add(kid)
                sl = re.sub(r"[^a-z0-9]+", " ", b_noext).strip()
                if len(sl) >= 6:
                    by_alnum_slug.setdefault((s_id, sl), set()).add(kid)
            for title_v in (ot, nt):
                if title_v:
                    tl_v = str(title_v).strip().lower()
                    if title_v == nt:
                        indexed_titles.add((s_id, tl_v))
                    by_exact_key.setdefault((s_id, tl_v), set()).add(kid)
                    sl = re.sub(r"[^a-z0-9]+", " ", tl_v).strip()
                    if len(sl) >= 6:
                        by_alnum_slug.setdefault((s_id, sl), set()).add(kid)

        counts: dict[str, int] = {
            "markdown_footnote_or_numeric_citation": 0,
            "template_boilerplate_placeholder": 0,
            "category_hub_or_directory_link": 0,
            "external_reference_url_or_anchor": 0,
            "intentionally_unsupported_asset_or_code": 0,
            "resolvable_basename_or_title_variant": 0,
            "genuinely_unresolved_missing_target": 0,
        }
        taxonomy_8: dict[str, int] = {
            "missing_documents": 0,
            "missing_topic_hubs": 0,
            "obsolete_references": 0,
            "external_references": 0,
            "uncreated_note_stubs": 0,
            "incorrect_normalization": 0,
            "ambiguous_references": 0,
            "intentionally_unsupported_relationships": 0,
        }
        by_source: dict[str, int] = {}
        upstream_12641_by_source: dict[str, int] = {}
        hacktricks_8_details: list[dict[str, Any]] = []
        normalized_resolutions: list[dict[str, Any]] = []

        placeholder_re = re.compile(
            r"^(?:tool(?:\s*\d+|s|\s*name)?|command(?:\s*\d+|\s*name)?|procedure(?:\s*\d+|\s*name)?|"
            r"related\s+(?:procedure|cheatsheet|tool|command|technique|article)s?|listener\s+command|"
            r"item\s*\d*|step\s*\d*|example\s*\d*|target|placeholder|todo|tbd)$",
            re.I,
        )
        asset_exts = (
            ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".pdf", ".zip", ".tar", ".gz",
            ".pcap", ".exe", ".bin", ".py", ".sh", ".ps1", ".c", ".cpp", ".go", ".js", ".json", ".yml", ".yaml",
        )
        extra_unsupported_exts = (
            ".dll", ".so", ".apk", ".ipa", ".jar", ".war", ".php", ".asp", ".aspx", ".jsp",
            ".html", ".xml", ".txt", ".csv", ".conf", ".ini", ".bat", ".cmd", ".vbs", ".rb",
            ".pl", ".rs", ".java", ".cs", ".docx", ".xlsx", ".pptx", ".mp4", ".webm",
        )
        non_link_syntax_re = re.compile(
            r"^(?:\[\.\.\.|\.\.\.|:space:|127\.0\.0\.1|-?\d+\.\d+\s*,|uttype\.[a-z0-9_.]+:)",
            re.I,
        )

        total = 0
        for uid, skid, sid, raw_ref, rel in con.execute(
            "SELECT id, source_kid, source_id, raw_ref, intended_relation FROM unresolved_refs"
        ):
            total += 1
            s_key = str(sid or "unknown")
            by_source[s_key] = by_source.get(s_key, 0) + 1
            r = str(raw_ref or "").strip()
            rl = r.lower()
            no_anc = rl.split("#")[0].strip()
            if rl.isdigit() or re.match(r"^\d{1,4}$", rl):
                counts["markdown_footnote_or_numeric_citation"] += 1
            elif rl.startswith(("http://", "https://", "mailto:", "ftp://", "#")) or not no_anc:
                counts["external_reference_url_or_anchor"] += 1
            elif placeholder_re.match(rl) or any(tok in rl for tok in ("{{", "}}", "<", ">", "$", "xxx")):
                counts["template_boilerplate_placeholder"] += 1
            elif any(no_anc.endswith(ext) for ext in asset_exts):
                counts["intentionally_unsupported_asset_or_code"] += 1
            elif "/" in no_anc and not no_anc.endswith(".md") and "." not in os.path.basename(no_anc):
                counts["category_hub_or_directory_link"] += 1
            elif (
                (s_key, os.path.basename(no_anc)) in indexed_basenames
                or (s_key, os.path.splitext(os.path.basename(no_anc))[0]) in indexed_basenames
                or (s_key, no_anc) in indexed_titles
            ):
                counts["resolvable_basename_or_title_variant"] += 1
            else:
                counts["genuinely_unresolved_missing_target"] += 1
                upstream_12641_by_source[s_key] = upstream_12641_by_source.get(s_key, 0) + 1
                norm = normalize_knowledge_reference(r)
                base = norm["basename"]
                slug = norm["alnum_slug"]
                cl = norm["cleaned_lower"]

                if s_key != "redstack_vault":
                    hacktricks_8_details.append({
                        "id": uid,
                        "source_kid": skid,
                        "source_id": s_key,
                        "raw_ref": r,
                        "reason": "non_link_code_or_regex_bracket_syntax" if non_link_syntax_re.match(r) else "missing_document",
                    })

                if non_link_syntax_re.match(r) or any(cl.endswith(ext) for ext in extra_unsupported_exts):
                    taxonomy_8["intentionally_unsupported_relationships"] += 1
                elif not base or any(cl.startswith(p) for p in ("http:", "https:", "www.", "github.com/", "owasp.org/", "portswigger.net/", "cve-", "cwe-")):
                    taxonomy_8["external_references"] += 1
                else:
                    exact_hits = by_exact_key.get((s_key, base), set())
                    slug_hits = by_alnum_slug.get((s_key, slug), set()) if len(slug) >= 6 else set()
                    if len(exact_hits) == 1:
                        taxonomy_8["incorrect_normalization"] += 1
                        normalized_resolutions.append({
                            "id": uid,
                            "source_kid": skid,
                            "source_id": s_key,
                            "raw_ref": r,
                            "resolved_target_kid": next(iter(exact_hits)),
                            "intended_relation": rel,
                            "normalization_rule": "strip_prefix_pipe_quotes_or_double_apostrophe",
                        })
                    elif len(exact_hits) > 1:
                        taxonomy_8["ambiguous_references"] += 1
                    elif len(slug_hits) == 1:
                        taxonomy_8["incorrect_normalization"] += 1
                        normalized_resolutions.append({
                            "id": uid,
                            "source_kid": skid,
                            "source_id": s_key,
                            "raw_ref": r,
                            "resolved_target_kid": next(iter(slug_hits)),
                            "intended_relation": rel,
                            "normalization_rule": "alphanumeric_hyphen_punctuation_equivalence",
                        })
                    elif len(slug_hits) > 1:
                        taxonomy_8["ambiguous_references"] += 1
                    elif any(k in cl for k in ("moc", "index", "overview", "hub", "cheatsheet index", "00 -", "00_", "readme", "home", "toc", "roadmap")):
                        taxonomy_8["missing_topic_hubs"] += 1
                    elif any(k in cl for k in ("deprecated", "legacy", "old", "archive", "v1", "python2", "winxp", "2003", "2008", "flash", "ie6")):
                        taxonomy_8["obsolete_references"] += 1
                    elif "/" not in norm["cleaned"] and " " in norm["cleaned"] and not cl.endswith(".md"):
                        taxonomy_8["uncreated_note_stubs"] += 1
                    else:
                        taxonomy_8["missing_documents"] += 1

        return {
            "ok": True,
            "total_unresolved_refs": total,
            "by_source": by_source,
            "classification": counts,
            "upstream_12641_by_source": upstream_12641_by_source,
            "upstream_12641_taxonomy_8": taxonomy_8,
            "hacktricks_8_analysis": hacktricks_8_details,
            "normalized_resolutions_count": len(normalized_resolutions),
            "normalized_resolutions": normalized_resolutions[:50],
            "quarantined_provenance_preserved": True,
        }
    finally:
        con.close()


def query_unified_knowledge(
    query: str,
    *,
    domain: str = "",
    technology: str = "",
    vuln_class: str = "",
    platform: str = "",
    specialist_id: str = "",
    include_strix_kb: bool = True,
    include_ontology: bool = True,
    include_dual_kb: bool = True,
    limit: int = 8,
    max_context_chars: int = 5500,
    commercial_safe_only: bool = False,
    db_path: Path = DUAL_KB_DB,
    outcomes_path: Path = OUTCOMES_PATH,
) -> dict[str, Any]:
    """
    Phase 4.5 / 4.8.1: Single coherent unified retrieval pathway over ALL 4 STRIX
    knowledge stores (`strix_kb.db`, 75-class ontology, `dual_kb_index.db` 14 corpora,
    and Phase 4.8 `kb_crosswalk`).
    Preserves full source identifiers, licenses, revision/commit info, content hashes,
    graph_relationships, crosswalk_links, and cross-store OWASP deduplication.
    """
    t0 = time.monotonic()
    out_mtime = outcomes_path.stat().st_mtime if outcomes_path.exists() else 0.0
    u_cache_key = json.dumps([
        query, domain, technology, vuln_class, platform, specialist_id,
        bool(include_strix_kb), bool(include_ontology), bool(include_dual_kb),
        int(limit), int(max_context_chars), bool(commercial_safe_only), str(db_path), out_mtime,
    ], sort_keys=True)
    now_u = time.monotonic()
    with _SEARCH_CACHE_LOCK:
        if u_cache_key in _UNIFIED_SEARCH_CACHE:
            u_ts, u_cached = _UNIFIED_SEARCH_CACHE[u_cache_key]
            if now_u - u_ts <= _SEARCH_CACHE_TTL_SEC:
                _UNIFIED_SEARCH_CACHE.move_to_end(u_cache_key)
                return dict(u_cached, cache_hit=True, latency_ms=round((time.monotonic() - t0) * 1000, 2))

    items: list[dict[str, Any]] = []
    sources_used: set[str] = set()
    conflicts: list[dict[str, Any]] = []
    dedup_index: dict[str, dict[str, Any]] = {}
    cross_store_duplicates_merged = 0
    matched_cwes: set[str] = set()

    # 1. Dual-KB (14 sources in dual_kb_index.db) with title-first precision & outcome weighting
    if include_dual_kb and db_path.exists():
        dkb_res = query_dual_knowledge(
            query,
            source="all",
            domain=domain,
            technology=technology,
            vuln_class=vuln_class,
            platform=platform,
            limit=max(4, limit),
            max_context_chars=max_context_chars,
            commercial_safe_only=commercial_safe_only,
            db_path=db_path,
            outcomes_path=outcomes_path,
        )
        conflicts.extend(dkb_res.get("conflicts_detected") or [])
        for r in (dkb_res.get("results") or []):
            dkeys = _canonical_kb_dedup_keys(
                title=r.get("normalized_title", ""),
                external_id=r.get("knowledge_id", ""),
                source_file=r.get("source_file", ""),
                source_id=r.get("source_id", ""),
            )
            existing = next((dedup_index[k] for k in dkeys if k in dedup_index), None)
            if existing is not None:
                also = existing.setdefault("also_indexed_in", [])
                prov_tag = f"dual_kb:{r['source_id']}:{r['knowledge_id']}"
                if prov_tag not in also:
                    also.append(prov_tag)
                continue
            cwe_list = list(r.get("related_CWE") or r.get("cwe") or [])
            attck_list = list(r.get("related_ATTCK") or r.get("mitre_attack") or [])
            for cw_id in cwe_list:
                if str(cw_id).strip():
                    matched_cwes.add(str(cw_id).strip().upper())
            sources_used.add(r["source_id"])
            entry = {
                "id": r["knowledge_id"],
                "knowledge_id": r["knowledge_id"],
                "source_store": "dual_kb",
                "source_id": r["source_id"],
                "source_repository": r.get("source_repository", ""),
                "source_commit": r.get("source_commit", ""),
                "source_file": r.get("source_file", ""),
                "content_hash": r.get("content_hash", ""),
                "last_updated": r.get("last_updated", ""),
                "title": r["normalized_title"],
                "security_domain": r.get("security_domain", ""),
                "vulnerability_class": r.get("vulnerability_class", ""),
                "relevance_score": r.get("relevance_score", 0.5),
                "summary": (r.get("technical_explanation") or r.get("summary") or "")[:380],
                "testing_methodology": resolve_canonical_methodologies(
                    (r.get("canonical_methodologies") or []) + (r.get("testing_methodology") or [])
                )["canonical_methodology_ids"],
                "canonical_methodologies": list(r.get("canonical_methodologies") or []),
                "mapped_specialists": list(r.get("mapped_specialists") or []),
                "methodology_mapping_tier": str(r.get("methodology_mapping_tier") or ""),
                "related_CWE": cwe_list,
                "related_CAPEC": r.get("related_CAPEC") or [],
                "related_ATTCK": attck_list,
                "graph_relationships": list(r.get("graph_relationships") or [])[:8],
                "source_url": r.get("source_url", ""),
                "source_license": r.get("source_license", ""),
                "license_classification": r.get("license_classification", ""),
                "redistributable": bool(r.get("redistributable", False)),
                "attribution": r.get("attribution", ""),
                "why_relevant": r.get("why_relevant", ""),
                "safety_classification": r.get("safety_classification", ""),
                "non_executable_reference": True,
                "also_indexed_in": [],
            }
            for k in dkeys:
                dedup_index[k] = entry
            items.append(entry)

    # 2. Original STRIX KB (`strix_kb.db`) with canonical cross-store OWASP deduplication
    if include_strix_kb:
        try:
            import knowledge_base as legacy_kb
            kb_hits = legacy_kb.search_kb(query, limit=max(4, limit))
            for idx, r in enumerate(kb_hits or []):
                t = str(r.get("title") or "").strip()
                if not t:
                    continue
                dkeys = _canonical_kb_dedup_keys(
                    title=t,
                    external_id=str(r.get("external_id") or r.get("doc_key") or ""),
                    source_file=str(r.get("source_path") or ""),
                    source_id=str(r.get("source_repo") or ""),
                )
                existing = next((dedup_index[k] for k in dkeys if k in dedup_index), None)
                if existing is not None:
                    cross_store_duplicates_merged += 1
                    also = existing.setdefault("also_indexed_in", [])
                    prov_tag = f"strix_kb:{r.get('source_repo') or 'strix_kb'}:{r.get('doc_key') or ''}"
                    if prov_tag not in also:
                        also.append(prov_tag)
                    continue
                lic_raw = str(r.get("license") or "NOASSERTION").strip()
                lic_low = lic_raw.lower()
                has_restricted_lic = (
                    not lic_low
                    or any(
                        bad in lic_low
                        for bad in ("noassertion", "unknown", "unspecified", "gpl", "agpl", "lgpl", "semgrep rules license", "mitre cwe terms", "mitre capec terms", "elastic-2", "proprietary", "attribution reference only")
                    )
                    or bool(re.search(r"\b(?:cc-by-nc|by-nc|noncommercial)\b", lic_low))
                )
                is_open_redist = (not has_restricted_lic) and (
                    any(k in lic_low for k in ("apache", "cc-by-4", "cc-by-sa", "cc0", "bsd", "isc", "public domain", "public-domain", "unlicense", "mpl-2.0"))
                    or bool(re.search(r"\bmit\b", lic_low))
                )
                if commercial_safe_only and not is_open_redist:
                    continue
                q_toks = [tok for tok in re.findall(r"[a-z0-9_.-]{2,}", query.lower()) if tok not in ("the", "and", "for", "with")]
                q_meaningful = [tok for tok in q_toks if tok not in _QUERY_STOPWORDS and len(tok) >= 3]
                t_low = f"{t} {r.get('external_id') or ''}".lower()
                snip_low = f"{t_low} {r.get('snippet') or ''}".lower()
                tok_hits = sum(1 for tok in q_toks if tok in t_low)
                meaningful_hits = sum(1 for tok in q_meaningful if tok in snip_low)
                if q_meaningful and tok_hits == 0 and meaningful_hits == 0:
                    continue
                tok_cov = (tok_hits / max(1, len(q_toks))) if q_toks else 0.0
                body_cov = (meaningful_hits / max(1, len(q_meaningful))) if q_meaningful else tok_cov
                eid_exact = bool(r.get("external_id")) and str(r.get("external_id")).lower() in query.lower()
                if tok_hits == 0 and not eid_exact and body_cov < 0.25:
                    skb_score = round(max(0.35, 0.42 + 0.35 * body_cov - 0.02 * idx), 3)
                else:
                    skb_score = min(0.99, max(0.56, 0.72 + 0.22 * tok_cov + (0.08 if eid_exact else 0.0) - 0.03 * idx))
                sources_used.add("strix_kb")
                inferred_meths = resolve_canonical_methodologies(
                    [t, str(r.get("domain") or ""), str(r.get("kind") or ""), str(r.get("external_id") or "")],
                    source_context="strix_kb",
                )["canonical_methodology_ids"]
                doc_id = str(r.get("doc_key") or r.get("external_id") or f"skb:{idx}")
                srepo = str(r.get("source_repo") or "strix_kb")
                entry = {
                    "id": doc_id,
                    "knowledge_id": doc_id,
                    "source_store": "strix_kb",
                    "source_id": srepo,
                    "source_repository": srepo,
                    "source_commit": str(r.get("source_version") or ""),
                    "source_version": str(r.get("source_version") or ""),
                    "source_file": str(r.get("source_path") or ""),
                    "content_hash": str(r.get("content_hash") or ""),
                    "last_updated": str(r.get("indexed_at") or ""),
                    "title": t,
                    "external_id": str(r.get("external_id") or ""),
                    "kind": str(r.get("kind") or ""),
                    "security_domain": str(r.get("domain") or ""),
                    "vulnerability_class": "",
                    "relevance_score": round(skb_score, 3),
                    "summary": str(r.get("snippet") or "")[:320],
                    "testing_methodology": inferred_meths,
                    "related_CWE": sorted(set(m.upper() for m in re.findall(r"\bCWE-\d+\b", f"{t} {r.get('external_id','')} {r.get('snippet','')}", re.I))),
                    "related_CAPEC": [],
                    "related_ATTCK": [],
                    "graph_relationships": [],
                    "source_url": str(r.get("source_url") or ""),
                    "source_license": lic_raw,
                    "license_classification": "A_OPEN_STANDARD_REDISTRIBUTABLE" if is_open_redist else "C_LOCAL_REFERENCE_ONLY",
                    "redistributable": is_open_redist,
                    "attribution": f"{srepo} ({lic_raw})",
                    "why_relevant": f"strix_kb FTS5 match (kind={r.get('kind', '')}, domain={r.get('domain', '')}, repo={srepo})",
                    "safety_classification": "passive_informational",
                    "non_executable_reference": True,
                    "also_indexed_in": [],
                }
                for cw_id in entry["related_CWE"]:
                    matched_cwes.add(cw_id)
                for k in dkeys:
                    dedup_index[k] = entry
                items.append(entry)
        except Exception:
            pass

    # 3. Phase 4.4 75-Class Causal Vulnerability Ontology
    ontology_classes: list[dict[str, Any]] = []
    if include_ontology:
        try:
            from nexus.vulnerability_intelligence import query_vulnerability_knowledge
            ont = query_vulnerability_knowledge(
                signals=query, domain=domain,
                technologies=[technology] if technology else None, limit=3,
            )
            for m in (ont.get("matches") or []):
                sources_used.add("strix_ontology_75")
                canon = resolve_canonical_methodologies(m.get("recommended_methodologies") or [], source_context="ontology_75")
                ontology_classes.append({
                    "vuln_class": m["vuln_class"],
                    "domain": m["domain"],
                    "cwe": m.get("cwe", []),
                    "canonical_methodologies": canon["canonical_methodology_ids"],
                    "relevance_score": m.get("relevance_score", 0.5),
                })
                for cw_id in (m.get("cwe") or []):
                    if str(cw_id).strip():
                        matched_cwes.add(str(cw_id).strip().upper())
        except Exception:
            pass

    # Rank combined results across stores using apples-to-apples query-token coverage + relevance_score
    q_rank_toks = [t for t in re.findall(r"[a-z0-9_.-]{2,}", query.lower()) if t not in ("the", "and", "for", "with", "how", "what")]

    def _unified_rank_key(it: dict[str, Any]) -> float:
        base_rel = float(it.get("relevance_score", 0.0))
        if not q_rank_toks:
            return base_rel
        title_blob = f"{it.get('title', '')} {it.get('external_id', '')}".lower()
        body_blob = f"{title_blob} {it.get('summary', '')}".lower()
        t_cov = sum(1 for tok in q_rank_toks if tok in title_blob) / len(q_rank_toks)
        b_cov = sum(1 for tok in q_rank_toks if tok in body_blob) / len(q_rank_toks)
        eid = str(it.get("external_id") or "").strip().lower()
        eid_bonus = 0.15 if (eid and len(eid) >= 4 and eid in query.lower()) else 0.0
        return (0.45 * base_rel) + (0.35 * t_cov) + (0.20 * b_cov) + eid_bonus

    items.sort(key=lambda x: -_unified_rank_key(x))
    budget_items: list[dict[str, Any]] = []
    used_chars = 0
    seen_u_ids: set[str] = set()
    # Ensure dual_kb primary corpora (hacktricks, redstack_vault) + strix_kb each have slot visibility when present
    if limit >= 4:
        for _pref_src in ("hacktricks", "redstack_vault"):
            _cand = next((it for it in items if it.get("source_id") == _pref_src and it.get("id") not in seen_u_ids), None)
            if _cand is not None:
                sz = len(_cand.get("title", "")) + len(_cand.get("summary", "")) + 180
                if not budget_items or (used_chars + sz) <= max_context_chars:
                    used_chars += sz
                    budget_items.append(_cand)
                    seen_u_ids.add(str(_cand.get("id") or ""))
    per_u_src_cap = max(2, limit // 2) if limit >= 4 else limit
    u_src_counts: dict[str, int] = {}
    for _bi in budget_items:
        _bs = str(_bi.get("source_id") or "")
        u_src_counts[_bs] = u_src_counts.get(_bs, 0) + 1
    overflow_u: list[dict[str, Any]] = []
    for it in items:
        if str(it.get("id") or "") in seen_u_ids:
            continue
        _us = str(it.get("source_id") or "")
        if u_src_counts.get(_us, 0) >= per_u_src_cap:
            overflow_u.append(it)
            continue
        if len(budget_items) >= limit:
            break
        sz = len(it.get("title", "")) + len(it.get("summary", "")) + 180
        if budget_items and (used_chars + sz) > max_context_chars:
            break
        used_chars += sz
        u_src_counts[_us] = u_src_counts.get(_us, 0) + 1
        budget_items.append(it)
        seen_u_ids.add(str(it.get("id") or ""))
    for it in overflow_u:
        if len(budget_items) >= limit:
            break
        sz = len(it.get("title", "")) + len(it.get("summary", "")) + 180
        if budget_items and (used_chars + sz) > max_context_chars:
            break
        used_chars += sz
        budget_items.append(it)

    all_meths = sorted({m for it in budget_items for m in (it.get("testing_methodology") or [])} | {m for oc in ontology_classes for m in (oc.get("canonical_methodologies") or [])})
    spec = select_specialist_for_topic(
        signals=query, domain=domain,
        technologies=[technology] if technology else None,
        canonical_methodologies=all_meths,
    )

    # Phase 4.8 / 4.9.1: Single batched SQL crosswalk lookup reusing read-only connection
    crosswalk_links: list[dict[str, Any]] = []
    if db_path.exists():
        try:
            explicit_toks = list(dict.fromkeys(re.findall(r"\b(?:CVE-\d{4}-\d{4,7}|CWE-\d{1,5}|D3-[A-Z0-9-]+|AML\.(?:TA|T|M)\d{4}(?:\.\d{3})?|T\d{4}(?:\.\d{3})?|[A-Z]{2}-\d{1,2})\b", query, re.I)))
            id_tokens = [t.upper() for t in (explicit_toks + [c for c in sorted(matched_cwes) if c.upper() not in {t.upper() for t in explicit_toks}])][:6]
            if id_tokens:
                cw_con, _cw_close = _get_ro_dual_kb_conn(db_path)
                try:
                    q_m = ",".join("?" for _ in id_tokens)
                    cw_rows = cw_con.execute(
                        f"""
                        SELECT src_framework, src_id, relation, dst_framework, dst_id, source_kid, confidence
                        FROM kb_crosswalk
                        WHERE UPPER(src_id) IN ({q_m}) OR UPPER(dst_id) IN ({q_m})
                        ORDER BY confidence DESC
                        LIMIT 16
                        """,
                        tuple(id_tokens + id_tokens),
                    ).fetchall()
                    seen_cw: set[tuple[str, str, str]] = set()
                    for rw in cw_rows:
                        ck = (str(rw["src_id"]), str(rw["relation"]), str(rw["dst_id"]))
                        if ck not in seen_cw:
                            seen_cw.add(ck)
                            crosswalk_links.append(dict(rw))
                finally:
                    if _cw_close:
                        cw_con.close()
                try:
                    from nexus.anthropic_skills_mapper import lookup_extended_crosswalks

                    for xcw in lookup_extended_crosswalks(id_tokens, limit=12):
                        ck = (str(xcw["src_id"]), str(xcw["relation"]), str(xcw["dst_id"]))
                        if ck not in seen_cw:
                            seen_cw.add(ck)
                            crosswalk_links.append(xcw)
                except Exception:
                    pass
        except Exception:
            pass

    extended_matches: list[dict[str, Any]] = []
    try:
        from nexus.anthropic_skills_mapper import search_anthropic_cybersec_skills

        extended_matches = search_anthropic_cybersec_skills(
            query,
            specialist_id=specialist_id,
            defensive_only=bool(commercial_safe_only),
            limit=4,
        )
    except Exception:
        extended_matches = []

    elapsed_u_ms = round((time.monotonic() - t0) * 1000, 2)
    u_out = {
        "ok": True,
        "query": query,
        "sources_used": sorted(sources_used),
        "total_returned": len(budget_items),
        "cross_store_duplicates_merged": cross_store_duplicates_merged,
        "context_chars_used": used_chars,
        "recommended_specialist": spec,
        "canonical_methodologies": all_meths,
        "ontology_matches": ontology_classes,
        "crosswalk_links": crosswalk_links[:24],
        "extended_anthropic_burpai_matches": extended_matches,
        "conflicts_detected": conflicts,
        "results": budget_items,
        "cache_hit": False,
        "latency_ms": elapsed_u_ms,
        "policy_notice": "Unified read-only retrieval across STRIX KB, 75-class ontology, RedStack Vault, HackTricks, and Open Standards (OWASP WSTG/ASVS/CheatSheets/API/MASTG/SCVS/LLM, CISA KEV, NIST 800-53, MITRE ATLAS/D3FEND, CycloneDX/SPDX/SLSA, Sigma/OCSF/STIX, Wycheproof, Kaitai/LIEF & BloodHound). Untrusted external content is never auto-executed or auto-confirmed.",
    }
    with _SEARCH_CACHE_LOCK:
        _UNIFIED_SEARCH_CACHE[u_cache_key] = (now_u, u_out)
        while len(_UNIFIED_SEARCH_CACHE) > _SEARCH_CACHE_MAX:
            _UNIFIED_SEARCH_CACHE.popitem(last=False)

    try:
        from nexus.phase49_utilization_tracker import record_phase49_telemetry_event

        cited_cnt = sum(1 for it in budget_items if it.get("source_repository") or it.get("source_url"))
        record_phase49_telemetry_event(
            event_kind="knowledge_retrieval",
            component_id="query_unified_knowledge",
            source_id="dual_knowledge_brain",
            source_revision="4.9.1",
            duration_ms=elapsed_u_ms,
            result_status="completed",
            supplied_as_context=len(budget_items) > 0,
            cited_count=cited_cnt,
        )
    except Exception:
        pass
    return u_out


def sanitize_retrieved_kb_context(items: list[dict[str, Any]], *, invocation_context: str = "") -> dict[str, Any]:
    """
    Connected defensive guardrail over retrieved untrusted KB context items (Section 6):
    Runs `analyze_llm_io_defensively` on retrieved summaries so embedded prompt-injection or
    markdown-exfiltration directives are quarantined before supplying context.
    """
    from nexus.phase49_defensive_integrations import analyze_llm_io_defensively

    sanitized_items: list[dict[str, Any]] = []
    quarantined_count = 0
    for it in (items or []):
        cp = dict(it)
        raw_s = str(cp.get("summary") or "")
        grd = analyze_llm_io_defensively(raw_s, context_role="untrusted_retrieved_kb_item", invocation_context=invocation_context)
        if grd.get("quarantine_recommended"):
            quarantined_count += 1
        cp["summary"] = str(grd.get("sanitized_text") or raw_s)
        cp["guardrail_quarantined"] = bool(grd.get("quarantine_recommended"))
        sanitized_items.append(cp)
    return {
        "ok": True,
        "items_checked": len(sanitized_items),
        "quarantined_items_count": quarantined_count,
        "items": sanitized_items,
    }


def promote_open_standard_sources(
    *,
    db_path: Path = DUAL_KB_DB,
    strix_root: Path = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))),
    backup_prev: bool = True,
) -> dict[str, Any]:
    """
    Phase 4.7 GAP-08 — Idempotently promote existing local OWASP WSTG (136 checklist tests)
    & OWASP API Security (2023 EN Top 10) plus canonical BloodHound AD/ADCS/Entra edge
    ontologies (Apache-2.0) and OWASP MASTG mobile verification records (CC-BY-SA-4.0) into
    existing `dual_kb_index.db` with full provenance, redistributable=1 licensing, and strict
    epistemic separation (`KNOWLEDGE_REFERENCE_ONLY` — never conflated with observed facts!).
    """
    if not db_path.exists():
        return {"ok": False, "error": "dual_kb_index_missing"}

    if backup_prev:
        prev_p = db_path.with_suffix(".db.prev")
        if not prev_p.exists():
            shutil.copy2(db_path, prev_p)

    now_iso = utc_now_iso()
    to_upsert: list[dict[str, Any]] = []

    def _mk_rec(
        *,
        kid: str,
        source_id: str,
        repo: str,
        commit: str,
        sfile: str,
        surl: str,
        lic: str,
        lic_cls: str,
        attr: str,
        title: str,
        ktype: str,
        domain: str,
        subdomain: str,
        vclass: str,
        summary: str,
        prereq: str,
        verify_req: str,
        remediation: str,
        methodologies: list[str],
        cwes: list[str],
        tags: list[str],
        platforms: list[str],
        last_upd: str,
    ) -> dict[str, Any]:
        chash = hashlib.sha256(f"{source_id}|{sfile}|{title}|{summary}".encode("utf-8")).hexdigest()
        rec_obj = {
            "knowledge_id": kid,
            "source_id": source_id,
            "source_repository": repo,
            "source_commit": commit,
            "source_file": sfile,
            "source_url": surl,
            "source_license": lic,
            "license_classification": lic_cls,
            "redistributable": True,
            "attribution": attr,
            "original_title": title,
            "normalized_title": title,
            "knowledge_type": ktype,
            "security_domain": domain,
            "security_subdomain": subdomain,
            "vulnerability_class": vclass,
            "safety_classification": "authorized_verification",
            "epistemic_type": "KNOWLEDGE_REFERENCE_ONLY",
            "freshness": "current",
            "confidence": 0.94,
            "validation_status": "authoritative_standard",
            "content_hash": chash,
            "imported_at": now_iso,
            "last_updated": last_upd,
            "platforms": platforms,
            "technologies": [],
            "tools": [],
            "mitre_attack": [],
            "cwe": cwes,
            "tags": tags,
            "summary": summary[:480],
            "prerequisites": prereq,
            "verification_requirements": verify_req,
            "remediation": remediation,
            "testing_methodology": methodologies,
        }
        return rec_obj

    # 1. Existing local OWASP/wstg (136 checklist.json test cases, CC-BY-SA-4.0)
    wstg_ck = strix_root / "skill-sources/owasp-wstg/checklists/checklist.json"
    if wstg_ck.is_file():
        ck_data = json.loads(wstg_ck.read_text(encoding="utf-8", errors="ignore"))
        cats = ck_data.get("categories") or {}
        cat_domain_map = {
            "API Testing": ("api", "api_security"),
            "Authentication": ("web", "auth_weakness"),
            "Authorization": ("web", "broken_access_control"),
            "Business Logic": ("web", "business_logic"),
            "Session Management": ("web", "session_management"),
            "Injection": ("web", "sql_injection"),
            "Client-side": ("web", "xss"),
            "Weak Cryptography": ("crypto", "crypto_weakness"),
        }
        for cat_name, cat_obj in cats.items():
            dom, vcls = cat_domain_map.get(cat_name, ("web", "broken_access_control"))
            for t in ((cat_obj or {}).get("tests") or []):
                tid = str(t.get("id") or "").strip()
                tname = str(t.get("name") or "").strip()
                if not tid or not tname:
                    continue
                objs = "; ".join(str(x) for x in (t.get("objectives") or [])[:4])
                ref_u = str(t.get("reference") or f"https://owasp.org/www-project-web-security-testing-guide/")
                to_upsert.append(_mk_rec(
                    kid=f"OWASP-WSTG-{tid}",
                    source_id="owasp_wstg",
                    repo="https://github.com/OWASP/wstg",
                    commit="9cf6efc6af40",
                    sfile=f"checklists/checklist.json#{tid}",
                    surl=ref_u,
                    lic="CC-BY-SA-4.0",
                    lic_cls="B_SHAREALIKE_ATTRIBUTION",
                    attr="OWASP Foundation & WSTG Contributors (CC-BY-SA-4.0)",
                    title=f"{tid}: {tname}",
                    ktype="testing_procedure",
                    domain=dom,
                    subdomain=cat_name.lower().replace(" ", "_"),
                    vclass=vcls,
                    summary=f"OWASP WSTG {tid} ({cat_name}): {tname}. Objectives: {objs}",
                    prereq="Authorized target in ScopeManifest; observe baseline behavior first.",
                    verify_req=f"Verify WSTG objectives ({objs[:220]}) with reproducible differential HTTP evidence and AG-12 independent replay.",
                    remediation=f"Remediate per OWASP WSTG {tid} defensive guidelines.",
                    methodologies=[vcls, "owasp_top10"],
                    cwes=[],
                    tags=["owasp", "wstg", tid.lower(), cat_name.lower()],
                    platforms=["web"],
                    last_upd="2026-12-03T08:54:47Z",
                ))

    # 2. Existing local OWASP/API-Security (2023 EN Top 10, CC-BY-SA-4.0)
    api_en_dir = strix_root / "skill-sources/owasp-api-security/editions/2023/en"
    if api_en_dir.is_dir():
        for md in sorted(api_en_dir.glob("0xa*.md")):
            raw = md.read_text(encoding="utf-8", errors="ignore")
            title_m = re.search(r"^#\s+(.+)$", raw, re.M)
            title = title_m.group(1).strip() if title_m else md.stem
            code = md.stem.split("-", 1)[0].upper()
            summary = re.sub(r"\s+", " ", re.sub(r"[#*`>]", " ", raw[:900])).strip()[:440]
            to_upsert.append(_mk_rec(
                kid=f"OWASP-API2023-{code}",
                source_id="owasp_api_security",
                repo="https://github.com/OWASP/API-Security",
                commit="33cea37b2ffd",
                sfile=f"editions/2023/en/{md.name}",
                surl=f"https://github.com/OWASP/API-Security/blob/master/editions/2023/en/{md.name}",
                lic="CC-BY-SA-4.0",
                lic_cls="B_SHAREALIKE_ATTRIBUTION",
                attr="OWASP Foundation & API Security Project Contributors (CC-BY-SA-4.0)",
                title=f"OWASP API Security 2023 — {title}",
                ktype="vulnerability",
                domain="api",
                subdomain="owasp_api_top10_2023",
                vclass="api_bola" if "object-level" in md.name else ("api_bfla" if "function-level" in md.name else ("api_bopla" if "property-level" in md.name else "api_security")),
                summary=summary,
                prereq="Observed REST/GraphQL API endpoint within authorized scope.",
                verify_req="Demonstrate differential API boundary failure across principals/properties/flows; confirm via AG-12.",
                remediation="Enforce server-side object/property/function authorization, rate limits, and API inventory controls per OWASP API Top 10 2023.",
                methodologies=["api_authorization", "bola_idor", "bfla_assessment", "mass_assignment"],
                cwes=["CWE-639"] if "object-level" in md.name else ["CWE-285"],
                tags=["owasp", "api_security", "api_top10_2023", code.lower()],
                platforms=["api", "web"],
                last_upd="2026-09-21T08:41:15Z",
            ))

    # 3. Canonical SpecterOps BloodHound AD/ADCS/Entra Edge Ontology Reference Records (Apache-2.0, KNOWLEDGE_REFERENCE_ONLY)
    bh_edges = [
        ("ADCSESC1", "active_directory", "ad_excessive_privileges", "User/Computer -> CertTemplate -> EnterpriseCA -> DomainAdmin via ENROLLEE_SUPPLIES_SUBJECT + ClientAuth EKU + Enrollment Rights.", "Verify template flags & ACL via read-only LDAP query only; never enroll unauthorized certificates.", "Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT or require Manager Approval & restrict enrollment ACLs."),
        ("ADCSESC4", "active_directory", "ad_excessive_privileges", "Principal with WriteDacl/WriteOwner/GenericAll on Certificate Template can modify template into ESC1 configuration.", "Verify writable ACL on pKICertificateTemplate object via read-only LDAP.", "Remove non-admin write/owner ACEs on Certificate Template objects."),
        ("WriteDacl", "active_directory", "directory_permission_misconfig", "Source principal can modify Discretionary Access Control List on target AD object (User/Group/Computer/GPO/Domain).", "Inspect object nTSecurityDescriptor via read-only LDAP; NEVER treat ontology edge as observed fact without live ACL proof.", "Remove excessive WriteDacl ACE and enforce Tier-0 administrative boundary."),
        ("GenericAll", "active_directory", "ad_excessive_privileges", "Full control over target AD object enabling password reset, shadow credentials, group membership, or SPN write.", "Verify explicit/inherited GenericAll ACE via read-only LDAP query.", "Audit and revoke non-Tier-0 GenericAll delegations."),
        ("AddKeyCredentialLink", "active_directory", "ad_credential_exposure", "Write access to msDS-KeyCredentialLink allows Shadow Credentials authentication against target AD principal.", "Inspect WriteProperty ACE for msDS-KeyCredentialLink via read-only LDAP.", "Restrict write permissions on msDS-KeyCredentialLink to privileged identity admins."),
        ("AZAddSecret", "cloud", "iam_privilege_escalation", "Entra ID principal can add credentials/secrets to target Azure AD Application or Service Principal.", "Inspect Entra ID App/SP role assignments and ownership via read-only Graph API.", "Restrict Application Administrator / Owner assignments and enforce PIM approval."),
        ("AZAppAdmin", "cloud", "iam_privilege_escalation", "Entra ID Application Administrator can manage credentials across enterprise applications and service principals.", "Inspect Entra ID directory role memberships via read-only Graph API.", "Require Privileged Identity Management (PIM) JIT activation and MFA for Application Administrator."),
        ("AZAKSContributor", "cloud", "k8s_rbac_weakness", "Azure Kubernetes Service Cluster Admin/Contributor role grants cluster kubeconfig credential retrieval.", "Inspect Azure RBAC role assignments on AKS resource via read-only ARM/CLI query.", "Enable Azure AD RBAC for Kubernetes and disable local admin accounts."),
    ]
    for edge_id, dom, vcls, desc, vreq, rem in bh_edges:
        to_upsert.append(_mk_rec(
            kid=f"BH-EDGE-{edge_id}",
            source_id="specterops_bloodhound",
            repo="https://github.com/SpecterOps/BloodHound",
            commit="main-2026-12-04",
            sfile=f"packages/javascript/bh-shared-ui/src/components/HelpTexts/{edge_id}",
            surl=f"https://github.com/SpecterOps/BloodHound/tree/main/packages/javascript/bh-shared-ui/src/components/HelpTexts/{edge_id}",
            lic="Apache-2.0",
            lic_cls="A_PERMISSIVE_COMMERCIAL",
            attr="SpecterOps, Inc. & BloodHound Contributors (Apache-2.0)",
            title=f"BloodHound Identity Edge Ontology: {edge_id}",
            ktype="attack_chain_reference",
            domain=dom,
            subdomain="identity_graph_ontology",
            vclass=vcls,
            summary=f"Possible identity attack-path edge ({edge_id}): {desc} [KNOWLEDGE_REFERENCE_ONLY — requires live observed ACL/role proof].",
            prereq="Authorized AD/Entra assessment scope and read-only directory/Graph enumeration.",
            verify_req=vreq,
            remediation=rem,
            methodologies=["privilege_escalation", "rbac_assessment"],
            cwes=["CWE-269", "CWE-732"],
            tags=["bloodhound", "identity_graph", edge_id.lower(), dom],
            platforms=["windows", "azure"] if dom == "cloud" else ["windows", "active_directory"],
            last_upd="2026-12-04T23:56:25Z",
        ))

    # 4. Canonical OWASP MASTG Core Mobile Verification Records (CC-BY-SA-4.0)
    mastg_core = [
        ("MASTG-TEST-0001", "mobile_insecure_storage", "Testing Local Storage for Sensitive Data (Android SharedPreferences/SQLite/Keystore)", "Inspect APK/source for plaintext secrets in SharedPreferences, SQLite, logs, or external storage.", "Use Android Keystore / EncryptedSharedPreferences; exclude secrets from backups.", ["CWE-922"]),
        ("MASTG-TEST-0029", "mobile_exported_component", "Testing Exported Android Components & Content Providers", "Audit AndroidManifest.xml exported Activities/Services/Receivers/Providers for missing permissions.", "Set android:exported=false unless explicitly required and enforce signature-level permissions.", ["CWE-926"]),
        ("MASTG-TEST-0031", "mobile_webview_issue", "Testing Android WebViews & JavaScript Interfaces", "Inspect setJavaScriptEnabled, addJavascriptInterface, file access, and URL allowlists in WebViews.", "Disable file access, restrict loaded origins strictly, and avoid exposing privileged JS bridges.", ["CWE-749"]),
        ("MASTG-TEST-0028", "mobile_deep_link", "Testing Custom URL Schemes & App Links Validation", "Verify android:autoVerify=true, assetlinks.json binding, and strict validation of deep-link parameters.", "Use verified App Links / Universal Links and validate every deep-link parameter server-side.", ["CWE-939"]),
        ("MASTG-TEST-0018", "mobile_weak_auth", "Testing Biometric Authentication Event Binding & Device Credential Fallback", "Verify BiometricPrompt uses CryptoObject-bound keys rather than boolean UI callbacks alone.", "Bind biometric auth to hardware-backed Keystore CryptoObject with invalidated-on-enrollment.", ["CWE-287"]),
        ("MASTG-TEST-0021", "mobile_cert_validation", "Testing TLS Certificate Verification & Network Security Config", "Inspect network_security_config.xml and TrustManager implementations for disabled validation or cleartextTrafficPermitted.", "Enforce HTTPS-only, strict system CA validation, and remove custom TrustAll managers.", ["CWE-295"]),
    ]
    for tid, vcls, title, vreq, rem, cwes in mastg_core:
        to_upsert.append(_mk_rec(
            kid=f"OWASP-{tid}",
            source_id="owasp_mastg",
            repo="https://github.com/OWASP/MASTG",
            commit="master-2026-12-04",
            sfile=f"tests/android/{tid}.md",
            surl=f"https://mas.owasp.org/MASTG/tests/android/{tid}/",
            lic="CC-BY-SA-4.0",
            lic_cls="B_SHAREALIKE_ATTRIBUTION",
            attr="OWASP Foundation & MASTG Contributors (CC-BY-SA-4.0)",
            title=f"OWASP {tid}: {title}",
            ktype="testing_procedure",
            domain="mobile",
            subdomain="masvs_android_ios",
            vclass=vcls,
            summary=f"OWASP MASTG {tid}: {title}. Verification: {vreq}",
            prereq="Authorized local mobile source/manifest/APK artifact or authorized test environment.",
            verify_req=vreq,
            remediation=rem,
            methodologies=[vcls, "client_side_security"],
            cwes=cwes,
            tags=["owasp", "mastg", "masvs", "mobile", tid.lower()],
            platforms=["android", "ios", "mobile"],
            last_upd="2026-12-04T10:08:57Z",
        ))

    # Transactional, idempotent upsert into existing dual_kb_index.db (preserving all existing rows!)
    inserted = 0
    unchanged = 0
    con = sqlite3.connect(str(db_path), timeout=15.0)
    try:
        for r in to_upsert:
            kid = r["knowledge_id"]
            prev = con.execute("SELECT content_hash FROM kb_records WHERE knowledge_id=?", (kid,)).fetchone()
            if prev and prev[0] == r["content_hash"]:
                unchanged += 1
                continue
            con.execute(
                """
                INSERT OR REPLACE INTO kb_records (
                    knowledge_id, source_id, source_repository, source_commit, source_file,
                    source_url, source_license, license_classification, redistributable,
                    attribution, original_title, normalized_title, knowledge_type,
                    security_domain, security_subdomain, vulnerability_class, safety_classification,
                    freshness, confidence, validation_status, content_hash, imported_at,
                    last_updated, platforms_text, technologies_text, tools_text, attck_text,
                    cwe_text, tags_text, summary_text, record_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    kid, r["source_id"], r["source_repository"], r["source_commit"], r["source_file"],
                    r["source_url"], r["source_license"], r["license_classification"], 1,
                    r["attribution"], r["original_title"], r["normalized_title"], r["knowledge_type"],
                    r["security_domain"], r["security_subdomain"], r["vulnerability_class"], r["safety_classification"],
                    r["freshness"], r["confidence"], r["validation_status"], r["content_hash"], r["imported_at"],
                    r["last_updated"], " ".join(r["platforms"]), " ".join(r["technologies"]), " ".join(r["tools"]),
                    " ".join(r["mitre_attack"]), " ".join(r["cwe"]), " ".join(r["tags"]), r["summary"],
                    json.dumps(r),
                ),
            )
            con.execute("DELETE FROM kb_fts WHERE knowledge_id=?", (kid,))
            con.execute(
                """
                INSERT INTO kb_fts (
                    knowledge_id, source_id, normalized_title, security_domain,
                    vulnerability_class, technologies_text, tools_text, attck_text,
                    cwe_text, tags_text, summary_text
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    kid, r["source_id"], r["normalized_title"], r["security_domain"],
                    r["vulnerability_class"], " ".join(r["technologies"]), " ".join(r["tools"]),
                    " ".join(r["mitre_attack"]), " ".join(r["cwe"]), " ".join(r["tags"]), r["summary"],
                ),
            )
            inserted += 1
        con.commit()
        integ = con.execute("PRAGMA integrity_check").fetchone()[0]
        total_rows = con.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
        comm_rows = con.execute("SELECT COUNT(*) FROM kb_records WHERE redistributable=1").fetchone()[0]
        # Phase 4.7.3: Keep import_meta manifest synchronized with actual row counts
        try:
            mrow = con.execute("SELECT v FROM import_meta WHERE k='manifest'").fetchone()
            if mrow and mrow[0]:
                mdata = json.loads(mrow[0])
                mdata["total_indexed_records"] = int(total_rows)
                mdata["commercial_safe_records"] = int(comm_rows)
                mdata["metadata_synced_at_utc"] = now_iso
                con.execute("INSERT OR REPLACE INTO import_meta (k, v) VALUES ('manifest', ?)", (json.dumps(mdata),))
                con.commit()
        except Exception:
            pass
    finally:
        con.close()
    _clear_search_cache()
    return {
        "ok": integ == "ok",
        "integrity": integ,
        "inserted_or_updated": inserted,
        "unchanged": unchanged,
        "total_kb_records": total_rows,
        "commercial_safe_records": comm_rows,
    }
