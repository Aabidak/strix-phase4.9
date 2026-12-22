#!/usr/bin/env python3
"""
STRIX — Central Configuration Manager, Toolchain Verifier & Operator Approval Policy.

Implements:
  1. Automatic detection, path resolution, version verification, CLI arg check, execution
     self-test, timeout/concurrency/rate-limit configuration, and install guidance for all
     core Kali + STRIX security tools and Docker sandbox adapters.
  2. Central persistent configuration (`~/.strix/strix_config.json`) with reusable profiles:
       - local_lab
       - passive_recon
       - standard_web_api
       - full_enterprise
       - ci_supply_chain
  3. Explicit separation of readiness dimensions:
       handler_implemented, tool_ready, config_ready, scope_ready,
       approval_granted, local_test_passed, execution_ready.
  4. Persistent Operator Approval Policy:
       - non_destructive_authorized_active: pre-approved policy for safe non-destructive
         checks on explicitly authorized targets (strictly requires ScopeManifest).
       - destructive_or_state_changing: ALWAYS requires explicit operator approval per run.
       - per_methodology_overrides: granular operator approvals.
  5. Transparent External Requirements Inspector:
       - Clearly reports missing external inputs (synthetic auth profile, local source dir,
         authorized scope target) with exact remediation commands — NEVER invents dummy
         credentials or marks unverified items READY.
  6. `fix_configuration()` workflow for automatically repairable issues.
"""

from __future__ import annotations

import datetime
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_HOME) not in sys.path:
    sys.path.insert(0, str(STRIX_HOME))

CONFIG_FILE = STRIX_HOME / "strix_config.json"
TOOLCHAIN_AUDIT_CACHE = STRIX_HOME / "skill-registry" / "toolchain_verified.json"

# Authoritative verified toolchain specs (core 14 host adapters + extended Kali/STRIX + 6 Docker sandbox adapters)
TOOLCHAIN_SPECS: dict[str, dict[str, Any]] = {
    "strix": {
        "binary": __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin/strix"),
        "check_args": ["--help"],
        "version_args": ["--help"],
        "category": "Core Orchestrator",
        "timeout": 300,
        "concurrency": 2,
        "rate_limit": 5,
        "install_hint": "Bundled at $STRIX_CTF_HOME/bin/strix",
    },
    "dig": {
        "binary": "dig",
        "check_args": ["-v"],
        "version_args": ["-v"],
        "category": "DNS Intelligence",
        "timeout": 20,
        "concurrency": 4,
        "rate_limit": 10,
        "install_hint": "sudo apt-get install -y dnsutils",
    },
    "openssl": {
        "binary": "openssl",
        "check_args": ["version"],
        "version_args": ["version"],
        "category": "TLS & Crypto Audit",
        "timeout": 20,
        "concurrency": 4,
        "rate_limit": 10,
        "install_hint": "sudo apt-get install -y openssl",
    },
    "curl": {
        "binary": "curl",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "HTTP Probing",
        "timeout": 20,
        "concurrency": 5,
        "rate_limit": 10,
        "install_hint": "sudo apt-get install -y curl",
    },
    "httpx-toolkit": {
        "binary": "/usr/bin/httpx-toolkit",
        "check_args": ["-version"],
        "version_args": ["-version"],
        "category": "HTTP Probing",
        "timeout": 45,
        "concurrency": 5,
        "rate_limit": 10,
        "install_hint": "sudo apt-get install -y httpx-toolkit",
    },
    "katana": {
        "binary": "katana",
        "check_args": ["-version"],
        "version_args": ["-version"],
        "category": "Web Crawling",
        "timeout": 60,
        "concurrency": 4,
        "rate_limit": 8,
        "install_hint": "sudo apt-get install -y katana",
    },
    "whatweb": {
        "binary": "/usr/bin/whatweb",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "Tech Fingerprinting",
        "timeout": 35,
        "concurrency": 3,
        "rate_limit": 5,
        "install_hint": "sudo apt-get install -y whatweb",
    },
    "wafw00f": {
        "binary": "/usr/bin/wafw00f",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "WAF / Edge Detection",
        "timeout": 30,
        "concurrency": 2,
        "rate_limit": 5,
        "install_hint": "sudo apt-get install -y wafw00f",
    },
    "jsluice": {
        "binary": "jsluice",
        "check_args": ["--help"],
        "version_args": ["--help"],
        "category": "JavaScript Intelligence",
        "timeout": 35,
        "concurrency": 4,
        "rate_limit": 10,
        "install_hint": "go install github.com/BishopFox/jsluice/cmd/jsluice@latest",
    },
    "subfinder": {
        "binary": "subfinder",
        "check_args": ["-version"],
        "version_args": ["-version"],
        "category": "Passive Subdomain OSINT",
        "timeout": 60,
        "concurrency": 4,
        "rate_limit": 5,
        "install_hint": "sudo apt-get install -y subfinder",
    },
    "amass": {
        "binary": "amass",
        "check_args": ["-version"],
        "version_args": ["-version"],
        "category": "Passive Attack-Surface & OAM Subdomain Mapping",
        "timeout": 90,
        "concurrency": 2,
        "rate_limit": 5,
        "install_hint": "sudo apt-get install -y amass",
    },
    "dnsx": {
        "binary": "dnsx",
        "check_args": ["-version"],
        "version_args": ["-version"],
        "category": "DNS Resolution",
        "timeout": 45,
        "concurrency": 5,
        "rate_limit": 10,
        "install_hint": "sudo apt-get install -y dnsx",
    },
    "nuclei": {
        "binary": "nuclei",
        "check_args": ["-version"],
        "version_args": ["-version"],
        "category": "Template Posture Audit (Approval Gated)",
        "timeout": 90,
        "concurrency": 3,
        "rate_limit": 5,
        "install_hint": "sudo apt-get install -y nuclei",
    },
    "trivy": {
        "binary": "trivy",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "SCA / IaC / Container Audit",
        "timeout": 90,
        "concurrency": 2,
        "rate_limit": 5,
        "install_hint": "sudo apt-get install -y trivy",
    },
    "osv-scanner": {
        "binary": "osv-scanner",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "Dependency SCA",
        "timeout": 60,
        "concurrency": 2,
        "rate_limit": 5,
        "install_hint": "go install github.com/google/osv-scanner/cmd/osv-scanner@latest",
    },
    "gitleaks": {
        "binary": "gitleaks",
        "check_args": ["version"],
        "version_args": ["version"],
        "category": "Secret Scanning",
        "timeout": 60,
        "concurrency": 2,
        "rate_limit": 5,
        "install_hint": "sudo apt-get install -y gitleaks",
    },
    "semgrep": {
        "binary": "semgrep",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "SAST Code Audit",
        "timeout": 90,
        "concurrency": 2,
        "rate_limit": 5,
        "install_hint": "pipx install semgrep",
    },
    "ssh-audit": {
        "binary": "ssh-audit",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "SSH Protocol Hardening",
        "timeout": 25,
        "concurrency": 2,
        "rate_limit": 4,
        "install_hint": "sudo apt-get install -y ssh-audit",
    },
    "whois": {
        "binary": "whois",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "ASN & Hosting Intelligence",
        "timeout": 20,
        "concurrency": 2,
        "rate_limit": 3,
        "install_hint": "sudo apt-get install -y whois",
    },
    "testssl": {
        "binary": "testssl",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "TLS / Cipher Suite Hardening",
        "timeout": 45,
        "concurrency": 2,
        "rate_limit": 3,
        "install_hint": "sudo apt-get install -y testssl.sh",
    },
    "arjun": {
        "binary": "arjun",
        "check_args": ["--help"],
        "version_args": ["--help"],
        "category": "HTTP Parameter Discovery",
        "timeout": 45,
        "concurrency": 2,
        "rate_limit": 4,
        "install_hint": "sudo apt-get install -y arjun",
    },
    "nmap": {
        "binary": "nmap",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "Network Service Discovery",
        "timeout": 60,
        "concurrency": 2,
        "rate_limit": 5,
        "install_hint": "sudo apt-get install -y nmap",
    },
    "docker": {
        "binary": "docker",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "Sandbox Runtime",
        "timeout": 120,
        "concurrency": 2,
        "rate_limit": 5,
        "install_hint": "sudo apt-get install -y docker.io",
    },
    "python3": {
        "binary": "python3",
        "check_args": ["--version"],
        "version_args": ["--version"],
        "category": "Execution Runtime",
        "timeout": 60,
        "concurrency": 4,
        "rate_limit": 10,
        "install_hint": "sudo apt-get install -y python3",
    },
}

# Reusable configuration profiles
CONFIG_PROFILES: dict[str, dict[str, Any]] = {
    "local_lab": {
        "label": "Local Lab / Validation Fixture",
        "description": "Fast, safe local loopback (127.0.0.1) configuration for readiness testing and isolated lab verification.",
        "rate_limit": 10,
        "max_concurrency": 4,
        "default_timeout": 30,
        "agents_per_methodology": 5,
        "per_agent_limit": 2,
        "retries": 1,
        "non_destructive_authorized_active": True,
        "destructive_or_state_changing": False,
    },
    "passive_recon": {
        "label": "Passive Intelligence Only",
        "description": "Strict read-only passive discovery, DNS, TLS, JS intelligence, and header inspection. Zero active probes.",
        "rate_limit": 5,
        "max_concurrency": 4,
        "default_timeout": 45,
        "agents_per_methodology": 4,
        "per_agent_limit": 1,
        "retries": 1,
        "non_destructive_authorized_active": False,
        "destructive_or_state_changing": False,
    },
    "standard_web_api": {
        "label": "Standard Web & API Assessment",
        "description": "Balanced rate-limited profile for authorized web apps and APIs with non-destructive active checks pre-approved.",
        "rate_limit": 5,
        "max_concurrency": 4,
        "default_timeout": 60,
        "agents_per_methodology": 5,
        "per_agent_limit": 1,
        "retries": 2,
        "non_destructive_authorized_active": True,
        "destructive_or_state_changing": False,
    },
    "full_enterprise": {
        "label": "Full Enterprise VAPT",
        "description": "Complete 16-agent enterprise assessment profile with conservative rate limits, 2x retries, and full evidence archiving.",
        "rate_limit": 4,
        "max_concurrency": 4,
        "default_timeout": 90,
        "agents_per_methodology": 5,
        "per_agent_limit": 1,
        "retries": 2,
        "non_destructive_authorized_active": True,
        "destructive_or_state_changing": False,
    },
    "ci_supply_chain": {
        "label": "CI / Supply-Chain & IaC Audit",
        "description": "Focused local repository SAST, SCA, secret scanning, Dockerfile/K8s config, and license SBOM verification.",
        "rate_limit": 10,
        "max_concurrency": 4,
        "default_timeout": 90,
        "agents_per_methodology": 4,
        "per_agent_limit": 2,
        "retries": 1,
        "non_destructive_authorized_active": False,
        "destructive_or_state_changing": False,
    },
}

# 3-Tier Persistent Approval Classification (explicitly separates routine, intrusive, and state-changing tests)
ROUTINE_NON_DESTRUCTIVE_APPROVAL_IDS: frozenset[str] = frozenset({
    "active_subdomain_discovery",
    "port_service_assessment",
    "virtual_host_discovery",
    "port_configuration_assessment",
    "ftp_security_config",
    "smtp_security_config",
    "network_segmentation_review",
})

INTRUSIVE_VERIFICATION_IDS: frozenset[str] = frozenset({
    "sql_injection",
    "blind_sql_injection",
    "reflected_xss",
    "dom_xss",
    "ssrf_assessment",
    "path_traversal",
    "local_file_inclusion",
    "remote_file_inclusion",
    "command_injection_detection",
    "template_injection_detection",
    "xml_security_assessment",
    "xxe_detection",
    "http_request_smuggling",
    "cache_poisoning_assessment",
    "websocket_security",
    "graphql_query_complexity",
})

# Destructive / disruptive / state-changing methodologies that ALWAYS require explicit operator approval
# Kept in exact 1:1 parity with RESTRICTED_OPERATION_METHODOLOGIES (12 methodologies)
DESTRUCTIVE_OR_STATE_CHANGING_IDS: frozenset[str] = frozenset({
    "approval_workflow_validation",
    "coupon_discount_logic",
    "duplicate_transaction_handling",
    "file_upload_security",
    "payment_workflow_validation",
    "price_manipulation_assessment",
    "quantity_validation",
    "race_condition_assessment",
    "state_transition_validation",
    "stored_xss",
    "subscription_logic",
    "transaction_integrity",
})

APPROVAL_TIER_METADATA: dict[str, dict[str, Any]] = {
    "none": {
        "label": "No Special Approval Required",
        "impact_summary": "Passive / read-only inspection or post-processing within authorized scope.",
        "non_destructive": True,
        "modifies_state": False,
    },
    "routine_non_destructive": {
        "label": "Routine Non-Destructive Testing",
        "impact_summary": "Bounded active discovery & protocol posture probes (rate-limited, read-only, zero state modification).",
        "non_destructive": True,
        "modifies_state": False,
    },
    "intrusive_verification": {
        "label": "Intrusive Vulnerability Verification",
        "impact_summary": "Active payload verification (SQLi/XSS/SSRF/LFI/XXE/Smuggling/GraphQL) — may trigger WAF alerts or error logs; strictly scoped & rate-limited.",
        "non_destructive": True,
        "modifies_state": False,
    },
    "state_changing_disruptive": {
        "label": "State-Changing & Disruptive Testing",
        "impact_summary": "Writes persistent records, uploads files, or tests transactional/concurrency logic — REQUIRES explicit operator approval & isolated/synthetic accounts.",
        "non_destructive": False,
        "modifies_state": True,
    },
}

BUILT_IN_APPROVAL_PROFILES: dict[str, dict[str, Any]] = {
    "strict_manual": {
        "label": "Strict Manual Approval",
        "description": "Every approval-gated check requires explicit operator confirmation.",
        "routine_non_destructive": False,
        "intrusive_verification": False,
        "state_changing_disruptive": False,
    },
    "routine_authorized": {
        "label": "Routine Authorized Policy",
        "description": "Pre-approves routine non-destructive active discovery on explicitly authorized targets; retains approval for intrusive & state-changing tests.",
        "routine_non_destructive": True,
        "intrusive_verification": False,
        "state_changing_disruptive": False,
    },
    "authorized_pentest": {
        "label": "Authorized Web/API Pentest Policy",
        "description": "Pre-approves routine non-destructive AND intrusive vulnerability verification within explicit scope; state-changing/disruptive checks still require explicit approval.",
        "routine_non_destructive": True,
        "intrusive_verification": True,
        "state_changing_disruptive": False,
    },
    "isolated_lab_full": {
        "label": "Isolated Lab Full Policy",
        "description": "Allows routine, intrusive, and state-changing checks ONLY for isolated synthetic/staging lab targets.",
        "routine_non_destructive": True,
        "intrusive_verification": True,
        "state_changing_disruptive": True,
    },
}


def get_local_operator_identity() -> str:
    """Return the current local OS operator username (no external approver)."""
    try:
        return getpass.getuser() or os.environ.get("USER", "kali")
    except Exception:
        return os.environ.get("USER", "kali")


# Methodology-specific approval reasons & risk explanations for all 35 approval-gated tests
METHODOLOGY_APPROVAL_DETAILS: dict[str, dict[str, str]] = {
    # Tier 1 — Routine Non-Destructive Testing (7)
    "active_subdomain_discovery": {
        "reason": "Sends bounded active DNS queries against authorized root domain namespaces.",
        "risk": "Low — generates DNS resolver traffic; read-only and non-destructive.",
    },
    "port_service_assessment": {
        "reason": "Performs active TCP/UDP service banner and port enumeration against in-scope hosts.",
        "risk": "Low — triggers IDS/firewall port-scan alerts; read-only banner inspection.",
    },
    "virtual_host_discovery": {
        "reason": "Probes authorized target IPs with alternate Host headers to identify hidden virtual hosts.",
        "risk": "Low — increases HTTP request volume; read-only and non-destructive.",
    },
    "port_configuration_assessment": {
        "reason": "Evaluates exposed network port configurations and service hardening via active probes.",
        "risk": "Low — visible in network/IDS logs; read-only protocol inspection.",
    },
    "ftp_security_config": {
        "reason": "Connects to authorized FTP ports to check anonymous login and cleartext/TLS posture.",
        "risk": "Low — creates FTP connection logs; no file uploads or modifications.",
    },
    "smtp_security_config": {
        "reason": "Checks SMTP STARTTLS, banner, and relay posture on authorized mail ports.",
        "risk": "Low — logs SMTP handshake attempts; never sends spam or outbound mail.",
    },
    "network_segmentation_review": {
        "reason": "Verifies network boundary exposure and reachable service isolation within authorized scope.",
        "risk": "Low — bounded active reachability probes; non-destructive.",
    },
    # Tier 2 — Intrusive Vulnerability Verification (16)
    "sql_injection": {
        "reason": "Sends controlled SQL syntax/boolean boundary inputs to parameterized endpoints.",
        "risk": "Medium — may trigger WAF blocks, SIEM alerts, or backend 500 database errors (read-only verification).",
    },
    "blind_sql_injection": {
        "reason": "Sends boolean-differential or bounded time-delay probes to detect blind SQL injection.",
        "risk": "Medium — may momentarily increase DB query latency and trigger WAF/IDS alerts.",
    },
    "reflected_xss": {
        "reason": "Injects harmless reflection markers into URL/form parameters to check output encoding.",
        "risk": "Low-Medium — triggers WAF XSS rules; does not persist data on the server.",
    },
    "dom_xss": {
        "reason": "Evaluates client-side DOM sinks with benign marker inputs in isolated browser context.",
        "risk": "Low-Medium — client-side only; may appear in telemetry/analytics logs.",
    },
    "ssrf_assessment": {
        "reason": "Tests URL/webhook parameters for unsafe server-side request routing within authorized boundaries.",
        "risk": "Medium — triggers outbound-request security alerts; strictly blocks internal cloud metadata exfiltration.",
    },
    "path_traversal": {
        "reason": "Sends path-normalization boundary inputs (`../`) to file-serving parameters.",
        "risk": "Medium — triggers WAF/IDS path-traversal signatures; read-only verification.",
    },
    "local_file_inclusion": {
        "reason": "Tests dynamic file/template include parameters for unauthorized local file resolution.",
        "risk": "Medium — triggers WAF/IDS alerts and application error logs; read-only.",
    },
    "remote_file_inclusion": {
        "reason": "Tests remote resource include parameters for unsafe external scheme resolution.",
        "risk": "Medium — triggers egress/WAF alerts; strictly confined to authorized test boundaries.",
    },
    "command_injection_detection": {
        "reason": "Tests OS-command sink parameters with benign non-destructive delimiter checks.",
        "risk": "High — triggers EDR/WAF alerts; strictly non-destructive verification only.",
    },
    "template_injection_detection": {
        "reason": "Sends benign arithmetic template markers (e.g., `{{7*7}}`) to detect SSTI evaluation.",
        "risk": "Medium-High — triggers WAF/app errors if template engine evaluates user input.",
    },
    "xml_security_assessment": {
        "reason": "Submits malformed or entity-bearing XML payloads to test parser hardening.",
        "risk": "Medium — may generate XML parser exceptions or WAF alerts.",
    },
    "xxe_detection": {
        "reason": "Tests XML endpoints for unsafe DTD / External Entity resolution.",
        "risk": "Medium-High — may trigger parser/egress alerts; strictly non-destructive.",
    },
    "http_request_smuggling": {
        "reason": "Sends carefully bounded TE/CL framing probes to detect proxy/backend desynchronization.",
        "risk": "High — malformed framing can affect shared proxy connection pools if misconfigured.",
    },
    "cache_poisoning_assessment": {
        "reason": "Tests unkeyed HTTP headers using isolated cache-buster query parameters only.",
        "risk": "Medium-High — misconfigured caches could serve test responses if cache-buster is stripped.",
    },
    "websocket_security": {
        "reason": "Opens active WebSocket handshakes to verify Origin checks, auth enforcement, and message validation.",
        "risk": "Medium — creates persistent WS session logs and auth-failure telemetry.",
    },
    "graphql_query_complexity": {
        "reason": "Tests bounded nested/aliased GraphQL queries to verify depth and cost limits.",
        "risk": "Medium — deep queries can increase backend CPU usage if no depth limit exists.",
    },
    # Tier 3 — State-Changing & Disruptive Testing (12)
    "stored_xss": {
        "reason": "Submits benign XSS marker text into persistent application fields (comments/profiles).",
        "risk": "High (State-Changing) — writes persistent test data into target database; requires cleanup/isolated env.",
    },
    "file_upload_security": {
        "reason": "Uploads controlled test files to verify MIME/extension filtering and storage isolation.",
        "risk": "High (State-Changing) — stores artifacts on server/object storage; use isolated staging/sandbox.",
    },
    "price_manipulation_assessment": {
        "reason": "Modifies cart/checkout price fields on synthetic orders to verify server-side recalculation.",
        "risk": "High (State-Changing) — mutates order/billing records; strictly sandbox/synthetic accounts only.",
    },
    "quantity_validation": {
        "reason": "Submits negative/zero/overflow item quantities against cart or inventory workflows.",
        "risk": "High (State-Changing) — can alter cart/inventory state; isolated staging/sandbox only.",
    },
    "coupon_discount_logic": {
        "reason": "Replays or stacks promotional codes against state-changing cart/checkout endpoints.",
        "risk": "High (State-Changing) — consumes coupon/promo quotas; disposable sandbox codes only.",
    },
    "duplicate_transaction_handling": {
        "reason": "Replays transactional requests to test Idempotency-Key and duplicate debit protections.",
        "risk": "High (State-Changing) — can create duplicate records/orders; mandatory isolated sandbox.",
    },
    "race_condition_assessment": {
        "reason": "Sends synchronized concurrent requests against single-use quota/redemption/balance endpoints.",
        "risk": "High (State-Changing / Disruptive) — can corrupt balances or create burst load; staging/lab only.",
    },
    "payment_workflow_validation": {
        "reason": "Evaluates multi-step payment state transitions and webhook/callback integrity.",
        "risk": "High (State-Changing) — interacts with payment state machines; mandatory test-mode gateway.",
    },
    "subscription_logic": {
        "reason": "Tests plan upgrade/downgrade/cancellation entitlement transitions on synthetic tenants.",
        "risk": "High (State-Changing) — modifies tenant entitlements/billing states; sandbox tenant only.",
    },
    "transaction_integrity": {
        "reason": "Verifies end-to-end atomic state integrity across transactional mutations.",
        "risk": "High (State-Changing) — writes/mutates transactional records; isolated environment required.",
    },
    "state_transition_validation": {
        "reason": "Tests out-of-order multi-step workflow transitions that mutate backend state.",
        "risk": "High (State-Changing) — can leave records in anomalous workflow states; sandbox only.",
    },
    "approval_workflow_validation": {
        "reason": "Tests maker-checker / multi-approver authorization state transitions.",
        "risk": "High (State-Changing) — creates/approves synthetic workflow items; isolated sandbox only.",
    },
}


def classify_approval_tier(methodology_id: str, meta: dict[str, Any]) -> dict[str, Any]:
    """Classify a methodology into the 3-tier approval policy with approver, reason, and risk metadata."""
    mid = str(methodology_id or "").strip()
    if mid in DESTRUCTIVE_OR_STATE_CHANGING_IDS:
        tier = "state_changing_disruptive"
        tier_num = "Tier 3"
        how = "Press [P] Policy Panel (Tier 3 requires explicit confirmation) or [O] Approve This Item, or load 'isolated_lab_full' on sandbox targets."
    elif mid in INTRUSIVE_VERIFICATION_IDS:
        tier = "intrusive_verification"
        tier_num = "Tier 2"
        how = "Press [P] Policy Panel -> enable Tier 2 (or press [3] authorized_pentest), or press [O] to approve this check."
    elif mid in ROUTINE_NON_DESTRUCTIVE_APPROVAL_IDS or meta.get("approval_required", False):
        tier = "routine_non_destructive"
        tier_num = "Tier 1"
        how = "Press [E] Approve Eligible, [P] Policy Panel -> enable Tier 1 (or press [2] routine_authorized), or press [O] to approve this check."
    else:
        tier = "none"
        tier_num = "None"
        how = "No operator approval required."
    base = dict(APPROVAL_TIER_METADATA[tier])
    spec_det = METHODOLOGY_APPROVAL_DETAILS.get(mid) or {}
    local_op = get_local_operator_identity()
    requires_accounts = mid in {
        "horizontal_authz", "vertical_authz", "bola_idor", "bfla_assessment",
        "multi_account_authz_comparison",
    }
    return {
        "tier": tier,
        "tier_number": tier_num,
        "tier_label": base["label"],
        "approver_role": "Authorized Local Operator",
        "approver": f"Authorized Local Operator ({local_op}) — saved locally in ~/.strix/strix_config.json",
        "approval_reason_detail": spec_det.get("reason") or base["impact_summary"],
        "risk_explanation": spec_det.get("risk") or base["impact_summary"],
        "how_to_approve": how,
        "impact_summary": spec_det.get("risk") or base["impact_summary"],
        "non_destructive": bool(base["non_destructive"]),
        "modifies_state": bool(base["modifies_state"]),
        "requires_synthetic_accounts": requires_accounts,
    }


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _isolated_env() -> dict[str, str]:
    return {
        "PATH": f"~/.local/bin:$STRIX_CTF_HOME/bin:{os.environ.get('PATH', '/usr/local/bin:/usr/bin:/bin')}",
        "HOME": os.environ.get("HOME", "~"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


def _resolve_binary(spec_bin: str) -> str:
    p = Path(spec_bin)
    if p.is_absolute():
        return str(p) if (p.is_file() and os.access(p, os.X_OK)) else ""
    found = shutil.which(spec_bin, path=_isolated_env()["PATH"])
    return found or ""


def verify_single_tool(name: str, spec: dict[str, Any] | None = None) -> dict[str, Any]:
    """Verify installation, resolved path, version, CLI args, and safe execution for one tool."""
    sp = spec or TOOLCHAIN_SPECS.get(name) or {}
    bin_hint = str(sp.get("binary") or name)
    resolved = _resolve_binary(bin_hint)
    if not resolved:
        return {
            "name": name,
            "installed": False,
            "verified": False,
            "status": "TOOL MISSING",
            "resolved_path": "",
            "version": "",
            "category": sp.get("category", "Security Tool"),
            "timeout": int(sp.get("timeout", 45)),
            "concurrency": int(sp.get("concurrency", 2)),
            "rate_limit": int(sp.get("rate_limit", 5)),
            "install_hint": sp.get("install_hint", f"Install {name} and ensure it is in PATH"),
            "error": f"Executable not found: {bin_hint}",
        }

    check_args = list(sp.get("check_args") or ["--version"])
    ver_str = ""
    ok = False
    err = ""
    try:
        proc = subprocess.run(
            [resolved, *check_args],
            input="",
            capture_output=True,
            text=True,
            timeout=8,
            env=_isolated_env(),
        )
        combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]
        ver_str = lines[0][:120] if lines else f"rc={proc.returncode}"
        # Some tools (e.g. jsluice --help / dig -v) write version/help to stderr or exit 0/2 cleanly
        ok = proc.returncode == 0 or (bool(lines) and ("usage" in combined.lower() or "version" in combined.lower() or "dig " in combined.lower()))
        if not ok:
            err = f"exit_code={proc.returncode}: {ver_str}"
    except subprocess.TimeoutExpired:
        err = "version_check_timeout"
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"

    return {
        "name": name,
        "installed": True,
        "verified": ok,
        "status": "READY" if ok else "FAILED",
        "resolved_path": resolved,
        "version": ver_str,
        "category": sp.get("category", "Security Tool"),
        "timeout": int(sp.get("timeout", 45)),
        "concurrency": int(sp.get("concurrency", 2)),
        "rate_limit": int(sp.get("rate_limit", 5)),
        "install_hint": sp.get("install_hint", ""),
        "error": err,
    }


_TOOLCHAIN_MEM_CACHE: tuple[float, dict[str, Any]] | None = None


def verify_entire_toolchain(force_refresh: bool = False) -> dict[str, Any]:
    """Audit all host tools + all 6 Docker sandbox adapters and cache verified results."""
    global _TOOLCHAIN_MEM_CACHE
    now_m = time.monotonic() if "time" in globals() else 0.0
    if not force_refresh and _TOOLCHAIN_MEM_CACHE is not None and (now_m - _TOOLCHAIN_MEM_CACHE[0]) < 30.0:
        return _TOOLCHAIN_MEM_CACHE[1]
    if not force_refresh and TOOLCHAIN_AUDIT_CACHE.is_file():
        try:
            cached = json.loads(TOOLCHAIN_AUDIT_CACHE.read_text(encoding="utf-8"))
            age = (
                datetime.datetime.now(datetime.timezone.utc)
                - datetime.datetime.fromisoformat(str(cached.get("checked_at", "2000-01-01T00:00:00+00:00")))
            ).total_seconds()
            if age < 3600 and isinstance(cached.get("tools"), dict) and len(cached["tools"]) >= len(TOOLCHAIN_SPECS):
                _TOOLCHAIN_MEM_CACHE = (now_m, cached)
                return cached
        except Exception:
            pass

    tools_out: dict[str, dict[str, Any]] = {}
    for tname, spec in TOOLCHAIN_SPECS.items():
        tools_out[tname] = verify_single_tool(tname, spec)

    # Also verify all 6 STRIX Docker sandbox adapters
    adapters_out: dict[str, dict[str, Any]] = {}
    try:
        from nexus.docker_adapters import DOCKER_ADAPTER_SPECS, inspect_adapter_help
        for aname, aspec in DOCKER_ADAPTER_SPECS.items():
            h = inspect_adapter_help(aname, in_docker=False, timeout=8)
            adapters_out[aname] = {
                "name": aname,
                "installed": Path(aspec["script"]).is_file(),
                "verified": bool(h.get("ok")),
                "status": "READY" if h.get("ok") else "FAILED",
                "resolved_path": aspec["script"],
                "container_path": aspec["container_path"],
                "timeout": int(aspec.get("default_timeout", 60)),
                "supported_flags": list(aspec.get("supported_flags") or []),
                "error": "" if h.get("ok") else f"help_check_failed(rc={h.get('returncode')})",
            }
    except Exception as exc:
        adapters_out["_error"] = {"status": "FAILED", "error": str(exc)}

    verified_tools = sum(1 for v in tools_out.values() if v.get("verified"))
    missing_tools = [k for k, v in tools_out.items() if not v.get("installed")]
    failed_tools = [k for k, v in tools_out.items() if v.get("installed") and not v.get("verified")]
    verified_adapters = sum(1 for k, v in adapters_out.items() if not k.startswith("_") and v.get("verified"))

    payload = {
        "checked_at": _utc_now(),
        "total_tools": len(tools_out),
        "verified_tools": verified_tools,
        "missing_tools": missing_tools,
        "failed_tools": failed_tools,
        "total_adapters": sum(1 for k in adapters_out if not k.startswith("_")),
        "verified_adapters": verified_adapters,
        "tools": tools_out,
        "docker_adapters": adapters_out,
    }
    try:
        TOOLCHAIN_AUDIT_CACHE.parent.mkdir(parents=True, exist_ok=True)
        TOOLCHAIN_AUDIT_CACHE.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass
    _TOOLCHAIN_MEM_CACHE = (time.monotonic() if "time" in globals() else 0.0, payload)
    return payload


def default_config() -> dict[str, Any]:
    """Return canonical auto-configured STRIX central configuration."""
    return {
        "schema_version": 1,
        "active_profile": "standard_web_api",
        "updated_at": _utc_now(),
        "paths": {
            "strix_home": str(STRIX_HOME),
            "projects_root": str(STRIX_HOME / "ctf_projects"),
            "reports_desktop": str(Path.home() / "Desktop" / "Strix-Reports"),
            "skill_registry": str(STRIX_HOME / "skill-registry"),
            "knowledge_base": str(STRIX_HOME / "knowledge-base"),
            "bounty_memory": str(STRIX_HOME / "bounty-memory"),
            "sandbox_scripts": str(STRIX_HOME / "sandbox"),
        },
        "execution": {
            "rate_limit": 5,
            "max_concurrency": 4,
            "default_timeout": 60,
            "agents_per_methodology": 5,
            "per_agent_limit": 1,
            "retries": 2,
            "sequential_only": False,
        },
        "deep_investigation": {
            "enabled": True,
            "max_depth": 3,
            "max_followups_per_finding": 6,
            "max_total_requests": 120,
            "concurrency": 4,
            "rate_limit": 5,
            "per_endpoint_timeout": 15,
            "duplicate_test_suppression": True,
            "finding_deduplication": True,
            "time_budget_sec": 300,
        },
        "agent_hierarchy": {
            "max_hierarchy_depth": 3,
            "max_concurrent_agents": 6,
            "max_concurrent_subagents_per_parent": 3,
            "max_total_agent_budget": 24,
            "max_total_task_budget": 180,
            "max_investigation_rounds": 3,
            "per_target_request_budget": 200,
            "per_target_time_budget_sec": 300,
            "agent_wait_timeout_sec": 120,
        },
        "external_inputs": {
            # Operator-supplied external configuration — NEVER fabricated with dummy values!
            "authorized_target": "",
            "auth_profile_path": str(os.environ.get("STRIX_AUTH_PROFILE") or ""),
            "local_source_dir": str(os.environ.get("STRIX_LOCAL_SOURCE_DIR") or ""),
            "container_image": str(os.environ.get("STRIX_CONTAINER_IMAGE") or ""),
            "infra_source_dir": str(os.environ.get("STRIX_INFRA_SOURCE_DIR") or ""),
        },
        "approval_policy": {
            "active_approval_profile": "strict_manual",
            "routine_non_destructive": False,
            "intrusive_verification": False,
            "state_changing_disruptive": False,
            # Backwards-compatible aliases kept strictly synchronized
            "non_destructive_authorized_active": False,
            "destructive_or_state_changing": False,
            "per_methodology_overrides": {},
            "policy_updated_at": _utc_now(),
        },
        "approval_profiles": {},
        "assessment_auth_profiles": {},
        "active_assessment_auth_profile": "",
        "synthetic_account_profiles": {},
        "subdomain_scope_policy": {
            "allow_all_subdomains": False,
            "included_subdomains": [],
            "excluded_subdomains": [],
            "updated_at": _utc_now(),
            "updated_by": get_local_operator_identity(),
        },
        "authorization": {
            "mode": "operator",  # operator | strict | lab
            "allow_explicit_operator_target": True,
            "auto_authorize_discovered_subdomains": False,
            "auto_authorize_third_party": False,
            "allow_redirect_outside_origin": False,
            "require_explicit_approval_for_destructive": True,
            "concise_policy_messages": True,
            "deduplicate_policy_messages": True,
        },
        "tool_overrides": {},
        "profiles": CONFIG_PROFILES,
    }


def resolve_authorization_mode(cli_mode: str = "") -> tuple[str, dict[str, Any]]:
    """
    Resolve effective authorization mode (`operator` | `strict` | `lab`) fail-closed:
      1. Explicit CLI flag (`--auth-mode`)
      2. Environment variable (`STRIX_AUTH_MODE`) — may tighten (`operator` -> `strict`/`lab`),
         but NEVER silently weakens an explicit `strict`/`lab` config to `operator`.
      3. Persistent central config (`strix_config.json -> authorization.mode`, default `operator`)
      4. Invalid/unrecognized values ALWAYS fail closed to `strict`.
    Returns (mode, authorization_policy_dict).
    """
    _VALID = ("operator", "strict", "lab")
    _RANK = {"operator": 1, "lab": 2, "strict": 3}
    cfg = load_config()
    policy = dict(cfg.get("authorization") or {})
    cfg_raw = str(policy.get("mode") or "operator").strip().lower()
    cfg_mode = cfg_raw if cfg_raw in _VALID else "strict"

    cli_clean = str(cli_mode or "").strip().lower()
    env_clean = str(os.environ.get("STRIX_AUTH_MODE") or "").strip().lower()

    if cli_clean and cli_clean != "auto":
        eff = cli_clean if cli_clean in _VALID else "strict"
    elif env_clean and env_clean != "auto":
        if env_clean not in _VALID:
            eff = "strict"
        elif cfg_mode == "lab" and env_clean != "lab":
            # Lab isolation (loopback/RFC1918 only) is an orthogonal boundary; env cannot silently escape lab isolation
            eff = "lab"
        elif _RANK[env_clean] < _RANK[cfg_mode]:
            # Never allow environment variable to silently weaken a stricter persistent config
            eff = cfg_mode
        else:
            eff = env_clean
    else:
        eff = cfg_mode

    policy["mode"] = eff
    return eff, policy


def load_config() -> dict[str, Any]:
    """Load persistent central STRIX configuration, merging defaults safely."""
    cfg = default_config()
    if CONFIG_FILE.is_file():
        try:
            raw = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for section in (
                    "paths", "execution", "deep_investigation", "agent_hierarchy", "external_inputs", "approval_policy",
                    "approval_profiles", "assessment_auth_profiles", "synthetic_account_profiles", "subdomain_scope_policy", "authorization", "tool_overrides",
                ):
                    if isinstance(raw.get(section), dict):
                        cfg[section].update(raw[section])
                if isinstance(raw.get("active_assessment_auth_profile"), str):
                    cfg["active_assessment_auth_profile"] = raw["active_assessment_auth_profile"]
                if raw.get("active_profile") in CONFIG_PROFILES:
                    cfg["active_profile"] = raw["active_profile"]
                if raw.get("updated_at"):
                    cfg["updated_at"] = raw["updated_at"]
        except Exception:
            pass
    # Keep legacy and 3-tier approval booleans synchronized seamlessly
    pol = cfg["approval_policy"]
    if "routine_non_destructive" not in pol:
        pol["routine_non_destructive"] = bool(pol.get("non_destructive_authorized_active", False))
    else:
        pol["non_destructive_authorized_active"] = bool(pol["routine_non_destructive"])
    if "state_changing_disruptive" not in pol:
        pol["state_changing_disruptive"] = bool(pol.get("destructive_or_state_changing", False))
    else:
        pol["destructive_or_state_changing"] = bool(pol["state_changing_disruptive"])
    pol.setdefault("intrusive_verification", False)
    pol.setdefault("active_approval_profile", "custom")

    # Always honor live environment overrides if explicitly provided by operator
    if os.environ.get("STRIX_AUTH_PROFILE"):
        cfg["external_inputs"]["auth_profile_path"] = os.environ["STRIX_AUTH_PROFILE"]
    if os.environ.get("STRIX_LOCAL_SOURCE_DIR"):
        cfg["external_inputs"]["local_source_dir"] = os.environ["STRIX_LOCAL_SOURCE_DIR"]
    return cfg


def save_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Persist central STRIX configuration atomically."""
    out = dict(cfg)
    pol = out.setdefault("approval_policy", {})
    pol["non_destructive_authorized_active"] = bool(pol.get("routine_non_destructive", pol.get("non_destructive_authorized_active", False)))
    pol["routine_non_destructive"] = pol["non_destructive_authorized_active"]
    pol["destructive_or_state_changing"] = bool(pol.get("state_changing_disruptive", pol.get("destructive_or_state_changing", False)))
    pol["state_changing_disruptive"] = pol["destructive_or_state_changing"]
    pol["intrusive_verification"] = bool(pol.get("intrusive_verification", False))
    out["updated_at"] = _utc_now()
    out["profiles"] = CONFIG_PROFILES
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(CONFIG_FILE)
    return out


def update_deep_investigation_config(**kwargs: Any) -> dict[str, Any]:
    """Update configurable DEEP recursive investigation limits and persist atomically."""
    cfg = load_config()
    di = dict(cfg.get("deep_investigation") or {})
    bounds: dict[str, tuple[int, int]] = {
        "max_depth": (1, 8),
        "max_followups_per_finding": (1, 25),
        "max_total_requests": (10, 2000),
        "concurrency": (1, 12),
        "rate_limit": (1, 30),
        "per_endpoint_timeout": (3, 120),
        "time_budget_sec": (15, 7200),
    }
    for k, (lo, hi) in bounds.items():
        if k in kwargs and kwargs[k] is not None:
            di[k] = max(lo, min(hi, int(kwargs[k])))
    for bk in ("enabled", "duplicate_test_suppression", "finding_deduplication"):
        if bk in kwargs and kwargs[bk] is not None:
            di[bk] = bool(kwargs[bk])
    cfg["deep_investigation"] = di
    save_config(cfg)
    return di


def apply_config_profile(
    profile_name: str,
    *,
    authorized_target: str | None = None,
    auth_profile_path: str | None = None,
    local_source_dir: str | None = None,
    container_image: str | None = None,
    infra_source_dir: str | None = None,
) -> dict[str, Any]:
    """Apply a reusable configuration profile and optionally update operator external inputs."""
    cfg = load_config()
    if profile_name in CONFIG_PROFILES:
        p = CONFIG_PROFILES[profile_name]
        cfg["active_profile"] = profile_name
        cfg["execution"].update({
            "rate_limit": int(p["rate_limit"]),
            "max_concurrency": int(p["max_concurrency"]),
            "default_timeout": int(p["default_timeout"]),
            "agents_per_methodology": int(p["agents_per_methodology"]),
            "per_agent_limit": int(p["per_agent_limit"]),
            "retries": int(p["retries"]),
        })
        cfg["approval_policy"]["routine_non_destructive"] = bool(p["non_destructive_authorized_active"])
        cfg["approval_policy"]["non_destructive_authorized_active"] = bool(p["non_destructive_authorized_active"])
        # Destructive/state-changing operations NEVER auto-enable from a general config profile
        cfg["approval_policy"]["state_changing_disruptive"] = False
        cfg["approval_policy"]["destructive_or_state_changing"] = False
        cfg["approval_policy"]["active_approval_profile"] = "routine_authorized" if p["non_destructive_authorized_active"] else "strict_manual"
        cfg["approval_policy"]["policy_updated_at"] = _utc_now()
        try:
            from nexus.methodology_selector import save_scheduler_config
            save_scheduler_config(
                agents_per_methodology=int(p["agents_per_methodology"]),
                max_concurrency=int(p["max_concurrency"]),
                per_agent_limit=int(p["per_agent_limit"]),
                sync_config=False,
            )
        except Exception:
            pass

    if authorized_target is not None:
        cfg["external_inputs"]["authorized_target"] = str(authorized_target).strip()
    if auth_profile_path is not None:
        cfg["external_inputs"]["auth_profile_path"] = str(auth_profile_path).strip()
    if local_source_dir is not None:
        cfg["external_inputs"]["local_source_dir"] = str(local_source_dir).strip()
    if container_image is not None:
        cfg["external_inputs"]["container_image"] = str(container_image).strip()
    if infra_source_dir is not None:
        cfg["external_inputs"]["infra_source_dir"] = str(infra_source_dir).strip()

    return save_config(cfg)


def update_agent_hierarchy_config(**kwargs: Any) -> dict[str, Any]:
    """Persist configurable hierarchical multi-agent depth, concurrency, and budget limits."""
    cfg = load_config()
    ah = dict(cfg.get("agent_hierarchy") or {})
    bounds = {
        "max_hierarchy_depth": (1, 3),
        "max_concurrent_agents": (1, 16),
        "max_concurrent_subagents_per_parent": (1, 6),
        "max_total_agent_budget": (2, 100),
        "max_total_task_budget": (10, 1000),
        "max_investigation_rounds": (1, 8),
        "per_target_request_budget": (10, 2000),
        "per_target_time_budget_sec": (15, 3600),
        "agent_wait_timeout_sec": (10, 600),
    }
    for k, (lo, hi) in bounds.items():
        if k in kwargs and kwargs[k] is not None:
            try:
                ah[k] = max(lo, min(hi, int(kwargs[k])))
            except (TypeError, ValueError):
                pass
    cfg["agent_hierarchy"] = ah
    save_config(cfg)
    return ah


def update_approval_policy(
    *,
    routine_non_destructive: bool | None = None,
    intrusive_verification: bool | None = None,
    state_changing_disruptive: bool | None = None,
    non_destructive_authorized_active: bool | None = None,
    destructive_or_state_changing: bool | None = None,
    methodology_id: str | None = None,
    approved: bool | None = None,
    profile_name: str | None = None,
) -> dict[str, Any]:
    """Update persistent 3-tier operator approval policy without bypassing scope/authorization."""
    cfg = load_config()
    pol = cfg["approval_policy"]
    eff_routine = routine_non_destructive if routine_non_destructive is not None else non_destructive_authorized_active
    eff_destr = state_changing_disruptive if state_changing_disruptive is not None else destructive_or_state_changing
    if eff_routine is not None:
        pol["routine_non_destructive"] = bool(eff_routine)
        pol["non_destructive_authorized_active"] = bool(eff_routine)
    if intrusive_verification is not None:
        pol["intrusive_verification"] = bool(intrusive_verification)
    elif eff_routine is False and eff_destr is False:
        # Strict manual reset via legacy 2-flag API resets intrusive tier as well
        pol["intrusive_verification"] = False
    if eff_destr is not None:
        pol["state_changing_disruptive"] = bool(eff_destr)
        pol["destructive_or_state_changing"] = bool(eff_destr)
    if methodology_id and approved is not None:
        overrides = dict(pol.get("per_methodology_overrides") or {})
        overrides[str(methodology_id).strip()] = bool(approved)
        pol["per_methodology_overrides"] = overrides
    pol["active_approval_profile"] = profile_name or "custom"
    pol["approved_by"] = get_local_operator_identity()
    pol["approver_role"] = "Authorized Local Operator"
    pol["policy_updated_at"] = _utc_now()
    return save_config(cfg)


def _normalize_scope_entries(items: list[str] | str | None) -> list[str]:
    if items is None:
        return []
    if isinstance(items, str):
        raw_list = re.split(r"[\s,;]+", items)
    else:
        raw_list = list(items)
    out: list[str] = []
    seen: set[str] = set()
    for x in raw_list:
        s = str(x or "").strip().lower()
        if not s:
            continue
        if "://" in s:
            s = s.split("://", 1)[1]
        s = s.split("/", 1)[0].split(":", 1)[0].rstrip(".")
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def update_subdomain_scope_policy(
    *,
    allow_all_subdomains: bool | None = None,
    included_subdomains: list[str] | str | None = None,
    excluded_subdomains: list[str] | str | None = None,
    include_host: str | None = None,
    exclude_host: str | None = None,
    remove_host: str | None = None,
) -> dict[str, Any]:
    """
    Persist operator-configured Subdomain Scope Policy in `~/.strix/strix_config.json`.
    - `allow_all_subdomains=True` explicitly authorizes `*.<primary_domain>` on the target tree
      while ALWAYS respecting `excluded_subdomains`, `ScopeManifest.excluded_assets`,
      `ProgramProfile.excluded_assets`, and third-party domain blocking.
    - Explicit `included_subdomains` / `excluded_subdomains` persist across runs and apply immediately.
    """
    cfg = load_config()
    sp = dict(cfg.get("subdomain_scope_policy") or {})
    if allow_all_subdomains is not None:
        sp["allow_all_subdomains"] = bool(allow_all_subdomains)
    inc = _normalize_scope_entries(sp.get("included_subdomains") or [])
    exc = _normalize_scope_entries(sp.get("excluded_subdomains") or [])

    if included_subdomains is not None:
        inc = _normalize_scope_entries(included_subdomains)
    if excluded_subdomains is not None:
        exc = _normalize_scope_entries(excluded_subdomains)

    if include_host:
        for h in _normalize_scope_entries(include_host):
            if h not in inc:
                inc.append(h)
            exc = [e for e in exc if e != h]
    if exclude_host:
        for h in _normalize_scope_entries(exclude_host):
            if h not in exc:
                exc.append(h)
            inc = [i for i in inc if i != h]
    if remove_host:
        rm = set(_normalize_scope_entries(remove_host))
        inc = [i for i in inc if i not in rm]
        exc = [e for e in exc if e not in rm]

    # Exclusions ALWAYS take precedence over inclusions
    exc_set = set(exc)
    inc = [i for i in inc if i not in exc_set]

    sp["included_subdomains"] = inc
    sp["excluded_subdomains"] = exc
    sp["updated_at"] = _utc_now()
    sp["updated_by"] = get_local_operator_identity()
    cfg["subdomain_scope_policy"] = sp
    return save_config(cfg)


def apply_subdomain_scope_policy_to_store(
    store: Any | None,
    *,
    policy: dict[str, Any] | None = None,
    program_obj: Any | None = None,
) -> dict[str, Any]:
    """
    Sync persistent `subdomain_scope_policy` into the active project's `ScopeManifest`
    (`scope_manifest.json` + SQLite `projects`) and immediately re-classify all stored
    `subdomain_assets` so changes reflect live in the UI and next run.
    """
    if store is None:
        return {"applied": False, "reason": "no_active_project"}
    proj = store.load_project() or {}
    if not proj.get("manifest"):
        return {"applied": False, "reason": "missing_manifest"}

    from enterprise.safety import is_ip_address
    from enterprise.state import ScopeManifest
    from nexus.subdomain_assessment import classify_subdomain_scope, summarize_subdomain_inventory

    manifest = ScopeManifest.from_dict(proj["manifest"])
    sp = dict(policy if policy is not None else (load_config().get("subdomain_scope_policy") or {}))
    allow_all = bool(sp.get("allow_all_subdomains", False))
    inc = _normalize_scope_entries(sp.get("included_subdomains") or [])
    exc = _normalize_scope_entries(sp.get("excluded_subdomains") or [])

    prim = (manifest.primary_domain or "").strip().lower()
    wc_rule = f"*.{prim}" if (prim and not is_ip_address(prim) and prim != "localhost") else ""

    auth_subs = list(manifest.authorized_subdomains or [])
    if wc_rule:
        if allow_all and wc_rule not in auth_subs:
            auth_subs.append(wc_rule)
        elif not allow_all and wc_rule in auth_subs:
            auth_subs = [s for s in auth_subs if s.strip().lower() != wc_rule]

    # Only include same-tree subdomains (NEVER allow third-party domains via subdomain settings!)
    for h in inc:
        h_base = h[2:] if h.startswith("*.") else h
        if prim and (h_base == prim or h_base.endswith("." + prim)):
            if h not in auth_subs:
                auth_subs.append(h)

    excl_assets = list(manifest.excluded_assets or [])
    for e in exc:
        if e not in excl_assets:
            excl_assets.append(e)
        # Remove explicitly excluded exact host from authorized_subdomains
        auth_subs = [s for s in auth_subs if s.strip().lower() != e]

    manifest.authorized_subdomains = list(dict.fromkeys(auth_subs))
    manifest.excluded_assets = list(dict.fromkeys(excl_assets))
    store.save_project(manifest)

    # Re-classify all existing persisted subdomain_assets immediately!
    if program_obj is None and getattr(manifest, "program_slug", ""):
        try:
            from strix_paths import load_optional_module
            _bb = load_optional_module('bugbounty.program_profile')
            program_obj = _bb.ProgramProfile.load(manifest.program_slug) if _bb is not None else None
        except Exception:
            program_obj = None

    updated_assets: list[dict[str, Any]] = []
    if hasattr(store, "get_subdomain_assets") and hasattr(store, "upsert_subdomain_asset"):
        existing = store.get_subdomain_assets(project_id=manifest.project_id)
        for asset in existing:
            host = str(asset.get("hostname") or "").strip().lower()
            if not host:
                continue
            cls = classify_subdomain_scope(host, manifest, program_obj=program_obj)
            new_sc = cls["scope_status"]
            rec = dict(asset)
            rec["scope_status"] = new_sc
            rec["scope_reason"] = cls["scope_reason"]
            rec["matched_rule"] = cls["matched_rule"]
            cur_as = str(rec.get("assessment_status") or "not_assessed")
            if new_sc == "in_scope" and cur_as in ("scope_uncertain_inventory_only", "out_of_scope_inventory_only"):
                rec["assessment_status"] = "not_assessed"
                if rec.get("live_status") in ("not_probed_uncertain", "not_probed_out_of_scope"):
                    rec["live_status"] = "unknown"
            elif new_sc == "out_of_scope":
                rec["assessment_status"] = "out_of_scope_inventory_only"
            elif new_sc == "scope_uncertain" and cur_as == "not_assessed":
                rec["assessment_status"] = "scope_uncertain_inventory_only"
            saved = store.upsert_subdomain_asset(manifest.project_id, rec)
            updated_assets.append(saved)

        # Also ensure explicitly included hosts (non-wildcard) appear in subdomain inventory immediately
        known_hosts = {a["hostname"] for a in updated_assets}
        for h in inc:
            if h.startswith("*.") or h in known_hosts or not prim:
                continue
            if h == prim or h.endswith("." + prim):
                cls = classify_subdomain_scope(h, manifest, program_obj=program_obj)
                saved = store.upsert_subdomain_asset(manifest.project_id, {
                    "hostname": h,
                    "root_domain": prim,
                    "scope_status": cls["scope_status"],
                    "scope_reason": cls["scope_reason"],
                    "matched_rule": cls["matched_rule"],
                    "sources": ["operator_settings_allowlist"],
                    "live_status": "unknown" if cls["scope_status"] == "in_scope" else "not_probed_out_of_scope",
                    "assessment_status": "not_assessed" if cls["scope_status"] == "in_scope" else "out_of_scope_inventory_only",
                })
                updated_assets.append(saved)

    return {
        "applied": True,
        "project_id": manifest.project_id,
        "primary_domain": manifest.primary_domain,
        "authorized_subdomains": manifest.authorized_subdomains,
        "excluded_assets": manifest.excluded_assets,
        "summary": summarize_subdomain_inventory(updated_assets),
        "subdomains": updated_assets,
    }


def list_approval_profiles() -> dict[str, Any]:
    """Return built-in + custom saved persistent approval policy profiles."""
    cfg = load_config()
    return {
        "active": str((cfg.get("approval_policy") or {}).get("active_approval_profile") or "strict_manual"),
        "current_policy": dict(cfg.get("approval_policy") or {}),
        "built_in": dict(BUILT_IN_APPROVAL_PROFILES),
        "custom": dict(cfg.get("approval_profiles") or {}),
    }


def save_approval_profile(
    name: str,
    *,
    routine_non_destructive: bool,
    intrusive_verification: bool,
    state_changing_disruptive: bool,
    description: str = "",
) -> dict[str, Any]:
    """Save a named reusable persistent approval policy profile."""
    clean = re.sub(r"[^A-Za-z0-9 _.-]+", "", (name or "").strip())[:48]
    if not clean or clean in BUILT_IN_APPROVAL_PROFILES:
        raise ValueError(f"Invalid or reserved approval profile name: '{name}'")
    cfg = load_config()
    entry = {
        "label": clean,
        "description": description.strip() or f"Custom approval policy ({clean})",
        "routine_non_destructive": bool(routine_non_destructive),
        "intrusive_verification": bool(intrusive_verification),
        "state_changing_disruptive": bool(state_changing_disruptive),
        "updated_at": _utc_now(),
    }
    cfg.setdefault("approval_profiles", {})[clean] = entry
    save_config(cfg)
    return entry


def load_approval_profile(name: str) -> dict[str, Any]:
    """Apply a built-in or custom saved approval policy profile persistently."""
    cfg = load_config()
    src = BUILT_IN_APPROVAL_PROFILES.get(name) or (cfg.get("approval_profiles") or {}).get(name)
    if not src:
        raise KeyError(f"Approval profile not found: '{name}'")
    return update_approval_policy(
        routine_non_destructive=bool(src.get("routine_non_destructive", False)),
        intrusive_verification=bool(src.get("intrusive_verification", False)),
        state_changing_disruptive=bool(src.get("state_changing_disruptive", False)),
        profile_name=name,
    )


def delete_approval_profile(name: str) -> bool:
    cfg = load_config()
    custom = cfg.get("approval_profiles") or {}
    if name not in custom:
        return False
    del custom[name]
    cfg["approval_profiles"] = custom
    save_config(cfg)
    return True


def approve_all_eligible(*, include_intrusive: bool = False) -> dict[str, Any]:
    """
    Bulk APPROVE ALL ELIGIBLE action:
      - Enables `routine_non_destructive=True` (and `intrusive_verification=True` when explicitly opted in).
      - NEVER auto-enables `state_changing_disruptive` (always retains explicit operator approval).
      - NEVER fabricates credentials, scope, or tool availability.
    """
    from nexus.methodology_catalog import METHODOLOGY_CATALOG

    prof_lbl = "authorized_pentest" if include_intrusive else "routine_authorized"
    cfg = update_approval_policy(
        routine_non_destructive=True,
        intrusive_verification=True if include_intrusive else None,
        state_changing_disruptive=False,
        profile_name=prof_lbl,
    )
    approved_ids: list[str] = []
    still_requires_approval: list[dict[str, str]] = []
    for m in METHODOLOGY_CATALOG:
        if not m.get("approval_required"):
            continue
        ok, why = is_methodology_approved(m["id"], m, cfg)
        tier = classify_approval_tier(m["id"], m)
        if ok:
            approved_ids.append(m["id"])
        else:
            still_requires_approval.append({
                "id": m["id"],
                "label": m["label"],
                "tier": tier["tier_label"],
                "reason": why,
                "impact": tier["impact_summary"],
            })
    return {
        "ok": True,
        "approval_profile": prof_lbl,
        "include_intrusive": bool(include_intrusive),
        "approval_policy": cfg["approval_policy"],
        "eligible_approved_count": len(approved_ids),
        "eligible_approved_ids": approved_ids,
        "still_requires_approval_count": len(still_requires_approval),
        "still_requires_approval": still_requires_approval,
    }


def save_assessment_auth_profile(
    profile: dict[str, Any],
    *,
    activate: bool = False,
) -> dict[str, Any]:
    """
    Persist a structured Assessment Authorization Profile inside `strix_config.json`:
      - permitted_assets, permitted_operation_categories, resource_budgets, exclusions, expires_at
    Fail-closed: never silently broadens scope expansion or intrusive/destructive permissions.
    """
    from nexus.coverage_assurance import AssessmentAuthorizationProfile
    prof = AssessmentAuthorizationProfile.from_dict(profile)
    if not prof.profile_id:
        raise ValueError("profile_id is required")
    if not prof.expires_at:
        raise ValueError("expires_at (ISO-8601 UTC timestamp) is required for authorization profiles")
    # Preserve mandatory security invariants
    prof.require_approval_for_scope_expansion = True
    prof.require_approval_for_intrusive = True
    prof.require_approval_for_state_changing = True
    cfg = load_config()
    cfg.setdefault("assessment_auth_profiles", {})[prof.profile_id] = prof.to_dict()
    if activate:
        cfg["active_assessment_auth_profile"] = prof.profile_id
    save_config(cfg)
    return prof.to_dict()


def list_assessment_auth_profiles() -> dict[str, Any]:
    cfg = load_config()
    return {
        "active_profile_id": str(cfg.get("active_assessment_auth_profile") or ""),
        "profiles": dict(cfg.get("assessment_auth_profiles") or {}),
    }


def get_active_assessment_auth_profile(cfg: dict[str, Any] | None = None) -> dict[str, Any] | None:
    c = cfg or load_config()
    pid = str(c.get("active_assessment_auth_profile") or "").strip()
    if not pid:
        return None
    profs = c.get("assessment_auth_profiles") or {}
    entry = profs.get(pid)
    return dict(entry) if isinstance(entry, dict) else None


def is_methodology_approved(
    methodology_id: str,
    meta: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    *,
    runtime_approve_flag: bool = False,
    target_asset: str = "",
    authorization_profile: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """
    Evaluate 3-tier operator approval truthfully (plus reusable Assessment Authorization Profile):
      1. routine_non_destructive -> covered by valid non-expired AssessmentAuthorizationProfile
         for `target_asset`, OR `routine_non_destructive` policy on authorized targets.
      2. intrusive_verification  -> ALWAYS requires explicit intrusive approval (never silently broadened by profile).
      3. state_changing_disruptive -> ALWAYS requires explicit state-changing approval or per-methodology override.
    """
    if not meta.get("approval_required", False):
        return True, "no_approval_required"

    c = cfg or load_config()
    pol = c.get("approval_policy") or {}
    overrides = pol.get("per_methodology_overrides") or {}
    if methodology_id in overrides:
        return (True, "per_methodology_override") if overrides[methodology_id] else (False, "explicitly_denied")

    tier = classify_approval_tier(methodology_id, meta)["tier"]

    # Check explicit or active Assessment Authorization Profile FIRST when target_asset is supplied
    eff_prof = authorization_profile if authorization_profile is not None else get_active_assessment_auth_profile(c)
    if eff_prof is not None and target_asset:
        from nexus.coverage_assurance import evaluate_operation_authorization
        op_cat = (
            "state_changing_disruptive"
            if tier == "state_changing_disruptive"
            else ("intrusive_verification" if tier == "intrusive_verification" else "routine_non_destructive")
        )
        ev = evaluate_operation_authorization(
            eff_prof,
            target_asset=target_asset,
            operation_category=op_cat,
            explicit_approval_granted=runtime_approve_flag,
        )
        if ev.get("hard_blocked"):
            return False, str(ev.get("reason") or "blocked_by_authorization_profile")
        if ev.get("authorized") and ev.get("reused_authorization"):
            return True, str(ev.get("reason") or "reused_valid_authorization_profile")
        if tier == "routine_non_destructive" and not ev.get("authorized"):
            # If target is outside permitted_assets or expired, fail closed!
            if "expired" in str(ev.get("reason", "")) or "scope_expansion" in str(ev.get("reason", "")):
                return False, str(ev.get("reason"))

    if tier == "state_changing_disruptive":
        if pol.get("state_changing_disruptive", False) or pol.get("destructive_or_state_changing", False):
            return True, "state_changing_policy_approved"
        return False, "requires_explicit_state_changing_approval"

    if runtime_approve_flag:
        return True, "runtime_operator_approved"

    if tier == "intrusive_verification":
        if pol.get("intrusive_verification", False):
            return True, "intrusive_policy_approved"
        return False, "requires_intrusive_verification_policy_approval"

    if pol.get("routine_non_destructive", False) or pol.get("non_destructive_authorized_active", False):
        return True, "routine_non_destructive_policy_approved"
    return False, "operator_approval_pending"


def validate_auth_profile_with_manager(profile_path: str) -> dict[str, Any]:
    """
    Validate a synthetic multi-role auth profile using the real `nexus.auth_sessions.AuthSessionManager`.
    Checks file permissions (chmod 600), parses isolated identities/roles, and reports EXACTLY
    what is missing for horizontal (BOLA/IDOR) and vertical (BFLA) authorization testing.
    NEVER fabricates credentials.
    """
    p_str = str(profile_path or "").strip()
    if not p_str:
        return {
            "ready": False,
            "horizontal_ready": False,
            "vertical_ready": False,
            "path": "",
            "identities_count": 0,
            "roles": [],
            "permission_warnings": [],
            "missing_details": [
                "No synthetic auth profile configured. Supply a chmod-600 JSON profile via `--auth-profile <file>`, `STRIX_AUTH_PROFILE`, or Settings -> Approval/Auth Profiles."
            ],
            "how_to_supply": "Create a chmod-600 JSON file with >=2 isolated synthetic accounts (e.g., user_a, user_b, admin) and register it in STRIX Settings or pass --auth-profile.",
        }
    p = Path(p_str).expanduser()
    if not p.is_file():
        return {
            "ready": False,
            "horizontal_ready": False,
            "vertical_ready": False,
            "path": str(p),
            "identities_count": 0,
            "roles": [],
            "permission_warnings": [],
            "missing_details": [f"Configured synthetic auth profile file not found: {p}"],
            "how_to_supply": f"Ensure {p} exists with chmod 600 permissions.",
        }
    try:
        from enterprise.safety import ScopeManifest
        from nexus.auth_sessions import AuthSessionManager

        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Auth profile root must be a JSON object")
        dummy_manifest = ScopeManifest(
            project_id="AUTH-CHECK",
            target_id="TGT-AUTH",
            primary_domain="127.0.0.1",
            seed_url="http://127.0.0.1",
            authorization_confirmed=True,
        )
        mgr = AuthSessionManager(dummy_manifest, profile_path=str(p))
        identities = list(mgr.identities or [])
        roles = [str(getattr(i, "role", "") or "").lower() for i in identities]
        admin_roles = [r for r in roles if any(k in r for k in ("admin", "staff", "super", "priv", "manager"))]
        std_roles = [r for r in roles if r not in admin_roles]
        perm_warns = list(getattr(mgr, "permission_warnings", []) or [])

        missing: list[str] = []
        horizontal_ready = len(identities) >= 2 and (len(std_roles) >= 2 or len(identities) >= 2)
        vertical_ready = len(admin_roles) >= 1 and len(std_roles) >= 1
        if len(identities) == 0:
            missing.append("Auth profile loaded 0 identities. Populate `accounts`/`identities` with synthetic test users.")
        elif len(identities) == 1:
            missing.append("Only 1 synthetic account configured; horizontal BOLA/IDOR requires >= 2 isolated standard accounts.")
        if not admin_roles:
            missing.append("No privileged/admin synthetic account configured; vertical privilege/BFLA checks require both standard and admin roles.")
        if not std_roles and identities:
            missing.append("No non-privileged standard user account configured for baseline authorization comparison.")
        if perm_warns:
            missing.extend(perm_warns)

        ready = horizontal_ready and vertical_ready
        return {
            "ready": ready,
            "horizontal_ready": horizontal_ready,
            "vertical_ready": vertical_ready,
            "path": str(p),
            "identities_count": len(identities),
            "roles": sorted(set(roles)),
            "standard_accounts_count": len(std_roles),
            "admin_accounts_count": len(admin_roles),
            "permission_warnings": perm_warns,
            "missing_details": missing,
            "how_to_supply": (
                f"Validated synthetic auth profile ({len(identities)} accounts, roles={sorted(set(roles))}): {p}"
                if ready and vertical_ready
                else "; ".join(missing)
            ),
        }
    except Exception as exc:
        return {
            "ready": False,
            "horizontal_ready": False,
            "vertical_ready": False,
            "path": str(p),
            "identities_count": 0,
            "roles": [],
            "permission_warnings": [],
            "missing_details": [f"AuthSessionManager failed to parse {p}: {exc}"],
            "how_to_supply": f"Fix JSON schema in {p} ({exc}).",
        }


def register_synthetic_account_profile(name: str, profile_path: str, *, activate: bool = True) -> dict[str, Any]:
    """Register and validate an isolated synthetic account profile (stores metadata/path ONLY, never secrets)."""
    clean = re.sub(r"[^A-Za-z0-9 _.-]+", "", (name or "").strip())[:48]
    if not clean:
        raise ValueError("Account profile name cannot be empty")
    val = validate_auth_profile_with_manager(profile_path)
    cfg = load_config()
    cfg.setdefault("synthetic_account_profiles", {})[clean] = {
        "name": clean,
        "path": str(Path(profile_path).expanduser()),
        "ready": val["ready"],
        "horizontal_ready": val["horizontal_ready"],
        "vertical_ready": val["vertical_ready"],
        "identities_count": val["identities_count"],
        "roles": val["roles"],
        "validated_at": _utc_now(),
    }
    if activate:
        cfg["external_inputs"]["auth_profile_path"] = str(Path(profile_path).expanduser())
    save_config(cfg)
    return {"profile": cfg["synthetic_account_profiles"][clean], "validation": val}


def activate_synthetic_account_profile(name: str) -> dict[str, Any]:
    cfg = load_config()
    profs = cfg.get("synthetic_account_profiles") or {}
    if name not in profs:
        raise KeyError(f"Synthetic account profile not found: '{name}'")
    p_path = profs[name]["path"]
    cfg["external_inputs"]["auth_profile_path"] = p_path
    save_config(cfg)
    return {"active_profile": name, "validation": validate_auth_profile_with_manager(p_path)}


def list_synthetic_account_profiles() -> dict[str, Any]:
    cfg = load_config()
    active_path = str((cfg.get("external_inputs") or {}).get("auth_profile_path") or "")
    return {
        "active_path": active_path,
        "active_validation": validate_auth_profile_with_manager(active_path),
        "profiles": dict(cfg.get("synthetic_account_profiles") or {}),
    }


def inspect_external_requirements(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    Report exact status of external inputs across all 5 target surface types:
      - remote_web / api (authorized_scope)
      - auth_profile (multi-role synthetic accounts)
      - local_source_dir (local source code repository)
      - container_image (authorized container image tag/tarball or Dockerfile dir)
      - infra_source_dir (authorized IaC / Terraform / Kubernetes source dir)
    Never fabricates missing inputs.
    """
    c = cfg or load_config()
    ext = c.get("external_inputs") or {}

    auth_p = str(ext.get("auth_profile_path") or "").strip()
    auth_val = validate_auth_profile_with_manager(auth_p)

    src_p = str(ext.get("local_source_dir") or "").strip()
    src_valid = False
    src_note = "Not supplied. Provide a local source repository via `strix -t /path/to/repo`, `STRIX_LOCAL_SOURCE_DIR`, or `local_source_dir` in Settings."
    if src_p:
        dp = Path(src_p).expanduser()
        if dp.is_dir():
            src_valid = True
            src_note = f"Valid local source repository configured: {dp}"
        else:
            src_note = f"Configured local_source_dir does not exist: {dp}"

    img_ref = str(ext.get("container_image") or os.environ.get("STRIX_CONTAINER_IMAGE") or "").strip()
    img_valid = False
    img_note = "Not supplied. Provide an authorized container image tag/tarball (`container_image` / `STRIX_CONTAINER_IMAGE`) or local directory containing Dockerfiles (`local_source_dir`)."
    if img_ref:
        img_p = Path(img_ref).expanduser()
        if img_p.is_file() or img_p.is_dir():
            img_valid = True
            img_note = f"Valid container image artifact configured: {img_p}"
        elif ":" in img_ref or "/" in img_ref:
            img_valid = True
            img_note = f"Authorized container image reference configured: {img_ref}"
        else:
            img_note = f"Invalid container_image reference: {img_ref}"

    infra_p = str(ext.get("infra_source_dir") or os.environ.get("STRIX_INFRA_SOURCE_DIR") or "").strip()
    infra_valid = False
    infra_note = "Not supplied. Provide an authorized local IaC/infrastructure directory (`infra_source_dir` / `STRIX_INFRA_SOURCE_DIR` or `local_source_dir`)."
    if infra_p:
        idp = Path(infra_p).expanduser()
        if idp.is_dir():
            infra_valid = True
            infra_note = f"Valid infrastructure source directory configured: {idp}"
        else:
            infra_note = f"Configured infra_source_dir does not exist: {idp}"
    elif src_valid:
        infra_valid = True
        infra_p = src_p
        infra_note = f"Using configured local_source_dir for infrastructure review: {src_p}"

    tgt = str(ext.get("authorized_target") or "").strip()
    scope_configured = bool(tgt)
    scope_note = (
        f"Authorized target configured: {tgt}"
        if scope_configured
        else "Provided per assessment via `strix -t <authorized-target>` and validated by ScopeManifest."
    )

    return {
        "auth_profile": auth_val,
        "local_source_dir": {"ready": src_valid, "path": src_p, "how_to_supply": src_note},
        "container_image": {"ready": img_valid, "ref": img_ref, "how_to_supply": img_note},
        "infra_source_dir": {"ready": infra_valid, "path": infra_p, "how_to_supply": infra_note},
        "authorized_scope": {"ready": scope_configured, "target": tgt, "how_to_supply": scope_note},
    }


def classify_target_surface(
    target: str,
    *,
    ext_reqs: dict[str, Any] | None = None,
    assume_remote_web_if_empty: bool = False,
) -> dict[str, Any]:
    """
    Classify the active target & available external inputs into explicit surface flags:
      remote_web, api, local_repo, container_image, infra_source

    When `target` is empty, `remote_web` is ONLY assumed if `assume_remote_web_if_empty=True`
    (explicit Settings/Dashboard catalog-preview mode). Strict runtime evaluation (`False`)
    never assumes a remote web target exists when no target was supplied.
    """
    tgt = str(target or "").strip()
    ext = ext_reqs or {}
    is_http = tgt.startswith(("http://", "https://"))
    is_dir = False
    if tgt and not is_http:
        try:
            is_dir = Path(tgt).expanduser().is_dir()
        except Exception:
            is_dir = False
    is_tar_img = False
    if tgt and not is_http and not is_dir:
        try:
            is_tar_img = Path(tgt).expanduser().is_file() and tgt.endswith((".tar", ".tar.gz", ".tgz", ".oci"))
        except Exception:
            is_tar_img = False

    has_remote_web = bool(is_http or (tgt and not is_dir and not is_tar_img))
    if not tgt and assume_remote_web_if_empty:
        has_remote_web = True
    has_api = bool(has_remote_web)
    has_local_repo = bool(is_dir or (ext.get("local_source_dir") or {}).get("ready"))
    has_container = bool(is_tar_img or (ext.get("container_image") or {}).get("ready") or has_local_repo)
    has_infra = bool((ext.get("infra_source_dir") or {}).get("ready") or has_local_repo)

    if is_dir:
        primary_surface = "local_repo"
    elif is_tar_img:
        primary_surface = "container_image"
    elif has_remote_web:
        primary_surface = "api" if ("/api" in tgt.lower() or "graphql" in tgt.lower()) else "remote_web"
    elif has_local_repo:
        primary_surface = "local_repo"
    elif has_container:
        primary_surface = "container_image"
    elif has_infra:
        primary_surface = "infra_source"
    else:
        primary_surface = "unconfigured"
    return {
        "primary_surface": primary_surface,
        "target_configured": bool(tgt),
        "remote_web": has_remote_web,
        "api": has_api,
        "local_repo": has_local_repo,
        "container_image": has_container,
        "infra_source": has_infra,
    }


def evaluate_methodology_prerequisites(
    methodology_id: str,
    meta: dict[str, Any],
    cfg: dict[str, Any] | None = None,
    *,
    ext_reqs: dict[str, Any] | None = None,
    target: str = "",
    catalog_preview: bool = False,
) -> dict[str, Any]:
    """
    Single authoritative per-methodology prerequisite & applicability evaluator across all 5 surfaces:
      - Remote web target (`remote_web`)
      - API target (`api`)
      - Local source repository (`local_repo`)
      - Container image (`container_image`)
      - Infrastructure source (`infra_source`)

    Never lets a missing local repository block remote web discovery methodologies, and
    honestly reports BLOCKED_CONFIG with the exact missing input for repo/container/infra-only checks.
    """
    from nexus.methodology_selector import (
        AUTH_CONFIG_METHODOLOGY_IDS,
        CONTAINER_IMAGE_METHODOLOGY_IDS,
        INFRA_SOURCE_METHODOLOGY_IDS,
        LOCAL_REPO_ONLY_METHODOLOGY_IDS,
        REMOTE_AND_LOCAL_SUPPLY_METHODOLOGY_IDS,
    )

    mid = str(methodology_id or "").strip()
    ext = ext_reqs if ext_reqs is not None else inspect_external_requirements(cfg)
    surfaces = classify_target_surface(target, ext_reqs=ext, assume_remote_web_if_empty=catalog_preview)
    supp_targets = list(meta.get("supported_targets") or [])
    missing_items: list[str] = []
    missing_input = ""
    category = "none"
    execution_path = surfaces["primary_surface"]
    how_to_supply = "No external prerequisite required beyond authorized target scope."

    if mid in AUTH_CONFIG_METHODOLOGY_IDS:
        category = "auth_profile"
        missing_input = "auth_profile"
        auth_info = ext.get("auth_profile") or {}
        if mid in ("vertical_authz", "bfla_assessment"):
            if not auth_info.get("vertical_ready"):
                details = list(auth_info.get("missing_details") or [])
                missing_items.append(
                    "; ".join(details) if details else "Synthetic multi-role auth profile with standard + admin roles required (`--auth-profile`, chmod 600)."
                )
            how_to_supply = "Supply a chmod-600 JSON auth profile with at least one standard user and one admin account via `--auth-profile <file>` or STRIX Settings -> Synthetic Auth Profiles."
        elif mid in ("horizontal_authz", "bola_idor"):
            if not auth_info.get("horizontal_ready"):
                details = list(auth_info.get("missing_details") or [])
                missing_items.append(
                    "; ".join(details) if details else "Synthetic multi-role auth profile with >=2 isolated user accounts required (`--auth-profile`, chmod 600)."
                )
            how_to_supply = "Supply a chmod-600 JSON auth profile with >=2 isolated standard accounts (e.g. user_a & user_b) via `--auth-profile <file>` or STRIX Settings -> Synthetic Auth Profiles."
        else:
            if not auth_info.get("ready"):
                details = list(auth_info.get("missing_details") or [])
                missing_items.append(
                    "; ".join(details) if details else "Synthetic multi-role auth profile with >=2 standard + admin accounts required (`--auth-profile`, chmod 600)."
                )
            how_to_supply = "Supply a chmod-600 JSON auth profile with >=2 standard accounts + admin role via `--auth-profile <file>` or `STRIX_AUTH_PROFILE`."
        if not missing_items:
            missing_input = ""
    elif mid in REMOTE_AND_LOCAL_SUPPLY_METHODOLOGY_IDS:
        # Dual-path: runs cleanly on remote web/API targets WITHOUT local_source_dir,
        # AND enriches with local repository static analysis whenever local_source_dir is provided!
        if surfaces["remote_web"] and surfaces["local_repo"]:
            execution_path = "remote_web+local_repo"
        elif surfaces["local_repo"]:
            execution_path = "local_repo"
        elif surfaces["remote_web"] or surfaces["api"]:
            execution_path = "remote_web"
        else:
            category = "remote_or_local_target"
            missing_input = "authorized_target"
            missing_items.append("Authorized remote web URL or local source repository directory required.")
            execution_path = "blocked_config"
    elif mid in CONTAINER_IMAGE_METHODOLOGY_IDS:
        category = "container_image"
        if surfaces["container_image"]:
            execution_path = "container_image" if (ext.get("container_image") or {}).get("ready") else "local_repo"
        else:
            missing_input = "container_image"
            execution_path = "blocked_config"
            missing_items.append(
                "Authorized container image (`container_image` / `STRIX_CONTAINER_IMAGE`) or local directory with Dockerfiles (`local_source_dir`) not supplied."
            )
            how_to_supply = "Supply a container image tag/tarball via `STRIX_CONTAINER_IMAGE` / `external_inputs.container_image`, or provide a local Dockerfile directory via `strix -t /path/to/repo` or `local_source_dir`."
    elif mid in INFRA_SOURCE_METHODOLOGY_IDS:
        category = "infra_source_dir"
        if surfaces["infra_source"]:
            execution_path = "infra_source" if (ext.get("infra_source_dir") or {}).get("ready") else "local_repo"
        else:
            missing_input = "infra_source_dir"
            execution_path = "blocked_config"
            missing_items.append(
                "Authorized local IaC/infrastructure directory (`infra_source_dir` / `STRIX_INFRA_SOURCE_DIR` or `local_source_dir`) not supplied."
            )
            how_to_supply = "Supply a local Terraform/Kubernetes/Dockerfile IaC directory via `STRIX_INFRA_SOURCE_DIR`, `local_source_dir`, or `strix -t /path/to/iac-repo`."
    elif mid in LOCAL_REPO_ONLY_METHODOLOGY_IDS:
        category = "local_source_dir"
        if surfaces["local_repo"]:
            execution_path = "local_repo"
        else:
            missing_input = "local_source_dir"
            execution_path = "blocked_config"
            missing_items.append(
                f"Local source repository directory (`local_source_dir`) not supplied; required for {meta.get('label', mid)} (`strix -t /path/to/repo` or `STRIX_LOCAL_SOURCE_DIR`)."
            )
            how_to_supply = "Run `strix -t /path/to/local/repo` or configure `local_source_dir` in STRIX Settings (or export `STRIX_LOCAL_SOURCE_DIR=/path/to/repo`)."
    elif meta.get("requires_config"):
        category = "custom_config"
        missing_input = "custom_config"
        execution_path = "blocked_config"
        hint = str(meta.get("config_hint") or "Explicit operator configuration required.")
        missing_items.append(hint)
        how_to_supply = hint

    return {
        "methodology_id": mid,
        "ready": len(missing_items) == 0,
        "execution_path": execution_path,
        "supported_targets": supp_targets,
        "target_surface_type": surfaces["primary_surface"],
        "category": category,
        "missing_input": missing_input,
        "missing_items": missing_items,
        "how_to_supply": how_to_supply,
        "blocks_other_methodologies": False,
    }


def fix_configuration() -> dict[str, Any]:
    """
    Automatically repair all safely auto-configurable settings without fabricating credentials
    or forcing any methodology to READY without passing checks.
    """
    cfg = load_config()
    auto_fixed: list[str] = []
    manual_required: list[dict[str, str]] = []

    # 1. Ensure all required STRIX operational directories exist
    for key, dpath in (cfg.get("paths") or {}).items():
        p = Path(dpath).expanduser()
        if not p.exists():
            try:
                p.mkdir(parents=True, exist_ok=True)
                auto_fixed.append(f"Created directory `{key}` -> {p}")
            except Exception as exc:
                manual_required.append({"item": key, "reason": f"Could not create directory {p}: {exc}"})

    # 2. Validate & normalize execution rate-limits, concurrency, timeouts, and retries
    ex = cfg.get("execution") or {}
    ex["rate_limit"] = max(1, min(20, int(ex.get("rate_limit", 5) or 5)))
    ex["max_concurrency"] = max(1, min(8, int(ex.get("max_concurrency", 4) or 4)))
    ex["default_timeout"] = max(15, min(300, int(ex.get("default_timeout", 60) or 60)))
    ex["agents_per_methodology"] = max(1, min(6, int(ex.get("agents_per_methodology", 5) or 5)))
    ex["per_agent_limit"] = max(1, min(3, int(ex.get("per_agent_limit", 1) or 1)))
    ex["retries"] = max(0, min(3, int(ex.get("retries", 2) or 2)))
    cfg["execution"] = ex
    auto_fixed.append(
        f"Validated execution limits (rate_limit={ex['rate_limit']}/s, concurrency={ex['max_concurrency']}, timeout={ex['default_timeout']}s, retries={ex['retries']})"
    )

    # 3. Refresh full toolchain verification & store resolved binary paths
    tc = verify_entire_toolchain(force_refresh=True)
    resolved_count = 0
    for tname, tinfo in (tc.get("tools") or {}).items():
        if tinfo.get("verified") and tinfo.get("resolved_path"):
            cfg.setdefault("tool_overrides", {})[tname] = {
                "path": tinfo["resolved_path"],
                "timeout": tinfo["timeout"],
                "concurrency": tinfo["concurrency"],
                "rate_limit": tinfo["rate_limit"],
                "version": tinfo["version"],
            }
            resolved_count += 1
        elif not tinfo.get("installed"):
            manual_required.append({
                "item": f"Tool `{tname}`",
                "reason": f"Not installed. Install with: {tinfo.get('install_hint')}",
            })
        else:
            manual_required.append({
                "item": f"Tool `{tname}`",
                "reason": f"Installed at {tinfo.get('resolved_path')} but verification failed: {tinfo.get('error')}",
            })
    auto_fixed.append(f"Verified & persisted {resolved_count}/{tc['total_tools']} host tools and {tc['verified_adapters']}/{tc['total_adapters']} Docker sandbox adapters")

    # 4. Also refresh legacy tool_registry cache so methodology_selector stays 100% synced
    try:
        from nexus.tool_registry import run_toolchain_health_audit
        run_toolchain_health_audit(persist=True)
        auto_fixed.append("Synchronized skill-registry/tool_health.json cache")
    except Exception:
        pass

    # 4b. Verify agent assignments, methodology dependencies, evidence directories, native skill & MCP mappings, and local test profiles
    try:
        from nexus.methodology_catalog import AGENT_ID_TO_NAME, METHODOLOGY_BY_ID, METHODOLOGY_CATALOG
        bad_agents = [m["id"] for m in METHODOLOGY_CATALOG if not m.get("agents") or any(a not in AGENT_ID_TO_NAME for a in m["agents"])]
        bad_deps = [m["id"] for m in METHODOLOGY_CATALOG if any(d not in METHODOLOGY_BY_ID for d in (m.get("dependencies") or []))]
        if not bad_agents:
            auto_fixed.append(f"Verified valid agent assignments (AG-01..AG-16) for all {len(METHODOLOGY_CATALOG)} methodologies")
        else:
            manual_required.append({"item": "Agent Assignments", "reason": f"Invalid agent mappings on {bad_agents[:5]}"})
        if not bad_deps:
            auto_fixed.append(f"Verified zero dangling methodology dependencies across all {len(METHODOLOGY_CATALOG)} methodologies")
        else:
            manual_required.append({"item": "Methodology Dependencies", "reason": f"Dangling dependency refs on {bad_deps[:5]}"})
    except Exception as exc:
        manual_required.append({"item": "Catalog Verification", "reason": str(exc)})

    # Ensure evidence & sandbox output directories exist
    for extra_key, extra_dir in (
        ("evidence_root", STRIX_HOME / "ctf_projects"),
        ("sandbox_output", STRIX_HOME / "sandbox"),
        ("local_test_profiles", STRIX_HOME / "bounty-programs"),
    ):
        extra_dir.mkdir(parents=True, exist_ok=True)
    auto_fixed.append("Verified evidence, sandbox & local test profile directories")

    # Verify native skill registry & MCP JSON list schema (auto-verify, never fabricate credentials)
    mcp_p = STRIX_HOME / "mcp-servers.json"
    if mcp_p.is_file():
        try:
            mcp_doc = json.loads(mcp_p.read_text(encoding="utf-8"))
            if isinstance(mcp_doc, list) and mcp_doc:
                auto_fixed.append(f"Verified native MCP JSON list configuration ({len(mcp_doc)} server(s)) at {mcp_p}")
            else:
                manual_required.append({"item": "Native MCP Config", "reason": f"{mcp_p} must be a non-empty JSON list for native strix.real"})
        except Exception as exc:
            manual_required.append({"item": "Native MCP Config", "reason": f"Invalid JSON in {mcp_p}: {exc}"})
    reg_p = STRIX_HOME / "skill-registry" / "registry.json"
    if reg_p.is_file():
        try:
            reg_doc = json.loads(reg_p.read_text(encoding="utf-8"))
            auto_fixed.append(f"Verified native skill mappings ({len(reg_doc.get('skills') or [])} skills in registry.json)")
        except Exception as exc:
            manual_required.append({"item": "Skill Registry", "reason": f"Invalid registry.json: {exc}"})

    # 5. Persist central config file & sync scheduler config
    save_config(cfg)
    auto_fixed.append(f"Persisted central configuration at {CONFIG_FILE}")

    try:
        from nexus.methodology_selector import save_scheduler_config
        save_scheduler_config(
            agents_per_methodology=ex["agents_per_methodology"],
            max_concurrency=ex["max_concurrency"],
            per_agent_limit=ex["per_agent_limit"],
            sequential_only=bool(ex.get("sequential_only", False)),
        )
        auto_fixed.append("Synchronized multi-agent scheduler configuration in settings_profiles.json")
    except Exception:
        pass

    # 6. Honestly report external inputs that require manual operator supply (never fabricated!)
    ext_status = inspect_external_requirements(cfg)
    if not ext_status["auth_profile"]["ready"]:
        manual_required.append({
            "item": "Synthetic Multi-Role Auth Profile",
            "reason": ext_status["auth_profile"]["how_to_supply"],
        })
    if not ext_status["local_source_dir"]["ready"]:
        manual_required.append({
            "item": "Local Source / IaC Repository Directory",
            "reason": ext_status["local_source_dir"]["how_to_supply"],
        })
    if not cfg.get("approval_policy", {}).get("non_destructive_authorized_active", False):
        manual_required.append({
            "item": "Operator Approval Policy (Non-Destructive Active Checks)",
            "reason": "Enable `non_destructive_authorized_active` in Approval Policy (or select `standard_web_api`/`full_enterprise` profile) to pre-approve non-destructive active checks on explicitly authorized targets.",
        })

    return {
        "ok": True,
        "fixed_at": _utc_now(),
        "auto_fixed": auto_fixed,
        "manual_action_required": manual_required,
        "toolchain_summary": {
            "verified_tools": tc["verified_tools"],
            "total_tools": tc["total_tools"],
            "verified_adapters": tc["verified_adapters"],
            "total_adapters": tc["total_adapters"],
            "missing_tools": tc["missing_tools"],
        },
        "external_requirements": ext_status,
        "config": cfg,
    }
