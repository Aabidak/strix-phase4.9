#!/usr/bin/env python3
"""
12-Phase Enterprise VAPT Master Workflow Specification (P01 -> P12).

Every phase captures:
- What it accomplishes & why it is necessary
- When executed & required inputs
- Verified installed tools, rationale, configuration, and exact command templates
- Expected outputs, interpretation rules, handoff artifacts, exit gates, and manual approval rules
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class PhaseSpec:
    phase_id: str
    name: str
    accomplishes: str
    why_necessary: str
    when_executed: str
    required_inputs: list[str]
    tools: list[str]
    tool_rationale: str
    tool_config: str
    verified_commands: list[str]
    expected_outputs: list[str]
    interpretation: str
    handoff_to_next: list[str]
    exit_conditions: list[str]
    manual_approval_required: bool
    approval_note: str
    strix_skills: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


PHASES: list[PhaseSpec] = [
    PhaseSpec(
        phase_id="P01",
        name="Target Intelligence & Scope Definition",
        accomplishes="Validates written authorization, defines primary domain, authorized subdomains, approved IP/CIDR ranges, exclusions, environment class, rate/concurrency caps, and third-party boundaries into scope_manifest.json.",
        why_necessary="Prevents unauthorized out-of-scope testing, protects third-party SaaS/CDN dependencies, and establishes an auditable compliance record before any network packet is sent.",
        when_executed="First mandatory gate of every engagement before any reconnaissance or scanning.",
        required_inputs=["Primary domain or URL", "Written authorization reference", "Authorized subdomains/IPs", "Exclusion list", "Rate limit & testing window"],
        tools=["strix-enterprise (Scope Engine)", "dig", "whois"],
        tool_rationale="Scope Engine enforces deterministic allowlist/exclusion checks; dig and whois confirm DNS ownership and hosting boundaries passively.",
        tool_config="allow_third_party=False; max_requests_per_sec<=5; max_concurrency<=3; explicit authorization_confirmed=True required.",
        verified_commands=[
            "dig +short NS <primary_domain>",
            "dig +short A <primary_domain>",
            "whois <primary_domain>",
        ],
        expected_outputs=["scope_manifest.json", "phases/p01_scope.json", "Authorization & Scope sheet populated"],
        interpretation="Confirm DNS ownership aligns with client authorization; tag any CDN/SaaS CNAME targets as excluded third-party infrastructure.",
        handoff_to_next=["scope_manifest.json", "approved_hosts", "excluded_assets"],
        exit_conditions=["Written authorization confirmed", "Scope manifest saved", "No emergency stop active"],
        manual_approval_required=True,
        approval_note="Operator must confirm explicit written authorization and scope boundaries before proceeding to Phase 02.",
        strix_skills=["vapt/enterprise_fp_elimination_and_4tier_triage"],
    ),
    PhaseSpec(
        phase_id="P02",
        name="Advanced Reconnaissance (Passive & Active)",
        accomplishes="Separates passive intelligence (WHOIS, DNS records, CT logs, historical URLs, public API docs) from bounded active verification (DNS resolution, HTTP probing, service discovery, TLS SANs, virtual-host checks) with source attribution per asset.",
        why_necessary="Builds a verified, source-attributed inventory of live in-scope infrastructure while filtering stale DNS records and out-of-scope third-party hosts.",
        when_executed="Immediately after Phase 01 scope approval.",
        required_inputs=["scope_manifest.json"],
        tools=["strix-recon-pipeline", "subfinder", "amass", "assetfinder", "findomain", "dnsx", "dnsrecon", "cdncheck", "httpx", "tlsx", "naabu", "nmap", "gau", "waybackurls"],
        tool_rationale="strix-recon-pipeline parallelizes passive/active discovery and computes SPA Soft-200 Canary baselines automatically; dnsx/httpx/tlsx verify live reachability and certificates accurately.",
        tool_config="Passive first (zero target packets) -> filter via ScopeManifest -> bounded active probes respecting max_concurrency & timeouts.",
        verified_commands=[
            "strix-recon-pipeline <seed_url> /workspace/recon",
            "subfinder -d <primary_domain> -silent -all",
            "dnsx -silent -a -cname -resp -l /workspace/recon/01_subdomains.txt",
            "httpx -silent -sc -title -td -server -cl -ct -json -l /workspace/recon/01_subdomains.txt",
            "tlsx -silent -san -cn -tls-version -cipher -expired -json -l /workspace/recon/01_subdomains.txt",
            "naabu -silent -top-ports 100 -rate 50 -l /workspace/recon/in_scope_ips.txt",
        ],
        expected_outputs=["phases/p02_recon.json", "DNS/Subdomain/IP/Port inventories", "04_canary_baselines.json"],
        interpretation="Retain only hosts passing is_in_scope(); attribute every asset to its discovery source; flag SPA Soft-200 catch-all hosts immediately.",
        handoff_to_next=["in_scope_subdomains", "live_urls", "dns_records", "ip_inventory", "port_inventory", "canary_baselines"],
        exit_conditions=["Passive & active recon datasets saved", "All discovered third-party hosts excluded", "Canary baselines recorded"],
        manual_approval_required=False,
        approval_note="Active port scanning beyond standard web ports requires scope approval in Phase 01.",
        strix_skills=["bugbounty/dynamic_tool_chaining_and_artifact_pipeline"],
    ),
    PhaseSpec(
        phase_id="P03",
        name="Attack Surface Discovery & Asset Classification",
        accomplishes="Classifies every live in-scope asset by role (website, login portal, admin panel, REST/GraphQL API, dev/staging/QA environment, upload service, auth/SSO gateway, static CDN) and maps cross-asset relationships.",
        why_necessary="Directs high-value testing effort toward privileged, stateful, and non-production surfaces rather than static marketing pages.",
        when_executed="After Phase 02 live host verification completes.",
        required_inputs=["phases/p02_recon.json"],
        tools=["strix-js-intel", "httpx", "katana", "whatweb"],
        tool_rationale="Combines live response metadata, crawled links, and JS bundle analysis to classify application boundaries and non-production staging surfaces.",
        tool_config="Strictly scoped to verified in-scope live_urls; depth=2 crawl cap; automatic public-key filtering.",
        verified_commands=[
            "strix-js-intel /workspace/recon <seed_url>",
            "katana -silent -d 2 -jc -kf all -c 10 -u <seed_url>",
        ],
        expected_outputs=["phases/p03_attack_surface.json", "Attack Surface Map & Web App Inventory"],
        interpretation="Highlight staging/QA hosts, admin consoles, API gateways, exposed .js.map sourcemaps, and shared cookie/CORS trust boundaries.",
        handoff_to_next=["classified_assets", "asset_relationships", "exposed_sourcemaps", "js_intelligence"],
        exit_conditions=["Every live in-scope host classified", "Staging/API/Auth surfaces tagged"],
        manual_approval_required=False,
        approval_note="No intrusive actions performed in Phase 03.",
        strix_skills=["bugbounty/dynamic_tool_chaining_and_artifact_pipeline", "threatmodel/apex_multi_framework_threat_model"],
    ),
    PhaseSpec(
        phase_id="P04",
        name="Deep Web Application & Endpoint Mapping",
        accomplishes="Maps routes, HTTP methods, query/body parameters, cookies, headers, HTML forms, JS API calls, authentication boundaries, user roles, and file handlers into an endpoint-by-endpoint testing matrix.",
        why_necessary="Enables targeted, relevant security testing per endpoint instead of indiscriminate noisy scanning.",
        when_executed="After Phase 03 attack surface classification.",
        required_inputs=["phases/p03_attack_surface.json", "js_intelligence"],
        tools=["katana", "arjun", "strix-api-audit", "strix-js-intel", "caido-cli", "headless browser"],
        tool_rationale="Extracts real frontend/API routes, OpenAPI/Swagger definitions, forms, and parameters while mapping each endpoint to applicable OWASP test categories.",
        tool_config="Non-destructive GET/OPTIONS discovery + schema parsing; redact all captured cookies/tokens.",
        verified_commands=[
            "strix-api-audit --spec <openapi_url_or_file> --out /workspace/recon",
            "arjun -u <api_endpoint> -t 5 -oJ /workspace/recon/arjun_params.json",
        ],
        expected_outputs=["phases/p04_endpoints.json", "Endpoint Inventory & API Inventory", "Per-endpoint OWASP relevance matrix"],
        interpretation="Tag every endpoint with auth requirement, input vectors, role sensitivity, and relevant test classes (Auth/AuthZ/Injection/Client/API).",
        handoff_to_next=["endpoint_matrix", "api_inventory", "forms_and_params", "auth_boundaries"],
        exit_conditions=["Endpoint matrix populated with real observed routes", "Each route mapped to relevant test classes"],
        manual_approval_required=False,
        approval_note="Read-only mapping only.",
        strix_skills=["vapt/owasp_api_top10_vapt", "vapt/spa_js_bundle_and_secrets_audit"],
    ),
    PhaseSpec(
        phase_id="P05",
        name="Technology, TLS & Infrastructure Posture Intelligence",
        accomplishes="Fingerprints confirmed vs inferred frameworks, servers, proxies, CDNs, auth stacks, TLS versions/ciphers, security headers (HSTS/CSP/XFO/XCTO/Referrer-Policy), cookies, CORS posture, and SSH/service posture.",
        why_necessary="Separates confirmed technologies from inferred guesses and collects verified configuration posture without filing unverified version-only CVE alerts.",
        when_executed="In parallel with or right after Phase 04 mapping.",
        required_inputs=["phases/p02_recon.json", "phases/p03_attack_surface.json"],
        tools=["strix-posture-audit", "tlsx", "testssl", "sslscan", "whatweb", "wafw00f", "ssh-audit", "trivy", "syft", "grype"],
        tool_rationale="strix-posture-audit evaluates headers, CSP, cookies, and CORS consistently across all live hosts; tlsx/testssl/ssh-audit inspect cryptographic posture defensively.",
        tool_config="Never declare CVEs solely from banner versions; mark technology confidence explicitly as Confirmed vs Inferred.",
        verified_commands=[
            "strix-posture-audit /workspace/recon",
            "testssl --quiet --severity MEDIUM <host>:443",
            "wafw00f <seed_url>",
            "ssh-audit <approved_ssh_host>",
        ],
        expected_outputs=["phases/p05_tech_infra.json", "Technology Fingerprinting, Infrastructure & TLS sheets"],
        interpretation="Distinguish confirmed stack signals from inferred heuristics; flag high-signal CORS+credentials, weak TLS (<1.2), and missing session cookie flags.",
        handoff_to_next=["confirmed_tech_stack", "header_posture", "tls_posture", "waf_presence"],
        exit_conditions=["All live hosts posture-audited", "Confirmed vs Inferred tech separated"],
        manual_approval_required=False,
        approval_note="Passive/safe posture inspection only.",
        strix_skills=["vapt/cors_csp_security_headers_audit", "vapt/owasp_asvs_v5_verification"],
    ),
    PhaseSpec(
        phase_id="P06",
        name="Controlled OWASP VAPT Execution (Strix Multi-Agent Core)",
        accomplishes="Executes Strix's autonomous multi-agent assessment across applicable OWASP domains: Authentication, Authorization (IDOR/BOLA/BFLA), Injection, Client-Side, Server-Side, API/GraphQL, and Infrastructure using safe, non-destructive verification.",
        why_necessary="Verifies real server-side security controls using Strix's adaptive reasoning, specialist subagents, and sandbox tooling strictly within authorized scope.",
        when_executed="After Phase 07 Intelligent Testing Strategy selects exact applicable workflows and operator approves active verification.",
        required_inputs=["scope_manifest.json", "phases/p04_endpoints.json", "phases/p05_tech_infra.json", "phases/p07_strategy.json"],
        tools=["strix (existing CLI)", "strix-posture-audit --diff", "strix-api-audit", "nuclei", "dalfox", "sqlmap", "jwt_tool", "caido-cli", "headless browser"],
        tool_rationale="Leverages the existing Strix installation with --workspace-file scope_manifest.json, --instruction-file, and dynamically selected specialist skills.",
        tool_config="Safe non-destructive checks first; controlled test accounts only; conservative rate limits; human approval gate before intrusive checks.",
        verified_commands=[
            "strix -n -t <seed_url> -m deep --workspace-file <project_dir>/scope_manifest.json:scope_manifest.json --instruction-file <project_dir>/workspace_inject/p06_strix_instruction.txt",
        ],
        expected_outputs=["strix_runs/<run_name>/vulnerabilities.json", "strix_runs/<run_name>/run.json", "phases/p06_raw_findings.json"],
        interpretation="Ingest all raw findings, notes, coverage, and threat models directly from Strix's real run artifacts into Phase 08 validation.",
        handoff_to_next=["raw_findings", "strix_run_dir", "strix_notes", "strix_coverage"],
        exit_conditions=["Approved Strix assessment completed or checkpointed cleanly", "All raw outputs archived"],
        manual_approval_required=True,
        approval_note="Requires explicit human approval before launching active OWASP verification against target.",
        strix_skills=[
            "vapt/enterprise_fp_elimination_and_4tier_triage",
            "vapt/purple_team_red_blue_zero_gap",
            "bugbounty/dynamic_tool_chaining_and_artifact_pipeline",
            "bugbounty/high_impact_vuln_hunting_checklist",
            "vapt/owasp_asvs_v5_verification",
        ],
    ),
    PhaseSpec(
        phase_id="P07",
        name="Intelligent Testing Strategy & Adaptive Decision Engine",
        accomplishes="Analyzes Phase 02–05 discoveries to activate ONLY relevant OWASP/API/Auth/Upload/GraphQL/Infra workflows per endpoint, eliminates duplicate scanning, and generates the tailored Phase 06 Strix instruction plan.",
        why_necessary="Transforms a linear scan into an adaptive, context-aware assessment that focuses depth on discovered features and records inaccessible surfaces honestly.",
        when_executed="Immediately after Phases 03–05 and BEFORE Phase 06 active testing (and revisited during Phase 11 reassessment).",
        required_inputs=["phases/p03_attack_surface.json", "phases/p04_endpoints.json", "phases/p05_tech_infra.json"],
        tools=["strix-enterprise Decision Engine (decision_engine.py)", "skill_selector.py"],
        tool_rationale="Deterministically maps discovered features (login, multi-role, API, GraphQL, upload, staging, TLS/header gaps) to prioritized test modules and Strix skills.",
        tool_config="Rule-driven activation; logs explicit skip rationale for inapplicable modules; never invents results for unreachable endpoints.",
        verified_commands=[
            "strix-enterprise run <project_id> --phase P07",
        ],
        expected_outputs=["phases/p07_strategy.json", "workspace_inject/p06_strix_instruction.txt", "OWASP Testing Matrix populated"],
        interpretation="Review prioritized workstreams and skill selections; verify zero redundant tool invocations are scheduled.",
        handoff_to_next=["activated_workflows", "skipped_workflows", "tailored_strix_instruction"],
        exit_conditions=["Adaptive strategy generated from real Phase 02-05 evidence", "Instruction file compiled"],
        manual_approval_required=False,
        approval_note="Strategy review is presented to the operator at the Phase 06 approval checkpoint.",
        strix_skills=["vapt/purple_team_red_blue_zero_gap"],
    ),
    PhaseSpec(
        phase_id="P08",
        name="8-Step Vulnerability Validation & False-Positive Elimination",
        accomplishes="Runs every candidate finding through an 8-stage pipeline (Discovery -> Triage -> Technical Investigation -> Safe Validation -> Evidence Collection -> Confidence Assessment -> False-Positive Elimination -> Final Classification: Confirmed / Likely / Unverified / False Positive / Not Applicable).",
        why_necessary="Eliminates SPA Soft-200 catch-alls, version-only guesses, public client-key noise, and unverified scanner alerts so stakeholders receive only trustworthy findings.",
        when_executed="Immediately after Phase 06 raw finding collection.",
        required_inputs=["phases/p06_raw_findings.json", "canary_baselines"],
        tools=["strix-enterprise Validation Engine (decision_engine.py)", "strix-posture-audit --diff", "FindingVerifier-Agent"],
        tool_rationale="Applies deterministic Canary differential checks, counterevidence verification, and strict evidence requirements before marking any finding Confirmed.",
        tool_config="Zero hedging on Confirmed items; SPA HTML 200 catch-alls auto-demoted/rejected; intrusive validation gated by human approval.",
        verified_commands=[
            "strix-posture-audit --diff <candidate_url>",
            "strix-enterprise run <project_id> --phase P08",
        ],
        expected_outputs=["phases/p08_validated_findings.json", "Vulnerability Register, Finding Validation & False Positive Register sheets"],
        interpretation="Only Confirmed findings enter the primary vulnerability register; Likely/Unverified/False Positive items are isolated transparently.",
        handoff_to_next=["confirmed_findings", "likely_findings", "unverified_findings", "false_positives"],
        exit_conditions=["100% of candidate findings processed through all 8 validation stages"],
        manual_approval_required=False,
        approval_note="Any intrusive follow-up validation requires explicit operator approval.",
        strix_skills=["vapt/enterprise_fp_elimination_and_4tier_triage"],
    ),
    PhaseSpec(
        phase_id="P09",
        name="Enterprise Risk Analysis (CVSS v3.1 & Business Impact)",
        accomplishes="Computes technical severity (CVSS v3.1 score/vector, CWE, OWASP Web/API/ASVS, exploitability, AC, PR) AND distinguishes business risk (asset criticality, exposure level, confidence, compliance impact: SOC 2 / ISO 27001 / PCI-DSS v4.0) to build a P0–P3 remediation roadmap.",
        why_necessary="Technical severity alone does not reflect business priority; executive stakeholders require business-contextualized risk and SLA timelines.",
        when_executed="After Phase 08 final finding classification.",
        required_inputs=["phases/p08_validated_findings.json", "scope_manifest.json"],
        tools=["strix-enterprise Risk Engine (decision_engine.py)"],
        tool_rationale="Ensures consistent CVSS v3.1 calibration, compliance mapping, and deterministic separation of technical severity vs business risk.",
        tool_config="Weights production vs staging exposure and external vs authenticated reachability into Business Risk Rating.",
        verified_commands=["strix-enterprise run <project_id> --phase P09"],
        expected_outputs=["phases/p09_risk_analysis.json", "CVSS Risk Assessment, Business Risk Register & Remediation Tracker sheets"],
        interpretation="Prioritize P0 (24-72h) items combining High/Critical technical severity with internet-exposed production business impact.",
        handoff_to_next=["risk_scored_findings", "business_risk_register", "remediation_roadmap"],
        exit_conditions=["Every Confirmed & Likely finding has CVSS, CWE, OWASP, Business Risk, and SLA priority"],
        manual_approval_required=False,
        approval_note="Analytical phase.",
        strix_skills=["vapt/vapt_executive_report_and_cvss"],
    ),
    PhaseSpec(
        phase_id="P10",
        name="Centralized Evidence Collection & Redaction",
        accomplishes="Archives sanitized request/response transcripts, logs, reproduction steps, timestamps, tool attribution, and SHA-256 integrity hashes in a centralized repository while automatically redacting credentials, JWTs, cookies, API keys, and PII.",
        why_necessary="Provides tamper-evident, reproducible proof for engineering teams and external auditors without leaking sensitive secrets in deliverables.",
        when_executed="Continuously during testing and consolidated formally after Phase 09.",
        required_inputs=["phases/p08_validated_findings.json", "phases/p09_risk_analysis.json"],
        tools=["strix-enterprise Evidence Repository (evidence.py)"],
        tool_rationale="Guarantees consistent redaction regexes, SHA-256 artifact hashing, and cross-linked file paths for Excel hyperlinks and report appendices.",
        tool_config="Mandatory redact_sensitive() pass on every artifact before persisting.",
        verified_commands=["strix-enterprise run <project_id> --phase P10"],
        expected_outputs=["evidence/<finding_id>_evidence.md", "phases/p10_evidence_index.json", "Evidence Management sheet populated"],
        interpretation="Verify every Confirmed finding references at least one redacted, hashed evidence artifact.",
        handoff_to_next=["evidence_index", "redacted_artifacts"],
        exit_conditions=["All Confirmed findings linked to redacted evidence files with SHA-256 hashes"],
        manual_approval_required=False,
        approval_note="Read/archive phase.",
        strix_skills=["vapt/vapt_executive_report_and_cvss"],
    ),
    PhaseSpec(
        phase_id="P11",
        name="Bounded Adaptive Reassessment & Dependency Graph",
        accomplishes="Evaluates confirmed findings for secondary authorized attack-surface implications (auth -> session, authz -> other roles, API -> sibling routes, info disclosure -> significance review), builds a finding dependency graph, and caps reassessment depth to prevent unbounded exploration.",
        why_necessary="Mirrors how senior penetration testers connect related weaknesses safely without allowing runaway autonomous scope creep.",
        when_executed="After Phase 10 evidence consolidation, prior to final report generation.",
        required_inputs=["phases/p08_validated_findings.json", "phases/p04_endpoints.json", "scope_manifest.json"],
        tools=["strix-enterprise Reassessment Engine (decision_engine.py)", "strix-gap-audit"],
        tool_rationale="Constructs an auditable dependency graph bounded to max_reassessment_rounds=1 and strictly filtered by ScopeManifest.",
        tool_config="max_reassessment_rounds=1; max_followups=10; every follow-up verified against is_in_scope(); intrusive follow-ups require human approval.",
        verified_commands=["strix-gap-audit /workspace/recon", "strix-enterprise run <project_id> --phase P11"],
        expected_outputs=["phases/p11_reassessment.json", "finding_dependencies table populated", "Zero-gap verification status"],
        interpretation="Confirm whether any high-leverage follow-up checks remain approved and in-scope before closing the assessment.",
        handoff_to_next=["dependency_graph", "gap_audit_status", "retest_baseline"],
        exit_conditions=["Dependency graph persisted", "Bounded reassessment limit respected", "Zero-gap check logged"],
        manual_approval_required=False,
        approval_note="Any additional intrusive reassessment wave requires explicit operator approval.",
        strix_skills=["vapt/purple_team_red_blue_zero_gap"],
    ),
    PhaseSpec(
        phase_id="P12",
        name="Enterprise Workbook & Multi-Format Final Report Generation",
        accomplishes="Generates the 35-sheet STRIX_ENTERPRISE_VAPT_MASTER.xlsx workbook (formulas, dropdowns, conditional formatting, charts, hyperlinks) and all 12 formal deliverables in Markdown, HTML, PDF (WeasyPrint), CSV, and JSON, mirrored to ~/Desktop/Strix-Reports/.",
        why_necessary="Delivers board-ready executive summaries, engineering remediation guides, auditor-ready compliance matrices, and machine-readable artifacts from a single source of truth.",
        when_executed="Final phase after Phase 11 reassessment closure (and regenerable anytime via `strix-enterprise report` / `workbook`).",
        required_inputs=["All Phase 01–11 JSON datasets & SQLite audit records"],
        tools=["workbook_builder.py (openpyxl)", "report_generator.py (WeasyPrint/Jinja/CSV/JSON)"],
        tool_rationale="Populates every deliverable directly from persisted assessment data with zero fabricated records and CWE-1236 Excel formula protection.",
        tool_config="Atomic writes; zero fabricated findings; all 12 deliverables exported in MD/HTML/PDF/CSV/JSON + 35-sheet Master Workbook.",
        verified_commands=[
            "strix-enterprise workbook <project_id>",
            "strix-enterprise report <project_id>",
        ],
        expected_outputs=[
            "STRIX_ENTERPRISE_VAPT_MASTER.xlsx (35 sheets)",
            "reports/01..12 deliverables in .md, .html, .pdf, .csv, .json",
            "Desktop mirror under ~/Desktop/Strix-Reports/",
        ],
        interpretation="Verify all 35 sheets, executive charts, PDF rendering, and zero sensitive data leakage before client delivery.",
        handoff_to_next=["Final delivered assessment archive"],
        exit_conditions=["35-sheet workbook valid", "All 12 deliverables generated in MD/HTML/PDF/CSV/JSON", "Project marked completed"],
        manual_approval_required=False,
        approval_note="Deliverables should undergo final human QA review before external distribution.",
        strix_skills=["vapt/vapt_executive_report_and_cvss"],
    ),
]

PHASE_MAP: dict[str, PhaseSpec] = {p.phase_id: p for p in PHASES}
PHASE_ORDER: list[str] = [p.phase_id for p in PHASES]
