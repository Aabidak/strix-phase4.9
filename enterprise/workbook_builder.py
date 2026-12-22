#!/usr/bin/env python3
"""
Master 35-Sheet Enterprise Excel Workbook Generator (STRIX_ENTERPRISE_VAPT_MASTER.xlsx).

Builds ALL 35 required enterprise worksheets with:
- Complete 10-field Sheet Guidance Header Block on EVERY sheet
  (Purpose, When to Use, How to Use, Phase Association, Required Information,
   Field Definitions, Data Sources, Relevant Tools, Expected Outputs, Manual Verification)
- Professional styling, frozen panes, auto-filters, calibrated column widths
- Excel DataValidation dropdowns & Conditional Formatting severity/status color coding
- Live cross-sheet Excel formulas (COUNTIF, COUNTA, completion %)
- Embedded openpyxl BarChart & PieChart on Executive Dashboard
- Clickable Evidence file hyperlinks
- CWE-1236 Excel formula-injection neutralization
- 100% real assessment data from SQLite + phase datasets (ZERO fabricated records)
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.chart import BarChart, PieChart, Reference
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from .phases import PHASES
from .safety import redact_sensitive
from .state import AssessmentStateStore

# Exact 35 sheets with all 10 required governance metadata fields
SHEET_SPECS: list[dict[str, Any]] = [
    {
        "name": "Executive Dashboard",
        "phase": "P01–P12 (All Phases)",
        "purpose": "Single-pane CISO and leadership dashboard summarizing posture grade, phase progress, asset scale, and validated risk.",
        "when": "Review continuously during assessment and present at executive readout.",
        "how": "All KPIs auto-calculate via live cross-sheet Excel formulas and charts; do not overwrite formula cells.",
        "required": "Completed Phase 01–12 datasets across downstream register sheets.",
        "fields": "KPI Metric, Live Formula Value, Notes; Severity Distribution; Classification Breakdown; Embedded Charts.",
        "sources": "Cross-sheet references to Phase Execution Tracker, Inventories, Vulnerability Register, Evidence & FP Register.",
        "tools": "strix-enterprise workbook_builder (openpyxl)",
        "outputs": "Board-ready KPI scorecard, BarChart (Severity), PieChart (Classification).",
        "manual": "Executive sponsor and Lead Assessor validate overall risk narrative before client distribution.",
    },
    {
        "name": "Engagement Overview",
        "phase": "P01",
        "purpose": "Documents engagement metadata, project/target IDs, environment, workflow mode, and assessment governance.",
        "when": "Populated at assessment creation (Phase 01) and updated on phase completion.",
        "how": "Use as the formal cover record linking Strix executions to client change tickets.",
        "required": "Project ID, Target ID, Primary Domain, Seed URL, Environment, Authorization Ref.",
        "fields": "Attribute, Recorded Value, Audit Reference.",
        "sources": "SQLite projects table & scope_manifest.json.",
        "tools": "strix-enterprise CLI",
        "outputs": "Auditable engagement header record.",
        "manual": "Verify project owner, authorization ID, and contact escalation details.",
    },
    {
        "name": "Authorization & Scope",
        "phase": "P01",
        "purpose": "Captures explicit written authorization, approved domains/IPs, exclusion list, rate caps, testing window, and approvals.",
        "when": "Mandatory gate prior to Phase 02 reconnaissance and Phase 06 active verification.",
        "how": "Confirm every tested host matches allowed assets and zero third-party or excluded assets appear in scope.",
        "required": "Written authorization confirmation, allowed subdomains/CIDRs, exclusions, operational guardrails.",
        "fields": "Category, Scope Entry, Status / Policy, Justification / Approver, Timestamp.",
        "sources": "scope_manifest.json & SQLite approvals table.",
        "tools": "strix-enterprise safety.py",
        "outputs": "Signed scope boundary & human approval history.",
        "manual": "Mandatory written authorization sign-off and intrusive-phase approval verification.",
    },
    {
        "name": "Assessment Methodology",
        "phase": "P01–P12",
        "purpose": "Master reference of all 12 interconnected phases detailing tools, commands, interpretation, handoffs, and approval gates.",
        "when": "Reference before kickoff and include in technical report methodology appendix.",
        "how": "Follow phase gates in order; consult Verified Commands and Exit Conditions per phase.",
        "required": "12-phase architecture specification (phases.py).",
        "fields": "Phase ID, Name, Accomplishes, Why Necessary, When, Inputs, Tools, Config, Commands, Outputs, Handoff, Exit Gates, Manual Approval.",
        "sources": "phases.py specification.",
        "tools": "Strix + 91 verified sandbox tools",
        "outputs": "Complete auditable 12-phase VAPT blueprint.",
        "manual": "Confirm any engagement-specific deviations are approved in writing.",
    },
    {
        "name": "Phase Execution Tracker",
        "phase": "P01–P12",
        "purpose": "Tracks execution state, Execution IDs, timestamps, approval status, and completion progress across all 12 phases.",
        "when": "Updated automatically after every phase start, pause, resume, or completion.",
        "how": "Filter by Status to spot pending/blocked phases; progress percentage auto-calculates on Executive Dashboard.",
        "required": "SQLite phase_executions records.",
        "fields": "Phase ID, Phase Name, Execution ID, Status, Approval Required, Approved, Started (UTC), Ended (UTC), Summary, Errors.",
        "sources": "SQLite phase_executions & approvals tables.",
        "tools": "strix-enterprise executor.py",
        "outputs": "Resumable checkpoint ledger & live completion percentage.",
        "manual": "Confirm all manual approval gates show Approved before active testing.",
    },
    {
        "name": "Reconnaissance Master Plan",
        "phase": "P02",
        "purpose": "Documents passive vs active reconnaissance techniques, prerequisites, limitations, and execution sequence.",
        "when": "Reviewed at Phase 02 kickoff before active probing.",
        "how": "Execute Passive techniques first (zero target packets), filter through ScopeManifest, then run Active verification.",
        "required": "Scope manifest and DNS/network constraints.",
        "fields": "Mode, Technique, Purpose, Prerequisites, Limitations, Execution Stage, Tool(s), Status.",
        "sources": "Phase 02 plan & execution summary.",
        "tools": "subfinder, amass, dig, whois, dnsx, httpx, tlsx, naabu, nmap",
        "outputs": "Auditable passive/active recon execution plan.",
        "manual": "Verify rate limits and exclusion filters before enabling active port discovery.",
    },
    {
        "name": "Passive Reconnaissance",
        "phase": "P02",
        "purpose": "Logs all zero-touch passive intelligence (WHOIS, public DNS, CT logs, historical URLs, public API docs) with source attribution.",
        "when": "First stage of Phase 02.",
        "how": "Inspect Source Attribution and Scope Decision before passing items to Active Reconnaissance.",
        "required": "Primary domain & approved subdomains.",
        "fields": "Record ID, Type, Asset / Value, Discovery Source, In-Scope Decision, Notes, Timestamp.",
        "sources": "phases/p02_recon.json (passive section).",
        "tools": "whois, dig, subfinder, assetfinder, findomain, amass -passive, gau, waybackurls",
        "outputs": "Source-attributed passive intelligence dataset.",
        "manual": "Review third-party hits and confirm none are accidentally promoted to active testing.",
    },
    {
        "name": "Active Reconnaissance",
        "phase": "P02",
        "purpose": "Records verified active probes (HTTP probing, status codes, titles, server banners, Canary SPA Soft-200 fingerprints).",
        "when": "Second stage of Phase 02 after passive scope filtering.",
        "how": "Check SPA Soft-200 Canary flag before trusting HTTP 200 HTML responses on API paths.",
        "required": "Scope-filtered hosts from Passive Reconnaissance.",
        "fields": "URL, Host, HTTP Status, Content-Type, Length, Title, Server, SPA Soft-200 Canary, Source, Timestamp.",
        "sources": "phases/p02_recon.json (active section).",
        "tools": "httpx, strix-recon-pipeline, dnsx, naabu",
        "outputs": "Verified live HTTP/HTTPS inventory with Canary baselines.",
        "manual": "Confirm any unexpected staging/admin hosts are authorized in scope.",
    },
    {
        "name": "DNS Intelligence",
        "phase": "P02",
        "purpose": "Catalogs A/AAAA/CNAME/MX/TXT/NS/SPF/DMARC/CAA records and flags dangling CNAME or email authentication gaps.",
        "when": "Phase 02 DNS reconnaissance.",
        "how": "Verify SPF/DMARC enforcement (`p=reject`/`quarantine`), CAA issuance constraints, and unclaimed CNAMEs.",
        "required": "Primary domain and discovered subdomains.",
        "fields": "Domain / Host, Record Type, Value, Security Observation, Source Tool.",
        "sources": "phases/p02_recon.json (dns_records).",
        "tools": "dig, dnsx, dnsrecon, fierce",
        "outputs": "DNS & email security hygiene table.",
        "manual": "Verify any suspected dangling CNAME before reporting subdomain takeover.",
    },
    {
        "name": "Subdomain Inventory",
        "phase": "P02",
        "purpose": "Deduplicated master inventory of all discovered subdomains with source attribution, scope decision, and live status.",
        "when": "Phase 02 & referenced across Phases 03–12.",
        "how": "Filter In-Scope = YES to focus testing strictly on approved assets.",
        "required": "Passive + active subdomain outputs.",
        "fields": "Subdomain, Discovery Source, Resolved IP(s), In-Scope, Scope Reason, Live HTTP, Environment Tag.",
        "sources": "phases/p02_recon.json (subdomains).",
        "tools": "subfinder, amass, assetfinder, findomain, dnsx, httpx",
        "outputs": "Complete scope-filtered subdomain inventory.",
        "manual": "Confirm non-production subdomains (`qa-*`, `staging-*`) are authorized prior to active tests.",
    },
    {
        "name": "IP Address Inventory",
        "phase": "P02",
        "purpose": "Maps resolved IP addresses, ASN/CDN ownership, and approved CIDR alignment to prevent testing third-party CDN IPs.",
        "when": "Phase 02 active DNS resolution.",
        "how": "Exclude shared CDN edge IPs from intrusive port scanning; test only client-owned approved IPs.",
        "required": "DNS resolution results & approved IP ranges.",
        "fields": "IP Address, Associated Hostname(s), CDN / Hosting Provider, In Approved CIDR, Port Scan Permitted, Notes.",
        "sources": "phases/p02_recon.json (ips).",
        "tools": "dnsx, cdncheck, asnmap, whois",
        "outputs": "IP ownership & CDN separation register.",
        "manual": "Confirm direct-origin IPs belong to client before port/service scanning.",
    },
    {
        "name": "Port & Service Inventory",
        "phase": "P02",
        "purpose": "Lists verified open TCP/UDP ports, protocols, detected service banners, and encryption status on approved hosts.",
        "when": "Phase 02 active service discovery.",
        "how": "Route non-HTTP services (SSH/DB/Redis) to Phase 05/06 Infrastructure checks.",
        "required": "In-scope approved IP addresses / hosts.",
        "fields": "Host / IP, Port, Protocol, State, Service, Banner / Version, TLS Enabled, Risk Observation.",
        "sources": "phases/p02_recon.json (ports).",
        "tools": "naabu, nmap, rustscan, ssh-audit",
        "outputs": "Network service exposure inventory.",
        "manual": "Verify whether administrative ports (22, 3306, 5432, 6379) should be internet-accessible.",
    },
    {
        "name": "Technology Fingerprinting",
        "phase": "P05",
        "purpose": "Inventories frontend/backend frameworks, servers, proxies, CDNs, and auth stacks separating Confirmed vs Inferred signals.",
        "when": "Phase 05 technology intelligence.",
        "how": "NEVER raise a vulnerability solely from a version banner; require behavioral or reachability verification.",
        "required": "HTTP headers, HTML/JS responses, TLS/service fingerprints.",
        "fields": "Host / URL, Component Category, Technology Name, Observed Version, Confidence (Confirmed/Inferred), Evidence Signal, Notes.",
        "sources": "phases/p05_tech_infra.json (technologies).",
        "tools": "httpx, whatweb, wafw00f, strix-js-intel, strix-posture-audit",
        "outputs": "Confirmed vs Inferred tech stack register.",
        "manual": "Cross-check inferred components against application behavior before advisory triage.",
    },
    {
        "name": "Attack Surface Map",
        "phase": "P03",
        "purpose": "Classifies every live asset (website, login portal, admin, API, GraphQL, staging, upload, static) and maps trust relationships.",
        "when": "Phase 03 attack surface discovery.",
        "how": "Prioritize High-Exposure stateful/privileged assets in Phase 07 Intelligent Strategy.",
        "required": "Live HTTP hosts & crawled links from Phase 02.",
        "fields": "Asset ID, URL, Asset Category, Auth Required, Environment, Related Assets / Dependencies, Risk Priority, Notes.",
        "sources": "phases/p03_attack_surface.json (assets).",
        "tools": "strix-js-intel, katana, httpx",
        "outputs": "Classified enterprise attack surface map.",
        "manual": "Validate business criticality of each discovered application with the asset owner.",
    },
    {
        "name": "Web Application Inventory",
        "phase": "P03",
        "purpose": "Catalogs distinct web applications, portals, SPAs, JS bundle counts, exposed sourcemaps, and authentication entrypoints.",
        "when": "Phase 03 & Phase 04.",
        "how": "Track each application's entry URL, framework type, auth mechanism, and cookie/CORS boundary.",
        "required": "Classified web assets from Phase 03.",
        "fields": "App ID, Application Name / Host, Base URL, App Type (SPA/MPA/Portal), Auth Mechanism, JS Bundles, Exposed Sourcemaps, Security Notes.",
        "sources": "phases/p03_attack_surface.json (web_apps).",
        "tools": "httpx, katana, strix-js-intel",
        "outputs": "Web application portfolio table.",
        "manual": "Confirm test accounts exist for every authenticated application in scope.",
    },
    {
        "name": "Endpoint Inventory",
        "phase": "P04",
        "purpose": "Endpoint-by-endpoint testing matrix recording routes, HTTP methods, parameters, auth boundaries, and relevant OWASP checks.",
        "when": "Phase 04 deep web mapping and updated throughout Phase 06.",
        "how": "Test ONLY vulnerability classes marked relevant to each endpoint; record inaccessible endpoints honestly.",
        "required": "Crawled URLs, JS-extracted routes, HTML forms, OpenAPI paths.",
        "fields": "Endpoint ID, URL / Path, Method, Parameters / Inputs, Auth Boundary, Role Scope, HTTP Status, Relevant Vulnerability Classes, Tested Status.",
        "sources": "phases/p04_endpoints.json (endpoints).",
        "tools": "katana, arjun, strix-js-intel, strix-api-audit, caido-cli",
        "outputs": "Targeted endpoint testing matrix.",
        "manual": "Confirm authenticated multi-role routes were mapped after logging in with test accounts.",
    },
    {
        "name": "API Inventory",
        "phase": "P04",
        "purpose": "Inventories REST, OpenAPI/Swagger, GraphQL, WebSocket, and gRPC operations with security schemes and sensitive DTO fields.",
        "when": "Phase 04 API discovery.",
        "how": "Prioritize write operations containing sensitive DTO fields (`role`, `isAdmin`, `price`, `org_id`) and unauthenticated routes.",
        "required": "OpenAPI specs, GraphQL schemas, JS-extracted API calls.",
        "fields": "API ID, Protocol (REST/GraphQL/WS/gRPC), Method, Path / Operation, Auth Scheme, Sensitive DTO Fields, Rate Limit Observed, Notes.",
        "sources": "phases/p04_endpoints.json (apis).",
        "tools": "strix-api-audit, strix-js-intel, grpcurl, arjun",
        "outputs": "Structured API attack surface inventory.",
        "manual": "Verify whether documented unauthenticated operations are intentionally public.",
    },
    {
        "name": "Authentication Testing",
        "phase": "P06",
        "purpose": "Tracks OWASP Authentication & Session controls: login, password reset, MFA, JWT/session flags, rate limits, and bypass checks.",
        "when": "Phase 06 (Workstream A).",
        "how": "Record exact non-destructive test outcome (`Pass`, `Fail`, `Not Applicable`, `Blocked`) with evidence references.",
        "required": "Discovered login/auth/session routes & controlled test credentials.",
        "fields": "Check ID, Control Area, Target Endpoint, Test Performed, Result, Linked Finding ID, Evidence Ref, Notes.",
        "sources": "phases/p06_owasp_checks.json (authentication).",
        "tools": "Strix, strix-api-audit --jwt, jwt_tool, strix-posture-audit",
        "outputs": "Authentication control verification ledger.",
        "manual": "Verify MFA recovery and account lockout behavior with client approval.",
    },
    {
        "name": "Authorization Testing",
        "phase": "P06",
        "purpose": "Tracks horizontal (IDOR/BOLA), vertical (BFLA), multi-tenant, and RBAC boundary verification across controlled accounts.",
        "when": "Phase 06 (Workstream B).",
        "how": "Compare Unauthenticated vs User A vs User B vs Canary baseline; confirm real backend data or state mutation.",
        "required": "Two isolated test accounts (User A & User B) + object-scoped endpoints.",
        "fields": "Check ID, Boundary Type (IDOR/BOLA/BFLA/Tenant), Endpoint, Role Tested, Expected Status, Observed Status, Result, Linked Finding ID.",
        "sources": "phases/p06_owasp_checks.json (authorization).",
        "tools": "Strix, caido-cli, strix-posture-audit --diff",
        "outputs": "Authorization & multi-tenant isolation matrix.",
        "manual": "Confirm any elevated admin routes without test credentials are noted as scope limitations.",
    },
    {
        "name": "OWASP Testing Matrix",
        "phase": "P07 & P06",
        "purpose": "Intelligent Decision Engine output mapping each OWASP domain (A–G) to Activated/Skipped status, priority, skills, and targets.",
        "when": "Generated in Phase 07 before Phase 06 execution.",
        "how": "Auditors verify only relevant workflows were activated and skipped modules have evidence-backed justification.",
        "required": "Phase 03–05 discovery datasets.",
        "fields": "OWASP Group, Workstream Domain, Activated, Priority, Selection Rationale, Assigned Strix Skills, Target Endpoints.",
        "sources": "phases/p07_strategy.json (modules).",
        "tools": "decision_engine.py",
        "outputs": "Adaptive non-linear testing matrix.",
        "manual": "Operator approves activated workstreams at Phase 06 gate.",
    },
    {
        "name": "Injection Assessment",
        "phase": "P06",
        "purpose": "Documents safe non-destructive SQLi, NoSQLi, Command, LDAP, SSTI, and XPath validation checks on parameterized inputs.",
        "when": "Phase 06 (Workstream C).",
        "how": "Test only parameterized routes from Endpoint Inventory; require deterministic differential proof.",
        "required": "Parameterized endpoints & input vectors from Phase 04.",
        "fields": "Check ID, Injection Class, Endpoint, Parameter, Safe Probe Type, Result, Linked Finding ID, Evidence Ref.",
        "sources": "phases/p06_owasp_checks.json (injection).",
        "tools": "Strix, sqlmap (safe non-destructive), commix, caido-cli",
        "outputs": "Injection control verification table.",
        "manual": "Human approval required before any intrusive database/OS validation.",
    },
    {
        "name": "Client-Side Assessment",
        "phase": "P06",
        "purpose": "Tracks Reflected/Stored/DOM XSS, CSRF, CORS, Clickjacking, Open Redirects, CSP strength, and cookie flags.",
        "when": "Phase 06 (Workstream D).",
        "how": "Correlate strix-posture-audit CORS/CSP/cookie findings with DOM sinks from strix-js-intel and headless browser proof.",
        "required": "Web app inventory, posture audit, JS DOM sinks.",
        "fields": "Check ID, Control Area, Host / Endpoint, Observed Behavior, Result, Linked Finding ID, Evidence Ref.",
        "sources": "phases/p06_owasp_checks.json (client_side).",
        "tools": "strix-posture-audit, strix-js-intel, dalfox, headless browser",
        "outputs": "Client-side & browser security verification ledger.",
        "manual": "Confirm XSS findings execute in a real browser context and are not blocked by CSP.",
    },
    {
        "name": "Server-Side Assessment",
        "phase": "P06",
        "purpose": "Tracks SSRF, Path Traversal, File Upload validation, Deserialization, Information Disclosure, and Security Misconfiguration.",
        "when": "Phase 06 (Workstream E).",
        "how": "Verify server-side boundaries with safe non-destructive probes and Canary baseline comparison.",
        "required": "Upload, export, fetch, and server-processing routes from Phase 04.",
        "fields": "Check ID, Control Area, Endpoint, Verification Method, Result, Linked Finding ID, Evidence Ref.",
        "sources": "phases/p06_owasp_checks.json (server_side).",
        "tools": "Strix, interactsh-client, exiftool, strix-posture-audit --diff",
        "outputs": "Server-side security verification table.",
        "manual": "Verify any SSRF or file-handling finding does not access unintended internal production systems.",
    },
    {
        "name": "Infrastructure Assessment",
        "phase": "P05 & P06",
        "purpose": "Evaluates HTTP security headers, exposed administrative interfaces, WAF/CDN posture, SSH/service hardening, and misconfigurations.",
        "when": "Phase 05 & Phase 06 (Workstream G).",
        "how": "Review missing headers, exposed admin panels, and service posture across all in-scope hosts.",
        "required": "Live host list, port inventory, posture audit.",
        "fields": "Host / URL, Check Category, Missing / Weak Control, Observed Header / Service Value, Severity, Status, Remediation.",
        "sources": "phases/p05_tech_infra.json (headers & infra).",
        "tools": "strix-posture-audit, ssh-audit, wafw00f, nmap, nuclei",
        "outputs": "Infrastructure & header hardening register.",
        "manual": "Confirm CDN/reverse-proxy header inheritance before filing duplicate per-path issues.",
    },
    {
        "name": "TLS Assessment",
        "phase": "P05",
        "purpose": "Audits TLS protocol versions, cipher suites, certificate expiry, SANs, self-signed/chain trust, and HSTS enforcement.",
        "when": "Phase 05 infrastructure intelligence.",
        "how": "Flag TLS < 1.2, weak ciphers, expired/mismatched certificates, or missing HSTS on HTTPS hosts.",
        "required": "HTTPS hosts and ports from Phase 02.",
        "fields": "Host:Port, TLS Version, Cipher Suite, Cert CN / SANs, Expired, Self-Signed, HSTS Present, Assessment Status.",
        "sources": "phases/p05_tech_infra.json (tls).",
        "tools": "tlsx, testssl, sslscan, sslyze",
        "outputs": "Cryptographic transport posture table.",
        "manual": "Verify internal/local lab self-signed certificates are contextualized appropriately.",
    },
    {
        "name": "Vulnerability Register",
        "phase": "P08",
        "purpose": "Master authoritative register of all validated findings with Classification, Severity, CVSS, CWE, OWASP, PoC, and Evidence links.",
        "when": "Populated in Phase 08 after 8-step validation and enriched in Phases 09–10.",
        "how": "Filter Classification = Confirmed for formal remediation; use Status dropdown to track fixes.",
        "required": "Validated findings from Phase 08 + Risk scores from Phase 09 + Evidence links from Phase 10.",
        "fields": "Finding ID, Title, Endpoint, Severity, Classification, CVSS, CWE, OWASP, Confidence, Business Risk, SLA, Evidence Link, PoC Summary, Remediation, Status.",
        "sources": "phases/p08_validated_findings.json & phases/p09_risk_analysis.json.",
        "tools": "decision_engine.py, evidence.py",
        "outputs": "Single-source-of-truth enterprise vulnerability register.",
        "manual": "Lead Assessor performs final QA sign-off on all Critical/High Confirmed rows.",
    },
    {
        "name": "Finding Validation",
        "phase": "P08",
        "purpose": "Auditable 8-step validation trail for every candidate finding (Discovery through False-Positive Elimination & Final Classification).",
        "when": "Phase 08 validation gate.",
        "how": "Inspect Step 7 (FP Elimination) and Step 8 (Final Classification) to audit why findings were confirmed or demoted.",
        "required": "Raw candidates from Phase 06 + Canary baselines.",
        "fields": "Finding ID, Title, 1.Discovery, 2.Triage, 3.Investigation, 4.Safe Validation, 5.Evidence, 6.Confidence, 7.FP Elimination, 8.Final Classification.",
        "sources": "phases/p08_validated_findings.json (validation_records).",
        "tools": "decision_engine.py, strix-posture-audit --diff",
        "outputs": "Full transparent 8-step validation audit log.",
        "manual": "Peer reviewer validates counterevidence for every Confirmed finding.",
    },
    {
        "name": "Evidence Management",
        "phase": "P10",
        "purpose": "Centralized index of all redacted, SHA-256 hashed evidence artifacts with direct clickable file hyperlinks.",
        "when": "Phase 10 evidence consolidation.",
        "how": "Click Evidence File Link to inspect sanitized request/response transcripts and reproduction steps.",
        "required": "Archived evidence dossiers from evidence.py.",
        "fields": "Evidence ID, Finding ID, Phase, Target, Endpoint, Method, Tool Used, Validation Result, SHA-256 Hash, Evidence File Link, Timestamp (UTC).",
        "sources": "SQLite evidence_records table.",
        "tools": "evidence.py (redact_sensitive + SHA-256)",
        "outputs": "Tamper-evident, PII/secret-redacted evidence catalog.",
        "manual": "Spot-check evidence files to verify zero unredacted tokens or PII remain.",
    },
    {
        "name": "CVSS Risk Assessment",
        "phase": "P09",
        "purpose": "Detailed CVSS v3.1 technical scoring breakdown (vector, exploitability, AC, PR, CWE, OWASP, MITRE ATT&CK, compliance).",
        "when": "Phase 09 risk analysis.",
        "how": "Use to justify technical severity ratings transparently to engineering and compliance teams.",
        "required": "Confirmed & Likely findings from Phase 08.",
        "fields": "Finding ID, Title, Classification, Tech Severity, CVSS Ver, CVSS Score, CVSS Vector, CWE, OWASP Web, OWASP API, ASVS, MITRE ATT&CK, Exploitability, AC, PR, Exposure, Business Impact, Confidence, SLA.",
        "sources": "phases/p09_risk_analysis.json (cvss_risk_rows).",
        "tools": "decision_engine.py",
        "outputs": "Standardized CVSS v3.1 & compliance risk matrix.",
        "manual": "Adjust environmental CVSS factors with client security leadership if compensating controls exist.",
    },
    {
        "name": "Business Risk Register",
        "phase": "P09",
        "purpose": "Separates Business Risk from Technical Severity by factoring environment, exposure, asset criticality, and compliance impact.",
        "when": "Phase 09 executive risk analysis.",
        "how": "Use during executive steering meetings to allocate sprint capacity toward highest business risk first.",
        "required": "CVSS risk rows + Scope environment metadata.",
        "fields": "Finding ID, Affected Asset, Environment, Technical Severity, Business Risk Rating, Compliance Exposure, Accountable Owner, Target SLA.",
        "sources": "phases/p09_risk_analysis.json (business_risk_rows).",
        "tools": "decision_engine.py",
        "outputs": "Business-contextualized executive risk register.",
        "manual": "Asset owner confirms business criticality and target SLA dates.",
    },
    {
        "name": "Remediation Tracker",
        "phase": "P09 & P12",
        "purpose": "Actionable engineering backlog ordered by P0–P3 SLA with concrete remediation steps, verification criteria, and status dropdowns.",
        "when": "Delivered in Phase 12 and maintained through patch closure.",
        "how": "Assign Owners and update Status dropdown (`Open` -> `In Progress` -> `Remediated` -> `Verified`).",
        "required": "Prioritized remediation roadmap from Phase 09.",
        "fields": "Finding ID, Priority SLA, Title, Endpoint, Remediation Steps, Verification Criteria, Owner, Target Date, Status.",
        "sources": "phases/p09_risk_analysis.json (remediation_roadmap).",
        "tools": "decision_engine.py",
        "outputs": "Sprint-ready remediation tracker.",
        "manual": "Engineering manager assigns owners and realistic remediation dates.",
    },
    {
        "name": "Retesting Tracker",
        "phase": "P12 (Post-Patch)",
        "purpose": "Tracks post-remediation retest cycles, verification dates, retest evidence, and closure status for every confirmed finding.",
        "when": "Populated with baseline open items at Phase 12; updated during client retest window.",
        "how": "Re-run exact PoC steps after patch deployment and update Retest Result dropdown (`Pending` -> `Fixed` / `Still Vulnerable`).",
        "required": "Confirmed findings baseline from Phase 08.",
        "fields": "Finding ID, Title, Endpoint, Original Severity, Patch Status, Retest Date, Retester, Retest Result, Retest Evidence Ref, Notes.",
        "sources": "Confirmed findings baseline + retest runs.",
        "tools": "strix-enterprise / Strix retest",
        "outputs": "Auditable retest sign-off certificate table.",
        "manual": "Independent tester re-verifies every claimed fix live before marking Fixed.",
    },
    {
        "name": "False Positive Register",
        "phase": "P08",
        "purpose": "Transparent log of all candidates rejected during Phase 08 (SPA Soft-200 catch-alls, public keys, out-of-scope, non-reproducible).",
        "when": "Phase 08 false-positive elimination.",
        "how": "Review to verify assessment rigor and prevent duplicate re-reporting in future automated scans.",
        "required": "Rejected candidates from Phase 08.",
        "fields": "Finding ID, Title, Endpoint, Original Severity, Tool / Source, Rejection Rationale (Counterevidence), Verified By.",
        "sources": "phases/p08_validated_findings.json (false_positives).",
        "tools": "decision_engine.py, strix-posture-audit --diff",
        "outputs": "False-positive audit trail.",
        "manual": "Spot-check rejected items if scope/credentials change in future cycles.",
    },
    {
        "name": "Assessment Logs",
        "phase": "P01–P12",
        "purpose": "Chronological execution audit log of every tool command, exit code, start/end timestamp, and output artifact path.",
        "when": "Recorded automatically across all phases.",
        "how": "Use for compliance audits, incident correlation, and troubleshooting.",
        "required": "SQLite tool_logs table.",
        "fields": "Log #, Execution ID, Phase ID, Tool Name, Command (Redacted), Exit Code, Started (UTC), Ended (UTC), Output Path, Summary.",
        "sources": "SQLite tool_logs table.",
        "tools": "strix-enterprise state.py",
        "outputs": "Complete immutable tool-execution audit trail.",
        "manual": "Retain logs alongside evidence archive per client retention policy.",
    },
    {
        "name": "Final Summary",
        "phase": "P12",
        "purpose": "Executive sign-off summary consolidating assessment scope, key metrics, adaptive dependency graph, and deliverable checklist.",
        "when": "Generated at Phase 12 completion.",
        "how": "Use as final closure checklist confirming all 12 deliverables and workbook sheets are complete.",
        "required": "All Phase 01–12 outcomes & deliverable paths.",
        "fields": "Section, Deliverable / Metric, Status, Path / Value, Notes.",
        "sources": "Complete project state & Phase 11–12 outputs.",
        "tools": "workbook_builder.py, report_generator.py",
        "outputs": "Engagement closure & deliverable sign-off sheet.",
        "manual": "Lead Assessor & Client Sponsor sign off on engagement completion.",
    },
]


def _safe(val: Any, max_len: int = 30000) -> Any:
    """Redact secrets, neutralize Excel formula injection (CWE-1236), and strip illegal XML control chars."""
    if val is None:
        return ""
    if isinstance(val, (int, float)):
        return val
    from .safety import redact_sensitive

    s = redact_sensitive(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(val)))
    if len(s) > max_len:
        s = s[: max_len - 16] + "\n...[truncated]"
    s_lstrip = s.lstrip(" ")
    if s and (s[0] in ("=", "+", "-", "@", "\t", "\r") or (s_lstrip and s_lstrip[0] in ("=", "+", "-", "@", "\t", "\r"))):
        s = "'" + s
    return s


def build_master_workbook(store: AssessmentStateStore, out_path: Path | None = None) -> Path:
    """Build the 35-sheet STRIX_ENTERPRISE_VAPT_MASTER.xlsx strictly from real persisted state."""
    proj = store.load_project() or {}
    manifest = proj.get("manifest") or {}
    domain = proj.get("primary_domain") or "target"
    project_id = proj.get("project_id") or "PRJ-UNKNOWN"

    # Load all real persisted datasets
    p02 = store.load_dataset("p02_recon", {})
    p03 = store.load_dataset("p03_attack_surface", {})
    p04 = store.load_dataset("p04_endpoints", {})
    p05 = store.load_dataset("p05_tech_infra", {})
    p06_checks = store.load_dataset("p06_owasp_checks", {})
    p07 = store.load_dataset("p07_strategy", {})
    p08_raw = store.load_dataset("p08_validated_findings", {}) or {}
    p08 = dict(p08_raw)
    # Phase 4.7 GAP-03: Enforce centralized AG-12 promotion gate on workbook Confirmed export
    try:
        from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _wb_ag12_gate
        _wb_confirmed: list[dict[str, Any]] = []
        _wb_unverified: list[dict[str, Any]] = list(p08.get("unverified") or [])
        _wb_awaiting: list[dict[str, Any]] = list(p08.get("awaiting_verification") or [])
        _wb_fps: list[dict[str, Any]] = list(p08.get("false_positives") or [])
        _wb_rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
        for _cf in list(p08.get("confirmed") or []):
            if not isinstance(_cf, dict):
                continue
            _g = _wb_ag12_gate(_cf, store=store, project_id=project_id, run_id=_wb_rid, historical_record=True)
            _c = dict(_cf)
            if _g["allowed_confirmed"]:
                _c["classification"] = "Confirmed"
                _c["validation_status"] = "Confirmed"
                _wb_confirmed.append(_c)
            elif _g["authoritative_state"] == "Rejected":
                _c.setdefault("finding_id", _c.get("id", "FND"))
                _c.setdefault("original_severity", str(_c.get("severity", "info")).upper())
                _c.setdefault("tool_source", _c.get("tool_used", "AG-12"))
                _c.setdefault("reason", _g["verification_provenance"].get("limitations", "Rejected by AG-12"))
                _wb_fps.append(_c)
            else:
                _c["classification"] = _g["authoritative_state"]
                _c["validation_status"] = _g["authoritative_state"]
                _wb_awaiting.append(_c)
                _wb_unverified.append(_c)
        p08["confirmed"] = _wb_confirmed
        p08["awaiting_verification"] = _wb_awaiting
        p08["unverified"] = _wb_unverified
        p08["false_positives"] = _wb_fps
        _gated_all: list[dict[str, Any]] = []
        for _af in list(p08.get("all_findings") or []):
            if not isinstance(_af, dict):
                continue
            _ac = dict(_af)
            if str(_ac.get("classification") or _ac.get("validation_status") or "").strip().lower() == "confirmed":
                _ag = _wb_ag12_gate(_ac, store=store, project_id=project_id, run_id=_wb_rid, historical_record=True)
                if not _ag["allowed_confirmed"]:
                    _ac["classification"] = _ag["authoritative_state"]
                    _ac["validation_status"] = _ag["authoritative_state"]
            _gated_all.append(_ac)
        p08["all_findings"] = _gated_all
    except Exception:
        p08["confirmed"] = []
    p09 = store.load_dataset("p09_risk_analysis", {})
    p11 = store.load_dataset("p11_reassessment", {})

    executions = store.get_phase_executions()
    approvals = store.get_approvals()
    tool_logs = store.get_tool_logs()
    evidence_rows = store.get_evidence()
    ev_by_fid = {e["finding_id"]: e for e in evidence_rows if e.get("finding_id")}
    risk_by_fid = {r["finding_id"]: r for r in (p09.get("cvss_risk_rows") or [])}

    wb = Workbook()
    # Remove default sheet after creating first
    default_ws = wb.active

    # Styles
    navy = PatternFill("solid", fgColor="0F172A")
    slate = PatternFill("solid", fgColor="1E293B")
    meta_lbl = PatternFill("solid", fgColor="E2E8F0")
    meta_val = PatternFill("solid", fgColor="F8FAFC")
    zebra = PatternFill("solid", fgColor="F8FAFC")
    white = PatternFill("solid", fgColor="FFFFFF")

    f_title = Font(name="Calibri", size=13, bold=True, color="FFFFFF")
    f_hdr = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
    f_mlbl = Font(name="Calibri", size=9, bold=True, color="1E293B")
    f_mval = Font(name="Calibri", size=9, color="334155")
    f_body = Font(name="Calibri", size=10, color="0F172A")
    f_bold = Font(name="Calibri", size=10, bold=True, color="0F172A")
    f_link = Font(name="Calibri", size=10, bold=True, color="1D4ED8", underline="single")

    thin = Side(style="thin", color="CBD5E1")
    bdr = Border(left=thin, right=thin, top=thin, bottom=thin)
    wrap_top = Alignment(vertical="top", wrap_text=True)
    ctr = Alignment(horizontal="center", vertical="center", wrap_text=True)

    # Conditional formatting rules (Severity, Classification, Status)
    cf_rules = [
        ("CRITICAL", "FEE2E2", "991B1B"),
        ("HIGH", "FFEDD5", "9A3412"),
        ("MEDIUM", "FEF9C3", "854D0E"),
        ("LOW", "DCFCE7", "166534"),
        ("INFO", "E2E8F0", "334155"),
        ("Confirmed", "FEE2E2", "991B1B"),
        ("Likely", "FEF3C7", "92400E"),
        ("Unverified", "EDE9FE", "5B21B6"),
        ("False Positive", "D1FAE5", "065F46"),
        ("Not Applicable", "E2E8F0", "475569"),
        ("completed", "DCFCE7", "166534"),
        ("Fixed", "DCFCE7", "166534"),
        ("Pass", "DCFCE7", "166534"),
        ("Fail", "FEE2E2", "991B1B"),
    ]

    def _apply_cf(ws, col_letter: str, start_r: int = 9, end_r: int = 500) -> None:
        rng = f"{col_letter}{start_r}:{col_letter}{end_r}"
        for token, bg, fg in cf_rules:
            ws.conditional_formatting.add(
                rng,
                CellIsRule(
                    operator="equal",
                    formula=[f'"{token}"'],
                    fill=PatternFill("solid", fgColor=bg),
                    font=Font(name="Calibri", size=10, bold=True, color=fg),
                ),
            )

    def _add_dropdown(ws, col_letter: str, choices: str, start_r: int = 9, end_r: int = 500) -> None:
        dv = DataValidation(type="list", formula1=f'"{choices}"', allow_blank=True)
        ws.add_data_validation(dv)
        dv.add(f"{col_letter}{start_r}:{col_letter}{end_r}")

    def _init_sheet(spec: dict[str, Any], headers: list[str], widths: list[int]):
        ws = wb.create_sheet(spec["name"])
        ncols = max(4, len(headers))
        # Row 1: Title Banner
        ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=ncols)
        tc = ws.cell(row=1, column=1, value=_safe(f"{spec['name']} — {domain} ({project_id}) | Phase: {spec['phase']}"))
        tc.fill = navy
        tc.font = f_title
        tc.alignment = Alignment(horizontal="left", vertical="center", indent=1)
        ws.row_dimensions[1].height = 26

        # Rows 2–6: Compact 10-field Sheet Guidance Block (2 metadata pairs per row)
        meta_pairs = [
            ("Purpose", spec["purpose"], "When to Use", spec["when"]),
            ("How to Use", spec["how"], "Phase Association", spec["phase"]),
            ("Required Information", spec["required"], "Field Definitions", spec["fields"]),
            ("Data Sources", spec["sources"], "Relevant Tools", spec["tools"]),
            ("Expected Outputs", spec["outputs"], "Manual Verification", spec["manual"]),
        ]
        for r_off, (k1, v1, k2, v2) in enumerate(meta_pairs, 2):
            ws.cell(row=r_off, column=1, value=k1).fill = meta_lbl
            ws.cell(row=r_off, column=1).font = f_mlbl
            ws.cell(row=r_off, column=1).alignment = wrap_top
            ws.cell(row=r_off, column=1).border = bdr

            ws.cell(row=r_off, column=2, value=_safe(v1)).fill = meta_val
            ws.cell(row=r_off, column=2).font = f_mval
            ws.cell(row=r_off, column=2).alignment = wrap_top
            ws.cell(row=r_off, column=2).border = bdr

            ws.cell(row=r_off, column=3, value=k2).fill = meta_lbl
            ws.cell(row=r_off, column=3).font = f_mlbl
            ws.cell(row=r_off, column=3).alignment = wrap_top
            ws.cell(row=r_off, column=3).border = bdr

            if ncols > 4:
                ws.merge_cells(start_row=r_off, start_column=4, end_row=r_off, end_column=ncols)
            ws.cell(row=r_off, column=4, value=_safe(v2)).fill = meta_val
            ws.cell(row=r_off, column=4).font = f_mval
            ws.cell(row=r_off, column=4).alignment = wrap_top
            for cc in range(4, ncols + 1):
                ws.cell(row=r_off, column=cc).border = bdr
                ws.cell(row=r_off, column=cc).fill = meta_val
            ws.row_dimensions[r_off].height = 22

        ws.row_dimensions[7].height = 8

        # Row 8: Table Header
        for ci, h in enumerate(headers, 1):
            cell = ws.cell(row=8, column=ci, value=h)
            cell.fill = slate
            cell.font = f_hdr
            cell.alignment = ctr
            cell.border = bdr
            ws.column_dimensions[get_column_letter(ci)].width = widths[ci - 1]
        ws.row_dimensions[8].height = 24
        ws.freeze_panes = "A9"
        return ws

    def _write_rows(ws, rows: list[list[Any]], center_cols: set[int] | None = None, row_height: int = 24) -> int:
        center_cols = center_cols or set()
        for r_i, row in enumerate(rows, 9):
            fl = zebra if r_i % 2 == 0 else white
            for c_i, val in enumerate(row, 1):
                cell = ws.cell(row=r_i, column=c_i)
                if isinstance(val, str) and val.startswith("=FORMULA:"):
                    cell.value = val[len("=FORMULA:"):]
                elif isinstance(val, tuple) and len(val) == 3 and val[0] == "LINK":
                    cell.value = _safe(val[1])
                    cell.hyperlink = val[2]
                    cell.font = f_link
                    cell.fill = fl
                    cell.border = bdr
                    cell.alignment = wrap_top
                    continue
                else:
                    cell.value = _safe(val)
                cell.fill = fl
                cell.font = f_bold if c_i == 1 else f_body
                cell.border = bdr
                cell.alignment = ctr if c_i in center_cols else wrap_top
            ws.row_dimensions[r_i].height = row_height
        last_r = max(9, 8 + len(rows))
        ws.auto_filter.ref = f"A8:{get_column_letter(ws.max_column)}{last_r}"
        return last_r

    specs_by_name = {s["name"]: s for s in SHEET_SPECS}

    # ==========================================================================
    # SHEET 1: Executive Dashboard (Live Cross-Sheet Formulas + Bar & Pie Charts)
    # ==========================================================================
    ws_dash = _init_sheet(
        specs_by_name["Executive Dashboard"],
        ["Executive Metric", "Live Value", "Category", "Notes / Source Sheet"],
        [36, 22, 22, 48],
    )
    cov_w = p09.get("assessment_coverage") or {}
    cov_state_w = str(cov_w.get("state") or "NOT ASSESSED")
    cov_pct_w = cov_w.get("coverage_pct", 0)
    score_disp_w = str(p09.get("posture_score_display") or (f"{p09.get('posture_score')}/100" if p09.get("grade_valid") else "N/A"))
    zero_interp_w = str(p09.get("zero_finding_interpretation") or cov_w.get("zero_finding_interpretation") or "CVSS Risk Assessment")
    dash_rows = [
        ["Project ID", project_id, "Engagement", "Engagement Overview"],
        ["Primary Authorized Target", domain, "Scope", "Authorization & Scope"],
        ["Security Posture Grade", f"{p09.get('posture_grade', 'N/A')} ({score_disp_w})", "Risk", f"Coverage: {cov_state_w} ({cov_pct_w}%) — {zero_interp_w}"],
        ["Phases Completed (of 12)", '=FORMULA:=COUNTIF(\'Phase Execution Tracker\'!D9:D25,"completed")', "Progress", "Live COUNTIF from Phase Execution Tracker"],
        ["Phase Completion %", '=FORMULA:=ROUND((B12/12)*100,1)&"%"', "Progress", "Automated completion calculation"],
        ["In-Scope Subdomains", "=FORMULA:=COUNTA('Subdomain Inventory'!A9:A500)", "Recon", "Live COUNTA from Subdomain Inventory"],
        ["Live Endpoints Mapped", "=FORMULA:=COUNTA('Endpoint Inventory'!A9:A500)", "Mapping", "Live COUNTA from Endpoint Inventory"],
        ["API Operations Mapped", "=FORMULA:=COUNTA('API Inventory'!A9:A500)", "API", "Live COUNTA from API Inventory"],
        ["Confirmed Vulnerabilities", '=FORMULA:=COUNTIF(\'Vulnerability Register\'!E9:E500,"Confirmed")', "Findings", "Live COUNTIF from Vulnerability Register"],
        ["Likely Findings", '=FORMULA:=COUNTIF(\'Vulnerability Register\'!E9:E500,"Likely")', "Findings", "Live COUNTIF from Vulnerability Register"],
        ["Unverified Leads", '=FORMULA:=COUNTIF(\'Vulnerability Register\'!E9:E500,"Unverified")', "Findings", "Live COUNTIF from Vulnerability Register"],
        ["False Positives Eliminated", "=FORMULA:=COUNTA('False Positive Register'!A9:A500)", "Quality", "Live COUNTA from False Positive Register"],
        ["Archived Evidence Files", "=FORMULA:=COUNTA('Evidence Management'!A9:A500)", "Evidence", "Live COUNTA from Evidence Management"],
        ["Assessment Coverage State", f"{cov_state_w} ({cov_pct_w}%)", "Coverage", zero_interp_w],
    ]
    _write_rows(ws_dash, dash_rows, center_cols={2, 3}, row_height=22)

    # Severity summary mini-table for BarChart (rows 24..29)
    ws_dash.cell(row=23, column=1, value="Confirmed Severity Breakdown").font = f_bold
    ws_dash.cell(row=24, column=1, value="Severity").fill = slate
    ws_dash.cell(row=24, column=1).font = f_hdr
    ws_dash.cell(row=24, column=2, value="Count").fill = slate
    ws_dash.cell(row=24, column=2).font = f_hdr
    for idx, sev_lbl in enumerate(("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"), 25):
        ws_dash.cell(row=idx, column=1, value=sev_lbl).border = bdr
        c = ws_dash.cell(row=idx, column=2, value=f'=COUNTIFS(\'Vulnerability Register\'!D9:D500,"{sev_lbl}",\'Vulnerability Register\'!E9:E500,"Confirmed")')
        c.border = bdr
        c.alignment = ctr

    # Classification summary mini-table for PieChart (rows 24..28 cols C-D)
    ws_dash.cell(row=23, column=3, value="Validation Classification Breakdown").font = f_bold
    ws_dash.cell(row=24, column=3, value="Classification").fill = slate
    ws_dash.cell(row=24, column=3).font = f_hdr
    ws_dash.cell(row=24, column=4, value="Count").fill = slate
    ws_dash.cell(row=24, column=4).font = f_hdr
    for idx, cls_lbl in enumerate(("Confirmed", "Likely", "Unverified", "False Positive"), 25):
        ws_dash.cell(row=idx, column=3, value=cls_lbl).border = bdr
        c = ws_dash.cell(row=idx, column=4, value=f'=COUNTIF(\'Vulnerability Register\'!E9:E500,"{cls_lbl}")')
        c.border = bdr
        c.alignment = ctr

    bar_chart = BarChart()
    bar_chart.title = "Confirmed Vulnerabilities by Severity"
    bar_chart.y_axis.title = "Count"
    bar_chart.x_axis.title = "Severity"
    bar_chart.add_data(Reference(ws_dash, min_col=2, min_row=24, max_row=29), titles_from_data=True)
    bar_chart.set_categories(Reference(ws_dash, min_col=1, min_row=25, max_row=29))
    bar_chart.width = 14
    bar_chart.height = 9
    ws_dash.add_chart(bar_chart, "F9")

    pie_chart = PieChart()
    pie_chart.title = "Candidate Validation Breakdown"
    pie_chart.add_data(Reference(ws_dash, min_col=4, min_row=24, max_row=28), titles_from_data=True)
    pie_chart.set_categories(Reference(ws_dash, min_col=3, min_row=25, max_row=28))
    pie_chart.width = 14
    pie_chart.height = 9
    ws_dash.add_chart(pie_chart, "F25")

    # ==========================================================================
    # SHEET 2: Engagement Overview
    # ==========================================================================
    ws2 = _init_sheet(specs_by_name["Engagement Overview"], ["Attribute", "Value", "Reference", "Notes"], [30, 44, 26, 40])
    _write_rows(ws2, [
        ["Project ID", project_id, "state.db", "Unique assessment identifier"],
        ["Target ID", proj.get("target_id", ""), "state.db", "Registered target identifier"],
        ["Primary Domain", domain, "scope_manifest.json", "Primary authorized asset"],
        ["Seed URL", proj.get("seed_url", ""), "scope_manifest.json", "Initial assessment entrypoint"],
        ["Workflow Selected", proj.get("workflow_name", "full_enterprise_vapt"), "phases.py", "12-Phase Enterprise VAPT Master Workflow"],
        ["Environment", manifest.get("environment", ""), "scope_manifest.json", "Assessment target environment"],
        ["Status", proj.get("status", ""), "state.db", "Current orchestration state"],
        ["Created (UTC)", proj.get("created_at", ""), "state.db", "Engagement start timestamp"],
        ["Last Updated (UTC)", proj.get("updated_at", ""), "state.db", "Most recent state update"],
    ])

    # ==========================================================================
    # SHEET 3: Authorization & Scope
    # ==========================================================================
    ws3 = _init_sheet(specs_by_name["Authorization & Scope"], ["Category", "Scope Entry / Rule", "Status / Policy", "Approver / Ref", "Timestamp"], [24, 48, 22, 26, 24])
    s3_rows = [
        ["Written Authorization", f"Ref: {manifest.get('authorization_reference', 'N/A')}", "CONFIRMED" if manifest.get("authorization_confirmed") else "PENDING", manifest.get("authorized_by", ""), manifest.get("created_at", "")],
        ["Primary Domain", manifest.get("primary_domain", ""), "IN SCOPE", manifest.get("authorized_by", ""), manifest.get("created_at", "")],
        ["Third-Party Policy", "Auto-block third-party SaaS/CDN/cloud hosts", "STRICTLY EXCLUDED", "Operational Safety Policy", manifest.get("created_at", "")],
        ["Rate / Concurrency Caps", f"Max {manifest.get('max_requests_per_sec', 5)} req/s | Max {manifest.get('max_concurrency', 3)} concurrent", "ENFORCED", "Operational Safety Policy", manifest.get("created_at", "")],
        ["Testing Window (UTC)", manifest.get("testing_window_utc", "00:00-23:59"), "ENFORCED", "Operational Safety Policy", manifest.get("created_at", "")],
    ]
    for sub in manifest.get("authorized_subdomains") or []:
        s3_rows.append(["Authorized Subdomain", sub, "IN SCOPE", manifest.get("authorized_by", ""), manifest.get("created_at", "")])
    for cidr in manifest.get("approved_ip_ranges") or []:
        s3_rows.append(["Approved IP / CIDR", cidr, "IN SCOPE", manifest.get("authorized_by", ""), manifest.get("created_at", "")])
    for ex in manifest.get("excluded_assets") or []:
        s3_rows.append(["Excluded Asset", ex, "EXCLUDED", manifest.get("authorized_by", ""), manifest.get("created_at", "")])
    for proh in manifest.get("prohibitions") or []:
        s3_rows.append(["Hard Prohibition", proh, "MANDATORY", "Operational Safety Policy", manifest.get("created_at", "")])
    for ap in approvals:
        s3_rows.append([f"Human Approval ({ap['phase_id']})", ap["action_scope"], ap["decision"], ap["approved_by"], ap["timestamp"]])
    _write_rows(ws3, s3_rows, center_cols={3})

    # ==========================================================================
    # SHEET 4: Assessment Methodology
    # ==========================================================================
    ws4 = _init_sheet(
        specs_by_name["Assessment Methodology"],
        ["Phase ID", "Phase Name", "Accomplishes", "Why Necessary", "When Executed", "Tools", "Verified Commands", "Handoff", "Exit Conditions", "Manual Approval"],
        [11, 28, 40, 34, 24, 30, 44, 28, 32, 18],
    )
    _write_rows(ws4, [
        [p.phase_id, p.name, p.accomplishes, p.why_necessary, p.when_executed, ", ".join(p.tools), "\n".join(p.verified_commands), ", ".join(p.handoff_to_next), "; ".join(p.exit_conditions), "YES - " + p.approval_note if p.manual_approval_required else "No"]
        for p in PHASES
    ], center_cols={1}, row_height=54)

    # ==========================================================================
    # SHEET 5: Phase Execution Tracker
    # ==========================================================================
    ws5 = _init_sheet(
        specs_by_name["Phase Execution Tracker"],
        ["Phase ID", "Phase Name", "Execution ID", "Status", "Approval Required", "Approved", "Started (UTC)", "Ended (UTC)", "Summary", "Errors"],
        [11, 32, 20, 14, 18, 12, 24, 24, 42, 32],
    )
    latest_exec = {}
    for ex in executions:
        latest_exec[ex["phase_id"]] = ex
    s5_rows = []
    for p in PHASES:
        ex = latest_exec.get(p.phase_id)
        s5_rows.append([
            p.phase_id, p.name,
            ex["execution_id"] if ex else "",
            ex["status"] if ex else "pending",
            "Yes" if p.manual_approval_required else "No",
            "Yes" if store.is_phase_approved(p.phase_id) else ("N/A" if not p.manual_approval_required else "Pending"),
            ex["started_at"] if ex else "",
            ex["ended_at"] if ex else "",
            str(ex["summary"])[:300] if ex and ex.get("summary") else "",
            ex["error_text"] if ex else "",
        ])
    _write_rows(ws5, s5_rows, center_cols={1, 4, 5, 6})
    _add_dropdown(ws5, "D", "pending,running,completed,paused,blocked_approval,failed")
    _apply_cf(ws5, "D")

    # ==========================================================================
    # SHEET 6: Reconnaissance Master Plan
    # ==========================================================================
    ws6 = _init_sheet(
        specs_by_name["Reconnaissance Master Plan"],
        ["Mode", "Technique", "Purpose", "Prerequisites", "Limitations", "Stage", "Tools", "Status"],
        [12, 26, 36, 26, 30, 18, 28, 14],
    )
    recon_plan = p02.get("recon_plan") or [
        ["Passive", "WHOIS & DNS Records", "Establish domain ownership, NS/MX/TXT/SPF/DMARC/CAA posture", "Primary domain", "WHOIS privacy redaction", "P02-Passive", "whois, dig", "completed" if p02 else "pending"],
        ["Passive", "Certificate Transparency & Subdomain OSINT", "Enumerate public subdomains with zero target packets", "Primary domain", "May include stale/decommissioned hosts", "P02-Passive", "subfinder, assetfinder, findomain, amass", "completed" if p02 else "pending"],
        ["Passive", "Historical URL & Public API Docs", "Discover archived endpoints & public OpenAPI specs", "Primary domain", "Historical URLs may be retired", "P02-Passive", "gau, waybackurls", "completed" if p02 else "pending"],
        ["Active", "DNS Resolution & CDN Separation", "Verify live DNS records and separate client IPs from third-party CDNs", "Scope-filtered subdomains", "Wildcard DNS requires filtering", "P02-Active", "dnsx, cdncheck, asnmap", "completed" if p02 else "pending"],
        ["Active", "HTTP Probing & SPA Canary Baselining", "Confirm live HTTP/HTTPS services & detect SPA Soft-200 catch-alls", "Live resolved hosts", "WAF rate limits require conservative threads", "P02-Active", "httpx, strix-recon-pipeline", "completed" if p02 else "pending"],
        ["Active", "TLS & Service Port Discovery", "Inspect TLS certs/SANs and open network services on approved IPs", "Approved non-CDN IPs", "Firewalls/rate-limits; never scan third-party IPs", "P02-Active", "tlsx, naabu, nmap", "completed" if p02 else "pending"],
    ]
    _write_rows(ws6, recon_plan, center_cols={1, 6, 8})
    _apply_cf(ws6, "H")

    # ==========================================================================
    # SHEETS 7..17: Recon, Attack Surface & Mapping Inventories
    # ==========================================================================
    ws7 = _init_sheet(specs_by_name["Passive Reconnaissance"], ["ID", "Type", "Asset / Value", "Discovery Source", "In-Scope", "Notes", "Timestamp"], [12, 18, 42, 22, 14, 38, 22])
    _write_rows(ws7, [[r.get("id", ""), r.get("type", ""), r.get("value", ""), r.get("source", ""), r.get("in_scope", ""), r.get("notes", ""), r.get("timestamp", "")] for r in (p02.get("passive") or [])], center_cols={1, 5})

    ws8 = _init_sheet(specs_by_name["Active Reconnaissance"], ["URL", "Host", "HTTP Status", "Content-Type", "Length", "Title", "Server", "SPA Soft-200 Canary", "Source", "Timestamp"], [38, 26, 12, 22, 10, 32, 22, 20, 18, 22])
    _write_rows(ws8, [[r.get("url", ""), r.get("host", ""), r.get("status", ""), r.get("content_type", ""), r.get("length", ""), r.get("title", ""), r.get("server", ""), "YES" if r.get("spa_soft_200") else "No", r.get("source", ""), r.get("timestamp", "")] for r in (p02.get("active") or [])], center_cols={3, 5, 8})

    ws9 = _init_sheet(specs_by_name["DNS Intelligence"], ["Host / Domain", "Record Type", "Value", "Security Observation", "Source Tool"], [30, 14, 48, 42, 18])
    _write_rows(ws9, [[r.get("host", ""), r.get("type", ""), r.get("value", ""), r.get("observation", ""), r.get("tool", "")] for r in (p02.get("dns_records") or [])], center_cols={2})

    ws10 = _init_sheet(specs_by_name["Subdomain Inventory"], ["Subdomain", "Discovery Source", "Resolved IP(s)", "In-Scope", "Scope Reason", "Live HTTP", "Environment Tag"], [34, 22, 24, 12, 26, 12, 18])
    _write_rows(ws10, [[r.get("subdomain", ""), r.get("source", ""), r.get("ips", ""), "YES" if r.get("in_scope") else "NO", r.get("scope_reason", ""), "Yes" if r.get("live") else "No", r.get("env_tag", "")] for r in (p02.get("subdomains") or [])], center_cols={4, 6, 7})

    ws11 = _init_sheet(specs_by_name["IP Address Inventory"], ["IP Address", "Associated Hostname(s)", "CDN / Hosting", "In Approved Scope", "Port Scan Permitted", "Notes"], [18, 34, 24, 18, 18, 38])
    _write_rows(ws11, [[r.get("ip", ""), r.get("hostnames", ""), r.get("provider", ""), "Yes" if r.get("in_scope") else "No", "Yes" if r.get("scan_permitted") else "No", r.get("notes", "")] for r in (p02.get("ips") or [])], center_cols={4, 5})

    ws12 = _init_sheet(specs_by_name["Port & Service Inventory"], ["Host / IP", "Port", "Protocol", "State", "Service", "Banner / Version", "TLS", "Observation"], [24, 10, 10, 10, 18, 32, 10, 38])
    _write_rows(ws12, [[r.get("host", ""), r.get("port", ""), r.get("protocol", "tcp"), r.get("state", "open"), r.get("service", ""), r.get("banner", ""), "Yes" if r.get("tls") else "No", r.get("observation", "")] for r in (p02.get("ports") or [])], center_cols={2, 3, 4, 7})

    ws13 = _init_sheet(specs_by_name["Technology Fingerprinting"], ["Host / URL", "Category", "Technology", "Version", "Confidence", "Evidence Signal", "Notes"], [34, 20, 24, 16, 14, 36, 36])
    _write_rows(ws13, [[r.get("url", ""), r.get("category", ""), r.get("name", ""), r.get("version", ""), r.get("confidence", "Inferred"), r.get("evidence", ""), r.get("notes", "")] for r in (p05.get("technologies") or [])], center_cols={5})

    ws14 = _init_sheet(specs_by_name["Attack Surface Map"], ["Asset ID", "URL", "Category", "Auth Required", "Environment", "Relationships / Dependencies", "Priority", "Notes"], [12, 38, 20, 16, 16, 34, 14, 34])
    _write_rows(ws14, [[r.get("id", ""), r.get("url", ""), r.get("category", ""), r.get("auth_required", ""), r.get("environment", ""), r.get("relationships", ""), r.get("priority", ""), r.get("notes", "")] for r in (p03.get("assets") or [])], center_cols={1, 4, 7})

    ws15 = _init_sheet(specs_by_name["Web Application Inventory"], ["App ID", "Application / Host", "Base URL", "App Type", "Auth Mechanism", "JS Bundles", "Exposed Sourcemaps", "Security Notes"], [12, 26, 36, 16, 22, 12, 18, 38])
    _write_rows(ws15, [[r.get("id", ""), r.get("name", ""), r.get("url", ""), r.get("app_type", ""), r.get("auth_mechanism", ""), r.get("js_bundles", 0), r.get("exposed_sourcemaps", 0), r.get("notes", "")] for r in (p03.get("web_apps") or [])], center_cols={1, 6, 7})

    ws16 = _init_sheet(specs_by_name["Endpoint Inventory"], ["Endpoint ID", "Path / URL", "Method", "Parameters / Inputs", "Auth Boundary", "Role Scope", "HTTP Status", "Relevant Vulnerability Classes", "Tested Status"], [12, 36, 10, 26, 20, 18, 12, 38, 16])
    _write_rows(ws16, [[r.get("id", ""), r.get("path", ""), r.get("method", "GET"), ", ".join(r.get("params") or []), r.get("auth_boundary", ""), r.get("role_scope", ""), r.get("status", ""), ", ".join(r.get("relevant_vulns") or []), r.get("tested_status", "Mapped")] for r in (p04.get("endpoints") or [])], center_cols={1, 3, 7, 9})
    _add_dropdown(ws16, "I", "Mapped,In Progress,Tested,Blocked/Inaccessible,Skipped")

    ws17 = _init_sheet(specs_by_name["API Inventory"], ["API ID", "Protocol", "Method", "Path / Operation", "Auth Scheme", "Sensitive DTO Fields", "Rate Limit Observed", "Notes"], [12, 12, 10, 36, 22, 30, 18, 36])
    _write_rows(ws17, [[r.get("id", ""), r.get("protocol", "REST"), r.get("method", "GET"), r.get("path", ""), r.get("auth_scheme", ""), ", ".join(r.get("sensitive_fields") or []), r.get("rate_limit", "Unknown"), r.get("notes", "")] for r in (p04.get("apis") or [])], center_cols={1, 2, 3})

    # ==========================================================================
    # SHEETS 18..25: OWASP, Infrastructure & TLS Assessments
    # ==========================================================================
    def _owasp_sheet(name: str, key: str, headers: list[str], widths: list[int]) -> None:
        ws = _init_sheet(specs_by_name[name], headers, widths)
        rows_data = p06_checks.get(key) or []
        _write_rows(ws, [[r.get(k, "") for k in ("id", "control", "endpoint", "test", "result", "finding_id", "evidence", "notes")[:len(headers)]] for r in rows_data], center_cols={1, 5, 6})
        _add_dropdown(ws, "E", "Pass,Fail,Likely,Not Applicable,Blocked")
        _apply_cf(ws, "E")

    _owasp_sheet("Authentication Testing", "authentication", ["Check ID", "Control Area", "Target Endpoint", "Test Performed", "Result", "Linked Finding", "Evidence Ref", "Notes"], [12, 24, 30, 38, 14, 16, 24, 30])
    _owasp_sheet("Authorization Testing", "authorization", ["Check ID", "Boundary Type", "Endpoint", "Role / Context Tested", "Result", "Linked Finding", "Evidence Ref", "Notes"], [12, 24, 30, 36, 14, 16, 24, 30])

    ws20 = _init_sheet(specs_by_name["OWASP Testing Matrix"], ["OWASP Group", "Workstream Domain", "Activated", "Priority", "Rationale", "Assigned Strix Skills", "Target Endpoints"], [20, 30, 12, 16, 44, 36, 36])
    _write_rows(ws20, [[m.get("owasp_group", ""), m.get("domain", ""), "YES" if m.get("activated") else "Skipped", m.get("priority", ""), m.get("rationale", ""), ", ".join(m.get("recommended_skills") or []), ", ".join(m.get("target_endpoints") or [])] for m in (p07.get("modules") or [])], center_cols={3, 4}, row_height=34)

    _owasp_sheet("Injection Assessment", "injection", ["Check ID", "Injection Class", "Endpoint", "Parameter / Safe Check", "Result", "Linked Finding", "Evidence Ref", "Notes"], [12, 22, 30, 38, 14, 16, 24, 30])
    _owasp_sheet("Client-Side Assessment", "client_side", ["Check ID", "Control Area", "Host / Endpoint", "Observed Behavior", "Result", "Linked Finding", "Evidence Ref", "Notes"], [12, 22, 30, 38, 14, 16, 24, 30])
    _owasp_sheet("Server-Side Assessment", "server_side", ["Check ID", "Control Area", "Endpoint", "Verification Method", "Result", "Linked Finding", "Evidence Ref", "Notes"], [12, 22, 30, 38, 14, 16, 24, 30])

    ws24 = _init_sheet(specs_by_name["Infrastructure Assessment"], ["Host / URL", "Category", "Missing / Weak Control", "Observed Value", "Severity", "Status", "Remediation"], [32, 20, 28, 34, 12, 14, 42])
    _write_rows(ws24, [[r.get("url", ""), r.get("category", ""), r.get("control", ""), r.get("observed", ""), str(r.get("severity", "INFO")).upper(), r.get("status", "Open"), r.get("remediation", "")] for r in (p05.get("headers") or [])], center_cols={5, 6})
    _apply_cf(ws24, "E")

    ws25 = _init_sheet(specs_by_name["TLS Assessment"], ["Host:Port", "TLS Version", "Cipher Suite", "Cert CN / SANs", "Expired", "Self-Signed", "HSTS", "Status"], [28, 14, 28, 34, 10, 12, 12, 16])
    _write_rows(ws25, [[r.get("host", ""), r.get("tls_version", ""), r.get("cipher", ""), r.get("cn_san", ""), r.get("expired", "No"), r.get("self_signed", "No"), r.get("hsts", "No"), r.get("status", "Checked")] for r in (p05.get("tls") or [])], center_cols={2, 5, 6, 7, 8})

    # ==========================================================================
    # SHEET 26: Vulnerability Register (Master)
    # ==========================================================================
    ws26 = _init_sheet(
        specs_by_name["Vulnerability Register"],
        ["Finding ID", "Title", "Endpoint", "Severity", "Classification", "CVSS", "CWE", "OWASP", "Confidence", "Business Risk", "SLA", "Evidence Link", "PoC Summary", "Remediation", "Status"],
        [14, 36, 30, 12, 16, 8, 12, 26, 14, 26, 18, 28, 44, 44, 14],
    )
    vr_rows = []
    for f in (p08.get("all_findings") or []):
        fid = f["id"]
        rk = risk_by_fid.get(fid, {})
        ev = ev_by_fid.get(fid)
        ev_rel = f"evidence/{Path(ev['file_path']).name}" if ev and ev.get("file_path") else ""
        ev_cell = ("LINK", ev_rel, ev_rel) if ev_rel else ""
        vr_rows.append([
            fid, f["title"], f"{f.get('method', 'GET')} {f.get('endpoint', '/')}",
            str(f.get("severity", "info")).upper(), f.get("classification", "Unverified"),
            rk.get("cvss_score", f.get("cvss", "")), rk.get("cwe", f.get("cwe", "")),
            rk.get("owasp_web", ""), f.get("confidence", ""), rk.get("business_impact", ""),
            rk.get("remediation_priority", ""), ev_cell,
            str(f.get("poc_description") or f.get("evidence") or "")[:600],
            str(f.get("remediation_steps") or "")[:600], "Open",
        ])
    _write_rows(ws26, vr_rows, center_cols={1, 4, 5, 6, 7, 9, 15}, row_height=46)
    _add_dropdown(ws26, "D", "CRITICAL,HIGH,MEDIUM,LOW,INFO")
    _add_dropdown(ws26, "E", "Confirmed,Likely,Unverified,False Positive,Not Applicable")
    _add_dropdown(ws26, "O", "Open,In Progress,Remediated,Verified,Accepted Risk")
    _apply_cf(ws26, "D")
    _apply_cf(ws26, "E")

    # ==========================================================================
    # SHEET 27: Finding Validation (8-Step)
    # ==========================================================================
    ws27 = _init_sheet(
        specs_by_name["Finding Validation"],
        ["Finding ID", "Title", "1. Discovery", "2. Initial Triage", "3. Investigation", "4. Safe Validation", "5. Evidence", "6. Confidence", "7. FP Elimination", "8. Final Classification"],
        [14, 30, 24, 24, 26, 26, 22, 14, 32, 18],
    )
    _write_rows(ws27, [
        [r["finding_id"], r["title"], r["step1_discovery"], r["step2_initial_triage"], r["step3_technical_investigation"], r["step4_safe_validation"], r["step5_evidence_collection"], r["step6_confidence_assessment"], r["step7_fp_elimination"], r["step8_final_classification"]]
        for r in (p08.get("validation_records") or [])
    ], center_cols={1, 8, 10}, row_height=34)
    _apply_cf(ws27, "J")

    # ==========================================================================
    # SHEET 28: Evidence Management
    # ==========================================================================
    ws28 = _init_sheet(
        specs_by_name["Evidence Management"],
        ["Evidence ID", "Finding ID", "Phase", "Target", "Endpoint", "Method", "Tool Used", "Validation Result", "SHA-256", "Evidence File Link", "Timestamp (UTC)"],
        [16, 14, 10, 26, 28, 10, 20, 16, 22, 32, 24],
    )
    _write_rows(ws28, [
        [ev["evidence_id"], ev.get("finding_id", ""), ev["phase_id"], ev["target"], ev.get("endpoint", ""), ev.get("http_method", ""), ev.get("tool_used", ""), ev.get("validation_result", ""), (ev.get("sha256") or "")[:16] + "…", ("LINK", f"evidence/{Path(ev['file_path']).name}", f"evidence/{Path(ev['file_path']).name}"), ev["timestamp"]]
        for ev in evidence_rows
    ], center_cols={1, 2, 3, 6, 8})
    _apply_cf(ws28, "H")

    # ==========================================================================
    # SHEETS 29..32: Risk, Business Risk, Remediation, Retesting
    # ==========================================================================
    ws29 = _init_sheet(
        specs_by_name["CVSS Risk Assessment"],
        ["Finding ID", "Title", "Classification", "Tech Severity", "CVSS Ver", "Score", "CVSS Vector", "CWE", "OWASP Web", "OWASP API", "ASVS", "MITRE ATT&CK", "Exploitability", "AC", "PR", "Exposure", "Business Impact", "Confidence", "SLA Priority"],
        [14, 32, 14, 13, 9, 8, 34, 12, 26, 26, 14, 16, 14, 10, 10, 22, 26, 14, 22],
    )
    _write_rows(ws29, [
        [r["finding_id"], r["title"], r["classification"], r["technical_severity"], r["cvss_version"], r["cvss_score"], r["cvss_vector"], r["cwe"], r["owasp_web"], r["owasp_api"], r["asvs"], r["mitre_attack"], r["exploitability"], r["attack_complexity"], r["privileges_required"], r["exposure_level"], r["business_impact"], r["confidence"], r["remediation_priority"]]
        for r in (p09.get("cvss_risk_rows") or [])
    ], center_cols={1, 3, 4, 5, 6, 8, 13, 14, 15, 18})
    _apply_cf(ws29, "D")

    ws30 = _init_sheet(specs_by_name["Business Risk Register"], ["Finding ID", "Affected Asset", "Environment", "Technical Severity", "Business Risk", "Compliance Exposure", "Owner", "Target SLA"], [14, 32, 16, 16, 30, 34, 20, 22])
    _write_rows(ws30, [[r["finding_id"], r["asset"], r["environment"], r["technical_severity"], r["business_risk"], r["compliance_exposure"], r["owner"], r["sla"]] for r in (p09.get("business_risk_rows") or [])], center_cols={1, 3, 4})
    _apply_cf(ws30, "D")

    ws31 = _init_sheet(specs_by_name["Remediation Tracker"], ["Finding ID", "Priority SLA", "Title", "Endpoint", "Remediation Steps", "Verification Criteria", "Owner", "Target Date", "Status"], [14, 22, 34, 28, 48, 40, 18, 16, 14])
    _write_rows(ws31, [[r.get("finding_id") or r.get("id") or "", r.get("priority") or "", r.get("title") or "", r.get("endpoint") or "/", r.get("remediation_steps") or "", r.get("verification_criteria") or "", "Unassigned", "TBD", r.get("status") or "Open"] for r in (p09.get("remediation_roadmap") or [])], center_cols={1, 2, 7, 8, 9}, row_height=42)
    _add_dropdown(ws31, "I", "Open,In Progress,Remediated,Verified,Accepted Risk")

    ws32 = _init_sheet(specs_by_name["Retesting Tracker"], ["Finding ID", "Title", "Endpoint", "Original Severity", "Patch Status", "Retest Date", "Retester", "Retest Result", "Retest Evidence", "Notes"], [14, 34, 28, 16, 16, 16, 18, 16, 26, 32])
    _write_rows(ws32, [[f.get("id") or f.get("finding_id") or "", f.get("title") or "", f.get("endpoint", "/"), str(f.get("severity", "")).upper(), "Pending Patch", "", "", "Pending", "", "Baseline open from initial assessment"] for f in (p08.get("confirmed") or [])], center_cols={1, 4, 5, 6, 8})
    _add_dropdown(ws32, "H", "Pending,Fixed,Partially Fixed,Still Vulnerable,Risk Accepted")
    _apply_cf(ws32, "D")
    _apply_cf(ws32, "H")

    # ==========================================================================
    # SHEETS 33..35: False Positives, Assessment Logs, Final Summary
    # ==========================================================================
    ws33 = _init_sheet(specs_by_name["False Positive Register"], ["Finding ID", "Title", "Endpoint", "Original Severity", "Tool / Source", "Rejection Rationale / Counterevidence", "Verified By"], [14, 34, 28, 16, 20, 52, 20])
    _write_rows(
        ws33,
        [
            [
                fp.get("finding_id") or fp.get("id") or "FP-UNKNOWN",
                fp.get("title") or "Untitled Finding",
                fp.get("endpoint") or fp.get("affected_url") or "/",
                str(fp.get("original_severity") or fp.get("severity") or "INFO").upper(),
                fp.get("tool_source") or fp.get("agent_name") or fp.get("source") or "native_strix",
                fp.get("reason") or fp.get("rejection_reason") or "Rejected during validation",
                fp.get("verified_by") or "8-Step Validation Engine",
            ]
            for fp in (p08.get("false_positives") or [])
        ],
        center_cols={1, 4},
    )

    ws34 = _init_sheet(specs_by_name["Assessment Logs"], ["Log #", "Execution ID", "Phase ID", "Tool Name", "Command (Redacted)", "Exit Code", "Started (UTC)", "Ended (UTC)", "Output Path", "Summary"], [10, 20, 10, 18, 48, 10, 22, 22, 32, 34])
    merged_logs = [
        [lg["id"], lg["execution_id"], lg["phase_id"], lg["tool_name"], redact_sensitive(str(lg["command"] or "")), lg["exit_code"], lg["started_at"], lg["ended_at"], lg["output_path"], redact_sensitive(str(lg["summary"] or ""))]
        for lg in tool_logs
    ]
    if hasattr(store, "get_dynamic_tool_executions"):
        seen_eids = {str(lg.get("execution_id") or "") for lg in tool_logs}
        base_idx = len(merged_logs) + 1
        for d_idx, de in enumerate(store.get_dynamic_tool_executions(limit=200)):
            eid_s = str(de.get("exec_id") or "")
            if eid_s and eid_s not in seen_eids:
                merged_logs.append([
                    base_idx + d_idx,
                    eid_s,
                    de.get("methodology_id") or "P06",
                    de.get("tool_name") or "",
                    redact_sensitive(str(de.get("command") or "")),
                    de.get("exit_code", -1),
                    de.get("started_at") or "",
                    de.get("completed_at") or "",
                    de.get("evidence_path") or "",
                    redact_sensitive(f"{de.get('execution_status', '')} | parser={de.get('parser_status', 'ok')} | {de.get('output_summary', '')[:120]}"),
                ])
    _write_rows(ws34, merged_logs, center_cols={1, 3, 6})

    ws35 = _init_sheet(specs_by_name["Final Summary"], ["Section", "Deliverable / Closure Metric", "Status", "Value / Path", "Notes"], [24, 36, 14, 46, 36])
    deps = p11.get("dependencies") or store.get_dependencies()
    _write_rows(ws35, [
        ["Assessment Posture", "Overall Security Posture Grade", "Final", f"{p09.get('posture_grade', 'N/A')} ({score_disp_w})", f"Coverage: {cov_state_w} ({cov_pct_w}%) — Calculated strictly from verified findings & coverage"],
        ["Validation Quality", "Confirmed / Likely / Unverified / False Positives", "Verified", f"{len(p08.get('confirmed') or [])} / {len(p08.get('likely') or [])} / {len(p08.get('unverified') or [])} / {len(p08.get('false_positives') or [])}", "Zero fabricated assessment data"],
        ["Adaptive Reassessment", "Bounded Finding Dependency Graph Entries", "Completed", str(len(deps)), "Bounded to prevent runaway autonomous exploration"],
        ["Master Workbook", "STRIX_ENTERPRISE_VAPT_MASTER.xlsx", "Generated", "35 Enterprise Sheets + Charts + Formulas", "Live formulas, dropdowns, conditional formatting, evidence links"],
        ["Phase 12 Reports", "12 Formal Deliverables (MD / HTML / PDF / CSV / JSON)", "Generated", "reports/", "Executive Summary through Retest Report"],
    ], center_cols={3})

    # Remove initial blank sheet cleanly
    wb.remove(default_ws)

    target_path = out_path or (store.project_dir / "STRIX_ENTERPRISE_VAPT_MASTER.xlsx")
    tmp_path = target_path.with_name("." + target_path.name + ".tmp.xlsx")
    wb.save(str(tmp_path))
    os.replace(tmp_path, target_path)
    return target_path



def build_cli_tool_engine_workbook(
    store: AssessmentStateStore,
    out_path: Path | None = None,
    *,
    regression_results: list[dict[str, Any]] | None = None,
) -> Path:
    """
    Section 14 Excel Integration: Generate `STRIX_CLI_TOOL_INTEGRATION_WORKBOOK.xlsx`
    containing all 10 required Phase 4.9 CLI Tool Integration tables with sanitized cells,
    tool versions, execution IDs, timestamps, and verification references, while keeping
    `STRIX_ENTERPRISE_VAPT_MASTER.xlsx` at its frozen 35-sheet schema.
    """
    from nexus.cli_tool_engine import build_phase49_reporting_tables

    tables = build_phase49_reporting_tables(store, regression_results=regression_results)
    wb = Workbook()
    default_ws = wb.active

    sheet_defs: list[tuple[str, str, list[tuple[str, str, int]]]] = [
        (
            "Tool Inventory",
            "1E3A8A",
            [
                ("Tool ID", "tool_id", 18),
                ("Display Name", "display_name", 24),
                ("Category", "category", 36),
                ("Version", "installed_version", 18),
                ("Executable Path", "executable_path", 36),
                ("Risk", "execution_risk", 12),
                ("Output Parser", "output_parser", 22),
                ("Official Upstream", "official_upstream", 42),
            ],
        ),
        (
            "Tool Installation Status",
            "0F766E",
            [
                ("Tool ID", "tool_id", 18),
                ("Display Name", "display_name", 24),
                ("Primary Status", "primary_status", 20),
                ("All Status Tags", "all_statuses", 28),
                ("Enabled", "enabled", 10),
                ("Install Method", "install_method", 20),
                ("Deprecated", "is_deprecated", 12),
                ("Maintained Alternatives", "maintained_alternatives", 28),
                ("Compatibility Notes", "notes", 48),
            ],
        ),
        (
            "Agent-to-Tool Mapping",
            "4338CA",
            [
                ("Agent ID", "agent_id", 12),
                ("Agent Name", "agent_name", 30),
                ("Team ID", "team_id", 10),
                ("Specialty", "specialty", 28),
                ("Assigned Capabilities", "capabilities", 34),
                ("Configured Tools", "configured_tools", 38),
                ("Installed Tools", "installed_tools", 38),
            ],
        ),
        (
            "Tool Execution History",
            "0369A1",
            [
                ("Execution ID", "exec_id", 20),
                ("Tool", "tool_name", 16),
                ("Version", "tool_version", 16),
                ("Agent", "agent", 16),
                ("Mode", "execution_mode", 24),
                ("Target", "target", 34),
                ("Status", "execution_status", 18),
                ("Exit", "exit_code", 8),
                ("Parser", "parser_status", 16),
                ("Duration (ms)", "duration_ms", 14),
                ("Started (UTC)", "started_at", 24),
                ("Completed (UTC)", "completed_at", 24),
                ("Evidence ID", "evidence_id", 20),
                ("SHA-256 Prefix", "sha256", 26),
            ],
        ),
        (
            "Tool Errors",
            "B91C1C",
            [
                ("Record ID", "record_id", 24),
                ("Execution ID", "exec_id", 20),
                ("Tool", "tool_id", 16),
                ("Agent", "agent_id", 16),
                ("Error Type", "error_type", 24),
                ("Sanitized Detail", "detail", 52),
                ("Timestamp (UTC)", "timestamp", 24),
            ],
        ),
        (
            "Scope Decisions",
            "B45309",
            [
                ("Execution ID", "exec_id", 20),
                ("Tool", "tool_name", 16),
                ("Agent", "agent", 16),
                ("Target", "target", 36),
                ("Execution Mode", "execution_mode", 24),
                ("Scope Verified", "scope_verified", 14),
                ("Policy Decision", "policy_decision", 42),
                ("Timestamp (UTC)", "timestamp", 24),
            ],
        ),
        (
            "Evidence Provenance",
            "047857",
            [
                ("Canonical ID", "canonical_id", 26),
                ("Entity Type", "entity_type", 22),
                ("Canonical Value", "canonical_value", 40),
                ("Discovered By Tools", "discovered_by_tools", 24),
                ("Discovered By Agents", "discovered_by_agents", 24),
                ("Execution IDs", "execution_ids", 28),
                ("First Seen (UTC)", "first_seen_at", 24),
                ("Last Seen (UTC)", "last_seen_at", 24),
            ],
        ),
        (
            "Verification Status",
            "6D28D9",
            [
                ("Verification ID", "verification_id", 20),
                ("Target / Candidate ID", "target_id", 22),
                ("Proposer Agent", "original_agent", 18),
                ("Verifier Agent", "verifier_agent", 18),
                ("Independently Verified", "independent_verified", 18),
                ("Resulting State", "resulting_state", 22),
                ("Seal SHA-256", "seal_sha256", 26),
                ("Verification Notes", "notes", 44),
                ("Created (UTC)", "created_at", 24),
            ],
        ),
        (
            "Coverage Gaps",
            "9A3412",
            [
                ("Gap Type", "gap_type", 26),
                ("Capability / Tool Area", "area", 28),
                ("Status", "status", 24),
                ("Missing / Gated Tool", "missing_primary", 24),
                ("Maintained Fallbacks", "available_fallbacks", 36),
            ],
        ),
        (
            "Regression Test Results",
            "1E293B",
            [
                ("Suite", "suite", 38),
                ("Status", "status", 14),
                ("Passed", "passed", 10),
                ("Failed", "failed", 10),
                ("Skipped", "skipped", 10),
                ("Duration (s)", "duration_sec", 14),
                ("Notes", "notes", 42),
            ],
        ),
    ]

    hdr_font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
    cell_font = Font(name="Calibri", size=9.5, color="0F172A")
    alt_fill = PatternFill("solid", fgColor="F8FAFC")
    _thin_s = Side(style="thin", color="CBD5E1")
    border_thin = Border(left=_thin_s, right=_thin_s, top=_thin_s, bottom=_thin_s)

    def _safe_cell(val: Any) -> Any:
        if isinstance(val, (int, float)):
            return val
        s = redact_sensitive(str(val if val is not None else ""))
        if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
            s = "'" + s
        return s[:4000]

    for title, tab_hex, cols in sheet_defs:
        key = title.lower().replace("-", "_").replace(" ", "_")
        ws = wb.create_sheet(title=title)
        ws.sheet_properties.tabColor = tab_hex
        hdr_fill = PatternFill("solid", fgColor=tab_hex)
        for c_idx, (col_label, _field_k, width) in enumerate(cols, start=1):
            cell = ws.cell(row=1, column=c_idx, value=col_label)
            cell.font = hdr_font
            cell.fill = hdr_fill
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = border_thin
            ws.column_dimensions[get_column_letter(c_idx)].width = width
        ws.row_dimensions[1].height = 24
        ws.freeze_panes = "A2"

        rows_data = tables.get(key) or []
        for r_idx, row_obj in enumerate(rows_data, start=2):
            for c_idx, (_col_label, field_k, _w) in enumerate(cols, start=1):
                c = ws.cell(row=r_idx, column=c_idx, value=_safe_cell(row_obj.get(field_k, "")))
                c.font = cell_font
                c.border = border_thin
                c.alignment = Alignment(vertical="top", wrap_text=True)
                if r_idx % 2 == 1:
                    c.fill = alt_fill

    wb.remove(default_ws)
    rep_dir = store.project_dir / "reports"
    rep_dir.mkdir(parents=True, exist_ok=True)
    target_p = out_path or (rep_dir / "STRIX_CLI_TOOL_INTEGRATION_WORKBOOK.xlsx")
    tmp_p = target_p.with_name("." + target_p.name + ".tmp.xlsx")
    wb.save(str(tmp_p))
    os.replace(tmp_p, target_p)
    return target_p
