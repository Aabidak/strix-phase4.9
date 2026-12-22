---
name: source_code_to_live_correlation
description: Authorized source-code security intelligence using opengrep/Semgrep rules, CodeQL review guidance, Gitleaks, TruffleHog, Trivy, Grype, and OSV-Scanner correlated directly with live application endpoints and runtime controls
---

# Source Code Intelligence & Live Application Correlation

When source code access is authorized (open-source repos, white-box bug bounty targets, client codebases, or unpacked authorized sourcemaps), correlate static analysis findings directly with live runtime behavior to eliminate false positives and surface high-impact vulnerabilities.

## 1. Integrated SAST, Secret & SCA Toolchain
1. **Semantic Pattern SAST (`opengrep` with `~/.strix/skill-sources/semgrep-rules`)**:
   - Run `opengrep` (LGPL-2.1 Semgrep-compatible engine) against authorized source directories using curated OWASP/language rulesets to identify auth bypasses, unsafe ORM/SQL queries, SSRF sinks, deserialization, insecure JWT handling, and prototype pollution.
   - For large TypeScript/Java/Go/C# codebases where interprocedural taint analysis is warranted and GitHub CodeQL license terms are satisfied, document targeted `CodeQL` query recommendations alongside `opengrep` findings.
2. **Secret & Credential Exposure Audits (`gitleaks`, `trufflehog`)**:
   - Scan commit history and unpacked bundles for accidentally committed secrets, signing keys, and internal endpoints.
   - **Strict Redaction & Non-Use Policy:** Redact all secret values immediately (`<REDACTED_SECRET:...>`) and NEVER attempt to authenticate with or test discovered credentials without explicit authorization.
3. **Dependency & SBOM Vulnerability Correlation (`osv-scanner`, `trivy`, `grype`)**:
   - Run `osv-scanner` (Google OSV database), `trivy fs`, and `grype` on lockfiles (`package-lock.json`, `yarn.lock`, `requirements.txt`, `go.mod`, `pom.xml`) and container images.
   - **Never report raw CVE scanner output blindly** — correlate every flagged dependency CVE against actual imported functions and live reachable endpoints to prove exploitability before elevating severity.

## 2. Source-to-Live Correlation Workflow (Eliminating Scanner Noise)
1. **Route & Middleware Mapping**: Extract every router definition, auth decorator/middleware, and role guard from source code; compare against the live crawled route table to spot endpoints missing auth middleware or relying only on client-side guards.
2. **Sink-to-Endpoint Tracing**: For every high-signal static finding (e.g., raw SQL query, URL fetch, file write, template render, object lookup by user-supplied ID), trace backwards to the exact HTTP route, parameter name, and required privilege level.
3. **Controlled Live Confirmation**: Confirm on the authorized live environment (using isolated test accounts and non-destructive probes) whether WAF, framework defaults, or upstream middleware mitigate the code-level flaw — separating **Verified Live Vulnerabilities** from **Code-Level Defense-in-Depth Hardening**.
4. **Exact Patch Guidance**: Provide concrete file path, line number, CWE, and minimal safe code diff for remediation.
