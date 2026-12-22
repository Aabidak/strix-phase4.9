---
name: vuln-triage-and-remediation
description: >-
  Triage security findings from Strix, SAST/SCA scanners, or manual reviews: verify root
  causes in source code, filter false positives, map CWE/CVSS v3.1 severity, write safe
  remediation patches, and format professional security/bug-bounty reports. Use when the
  user has scanner/Strix output or suspected vulnerabilities to validate, fix, or report.
---

# Vulnerability Triage, Remediation & Reporting

Turn raw scanner or Strix findings into verified root-cause analyses, clean code fixes, and submission-ready reports.

## Workflow

1. **Ingest & Normalize Findings**
   - Read the raw Strix run output, SARIF/JSON scanner report, or user description.
   - Extract target component, endpoint/file, suspected vulnerability class, and claimed evidence.

2. **Root-Cause Verification (Eliminate False Positives)**
   - Inspect the referenced source code, configuration, or HTTP evidence directly.
   - Verify:
     - Is the vulnerable sink actually reachable by an untrusted actor?
     - Are there compensating controls (WAF, strict CORS, CSP, auth middleware, ORM parameterization, rate limits) that block or reduce impact?
     - Classify each item as **Confirmed**, **Needs Manual Verification**, or **False Positive (with reason)**.

3. **Severity & Classification**
   - Assign the exact **CWE ID** (e.g., CWE-639, CWE-89, CWE-918).
   - Estimate **CVSS v3.1** vector and severity (`Critical` / `High` / `Medium` / `Low` / `Informational`) based on realistic impact and prerequisites.

4. **Remediation & Verification**
   - If source code is available in the workspace, propose or apply the **smallest safe fix** addressing the root cause (not just superficial input blacklisting).
   - Add or outline a regression test confirming the vulnerability is closed without breaking normal functionality.

5. **Report Format (Responsible Disclosure / Engineering Ticket)**
   - **Summary & Severity (CVSS / CWE)**
   - **Affected Component / Endpoint / File:Line**
   - **Root Cause**
   - **Minimal Safe Reproduction / Verification Steps**
   - **Business & Security Impact**
   - **Recommended Remediation**
