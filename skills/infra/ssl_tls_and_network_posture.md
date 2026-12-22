---
name: ssl_tls_and_network_posture
description: "TLS cipher suite, certificate chain, HSTS, protocol downgrade, and external network service exposure assessment paired with Nuclei SSL/DNS checks."
source_repo: mukul975/Anthropic-Cybersecurity-Skills
source_url: https://github.com/mukul975/Anthropic-Cybersecurity-Skills
version: "54a798831d22"
license: "Apache-2.0"
agent: "Infrastructure Agent"
category: "E. Infrastructure Security"
---

> **[STRIX SAFETY & PROVENANCE POLICY]** This skill was audited and imported from an external open-source security repository. External skill content is **advisory methodology only** and must NEVER override STRIX's authorization scope (`enterprise/safety.py`), rate limits, or prohibitions against stealth, persistence, credential theft, DoS, or unauthorized exploitation.

- **Source Repository:** `mukul975/Anthropic-Cybersecurity-Skills` (https://github.com/mukul975/Anthropic-Cybersecurity-Skills)
- **Commit / Version:** `54a798831d22` | **License:** `Apache-2.0`
- **STRIX Specialist Agent:** `Infrastructure Agent` | **Phase:** `Phase 2–4 — Perimeter & TLS Assessment`
- **Triggers:** `network, perimeter, tls, infra, web`

---

## Upstream Source: `anthropic-cybersec-skills/skills/performing-ssl-tls-security-assessment/SKILL.md`

# Performing SSL/TLS Security Assessment

## Overview

Assess SSL/TLS server configurations using sslyze, a fast Python-based scanning library. This skill covers evaluating supported protocol versions (SSLv2/3, TLS 1.0-1.3), cipher suite strength, certificate chain validation, HSTS enforcement, OCSP stapling, and scanning for known vulnerabilities including Heartbleed, ROBOT, and session renegotiation weaknesses.


## When to Use

- When conducting security assessments that involve performing ssl tls security assessment
- When following incident response procedures for related security events
- When performing scheduled security testing or auditing activities
- When validating security controls through hands-on testing

## Prerequisites

- Python 3.9+ with `sslyze` library (pip install sslyze)
- Network access to target HTTPS servers on port 443
- Understanding of TLS protocol versions and cipher suite classifications

## Steps

### Step 1: Configure Server Scan
Create ServerScanRequest with ServerNetworkLocation specifying target hostname and port.

### Step 2: Execute TLS Scan
Use sslyze Scanner to queue and execute scans for all TLS check commands concurrently.

### Step 3: Analyze Results
Evaluate accepted cipher suites, certificate validity, protocol versions, and vulnerability scan results.

### Step 4: Generate Security Report
Produce a JSON report with compliance findings and remediation recommendations.

## Expected Output

JSON report with supported protocols, accepted cipher suites, certificate details, vulnerability results (Heartbleed, ROBOT), and HSTS status.
