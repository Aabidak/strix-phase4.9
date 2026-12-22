---
name: program_scope_and_vrt_governance
description: Program-specific bug bounty governance using ~/.strix/bugbounty/programs profiles, strict asset scope validation, official Bugcrowd VRT priority mapping, rate-limit enforcement, and out-of-scope exclusion compliance
---

# Program-Specific Intelligence, Scope Governance & Bugcrowd VRT Calibration

Every bug bounty assessment MUST begin with verified program intelligence and strict scope enforcement.

## 1. Program Profile Initialization (Mandatory Before Active Testing)
Maintain a dedicated profile in `~/.strix/bugbounty/programs/<slug>.json` via `strix-bounty program` recording all 12 governance dimensions:
1. Program name & official program URL
2. Platform (`hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `direct`)
3. Authorized domains (exact & wildcard rules)
4. Authorized applications (web, API, mobile)
5. Explicitly excluded assets (always take precedence over wildcards)
6. Accepted vulnerability categories
7. Out-of-scope vulnerability categories
8. Testing restrictions (non-destructive, test-account-only, no DoS/social engineering)
9. Rate limits (`max_requests_per_second`, `max_concurrency`, custom researcher header)
10. Automation policy (`allowed`, `limited_rate_controlled`, `manual_only`)
11. Reporting requirements & severity rubric
12. Published reward tiers (when disclosed)

## 2. Zero-Assumption Recon Rule
- **NEVER assume that a subdomain, IP, S3 bucket, staging host, or API endpoint discovered through reconnaissance is automatically in scope.**
- Run `strix-bounty program check-scope <slug> <asset>` or `strix-bounty program filter-recon <slug> <file>` on every discovered host before sending active requests.
- Reject and log `OUT_OF_SCOPE_EXCLUDED` and `OUT_OF_SCOPE_UNLISTED` assets cleanly without touching them.

## 3. Official Bugcrowd VRT & Impact Prioritization
- Query the official locally indexed Bugcrowd VRT (`strix-bounty vrt-lookup "<vulnerability>"` or `strix-kb search`) to calibrate baseline priority (`P1`–`P5`) and CWE mapping.
- Immediately deprioritize or filter out categories marked `P5` (Informational) or listed in the program's `out_of_scope_categories` (such as missing best-practice headers without impact, clickjacking on non-sensitive pages, or unchained Self-XSS) unless chained into a demonstrated P1–P3 impact.
- Respect `automation_policy`: if `manual_only`, disable automated fuzzers (`ffuf`, `nuclei`, `dalfox`) completely and rely solely on passive analysis + targeted manual requests.
