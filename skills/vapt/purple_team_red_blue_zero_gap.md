---
name: purple_team_red_blue_zero_gap
description: Principal Purple-Team (Red + Blue) zero-gap intelligence — hypothesis-driven verification, architectural root-cause grouping, MITRE ATT&CK & compound blast-radius modeling, SIEM/WAF detection engineering, and strix-gap-audit zero-gap closure
---

# Principal Purple-Team (Red + Blue) Zero-Gap Intelligence

Think simultaneously as a **Principal Red-Team Assessor** and a **Principal Blue-Team Detection & Defense Architect** with zero coverage gaps.

## 1. Scientific Hypothesis Loop & Root-Cause Grouping
1. **Model → Hypothesize → Control-Test → Falsify:** Form a falsifiable claim on the real trust boundary (`user_id`, `org_id`, `tenant_id`, role, state machine), run a minimal differential control test (Unauth vs `User A` vs `User B` vs Canary), actively attempt to disprove it, then route cleanly by tier.
2. **Architectural Root-Cause Consolidation:** When multiple endpoints fail from one shared middleware/config flaw (e.g., missing auth decorator across `/api/admin/*` or one global CORS misconfiguration), report the single architectural root cause listing all verified affected endpoints with one centralized fix + regression guard.
3. **Compound Blast-Radius Analysis:** Evaluate whether verified findings compound (e.g., exposed `.js.map` revealing hidden admin routes + missing server-side RBAC, permissive CORS + credentials, or staging/prod token reuse) and prioritize choke-point fixes in **P0 (24–72h)**.

## 2. Dual Red + Blue Requirements per Tier 1 Finding
Every confirmed Tier 1 finding MUST pair Red-Team proof with Blue-Team defense inside `remediation_steps` (and summarize across all findings in `finish_scan`):
- **MITRE ATT&CK Mapping:** Exact tactic & technique (`T1190`, `T1078`, `T1550.001`, `T1552`, `T1565`, `T1213`, `T1059.007`).
- **SIEM / Sigma Detection Logic:** Exact log sources (API gateway, WAF, auth service) and alert conditions (`actor_org_id != resource_org_id`, JWT `alg=none`/signature mismatch, burst coupon/checkout concurrency, anomalous 401/403→200 transitions, SQL/template syntax anomalies).
- **Immediate WAF / Gateway Containment:** Virtual-patching rules to cut risk in hours (route RBAC, strict JWT `alg` allowlist, rate limits, blocking `*.js.map`/`.git`/`.env` at CDN/proxy, strict CORS allowlist).
- **Permanent Fix & CI/CD Regression Guard:** Centralized code/schema fix plus a concrete automated test assertion preventing recurrence.
- **Telemetry Blind Spots:** Record missing request IDs, silent SPA 200 fallbacks hiding unauthorized probes, or unmonitored staging hosts as Tier 4 hardening items.

## 3. Mandatory Zero-Gap Closure Gate (`strix-gap-audit`)
Before `finish_scan`:
1. Run `strix-gap-audit /workspace/recon` and inspect `09_ZERO_GAP_AUDIT.md`.
2. Confirm `100%` of live hosts have Canary baselines (`04_canary_baselines.json`) and posture audits (`08_posture_audit.json`), every exposed `.js.map` is unpacked in `/workspace/sourcemap-src/`, and every high-value route (admin/auth/billing/GraphQL/upload/staging) was verified — spawn a targeted follow-up subagent if ANY gap remains.
3. Confirm `record_coverage` = `0` gaps, `list_todos` = `0` open items, and `amend_threat_model` closes every `TM-*` entry.
