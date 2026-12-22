---
name: advanced_counterevidence_and_report_quality
description: Rigorous root-cause verification, counterevidence analysis, false-positive filtering, CWE/CVSS v3.1 calibration, secret redaction, and actionable remediation reporting
---

# Advanced Counterevidence, Triage & Report Quality Standards

Ensure every reported security finding is grounded in verified root-cause evidence, accurately calibrated in severity, stripped of false positives, and paired with a concrete remediation.

## 1. Evidence & Source-to-Sink Verification Gate
Before elevating any observation to a confirmed finding:
1. **Locate Exact Evidence**: Cite exact file paths + line numbers (white-box) or exact endpoints, HTTP methods, status codes, and observable control gaps (authorized black-box).
2. **Check Upstream & Downstream Controls (Counterevidence)**: Actively search for mitigating controls before concluding a flaw exists — e.g., framework auto-escaping, ORM parameterization, API gateway auth middleware, database RLS, CSP/SameSite cookies, WAF/rate limits, or validation schemas.
3. **Separate Confirmed vs. Informational**:
   - **Confirmed Finding**: Verified missing/broken control with a clear reachable path and concrete impact.
   - **Informational / Hardening Observation**: Defense-in-depth improvement or theoretical risk without a verified reachable path. Never inflate informational findings to High/Critical.

## 2. Severity Calibration (CWE & CVSS v3.1)
- Map every confirmed finding to its primary **CWE identifier** (e.g., CWE-89, CWE-639, CWE-862, CWE-918, CWE-798, CWE-1004, CWE-1104) and realistic **CVSS v3.1** vector based on actual prerequisites (unauthenticated vs. authenticated, low-privilege vs. admin, single-tenant vs. cross-tenant impact).
- Downgrade severity appropriately when exploitation requires pre-existing administrative privileges, physical/local access, or unrealistic user interaction.
- **Anti-Inflation Rules (Mandatory):**
  - **Loopback / Disabled-Login Admin Panels (`CWE-497`):** Disclosing `127.0.0.1` / `localhost` + default DB ports (`5432`, `3306`) when login is hard-disabled server-side and `server` parameters are allowlisted is **Informational (`CVSS 0.0`)**, never Medium.
  - **Empty `/.well-known/` Autoindex & Version Banners (`CWE-548` / `CWE-200`):** Empty `/.well-known/acme-challenge/` listings and client/header version strings (`rcversion`, `Server: LiteSpeed`) without debug dumps or exploitable CVEs are **Informational (`CVSS 0.0`)**. Decode Roundcube `rcversion` integers accurately (`10622` = `1.6.22`, not "version 3"). Separate genuinely EOL components with known upstream CVEs (e.g. RainLoop `<= 1.16.0` / `CVE-2022-29360`) under **`CWE-1104`**.
  - **Standalone Missing `HttpOnly` (`CWE-1004`):** Without a verified live XSS primitive on the same origin, missing `HttpOnly` is **Low (`CVSS 3.7`, `CWE-1004` — NOT `CWE-306` High)**.
  - **Custom `X-*` Header + `SameSite=Strict` Double-Submit (`CWE-352`):** Browser Same-Origin Policy + CORS preflight blocks cross-origin custom headers (`X-Authenticity-Token`); do not report as exploitable CSRF without proving permissive CORS or subdomain cookie-tossing + unsigned-token acceptance.
  - **Login Rate Limits with Upstream WAF/Firewall (`CWE-307`):** When CSF/LFD/WAF CAPTCHA blocks sustained single-IP floods, calibrate missing app-level login rate limits to **Medium (`CVSS 5.3`)** scoped specifically to **per-account (username-keyed)** throttling against distributed multi-IP credential stuffing.

## 3. Secret Redaction & Remediation Quality
- **Mandatory Redaction**: Always redact discovered API keys, tokens, passwords, private keys, and session cookies (e.g., `sk_live_...REDACTED`) in all notes, logs, and final reports.
- **Browser/Protocol-Valid Remediations**: Never recommend setting `HttpOnly` via client-side JavaScript (`document.cookie` / `cookieService.set()`), which RFC 6265 forbids and which breaks JS `tokenGetter` headers; recommend backend HTTP `Set-Cookie: ...; HttpOnly; Secure; SameSite=Strict` authentication paired with a separate non-sensitive anti-CSRF token.
- **Concrete Remediation**: Every confirmed finding must include:
  - Root cause explanation (why the control failed)
  - Minimal, safe code/configuration fix (preferring framework-native parameterized queries, allowlists, strict middleware guards, and least-privilege policies)
  - Verification test case (how engineers can prove the fix works and prevent regressions).
