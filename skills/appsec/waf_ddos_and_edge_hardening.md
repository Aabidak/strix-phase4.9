---
name: waf_ddos_and_edge_hardening
description: Defensive Cloudflare, CDN, WAF, and edge security posture audit covering origin lockdown, mTLS/authenticated origin pulls, cache poisoning, bot management, and rate-limit rules
---

# WAF, DDoS & Edge Security Hardening Audit

Audit CDN/WAF edge layers (Cloudflare, AWS WAF/CloudFront, Fastly, Nginx) to ensure edge protections cannot be bypassed or abused.

## 1. Origin Lockdown & Bypass Prevention
- Verify the origin server rejects direct internet traffic on ports `80`/`443` and accepts connections **only** from trusted CDN/WAF IP ranges, Cloudflare Tunnel, or Authenticated Origin Pulls (mTLS).
- Check historical DNS records, SSL certificate SANs, SPF/MX records, and error pages for leaked origin IP addresses.
- Verify trusted proxy header handling (`CF-Connecting-IP`, `X-Forwarded-For`) strips untrusted client-supplied values so rate limits and audit logs cannot be spoofed.

## 2. Web Cache Poisoning, Cache Deception & WAF Rules
- Audit CDN caching rules to ensure dynamic authenticated responses and API endpoints send `Cache-Control: no-store, private` and cannot be cached via path-confusion suffixes (`/profile/nonexistent.css`, Web Cache Deception, CWE-525).
- Verify unkeyed headers (`X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`) are not reflected into cached HTML/redirects (Web Cache Poisoning, CWE-444).
- Confirm WAF managed rulesets (OWASP Core Rule Set), per-endpoint rate-limiting rules (auth/OTP/API), request body size caps, and DDoS protections are enabled in **Block** mode (not passive Log-only) with minimal overly broad bypasses.
