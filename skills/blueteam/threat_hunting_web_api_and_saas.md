---
name: threat_hunting_web_api_and_saas
description: Defensive threat hunting across web, API, WAF/CDN, and SaaS application logs to detect BOLA scraping, credential stuffing, session hijacking, and payment/webhook abuse
---

# Threat Hunting: Web, API & SaaS Telemetry

Hunt proactively across CDN/WAF logs, API gateway logs, and application audit trails to spot active abuse and stealthy post-auth threats.

## 1. High-Signal Web & API Hunt Hypotheses
- **BOLA / Sequential Scraping (`T1530`)**: Single authenticated session querying high volumes of distinct resource IDs (`user_id`, `order_id`, `school_id`, `certificate_code`) with elevated `403`/`404` ratios or sequential/incremental access patterns.
- **Session Hijacking & Token Replay (`T1550`)**: Same session cookie or JWT `jti` appearing simultaneously from multiple ASNs, countries, or mismatched TLS/User-Agent fingerprints.
- **Auth & Reset Abuse (`T1110`)**: Distributed low-and-slow login/OTP attempts across many IPs targeting one account, or spikes in password-reset/verification requests with anomalous `Host` / `Origin` headers.
- **Billing & Business-Logic Abuse**: Repeated failed webhook signature checks, rapid coupon/referral/trial redemptions from correlated devices/IPs, or unusual bursts on export/admin endpoints.

## 2. Hunt Verification & Detection Conversion
- Correlate WAF logs (`CF-Ray`, client ASN, bot score) with backend API auth logs (`user_id`, `tenant_id`, status code, response size).
- Convert every confirmed pattern into an automated SIEM alert with low-noise thresholds and clear containment steps.
