---
name: advanced_detection_logging_and_ir_audit
description: Defensive security logging, alerting, SIEM/audit-trail coverage, log-injection prevention, and incident-response readiness audit (OWASP A09:2025)
---

# Advanced Detection Engineering, Logging & Incident-Readiness Audit

Audit security telemetry, audit logs, alerting rules, and incident-response readiness against OWASP A09:2025 (Security Logging and Alerting Failures; CWE-117, CWE-532, CWE-778).

## 1. Audit-Trail Coverage (CWE-778)
Verify structured, tamper-evident logs capture:
- Authentication events (login success/failure, MFA challenges/changes, password resets, token revocations, lockouts).
- Authorization denials (`403 Forbidden`, cross-tenant access attempts, privilege/role mutations, API key creation/revocation).
- High-value business/admin mutations (billing changes, bulk data exports, webhook/SSO configuration updates, user impersonation).
- Consistent context fields on every event: UTC timestamp, `actor_id`, `tenant_id`, source IP (from trusted proxy), `request_id`/`trace_id`, action, target resource ID, and outcome.

## 2. Log Hygiene & Injection Prevention (CWE-117 / CWE-532)
- Confirm structured JSON logging is used (neutralizing newline/CRLF log forging).
- Verify passwords, session cookies, JWTs, `Authorization` headers, API keys, and sensitive PII are **scrubbed/redacted** before log emission and APM/error-tracking export (Sentry, Datadog, OpenTelemetry).

## 3. Detection & Alerting Readiness
- Check whether actionable alerting rules exist for anomalous bursts: credential stuffing / brute-force spikes, impossible travel, sudden API enumeration (`401`/`403`/`404` surges), mass data export, and cloud IAM policy changes.
- Verify logs are shipped off-host to centralized, retention-controlled, append-only storage so local host compromise cannot erase audit history.
