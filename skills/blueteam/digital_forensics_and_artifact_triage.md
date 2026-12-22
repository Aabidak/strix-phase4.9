---
name: digital_forensics_and_artifact_triage
description: Defensive DFIR methodology for Linux, web, and cloud artifact triage covering timeline reconstruction, persistence checks, log correlation, and IOC extraction
---

# Digital Forensics & Artifact Triage (DFIR)

Analyze compromised or suspicious hosts, containers, web logs, and cloud audit trails defensively to establish exact root cause, dwell time, and scope of access.

## 1. Evidence Preservation & Timeline Construction
- Record SHA-256 hashes of collected forensic archives/logs and normalize all timestamps to **UTC** before correlating across hosts, reverse proxies, databases, and cloud providers.
- Construct a unified chronological timeline: initial ingress event → execution/lateral activity → privilege/identity changes → data access/egress.

## 2. High-Signal Host & Application Artifacts (Linux / Cloud)
- **Execution & Persistence**: Inspect systemd units (`/etc/systemd/system`, `~/.config/systemd/user`), cron/at jobs, shell RC/profile scripts, authorized SSH keys (`~/.ssh/authorized_keys`), PAM configs, LD_PRELOAD, and recently modified binaries/packages.
- **Authentication & Web Logs**: Correlate `/var/log/auth.log` / `journalctl`, Nginx/Apache/Cloudflare access logs, application error logs, and database audit logs for anomalous user agents, unexpected `POST`/`PUT` endpoints, or privilege escalations.
- **Cloud Control Plane**: Correlate CloudTrail / GCP Audit / Entra ID logs by principal ARN, access key ID, source IP, and user agent.

## 3. Reporting & Threat Intelligence Output
- Produce a structured DFIR summary with verified UTC timeline, root-cause entry vector, impacted accounts/data, extracted IOCs (IPs, hashes, domains, user agents — with all secrets/PII redacted), and hardening fixes.
