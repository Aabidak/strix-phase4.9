---
name: static-and-secrets-scan
description: >-
  Run automated defensive static analysis, dependency/CVE scanning, IaC misconfiguration
  checks, and secret detection using installed tools (trivy, gitleaks, trufflehog, and
  ecosystem package auditors). Use when the user asks to scan a project or workspace for
  CVEs, vulnerable dependencies, leaked credentials, or container/IaC issues.
---

# Static, Dependency & Secret Scanning

Run repeatable, non-destructive security scans against a target directory or repository and produce a deduplicated, prioritized remediation list.

## Step 1: Verify Target & Available Scanners

Confirm the target directory path, then check available scanners:

```bash
for t in trivy gitleaks trufflehog semgrep bandit pip-audit npm; do
  command -v "$t" >/dev/null 2>&1 && echo "available: $t"
done
```

## Step 2: Secret & Credential Detection

Run non-destructive secret scans (redact actual secret values in your summary):

```bash
# Scan working tree + git history with Gitleaks
gitleaks detect --source "<TARGET_DIR>" --no-banner --redact --report-format json --report-path /tmp/gitleaks-report.json || true

# Scan filesystem with TruffleHog (no verification network calls unless explicitly requested)
trufflehog filesystem "<TARGET_DIR>" --no-verification --json > /tmp/trufflehog-report.jsonl 2>/dev/null || true
```

## Step 3: Dependency CVEs & IaC Misconfigurations (Trivy)

```bash
# Filesystem scan for OS/language dependencies (CVEs) + IaC misconfigurations
trivy fs --scanners vuln,misconfig --severity HIGH,CRITICAL --format json --output /tmp/trivy-report.json "<TARGET_DIR>"
```

If lockfiles exist, also check native ecosystem auditors when available:
- Node.js (`package-lock.json` / `pnpm-lock.yaml`): `npm audit --json`
- Python (`requirements.txt` / `pyproject.toml`): `pip-audit` (if installed)
- Go (`go.mod`): `govulncheck ./...` (if installed)

## Step 4: Triage & Summarize

1. Parse `/tmp/trivy-report.json`, `/tmp/gitleaks-report.json`, and `/tmp/trufflehog-report.jsonl`.
2. Deduplicate overlapping findings across tools.
3. For each finding, report:
   - **Secrets:** File path, line number, detector type, and **redacted** preview + rotation/git-history cleanup guidance.
   - **CVEs:** Package, installed version, fixed version, CVE ID, CVSS severity, and whether the vulnerable code path is reachable.
   - **Misconfigs:** File, rule ID, risk, and exact config fix.
4. Clean up temporary `/tmp/*-report.*` files when done if the user does not need them archived.
