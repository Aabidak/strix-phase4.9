---
name: offline-semgrep-security-rules-audit
description: Run 100% offline, zero-upload white-box SAST audits using the local official semgrep/semgrep-rules repository (2,194+ rule files across 25+ languages including Python, JS/TS, Java, Kotlin, Swift, Go, PHP, Ruby, C, Dockerfile, Terraform, YAML/K8s).
domain: appsec
category: static_analysis
standards:
  - OWASP Top 10
  - OWASP MASVS v2.1
  - CWE Top 25
tools:
  - semgrep
  - mobsfscan
  - bandit
  - gitleaks
---

# Offline Semgrep Security Rules Audit

## Objective
Run fast, deterministic, **100% offline** white-box static code security audits against authorized repositories, decoded mobile source (`jadx`), or IaC manifests using the locally mapped `semgrep/semgrep-rules` repository at `$STRIX_CTF_HOME/external_knowledge/semgrep-rules`.

## Local Rule Pack Paths (Zero Cloud Upload)
- **Python:** `$STRIX_CTF_HOME/external_knowledge/semgrep-rules/python/lang/security` (plus `django/security`, `flask/security`, `fastapi/security`)
- **JavaScript / TypeScript:** `$STRIX_CTF_HOME/external_knowledge/semgrep-rules/javascript/lang/security` & `typescript/`
- **Java / Android / Kotlin:** `$STRIX_CTF_HOME/external_knowledge/semgrep-rules/java/lang/security` & `kotlin/lang/security`
- **iOS / Swift:** `$STRIX_CTF_HOME/external_knowledge/semgrep-rules/swift/`
- **Go / PHP / Ruby / C / C#:** `$STRIX_CTF_HOME/external_knowledge/semgrep-rules/{go,php,ruby,c,csharp}/lang/security`
- **Containers / IaC / K8s:** `$STRIX_CTF_HOME/external_knowledge/semgrep-rules/{dockerfile,terraform,yaml}/security`

## Execution Pattern
Always run with `--metrics=off --json` and targeted language packs rather than scanning every language at once:
```bash
$STRIX_CTF_HOME/tools-venv/bin/semgrep scan \
  --config $STRIX_CTF_HOME/external_knowledge/semgrep-rules/python/lang/security \
  --json --metrics=off /path/to/authorized/repo
```

## Verification & Triage
- Treat every static match as a **candidate** until dataflow (untrusted source → unguarded sink) is confirmed in source code.
- Cite exact `check_id`, file path, line number, CWE, and minimal safe remediation patch.
