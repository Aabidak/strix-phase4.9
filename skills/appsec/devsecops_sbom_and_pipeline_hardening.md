---
name: devsecops_sbom_and_pipeline_hardening
description: DevSecOps and SLSA CI/CD hardening audit covering GitHub Actions/GitLab CI security, SBOM generation, artifact signing, dependency pinning, and automated security gates
---

# DevSecOps, SBOM & CI/CD Pipeline Hardening

Audit software build, test, and deployment pipelines against SLSA and NIST SSDF standards to prevent supply-chain tampering and credential leakage.

## 1. CI/CD Workflow & Runner Security
- Inspect GitHub Actions / GitLab CI workflows for unsafe `pull_request_target` checkouts, script injection via untrusted PR titles/branch names (`${{ github.event.pull_request.title }}`, CWE-78), and overly broad `permissions:` (enforce `permissions: contents: read` by default).
- Pin third-party Actions/ORB/Docker images to full immutable commit SHAs or digests (`@sha256:...`), never mutable tags like `@main` or `:latest`.
- Enforce branch protection, signed commits, required peer review, and isolated ephemeral runners with short-lived OIDC cloud credentials instead of static secrets.

## 2. Automated Security Gates & Provenance
- Verify automated PR gates: SAST (Semgrep/Opengrep), SCA/CVE scanning (Trivy/OSV), secret scanning (Gitleaks/TruffleHog), and IaC linting (Checkov/Trivy).
- Generate CycloneDX/SPDX SBOMs on every release and verify container/artifact signing (Sigstore/Cosign) with admission verification before deployment.
