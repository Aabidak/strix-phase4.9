---
name: advanced_supply_chain_and_cicd_audit
description: Defensive software supply chain, CI/CD pipeline (GitHub Actions/GitLab CI), dependency/SCA, lockfile integrity, and build provenance audit
---

# Advanced Software Supply Chain & CI/CD Security Audit

Audit build pipelines, dependency graphs, package registries, and deployment workflows against OWASP A03/A08:2025 (Software Supply Chain & Integrity Failures; CWE-494, CWE-829, CWE-1395).

## 1. CI/CD Workflow Hardening (GitHub Actions / GitLab CI)
- **Least-Privilege `GITHUB_TOKEN`**: Confirm workflows declare explicit minimal `permissions:` (e.g., `contents: read`) at top level instead of inheriting write-all defaults.
- **Action Pinning**: Third-party actions should be pinned to full 40-character commit SHAs rather than mutable branch/tag refs (`@v4`, `@main`).
- **Untrusted Input Injection**: Inspect `run:` shell steps for direct interpolation of untrusted event fields (`${{ github.event.pull_request.title }}`, `head_ref`, `comment.body`, `issue.title`) — pass values via `env:` variables with proper shell quoting instead.
- **`pull_request_target` & Fork Safety**: Flag any workflow using `pull_request_target` that checks out untrusted fork code (`github.event.pull_request.head.sha`) while holding write permissions or repository secrets.

## 2. Dependency, Lockfile & Registry Hygiene
- Verify lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `Cargo.lock`, `go.sum`) are committed and CI uses frozen installs (`npm ci`, `uv sync --frozen`, `pip install --require-hashes`).
- Audit private/internal package names against dependency confusion risks (scoped registries, `.npmrc` / `pip.conf` index scoping, explicit private registry configuration).
- Run automated SCA (`trivy fs`, `npm audit`, `pip-audit`, `cargo audit`, `govulncheck`) and separate **reachable/exploitable CVEs** from dev-only or unreachable transitive alerts.

## 3. Artifact Integrity & Secret Scanning
- Verify release binaries, container images, and SBOMs are signed (Sigstore/Cosign, SLSA provenance) and verified before deployment.
- Scan repository history and build configs with `gitleaks` / `trufflehog` (redacting any discovered credentials before reporting and recommending immediate rotation + revocation).
