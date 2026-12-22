---
name: ai_agentic_cloud_zero_trust_threat_model
description: Advanced threat modeling for AI/LLM/Agentic systems (MITRE ATLAS, OWASP LLM Top 10 2025, MAESTRO 7-layer agentic model) combined with Cloud-Native, Kubernetes, Zero-Trust IAM, and CI/CD Supply Chain architectures
---

# AI/Agentic (MITRE ATLAS + OWASP LLM 2025 + MAESTRO) & Cloud-Native Zero-Trust Threat Modeling

Apply this module whenever a target includes **LLM/AI endpoints, RAG/vector stores, MCP/tool-calling agents, multi-agent workflows, cloud infrastructure (AWS/GCP/Azure), Kubernetes/containers, or CI/CD pipelines**.

---

## Part A — AI, LLM & Agentic Threat Modeling (MAESTRO 7 Layers + MITRE ATLAS + OWASP LLM 2025)

Decompose and analyze across all **7 MAESTRO Architectural Layers**:
1. **L1 Foundation Models:** Model extraction/inversion (`AML.T0024`), jailbreaks (`AML.T0054`), unsafe system prompt trust (`LLM07`), hallucination/misinformation in high-stakes decisions (`LLM09`), unbounded token/reasoning DoS (`LLM10`).
2. **L2 Data Operations & RAG/Vector DB:** Indirect prompt injection embedded in retrieved docs/tickets/webpages (`LLM01`, `AML.T0051`), cross-tenant vector retrieval leakage (`LLM08` — missing ACL metadata filtering before similarity search!), training/RAG poisoning (`LLM04`, `AML.T0020`), PII/secret memorization & leakage (`LLM02`).
3. **L3 Agent Framework, Skills & MCP/Tools:** Excessive agency (`LLM06`) — over-privileged tools (shell, SQL, HTTP, email, git write) without strict JSON schema validation, path/domain allowlists, or human-in-the-loop (HITL) confirmation; malicious skill/plugin/MCP server rug-pull & tool-description poisoning (`LLM03`).
4. **L4 Deployment & Sandbox Infrastructure:** Sandbox/container escape from code-interpreter tools, SSRF via web-fetch/browser tools into VPC/IMDS, shared credential env vars exposed to agent shell subprocesses.
5. **L5 Evaluation & Observability:** Blind spots in prompt/tool-call audit trails, log injection, PII/secret leakage into third-party LLM telemetry/tracing platforms.
6. **L6 Security & Compliance:** Missing dual-tier input/output guardrails, improper output handling (`LLM05` — rendering LLM Markdown/HTML/SQL/shell output directly into DOM/DB/exec sinks causing XSS/SQLi/CMDi).
7. **L7 Multi-Agent Ecosystem:** Confused-deputy attacks across agent-to-agent delegation, untrusted subagent response spoofing, privilege escalation via shared memory/message board poisoning.

---

## Part B — Cloud-Native, Kubernetes, Zero-Trust IAM & Supply Chain Threat Modeling

Systematically model every cloud/infra boundary:
1. **Identity & IAM Privilege Escalation Paths (MITRE ATT&CK Cloud):**
   - Over-permissive wildcards (`iam:PassRole`, `sts:AssumeRole`, `kms:Decrypt`, `s3:*`, GCP `roles/editor`, Azure `Contributor`).
   - Cross-account / OIDC federation trust policy gaps (missing `sub` claim restriction on GitHub Actions OIDC -> any repo can assume prod role!).
   - Long-lived static keys vs. short-lived workload identity (IRSA / Workload Identity Federation / SPIFFE).
2. **Kubernetes & Container Runtime:**
   - Privileged pods, `hostPath`/`hostNetwork`/`hostPID`, writable rootfs, `SYS_ADMIN`/`NET_RAW` capabilities, exposed kubelet/metrics/etcd, permissive `ClusterRoleBinding`, missing `NetworkPolicy` allowing lateral movement across namespaces.
3. **Cloud Data & Network Perimeter:**
   - Public or cross-account S3/GCS/Azure Blob buckets, unencrypted snapshots/backups, SSRF to `169.254.169.254` / `metadata.google.internal` (enforce IMDSv2 + hop-limit=1), unauthenticated internal Redis/Elasticsearch/Kafka/Prometheus/Grafana/Admin panels.
4. **Software Supply Chain & CI/CD (SLSA / OWASP CICD Top 10):**
   - Pull-request workflow injection (`pull_request_target` + untrusted checkout), unpinned third-party GitHub Actions (tag vs commit SHA), dependency confusion on private package scopes, unsigned container images, secrets leaked in build logs/artifacts/image layers.

---

## Required Verification & Output Mapping
For each identified AI or Cloud threat, tie it directly to:
- Exact MITRE ATLAS (`AML.Txxxx`) / ATT&CK (`Txxxx`) / OWASP LLM (`LLM01`–`LLM10`) / CWE identifier
- Concrete proof-of-concept verification test (non-destructive)
- Zero-trust chokepoint control (least-privilege IAM, tenant-scoped vector ACLs, egress allowlist, HITL tool gate, strict output encoding, pinned SHA/SLSA provenance).
