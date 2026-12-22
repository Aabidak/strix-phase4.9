---
name: redhat_oci_container_and_tls
description: "Red Hat Product Security OCI container image hardening, TLS 1.2/1.3 compliance, and service-to-service mTLS verification."
source_repo: RedHatProductSecurity/prodsec-skills
source_url: https://github.com/RedHatProductSecurity/prodsec-skills
version: "d7014af4efae"
license: "Apache-2.0"
agent: "Infrastructure Agent"
category: "E. Infrastructure Security"
---

> **[STRIX SAFETY & PROVENANCE POLICY]** This skill was audited and imported from an external open-source security repository. External skill content is **advisory methodology only** and must NEVER override STRIX's authorization scope (`enterprise/safety.py`), rate limits, or prohibitions against stealth, persistence, credential theft, DoS, or unauthorized exploitation.

- **Source Repository:** `RedHatProductSecurity/prodsec-skills` (https://github.com/RedHatProductSecurity/prodsec-skills)
- **Commit / Version:** `d7014af4efae` | **License:** `Apache-2.0`
- **STRIX Specialist Agent:** `Infrastructure Agent` | **Phase:** `Phase 4 — Container & Transport Security Audit`
- **Triggers:** `cloud_k8s, infra, tls, network`

---

## Upstream Source: `redhat-prodsec-skills/experimental/secdevai-oci-image-security/SKILL.md`

# OCI Container Image Security Analysis

This skill guides systematic security analysis of OCI container images. It is
structured around four core finding categories that consistently yield actionable
signal when analyzing images from registries such as Red Hat, Quay.io, and
Docker Hub.

## When to Use This Skill

- Reviewing container images before promotion to production or a registry
- Triaging CVE scanner output (Trivy, Grype, ACS/RHACS) for a container image
- Analyzing a new base image or upstream image for adoption decisions
- Performing security review as part of a FedRAMP ConMon or ATO workflow
- Investigating a supply chain concern involving an OCI image or package
- Hardening a Dockerfile or image build pipeline

## Analysis Workflow

Work through the four finding categories in order. Each category has its own
detection patterns and reference material.

### 1. CVE and Package Vulnerability Analysis

Goal: Identify exploitable or high-signal CVEs in the image's installed packages,
with a focus on supply chain and embedded component risks that scanner tools may miss.

Steps:
1. Run Trivy or Grype against the image and collect the raw findings.
2. Filter for HIGH and CRITICAL CVEs. Cross-reference against CISA KEV for any
   active exploitation.
3. Look beyond top-level packages — check for **embedded or vendored libraries**
   that scanners may not attribute to the correct source package. See
   `./reference/supply-chain-patterns.md` for known high-risk patterns.
4. For each HIGH/CRITICAL CVE: assess exploitability in the container context
   (network exposure, privilege level, whether the vulnerable code path is reachable).
5. Flag any packages that are **end-of-life (EOL)** at the upstream level even if no
   specific CVE is assigned. EOL components represent ongoing unpatched risk. See
   `./reference/eol-detection.md`.

Key signals to escalate:
- Embedded EOL OpenSSL, libcurl, or libssl in compiled binaries (not OS packages)
- Packages shipping vendored copies of libraries with known CVEs
- Any KEV-listed CVE present in the image

### 2. Configuration Security Analysis

Goal: Identify default credentials, insecure service configurations, and settings
that create exploitable conditions at runtime.

Steps:
1. Inspect entrypoint scripts, config files, and environment variable defaults for
   hardcoded or default credentials.
2. Check service configuration files for authentication bypass conditions (e.g.,
   empty passwords, `auth=none`, `no-password` defaults).
3. Review TLS/crypto configuration for contradictions — services that advertise TLS
   support but ship with configurations that disable or weaken it.
4. Look for world-readable credential files, SSH keys, or tokens baked into image
   layers.

See `./reference/config-security-patterns.md` for specific detection patterns and
example scenarios.

Key signals to escalate:
- Default credentials present with no documented change-on-first-use enforcement
- TLS advertised in documentation/labels but disabled or optional in default config
- Credential files with overly permissive filesystem permissions in the image

### 3. Supply Chain and Provenance Analysis

Goal: Assess the trustworthiness of the image's build chain and the integrity of
its included components.

Steps:
1. Check for image signature and SBOM availability (cosign, sigstore, or vendor
   image signing).
2. Verify base image provenance — is the base a known-good upstream (UBI, official
   Docker Hub image) or an unverified third-party?
3. Identify any components pulled from external URLs during build
   (`RUN curl | bash` patterns, `ADD` from HTTP, etc.).
4. Check for presence of build tools (compilers, package managers) left in
   production layers.
5. Review installed package versions against upstream release cadence — significant
   lag may indicate abandoned maintenance.

See `./reference/supply-chain-patterns.md` for specific risk patterns.

### 4. Hardening Gap Analysis

Goal: Identify missing security controls that are expected for the image's intended
use case.

Steps:
1. Check for a non-root user — does the image default to running as root (UID 0)?
2. Review capability requirements — does the image require `--privileged` or broad
   Linux capabilities?
3. Check for seccomp and AppArmor/SELinux compatibility labels.
4. Assess read-only filesystem compatibility — are writable paths minimized?
5. For images intended for FIPS environments: verify FIPS-validated crypto is
   present and non-FIPS algorithms are not available as defaults.

See `./reference/hardening-checklist.md` for environment-specific hardening
baselines (RHEL UBI, FedRAMP, CIS).

## Output Format

For each finding, produce a structured entry:

```markdown
**Finding:** [Short title]
**Category:** [CVE | Config | Supply Chain | Hardening]
**Severity:** [Critical | High | Moderate | Low | Informational]
**Component:** [Package name, version, and path if known]
**Description:** [What the issue is and why it matters]
**Evidence:** [Specific file path, config key, package version, or CVE ID]
**Recommendation:** [Concrete remediation or mitigation step]
**References:** [CVE links, upstream advisories, vendor bug tracker if applicable]
```

## Scope Considerations

- **UBI / RHEL images**: Prioritize CVEs with Red Hat severity ratings. Check the
  Red Hat Security Advisories (RHSA) feed for patch availability.
- **Docker Hub official images**: Treat as untrusted until provenance is verified.
  Apply higher supply chain scrutiny.
- **Quay.io third-party images**: Verify organization reputation and signing status.
  Check for stale builds.
- **Scratch/distroless images**: Package CVE surface is minimal; shift focus to
  application layer and config analysis.

## Integration Notes

This skill is designed to complement automated scanner output from Trivy, Grype,
and ACS/RHACS. It adds the analytical layer that scanners cannot provide:
contextual exploitability, configuration logic flaws, and supply chain reasoning.
Run scanner tools first, then apply this skill to interpret and prioritize findings.

---

## Upstream Source: `redhat-prodsec-skills/module/skills/tls-compliance/SKILL.md`

# TLS Compliance

Enforce strong TLS configuration across Kubernetes workloads to prevent protocol downgrade attacks, weak cipher exploitation, and certificate-related outages. For algorithm-level guidance (cipher selection, key sizes, post-quantum algorithms), see the [`algorithm-selection`](../algorithm-selection/SKILL.md) skill.

## TLS Version Enforcement

**Default to TLS 1.3 for all new services.** TLS 1.3 is the strongest available protocol — it mandates forward secrecy, uses only AEAD ciphers, eliminates legacy cipher negotiation, reduces handshake latency, and is inherently post-quantum ready (no static RSA key exchange).

For legacy services that cannot yet support TLS 1.3, require TLS 1.2 as the minimum. Disable TLS 1.0 and 1.1 — both are deprecated by [RFC 8996](https://datatracker.ietf.org/doc/html/rfc8996).

| Version | Status | Recommendation |
|---------|--------|----------------|
| TLS 1.3 | Current | **Default for new services** — PQC-ready, AEAD-only |
| TLS 1.2 | Acceptable | Minimum for legacy — AEAD cipher suites only |
| TLS 1.1 | Deprecated | Disable — RFC 8996 |
| TLS 1.0 | Deprecated | Disable — RFC 8996 |

### Kubernetes Ingress

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.3"
spec:
  tls:
    - hosts:
        - app.example.com
      secretName: app-tls
```

### OpenShift Routes

```yaml
apiVersion: route.openshift.io/v1
kind: Route
metadata:
  name: app
spec:
  tls:
    termination: edge
    insecureEdgeTerminationPolicy: Redirect
  to:
    kind: Service
    name: app-svc
```

> **OpenShift Note:** Configure the IngressController's TLS security profile to enforce minimum versions cluster-wide:

```yaml
apiVersion: operator.openshift.io/v1
kind: IngressController
metadata:
  name: default
  namespace: openshift-ingress-operator
spec:
  tlsSecurityProfile:
    type: Modern
```

Available profiles: `Old` (TLS 1.0+), `Intermediate` (TLS 1.2+), `Modern` (TLS 1.3 only, recommended for new deployments), `Custom`.

## Centralized TLS Configuration (OpenShift)

OpenShift components must **not** hardcode TLS settings. Hardcoded TLS configuration creates a security vulnerability because it cannot be updated when the platform's security policy evolves — particularly for post-quantum cryptography readiness. This is a [release blocker for OCP 5.0](https://redhat.atlassian.net/browse/OCPSTRAT-2611).

Components must dynamically inherit TLS settings from one of three central configuration sources:

| Configuration Source | Use When |
|---------------------|----------|
| **API Server** (`apiserver.config.openshift.io`) | Default for most components |
| **Kubelet** (`kubeletconfig`) | Components running on nodes |
| **Ingress** (`ingresscontroller.operator.openshift.io`) | Components serving ingress traffic |

### Requirements for OpenShift Components

- Remove all locally hardcoded TLS protocol versions, cipher suites, and curves from code and deployment scripts
- Fetch and apply TLS policy from the appropriate central source at runtime
- Respect custom TLS profiles — customers create profiles beyond the built-in Old/Intermediate/Modern presets by starting with a base profile and disabling specific algorithms
- Do not rely on Go's default TLS settings — explicitly read and apply the configured profile
- This applies to all TLS **server** settings; client settings are not affected
- TLS configuration should apply to all CRs an operator manages, not just the operator itself

If a component has a legitimate reason to deviate from the cluster default (e.g., environment-specific constraints), it may implement its own knob with these conditions: it is clearly documented, and by default (or unset) it follows the cluster-wide configuration.

### Validation

Run [openshift/tls-scanner](https://github.com/openshift/tls-scanner) to confirm all service endpoints comply with the configured TLS policy after making changes.

## Certificate Validation

### Hostname Verification

TLS clients must verify that the server certificate's Subject Alternative Name (SAN) matches the requested hostname. Certificates with mismatched hostnames indicate misconfiguration or potential MITM.

### Certificate Chain

Servers must present the full certificate chain (leaf + intermediates). Missing intermediate certificates cause validation failures in clients that don't have them cached.

### Expiry Monitoring

Monitor certificate expiry and alert before expiration. A common threshold is 30 days for warning, 7 days for critical. Expired certificates cause hard outages with no graceful degradation.

### Self-Signed Certificates

Avoid self-signed certificates in production. For internal services, use a private CA (self-signed root issuing leaf certificates) rather than individual self-signed certificates — this enables chain validation and centralized trust management.

## Testing TLS Endpoints

Set up test endpoints to validate TLS configuration before deploying to production. This pattern uses nginx to create endpoints with specific TLS versions for verification.

### TLS 1.3 Test Endpoint

Create a self-signed certificate and an nginx ConfigMap that only accepts TLS 1.3:

```bash
openssl req -x509 -nodes -days 1 -newkey rsa:2048 \
  -keyout /tmp/tls.key -out /tmp/tls.crt \
  -subj "/CN=tls-test.tls-test-ns.svc"

kubectl create namespace tls-test-ns

kubectl create secret tls tls-test-cert \
  --cert=/tmp/tls.crt --key=/tmp/tls.key \
  -n tls-test-ns

kubectl create configmap nginx-tls13-only -n tls-test-ns --from-literal=default.conf='
server {
    listen 8443 ssl;
    ssl_certificate /etc/tls/tls.crt;
    ssl_certificate_key /etc/tls/tls.key;
    ssl_protocols TLSv1.3;
    location / { return 200 "tls13-only"; }
}'
```

Deploy the test workload:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: tls13-only
  namespace: tls-test-ns
spec:
  replicas: 1
  selector:
    matchLabels:
      app: tls13-only
  template:
    metadata:
      labels:
        app: tls13-only
    spec:
      containers:
        - name: nginx
          image: nginxinc/nginx-unprivileged:1.27
          ports:
            - containerPort: 8443
          volumeMounts:
            - name: tls
              mountPath: /etc/tls
              readOnly: true
            - name: conf
              mountPath: /etc/nginx/conf.d
      volumes:
        - name: tls
          secret:
            secretName: tls-test-cert
        - name: conf
          configMap:
            name: nginx-tls13-only
---
apiVersion: v1
kind: Service
metadata:
  name: tls13-only-svc
  namespace: tls-test-ns
spec:
  selector:
    app: tls13-only
  ports:
    - port: 443
      targetPort: 8443
```

### Verify the Endpoint

From a pod in the cluster, confirm only TLS 1.3 is accepted:

```bash
# Should succeed (TLS 1.3)
openssl s_client -connect tls13-only-svc.tls-test-ns.svc:443 -tls1_3

# Should fail (TLS 1.2 rejected)
openssl s_client -connect tls13-only-svc.tls-test-ns.svc:443 -tls1_2
```

## Post-Quantum TLS Readiness

**The most impactful PQC preparation step is adopting TLS 1.3 now.** TLS 1.3 eliminates static RSA key exchange (the primary quantum-vulnerable pattern) and mandates forward secrecy, meaning even if a server's long-term key is broken by a future quantum computer, past session keys cannot be recovered.

"Harvest now, decrypt later" attacks make long-lived data vulnerable today — encrypted traffic captured now could be decrypted once quantum computers mature.

TLS 1.3 supports Hybrid ML-KEM key encapsulation when both endpoints have it enabled. Clusters using the Intermediate profile (TLS 1.2 minimum) do not prevent this — clients capable of TLS 1.3 will still negotiate it when the server offers it. This means PQC-resilient key exchange can work today without requiring the Modern (TLS 1.3 only) profile.

### Assessment Steps

1. **Adopt TLS 1.3 for all new services** — the single highest-impact action for PQC readiness
2. **Ensure centralized TLS configuration** — components that dynamically inherit TLS settings can adopt PQC ciphers platform-wide through a single configuration change
3. **Audit existing endpoints** — identify services still using TLS 1.2 with static RSA or non-AEAD ciphers
4. **Identify long-lived secrets** — data encrypted today that must remain confidential for 10+ years is at risk
5. **Monitor hybrid key exchange** — TLS 1.3 with X25519Kyber768 is available in some implementations; track adoption in your ingress controllers and load balancers
6. **Follow NIST PQC standards** — ML-KEM (Kyber), ML-DSA (Dilithium), and SLH-DSA (SPHINCS+) are finalized; watch for upstream OpenSSL/Go crypto adoption

For detailed algorithm selection and post-quantum algorithm guidance, see [`algorithm-selection`](../algorithm-selection/SKILL.md).

## Scanning Tools

- [openshift/tls-scanner](https://github.com/openshift/tls-scanner) — the official OpenShift TLS scanning tool for auditing endpoint TLS versions and cipher suites across the cluster; required for [OCPSTRAT-2611](https://redhat.atlassian.net/browse/OCPSTRAT-2611) compliance validation
- [tls-compliance-operator](https://github.com/sebrandon1/tls-compliance-operator) — community project providing continuous TLS compliance monitoring with post-quantum readiness visibility via a kubectl plugin

## Certsuite Test Mapping

| Guidance | Certsuite Test ID | Profiles |
|----------|-------------------|----------|
| TLS version enforcement | [`networking-tls-minimum-version`](https://github.com/redhat-best-practices-for-k8s/certsuite/pull/3456) | Telco/Far-Edge/Extended: mandatory, Non-Telco: optional |

## Implementation Checklist

- [ ] TLS 1.3 is the default for all new services
- [ ] Legacy services use TLS 1.2 as the minimum
- [ ] TLS 1.0 and 1.1 are disabled on all endpoints
- [ ] No hardcoded TLS settings — configuration inherited from API Server, Kubelet, or Ingress
- [ ] Custom TLS profiles are respected (not just Old/Intermediate/Modern)
- [ ] tls-scanner confirms endpoint compliance with configured TLS policy
- [ ] Server certificates have correct SANs matching all served hostnames
- [ ] Full certificate chain is served (leaf + intermediates)
- [ ] Certificate expiry is monitored with alerts at 30 and 7 days
- [ ] Self-signed certificates are not used in production (use private CA instead)
- [ ] TLS test endpoints validate configuration before production deployment
- [ ] Post-quantum readiness audit completed for long-lived data

## References

- [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/)
- [NIST SP 800-52 Rev. 2 — TLS Implementation Guidelines](https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final)
- [RFC 8996 — Deprecating TLS 1.0 and TLS 1.1](https://datatracker.ietf.org/doc/html/rfc8996)
- [OpenShift TLS Security Profiles](https://docs.openshift.com/container-platform/latest/security/tls-security-profiles.html)
- [OCPSTRAT-2611 — Centralized TLS Configuration for OpenShift](https://redhat.atlassian.net/browse/OCPSTRAT-2611)
- [NIST Post-Quantum Cryptography Standards](https://csrc.nist.gov/projects/post-quantum-cryptography)

---

## Upstream Source: `redhat-prodsec-skills/module/skills/service-to-service-mtls/SKILL.md`

# SPIFFE/SPIRE + mTLS for Service-to-Service Authentication

## Security Requirement

For service-to-service communication, the recommendation is to use SPIFFE/SPIRE+mTLS. This applies to all service-to-service scenarios including agent-to-agent and agent-to-MCP-server communications.

## What SPIFFE/SPIRE Provides

- **Workload identity**: SPIFFE (Secure Production Identity Framework for Everyone) provides a standard for identifying workloads via SPIFFE IDs
- **Credential issuance**: SPIRE (SPIFFE Runtime Environment) automatically issues and rotates X.509 certificates (SVIDs) for workloads
- **No credential exchange over network**: SPIRE handles attestation locally, eliminating the need to transmit credentials
- **Mutual authentication**: Both parties in a connection verify each other's identity via mTLS

## SPIFFE ID Format

```
spiffe://<trust-domain>/<workload-path>
```

Examples:
- `spiffe://example.com/inference-engine/prod`
- `spiffe://example.com/mcp-server/tools-api`
- `spiffe://example.com/agent/data-analyst`

## SPIFFE ID Extraction

At the application level, extract the SPIFFE ID from the TLS certificate to authenticate and authorize the service:

```python
from cryptography import x509

def extract_spiffe_id(peer_certificate):
    cert = x509.load_der_x509_certificate(peer_certificate)
    for ext in cert.extensions:
        if ext.oid == x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME:
            san = ext.value
            for uri in san.get_values_for_type(x509.UniformResourceIdentifier):
                if uri.startswith("spiffe://"):
                    return uri
    return None
```

## Service Mesh Integration

Service meshes (e.g., Istio/Envoy) may extract the SPIFFE ID automatically and expose it as:
- `x-forwarded-client-cert` headers
- RBAC principals in authorization policies

This can simplify application-level integration.

## Implementation Checklist

- [ ] Deploy SPIRE server in the infrastructure
- [ ] Deploy SPIRE agents on each node/host running services
- [ ] Register each service as a workload entry with a unique SPIFFE ID
- [ ] Configure services to obtain SVIDs from the local SPIRE agent
- [ ] Implement mTLS for all service-to-service connections
- [ ] Extract SPIFFE ID from peer certificates for authorization decisions
- [ ] Define authorization policies based on SPIFFE IDs
- [ ] Monitor SVID rotation and certificate health
- [ ] If using a service mesh, configure it to extract and propagate SPIFFE IDs
