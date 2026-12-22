---
name: grc_compliance_and_control_mapping
description: Security governance, risk, and compliance (GRC) control mapping across ISO 27001, SOC 2, PCI-DSS 4.0, HIPAA, GDPR, and NIST CSF 2.0 with audit evidence tracking
---

# GRC, Compliance & Security Control Mapping

Translate technical VAPT, cloud, and architectural findings into executive risk language and compliance control mappings across major frameworks.

## 1. Framework Control Mapping
Map every confirmed technical finding or control gap to the relevant standard(s):
- **NIST CSF 2.0**: Govern (`GV`), Identify (`ID`), Protect (`PR`), Detect (`DE`), Respond (`RS`), Recover (`RC`).
- **ISO/IEC 27001:2022 (Annex A)**: Access control (`A.5.15`, `A.8.3`), Cryptography (`A.8.24`), Secure development (`A.8.25–A.8.28`), Vulnerability management (`A.8.8`), Logging (`A.8.15`).
- **SOC 2 Trust Services Criteria**: `CC6` (Logical/Physical Access), `CC7` (System Operations & Monitoring), `CC8` (Change Management).
- **PCI-DSS 4.0** *(where payment flows exist)*: Req 3/4 (data protection/TLS), Req 6 (secure dev/WAF/client-side script integrity `6.4.3`), Req 8 (MFA/auth), Req 10/11 (logging/pentesting).
- **GDPR / Privacy**: Data minimization, breach-risk exposure, encryption/pseudonymization (`Art. 32`), and third-party processor governance.

## 2. Risk Register & Audit Readiness Output
- Produce a concise control-gap matrix linking Technical Finding → Framework Control ID → Inherent/Residual Risk → Compensating Controls → Target Remediation Owner & SLA.
