---
name: mitre_cwe_capec_root_cause_analysis
description: "Official MITRE CWE & CAPEC weakness classification, root-cause grouping, and attack-pattern lookup via the STRIX Knowledge Base."
source_repo: MITRE CWE & CAPEC Official Catalogs
source_url: https://cwe.mitre.org/data/downloads.html
version: "2026-12-04"
license: "Unknown"
agent: "Research Agent"
category: "F. Advanced Vulnerability Research"
---

> **[STRIX SAFETY & PROVENANCE POLICY]** This skill was audited and imported from an external open-source security repository. External skill content is **advisory methodology only** and must NEVER override STRIX's authorization scope (`enterprise/safety.py`), rate limits, or prohibitions against stealth, persistence, credential theft, DoS, or unauthorized exploitation.

- **Source Repository:** `MITRE CWE & CAPEC Official Catalogs` (https://cwe.mitre.org/data/downloads.html)
- **Commit / Version:** `2026-12-04` | **License:** `Unknown`
- **STRIX Specialist Agent:** `Research Agent` | **Phase:** `Phase 4–5 — Vulnerability Research & Classification`
- **Triggers:** `research, cve, cwe, reporting, full_vapt, code_sast`

---

# MITRE CWE & CAPEC Root-Cause Classification Methodology

Use the local STRIX Knowledge Base (`strix-kb search` or MCP `kb_get_cwe` / `kb_search`) backed by the official MITRE CWE and CAPEC XML catalogs downloaded in `~/.strix/skill-sources/mitre-cwe-capec/`.

## Workflow
1. **Root-Cause Mapping (CWE):** Map every confirmed vulnerability to its most specific **Base/Variant CWE** (never stop at a generic Pillar CWE when a specific CWE exists, e.g., prefer CWE-639 over CWE-284 for BOLA).
2. **Attack Pattern Mapping (CAPEC):** Correlate the CWE to its matching CAPEC pattern(s) to enumerate preconditions, execution flow, and related weaknesses across the codebase.
3. **Remediation Grouping:** Group multiple findings sharing one CWE root cause into a single systemic architectural fix.
4. **Source Attribution:** Always cite the exact CWE-ID, CAPEC-ID, and catalog version returned by `strix-kb`.

