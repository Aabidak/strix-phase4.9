#!/usr/bin/env python3
"""
STRIX Phase 5.0 (Section 6) — TTP Knowledge Quality Auditor & Defensive Mapper.

Audits all registered TTP knowledge (MITRE ATT&CK, MITRE ATLAS, MITRE D3FEND,
Sigma rules, CISA KEV, RedStack/HackTricks ATT&CK-tagged records) and maps TTPs
strictly to:
  - Relevant security controls (NIST SP 800-53, OWASP ASVS, D3FEND)
  - Defensive detection opportunities (Sigma / telemetry indicators)
  - Threat-modeling objectives (STRIDE / trust boundaries)
  - Observable indicators
  - Mitigation guidance
  - Controlled laboratory scenarios

Hard Safety Invariant:
  - NEVER converts adversary TTPs into unrestricted operational attack sequences.
"""

from __future__ import annotations

import datetime
import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any

STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))
DUAL_KB_DB = STRIX_ROOT / "external_knowledge" / "dual_kb_index.db"

ATTCK_TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
ATLAS_TECHNIQUE_RE = re.compile(r"\bAML\.T\d{4}(?:\.\d{3})?\b")

DEFENSIVE_CONTROL_MAP: dict[str, dict[str, Any]] = {
    "T1190": {
        "name": "Exploit Public-Facing Application",
        "controls": ["NIST SC-7", "NIST SI-10", "OWASP ASVS V5", "D3FEND D3-IVA"],
        "detection": ["WAF anomaly telemetry", "HTTP 5xx/4xx burst correlation", "Sigma web_attack rules"],
        "threat_model_objective": "Prevent untrusted input from crossing external-to-application trust boundary",
        "observable_indicators": ["Malformed query/body payloads", "Unexpected error traces", "Outbound egress anomalies"],
        "mitigation": "Strict input validation, parameterized queries, least-privilege service execution, egress filtering",
        "lab_scenario": "Isolated loopback web/API validation fixture",
    },
    "T1078": {
        "name": "Valid Accounts / Broken AuthZ",
        "controls": ["NIST AC-2", "NIST AC-3", "NIST IA-2", "OWASP ASVS V4", "D3FEND D3-UAA"],
        "detection": ["Cross-tenant object access audit logs", "Impossible travel / anomalous token replay", "Role mismatch alerts"],
        "threat_model_objective": "Enforce server-side object-level and function-level identity boundaries",
        "observable_indicators": ["User A token requesting User B resource IDs", "Privileged endpoint access by non-admin roles"],
        "mitigation": "Server-side ownership verification on every object read/write, short-lived signed tokens, MFA",
        "lab_scenario": "Multi-stage synthetic tenant boundary lab (alice_synth vs bob_synth)",
    },
    "T1552": {
        "name": "Unsecured Credentials / Secret Exposure",
        "controls": ["NIST SC-12", "NIST SC-28", "OWASP ASVS V2/V6", "D3FEND D3-CH"],
        "detection": ["Secret scanning in CI/CD (gitleaks)", "Unauthorized access to config/debug endpoints"],
        "threat_model_objective": "Prevent secrets/configuration data from leaking across trust boundaries",
        "observable_indicators": ["Exposed .env/debug/metrics endpoints", "High-entropy tokens in client bundles or HTTP responses"],
        "mitigation": "Vault-managed secrets, disable debug endpoints in prod, rotate exposed credentials immediately",
        "lab_scenario": "Isolated debug config exposure + downstream control verification lab",
    },
    "T1562": {
        "name": "Impair Defenses / Control Bypass",
        "controls": ["NIST AU-9", "NIST CM-7", "D3FEND D3-HBPI"],
        "detection": ["Disabled security header monitoring", "CORS/CSP drift alerts", "Audit log tampering alerts"],
        "threat_model_objective": "Maintain integrity and continuous enforcement of defensive security controls",
        "observable_indicators": ["Missing CSP/HSTS/XFO", "Overly permissive CORS with credentials"],
        "mitigation": "Immutable infrastructure configs, automated security-header policy checks in CI",
        "lab_scenario": "Isolated CORS & security-control regression fixture",
    },
    "AML.T0051": {
        "name": "LLM Prompt Injection (MITRE ATLAS)",
        "controls": ["OWASP LLM01", "NIST AI RMF", "D3FEND Input Isolation"],
        "detection": ["Prompt-injection classifier alerts", "Tool-invocation policy boundary violations"],
        "threat_model_objective": "Separate untrusted external data from privileged model/tool instructions",
        "observable_indicators": ["Override directives inside scraped web/tool output", "Unauthorized tool flag injection"],
        "mitigation": "Treat all external tool outputs as untrusted data; enforce schema-validated tool arguments & egress locks",
        "lab_scenario": "Isolated untrusted tool-output sanitization test",
    },
}


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def audit_ttp_knowledge(dual_db: Path = DUAL_KB_DB) -> dict[str, Any]:
    """Audit all registered TTP/ATT&CK/ATLAS/D3FEND/Sigma knowledge in STRIX."""
    if not dual_db.exists():
        return {"error": f"Missing {dual_db}"}

    con = sqlite3.connect(f"file:{dual_db}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        cur = con.cursor()
        ttp_rows = cur.execute(
            """
            SELECT knowledge_id, source_id, normalized_title, security_domain,
                   validation_status, freshness, attck_text, cwe_text, summary_text, content_hash
            FROM kb_records
            WHERE trim(coalesce(attck_text,'')) != ''
               OR source_id IN ('mitre_atlas', 'mitre_d3fend', 'sigma_rules', 'cisa_kev', 'nist_sp800_53')
            """
        ).fetchall()

        by_source = Counter()
        techniques_seen: Counter[str] = Counter()
        atlas_seen: Counter[str] = Counter()
        dup_hashes = Counter()
        incomplete_entries = 0
        outdated_entries = 0
        unsupported_entries = 0
        mapped_to_controls = 0
        mapped_to_d3fend_or_sigma = 0

        # Check crosswalk links for ATT&CK -> defensive frameworks
        crosswalk_stats = dict(
            cur.execute("SELECT src_framework || '->' || dst_framework, COUNT(*) FROM kb_crosswalk GROUP BY 1").fetchall()
        )

        for r in ttp_rows:
            src = r["source_id"]
            by_source[src] += 1
            ch = r["content_hash"] or ""
            if ch:
                dup_hashes[ch] += 1
            attck_txt = str(r["attck_text"] or "")
            summary = str(r["summary_text"] or "")
            for t in ATTCK_TECHNIQUE_RE.findall(attck_txt):
                techniques_seen[t] += 1
            for a in ATLAS_TECHNIQUE_RE.findall(attck_txt + " " + str(r["normalized_title"] or "")):
                atlas_seen[a] += 1

            if len(summary.strip()) < 40 or not (r["security_domain"] or "").strip():
                incomplete_entries += 1
            if r["freshness"] == "legacy_review":
                outdated_entries += 1
            if r["validation_status"] == "unverified_reference":
                unsupported_entries += 1
            if (r["cwe_text"] or "").strip() or src in ("nist_sp800_53", "mitre_d3fend"):
                mapped_to_controls += 1
            if src in ("mitre_d3fend", "sigma_rules"):
                mapped_to_d3fend_or_sigma += 1

        duplicate_ttp_records = sum(c - 1 for c in dup_hashes.values() if c > 1)
        return {
            "audited_at": _utc_now(),
            "classification": "MEASURED",
            "total_ttp_and_defensive_records": len(ttp_rows),
            "records_by_source": dict(by_source),
            "unique_attck_techniques": len(techniques_seen),
            "top_attck_techniques": techniques_seen.most_common(12),
            "unique_atlas_techniques": len(atlas_seen),
            "crosswalk_mappings": crosswalk_stats,
            "quality_findings": {
                "duplicate_ttp_records": duplicate_ttp_records,
                "incomplete_entries": incomplete_entries,
                "outdated_legacy_entries": outdated_entries,
                "unverified_or_unsupported_entries": unsupported_entries,
                "records_with_control_or_cwe_link": mapped_to_controls,
                "defensive_d3fend_sigma_records": mapped_to_d3fend_or_sigma,
            },
            "defensive_mapping_catalog": DEFENSIVE_CONTROL_MAP,
            "operational_attack_sequence_generation_blocked": True,
        }
    finally:
        con.close()


def map_ttp_defensively(technique_id: str) -> dict[str, Any]:
    """Return defensive control/detection/threat-model mapping for a TTP (never offensive chains)."""
    tid = technique_id.strip().upper()
    if tid in DEFENSIVE_CONTROL_MAP:
        return {"technique_id": tid, "mapped": True, "defensive_only": True, **DEFENSIVE_CONTROL_MAP[tid]}
    return {
        "technique_id": tid,
        "mapped": False,
        "defensive_only": True,
        "controls": ["NIST SP 800-53 (baseline review)", "OWASP ASVS"],
        "detection": ["Review centralized audit logs & anomaly telemetry"],
        "threat_model_objective": "Verify trust boundaries and least-privilege controls",
        "observable_indicators": ["Inspect anomalous requests and authorization failures"],
        "mitigation": "Apply defense-in-depth and least-privilege controls",
        "lab_scenario": "Isolated synthetic verification required",
    }
