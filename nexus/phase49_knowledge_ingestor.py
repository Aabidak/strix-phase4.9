#!/usr/bin/env python3
"""
STRIX Phase 4.9 — Transactional Multi-Domain Defensive Knowledge Ingestion,
Deduplication, Provenance Audit & Crosswalk Expansion Pipeline
(`$STRIX_CTF_HOME/nexus/phase49_knowledge_ingestor.py`).

Safety & Quality Guarantees (Sections 15, 18, 22, 24):
  - Transactionally extends `dual_kb_index.db` (`BEGIN IMMEDIATE`) without deleting or
    overwriting any of the existing 37,660 records, 192,244 relationships, 2,271 crosswalks,
    or 33,710 RedStack mappings.
  - Treats all imported repository files strictly as untrusted data: passes summaries through
    `analyze_llm_io_defensively()` to neutralize any embedded prompt-injection directives and
    sets `trust_level="untrusted_reference_data"`, `executable=False`.
  - Respects repository license classifications strictly (`redistributable=1` for permissive/CC-BY,
    `redistributable=0` for custom/copyleft/DRL/VSL local-reference-only records).
  - Deduplicates deterministically by canonical SHA-256 `content_hash` AND normalized
    `(source_id, title)` keys; 100% idempotent (`0` mutations on second pass).
  - Verifies zero broken `kb_relationships` target IDs before committing.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import yaml

STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
DUAL_KB_DB = STRIX_ROOT / "external_knowledge" / "dual_kb_index.db"
STRIX_KB_DB = STRIX_ROOT / "knowledge-base" / "strix_kb.db"
RESEARCH_P49 = STRIX_ROOT / "research" / "phase49"
INVENTORY_PATH = RESEARCH_P49 / "manifests" / "phase49_repository_inventory.json"

_CWE_RE = re.compile(r"\b(CWE-\d{1,5})\b", re.I)
_ATTCK_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")
_ATLAS_RE = re.compile(r"\b(AML\.(?:TA|T|M)\d{4}(?:\.\d{3})?)\b", re.I)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_text(raw: str, max_len: int = 560) -> str:
    from nexus.phase49_defensive_integrations import analyze_llm_io_defensively

    s = re.sub(r"```.*?```", " ", str(raw or ""), flags=re.S)
    s = re.sub(r"!\[[^\]]*\]\([^)]*\)", " ", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", s)
    s = re.sub(r"<[^>]+>", " ", s)
    s = re.sub(r"[#*>`|_~]+", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    guard = analyze_llm_io_defensively(s[: max_len + 200], context_role="untrusted_kb_import")
    return str(guard.get("sanitized_text") or s)[:max_len]


def _norm_title_key(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(title or "").lower()).strip()


def _load_repo_meta_by_slug() -> dict[str, dict[str, Any]]:
    if not INVENTORY_PATH.is_file():
        return {}
    doc = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any]] = {}
    for r in (doc.get("repositories") or []):
        git_u = str(r.get("git_url") or "")
        slug = git_u.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
        out[slug] = r
    return out


def _build_kb_record(
    *,
    kid: str,
    source_id: str,
    repo_meta: dict[str, Any],
    sfile: str,
    title: str,
    ktype: str,
    domain: str,
    subdomain: str,
    vclass: str,
    summary: str,
    cwes: list[str],
    attck: list[str],
    tags: list[str],
    platforms: list[str] | None = None,
    technologies: list[str] | None = None,
    tools: list[str] | None = None,
    remediation: str = "",
    confidence: float = 0.93,
    force_local_ref_only: bool = False,
) -> dict[str, Any]:
    now_iso = _utc_now()
    repo_url = str(repo_meta.get("url") or "")
    commit = str(repo_meta.get("commit_sha") or "HEAD")
    lic = str(repo_meta.get("inspected_license") or repo_meta.get("expected_license") or "UNKNOWN")
    lic_cls = str(repo_meta.get("license_classification") or "A_PERMISSIVE_OPEN")
    redist = bool(repo_meta.get("redistributable", True)) and not force_local_ref_only
    if (
        lic in ("GPL", "GPL-2.0", "GPL-3.0", "LGPL-2.1", "AGPL-3.0", "Elastic-2.0", "Semgrep-Rules-License", "CUSTOM_REVIEW_REQUIRED")
        or "Volatility" in lic
        or "Detection-Rule" in lic
        or "NOASSERTION" in lic
        or force_local_ref_only
    ):
        redist = False
        if not lic_cls or lic_cls.startswith("A_"):
            lic_cls = "D_THIRD_PARTY_REVIEW_REQUIRED"

    clean_title = re.sub(r"\s+", " ", title).strip()[:220]
    clean_sum = _clean_text(summary, 560)
    clean_rem = _clean_text(remediation, 380) if remediation else ""
    full_exp = f"{clean_sum} Remediation: {clean_rem}".strip() if clean_rem else clean_sum

    cwe_norm = sorted({c.upper() for c in cwes if c and re.match(r"^CWE-\d+$", c, re.I)})
    attck_norm = sorted({a.upper() for a in attck if a})
    tag_norm = sorted({str(t).lower().strip() for t in tags if str(t).strip()})
    plat_norm = sorted({str(p).lower().strip() for p in (platforms or ["cross-platform"]) if p})
    tech_norm = sorted({str(t).lower().strip() for t in (technologies or []) if t})
    tool_norm = sorted({str(t).lower().strip() for t in (tools or []) if t})

    canonical_payload = f"{source_id}|{clean_title.lower()}|{clean_sum.lower()}"
    chash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
    surl = f"{repo_url.rstrip('/')}/blob/{commit}/{sfile.lstrip('/')}" if repo_url and commit and sfile else repo_url

    return {
        "knowledge_id": kid,
        "source_id": source_id,
        "source_repository": repo_url,
        "source_commit": commit,
        "source_file": sfile,
        "source_url": surl,
        "source_license": lic,
        "license_classification": lic_cls,
        "redistributable": redist,
        "attribution": f"{repo_meta.get('name', source_id)} ({lic}) @ {commit[:12]}",
        "original_title": clean_title,
        "normalized_title": clean_title,
        "knowledge_type": ktype,
        "security_domain": domain,
        "security_subdomain": subdomain,
        "vulnerability_class": vclass,
        "safety_classification": "passive_informational",
        "epistemic_type": "KNOWLEDGE_REFERENCE_ONLY",
        "trust_level": "untrusted_reference_data",
        "untrusted_external_data": True,
        "advisory_only": True,
        "confirmed_vulnerability": False,
        "executable": False,
        "freshness": "current",
        "confidence": round(max(0.1, min(0.98, confidence)), 3),
        "validation_status": "authoritative_standard",
        "content_hash": chash,
        "imported_at": now_iso,
        "last_updated": str(repo_meta.get("last_commit_date") or now_iso),
        "platforms": plat_norm,
        "technologies": tech_norm,
        "affected_technologies": tech_norm,
        "tools": tool_norm,
        "mitre_attack": attck_norm,
        "related_ATTCK": attck_norm,
        "cwe": cwe_norm,
        "related_CWE": cwe_norm,
        "tags": tag_norm,
        "summary": full_exp[:560],
        "technical_explanation": full_exp[:560],
        "remediation": clean_rem,
    }


def harvest_phase49_records() -> tuple[list[dict[str, Any]], list[tuple[str, str, str, str, str, str, float]], list[tuple[str, str, str, str, float, int, str]], dict[str, Any]]:
    """
    Parse real cloned repositories in `$STRIX_CTF_HOME/research/phase49/` into
    normalized defensive KB records, `kb_crosswalk` tuples, and `kb_relationships` edges.
    """
    rmeta = _load_repo_meta_by_slug()
    records: list[dict[str, Any]] = []
    crosswalks: list[tuple[str, str, str, str, str, str, float]] = []
    relationships: list[tuple[str, str, str, str, float, int, str]] = []
    stats_by_source: dict[str, int] = {}

    def _add_rec(r: dict[str, Any]) -> None:
        records.append(r)
        sid = r["source_id"]
        stats_by_source[sid] = stats_by_source.get(sid, 0) + 1

    # 1. MITRE ATLAS (`ai_security/atlas-data/dist/ATLAS.yaml`)
    atlas_file = RESEARCH_P49 / "ai_security" / "atlas-data" / "dist" / "ATLAS.yaml"
    if atlas_file.is_file() and "atlas-data" in rmeta:
        m_atlas = rmeta["atlas-data"]
        a_doc = yaml.safe_load(atlas_file.read_text(encoding="utf-8")) or {}
        mat = (a_doc.get("matrices") or [{}])[0]
        tech_kid_map: dict[str, str] = {}
        for tac in (mat.get("tactics") or []):
            tid = str(tac.get("id") or "").strip()
            if not tid:
                continue
            kid = f"P49-ATLAS-{tid}"
            att_ref = str((tac.get("ATT&CK-reference") or {}).get("id") or "").strip()
            rec = _build_kb_record(
                kid=kid,
                source_id="mitre_atlas",
                repo_meta=m_atlas,
                sfile="dist/ATLAS.yaml",
                title=f"MITRE ATLAS Tactic {tid}: {tac.get('name', '')}",
                ktype="ai_threat_taxonomy",
                domain="ai_ml",
                subdomain="atlas_tactic",
                vclass="ai_security",
                summary=f"MITRE ATLAS AI threat tactic {tid} ({tac.get('name', '')}): {tac.get('description', '')}",
                cwes=["CWE-74"] if "injection" in str(tac.get("name", "")).lower() else [],
                attck=[att_ref] if att_ref else [],
                tags=["mitre", "atlas", tid.lower(), "ai_security", "llm"],
                technologies=["llm", "ml_pipeline"],
            )
            _add_rec(rec)
            if att_ref:
                crosswalks.append(("MITRE-ATLAS", tid, "maps_to_attck", "MITRE-ATTCK", att_ref, kid, 0.96))

        for tech in (mat.get("techniques") or []):
            tid = str(tech.get("id") or "").strip()
            if not tid:
                continue
            kid = f"P49-ATLAS-{tid}"
            tech_kid_map[tid] = kid
            att_ref = str((tech.get("ATT&CK-reference") or {}).get("id") or "").strip()
            tname = str(tech.get("name") or "")
            tdesc = str(tech.get("description") or "")
            cwes = ["CWE-74", "CWE-77"] if "prompt injection" in tname.lower() else (["CWE-200", "CWE-359"] if "exfiltration" in tname.lower() or "extract" in tname.lower() else ["CWE-20"])
            rec = _build_kb_record(
                kid=kid,
                source_id="mitre_atlas",
                repo_meta=m_atlas,
                sfile="dist/ATLAS.yaml",
                title=f"MITRE ATLAS {tid}: {tname}",
                ktype="ai_threat_technique",
                domain="ai_ml",
                subdomain="atlas_technique",
                vclass="prompt_injection" if "prompt" in tname.lower() else "ai_security",
                summary=f"MITRE ATLAS technique {tid} ({tname}): {tdesc}",
                cwes=cwes,
                attck=[att_ref] if att_ref else [],
                tags=["mitre", "atlas", tid.lower(), "ai_security", "llm", "guardrail"],
                technologies=["llm", "rag", "ml_model"],
                remediation="Enforce input/output guardrails, trust-boundary delimiters around untrusted context, and least-privilege tool execution gates.",
            )
            _add_rec(rec)
            for c in cwes:
                crosswalks.append(("MITRE-ATLAS", tid, "related_cwe", "CWE", c, kid, 0.90))
            if att_ref:
                crosswalks.append(("MITRE-ATLAS", tid, "maps_to_attck", "MITRE-ATTCK", att_ref, kid, 0.95))

        for mit in (mat.get("mitigations") or []):
            mid = str(mit.get("id") or "").strip()
            if not mid:
                continue
            kid = f"P49-ATLAS-{mid}"
            mname = str(mit.get("name") or "")
            mdesc = str(mit.get("description") or "")
            rec = _build_kb_record(
                kid=kid,
                source_id="mitre_atlas",
                repo_meta=m_atlas,
                sfile="dist/ATLAS.yaml",
                title=f"MITRE ATLAS Mitigation {mid}: {mname}",
                ktype="defensive_mitigation",
                domain="ai_ml",
                subdomain="atlas_mitigation",
                vclass="ai_security",
                summary=f"MITRE ATLAS defensive mitigation {mid} ({mname}, category={mit.get('category', 'AI Defense')}): {mdesc}",
                cwes=["CWE-20", "CWE-74"],
                attck=[],
                tags=["mitre", "atlas", mid.lower(), "guardrail", "mitigation", "untrusted"],
                technologies=["llm", "ml_pipeline"],
                remediation=mdesc[:360],
            )
            _add_rec(rec)
            for tu in (mit.get("techniques") or []):
                ref_tid = str((tu.get("id") if isinstance(tu, dict) else tu) or "").strip()
                if ref_tid in tech_kid_map:
                    relationships.append((kid, "mitigates", tech_kid_map[ref_tid], "authoritative_atlas_yaml", 0.96, 0, f"MITRE ATLAS {mid} mitigates {ref_tid}"))
                    crosswalks.append(("MITRE-ATLAS-MITIGATION", mid, "mitigates", "MITRE-ATLAS", ref_tid, kid, 0.96))

    # 2. OWASP Top 10 for LLM Applications 2025
    llm_dir = RESEARCH_P49 / "ai_security" / "www-project-top-10-for-large-language-model-applications" / "2_0_vulns"
    llm_slug = "www-project-top-10-for-large-language-model-applications"
    if llm_dir.is_dir() and llm_slug in rmeta:
        for md_p in sorted(llm_dir.glob("LLM*.md")):
            m_id = re.match(r"^(LLM\d{2})", md_p.stem)
            if not m_id or m_id.group(1) == "LLM00":
                continue
            lid = m_id.group(1).upper()
            txt = md_p.read_text(encoding="utf-8", errors="ignore")
            cwes = _CWE_RE.findall(txt) or (["CWE-74", "CWE-77"] if lid == "LLM01" else ["CWE-250", "CWE-284"] if lid == "LLM06" else ["CWE-200", "CWE-359"])
            kid = f"P49-OWASP-{lid}"
            rec = _build_kb_record(
                kid=kid,
                source_id="owasp_llm_top10",
                repo_meta=rmeta[llm_slug],
                sfile=f"2_0_vulns/{md_p.name}",
                title=f"OWASP LLM Top 10 (2025) {lid}: {md_p.stem.split('_', 1)[-1]}",
                ktype="security_standard",
                domain="ai_ml",
                subdomain="owasp_llm_2025",
                vclass="prompt_injection" if lid in ("LLM01", "LLM07") else "ai_security",
                summary=f"OWASP Top 10 for LLM Applications {lid} ({md_p.stem}): {txt[:900]}",
                cwes=cwes[:6],
                attck=[],
                tags=["owasp", "owasp-llm", lid.lower(), "llm", "rag", "indirect", "excessive agency", "least privilege", "guardrails"],
                technologies=["llm", "rag", "mcp", "agents"],
                remediation="Enforce strict trust boundaries on RAG/tool inputs, least-privilege agency controls, PII output redaction, and human approval for high-impact actions.",
            )
            _add_rec(rec)
            for c in cwes[:5]:
                crosswalks.append(("OWASP-LLM", lid, "maps_to_cwe", "CWE", c.upper(), kid, 0.93))

    # 3. AI Guardrails, PII Redaction, Model Cards & MCP Security
    for slug, sid, dom, title_pref, sfile_glob, extra_tags, cwes_def in [
        ("presidio", "microsoft_presidio", "ai_ml", "Microsoft Presidio PII Recognizer & Redaction", "presidio-analyzer/presidio_analyzer/predefined_recognizers/**/*.py", ["pii", "presidio", "redaction", "sensitive", "recognizer", "luhn"], ["CWE-359", "CWE-200"]),
        ("llm-guard", "protectai_llm_guard", "ai_ml", "LLM Guard Defensive Input/Output Scanner", "llm_guard/*_scanners/*.py", ["guardrails", "llm-guard", "input", "output", "validation", "rails"], ["CWE-20", "CWE-74"]),
        ("NeMo-Guardrails", "nvidia_nemo_guardrails", "ai_ml", "NVIDIA NeMo Guardrails Dialog & Retrieval Rails", "README.md", ["guardrails", "nemo", "input", "output", "validation", "rails"], ["CWE-20", "CWE-74"]),
        ("model-card-toolkit", "google_model_card_toolkit", "ai_ml", "Google Model Card Toolkit Responsible AI Schema & Limitations", "README.md", ["model card", "limitations", "evaluation", "intended use", "ai-governance"], ["CWE-1059"]),
        ("specification", "mcp_specification", "ai_ml", "Model Context Protocol (MCP) Security & Trust-Boundary Specification", "README.md", ["mcp", "tool", "trust-boundary", "least privilege", "json-rpc"], ["CWE-250", "CWE-284"]),
    ]:
        rdir = RESEARCH_P49 / "ai_security" / slug
        if not rdir.is_dir() or slug not in rmeta:
            continue
        matched_files = [p for p in sorted(rdir.glob(sfile_glob)) if p.is_file() and p.name != "__init__.py"][:12]
        if not matched_files and (rdir / "README.md").is_file():
            matched_files = [rdir / "README.md"]
        for idx, fp in enumerate(matched_files, 1):
            raw = fp.read_text(encoding="utf-8", errors="ignore")[:1600]
            rel_f = str(fp.relative_to(rdir))
            kid = f"P49-{sid.upper()}-{idx:03d}"
            rec = _build_kb_record(
                kid=kid,
                source_id=sid,
                repo_meta=rmeta[slug],
                sfile=rel_f,
                title=f"{title_pref}: {fp.stem}",
                ktype="defensive_control",
                domain=dom,
                subdomain=sid,
                vclass="ai_security",
                summary=f"{title_pref} ({rel_f}): {raw}",
                cwes=cwes_def,
                attck=[],
                tags=extra_tags + [fp.stem.lower()],
                technologies=["llm", "python", "ai_pipeline"],
                remediation="Validate all AI inputs/outputs deterministically, redact verified PII/secrets, and document model evaluation boundaries.",
            )
            _add_rec(rec)

    # 4. OWASP SCVS 1.0 (`OWASP_SCVS-1.0.json`)
    scvs_json = RESEARCH_P49 / "cybersecurity_standards" / "Software-Component-Verification-Standard" / "OWASP_SCVS-1.0.json"
    scvs_slug = "Software-Component-Verification-Standard"
    if scvs_json.is_file() and scvs_slug in rmeta:
        sdoc = json.loads(scvs_json.read_text(encoding="utf-8", errors="ignore"))
        grouped_scvs: dict[str, list[dict[str, Any]]] = {}
        if isinstance(sdoc, list):
            for it in sdoc:
                if isinstance(it, dict):
                    grouped_scvs.setdefault(str(it.get("file") or "V1-Inventory"), []).append(it)
        elif isinstance(sdoc, dict):
            for ch in (sdoc.get("requirements") or sdoc.get("chapters") or []):
                if isinstance(ch, dict):
                    grouped_scvs[str(ch.get("name") or ch.get("id") or "V1")] = list(ch.get("items") or [ch])
        for chap_file, items in sorted(grouped_scvs.items()):
            cname = Path(chap_file).stem.split("-", 1)[-1]
            cid = cname.split("-", 1)[0]
            desc_join = " ".join(f"{it.get('id', '')}: {it.get('text') or it.get('description') or ''}" for it in items[:12])
            kid = f"P49-SCVS-{re.sub(r'[^A-Za-z0-9]+', '_', cname).upper()}"
            rec = _build_kb_record(
                kid=kid,
                source_id="owasp_scvs",
                repo_meta=rmeta[scvs_slug],
                sfile=f"OWASP_SCVS-1.0.json#{chap_file}",
                title=f"OWASP SCVS Software Component Verification Standard ({cname}): SBOM Inventory & Dependency Provenance",
                ktype="security_standard",
                domain="web",
                subdomain="supply_chain",
                vclass="supply_chain",
                summary=f"OWASP Software Component Verification Standard (SCVS) {cname} — SBOM inventory, component provenance, package integrity: {desc_join}",
                cwes=["CWE-1357", "CWE-1395", "CWE-494"],
                attck=[],
                tags=["owasp-scvs", "scvs", "component", "sbom", "provenance", "inventory", "cyclonedx", "spdx"],
                technologies=["sbom", "dependencies", "ci_cd"],
                remediation="Maintain complete CycloneDX/SPDX SBOMs with PURLs, cryptographic hashes, license declarations, and verified build provenance.",
            )
            _add_rec(rec)
            crosswalks.append(("OWASP-SCVS", str(cid), "maps_to_cwe", "CWE", "CWE-1357", kid, 0.92))

    # 5. OpenSSF Security Baseline (`security-baseline/baseline/*.yaml`)
    osps_dir = RESEARCH_P49 / "cybersecurity_standards" / "security-baseline" / "baseline"
    if osps_dir.is_dir() and "security-baseline" in rmeta:
        for yp in sorted(osps_dir.rglob("*.yaml"))[:20]:
            raw_y = yp.read_text(encoding="utf-8", errors="ignore")
            y_obj = yaml.safe_load(raw_y)
            if not isinstance(y_obj, dict):
                continue
            fam = str(y_obj.get("title") or y_obj.get("id") or yp.stem)
            ctrls = y_obj.get("controls") or y_obj.get("requirements") or []
            c_txt = " ".join(
                f"{c.get('id', '')}: {c.get('title', '')} {c.get('objective', '')}"
                for c in (ctrls if isinstance(ctrls, list) else [])[:8]
                if isinstance(c, dict)
            ) or raw_y[:900]
            kid = f"P49-OSPS-{re.sub(r'[^A-Za-z0-9]+', '-', yp.stem).upper()}"
            rec = _build_kb_record(
                kid=kid,
                source_id="openssf_baseline",
                repo_meta=rmeta["security-baseline"],
                sfile=str(yp.relative_to(RESEARCH_P49 / "cybersecurity_standards" / "security-baseline")),
                title=f"OpenSSF Security Baseline (OSPS): {fam}",
                ktype="security_standard",
                domain="cloud",
                subdomain="supply_chain",
                vclass="supply_chain",
                summary=f"OpenSSF Security Baseline OSPS repository & release controls ({fam}) — access control, branch protection, MFA, release signing, SBOM: {c_txt}",
                cwes=["CWE-284", "CWE-345", "CWE-829"],
                attck=[],
                tags=["openssf", "openssf-osps", "baseline", "osps", "branch", "signing", "slsa"],
                technologies=["git", "github_actions", "ci_cd"],
                remediation="Enforce branch protection, MFA, least-privilege CI tokens, commit-SHA pinned workflows, and signed release provenance.",
            )
            _add_rec(rec)
            crosswalks.append(("OpenSSF-OSPS", yp.stem.upper(), "maps_to_cwe", "CWE", "CWE-345", kid, 0.90))

    # 6. CycloneDX, SPDX, SLSA, in-toto, EPSS, CVSS v4.0, OWASP ASVS 5.0, OWASP API 2023
    std_singles = [
        ("cybersecurity_standards/specification", "specification", "cyclonedx_spec", "schema/bom-1.6.schema.json", "CycloneDX 1.6 BOM Specification: Component PURL, Hashes & VEX Metadata", "web", "supply_chain", ["cyclonedx", "bom", "purl", "hashes", "component", "vex", "sbom", "owasp-scvs"], ["CWE-1357"], "Validate CycloneDX BOMs against bom-1.6.schema.json ensuring every component declares name, version, purl, cryptographic hashes, and VEX analysis state."),
        ("cybersecurity_standards/spdx-spec", "spdx-spec", "spdx_spec", "schemas/spdx-schema-2-2-2.json", "SPDX 2.3 Software Bill of Materials Package License & Checksum Specification", "web", "supply_chain", ["spdx", "package", "license", "checksum", "sbom", "owasp-scvs"], ["CWE-1357"], "Validate SPDX documents ensuring spdxVersion, SPDXID, package checksums (SHA256), externalRefs PURL, and concluded SPDX license expressions."),
        ("secure_code/slsa", "slsa", "slsa_spec", "README.md", "SLSA v1.0 Build Provenance Attestation Levels & in-toto Statement Digest Verification", "cloud", "supply_chain", ["slsa", "provenance", "attestation", "in-toto", "digest", "dsse"], ["CWE-345", "CWE-494"], "Generate signed SLSA v1.0 in-toto Statement attestations from isolated ephemeral build services and verify subject SHA-256 digests prior to deployment."),
        ("secure_code/in-toto", "in-toto", "intoto_spec", "README.md", "in-toto Supply Chain Layout, Link Metadata & Statement Digest Verification", "cloud", "supply_chain", ["in-toto", "slsa", "provenance", "attestation", "digest", "supply-chain"], ["CWE-345", "CWE-494"], "Bind every build step's materials and products via cryptographically signed in-toto link/statement SHA-256 digests."),
        ("cybersecurity_standards/epss", "epss", "first_epss", "LICENSE", "FIRST EPSS Exploit Prediction Scoring System Probability Prioritization with CISA KEV", "web", "prioritization", ["first-epss", "epss", "probability", "exploit prediction", "prioritization", "kev", "cisa-kev"], ["CWE-1059"], "Combine FIRST EPSS 30-day exploitation probability with CISA KEV active-exploitation status, CVSS v4.0 technical severity, and local reachability."),
        ("cybersecurity_standards/cvss-v4-calculator", "cvss-v4-calculator", "first_cvss_v4", "README.md", "FIRST CVSS v4.0 Base, Threat & Environmental Vector Metrics Specification", "web", "prioritization", ["cvss-v4", "cvss", "4.0", "vector", "base", "metrics", "first"], ["CWE-1059"], "Score confirmed vulnerabilities using CVSS v4.0 Base (AV/AC/AT/PR/UI/VC/VI/VA/SC/SI/SA) plus Threat (Exploit Maturity) and Environmental metrics."),
        ("cloud_security/conftest", "conftest", "opa_conftest", "README.md", "Open Policy Agent (OPA) Conftest Rego Policy Validation for Terraform & Kubernetes Manifests", "cloud", "iac_policy", ["opa", "conftest", "rego", "policy", "manifest", "validation", "terraform", "kubernetes", "iac-security"], ["CWE-16", "CWE-732"], "Write deterministic Rego deny/warn rules in Conftest to validate Kubernetes and Terraform configurations offline in CI before deployment."),
        ("digital_forensics/volatility3", "volatility3", "volatility3_docs", "README.md", "Volatility 3 Memory Forensics Plugin Architecture & Read-Only Artifact Analysis", "forensics", "memory_forensics", ["volatility3", "volatility", "memory", "forensic", "timeline", "timesketch", "dfir"], ["CWE-778"], "Analyze memory images strictly read-only with Volatility 3 plugins, record SHA-256 chain-of-custody hashes, and correlate UTC timestamps in Timesketch."),
        ("digital_forensics/timesketch", "timesketch", "timesketch_docs", "README.md", "Google Timesketch Collaborative Forensic Timeline Correlation & UTC Normalization", "forensics", "timeline_forensics", ["timesketch", "timeline", "forensic", "volatility", "memory", "dfir"], ["CWE-778"], "Normalize multi-source forensic timestamps to UTC ISO-8601 and preserve immutable raw evidence digests before timeline correlation."),
        ("artifact_analysis/LIEF", "LIEF", "lief_binary_docs", "README.md", "LIEF Zero-Execution ELF, PE & Mach-O Header and Mitigation Inspection", "binary_re", "binary_headers", ["lief", "kaitai", "elf", "pe", "mach-o", "binary", "format", "header", "nx", "pie"], ["CWE-119"], "Inspect untrusted ELF/PE/Mach-O headers in memory via LIEF/Kaitai without executing binaries, verifying NX, PIE, Stack Canary, and RELRO."),
    ]
    for rel_dir, slug, sid, sfile, title, dom, sub, tags, cwes, rem in std_singles:
        fp = RESEARCH_P49 / rel_dir / sfile
        if slug not in rmeta:
            continue
        excerpt = fp.read_text(encoding="utf-8", errors="ignore")[:900] if fp.is_file() else title
        kid = f"P49-{sid.upper()}-001"
        rec = _build_kb_record(
            kid=kid,
            source_id=sid,
            repo_meta=rmeta[slug],
            sfile=sfile,
            title=title,
            ktype="security_standard",
            domain=dom,
            subdomain=sub,
            vclass=sub,
            summary=f"{title}: {excerpt}",
            cwes=cwes,
            attck=[],
            tags=tags,
            remediation=rem,
            force_local_ref_only=(slug == "volatility3"),
        )
        _add_rec(rec)

    # 7. Bandit Python AST Plugins (`secure_code/bandit/bandit/plugins/*.py`)
    b_dir = RESEARCH_P49 / "secure_code" / "bandit" / "bandit" / "plugins"
    if b_dir.is_dir() and "bandit" in rmeta:
        for py_p in sorted(b_dir.glob("*.py"))[:22]:
            if py_p.name == "__init__.py":
                continue
            raw_py = py_p.read_text(encoding="utf-8", errors="ignore")
            doc_m = re.search(r'"""([\s\S]{30,900}?)"""', raw_py)
            bid_m = re.search(r"@test\.test_id\(['\"](B\d{3})['\"]\)", raw_py)
            bid = bid_m.group(1) if bid_m else py_p.stem.upper()
            doc_s = doc_m.group(1) if doc_m else raw_py[:600]
            cwes = _CWE_RE.findall(raw_py)
            if not cwes:
                if "subprocess" in py_p.stem or "shell" in raw_py:
                    cwes = ["CWE-78"]
                elif "pickle" in py_p.stem or "yaml" in py_p.stem:
                    cwes = ["CWE-502"]
                elif "sql" in py_p.stem:
                    cwes = ["CWE-89"]
                elif "hash" in py_p.stem or "cipher" in py_p.stem:
                    cwes = ["CWE-327"]
                else:
                    cwes = ["CWE-20"]
            kid = f"P49-BANDIT-{bid}-{py_p.stem.upper()[:18]}"
            rec = _build_kb_record(
                kid=kid,
                source_id="bandit_rules",
                repo_meta=rmeta["bandit"],
                sfile=f"bandit/plugins/{py_p.name}",
                title=f"Bandit Python AST Rule {bid} ({py_p.stem}): {', '.join(cwes[:2])}",
                ktype="static_analysis_rule",
                domain="web",
                subdomain="python_ast",
                vclass="command_injection" if "CWE-78" in cwes else ("insecure_deserialization" if "CWE-502" in cwes else "secure_code"),
                summary=f"Bandit Python AST static analysis check {bid} ({py_p.name}, {', '.join(cwes[:2])}): {doc_s}",
                cwes=cwes[:3],
                attck=[],
                tags=["bandit", bid.lower(), py_p.stem.lower(), "ast", "python", "static-analysis"] + [c.lower() for c in cwes[:2]],
                technologies=["python"],
                tools=["bandit"],
                remediation="Eliminate unsafe sink (use subprocess shell=False argument lists, yaml.safe_load(), JSON instead of pickle, parameterized SQL, and SHA-256).",
            )
            _add_rec(rec)
            for c in cwes[:2]:
                crosswalks.append(("Bandit", bid, "detects_cwe", "CWE", c.upper(), kid, 0.94))

    # 8. Gitleaks Secret Detection Rules (`secure_code/gitleaks/cmd/generate/config/rules/*.go`)
    gl_dir = RESEARCH_P49 / "secure_code" / "gitleaks" / "cmd" / "generate" / "config" / "rules"
    if gl_dir.is_dir() and "gitleaks" in rmeta:
        for gp in sorted(gl_dir.glob("*.go"))[:18]:
            if gp.name.endswith("_test.go"):
                continue
            gtxt = gp.read_text(encoding="utf-8", errors="ignore")
            rids = re.findall(r'RuleID:\s*"([^"]+)"', gtxt)
            descs = re.findall(r'Description:\s*"([^"]+)"', gtxt)
            ents = re.findall(r"Entropy:\s*([0-9.]+)", gtxt)
            if not rids:
                continue
            kid = f"P49-GITLEAKS-{gp.stem.upper()[:22]}"
            rec = _build_kb_record(
                kid=kid,
                source_id="gitleaks_rules",
                repo_meta=rmeta["gitleaks"],
                sfile=f"cmd/generate/config/rules/{gp.name}",
                title=f"Gitleaks Secret Detection Rules ({gp.stem}): {', '.join(rids[:3])}",
                ktype="secret_detection_rule",
                domain="web",
                subdomain="secret_scanning",
                vclass="information_disclosure",
                summary=f"Gitleaks secret detection rule family '{gp.stem}' (rules={', '.join(rids[:6])}; entropy thresholds={', '.join(ents[:3]) or 'pattern+keyword'}): {' '.join(descs[:4])}",
                cwes=["CWE-798", "CWE-312"],
                attck=["T1552.001"],
                tags=["gitleaks", "secret", "entropy", "credential", "rule", "redaction", gp.stem.lower(), "cwe-798"],
                tools=["gitleaks"],
                remediation="Redact detected secrets immediately, rotate compromised credentials, and load secrets from runtime secret managers rather than source files.",
            )
            _add_rec(rec)
            crosswalks.append(("Gitleaks", rids[0], "detects_cwe", "CWE", "CWE-798", kid, 0.95))

    # 9. CIS Kubernetes Benchmark (`kube-bench/cfg/cis-1.8/*.yaml`) & Fairwinds Polaris (`polaris/pkg/config/checks/*.yaml`)
    kb_cis_dir = RESEARCH_P49 / "cloud_security" / "kube-bench" / "cfg" / "cis-1.8"
    if kb_cis_dir.is_dir() and "kube-bench" in rmeta:
        for yp in sorted(kb_cis_dir.glob("*.yaml")):
            if yp.name == "config.yaml":
                continue
            yobj = yaml.safe_load(yp.read_text(encoding="utf-8", errors="ignore")) or {}
            for grp in (yobj.get("groups") or []):
                for chk in (grp.get("checks") or [])[:10]:
                    cid = str(chk.get("id") or "")
                    ctitle = str(chk.get("text") or "")
                    crem = str(chk.get("remediation") or "")
                    if not cid or not ctitle:
                        continue
                    kid = f"P49-KUBEBENCH-{cid.replace('.', '_')}"
                    rec = _build_kb_record(
                        kid=kid,
                        source_id="kube_bench_cis",
                        repo_meta=rmeta["kube-bench"],
                        sfile=f"cfg/cis-1.8/{yp.name}",
                        title=f"CIS Kubernetes Benchmark (kube-bench) {cid}: {ctitle}",
                        ktype="cloud_hardening_check",
                        domain="container_k8s",
                        subdomain="cis_kubernetes_1_8",
                        vclass="k8s_rbac_weakness",
                        summary=f"CIS Kubernetes v1.8 check {cid} ({yp.stem}) — {ctitle}. Pod security controls include privileged, allowPrivilegeEscalation, hostNetwork, hostPID, runAsNonRoot.",
                        cwes=["CWE-250", "CWE-269", "CWE-732"],
                        attck=["T1611"],
                        tags=["kube-bench", "cis", "cis-k8s", "kubernetes", "pod", "privileged", "allowprivilegeescalation", "hostnetwork"],
                        technologies=["kubernetes", "containers"],
                        tools=["kube-bench"],
                        remediation=crem,
                    )
                    _add_rec(rec)
                    crosswalks.append(("CIS-K8S", cid, "maps_to_cwe", "CWE", "CWE-250", kid, 0.91))

    pol_dir = RESEARCH_P49 / "cloud_security" / "polaris" / "pkg" / "config" / "checks"
    if pol_dir.is_dir() and "polaris" in rmeta:
        for yp in sorted(pol_dir.glob("*.yaml"))[:15]:
            yobj = yaml.safe_load(yp.read_text(encoding="utf-8", errors="ignore")) or {}
            msg = str(yobj.get("successMessage") or "") + " / " + str(yobj.get("failureMessage") or "")
            cat = str(yobj.get("category") or "Security")
            if cat.lower() != "security":
                continue
            kid = f"P49-POLARIS-{yp.stem.upper()[:24]}"
            rec = _build_kb_record(
                kid=kid,
                source_id="fairwinds_polaris",
                repo_meta=rmeta["polaris"],
                sfile=f"pkg/config/checks/{yp.name}",
                title=f"Kubernetes Pod Security Check (Polaris): {yp.stem}",
                ktype="cloud_hardening_check",
                domain="container_k8s",
                subdomain="kubernetes_pod_security",
                vclass="k8s_rbac_weakness",
                summary=f"Fairwinds Polaris Kubernetes security check '{yp.stem}': {msg}",
                cwes=["CWE-250", "CWE-269"],
                attck=[],
                tags=["polaris", "kubernetes", "pod", "securitycontext", yp.stem.lower()],
                technologies=["kubernetes"],
                remediation=f"Ensure Kubernetes workload satisfies Polaris check '{yp.stem}': {yobj.get('successMessage', '')}",
            )
            _add_rec(rec)

    # 10. Hadolint (`cloud_security/hadolint/src/Hadolint/Rule/DL*.hs`) & Dockle (`cloud_security/dockle/pkg/assessor`)
    hl_dir = RESEARCH_P49 / "cloud_security" / "hadolint" / "src" / "Hadolint" / "Rule"
    if hl_dir.is_dir() and "hadolint" in rmeta:
        for hp in sorted(hl_dir.glob("DL30*.hs"))[:14]:
            htxt = hp.read_text(encoding="utf-8", errors="ignore")
            msg_m = re.search(r'message\s*=\s*"([^"]+)"', htxt)
            msg = msg_m.group(1) if msg_m else f"Dockerfile hardening rule {hp.stem}"
            kid = f"P49-HADOLINT-{hp.stem.upper()}"
            rec = _build_kb_record(
                kid=kid,
                source_id="hadolint_rules",
                repo_meta=rmeta["hadolint"],
                sfile=f"src/Hadolint/Rule/{hp.name}",
                title=f"Hadolint & Dockle Dockerfile Security Rule {hp.stem}: {msg}",
                ktype="container_hardening_rule",
                domain="container_k8s",
                subdomain="dockerfile_hardening",
                vclass="container_hardening",
                summary=f"Hadolint Dockerfile security rule {hp.stem} (aligned with CIS Docker / Dockle non-root USER, pinned image digest, HEALTHCHECK): {msg}",
                cwes=["CWE-250", "CWE-829"],
                attck=[],
                tags=["hadolint", "dockle", "cis-docker", "dockerfile", hp.stem.lower(), "root", "user", "healthcheck"],
                technologies=["docker", "oci"],
                remediation="Pin base images by explicit version/digest, run containers as a non-root USER, avoid remote ADD, and define a HEALTHCHECK.",
                force_local_ref_only=True,  # GPL-3.0 upstream -> strictly local reference metadata
            )
            _add_rec(rec)

    # 11. Sigma Detection Rules (`detection_engineering/sigma/rules/{web,cloud}/**/*.yml`)
    sig_dir = RESEARCH_P49 / "detection_engineering" / "sigma" / "rules"
    if sig_dir.is_dir() and "sigma" in rmeta:
        sig_files = sorted(list((sig_dir / "web").rglob("*.yml")) + list((sig_dir / "cloud").rglob("*.yml")))[:35]
        for sp in sig_files:
            sobj = yaml.safe_load(sp.read_text(encoding="utf-8", errors="ignore"))
            if not isinstance(sobj, dict) or not sobj.get("title"):
                continue
            sid_u = str(sobj.get("id") or sp.stem)
            ls = sobj.get("logsource") or {}
            det = sobj.get("detection") or {}
            cond = str(det.get("condition") or "")
            sels = [k for k in det.keys() if k != "condition"]
            stags = [str(t) for t in (sobj.get("tags") or [])]
            att_ids = [t.split("attack.", 1)[-1].upper() for t in stags if re.match(r"^attack\.t\d{4}", t, re.I)]
            fps_note = "; ".join(str(x) for x in (sobj.get("falsepositives") or [])[:3])
            rel_sp = str(sp.relative_to(RESEARCH_P49 / "detection_engineering" / "sigma"))
            kid = f"P49-SIGMA-{sp.stem.upper()[:22]}-{hashlib.sha256(rel_sp.encode()).hexdigest()[:6].upper()}"
            rec = _build_kb_record(
                kid=kid,
                source_id="sigma_rules",
                repo_meta=rmeta["sigma"],
                sfile=rel_sp,
                title=f"Sigma Detection Rule: {sobj['title']}",
                ktype="detection_rule",
                domain="forensics",
                subdomain="sigma_detection",
                vclass="detection_engineering",
                summary=(
                    f"Sigma YAML detection rule '{sobj['title']}' (id={sid_u}, level={sobj.get('level', 'medium')}, "
                    f"logsource={json.dumps(ls)}, selections={sels}, condition='{cond}', ATT&CK={att_ids}): "
                    f"{sobj.get('description', '')}. False-positive filters: {fps_note or 'environment-specific'}."
                ),
                cwes=["CWE-778"],
                attck=att_ids,
                tags=["sigma", "logsource", "detection", "condition", "att&ck"] + [a.lower() for a in att_ids],
                technologies=[str(ls.get("product") or ls.get("category") or "logs")],
                remediation="Ensure logsource telemetry emits required selection fields and tune filter blocks for authorized administrative activity.",
            )
            _add_rec(rec)
            for aid in att_ids:
                crosswalks.append(("Sigma", sid_u, "detects_attck", "MITRE-ATTCK", aid, kid, 0.93))

    # 12. OCSF Schema (`ocsf-schema`), Elastic ECS (`ecs`), MISP Taxonomies (`misp-taxonomies`)
    ocsf_dir = RESEARCH_P49 / "detection_engineering" / "ocsf-schema"
    if (ocsf_dir / "categories.json").is_file() and "ocsf-schema" in rmeta:
        cats = json.loads((ocsf_dir / "categories.json").read_text(encoding="utf-8", errors="ignore"))
        attr_cats = (cats.get("attributes") or {}) if isinstance(cats, dict) else {}
        for cname, cval in list(attr_cats.items())[:8]:
            if not isinstance(cval, dict):
                continue
            kid = f"P49-OCSF-CAT-{cname.upper()[:20]}"
            rec = _build_kb_record(
                kid=kid,
                source_id="ocsf_schema",
                repo_meta=rmeta["ocsf-schema"],
                sfile="categories.json",
                title=f"OCSF Open Cybersecurity Schema Framework Category: {cval.get('caption', cname)}",
                ktype="telemetry_schema",
                domain="forensics",
                subdomain="ocsf_telemetry",
                vclass="telemetry_schema",
                summary=f"OCSF Open Cybersecurity Schema Framework event category '{cval.get('caption', cname)}' (uid={cval.get('uid')}) for normalized security telemetry and severity mapping: {cval.get('description', '')}",
                cwes=["CWE-778"],
                attck=[],
                tags=["ocsf", "ecs", "schema", "event", "telemetry", "category", cname.lower()],
                remediation="Normalize security findings and incident events using OCSF category_uid, class_uid, severity_id, activity_id, and UTC time.",
            )
            _add_rec(rec)

    misp_dir = RESEARCH_P49 / "threat_intelligence" / "misp-taxonomies"
    if misp_dir.is_dir() and "misp-taxonomies" in rmeta:
        for mt in sorted(misp_dir.glob("*/machinetag.json")):
            mobj = json.loads(mt.read_text(encoding="utf-8", errors="ignore"))
            ns = str(mobj.get("namespace") or mt.parent.name)
            preds = [str(p.get("value") or "") for p in (mobj.get("predicates") or [])[:8] if isinstance(p, dict)]
            kid = f"P49-MISP-TAX-{re.sub(r'[^A-Za-z0-9]+', '_', ns).upper()}"
            rec = _build_kb_record(
                kid=kid,
                source_id="misp_taxonomies",
                repo_meta=rmeta["misp-taxonomies"],
                sfile=f"{mt.parent.name}/machinetag.json",
                title=f"MISP Threat Intelligence Taxonomy & STIX 2.1 Indicator Tagging: {ns}",
                ktype="threat_taxonomy",
                domain="malware",
                subdomain="threat_intelligence",
                vclass="threat_intelligence",
                summary=f"MISP machine-tag taxonomy '{ns}' (predicates={', '.join(preds)}; paired with STIX 2.1 indicator patterning): {mobj.get('description', '')}",
                cwes=["CWE-1059"],
                attck=[],
                tags=["misp", "taxonomy", "stix", "stix-2.1", "indicator", "threat", ns.lower()],
                remediation="Classify threat indicators and confidence levels using standardized MISP machine tags and strict STIX 2.1 validation.",
            )
            _add_rec(rec)

    # 13. Kaitai Struct Formats (`kaitai_struct_formats`), Wycheproof (`wycheproof`), Trail of Bits Handbook (`testing-handbook`)
    ks_dir = RESEARCH_P49 / "artifact_analysis" / "kaitai_struct_formats"
    if ks_dir.is_dir() and "kaitai_struct_formats" in rmeta:
        for kp in sorted(ks_dir.rglob("*.ksy"))[:18]:
            kobj = yaml.safe_load(kp.read_text(encoding="utf-8", errors="ignore"))
            if not isinstance(kobj, dict):
                continue
            meta = kobj.get("meta") or {}
            kid_s = str(meta.get("id") or kp.stem)
            ktitle = str(meta.get("title") or kp.stem)
            file_lic = str(meta.get("license") or "NOASSERTION_FILE_UNSPECIFIED").strip()
            file_permissive = file_lic in ("CC0-1.0", "MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause")
            ks_file_meta = {
                **rmeta["kaitai_struct_formats"],
                "inspected_license": file_lic,
                "license_classification": "A_FILE_SPDX_VERIFIED" if file_permissive else "D_FILE_LICENSE_QUARANTINED",
                "redistributable": file_permissive,
            }
            doc_s = str(kobj.get("doc") or f"Declarative binary format specification for {ktitle}")
            rel_kp = str(kp.relative_to(ks_dir))
            kid = f"P49-KAITAI-{re.sub(r'[^A-Za-z0-9]+', '_', kid_s).upper()[:18]}-{hashlib.sha256(rel_kp.encode()).hexdigest()[:6].upper()}"
            rec = _build_kb_record(
                kid=kid,
                source_id="kaitai_formats_p49",
                repo_meta=ks_file_meta,
                sfile=rel_kp,
                title=f"Kaitai Struct Binary Format Specification: {ktitle} ({kid_s})",
                ktype="artifact_format_spec",
                domain="binary_re",
                subdomain="binary_format",
                vclass="artifact_analysis",
                summary=f"Kaitai Struct declarative binary header/format specification '{ktitle}' ({rel_kp}) enabling safe zero-execution ELF/PE/archive parsing alongside LIEF: {doc_s}",
                cwes=["CWE-20", "CWE-119"],
                attck=[],
                tags=["kaitai", "lief", "binary", "format", "header", "elf", kid_s.lower()],
                remediation="Parse untrusted binary headers declaratively in memory without executing unknown binaries.",
                force_local_ref_only=not file_permissive,
            )
            _add_rec(rec)

    wp_dir = RESEARCH_P49 / "artifact_analysis" / "wycheproof" / "doc"
    if wp_dir.is_dir() and "wycheproof" in rmeta:
        for wp in sorted(wp_dir.glob("*.md"))[:16]:
            wtxt = wp.read_text(encoding="utf-8", errors="ignore")
            if len(wtxt.strip()) < 80:
                continue
            kid = f"P49-WYCHEPROOF-{re.sub(r'[^A-Za-z0-9]+', '_', wp.stem).upper()[:18]}-{hashlib.sha256(wp.name.encode()).hexdigest()[:6].upper()}"
            rec = _build_kb_record(
                kid=kid,
                source_id="wycheproof_p49",
                repo_meta=rmeta["wycheproof"],
                sfile=f"doc/{wp.name}",
                title=f"Project Wycheproof Cryptographic Assurance & Test Vectors: {wp.stem}",
                ktype="crypto_assurance",
                domain="crypto",
                subdomain="wycheproof_vectors",
                vclass="crypto_weakness",
                summary=f"Project Wycheproof cryptographic edge-case and test vector analysis ({wp.name}) covering ECDSA, AES-GCM, RSA padding, and invalid parameters: {wtxt[:900]}",
                cwes=["CWE-327", "CWE-347", "CWE-323"],
                attck=[],
                tags=["wycheproof", "cryptograph", "test vector", "ecdsa", "aes-gcm", "rsa", wp.stem.lower(), "cwe-327"],
                remediation="Validate cryptographic implementations against Wycheproof edge-case vectors, enforce authenticated encryption with unique nonces, and reject weak parameters.",
            )
            _add_rec(rec)

    tob_dir = RESEARCH_P49 / "secure_code" / "testing-handbook" / "content" / "docs"
    if tob_dir.is_dir() and "testing-handbook" in rmeta:
        for tp in sorted(tob_dir.rglob("*.md"))[:16]:
            if tp.name == "_index.md":
                continue
            ttxt = tp.read_text(encoding="utf-8", errors="ignore")
            if len(ttxt.strip()) < 120:
                continue
            rel_tp = str(tp.relative_to(RESEARCH_P49 / "secure_code" / "testing-handbook"))
            kid = f"P49-TOB-{re.sub(r'[^A-Za-z0-9]+', '_', tp.stem).upper()[:18]}-{hashlib.sha256(rel_tp.encode()).hexdigest()[:6].upper()}"
            rec = _build_kb_record(
                kid=kid,
                source_id="trailofbits_handbook",
                repo_meta=rmeta["testing-handbook"],
                sfile=rel_tp,
                title=f"Trail of Bits Testing Handbook: {tp.stem}",
                ktype="secure_code_guidance",
                domain="web",
                subdomain="static_and_invariant_testing",
                vclass="secure_code",
                summary=f"Trail of Bits Testing Handbook ({rel_tp}): {ttxt[:900]}",
                cwes=["CWE-20"],
                attck=[],
                tags=["trail-of-bits", "testing-handbook", "static-analysis", "fuzzing", tp.stem.lower()],
                remediation="Codify explicit security invariants and run deterministic static and property-based checks on local source fixtures.",
            )
            _add_rec(rec)

    # 14. Index all 24 Phase 4.9 Normalized Reference Methodologies (`REF-P49-*`) + link relationships
    from nexus.phase49_reference_methodologies import get_phase49_reference_methodologies

    rmeta_by_url = {str(v.get("url") or "").lower().rstrip("/"): v for v in rmeta.values() if v.get("url")}
    for rm in get_phase49_reference_methodologies():
        rm_id = rm["canonical_methodology_id"]
        kid = f"P49-{rm_id}"
        matched_rm_repo = rmeta_by_url.get(rm["source_repository"].lower().rstrip("/"), {})
        rm_lic = str(matched_rm_repo.get("inspected_license") or matched_rm_repo.get("expected_license") or "Apache-2.0")
        if "Detection-Rule" in str(matched_rm_repo.get("expected_license") or ""):
            rm_lic = "Detection-Rule-License-1.1"
        rm_redist = bool(matched_rm_repo.get("redistributable", True)) and ("Detection-Rule" not in rm_lic) and (rm_lic not in ("GPL", "GPL-3.0", "CUSTOM_REVIEW_REQUIRED"))
        real_rm_meta = {
            "name": rm["title"],
            "url": rm["source_repository"],
            "commit_sha": rm["source_revision"],
            "inspected_license": rm_lic,
            "license_classification": str(matched_rm_repo.get("license_classification") or ("A_PERMISSIVE_OPEN" if rm_redist else "D_THIRD_PARTY_REVIEW_REQUIRED")),
            "redistributable": rm_redist,
        }
        rec = _build_kb_record(
            kid=kid,
            source_id="phase49_reference_methodology",
            repo_meta=real_rm_meta,
            sfile="nexus/phase49_reference_methodologies.py",
            title=f"{rm_id}: {rm['title']}",
            ktype="reference_methodology",
            domain=rm["security_domain"],
            subdomain="reference_methodology",
            vclass="defensive_methodology",
            summary=(
                f"{rm['title']} ({rm_id}). Control: {rm['security_control_description']} "
                f"Evidence Required: {rm['evidence_requirements']} "
                f"False-Positive Gate: {rm['false_positive_considerations']}"
            ),
            cwes=rm["cwe_mappings"],
            attck=[],
            tags=["reference_methodology", rm_id.lower()] + [s.lower() for s in rm["relevant_security_standards"]],
            remediation=rm["remediation_guidance"],
            confidence=0.96,
        )
        _add_rec(rec)
        for c in rm["cwe_mappings"]:
            crosswalks.append(("STRIX-REF-METHODOLOGY", rm_id, "addresses_cwe", "CWE", c.upper(), kid, 0.95))

    return records, crosswalks, relationships, stats_by_source


def ingest_phase49_knowledge(*, db_path: Path = DUAL_KB_DB, dry_run: bool = False) -> dict[str, Any]:
    """
    Transactionally ingest harvested Phase 4.9 defensive records, crosswalks, and
    verified intra-KB relationships into `dual_kb_index.db` with full deduplication
    and 100% idempotency (`0` mutations on second pass).
    """
    records, crosswalks, relationships, harvested_by_source = harvest_phase49_records()

    con = sqlite3.connect(str(db_path), timeout=25.0)
    try:
        con.execute("PRAGMA busy_timeout = 25000")
        before_records = con.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
        before_rels = con.execute("SELECT COUNT(*) FROM kb_relationships").fetchone()[0]
        before_cw = con.execute("SELECT COUNT(*) FROM kb_crosswalk").fetchone()[0]
        before_unresolved = con.execute("SELECT COUNT(*) FROM unresolved_refs").fetchone()[0]

        existing_by_kid: dict[str, str] = {}
        existing_hashes: set[str] = set()
        existing_titles: dict[str, str] = {}
        for kid_e, ch_e, sid_e, nt_e in con.execute(
            "SELECT knowledge_id, content_hash, source_id, normalized_title FROM kb_records"
        ):
            existing_by_kid[str(kid_e)] = str(ch_e or "")
            if ch_e:
                existing_hashes.add(str(ch_e))
            tk = f"{sid_e}|{_norm_title_key(nt_e)}"
            existing_titles[tk] = str(kid_e)

        gross_parsed = len(records)
        exact_dup_skipped = 0
        semantic_dup_skipped = 0
        unchanged_idempotent = 0
        net_added = 0
        added_by_source: dict[str, int] = {}
        to_insert: list[dict[str, Any]] = []

        for r in records:
            kid = r["knowledge_id"]
            chash = r["content_hash"]
            tkey = f"{r['source_id']}|{_norm_title_key(r['normalized_title'])}"

            if existing_by_kid.get(kid) == chash:
                unchanged_idempotent += 1
                continue
            if chash in existing_hashes and kid not in existing_by_kid:
                exact_dup_skipped += 1
                continue
            if tkey in existing_titles and existing_titles[tkey] != kid:
                semantic_dup_skipped += 1
                continue

            to_insert.append(r)
            existing_by_kid[kid] = chash
            existing_hashes.add(chash)
            existing_titles[tkey] = kid
            net_added += 1
            added_by_source[r["source_id"]] = added_by_source.get(r["source_id"], 0) + 1

        valid_kids = set(existing_by_kid.keys())
        existing_rel_pairs = {
            (str(a), str(rel), str(b))
            for a, rel, b in con.execute("SELECT source_kid, relation, target_kid FROM kb_relationships")
        }
        valid_new_rels: list[tuple[str, str, str, str, float, int, str]] = []
        broken_rels_rejected = 0
        for sk, rel, tk, pcls, sim, cflag, rsn in relationships:
            if sk not in valid_kids or tk not in valid_kids:
                broken_rels_rejected += 1
                continue
            if (sk, rel, tk) not in existing_rel_pairs:
                existing_rel_pairs.add((sk, rel, tk))
                valid_new_rels.append((sk, rel, tk, pcls, sim, cflag, rsn))

        existing_cw = {
            (str(a), str(b), str(c), str(d), str(e))
            for a, b, c, d, e in con.execute(
                "SELECT src_framework, src_id, relation, dst_framework, dst_id FROM kb_crosswalk"
            )
        }
        new_cw = [
            cw for cw in crosswalks
            if (cw[0], cw[1], cw[2], cw[3], cw[4]) not in existing_cw and cw[5] in valid_kids
        ]
        for cw in new_cw:
            existing_cw.add((cw[0], cw[1], cw[2], cw[3], cw[4]))

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "before_records": before_records,
                "gross_parsed": gross_parsed,
                "would_add_records": net_added,
                "exact_sha256_duplicates_excluded": exact_dup_skipped,
                "semantic_title_duplicates_excluded": semantic_dup_skipped,
                "unchanged_idempotent": unchanged_idempotent,
                "would_add_crosswalks": len(new_cw),
                "would_add_relationships": len(valid_new_rels),
                "broken_relationships_rejected": broken_rels_rejected,
            }

        con.execute("BEGIN IMMEDIATE")
        for r in to_insert:
            kid = r["knowledge_id"]
            con.execute(
                """
                INSERT OR REPLACE INTO kb_records (
                    knowledge_id, source_id, source_repository, source_commit, source_file,
                    source_url, source_license, license_classification, redistributable,
                    attribution, original_title, normalized_title, knowledge_type,
                    security_domain, security_subdomain, vulnerability_class, safety_classification,
                    freshness, confidence, validation_status, content_hash, imported_at,
                    last_updated, platforms_text, technologies_text, tools_text, attck_text,
                    cwe_text, tags_text, summary_text, record_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    kid, r["source_id"], r["source_repository"], r["source_commit"], r["source_file"],
                    r["source_url"], r["source_license"], r["license_classification"], 1 if r["redistributable"] else 0,
                    r["attribution"], r["original_title"], r["normalized_title"], r["knowledge_type"],
                    r["security_domain"], r["security_subdomain"], r["vulnerability_class"], r["safety_classification"],
                    r["freshness"], r["confidence"], r["validation_status"], r["content_hash"], r["imported_at"],
                    r["last_updated"], " ".join(r["platforms"]), " ".join(r["technologies"]), " ".join(r["tools"]),
                    " ".join(r["mitre_attack"]), " ".join(r["cwe"]), " ".join(r["tags"]), r["summary"],
                    json.dumps(r),
                ),
            )
            con.execute("DELETE FROM kb_fts WHERE knowledge_id=?", (kid,))
            con.execute(
                """
                INSERT INTO kb_fts (
                    knowledge_id, source_id, normalized_title, security_domain,
                    vulnerability_class, technologies_text, tools_text, attck_text,
                    cwe_text, tags_text, summary_text
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    kid, r["source_id"], r["normalized_title"], r["security_domain"],
                    r["vulnerability_class"], " ".join(r["technologies"]), " ".join(r["tools"]),
                    " ".join(r["mitre_attack"]), " ".join(r["cwe"]), " ".join(r["tags"]), r["summary"],
                ),
            )

        if valid_new_rels:
            con.executemany(
                """
                INSERT INTO kb_relationships
                    (source_kid, relation, target_kid, provenance_class, similarity, conflict_flagged, reason)
                VALUES (?,?,?,?,?,?,?)
                """,
                valid_new_rels,
            )

        if new_cw:
            con.executemany(
                """
                INSERT OR IGNORE INTO kb_crosswalk
                    (src_framework, src_id, relation, dst_framework, dst_id, source_kid, confidence)
                VALUES (?,?,?,?,?,?,?)
                """,
                new_cw,
            )

        after_records = con.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
        after_rels = con.execute("SELECT COUNT(*) FROM kb_relationships").fetchone()[0]
        after_cw = con.execute("SELECT COUNT(*) FROM kb_crosswalk").fetchone()[0]
        missing_prov = con.execute(
            "SELECT COUNT(*) FROM kb_records WHERE COALESCE(source_repository,'')='' OR COALESCE(content_hash,'')='' OR COALESCE(source_license,'')=''"
        ).fetchone()[0]
        dangling_rels = con.execute(
            """
            SELECT COUNT(*) FROM kb_relationships rel
            LEFT JOIN kb_records s ON s.knowledge_id = rel.source_kid
            LEFT JOIN kb_records t ON t.knowledge_id = rel.target_kid
            WHERE s.knowledge_id IS NULL OR t.knowledge_id IS NULL
            """
        ).fetchone()[0]

        now_iso = _utc_now()
        if net_added > 0 or len(new_cw) > 0 or len(valid_new_rels) > 0:
            summary_payload = {
                "gross_parsed": gross_parsed,
                "harvested_by_source": harvested_by_source,
                "net_added_records": net_added,
                "added_by_source": added_by_source,
                "exact_sha256_duplicates_excluded": exact_dup_skipped,
                "semantic_title_duplicates_excluded": semantic_dup_skipped,
                "unchanged_idempotent": unchanged_idempotent,
                "new_crosswalks_added": len(new_cw),
                "new_relationships_added": len(valid_new_rels),
                "broken_relationships_rejected": broken_rels_rejected,
                "missing_provenance_records": missing_prov,
                "dangling_relationship_edges": dangling_rels,
            }
            con.execute(
                "INSERT OR REPLACE INTO kb_quality_audit (audit_key, category, count, details_json, audited_at) VALUES (?,?,?,?,?)",
                ("phase49_ingestion_summary", "ingestion", net_added, json.dumps(summary_payload), now_iso),
            )
            mrow = con.execute("SELECT v FROM import_meta WHERE k='manifest'").fetchone()
            mdata = json.loads(mrow[0]) if (mrow and mrow[0]) else {}
            mdata["total_indexed_records"] = int(after_records)
            mdata["total_relationships"] = int(after_rels)
            mdata["crosswalk_links"] = int(after_cw)
            mdata["phase49_upgraded_at_utc"] = now_iso
            con.execute("INSERT OR REPLACE INTO import_meta (k, v) VALUES ('manifest', ?)", (json.dumps(mdata),))

        con.commit()
        qc = con.execute("PRAGMA quick_check").fetchone()[0]
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

    try:
        from nexus.dual_knowledge_brain import _clear_search_cache

        _clear_search_cache()
    except Exception:
        pass

    return {
        "ok": qc == "ok",
        "quick_check": qc,
        "before_records": before_records,
        "after_records": after_records,
        "net_added_records": net_added,
        "gross_parsed": gross_parsed,
        "exact_sha256_duplicates_excluded": exact_dup_skipped,
        "semantic_title_duplicates_excluded": semantic_dup_skipped,
        "unchanged_idempotent": unchanged_idempotent,
        "added_by_source": added_by_source,
        "before_crosswalks": before_cw,
        "after_crosswalks": after_cw,
        "new_crosswalks_added": after_cw - before_cw,
        "before_relationships": before_rels,
        "after_relationships": after_rels,
        "new_relationships_added": after_rels - before_rels,
        "before_unresolved_refs": before_unresolved,
        "broken_relationships_rejected": broken_rels_rejected,
        "missing_provenance_records": missing_prov,
        "dangling_relationship_edges": dangling_rels,
    }


def apply_phase49_1_kb_integrity_and_ref_reconciliation(
    *,
    db_path: Path = DUAL_KB_DB,
    dry_run: bool = False,
) -> dict[str, Any]:
    """
    Phase 4.9.1 Sections 8, 15, 16 & 22:
      1. Synchronize per-file SPDX license & redistribution quarantine metadata on Phase 4.9
         records (`P49-KAITAI-*`, `P49-REF-P49-*`, `sigma_rules`) without deleting or
         altering `content_hash` or historical records.
      2. Ensure expression indexes exist on `kb_crosswalk(UPPER(src_id))` and `kb_crosswalk(UPPER(dst_id))`.
      3. Transactionally reconcile ONLY exact same-source unique provenance-backed references
         from `unresolved_refs` (`strip_prefix_pipe_quotes_or_double_apostrophe`) into
         `kb_relationships` + `reconciled_unresolved_refs_audit`, preserving all 27,751
         historical rows in `unresolved_refs` and guaranteeing 0 mutations on second pass.
    """
    import os
    from nexus.dual_knowledge_brain import _clear_search_cache, normalize_knowledge_reference

    records, _, _, _ = harvest_phase49_records()
    rec_by_kid = {r["knowledge_id"]: r for r in records}

    con = sqlite3.connect(str(db_path), timeout=25.0)
    try:
        con.execute("PRAGMA busy_timeout = 25000")
        before_rels = con.execute("SELECT COUNT(*) FROM kb_relationships").fetchone()[0]
        before_unref = con.execute("SELECT COUNT(*) FROM unresolved_refs").fetchone()[0]
        tbls = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        existing_audit_ids: set[int] = set()
        if "reconciled_unresolved_refs_audit" in tbls:
            existing_audit_ids = {int(r[0]) for r in con.execute("SELECT unresolved_ref_id FROM reconciled_unresolved_refs_audit")}

        # 1. Check license metadata drift on harvested P49 records
        license_updates: list[tuple[str, str, int, str, str, str]] = []
        for kid, cur_lic, cur_cls, cur_red, cur_json in con.execute(
            "SELECT knowledge_id, source_license, license_classification, redistributable, record_json FROM kb_records WHERE knowledge_id LIKE 'P49-%'"
        ):
            target = rec_by_kid.get(str(kid))
            if not target:
                continue
            exp_lic = target["source_license"]
            exp_cls = target["license_classification"]
            exp_red = 1 if target["redistributable"] else 0
            if (str(cur_lic) != exp_lic) or (str(cur_cls) != exp_cls) or (int(cur_red) != exp_red):
                obj = json.loads(cur_json)
                obj["source_license"] = exp_lic
                obj["license_classification"] = exp_cls
                obj["redistributable"] = bool(exp_red)
                obj["attribution"] = target["attribution"]
                license_updates.append((exp_lic, exp_cls, exp_red, target["attribution"], json.dumps(obj), str(kid)))

        # 2. Identify exact same-source unique provenance-backed unresolved_refs
        by_exact_key: dict[tuple[str, str], set[str]] = {}
        valid_kids: set[str] = set()
        for kid, sid, sf, ot, nt in con.execute(
            "SELECT knowledge_id, source_id, source_file, original_title, normalized_title FROM kb_records"
        ):
            valid_kids.add(str(kid))
            s_id = str(sid or "unknown")
            if sf:
                b = os.path.basename(str(sf)).lower()
                b_noext = os.path.splitext(b)[0]
                by_exact_key.setdefault((s_id, b), set()).add(str(kid))
                by_exact_key.setdefault((s_id, b_noext), set()).add(str(kid))
            for tv in (ot, nt):
                if tv:
                    by_exact_key.setdefault((s_id, str(tv).strip().lower()), set()).add(str(kid))

        existing_rel_triples = {
            (str(a), str(r), str(b))
            for a, r, b in con.execute("SELECT source_kid, relation, target_kid FROM kb_relationships")
        }

        new_rel_rows: list[tuple[str, str, str, str, str, float, int, str]] = []
        new_audit_rows: list[tuple[int, str, str, str, str, str, str, str, str]] = []
        now_iso = _utc_now()

        for uid, skid, sid, raw_ref, irel in con.execute(
            "SELECT id, source_kid, source_id, raw_ref, intended_relation FROM unresolved_refs ORDER BY id ASC"
        ):
            uid_i = int(uid)
            if uid_i in existing_audit_ids:
                continue
            sk = str(skid)
            s_id = str(sid or "unknown")
            r_str = str(raw_ref or "").strip()
            rl = r_str.lower()
            if not r_str or rl.isdigit() or rl.startswith(("http://", "https://", "mailto:", "ftp://", "#")):
                continue
            norm = normalize_knowledge_reference(r_str)
            base = norm["basename"]
            if not base:
                continue
            hits = by_exact_key.get((s_id, base), set()) - {sk}
            if len(hits) == 1 and sk in valid_kids:
                tk = next(iter(hits))
                rel_type = str(irel or "RELATED_TO")
                rel_id = f"rel:p491:{hashlib.sha256(f'{sk}|{rel_type}|{tk}'.encode()).hexdigest()[:16]}"
                if (sk, rel_type, tk) not in existing_rel_triples:
                    existing_rel_triples.add((sk, rel_type, tk))
                    new_rel_rows.append((
                        rel_id,
                        sk,
                        rel_type,
                        tk,
                        "exact_same_source_reconciled_ref",
                        1.0,
                        0,
                        f"Exact same-source normalized reference '{r_str[:120]}'",
                    ))
                new_audit_rows.append((
                    uid_i,
                    sk,
                    s_id,
                    r_str,
                    rel_type,
                    tk,
                    rel_id,
                    "exact_same_source_strip_prefix_pipe_quotes",
                    now_iso,
                ))

        idx_names = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        missing_indexes = [
            nm for nm in ("idx_crosswalk_src_id_upper", "idx_crosswalk_dst_id_upper") if nm not in idx_names
        ]

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "would_update_licenses": len(license_updates),
                "would_add_relationships": len(new_rel_rows),
                "would_record_reconciled_refs": len(new_audit_rows),
                "would_create_indexes": len(missing_indexes),
                "total_mutations": len(license_updates) + len(new_rel_rows) + len(new_audit_rows) + len(missing_indexes),
            }

        total_mutations = len(license_updates) + len(new_rel_rows) + len(new_audit_rows) + len(missing_indexes)
        if total_mutations > 0:
            con.execute("BEGIN IMMEDIATE")
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS reconciled_unresolved_refs_audit (
                    unresolved_ref_id INTEGER PRIMARY KEY,
                    source_kid TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    raw_ref TEXT NOT NULL,
                    intended_relation TEXT NOT NULL,
                    resolved_target_kid TEXT NOT NULL,
                    rel_id TEXT NOT NULL,
                    provenance_rule TEXT NOT NULL,
                    reconciled_at TEXT NOT NULL
                )
                """
            )
            if "idx_crosswalk_src_id_upper" in missing_indexes:
                con.execute("CREATE INDEX IF NOT EXISTS idx_crosswalk_src_id_upper ON kb_crosswalk(UPPER(src_id))")
            if "idx_crosswalk_dst_id_upper" in missing_indexes:
                con.execute("CREATE INDEX IF NOT EXISTS idx_crosswalk_dst_id_upper ON kb_crosswalk(UPPER(dst_id))")

            for exp_lic, exp_cls, exp_red, attr, new_json, kid in license_updates:
                con.execute(
                    """
                    UPDATE kb_records
                    SET source_license=?, license_classification=?, redistributable=?, attribution=?, record_json=?
                    WHERE knowledge_id=?
                    """,
                    (exp_lic, exp_cls, exp_red, attr, new_json, kid),
                )

            if new_rel_rows:
                con.executemany(
                    """
                    INSERT OR IGNORE INTO kb_relationships
                        (rel_id, source_kid, relation, target_kid, provenance_class, similarity, conflict_flagged, reason)
                    VALUES (?,?,?,?,?,?,?,?)
                    """,
                    new_rel_rows,
                )
            if new_audit_rows:
                con.executemany(
                    """
                    INSERT OR IGNORE INTO reconciled_unresolved_refs_audit
                        (unresolved_ref_id, source_kid, source_id, raw_ref, intended_relation, resolved_target_kid, rel_id, provenance_rule, reconciled_at)
                    VALUES (?,?,?,?,?,?,?,?,?)
                    """,
                    new_audit_rows,
                )

            after_rels_tx = con.execute("SELECT COUNT(*) FROM kb_relationships").fetchone()[0]
            tot_reconciled_tx = con.execute("SELECT COUNT(*) FROM reconciled_unresolved_refs_audit").fetchone()[0]
            audit_summary = {
                "before_unresolved_refs": before_unref,
                "historical_unresolved_rows_preserved": before_unref,
                "exact_provenance_refs_reconciled": tot_reconciled_tx,
                "remaining_unreconciled_refs": before_unref - tot_reconciled_tx,
                "before_relationships": before_rels,
                "after_relationships": after_rels_tx,
                "net_relationships_added": after_rels_tx - before_rels,
                "license_records_synchronized": len(license_updates),
            }
            con.execute(
                "INSERT OR REPLACE INTO kb_quality_audit (audit_key, category, count, details_json, audited_at) VALUES (?,?,?,?,?)",
                ("phase49_1_ref_and_license_assurance", "reconciliation", tot_reconciled_tx, json.dumps(audit_summary), now_iso),
            )
            mrow = con.execute("SELECT v FROM import_meta WHERE k='manifest'").fetchone()
            if mrow and mrow[0]:
                mdata = json.loads(mrow[0])
                mdata["total_relationships"] = int(after_rels_tx)
                mdata["commercial_safe_records"] = int(con.execute("SELECT COUNT(*) FROM kb_records WHERE redistributable=1").fetchone()[0])
                mdata["phase49_1_reconciled_at_utc"] = now_iso
                con.execute("INSERT OR REPLACE INTO import_meta (k, v) VALUES ('manifest', ?)", (json.dumps(mdata),))
            con.commit()

        after_rels = con.execute("SELECT COUNT(*) FROM kb_relationships").fetchone()[0]
        after_unref = con.execute("SELECT COUNT(*) FROM unresolved_refs").fetchone()[0]
        reconciled_total = (
            con.execute("SELECT COUNT(*) FROM reconciled_unresolved_refs_audit").fetchone()[0]
            if "reconciled_unresolved_refs_audit" in {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            else 0
        )
        dangling = con.execute(
            """
            SELECT COUNT(*) FROM kb_relationships rel
            LEFT JOIN kb_records s ON s.knowledge_id = rel.source_kid
            LEFT JOIN kb_records t ON t.knowledge_id = rel.target_kid
            WHERE s.knowledge_id IS NULL OR t.knowledge_id IS NULL
            """
        ).fetchone()[0]
        qc = con.execute("PRAGMA quick_check").fetchone()[0]
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

    _clear_search_cache()
    return {
        "ok": qc == "ok" and dangling == 0,
        "quick_check": qc,
        "dangling_relationships": dangling,
        "license_records_updated": len(license_updates),
        "new_relationships_added": after_rels - before_rels,
        "new_reconciled_refs_recorded": len(new_audit_rows),
        "indexes_created": len(missing_indexes),
        "total_mutations": total_mutations,
        "before_relationships": before_rels,
        "after_relationships": after_rels,
        "historical_unresolved_refs_preserved": after_unref,
        "total_reconciled_refs": reconciled_total,
        "remaining_unreconciled_refs": after_unref - reconciled_total,
    }


if __name__ == "__main__":
    print(json.dumps(ingest_phase49_knowledge(), indent=2))
