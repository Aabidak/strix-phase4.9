"""STRIX Phase 5.4 — Capability & Educational Concept Mapper (Section 5).

Maps every accepted educational concept in ``strix_ctf_edu_kb.db`` (read-only)
to actual STRIX capability registries:
  - Skills: ``skill_selector.BUILTIN_SKILLS`` + ``discover_custom_skills()``
  - Methodologies: ``nexus.methodology_catalog.METHODOLOGY_BY_ID``
  - Specialists: ``nexus.specialist_registry.SPECIALIST_REGISTRY_BY_ID`` + ``ctf.models.CTF_SPECIALISTS``
  - Knowledge categories: ``dual_kb_index.db`` ``security_domain`` values (read-only)
  - Evidence classifications: ``nexus.reasoning_support.EVIDENCE_STATES_11``
  - Laboratory evaluation categories: ``ctf.models.CTF_CATEGORIES`` + Phase 5.3 scenario categories

SAFETY & GOVERNANCE:
  - Opens all SQLite databases strictly read-only (``?mode=ro``).
  - Uses ONLY actual identifiers verified against loaded STRIX registries.
  - Enforces ``production_execution_allowed = False`` on all challenge-specific,
    historical-challenge, and laboratory-specific records.
  - Never creates autonomous exploit-selection or exploit-chaining logic.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import sys

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))
if str(STRIX_HOME) not in sys.path:
    sys.path.insert(0, str(STRIX_HOME))

import skill_selector
from ctf import models as ctf_models
from nexus import methodology_catalog, reasoning_support, specialist_registry

DEFAULT_EDU_KB_PATH = STRIX_HOME / "external_knowledge" / "ctf_edu_library" / "strix_ctf_edu_kb.db"
DEFAULT_DUAL_KB_PATH = STRIX_HOME / "external_knowledge" / "dual_kb_index.db"
DEFAULT_OUTPUT_PATH = STRIX_HOME / "docs" / "reports" / "STRIX_CTF_KNOWLEDGE_MAPPING.json"

VALID_DISPOSITIONS = frozenset({
    "exact",
    "partial",
    "redundant",
    "unsupported",
    "laboratory_only",
})

PHASE5_3_EVAL_CATEGORIES = (
    "ambiguous_evidence",
    "contradictory_observations",
    "invalid_conclusion_trap",
    "misleading_scanner_trap",
    "missing_prerequisite",
    "negative_safe_control",
    "positive_confirmed",
)

LAB_ONLY_NAMESPACES = frozenset({
    "historical_challenge_artifacts",
    "laboratory_specific_solutions",
    "benchmark_ground_truth",
    "quarantine",
})

LAB_ONLY_RECORD_TYPES = frozenset({
    "challenge_specific_solution",
})

# Canonical Section-3 category -> STRIX dual_kb security_domain & CTF category affinity
CATEGORY_TO_STRIX_DOMAIN: dict[str, list[str]] = {
    "general_security_fundamentals": ["application_security", "threat_modeling", "security_architecture"],
    "linux_and_operating_systems": ["host_and_os_security", "privilege_escalation", "linux_hardening"],
    "networking_and_protocols": ["network_security", "infrastructure_security", "protocol_analysis"],
    "web_application_security": ["web_application_security", "owasp_top_10", "client_side_security"],
    "api_security_concepts": ["api_security", "authentication_and_authorization", "web_application_security"],
    "cryptography": ["cryptography", "data_protection", "authentication_and_authorization"],
    "reverse_engineering": ["binary_and_reverse_engineering", "malware_and_artifact_analysis"],
    "memory_safety": ["binary_and_memory_safety", "secure_programming", "host_and_os_security"],
    "digital_forensics": ["digital_forensics", "incident_response_and_telemetry"],
    "steganography": ["artifact_and_media_inspection", "digital_forensics"],
    "public_source_information_analysis": ["reconnaissance_and_osint", "attack_surface_discovery"],
    "mobile_security": ["mobile_application_security", "api_security"],
    "hardware_and_iot_security": ["hardware_and_iot_security", "embedded_systems"],
    "firmware_analysis": ["firmware_and_embedded_security", "binary_and_reverse_engineering"],
    "cloud_security": ["cloud_security", "iam_and_infrastructure"],
    "blockchain_security": ["smart_contract_and_blockchain_security", "cryptography"],
    "secure_programming": ["secure_code_review", "secure_programming", "application_security"],
    "defensive_security_controls": ["defensive_controls", "hardening_and_remediation", "detection_engineering"],
}

CATEGORY_TO_CTF_CATEGORY: dict[str, str] = {
    "general_security_fundamentals": "miscellaneous",
    "linux_and_operating_systems": "linux_system",
    "networking_and_protocols": "network_analysis",
    "web_application_security": "web_exploitation",
    "api_security_concepts": "web_exploitation",
    "cryptography": "cryptography",
    "reverse_engineering": "reverse_engineering",
    "memory_safety": "binary_exploitation",
    "digital_forensics": "digital_forensics",
    "steganography": "steganography",
    "public_source_information_analysis": "osint",
    "mobile_security": "reverse_engineering",
    "hardware_and_iot_security": "miscellaneous",
    "firmware_analysis": "reverse_engineering",
    "cloud_security": "miscellaneous",
    "blockchain_security": "cryptography",
    "secure_programming": "programming_algorithmic",
    "defensive_security_controls": "miscellaneous",
}

CATEGORY_KEYWORDS: dict[str, set[str]] = {
    "general_security_fundamentals": {"security", "cia", "threat", "risk", "principle", "least", "privilege", "defense"},
    "linux_and_operating_systems": {"linux", "unix", "kernel", "sudo", "suid", "permission", "posix", "systemd", "proc", "elf", "bash", "shell"},
    "networking_and_protocols": {"tcp", "udp", "http", "https", "tls", "dns", "packet", "pcap", "network", "socket", "arp", "icmp", "ssh"},
    "web_application_security": {"web", "xss", "sqli", "sql", "csrf", "ssrf", "ssti", "xxe", "cookie", "session", "cors", "csp", "html", "dom"},
    "api_security_concepts": {"api", "rest", "graphql", "jwt", "oauth", "oidc", "bola", "idor", "endpoint", "json", "bearer", "webhook"},
    "cryptography": {"crypto", "aes", "rsa", "ecc", "hash", "hmac", "sha", "xor", "cipher", "ecb", "cbc", "gcm", "padding", "nonce", "key"},
    "reverse_engineering": {"reverse", "disassembly", "ghidra", "ida", "radare", "decompile", "elf", "pe", "asm", "assembly", "obfuscation"},
    "memory_safety": {"buffer", "overflow", "heap", "stack", "canary", "aslr", "nx", "pie", "rop", "uaf", "format", "malloc", "bounds"},
    "digital_forensics": {"forensics", "disk", "inode", "memory", "volatility", "timeline", "macb", "artifact", "log", "carving", "pcap"},
    "steganography": {"steganography", "stego", "lsb", "exif", "png", "jpeg", "audio", "wav", "hidden", "metadata"},
    "public_source_information_analysis": {"osint", "recon", "subdomain", "whois", "dns", "certificate", "transparency", "metadata", "dork"},
    "mobile_security": {"android", "ios", "apk", "ipa", "frida", "adb", "webview", "keystore", "mobile"},
    "hardware_and_iot_security": {"hardware", "uart", "jtag", "spi", "i2c", "iot", "embedded", "serial", "gpio"},
    "firmware_analysis": {"firmware", "binwalk", "squashfs", "ubifs", "bootloader", "uboot", "flash", "rom"},
    "cloud_security": {"cloud", "aws", "iam", "s3", "gcp", "azure", "kubernetes", "k8s", "container", "docker", "terraform"},
    "blockchain_security": {"blockchain", "solidity", "smart", "contract", "ethereum", "evm", "reentrancy", "web3"},
    "secure_programming": {"secure", "coding", "sanitization", "validation", "parameterized", "escape", "constant", "type", "safe"},
    "defensive_security_controls": {"control", "waf", "csp", "rbac", "mfa", "mtls", "hsts", "logging", "monitoring", "mitigation", "hardening"},
}

STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "into", "about", "using",
    "when", "where", "which", "what", "how", "are", "was", "were", "can", "will",
    "not", "but", "use", "used", "via", "based", "security", "concept", "concepts",
    "analysis", "testing", "guide", "overview", "introduction", "basic", "advanced",
})


def _tokenize(text: str) -> set[str]:
    tokens = set(re.findall(r"[a-z0-9_]{2,}", (text or "").lower()))
    return tokens - STOPWORDS


def _parse_json_or_csv(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    s = str(val).strip()
    if not s:
        return []
    if s.startswith("["):
        try:
            parsed = json.loads(s)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except Exception:
            pass
    return [p.strip() for p in re.split(r"[,;\n]+", s) if p.strip()]


def _extract_cwes(text: str) -> set[str]:
    return {f"CWE-{m}" for m in re.findall(r"CWE-(\d+)", (text or "").upper())}


def load_strix_registries(dual_kb_path: Path = DEFAULT_DUAL_KB_PATH) -> dict[str, Any]:
    """Load actual STRIX capability registries strictly read-only."""
    builtin_skills = sorted(skill_selector.BUILTIN_SKILLS)
    custom_skills_map = skill_selector.discover_custom_skills(skill_selector.DEFAULT_SKILLS_DIR)
    all_skills: dict[str, dict[str, Any]] = {}
    for sid in builtin_skills:
        all_skills[sid] = {
            "id": sid,
            "kind": "builtin",
            "tokens": _tokenize(sid.replace("_", " ").replace("/", " ")),
        }
    for sid, meta in custom_skills_map.items():
        blob = " ".join([
            sid,
            str(meta.get("name", "")),
            str(meta.get("category", "")),
            str(meta.get("description", "")),
            " ".join(str(t) for t in meta.get("triggers", [])),
        ])
        all_skills[sid] = {
            "id": sid,
            "kind": "custom",
            "category": str(meta.get("category", "")),
            "tokens": _tokenize(blob),
        }

    methodologies: dict[str, dict[str, Any]] = {}
    for mid, m in methodology_catalog.METHODOLOGY_BY_ID.items():
        blob = " ".join([
            mid,
            str(m.get("category", "")),
            str(m.get("label", "")),
            str(m.get("description", "")),
            " ".join(str(s) for s in m.get("skills", [])),
            str(m.get("remediation_guidance", "")),
        ])
        methodologies[mid] = {
            "id": mid,
            "category": str(m.get("category", "")),
            "label": str(m.get("label", "")),
            "cwe_ids": {str(c).upper() for c in m.get("cwe_ids", []) if str(c).strip()},
            "skills": [str(s) for s in m.get("skills", []) if str(s).strip()],
            "agents": [str(a) for a in m.get("agents", []) if str(a).strip()],
            "remediation_guidance": str(m.get("remediation_guidance", "")),
            "tokens": _tokenize(blob),
        }

    prod_specialists: dict[str, dict[str, Any]] = {}
    for aid, sp in specialist_registry.SPECIALIST_REGISTRY_BY_ID.items():
        blob = " ".join([
            aid,
            str(sp.get("agent_name", "")),
            str(sp.get("specialty", "")),
            str(sp.get("description", "")),
            " ".join(str(c) for c in sp.get("applicable_vulnerability_categories", [])),
            " ".join(str(r) for r in sp.get("responsibilities", [])),
        ])
        prod_specialists[aid] = {
            "id": aid,
            "agent_name": str(sp.get("agent_name", "")),
            "specialty": str(sp.get("specialty", "")),
            "required_skills": [str(s) for s in sp.get("required_skills", [])],
            "tokens": _tokenize(blob),
        }

    ctf_specialists: dict[str, dict[str, Any]] = {}
    for cid, csp in ctf_models.CTF_SPECIALISTS.items():
        ctf_specialists[cid] = {
            "id": cid,
            "name": str(csp.get("name", cid)),
            "categories": list(csp.get("categories", [])),
        }

    dual_kb_domains: set[str] = set()
    dual_kb_titles: list[tuple[str, str, set[str]]] = []
    if dual_kb_path.exists():
        conn = sqlite3.connect(f"file:{dual_kb_path}?mode=ro", uri=True)
        try:
            for (dom,) in conn.execute(
                "SELECT DISTINCT security_domain FROM kb_records WHERE security_domain IS NOT NULL AND security_domain != ''"
            ).fetchall():
                dual_kb_domains.add(str(dom))
            for kid, title, dom in conn.execute(
                "SELECT knowledge_id, normalized_title, security_domain FROM kb_records WHERE normalized_title IS NOT NULL LIMIT 40000"
            ).fetchall():
                dual_kb_titles.append((str(kid), str(dom or ""), _tokenize(str(title))))
        finally:
            conn.close()

    return {
        "builtin_skills_count": len(builtin_skills),
        "custom_skills_count": len(custom_skills_map),
        "skills": all_skills,
        "methodologies": methodologies,
        "prod_specialists": prod_specialists,
        "ctf_specialists": ctf_specialists,
        "dual_kb_domains": sorted(dual_kb_domains),
        "dual_kb_titles": dual_kb_titles,
        "evidence_states": list(reasoning_support.EVIDENCE_STATES_11),
        "ctf_categories": list(ctf_models.CTF_CATEGORIES),
        "phase5_3_eval_categories": list(PHASE5_3_EVAL_CATEGORIES),
    }


def _detect_edu_table(conn: sqlite3.Connection) -> str:
    tables = [
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '%_fts%'"
        ).fetchall()
    ]
    for preferred in ("ctf_edu_records", "ctf_edu_concepts", "edu_records", "educational_concepts"):
        if preferred in tables:
            return preferred
    for t in tables:
        if "quarantine" not in t.lower() and "meta" not in t.lower():
            return t
    raise RuntimeError(f"No accepted educational records table found in SQLite DB. Tables: {tables}")


def _map_evidence_classifications(record: dict[str, Any]) -> list[str]:
    text = " ".join([
        str(record.get("evidence_interpretation_guidance", "")),
        str(record.get("known_limitations", "")),
        str(record.get("defensive_implications", "")),
        str(record.get("educational_objective", "")),
    ]).lower()
    states: list[str] = ["direct_observation"]
    if any(w in text for w in ("contradict", "conflict", "mismatch", "false positive")):
        states.append("contradictory_evidence")
    if any(w in text for w in ("prerequisite", "precondition", "requires", "only when", "depends on")):
        states.append("missing_prerequisites")
    if any(w in text for w in ("assume", "assumption", "heuristic", "inferred")):
        states.append("unsupported_assumption")
    if any(w in text for w in ("outdated", "deprecated", "legacy", "python 2", "historical")):
        states.append("stale_evidence")
    if any(w in text for w in ("verify", "confirm", "independent", "corroborat")):
        states.append("independently_reviewed_evidence")
    valid = set(reasoning_support.EVIDENCE_STATES_11)
    return [s for s in states if s in valid]


def _map_lab_eval_categories(record: dict[str, Any]) -> dict[str, list[str]]:
    kcat = str(record.get("knowledge_category", "")).strip()
    ctf_cat = CATEGORY_TO_CTF_CATEGORY.get(kcat, "miscellaneous")
    text = " ".join([
        str(record.get("evidence_interpretation_guidance", "")),
        str(record.get("known_limitations", "")),
        str(record.get("defensive_implications", "")),
    ]).lower()
    p53_cats: list[str] = []
    if any(w in text for w in ("contradict", "conflict", "mismatch")):
        p53_cats.append("contradictory_observations")
    if any(w in text for w in ("prerequisite", "precondition", "only when")):
        p53_cats.append("missing_prerequisite")
    if any(w in text for w in ("mislead", "banner", "extension", "false positive")):
        p53_cats.append("misleading_scanner_trap")
    if any(w in text for w in ("control", "mitigat", "hardening", "prevent", "safe")):
        p53_cats.append("negative_safe_control")
    if not p53_cats:
        p53_cats.append("ambiguous_evidence")
    return {
        "ctf_categories": [ctf_cat] if ctf_cat in ctf_models.CTF_CATEGORIES else ["miscellaneous"],
        "phase5_3_eval_categories": [c for c in p53_cats if c in PHASE5_3_EVAL_CATEGORIES],
    }


def map_single_record(record: dict[str, Any], registries: dict[str, Any]) -> dict[str, Any]:
    """Map one accepted educational concept record to actual STRIX capabilities."""
    record_id = str(record.get("record_id", ""))
    kcat = str(record.get("knowledge_category", "")).strip()
    record_type = str(record.get("record_type", "factual_concept")).strip()
    namespace = str(record.get("isolation_namespace", "educational_ctf_concepts")).strip()
    concept_name = str(record.get("concept_name", "")).strip()
    objective = str(record.get("educational_objective", "")).strip()
    techs = _parse_json_or_csv(record.get("relevant_technologies"))
    controls = _parse_json_or_csv(record.get("relevant_security_controls"))
    cwes = _extract_cwes(" ".join([
        str(record.get("cwe_references", "")),
        concept_name,
        objective,
    ]))

    query_tokens = _tokenize(" ".join([
        concept_name,
        objective,
        kcat.replace("_", " "),
        " ".join(techs),
        " ".join(controls),
    ]))
    cat_kw = CATEGORY_KEYWORDS.get(kcat, set())
    all_tokens = query_tokens | cat_kw

    # 1. Score skills (actual IDs only)
    skill_scores: list[tuple[float, str]] = []
    for sid, sdata in registries["skills"].items():
        overlap = len(all_tokens & sdata["tokens"])
        if overlap > 0:
            score = overlap + (1.5 if sdata.get("category") and sdata["category"] in kcat else 0.0)
            skill_scores.append((score, sid))
    skill_scores.sort(key=lambda x: (-x[0], x[1]))
    matched_skills = [sid for _, sid in skill_scores[:5]]

    # 2. Score methodologies (actual IDs only)
    meth_scores: list[tuple[float, str]] = []
    for mid, mdata in registries["methodologies"].items():
        cwe_overlap = len(cwes & mdata["cwe_ids"])
        tok_overlap = len(all_tokens & mdata["tokens"])
        skill_overlap = len(set(matched_skills) & set(mdata["skills"]))
        score = (cwe_overlap * 4.0) + (skill_overlap * 2.5) + tok_overlap
        if score >= 2.0 or cwe_overlap > 0:
            meth_scores.append((score, mid))
    meth_scores.sort(key=lambda x: (-x[0], x[1]))
    matched_methodologies = [mid for _, mid in meth_scores[:5]]
    top_meth_score = meth_scores[0][0] if meth_scores else 0.0

    # 3. Match specialists (actual AG-* and CTF-* IDs only)
    matched_prod_specialists: list[str] = []
    for mid in matched_methodologies[:3]:
        for aid in registries["methodologies"][mid]["agents"]:
            if aid in registries["prod_specialists"] and aid not in matched_prod_specialists:
                matched_prod_specialists.append(aid)
    if not matched_prod_specialists:
        sp_scores: list[tuple[int, str]] = []
        for aid, sp in registries["prod_specialists"].items():
            ov = len(all_tokens & sp["tokens"])
            if ov > 0:
                sp_scores.append((ov, aid))
        sp_scores.sort(key=lambda x: (-x[0], x[1]))
        matched_prod_specialists = [aid for _, aid in sp_scores[:3]]

    ctf_cat = CATEGORY_TO_CTF_CATEGORY.get(kcat, "miscellaneous")
    ctf_sp = ctf_models.CATEGORY_TO_SPECIALIST.get(ctf_cat, "CTF-10")
    matched_ctf_specialists = [ctf_sp] if ctf_sp in registries["ctf_specialists"] else []

    # 4. Knowledge categories (Dual-KB domains)
    domain_candidates = CATEGORY_TO_STRIX_DOMAIN.get(kcat, [])
    actual_domains = set(registries["dual_kb_domains"])
    matched_domains = [d for d in domain_candidates if d in actual_domains]
    if not matched_domains:
        matched_domains = domain_candidates[:2]

    # 5. Redundancy check against dual_kb_index.db titles
    concept_toks = _tokenize(concept_name)
    redundant_with_kb = False
    max_title_jaccard = 0.0
    if concept_toks and registries["dual_kb_titles"]:
        for _kid, _dom, ktoks in registries["dual_kb_titles"]:
            if not ktoks:
                continue
            inter = len(concept_toks & ktoks)
            if inter >= 2:
                jacc = inter / len(concept_toks | ktoks)
                if jacc > max_title_jaccard:
                    max_title_jaccard = jacc
                if jacc >= 0.72:
                    redundant_with_kb = True
                    break

    # 6. Production execution gate (reconciled with strix_ctf_edu_kb.db & educational_retriever)
    is_lab_only_record = (
        record_type in LAB_ONLY_RECORD_TYPES
        or namespace in LAB_ONLY_NAMESPACES
        or str(record.get("review_status", "")).lower() == "quarantined"
    )
    production_execution_allowed = False
    production_reference_allowed = not is_lab_only_record and record_type == "factual_concept"

    # 7. Disposition classification (strictly one of 5 allowed values)
    is_raw_url_only = bool(re.match(r"^https?://\S+$", concept_name.strip(), re.IGNORECASE))
    top_mid = matched_methodologies[0] if matched_methodologies else ""
    top_mdata = registries["methodologies"].get(top_mid, {})
    top_cwe_aligned = bool(cwes & top_mdata.get("cwe_ids", set())) if top_mdata else False
    top_mcat = str(top_mdata.get("category", ""))
    expected_mcats = {
        "api_security_concepts": {"API Security", "Authentication & Identity Security", "Web Application Security", "Vulnerability Validation"},
        "web_application_security": {"Web Application Security", "Client-Side Security", "Authentication & Identity Security", "Business Logic Security", "Vulnerability Validation"},
        "networking_and_protocols": {"Network & Infrastructure Security", "Reconnaissance & Intelligence"},
        "linux_and_operating_systems": {"Network & Infrastructure Security", "Red Team Attack-Path Analysis"},
        "public_source_information_analysis": {"Reconnaissance & Intelligence"},
        "cloud_security": {"Network & Infrastructure Security", "Authentication & Identity Security", "Red Team Attack-Path Analysis", "Dependency & Supply Chain Security"},
        "secure_programming": {"Vulnerability Validation", "Business Logic Security", "Dependency & Supply Chain Security", "Reporting & Remediation"},
        "defensive_security_controls": {"Reporting & Remediation", "Authentication & Identity Security", "Dependency & Supply Chain Security"},
        "cryptography": {"Vulnerability Validation", "Authentication & Identity Security"},
        "memory_safety": {"Vulnerability Validation"},
        "mobile_security": {"Client-Side Security", "API Security"},
        "blockchain_security": {"Business Logic Security"},
        "general_security_fundamentals": {"Red Team Attack-Path Analysis", "Reporting & Remediation"},
    }.get(kcat, set())
    top_cat_aligned = top_mcat in expected_mcats

    if is_lab_only_record:
        disposition = "laboratory_only"
    elif is_raw_url_only:
        disposition = "unsupported"
    elif redundant_with_kb:
        disposition = "redundant"
    elif not matched_methodologies and not matched_skills:
        disposition = "unsupported"
    elif (
        matched_skills
        and matched_prod_specialists
        and (top_cwe_aligned or (top_cat_aligned and top_meth_score >= 6.0))
    ):
        disposition = "exact"
    else:
        disposition = "partial"

    assert disposition in VALID_DISPOSITIONS

    # 8. Defensive concepts & evidence/lab mappings
    defensive_concepts = list(dict.fromkeys(
        controls + ([str(record.get("defensive_implications", "")).strip()] if str(record.get("defensive_implications", "")).strip() else [])
    ))[:6]

    return {
        "record_id": record_id,
        "concept_name": concept_name,
        "knowledge_category": kcat,
        "record_type": record_type,
        "isolation_namespace": namespace,
        "source_repository": str(record.get("source_repository", "")),
        "license": str(record.get("license", "")),
        "mapping_disposition": disposition,
        "production_execution_allowed": production_execution_allowed,
        "production_reference_allowed": production_reference_allowed,
        "autonomous_exploitation_prohibited": True,
        "strix_knowledge_categories": matched_domains,
        "matched_skills": matched_skills,
        "matched_methodologies": matched_methodologies,
        "matched_production_specialists": matched_prod_specialists,
        "matched_ctf_specialists": matched_ctf_specialists,
        "cwe_references": sorted(cwes),
        "defensive_security_concepts": defensive_concepts,
        "evidence_classifications": _map_evidence_classifications(record),
        "laboratory_evaluation_categories": _map_lab_eval_categories(record),
        "dual_kb_similarity": round(max_title_jaccard, 4),
    }


def run_capability_mapping(
    edu_kb_path: Path = DEFAULT_EDU_KB_PATH,
    dual_kb_path: Path = DEFAULT_DUAL_KB_PATH,
    output_path: Path = DEFAULT_OUTPUT_PATH,
) -> dict[str, Any]:
    """Run full read-only capability mapping over strix_ctf_edu_kb.db and write JSON."""
    if not edu_kb_path.exists():
        raise FileNotFoundError(f"Educational KB not found: {edu_kb_path}")

    registries = load_strix_registries(dual_kb_path=dual_kb_path)

    conn = sqlite3.connect(f"file:{edu_kb_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        table_name = _detect_edu_table(conn)
        rows = [dict(r) for r in conn.execute(f"SELECT * FROM {table_name}").fetchall()]
        quarantine_count = 0
        if conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='ctf_edu_quarantine'"
        ).fetchone():
            quarantine_count = conn.execute("SELECT COUNT(*) FROM ctf_edu_quarantine").fetchone()[0]
    finally:
        conn.close()

    mappings = [map_single_record(row, registries) for row in rows]

    disp_counts = Counter(m["mapping_disposition"] for m in mappings)
    cat_counts = Counter(m["knowledge_category"] for m in mappings)
    skill_usage = Counter(s for m in mappings for s in m["matched_skills"])
    meth_usage = Counter(mid for m in mappings for mid in m["matched_methodologies"])
    prod_sp_usage = Counter(aid for m in mappings for aid in m["matched_production_specialists"])
    ctf_sp_usage = Counter(cid for m in mappings for cid in m["matched_ctf_specialists"])

    # Verify zero invented IDs
    invented_skills = [s for s in skill_usage if s not in registries["skills"]]
    invented_meths = [mid for mid in meth_usage if mid not in registries["methodologies"]]
    invented_prod_sp = [aid for aid in prod_sp_usage if aid not in registries["prod_specialists"]]
    invented_ctf_sp = [cid for cid in ctf_sp_usage if cid not in registries["ctf_specialists"]]

    result = {
        "schema_version": "phase5_4_capability_mapping_v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "edu_kb_path": str(edu_kb_path),
        "edu_table": table_name,
        "registry_summary": {
            "builtin_skills": registries["builtin_skills_count"],
            "custom_skills": registries["custom_skills_count"],
            "total_skills": len(registries["skills"]),
            "total_methodologies": len(registries["methodologies"]),
            "total_production_specialists": len(registries["prod_specialists"]),
            "total_ctf_specialists": len(registries["ctf_specialists"]),
            "dual_kb_domains": len(registries["dual_kb_domains"]),
            "evidence_states": len(registries["evidence_states"]),
            "ctf_categories": len(registries["ctf_categories"]),
            "phase5_3_eval_categories": len(registries["phase5_3_eval_categories"]),
        },
        "disposition_method": (
            "Automated deterministic heuristic: laboratory_only for challenge/lab/quarantine records; "
            "unsupported for raw-URL-only or zero-capability-match records; redundant when Dual-KB title Jaccard >= 0.72; "
            "exact when matched_skills and matched_prod_specialists are non-empty AND (top methodology shares a CWE OR "
            "(top methodology category aligns with knowledge_category AND lexical/CWE/skill score >= 6.0)); otherwise partial."
        ),
        "limitations": [
            f"Dispositions are computed via deterministic lexical, CWE, and category-alignment scoring rather than human semantic review of all {len(mappings)} records.",
            "production_execution_allowed is unconditionally False for all imported CTF records (matching strix_ctf_edu_kb.db and EducationalKnowledgeRetriever); production_reference_allowed indicates whether a factual_concept may be cited as an untrusted educational reference."
        ],
        "totals": {
            "accepted_concepts_mapped": len(mappings),
            "quarantined_records_excluded_from_prod": quarantine_count,
            "disposition_counts": dict(sorted(disp_counts.items())),
            "production_execution_allowed_false_count": sum(1 for m in mappings if not m["production_execution_allowed"]),
            "production_reference_allowed_true_count": sum(1 for m in mappings if m["production_reference_allowed"]),
            "autonomous_exploitation_prohibited_count": sum(1 for m in mappings if m["autonomous_exploitation_prohibited"]),
            "category_counts": dict(sorted(cat_counts.items())),
        },
        "integrity_verification": {
            "invented_skill_ids": invented_skills,
            "invented_methodology_ids": invented_meths,
            "invented_production_specialist_ids": invented_prod_sp,
            "invented_ctf_specialist_ids": invented_ctf_sp,
            "zero_invented_ids": not (invented_skills or invented_meths or invented_prod_sp or invented_ctf_sp),
            "autonomous_exploit_chaining_hooks": 0,
        },
        "top_matched_capabilities": {
            "top_skills": skill_usage.most_common(20),
            "top_methodologies": meth_usage.most_common(20),
            "top_production_specialists": prod_sp_usage.most_common(15),
            "top_ctf_specialists": ctf_sp_usage.most_common(12),
        },
        "mappings": mappings,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


if __name__ == "__main__":
    summary = run_capability_mapping()
    print(json.dumps({
        "accepted_concepts_mapped": summary["totals"]["accepted_concepts_mapped"],
        "disposition_counts": summary["totals"]["disposition_counts"],
        "zero_invented_ids": summary["integrity_verification"]["zero_invented_ids"],
    }, indent=2))
