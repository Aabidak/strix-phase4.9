#!/usr/bin/env python3
"""
PROJECT STRIX — Searchable Security Knowledge Base Engine (~/.strix/knowledge_base.py)

Indexes all audited upstream security frameworks, standards, rules, and installed
STRIX skills into a local SQLite FTS5 + BM25 searchable database (~/.strix/knowledge-base/strix_kb.db)
organized into the 13 STRIX knowledge domains with SHA-256 deduplication, version
tracking, and full source attribution.

External knowledge entries are tagged ADVISORY_REFERENCE_ONLY and never override
STRIX authorization or safety controls (enterprise/safety.py).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

STRIX_DIR = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent)))
SOURCES_DIR = STRIX_DIR / "skill-sources"
THREAT_CATALOGS_DIR = STRIX_DIR / "threat-models" / "catalogs"
SKILLS_DIR = STRIX_DIR / "skills"
KB_DIR = STRIX_DIR / "knowledge-base"
KB_DB = KB_DIR / "strix_kb.db"
AUDIT_PATH = STRIX_DIR / "skill-registry" / "security_audit.json"

DOMAINS = (
    "reconnaissance",
    "web_application_security",
    "api_security",
    "authentication",
    "identity_ad_authentication",
    "authorization",
    "business_logic",
    "infrastructure",
    "network_transport_security",
    "endpoint_edr_hardening",
    "cloud_security",
    "container_kubernetes_iac",
    "supply_chain_devsecops",
    "ai_llm_security",
    "soc_detection_siem",
    "dfir_forensics",
    "cryptography_pki",
    "mobile_iot_firmware",
    "grc_compliance_privacy",
    "vulnerability_research",
    "offensive_validation",
    "attack_path_analysis",
    "risk_assessment",
    "reporting",
)


def _git_short_rev(repo_dir: Path, fallback: str = "pinned") -> str:
    """Return pinned short git commit hash for a local source repo when available."""
    try:
        if (repo_dir / ".git").exists():
            res = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "--short", "HEAD"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()[:16]
    except Exception:
        pass
    return fallback


def classify_domain(text: str, hint: str = "") -> str:
    s = f"{hint} {text[:700]}".lower()
    if any(k in s for k in ("recon", "osint", "subdomain", "dns", "certificate transparency", "information_gathering", "entry-point")):
        return "reconnaissance"
    if any(k in s for k in ("graphql", "rest ", "api1", "api2", "bola", "bfla", "openapi", "swagger", "webhook", "grpc")):
        return "api_security"
    if any(k in s for k in ("oauth", "oidc", "jwt", "saml", "mfa", "session", "cookie", "authentication", "password", "credential", "kerberos", "ntlm", "dpapi")):
        return "authentication"
    if any(k in s for k in ("authorization", "idor", "rbac", "abac", "access control", "tenant", "privilege", "acl")):
        return "authorization"
    if any(k in s for k in ("business logic", "business_logic", "payment", "race condition", "toctou", "workflow", "coupon")):
        return "business_logic"
    if any(k in s for k in ("kubernetes", "k8s", "aws", "azure", "gcp", "terraform", "cloud", "s3", "imds", "iam", "oci", "docker", "container", "serverless")):
        return "cloud_security"
    if any(k in s for k in ("tls", "ssl", "linux", "windows", "network", "ssh", "firewall", "cis benchmark", "supply-chain", "cicd", "nginx", "active directory", "active-directory", "forensic", "pcap", "siem")):
        return "infrastructure"
    if any(k in s for k in ("mitre", "att&ck", "atlas", "attack-pattern", "kill chain", "attack path", "threat model", "threat-model", "stride", "pasta", "purple team", "pytm", "threagile")):
        return "attack_path_analysis"
    if any(k in s for k in ("cvss", "nist 800-30", "risk assessment", "prioritiz", "kev", "epss", "cmmc", "compliance", "iso 27001", "soc 2")):
        return "risk_assessment"
    if any(k in s for k in ("report", "executive", "asvs", "remediation", "patch", "retest", "deduplic")):
        return "reporting"
    if any(k in s for k in ("cwe-", "capec-", "cve-", "semgrep", "sast", "taint", "constant-time", "advisory", "smart contract", "solidity", "cairo", "solana", "memory-safety", "binary", "code-review", "security-review", "llm0", "prompt injection", "agentic")):
        return "vulnerability_research"
    if any(k in s for k in ("ssrf", "fp-check", "variant", "hunting", "exploitability", "false-positive", "validation")):
        return "offensive_validation"
    return "web_application_security"


def _repo_meta() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if AUDIT_PATH.is_file():
        data = json.loads(AUDIT_PATH.read_text(encoding="utf-8"))
        for r in data.get("repositories", []):
            out[r["repo_dir"]] = r
    return out


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        DROP TABLE IF EXISTS docs;
        DROP TABLE IF EXISTS docs_fts;
        DROP TABLE IF EXISTS kb_meta;

        CREATE TABLE docs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_key TEXT UNIQUE NOT NULL,
            content_hash TEXT UNIQUE NOT NULL,
            title TEXT NOT NULL,
            domain TEXT NOT NULL,
            kind TEXT NOT NULL,
            external_id TEXT DEFAULT '',
            source_repo TEXT NOT NULL,
            source_url TEXT NOT NULL,
            source_version TEXT NOT NULL,
            source_path TEXT NOT NULL,
            license TEXT NOT NULL,
            trust_level TEXT NOT NULL DEFAULT 'ADVISORY_REFERENCE_ONLY',
            body TEXT NOT NULL,
            indexed_at TEXT NOT NULL
        );

        CREATE INDEX idx_docs_domain ON docs(domain);
        CREATE INDEX idx_docs_ext_id ON docs(external_id);
        CREATE INDEX idx_docs_kind ON docs(kind);

        CREATE VIRTUAL TABLE docs_fts USING fts5(
            title,
            external_id,
            domain,
            source_repo,
            body,
            content='docs',
            content_rowid='id',
            tokenize='porter unicode61'
        );

        CREATE TRIGGER docs_ai AFTER INSERT ON docs BEGIN
            INSERT INTO docs_fts(rowid, title, external_id, domain, source_repo, body)
            VALUES (new.id, new.title, new.external_id, new.domain, new.source_repo, new.body);
        END;

        CREATE TABLE kb_meta (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        );
        """
    )


def build_kb() -> dict[str, Any]:
    KB_DIR.mkdir(parents=True, exist_ok=True)
    tmp_db = KB_DIR / "strix_kb.tmp.db"
    if tmp_db.exists():
        tmp_db.unlink()

    conn = sqlite3.connect(str(tmp_db))
    init_db(conn)
    rmeta = _repo_meta()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    stats = {"inserted": 0, "duplicates_skipped": 0, "by_kind": {}, "by_domain": {}}
    seen_hashes: set[str] = set()

    def add_doc(
        doc_key: str,
        title: str,
        domain: str,
        kind: str,
        external_id: str,
        source_repo: str,
        source_url: str,
        source_version: str,
        source_path: str,
        license_str: str,
        body: str,
    ) -> None:
        clean_body = body.strip()
        if len(clean_body) < 30:
            return
        if len(clean_body) > 16000:
            clean_body = clean_body[:16000]
        h = hashlib.sha256(f"{title}\n{clean_body}".encode("utf-8", errors="ignore")).hexdigest()
        if h in seen_hashes:
            stats["duplicates_skipped"] += 1
            return
        seen_hashes.add(h)
        try:
            conn.execute(
                """INSERT INTO docs(doc_key, content_hash, title, domain, kind, external_id,
                   source_repo, source_url, source_version, source_path, license, body, indexed_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    doc_key, h, title[:240], domain, kind, external_id[:64],
                    source_repo, source_url, source_version, source_path, license_str, clean_body, now_iso,
                ),
            )
            stats["inserted"] += 1
            stats["by_kind"][kind] = stats["by_kind"].get(kind, 0) + 1
            stats["by_domain"][domain] = stats["by_domain"].get(domain, 0) + 1
        except sqlite3.IntegrityError:
            stats["duplicates_skipped"] += 1

    # 1. Index all installed STRIX skills
    for md in sorted(SKILLS_DIR.rglob("*.md")):
        rel = md.relative_to(SKILLS_DIR)
        if len(rel.parts) < 2:
            continue
        txt = md.read_text(encoding="utf-8", errors="ignore")
        sid = f"{rel.parts[0]}/{md.stem}"
        m_repo = re.search(r"(?m)^source_repo:\s*(.+)$", txt)
        m_url = re.search(r"(?m)^source_url:\s*(.+)$", txt)
        m_ver = re.search(r"(?m)^version:\s*\"?([^\"\n]+)\"?$", txt)
        m_lic = re.search(r"(?m)^license:\s*\"?([^\"\n]+)\"?$", txt)
        src_repo_s = m_repo.group(1).strip() if m_repo else "PROJECT STRIX"
        lic_s = m_lic.group(1).strip() if m_lic else "Local"
        if lic_s in ("See LICENSE", "Unknown", ""):
            if "attack-stix-data" in src_repo_s.lower():
                lic_s = "Apache-2.0 / MITRE ATT&CK Terms"
            elif "mitre" in src_repo_s.lower() or "cwe" in src_repo_s.lower():
                lic_s = "MITRE CWE/CAPEC Terms"
            else:
                lic_s = "Local"
        add_doc(
            doc_key=f"skill:{sid}",
            title=f"STRIX Skill: {sid}",
            domain=classify_domain(txt, sid),
            kind="strix_skill",
            external_id=sid,
            source_repo=src_repo_s,
            source_url=m_url.group(1).strip() if m_url else "local://~/.strix/skills",
            source_version=m_ver.group(1).strip() if m_ver else "local-v1",
            source_path=str(md),
            license_str=lic_s,
            body=txt,
        )

    # 2. Index OWASP WSTG (document + checklists), ASVS (5.0 + 4.0), API Security Top 10, CheatSheetSeries
    owasp_jobs = [
        ("owasp-wstg", "OWASP/wstg", "https://github.com/OWASP/wstg", "owasp_wstg", SOURCES_DIR / "owasp-wstg" / "document"),
        ("owasp-wstg", "OWASP/wstg", "https://github.com/OWASP/wstg", "owasp_wstg", SOURCES_DIR / "owasp-wstg" / "checklists"),
        ("owasp-asvs", "OWASP/ASVS", "https://github.com/OWASP/ASVS", "owasp_asvs", SOURCES_DIR / "owasp-asvs" / "5.0" / "en"),
        ("owasp-asvs", "OWASP/ASVS", "https://github.com/OWASP/ASVS", "owasp_asvs", SOURCES_DIR / "owasp-asvs" / "4.0" / "en"),
        ("owasp-api-security", "OWASP/API-Security", "https://github.com/OWASP/API-Security", "owasp_api", SOURCES_DIR / "owasp-api-security" / "editions" / "2023" / "en"),
        ("owasp-cheatsheets", "OWASP/CheatSheetSeries", "https://github.com/OWASP/CheatSheetSeries", "owasp_cheatsheet", SOURCES_DIR / "owasp-cheatsheets" / "cheatsheets"),
    ]
    for rdir, rname, rurl, kind, base in owasp_jobs:
        if not base.is_dir():
            continue
        rm = rmeta.get(rdir, {})
        ver = rm.get("commit") or "latest"
        lic = rm.get("license") or "CC-BY-SA-4.0"
        for md in sorted(base.rglob("*.md")):
            txt = md.read_text(encoding="utf-8", errors="ignore")
            rel = str(md.relative_to(SOURCES_DIR / rdir))
            h1 = re.search(r"(?m)^#\s+(.+)$", txt)
            title = h1.group(1).strip() if h1 else md.stem.replace("_", " ")
            ext_id = ""
            m_id = re.search(r"\b(WSTG-[A-Z]+-\d+|API\d+:2023)\b", f"{md.name} {txt[:400]}")
            if m_id:
                ext_id = m_id.group(1)
            dom = "api_security" if kind == "owasp_api" else classify_domain(txt, f"{rel} {title}")
            add_doc(f"{kind}:{rel}", title, dom, kind, ext_id, rname, rurl, ver, rel, lic, txt)

    # 3. Index Official MITRE ATT&CK Enterprise STIX 2.1
    attack_json = SOURCES_DIR / "mitre-attack-stix" / "enterprise-attack" / "enterprise-attack.json"
    if attack_json.is_file():
        rm = rmeta.get("mitre-attack-stix", {})
        ver = rm.get("commit") or "stix-2.1"
        bundle = json.loads(attack_json.read_text(encoding="utf-8", errors="ignore"))
        objs = bundle.get("objects", [])
        mitigations_by_id = {
            o["id"]: o for o in objs if o.get("type") == "course-of-action" and not o.get("revoked")
        }
        tech_mitigations: dict[str, list[str]] = {}
        for o in objs:
            if o.get("type") == "relationship" and o.get("relationship_type") == "mitigates":
                src = mitigations_by_id.get(o.get("source_ref", ""))
                if src:
                    tech_mitigations.setdefault(o.get("target_ref", ""), []).append(src.get("name", ""))

        for o in objs:
            if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            ext_id = ""
            for ref in o.get("external_references") or []:
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    ext_id = ref["external_id"]
                    break
            if not ext_id:
                continue
            tactics = [kp.get("phase_name", "") for kp in (o.get("kill_chain_phases") or [])]
            mits = tech_mitigations.get(o["id"], [])[:8]
            desc = (o.get("description") or "")[:4000]
            det = (o.get("x_mitre_detection") or "")[:1500]
            body = (
                f"MITRE ATT&CK Technique {ext_id}: {o.get('name', '')}\n"
                f"Tactics: {', '.join(tactics)}\n"
                f"Platforms: {', '.join(o.get('x_mitre_platforms') or [])}\n"
                f"Mitigations: {', '.join(mits)}\n\n"
                f"Description:\n{desc}\n\nDetection:\n{det}"
            )
            add_doc(
                f"mitre_attack:{ext_id}",
                f"{ext_id} — {o.get('name', '')}",
                "attack_path_analysis",
                "mitre_attack",
                ext_id,
                "mitre-attack/attack-stix-data",
                f"https://attack.mitre.org/techniques/{ext_id.replace('.', '/')}/",
                ver,
                "enterprise-attack/enterprise-attack.json",
                "Apache-2.0 / MITRE ATT&CK Terms",
                body,
            )

    # 4. Index Official MITRE CWE XML
    cwe_xmls = sorted((SOURCES_DIR / "mitre-cwe-capec").glob("cwec_*.xml"))
    if cwe_xmls:
        cwe_path = cwe_xmls[-1]
        cwe_ver = cwe_path.stem
        tree = ET.parse(str(cwe_path))
        root = tree.getroot()
        ns = {"c": root.tag.split("}")[0].strip("{")} if "}" in root.tag else {}
        w_tag = "c:Weaknesses/c:Weakness" if ns else "Weaknesses/Weakness"
        for w in root.findall(w_tag, ns):
            wid = f"CWE-{w.attrib.get('ID', '')}"
            wname = w.attrib.get("Name", "")
            desc_el = w.find("c:Description", ns) if ns else w.find("Description")
            ext_el = w.find("c:Extended_Description", ns) if ns else w.find("Extended_Description")
            desc_txt = "".join(desc_el.itertext()).strip() if desc_el is not None else ""
            ext_txt = "".join(ext_el.itertext()).strip() if ext_el is not None else ""
            mit_els = w.findall("c:Potential_Mitigations/c:Mitigation/c:Description", ns) if ns else w.findall("Potential_Mitigations/Mitigation/Description")
            mits = ["".join(m.itertext()).strip()[:300] for m in mit_els[:3]]
            body = f"{wid}: {wname}\n\nDescription:\n{desc_txt}\n\nExtended:\n{ext_txt[:1500]}\n\nMitigations:\n" + "\n- ".join(mits)
            add_doc(
                f"mitre_cwe:{wid}",
                f"{wid} — {wname}",
                "vulnerability_research",
                "mitre_cwe",
                wid,
                "MITRE CWE Official Catalog",
                f"https://cwe.mitre.org/data/definitions/{w.attrib.get('ID', '')}.html",
                cwe_ver,
                cwe_path.name,
                "MITRE CWE Terms of Use",
                body,
            )

    # 5. Index Official MITRE CAPEC XML
    capec_xml = SOURCES_DIR / "mitre-cwe-capec" / "capec_latest.xml"
    if capec_xml.is_file():
        tree = ET.parse(str(capec_xml))
        root = tree.getroot()
        ns = {"p": root.tag.split("}")[0].strip("{")} if "}" in root.tag else {}
        ap_tag = "p:Attack_Patterns/p:Attack_Pattern" if ns else "Attack_Patterns/Attack_Pattern"
        for ap in root.findall(ap_tag, ns):
            cid = f"CAPEC-{ap.attrib.get('ID', '')}"
            cname = ap.attrib.get("Name", "")
            desc_el = ap.find("p:Description", ns) if ns else ap.find("Description")
            desc_txt = "".join(desc_el.itertext()).strip() if desc_el is not None else ""
            rel_cwes = [f"CWE-{el.attrib.get('CWE_ID')}" for el in (ap.findall("p:Related_Weaknesses/p:Related_Weakness", ns) if ns else ap.findall("Related_Weaknesses/Related_Weakness"))]
            body = f"{cid}: {cname}\nRelated CWEs: {', '.join(rel_cwes[:10])}\nSeverity: {ap.attrib.get('Status', '')}\n\nDescription:\n{desc_txt[:2500]}"
            add_doc(
                f"mitre_capec:{cid}",
                f"{cid} — {cname}",
                "vulnerability_research",
                "mitre_capec",
                cid,
                "MITRE CAPEC Official Catalog",
                f"https://capec.mitre.org/data/definitions/{ap.attrib.get('ID', '')}.html",
                "capec_latest",
                "capec_latest.xml",
                "MITRE CAPEC Terms of Use",
                body,
            )

    # 6. Index ALL Semgrep Security Rules metadata (defensive SAST intelligence — full coverage)
    sg_dir = SOURCES_DIR / "semgrep-rules"
    if sg_dir.is_dir():
        rm = rmeta.get("semgrep-rules", {})
        ver = rm.get("commit") or "develop"
        for yml in sorted(sg_dir.rglob("*.yaml")):
            rel = str(yml.relative_to(sg_dir))
            if "/security/" not in f"/{rel}":
                continue
            txt = yml.read_text(encoding="utf-8", errors="ignore")[:6000]
            m_id = re.search(r"(?m)^\s*-\s*id:\s*([^\s#]+)", txt)
            m_msg = re.search(r"(?m)^\s*message:\s*(.+)$", txt)
            cwes = re.findall(r"CWE-\d+", txt)
            owasp = re.findall(r"A\d{2}:\d{4}[^\n\"']*", txt)
            rid = m_id.group(1).strip() if m_id else yml.stem
            msg = m_msg.group(1).strip() if m_msg else ""
            body = f"Semgrep SAST Rule: {rid}\nPath: {rel}\nCWEs: {', '.join(sorted(set(cwes)))}\nOWASP: {', '.join(sorted(set(owasp))[:4])}\nMessage: {msg}\n\nRule excerpt:\n{txt[:2500]}"
            add_doc(
                f"semgrep:{rel}",
                f"Semgrep Rule: {rid}",
                classify_domain(body, rel),
                "semgrep_rule",
                rid,
                "semgrep/semgrep-rules",
                f"https://github.com/semgrep/semgrep-rules/blob/develop/{rel}",
                ver,
                rel,
                "Semgrep Rules License v1.0",
                body,
            )

    # 7. Index ALL ProjectDiscovery Nuclei Templates metadata (full coverage)
    nuc_dir = SOURCES_DIR / "nuclei-templates"
    if nuc_dir.is_dir():
        rm = rmeta.get("nuclei-templates", {})
        ver = rm.get("commit") or "main"
        for yml in sorted(nuc_dir.rglob("*.yaml")):
            rel = str(yml.relative_to(nuc_dir))
            if rel.startswith(".") or "/.github/" in f"/{rel}":
                continue
            txt = yml.read_text(encoding="utf-8", errors="ignore")[:4000]
            m_id = re.search(r"(?m)^id:\s*([^\s#]+)", txt)
            m_name = re.search(r"(?m)^\s*name:\s*(.+)$", txt)
            m_sev = re.search(r"(?m)^\s*severity:\s*([^\s#]+)", txt)
            m_tags = re.search(r"(?m)^\s*tags:\s*(.+)$", txt)
            m_desc = re.search(r"(?m)^\s*description:\s*(.+)$", txt)
            tid = m_id.group(1).strip() if m_id else yml.stem
            tname = m_name.group(1).strip().strip("'\"") if m_name else tid
            sev = m_sev.group(1).strip() if m_sev else "info"
            tags = m_tags.group(1).strip() if m_tags else ""
            desc = m_desc.group(1).strip() if m_desc else ""
            cwes = re.findall(r"CWE-\d+", txt, re.I)
            body = f"Nuclei Template: {tid} ({tname})\nSeverity: {sev} | Tags: {tags}\nCWEs: {', '.join(sorted(set(cwes)))}\nCategory: {rel}\nDescription: {desc}"
            add_doc(
                f"nuclei:{rel}",
                f"Nuclei: {tid} — {tname}",
                classify_domain(body, rel),
                "nuclei_template",
                tid,
                "projectdiscovery/nuclei-templates",
                f"https://github.com/projectdiscovery/nuclei-templates/blob/main/{rel}",
                ver,
                rel,
                "MIT",
                body,
            )

    # 8. Index Official Bugcrowd Vulnerability Rating Taxonomy (VRT) + CWE mappings (Apache-2.0)
    vrt_dir = SOURCES_DIR / "bugcrowd-vrt"
    vrt_json = vrt_dir / "vulnerability-rating-taxonomy.json"
    if vrt_json.is_file():
        try:
            sys.path.insert(0, str(STRIX_DIR))
            from strix_paths import load_optional_module; _bb = load_optional_module('bugbounty.program_profile'); load_bugcrowd_vrt_entries = getattr(_bb, 'load_bugcrowd_vrt_entries', lambda: [])
            vrt_entries = load_bugcrowd_vrt_entries()
            vrt_pinned_ver = _git_short_rev(vrt_dir, "2026-07-08")
            for ve in vrt_entries:
                vid = ve["vrt_id"]
                cwes = ", ".join(ve.get("cwe") or [])
                raw_v = str(ve.get("vrt_version") or "").strip()
                resolved_vrt_ver = vrt_pinned_ver if raw_v.lower() in ("", "unknown", "latest", "main") else raw_v
                body = (
                    f"Bugcrowd VRT Entry: {ve['name']}\n"
                    f"VRT ID: {vid} | Priority: {ve['priority']} | VRT Version: {resolved_vrt_ver}\n"
                    f"Category: {ve['category']}\n"
                    f"Mapped CWEs: {cwes or 'N/A'}\n"
                    f"Attribution: Bugcrowd Vulnerability Rating Taxonomy (Apache-2.0)."
                )
                add_doc(
                    f"vrt:{vid}",
                    f"Bugcrowd VRT [{ve['priority']}]: {ve['name']}",
                    classify_domain(body, vid),
                    "bugcrowd_vrt",
                    vid,
                    "bugcrowd/vulnerability-rating-taxonomy",
                    "https://github.com/bugcrowd/vulnerability-rating-taxonomy",
                    resolved_vrt_ver,
                    "vulnerability-rating-taxonomy.json",
                    "Apache-2.0",
                    body,
                )
        except Exception:
            pass

    # 9. Index Attributed Bug Bounty Methodology Library References (First-Party & Community Standards)
    bb_methodologies = [
        (
            "bbref:portswigger-wsa",
            "PortSwigger Web Security Academy — Core Bug Bounty Research Topics",
            "web_application_security",
            "PS-WSA",
            "PortSwigger Web Security Academy",
            "https://portswigger.net/web-security",
            "PortSwigger Terms (Reference Attribution Only)",
            "Authoritative web security research methodology covering Access Control, Authentication, Business Logic Flaws, "
            "Race Conditions (single-packet HTTP/2 concurrency), OAuth 2.0, JWT, SSRF, SQLi, XSS, Prototype Pollution, "
            "Web Cache Deception/Poisoning, HTTP Request Smuggling, CORS, CSRF, File Uploads, GraphQL, and WebSockets.",
        ),
        (
            "bbref:hacker101",
            "Hacker101 — Bug Bounty Methodology & Triage Fundamentals",
            "vulnerability_research",
            "H1-101",
            "HackerOne Hacker101",
            "https://www.hacker101.com/",
            "HackerOne Educational Reference (Attribution Only)",
            "Structured bug bounty researcher methodology emphasizing application mapping before testing, session/authz state modeling, "
            "high-impact reporting, reproducible minimal PoCs, and avoiding out-of-scope or informational noise.",
        ),
        (
            "bbref:bugcrowd-university",
            "Bugcrowd University — Bug Hunting, Recon & Reporting Playbooks",
            "reporting",
            "BC-UNI",
            "Bugcrowd University",
            "https://www.bugcrowd.com/hackers/bugcrowd-university/",
            "Bugcrowd Open Educational Content (Attribution Only)",
            "Methodology playbooks for program scope analysis, recon-driven target differentiation, IDOR/BOLA/BFLA verification, "
            "JavaScript endpoint analysis, Bugcrowd VRT priority alignment, and writing clear triage-ready reports.",
        ),
        (
            "bbref:hacktricks-ref",
            "HackTricks — Defensive Web, API & Cloud Pentesting Checklists",
            "web_application_security",
            "HT-WEB",
            "HackTricks-wiki/hacktricks",
            "https://github.com/HackTricks-wiki/hacktricks",
            "HackTricks License (Attribution Reference Only)",
            "Community-maintained security checklist reference covering web authentication, API authorization, SSRF validation, "
            "OAuth/JWT edge cases, reverse-proxy/cache behavior, cloud metadata boundaries, and multi-tenant isolation checks.",
        ),
        (
            "bbref:payloadsallthethings-ref",
            "PayloadsAllTheThings — Vulnerability Verification Taxonomy & Edge Cases",
            "vulnerability_research",
            "PATT-REF",
            "swisskyrepo/PayloadsAllTheThings",
            "https://github.com/swisskyrepo/PayloadsAllTheThings",
            "MIT",
            "MIT-licensed reference taxonomy cataloging web/API vulnerability classes, parser differentials, content-type edge cases, "
            "GraphQL/NoSQL/SSTI/XXE/SSRF verification checklists, and defensive remediation notes.",
        ),
        (
            "bbref:disclosed-reports-patterns",
            "Publicly Disclosed Bug Bounty Report Patterns (High-Impact Scanner Blindspots)",
            "business_logic",
            "BB-DISCLOSED",
            "Public Bug Bounty Disclosures (HackerOne Hacktivity / Bugcrowd)",
            "https://hackerone.com/hacktivity",
            "Public Disclosure Analysis (Attribution Only)",
            "Distilled high-impact root-cause patterns from public disclosures: cross-tenant BOLA in batch/export/async jobs, "
            "BFLA via undocumented JS/mobile endpoints, OAuth redirect_uri + state bypass chains, SSO token cross-subdomain replay, "
            "checkout/proration/coupon race conditions, QA-to-prod token acceptance, and exposed production sourcemaps leading to admin API discovery.",
        ),
    ]
    for dkey, title, dom, eid, repo, url, lic, body in bb_methodologies:
        add_doc(dkey, title, dom, "bug_bounty_methodology", eid, repo, url, "2026", "curated-reference", lic, body)

    def _extract_md_title(txt: str, fallback: str) -> str:
        m_name = re.search(r"(?m)^name:\s*['\"]?([^'\"\n]+)['\"]?\s*$", txt[:800])
        m_h1 = re.search(r"(?m)^#\s+(.+)$", txt[:1500])
        if m_h1:
            return m_h1.group(1).strip()
        if m_name:
            return m_name.group(1).strip()
        return fallback

    # 10. Index ALL Audited Upstream GitHub Skill & Security Audit Repositories directly
    #     (Anthropic Cybersec Skills, Trail of Bits, Red Hat ProdSec, Cloudflare Security Audit, Anthropic Security Review)
    #     All strictly ADVISORY_REFERENCE_ONLY; never auto-executed.
    ac_dir = SOURCES_DIR / "anthropic-cybersec-skills"
    if ac_dir.is_dir():
        rm = rmeta.get("anthropic-cybersec-skills", {})
        ver = rm.get("commit") or "main"
        lic = rm.get("license") or "Apache-2.0"
        for md in sorted(ac_dir.glob("skills/*/SKILL.md")):
            txt = md.read_text(encoding="utf-8", errors="ignore")
            slug = md.parent.name
            rel = str(md.relative_to(ac_dir))
            title = _extract_md_title(txt, slug.replace("-", " ").title())
            add_doc(
                f"anthropic_skill:{slug}",
                f"Cybersec Skill: {title}",
                classify_domain(txt, f"{slug} {title}"),
                "anthropic_cybersec_skill",
                slug[:64],
                "mukul975/Anthropic-Cybersecurity-Skills",
                f"https://github.com/mukul975/Anthropic-Cybersecurity-Skills/blob/main/{rel}",
                ver,
                rel,
                lic,
                txt,
            )
        for md in sorted((ac_dir / "mappings").glob("*.md")) if (ac_dir / "mappings").is_dir() else []:
            txt = md.read_text(encoding="utf-8", errors="ignore")
            rel = str(md.relative_to(ac_dir))
            title = _extract_md_title(txt, md.stem.replace("-", " ").title())
            add_doc(
                f"anthropic_mapping:{md.stem}",
                f"Cybersec Mapping: {title}",
                classify_domain(txt, f"{md.stem} {title}"),
                "anthropic_cybersec_skill",
                md.stem[:64],
                "mukul975/Anthropic-Cybersecurity-Skills",
                f"https://github.com/mukul975/Anthropic-Cybersecurity-Skills/blob/main/{rel}",
                ver,
                rel,
                lic,
                txt,
            )

    tob_dir = SOURCES_DIR / "trailofbits-skills"
    if tob_dir.is_dir():
        rm = rmeta.get("trailofbits-skills", {})
        ver = rm.get("commit") or "main"
        lic = rm.get("license") or "CC-BY-SA-4.0"
        for md in sorted(tob_dir.rglob("*.md")):
            rel = str(md.relative_to(tob_dir))
            if rel.startswith(".") or "/.git/" in f"/{rel}" or md.name.upper() in ("CODE_OF_CONDUCT.MD", "CONTRIBUTING.MD", "LICENSE.MD", "CHANGELOG.MD"):
                continue
            if not (rel.startswith("plugins/") or md.name == "README.md"):
                continue
            txt = md.read_text(encoding="utf-8", errors="ignore")
            slug = f"{md.parent.name}/{md.stem}" if md.name != "SKILL.md" else md.parent.name
            title = _extract_md_title(txt, slug.replace("-", " ").replace("_", " ").title())
            kind_tob = "trailofbits_skill" if md.name == "SKILL.md" else "trailofbits_reference"
            add_doc(
                f"tob:{rel}",
                f"Trail of Bits: {title}",
                classify_domain(txt, f"{rel} {title}"),
                kind_tob,
                slug[:64],
                "trailofbits/skills",
                f"https://github.com/trailofbits/skills/blob/main/{rel}",
                ver,
                rel,
                lic,
                txt,
            )

    rh_dir = SOURCES_DIR / "redhat-prodsec-skills"
    if rh_dir.is_dir():
        rm = rmeta.get("redhat-prodsec-skills", {})
        ver = rm.get("commit") or "main"
        lic = rm.get("license") or "Apache-2.0"
        for md in sorted(rh_dir.rglob("*.md")):
            rel = str(md.relative_to(rh_dir))
            if rel.startswith(".") or md.name.upper() in ("CODE_OF_CONDUCT.MD", "CONTRIBUTING.MD", "LICENSE.MD", "CHANGELOG.MD"):
                continue
            txt = md.read_text(encoding="utf-8", errors="ignore")
            slug = md.parent.name if md.name == "SKILL.md" else md.stem
            title = _extract_md_title(txt, slug.replace("-", " ").replace("_", " ").title())
            add_doc(
                f"redhat:{rel}",
                f"RedHat ProdSec: {title}",
                classify_domain(txt, f"{rel} {title}"),
                "redhat_prodsec_skill",
                slug[:64],
                "RedHatProductSecurity/prodsec-skills",
                f"https://github.com/RedHatProductSecurity/prodsec-skills/blob/main/{rel}",
                ver,
                rel,
                lic,
                txt,
            )

    cf_dir = SOURCES_DIR / "cloudflare-security-audit"
    if cf_dir.is_dir():
        rm = rmeta.get("cloudflare-security-audit", {})
        ver = rm.get("commit") or "main"
        lic = rm.get("license") or "MIT"
        for md in sorted(cf_dir.rglob("*.md")):
            rel = str(md.relative_to(cf_dir))
            if rel.startswith(".") or md.name.upper() in ("LICENSE.MD", "CODE_OF_CONDUCT.MD"):
                continue
            txt = md.read_text(encoding="utf-8", errors="ignore")
            title = _extract_md_title(txt, md.stem.replace("-", " ").title())
            add_doc(
                f"cloudflare_audit:{rel}",
                f"Cloudflare Security Audit: {title}",
                classify_domain(txt, f"{rel} {title}"),
                "cloudflare_security_audit",
                md.stem[:64],
                "cloudflare/security-audit-skill",
                f"https://github.com/cloudflare/security-audit-skill/blob/main/{rel}",
                ver,
                rel,
                lic,
                txt,
            )

    asr_dir = SOURCES_DIR / "anthropic-security-review"
    if asr_dir.is_dir():
        rm = rmeta.get("anthropic-security-review", {})
        ver = rm.get("commit") or "main"
        lic = rm.get("license") or "MIT"
        for md in sorted(asr_dir.rglob("*.md")):
            rel = str(md.relative_to(asr_dir))
            if "/.git/" in f"/{rel}" or md.name.upper() == "LICENSE.MD":
                continue
            txt = md.read_text(encoding="utf-8", errors="ignore")
            title = _extract_md_title(txt, md.stem.replace("-", " ").title())
            add_doc(
                f"anthropic_sec_review:{rel}",
                f"Anthropic Security Review: {title}",
                classify_domain(txt, f"{rel} {title}"),
                "anthropic_security_review",
                md.stem[:64],
                "anthropics/claude-code-security-review",
                f"https://github.com/anthropics/claude-code-security-review/blob/main/{rel}",
                ver,
                rel,
                lic,
                txt,
            )

    # 11. Index ALL Threat-Modeling GitHub Repositories & Catalogs (`threat-models/catalogs/`)
    #     - OWASP Top 10 for LLM Applications 2025 (LLM01..LLM10)
    #     - OWASP Threat Model Library (skills + structured JSON threat models)
    #     - MITRE ATLAS (tactics, techniques, mitigations, case studies)
    #     - OWASP PyTM Threats (115 structured threats)
    #     - Threat Modeling Reference Cheatsheets & Threagile Overview
    llm_dir = THREAT_CATALOGS_DIR / "owasp-llm-top10-2025"
    if llm_dir.is_dir():
        for md in sorted(llm_dir.glob("*.md")):
            txt = md.read_text(encoding="utf-8", errors="ignore")
            m_lid = re.search(r"(LLM\d{2})", md.stem, re.I)
            ext_id = m_lid.group(1).upper() if m_lid else md.stem[:32]
            title = _extract_md_title(txt, md.stem.replace("_", " "))
            add_doc(
                f"owasp_llm_2025:{md.stem}",
                f"OWASP LLM Top 10 (2025) {ext_id}: {title}",
                "vulnerability_research",
                "owasp_llm_top10",
                ext_id,
                "OWASP/www-project-top-10-for-large-language-model-applications",
                "https://genai.owasp.org/llm-top-10/",
                "2025",
                f"owasp-llm-top10-2025/{md.name}",
                "CC-BY-SA-4.0",
                txt,
            )

    otml_dir = THREAT_CATALOGS_DIR / "owasp-threat-model-library"
    if otml_dir.is_dir():
        otml_rev = _git_short_rev(otml_dir, "2026-12-06")
        for md in sorted(otml_dir.rglob("*.md")):
            rel = str(md.relative_to(otml_dir))
            if md.name.upper() in ("LICENSE.MD", "SECURITY.MD", "404.MD", "LEADERS.MD", "TAB_SPONSORSHIP.MD"):
                continue
            txt = md.read_text(encoding="utf-8", errors="ignore")
            title = _extract_md_title(txt, md.stem.replace("-", " ").title())
            add_doc(
                f"owasp_tml_md:{rel}",
                f"OWASP Threat Model Library: {title}",
                "attack_path_analysis",
                "owasp_threat_model",
                md.stem[:64],
                "OWASP/www-project-threat-model-library",
                f"https://github.com/OWASP/www-project-threat-model-library/blob/main/{rel}",
                otml_rev,
                rel,
                "MIT",
                txt,
            )
        tm_json_dir = otml_dir / "threat-models"
        if tm_json_dir.is_dir():
            for jf in sorted(tm_json_dir.rglob("*.json")):
                try:
                    data = json.loads(jf.read_text(encoding="utf-8", errors="ignore"))
                    if not isinstance(data, dict):
                        continue
                    rel = str(jf.relative_to(otml_dir))
                    scope = data.get("scope") or {}
                    title = str(scope.get("name") or jf.stem.replace("-", " ").title())
                    desc = str(data.get("description") or scope.get("description") or "")
                    threats = data.get("threats") or []
                    t_lines = []
                    for th in threats[:25]:
                        if isinstance(th, dict):
                            t_lines.append(
                                f"- [{th.get('severity', '')}] {th.get('title') or th.get('id', '')}: "
                                f"{str(th.get('description') or '')[:220]}"
                            )
                    zones = [str(z.get("name") or z.get("id") or "") for z in (data.get("trust_zones") or []) if isinstance(z, dict)]
                    body = (
                        f"OWASP Threat Model: {title}\n"
                        f"Category: {jf.parent.name}\n"
                        f"Trust Zones: {', '.join(zones[:12])}\n"
                        f"Description:\n{desc[:1500]}\n\n"
                        f"Documented Threats ({len(threats)} total):\n" + "\n".join(t_lines)
                    )
                    raw_tm_ver = str(data.get("version") or "").strip()
                    add_doc(
                        f"owasp_tml_json:{rel}",
                        f"OWASP Threat Model: {title}",
                        "attack_path_analysis",
                        "owasp_threat_model",
                        jf.stem[:64],
                        "OWASP/www-project-threat-model-library",
                        f"https://github.com/OWASP/www-project-threat-model-library/blob/main/{rel}",
                        raw_tm_ver if raw_tm_ver and raw_tm_ver.lower() != "main" else otml_rev,
                        rel,
                        "MIT",
                        body,
                    )
                except Exception:
                    continue

    atlas_yaml = THREAT_CATALOGS_DIR / "mitre_atlas.yaml"
    if atlas_yaml.is_file():
        try:
            import yaml as _yaml
            atlas_data = _yaml.safe_load(atlas_yaml.read_text(encoding="utf-8", errors="ignore")) or {}
            atlas_ver = str(atlas_data.get("version") or "atlas")
            matrices = atlas_data.get("matrices") or []
            m0 = matrices[0] if matrices and isinstance(matrices[0], dict) else {}
            for kind_key, prefix_lbl in (("tactics", "Tactic"), ("techniques", "Technique"), ("mitigations", "Mitigation")):
                for obj in (m0.get(kind_key) or []):
                    if not isinstance(obj, dict) or not obj.get("id"):
                        continue
                    aid = str(obj["id"]).strip()
                    aname = str(obj.get("name") or aid).strip()
                    adesc = str(obj.get("description") or "")[:3500]
                    tactics_ref = ", ".join(str(x) for x in (obj.get("tactics") or []))
                    body = (
                        f"MITRE ATLAS {prefix_lbl} {aid}: {aname}\n"
                        + (f"Tactics: {tactics_ref}\n" if tactics_ref else "")
                        + f"\nDescription:\n{adesc}"
                    )
                    add_doc(
                        f"mitre_atlas:{aid}",
                        f"MITRE ATLAS {aid} — {aname}",
                        "attack_path_analysis",
                        "mitre_atlas",
                        aid,
                        "mitre-atlas/atlas-data",
                        f"https://atlas.mitre.org/techniques/{aid}",
                        atlas_ver,
                        "mitre_atlas.yaml",
                        "Apache-2.0",
                        body,
                    )
            for cs in (atlas_data.get("case-studies") or []):
                if not isinstance(cs, dict) or not cs.get("id"):
                    continue
                csid = str(cs["id"]).strip()
                csname = str(cs.get("name") or csid).strip()
                cssum = str(cs.get("summary") or "")[:2500]
                proc = "\n".join(
                    f"- [{p.get('tactic', '')}/{p.get('technique', '')}] {str(p.get('description') or '')[:240]}"
                    for p in (cs.get("procedure") or [])[:12]
                    if isinstance(p, dict)
                )
                body = f"MITRE ATLAS Case Study {csid}: {csname}\nTarget: {cs.get('target', '')}\n\nSummary:\n{cssum}\n\nProcedure:\n{proc}"
                add_doc(
                    f"mitre_atlas:{csid}",
                    f"MITRE ATLAS Case Study {csid} — {csname}",
                    "attack_path_analysis",
                    "mitre_atlas",
                    csid,
                    "mitre-atlas/atlas-data",
                    f"https://atlas.mitre.org/studies/{csid}",
                    atlas_ver,
                    "mitre_atlas.yaml",
                    "Apache-2.0",
                    body,
                )
        except Exception:
            pass

    pytm_json = THREAT_CATALOGS_DIR / "owasp_pytm_threats.json"
    if pytm_json.is_file():
        try:
            pytm_rows = json.loads(pytm_json.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(pytm_rows, list):
                for row in pytm_rows:
                    if not isinstance(row, dict) or not row.get("SID"):
                        continue
                    sid = str(row["SID"]).strip()
                    eid = f"PYTM-{sid}"
                    desc = str(row.get("description") or "").strip()
                    details = str(row.get("details") or "").strip()
                    mits = str(row.get("mitigations") or "").strip()
                    tgt = ", ".join(str(x) for x in (row.get("target") or [])) if isinstance(row.get("target"), list) else str(row.get("target") or "")
                    body = (
                        f"OWASP PyTM Threat {eid}: {desc}\n"
                        f"Severity: {row.get('severity', '')} | Likelihood: {row.get('Likelihood Of Attack', '')}\n"
                        f"Targets: {tgt}\n"
                        f"Prerequisites: {row.get('prerequisites', '')}\n\n"
                        f"Details:\n{details[:1800]}\n\nMitigations:\n{mits[:1200]}"
                    )
                    add_doc(
                        f"owasp_pytm:{sid}",
                        f"OWASP PyTM {eid} — {desc[:120]}",
                        classify_domain(body, f"threat model {desc}"),
                        "owasp_pytm_threat",
                        eid,
                        "izar/pytm",
                        "https://github.com/OWASP/pytm",
                        "latest",
                        "owasp_pytm_threats.json",
                        "MIT",
                        body,
                    )
        except Exception:
            pass

    if THREAT_CATALOGS_DIR.is_dir():
        for md in sorted(THREAT_CATALOGS_DIR.glob("*.md")):
            txt = md.read_text(encoding="utf-8", errors="ignore")
            title = _extract_md_title(txt, md.stem.replace("_", " ").title())
            add_doc(
                f"threat_catalog:{md.stem}",
                f"Threat Modeling Catalog: {title}",
                "attack_path_analysis",
                "threat_model_catalog",
                md.stem[:64],
                "OWASP/Threat-Modeling-Catalogs",
                "local://~/.strix/threat-models/catalogs",
                "2026",
                md.name,
                "CC-BY-SA-4.0",
                txt,
            )

    conn.execute("INSERT INTO kb_meta(k, v) VALUES (?, ?)", ("built_at", now_iso))
    conn.execute("INSERT INTO kb_meta(k, v) VALUES (?, ?)", ("stats", json.dumps(stats)))
    conn.commit()
    integ = conn.execute("PRAGMA integrity_check").fetchone()[0]
    if str(integ).lower() != "ok":
        conn.close()
        raise RuntimeError(f"strix_kb.db integrity check failed before swap: {integ}")
    conn.close()
    tmp_db.replace(KB_DB)
    return stats


_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "that", "this", "into", "over", "under",
    "how", "what", "when", "where", "which", "are", "was", "were", "can", "should",
})


def _safe_fts_query(q: str, *, mode: str = "or") -> str:
    tokens = re.findall(r"[A-Za-z0-9_.-]{2,}", q)
    if not tokens:
        return ""
    if mode == "and":
        sig = [t for t in tokens if t.lower() not in _STOPWORDS]
        picked = (sig or tokens)[:6]
        if len(picked) < 2:
            return ""
        return " AND ".join(f'"{t}"' for t in picked)
    return " OR ".join(f'"{t}"' for t in tokens[:12])


def search_kb(
    query: str,
    domain: str = "",
    kind: str = "",
    limit: int = 8,
    source_repo: str = "",
) -> list[dict[str, Any]]:
    if not KB_DB.is_file():
        return []
    or_q = _safe_fts_query(query, mode="or")
    if not or_q:
        return []
    and_q = _safe_fts_query(query, mode="and")
    conn = sqlite3.connect(f"file:{KB_DB}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        def _run_fts(fts_expr: str, lim: int) -> list[dict[str, Any]]:
            sql = """
                SELECT d.doc_key, d.content_hash, d.title, d.domain, d.kind, d.external_id,
                       d.source_repo, d.source_url, d.source_version, d.source_path,
                       d.license, d.trust_level, d.indexed_at,
                       snippet(docs_fts, 4, '[', ']', '...', 32) AS snippet,
                       bm25(docs_fts, 6.0, 8.0, 2.0, 1.5, 1.0) AS rank
                FROM docs_fts
                JOIN docs d ON d.id = docs_fts.rowid
                WHERE docs_fts MATCH ?
            """
            params: list[Any] = [fts_expr]
            if domain:
                sql += " AND d.domain = ?"
                params.append(domain)
            if kind:
                sql += " AND d.kind = ?"
                params.append(kind)
            if source_repo:
                sql += " AND lower(d.source_repo) LIKE ?"
                params.append(f"%{source_repo.strip().lower()}%")
            sql += " ORDER BY rank LIMIT ?"
            params.append(lim)
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

        rows: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        if and_q:
            for r in _run_fts(and_q, limit):
                seen_keys.add(r["doc_key"])
                rows.append(r)
        if len(rows) < limit:
            for r in _run_fts(or_q, limit * 2):
                if r["doc_key"] not in seen_keys:
                    seen_keys.add(r["doc_key"])
                    rows.append(r)
                    if len(rows) >= limit:
                        break
        return rows
    finally:
        conn.close()


def list_sources() -> list[dict[str, Any]]:
    if not KB_DB.is_file():
        return []
    conn = sqlite3.connect(f"file:{KB_DB}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        return [
            dict(r)
            for r in conn.execute(
                """
                SELECT source_repo, COUNT(*) AS doc_count,
                       MIN(license) AS license, MIN(source_version) AS source_version
                FROM docs
                GROUP BY source_repo
                ORDER BY doc_count DESC
                """
            ).fetchall()
        ]
    finally:
        conn.close()


def lookup_external_id(ext_id: str) -> list[dict[str, Any]]:
    if not KB_DB.is_file():
        return []
    conn = sqlite3.connect(f"file:{KB_DB}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        return [
            dict(r)
            for r in conn.execute(
                "SELECT doc_key, content_hash, title, domain, kind, external_id, source_repo, source_url, source_version, source_path, license, trust_level, indexed_at, substr(body, 1, 1800) AS body FROM docs WHERE upper(external_id) = upper(?) LIMIT 5",
                (ext_id.strip(),),
            ).fetchall()
        ]
    finally:
        conn.close()


def get_stats() -> dict[str, Any]:
    if not KB_DB.is_file():
        return {"error": "KB not built"}
    conn = sqlite3.connect(f"file:{KB_DB}?mode=ro", uri=True, timeout=5.0)
    try:
        meta = dict(conn.execute("SELECT k, v FROM kb_meta").fetchall())
    finally:
        conn.close()
    st = json.loads(meta.get("stats", "{}"))
    st["built_at"] = meta.get("built_at", "")
    st["db_path"] = str(KB_DB)
    st["db_size_mb"] = round(KB_DB.stat().st_size / (1024 * 1024), 2)
    return st


def main() -> int:
    ap = argparse.ArgumentParser(description="PROJECT STRIX Security Knowledge Base CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build", help="Build/rebuild the SQLite FTS5 knowledge base")
    sub.add_parser("stats", help="Show KB document counts by domain and source")

    ps = sub.add_parser("search", help="Semantic/BM25 search across the knowledge base")
    ps.add_argument("query")
    ps.add_argument("--domain", default="", choices=("",) + DOMAINS)
    ps.add_argument("--kind", default="")
    ps.add_argument("--limit", type=int, default=8)
    ps.add_argument("--json", action="store_true")

    pl = sub.add_parser("lookup", help="Exact lookup by CWE-ID, CAPEC-ID, ATT&CK T-ID, or WSTG-ID")
    pl.add_argument("external_id")
    pl.add_argument("--json", action="store_true")

    args = ap.parse_args()
    if args.cmd == "build":
        st = build_kb()
        print(json.dumps(st, indent=2))
        return 0
    if args.cmd == "stats":
        print(json.dumps(get_stats(), indent=2))
        return 0
    if args.cmd == "search":
        res = search_kb(args.query, domain=args.domain, kind=args.kind, limit=args.limit)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            for i, r in enumerate(res, 1):
                print(f"{i}. [{r['domain']} | {r['kind']}] {r['title']} ({r['external_id'] or r['source_repo']})")
                print(f"   Source: {r['source_repo']} @ {r['source_version']} ({r['source_url']})")
                print(f"   Excerpt: {r['snippet']}\n")
        return 0
    if args.cmd == "lookup":
        res = lookup_external_id(args.external_id)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            for r in res:
                print(f"=== {r['title']} ({r['source_repo']} @ {r['source_version']}) ===")
                print(f"URL: {r['source_url']} | License: {r['license']}")
                print(r["body"])
                print()
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
