#!/usr/bin/env python3
"""
STRIX Phase 4.8 — Transactional Knowledge Ingestion, Deduplication, Cross-Framework
Crosswalk & Stale-Reference Resolution Pipeline (`$STRIX_CTF_HOME/nexus/phase48_knowledge_ingestor.py`).

Design & Safety Invariants:
  - Extends existing `~/.strix/external_knowledge/dual_kb_index.db` transactionally (`BEGIN IMMEDIATE`)
    with automatic online SQLite backup snapshot & verified rollback support.
  - Treats EVERY imported record strictly as untrusted reference data (`trust_level="untrusted_reference_data"`,
    `executable=0`, `epistemic_type="KNOWLEDGE_REFERENCE_ONLY"`). Never executes scripts or payloads.
  - Tracks exact gross parsed count, exact SHA-256 content duplicates excluded, semantic normalized-title
    duplicates excluded, obsolete/meta files excluded, and net unique records added.
  - Builds `kb_crosswalk` linking CVE/KEV <-> CWE <-> ATT&CK <-> D3FEND <-> OWASP ASVS/API/MASTG/CheatSheets <-> NIST SP 800-53.
  - Resolves URL-decoded/normalized internal references in `unresolved_refs` into verified `kb_relationships`
    edges without fabricating any link, and classifies template placeholders honestly in `kb_quality_audit`.
  - Always closes every SQLite connection cleanly (zero `ResourceWarning`s).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import sqlite3
import urllib.parse
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
DUAL_KB_DB = STRIX_HOME / "external_knowledge" / "dual_kb_index.db"
UPSTREAM_P48 = Path("~/strix-upstream/phase48")

_CWE_RE = re.compile(r"\b(CWE-\d{1,5})\b", re.I)
_ATTCK_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")
_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.I)

_TEMPLATE_PLACEHOLDERS = frozenset({
    "tool 1", "tool 2", "procedure name", "command name", "technique name",
    "tag", "example", "todo", "sub technique", "attack chain", "tactic name",
})

# High-value defensive mappings from D3FEND parent concepts / NIST control families -> CWE / domain
_NIST_FAMILY_DOMAIN: dict[str, tuple[str, list[str]]] = {
    "ac": ("web", ["CWE-284", "CWE-285", "CWE-639"]),
    "au": ("network", ["CWE-778", "CWE-223"]),
    "ia": ("web", ["CWE-287", "CWE-307", "CWE-521"]),
    "sc": ("crypto", ["CWE-319", "CWE-327", "CWE-295"]),
    "si": ("web", ["CWE-20", "CWE-89", "CWE-79"]),
    "cm": ("cloud", ["CWE-16", "CWE-732"]),
    "ra": ("cloud", ["CWE-1059"]),
    "ca": ("cloud", ["CWE-1059"]),
    "sa": ("web", ["CWE-693"]),
    "sr": ("cloud", ["CWE-1357"]),
}


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _norm_ref(raw: str) -> str:
    s = urllib.parse.unquote(str(raw or "")).strip().strip("[]").split("|")[0].split("#")[0]
    s = s.rsplit("/", 1)[-1].replace(".md", "").strip().lower()
    return re.sub(r"[\s_-]+", " ", s).strip()


def _norm_title_key(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(title or "").lower()).strip()


def _clean_md_text(raw: str, max_len: int = 480) -> str:
    s = re.sub(r"```.*?```", " ", raw, flags=re.S)
    s = re.sub(r"!\[[^\]]*\]\([^)]*\)", " ", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", s)
    s = re.sub(r"[#*>`|_~]+", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


def _infer_domain(text: str, default: str = "web") -> str:
    low = text.lower()
    if any(k in low for k in ("android", "ios", "mobile", "mastg", "masvs", "apk", "ipa")):
        return "mobile"
    if any(k in low for k in ("ecdsa", "rsa", "aead", "cipher", "tls", "cryptograph", "hmac", "padding oracle")):
        return "crypto"
    if any(k in low for k in ("graphql", "rest api", "openapi", "bola", "bfla", "bopla", "api1", "api5")):
        return "api"
    if any(k in low for k in ("kubernetes", "docker", "container", "k8s")):
        return "container_k8s"
    if any(k in low for k in ("aws", "azure", "gcp", "cloud", "iam", "s3")):
        return "cloud"
    if any(k in low for k in ("elf", "mach_o", "microsoft_pe", "firmware", "uimage", "kaitai", "binary")):
        return "binary_re"
    if any(k in low for k in ("pcap", "network", "dns", "firewall", "tcp", "ipv4", "bgp", "vpn")):
        return "network"
    if any(k in low for k in ("linux", "bash", "strace", "lsof", "awk", "sed", "command line")):
        return "forensics"
    return default


def _make_record(
    *,
    kid: str,
    source_id: str,
    repo: str,
    commit: str,
    sfile: str,
    surl: str,
    lic: str,
    lic_cls: str,
    attr: str,
    title: str,
    ktype: str,
    domain: str,
    subdomain: str,
    vclass: str,
    summary: str,
    cwes: list[str],
    attck: list[str],
    tags: list[str],
    platforms: list[str],
    confidence: float = 0.92,
    remediation: str = "",
    uncertainty_note: str = "Authoritative reference standard; apply only after target-specific behavioral verification.",
    last_updated: str = "",
    extra_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    now_iso = _utc_now()
    canonical_payload = f"{source_id}|{title.strip().lower()}|{summary.strip().lower()}"
    chash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
    rec = {
        "knowledge_id": kid,
        "source_id": source_id,
        "source_repository": repo,
        "source_commit": commit,
        "source_file": sfile,
        "source_url": surl,
        "source_license": lic,
        "license_classification": lic_cls,
        "redistributable": True,
        "attribution": attr,
        "original_title": title[:220],
        "normalized_title": title[:220],
        "knowledge_type": ktype,
        "security_domain": domain,
        "security_subdomain": subdomain,
        "vulnerability_class": vclass,
        "safety_classification": "passive_informational",
        "epistemic_type": "KNOWLEDGE_REFERENCE_ONLY",
        "trust_level": "untrusted_reference_data",
        "executable": False,
        "freshness": "current",
        "confidence": round(max(0.1, min(0.98, float(confidence))), 3),
        "uncertainty_note": uncertainty_note,
        "validation_status": "authoritative_standard",
        "content_hash": chash,
        "imported_at": now_iso,
        "last_updated": last_updated or now_iso,
        "platforms": sorted(set(platforms)),
        "technologies": [],
        "tools": [],
        "mitre_attack": sorted(set(x.upper() for x in attck)),
        "cwe": sorted(set(x.upper() for x in cwes)),
        "tags": sorted(set(str(t).lower() for t in tags if t)),
        "summary": summary[:520],
        "remediation": remediation[:360],
    }
    if extra_meta:
        rec["phase48_meta"] = extra_meta
    return rec


def _ensure_phase48_tables(con: sqlite3.Connection) -> None:
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS kb_crosswalk (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            src_framework TEXT NOT NULL,
            src_id TEXT NOT NULL,
            relation TEXT NOT NULL,
            dst_framework TEXT NOT NULL,
            dst_id TEXT NOT NULL,
            source_kid TEXT NOT NULL,
            confidence REAL DEFAULT 0.9,
            UNIQUE(src_framework, src_id, relation, dst_framework, dst_id)
        )
        """
    )
    con.execute("CREATE INDEX IF NOT EXISTS idx_crosswalk_src ON kb_crosswalk(src_framework, src_id)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_crosswalk_dst ON kb_crosswalk(dst_framework, dst_id)")
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS kb_quality_audit (
            audit_key TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            count INTEGER NOT NULL,
            details_json TEXT NOT NULL,
            audited_at TEXT NOT NULL
        )
        """
    )


def create_rollback_snapshot(db_path: Path = DUAL_KB_DB, snap_path: Path | None = None) -> dict[str, Any]:
    """Create verified online SQLite backup snapshot for atomic rollback."""
    target = snap_path or db_path.with_suffix(".db.phase48_rollback")
    src = sqlite3.connect(str(db_path), timeout=20.0)
    dst = sqlite3.connect(str(target), timeout=20.0)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    h = hashlib.sha256()
    with target.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1048576), b""):
            h.update(chunk)
    return {"snapshot_path": str(target), "sha256": h.hexdigest(), "size_bytes": target.stat().st_size}


def rollback_phase48_kb(db_path: Path = DUAL_KB_DB, snap_path: Path | None = None) -> dict[str, Any]:
    """Atomically restore `dual_kb_index.db` from verified Phase 4.8 rollback snapshot."""
    source_snap = snap_path or db_path.with_suffix(".db.phase48_rollback")
    if not source_snap.is_file():
        return {"ok": False, "error": "rollback_snapshot_not_found"}
    src = sqlite3.connect(str(source_snap), timeout=20.0)
    dst = sqlite3.connect(str(db_path), timeout=20.0)
    try:
        src.backup(dst)
        integ = dst.execute("PRAGMA integrity_check").fetchone()[0]
        cnt = dst.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
    finally:
        dst.close()
        src.close()
    return {"ok": integ == "ok", "integrity": integ, "restored_records": cnt, "from": str(source_snap)}


def _parse_all_phase48_sources(
    upstream_dir: Path = UPSTREAM_P48,
    strix_root: Path = STRIX_HOME,
) -> tuple[list[dict[str, Any]], list[tuple[str, str, str, str, str, str, float]], dict[str, dict[str, int]]]:
    """Parse all selected pinned reference sources into normalized records + crosswalk tuples."""
    manifest_p = upstream_dir / "PHASE48_SOURCE_MANIFEST.json"
    manifest = json.loads(manifest_p.read_text(encoding="utf-8")) if manifest_p.is_file() else {}
    ref_meta = manifest.get("reference_sources") or {}

    records: list[dict[str, Any]] = []
    crosswalk: list[tuple[str, str, str, str, str, str, float]] = []
    source_stats: dict[str, dict[str, int]] = {}

    def _bump(src: str, key: str, delta: int = 1) -> None:
        source_stats.setdefault(src, {"gross_parsed": 0, "skipped_meta_or_empty": 0})
        source_stats[src][key] = source_stats[src].get(key, 0) + delta

    # 1. CISA KEV (Public Domain / CC0-1.0)
    kev_p = upstream_dir / "cisa_kev" / "known_exploited_vulnerabilities.json"
    if kev_p.is_file():
        kev_commit = (ref_meta.get("cisagov/kev-data") or {}).get("commit", "pinned")
        kev_data = json.loads(kev_p.read_text(encoding="utf-8", errors="ignore"))
        for v in (kev_data.get("vulnerabilities") or []):
            cve = str(v.get("cveID") or "").strip().upper()
            if not cve:
                _bump("cisa_kev", "skipped_meta_or_empty")
                continue
            _bump("cisa_kev", "gross_parsed")
            vendor = str(v.get("vendorProject") or "").strip()
            prod = str(v.get("product") or "").strip()
            vname = str(v.get("vulnerabilityName") or "").strip()
            desc = str(v.get("shortDescription") or "").strip()
            req_act = str(v.get("requiredAction") or "").strip()
            due = str(v.get("dueDate") or "").strip()
            ransom = str(v.get("knownRansomwareCampaignUse") or "Unknown").strip()
            cwes = [str(c).upper() for c in (v.get("cwes") or []) if str(c).upper().startswith("CWE-")]
            kid = f"CISA-KEV-{cve}"
            title = f"CISA KEV {cve}: {vendor} {prod} — {vname}"
            summary = (
                f"Known Exploited Vulnerability {cve} ({vendor} {prod}): {desc} "
                f"Required remediation: {req_act} (Due: {due}; Ransomware: {ransom})."
            )
            dom = _infer_domain(f"{vendor} {prod} {vname} {desc}", "web")
            records.append(_make_record(
                kid=kid,
                source_id="cisa_kev",
                repo="https://github.com/cisagov/kev-data",
                commit=kev_commit,
                sfile="known_exploited_vulnerabilities.json",
                surl=f"https://nvd.nist.gov/vuln/detail/{cve}",
                lic="CC0-1.0",
                lic_cls="A_PUBLIC_DOMAIN",
                attr="CISA Known Exploited Vulnerabilities Catalog (US Govt Public Domain / CC0-1.0)",
                title=title,
                ktype="threat_intelligence_kev",
                domain=dom,
                subdomain="actively_exploited_cve",
                vclass="known_exploited_vulnerability",
                summary=summary,
                cwes=cwes,
                attck=[],
                tags=["cisa", "kev", cve.lower(), vendor.lower()[:32], prod.lower()[:32], "actively_exploited"],
                platforms=[dom],
                confidence=0.96,
                remediation=req_act,
                last_updated=str(v.get("dateAdded") or ""),
                extra_meta={"cve": cve, "due_date": due, "ransomware_use": ransom},
            ))
            for cw in cwes:
                crosswalk.append(("CISA_KEV", cve, "MAPS_TO_CWE", "CWE", cw, kid, 0.96))

    # 2. MITRE D3FEND Ontology (MIT)
    d3_ttl = upstream_dir / "d3fend" / "src/ontology/d3fend-protege.ttl"
    if d3_ttl.is_file():
        d3_commit = (ref_meta.get("d3fend/d3fend-ontology") or {}).get("commit", "pinned")
        ttl_txt = d3_ttl.read_text(encoding="utf-8", errors="ignore")
        # Split on top-level subject declarations starting with `:` at line start
        blocks = re.split(r"\n(?=[a-zA-Z0-9_-]*:[A-Za-z0-9_-]+\s+a\s+)", ttl_txt)
        for blk in blocks:
            m_id = re.search(r':d3fend-id\s+"(D3-[A-Z0-9-]+)"', blk)
            if not m_id:
                continue
            _bump("mitre_d3fend", "gross_parsed")
            d3id = m_id.group(1).strip()
            m_lbl = re.search(r'rdfs:label\s+"([^"]+)"', blk)
            label = m_lbl.group(1).strip() if m_lbl else d3id
            m_def = re.search(r':definition\s+"([^"]+)"', blk)
            defn = m_def.group(1).strip() if m_def else ""
            parents = re.findall(r"rdfs:subClassOf\s+:([A-Za-z0-9_-]+)", blk)
            attcks = sorted(set(_ATTCK_RE.findall(blk)))
            kid = f"MITRE-D3FEND-{d3id}"
            title = f"MITRE D3FEND {d3id}: {label}"
            summary = f"MITRE D3FEND defensive countermeasure {d3id} ({label}). {defn} Parent taxonomy: {', '.join(parents[:4])}."
            dom = _infer_domain(f"{label} {defn} {' '.join(parents)}", "network")
            records.append(_make_record(
                kid=kid,
                source_id="mitre_d3fend",
                repo="https://github.com/d3fend/d3fend-ontology",
                commit=d3_commit,
                sfile="src/ontology/d3fend-protege.ttl",
                surl=f"https://d3fend.mitre.org/technique/d3f:{re.sub(r'[^A-Za-z0-9]', '', label)}/",
                lic="MIT",
                lic_cls="A_PERMISSIVE_COMMERCIAL",
                attr="The MITRE Corporation — D3FEND Ontology (MIT License)",
                title=title,
                ktype="defensive_technique",
                domain=dom,
                subdomain="d3fend_countermeasure",
                vclass="defensive_control",
                summary=summary,
                cwes=[],
                attck=attcks,
                tags=["mitre", "d3fend", d3id.lower(), "defensive", "countermeasure"] + [p.lower()[:28] for p in parents[:3]],
                platforms=["linux", "windows", "cloud", "network"],
                confidence=0.95,
                remediation=defn[:340],
                extra_meta={"d3fend_id": d3id, "parents": parents[:5]},
            ))
            for tk in attcks:
                crosswalk.append(("D3FEND", d3id, "COUNTERS_ATTCK", "ATT&CK", tk, kid, 0.90))

    # 3. Local Pinned OWASP ASVS (CC-BY-SA-4.0)
    asvs_dir = strix_root / "skill-sources" / "owasp-asvs"
    if asvs_dir.is_dir():
        for md in sorted(asvs_dir.rglob("*.md")):
            if md.name.lower() in ("readme.md", "translations.md", "0x00-header.md", "0x01-frontispiece.md", "0x02-preface.md", "0x03-using-asvs.md"):
                _bump("owasp_asvs", "skipped_meta_or_empty")
                continue
            raw = md.read_text(encoding="utf-8", errors="ignore")
            if len(raw.strip()) < 200:
                _bump("owasp_asvs", "skipped_meta_or_empty")
                continue
            _bump("owasp_asvs", "gross_parsed")
            m_t = re.search(r"^#\s+(.+)$", raw, re.M)
            title_base = m_t.group(1).strip() if m_t else md.stem
            cwes = sorted(set(c.upper() for c in _CWE_RE.findall(raw)))[:12]
            rel_p = str(md.relative_to(asvs_dir))
            kid = f"OWASP-ASVS-{hashlib.sha1(rel_p.encode()).hexdigest()[:10].upper()}"
            title = f"OWASP ASVS Verification Standard — {title_base}"
            summary = f"OWASP ASVS chapter ({md.stem}): {_clean_md_text(raw, 430)}"
            dom = _infer_domain(f"{title} {summary}", "web")
            records.append(_make_record(
                kid=kid,
                source_id="owasp_asvs",
                repo="https://github.com/OWASP/ASVS",
                commit="621f8e2cce5c",
                sfile=rel_p,
                surl=f"https://github.com/OWASP/ASVS/blob/master/{rel_p}",
                lic="CC-BY-SA-4.0",
                lic_cls="B_SHAREALIKE_ATTRIBUTION",
                attr="OWASP Application Security Verification Standard (CC-BY-SA-4.0)",
                title=title,
                ktype="verification_standard",
                domain=dom,
                subdomain="owasp_asvs",
                vclass="security_verification_requirement",
                summary=summary,
                cwes=cwes,
                attck=[],
                tags=["owasp", "asvs", "verification", dom, md.stem.lower()[:32]],
                platforms=["web", "api"],
                confidence=0.95,
                remediation=f"Enforce OWASP ASVS requirements in {title_base}.",
            ))
            for cw in cwes[:8]:
                crosswalk.append(("OWASP_ASVS", md.stem, "MITIGATES_CWE", "CWE", cw, kid, 0.92))

    # 4. Local Pinned OWASP CheatSheetSeries (CC-BY-SA-4.0)
    cs_dir = strix_root / "skill-sources" / "owasp-cheatsheets" / "cheatsheets"
    if cs_dir.is_dir():
        for md in sorted(cs_dir.glob("*.md")):
            raw = md.read_text(encoding="utf-8", errors="ignore")
            if len(raw.strip()) < 200:
                _bump("owasp_cheatsheet", "skipped_meta_or_empty")
                continue
            _bump("owasp_cheatsheet", "gross_parsed")
            m_t = re.search(r"^#\s+(.+)$", raw, re.M)
            t_clean = m_t.group(1).strip() if m_t else md.stem.replace("_", " ")
            cwes = sorted(set(c.upper() for c in _CWE_RE.findall(raw)))[:8]
            kid = f"OWASP-CS-{hashlib.sha1(md.name.encode()).hexdigest()[:10].upper()}"
            title = f"OWASP CheatSheet: {t_clean}"
            summary = f"OWASP CheatSheet defensive guidance for {t_clean}: {_clean_md_text(raw, 430)}"
            dom = _infer_domain(f"{t_clean} {summary}", "web")
            records.append(_make_record(
                kid=kid,
                source_id="owasp_cheatsheet",
                repo="https://github.com/OWASP/CheatSheetSeries",
                commit="96a8e7f2d564",
                sfile=f"cheatsheets/{md.name}",
                surl=f"https://cheatsheetseries.owasp.org/cheatsheets/{md.stem}.html",
                lic="CC-BY-SA-4.0",
                lic_cls="B_SHAREALIKE_ATTRIBUTION",
                attr="OWASP Cheat Sheet Series Contributors (CC-BY-SA-4.0)",
                title=title,
                ktype="defensive_cheatsheet",
                domain=dom,
                subdomain="owasp_cheatsheet",
                vclass="remediation_guidance",
                summary=summary,
                cwes=cwes,
                attck=[],
                tags=["owasp", "cheatsheet", "remediation", dom, md.stem.lower()[:36]],
                platforms=["web", "api"],
                confidence=0.94,
                remediation=summary[:340],
            ))
            for cw in cwes[:6]:
                crosswalk.append(("OWASP_CS", md.stem, "REMEDIATES_CWE", "CWE", cw, kid, 0.90))

    # 5. Pinned OWASP MASTG Weaknesses (CC-BY-SA-4.0)
    mastg_dir = upstream_dir / "owasp_mastg"
    if mastg_dir.is_dir():
        mastg_commit = (ref_meta.get("OWASP/owasp-mastg") or {}).get("commit", "pinned")
        for md in sorted(mastg_dir.rglob("*.md")):
            raw = md.read_text(encoding="utf-8", errors="ignore")
            if len(raw.strip()) < 100:
                _bump("owasp_mastg", "skipped_meta_or_empty")
                continue
            _bump("owasp_mastg", "gross_parsed")
            m_t = re.search(r"title:\s*(.+)", raw)
            t_clean = m_t.group(1).strip().strip("\"'") if m_t else md.stem
            cwes = sorted(set(c.upper() for c in _CWE_RE.findall(raw)))[:6]
            rel_p = str(md.relative_to(mastg_dir))
            wid = md.stem.upper()
            kid = f"OWASP-MASTG-P48-{wid}"
            title = f"OWASP MASTG {wid}: {t_clean}"
            summary = f"OWASP MASTG mobile security weakness {wid} ({t_clean}): {_clean_md_text(raw, 420)}"
            records.append(_make_record(
                kid=kid,
                source_id="owasp_mastg",
                repo="https://github.com/OWASP/owasp-mastg",
                commit=mastg_commit,
                sfile=rel_p,
                surl=f"https://mas.owasp.org/MASTG/weaknesses/{wid}/",
                lic="CC-BY-SA-4.0",
                lic_cls="B_SHAREALIKE_ATTRIBUTION",
                attr="OWASP Mobile Application Security Project (CC-BY-SA-4.0)",
                title=title,
                ktype="mobile_weakness",
                domain="mobile",
                subdomain="owasp_mastg_weakness",
                vclass="mobile_security_weakness",
                summary=summary,
                cwes=cwes,
                attck=[],
                tags=["owasp", "mastg", "masvs", "mobile", wid.lower()],
                platforms=["android", "ios", "mobile"],
                confidence=0.94,
                remediation=f"Remediate mobile weakness {wid} per OWASP MASVS/MASTG.",
            ))
            for cw in cwes:
                crosswalk.append(("OWASP_MASTG", wid, "MAPS_TO_CWE", "CWE", cw, kid, 0.93))

    # 6. Pinned NIST SP 800-53 rev5 Controls via OSCAL (Public Domain)
    oscal_p = upstream_dir / "nist_oscal" / "NIST_SP-800-53_rev5_catalog-min.json"
    if oscal_p.is_file():
        os_commit = (ref_meta.get("usnistgov/oscal-content") or {}).get("commit", "pinned")
        osc = json.loads(oscal_p.read_text(encoding="utf-8", errors="ignore"))
        for grp in ((osc.get("catalog") or {}).get("groups") or []):
            gid = str(grp.get("id") or "").lower()
            gtitle = str(grp.get("title") or "").strip()
            dom, fam_cwes = _NIST_FAMILY_DOMAIN.get(gid, ("cloud", []))
            for ctrl in (grp.get("controls") or []):
                cid = str(ctrl.get("id") or "").upper()
                ctitle = str(ctrl.get("title") or "").strip()
                if not cid or not ctitle:
                    _bump("nist_sp800_53", "skipped_meta_or_empty")
                    continue
                _bump("nist_sp800_53", "gross_parsed")
                # Extract prose from statement/guidance parts cleanly
                prose_bits: list[str] = []
                for pt in (ctrl.get("parts") or []):
                    if pt.get("prose"):
                        prose_bits.append(str(pt["prose"]))
                    for sub in (pt.get("parts") or []):
                        if sub.get("prose"):
                            prose_bits.append(str(sub["prose"]))
                prose = re.sub(r"\s+", " ", " ".join(prose_bits)).strip()
                kid = f"NIST-800-53-{cid}"
                title = f"NIST SP 800-53 Rev5 {cid}: {ctitle} ({gtitle})"
                summary = f"NIST SP 800-53 Rev5 security control {cid} [{gtitle}]: {ctitle}. {prose[:360]}"
                records.append(_make_record(
                    kid=kid,
                    source_id="nist_sp800_53",
                    repo="https://github.com/usnistgov/oscal-content",
                    commit=os_commit,
                    sfile="nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog-min.json",
                    surl=f"https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_1_1/home?element={cid}",
                    lic="Public Domain (US Govt NIST)",
                    lic_cls="A_PUBLIC_DOMAIN",
                    attr="NIST Special Publication 800-53 Rev. 5 via OSCAL (US Govt Public Domain)",
                    title=title,
                    ktype="security_control",
                    domain=dom,
                    subdomain=f"nist_800_53_{gid}",
                    vclass="security_control_baseline",
                    summary=summary,
                    cwes=fam_cwes,
                    attck=[],
                    tags=["nist", "800-53", "oscal", cid.lower(), gid, gtitle.lower()[:30]],
                    platforms=["cloud", "web", "network", "enterprise"],
                    confidence=0.96,
                    remediation=prose[:340] or ctitle,
                ))
                for cw in fam_cwes:
                    crosswalk.append(("NIST_800_53", cid, "MITIGATES_CWE", "CWE", cw, kid, 0.85))

    # 7. Pinned C2SP/wycheproof Crypto Pitfalls (Apache-2.0)
    wy_dir = upstream_dir / "wycheproof"
    if wy_dir.is_dir():
        wy_commit = (ref_meta.get("C2SP/wycheproof") or {}).get("commit", "pinned")
        for md in sorted(wy_dir.rglob("*.md")):
            raw = md.read_text(encoding="utf-8", errors="ignore")
            if len(raw.strip()) < 100:
                _bump("wycheproof", "skipped_meta_or_empty")
                continue
            _bump("wycheproof", "gross_parsed")
            rel_p = str(md.relative_to(wy_dir))
            m_t = re.search(r"^#\s+(.+)$", raw, re.M)
            t_clean = m_t.group(1).strip() if m_t else md.stem.upper()
            kid = f"WYCHEPROOF-{md.stem.upper()}"
            title = f"Wycheproof Cryptographic Pitfalls — {t_clean}"
            summary = f"Project Wycheproof cryptographic implementation pitfalls ({md.stem}): {_clean_md_text(raw, 430)}"
            records.append(_make_record(
                kid=kid,
                source_id="wycheproof",
                repo="https://github.com/C2SP/wycheproof",
                commit=wy_commit,
                sfile=rel_p,
                surl=f"https://github.com/C2SP/wycheproof/blob/main/{rel_p}",
                lic="Apache-2.0",
                lic_cls="A_PERMISSIVE_COMMERCIAL",
                attr="C2SP / Google Project Wycheproof (Apache-2.0)",
                title=title,
                ktype="crypto_pitfall_reference",
                domain="crypto",
                subdomain="wycheproof_crypto",
                vclass="crypto_weakness",
                summary=summary,
                cwes=["CWE-327", "CWE-347", "CWE-203"],
                attck=[],
                tags=["wycheproof", "crypto", md.stem.lower(), "ecdsa", "rsa", "padding", "aead"],
                platforms=["crypto", "library"],
                confidence=0.95,
                remediation="Validate cryptographic primitives against Wycheproof edge-case test vectors (DER strictness, constant-time padding, nonce uniqueness).",
            ))
            crosswalk.append(("WYCHEPROOF", md.stem.upper(), "DETECTS_CWE", "CWE", "CWE-327", kid, 0.92))

    # 8. Pinned Kaitai Struct Binary Format Specifications (CC0-1.0 / MIT)
    ks_dir = upstream_dir / "kaitai_formats"
    if ks_dir.is_dir():
        ks_commit = (ref_meta.get("kaitai-io/kaitai_struct_formats") or {}).get("commit", "pinned")
        for ksy in sorted(ks_dir.rglob("*.ksy")):
            raw = ksy.read_text(encoding="utf-8", errors="ignore")
            if len(raw.strip()) < 60:
                _bump("kaitai_formats", "skipped_meta_or_empty")
                continue
            _bump("kaitai_formats", "gross_parsed")
            rel_p = str(ksy.relative_to(ks_dir))
            m_title = re.search(r"title:\s*(.+)", raw)
            m_doc = re.search(r"^doc:\s*\|?\s*\n?((?:[ \t]+.+\n?){1,6})", raw, re.M)
            t_clean = m_title.group(1).strip().strip("\"'") if m_title else ksy.stem.upper()
            doc_txt = re.sub(r"\s+", " ", m_doc.group(1)).strip() if m_doc else ""
            seq_ids = re.findall(r"^\s*-\s*id:\s*([a-zA-Z0-9_]+)", raw, re.M)[:14]
            kid = f"KAITAI-{ksy.parent.name.upper()}-{ksy.stem.upper()}"
            title = f"Kaitai Binary Format Specification: {t_clean} ({ksy.stem})"
            summary = f"Kaitai Struct binary specification for {t_clean} ({rel_p}). {doc_txt[:260]} Key structural fields: {', '.join(seq_ids)}."
            dom = _infer_domain(f"{rel_p} {t_clean}", "binary_re")
            records.append(_make_record(
                kid=kid,
                source_id="kaitai_formats",
                repo="https://github.com/kaitai-io/kaitai_struct_formats",
                commit=ks_commit,
                sfile=rel_p,
                surl=f"https://formats.kaitai.io/{ksy.stem}/",
                lic="CC0-1.0 / MIT",
                lic_cls="A_PERMISSIVE_COMMERCIAL",
                attr="Kaitai Struct Format Gallery Contributors (CC0-1.0 / MIT)",
                title=title,
                ktype="binary_format_spec",
                domain=dom,
                subdomain=f"kaitai_{ksy.parent.name}",
                vclass="artifact_format_specification",
                summary=summary,
                cwes=[],
                attck=[],
                tags=["kaitai", "binary_format", ksy.stem.lower(), ksy.parent.name.lower(), "ctf", "forensics"],
                platforms=["linux", "windows", "embedded", "ctf"],
                confidence=0.95,
                remediation="Use strict bounds-checked binary parsers for untrusted file/network formats.",
                extra_meta={"format_id": ksy.stem, "fields": seq_ids},
            ))

    # 9. Pinned jlevy/the-art-of-command-line (CC-BY-SA-4.0) — section-chunked Linux CLI reference
    acl_p = upstream_dir / "art_of_command_line" / "README.md"
    if acl_p.is_file():
        acl_commit = (ref_meta.get("jlevy/the-art-of-command-line") or {}).get("commit", "pinned")
        raw = acl_p.read_text(encoding="utf-8", errors="ignore")
        sections = re.split(r"\n##\s+", raw)
        for idx, sec in enumerate(sections[1:], start=1):
            lines = sec.splitlines()
            heading = lines[0].strip() if lines else f"Section {idx}"
            body = "\n".join(lines[1:])
            if len(body.strip()) < 120 or heading.lower() in ("meta", "more resources", "disclaimer", "license", "translations"):
                _bump("art_of_command_line", "skipped_meta_or_empty")
                continue
            _bump("art_of_command_line", "gross_parsed")
            slug = re.sub(r"[^a-z0-9]+", "_", heading.lower()).strip("_")[:32]
            kid = f"ART-CMDLINE-{idx:02d}-{slug.upper()}"
            title = f"Linux Command Line Reference — {heading}"
            summary = f"The Art of Command Line ({heading}): {_clean_md_text(body, 440)}"
            records.append(_make_record(
                kid=kid,
                source_id="art_of_command_line",
                repo="https://github.com/jlevy/the-art-of-command-line",
                commit=acl_commit,
                sfile="README.md",
                surl="https://github.com/jlevy/the-art-of-command-line",
                lic="CC-BY-SA-4.0",
                lic_cls="B_SHAREALIKE_ATTRIBUTION",
                attr="Joshua Levy & Contributors — The Art of Command Line (CC-BY-SA-4.0)",
                title=title,
                ktype="cli_reference",
                domain="forensics",
                subdomain="linux_command_line",
                vclass="system_diagnostics_reference",
                summary=summary,
                cwes=[],
                attck=[],
                tags=["linux", "command", "cli", "bash", "debugging", "lsof", "awk", "sed", "strace", slug],
                platforms=["linux", "macos"],
                confidence=0.90,
                remediation="Reference for defensive Linux system/process inspection and log triage.",
            ))

    return records, crosswalk, source_stats


def resolve_dual_kb_stale_references(con: sqlite3.Connection) -> dict[str, Any]:
    """
    Resolve URL-decoded/normalized internal references in `unresolved_refs` into verified
    `kb_relationships` edges WITHOUT fabricating any link, and classify boilerplate placeholders.
    """
    title_or_stem_to_kid: dict[str, str] = {}
    for kid, ntitle, sfile in con.execute("SELECT knowledge_id, normalized_title, source_file FROM kb_records"):
        for val in (ntitle, sfile):
            k = _norm_ref(val)
            if k and len(k) >= 3:
                title_or_stem_to_kid.setdefault(k, kid)

    existing_edges: set[tuple[str, str, str]] = set(
        con.execute("SELECT source_kid, relation, target_kid FROM kb_relationships")
    )

    resolved_ids: list[int] = []
    new_edges: list[tuple[str, str, str, str, float, int, str]] = []
    placeholder_count = 0
    unresolvable_external = 0
    total_scanned = 0

    for uid, skid, _sid, raw_ref, rel in con.execute(
        "SELECT id, source_kid, source_id, raw_ref, intended_relation FROM unresolved_refs"
    ):
        total_scanned += 1
        k = _norm_ref(raw_ref)
        if not k or len(k) < 3 or k in _TEMPLATE_PLACEHOLDERS:
            placeholder_count += 1
            continue
        target_kid = title_or_stem_to_kid.get(k)
        if target_kid and target_kid != skid:
            rel_clean = str(rel or "RELATED_TO")
            if (skid, rel_clean, target_kid) not in existing_edges:
                existing_edges.add((skid, rel_clean, target_kid))
                new_edges.append((
                    skid, rel_clean, target_kid,
                    "phase48_resolved_ref", 0.92, 0,
                    f"URL-decoded/normalized match from raw_ref={str(raw_ref)[:80]}",
                ))
            resolved_ids.append(uid)
        else:
            unresolvable_external += 1

    if new_edges:
        con.executemany(
            """
            INSERT INTO kb_relationships
                (source_kid, relation, target_kid, provenance_class, similarity, conflict_flagged, reason)
            VALUES (?,?,?,?,?,?,?)
            """,
            new_edges,
        )
    if resolved_ids:
        # Remove only genuinely resolved rows from unresolved_refs in safe chunks
        for i in range(0, len(resolved_ids), 500):
            chunk = resolved_ids[i : i + 500]
            qmarks = ",".join("?" for _ in chunk)
            con.execute(f"DELETE FROM unresolved_refs WHERE id IN ({qmarks})", chunk)

    return {
        "scanned": total_scanned,
        "resolved_to_verified_edges": len(resolved_ids),
        "new_relationship_rows_inserted": len(new_edges),
        "template_placeholders_classified": placeholder_count,
        "remaining_unresolvable_external": unresolvable_external,
    }


def ingest_phase48_knowledge(
    *,
    db_path: Path = DUAL_KB_DB,
    upstream_dir: Path = UPSTREAM_P48,
    strix_root: Path = STRIX_HOME,
    create_snapshot: bool = True,
) -> dict[str, Any]:
    """
    Transactional, idempotent Phase 4.8 ingestion with exact + semantic deduplication,
    crosswalk construction, stale-reference resolution, and integrity verification.
    """
    if not db_path.is_file():
        return {"ok": False, "error": "dual_kb_index_missing"}

    snap_info = create_rollback_snapshot(db_path) if create_snapshot else {}
    parsed_records, crosswalk_rows, source_stats = _parse_all_phase48_sources(upstream_dir, strix_root)

    con = sqlite3.connect(str(db_path), timeout=25.0)
    try:
        con.execute("PRAGMA busy_timeout = 25000")
        before_total = con.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
        before_rels = con.execute("SELECT COUNT(*) FROM kb_relationships").fetchone()[0]
        before_unresolved = con.execute("SELECT COUNT(*) FROM unresolved_refs").fetchone()[0]

        con.execute("BEGIN IMMEDIATE")
        _ensure_phase48_tables(con)

        # Load existing hashes and normalized titles for exact + semantic deduplication
        existing_by_kid = dict(con.execute("SELECT knowledge_id, content_hash FROM kb_records").fetchall())
        existing_hashes = set(existing_by_kid.values())
        existing_titles: dict[str, str] = {}
        for kid, nt in con.execute("SELECT knowledge_id, normalized_title FROM kb_records"):
            tk = _norm_title_key(nt)
            if tk:
                existing_titles.setdefault(tk, kid)

        gross_parsed = len(parsed_records)
        exact_dup_skipped = 0
        semantic_dup_skipped = 0
        unchanged_idempotent = 0
        net_added_or_updated = 0
        added_by_source: dict[str, int] = {}

        for r in parsed_records:
            kid = r["knowledge_id"]
            chash = r["content_hash"]
            tkey = _norm_title_key(r["normalized_title"])

            if kid in existing_by_kid and existing_by_kid[kid] == chash:
                unchanged_idempotent += 1
                continue
            if kid not in existing_by_kid and chash in existing_hashes:
                exact_dup_skipped += 1
                continue
            if kid not in existing_by_kid and tkey and tkey in existing_titles:
                semantic_dup_skipped += 1
                continue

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
                    r["source_url"], r["source_license"], r["license_classification"], 1,
                    r["attribution"], r["original_title"], r["normalized_title"], r["knowledge_type"],
                    r["security_domain"], r["security_subdomain"], r["vulnerability_class"], r["safety_classification"],
                    r["freshness"], r["confidence"], r["validation_status"], chash, r["imported_at"],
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
            existing_by_kid[kid] = chash
            existing_hashes.add(chash)
            if tkey:
                existing_titles[tkey] = kid
            net_added_or_updated += 1
            added_by_source[r["source_id"]] = added_by_source.get(r["source_id"], 0) + 1

        # Insert cross-framework crosswalk rows idempotently
        if crosswalk_rows:
            con.executemany(
                """
                INSERT OR IGNORE INTO kb_crosswalk
                    (src_framework, src_id, relation, dst_framework, dst_id, source_kid, confidence)
                VALUES (?,?,?,?,?,?,?)
                """,
                crosswalk_rows,
            )

        # Resolve stale internal references safely
        ref_res = resolve_dual_kb_stale_references(con)

        now_iso = _utc_now()
        crosswalk_total = con.execute("SELECT COUNT(*) FROM kb_crosswalk").fetchone()[0]
        after_total = con.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
        after_rels = con.execute("SELECT COUNT(*) FROM kb_relationships").fetchone()[0]
        after_unresolved = con.execute("SELECT COUNT(*) FROM unresolved_refs").fetchone()[0]
        comm_rows = con.execute("SELECT COUNT(*) FROM kb_records WHERE redistributable=1").fetchone()[0]
        conflict_rows = con.execute("SELECT COUNT(*) FROM kb_relationships WHERE conflict_flagged=1").fetchone()[0]

        audit_entries = [
            ("phase48_ingestion_summary", "ingestion", net_added_or_updated, json.dumps({
                "gross_parsed": gross_parsed,
                "exact_sha256_duplicates_excluded": exact_dup_skipped,
                "semantic_title_duplicates_excluded": semantic_dup_skipped,
                "unchanged_idempotent": unchanged_idempotent,
                "net_added_or_updated": net_added_or_updated,
                "added_by_source": added_by_source,
                "source_stats": source_stats,
                "rollback_snapshot": snap_info,
            }), now_iso),
            ("phase48_crosswalk", "crosswalk", crosswalk_total, json.dumps({"total_links": crosswalk_total}), now_iso),
            ("phase48_stale_refs_resolved", "graph_hygiene", ref_res["resolved_to_verified_edges"], json.dumps(ref_res), now_iso),
            ("phase48_conflict_pairs_audited", "contradictions", conflict_rows, json.dumps({"conflict_flagged_edges": conflict_rows}), now_iso),
        ]
        con.executemany(
            "INSERT OR REPLACE INTO kb_quality_audit (audit_key, category, count, details_json, audited_at) VALUES (?,?,?,?,?)",
            audit_entries,
        )

        # Synchronize import_meta manifest
        mrow = con.execute("SELECT v FROM import_meta WHERE k='manifest'").fetchone()
        mdata = json.loads(mrow[0]) if (mrow and mrow[0]) else {}
        mdata["total_indexed_records"] = int(after_total)
        mdata["total_relationships"] = int(after_rels)
        mdata["unresolved_reference_count"] = int(after_unresolved)
        mdata["commercial_safe_records"] = int(comm_rows)
        mdata["crosswalk_links"] = int(crosswalk_total)
        mdata["phase48_upgraded_at_utc"] = now_iso
        con.execute("INSERT OR REPLACE INTO import_meta (k, v) VALUES ('manifest', ?)", (json.dumps(mdata),))

        con.commit()
        integ = con.execute("PRAGMA integrity_check").fetchone()[0]
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

    # Clear DualKnowledgeBrain search cache if loaded
    try:
        from nexus.dual_knowledge_brain import _clear_search_cache
        _clear_search_cache()
    except Exception:
        pass

    return {
        "ok": integ == "ok",
        "integrity": integ,
        "before_records": before_total,
        "after_records": after_total,
        "net_record_delta": after_total - before_total,
        "gross_parsed": gross_parsed,
        "exact_sha256_duplicates_excluded": exact_dup_skipped,
        "semantic_title_duplicates_excluded": semantic_dup_skipped,
        "unchanged_idempotent": unchanged_idempotent,
        "net_added_or_updated": net_added_or_updated,
        "added_by_source": added_by_source,
        "commercial_safe_records": comm_rows,
        "crosswalk_links": crosswalk_total,
        "before_relationships": before_rels,
        "after_relationships": after_rels,
        "before_unresolved_refs": before_unresolved,
        "after_unresolved_refs": after_unresolved,
        "stale_ref_resolution": ref_res,
        "rollback_snapshot": snap_info,
    }


def query_crosswalk(
    *,
    identifier: str,
    db_path: Path = DUAL_KB_DB,
    limit: int = 20,
) -> dict[str, Any]:
    """Query cross-framework relationships (CVE/KEV <-> CWE <-> D3FEND <-> ATT&CK <-> OWASP <-> NIST)."""
    ident = str(identifier or "").strip().upper()
    if not ident or not db_path.is_file():
        return {"identifier": ident, "count": 0, "links": []}
    con = sqlite3.connect(str(db_path), timeout=10.0)
    try:
        rows = con.execute(
            """
            SELECT src_framework, src_id, relation, dst_framework, dst_id, source_kid, confidence
            FROM kb_crosswalk
            WHERE UPPER(src_id) = ? OR UPPER(dst_id) = ?
            ORDER BY confidence DESC
            LIMIT ?
            """,
            (ident, ident, max(1, min(100, int(limit)))),
        ).fetchall()
    except sqlite3.OperationalError:
        rows = []
    finally:
        con.close()
    links = [
        {
            "src_framework": r[0], "src_id": r[1], "relation": r[2],
            "dst_framework": r[3], "dst_id": r[4], "source_kid": r[5], "confidence": r[6],
        }
        for r in rows
    ]
    return {"identifier": ident, "count": len(links), "links": links}


def backfill_redstack_strix_mappings(
    *,
    db_path: Path = DUAL_KB_DB,
) -> dict[str, Any]:
    """
    Transactionally map all RedStack Vault records (`33,710`) to STRIX's canonical
    180 methodologies and 16 specialist leads without fabricating narrow vuln classes.
    Explicitly distinguishes `exact_vuln_class` vs `domain_fallback` mapping tiers.
    """
    from nexus.dual_knowledge_brain import (
        DOMAIN_DEFAULT_CANONICAL_METHODOLOGIES,
        SPECIALIST_KNOWLEDGE_AFFINITY,
        _clear_search_cache,
        resolve_canonical_methodologies,
    )

    domain_to_specs: dict[str, list[str]] = {}
    for sid, cfg in SPECIALIST_KNOWLEDGE_AFFINITY.items():
        for dom in (cfg.get("domains") or []):
            domain_to_specs.setdefault(dom, []).append(sid)

    con = sqlite3.connect(str(db_path), timeout=25.0)
    try:
        con.execute("PRAGMA busy_timeout = 25000")
        con.execute("BEGIN IMMEDIATE")
        _ensure_phase48_tables(con)

        rows = con.execute(
            "SELECT knowledge_id, security_domain, record_json FROM kb_records WHERE source_id='redstack_vault'"
        ).fetchall()

        total = 0
        exact_meth = 0
        fallback_meth = 0
        updated_rows = 0
        updates: list[tuple[str, str]] = []

        for kid, dom, rj in rows:
            total += 1
            rec = json.loads(rj)
            raw_m = list(rec.get("testing_methodology") or [])
            res = resolve_canonical_methodologies(raw_m, source_context="redstack_vault", security_domain=dom)
            cm = res["canonical_methodology_ids"]
            specs = sorted(domain_to_specs.get(str(dom or "").lower(), ["AG-15"]))

            changed = False
            if raw_m and not res["used_domain_fallback"]:
                exact_meth += 1
                if rec.get("methodology_mapping_tier") != "exact_vuln_class":
                    rec["methodology_mapping_tier"] = "exact_vuln_class"
                    changed = True
                if rec.get("canonical_methodologies") != cm:
                    rec["canonical_methodologies"] = cm
                    changed = True
            else:
                fallback_meth += 1
                fb_ids = list(cm or DOMAIN_DEFAULT_CANONICAL_METHODOLOGIES.get(str(dom or "").lower(), ["evidence_collection"]))
                if rec.get("testing_methodology") != fb_ids:
                    rec["testing_methodology"] = fb_ids
                    changed = True
                if rec.get("canonical_methodologies") != fb_ids:
                    rec["canonical_methodologies"] = fb_ids
                    changed = True
                if rec.get("methodology_mapping_tier") != "domain_fallback":
                    rec["methodology_mapping_tier"] = "domain_fallback"
                    changed = True

            if rec.get("mapped_specialists") != specs:
                rec["mapped_specialists"] = specs
                changed = True

            if changed:
                updates.append((json.dumps(rec), kid))
                updated_rows += 1

        if updates:
            con.executemany("UPDATE kb_records SET record_json=? WHERE knowledge_id=?", updates)

        now_iso = _utc_now()
        summary = {
            "total_redstack_records": total,
            "specialist_mapped_count": total,
            "methodology_exact_vuln_class": exact_meth,
            "methodology_domain_fallback": fallback_meth,
            "methodology_total_mapped": exact_meth + fallback_meth,
            "rows_updated": updated_rows,
        }
        con.execute(
            "INSERT OR REPLACE INTO kb_quality_audit (audit_key, category, count, details_json, audited_at) VALUES (?,?,?,?,?)",
            ("phase48_redstack_strix_mapping", "mapping_coverage", total, json.dumps(summary), now_iso),
        )
        con.commit()
        integ = con.execute("PRAGMA integrity_check").fetchone()[0]
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

    _clear_search_cache()
    return {"ok": integ == "ok", "integrity": integ, **summary}
