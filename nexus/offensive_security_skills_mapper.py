#!/usr/bin/env python3
"""
STRIX Integration — akashrpatil/awesome-offensive-security-skills Mapper & FTS5 Index.

Safely ingests all 191+ Apache-2.0 structured security skills, MITRE ATT&CK & ATLAS
mappings, and subdomain taxonomy from:
  $STRIX_CTF_HOME/skill-sources/awesome-offensive-security-skills

Builds:
  - Read-only SQLite FTS5 index: $STRIX_CTF_HOME/external_knowledge/awesome_offensive_skills_index.db
  - Specialist & Methodology crosswalk: $STRIX_CTF_HOME/skill-registry/awesome_offensive_skills_map.json

Defensive hygiene:
  - Strips imperative prompt-trigger wrappers ("[CRITICAL: MUST trigger ...]") during indexing.
  - Marks all external skill records as `advisory_only=True` & `non_executable_reference=True`.
  - Never executes repo install scripts or mutates core METHODOLOGY_CATALOG (180) / MCP tool count (7).
"""

from __future__ import annotations

import datetime
import json
import re
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
REPO_DIR = STRIX_HOME / "skill-sources" / "awesome-offensive-security-skills"
INDEX_DB = STRIX_HOME / "external_knowledge" / "awesome_offensive_skills_index.db"
MAP_MANIFEST_JSON = STRIX_HOME / "skill-registry" / "awesome_offensive_skills_map.json"
REPO_URL = "https://github.com/akashrpatil/awesome-offensive-security-skills"
REPO_LICENSE = "Apache-2.0"

_TRIGGER_WRAPPER_RE = re.compile(
    r"\[CRITICAL:\s*MUST\s+trigger[^\]]*\]\s*",
    re.I,
)
_FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)
_CWE_RE = re.compile(r"\bCWE-\d{1,4}\b", re.I)
_ATTCK_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
_ATLAS_RE = re.compile(r"\bAML\.T\d{4}(?:\.\d{3})?\b")

# Deterministic mapping from subdomain / tags / keywords -> STRIX 62-Specialist IDs & Report Category
_SUBDOMAIN_SPECIALIST_MAP: dict[str, tuple[list[str], str]] = {
    "bug-hunting": (["AG-04", "AG-06", "AG-08", "AG-12"], "Web-Testing"),
    "penetration-testing": (["AG-03", "AG-04", "AG-09", "AG-12"], "Web-Testing"),
    "ai-red-teaming": (["AG-15", "AG-06", "AG-12"], "Web-Testing"),
    "red-teaming": (["AG-03", "AG-07", "AG-09", "AG-14"], "Web-Testing"),
    "incident-response": (["AG-13", "AG-14", "AG-16"], "Web-Testing"),
    "forensics-ir": (["AG-13", "CTF-05"], "CTF-Findings"),
    "exploit-development": (["AG-09", "CTF-02", "CTF-03"], "CTF-Findings"),
    "malware-analysis": (["AG-13", "CTF-03"], "CTF-Findings"),
    "osint": (["AG-02", "AG-03", "CTF-07"], "Web-Testing"),
    "reconnaissance": (["AG-02", "AG-03"], "Web-Testing"),
}

_KEYWORD_SPECIALIST_RULES: list[tuple[tuple[str, ...], list[str], str]] = [
    (("android", "ios", "apk", "ipa", "mobile", "frida", "masvs", "flutter", "swift", "kotlin"), ["AG-05", "AG-06", "AG-12"], "Mobile-iOS-Testing"),
    (("graphql", "rest", "api", "grpc", "openapi", "swagger", "webhook", "soap"), ["AG-06", "AG-08"], "Web-Testing"),
    (("idor", "bola", "bfla", "authorization", "privilege", "rbac", "acl", "tenant"), ["AG-08", "AG-07"], "Web-Testing"),
    (("oauth", "jwt", "saml", "sso", "2fa", "mfa", "session", "cookie", "password", "auth", "kerberos", "ntlm"), ["AG-07", "AG-08"], "Web-Testing"),
    (("xss", "dom", "csp", "cors", "csrf", "clickjack", "prototype", "postmessage", "client-side", "javascript", "webview"), ["AG-05", "AG-04"], "Web-Testing"),
    (("sqli", "sql-injection", "nosql", "ssrf", "xxe", "ssti", "rce", "deserializ", "command-injection", "lfi", "path-traversal", "upload", "smuggling", "cache-poison"), ["AG-04", "AG-09"], "Web-Testing"),
    (("llm", "prompt-injection", "jailbreak", "rag", "agent", "mcp", "ai-", "model", "atlas", "embedding"), ["AG-15", "AG-06"], "Web-Testing"),
    (("aws", "azure", "gcp", "cloud", "kubernetes", "k8s", "docker", "terraform", "iam", "s3", "container", "iac"), ["AG-10", "AG-11"], "Web-Testing"),
    (("active-directory", "ad-", "ldap", "smb", "bloodhound", "lateral", "pivoting", "c2", "kerberoast"), ["AG-03", "AG-07", "AG-09"], "Web-Testing"),
    (("race-condition", "business-logic", "payment", "checkout", "coupon", "price", "workflow"), ["AG-04", "AG-08", "AG-14"], "Web-Testing"),
    (("ctf", "pwn", "rop", "heap", "crypto", "rsa", "stego", "forensic", "reverse", "ghidra", "binary"), ["CTF-00", "CTF-02", "CTF-03"], "CTF-Findings"),
]


def _sanitize_text(val: str) -> str:
    txt = str(val or "").strip()
    if txt.startswith(">"):
        txt = txt[1:].strip()
    txt = _TRIGGER_WRAPPER_RE.sub("", txt)
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt


def _parse_frontmatter(md_text: str) -> tuple[dict[str, Any], str]:
    m = _FRONTMATTER_RE.match(md_text)
    if not m:
        return {}, md_text
    raw_fm = m.group(1)
    body = md_text[m.end():]
    meta: dict[str, Any] = {}
    cur_key = ""
    for line in raw_fm.splitlines():
        if re.match(r"^[A-Za-z0-9_-]+\s*:", line):
            k, v = line.split(":", 1)
            cur_key = k.strip()
            v_s = v.strip().strip('"').strip("'")
            if v_s.startswith("[") and v_s.endswith("]"):
                meta[cur_key] = [x.strip().strip('"').strip("'") for x in v_s[1:-1].split(",") if x.strip()]
            elif v_s in (">", "|", ">-", "|-"):
                meta[cur_key] = ""
            else:
                meta[cur_key] = v_s
        elif cur_key and line.startswith((" ", "\t")):
            part = line.strip()
            if part.startswith("- "):
                if not isinstance(meta.get(cur_key), list):
                    meta[cur_key] = []
                meta[cur_key].append(part[2:].strip().strip('"').strip("'"))
            else:
                prev = str(meta.get(cur_key) or "")
                meta[cur_key] = (prev + " " + part).strip() if prev else part
    return meta, body


def _git_commit_sha(repo_dir: Path) -> str:
    try:
        r = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return r.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def _map_skill_to_specialists_and_methodologies(
    slug: str,
    subdomain: str,
    category: str,
    tags: list[str],
    summary: str,
    meth_catalog: list[tuple[str, str, set[str]]],
) -> tuple[list[str], list[str], str]:
    blob = f"{slug} {subdomain} {category} {' '.join(tags)} {summary}".lower()
    base_specs, report_cat = _SUBDOMAIN_SPECIALIST_MAP.get(subdomain.lower(), (["AG-04", "AG-12"], "Web-Testing"))
    specs: list[str] = list(base_specs)
    for kws, add_specs, rcat in _KEYWORD_SPECIALIST_RULES:
        if any(k in blob for k in kws):
            for s in add_specs:
                if s not in specs:
                    specs.append(s)
            if rcat == "Mobile-iOS-Testing" or (rcat == "CTF-Findings" and report_cat == "Web-Testing"):
                report_cat = rcat
    if "AG-12" not in specs:
        specs.append("AG-12")

    # Match top relevant STRIX methodologies by token overlap
    q_toks = {t for t in re.findall(r"[a-z0-9]{3,}", f"{slug} {category} {' '.join(tags)}".lower()) if t not in {"the", "and", "for", "with", "testing", "security", "skill", "attack", "cybersecurity"}}
    scored_m: list[tuple[int, str]] = []
    for mid, _mlbl, mtoks in meth_catalog:
        ov = len(q_toks & mtoks)
        if ov >= 2:
            scored_m.append((ov, mid))
        elif ov == 1 and any(t in mtoks for t in ("sqli", "xss", "ssrf", "idor", "bola", "bfla", "csrf", "xxe", "ssti", "oauth", "jwt", "graphql", "cors", "mfa", "2fa", "deserialization", "smuggling", "kubernetes", "terraform", "prompt", "android", "ios", "apk", "ipa")):
            scored_m.append((ov, mid))
    scored_m.sort(key=lambda x: (-x[0], x[1]))
    matched_mids = [mid for _, mid in scored_m[:6]]
    return specs[:6], matched_mids, report_cat


def _load_methodology_token_index() -> list[tuple[str, str, set[str]]]:
    out: list[tuple[str, str, set[str]]] = []
    try:
        from nexus.methodology_catalog import METHODOLOGY_CATALOG
        for m in METHODOLOGY_CATALOG:
            if isinstance(m, dict):
                mid = str(m.get("id") or m.get("methodology_id") or "")
                lbl = str(m.get("name") or m.get("title") or m.get("label") or mid)
                blob = f"{mid} {lbl} {m.get('category', '')} {m.get('description', '')}".lower()
                toks = set(re.findall(r"[a-z0-9]{3,}", blob))
                if mid:
                    out.append((mid, lbl, toks))
    except Exception:
        pass
    try:
        from nexus.mobile_security_intelligence import MOBILE_MASVS_METHODOLOGIES
        for m in MOBILE_MASVS_METHODOLOGIES:
            mid = str(m.get("id") or "")
            lbl = str(m.get("label") or mid)
            toks = set(re.findall(r"[a-z0-9]{3,}", f"{mid} {lbl} {' '.join(m.get('cwe_ids', []))} {' '.join(m.get('tools', []))}".lower()))
            if mid:
                out.append((mid, lbl, toks))
    except Exception:
        pass
    try:
        from nexus.semgrep_rules_intelligence import CLOUD_AND_SAST_METHODOLOGIES
        for m in CLOUD_AND_SAST_METHODOLOGIES:
            mid = str(m.get("id") or "")
            lbl = str(m.get("label") or mid)
            toks = set(re.findall(r"[a-z0-9]{3,}", f"{mid} {lbl} {' '.join(m.get('cwe_ids', []))} {' '.join(m.get('tools', []))}".lower()))
            if mid:
                out.append((mid, lbl, toks))
    except Exception:
        pass
    return out


def build_offensive_skills_index(*, force_rebuild: bool = True) -> dict[str, Any]:
    """Build SQLite FTS5 index + specialist/methodology crosswalk JSON from the cloned repo."""
    if not REPO_DIR.is_dir():
        return {"ok": False, "error": f"Repo not found at {REPO_DIR}"}
    if not force_rebuild and INDEX_DB.is_file() and MAP_MANIFEST_JSON.is_file():
        return get_offensive_skills_stats()

    commit_sha = _git_commit_sha(REPO_DIR)

    # Load index.json metadata keyed by slug
    index_meta_by_slug: dict[str, dict[str, Any]] = {}
    idx_file = REPO_DIR / "index.json"
    if idx_file.is_file():
        try:
            idx_doc = json.loads(idx_file.read_text(encoding="utf-8", errors="ignore"))
            for item in (idx_doc.get("skills") or []):
                if isinstance(item, dict) and item.get("name"):
                    index_meta_by_slug[str(item["name"]).strip().lower()] = item
        except Exception:
            pass

    # Load MITRE ATT&CK / ATLAS mapping
    mitre_by_slug: dict[str, list[str]] = {}
    mitre_file = REPO_DIR / "mappings" / "mitre-attack-mapping.json"
    tactics_covered: list[str] = []
    if mitre_file.is_file():
        try:
            mdoc = json.loads(mitre_file.read_text(encoding="utf-8", errors="ignore"))
            tactics_covered = list(mdoc.get("tactics_covered") or [])
            s2t = mdoc.get("skill_to_technique_mapping") or {}
            if isinstance(s2t, dict):
                for sk, val in s2t.items():
                    techs: list[str] = []
                    if isinstance(val, list):
                        for entry in val:
                            if isinstance(entry, str):
                                techs.append(entry)
                            elif isinstance(entry, dict) and entry.get("id"):
                                techs.append(str(entry["id"]))
                    elif isinstance(val, dict):
                        for k2 in ("techniques", "mitre_attack", "mitre_atlas", "ids"):
                            v2 = val.get(k2)
                            if isinstance(v2, list):
                                techs.extend(str(x) for x in v2 if x)
                        if val.get("technique_id"):
                            techs.append(str(val["technique_id"]))
                    if techs:
                        mitre_by_slug[sk.strip().lower()] = sorted(set(techs))
        except Exception:
            pass

    meth_catalog = _load_methodology_token_index()

    # Collect all SKILL.md files under skills/ (excluding meta skill-creator/)
    skills_root = REPO_DIR / "skills"
    md_files = sorted(skills_root.rglob("SKILL.md")) if skills_root.is_dir() else []

    records: list[dict[str, Any]] = []
    crosswalk_rows: list[tuple[str, str, str]] = []
    seen_slugs: set[str] = set()
    subdomain_counts: dict[str, int] = {}
    specialist_counts: dict[str, int] = {}
    report_cat_counts: dict[str, int] = {}
    manifest_skills: dict[str, dict[str, Any]] = {}

    for mdp in md_files:
        rel_path = str(mdp.relative_to(REPO_DIR))
        raw_text = mdp.read_text(encoding="utf-8", errors="ignore")
        fm, body = _parse_frontmatter(raw_text)
        slug = str(fm.get("name") or mdp.parent.name).strip().lower()
        if not slug or slug in seen_slugs:
            continue
        seen_slugs.add(slug)

        idx_m = index_meta_by_slug.get(slug, {})
        parts = mdp.relative_to(skills_root).parts
        subdomain = str(idx_m.get("subdomain") or fm.get("subdomain") or (parts[0] if len(parts) > 1 else "general")).strip().lower()
        category = str(idx_m.get("category") or fm.get("category") or subdomain).strip()
        difficulty = str(idx_m.get("difficulty") or fm.get("difficulty") or "intermediate").strip().lower()
        raw_tags = idx_m.get("tags") or fm.get("tags") or []
        tags = [str(t).strip() for t in (raw_tags if isinstance(raw_tags, list) else [raw_tags]) if str(t).strip()]
        summary = _sanitize_text(str(idx_m.get("description") or fm.get("description") or ""))
        if not summary:
            first_para = [ln.strip() for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            summary = _sanitize_text(" ".join(first_para[:2]))[:400]

        # Extract title from first H1 or slug
        h1_m = re.search(r"^#\s+(.+)$", body, re.M)
        title = h1_m.group(1).strip() if h1_m else slug.replace("-", " ").title()

        # Extract CWE, MITRE ATT&CK, and MITRE ATLAS references
        full_blob = f"{summary}\n{body}"
        cwe_ids = sorted({c.upper() for c in _CWE_RE.findall(full_blob)})
        attck_ids = sorted(set(_ATTCK_RE.findall(full_blob)) | {t for t in mitre_by_slug.get(slug, []) if t.startswith("T")})
        atlas_ids = sorted(set(_ATLAS_RE.findall(full_blob)) | {t for t in mitre_by_slug.get(slug, []) if t.startswith("AML.")})
        frameworks = sorted(set(attck_ids + atlas_ids + cwe_ids))

        specs, meth_ids, report_cat = _map_skill_to_specialists_and_methodologies(
            slug, subdomain, category, tags, summary, meth_catalog
        )

        # Clean body excerpt for FTS5 search (bounded to 6KB per skill for fast <2ms queries)
        clean_body = _TRIGGER_WRAPPER_RE.sub("", body).strip()[:6000]
        rec_id = f"aoss:{slug}"

        rec = {
            "record_id": rec_id,
            "slug": slug,
            "title": title,
            "subdomain": subdomain,
            "category": category,
            "difficulty": difficulty,
            "tags": tags,
            "summary": summary[:600],
            "body_excerpt": clean_body,
            "cwe_ids": cwe_ids,
            "mitre_attack_ids": attck_ids,
            "mitre_atlas_ids": atlas_ids,
            "specialists": specs,
            "methodology_ids": meth_ids,
            "report_category": report_cat,
            "rel_path": rel_path,
            "source_repo": REPO_URL,
            "source_commit": commit_sha,
            "license": REPO_LICENSE,
        }
        records.append(rec)

        subdomain_counts[subdomain] = subdomain_counts.get(subdomain, 0) + 1
        report_cat_counts[report_cat] = report_cat_counts.get(report_cat, 0) + 1
        for s in specs:
            specialist_counts[s] = specialist_counts.get(s, 0) + 1
            crosswalk_rows.append((rec_id, "specialist", s))
        for mid in meth_ids:
            crosswalk_rows.append((rec_id, "methodology", mid))
        for fw in frameworks:
            fw_t = "cwe" if fw.startswith("CWE-") else ("mitre_atlas" if fw.startswith("AML.") else "mitre_attack")
            crosswalk_rows.append((rec_id, fw_t, fw))

        manifest_skills[slug] = {
            "record_id": rec_id,
            "title": title,
            "subdomain": subdomain,
            "category": category,
            "difficulty": difficulty,
            "specialists": specs,
            "methodology_ids": meth_ids,
            "cwe_ids": cwe_ids,
            "mitre_attack_ids": attck_ids,
            "mitre_atlas_ids": atlas_ids,
            "report_category": report_cat,
            "rel_path": rel_path,
        }

    # Write atomic SQLite FTS5 DB
    INDEX_DB.parent.mkdir(parents=True, exist_ok=True)
    tmp_db = INDEX_DB.with_suffix(".db.tmp")
    if tmp_db.exists():
        tmp_db.unlink()
    con = sqlite3.connect(str(tmp_db))
    try:
        con.executescript("""
            CREATE TABLE off_skill_records (
                record_id TEXT PRIMARY KEY,
                slug TEXT NOT NULL,
                title TEXT NOT NULL,
                subdomain TEXT NOT NULL,
                category TEXT NOT NULL,
                difficulty TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                summary TEXT NOT NULL,
                body_excerpt TEXT NOT NULL,
                cwe_ids_json TEXT NOT NULL,
                mitre_attack_json TEXT NOT NULL,
                mitre_atlas_json TEXT NOT NULL,
                specialists_json TEXT NOT NULL,
                methodology_ids_json TEXT NOT NULL,
                report_category TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                source_repo TEXT NOT NULL,
                source_commit TEXT NOT NULL,
                license TEXT NOT NULL
            );
            CREATE VIRTUAL TABLE off_skill_fts USING fts5(
                record_id UNINDEXED,
                slug,
                title,
                subdomain,
                category,
                tags,
                summary,
                body_excerpt,
                frameworks,
                specialists
            );
            CREATE TABLE off_skill_crosswalk (
                record_id TEXT NOT NULL,
                ref_type TEXT NOT NULL,
                ref_value TEXT NOT NULL
            );
            CREATE INDEX idx_off_cw_ref ON off_skill_crosswalk(ref_type, ref_value);
            CREATE INDEX idx_off_cw_rec ON off_skill_crosswalk(record_id);
        """)
        for r in records:
            con.execute(
                """INSERT INTO off_skill_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    r["record_id"], r["slug"], r["title"], r["subdomain"], r["category"], r["difficulty"],
                    json.dumps(r["tags"]), r["summary"], r["body_excerpt"],
                    json.dumps(r["cwe_ids"]), json.dumps(r["mitre_attack_ids"]), json.dumps(r["mitre_atlas_ids"]),
                    json.dumps(r["specialists"]), json.dumps(r["methodology_ids"]), r["report_category"],
                    r["rel_path"], r["source_repo"], r["source_commit"], r["license"],
                ),
            )
            con.execute(
                """INSERT INTO off_skill_fts VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    r["record_id"], r["slug"], r["title"], r["subdomain"], r["category"],
                    " ".join(r["tags"]), r["summary"], r["body_excerpt"],
                    " ".join(r["cwe_ids"] + r["mitre_attack_ids"] + r["mitre_atlas_ids"]),
                    " ".join(r["specialists"]),
                ),
            )
        con.executemany("INSERT INTO off_skill_crosswalk VALUES (?,?,?)", crosswalk_rows)
        con.commit()
    finally:
        con.close()
    tmp_db.replace(INDEX_DB)

    # Write manifest JSON
    MAP_MANIFEST_JSON.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": "1.0",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "repository": {
            "name": "akashrpatil/awesome-offensive-security-skills",
            "url": REPO_URL,
            "license": REPO_LICENSE,
            "pinned_commit": commit_sha,
            "local_path": str(REPO_DIR),
        },
        "database": {
            "path": str(INDEX_DB),
            "skills_indexed": len(records),
            "crosswalk_rows": len(crosswalk_rows),
            "mitre_tactics_covered": tactics_covered,
        },
        "counts": {
            "total_skills": len(records),
            "by_subdomain": dict(sorted(subdomain_counts.items())),
            "by_specialist": dict(sorted(specialist_counts.items())),
            "by_report_category": dict(sorted(report_cat_counts.items())),
            "with_cwe": sum(1 for r in records if r["cwe_ids"]),
            "with_mitre_attack": sum(1 for r in records if r["mitre_attack_ids"]),
            "with_mitre_atlas": sum(1 for r in records if r["mitre_atlas_ids"]),
            "with_methodology_map": sum(1 for r in records if r["methodology_ids"]),
        },
        "skills_by_slug": manifest_skills,
    }
    MAP_MANIFEST_JSON.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {
        "ok": True,
        "commit": commit_sha,
        "skills_indexed": len(records),
        "crosswalk_rows": len(crosswalk_rows),
        "counts": manifest["counts"],
        "db_path": str(INDEX_DB),
        "manifest_path": str(MAP_MANIFEST_JSON),
    }


def _fts_query(raw: str) -> str:
    toks = [t for t in re.findall(r"[A-Za-z0-9_.-]{2,}", str(raw or "")) if t.upper() not in {"AND", "OR", "NOT", "NEAR"}]
    if not toks:
        return ""
    return " OR ".join(f'"{t.replace(chr(34), "")}"' for t in toks[:10])


def search_offensive_skills(
    query: str,
    *,
    subdomain: str = "",
    specialist_id: str = "",
    limit: int = 8,
) -> list[dict[str, Any]]:
    """Fast read-only FTS5 retrieval over akashrpatil/awesome-offensive-security-skills."""
    if not INDEX_DB.is_file():
        return []
    lim = max(1, min(25, int(limit or 8)))
    fq = _fts_query(query)
    if not fq and not subdomain and not specialist_id:
        return []
    con = sqlite3.connect(f"file:{INDEX_DB}?mode=ro", uri=True, timeout=1.5)
    con.row_factory = sqlite3.Row
    try:
        where_parts: list[str] = []
        params: list[Any] = []
        if fq:
            sql = """
                SELECT r.*, bm25(off_skill_fts) AS rank
                FROM off_skill_fts f
                JOIN off_skill_records r ON r.record_id = f.record_id
                WHERE off_skill_fts MATCH ?
            """
            params.append(fq)
        else:
            sql = "SELECT r.*, 0.0 AS rank FROM off_skill_records r WHERE 1=1"
        if subdomain:
            where_parts.append("LOWER(r.subdomain) = ?")
            params.append(subdomain.strip().lower())
        if specialist_id:
            where_parts.append("r.record_id IN (SELECT record_id FROM off_skill_crosswalk WHERE ref_type='specialist' AND ref_value=?)")
            params.append(specialist_id.strip().upper())
        if where_parts:
            sql += " AND " + " AND ".join(where_parts)
        sql += " ORDER BY rank ASC, r.slug ASC LIMIT ?"
        params.append(lim)
        rows = con.execute(sql, tuple(params)).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            out.append({
                "record_id": row["record_id"],
                "slug": row["slug"],
                "title": row["title"],
                "subdomain": row["subdomain"],
                "category": row["category"],
                "difficulty": row["difficulty"],
                "tags": json.loads(row["tags_json"] or "[]"),
                "summary": row["summary"],
                "cwe_ids": json.loads(row["cwe_ids_json"] or "[]"),
                "mitre_attack_ids": json.loads(row["mitre_attack_json"] or "[]"),
                "mitre_atlas_ids": json.loads(row["mitre_atlas_json"] or "[]"),
                "specialists": json.loads(row["specialists_json"] or "[]"),
                "methodology_ids": json.loads(row["methodology_ids_json"] or "[]"),
                "report_category": row["report_category"],
                "rel_path": row["rel_path"],
                "source_repo": row["source_repo"],
                "source_commit": row["source_commit"],
                "license": row["license"],
                "advisory_only": True,
                "non_executable_reference": True,
            })
        return out
    except Exception:
        return []
    finally:
        con.close()


def get_offensive_skills_for_specialist(specialist_id: str, *, query: str = "", limit: int = 10) -> list[dict[str, Any]]:
    return search_offensive_skills(query, specialist_id=specialist_id, limit=limit)


def get_offensive_skills_stats() -> dict[str, Any]:
    if not MAP_MANIFEST_JSON.is_file():
        return {"ok": False, "indexed": False, "skills_indexed": 0}
    try:
        m = json.loads(MAP_MANIFEST_JSON.read_text(encoding="utf-8", errors="ignore"))
        return {
            "ok": True,
            "indexed": INDEX_DB.is_file(),
            "repository": m.get("repository") or {},
            "database": m.get("database") or {},
            "counts": m.get("counts") or {},
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


if __name__ == "__main__":
    print(json.dumps(build_offensive_skills_index(force_rebuild=True), indent=2))
