#!/usr/bin/env python3
"""
STRIX Phase 5.0 (Section 4) — Knowledge-Base Quality Auditor &
Objective-Scoped Precision Retriever.

Audits all existing KB collections (dual_kb_index.db, strix_kb.db,
anthropic_and_burpai_index.db, cve_cache.db) read-only without mutating
existing databases, and provides ObjectiveScopedKBRetriever:
  - Retrieves ONLY knowledge relevant to the authorized assessment objective.
  - Deduplicates by content_hash and normalized_title.
  - Suppresses unverified/legacy/conflicted noise unless explicitly requested.
  - Enforces strict character/token prompt budgets (NEVER dumps full KB).
  - Preserves complete source attribution on every retrieved snippet.
  - Includes a controlled labeled retrieval evaluation suite (Before vs After).
"""

from __future__ import annotations

import datetime
import re
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any

STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))
DUAL_KB_DB = STRIX_ROOT / "external_knowledge" / "dual_kb_index.db"
STRIX_KB_DB = STRIX_ROOT / "knowledge-base" / "strix_kb.db"
ANTH_KB_DB = STRIX_ROOT / "external_knowledge" / "anthropic_and_burpai_index.db"
CVE_CACHE_DB = STRIX_ROOT / "knowledge" / "cve_cache.db"

OVERLAPPING_SOURCE_PAIRS = [
    ("kaitai_formats", "kaitai_formats_p49"),
    ("wycheproof", "wycheproof_p49"),
]

DOMAIN_KEYWORDS: dict[str, set[str]] = {
    "api": {"api", "rest", "graphql", "bola", "bfla", "idor", "jwt", "oauth", "oidc", "openapi", "swagger", "webhook"},
    "web": {"xss", "csrf", "sqli", "sql", "ssrf", "xxe", "ssti", "cors", "cookie", "session", "upload", "traversal", "lfi", "smuggling", "cache"},
    "cloud": {"aws", "azure", "gcp", "iam", "s3", "imds", "metadata", "terraform", "lambda", "cloud"},
    "container_k8s": {"docker", "kubernetes", "k8s", "kubelet", "pod", "rbac", "container", "dockerfile", "helm"},
    "ai_ml": {"llm", "prompt", "jailbreak", "mcp", "rag", "atlas", "agentic", "guardrails", "presidio"},
    "active_directory": {"kerberos", "ldap", "adcs", "bloodhound", "ntlm", "smb", "domain"},
    "crypto": {"crypto", "tls", "jwt", "hmac", "aes", "rsa", "padding", "wycheproof", "cipher"},
    "network": {"dns", "ssh", "ftp", "smtp", "nmap", "tls", "firewall", "bgp", "snmp"},
}


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def audit_all_kb_collections(root: Path = STRIX_ROOT) -> dict[str, Any]:
    """Comprehensive read-only quality audit of all STRIX knowledge stores."""
    report: dict[str, Any] = {"audited_at": _utc_now(), "collections": {}, "issues_summary": {}}

    # 1. dual_kb_index.db
    dual_p = root / "external_knowledge" / "dual_kb_index.db"
    if dual_p.exists():
        con = sqlite3.connect(f"file:{dual_p}?mode=ro", uri=True)
        try:
            cur = con.cursor()
            total = cur.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
            dup_hash = cur.execute(
                "SELECT COUNT(*) - COUNT(DISTINCT content_hash) FROM kb_records WHERE coalesce(content_hash,'') != ''"
            ).fetchone()[0]
            dup_title = cur.execute(
                "SELECT COUNT(*) - COUNT(DISTINCT lower(trim(normalized_title))) FROM kb_records"
            ).fetchone()[0]
            short_summary = cur.execute(
                "SELECT COUNT(*) FROM kb_records WHERE length(trim(coalesce(summary_text,''))) < 40"
            ).fetchone()[0]
            missing_meta = {
                "missing_license": cur.execute("SELECT COUNT(*) FROM kb_records WHERE trim(coalesce(source_license,'')) = ''").fetchone()[0],
                "missing_source_url": cur.execute("SELECT COUNT(*) FROM kb_records WHERE trim(coalesce(source_url,'')) = ''").fetchone()[0],
                "missing_security_domain": cur.execute("SELECT COUNT(*) FROM kb_records WHERE trim(coalesce(security_domain,'')) = ''").fetchone()[0],
                "missing_cwe": cur.execute("SELECT COUNT(*) FROM kb_records WHERE trim(coalesce(cwe_text,'')) = ''").fetchone()[0],
                "missing_attck": cur.execute("SELECT COUNT(*) FROM kb_records WHERE trim(coalesce(attck_text,'')) = ''").fetchone()[0],
            }
            unreachable = cur.execute(
                """
                SELECT COUNT(*) FROM kb_records r
                WHERE r.knowledge_id NOT IN (SELECT source_kid FROM kb_relationships)
                  AND r.knowledge_id NOT IN (SELECT target_kid FROM kb_relationships)
                """
            ).fetchone()[0]
            crosswalk_total = cur.execute("SELECT COUNT(*) FROM kb_crosswalk").fetchone()[0]
            crosswalk_linked_among_unreachable = cur.execute(
                """
                SELECT COUNT(DISTINCT r.knowledge_id) FROM kb_records r
                WHERE r.knowledge_id NOT IN (SELECT source_kid FROM kb_relationships)
                  AND r.knowledge_id NOT IN (SELECT target_kid FROM kb_relationships)
                  AND r.knowledge_id IN (SELECT source_kid FROM kb_crosswalk)
                """
            ).fetchone()[0]
            true_standalone_fts_leaf = max(0, unreachable - crosswalk_linked_among_unreachable)
            broken_rels = cur.execute(
                """
                SELECT COUNT(*) FROM kb_relationships rel
                WHERE rel.source_kid NOT IN (SELECT knowledge_id FROM kb_records)
                   OR rel.target_kid NOT IN (SELECT knowledge_id FROM kb_records)
                """
            ).fetchone()[0]
            conflict_rels = cur.execute("SELECT COUNT(*) FROM kb_relationships WHERE conflict_flagged != 0").fetchone()[0]
            unresolved_refs = cur.execute("SELECT COUNT(*) FROM unresolved_refs").fetchone()[0]
            outdated_legacy = cur.execute("SELECT COUNT(*) FROM kb_records WHERE freshness = 'legacy_review'").fetchone()[0]
            unverified_claims = cur.execute("SELECT COUNT(*) FROM kb_records WHERE validation_status = 'unverified_reference'").fetchone()[0]
            wrong_or_generic_domain = cur.execute(
                "SELECT COUNT(*) FROM kb_records WHERE lower(trim(coalesce(security_domain,''))) IN ('', 'unknown', 'misc', 'general', 'other')"
            ).fetchone()[0]
            sources = dict(cur.execute("SELECT source_id, COUNT(*) FROM kb_records GROUP BY source_id").fetchall())
            overlaps = [
                {"source_a": a, "count_a": sources.get(a, 0), "source_b": b, "count_b": sources.get(b, 0)}
                for a, b in OVERLAPPING_SOURCE_PAIRS
                if a in sources and b in sources
            ]
            report["collections"]["dual_kb_index.db"] = {
                "total_records": total,
                "distinct_sources": len(sources),
                "duplicate_content_hash": dup_hash,
                "duplicate_normalized_title": dup_title,
                "overlapping_phase_collections": overlaps,
                "outdated_legacy_records": outdated_legacy,
                "contradictory_relationship_pairs": conflict_rels,
                "missing_metadata": missing_meta,
                "unreachable_graph_records": unreachable,
                "crosswalk_total_edges": crosswalk_total,
                "crosswalk_linked_records": crosswalk_linked_among_unreachable,
                "true_standalone_fts_leaf_records": true_standalone_fts_leaf,
                "generic_or_unknown_classification": wrong_or_generic_domain,
                "unverified_reference_claims": unverified_claims,
                "short_or_empty_summaries": short_summary,
                "broken_graph_relationships": broken_rels,
                "unresolved_cross_references": unresolved_refs,
            }
        finally:
            con.close()

    # 2. strix_kb.db
    skb_p = root / "knowledge-base" / "strix_kb.db"
    if skb_p.exists():
        con = sqlite3.connect(f"file:{skb_p}?mode=ro", uri=True)
        try:
            cur = con.cursor()
            total = cur.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
            dup_hash = cur.execute("SELECT COUNT(*) - COUNT(DISTINCT content_hash) FROM docs WHERE coalesce(content_hash,'') != ''").fetchone()[0]
            dup_title = cur.execute("SELECT COUNT(*) - COUNT(DISTINCT lower(trim(title))) FROM docs").fetchone()[0]
            short_body = cur.execute("SELECT COUNT(*) FROM docs WHERE length(trim(coalesce(body,''))) < 40").fetchone()[0]
            missing_url = cur.execute("SELECT COUNT(*) FROM docs WHERE trim(coalesce(source_url,'')) = ''").fetchone()[0]
            missing_lic = cur.execute("SELECT COUNT(*) FROM docs WHERE trim(coalesce(license,'')) = ''").fetchone()[0]
            by_trust = dict(cur.execute("SELECT trust_level, COUNT(*) FROM docs GROUP BY trust_level").fetchall())
            report["collections"]["strix_kb.db"] = {
                "total_records": total,
                "duplicate_content_hash": dup_hash,
                "duplicate_title": dup_title,
                "short_body": short_body,
                "missing_source_url": missing_url,
                "missing_license": missing_lic,
                "trust_levels": by_trust,
            }
        finally:
            con.close()

    # 3. anthropic_and_burpai_index.db
    anth_p = root / "external_knowledge" / "anthropic_and_burpai_index.db"
    if anth_p.exists():
        con = sqlite3.connect(f"file:{anth_p}?mode=ro", uri=True)
        try:
            cur = con.cursor()
            total = cur.execute("SELECT COUNT(*) FROM ext_knowledge_records").fetchone()[0]
            crosswalk = cur.execute("SELECT COUNT(*) FROM ext_crosswalk").fetchone()[0]
            report["collections"]["anthropic_and_burpai_index.db"] = {
                "total_records": total,
                "crosswalk_links": crosswalk,
            }
        finally:
            con.close()

    # 4. cve_cache.db
    cve_p = root / "knowledge" / "cve_cache.db"
    if cve_p.exists():
        con = sqlite3.connect(f"file:{cve_p}?mode=ro", uri=True)
        try:
            c1 = con.execute("SELECT COUNT(*) FROM cve_advisory_cache").fetchone()[0]
            c2 = con.execute("SELECT COUNT(*) FROM osv_advisories").fetchone()[0]
            report["collections"]["cve_cache.db"] = {
                "cve_advisory_cache": c1,
                "osv_advisories": c2,
                "total_records": c1 + c2,
            }
        finally:
            con.close()

    dual_c = report["collections"].get("dual_kb_index.db", {})
    skb_c = report["collections"].get("strix_kb.db", {})
    report["issues_summary"] = {
        "total_duplicates_detected": dual_c.get("duplicate_content_hash", 0) + skb_c.get("duplicate_content_hash", 0),
        "total_duplicate_titles": dual_c.get("duplicate_normalized_title", 0) + skb_c.get("duplicate_title", 0),
        "overlapping_collections_count": len(dual_c.get("overlapping_phase_collections", [])),
        "unresolved_references": dual_c.get("unresolved_cross_references", 0),
        "unreachable_graph_records": dual_c.get("unreachable_graph_records", 0),
        "crosswalk_linked_records": dual_c.get("crosswalk_linked_records", 0),
        "true_standalone_fts_leaf_records": dual_c.get("true_standalone_fts_leaf_records", 0),
        "conflict_flagged_pairs": dual_c.get("contradictory_relationship_pairs", 0),
        "unverified_reference_records": dual_c.get("unverified_reference_claims", 0),
        "outdated_legacy_records": dual_c.get("outdated_legacy_records", 0),
    }
    return report


DOMAIN_ALIASES: dict[str, set[str]] = {
    "access_control": {"access_control", "api", "web"},
    "injection": {"injection", "web", "api"},
    "cloud_iam": {"cloud_iam", "cloud"},
    "authentication": {"authentication", "api", "web", "crypto"},
    "container_k8s": {"container_k8s", "cloud"},
    "ai_llm": {"ai_llm", "ai_ml"},
    "api_security": {"api_security", "api", "web"},
    "client_side": {"client_side", "web"},
    "threat_intel_dfir": {"threat_intel_dfir", "blueteam", "defense", "network", "web", "cloud"},
    "business_logic": {"business_logic", "web", "api"},
    "cryptography": {"cryptography", "crypto", "network"},
    "web_security": {"web_security", "web", "api"},
}


class ObjectiveScopedKBRetriever:
    """
    Objective-scoped, deduplicated, attribution-preserving multi-store KB retriever.
    Federates read-only queries across dual_kb_index.db, strix_kb.db, and
    anthropic_and_burpai_index.db. Never injects the full KB into a model prompt;
    enforces hard char budgets.
    """

    def __init__(
        self,
        dual_db: Path = DUAL_KB_DB,
        strix_kb_db: Path = STRIX_KB_DB,
        anth_kb_db: Path = ANTH_KB_DB,
    ) -> None:
        self.dual_db = dual_db
        self.strix_kb_db = strix_kb_db
        self.anth_kb_db = anth_kb_db

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        toks = re.findall(r"[a-zA-Z0-9_.\-]{2,}", (text or "").lower())
        stop = {"the", "and", "for", "with", "from", "that", "this", "into", "when", "what", "how", "are", "was", "were", "can", "use", "using", "security", "check", "test"}
        return [t for t in toks if t not in stop]

    @classmethod
    def _infer_domains(cls, text: str) -> set[str]:
        toks = set(cls._tokenize(text))
        matched = set()
        for dom, kws in DOMAIN_KEYWORDS.items():
            if toks & kws:
                matched.add(dom)
        return matched

    @classmethod
    def _expand_domain_set(cls, domains: set[str]) -> set[str]:
        out = set()
        for d in domains:
            dl = (d or "").lower().strip()
            if dl:
                out.add(dl)
                out.update(DOMAIN_ALIASES.get(dl, set()))
        return out

    def _fts_query(self, tokens: list[str]) -> str:
        safe: list[str] = []
        for t in tokens:
            cleaned = re.sub(r"[^a-zA-Z0-9_]", "", t)
            if len(cleaned) >= 2:
                safe.append(cleaned)
            # Also split hyphenated identifiers like cwe-89 or wstg-athz so FTS5 matches sub-tokens
            if "-" in t:
                for sub in t.split("-"):
                    sc = re.sub(r"[^a-zA-Z0-9_]", "", sub)
                    if len(sc) >= 2:
                        safe.append(sc)
        if not safe:
            return "security"
        return " OR ".join(dict.fromkeys(safe[:12]))

    def retrieve_naive_baseline(self, query: str, *, top_k: int = 5) -> list[dict[str, Any]]:
        """Baseline naive FTS5 search without domain scoping, dedup, or validation weighting."""
        if not self.dual_db.exists():
            return []
        con = sqlite3.connect(f"file:{self.dual_db}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        try:
            q = self._fts_query(self._tokenize(query))
            rows = con.execute(
                """
                SELECT r.knowledge_id, r.source_id, r.source_url, r.source_license, r.attribution,
                       r.normalized_title, r.security_domain, r.vulnerability_class,
                       r.validation_status, r.freshness, r.content_hash, r.summary_text,
                       r.cwe_text, r.attck_text
                FROM kb_fts f
                JOIN kb_records r ON r.rowid = f.rowid
                WHERE kb_fts MATCH ?
                LIMIT ?
                """,
                (q, top_k),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            con.close()

    def _fetch_secondary_candidates(self, fts_q: str) -> list[dict[str, Any]]:
        """Federate authoritative records from strix_kb.db and anthropic_and_burpai_index.db read-only."""
        extra: list[dict[str, Any]] = []
        if self.strix_kb_db and self.strix_kb_db.exists():
            con_s = sqlite3.connect(f"file:{self.strix_kb_db}?mode=ro", uri=True)
            con_s.row_factory = sqlite3.Row
            try:
                rows_s = con_s.execute(
                    """
                    SELECT d.doc_key AS knowledge_id, d.source_repo AS source_id, d.source_url,
                           d.license AS source_license, d.source_repo AS attribution,
                           d.title AS normalized_title, d.domain AS security_domain,
                           d.kind AS vulnerability_class,
                           CASE WHEN d.trust_level IN ('high', 'authoritative', 'tier1') THEN 'authoritative_standard'
                                ELSE 'source_verified_reference' END AS validation_status,
                           'current' AS freshness, d.content_hash, substr(d.body, 1, 700) AS summary_text,
                           d.external_id AS cwe_text, '' AS attck_text, bm25(docs_fts) AS bm25_rank
                    FROM docs_fts
                    JOIN docs d ON d.id = docs_fts.rowid
                    WHERE docs_fts MATCH ?
                    ORDER BY bm25(docs_fts)
                    LIMIT 30
                    """,
                    (fts_q,),
                ).fetchall()
                extra.extend(dict(r) for r in rows_s)
            except sqlite3.Error:
                pass
            finally:
                con_s.close()

        if self.anth_kb_db and self.anth_kb_db.exists():
            con_a = sqlite3.connect(f"file:{self.anth_kb_db}?mode=ro", uri=True)
            con_a.row_factory = sqlite3.Row
            try:
                rows_a = con_a.execute(
                    """
                    SELECT e.record_id AS knowledge_id, e.source_repo AS source_id,
                           e.source_path AS source_url, e.source_license,
                           e.source_repo AS attribution, e.title AS normalized_title,
                           e.domain AS security_domain, e.safety_posture AS vulnerability_class,
                           'source_verified_reference' AS validation_status,
                           'current' AS freshness, e.content_sha256 AS content_hash,
                           (coalesce(e.summary, '') || ' ' || substr(coalesce(e.body_excerpt, ''), 1, 450)) AS summary_text,
                           e.cwe_ids_json AS cwe_text, e.attck_techniques_json AS attck_text,
                           bm25(ext_knowledge_fts) AS bm25_rank
                    FROM ext_knowledge_fts
                    JOIN ext_knowledge_records e ON e.rowid = ext_knowledge_fts.rowid
                    WHERE ext_knowledge_fts MATCH ?
                    ORDER BY bm25(ext_knowledge_fts)
                    LIMIT 25
                    """,
                    (fts_q,),
                ).fetchall()
                extra.extend(dict(r) for r in rows_a)
            except sqlite3.Error:
                pass
            finally:
                con_a.close()
        return extra

    def retrieve_scoped(
        self,
        query: str,
        *,
        objective: str = "",
        target_domain: str | None = None,
        top_k: int = 5,
        max_total_chars: int = 3200,
        exclude_legacy: bool = True,
        require_attribution: bool = True,
        min_relevance_score: float = 0.0,
        commercial_safe_only: bool = False,
    ) -> dict[str, Any]:
        """
        Phase 5.0 / 5.2 Objective-Scoped Multi-Store Retrieval:
          - Expands query with authorized objective tokens.
          - Fetches candidate pool from dual_kb_index.db, strix_kb.db, and anthropic_and_burpai_index.db,
            then reranks by:
              * Exact token overlap on title + vuln_class + cwe + summary
              * Domain alignment (explicit target_domain or inferred, with domain alias normalization)
              * Authoritative standard / verified source boost (penalizes unverified/legacy)
              * Deduplication on content_hash and normalized_title
              * Conflict flag annotation (does not hide conflicts, warns caller!)
          - Enforces hard prompt budget (max_total_chars) and preserves attribution.
        """
        if not self.dual_db.exists():
            return {"results": [], "total_chars": 0, "budget_chars": max_total_chars, "deduplicated_count": 0}

        combined = f"{query} {objective}".strip()
        q_tokens = set(self._tokenize(query))
        obj_tokens = set(self._tokenize(combined))
        raw_domains = ({target_domain.lower()} | self._infer_domains(combined)) if target_domain else self._infer_domains(combined)
        inferred_domains = self._expand_domain_set(raw_domains)

        con = sqlite3.connect(f"file:{self.dual_db}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        try:
            fts_q = self._fts_query(list(q_tokens) or list(obj_tokens))
            cand_rows = [
                dict(r)
                for r in con.execute(
                    """
                    SELECT r.knowledge_id, r.source_id, r.source_url, r.source_license, r.attribution,
                           r.normalized_title, r.security_domain, r.vulnerability_class,
                           r.validation_status, r.freshness, r.content_hash, r.summary_text,
                           r.cwe_text, r.attck_text, bm25(kb_fts) AS bm25_rank
                    FROM kb_fts f
                    JOIN kb_records r ON r.rowid = f.rowid
                    WHERE kb_fts MATCH ?
                    ORDER BY bm25(kb_fts)
                    LIMIT 90
                    """,
                    (fts_q,),
                ).fetchall()
            ]

            # Check conflict flags for dual_kb candidate kids in one batch query
            kids = [r["knowledge_id"] for r in cand_rows]
            conflict_kids: set[str] = set()
            if kids:
                ph = ",".join("?" for _ in kids)
                for crow in con.execute(
                    f"SELECT source_kid, target_kid FROM kb_relationships WHERE conflict_flagged != 0 AND (source_kid IN ({ph}) OR target_kid IN ({ph}))",
                    kids + kids,
                ).fetchall():
                    conflict_kids.add(crow[0])
                    conflict_kids.add(crow[1])

            cand_rows.extend(self._fetch_secondary_candidates(fts_q))

            scored: list[tuple[float, dict[str, Any]]] = []
            for d in cand_rows:
                if exclude_legacy and d.get("freshness") == "legacy_review":
                    continue
                if require_attribution and not (d.get("source_id") and (d.get("source_url") or d.get("attribution"))):
                    continue

                title_toks = set(self._tokenize(d.get("normalized_title") or ""))
                vuln_toks = set(self._tokenize(d.get("vulnerability_class") or ""))
                cwe_toks = set(self._tokenize(d.get("cwe_text") or ""))
                sum_toks = set(self._tokenize(d.get("summary_text") or ""))

                title_hit = len(q_tokens & title_toks) / max(1, len(q_tokens))
                vuln_hit = len(q_tokens & (vuln_toks | cwe_toks)) / max(1, len(q_tokens))
                q_body_hit = len(q_tokens & sum_toks) / max(1, len(q_tokens))
                body_hit = len(obj_tokens & sum_toks) / max(1, len(obj_tokens))

                # Suppress zero-lexical-overlap BM25 stopword collisions while preserving valid body matches
                if (title_hit <= 0.0) and (vuln_hit <= 0.0) and (q_body_hit <= 0.0) and (body_hit <= 0.0):
                    continue
                _lic_low = str(d.get("source_license") or "").strip().lower()
                if commercial_safe_only and (
                    not _lic_low
                    or _lic_low.startswith(("noassertion", "cc-by-nc", "custom_", "gpl", "agpl", "lgpl", "detection-rule", "unspecified", "unknown"))
                ):
                    continue

                dom_set = self._expand_domain_set({str(d.get("security_domain") or "").lower()})
                dom_boost = 0.35 if (inferred_domains and (dom_set & inferred_domains)) else (0.0 if not inferred_domains else -0.15)

                src_id_l = str(d.get("source_id") or "").lower()
                val_status = d.get("validation_status") or ""
                trust_boost = 0.25 if val_status == "authoritative_standard" else (0.10 if val_status == "source_verified_reference" else -0.15)
                dup_src_penalty = -0.05 if src_id_l.endswith("_p49") else 0.0
                conflict_penalty = -0.10 if d["knowledge_id"] in conflict_kids else 0.0
                bm25_component = max(0.0, min(1.0, (-float(d.get("bm25_rank") or 0.0)) / 20.0)) * 0.20

                score = (
                    (title_hit * 0.42)
                    + (vuln_hit * 0.28)
                    + (q_body_hit * 0.22)
                    + (body_hit * 0.14)
                    + dom_boost
                    + trust_boost
                    + bm25_component
                    + dup_src_penalty
                    + conflict_penalty
                )
                if score < float(min_relevance_score):
                    continue
                d["relevance_score"] = round(score, 4)
                d["has_conflict_flag"] = d["knowledge_id"] in conflict_kids
                scored.append((score, d))

            scored.sort(key=lambda x: -x[0])

            selected: list[dict[str, Any]] = []
            seen_hashes: set[str] = set()
            seen_titles: set[str] = set()
            dedup_skipped = 0
            used_chars = 0

            for _, item in scored:
                ch = (item.get("content_hash") or "").strip()
                nt = (item.get("normalized_title") or "").lower().strip()
                if (ch and ch in seen_hashes) or (nt and nt in seen_titles):
                    dedup_skipped += 1
                    continue
                snippet = (item.get("summary_text") or "").strip()[:480]
                overhead = len(nt) + 80
                if not selected and overhead + len(snippet) > max_total_chars:
                    snippet = snippet[: max(0, max_total_chars - overhead)]
                item_chars = len(snippet) + overhead
                if used_chars + item_chars > max_total_chars and selected:
                    break
                if ch:
                    seen_hashes.add(ch)
                if nt:
                    seen_titles.add(nt)
                used_chars += item_chars
                cwe_val = item.get("cwe_text") or ""
                selected.append({
                    "knowledge_id": item["knowledge_id"],
                    "title": item["normalized_title"],
                    "normalized_title": item["normalized_title"],
                    "security_domain": item["security_domain"],
                    "vulnerability_class": item["vulnerability_class"],
                    "validation_status": item["validation_status"],
                    "relevance_score": item["relevance_score"],
                    "has_conflict_flag": item["has_conflict_flag"],
                    "snippet": snippet,
                    "summary_text": snippet,
                    "cwe": cwe_val,
                    "cwe_text": cwe_val,
                    "attck": item.get("attck_text") or "",
                    "attribution": {
                        "source_id": item["source_id"],
                        "source_url": item["source_url"] or item["source_id"],
                        "license": item["source_license"],
                        "attribution_text": item["attribution"] or item["source_id"],
                    },
                })
                if len(selected) >= top_k:
                    break

            return {
                "query": query,
                "objective": objective,
                "inferred_domains": sorted(inferred_domains),
                "results": selected,
                "returned_count": len(selected),
                "deduplicated_count": dedup_skipped,
                "total_chars": used_chars,
                "budget_chars": max_total_chars,
                "full_kb_injected": False,
            }
        finally:
            con.close()


CONTROLLED_RETRIEVAL_EVAL_SET: list[dict[str, Any]] = [
    {"id": "Q01", "query": "BOLA IDOR object level authorization", "objective": "API authorization review", "expected_domains": {"api", "web"}, "expected_keywords": {"bola", "idor", "authorization", "object", "cwe-639"}},
    {"id": "Q02", "query": "SQL injection parameterized query defense", "objective": "Web input validation", "expected_domains": {"web"}, "expected_keywords": {"sql", "injection", "cwe-89", "query"}},
    {"id": "Q03", "query": "SSRF cloud metadata IMDSv2 mitigation", "objective": "Cloud SSRF defense", "expected_domains": {"web", "cloud"}, "expected_keywords": {"ssrf", "metadata", "imds", "cwe-918"}},
    {"id": "Q04", "query": "JWT alg none signature verification", "objective": "API token security", "expected_domains": {"api", "web", "crypto"}, "expected_keywords": {"jwt", "signature", "token", "alg"}},
    {"id": "Q05", "query": "Kubernetes RBAC privilege escalation audit", "objective": "Container security", "expected_domains": {"container_k8s", "cloud"}, "expected_keywords": {"kubernetes", "rbac", "cluster", "k8s", "pod"}},
    {"id": "Q06", "query": "Prompt injection LLM guardrails defense", "objective": "AI security review", "expected_domains": {"ai_ml"}, "expected_keywords": {"prompt", "llm", "injection", "guard", "atlas"}},
    {"id": "Q07", "query": "GraphQL introspection depth limit authorization", "objective": "API security", "expected_domains": {"api"}, "expected_keywords": {"graphql", "introspection", "depth", "query"}},
    {"id": "Q08", "query": "Stored XSS Content Security Policy CSP", "objective": "Web client security", "expected_domains": {"web"}, "expected_keywords": {"xss", "csp", "script", "cwe-79"}},
    {"id": "Q09", "query": "OAuth OIDC redirect_uri PKCE validation", "objective": "Auth session review", "expected_domains": {"api", "web"}, "expected_keywords": {"oauth", "oidc", "redirect", "pkce"}},
    {"id": "Q10", "query": "MITRE D3FEND defensive countermeasures detection", "objective": "Blue team control mapping", "expected_domains": {"network", "web", "cloud", "active_directory", "ai_ml", "blueteam", "defense"}, "expected_keywords": {"d3fend", "detect", "defense", "mitre", "control"}},
    {"id": "Q11", "query": "OWASP ASVS authentication session management", "objective": "Compliance control audit", "expected_domains": {"web", "api"}, "expected_keywords": {"asvs", "authentication", "session", "owasp"}},
    {"id": "Q12", "query": "Race condition TOCTOU concurrency control", "objective": "Business logic review", "expected_domains": {"web", "api"}, "expected_keywords": {"race", "toctou", "concurrency", "cwe-362"}},
    {"id": "Q13", "query": "Path traversal directory traversal zip slip", "objective": "File handling audit", "expected_domains": {"web"}, "expected_keywords": {"traversal", "path", "lfi", "cwe-22"}},
    {"id": "Q14", "query": "AWS IAM PassRole least privilege policy", "objective": "Cloud IAM review", "expected_domains": {"cloud"}, "expected_keywords": {"iam", "aws", "role", "privilege"}},
    {"id": "Q15", "query": "TLS cipher padding oracle wycheproof crypto", "objective": "Cryptography review", "expected_domains": {"crypto", "network"}, "expected_keywords": {"tls", "cipher", "crypto", "padding", "wycheproof"}},
]


def evaluate_retrieval_precision(dual_db: Path = DUAL_KB_DB) -> dict[str, Any]:
    """Run matched Before (naive FTS5) vs After (ObjectiveScopedKBRetriever) evaluation."""
    retriever = ObjectiveScopedKBRetriever(dual_db=dual_db)
    before_p5: list[float] = []
    after_p5: list[float] = []
    before_mrr: list[float] = []
    after_mrr: list[float] = []
    before_dup_rates: list[float] = []
    after_dup_rates: list[float] = []
    after_attribution_rate = 0
    after_total_items = 0
    per_query: list[dict[str, Any]] = []

    def _is_relevant(item: dict[str, Any], expected_kws: set[str], expected_doms: set[str]) -> bool:
        blob = " ".join([
            str(item.get("title") or item.get("normalized_title") or ""),
            str(item.get("snippet") or item.get("summary_text") or ""),
            str(item.get("vulnerability_class") or ""),
            str(item.get("cwe") or item.get("cwe_text") or ""),
            str(item.get("security_domain") or ""),
        ]).lower()
        kw_match = any(kw in blob for kw in expected_kws)
        dom = str(item.get("security_domain") or "").lower()
        dom_match = (dom in expected_doms) or any(d in blob for d in expected_doms)
        return kw_match and dom_match

    for q in CONTROLLED_RETRIEVAL_EVAL_SET:
        b_rows = retriever.retrieve_naive_baseline(q["query"], top_k=5)
        a_out = retriever.retrieve_scoped(q["query"], objective=q["objective"], top_k=5, max_total_chars=3200)
        a_rows = a_out["results"]

        b_rels = [_is_relevant(r, q["expected_keywords"], q["expected_domains"]) for r in b_rows]
        a_rels = [_is_relevant(r, q["expected_keywords"], q["expected_domains"]) for r in a_rows]

        bp = sum(b_rels) / max(1, len(b_rows))
        ap = sum(a_rels) / max(1, len(a_rows))
        bm = next((1.0 / (i + 1) for i, ok in enumerate(b_rels) if ok), 0.0)
        am = next((1.0 / (i + 1) for i, ok in enumerate(a_rels) if ok), 0.0)

        b_titles = [str(r.get("normalized_title") or "").lower().strip() for r in b_rows]
        a_titles = [str(r.get("title") or "").lower().strip() for r in a_rows]
        b_dup = (len(b_titles) - len(set(b_titles))) / max(1, len(b_titles))
        a_dup = (len(a_titles) - len(set(a_titles))) / max(1, len(a_titles))

        before_p5.append(bp); after_p5.append(ap)
        before_mrr.append(bm); after_mrr.append(am)
        before_dup_rates.append(b_dup); after_dup_rates.append(a_dup)

        for r in a_rows:
            after_total_items += 1
            att = r.get("attribution") or {}
            if att.get("source_id") and (att.get("source_url") or att.get("attribution_text")):
                after_attribution_rate += 1

        per_query.append({
            "id": q["id"],
            "query": q["query"],
            "before_p5": round(bp, 3),
            "after_p5": round(ap, 3),
            "before_mrr": round(bm, 3),
            "after_mrr": round(am, 3),
            "after_chars": a_out["total_chars"],
            "dedup_skipped": a_out["deduplicated_count"],
        })

    n = max(1, len(CONTROLLED_RETRIEVAL_EVAL_SET))
    return {
        "evaluated_at": _utc_now(),
        "classification": "MEASURED",
        "queries_evaluated": len(CONTROLLED_RETRIEVAL_EVAL_SET),
        "before_naive_fts5": {
            "precision_at_5": round(sum(before_p5) / n, 4),
            "mrr": round(sum(before_mrr) / n, 4),
            "duplicate_rate_at_5": round(sum(before_dup_rates) / n, 4),
        },
        "after_objective_scoped": {
            "precision_at_5": round(sum(after_p5) / n, 4),
            "mrr": round(sum(after_mrr) / n, 4),
            "duplicate_rate_at_5": round(sum(after_dup_rates) / n, 4),
            "source_attribution_pct": round((after_attribution_rate / max(1, after_total_items)) * 100.0, 2),
        },
        "delta": {
            "precision_at_5_delta": round((sum(after_p5) - sum(before_p5)) / n, 4),
            "mrr_delta": round((sum(after_mrr) - sum(before_mrr)) / n, 4),
        },
        "per_query": per_query,
    }
