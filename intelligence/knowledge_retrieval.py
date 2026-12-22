#!/usr/bin/env python3
"""
STRIX CTF Intelligence Architecture — Unified Knowledge Retrieval Engine
(`intelligence/knowledge_retrieval.py`).

Indexes all 630 skills, 225 methodologies, 30 playbooks, and 36 protocol/format
references inside a pure-Python BM25 + TF-IDF hybrid search index, and queries
BOTH `knowledge-base/strix_kb.db` (`9,425` docs) AND
`knowledge-base/strix_ctf_expanded_kb.db` (`24,330` docs; `33,755` total!)
strictly read-only (`?mode=ro`) via SQLite FTS5 without ever mutating either DB
or loading all DB rows into RAM.
"""
from __future__ import annotations

import math
import re
import sqlite3
import threading
from pathlib import Path
from typing import Any

from strix_paths import STRIX_HOME, _is_forbidden_enterprise_path

from .classification_engine import ChallengeClassificationEngine
from .methodology_engine import METHODOLOGY_CATALOG, PLAYBOOKS, _normalize_category
from .protocol_format_refs import PROTOCOL_FORMAT_REFS
from .semantic_search import HybridSearchIndex, SearchDocument
from .skills_catalog import SKILLS_CATALOG

_FTS_TERM_RX = re.compile(r"[A-Za-z0-9]{2,}")
_CORE_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "has", "have", "had", "not", "but", "you", "your", "can", "may", "will",
    "into", "onto", "when", "where", "which", "while", "only", "also", "more",
    "than", "then", "use", "using", "used", "via", "how", "what", "check", "audit",
    "review", "analysis", "analyze", "verification", "verify", "test", "testing",
})

# Related-specialization category expansion: raw/canonical category -> (primary, sibling_tuple)
_CATEGORY_RELATED: dict[str, tuple[str, tuple[str, ...]]] = {
    "web_exploitation": ("web_security", ("api_security",)),
    "web": ("web_security", ("api_security",)),
    "web_security": ("web_security", ("api_security",)),
    "api_security": ("api_security", ("web_security",)),
    "binary_exploitation": ("binary_analysis", ("reverse_engineering",)),
    "pwn": ("binary_analysis", ("reverse_engineering",)),
    "binary_analysis": ("binary_analysis", ("reverse_engineering",)),
    "network_analysis": ("network_forensics", ("web_security", "api_security")),
    "network": ("network_forensics", ("web_security", "api_security")),
    "network_forensics": ("network_forensics", ("web_security", "api_security")),
    "linux_system": ("binary_analysis", ("container_security", "cloud_security")),
    "programming_algorithmic": ("programming", ("mathematics",)),
    "programming": ("programming", ("mathematics",)),
}

# Domain synonym/acronym expansion covering all 30 core CTF/security acronyms
_QUERY_SYNONYMS: dict[str, tuple[str, ...]] = {
    "jwt": ("json web token", "jws", "jwk", "kid", "alg"),
    "sqli": ("sql injection", "parameterized", "union", "query"),
    "xss": ("cross-site scripting", "dom", "csp", "html"),
    "ssrf": ("server-side request forgery", "metadata", "redirect"),
    "lfi": ("local file inclusion", "path traversal", "dotdot"),
    "csrf": ("cross-site request forgery", "samesite", "token"),
    "cors": ("cross-origin resource sharing", "origin", "preflight"),
    "idor": ("insecure direct object reference", "bola", "authorization"),
    "xxe": ("xml external entity", "dtd", "entity"),
    "ssti": ("server-side template injection", "jinja", "template"),
    "pcap": ("packet capture", "tshark", "wireshark", "stream"),
    "pcapng": ("packet capture", "pcap", "tshark", "epb"),
    "lsb": ("least significant bit", "bitplane", "steganography", "zsteg"),
    "elf": ("executable linkable format", "section", "header", "readelf"),
    "eof": ("end of file", "overlay", "trailing", "iend"),
    "rsa": ("modulus", "exponent", "factor", "prime"),
    "aes": ("advanced encryption", "cbc", "gcm", "ecb"),
    "xor": ("exclusive or", "repeating key", "crib"),
    "wal": ("write-ahead log", "sqlite", "frame", "journal"),
    "mft": ("master file table", "ntfs", "inode", "record"),
    "evtx": ("windows event log", "event", "timeline"),
    "k8s": ("kubernetes", "pod", "rbac", "cluster"),
    "iam": ("identity access management", "policy", "role", "permission"),
    "imds": ("instance metadata", "metadata service", "169.254"),
    "sbom": ("software bill of materials", "cyclonedx", "spdx", "supply chain"),
    "rag": ("retrieval augmented generation", "embedding", "prompt injection"),
    "wasm": ("webassembly", "wat", "module"),
    "apk": ("android package", "manifest", "dex", "jadx"),
    "dex": ("dalvik bytecode", "android", "apk", "smali"),
    "pyc": ("python bytecode", "marshal", "dis", "code object"),
}

_PRIMARY_CAT_BOOST = 1.0
_SIBLING_CAT_BOOST = 0.92
_OTHER_DOMAIN_BOOST = 0.85

# Snippet secret scrubbing patterns (never emit credentials or API keys from KB rows)
_URI_CRED_RX = re.compile(
    r"(?i)\b((?:https?|ftp|postgres(?:ql)?|mysql|redis|mongodb|amqp|ldap|ssh)://)[^\s/:@\"'<>]{1,64}:[^\s@\"'<>]{1,128}@"
)
_PEM_PRIVATE_RX = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----.*?(?:-----END [A-Z ]+-----|$)",
    re.S,
)
_API_KEY_SCRUB_RXES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-(?:or-v1-|ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"),
    re.compile(r"\bgsk_[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{12,}"),
    re.compile(r"\bnvapi-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_-]{12,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bhf_[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bfw_[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bcsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bxai-[A-Za-z0-9_-]{12,}"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}"),
    re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}"),
)
_KB_DOMAIN_MAP: dict[str, tuple[str, ...]] = {
    "web_application_security": ("web_security",),
    "vulnerability_research": ("web_security", "binary_analysis"),
    "authentication": ("api_security", "web_security"),
    "authorization": ("api_security", "web_security"),
    "api_security": ("api_security",),
    "cloud_security": ("cloud_security", "container_security"),
    "reconnaissance": ("osint", "web_security"),
    "infrastructure": ("cloud_security", "network_forensics"),
    "attack_path_analysis": ("web_security", "cloud_security"),
}


def scrub_snippet_secrets(text: Any) -> str:
    """Scrub URI credentials, PEM private keys, bearer tokens, and API-key patterns from snippets."""
    s = str(text or "")
    if not s:
        return ""
    s = _URI_CRED_RX.sub(r"\1[REDACTED]@", s)
    s = _PEM_PRIVATE_RX.sub("[REDACTED_PRIVATE_KEY]", s)
    for rx in _API_KEY_SCRUB_RXES:
        if "Bearer" in rx.pattern:
            s = rx.sub(r"\1[REDACTED_TOKEN]", s)
        else:
            s = rx.sub("[REDACTED_API_KEY]", s)
    return s


def _normalize_query(raw: str) -> str:
    """Normalize punctuation/separators while preserving technical identifiers."""
    cleaned = re.sub(r"[\r\n\t]+", " ", str(raw or "").strip())
    cleaned = re.sub(r"[`\"'()\[\]{}]+", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _core_tokens(text: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for tok in _FTS_TERM_RX.findall(str(text or "").lower()):
        if tok in _CORE_STOPWORDS or tok in seen:
            continue
        seen.add(tok)
        out.append(tok)
    return out


def _expand_query_with_synonyms(query: str) -> tuple[str, list[str]]:
    """Return `(expanded_query, added_synonym_terms)` preserving original terms first."""
    norm = _normalize_query(query)
    if not norm:
        return "", []
    base_tokens = {t.lower() for t in _FTS_TERM_RX.findall(norm)}
    added_phrases: list[str] = []
    added_terms: list[str] = []
    seen_added: set[str] = set(base_tokens)
    for tok in _FTS_TERM_RX.findall(norm.lower()):
        syns = _QUERY_SYNONYMS.get(tok)
        if not syns:
            continue
        for phrase in syns[:3]:
            pl = phrase.lower()
            if pl not in seen_added:
                added_phrases.append(phrase)
                seen_added.add(pl)
            for sub in _FTS_TERM_RX.findall(pl):
                if sub not in seen_added:
                    added_terms.append(sub)
                    seen_added.add(sub)
    if not added_phrases:
        return norm, []
    return f"{norm} {' '.join(added_phrases)}", added_terms


def _resolve_category_expansion(category: str | None) -> tuple[str | None, tuple[str, ...]]:
    """Resolve raw or canonical category into `(primary_category, related_siblings)`."""
    if not category:
        return None, ()
    raw = str(category).strip().lower()
    if not raw:
        return None, ()
    if raw in _CATEGORY_RELATED:
        return _CATEGORY_RELATED[raw]
    norm = _normalize_category(raw)
    if norm in _CATEGORY_RELATED:
        return _CATEGORY_RELATED[norm]
    return norm or raw, ()


def _normalize_title_key(title: Any) -> str:
    return re.sub(r"\s+", " ", str(title or "").strip().lower())


def _normalize_body_prefix_key(text: Any, length: int = 140) -> str:
    """Normalize body/snippet text to lowercase collapsed whitespace and take first `length` chars."""
    lim = max(1, int(length))
    return re.sub(r"\s+", " ", str(text or "").strip().lower())[:lim]


def _extract_raw_body_text(item: dict[str, Any]) -> str:
    payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
    for key in ("snippet", "body", "technical_procedure", "objective", "defensive_summary", "defensive_takeaway", "spec_identifier"):
        val = payload.get(key)
        if val:
            return str(val)
    for key in ("snippet", "body"):
        val = item.get(key)
        if val:
            return str(val)
    return ""


def _is_metadata_only_rule_stub(item: dict[str, Any]) -> bool:
    """Return True for thin SAST rule rows or YAML-frontmatter-only stubs (< 220 chars)."""
    payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
    kb_kind = str(payload.get("kb_kind") or item.get("kb_kind") or item.get("kind") or "").strip().lower()
    if kb_kind == "semgrep_rule":
        return True
    raw_body = _extract_raw_body_text(item).lstrip()
    if raw_body.startswith("---") and len(raw_body) < 220:
        head_l = raw_body[:260].lower()
        if "name:" in head_l or "description:" in head_l:
            return True
    return False


def _title_stem(title: Any) -> str:
    t = re.sub(r"\s+", " ", str(title or "").strip().lower())
    if ":" in t:
        prefix = t.split(":", 1)[0].strip()
        if len(prefix) >= 8:
            return prefix
    return ""


def _dedup_by_title(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate hits by normalized lowercase title, retaining the highest-scored entry."""
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        key = _normalize_title_key(item.get("title"))
        if key:
            if key in seen:
                continue
            seen.add(key)
        out.append(item)
    return out


def _dedup_results(
    items: list[dict[str, Any]],
    *,
    prefix_length: int = 140,
    min_prefix_length: int = 60,
) -> list[dict[str, Any]]:
    """Deduplicate hits by BOTH exact normalized title and near-duplicate body prefix (>= 60 chars), retaining highest score."""
    if not items:
        return []
    ordered = sorted(
        enumerate(items),
        key=lambda pair: (-float(pair[1].get("score") or 0.0), pair[0]),
    )
    seen_titles: set[str] = set()
    seen_prefixes: set[str] = set()
    out: list[dict[str, Any]] = []
    for _, item in ordered:
        t_key = _normalize_title_key(item.get("title"))
        if t_key and t_key in seen_titles:
            continue
        p_key = _normalize_body_prefix_key(_extract_raw_body_text(item), length=prefix_length)
        if len(p_key) >= min_prefix_length and p_key in seen_prefixes:
            continue
        if t_key:
            seen_titles.add(t_key)
        if len(p_key) >= min_prefix_length:
            seen_prefixes.add(p_key)
        out.append(item)
    return out


def _apply_stem_diversity_cap(
    items: list[dict[str, Any]],
    *,
    limit: int,
    top5_cap: int = 1,
    top10_cap: int = 2,
) -> list[dict[str, Any]]:
    """
    Cap repeated colon-prefix title stems (`Stem: Variant`) to at most `top5_cap`
    in positions 1..5 and `top10_cap` in positions 1..10, backfilling deferred items
    only if fewer than `limit` diverse hits exist.
    """
    chosen: list[dict[str, Any]] = []
    deferred: list[dict[str, Any]] = []
    stem_counts: dict[str, int] = {}

    for item in items:
        stem = _title_stem(item.get("title"))
        if not stem:
            chosen.append(item)
        else:
            pos = len(chosen)
            cap = top5_cap if pos < 5 else (top10_cap if pos < 10 else limit)
            cur = stem_counts.get(stem, 0)
            if cur < cap:
                chosen.append(item)
                stem_counts[stem] = cur + 1
            else:
                deferred.append(item)
        if len(chosen) >= limit:
            break

    if len(chosen) < limit and deferred:
        chosen.extend(deferred[: limit - len(chosen)])
    return chosen[:limit]


def _extract_result_snippet(item: dict[str, Any]) -> str:
    payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
    for key in ("snippet", "technical_procedure", "objective", "defensive_summary", "defensive_takeaway", "spec_identifier"):
        val = payload.get(key)
        if val:
            return scrub_snippet_secrets(val)
    return ""


def _sanitize_fts_query(raw: str) -> str:
    """Convert free text into a safe FTS5 OR query without syntax errors."""
    expanded, _ = _expand_query_with_synonyms(raw)
    terms: list[str] = []
    seen: set[str] = set()
    # Original terms first, then synonym expansions (up to 16 tokens)
    for source_text in (_normalize_query(raw), expanded):
        for tok in _FTS_TERM_RX.findall(source_text):
            tl = tok.lower()
            if tl in {"and", "or", "not", "near"} or tl in seen:
                continue
            seen.add(tl)
            terms.append(f'"{tl}"')
            if len(terms) >= 16:
                return " OR ".join(terms)
    return " OR ".join(terms)


def compress_context(results: list[dict[str, Any]], *, max_tokens: int = 900) -> str:
    """
    Format retrieval results into a compact, secret-scrubbed context block bounded
    by approximately `max_tokens` (conservative 4 chars/token + whitespace word bound).
    """
    budget_tokens = max(24, int(max_tokens))
    max_chars = budget_tokens * 4
    lines: list[str] = []
    used_chars = 0
    used_words = 0

    for item in results:
        doc_id = str(item.get("doc_id") or "")
        kind = str(item.get("kind") or "")
        cat = str(item.get("category") or "")
        src = str(item.get("source") or "")
        title = scrub_snippet_secrets(re.sub(r"\s+", " ", str(item.get("title") or "").strip()))
        snip = re.sub(r"\s+", " ", _extract_result_snippet(item)).strip()
        if len(snip) > 180:
            snip = snip[:177].rstrip() + "..."
        head = f"[{doc_id}|{kind}|{cat}|{src}] {title}"
        line = f"{head} -- {snip}" if snip else head
        add_chars = len(line) + (1 if lines else 0)
        add_words = len(line.split())
        if lines and (used_chars + add_chars > max_chars or used_words + add_words > budget_tokens):
            break
        if not lines and (add_chars > max_chars or add_words > budget_tokens):
            trimmed = line[: max(16, max_chars - 3)].rstrip() + "..."
            words = trimmed.split()
            if len(words) > budget_tokens:
                trimmed = " ".join(words[:budget_tokens])
            lines.append(trimmed)
            break
        lines.append(line)
        used_chars += add_chars
        used_words += add_words

    return "\n".join(lines)


class CTFKnowledgeRetriever:
    """Hybrid retriever over STRIX CTF catalogs + dual read-only FTS5 knowledge DBs."""

    def __init__(
        self,
        kb_db_path: Path | str | None = None,
        expanded_kb_db_path: Path | str | None = None,
        *,
        max_cache_size: int = 256,
    ) -> None:
        if kb_db_path is None:
            candidate = STRIX_HOME / "knowledge-base" / "strix_kb.db"
        else:
            candidate = Path(kb_db_path)
        self.kb_db_path: Path | None = None if _is_forbidden_enterprise_path(str(candidate)) else candidate

        if expanded_kb_db_path is None:
            exp_cand = STRIX_HOME / "knowledge-base" / "strix_ctf_expanded_kb.db"
        else:
            exp_cand = Path(expanded_kb_db_path)
        self.expanded_kb_db_path: Path | None = None if _is_forbidden_enterprise_path(str(exp_cand)) else exp_cand

        self._tls = threading.local()
        self.index = HybridSearchIndex(max_cache_size=max_cache_size)
        self.classifier = ChallengeClassificationEngine()
        self._build_index()

    def _build_index(self) -> None:
        docs: list[SearchDocument] = []
        for sk in SKILLS_CATALOG:
            text = " ".join([
                sk["category"].replace("_", " "),
                sk["subtopic"].replace("_", " "),
                " ".join(sk["trigger_indicators"]),
                " ".join(sk["applicable_tools"]),
                sk["technical_procedure"],
                sk["defensive_takeaway"],
            ])
            docs.append(
                SearchDocument(
                    doc_id=sk["skill_id"],
                    kind="skill",
                    category=sk["category"],
                    title=sk["title"],
                    text=text,
                    payload=sk,
                )
            )
        for mth in METHODOLOGY_CATALOG:
            text = " ".join([
                mth["category"].replace("_", " "),
                mth["subtopic"].replace("_", " "),
                mth["objective"],
                " ".join(mth["trigger_clues"]),
                " ".join(mth["investigation_steps"]),
                " ".join(mth["applicable_tools"]),
                mth["defensive_lesson"],
            ])
            docs.append(
                SearchDocument(
                    doc_id=mth["methodology_id"],
                    kind="methodology",
                    category=mth["category"],
                    title=mth["title"],
                    text=text,
                    payload=mth,
                )
            )
        for pb in PLAYBOOKS:
            text = " ".join([
                pb["category"].replace("_", " "),
                pb["subtopic"].replace("_", " "),
                " ".join(pb["trigger_keywords"]),
                " ".join(pb["phases"]),
                " ".join(pb["applicable_tools"]),
                pb["defensive_summary"],
            ])
            docs.append(
                SearchDocument(
                    doc_id=pb["playbook_id"],
                    kind="playbook",
                    category=pb["category"],
                    title=pb["title"],
                    text=text,
                    payload=pb,
                )
            )
        for ref in PROTOCOL_FORMAT_REFS:
            text = " ".join([
                ref["kind"].replace("_", " "),
                ref["spec_identifier"],
                ref["magic_hex"],
                " ".join(ref["key_fields"]),
                " ".join(ref["security_considerations"]),
                " ".join(ref["inspection_tools"]),
            ])
            docs.append(
                SearchDocument(
                    doc_id=ref["ref_id"],
                    kind="protocol_ref",
                    category=ref["category"],
                    title=f"{ref['name']} ({ref['spec_identifier']})",
                    text=text,
                    payload=ref,
                )
            )
        self.index.build(docs)

    def _open_readonly(self, db_path: Path | None, slot: str) -> sqlite3.Connection | None:
        del slot  # fresh per-call read-only connection avoids leaking TLS SQLite FDs/page caches across worker threads
        if db_path is None or not db_path.is_file():
            return None
        uri = f"file:{db_path.resolve()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=3.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA cache_size = -1024")
            conn.execute("PRAGMA temp_store = MEMORY")
        except sqlite3.Error:
            pass
        return conn

    def _open_kb_readonly(self) -> sqlite3.Connection | None:
        return self._open_readonly(self.kb_db_path, "primary_conn")

    def _open_expanded_kb_readonly(self) -> sqlite3.Connection | None:
        return self._open_readonly(self.expanded_kb_db_path, "expanded_conn")

    def close(self) -> None:
        for slot in ("primary_conn", "expanded_conn"):
            conn: sqlite3.Connection | None = getattr(self._tls, slot, None)
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
                setattr(self._tls, slot, None)

    def _query_fts_db(
        self,
        conn: sqlite3.Connection | None,
        query: str,
        *,
        source_name: str,
        kind_label: str,
        limit: int = 5,
        exclude_metadata_stubs: bool = False,
    ) -> list[dict[str, Any]]:
        if conn is None:
            return []
        fts_q = _sanitize_fts_query(query)
        if not fts_q:
            return []
        try:
            mult = 4 if exclude_metadata_stubs else 2
            fetch_lim = max(1, min(100 if exclude_metadata_stubs else 50, max(int(limit) * mult, int(limit) + 6)))
            sql = """
                SELECT d.doc_key, d.title, d.domain, d.kind, d.external_id,
                       d.source_repo, d.source_url, d.trust_level,
                       substr(d.body, 1, 320) AS snippet,
                       bm25(docs_fts) AS rank
                FROM docs_fts
                JOIN docs d ON d.id = docs_fts.rowid
                WHERE docs_fts MATCH ?
                ORDER BY rank
                LIMIT ?
            """
            rows = conn.execute(sql, (fts_q, fetch_lim)).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                bm25_pos = round(max(0.0, -float(r["rank"] or 0.0)), 4)
                clean_title = scrub_snippet_secrets(r["title"])
                clean_snip = scrub_snippet_secrets(r["snippet"])
                item = {
                    "doc_id": r["doc_key"],
                    "kind": kind_label,
                    "category": r["domain"],
                    "title": clean_title,
                    "score": round(max(0.01, bm25_pos), 4),
                    "bm25_score": bm25_pos,
                    "cosine_score": 0.0,
                    "source": source_name,
                    "payload": {
                        "doc_key": r["doc_key"],
                        "domain": r["domain"],
                        "kb_kind": r["kind"],
                        "external_id": r["external_id"],
                        "source_repo": r["source_repo"],
                        "source_url": r["source_url"],
                        "trust_level": r["trust_level"],
                        "snippet": clean_snip,
                    },
                }
                if exclude_metadata_stubs and _is_metadata_only_rule_stub(item):
                    continue
                out.append(item)
            deduped = _dedup_results(out)
            return deduped[: max(1, min(50, int(limit)))]
        except sqlite3.Error:
            return []

    def query_kb_readonly(
        self,
        query: str,
        *,
        limit: int = 5,
        exclude_metadata_stubs: bool = False,
    ) -> list[dict[str, Any]]:
        """Query `knowledge-base/strix_kb.db` strictly read-only using FTS5 BM25."""
        try:
            conn = self._open_kb_readonly()
        except sqlite3.Error:
            return []
        try:
            return self._query_fts_db(
                conn,
                query,
                source_name="strix_kb.db",
                kind_label="kb_doc",
                limit=limit,
                exclude_metadata_stubs=exclude_metadata_stubs,
            )
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def query_expanded_kb_readonly(
        self,
        query: str,
        *,
        limit: int = 5,
        exclude_metadata_stubs: bool = False,
    ) -> list[dict[str, Any]]:
        """Query `knowledge-base/strix_ctf_expanded_kb.db` strictly read-only using FTS5 BM25."""
        try:
            conn = self._open_expanded_kb_readonly()
        except sqlite3.Error:
            return []
        try:
            return self._query_fts_db(
                conn,
                query,
                source_name="strix_ctf_expanded_kb.db",
                kind_label="expanded_kb_doc",
                limit=limit,
                exclude_metadata_stubs=exclude_metadata_stubs,
            )
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def query_all_kb_readonly(
        self,
        query: str,
        *,
        limit: int = 8,
        exclude_metadata_stubs: bool = False,
    ) -> list[dict[str, Any]]:
        """Query both read-only FTS5 knowledge DBs and merge with dedup + stem diversity."""
        lim = max(1, min(50, int(limit)))
        half = max(4, lim)
        hits = (
            self.query_kb_readonly(query, limit=half, exclude_metadata_stubs=exclude_metadata_stubs)
            + self.query_expanded_kb_readonly(query, limit=half, exclude_metadata_stubs=exclude_metadata_stubs)
        )
        if not hits:
            return []
        reranked = self._rerank_unified(hits, query, primary_cat=None, sibling_cats=())
        deduped = _dedup_results(reranked)
        return _apply_stem_diversity_cap(deduped, limit=lim, top5_cap=1, top10_cap=2)

    def _category_affinity(
        self,
        item_cat: str,
        source: str,
        primary_cat: str | None,
        sibling_cats: tuple[str, ...],
    ) -> float:
        if not primary_cat:
            return _PRIMARY_CAT_BOOST
        ic = str(item_cat or "").strip().lower()
        if ic == primary_cat:
            return _PRIMARY_CAT_BOOST
        if ic in sibling_cats:
            return _SIBLING_CAT_BOOST
        if source != "internal_catalog":
            mapped = _KB_DOMAIN_MAP.get(ic, ())
            if primary_cat in mapped:
                return _PRIMARY_CAT_BOOST
            if any(s in mapped for s in sibling_cats):
                return _SIBLING_CAT_BOOST
            return _OTHER_DOMAIN_BOOST
        return _OTHER_DOMAIN_BOOST

    def _rerank_unified(
        self,
        candidates: list[dict[str, Any]],
        query: str,
        *,
        primary_cat: str | None,
        sibling_cats: tuple[str, ...],
    ) -> list[dict[str, Any]]:
        if not candidates:
            return []
        norm_q = _normalize_query(query).lower()
        _, syn_terms = _expand_query_with_synonyms(query)
        core_q_toks = _core_tokens(norm_q)
        if not core_q_toks:
            core_q_toks = [t.lower() for t in _FTS_TERM_RX.findall(norm_q)]
        # Build adjacent bigrams for phrase boost
        raw_q_toks = [t.lower() for t in _FTS_TERM_RX.findall(norm_q)]
        bigrams = [f"{raw_q_toks[i]} {raw_q_toks[i+1]}" for i in range(len(raw_q_toks) - 1)]

        # Source-relative maximums for fair cross-source normalization
        max_by_src: dict[str, float] = {}
        for item in candidates:
            src = str(item.get("source") or "internal_catalog")
            raw_val = float(item.get("score") or 0.0) if src == "internal_catalog" else float(item.get("bm25_score") or item.get("score") or 0.0)
            if raw_val > max_by_src.get(src, 0.0):
                max_by_src[src] = raw_val

        scored: list[dict[str, Any]] = []
        syn_set = set(syn_terms)
        for item in candidates:
            src = str(item.get("source") or "internal_catalog")
            title_l = str(item.get("title") or "").lower()
            snip_l = _extract_result_snippet(item).lower()
            payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
            subtopic_l = str(payload.get("subtopic") or "").replace("_", " ").lower()
            title_plus_sub = f"{title_l} {subtopic_l}"

            if src == "internal_catalog":
                raw_s = float(item.get("score") or 0.0)
                src_max = max(max_by_src.get(src, 1.0), 1e-6)
                lex_norm = min(1.0, max(0.0, raw_s / src_max))
            else:
                bm25_v = max(0.0, float(item.get("bm25_score") or item.get("score") or 0.0))
                src_max = max(max_by_src.get(src, 1.0), 1e-6)
                rel_norm = min(1.0, bm25_v / src_max)
                sat_norm = bm25_v / (bm25_v + 4.0)
                lex_norm = 0.6 * rel_norm + 0.4 * sat_norm

            # Title token coverage (original core tokens dominate!)
            if core_q_toks:
                t_hits = sum(
                    1 for tok in core_q_toks
                    if tok in title_plus_sub or (len(tok) >= 4 and tok[:4] in title_plus_sub)
                )
                title_cov = t_hits / len(core_q_toks)
            else:
                title_cov = 0.0

            # Exact query phrase / bigram hit
            phrase_boost = 0.0
            if len(norm_q) >= 4 and norm_q in title_l:
                phrase_boost = 0.18
            elif any(bg in title_l for bg in bigrams):
                phrase_boost = 0.12
            elif len(norm_q) >= 4 and norm_q in snip_l:
                phrase_boost = 0.08
            elif any(bg in snip_l for bg in bigrams):
                phrase_boost = 0.04

            # Synonym match boost (helps acronyms like `sqli` -> `SQL Injection`)
            syn_boost = 0.0
            if syn_set and any(st in title_plus_sub for st in syn_set):
                syn_boost = 0.06

            aff = self._category_affinity(str(item.get("category") or ""), src, primary_cat, sibling_cats)
            unified = (0.55 * lex_norm + 0.35 * title_cov + phrase_boost + syn_boost) * aff
            is_stub = _is_metadata_only_rule_stub(item)
            if is_stub:
                unified *= 0.78

            out_item = dict(item)
            out_item["raw_score"] = item.get("score")
            out_item["score"] = round(unified, 4)
            out_item["category_affinity"] = round(aff, 2)
            if is_stub:
                out_item["metadata_stub"] = True
            scored.append(out_item)

        scored.sort(key=lambda r: (-float(r.get("score") or 0.0), str(r.get("doc_id") or "")))
        return scored

    def _collect_internal_candidates(
        self,
        query: str,
        *,
        kind: str | None,
        primary_cat: str | None,
        sibling_cats: tuple[str, ...],
        fetch_lim: int,
    ) -> list[dict[str, Any]]:
        norm_q = _normalize_query(query)
        exp_q, _ = _expand_query_with_synonyms(norm_q)
        queries = [norm_q] if exp_q == norm_q else [norm_q, exp_q]
        best_by_id: dict[str, dict[str, Any]] = {}

        def _ingest(hits: list[dict[str, Any]], bonus: float = 1.0) -> None:
            for h in hits:
                did = str(h.get("doc_id") or "")
                scaled = dict(h)
                scaled["score"] = round(float(h.get("score") or 0.0) * bonus, 4)
                prev = best_by_id.get(did)
                if prev is None or float(scaled["score"]) > float(prev.get("score") or 0.0):
                    best_by_id[did] = scaled

        if primary_cat is None:
            for idx_q, q_str in enumerate(queries):
                _ingest(self.index.search(q_str, kind=kind, category=None, limit=fetch_lim), 1.0 if idx_q == 0 else 0.96)
        else:
            for idx_q, q_str in enumerate(queries):
                q_mult = 1.0 if idx_q == 0 else 0.96
                _ingest(self.index.search(q_str, kind=kind, category=primary_cat, limit=fetch_lim), q_mult)
                for sib in sibling_cats:
                    _ingest(self.index.search(q_str, kind=kind, category=sib, limit=fetch_lim), q_mult)
        return list(best_by_id.values())

    def _ensure_primary_category_in_top3(
        self,
        chosen: list[dict[str, Any]],
        ranked_pool: list[dict[str, Any]],
        *,
        primary_cat: str | None,
        limit: int,
    ) -> list[dict[str, Any]]:
        if not primary_cat or limit < 3 or not chosen:
            return chosen
        top3 = chosen[: min(3, len(chosen))]
        if any(str(r.get("category") or "").lower() == primary_cat for r in top3):
            return chosen
        primary_cand = next((r for r in ranked_pool if str(r.get("category") or "").lower() == primary_cat), None)
        if primary_cand is None:
            return chosen
        did = str(primary_cand.get("doc_id") or "")
        # Never displace rank #1 best match; insert top primary match at rank 3 (index 2).
        existing_idx = next((i for i, r in enumerate(chosen) if str(r.get("doc_id") or "") == did), None)
        if existing_idx is not None:
            item = chosen.pop(existing_idx)
            chosen.insert(min(2, len(chosen)), item)
        else:
            insert_at = min(2, len(chosen))
            if len(chosen) >= limit:
                chosen.pop()
            chosen.insert(insert_at, primary_cand)
        return chosen[:limit]

    def _ensure_source_diversity(
        self,
        chosen: list[dict[str, Any]],
        ranked_pool: list[dict[str, Any]],
        *,
        required_sources: list[str],
        limit: int,
    ) -> list[dict[str, Any]]:
        if limit < 4 or not chosen:
            return chosen
        present = {str(r.get("source") or "") for r in chosen}
        protected = 2 if limit >= 5 else 1
        for src in required_sources:
            if src in present:
                continue
            cand = next((r for r in ranked_pool if str(r.get("source") or "") == src), None)
            if cand is None:
                continue
            # Replace the lowest-scoring non-protected item whose source appears >=2 times, else tail
            src_counts: dict[str, int] = {}
            for r in chosen:
                rs = str(r.get("source") or "")
                src_counts[rs] = src_counts.get(rs, 0) + 1
            replace_idx = None
            for i in range(len(chosen) - 1, protected - 1, -1):
                rs = str(chosen[i].get("source") or "")
                if src_counts.get(rs, 0) >= 2:
                    replace_idx = i
                    break
            if replace_idx is None and len(chosen) > protected:
                replace_idx = len(chosen) - 1
            if len(chosen) < limit:
                chosen.append(cand)
            elif replace_idx is not None:
                chosen[replace_idx] = cand
            present.add(src)
        return chosen[:limit]

    def compress_context(self, results: list[dict[str, Any]], *, max_tokens: int = 900) -> str:
        """Compactly serialize search hits for bounded LLM context injection."""
        return compress_context(results, max_tokens=max_tokens)

    def search(
        self,
        query: str,
        *,
        kind: str | None = None,
        category: str | None = None,
        limit: int = 10,
        include_kb: bool = True,
        include_expanded_kb: bool = True,
        exclude_metadata_stubs: bool = False,
    ) -> list[dict[str, Any]]:
        """Hybrid search across internal CTF catalogs plus dual read-only FTS5 KB stores."""
        lim = max(1, min(50, int(limit)))
        primary_cat, sibling_cats = _resolve_category_expansion(category)
        kind_norm = (kind or "").strip().lower()

        if kind_norm == "kb_doc":
            return self.query_kb_readonly(query, limit=lim, exclude_metadata_stubs=exclude_metadata_stubs)
        if kind_norm == "expanded_kb_doc":
            return self.query_expanded_kb_readonly(query, limit=lim, exclude_metadata_stubs=exclude_metadata_stubs)

        fetch_lim = min(50, max(lim * 4, 24))
        internal_cands = self._collect_internal_candidates(
            query,
            kind=kind_norm or None,
            primary_cat=primary_cat,
            sibling_cats=sibling_cats,
            fetch_lim=fetch_lim,
        )

        if not (include_kb and not kind_norm):
            reranked_int = self._rerank_unified(
                internal_cands, query, primary_cat=primary_cat, sibling_cats=sibling_cats
            )
            deduped_int = _dedup_results(reranked_int)
            chosen_int = _apply_stem_diversity_cap(deduped_int, limit=lim, top5_cap=1, top10_cap=2)
            return self._ensure_primary_category_in_top3(
                chosen_int, deduped_int, primary_cat=primary_cat, limit=lim
            )

        kb_fetch = max(6, min(24, lim * 2))
        primary_hits = self.query_kb_readonly(
            query, limit=kb_fetch, exclude_metadata_stubs=exclude_metadata_stubs
        )
        exp_hits = (
            self.query_expanded_kb_readonly(query, limit=kb_fetch, exclude_metadata_stubs=exclude_metadata_stubs)
            if include_expanded_kb
            else []
        )

        combined = internal_cands + primary_hits + exp_hits
        if not combined:
            return []

        reranked = self._rerank_unified(
            combined, query, primary_cat=primary_cat, sibling_cats=sibling_cats
        )
        if exclude_metadata_stubs:
            reranked = [item for item in reranked if not _is_metadata_only_rule_stub(item)]
        deduped = _dedup_results(reranked)
        chosen = _apply_stem_diversity_cap(deduped, limit=lim, top5_cap=1, top10_cap=2)

        req_sources: list[str] = []
        if internal_cands:
            req_sources.append("internal_catalog")
        if primary_hits:
            req_sources.append("strix_kb.db")
        if include_expanded_kb and exp_hits and lim >= 6:
            req_sources.append("strix_ctf_expanded_kb.db")
        chosen = self._ensure_source_diversity(chosen, deduped, required_sources=req_sources, limit=lim)
        if primary_cat and internal_cands:
            chosen = self._ensure_primary_category_in_top3(
                chosen, deduped, primary_cat=primary_cat, limit=lim
            )
        return chosen[:lim]

    def retrieve(
        self,
        query: str,
        *,
        kind: str | None = None,
        category: str | None = None,
        limit: int = 10,
        include_kb: bool = True,
        include_expanded_kb: bool = True,
        exclude_metadata_stubs: bool = False,
    ) -> list[dict[str, Any]]:
        """Alias of `search()` supporting `exclude_metadata_stubs` and query-time dedup."""
        return self.search(
            query,
            kind=kind,
            category=category,
            limit=limit,
            include_kb=include_kb,
            include_expanded_kb=include_expanded_kb,
            exclude_metadata_stubs=exclude_metadata_stubs,
        )

    def recommend_for_challenge(
        self,
        title: str = "",
        description: str = "",
        artifacts: list[Any] | None = None,
        *,
        target_url: str = "",
        limit: int = 6,
    ) -> dict[str, Any]:
        """Classify a challenge and return aligned skills, methodologies, playbook, refs, and KB docs."""
        cls = self.classifier.classify(title, description, artifacts, target_url=target_url)
        query_text = " ".join(p for p in (title, description, cls["primary_category"].replace("_", " ")) if p)
        cat = cls["primary_category"]
        return {
            "classification": cls,
            "skills": self.search(query_text, kind="skill", category=cat, limit=limit, include_kb=False),
            "methodologies": self.search(query_text, kind="methodology", category=cat, limit=max(3, limit // 2), include_kb=False),
            "playbooks": self.search(query_text, kind="playbook", category=cat, limit=2, include_kb=False),
            "protocol_refs": self.search(query_text, kind="protocol_ref", limit=3, include_kb=False),
            "kb_references": self.query_all_kb_readonly(query_text, limit=4),
        }

    def _db_stats(self, db_path: Path | None, slot: str) -> dict[str, Any]:
        conn: sqlite3.Connection | None = None
        try:
            conn = self._open_readonly(db_path, slot)
            if conn is None:
                return {"available": False, "doc_count": 0, "path": str(db_path or "")}
            count = int(conn.execute("SELECT count(*) FROM docs").fetchone()[0])
            size_bytes = db_path.stat().st_size if db_path and db_path.is_file() else 0
            return {
                "available": True,
                "doc_count": count,
                "size_bytes": size_bytes,
                "size_mb": round(size_bytes / (1024 * 1024), 2),
                "path": str(db_path),
                "mode": "ro",
            }
        except sqlite3.Error as exc:
            return {"available": False, "doc_count": 0, "error": str(exc)[:120]}
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def kb_stats(self) -> dict[str, Any]:
        """Inspect read-only `strix_kb.db` metadata without modifying it."""
        return self._db_stats(self.kb_db_path, "primary_conn")

    def expanded_kb_stats(self) -> dict[str, Any]:
        """Inspect read-only `strix_ctf_expanded_kb.db` metadata without modifying it."""
        return self._db_stats(self.expanded_kb_db_path, "expanded_conn")

    def knowledge_stats(self) -> dict[str, Any]:
        """Return exact combined knowledge counts across both read-only FTS5 DBs and internal catalogs."""
        primary = self.kb_stats()
        expanded = self.expanded_kb_stats()
        total_fts5 = int(primary.get("doc_count") or 0) + int(expanded.get("doc_count") or 0)
        internal_total = len(SKILLS_CATALOG) + len(METHODOLOGY_CATALOG) + len(PLAYBOOKS) + len(PROTOCOL_FORMAT_REFS)
        return {
            "primary_kb": primary,
            "expanded_kb": expanded,
            "primary_kb_docs": int(primary.get("doc_count") or 0),
            "expanded_kb_docs": int(expanded.get("doc_count") or 0),
            "total_fts5_docs": total_fts5,
            "internal_skills": len(SKILLS_CATALOG),
            "internal_methodologies": len(METHODOLOGY_CATALOG),
            "internal_playbooks": len(PLAYBOOKS),
            "internal_protocol_refs": len(PROTOCOL_FORMAT_REFS),
            "internal_catalog_records": internal_total,
            "total_curated_knowledge_records": total_fts5,
            "all_readonly_mode": True,
        }

    def stats(self) -> dict[str, Any]:
        combined = self.knowledge_stats()
        return {
            "index": self.index.stats(),
            "kb": combined["primary_kb"],
            "expanded_kb": combined["expanded_kb"],
            "total_fts5_docs": combined["total_fts5_docs"],
            "total_curated_knowledge_records": combined["total_curated_knowledge_records"],
            "skills": len(SKILLS_CATALOG),
            "methodologies": len(METHODOLOGY_CATALOG),
            "playbooks": len(PLAYBOOKS),
            "protocol_refs": len(PROTOCOL_FORMAT_REFS),
        }
