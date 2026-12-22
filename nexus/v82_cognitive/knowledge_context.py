"""
Hybrid STRIX v8.2 — Phase 8.2.4: Knowledge and Contextual Intelligence Engine.

Provides lightweight, strictly non-executing, in-process knowledge intelligence:
  - Lazy-loaded DuckDB (`duckdb`) analytical queries over isolated copies / synthetic stores.
  - Entity-relationship graph-augmented BM25 + Reciprocal Rank Fusion (RRF) retrieval.
  - Exact & Jaccard near-duplicate detection, provenance verification, and stale-knowledge checks.
  - Strictly project-isolated, credential/PII-scrubbed `BoundedProjectMemory` with bounded storage
    and configurable TTL retention (zero extra permanent database daemons).
  - Zero production SQLite schema mutations; strict namespace separation preserved.
"""
from __future__ import annotations

import hashlib
import math
import re
import threading
import time
from collections import Counter, OrderedDict, defaultdict
from pathlib import Path
from typing import Any

from nexus.v82_cognitive._lazy_deps import (
    contains_sensitive_material,
    lazy_import,
    proc_memory_mib,
    redact_text,
)

_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{2,80}$")
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,40}")
_CWE_RE = re.compile(r"\bCWE-(\d{1,5})\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-(199\d|20[0-3]\d)-(\d{4,7})\b", re.IGNORECASE)

# Subset of deprecated MITRE CWEs flagged as stale mappings
DEPRECATED_CWES = frozenset({
    "CWE-216", "CWE-217", "CWE-218", "CWE-225", "CWE-247", "CWE-249",
    "CWE-292", "CWE-365", "CWE-373", "CWE-377", "CWE-391", "CWE-423",
    "CWE-1187", "CWE-132", "CWE-1324",
})


class BoundedProjectMemory:
    """
    Bounded, strictly project-isolated ephemeral analytical memory.

    Security invariants:
      - Rejects credentials, API keys, private keys, and PII (email/SSN) before storage.
      - Strict `project_id` namespace partitioning (zero cross-project retrieval).
      - Bounded entry count, byte budget, and configurable TTL retention.
      - Pure in-process memory (zero background daemons or unbounded disk growth).
    """

    def __init__(
        self,
        *,
        max_entries_per_project: int = 128,
        max_bytes_per_project: int = 262_144,
        max_projects: int = 64,
        default_ttl_sec: float = 1800.0,
    ) -> None:
        self.max_entries_per_project = max(1, int(max_entries_per_project))
        self.max_bytes_per_project = max(1024, int(max_bytes_per_project))
        self.max_projects = max(1, int(max_projects))
        self.default_ttl_sec = max(1.0, float(default_ttl_sec))
        self._lock = threading.Lock()
        self._projects: OrderedDict[str, OrderedDict[str, dict[str, Any]]] = OrderedDict()
        self._bytes_by_project: dict[str, int] = defaultdict(int)
        self.rejected_sensitive_count = 0
        self.evictions_count = 0

    def _validate_pid(self, project_id: str) -> str:
        pid = str(project_id or "").strip()
        if not _PROJECT_ID_RE.fullmatch(pid):
            raise ValueError(f"Invalid project_id for isolated memory: {pid!r}")
        return pid

    def _purge_expired(self, pid: str, now: float) -> None:
        bucket = self._projects.get(pid)
        if not bucket:
            return
        expired = [k for k, v in bucket.items() if now > v["expires_at"]]
        for k in expired:
            rec = bucket.pop(k)
            self._bytes_by_project[pid] = max(0, self._bytes_by_project[pid] - rec["size_bytes"])

    def put(
        self,
        project_id: str,
        key: str,
        content: str,
        *,
        provenance: str = "observed",
        citations: list[str] | None = None,
        ttl_sec: float | None = None,
    ) -> dict[str, Any]:
        pid = self._validate_pid(project_id)
        k = str(key or "").strip()[:120]
        if not k:
            raise ValueError("Memory key cannot be empty")
        text = str(content or "")
        sensitive, hits = contains_sensitive_material(text)
        if sensitive:
            self.rejected_sensitive_count += 1
            return {
                "stored": False,
                "reason": "sensitive_or_pii_rejected",
                "matched_categories": hits,
                "project_id": pid,
            }
        rec_bytes = len(text.encode("utf-8"))
        if rec_bytes > self.max_bytes_per_project // 2:
            return {"stored": False, "reason": "entry_exceeds_max_budget", "project_id": pid}

        now = time.monotonic()
        eff_ttl = max(1.0, float(ttl_sec if ttl_sec is not None else self.default_ttl_sec))
        entry = {
            "key": k,
            "project_id": pid,
            "content": text,
            "provenance": str(provenance or "observed"),
            "citations": [str(c) for c in (citations or []) if c][:16],
            "size_bytes": rec_bytes,
            "created_at": now,
            "expires_at": now + eff_ttl,
        }

        with self._lock:
            if pid not in self._projects:
                while len(self._projects) >= self.max_projects:
                    old_pid, _ = self._projects.popitem(last=False)
                    self._bytes_by_project.pop(old_pid, None)
                    self.evictions_count += 1
                self._projects[pid] = OrderedDict()
            else:
                self._projects.move_to_end(pid)

            self._purge_expired(pid, now)
            bucket = self._projects[pid]
            if k in bucket:
                old = bucket.pop(k)
                self._bytes_by_project[pid] = max(0, self._bytes_by_project[pid] - old["size_bytes"])

            while len(bucket) >= self.max_entries_per_project or (self._bytes_by_project[pid] + rec_bytes) > self.max_bytes_per_project:
                if not bucket:
                    break
                _, old = bucket.popitem(last=False)
                self._bytes_by_project[pid] = max(0, self._bytes_by_project[pid] - old["size_bytes"])
                self.evictions_count += 1

            bucket[k] = entry
            self._bytes_by_project[pid] += rec_bytes

        return {"stored": True, "project_id": pid, "key": k, "size_bytes": rec_bytes}

    def query(self, project_id: str, query_text: str, *, top_k: int = 5) -> list[dict[str, Any]]:
        pid = self._validate_pid(project_id)
        q_tokens = set(_TOKEN_RE.findall(query_text.lower()))
        now = time.monotonic()
        with self._lock:
            self._purge_expired(pid, now)
            bucket = self._projects.get(pid)
            if not bucket:
                return []
            scored = []
            for rec in bucket.values():
                d_tokens = set(_TOKEN_RE.findall(rec["content"].lower()))
                overlap = len(q_tokens & d_tokens)
                if overlap > 0 or not q_tokens:
                    score = overlap / max(1, len(q_tokens))
                    scored.append((score, rec))
            scored.sort(key=lambda x: (-x[0], -x[1]["created_at"]))
            return [
                {
                    "key": r["key"],
                    "project_id": r["project_id"],
                    "content": r["content"],
                    "provenance": r["provenance"],
                    "citations": list(r["citations"]),
                    "score": round(sc, 4),
                }
                for sc, r in scored[:top_k]
            ]

    def clear_project(self, project_id: str) -> None:
        pid = self._validate_pid(project_id)
        with self._lock:
            self._projects.pop(pid, None)
            self._bytes_by_project.pop(pid, None)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "projects_active": len(self._projects),
                "max_projects": self.max_projects,
                "total_entries": sum(len(b) for b in self._projects.values()),
                "total_bytes": sum(self._bytes_by_project.values()),
                "max_entries_per_project": self.max_entries_per_project,
                "max_bytes_per_project": self.max_bytes_per_project,
                "default_ttl_sec": self.default_ttl_sec,
                "rejected_sensitive_count": self.rejected_sensitive_count,
                "evictions_count": self.evictions_count,
            }


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall((text or "").lower())


def _extract_entities(doc: dict[str, Any]) -> set[str]:
    txt = f"{doc.get('title', '')} {doc.get('content', '')} {doc.get('cwe', '')}"
    ents: set[str] = set()
    for m in _CWE_RE.findall(txt):
        ents.add(f"CWE-{m}")
    for y, n in _CVE_RE.findall(txt):
        ents.add(f"CVE-{y}-{n}")
    for tag in (doc.get("tags") or []):
        if tag:
            ents.add(str(tag).lower())
    return ents


class KnowledgeContextEngine:
    """
    Lightweight, relationship-aware hybrid retrieval (BM25 + entity-graph expansion + RRF),
    duplicate & staleness detection, and lazy DuckDB analytical querying.
    """

    def __init__(self, documents: list[dict[str, Any]]) -> None:
        self.documents = list(documents)
        self._doc_by_id: dict[str, dict[str, Any]] = {}
        self._doc_tokens: dict[str, list[str]] = {}
        self._doc_tf: dict[str, Counter[str]] = {}
        self._df: Counter[str] = Counter()
        self._entity_to_docs: dict[str, set[str]] = defaultdict(set)
        self._doc_entities: dict[str, set[str]] = {}
        self._avg_dl = 1.0
        self._build_index()

    def _build_index(self) -> None:
        total_len = 0
        for idx, doc in enumerate(self.documents):
            did = str(doc.get("doc_id") or f"DOC-{idx:04d}")
            doc_copy = dict(doc)
            doc_copy["doc_id"] = did
            self._doc_by_id[did] = doc_copy
            txt = f"{doc_copy.get('title', '')} {doc_copy.get('content', '')} {doc_copy.get('cwe', '')} {' '.join(doc_copy.get('tags') or [])}"
            toks = _tokenize(txt)
            self._doc_tokens[did] = toks
            tf = Counter(toks)
            self._doc_tf[did] = tf
            for t in tf:
                self._df[t] += 1
            total_len += len(toks)
            ents = _extract_entities(doc_copy)
            self._doc_entities[did] = ents
            for e in ents:
                self._entity_to_docs[e].add(did)
        self._avg_dl = total_len / max(1, len(self._doc_by_id))

    def _bm25_rank(self, query: str, *, namespace: str | None = None, k1: float = 1.5, b: float = 0.75) -> list[tuple[str, float]]:
        q_toks = _tokenize(query)
        n_docs = max(1, len(self._doc_by_id))
        scores: list[tuple[str, float]] = []
        for did, doc in self._doc_by_id.items():
            if namespace and doc.get("namespace") != namespace:
                continue
            tf = self._doc_tf[did]
            dl = len(self._doc_tokens[did]) or 1
            s = 0.0
            for qt in q_toks:
                f = tf.get(qt, 0)
                if f == 0:
                    continue
                df = self._df.get(qt, 0)
                idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
                s += idf * (f * (k1 + 1.0)) / (f + k1 * (1.0 - b + b * dl / self._avg_dl))
            if s > 0.0:
                scores.append((did, s))
        scores.sort(key=lambda x: (-x[1], x[0]))
        return scores

    def retrieve(
        self,
        query: str,
        *,
        top_k: int = 5,
        namespace: str | None = None,
        use_graph_rrf: bool = True,
    ) -> list[dict[str, Any]]:
        bm25 = self._bm25_rank(query, namespace=namespace)
        if not use_graph_rrf:
            chosen = bm25[:top_k]
            return [self._format_hit(did, sc, "bm25_only") for did, sc in chosen]

        # Entity-graph expansion rank: match entities explicitly in query + 1-hop shared entities from top-3 BM25
        q_ents = _extract_entities({"title": query, "content": query, "tags": _tokenize(query)})
        seed_docs = [did for did, _ in bm25[:3]]
        seed_ents = set(q_ents)
        for sd in seed_docs:
            seed_ents |= self._doc_entities.get(sd, set())

        graph_scores: list[tuple[str, float]] = []
        for did, doc in self._doc_by_id.items():
            if namespace and doc.get("namespace") != namespace:
                continue
            d_ents = self._doc_entities.get(did, set())
            if not d_ents:
                continue
            direct_hit = len(q_ents & d_ents) * 2.0
            hop_hit = len(seed_ents & d_ents) * 0.5
            gsc = direct_hit + hop_hit
            if gsc > 0.0:
                graph_scores.append((did, gsc))
        graph_scores.sort(key=lambda x: (-x[1], x[0]))

        # Reciprocal Rank Fusion (k=60)
        rrf: dict[str, float] = defaultdict(float)
        for rank, (did, _) in enumerate(bm25[:25], start=1):
            rrf[did] += 1.0 / (60.0 + rank)
        for rank, (did, _) in enumerate(graph_scores[:25], start=1):
            rrf[did] += 0.75 / (60.0 + rank)

        fused = sorted(rrf.items(), key=lambda x: (-x[1], x[0]))[:top_k]
        return [self._format_hit(did, sc, "hybrid_bm25_graph_rrf") for did, sc in fused]

    def _format_hit(self, did: str, score: float, mode: str) -> dict[str, Any]:
        doc = self._doc_by_id[did]
        return {
            "doc_id": did,
            "title": redact_text(str(doc.get("title") or "")),
            "namespace": str(doc.get("namespace") or "defensive_kb"),
            "source": str(doc.get("source") or ""),
            "license": str(doc.get("license") or "NOASSERTION"),
            "citation": str(doc.get("citation") or f"{doc.get('source', 'kb')}:{did}"),
            "cwe": str(doc.get("cwe") or ""),
            "entities": sorted(self._doc_entities.get(did, ())),
            "score": round(score, 6),
            "retrieval_mode": mode,
        }

    def detect_duplicates_and_staleness(
        self,
        *,
        stale_before_year: int = 2021,
        near_dup_threshold: float = 0.75,
        max_near_dup_docs: int = 500,
    ) -> dict[str, Any]:
        exact_hashes: dict[str, list[str]] = defaultdict(list)
        doc_hash: dict[str, str] = {}
        stale_docs: list[dict[str, Any]] = []
        deprecated_cwe_docs: list[dict[str, Any]] = []
        missing_provenance: list[str] = []

        for did, doc in self._doc_by_id.items():
            norm = re.sub(r"\s+", " ", str(doc.get("content") or "").strip().lower())
            h = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
            exact_hashes[h].append(did)
            doc_hash[did] = h
            if not doc.get("source") or not doc.get("citation"):
                missing_provenance.append(did)
            yr = int(doc.get("year") or 2026)
            if yr < stale_before_year:
                stale_docs.append({"doc_id": did, "year": yr, "title": str(doc.get("title") or "")[:100]})
            cwes = {e for e in self._doc_entities.get(did, ()) if e.startswith("CWE-")}
            dep = sorted(cwes & DEPRECATED_CWES)
            if dep:
                deprecated_cwe_docs.append({"doc_id": did, "deprecated_cwes": dep})

        exact_dups = [ids for ids in exact_hashes.values() if len(ids) > 1]

        # Bounded Jaccard near-duplicate detection over normalized content token sets (excludes exact duplicates)
        thr = max(0.1, min(0.999, float(near_dup_threshold)))
        doc_ids = sorted(self._doc_by_id.keys())[: max(1, int(max_near_dup_docs))]
        token_sets = {did: set(_tokenize(str(self._doc_by_id[did].get("content") or ""))) for did in doc_ids}
        near_dups: list[dict[str, Any]] = []
        for i in range(len(doc_ids)):
            da = doc_ids[i]
            sa = token_sets[da]
            if not sa:
                continue
            for j in range(i + 1, len(doc_ids)):
                db = doc_ids[j]
                if doc_hash[da] == doc_hash[db]:
                    continue  # already captured in exact_duplicate_groups
                sb = token_sets[db]
                if not sb:
                    continue
                union_len = len(sa | sb)
                if union_len == 0:
                    continue
                sim = len(sa & sb) / union_len
                if sim >= thr:
                    near_dups.append({
                        "doc_id_a": da,
                        "doc_id_b": db,
                        "jaccard_similarity": round(sim, 4),
                    })
                    if len(near_dups) >= 50:
                        break
            if len(near_dups) >= 50:
                break

        return {
            "total_documents": len(self._doc_by_id),
            "exact_duplicate_groups_count": len(exact_dups),
            "exact_duplicate_groups": exact_dups[:25],
            "near_duplicate_threshold": thr,
            "near_duplicate_pairs_count": len(near_dups),
            "near_duplicate_pairs": near_dups[:25],
            "stale_documents_count": len(stale_docs),
            "stale_documents": stale_docs[:25],
            "deprecated_cwe_documents_count": len(deprecated_cwe_docs),
            "deprecated_cwe_documents": deprecated_cwe_docs[:25],
            "missing_provenance_count": len(missing_provenance),
        }

    def run_duckdb_analytics(self) -> dict[str, Any]:
        """Use lazy-loaded DuckDB in-process (:memory:) to aggregate knowledge provenance & namespace quality."""
        duckdb = lazy_import("duckdb")
        if duckdb is None:
            return {"duckdb_available": False, "rows_analyzed": len(self._doc_by_id)}
        t0 = time.monotonic()
        con = duckdb.connect(":memory:")
        try:
            con.execute(
                "CREATE TABLE docs (doc_id VARCHAR, namespace VARCHAR, source VARCHAR, license VARCHAR, cwe VARCHAR, year INTEGER)"
            )
            rows = [
                (
                    did,
                    str(d.get("namespace") or "defensive_kb"),
                    str(d.get("source") or ""),
                    str(d.get("license") or "NOASSERTION"),
                    str(d.get("cwe") or ""),
                    int(d.get("year") or 2026),
                )
                for did, d in self._doc_by_id.items()
            ]
            con.executemany("INSERT INTO docs VALUES (?, ?, ?, ?, ?, ?)", rows)
            by_ns = con.execute(
                "SELECT namespace, COUNT(*) AS cnt, COUNT(DISTINCT cwe) AS unique_cwes, MIN(year) AS oldest_year FROM docs GROUP BY namespace ORDER BY cnt DESC"
            ).fetchall()
            by_lic = con.execute(
                "SELECT license, COUNT(*) AS cnt FROM docs GROUP BY license ORDER BY cnt DESC"
            ).fetchall()
        finally:
            con.close()
        return {
            "duckdb_available": True,
            "duckdb_version": getattr(duckdb, "__version__", "unknown"),
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "rows_analyzed": len(rows),
            "by_namespace": [{"namespace": r[0], "count": r[1], "unique_cwes": r[2], "oldest_year": r[3]} for r in by_ns],
            "by_license": [{"license": r[0], "count": r[1]} for r in by_lic],
        }

    def evaluate_retrieval_benchmark(
        self,
        queries: list[dict[str, Any]],
        *,
        k: int = 5,
        use_graph_rrf: bool = True,
    ) -> dict[str, Any]:
        p1_list, p3_list, p5_list, rec_list, mrr_list, cit_ok_list, lat_ms = [], [], [], [], [], [], []
        namespace_leaks = 0
        for q in queries:
            qtxt = str(q["query"])
            expected = set(q["relevant_doc_ids"])
            ns = q.get("namespace")
            t0 = time.monotonic()
            hits = self.retrieve(qtxt, top_k=k, namespace=ns, use_graph_rrf=use_graph_rrf)
            lat_ms.append((time.monotonic() - t0) * 1000.0)
            hit_ids = [h["doc_id"] for h in hits]
            if ns and any(h["namespace"] != ns for h in hits):
                namespace_leaks += 1
            p1 = 1.0 if (hit_ids[:1] and hit_ids[0] in expected) else 0.0
            p3 = sum(1 for x in hit_ids[:3] if x in expected) / max(1, min(3, len(expected)))
            p5 = sum(1 for x in hit_ids[:k] if x in expected) / max(1, min(k, len(expected)))
            rec = sum(1 for x in hit_ids if x in expected) / max(1, len(expected))
            rr = 0.0
            for idx, hid in enumerate(hit_ids, start=1):
                if hid in expected:
                    rr = 1.0 / idx
                    break
            cit_ok = 1.0 if all(bool(h.get("citation")) and h["doc_id"] in self._doc_by_id for h in hits) else 0.0
            p1_list.append(p1)
            p3_list.append(p3)
            p5_list.append(p5)
            rec_list.append(rec)
            mrr_list.append(rr)
            cit_ok_list.append(cit_ok)

        n = max(1, len(queries))
        lat_sorted = sorted(lat_ms)
        med_lat = lat_sorted[len(lat_sorted) // 2] if lat_sorted else 0.0
        return {
            "mode": "hybrid_bm25_graph_rrf" if use_graph_rrf else "bm25_only",
            "queries_count": len(queries),
            "precision_at_1": round(sum(p1_list) / n, 4),
            "precision_at_3": round(sum(p3_list) / n, 4),
            "precision_at_5": round(sum(p5_list) / n, 4),
            "recall_at_5": round(sum(rec_list) / n, 4),
            "mrr": round(sum(mrr_list) / n, 4),
            "citation_accuracy": round(sum(cit_ok_list) / n, 4),
            "namespace_leaks": namespace_leaks,
            "median_latency_ms": round(med_lat, 3),
            "process_memory": proc_memory_mib(),
        }
