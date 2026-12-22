#!/usr/bin/env python3
"""
STRIX CTF Intelligence Architecture — Pure-Python Hybrid Semantic Search
(`intelligence/semantic_search.py`).

Implements a fast zero-dependency BM25 + TF-IDF cosine similarity hybrid index
with a bounded LRU query cache (`OrderedDict`).
"""
from __future__ import annotations

import math
import re
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any

_TOKEN_RX = re.compile(r"[a-z0-9][a-z0-9_./+-]{1,}", re.IGNORECASE)
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "has", "have", "had", "not", "but", "you", "your", "can", "may", "will",
    "into", "onto", "when", "where", "which", "while", "only", "also", "more",
    "than", "then", "them", "they", "their", "there", "such", "some", "any",
    "all", "each", "both", "one", "two", "use", "using", "used", "via", "per",
    "its", "out", "over", "under", "after", "before", "without", "within",
})


def _stem(tok: str) -> str:
    if len(tok) > 5 and tok.endswith("ing"):
        return tok[:-3]
    if len(tok) > 4 and tok.endswith("ed"):
        return tok[:-2]
    if len(tok) > 5 and tok.endswith("tion"):
        return tok[:-4]
    if len(tok) > 4 and tok.endswith("es") and not tok.endswith(("aes", "des", "ses")):
        return tok[:-2]
    if len(tok) > 4 and tok.endswith("s") and not tok.endswith("ss"):
        return tok[:-1]
    return tok


def tokenize(text: str) -> list[str]:
    """Tokenize text preserving technical identifiers and adding lightweight stems."""
    if not text:
        return []
    tokens: list[str] = []
    for raw in _TOKEN_RX.findall(text.lower()):
        cleaned = raw.strip("._+-/")
        if len(cleaned) < 2 or cleaned in _STOPWORDS:
            continue
        tokens.append(cleaned)
        # Split compound identifiers like `sql_injection` or `http/2`
        if any(sep in cleaned for sep in ("_", "/", ".")):
            for part in re.split(r"[_/.]+", cleaned):
                if len(part) >= 2 and part not in _STOPWORDS:
                    tokens.append(part)
        st = _stem(cleaned)
        if st != cleaned and len(st) >= 2:
            tokens.append(st)
    return tokens


@dataclass
class SearchDocument:
    doc_id: str
    kind: str
    category: str
    title: str
    text: str
    payload: dict[str, Any] = field(default_factory=dict)


class HybridSearchIndex:
    """BM25 + TF-IDF cosine hybrid search index with bounded LRU cache."""

    def __init__(
        self,
        *,
        k1: float = 1.5,
        b: float = 0.75,
        bm25_weight: float = 0.62,
        cosine_weight: float = 0.38,
        max_cache_size: int = 256,
    ) -> None:
        self.k1 = float(k1)
        self.b = float(b)
        self.bm25_weight = float(bm25_weight)
        self.cosine_weight = float(cosine_weight)
        self.max_cache_size = max(16, int(max_cache_size))

        self._docs: list[SearchDocument] = []
        self._doc_lens: list[int] = []
        self._doc_tfs: list[Counter[str]] = []
        self._doc_norms: list[float] = []
        self._postings: dict[str, list[tuple[int, int]]] = {}
        self._idf: dict[str, float] = {}
        self._avg_dl: float = 0.0
        self._cache: OrderedDict[tuple[str, str, str, int], list[dict[str, Any]]] = OrderedDict()
        self._cache_hits = 0
        self._cache_misses = 0

    def build(self, documents: list[SearchDocument]) -> None:
        """Build inverted index, IDF table, and L2-normalized TF-IDF document vectors."""
        self._docs = list(documents)
        self._doc_lens = []
        self._doc_tfs = []
        self._postings = {}
        self._idf = {}
        self._cache.clear()

        n = len(self._docs)
        if n == 0:
            self._avg_dl = 0.0
            self._doc_norms = []
            return

        total_len = 0
        df: Counter[str] = Counter()
        for idx, doc in enumerate(self._docs):
            # Weight title tokens twice for stronger precision
            toks = tokenize(doc.title) * 2 + tokenize(doc.text)
            tf = Counter(toks)
            dl = len(toks)
            total_len += dl
            self._doc_lens.append(dl)
            self._doc_tfs.append(tf)
            for term, count in tf.items():
                self._postings.setdefault(term, []).append((idx, count))
                df[term] += 1

        self._avg_dl = total_len / max(n, 1)
        for term, doc_freq in df.items():
            # BM25+ non-negative IDF variant
            self._idf[term] = math.log(1.0 + (n - doc_freq + 0.5) / (doc_freq + 0.5))

        self._doc_norms = []
        for tf in self._doc_tfs:
            sq = 0.0
            for term, count in tf.items():
                w = (1.0 + math.log(count)) * self._idf.get(term, 0.0)
                sq += w * w
            self._doc_norms.append(math.sqrt(sq) if sq > 0.0 else 1.0)

    def search(
        self,
        query: str,
        *,
        kind: str | None = None,
        category: str | None = None,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Execute hybrid BM25 + TF-IDF cosine search with LRU caching."""
        q_clean = str(query or "").strip()
        if not q_clean or not self._docs:
            return []
        kind_norm = (kind or "").strip().lower()
        cat_norm = (category or "").strip().lower()
        lim = max(1, min(100, int(limit)))

        cache_key = (q_clean.lower(), kind_norm, cat_norm, lim)
        if cache_key in self._cache:
            self._cache.move_to_end(cache_key)
            self._cache_hits += 1
            return list(self._cache[cache_key])
        self._cache_misses += 1

        q_toks = tokenize(q_clean)
        if not q_toks:
            return []
        q_tf = Counter(q_toks)
        q_norm_sq = 0.0
        for term, cnt in q_tf.items():
            w = (1.0 + math.log(cnt)) * self._idf.get(term, 0.0)
            q_norm_sq += w * w
        q_norm = math.sqrt(q_norm_sq) if q_norm_sq > 0.0 else 1.0

        bm25_scores: dict[int, float] = {}
        cos_dots: dict[int, float] = {}
        avg_dl = self._avg_dl or 1.0

        for term, q_cnt in q_tf.items():
            posting = self._postings.get(term)
            if not posting:
                continue
            idf = self._idf[term]
            qw = (1.0 + math.log(q_cnt)) * idf
            for doc_idx, tf in posting:
                doc = self._docs[doc_idx]
                if kind_norm and doc.kind.lower() != kind_norm:
                    continue
                if cat_norm and doc.category.lower() != cat_norm:
                    continue
                dl = self._doc_lens[doc_idx]
                denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / avg_dl))
                bm25_scores[doc_idx] = bm25_scores.get(doc_idx, 0.0) + idf * ((tf * (self.k1 + 1.0)) / max(denom, 1e-9))
                dw = (1.0 + math.log(tf)) * idf
                cos_dots[doc_idx] = cos_dots.get(doc_idx, 0.0) + qw * dw

        if not bm25_scores:
            return []

        max_bm25 = max(bm25_scores.values()) or 1.0
        ranked: list[tuple[float, float, float, int]] = []
        for doc_idx, bscore in bm25_scores.items():
            b_norm = bscore / max_bm25
            cscore = cos_dots.get(doc_idx, 0.0) / (q_norm * self._doc_norms[doc_idx])
            hybrid = self.bm25_weight * b_norm + self.cosine_weight * cscore
            ranked.append((hybrid, bscore, cscore, doc_idx))

        ranked.sort(key=lambda x: (-x[0], self._docs[x[3]].doc_id))
        results: list[dict[str, Any]] = []
        for hybrid, bscore, cscore, doc_idx in ranked[:lim]:
            doc = self._docs[doc_idx]
            results.append(
                {
                    "doc_id": doc.doc_id,
                    "kind": doc.kind,
                    "category": doc.category,
                    "title": doc.title,
                    "score": round(hybrid, 4),
                    "bm25_score": round(bscore, 4),
                    "cosine_score": round(cscore, 4),
                    "source": "internal_catalog",
                    "payload": doc.payload,
                }
            )

        self._cache[cache_key] = results
        if len(self._cache) > self.max_cache_size:
            self._cache.popitem(last=False)
        return list(results)

    def stats(self) -> dict[str, Any]:
        return {
            "total_documents": len(self._docs),
            "vocab_size": len(self._idf),
            "cache_size": len(self._cache),
            "cache_max_size": self.max_cache_size,
            "cache_hits": self._cache_hits,
            "cache_misses": self._cache_misses,
        }
