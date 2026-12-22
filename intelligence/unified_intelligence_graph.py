#!/usr/bin/env python3
"""
STRIX CTF Intelligence Architecture — Unified Intelligence Graph
(`intelligence/unified_intelligence_graph.py`).

Implements the Section-8 Unified Intelligence Graph connecting the complete chain:
    Challenge -> Category -> TechnicalConcept -> KnowledgeRecord -> Methodology
    -> TTP -> Technique -> Skill -> SpecialistProfile -> Tool -> Observation
    -> VerifierProfile -> Conclusion

Performance & Safety Guarantees:
  - Lazy catalog loading (< 50 ms module import; never loads 25k+ DB rows into RAM).
  - Read-only FTS5 BM25 backing queries across BOTH `strix_kb.db` and
    `strix_ctf_expanded_kb.db` (`?mode=ro`).
  - SHA-256 content-hash deduplication (`detect_duplicate_records()`).
  - Strict token-bounded context assembly (`build_compact_prompt_context(..., max_tokens=...)`).
"""
from __future__ import annotations

import collections
import hashlib
import re
from typing import Any

CHAIN_NODE_TYPES: tuple[str, ...] = (
    "Challenge",
    "Category",
    "TechnicalConcept",
    "KnowledgeRecord",
    "Methodology",
    "TTP",
    "Technique",
    "Skill",
    "SpecialistProfile",
    "Tool",
    "Observation",
    "VerifierProfile",
    "Conclusion",
)

_TOKEN_RX = re.compile(r"[a-z0-9]{2,}")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(" ".join(str(text or "").split()).encode("utf-8")).hexdigest()


def _make_node(
    node_id: str,
    node_type: str,
    label: str,
    *,
    category: str = "",
    source: str = "internal",
    confidence_tier: str = "curated_reference",
    freshness: str = "current_session",
    text_for_hash: str = "",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "node_id": node_id,
        "node_type": node_type,
        "label": str(label)[:200],
        "category": category or "miscellaneous",
        "source": source,
        "confidence_tier": confidence_tier,
        "freshness": freshness,
        "content_sha256": _sha256_text(f"{node_type}|{label}|{text_for_hash}"),
        "metadata": dict(metadata or {}),
    }


def _make_edge(
    src: str,
    dst: str,
    edge_type: str,
    *,
    weight: float = 1.0,
    source: str = "unified_intelligence_graph",
    confidence_tier: str = "deterministic_link",
) -> dict[str, Any]:
    return {
        "src": src,
        "dst": dst,
        "edge_type": edge_type,
        "weight": round(float(weight), 3),
        "source": source,
        "confidence_tier": confidence_tier,
    }


class UnifiedIntelligenceGraph:
    """Lazy, memory-bounded Section-8 Unified Intelligence Graph."""

    def __init__(self) -> None:
        self._loaded = False
        self._nodes: dict[str, dict[str, Any]] = {}
        self._adj: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
        self._edges: list[dict[str, Any]] = []
        self._retriever: Any | None = None
        self._classifier: Any | None = None

    def _add_node(self, node: dict[str, Any]) -> None:
        nid = node["node_id"]
        if nid not in self._nodes:
            self._nodes[nid] = node

    def _add_edge(self, edge: dict[str, Any]) -> None:
        self._edges.append(edge)
        self._adj[edge["src"]].append(edge)

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True

        # 1. Categories + Skills + Methodologies + Playbooks + Protocol Refs (TechnicalConcept)
        try:
            from intelligence.skills_catalog import SKILLS_CATALOG, SPECIALIZATIONS
            for cat in SPECIALIZATIONS:
                self._add_node(
                    _make_node(
                        f"cat:{cat}",
                        "Category",
                        cat.replace("_", " ").title(),
                        category=cat,
                        source="skills_catalog",
                        confidence_tier="canonical_taxonomy",
                        text_for_hash=f"category:{cat}",
                    )
                )
            for sk in SKILLS_CATALOG:
                nid = f"skill:{sk['skill_id']}"
                self._add_node(
                    _make_node(
                        nid,
                        "Skill",
                        sk["title"],
                        category=sk["category"],
                        source="skills_catalog",
                        confidence_tier="canonical_verified",
                        text_for_hash=f"{sk['skill_id']}:{sk['technical_procedure']}",
                        metadata={"subtopic": sk["subtopic"], "difficulty": sk["difficulty"], "tools": list(sk["applicable_tools"])[:6]},
                    )
                )
                self._add_edge(_make_edge(f"cat:{sk['category']}", nid, "HAS_SKILL", weight=0.9))
                # Deterministic Technique node per unique subtopic within category
                tech_id = f"tech:{sk['category']}:{sk['subtopic']}"
                if tech_id not in self._nodes:
                    self._add_node(
                        _make_node(
                            tech_id,
                            "Technique",
                            f"{sk['category']}: {sk['subtopic'].replace('_', ' ')}",
                            category=sk["category"],
                            source="skills_catalog",
                            confidence_tier="derived_taxonomy",
                            text_for_hash=tech_id,
                        )
                    )
                    self._add_edge(_make_edge(f"cat:{sk['category']}", tech_id, "GROUPS_TECHNIQUE", weight=0.8))
                self._add_edge(_make_edge(tech_id, nid, "REALIZED_BY_SKILL", weight=0.95))
        except Exception:
            pass

        try:
            from intelligence.methodology_engine import METHODOLOGY_CATALOG
            for m in METHODOLOGY_CATALOG:
                mid = f"mth:{m['methodology_id']}"
                self._add_node(
                    _make_node(
                        mid,
                        "Methodology",
                        m["title"],
                        category=m["category"],
                        source="methodology_engine",
                        confidence_tier="canonical_verified",
                        text_for_hash=f"{m['methodology_id']}:{m['objective']}",
                        metadata={"subtopic": m["subtopic"], "steps": list(m["investigation_steps"][:3])},
                    )
                )
                self._add_edge(_make_edge(f"cat:{m['category']}", mid, "GUIDED_BY_METHODOLOGY", weight=0.9))
                for sid in (m.get("skill_ids") or [])[:4]:
                    self._add_edge(_make_edge(mid, f"skill:{sid}", "USES_SKILL", weight=0.85))
                tech_id = f"tech:{m['category']}:{m['subtopic']}"
                if tech_id in self._nodes:
                    self._add_edge(_make_edge(mid, tech_id, "APPLIES_TECHNIQUE", weight=0.85))
        except Exception:
            pass

        try:
            from intelligence.protocol_format_refs import PROTOCOL_FORMAT_REFS
            for ref in PROTOCOL_FORMAT_REFS:
                cid = f"concept:{ref['ref_id']}"
                self._add_node(
                    _make_node(
                        cid,
                        "TechnicalConcept",
                        f"{ref['name']} ({ref['spec_identifier']})",
                        category=ref["category"],
                        source="protocol_format_refs",
                        confidence_tier="ietf_iso_reference",
                        text_for_hash=f"{ref['ref_id']}:{ref['spec_identifier']}:{ref['magic_hex']}",
                        metadata={"kind": ref["kind"], "magic_hex": ref["magic_hex"], "spec": ref["spec_identifier"]},
                    )
                )
                self._add_edge(_make_edge(f"cat:{ref['category']}", cid, "DEFINES_CONCEPT", weight=0.9))
        except Exception:
            pass

        # 2. TTP taxonomy (optional lazy module from sibling agent, else compact defensive defaults)
        ttp_loaded = False
        try:
            import intelligence.ttp_taxonomy as ttp_mod  # type: ignore
            items = getattr(ttp_mod, "TTP_CATALOG", None) or getattr(ttp_mod, "TTPS", None) or []
            for item in items[:200]:
                tid = str(item.get("ttp_id") or item.get("id") or "")
                tcat = str(item.get("category") or "miscellaneous")
                tname = str(item.get("name") or item.get("title") or tid)
                if tid:
                    nid = f"ttp:{tid}"
                    self._add_node(
                        _make_node(
                            nid, "TTP", tname, category=tcat, source="ttp_taxonomy",
                            confidence_tier="framework_mapping", text_for_hash=f"{tid}:{tname}",
                        )
                    )
                    self._add_edge(_make_edge(f"cat:{tcat}", nid, "MAPS_TO_TTP", weight=0.8))
                    ttp_loaded = True
        except Exception:
            pass
        if not ttp_loaded:
            for tid, cat, label in (
                ("TTP-DEF-WEB", "web_security", "OWASP Web Input & Encoding Boundary"),
                ("TTP-DEF-API", "api_security", "OWASP API AuthN/AuthZ & Schema Integrity"),
                ("TTP-DEF-CRY", "cryptography", "Cryptographic Parameter & Mode Verification"),
                ("TTP-DEF-REV", "reverse_engineering", "Static Binary & Bytecode Inspection"),
                ("TTP-DEF-BIN", "binary_analysis", "Memory Safety & Mitigation Auditing"),
                ("TTP-DEF-FOR", "digital_forensics", "Artifact Integrity & Timeline Correlation"),
                ("TTP-DEF-STG", "steganography", "Container Overlay & Signal Inspection"),
                ("TTP-DEF-NET", "network_forensics", "Protocol Dissection & Flow Analysis"),
                ("TTP-DEF-OSI", "osint", "Passive Attribution & Provenance Hygiene"),
                ("TTP-DEF-AI", "ai_security", "MITRE ATLAS Prompt & Tool-Boundary Defense"),
                ("TTP-DEF-CLD", "cloud_security", "Cloud IAM Least-Privilege & Config Audit"),
                ("TTP-DEF-CNT", "container_security", "OCI Supply-Chain & Sandbox Hardening"),
                ("TTP-DEF-PRG", "programming", "Safe Parsing, Typing & AST Verification"),
                ("TTP-DEF-MTH", "mathematics", "Exact Modular, Lattice & SMT Verification"),
                ("TTP-DEF-MSC", "miscellaneous", "Multi-Domain CTF Triage & Verification"),
            ):
                nid = f"ttp:{tid}"
                self._add_node(
                    _make_node(
                        nid, "TTP", label, category=cat, source="defensive_taxonomy_builtin",
                        confidence_tier="framework_mapping", text_for_hash=f"{tid}:{label}",
                    )
                )
                self._add_edge(_make_edge(f"cat:{cat}", nid, "MAPS_TO_TTP", weight=0.8))

        # 3. Tools (315)
        try:
            from intelligence.tool_intelligence import TOOL_INTELLIGENCE_CATALOG
            for t in TOOL_INTELLIGENCE_CATALOG:
                tid = f"tool:{t['tool_id']}"
                prim_cat = t["categories"][0] if t["categories"] else "miscellaneous"
                self._add_node(
                    _make_node(
                        tid,
                        "Tool",
                        t["name"],
                        category=prim_cat,
                        source="tool_intelligence",
                        confidence_tier="catalog_verified",
                        text_for_hash=f"{t['tool_id']}:{t['name']}:{t['binary_or_module']}",
                        metadata={"tool_pack": t["tool_pack"], "tool_type": t["tool_type"], "execution_mode": t["execution_mode"]},
                    )
                )
                for cat in t["categories"][:3]:
                    self._add_edge(_make_edge(f"cat:{cat}", tid, "SUPPORTED_BY_TOOL", weight=0.75))
        except Exception:
            pass

        # 4. Specialist & Verifier profiles (from 240-specialist registry)
        try:
            from intelligence.specialist_registry_236 import CTFSpecialistRegistry
            reg = CTFSpecialistRegistry()
            for prof in reg.all():
                sid = getattr(prof, "specialist_id", "")
                if not sid:
                    continue
                can_verify = bool(getattr(prof, "can_verify", False))
                ntype = "VerifierProfile" if can_verify else "SpecialistProfile"
                div = str(getattr(prof, "division", "miscellaneous"))
                nid = f"{'ver' if can_verify else 'spec'}:{sid}"
                self._add_node(
                    _make_node(
                        nid,
                        ntype,
                        f"{sid} {getattr(prof, 'name', '')}".strip(),
                        category=div,
                        source="specialist_registry_236",
                        confidence_tier="registry_verified",
                        text_for_hash=f"{sid}:{div}:{ntype}",
                        metadata={"can_verify": can_verify, "division": div},
                    )
                )
        except Exception:
            pass

        # Ensure canonical verifier node always exists
        if not any(n["node_type"] == "VerifierProfile" for n in self._nodes.values()):
            self._add_node(
                _make_node(
                    "ver:CTF-11",
                    "VerifierProfile",
                    "CTF-11 Independent Verification Authority",
                    category="orchestration_planning_verification",
                    source="verification_authority",
                    confidence_tier="registry_verified",
                    text_for_hash="ver:CTF-11",
                )
            )

    def _get_retriever(self) -> Any | None:
        if self._retriever is None:
            try:
                from intelligence.knowledge_retrieval import CTFKnowledgeRetriever
                self._retriever = CTFKnowledgeRetriever()
            except Exception:
                return None
        return self._retriever

    def _get_classifier(self) -> Any | None:
        if self._classifier is None:
            try:
                from intelligence.classification_engine import ChallengeClassificationEngine
                self._classifier = ChallengeClassificationEngine()
            except Exception:
                return None
        return self._classifier

    def search(
        self,
        query: str,
        *,
        node_type: str | None = None,
        category: str | None = None,
        limit: int = 15,
    ) -> list[dict[str, Any]]:
        """Hybrid keyword + FTS5 search with optional node_type and category filters."""
        self._ensure_loaded()
        lim = max(1, min(100, int(limit)))
        nt = (node_type or "").strip()
        cat = (category or "").strip().lower()
        q_tokens = _TOKEN_RX.findall(str(query or "").lower())

        scored: list[tuple[float, dict[str, Any]]] = []
        if nt != "KnowledgeRecord":
            for node in self._nodes.values():
                if nt and node["node_type"].lower() != nt.lower():
                    continue
                if cat and node["category"].lower() != cat and cat not in node["category"].lower():
                    continue
                if not q_tokens:
                    scored.append((1.0, node))
                    continue
                hay = f"{node['label']} {node['category']} {node['node_type']} {node['metadata']}".lower()
                sc = sum(3.0 if t in node["label"].lower() else 1.2 if t in hay else 0.0 for t in q_tokens)
                if sc > 0:
                    scored.append((sc, node))

        # Backfill KnowledgeRecord nodes lazily via FTS5 read-only DBs (never loads 33k rows into RAM)
        if (not nt or nt.lower() == "knowledgerecord") and q_tokens:
            ret = self._get_retriever()
            if ret is not None:
                kb_hits = ret.query_all_kb_readonly(query, limit=min(10, lim))
                for h in kb_hits:
                    if cat and cat not in str(h.get("category") or "").lower():
                        continue
                    kn = _make_node(
                        f"kb:{h['source']}:{h['doc_id']}",
                        "KnowledgeRecord",
                        h["title"],
                        category=str(h.get("category") or "miscellaneous"),
                        source=h["source"],
                        confidence_tier="fts5_readonly_reference",
                        text_for_hash=f"{h['doc_id']}:{h['title']}",
                        metadata={"snippet": (h.get("payload") or {}).get("snippet", "")[:220], "bm25": h.get("bm25_score", 0.0)},
                    )
                    scored.append((float(h.get("bm25_score") or 1.0) + 1.0, kn))

        scored.sort(key=lambda x: (-x[0], x[1]["node_id"]))
        return [n for _, n in scored[:lim]]

    def traverse(
        self,
        start_node_id: str,
        *,
        max_depth: int = 3,
        edge_types: list[str] | tuple[str, ...] | None = None,
        max_nodes: int = 80,
    ) -> dict[str, Any]:
        """Bounded BFS traversal over graph edges from `start_node_id`."""
        self._ensure_loaded()
        if start_node_id not in self._nodes:
            return {"root": start_node_id, "nodes": [], "edges": [], "depth_map": {}, "truncated": False}
        allowed_et = set(edge_types) if edge_types else None
        visited: dict[str, int] = {start_node_id: 0}
        q: collections.deque[str] = collections.deque([start_node_id])
        out_edges: list[dict[str, Any]] = []
        truncated = False
        while q:
            cur = q.popleft()
            d = visited[cur]
            if d >= max_depth:
                continue
            for edge in self._adj.get(cur, ()):
                if allowed_et and edge["edge_type"] not in allowed_et:
                    continue
                dst = edge["dst"]
                if dst not in self._nodes:
                    continue
                out_edges.append(edge)
                if dst not in visited:
                    if len(visited) >= max_nodes:
                        truncated = True
                        break
                    visited[dst] = d + 1
                    q.append(dst)
            if truncated:
                break
        return {
            "root": start_node_id,
            "nodes": [self._nodes[nid] for nid in visited],
            "edges": out_edges[: max_nodes * 3],
            "depth_map": visited,
            "truncated": truncated,
        }

    def build_challenge_subgraph(
        self,
        challenge_id: str,
        *,
        title: str,
        description: str = "",
        category: str = "",
        observations: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Build connected 13-type reasoning subgraph linking Challenge -> ... -> Conclusion."""
        self._ensure_loaded()
        eff_cat = (category or "").strip().lower()
        if not eff_cat:
            clf = self._get_classifier()
            if clf is not None:
                eff_cat = str(clf.classify(title, description).get("primary_category") or "miscellaneous")
            else:
                eff_cat = "miscellaneous"

        query_text = f"{title} {description} {eff_cat.replace('_', ' ')}".strip()
        sub_nodes: list[dict[str, Any]] = []
        sub_edges: list[dict[str, Any]] = []

        def add_n(n: dict[str, Any]) -> str:
            if all(x["node_id"] != n["node_id"] for x in sub_nodes):
                sub_nodes.append(n)
            return n["node_id"]

        def add_e(s: str, d: str, et: str, w: float = 1.0) -> None:
            sub_edges.append(_make_edge(s, d, et, weight=w))

        chal_id = add_n(_make_node(f"chal:{challenge_id}", "Challenge", title, category=eff_cat, source="challenge_input", confidence_tier="user_input", text_for_hash=f"{challenge_id}:{title}:{description}"))
        cat_nid = f"cat:{eff_cat}" if f"cat:{eff_cat}" in self._nodes else next((k for k, v in self._nodes.items() if v["node_type"] == "Category"), "cat:miscellaneous")
        cat_node = self._nodes.get(cat_nid) or _make_node(cat_nid, "Category", eff_cat.replace("_", " ").title(), category=eff_cat)
        add_n(cat_node)
        add_e(chal_id, cat_nid, "CLASSIFIED_AS")

        concepts = self.search(query_text, node_type="TechnicalConcept", category=eff_cat, limit=2) or self.search(query_text, node_type="TechnicalConcept", limit=2)
        c_ids = [add_n(c) for c in concepts] or [add_n(_make_node(f"concept:gen:{eff_cat}", "TechnicalConcept", f"{eff_cat} core specification", category=eff_cat))]
        for cid in c_ids:
            add_e(cat_nid, cid, "INVOLVES_CONCEPT", 0.9)

        kb_nodes = self.search(query_text, node_type="KnowledgeRecord", limit=3)
        k_ids = [add_n(k) for k in kb_nodes] or [add_n(_make_node(f"kb:fallback:{eff_cat}", "KnowledgeRecord", f"Baseline reference for {eff_cat}", category=eff_cat, source="internal_fallback"))]
        for kid in k_ids:
            add_e(c_ids[0], kid, "DOCUMENTED_BY", 0.85)

        mths = self.search(query_text, node_type="Methodology", category=eff_cat, limit=2) or self.search("", node_type="Methodology", category=eff_cat, limit=1)
        m_ids = [add_n(m) for m in mths] or [add_n(_make_node(f"mth:gen:{eff_cat}", "Methodology", f"{eff_cat} systematic triage", category=eff_cat))]
        for mid in m_ids:
            add_e(k_ids[0], mid, "INFORMS_METHODOLOGY", 0.85)

        ttps = self.search("", node_type="TTP", category=eff_cat, limit=1) or self.search("", node_type="TTP", limit=1)
        ttp_id = add_n(ttps[0]) if ttps else add_n(_make_node("ttp:TTP-DEF-MSC", "TTP", "Defensive CTF Triage", category=eff_cat))
        add_e(m_ids[0], ttp_id, "ALIGNS_WITH_TTP", 0.8)

        techs = self.search(query_text, node_type="Technique", category=eff_cat, limit=2) or self.search("", node_type="Technique", category=eff_cat, limit=1)
        t_ids = [add_n(t) for t in techs] or [add_n(_make_node(f"tech:gen:{eff_cat}", "Technique", f"{eff_cat} inspection", category=eff_cat))]
        for tid in t_ids:
            add_e(ttp_id, tid, "USES_TECHNIQUE", 0.85)

        skills = self.search(query_text, node_type="Skill", category=eff_cat, limit=3) or self.search("", node_type="Skill", category=eff_cat, limit=2)
        sk_ids = [add_n(s) for s in skills] or [add_n(_make_node(f"skill:gen:{eff_cat}", "Skill", f"{eff_cat} baseline skill", category=eff_cat))]
        for sid in sk_ids:
            add_e(t_ids[0], sid, "IMPLEMENTED_BY_SKILL", 0.9)

        specs = self.search(eff_cat.replace("_", " "), node_type="SpecialistProfile", limit=2) or self.search("", node_type="SpecialistProfile", limit=1)
        sp_id = add_n(specs[0]) if specs else add_n(_make_node("spec:CTF-01", "SpecialistProfile", "CTF-01 Specialist", category=eff_cat))
        add_e(sk_ids[0], sp_id, "ASSIGNED_TO_SPECIALIST", 0.85)

        tools = self.search(query_text, node_type="Tool", category=eff_cat, limit=3) or self.search("", node_type="Tool", category=eff_cat, limit=2)
        tl_ids = [add_n(t) for t in tools] or [add_n(_make_node("tool:python3", "Tool", "python3", category=eff_cat))]
        for tlid in tl_ids:
            add_e(sp_id, tlid, "INVOKES_TOOL", 0.8)

        obs_list = [str(o)[:240] for o in observations if str(o).strip()] or [f"Initial static triage pending for '{title[:80]}'."]
        obs_ids = []
        for idx, ob_text in enumerate(obs_list[:6]):
            oid = add_n(_make_node(f"obs:{challenge_id}:{idx}", "Observation", ob_text, category=eff_cat, source="evidence_ledger", confidence_tier="observed_evidence", text_for_hash=ob_text))
            obs_ids.append(oid)
            add_e(tl_ids[0], oid, "PRODUCES_OBSERVATION", 0.9)

        vers = self.search("", node_type="VerifierProfile", limit=1)
        ver_id = add_n(vers[0]) if vers else add_n(_make_node("ver:CTF-11", "VerifierProfile", "CTF-11 Independent Verifier", category="orchestration_planning_verification"))
        for oid in obs_ids:
            add_e(oid, ver_id, "REVIEWED_BY_VERIFIER", 1.0)

        conc_id = add_n(
            _make_node(
                f"conc:{challenge_id}",
                "Conclusion",
                f"Pending independent verification for {challenge_id} ({eff_cat}).",
                category=eff_cat,
                source="verification_authority",
                confidence_tier="unverified_until_signed_off",
                text_for_hash=f"conc:{challenge_id}:{eff_cat}",
            )
        )
        add_e(ver_id, conc_id, "YIELDS_CONCLUSION", 1.0)

        present_types = sorted({n["node_type"] for n in sub_nodes})
        return {
            "challenge_id": challenge_id,
            "category": eff_cat,
            "nodes": sub_nodes,
            "edges": sub_edges,
            "node_types_present": present_types,
            "complete_chain": set(CHAIN_NODE_TYPES).issubset(set(present_types)),
        }

    def build_compact_prompt_context(
        self,
        challenge_id: str,
        *,
        title: str,
        description: str = "",
        category: str = "",
        observations: list[str] | tuple[str, ...] = (),
        max_tokens: int = 1400,
    ) -> dict[str, Any]:
        """Build strictly token-bounded reasoning context without ever dumping the 33k KB."""
        budget_tok = max(80, min(4000, int(max_tokens)))
        char_budget = budget_tok * 4
        sg = self.build_challenge_subgraph(
            challenge_id, title=title, description=description, category=category, observations=observations
        )
        lines: list[str] = [
            f"# Graph Context: {challenge_id} ({sg['category']})",
            f"Challenge: {title[:160]}",
        ]
        by_type: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
        for n in sg["nodes"]:
            by_type[n["node_type"]].append(n)
        for nt in ("TechnicalConcept", "KnowledgeRecord", "Methodology", "TTP", "Skill", "SpecialistProfile", "Tool", "Observation", "VerifierProfile"):
            items = by_type.get(nt) or []
            if not items:
                continue
            compact_vals = "; ".join(f"{it['label'][:90]}" for it in items[:3])
            lines.append(f"- {nt}: {compact_vals}")

        full_text = "\n".join(lines)
        truncated = False
        if len(full_text) > char_budget:
            full_text = full_text[: max(0, char_budget - 16)].rstrip() + "\n...[truncated]"
            truncated = True
        est_tokens = max(1, (len(full_text) + 3) // 4)
        return {
            "challenge_id": challenge_id,
            "category": sg["category"],
            "estimated_tokens": est_tokens,
            "max_tokens": budget_tok,
            "truncated": truncated,
            "context_text": full_text,
            "included_counts": {k: len(v) for k, v in by_type.items()},
            "complete_chain": sg["complete_chain"],
        }

    def detect_duplicate_records(self) -> dict[str, Any]:
        """Detect SHA-256 content-hash duplicates across loaded graph nodes."""
        self._ensure_loaded()
        by_hash: dict[str, list[str]] = collections.defaultdict(list)
        for nid, node in self._nodes.items():
            by_hash[node["content_sha256"]].append(nid)
        dups = {h: ids for h, ids in by_hash.items() if len(ids) > 1}
        return {
            "nodes_checked": len(self._nodes),
            "unique_hashes": len(by_hash),
            "duplicate_group_count": len(dups),
            "duplicate_groups": list(dups.values())[:20],
        }

    def graph_stats(self) -> dict[str, Any]:
        """Return node/edge counts, sources, confidence tiers, freshness, and KB-backed totals."""
        self._ensure_loaded()
        nodes_by_type: dict[str, int] = collections.Counter()
        sources: dict[str, int] = collections.Counter()
        conf_tiers: dict[str, int] = collections.Counter()
        freshness: dict[str, int] = collections.Counter()
        for n in self._nodes.values():
            nodes_by_type[n["node_type"]] += 1
            sources[n["source"]] += 1
            conf_tiers[n["confidence_tier"]] += 1
            freshness[n["freshness"]] += 1
        edges_by_type = collections.Counter(e["edge_type"] for e in self._edges)
        ret = self._get_retriever()
        kb_backed = 0
        if ret is not None:
            kb_backed = int(ret.knowledge_stats().get("total_fts5_docs") or 0)
        return {
            "node_count": len(self._nodes),
            "edge_count": len(self._edges),
            "nodes_by_type": dict(nodes_by_type),
            "edges_by_type": dict(edges_by_type),
            "sources": dict(sources),
            "confidence_tiers": dict(conf_tiers),
            "freshness_indicators": dict(freshness),
            "kb_backed_docs": kb_backed,
            "full_chain_types": list(CHAIN_NODE_TYPES),
        }
