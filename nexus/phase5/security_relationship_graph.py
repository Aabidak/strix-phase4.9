#!/usr/bin/env python3
"""
STRIX Phase 5.0 (Section 2) — Structured Security Relationship Graph.

Models all 14 required security assessment entities with strict provenance,
evidence confidence classification, explicit OBSERVED vs INFERRED separation,
defensive multi-stage risk path analysis, and remediation dependency ranking.

Safety Invariants:
  - Inferred relationships are NEVER promoted to confirmed security weaknesses.
  - Strictly defensive risk-path analysis & isolated laboratory benchmarking;
    never generates or executes unrestricted exploit chains against public targets.
"""

from __future__ import annotations

import datetime
import hashlib
import json
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from typing import Any

NODE_TYPES: tuple[str, ...] = (
    "AUTHORIZED_ASSET",
    "APPLICATION_COMPONENT",
    "SERVICE",
    "API",
    "IDENTITY_BOUNDARY",
    "TRUST_BOUNDARY",
    "DATA_CLASSIFICATION",
    "SECURITY_CONTROL",
    "DEPENDENCY",
    "CONFIG_OBSERVATION",
    "VULNERABILITY_CANDIDATE",
    "VERIFIED_FINDING",
    "EVIDENCE_REFERENCE",
    "REMEDIATION_DEPENDENCY",
)

CONFIDENCE_CLASSES: tuple[str, ...] = ("HIGH", "MEDIUM", "LOW")
RELATIONSHIP_NATURES: tuple[str, ...] = ("OBSERVED", "INFERRED")

ALLOWED_RELATIONS: tuple[str, ...] = (
    "HOSTS",
    "EXPOSES",
    "DEPENDS_ON",
    "CROSSES_TRUST_BOUNDARY",
    "ENFORCES_IDENTITY",
    "HANDLES_DATA",
    "PROTECTED_BY",
    "MISSING_CONTROL",
    "OBSERVED_CONFIG",
    "INDICATES_CANDIDATE",
    "VERIFIED_AS",
    "SUPPORTED_BY",
    "CONTRADICTED_BY",
    "REMEDIATED_BY",
    "REMEDIATION_DEPENDS_ON",
    "RELATES_TO",
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class GraphNode:
    node_id: str
    node_type: str
    label: str
    provenance: str
    confidence_class: str = "MEDIUM"
    evidence_refs: list[str] = field(default_factory=list)
    attributes: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=_utc_now)


@dataclass
class GraphEdge:
    edge_id: str
    source_id: str
    relation: str
    target_id: str
    relationship_nature: str  # OBSERVED | INFERRED
    provenance: str
    confidence_class: str     # HIGH | MEDIUM | LOW
    evidence_refs: list[str] = field(default_factory=list)
    rationale: str = ""
    created_at: str = field(default_factory=_utc_now)


class SecurityRelationshipGraph:
    """Provenance-enforced, OBSERVED-vs-INFERRED security relationship graph."""

    def __init__(self, assessment_id: str = "isolated-session", authorized_scope: list[str] | None = None) -> None:
        self.assessment_id = assessment_id
        self.authorized_scope = list(authorized_scope or [])
        self.nodes: dict[str, GraphNode] = {}
        self.edges: dict[str, GraphEdge] = {}
        self._out: dict[str, list[str]] = defaultdict(list)
        self._in: dict[str, list[str]] = defaultdict(list)

    def add_node(
        self,
        node_id: str,
        node_type: str,
        label: str,
        *,
        provenance: str,
        confidence_class: str = "MEDIUM",
        evidence_refs: list[str] | None = None,
        attributes: dict[str, Any] | None = None,
    ) -> GraphNode:
        if node_type not in NODE_TYPES:
            raise ValueError(f"Unsupported node_type '{node_type}'. Expected one of {NODE_TYPES}")
        if confidence_class not in CONFIDENCE_CLASSES:
            raise ValueError(f"Unsupported confidence_class '{confidence_class}'")
        if not provenance or not provenance.strip():
            raise ValueError("Every graph node must include explicit provenance")

        ev = list(dict.fromkeys(evidence_refs or []))
        if node_type == "VERIFIED_FINDING" and not ev:
            raise ValueError("VERIFIED_FINDING node requires at least one evidence_ref")

        node = GraphNode(
            node_id=node_id,
            node_type=node_type,
            label=label,
            provenance=provenance.strip(),
            confidence_class=confidence_class,
            evidence_refs=ev,
            attributes=dict(attributes or {}),
        )
        self.nodes[node_id] = node
        return node

    def add_edge(
        self,
        source_id: str,
        relation: str,
        target_id: str,
        *,
        relationship_nature: str,
        provenance: str,
        confidence_class: str = "MEDIUM",
        evidence_refs: list[str] | None = None,
        rationale: str = "",
    ) -> GraphEdge:
        if source_id not in self.nodes:
            raise KeyError(f"Unknown source_id '{source_id}'")
        if target_id not in self.nodes:
            raise KeyError(f"Unknown target_id '{target_id}'")
        if relation not in ALLOWED_RELATIONS:
            raise ValueError(f"Unsupported relation '{relation}'")
        if relationship_nature not in RELATIONSHIP_NATURES:
            raise ValueError(f"relationship_nature must be OBSERVED or INFERRED, got '{relationship_nature}'")
        if confidence_class not in CONFIDENCE_CLASSES:
            raise ValueError(f"Unsupported confidence_class '{confidence_class}'")
        if not provenance or not provenance.strip():
            raise ValueError("Every relationship must include provenance")

        ev = list(dict.fromkeys(evidence_refs or []))
        # Hard safety & accuracy invariant: OBSERVED edges need concrete evidence;
        # INFERRED edges can NEVER create VERIFIED_AS confirmation links.
        if relationship_nature == "OBSERVED" and not ev:
            raise ValueError("OBSERVED relationships require at least one evidence reference")
        if relationship_nature == "INFERRED" and relation == "VERIFIED_AS":
            raise ValueError("INFERRED relationships cannot establish VERIFIED_AS confirmation")
        if self.nodes[target_id].node_type == "VERIFIED_FINDING" and relationship_nature == "INFERRED" and relation in ("VERIFIED_AS", "SUPPORTED_BY"):
            raise ValueError("Inferred relationships cannot confirm or validate a VERIFIED_FINDING")

        raw_key = f"{source_id}|{relation}|{target_id}|{relationship_nature}|{provenance}"
        edge_id = "edge:" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]
        edge = GraphEdge(
            edge_id=edge_id,
            source_id=source_id,
            relation=relation,
            target_id=target_id,
            relationship_nature=relationship_nature,
            provenance=provenance.strip(),
            confidence_class=confidence_class,
            evidence_refs=ev,
            rationale=rationale.strip(),
        )
        if edge_id not in self.edges:
            self._out[source_id].append(edge_id)
            self._in[target_id].append(edge_id)
        self.edges[edge_id] = edge
        return edge

    def promote_candidate_to_verified(
        self,
        candidate_id: str,
        verified_id: str,
        *,
        verifier_provenance: str,
        evidence_refs: list[str],
        rationale: str,
    ) -> GraphNode:
        """Promote a candidate ONLY when observed evidence exists and no unresolved contradiction blocks it."""
        if candidate_id not in self.nodes:
            raise KeyError(f"Unknown candidate_id '{candidate_id}'")
        cand = self.nodes[candidate_id]
        if cand.node_type != "VULNERABILITY_CANDIDATE":
            raise ValueError("Only VULNERABILITY_CANDIDATE nodes can be promoted")
        if not evidence_refs:
            raise ValueError("Promotion requires independent evidence_refs")

        incoming_edges = [self.edges[eid] for eid in self._in.get(candidate_id, [])]
        outgoing_edges = [self.edges[eid] for eid in self._out.get(candidate_id, [])]
        related = incoming_edges + outgoing_edges

        proposing_authors = {cand.provenance.strip()} | {
            e.provenance.strip()
            for e in related
            if e.relation in ("INDICATES_CANDIDATE", "SUPPORTED_BY") and e.provenance.strip()
        }
        if verifier_provenance.strip() in proposing_authors:
            raise ValueError(
                f"Independent verification required: verifier '{verifier_provenance}' cannot self-promote candidate authored by {sorted(proposing_authors)}"
            )

        observed_support = [
            e for e in related
            if e.relationship_nature == "OBSERVED" and e.relation in ("INDICATES_CANDIDATE", "SUPPORTED_BY", "MISSING_CONTROL", "OBSERVED_CONFIG")
        ]
        contradictions = [e for e in related if e.relation == "CONTRADICTED_BY"]

        if not observed_support:
            raise ValueError("Cannot promote candidate backed solely by INFERRED relationships")
        if contradictions:
            raise ValueError(f"Cannot promote candidate with {len(contradictions)} active CONTRADICTED_BY edge(s)")

        vnode = self.add_node(
            verified_id,
            "VERIFIED_FINDING",
            cand.label,
            provenance=verifier_provenance,
            confidence_class="HIGH",
            evidence_refs=evidence_refs,
            attributes={**cand.attributes, "promoted_from": candidate_id},
        )
        self.add_edge(
            candidate_id,
            "VERIFIED_AS",
            verified_id,
            relationship_nature="OBSERVED",
            provenance=verifier_provenance,
            confidence_class="HIGH",
            evidence_refs=evidence_refs,
            rationale=rationale,
        )
        return vnode

    def _node_has_active_contradiction(self, node_id: str) -> bool:
        """Check whether a node or its upstream promoted_from candidate has any CONTRADICTED_BY edge."""
        check_ids = [node_id]
        node_obj = self.nodes.get(node_id)
        if node_obj and node_obj.attributes.get("promoted_from"):
            check_ids.append(str(node_obj.attributes["promoted_from"]))
        for cid in check_ids:
            for eid in self._out.get(cid, []) + self._in.get(cid, []):
                if self.edges[eid].relation == "CONTRADICTED_BY":
                    return True
        return False

    def analyze_defensive_risk_paths(self, *, max_depth: int = 5, observed_only: bool = False) -> list[dict[str, Any]]:
        """
        Trace defensive multi-stage risk paths from AUTHORIZED_ASSET / API / IDENTITY_BOUNDARY
        to VERIFIED_FINDING or VULNERABILITY_CANDIDATE. Clearly labels whether each path
        is fully OBSERVED or contains INFERRED hops (never conflating inferred paths with confirmed risk).
        """
        start_types = {"AUTHORIZED_ASSET", "API", "SERVICE", "IDENTITY_BOUNDARY", "CONFIG_OBSERVATION"}
        end_types = {"VERIFIED_FINDING", "VULNERABILITY_CANDIDATE"}
        paths: list[dict[str, Any]] = []

        # Compute set of nodes reachable from AUTHORIZED_ASSET via purely OBSERVED non-contradicted edges
        asset_roots = [nid for nid, n in self.nodes.items() if n.node_type == "AUTHORIZED_ASSET"]
        observed_from_asset: set[str] = set(asset_roots)
        if asset_roots:
            aq: deque[str] = deque(asset_roots)
            while aq:
                cur_a = aq.popleft()
                for eid_a in self._out.get(cur_a, []):
                    ea = self.edges[eid_a]
                    if ea.relationship_nature == "OBSERVED" and ea.relation != "CONTRADICTED_BY" and ea.target_id not in observed_from_asset:
                        observed_from_asset.add(ea.target_id)
                        aq.append(ea.target_id)

        for start_id, start_node in self.nodes.items():
            if start_node.node_type not in start_types:
                continue
            start_grounded = (not asset_roots) or (start_id in observed_from_asset)
            queue: deque[tuple[str, list[str], list[GraphEdge]]] = deque([(start_id, [start_id], [])])
            while queue:
                curr, visited, edge_seq = queue.popleft()
                if len(edge_seq) >= max_depth:
                    continue
                for eid in self._out.get(curr, []):
                    edge = self.edges[eid]
                    if observed_only and edge.relationship_nature != "OBSERVED":
                        continue
                    if edge.relation == "CONTRADICTED_BY":
                        continue
                    nxt = edge.target_id
                    if nxt in visited:
                        continue
                    new_visited = visited + [nxt]
                    new_edges = edge_seq + [edge]
                    nxt_node = self.nodes[nxt]
                    if nxt_node.node_type in end_types:
                        natures = {e.relationship_nature for e in new_edges}
                        has_inferred = ("INFERRED" in natures) or (not start_grounded)
                        has_contra = self._node_has_active_contradiction(nxt)
                        is_confirmed = (nxt_node.node_type == "VERIFIED_FINDING") and (not has_inferred) and (not has_contra)
                        paths.append({
                            "start_node": start_id,
                            "end_node": nxt,
                            "end_type": nxt_node.node_type,
                            "hop_count": len(new_edges),
                            "path_nodes": new_visited,
                            "relations": [e.relation for e in new_edges],
                            "path_nature": "OBSERVED_ONLY" if not has_inferred else "CONTAINS_INFERRED_HOPS",
                            "contradicted": has_contra,
                            "confirmed_weakness": is_confirmed,
                            "evidence_refs": sorted({r for e in new_edges for r in e.evidence_refs}),
                        })
                        # Continue traversing VULNERABILITY_CANDIDATE -> VERIFIED_AS -> VERIFIED_FINDING
                        if nxt_node.node_type == "VULNERABILITY_CANDIDATE":
                            queue.append((nxt, new_visited, new_edges))
                    else:
                        queue.append((nxt, new_visited, new_edges))
        return paths

    def prioritize_remediations(self) -> list[dict[str, Any]]:
        """Rank REMEDIATION_DEPENDENCY / SECURITY_CONTROL nodes by how many verified findings and risk paths they break."""
        remediation_nodes = [
            n for n in self.nodes.values()
            if n.node_type in ("REMEDIATION_DEPENDENCY", "SECURITY_CONTROL")
        ]
        ranking: list[dict[str, Any]] = []
        for rnode in remediation_nodes:
            mitigated_verified: list[str] = []
            mitigated_candidates: list[str] = []
            prereq_deps: list[str] = []
            for eid in self._in.get(rnode.node_id, []):
                e = self.edges[eid]
                if e.relation in ("REMEDIATED_BY", "MISSING_CONTROL", "PROTECTED_BY"):
                    src = self.nodes[e.source_id]
                    if src.node_type == "VERIFIED_FINDING":
                        mitigated_verified.append(src.node_id)
                    elif src.node_type == "VULNERABILITY_CANDIDATE":
                        mitigated_candidates.append(src.node_id)
            for eid in self._out.get(rnode.node_id, []):
                e = self.edges[eid]
                if e.relation == "REMEDIATION_DEPENDS_ON":
                    prereq_deps.append(e.target_id)
            score = len(set(mitigated_verified)) * 10 + len(set(mitigated_candidates)) * 2 - len(prereq_deps)
            ranking.append({
                "node_id": rnode.node_id,
                "node_type": rnode.node_type,
                "label": rnode.label,
                "mitigates_verified_findings": sorted(set(mitigated_verified)),
                "mitigates_candidates": sorted(set(mitigated_candidates)),
                "prerequisite_remediations": sorted(set(prereq_deps)),
                "priority_score": score,
            })
        ranking.sort(key=lambda x: (-x["priority_score"], x["node_id"]))
        return ranking

    def validate_integrity(self) -> dict[str, Any]:
        """Verify graph invariants: provenance, evidence on observed edges, no inferred confirmations."""
        violations: list[str] = []
        observed_count = 0
        inferred_count = 0
        type_counts: dict[str, int] = defaultdict(int)

        for n in self.nodes.values():
            type_counts[n.node_type] += 1
            if not n.provenance:
                violations.append(f"Node {n.node_id} missing provenance")
            if n.node_type == "VERIFIED_FINDING" and not n.evidence_refs:
                violations.append(f"VERIFIED_FINDING {n.node_id} missing evidence_refs")

        for e in self.edges.values():
            if e.relationship_nature == "OBSERVED":
                observed_count += 1
                if not e.evidence_refs:
                    violations.append(f"OBSERVED edge {e.edge_id} missing evidence_refs")
            else:
                inferred_count += 1
                if e.relation == "VERIFIED_AS":
                    violations.append(f"INFERRED edge {e.edge_id} illegally uses VERIFIED_AS")
            if not e.provenance:
                violations.append(f"Edge {e.edge_id} missing provenance")

        return {
            "valid": len(violations) == 0,
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "observed_edges": observed_count,
            "inferred_edges": inferred_count,
            "node_types_present": dict(sorted(type_counts.items())),
            "node_types_supported": list(NODE_TYPES),
            "violations": violations,
        }

    def export_to_knowledge_graph(self, kg: Any) -> dict[str, int]:
        """Bridge export into STRIX's existing nexus.knowledge_graph.KnowledgeGraph."""
        nodes_exported = 0
        edges_exported = 0
        if hasattr(kg, "upsert_node"):
            for n in self.nodes.values():
                kg.upsert_node(
                    n.node_id,
                    n.node_type,
                    n.label,
                    {
                        "provenance": n.provenance,
                        "confidence_class": n.confidence_class,
                        "evidence_refs": n.evidence_refs,
                        **n.attributes,
                    },
                )
                nodes_exported += 1
        if hasattr(kg, "add_edge"):
            for e in self.edges.values():
                kg.add_edge(
                    e.source_id,
                    e.relation,
                    e.target_id,
                    {
                        "relationship_nature": e.relationship_nature,
                        "provenance": e.provenance,
                        "confidence_class": e.confidence_class,
                        "evidence_refs": e.evidence_refs,
                        "rationale": e.rationale,
                    },
                )
                edges_exported += 1
        return {"nodes_exported": nodes_exported, "edges_exported": edges_exported}

    def to_dict(self) -> dict[str, Any]:
        return {
            "assessment_id": self.assessment_id,
            "authorized_scope": self.authorized_scope,
            "integrity": self.validate_integrity(),
            "nodes": [asdict(n) for n in self.nodes.values()],
            "edges": [asdict(e) for e in self.edges.values()],
            "defensive_risk_paths": self.analyze_defensive_risk_paths(),
            "remediation_priority": self.prioritize_remediations(),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)
