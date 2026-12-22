#!/usr/bin/env python3
"""
Dependency-aware DAG task planner with cycle detection and SHA-256 deduplication.
"""
from __future__ import annotations

import hashlib
from collections import deque
from typing import Any

from intelligence.contracts import HypothesisRecord, TaskNode
from intelligence.team_builder import SpecialistTeam


class CTFTaskPlanner:
    """Decomposes CTF challenges into acyclic, deduplicated ``TaskNode`` DAGs."""

    def __init__(self, max_spawn_depth: int = 2) -> None:
        if max_spawn_depth < 0:
            raise ValueError("max_spawn_depth must be >= 0")
        self.max_spawn_depth = int(max_spawn_depth)

    @staticmethod
    def compute_fingerprint(
        challenge_id: str,
        strategy: str,
        specialist_id: str,
        artifact_scope: str = "",
        input_evidence_ids: list[str] | None = None,
    ) -> str:
        """Compute a deterministic SHA-256 deduplication fingerprint for a task."""
        ev_part = ",".join(sorted(input_evidence_ids or []))
        payload = f"{challenge_id}|{strategy.strip().lower()}|{specialist_id.upper()}|{artifact_scope.strip().lower()}|{ev_part}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @staticmethod
    def validate_dag(nodes: list[TaskNode]) -> None:
        """Validate uniqueness of task IDs, dependency existence, and acyclicity."""
        by_id: dict[str, TaskNode] = {}
        for node in nodes:
            if node.task_id in by_id:
                raise ValueError(f"Duplicate task_id in DAG: {node.task_id}")
            by_id[node.task_id] = node

        indegree: dict[str, int] = {tid: 0 for tid in by_id}
        children: dict[str, list[str]] = {tid: [] for tid in by_id}

        for node in nodes:
            for dep in node.depends_on:
                if dep not in by_id:
                    raise ValueError(f"Task {node.task_id} depends on unknown task {dep}")
                indegree[node.task_id] += 1
                children[dep].append(node.task_id)

        queue: deque[str] = deque(tid for tid, deg in indegree.items() if deg == 0)
        visited = 0
        while queue:
            cur = queue.popleft()
            visited += 1
            for nxt in children[cur]:
                indegree[nxt] -= 1
                if indegree[nxt] == 0:
                    queue.append(nxt)

        if visited != len(by_id):
            raise ValueError("Cycle detected in TaskNode DAG")

    @classmethod
    def topological_order(cls, nodes: list[TaskNode]) -> list[TaskNode]:
        """Return tasks ordered so every dependency appears before its dependents."""
        cls.validate_dag(nodes)
        by_id = {n.task_id: n for n in nodes}
        indegree = {n.task_id: len(n.depends_on) for n in nodes}
        children: dict[str, list[str]] = {n.task_id: [] for n in nodes}
        for n in nodes:
            for dep in n.depends_on:
                children[dep].append(n.task_id)

        ready = sorted(
            (tid for tid, deg in indegree.items() if deg == 0),
            key=lambda tid: (-by_id[tid].priority, tid),
        )
        ordered: list[TaskNode] = []
        while ready:
            cur = ready.pop(0)
            ordered.append(by_id[cur])
            for nxt in children[cur]:
                indegree[nxt] -= 1
                if indegree[nxt] == 0:
                    ready.append(nxt)
            ready.sort(key=lambda tid: (-by_id[tid].priority, tid))
        return ordered

    def build_plan(
        self,
        challenge_id: str,
        team: SpecialistTeam,
        artifacts: list[str] | None = None,
        hypotheses: list[HypothesisRecord] | None = None,
        existing_fingerprints: set[str] | None = None,
        depth: int = 0,
        include_educational: bool = True,
    ) -> tuple[list[TaskNode], list[str]]:
        """
        Build a parallelizable challenge DAG.

        Returns ``(task_nodes, skipped_fingerprints)``. Any candidate task whose
        SHA-256 fingerprint is already in ``existing_fingerprints`` is skipped.
        """
        if depth > self.max_spawn_depth:
            raise ValueError(
                f"Task spawn depth {depth} exceeds max_spawn_depth={self.max_spawn_depth}"
            )
        seen = set(existing_fingerprints or set())
        skipped: list[str] = []
        tasks: list[TaskNode] = []
        kept_ids: set[str] = set()
        fallback_parent: dict[str, list[str]] = {}

        def _specialist(role: str, default: str) -> str:
            member = team.get_by_role(role)
            return member.specialist_id if member else default

        coord_id = _specialist("coordinator", "ORC-001")
        primary_id = _specialist("primary_specialist", coord_id)
        artifact_id = _specialist("artifact_analyst", primary_id)
        researcher_id = _specialist("technical_researcher", primary_id)
        interpreter_id = _specialist("tool_evidence_interpreter", coord_id)
        alt_id = _specialist("alternative_hypothesis_reviewer", coord_id)
        verifier_id = team.verifier_id or _specialist("independent_verifier", "ORC-016")
        edu_id = _specialist("educational_explainer", "EDU-001")

        def _add_node(
            task_id: str,
            title: str,
            strategy: str,
            specialist_id: str,
            depends_on: list[str],
            priority: int,
            artifact_scope: str = "",
        ) -> str | None:
            resolved_deps: list[str] = []
            for dep in depends_on:
                if dep in kept_ids:
                    if dep not in resolved_deps:
                        resolved_deps.append(dep)
                else:
                    for anc in fallback_parent.get(dep, []):
                        if anc in kept_ids and anc not in resolved_deps:
                            resolved_deps.append(anc)
            fp = self.compute_fingerprint(
                challenge_id=challenge_id,
                strategy=strategy,
                specialist_id=specialist_id,
                artifact_scope=artifact_scope,
            )
            if fp in seen:
                skipped.append(fp)
                fallback_parent[task_id] = resolved_deps
                return None
            seen.add(fp)
            tasks.append(
                TaskNode(
                    task_id=task_id,
                    challenge_id=challenge_id,
                    title=title,
                    strategy=strategy,
                    specialist_id=specialist_id,
                    depends_on=resolved_deps,
                    status="PENDING",
                    priority=priority,
                    depth=depth,
                    fingerprint=fp,
                )
            )
            kept_ids.add(task_id)
            return task_id

        intake_tid = f"{challenge_id}-T01-intake"
        _add_node(
            intake_tid,
            "Intake, Scope & Injection Sanitization",
            "intake_and_scope",
            coord_id,
            [],
            priority=100,
            artifact_scope="prompt",
        )

        # Parallel independent artifact analysis branches.
        artifact_list = [str(a) for a in (artifacts or []) if str(a).strip()]
        branch_ids: list[str] = []
        if artifact_list:
            specialists_cycle = [artifact_id, primary_id, researcher_id]
            for idx, art in enumerate(artifact_list, start=1):
                tid = f"{challenge_id}-T02-art-{idx:02d}"
                spec = specialists_cycle[(idx - 1) % len(specialists_cycle)]
                added = _add_node(
                    tid,
                    f"Analyze artifact: {art.rsplit('/', 1)[-1]}",
                    "artifact_analysis",
                    spec,
                    [intake_tid],
                    priority=90,
                    artifact_scope=art,
                )
                branch_ids.append(added or tid)
        else:
            tid = f"{challenge_id}-T02-surface"
            _add_node(
                tid,
                "Primary Surface & Clue Analysis",
                "primary_surface_analysis",
                primary_id,
                [intake_tid],
                priority=90,
                artifact_scope="challenge_surface",
            )
            branch_ids.append(tid)

        # Hypothesis-specific parallel branches if provided.
        hyp_ids: list[str] = []
        for idx, hyp in enumerate((hypotheses or [])[:4], start=1):
            tid = f"{challenge_id}-T03-hyp-{idx:02d}"
            _add_node(
                tid,
                f"Test hypothesis: {hyp.hypothesis_id}",
                f"test_hypothesis:{hyp.strategy}",
                hyp.assigned_specialist or primary_id,
                branch_ids,
                priority=min(95, max(20, hyp.priority)),
                artifact_scope=hyp.hypothesis_id,
            )
            hyp_ids.append(tid)

        analysis_deps = hyp_ids if hyp_ids else branch_ids

        corr_tid = f"{challenge_id}-T04-correlate"
        _add_node(
            corr_tid,
            "Cross-Artifact Correlation & Contradiction Audit",
            "correlate_and_arbitrate",
            interpreter_id,
            analysis_deps,
            priority=80,
            artifact_scope="all_evidence",
        )

        alt_tid = f"{challenge_id}-T05-alt-review"
        _add_node(
            alt_tid,
            "Alternative-Hypothesis Bias Review",
            "alternative_hypothesis_review",
            alt_id,
            [corr_tid],
            priority=75,
            artifact_scope="top_hypotheses",
        )

        verify_tid = f"{challenge_id}-T06-verify"
        _add_node(
            verify_tid,
            "Independent Flag & Evidence Verification",
            "independent_verification",
            verifier_id,
            [alt_tid],
            priority=95,
            artifact_scope="candidates",
        )

        if include_educational:
            edu_tid = f"{challenge_id}-T07-edu"
            _add_node(
                edu_tid,
                "Educational Explanation & Remediation Summary",
                "educational_summary",
                edu_id,
                [verify_tid],
                priority=40,
                artifact_scope="writeup",
            )

        self.validate_dag(tasks)
        return tasks, skipped

    def plan_summary(self, nodes: list[TaskNode]) -> dict[str, Any]:
        self.validate_dag(nodes)
        return {
            "total_tasks": len(nodes),
            "root_tasks": [n.task_id for n in nodes if not n.depends_on],
            "leaf_tasks": [
                n.task_id
                for n in nodes
                if not any(n.task_id in other.depends_on for other in nodes)
            ],
            "max_depth": max((n.depth for n in nodes), default=0),
            "specialists": sorted({n.specialist_id for n in nodes}),
        }


__all__ = ["CTFTaskPlanner"]
