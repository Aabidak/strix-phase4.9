#!/usr/bin/env python3
"""
Bounded parallel DAG task scheduler with cancellation, timeout recovery,
anti-recursion guard, duplicate fingerprint skipping, and compact evidence IDs.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Callable

from intelligence.contracts import TaskNode
from intelligence.task_planner import CTFTaskPlanner

TaskHandler = Callable[[TaskNode, list[str]], list[str] | None]


@dataclass
class SchedulerResult:
    """Structured execution report returned by ``CTFTaskScheduler.run``."""

    tasks: dict[str, TaskNode] = field(default_factory=dict)
    completed_ids: list[str] = field(default_factory=list)
    failed_ids: list[str] = field(default_factory=list)
    blocked_ids: list[str] = field(default_factory=list)
    cancelled_ids: list[str] = field(default_factory=list)
    skipped_duplicate_ids: list[str] = field(default_factory=list)
    depth_rejected_ids: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0
    max_observed_parallelism: int = 0


class CTFTaskScheduler:
    """Executes ``TaskNode`` DAGs concurrently inside a bounded worker pool."""

    def __init__(
        self,
        max_workers: int = 4,
        default_timeout_s: float = 30.0,
        max_spawn_depth: int = 2,
    ) -> None:
        if not (1 <= max_workers <= 16):
            raise ValueError("max_workers must be between 1 and 16")
        if default_timeout_s <= 0:
            raise ValueError("default_timeout_s must be positive")
        if max_spawn_depth < 0:
            raise ValueError("max_spawn_depth must be >= 0")
        self.max_workers = int(max_workers)
        self.default_timeout_s = float(default_timeout_s)
        self.max_spawn_depth = int(max_spawn_depth)
        self._lock = threading.Lock()
        self._seen_fingerprints: set[str] = set()

    def reset_fingerprints(self) -> None:
        with self._lock:
            self._seen_fingerprints.clear()

    def has_fingerprint(self, fingerprint: str) -> bool:
        with self._lock:
            return fingerprint in self._seen_fingerprints

    def run(
        self,
        nodes: list[TaskNode],
        handler: TaskHandler,
        cancel_event: threading.Event | None = None,
        timeout_s: float | None = None,
        deduplicate: bool = True,
        seed_evidence_ids: list[str] | None = None,
    ) -> SchedulerResult:
        """
        Execute ``nodes`` in dependency order with bounded parallelism.

        Only compact ``EvidenceRecord`` ID lists are propagated between tasks,
        never raw conversation transcripts.
        """
        CTFTaskPlanner.validate_dag(nodes)
        per_task_timeout = float(timeout_s) if timeout_s is not None else self.default_timeout_s
        cancel = cancel_event or threading.Event()
        start_wall = time.monotonic()

        task_map: dict[str, TaskNode] = {n.task_id: n for n in nodes}
        result = SchedulerResult(tasks=task_map)

        # Anti-recursion guard & duplicate fingerprint gating prior to dispatch.
        terminal: dict[str, str] = {}
        outputs: dict[str, list[str]] = {}

        for node in nodes:
            if node.depth > self.max_spawn_depth:
                node.status = "FAILED"
                node.error = (
                    f"Anti-recursion guard: depth {node.depth} exceeds max_spawn_depth={self.max_spawn_depth}"
                )
                terminal[node.task_id] = "FAILED"
                result.depth_rejected_ids.append(node.task_id)
                result.failed_ids.append(node.task_id)
                continue

            if deduplicate and node.fingerprint:
                with self._lock:
                    if node.fingerprint in self._seen_fingerprints:
                        node.status = "COMPLETED"
                        node.error = "Skipped duplicate task fingerprint"
                        terminal[node.task_id] = "SKIPPED"
                        outputs[node.task_id] = list(node.output_evidence_ids)
                        result.skipped_duplicate_ids.append(node.task_id)
                        result.completed_ids.append(node.task_id)

        in_flight: dict[Future[list[str] | None], tuple[TaskNode, float]] = {}
        active_count = 0
        peak_parallel = 0
        count_lock = threading.Lock()

        def _invoke(task: TaskNode, input_ids: list[str]) -> list[str] | None:
            nonlocal active_count, peak_parallel
            with count_lock:
                active_count += 1
                if active_count > peak_parallel:
                    peak_parallel = active_count
            try:
                return handler(task, input_ids)
            finally:
                with count_lock:
                    active_count -= 1

        executor = ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="strix-ctf-dag",
        )
        try:
            while len(terminal) < len(task_map):
                if cancel.is_set():
                    for tid, node in task_map.items():
                        if tid not in terminal and node.status != "RUNNING":
                            node.status = "CANCELLED"
                            node.error = "Cancelled via cancel_event"
                            terminal[tid] = "CANCELLED"
                            result.cancelled_ids.append(tid)

                # Block tasks whose dependency failed/blocked/cancelled.
                progressed = False
                for tid, node in task_map.items():
                    if tid in terminal or node.status == "RUNNING":
                        continue
                    dep_states = [terminal.get(d, "PENDING") for d in node.depends_on]
                    if any(s in {"FAILED", "BLOCKED", "CANCELLED"} for s in dep_states):
                        node.status = "BLOCKED"
                        node.error = "Upstream dependency did not succeed"
                        terminal[tid] = "BLOCKED"
                        result.blocked_ids.append(tid)
                        progressed = True

                # Schedule ready tasks while worker slots remain free.
                if not cancel.is_set():
                    ready = [
                        node
                        for tid, node in task_map.items()
                        if tid not in terminal
                        and node.status == "PENDING"
                        and all(terminal.get(d) in {"COMPLETED", "SKIPPED"} for d in node.depends_on)
                    ]
                    ready.sort(key=lambda n: (-n.priority, n.task_id))

                    while ready and len(in_flight) < self.max_workers:
                        node = ready.pop(0)
                        if deduplicate and node.fingerprint:
                            with self._lock:
                                if node.fingerprint in self._seen_fingerprints:
                                    node.status = "COMPLETED"
                                    node.error = "Skipped duplicate task fingerprint"
                                    terminal[node.task_id] = "SKIPPED"
                                    outputs[node.task_id] = list(node.output_evidence_ids)
                                    result.skipped_duplicate_ids.append(node.task_id)
                                    result.completed_ids.append(node.task_id)
                                    progressed = True
                                    continue

                        merged_ev_ids: list[str] = []
                        for eid in list(seed_evidence_ids or []):
                            if eid not in merged_ev_ids:
                                merged_ev_ids.append(eid)
                        for dep in node.depends_on:
                            for eid in outputs.get(dep, []):
                                if eid not in merged_ev_ids:
                                    merged_ev_ids.append(eid)
                        node.input_evidence_ids = merged_ev_ids
                        node.status = "RUNNING"
                        submit_ts = time.monotonic()
                        fut = executor.submit(_invoke, node, list(merged_ev_ids))
                        in_flight[fut] = (node, submit_ts)
                        progressed = True

                if not in_flight:
                    if not progressed and len(terminal) < len(task_map):
                        # Defensive exit in case of unreachable pending tasks.
                        for tid, node in task_map.items():
                            if tid not in terminal:
                                node.status = "BLOCKED"
                                node.error = "Scheduler deadlock safety break"
                                terminal[tid] = "BLOCKED"
                                result.blocked_ids.append(tid)
                    continue

                done, _ = wait(list(in_flight.keys()), timeout=0.05)
                now = time.monotonic()

                for fut in done:
                    node, submit_ts = in_flight.pop(fut)
                    node.elapsed_ms = (now - submit_ts) * 1000.0
                    try:
                        out_ids = fut.result()
                        if out_ids is None:
                            out_ids = []
                        # Store only compact string IDs.
                        compact_ids = [str(eid) for eid in out_ids]
                        node.output_evidence_ids = compact_ids
                        outputs[node.task_id] = compact_ids
                        if cancel.is_set():
                            node.status = "CANCELLED"
                            node.error = "Cancelled during execution"
                            terminal[node.task_id] = "CANCELLED"
                            result.cancelled_ids.append(node.task_id)
                        else:
                            node.status = "COMPLETED"
                            if node.fingerprint:
                                with self._lock:
                                    self._seen_fingerprints.add(node.fingerprint)
                            terminal[node.task_id] = "COMPLETED"
                            result.completed_ids.append(node.task_id)
                    except Exception as exc:
                        node.status = "FAILED"
                        node.error = f"{type(exc).__name__}: {exc}"
                        terminal[node.task_id] = "FAILED"
                        result.failed_ids.append(node.task_id)

                # Check per-task timeout recovery for still-running futures.
                timed_out: list[Future[list[str] | None]] = []
                for fut, (node, submit_ts) in in_flight.items():
                    if (now - submit_ts) >= per_task_timeout:
                        timed_out.append(fut)
                for fut in timed_out:
                    node, submit_ts = in_flight.pop(fut)
                    node.elapsed_ms = (now - submit_ts) * 1000.0
                    fut.cancel()
                    node.status = "FAILED"
                    node.error = f"TimeoutError: task exceeded {per_task_timeout:.2f}s"
                    terminal[node.task_id] = "FAILED"
                    result.failed_ids.append(node.task_id)
        finally:
            had_abort = (
                bool(in_flight)
                or cancel.is_set()
                or any("TimeoutError" in t.error for t in result.tasks.values())
            )
            executor.shutdown(wait=not had_abort, cancel_futures=had_abort)

        result.max_observed_parallelism = peak_parallel
        result.elapsed_ms = (time.monotonic() - start_wall) * 1000.0
        return result


__all__ = ["CTFTaskScheduler", "SchedulerResult", "TaskHandler"]
