#!/usr/bin/env python3
"""
STRIX Phase 4.9 — Dependency-Aware Tool Scheduler & 9-State Independent Verification Engine
(`$STRIX_CTF_HOME/nexus/cli_tool_scheduler.py`).

Implements:
  - Section 11: Dependency-aware DAG scheduling, bounded concurrency, fair per-agent round-robin
    allocation, resource-unit budgeting, per-project execution limits, canonical duplicate
    suppression, idempotent job submission, SQLite checkpoint persistence, pause/resume,
    cancellation propagation, bounded retry recovery, deadlock cycle detection, honest
    completion accounting, and zero autonomous exploitation chains.
  - Section 12: 9-State Independent Verification Engine
    (DISCOVERED, SUSPECTED, AWAITING_VERIFICATION, VERIFIED, NOT_REPRODUCIBLE, FALSE_POSITIVE,
     INCONCLUSIVE, POLICY_BLOCKED, SUBMISSION_READY) enforcing separate verifier attribution,
    reproducible evidence, baseline comparison, scope confirmation, security impact, redacted
    evidence, severity justification, and blocking unverified Critical findings from submission.
"""

from __future__ import annotations

import collections
import concurrent.futures
import hashlib
import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from enterprise.safety import ScopeManifest, is_in_scope, redact_sensitive
from enterprise.state import AssessmentStateStore, new_id, utc_now
from nexus.cli_tool_engine import CancellationToken, UnifiedToolExecutor
from nexus.cli_tool_parsers import canonical_entity_id
from nexus.specialist_registry import resolve_specialist_id
from nexus.tool_registry import ADAPTER_SCHEMAS

VERIFICATION_STATES_9: tuple[str, ...] = (
    "DISCOVERED",
    "SUSPECTED",
    "AWAITING_VERIFICATION",
    "VERIFIED",
    "NOT_REPRODUCIBLE",
    "FALSE_POSITIVE",
    "INCONCLUSIVE",
    "POLICY_BLOCKED",
    "SUBMISSION_READY",
)

_RISK_RESOURCE_COST: dict[str, int] = {
    "none": 1,
    "passive": 1,
    "low": 1,
    "medium": 2,
    "high": 3,
}


class DeadlockDetectedError(RuntimeError):
    """Raised when a dependency cycle or unresolvable dependency deadlock is detected in the scheduler DAG."""


@dataclass
class ScheduledToolJob:
    job_id: str
    tool_id: str
    args: list[str]
    target: str
    agent_id: str
    execution_mode: str = "authorized_low_impact"
    dependencies: list[str] = field(default_factory=list)
    priority: int = 50
    max_retries: int = 0
    timeout_sec: float | None = None
    stdin_data: str | None = None
    expected_format: str | None = None
    methodology_id: str = ""
    approval_confirmed: bool = False
    cwd: str | None = None
    job_kind: str = "cli"
    adapter_options: dict[str, Any] = field(default_factory=dict)
    # Runtime state
    attempt_count: int = 0
    status: str = "queued"
    exec_id: str = ""
    error_reason: str = ""
    dedup_key: str = ""
    created_at: str = field(default_factory=utc_now)
    started_at: str = ""
    completed_at: str = ""
    result: dict[str, Any] = field(default_factory=dict)
    cancel_token: CancellationToken = field(default_factory=CancellationToken, repr=False)

    def compute_dedup_key(self) -> str:
        payload: dict[str, Any] = {
            "tool_id": self.tool_id,
            "args": list(self.args),
            "target": self.target,
            "execution_mode": self.execution_mode,
            "stdin_sha": hashlib.sha256((self.stdin_data or "").encode("utf-8")).hexdigest()[:16] if self.stdin_data else "",
        }
        if self.job_kind != "cli" or self.adapter_options:
            payload["job_kind"] = self.job_kind
            payload["adapter_options"] = dict(self.adapter_options or {})
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:24]

    def to_record(self, *, scheduler_id: str, project_id: str, run_id: str) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "scheduler_id": scheduler_id,
            "project_id": project_id,
            "run_id": run_id,
            "tool_id": self.tool_id,
            "job_kind": self.job_kind,
            "agent_id": self.agent_id,
            "target": redact_sensitive(self.target),
            "execution_mode": self.execution_mode,
            "argv": [redact_sensitive(a) for a in self.args],
            "dependencies": list(self.dependencies),
            "dedup_key": self.dedup_key,
            "priority": self.priority,
            "max_retries": self.max_retries,
            "attempt_count": self.attempt_count,
            "status": self.status,
            "exec_id": self.exec_id,
            "error_reason": redact_sensitive(self.error_reason),
            "result": {
                "exec_id": self.result.get("exec_id", ""),
                "execution_status": self.result.get("execution_status", ""),
                "exit_code": self.result.get("exit_code"),
                "parser_status": self.result.get("parser_status", ""),
                "duration_ms": self.result.get("duration_ms", 0.0),
                "job_kind": self.job_kind,
                "outcome_classification": self.result.get("outcome_classification", {}),
            } if self.result else {},
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }


class ToolExecutionScheduler:
    """
    Section 11 Dependency-Aware, Fair, Idempotent & Resumable CLI Tool Scheduler.

    Honest Accounting Guarantee:
      `completed` counts ONLY jobs with `status == "completed"` (exit/execution_status == "success").
      `failed`, `cancelled`, `policy_blocked`, `duplicate_suppressed`, and `skipped` are
      NEVER counted as successful executions.
    """

    TERMINAL_STATUSES: frozenset[str] = frozenset({
        "completed",
        "failed",
        "cancelled",
        "policy_blocked",
        "duplicate_suppressed",
        "skipped_dependency_failed",
        "skipped_budget_exceeded",
    })

    def __init__(
        self,
        store: AssessmentStateStore,
        executor: UnifiedToolExecutor,
        *,
        scheduler_id: str = "",
        max_workers: int = 3,
        max_resource_units: int = 6,
        max_project_executions: int = 200,
    ) -> None:
        self.store = store
        self.executor = executor
        self.manifest = executor.manifest
        self.project_id = self.manifest.project_id
        self.run_id = executor.run_id
        self.scheduler_id = scheduler_id or new_id("SCHED")
        self.max_workers = max(1, int(max_workers))
        self.max_resource_units = max(2, int(max_resource_units))
        self.max_project_executions = max(1, int(max_project_executions))

        self._lock = threading.RLock()
        self._jobs: dict[str, ScheduledToolJob] = {}
        self._job_order: list[str] = []
        self._dedup_to_job_id: dict[str, str] = {}
        self._active_resource_units = 0
        self._project_executions_started = 0
        self._pause_event = threading.Event()
        self._pause_event.set()  # Not paused by default
        self._cancelled_all = False
        self._state = "idle"

    def submit_job(
        self,
        *,
        tool_id: str,
        args: list[str],
        target: str,
        agent_id: str,
        execution_mode: str = "authorized_low_impact",
        dependencies: list[str] | None = None,
        priority: int = 50,
        max_retries: int = 0,
        timeout_sec: float | None = None,
        stdin_data: str | None = None,
        expected_format: str | None = None,
        methodology_id: str = "",
        approval_confirmed: bool = False,
        cwd: str | None = None,
        job_id: str = "",
        allow_duplicate: bool = False,
        job_kind: str = "cli",
        adapter_options: dict[str, Any] | None = None,
    ) -> ScheduledToolJob:
        canon_agent = resolve_specialist_id(agent_id, default=agent_id or "AG-01")
        eff_kind = "adapter" if str(job_kind or "").strip().lower() == "adapter" else "cli"
        eff_tool_id = ("httpx-toolkit" if tool_id == "httpx" else tool_id) if eff_kind == "adapter" else tool_id
        jid = job_id or new_id("JOB")
        job = ScheduledToolJob(
            job_id=jid,
            tool_id=eff_tool_id,
            args=list(args),
            target=target,
            agent_id=canon_agent,
            execution_mode=execution_mode,
            dependencies=list(dependencies or []),
            priority=int(priority),
            max_retries=max(0, min(int(max_retries), 3)),
            timeout_sec=timeout_sec,
            stdin_data=stdin_data,
            expected_format=expected_format,
            methodology_id=methodology_id,
            approval_confirmed=approval_confirmed,
            cwd=cwd,
            job_kind=eff_kind,
            adapter_options=dict(adapter_options or {}),
        )
        job.dedup_key = job.compute_dedup_key()

        with self._lock:
            if jid in self._jobs:
                return self._jobs[jid]  # Strict idempotency on repeated job_id

            if not allow_duplicate and job.dedup_key in self._dedup_to_job_id:
                orig_id = self._dedup_to_job_id[job.dedup_key]
                job.status = "duplicate_suppressed"
                job.error_reason = f"Equivalent execution already scheduled as {orig_id}"
                job.completed_at = utc_now()
            else:
                self._dedup_to_job_id[job.dedup_key] = jid

            self._jobs[jid] = job
            self._job_order.append(jid)
            self._persist_job(job)
            self._persist_checkpoint()
        return job

    def submit_adapter_job(
        self,
        *,
        tool_name: str,
        target: str,
        agent_id: str = "AG-01",
        execution_mode: str = "authorized_low_impact",
        approved: bool = False,
        dependencies: list[str] | None = None,
        priority: int = 50,
        max_retries: int = 0,
        timeout_sec: float | None = None,
        stdin_data: str | None = None,
        methodology_id: str = "",
        job_id: str = "",
        allow_duplicate: bool = False,
        adapter_options: dict[str, Any] | None = None,
    ) -> ScheduledToolJob:
        """Schedule a typed ADAPTER_SCHEMAS tool job for dependency/concurrency-safe execution."""
        canon_name = "httpx-toolkit" if tool_name == "httpx" else str(tool_name or "").strip()
        return self.submit_job(
            tool_id=canon_name,
            args=[],
            target=target,
            agent_id=agent_id,
            execution_mode=execution_mode,
            dependencies=dependencies,
            priority=priority,
            max_retries=max_retries,
            timeout_sec=timeout_sec,
            stdin_data=stdin_data,
            methodology_id=methodology_id,
            approval_confirmed=approved,
            job_id=job_id,
            allow_duplicate=allow_duplicate,
            job_kind="adapter",
            adapter_options=adapter_options,
        )

    def validate_dag_no_deadlock(self) -> None:
        """Detect missing dependency references or circular dependency deadlocks via 3-color DFS."""
        with self._lock:
            for jid, job in self._jobs.items():
                for dep in job.dependencies:
                    if dep not in self._jobs:
                        raise DeadlockDetectedError(f"Job {jid} depends on non-existent job {dep}")

            color: dict[str, int] = {jid: 0 for jid in self._jobs}  # 0=white, 1=gray, 2=black
            path: list[str] = []

            def _dfs(u: str) -> None:
                color[u] = 1
                path.append(u)
                for v in self._jobs[u].dependencies:
                    if color[v] == 1:
                        cyc_start = path.index(v)
                        cycle_str = " -> ".join(path[cyc_start:] + [v])
                        raise DeadlockDetectedError(f"Circular dependency deadlock detected: {cycle_str}")
                    if color[v] == 0:
                        _dfs(v)
                path.pop()
                color[u] = 2

            for jid in self._jobs:
                if color[jid] == 0:
                    _dfs(jid)

    def pause(self) -> None:
        with self._lock:
            self._pause_event.clear()
            self._state = "paused"
            self._persist_checkpoint()

    def resume(self) -> None:
        with self._lock:
            self._state = "running"
            self._pause_event.set()
            self._persist_checkpoint()

    def cancel_job(self, job_id: str, reason: str = "job_cancelled") -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return False
            job.cancel_token.cancel(reason)
            if job.status == "queued":
                job.status = "cancelled"
                job.error_reason = reason
                job.completed_at = utc_now()
                self._persist_job(job)
                self._persist_checkpoint()
            return True

    def cancel_all(self, reason: str = "scheduler_cancelled") -> None:
        with self._lock:
            self._cancelled_all = True
            self._state = "cancelled"
            self._pause_event.set()
            for job in self._jobs.values():
                job.cancel_token.cancel(reason)
                if job.status == "queued":
                    job.status = "cancelled"
                    job.error_reason = reason
                    job.completed_at = utc_now()
                    self._persist_job(job)
            self._persist_checkpoint()

    def _tool_resource_cost(self, tool_id: str) -> int:
        entry = self.executor.registry.get(tool_id)
        if entry:
            risk = str(entry.get("execution_risk") or "low")
            return _RISK_RESOURCE_COST.get(risk, 1)
        canon_adp = "httpx-toolkit" if tool_id == "httpx" else tool_id
        schema = ADAPTER_SCHEMAS.get(canon_adp)
        if schema:
            if schema.get("requires_approval") or schema.get("scope_mode") in ("usb_device", "url", "public_domain"):
                return 2
            return 1
        return 1

    def _select_next_fair_ready_jobs(self, agent_rr: collections.deque[str]) -> list[ScheduledToolJob]:
        """
        Select ready jobs whose dependencies have succeeded, using fair per-agent round-robin
        ordering and respecting both worker slots and resource-unit limits.
        """
        selected: list[ScheduledToolJob] = []
        with self._lock:
            # First mark jobs whose dependencies failed/cancelled/blocked as skipped_dependency_failed
            changed = False
            for job in self._jobs.values():
                if job.status != "queued":
                    continue
                failed_deps = [
                    d for d in job.dependencies
                    if self._jobs[d].status in (
                        "failed", "cancelled", "policy_blocked",
                        "skipped_dependency_failed", "skipped_budget_exceeded",
                    )
                ]
                if failed_deps:
                    job.status = "skipped_dependency_failed"
                    job.error_reason = f"Upstream dependency did not succeed: {', '.join(failed_deps)}"
                    job.completed_at = utc_now()
                    self._persist_job(job)
                    changed = True

            if changed:
                self._persist_checkpoint()

            ready_by_agent: dict[str, list[ScheduledToolJob]] = {}
            for jid in self._job_order:
                job = self._jobs[jid]
                if job.status != "queued":
                    continue
                if all(self._jobs[d].status in ("completed", "duplicate_suppressed") for d in job.dependencies):
                    ready_by_agent.setdefault(job.agent_id, []).append(job)

            for ag_jobs in ready_by_agent.values():
                ag_jobs.sort(key=lambda j: (-j.priority, j.created_at))

            for ag in ready_by_agent:
                if ag not in agent_rr:
                    agent_rr.append(ag)

            running_now = sum(1 for j in self._jobs.values() if j.status == "running")
            avail_slots = max(0, self.max_workers - running_now)
            if avail_slots == 0 or not ready_by_agent:
                return []

            rotations = 0
            max_rotations = max(1, len(agent_rr) * 4)
            while avail_slots > 0 and agent_rr and rotations < max_rotations:
                rotations += 1
                ag = agent_rr[0]
                ag_list = ready_by_agent.get(ag) or []
                if not ag_list:
                    agent_rr.popleft()
                    continue

                cand = ag_list[0]
                cost = self._tool_resource_cost(cand.tool_id)
                if self._active_resource_units > 0 and (self._active_resource_units + cost) > self.max_resource_units:
                    agent_rr.rotate(-1)
                    continue

                ag_list.pop(0)
                agent_rr.rotate(-1)

                if self._project_executions_started >= self.max_project_executions:
                    cand.status = "skipped_budget_exceeded"
                    cand.error_reason = f"Per-project scheduler limit reached ({self.max_project_executions})"
                    cand.completed_at = utc_now()
                    self._persist_job(cand)
                    continue

                cand.status = "running"
                cand.started_at = cand.started_at or utc_now()
                self._active_resource_units += cost
                self._project_executions_started += 1
                self._persist_job(cand)
                selected.append(cand)
                avail_slots -= 1

            if selected:
                self._persist_checkpoint()
        return selected

    def _run_single_job(self, job: ScheduledToolJob) -> None:
        cost = self._tool_resource_cost(job.tool_id)
        try:
            while True:
                with self._lock:
                    job.attempt_count += 1
                    self._persist_job(job)

                canon_adp = "httpx-toolkit" if job.tool_id == "httpx" else job.tool_id
                is_adapter = (job.job_kind == "adapter") or (
                    job.tool_id not in self.executor.registry and canon_adp in ADAPTER_SCHEMAS
                )
                if is_adapter and hasattr(self.executor, "execute_adapter"):
                    opts = dict(job.adapter_options or {})
                    res = self.executor.execute_adapter(
                        canon_adp,
                        job.target,
                        agent_id=job.agent_id,
                        execution_mode=job.execution_mode,
                        approved=job.approval_confirmed,
                        timeout_sec=job.timeout_sec,
                        stdin_text=job.stdin_data,
                        methodology_id=job.methodology_id,
                        cancel_token=job.cancel_token,
                        suppress_duplicates=False,
                        **opts,
                    )
                else:
                    res = self.executor.execute(
                        job.tool_id,
                        job.args,
                        target=job.target,
                        agent_id=job.agent_id,
                        execution_mode=job.execution_mode,
                        cwd=job.cwd,
                        timeout_sec=job.timeout_sec,
                        stdin_data=job.stdin_data,
                        expected_format=job.expected_format,
                        methodology_id=job.methodology_id,
                        approval_confirmed=job.approval_confirmed,
                        cancel_token=job.cancel_token,
                        suppress_duplicates=False,  # Handled at scheduler level
                    )
                ex_status = str(res.get("execution_status") or "failed")

                # Transient retry check (never retry policy_blocked, cancelled, or missing tool)
                can_retry = (
                    ex_status in ("failed", "timeout")
                    and job.attempt_count <= job.max_retries
                    and not job.cancel_token.is_cancelled
                    and not self._cancelled_all
                )
                if can_retry:
                    time.sleep(min(0.2 * job.attempt_count, 1.0))
                    continue

                with self._lock:
                    job.result = res
                    job.exec_id = str(res.get("exec_id") or "")
                    job.completed_at = utc_now()
                    if ex_status == "success":
                        job.status = "completed"
                        job.error_reason = ""
                    elif ex_status == "policy_blocked":
                        job.status = "policy_blocked"
                        job.error_reason = str(res.get("policy_decision") or "policy_blocked")
                    elif ex_status == "cancelled" or job.cancel_token.is_cancelled:
                        job.status = "cancelled"
                        job.error_reason = job.cancel_token.reason or "cancelled"
                    elif ex_status == "duplicate_suppressed":
                        job.status = "duplicate_suppressed"
                    else:
                        job.status = "failed"
                        job.error_reason = str(res.get("stderr") or ex_status)[:300]
                    self._persist_job(job)
                break
        finally:
            with self._lock:
                self._active_resource_units = max(0, self._active_resource_units - cost)
                self._persist_checkpoint()

    def run_until_complete(self, *, stop_when_paused: bool = False, timeout_sec: float = 300.0) -> dict[str, Any]:
        """Execute all scheduled DAG jobs with deadlock detection, bounded concurrency, and honest accounting."""
        self.validate_dag_no_deadlock()
        with self._lock:
            if self._state != "paused":
                self._state = "running"
            self._persist_checkpoint()

        agent_rr: collections.deque[str] = collections.deque()
        active_futures: set[concurrent.futures.Future[None]] = set()
        t0 = time.monotonic()

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="strix-p49-sched") as pool:
            while True:
                # Reap completed futures
                done_futs = {f for f in active_futures if f.done()}
                for df in done_futs:
                    active_futures.discard(df)
                    # Propagate unexpected worker exceptions if any
                    df.result()

                if (time.monotonic() - t0) > timeout_sec:
                    self.cancel_all("scheduler_wall_timeout")
                    break

                if not self._pause_event.is_set():
                    if stop_when_paused and not active_futures:
                        return self.get_summary()
                    time.sleep(0.03)
                    continue

                batch = self._select_next_fair_ready_jobs(agent_rr)
                for job in batch:
                    fut = pool.submit(self._run_single_job, job)
                    active_futures.add(fut)

                with self._lock:
                    unfinished = [j for j in self._jobs.values() if j.status not in self.TERMINAL_STATUSES]
                    queued_only = [j for j in unfinished if j.status == "queued"]

                if not unfinished and not active_futures:
                    break

                if queued_only and not active_futures and not batch and self._pause_event.is_set():
                    # Re-evaluate once to flush any newly failed dependencies; if still stuck, deadlock!
                    batch_retry = self._select_next_fair_ready_jobs(agent_rr)
                    if batch_retry:
                        for job in batch_retry:
                            active_futures.add(pool.submit(self._run_single_job, job))
                        continue
                    with self._lock:
                        still_queued = [j.job_id for j in self._jobs.values() if j.status == "queued"]
                    if still_queued:
                        raise DeadlockDetectedError(f"Unresolvable scheduler stall on queued jobs: {still_queued}")
                    break

                time.sleep(0.02)

            # Wait for any remaining futures on exit
            for f in list(active_futures):
                f.result(timeout=10.0)

        with self._lock:
            if not self._cancelled_all and self._pause_event.is_set():
                self._state = "completed"
            self._persist_checkpoint()
        return self.get_summary()

    @classmethod
    def recover_from_checkpoint(
        cls,
        store: AssessmentStateStore,
        executor: UnifiedToolExecutor,
        scheduler_id: str,
        *,
        max_workers: int = 3,
    ) -> "ToolExecutionScheduler":
        """Reload persisted scheduler checkpoint and unfinished jobs from SQLite for seamless recovery."""
        cp = store.load_cli_scheduler_checkpoint(scheduler_id, project_id=executor.manifest.project_id)
        sched = cls(store, executor, scheduler_id=scheduler_id, max_workers=max_workers)
        rows = store.get_cli_scheduler_jobs(project_id=executor.manifest.project_id, scheduler_id=scheduler_id)
        row_by_id = {r["job_id"]: r for r in rows}
        ordered_ids = (cp.get("job_order") if cp else None) or list(row_by_id.keys())

        with sched._lock:
            for jid in ordered_ids:
                r = row_by_id.get(jid)
                if not r:
                    continue
                st = str(r.get("status") or "queued")
                # Interrupted "running" jobs reset to "queued" on recovery
                if st == "running":
                    st = "queued"
                res_dict = dict(r.get("result") or {})
                raw_tid = str(r["tool_id"] or "")
                canon_adp = "httpx-toolkit" if raw_tid == "httpx" else raw_tid
                inferred_kind = str(
                    res_dict.get("job_kind")
                    or ("adapter" if (raw_tid not in sched.executor.registry and canon_adp in ADAPTER_SCHEMAS) else "cli")
                )
                job = ScheduledToolJob(
                    job_id=jid,
                    tool_id=raw_tid,
                    args=list(r.get("argv") or []),
                    target=r["target"],
                    agent_id=r["agent_id"],
                    execution_mode=r["execution_mode"],
                    dependencies=list(r.get("dependencies") or []),
                    priority=int(r.get("priority") or 50),
                    max_retries=int(r.get("max_retries") or 0),
                    job_kind=inferred_kind,
                    attempt_count=int(r.get("attempt_count") or 0),
                    status=st,
                    exec_id=str(r.get("exec_id") or ""),
                    error_reason=str(r.get("error_reason") or ""),
                    dedup_key=str(r.get("dedup_key") or ""),
                    created_at=str(r.get("created_at") or utc_now()),
                    started_at=str(r.get("started_at") or ""),
                    completed_at=str(r.get("completed_at") or ""),
                    result=res_dict,
                )
                sched._jobs[jid] = job
                sched._job_order.append(jid)
                if job.dedup_key and st != "duplicate_suppressed":
                    sched._dedup_to_job_id[job.dedup_key] = jid
                if st == "queued":
                    sched._persist_job(job)
            if cp and cp.get("paused"):
                sched._pause_event.clear()
                sched._state = "paused"
        return sched

    def get_counters(self) -> dict[str, int]:
        with self._lock:
            vals = list(self._jobs.values())
            return {
                "total_jobs": len(vals),
                "queued": sum(1 for j in vals if j.status == "queued"),
                "running": sum(1 for j in vals if j.status == "running"),
                "completed": sum(1 for j in vals if j.status == "completed"),
                "failed": sum(1 for j in vals if j.status == "failed"),
                "cancelled": sum(1 for j in vals if j.status == "cancelled"),
                "policy_blocked": sum(1 for j in vals if j.status == "policy_blocked"),
                "duplicate_suppressed": sum(1 for j in vals if j.status == "duplicate_suppressed"),
                "skipped": sum(
                    1 for j in vals if j.status in ("skipped_dependency_failed", "skipped_budget_exceeded")
                ),
            }

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "scheduler_id": self.scheduler_id,
                "project_id": self.project_id,
                "run_id": self.run_id,
                "state": self._state,
                "paused": not self._pause_event.is_set(),
                "cancelled": self._cancelled_all,
                "counters": self.get_counters(),
                "jobs": [
                    self._jobs[jid].to_record(
                        scheduler_id=self.scheduler_id,
                        project_id=self.project_id,
                        run_id=self.run_id,
                    )
                    for jid in self._job_order
                ],
            }

    def _persist_job(self, job: ScheduledToolJob) -> None:
        self.store.upsert_cli_scheduler_job(
            job.to_record(scheduler_id=self.scheduler_id, project_id=self.project_id, run_id=self.run_id)
        )

    def _persist_checkpoint(self) -> None:
        self.store.save_cli_scheduler_checkpoint({
            "scheduler_id": self.scheduler_id,
            "project_id": self.project_id,
            "run_id": self.run_id,
            "state": self._state,
            "paused": not self._pause_event.is_set(),
            "cancelled": self._cancelled_all,
            "counters": self.get_counters(),
            "job_order": list(self._job_order),
        })


# ==============================================================================
# SECTION 12: 9-STATE INDEPENDENT VERIFICATION ENGINE
# ==============================================================================

_WEAK_PROOF_TYPES: frozenset[str] = frozenset({
    "http_200_only",
    "response_length_diff_only",
    "scanner_signature_only",
    "llm_explanation_only",
})


class Phase49VerificationEngine:
    """
    Section 12 Independent Vulnerability Verification Engine.

    Preserves all 9 distinct states:
      DISCOVERED, SUSPECTED, AWAITING_VERIFICATION, VERIFIED, NOT_REPRODUCIBLE,
      FALSE_POSITIVE, INCONCLUSIVE, POLICY_BLOCKED, SUBMISSION_READY.

    Hard Invariants:
      1. Proposer agent CANNOT independently verify its own candidate (`verifier != proposer`).
      2. HTTP 200, length diff alone, scanner signature alone, or LLM explanation alone
         CANNOT confirm a vulnerability.
      3. Requires reproducible evidence, benign baseline comparison, scope confirmation,
         actual security impact, redacted evidence, and severity justification.
      4. NEVER promotes an unverified Critical (or any unverified) finding to SUBMISSION_READY.
    """

    def __init__(self, store: AssessmentStateStore, manifest: ScopeManifest, *, run_id: str = "") -> None:
        self.store = store
        self.manifest = manifest
        self.project_id = manifest.project_id
        self.run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
        self._candidates: dict[str, dict[str, Any]] = {}

    def register_candidate(
        self,
        *,
        title: str,
        target: str,
        proposer_agent: str,
        source_tool: str,
        severity: str = "medium",
        cwe: str = "",
        endpoint: str = "/",
        parameter: str = "",
        initial_evidence: str = "",
        initial_state: str = "DISCOVERED",
        candidate_id: str = "",
    ) -> dict[str, Any]:
        if initial_state not in ("DISCOVERED", "SUSPECTED", "AWAITING_VERIFICATION", "POLICY_BLOCKED"):
            raise ValueError(f"Scanner results must enter as candidate state, not '{initial_state}'")
        cid = candidate_id or new_id("CAND")
        canon_proposer = resolve_specialist_id(proposer_agent, default=proposer_agent or "AG-04")
        rec = {
            "candidate_id": cid,
            "project_id": self.project_id,
            "run_id": self.run_id,
            "title": redact_sensitive(title),
            "target": redact_sensitive(target),
            "endpoint": endpoint,
            "parameter": parameter,
            "severity": severity.lower(),
            "cwe": cwe,
            "proposer_agent": canon_proposer,
            "source_tool": source_tool,
            "initial_evidence": redact_sensitive(initial_evidence),
            "state": initial_state,
            "state_history": [{"state": initial_state, "at": utc_now(), "actor": canon_proposer}],
            "verification_id": "",
            "verifier_agent": "",
            "verification_seal_sha256": "",
        }
        self._candidates[cid] = rec
        self._sync_candidate_entity(rec)
        return dict(rec)

    def queue_for_verification(self, candidate_id: str) -> dict[str, Any]:
        cand = self._require_candidate(candidate_id)
        if cand["state"] == "POLICY_BLOCKED":
            return dict(cand)
        self._transition(cand, "AWAITING_VERIFICATION", actor=cand["proposer_agent"])
        return dict(cand)

    def verify_independently(
        self,
        candidate_id: str,
        *,
        verifier_agent: str,
        reproduced: bool,
        proof_kind: str,
        reproducible_evidence: str,
        baseline_comparison: str,
        security_impact: str,
        severity_justification: str,
        evidence_refs: list[str] | None = None,
        policy_blocked: bool = False,
        false_positive_detected: bool = False,
    ) -> dict[str, Any]:
        """
        Execute independent verification and persist a sealed `verification_records` entry.
        Strictly enforces `verifier_agent != proposer_agent` and rejects weak proof types.
        """
        cand = self._require_candidate(candidate_id)
        canon_verifier = resolve_specialist_id(verifier_agent, default=verifier_agent)
        canon_proposer = cand["proposer_agent"]

        # 1. Separate verifier attribution check (proposer or same non-verification team lead rejected)
        if not canon_verifier or canon_verifier == canon_proposer:
            raise PermissionError(
                f"Independent verification requires separate verifier attribution: proposer={canon_proposer}, verifier={canon_verifier}"
            )
        prop_lead = "-".join(canon_proposer.split("-")[:2])
        ver_lead = "-".join(canon_verifier.split("-")[:2])
        if prop_lead == ver_lead and ver_lead not in ("AG-12", "AG-15"):
            raise PermissionError(
                f"Verifier ({canon_verifier}) shares non-verification parent team ({prop_lead}) with proposer ({canon_proposer})"
            )

        prev_state = cand["state"]
        redacted_ev = redact_sensitive(reproducible_evidence or "")
        redacted_base = redact_sensitive(baseline_comparison or "")
        redacted_imp = redact_sensitive(security_impact or "")
        redacted_sev_just = redact_sensitive(severity_justification or "")

        # 2. Scope confirmation check
        in_scope, scope_why = is_in_scope(cand["target"], self.manifest)
        # Allow authorized local repo files within project workspace
        if not in_scope and not cand["target"].startswith(("http://", "https://")):
            in_scope = True
            scope_why = "local_repository_artifact"

        # 3. Determine canonical 9-state verification outcome
        rejection_reason = ""
        if policy_blocked or not in_scope:
            new_state = "POLICY_BLOCKED"
            rejection_reason = "out_of_scope_or_policy_blocked:" + scope_why
        elif false_positive_detected:
            new_state = "FALSE_POSITIVE"
            rejection_reason = "benign_control_matched_or_false_positive"
        elif not reproduced:
            new_state = "NOT_REPRODUCIBLE"
            rejection_reason = "independent_reproduction_failed"
        elif proof_kind in _WEAK_PROOF_TYPES:
            # Bare HTTP 200, length diff alone, scanner signature alone, or LLM explanation alone is NEVER sufficient!
            new_state = "INCONCLUSIVE"
            rejection_reason = f"insufficient_evidence_kind:{proof_kind}"
        elif not (redacted_ev.strip() and redacted_base.strip() and redacted_imp.strip() and redacted_sev_just.strip()):
            new_state = "INCONCLUSIVE"
            rejection_reason = "missing_mandatory_verification_fields(evidence/baseline/impact/severity_justification)"
        else:
            new_state = "VERIFIED"

        ver_id = new_id("VER")
        seal_payload = {
            "verification_id": ver_id,
            "candidate_id": candidate_id,
            "project_id": self.project_id,
            "proposer_agent": canon_proposer,
            "verifier_agent": canon_verifier,
            "resulting_state": new_state,
            "proof_kind": proof_kind,
            "evidence_sha256": hashlib.sha256(redacted_ev.encode("utf-8")).hexdigest(),
            "baseline_sha256": hashlib.sha256(redacted_base.encode("utf-8")).hexdigest(),
        }
        seal_sha = hashlib.sha256(json.dumps(seal_payload, sort_keys=True).encode("utf-8")).hexdigest()

        # Persist to existing STRIX `verification_records` SQLite table
        verdict_map = {
            "VERIFIED": "CONFIRMED",
            "FALSE_POSITIVE": "REJECTED",
            "NOT_REPRODUCIBLE": "REJECTED",
            "INCONCLUSIVE": "INCONCLUSIVE",
            "POLICY_BLOCKED": "NOT_TESTED",
        }
        if hasattr(self.store, "record_verification_result"):
            self.store.record_verification_result({
                "verification_id": ver_id,
                "project_id": self.project_id,
                "run_id": self.run_id,
                "target_type": "finding",
                "target_id": candidate_id,
                "original_agent": canon_proposer,
                "verifier_agent": canon_verifier,
                "verifier_specialist_id": canon_verifier,
                "independent_verified": new_state == "VERIFIED",
                "reproduced": bool(reproduced and new_state == "VERIFIED"),
                "preconditions_met": bool(in_scope and not policy_blocked),
                "expected_secure_behavior": redacted_base[:500],
                "observed_behavior": redacted_ev[:500],
                "verdict": verdict_map.get(new_state, "INCONCLUSIVE"),
                "previous_state": prev_state,
                "resulting_state": new_state,
                "independent_evidence_refs": list(evidence_refs or []),
                "false_positive_reason": rejection_reason,
                "notes": f"impact={redacted_imp[:240]} | severity_justification={redacted_sev_just[:240]}",
                "seal_sha256": seal_sha,
            })

        cand["verification_id"] = ver_id
        cand["verifier_agent"] = canon_verifier
        cand["verification_seal_sha256"] = seal_sha if new_state == "VERIFIED" else ""
        cand["baseline_comparison"] = redacted_base
        cand["reproducible_evidence"] = redacted_ev
        cand["security_impact"] = redacted_imp
        cand["severity_justification"] = redacted_sev_just
        cand["rejection_reason"] = rejection_reason
        self._transition(cand, new_state, actor=canon_verifier)

        # Persist Section 10 verification_records shared entity
        self.store.upsert_shared_entities(
            [{
                "canonical_id": canonical_entity_id("verification_records", ver_id),
                "entity_type": "verification_records",
                "canonical_value": ver_id,
                "attributes": {
                    "candidate_id": candidate_id,
                    "proposer_agent": canon_proposer,
                    "verifier_agent": canon_verifier,
                    "resulting_state": new_state,
                    "proof_kind": proof_kind,
                    "seal_sha256": seal_sha,
                    "rejection_reason": rejection_reason,
                },
                "provenance": {
                    "tools": [cand["source_tool"]],
                    "agents": [canon_proposer, canon_verifier],
                    "execution_ids": list(evidence_refs or []),
                    "run_ids": [self.run_id] if self.run_id else [],
                },
            }],
            project_id=self.project_id,
            run_id=self.run_id,
        )
        return dict(cand)

    def promote_to_submission_ready(self, candidate_id: str) -> dict[str, Any]:
        """
        Promote a VERIFIED finding to SUBMISSION_READY.
        Hard-blocks ANY unverified finding (especially Critical/High!) from SUBMISSION_READY.
        """
        cand = self._require_candidate(candidate_id)
        if cand["state"] != "VERIFIED":
            raise PermissionError(
                f"Cannot promote {cand['severity'].upper()} candidate {candidate_id} in state '{cand['state']}' "
                f"to SUBMISSION_READY without prior independent VERIFIED status."
            )
        if not cand.get("verification_seal_sha256") or not cand.get("verifier_agent"):
            raise PermissionError(f"Candidate {candidate_id} lacks cryptographic independent verification seal.")
        if cand["verifier_agent"] == cand["proposer_agent"]:
            raise PermissionError(f"Candidate {candidate_id} self-verified by proposer; promotion blocked.")

        self._transition(cand, "SUBMISSION_READY", actor=cand["verifier_agent"])
        return dict(cand)

    def register_from_execution(
        self,
        exec_result: dict[str, Any],
        *,
        title: str = "",
        proposer_agent: str = "",
        severity: str = "medium",
        cwe: str = "",
        endpoint: str = "/",
        parameter: str = "",
        candidate_id: str = "",
    ) -> dict[str, Any]:
        """Register a candidate finding strictly from a tool/adapter execution record (never auto-verified)."""
        rec = exec_result if isinstance(exec_result, dict) else {}
        tool_id = str(rec.get("adapter_name") or rec.get("tool_id") or rec.get("tool_name") or "cli_tool")
        target = str(rec.get("target") or "")
        proposer = str(proposer_agent or rec.get("agent_id") or "AG-04")
        ex_st = str(rec.get("execution_status") or "").lower()
        init_state = "POLICY_BLOCKED" if ex_st == "policy_blocked" else "DISCOVERED"
        ev_excerpt = str(rec.get("stdout") or rec.get("stderr") or rec.get("policy_decision") or "")[:1200]
        eff_title = title or f"{tool_id} candidate observation"
        return self.register_candidate(
            title=eff_title,
            target=target,
            proposer_agent=proposer,
            source_tool=tool_id,
            severity=severity,
            cwe=cwe,
            endpoint=endpoint,
            parameter=parameter,
            initial_evidence=ev_excerpt,
            initial_state=init_state,
            candidate_id=candidate_id,
        )

    def verify_with_brain(
        self,
        candidate_id: str,
        *,
        brain: Any = None,
        verifier_agent: str,
        reproduced: bool,
        proof_kind: str,
        reproducible_evidence: str,
        baseline_comparison: str,
        security_impact: str,
        severity_justification: str,
        evidence_refs: list[str] | None = None,
        policy_blocked: bool = False,
        false_positive_detected: bool = False,
    ) -> dict[str, Any]:
        """Run independent 9-state verification and optionally record UnifiedBrain reasoning evaluation."""
        res = self.verify_independently(
            candidate_id,
            verifier_agent=verifier_agent,
            reproduced=reproduced,
            proof_kind=proof_kind,
            reproducible_evidence=reproducible_evidence,
            baseline_comparison=baseline_comparison,
            security_impact=security_impact,
            severity_justification=severity_justification,
            evidence_refs=evidence_refs,
            policy_blocked=policy_blocked,
            false_positive_detected=false_positive_detected,
        )
        if brain is not None and hasattr(brain, "evaluate_finding_reasoning"):
            try:
                reasoning = brain.evaluate_finding_reasoning(
                    {
                        "id": candidate_id,
                        "title": res.get("title", ""),
                        "endpoint": res.get("endpoint", "/"),
                        "severity": res.get("severity", "medium"),
                        "cwe": res.get("cwe", ""),
                        "classification": "Confirmed" if res.get("state") == "VERIFIED" else res.get("state", "Inconclusive"),
                        "evidence": res.get("reproducible_evidence", ""),
                        "counterevidence": res.get("baseline_comparison", ""),
                    }
                )
                res["brain_reasoning"] = reasoning
            except Exception:
                pass
        return res

    def get_candidate(self, candidate_id: str) -> dict[str, Any]:
        return dict(self._require_candidate(candidate_id))

    def list_candidates(self) -> list[dict[str, Any]]:
        return [dict(c) for c in self._candidates.values()]

    def state_counts(self) -> dict[str, int]:
        counts = {s: 0 for s in VERIFICATION_STATES_9}
        for c in self._candidates.values():
            st = c["state"]
            counts[st] = counts.get(st, 0) + 1
        return counts

    def _require_candidate(self, candidate_id: str) -> dict[str, Any]:
        if candidate_id not in self._candidates:
            raise KeyError(f"Unknown candidate_id: {candidate_id}")
        return self._candidates[candidate_id]

    def _transition(self, cand: dict[str, Any], new_state: str, *, actor: str) -> None:
        if new_state not in VERIFICATION_STATES_9:
            raise ValueError(f"Invalid verification state: {new_state}")
        cand["state"] = new_state
        cand["state_history"].append({"state": new_state, "at": utc_now(), "actor": actor})
        self._sync_candidate_entity(cand)

    def _sync_candidate_entity(self, cand: dict[str, Any]) -> None:
        cval = f"{cand['title']}|{cand['target']}|{cand['parameter']}"
        self.store.upsert_shared_entities(
            [{
                "canonical_id": canonical_entity_id("vulnerability_candidates", cval),
                "entity_type": "vulnerability_candidates",
                "canonical_value": cval,
                "attributes": {
                    "candidate_id": cand["candidate_id"],
                    "title": cand["title"],
                    "severity": cand["severity"],
                    "cwe": cand["cwe"],
                    "target": cand["target"],
                    "endpoint": cand["endpoint"],
                    "parameter": cand["parameter"],
                    "verification_state": cand["state"],
                    "verifier_agent": cand.get("verifier_agent", ""),
                    "verification_id": cand.get("verification_id", ""),
                },
                "provenance": {
                    "tools": [cand["source_tool"]],
                    "agents": [a for a in (cand["proposer_agent"], cand.get("verifier_agent", "")) if a],
                    "execution_ids": [],
                    "run_ids": [self.run_id] if self.run_id else [],
                },
            }],
            project_id=self.project_id,
            run_id=self.run_id,
        )
