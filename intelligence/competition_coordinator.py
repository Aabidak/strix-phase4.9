#!/usr/bin/env python3
"""
Competition Queue Coordinator (`intelligence/competition_coordinator.py`).

Manages 1..500+ queued CTF challenges with:
  - Deadline-aware priority scheduling (`COMPETITION` profile)
  - Duplicate challenge content-hash detection
  - Bounded worker concurrency (`default=2`, configurable `1..16`)
  - Pause / resume / cancel lifecycle controls
  - Persistent crash-resumable checkpoints via `CTFIntelligenceMemoryDB`
  - Strict per-challenge exception isolation (one crash never kills the queue)
"""
from __future__ import annotations

import concurrent.futures
import datetime
import heapq
import math
import threading
from typing import Any, Callable

from .competition_workspace import ChallengeWorkspaceRecord, CompetitionWorkspace
from .contracts import OperatingProfile, VerificationVerdict
from .persistent_memory import CTFIntelligenceMemoryDB
from .resource_optimizer import ResourceOptimizer


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class CompetitionCoordinator:
    """Thread-safe, checkpointed multi-challenge competition queue scheduler."""

    def __init__(
        self,
        *,
        competition_id: str = "COMP-DEFAULT",
        workspace: CompetitionWorkspace | None = None,
        memory_db: CTFIntelligenceMemoryDB | None = None,
        resource_optimizer: ResourceOptimizer | None = None,
        max_workers: int = 2,
        profile: OperatingProfile = OperatingProfile.COMPETITION,
        use_adaptive_cap: bool = False,
    ) -> None:
        if not (1 <= int(max_workers) <= 16):
            raise ValueError("max_workers must be between 1 and 16.")
        self.competition_id = competition_id
        self.workspace = workspace or CompetitionWorkspace(competition_id)
        self.memory_db = memory_db
        self.resource_optimizer = resource_optimizer or ResourceOptimizer()
        self.max_workers = int(max_workers)
        self.profile = profile
        self.use_adaptive_cap = bool(use_adaptive_cap)

        self._lock = threading.RLock()
        self._heap: list[tuple[float, float, int, str]] = []
        self._seq = 0
        self._paused = False
        self._cancelled_all = False
        self._cancelled_ids: set[str] = set()
        self._active_workers = 0
        self._peak_active_workers = 0
        self._execution_order: list[str] = []
        self._category_stats: dict[str, list[int]] = {}  # category -> [attempts, verified]

    def _historical_solve_rate(self, category: str) -> float:
        cat = str(category or "").strip().lower()
        if not cat:
            return 0.6
        stats = self._category_stats.get(cat)
        if not stats or stats[0] <= 0:
            return 0.6
        # Laplace-smoothed historical solve rate in [0.2, 1.0]
        rate = (stats[1] + 1.0) / (stats[0] + 2.0)
        return max(0.2, min(1.0, rate))

    def compute_effective_priority(self, rec: ChallengeWorkspaceRecord, *, now_ts: float | None = None) -> float:
        """Compute Section-9 effective priority combining points/effort, deadline urgency, evidence, readiness & solve history.

        Preserves exact legacy `float(rec.priority)` sorting when `rec.points <= 0`.
        """
        if int(getattr(rec, "points", 0) or 0) <= 0:
            return float(rec.priority)
        points = float(rec.points)
        effort = max(0.1, float(getattr(rec, "expected_effort", 0.5) or 0.5))
        roi = points / effort
        ev_cnt = max(0, int(getattr(rec, "evidence_count", 0) or 0), len(rec.evidence_timeline or ()))
        ev_boost = 1.0 + min(0.5, 0.08 * ev_cnt)
        diff_w = max(0.25, float(getattr(rec, "difficulty_weight", 1.0) or 1.0))
        tool_ready = bool(getattr(rec, "tool_ready", True))
        model_ready = bool(getattr(rec, "model_ready", True))
        readiness = (1.0 if tool_ready else 0.35) * (1.0 if model_ready else 0.70)
        hist_factor = 0.7 + 0.6 * self._historical_solve_rate(rec.category_hint)
        depth = str(getattr(rec, "reasoning_depth", "BALANCED") or "BALANCED").upper().strip()
        depth_factor = {
            "FAST": 1.15,
            "BALANCED": 1.0,
            "COMPETITION": 1.10,
            "LEARNING": 0.95,
            "DEEP": 0.90,
        }.get(depth, 1.0)
        urgency = 1.0
        if rec.deadline_ts is not None:
            ref_now = float(now_ts) if now_ts is not None else datetime.datetime.now(datetime.timezone.utc).timestamp()
            rem = float(rec.deadline_ts) - ref_now
            if rem <= 0:
                urgency = 2.0
            elif rem < 600.0:
                urgency = 1.0 + (600.0 - rem) / 600.0
        base = float(rec.priority) * 0.25 + roi * 0.75
        return round((base * ev_boost * readiness * hist_factor * depth_factor * urgency) / (diff_w ** 0.25), 4)

    def _priority_key(self, rec: ChallengeWorkspaceRecord, seq: int) -> tuple[float, float, int, str]:
        deadline_key = float(rec.deadline_ts) if rec.deadline_ts is not None else math.inf
        prio_key = -self.compute_effective_priority(rec)
        if self.profile == OperatingProfile.COMPETITION:
            # Tightest deadline first, then highest effective priority, then FIFO
            return (deadline_key, prio_key, seq, rec.challenge_id)
        return (prio_key, deadline_key, seq, rec.challenge_id)

    def _checkpoint(self, rec: ChallengeWorkspaceRecord, stage: str) -> None:
        if self.memory_db is None:
            return
        self.memory_db.save_checkpoint(
            scope_id=self.competition_id,
            challenge_id=rec.challenge_id,
            stage=stage,
            status=rec.status,
            state={
                "title": rec.title,
                "content_hash": rec.content_hash,
                "priority": rec.priority,
                "points": getattr(rec, "points", 0),
                "expected_effort": getattr(rec, "expected_effort", 0.5),
                "evidence_count": getattr(rec, "evidence_count", 0),
                "deadline_ts": rec.deadline_ts,
                "verification_state": rec.verification_state,
                "duplicate_of": rec.duplicate_of,
                "error": rec.error[:240] if rec.error else "",
            },
        )

    def enqueue_challenge(self, spec: dict[str, Any]) -> dict[str, Any]:
        rec = self.workspace.import_challenge(spec)
        if self.memory_db is not None:
            self.memory_db.upsert_challenge_metadata(
                challenge_id=rec.challenge_id,
                competition_id=self.competition_id,
                title=rec.title,
                category=rec.category_hint,
                difficulty_estimate=rec.difficulty_estimate,
                status=rec.status,
                content_hash=rec.content_hash,
                metadata={"priority": rec.priority, "deadline_ts": rec.deadline_ts},
            )
        if rec.status == "DUPLICATE":
            self._checkpoint(rec, "DUPLICATE_DETECTED")
            return {
                "challenge_id": rec.challenge_id,
                "status": "DUPLICATE",
                "duplicate_of": rec.duplicate_of,
                "content_hash": rec.content_hash,
            }
        with self._lock:
            self._seq += 1
            rec.status = "PAUSED" if self._paused else "QUEUED"
            heapq.heappush(self._heap, self._priority_key(rec, self._seq))
        self._checkpoint(rec, "ENQUEUED")
        return {
            "challenge_id": rec.challenge_id,
            "status": rec.status,
            "content_hash": rec.content_hash,
        }

    def enqueue_batch(self, specs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [self.enqueue_challenge(s) for s in specs]

    def pause(self) -> None:
        with self._lock:
            self._paused = True
            for rec in self.workspace.list_workspaces(status="QUEUED"):
                rec.status = "PAUSED"
                rec.updated_at = _utc_now()
                self._checkpoint(rec, "PAUSED")

    def resume(self) -> int:
        resumed = 0
        with self._lock:
            self._paused = False
            self._cancelled_all = False
            queued_in_heap = {item[3] for item in self._heap}
            for rec in self.workspace.list_workspaces(status="PAUSED"):
                rec.status = "QUEUED"
                rec.updated_at = _utc_now()
                self._checkpoint(rec, "RESUMED")
                if rec.challenge_id not in self._cancelled_ids:
                    if rec.challenge_id not in queued_in_heap:
                        self._seq += 1
                        heapq.heappush(self._heap, self._priority_key(rec, self._seq))
                        queued_in_heap.add(rec.challenge_id)
                    resumed += 1
        return resumed

    def cancel(self, challenge_id: str | None = None) -> int:
        cancelled = 0
        with self._lock:
            if challenge_id is None:
                self._cancelled_all = True
                while self._heap:
                    _, _, _, cid = heapq.heappop(self._heap)
                    self._cancelled_ids.add(cid)
                    rec = self.workspace.get_workspace(cid)
                    if rec and rec.status in ("QUEUED", "PAUSED"):
                        rec.status = "CANCELLED"
                        rec.updated_at = _utc_now()
                        self._checkpoint(rec, "CANCELLED")
                        cancelled += 1
            else:
                self._cancelled_ids.add(challenge_id)
                rec = self.workspace.get_workspace(challenge_id)
                if rec and rec.status in ("QUEUED", "PAUSED", "RUNNING"):
                    rec.status = "CANCELLED"
                    rec.updated_at = _utc_now()
                    self._checkpoint(rec, "CANCELLED")
                    cancelled += 1
        return cancelled

    def resume_from_checkpoints(self) -> int:
        """Reload incomplete challenges from persistent checkpoints back into the priority heap."""
        if self.memory_db is None:
            return 0
        ckpts = self.memory_db.list_checkpoints(
            scope_id=self.competition_id,
            statuses=["QUEUED", "RUNNING", "PAUSED"],
        )
        restored = 0
        with self._lock:
            in_heap = {item[3] for item in self._heap}
            for ck in ckpts:
                cid = ck["challenge_id"]
                if cid in self._cancelled_ids or cid in in_heap:
                    continue
                st = ck.get("state") or {}
                rec = self.workspace.get_workspace(cid)
                if rec is None:
                    rec = self.workspace.import_challenge(
                        {
                            "challenge_id": cid,
                            "title": st.get("title") or cid,
                            "content_hash": st.get("content_hash") or "",
                            "priority": st.get("priority", 50),
                            "deadline_ts": st.get("deadline_ts"),
                            "status": "QUEUED",
                        }
                    )
                else:
                    rec.status = "QUEUED"
                self._seq += 1
                heapq.heappush(self._heap, self._priority_key(rec, self._seq))
                in_heap.add(cid)
                restored += 1
        return restored

    def _effective_workers(self) -> int:
        if not self.use_adaptive_cap:
            return self.max_workers
        return self.resource_optimizer.calculate_adaptive_worker_cap(
            self.max_workers,
            min_workers=1,
            max_workers=self.max_workers,
        )

    def _execute_single(
        self,
        rec: ChallengeWorkspaceRecord,
        worker_fn: Callable[[ChallengeWorkspaceRecord], dict[str, Any]],
    ) -> dict[str, Any]:
        with self._lock:
            if rec.challenge_id in self._cancelled_ids or self._cancelled_all:
                rec.status = "CANCELLED"
                rec.updated_at = _utc_now()
                self._checkpoint(rec, "CANCELLED")
                return {"challenge_id": rec.challenge_id, "status": "CANCELLED"}
            rec.status = "RUNNING"
            rec.updated_at = _utc_now()
            self._active_workers += 1
            if self._active_workers > self._peak_active_workers:
                self._peak_active_workers = self._active_workers
            self._execution_order.append(rec.challenge_id)
        self._checkpoint(rec, "RUNNING")
        self.resource_optimizer.start_timer(rec.challenge_id)
        try:
            result = worker_fn(rec)
            self.resource_optimizer.mark_first_observation(rec.challenge_id)
            if not isinstance(result, dict):
                result = {"raw_result": str(result)}
            verdict = str(
                result.get("verification_state")
                or result.get("verdict")
                or VerificationVerdict.CANDIDATE.value
            ).upper()
            if verdict == VerificationVerdict.VERIFIED.value:
                self.resource_optimizer.mark_verified(rec.challenge_id)
            cat_key = str(rec.category_hint or "").strip().lower()
            if cat_key:
                with self._lock:
                    pair = self._category_stats.setdefault(cat_key, [0, 0])
                    pair[0] += 1
                    if verdict == VerificationVerdict.VERIFIED.value:
                        pair[1] += 1
            rec.result_summary = dict(result)
            rec.verification_state = verdict
            rec.status = str(result.get("status") or "COMPLETED").upper()
            rec.error = ""
            rec.updated_at = _utc_now()
            self._checkpoint(rec, "COMPLETED")
            return {"challenge_id": rec.challenge_id, "status": rec.status, "verdict": verdict}
        except Exception as exc:
            # Strict per-challenge exception isolation: never propagate!
            rec.status = "FAILED"
            rec.error = f"{type(exc).__name__}: {exc}"[:400]
            rec.verification_state = VerificationVerdict.UNRESOLVED.value
            rec.updated_at = _utc_now()
            self._checkpoint(rec, "FAILED")
            return {"challenge_id": rec.challenge_id, "status": "FAILED", "error": rec.error}
        finally:
            with self._lock:
                self._active_workers = max(0, self._active_workers - 1)

    def run_queue(
        self,
        worker_fn: Callable[[ChallengeWorkspaceRecord], dict[str, Any]],
        *,
        max_items: int | None = None,
    ) -> dict[str, Any]:
        eff_workers = self._effective_workers()
        dispatched = 0
        results: list[dict[str, Any]] = []
        in_flight: set[concurrent.futures.Future[dict[str, Any]]] = set()

        with concurrent.futures.ThreadPoolExecutor(max_workers=eff_workers) as pool:
            while True:
                # Harvest completed futures first
                done = {f for f in in_flight if f.done()}
                for fut in done:
                    in_flight.remove(fut)
                    results.append(fut.result())

                with self._lock:
                    paused = self._paused
                    cancelled_all = self._cancelled_all
                    can_dispatch = (
                        not paused
                        and not cancelled_all
                        and bool(self._heap)
                        and len(in_flight) < eff_workers
                        and (max_items is None or dispatched < max_items)
                    )
                    next_rec: ChallengeWorkspaceRecord | None = None
                    while can_dispatch and self._heap:
                        _, _, _, cid = heapq.heappop(self._heap)
                        if cid in self._cancelled_ids:
                            rec_c = self.workspace.get_workspace(cid)
                            if rec_c:
                                rec_c.status = "CANCELLED"
                                self._checkpoint(rec_c, "CANCELLED")
                            continue
                        rec = self.workspace.get_workspace(cid)
                        if rec is None or rec.status in ("COMPLETED", "DUPLICATE", "CANCELLED"):
                            continue
                        next_rec = rec
                        break

                if next_rec is not None:
                    dispatched += 1
                    in_flight.add(pool.submit(self._execute_single, next_rec, worker_fn))
                    continue

                if in_flight:
                    done_now, _pending = concurrent.futures.wait(
                        in_flight,
                        return_when=concurrent.futures.FIRST_COMPLETED,
                    )
                    for fut in done_now:
                        in_flight.remove(fut)
                        results.append(fut.result())
                    continue
                break

        with self._lock:
            remaining = len(self._heap)
            paused_state = self._paused
            peak = self._peak_active_workers
            order = list(self._execution_order)

        status_summary = self.get_status()
        return {
            "competition_id": self.competition_id,
            "effective_workers": eff_workers,
            "peak_active_workers": peak,
            "dispatched": dispatched,
            "completed_in_batch": sum(1 for r in results if r.get("status") == "COMPLETED"),
            "failed_in_batch": sum(1 for r in results if r.get("status") == "FAILED"),
            "cancelled_in_batch": sum(1 for r in results if r.get("status") == "CANCELLED"),
            "remaining_queued": remaining,
            "paused": paused_state,
            "execution_order": order,
            "results": results,
            "summary": status_summary,
        }

    def get_status(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for rec in self.workspace.list_workspaces():
            counts[rec.status] = counts.get(rec.status, 0) + 1
        with self._lock:
            queued_heap = len(self._heap)
            paused = self._paused
            peak = self._peak_active_workers
            active = self._active_workers
            cancelled_count = len(self._cancelled_ids)
        return {
            "competition_id": self.competition_id,
            "profile": self.profile.value,
            "max_workers": self.max_workers,
            "active_workers": active,
            "peak_active_workers": peak,
            "paused": paused,
            "queued_in_heap": queued_heap,
            "cancelled_count": cancelled_count,
            "duplicate_count": counts.get("DUPLICATE", 0),
            "status_counts": counts,
            "resource_snapshot": self.resource_optimizer.snapshot_system_resources(),
        }
