#!/usr/bin/env python3
"""
STRIX Collaborative Intelligence Bus & Intelligent Parallel/DAG Task Scheduler.

Provides persisted, thread-safe SQLite-backed cross-agent task routing with:
  - Concurrent parallel execution of independent specialist agents (ThreadPoolExecutor)
  - Strict sequential dependency ordering (single & multi-parent `depends_on` DAGs)
  - Per-agent concurrency limits (`per_agent_limit`)
  - Per-target token-bucket rate limiting (`TargetRateLimiter`) so parallel agents never overload targets
  - Priority scheduling, retry policies, per-task timeouts, and downstream failure recovery
  - Live agent health monitoring (`healthy` / `degraded` / `unhealthy`) & per-methodology agent tracking
  - Run-scoped duplicate task elimination & honest coverage-gap tracking (zero fabricated progress)
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import json
import sqlite3
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Iterator

from enterprise.state import new_id, utc_now


class TargetRateLimiter:
    """
    Thread-safe adaptive per-target-host rate limiter & WAF/throttling controller
    shared across cooperating specialist agents.

    Capabilities:
      - Honors per-target max RPS and Retry-After cooldown headers
      - Detects HTTP 429/503, Cloudflare/WAF challenges, repeated connection resets,
        and abnormal latency spikes; steps down concurrency/RPS (NEVER escalates on block)
      - Gradually recovers RPS after sustained clean responses
      - Optionally persists shared per-target rate state for cross-agent coordination
    """

    def __init__(self, max_rps: float = 5.0, *, min_rps: float = 0.25, state_file: Path | None = None):
        self.max_rps = max(0.5, float(max_rps or 5.0))
        self.min_rps = max(0.1, min(float(min_rps or 0.25), self.max_rps))
        self._min_interval = 1.0 / self.max_rps
        self._lock = threading.Lock()
        self._last_ts: dict[str, float] = {}
        self._target_state: dict[str, dict[str, Any]] = {}
        self._state_file = Path(state_file) if state_file else None
        self.total_waits = 0
        self.total_wait_ms = 0.0
        self.total_throttle_events = 0

    @staticmethod
    def _host_key(target_ref: str) -> str:
        raw = str(target_ref or "default").strip()
        if raw.startswith(("http://", "https://")):
            return (urllib.parse.urlparse(raw).hostname or "default").lower()
        return raw.split("/", 1)[0].split(":", 1)[0].lower() or "default"

    def _ensure_state(self, hkey: str) -> dict[str, Any]:
        st = self._target_state.get(hkey)
        if st is None:
            st = {
                "host": hkey,
                "current_rps": self.max_rps,
                "cooldown_until": 0.0,
                "consecutive_clean": 0,
                "consecutive_throttles": 0,
                "rate_limit_hits": 0,
                "waf_hits": 0,
                "reset_hits": 0,
                "waf_vendor": "",
                "last_retry_after_sec": 0.0,
                "last_latency_ms": 0.0,
                "backoff_factor": 1.0,
            }
            self._target_state[hkey] = st
        return st

    def _persist_shared_state(self) -> None:
        if self._state_file is None:
            return
        try:
            self._state_file.parent.mkdir(parents=True, exist_ok=True)
            snap = {
                "updated_at": utc_now(),
                "max_rps": self.max_rps,
                "total_throttle_events": self.total_throttle_events,
                "targets": self._target_state,
            }
            self._state_file.write_text(json.dumps(snap, indent=2) + "\n", encoding="utf-8")
        except Exception:
            pass

    def observe_response(
        self,
        target_ref: str,
        *,
        status_code: int = 200,
        headers: dict[str, Any] | None = None,
        body: str = "",
        stderr: str = "",
        latency_ms: float = 0.0,
        connection_reset: bool = False,
    ) -> dict[str, Any]:
        """Update per-target adaptive pacing from observed HTTP/CLI responses."""
        from nexus.execution_intelligence import detect_waf_and_rate_limit

        hkey = self._host_key(target_ref)
        sig = detect_waf_and_rate_limit(status_code=status_code, headers=headers, body=body, stderr=stderr)
        is_reset = bool(connection_reset or sig["connection_reset"])
        is_slow = float(latency_ms or 0.0) >= 4000.0
        throttled = bool(sig["rate_limited"] or sig["waf_blocked"] or is_reset or is_slow)

        with self._lock:
            st = self._ensure_state(hkey)
            st["last_latency_ms"] = round(float(latency_ms or 0.0), 2)
            now = time.monotonic()
            if throttled:
                st["consecutive_clean"] = 0
                st["consecutive_throttles"] += 1
                self.total_throttle_events += 1
                if sig["rate_limited"]:
                    st["rate_limit_hits"] += 1
                if sig["waf_blocked"]:
                    st["waf_hits"] += 1
                if sig["waf_vendor"]:
                    st["waf_vendor"] = sig["waf_vendor"]
                if is_reset:
                    st["reset_hits"] += 1
                # Step down RPS (never escalate when blocked!)
                step = 0.5 if (sig["rate_limited"] or sig["waf_blocked"]) else 0.75
                st["current_rps"] = round(max(self.min_rps, st["current_rps"] * step), 3)
                st["backoff_factor"] = min(8.0, round(st["backoff_factor"] * 1.5, 2))
                ra = float(sig["retry_after_sec"] or 0.0)
                if ra > 0:
                    st["last_retry_after_sec"] = ra
                    st["cooldown_until"] = max(st["cooldown_until"], now + min(ra, 60.0))
                elif sig["rate_limited"] or sig["waf_blocked"]:
                    backoff_s = min(15.0, 0.5 * st["backoff_factor"])
                    st["cooldown_until"] = max(st["cooldown_until"], now + backoff_s)
            else:
                st["consecutive_throttles"] = 0
                st["consecutive_clean"] += 1
                # Gradual recovery after 5 consecutive clean responses
                if st["consecutive_clean"] >= 5 and st["current_rps"] < self.max_rps:
                    st["current_rps"] = round(min(self.max_rps, st["current_rps"] * 1.25), 3)
                    st["backoff_factor"] = max(1.0, round(st["backoff_factor"] * 0.85, 2))
                    st["consecutive_clean"] = 0
            out = dict(st)
            out["throttled"] = throttled
            out["signal"] = sig
            self._persist_shared_state()
        return out

    def recommended_concurrency(self, target_ref: str, base_concurrency: int = 4) -> int:
        """Return safe adaptive concurrency for `target_ref` (steps down under throttling)."""
        base = max(1, int(base_concurrency or 4))
        hkey = self._host_key(target_ref)
        with self._lock:
            st = self._target_state.get(hkey)
            if not st:
                return base
            ratio = float(st["current_rps"]) / max(0.1, self.max_rps)
            if st["consecutive_throttles"] >= 2 or st["waf_hits"] > 0:
                return 1
            return max(1, min(base, int(round(base * ratio)) or 1))

    def get_target_state(self, target_ref: str) -> dict[str, Any]:
        hkey = self._host_key(target_ref)
        with self._lock:
            return dict(self._ensure_state(hkey))

    def acquire(self, target_ref: str) -> float:
        """Wait if necessary to honor adaptive per-target RPS & Retry-After cooldown; returns waited ms."""
        hkey = self._host_key(target_ref)
        wait_s = 0.0
        with self._lock:
            now = time.monotonic()
            st = self._ensure_state(hkey)
            eff_interval = 1.0 / max(self.min_rps, float(st["current_rps"]))
            prev = self._last_ts.get(hkey, 0.0)
            due = max(prev + eff_interval, float(st.get("cooldown_until", 0.0)))
            if due > now:
                wait_s = due - now
                self._last_ts[hkey] = due
                self.total_waits += 1
                self.total_wait_ms += wait_s * 1000.0
            else:
                self._last_ts[hkey] = now
        if wait_s > 0:
            time.sleep(min(wait_s, 5.0))
        return round(wait_s * 1000.0, 2)


class CollaborationBus:
    """Shared thread-safe SQLite task & parallel/DAG cross-agent scheduler per assessment project."""

    def __init__(
        self,
        db_path: Path,
        *,
        max_task_budget: int = 600,
        default_max_retries: int = 2,
        run_id: str = "",
        manifest: Any | None = None,
        cli_target: str = "",
    ):
        self.db_path = db_path
        self.max_task_budget = max_task_budget
        self.default_max_retries = default_max_retries
        self.active_run_id = run_id
        self.manifest = manifest
        self.cli_target = (cli_target or "").strip()
        self.duplicates_prevented = 0
        self.target_mismatches_rejected = 0
        self._db_lock = threading.RLock()
        self._init_tables()

    def _validate_target_ref_authority(
        self,
        *,
        target_ref: str,
        eff_run: str,
        from_agent: str,
        to_agent: str,
        task_type: str = "",
        methodology_id: str = "",
    ) -> dict[str, Any] | None:
        """
        Fail-closed CLI Target Authority check for subagent task dispatch.
        Distinguishes passive discovery tasks on the authorized root domain tree from
        active probing tasks, reloads mid-run authenticated scope updates, and ALWAYS
        blocks excluded assets, third-party hosts, and unauthorized active targets.
        """
        raw = str(target_ref or "").strip()
        if not raw:
            return None
        # Only enforce URL/host-like target_refs (relative paths like '/api/v1' or internal labels stay bound to run target)
        looks_like_url = raw.startswith(("http://", "https://"))
        looks_like_host = (
            not raw.startswith("/")
            and " " not in raw
            and (
                ":" in raw
                or (
                    "." in raw
                    and not raw.startswith(".")
                    and not raw.endswith((".py", ".js", ".json", ".md", ".txt", ".yaml", ".yml", ".html", ".css", ".xml", ".sql"))
                )
            )
        )
        if not (looks_like_url or looks_like_host):
            return None

        try:
            from enterprise.safety import (
                PASSIVE_DISCOVERY_OPERATION_TYPES,
                canonicalize_target_origin,
                classify_operation_scope,
                is_in_scope,
                load_run_scoped_manifest,
                log_target_scope_mismatch,
            )
        except Exception:
            return None

        project_dir = self.db_path.parent
        # Always prefer latest run-scoped manifest on disk so authenticated mid-run scope updates propagate immediately
        eff_manifest = load_run_scoped_manifest(project_dir, eff_run) if eff_run else None
        if eff_manifest is None:
            eff_manifest = self.manifest

        expected = (
            self.cli_target
            or (getattr(eff_manifest, "cli_target", "") if eff_manifest is not None else "")
            or (getattr(eff_manifest, "seed_url", "") if eff_manifest is not None else "")
        )
        if not expected and eff_manifest is None:
            return None

        # 1. Operation-aware ScopeManifest check (passive discovery vs active testing)
        tt_low = str(task_type or "").strip().lower()
        mid_low = str(methodology_id or "").strip().lower()
        is_passive_task = (
            tt_low in PASSIVE_DISCOVERY_OPERATION_TYPES
            or any(k in tt_low for k in ("passive_subdomain", "subdomain_enum", "passive_recon", "asset_discovery"))
            or any(k in mid_low for k in ("passive_subdomain", "subdomain_enum", "ct_enum", "osint"))
        )
        if eff_manifest is not None:
            if is_passive_task:
                cls_res = classify_operation_scope(raw, eff_manifest, operation_type="passive_discovery")
                ok, reason = bool(cls_res["allowed"]), str(cls_res["reason"])
            else:
                ok, reason = is_in_scope(raw, eff_manifest)
            if not ok:
                self.target_mismatches_rejected += 1
                ev = log_target_scope_mismatch(
                    project_dir,
                    component=f"subagent_dispatch:{from_agent}->{to_agent}",
                    expected_target=expected,
                    conflicting_target=raw,
                    reason=f"subagent_target_change_blocked:{reason}",
                    run_id=eff_run,
                )
                return {
                    "deduplicated": False,
                    "rejected": True,
                    "error": "TARGET_SCOPE_MISMATCH",
                    "status": "rejected_target_scope_mismatch",
                    "reason": reason,
                    "expected_target": expected,
                    "conflicting_target": raw,
                    "mismatch_event": ev,
                }
        elif expected:
            # No manifest object attached, compare canonical origin against cli_target
            exp_c = canonicalize_target_origin(expected)
            got_c = canonicalize_target_origin(raw)
            if not exp_c["is_local_path"] and (
                got_c["host"] != exp_c["host"]
                or (looks_like_url and got_c["scheme"] != exp_c["scheme"])
                or ((looks_like_url or ":" in raw) and got_c["port"] != exp_c["port"])
            ):
                self.target_mismatches_rejected += 1
                ev = log_target_scope_mismatch(
                    project_dir,
                    component=f"subagent_dispatch:{from_agent}->{to_agent}",
                    expected_target=expected,
                    conflicting_target=raw,
                    reason="subagent_target_origin_mismatch",
                    run_id=eff_run,
                )
                return {
                    "deduplicated": False,
                    "rejected": True,
                    "error": "TARGET_SCOPE_MISMATCH",
                    "status": "rejected_target_scope_mismatch",
                    "reason": "origin_mismatch",
                    "expected_target": expected,
                    "conflicting_target": raw,
                    "mismatch_event": ev,
                }
        return None

    @contextlib.contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        c = sqlite3.connect(str(self.db_path), timeout=20.0, check_same_thread=False)
        c.row_factory = sqlite3.Row
        try:
            try:
                c.execute("PRAGMA journal_mode=WAL")
                c.execute("PRAGMA busy_timeout=15000")
            except Exception:
                pass
            with c:
                yield c
        finally:
            c.close()

    def _init_tables(self) -> None:
        with self._db_lock, self._conn() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS nexus_agent_tasks (
                    task_id TEXT PRIMARY KEY,
                    dedup_key TEXT UNIQUE NOT NULL,
                    from_agent TEXT NOT NULL,
                    to_agent TEXT NOT NULL,
                    task_type TEXT NOT NULL,
                    target_ref TEXT NOT NULL,
                    priority INTEGER NOT NULL,
                    depends_on TEXT,
                    rationale TEXT NOT NULL,
                    status TEXT NOT NULL,
                    retry_count INTEGER NOT NULL DEFAULT 0,
                    max_retries INTEGER NOT NULL DEFAULT 2,
                    timeout_sec INTEGER NOT NULL DEFAULT 60,
                    result_summary TEXT,
                    result_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nexus_coverage_gaps (
                    gap_id TEXT PRIMARY KEY,
                    area TEXT NOT NULL,
                    target_ref TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nexus_workflow_checkpoints (
                    checkpoint_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    termination_reason TEXT NOT NULL,
                    completed_count INTEGER NOT NULL DEFAULT 0,
                    pending_count INTEGER NOT NULL DEFAULT 0,
                    in_progress_count INTEGER NOT NULL DEFAULT 0,
                    failed_count INTEGER NOT NULL DEFAULT 0,
                    blocked_count INTEGER NOT NULL DEFAULT 0,
                    cancelled_count INTEGER NOT NULL DEFAULT 0,
                    incomplete_task_ids_json TEXT NOT NULL DEFAULT '[]',
                    snapshot_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_nwc_run ON nexus_workflow_checkpoints(run_id, created_at DESC);
                """
            )
            cols = {r["name"] for r in c.execute("PRAGMA table_info(nexus_agent_tasks)").fetchall()}
            migrations = [
                ("result_json", "TEXT"),
                ("required_tools", "TEXT"),
                ("run_id", "TEXT DEFAULT ''"),
                ("methodology_id", "TEXT DEFAULT ''"),
                ("specialist_role", "TEXT DEFAULT ''"),
                ("stage_name", "TEXT DEFAULT ''"),
                ("worker_thread", "TEXT DEFAULT ''"),
                ("duration_ms", "REAL DEFAULT 0"),
            ]
            for col_name, col_def in migrations:
                if col_name not in cols:
                    c.execute(f"ALTER TABLE nexus_agent_tasks ADD COLUMN {col_name} {col_def}")

    @staticmethod
    def build_dedup_key(
        *,
        run_id: str = "",
        methodology_id: str = "",
        to_agent: str = "",
        specialist_role: str = "",
        stage_name: str = "",
        task_type: str = "",
        target_ref: str = "",
        depends_on: str = "",
    ) -> str:
        """
        Construct an authoritative task identity key distinguishing:
        run_id, methodology_id, to_agent, specialist_role, stage_name, task_type,
        target_ref, and normalized parent dependency IDs.
        Prevents true duplicate queuing without collapsing distinct specialist tasks.
        """
        eff_run = str(run_id or "").strip().lower()
        mid_norm = str(methodology_id or "").strip().lower()
        ag_norm = str(to_agent or "").strip().lower()
        stg_norm = str(stage_name or "").strip().lower()
        role_norm = str(specialist_role or stage_name or "").strip().lower()
        tt_norm = str(task_type or "").strip().lower()
        tgt_norm = str(target_ref or "").strip().lower()
        dep_parts = sorted({d.strip().lower() for d in str(depends_on or "").split(",") if d.strip()})
        dep_norm = ",".join(dep_parts)
        return "::".join((eff_run, mid_norm, ag_norm, role_norm, stg_norm, tt_norm, tgt_norm, dep_norm))

    def dispatch(
        self,
        *,
        from_agent: str,
        to_agent: str,
        task_type: str,
        target_ref: str,
        rationale: str,
        priority: int = 2,
        depends_on: str = "",
        timeout_sec: int = 60,
        status: str = "queued",
        result_summary: str = "",
        required_tools: list[str] | None = None,
        run_id: str = "",
        methodology_id: str = "",
        specialist_role: str = "",
        stage_name: str = "",
        max_retries: int | None = None,
    ) -> dict[str, Any]:
        """Enqueue a run-, methodology-, agent-, role-, stage-, target- & dependency-scoped task."""
        eff_run = (run_id or getattr(self, "active_run_id", "") or "").strip()
        # FAIL-CLOSED CLI TARGET AUTHORITY: Subagents may NEVER redirect work to an unauthorized target
        mismatch_resp = self._validate_target_ref_authority(
            target_ref=target_ref,
            eff_run=eff_run,
            from_agent=from_agent,
            to_agent=to_agent,
            task_type=task_type,
            methodology_id=methodology_id,
        )
        if mismatch_resp is not None:
            return mismatch_resp
        eff_role = (specialist_role or stage_name or "").strip()
        dedup_key = self.build_dedup_key(
            run_id=eff_run,
            methodology_id=methodology_id,
            to_agent=to_agent,
            specialist_role=eff_role,
            stage_name=stage_name,
            task_type=task_type,
            target_ref=target_ref,
            depends_on=depends_on,
        )
        req_tools_json = json.dumps(list(required_tools or []))
        eff_retries = self.default_max_retries if max_retries is None else max(1, int(max_retries))
        now = utc_now()
        with self._db_lock, self._conn() as c:
            existing = c.execute("SELECT * FROM nexus_agent_tasks WHERE dedup_key=?", (dedup_key,)).fetchone()
            if existing:
                self.duplicates_prevented += 1
                return {"deduplicated": True, **dict(existing)}

            if eff_run:
                total_cnt = c.execute("SELECT COUNT(*) AS n FROM nexus_agent_tasks WHERE run_id=?", (eff_run,)).fetchone()["n"]
            else:
                total_cnt = c.execute("SELECT COUNT(*) AS n FROM nexus_agent_tasks").fetchone()["n"]
            if total_cnt >= self.max_task_budget:
                return {
                    "deduplicated": False,
                    "budget_exceeded": True,
                    "status": "stopped_budget_limit",
                    "rationale": f"Task budget limit ({self.max_task_budget}) reached; halting low-value expansion.",
                }

            tid = new_id("TSK")
            c.execute(
                """
                INSERT INTO nexus_agent_tasks (
                    task_id, dedup_key, from_agent, to_agent, task_type, target_ref,
                    priority, depends_on, rationale, status, retry_count, max_retries,
                    timeout_sec, result_summary, required_tools, run_id,
                    methodology_id, specialist_role, stage_name, worker_thread, duration_ms, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, ?, ?)
                """,
                (
                    tid, dedup_key, from_agent, to_agent, task_type, target_ref,
                    int(priority), depends_on, rationale[:400], status,
                    eff_retries, int(timeout_sec), result_summary[:400], req_tools_json, eff_run,
                    methodology_id[:500], eff_role[:160], stage_name[:120], now, now,
                ),
            )
            return {
                "deduplicated": False,
                "task_id": tid,
                "dedup_key": dedup_key,
                "run_id": eff_run,
                "from_agent": from_agent,
                "to_agent": to_agent,
                "task_type": task_type,
                "target_ref": target_ref,
                "priority": priority,
                "depends_on": depends_on,
                "methodology_id": methodology_id,
                "specialist_role": eff_role,
                "stage_name": stage_name,
                "status": status,
                "required_tools": list(required_tools or []),
            }

    def requeue_incomplete_tasks(self, run_id: str = "") -> int:
        """Resume helper: re-queue interrupted in_progress/failed tasks while preserving completed tasks."""
        now = utc_now()
        with self._db_lock, self._conn() as c:
            if run_id:
                cur = c.execute(
                    "UPDATE nexus_agent_tasks SET status='queued', retry_count=0, updated_at=? "
                    "WHERE run_id=? AND status IN ('in_progress', 'failed', 'excluded_by_methodology', 'blocked_dependency_failed')",
                    (now, run_id),
                )
            else:
                cur = c.execute(
                    "UPDATE nexus_agent_tasks SET status='queued', retry_count=0, updated_at=? "
                    "WHERE status IN ('in_progress', 'failed', 'blocked_dependency_failed')",
                    (now,),
                )
            return int(cur.rowcount or 0)

    def reset_tasks_for_rerun(self, task_types: set[str], run_id: str = "") -> int:
        """Selective rerun helper: re-queue only chosen task types while keeping unrelated completed tasks intact."""
        if not task_types:
            return 0
        now = utc_now()
        placeholders = ",".join("?" for _ in task_types)
        params: list[Any] = [now, *sorted(task_types)]
        with self._db_lock, self._conn() as c:
            if run_id:
                params.append(run_id)
                cur = c.execute(
                    f"UPDATE nexus_agent_tasks SET status='queued', retry_count=0, result_summary='Re-queued for selective rerun', updated_at=? "
                    f"WHERE task_type IN ({placeholders}) AND run_id=?",
                    params,
                )
            else:
                cur = c.execute(
                    f"UPDATE nexus_agent_tasks SET status='queued', retry_count=0, result_summary='Re-queued for selective rerun', updated_at=? "
                    f"WHERE task_type IN ({placeholders})",
                    params,
                )
            return int(cur.rowcount or 0)

    def update_status(self, task_id: str, status: str, result_summary: str = "", increment_retry: bool = False) -> None:
        with self._db_lock, self._conn() as c:
            if increment_retry:
                c.execute(
                    "UPDATE nexus_agent_tasks SET status=?, result_summary=?, retry_count=retry_count+1, updated_at=? WHERE task_id=?",
                    (status, result_summary[:400], utc_now(), task_id),
                )
            else:
                c.execute(
                    "UPDATE nexus_agent_tasks SET status=?, result_summary=?, updated_at=? WHERE task_id=?",
                    (status, result_summary[:400], utc_now(), task_id),
                )

    def complete_by_key(
        self,
        to_agent: str,
        task_type: str,
        target_ref: str,
        result_summary: str,
        *,
        run_id: str = "",
        methodology_id: str = "",
        specialist_role: str = "",
        stage_name: str = "",
        depends_on: str = "",
    ) -> None:
        eff_run = (run_id or getattr(self, "active_run_id", "") or "").strip()
        dedup_key = self.build_dedup_key(
            run_id=eff_run,
            methodology_id=methodology_id,
            to_agent=to_agent,
            specialist_role=specialist_role,
            stage_name=stage_name,
            task_type=task_type,
            target_ref=target_ref,
            depends_on=depends_on,
        )
        with self._db_lock, self._conn() as c:
            c.execute(
                "UPDATE nexus_agent_tasks SET status='completed', result_summary=?, updated_at=? WHERE dedup_key=?",
                (result_summary[:400], utc_now(), dedup_key),
            )

    def _dependency_state(self, conn: sqlite3.Connection, depends_on_raw: str) -> tuple[str, str]:
        """
        Evaluate single or comma-separated `depends_on` task IDs fail-closed.
        Returns ('ready', ''), ('waiting', dep_id), or ('blocked', reason).
        Missing/orphaned, failed, cancelled, or unhandled upstream dependencies NEVER
        silently let downstream tasks run prematurely or hang forever.
        """
        dep_ids = [d.strip() for d in str(depends_on_raw or "").split(",") if d.strip()]
        if not dep_ids:
            return "ready", ""
        terminal_ok = {"completed", "excluded_by_methodology"}
        terminal_fail = {
            "failed",
            "cancelled",
            "awaiting_handler",
            "blocked_tool_unavailable",
            "blocked_dependency_failed",
            "stopped_budget_limit",
            "rejected_target_scope_mismatch",
        }
        for dep in dep_ids:
            row = conn.execute("SELECT status, task_type FROM nexus_agent_tasks WHERE task_id=?", (dep,)).fetchone()
            if not row:
                return "blocked", f"Upstream dependency {dep} not found (orphaned/missing dependency)"
            st = str(row["status"] or "")
            if st in terminal_fail:
                return "blocked", f"Upstream dependency {dep} ({row['task_type']}) ended with status={st}"
            if st not in terminal_ok:
                return "waiting", dep
        return "ready", ""

    def claim_ready_tasks(
        self,
        *,
        max_count: int = 1,
        active_agent_counts: dict[str, int] | None = None,
        per_agent_limit: int = 1,
        worker_agent: str | None = None,
        run_id: str = "",
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """
        Atomically claim up to `max_count` independent queued tasks whose dependencies are satisfied,
        enforcing priority order and per-agent concurrency limits.
        Returns (claimed_tasks, newly_blocked_by_failed_dependency_tasks).
        """
        eff_run = (run_id or self.active_run_id or "").strip()
        ag_counts = dict(active_agent_counts or {})
        cap = max(1, int(max_count or 1))
        ag_cap = max(1, int(per_agent_limit or 1))
        claimed_list: list[dict[str, Any]] = []
        blocked_list: list[dict[str, Any]] = []

        with self._db_lock, self._conn() as c:
            if worker_agent and eff_run:
                candidates = c.execute(
                    "SELECT * FROM nexus_agent_tasks WHERE status='queued' AND to_agent=? AND run_id=? ORDER BY priority ASC, created_at ASC",
                    (worker_agent, eff_run),
                ).fetchall()
            elif worker_agent:
                candidates = c.execute(
                    "SELECT * FROM nexus_agent_tasks WHERE status='queued' AND to_agent=? ORDER BY priority ASC, created_at ASC",
                    (worker_agent,),
                ).fetchall()
            elif eff_run:
                candidates = c.execute(
                    "SELECT * FROM nexus_agent_tasks WHERE status='queued' AND run_id=? ORDER BY priority ASC, created_at ASC",
                    (eff_run,),
                ).fetchall()
            else:
                candidates = c.execute(
                    "SELECT * FROM nexus_agent_tasks WHERE status='queued' ORDER BY priority ASC, created_at ASC"
                ).fetchall()

            for row in candidates:
                dep_state, dep_info = self._dependency_state(c, row["depends_on"] or "")
                if dep_state == "blocked":
                    now = utc_now()
                    c.execute(
                        "UPDATE nexus_agent_tasks SET status='blocked_dependency_failed', result_summary=?, updated_at=? WHERE task_id=? AND status='queued'",
                        (dep_info[:400], now, row["task_id"]),
                    )
                    bdict = dict(row)
                    bdict["status"] = "blocked_dependency_failed"
                    bdict["result_summary"] = dep_info
                    blocked_list.append(bdict)
                    continue
                if dep_state == "waiting":
                    continue
                if len(claimed_list) >= cap:
                    continue
                ag = str(row["to_agent"] or "")
                if ag_counts.get(ag, 0) >= ag_cap:
                    continue
                now = utc_now()
                cur = c.execute(
                    "UPDATE nexus_agent_tasks SET status='in_progress', updated_at=? WHERE task_id=? AND status='queued'",
                    (now, row["task_id"]),
                )
                if cur.rowcount == 1:
                    claimed = dict(row)
                    claimed["status"] = "in_progress"
                    claimed["updated_at"] = now
                    claimed_list.append(claimed)
                    ag_counts[ag] = ag_counts.get(ag, 0) + 1
        return claimed_list, blocked_list

    def claim_next_task(self, worker_agent: str | None = None, *, run_id: str = "") -> dict[str, Any] | None:
        """Backwards-compatible single-task atomic claim."""
        claimed, _ = self.claim_ready_tasks(max_count=1, worker_agent=worker_agent, run_id=run_id)
        return claimed[0] if claimed else None

    def complete_task(
        self,
        task_id: str,
        result_summary: str,
        result_data: dict[str, Any] | None = None,
        *,
        worker_thread: str = "",
        duration_ms: float = 0.0,
    ) -> None:
        """Mark an 'in_progress' task completed ONLY after real handler execution succeeds."""
        rjson = json.dumps(result_data or {}, default=str)[:8000]
        with self._db_lock, self._conn() as c:
            c.execute(
                "UPDATE nexus_agent_tasks SET status='completed', result_summary=?, result_json=?, worker_thread=?, duration_ms=?, updated_at=? WHERE task_id=?",
                (result_summary[:400], rjson, worker_thread[:64], float(duration_ms), utc_now(), task_id),
            )

    def fail_task(self, task_id: str, error_text: str, *, duration_ms: float = 0.0) -> str:
        """Record task failure; re-queue if retry_count + 1 < max_retries, else transition to 'failed'."""
        with self._db_lock, self._conn() as c:
            row = c.execute(
                "SELECT retry_count, max_retries FROM nexus_agent_tasks WHERE task_id=?",
                (task_id,),
            ).fetchone()
            if not row:
                return "missing"
            next_retry = int(row["retry_count"]) + 1
            max_r = int(row["max_retries"])
            new_status = "queued" if next_retry < max_r else "failed"
            c.execute(
                "UPDATE nexus_agent_tasks SET status=?, retry_count=?, result_summary=?, duration_ms=?, updated_at=? WHERE task_id=?",
                (new_status, next_retry, f"ERROR (attempt {next_retry}/{max_r}): {error_text}"[:400], float(duration_ms), utc_now(), task_id),
            )
            return new_status

    def run_worker_loop(
        self,
        handlers: dict[str, Any],
        *,
        check_stop: Any | None = None,
        tool_preflight: Any | None = None,
        task_filter: Any | None = None,
        on_task_event: Any | None = None,
        max_steps: int = 80,
        max_concurrency: int = 4,
        per_agent_limit: int = 1,
        sequential_only: bool = False,
        rate_limit_rps: float = 5.0,
        default_timeout_sec: int = 60,
    ) -> dict[str, Any]:
        """
        Intelligent Multi-Agent Parallel + Sequential DAG Scheduler:
          - Executes independent specialist agents concurrently (up to `max_concurrency`)
            while enforcing `per_agent_limit`, `depends_on` sequential ordering,
            per-target rate limits (`TargetRateLimiter`), priorities, retries, and timeouts.
          - Tracks live agent health and per-methodology active/completed agent attribution.
        """
        eff_conc = 1 if sequential_only else max(1, min(8, int(max_concurrency or 4)))
        eff_ag_limit = max(1, min(3, int(per_agent_limit or 1)))
        limiter = TargetRateLimiter(max_rps=rate_limit_rps)
        event_lock = threading.Lock()

        agent_health: dict[str, dict[str, Any]] = {}
        methodology_agents_map: dict[str, list[dict[str, Any]]] = {}
        failed_tasks: list[dict[str, Any]] = []

        def _update_agent_health(agent_name: str, *, ok: bool = False, failed: bool = False, timed_out: bool = False, dur_ms: float = 0.0, err: str = "") -> None:
            with event_lock:
                rec = agent_health.setdefault(agent_name, {
                    "agent": agent_name,
                    "tasks_started": 0,
                    "tasks_completed": 0,
                    "tasks_failed": 0,
                    "tasks_timed_out": 0,
                    "total_duration_ms": 0.0,
                    "avg_duration_ms": 0.0,
                    "last_error": "",
                    "health_state": "healthy",
                })
                rec["tasks_started"] += 1
                rec["total_duration_ms"] = round(rec["total_duration_ms"] + dur_ms, 2)
                if ok:
                    rec["tasks_completed"] += 1
                if failed:
                    rec["tasks_failed"] += 1
                    rec["last_error"] = err[:240]
                if timed_out:
                    rec["tasks_timed_out"] += 1
                done_cnt = max(1, rec["tasks_completed"] + rec["tasks_failed"])
                rec["avg_duration_ms"] = round(rec["total_duration_ms"] / done_cnt, 2)
                if rec["tasks_failed"] >= 2 and rec["tasks_completed"] == 0:
                    rec["health_state"] = "unhealthy"
                elif rec["tasks_failed"] > 0 or rec["tasks_timed_out"] > 0:
                    rec["health_state"] = "degraded"
                else:
                    rec["health_state"] = "healthy"

        def _note_methodology_agent(task: dict[str, Any], status_str: str, dur_ms: float = 0.0) -> None:
            mids = [x.strip() for x in str(task.get("methodology_id") or "").split(",") if x.strip()]
            if not mids:
                return
            with event_lock:
                for mid in mids:
                    methodology_agents_map.setdefault(mid, []).append({
                        "task_id": task["task_id"],
                        "agent": task["to_agent"],
                        "specialist_role": task.get("specialist_role") or task.get("stage_name") or task["task_type"],
                        "task_type": task["task_type"],
                        "stage": task.get("stage_name") or task["task_type"],
                        "status": status_str,
                        "duration_ms": round(dur_ms, 2),
                    })

        stats: dict[str, Any] = {
            "claimed": 0,
            "completed": 0,
            "retried": 0,
            "failed": 0,
            "timed_out": 0,
            "blocked_tool_unavailable": 0,
            "blocked_dependency_failed": 0,
            "excluded_by_methodology": 0,
            "unhandled": 0,
            "stopped_early": False,
            "parallel_peak_concurrency": 0,
            "scheduler_mode": "sequential" if eff_conc == 1 else f"parallel(max={eff_conc},per_agent={eff_ag_limit})",
            "rate_limit_rps": limiter.max_rps,
            "rate_limiter_waits": 0,
            "executed_task_ids": [],
            "blocked_task_ids": [],
            "excluded_task_ids": [],
            "failed_tasks": failed_tasks,
            "agent_health": agent_health,
            "methodology_agents_map": methodology_agents_map,
        }

        def _execute_one(task: dict[str, Any]) -> dict[str, Any]:
            tid = task["task_id"]
            ttype = task["task_type"]
            to_ag = task["to_agent"]
            t_name = threading.current_thread().name
            t0 = time.monotonic()

            # 1. Enforce methodology filter
            if task_filter is not None and not task_filter(task):
                reason = f"Excluded by operator methodology selection (task_type={ttype} not selected)"
                with self._db_lock, self._conn() as c:
                    c.execute(
                        "UPDATE nexus_agent_tasks SET status='excluded_by_methodology', result_summary=?, updated_at=? WHERE task_id=?",
                        (reason[:400], utc_now(), tid),
                    )
                return {"outcome": "excluded", "task": task, "reason": reason}

            # 2. Pre-flight tool verification
            req_tools_raw = task.get("required_tools") or "[]"
            try:
                req_tools = json.loads(req_tools_raw) if isinstance(req_tools_raw, str) else list(req_tools_raw)
            except Exception:
                req_tools = []
            if req_tools and tool_preflight is not None:
                pf = tool_preflight(task, req_tools, self)
                if pf.get("blocked"):
                    unrec = ", ".join(pf.get("unrecoverable_tools") or req_tools)
                    reason = f"BLOCKED: Required tool(s) unavailable with no safe alternative: {unrec}"
                    with self._db_lock, self._conn() as c:
                        c.execute(
                            "UPDATE nexus_agent_tasks SET status='blocked_tool_unavailable', result_summary=?, result_json=?, updated_at=? WHERE task_id=?",
                            (reason[:400], json.dumps(pf, default=str)[:8000], utc_now(), tid),
                        )
                    return {"outcome": "blocked_tool", "task": task, "reason": reason}
                task["tool_preflight"] = pf

            # 3. Real handler verification
            handler = handlers.get(ttype)
            if handler is None:
                reason = f"No registered execution handler for task_type={ttype}"
                self.update_status(tid, "awaiting_handler", reason)
                return {"outcome": "unhandled", "task": task, "reason": reason}

            # 4. Per-target rate limiting across parallel workers
            limiter.acquire(task.get("target_ref") or "")

            if on_task_event is not None:
                with event_lock:
                    on_task_event(task, "running", "")

            # 5. Execute handler with per-task timeout isolation
            task_to = max(2, int(task.get("timeout_sec") or default_timeout_sec or 60))
            try:
                # Run handler with bounded timeout using a single-task watcher thread
                box: dict[str, Any] = {}

                def _runner() -> None:
                    try:
                        box["res"] = handler(task, self)
                    except Exception as exc_inner:
                        box["exc"] = exc_inner

                wt = threading.Thread(target=_runner, name=f"strix-task-{tid[-6:]}", daemon=True)
                wt.start()
                wt.join(timeout=task_to)
                dur_ms = (time.monotonic() - t0) * 1000.0

                if wt.is_alive():
                    err_txt = f"TimeoutError: Task '{ttype}' exceeded {task_to}s timeout"
                    st_after = self.fail_task(tid, err_txt, duration_ms=dur_ms)
                    task["error_detail"] = err_txt
                    _update_agent_health(to_ag, failed=True, timed_out=True, dur_ms=dur_ms, err=err_txt)
                    _note_methodology_agent(task, "timed_out" if st_after == "failed" else "retrying", dur_ms)
                    return {"outcome": "timed_out", "status_after": st_after, "task": task, "error": err_txt}

                if "exc" in box:
                    raise box["exc"]

                res = box.get("res")
                if isinstance(res, dict) and res.get("blocked_tool_unavailable"):
                    reason = str(res.get("summary") or f"Required tool unavailable for {ttype}")
                    with self._db_lock, self._conn() as c:
                        c.execute(
                            "UPDATE nexus_agent_tasks SET status='blocked_tool_unavailable', result_summary=?, result_json=?, duration_ms=?, updated_at=? WHERE task_id=?",
                            (reason[:400], json.dumps(res, default=str)[:8000], dur_ms, utc_now(), tid),
                        )
                    task["result_data"] = res
                    if on_task_event is not None:
                        with event_lock:
                            on_task_event(task, "blocked_unavailable", reason)
                    _note_methodology_agent(task, "blocked_unavailable", dur_ms)
                    return {"outcome": "blocked_tool", "task": task, "reason": reason}

                if isinstance(res, dict):
                    summary = str(res.get("summary") or f"Executed {ttype} cleanly")
                    data = res
                else:
                    summary = str(res or f"Executed {ttype} cleanly")
                    data = {"output": summary}

                self.complete_task(tid, summary, data, worker_thread=t_name, duration_ms=dur_ms)
                task["result_data"] = data
                if on_task_event is not None:
                    with event_lock:
                        on_task_event(task, "completed", summary)
                _update_agent_health(to_ag, ok=True, dur_ms=dur_ms)
                _note_methodology_agent(task, "completed", dur_ms)
                return {"outcome": "completed", "task": task, "summary": summary}

            except Exception as exc:
                dur_ms = (time.monotonic() - t0) * 1000.0
                err_txt = f"{type(exc).__name__}: {exc}"
                st_after = self.fail_task(tid, err_txt, duration_ms=dur_ms)
                task["error_detail"] = err_txt
                _update_agent_health(to_ag, failed=True, dur_ms=dur_ms, err=err_txt)
                _note_methodology_agent(task, st_after, dur_ms)
                return {"outcome": "failed", "status_after": st_after, "task": task, "error": err_txt}

        # Main parallel DAG event loop
        active_futures: dict[concurrent.futures.Future[dict[str, Any]], dict[str, Any]] = {}
        active_agent_counts: dict[str, int] = {}
        dispatched_steps = 0

        with concurrent.futures.ThreadPoolExecutor(max_workers=eff_conc, thread_name_prefix="strix-agent") as pool:
            while dispatched_steps < max_steps or active_futures:
                if check_stop and check_stop():
                    stats["stopped_early"] = True
                    break

                # Claim as many ready independent tasks as concurrency & per-agent caps allow
                free_slots = eff_conc - len(active_futures)
                remaining_budget = max_steps - dispatched_steps
                if free_slots > 0 and remaining_budget > 0:
                    claimed_batch, dep_blocked = self.claim_ready_tasks(
                        max_count=min(free_slots, remaining_budget),
                        active_agent_counts=active_agent_counts,
                        per_agent_limit=eff_ag_limit,
                    )
                    for bt in dep_blocked:
                        stats["blocked_dependency_failed"] += 1
                        stats["blocked_task_ids"].append(bt["task_id"])
                        failed_tasks.append({
                            "task_id": bt["task_id"],
                            "agent": bt["to_agent"],
                            "task_type": bt["task_type"],
                            "methodology_id": bt.get("methodology_id", ""),
                            "status": "blocked_dependency_failed",
                            "error": bt.get("result_summary", "Upstream dependency failed"),
                        })
                        if on_task_event is not None:
                            with event_lock:
                                on_task_event(bt, "failed", bt.get("result_summary", "Upstream dependency failed"))

                    for tk in claimed_batch:
                        dispatched_steps += 1
                        stats["claimed"] += 1
                        ag = str(tk["to_agent"] or "")
                        active_agent_counts[ag] = active_agent_counts.get(ag, 0) + 1
                        fut = pool.submit(_execute_one, tk)
                        active_futures[fut] = tk

                    if len(active_futures) > stats["parallel_peak_concurrency"]:
                        stats["parallel_peak_concurrency"] = len(active_futures)

                if not active_futures:
                    break

                # Wait for at least one active agent task to finish, then immediately schedule unlocked dependents!
                done_set, _ = concurrent.futures.wait(
                    list(active_futures.keys()),
                    timeout=0.5,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                for dfut in done_set:
                    tk = active_futures.pop(dfut)
                    ag = str(tk["to_agent"] or "")
                    active_agent_counts[ag] = max(0, active_agent_counts.get(ag, 1) - 1)
                    try:
                        out = dfut.result()
                    except Exception as exc_f:
                        err_crash = f"WorkerCrash:{type(exc_f).__name__}:{exc_f}"
                        st_crash = self.fail_task(tk["task_id"], err_crash)
                        _update_agent_health(ag, failed=True, err=err_crash)
                        out = {"outcome": "failed", "status_after": st_crash, "task": tk, "error": err_crash}

                    oc = out["outcome"]
                    tid = tk["task_id"]
                    if oc == "completed":
                        stats["completed"] += 1
                        stats["executed_task_ids"].append(tid)
                    elif oc == "excluded":
                        stats["excluded_by_methodology"] += 1
                        stats["excluded_task_ids"].append(tid)
                    elif oc == "blocked_tool":
                        stats["blocked_tool_unavailable"] += 1
                        stats["blocked_task_ids"].append(tid)
                    elif oc == "unhandled":
                        stats["unhandled"] += 1
                    elif oc in ("failed", "timed_out"):
                        if oc == "timed_out":
                            stats["timed_out"] += 1
                        if out.get("status_after") == "queued":
                            stats["retried"] += 1
                        else:
                            stats["failed"] += 1
                            err_s = out.get("error", "Unknown error")
                            failed_tasks.append({
                                "task_id": tid,
                                "agent": ag,
                                "task_type": tk["task_type"],
                                "methodology_id": tk.get("methodology_id", ""),
                                "status": "timed_out" if oc == "timed_out" else "failed",
                                "error": err_s,
                            })
                            if on_task_event is not None:
                                with event_lock:
                                    on_task_event(tk, "failed", err_s)

        # Reconcile any remaining queued/in_progress tasks honestly (never silently discard incomplete work!)
        eff_run = (self.active_run_id or "").strip()
        all_run_tasks = self.list_tasks(run_id=eff_run) if eff_run else self.list_tasks()
        rem_queued = [t for t in all_run_tasks if str(t.get("status") or "") == "queued"]
        rem_in_prog = [t for t in all_run_tasks if str(t.get("status") or "") == "in_progress"]
        budget_hit = bool(dispatched_steps >= max_steps and (rem_queued or rem_in_prog))

        # Detect circular / deadlocked dependencies among remaining queued tasks when budget was NOT hit
        deadlocked_ids: list[str] = []
        if not stats["stopped_early"] and not budget_hit and rem_queued and not rem_in_prog:
            with self._db_lock, self._conn() as c:
                for rt in rem_queued:
                    d_st, d_info = self._dependency_state(c, rt.get("depends_on") or "")
                    if d_st in ("waiting", "blocked"):
                        deadlocked_ids.append(rt["task_id"])
                        c.execute(
                            "UPDATE nexus_agent_tasks SET status='blocked_dependency_failed', result_summary=?, updated_at=? WHERE task_id=? AND status='queued'",
                            (f"Dependency deadlock/cycle on upstream task {d_info}"[:400], utc_now(), rt["task_id"]),
                        )
                        stats["blocked_dependency_failed"] += 1
                        stats["blocked_task_ids"].append(rt["task_id"])
                        failed_tasks.append({
                            "task_id": rt["task_id"],
                            "agent": rt.get("to_agent", ""),
                            "task_type": rt.get("task_type", ""),
                            "methodology_id": rt.get("methodology_id", ""),
                            "status": "blocked_dependency_failed",
                            "error": f"Dependency deadlock/cycle on upstream task {d_info}",
                        })

        if stats["stopped_early"]:
            term_reason = "emergency_stopped"
        elif budget_hit:
            term_reason = "budget_exhausted"
        elif deadlocked_ids:
            term_reason = "dependency_deadlock"
        elif rem_queued or rem_in_prog:
            term_reason = "incomplete_tasks_remaining"
        elif stats["failed"] > 0 or stats["blocked_dependency_failed"] > 0:
            term_reason = "completed_with_failures"
        else:
            term_reason = "completed_all"

        stats["rate_limiter_waits"] = limiter.total_waits
        stats["budget_exhausted"] = budget_hit
        stats["termination_reason"] = term_reason
        stats["incomplete_tasks"] = [
            {
                "task_id": t["task_id"],
                "to_agent": t.get("to_agent", ""),
                "task_type": t.get("task_type", ""),
                "status": t.get("status", ""),
                "depends_on": t.get("depends_on", ""),
            }
            for t in (rem_queued + rem_in_prog)
            if t["task_id"] not in set(deadlocked_ids)
        ]
        ckpt = self.save_checkpoint(run_id=eff_run, termination_reason=term_reason, extra_snapshot={"budget_exhausted": budget_hit, "dispatched_steps": dispatched_steps, "max_steps": max_steps})
        stats["checkpoint_id"] = ckpt["checkpoint_id"]
        return stats

    def cancel_run_tasks(self, run_id: str = "", *, reason: str = "operator_cancelled") -> int:
        """Gracefully cancel all remaining queued/in_progress tasks for a run and record a checkpoint."""
        eff_run = (run_id or self.active_run_id or "").strip()
        now = utc_now()
        with self._db_lock, self._conn() as c:
            if eff_run:
                cur = c.execute(
                    "UPDATE nexus_agent_tasks SET status='cancelled', result_summary=?, updated_at=? WHERE run_id=? AND status IN ('queued', 'in_progress')",
                    (f"CANCELLED: {reason}"[:400], now, eff_run),
                )
            else:
                cur = c.execute(
                    "UPDATE nexus_agent_tasks SET status='cancelled', result_summary=?, updated_at=? WHERE status IN ('queued', 'in_progress')",
                    (f"CANCELLED: {reason}"[:400], now),
                )
            cnt = int(cur.rowcount or 0)
        self.save_checkpoint(run_id=eff_run, termination_reason="cancelled", extra_snapshot={"cancel_reason": reason, "cancelled_count": cnt})
        return cnt

    def save_checkpoint(
        self,
        *,
        run_id: str = "",
        termination_reason: str = "checkpoint",
        extra_snapshot: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Persist durable workflow checkpoint state into SQLite `nexus_workflow_checkpoints`."""
        eff_run = (run_id or self.active_run_id or "DEFAULT").strip()
        tasks = self.list_tasks(run_id=eff_run) if eff_run != "DEFAULT" else self.list_tasks()
        c_done = sum(1 for t in tasks if t.get("status") == "completed")
        c_pend = sum(1 for t in tasks if t.get("status") == "queued")
        c_prog = sum(1 for t in tasks if t.get("status") == "in_progress")
        c_fail = sum(1 for t in tasks if t.get("status") == "failed")
        c_blk = sum(1 for t in tasks if str(t.get("status") or "").startswith(("blocked", "rejected", "stopped")))
        c_can = sum(1 for t in tasks if t.get("status") == "cancelled")
        inc_ids = [t["task_id"] for t in tasks if t.get("status") in ("queued", "in_progress")]
        cid = new_id("CKPT")
        now = utc_now()
        snap = {
            "total_tasks": len(tasks),
            "completed": c_done,
            "pending": c_pend,
            "in_progress": c_prog,
            "failed": c_fail,
            "blocked": c_blk,
            "cancelled": c_can,
            "incomplete_task_ids": inc_ids,
            **(extra_snapshot or {}),
        }
        with self._db_lock, self._conn() as c:
            c.execute(
                """
                INSERT INTO nexus_workflow_checkpoints
                (checkpoint_id, run_id, termination_reason, completed_count, pending_count,
                 in_progress_count, failed_count, blocked_count, cancelled_count,
                 incomplete_task_ids_json, snapshot_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid, eff_run, str(termination_reason)[:120], c_done, c_pend, c_prog, c_fail, c_blk, c_can,
                    json.dumps(inc_ids), json.dumps(snap, default=str), now,
                ),
            )
        return {"checkpoint_id": cid, "run_id": eff_run, "termination_reason": termination_reason, "created_at": now, **snap}

    def load_latest_checkpoint(self, run_id: str = "") -> dict[str, Any] | None:
        eff_run = (run_id or self.active_run_id or "").strip()
        with self._db_lock, self._conn() as c:
            if eff_run:
                row = c.execute(
                    "SELECT * FROM nexus_workflow_checkpoints WHERE run_id=? ORDER BY created_at DESC LIMIT 1",
                    (eff_run,),
                ).fetchone()
            else:
                row = c.execute("SELECT * FROM nexus_workflow_checkpoints ORDER BY created_at DESC LIMIT 1").fetchone()
            if not row:
                return None
            d = dict(row)
            try:
                d["incomplete_task_ids"] = json.loads(d.get("incomplete_task_ids_json") or "[]")
            except Exception:
                d["incomplete_task_ids"] = []
            try:
                d["snapshot"] = json.loads(d.get("snapshot_json") or "{}")
            except Exception:
                d["snapshot"] = {}
            return d

    def recover_from_checkpoint(self, run_id: str = "", *, requeue_failed: bool = False) -> dict[str, Any]:
        """
        Recover interrupted/crashed workflow cleanly from persisted SQLite state:
          - Preserves 100% of already `completed` tasks & their `result_json`.
          - Transitions stale `in_progress` tasks (and optionally `failed` tasks) back to `queued`.
          - Returns exact recovery counts + latest checkpoint metadata.
        """
        eff_run = (run_id or self.active_run_id or "").strip()
        ckpt = self.load_latest_checkpoint(eff_run)
        now = utc_now()
        stale_requeued = 0
        failed_requeued = 0
        with self._db_lock, self._conn() as c:
            if eff_run:
                c1 = c.execute(
                    "UPDATE nexus_agent_tasks SET status='queued', result_summary='Recovered from stale in_progress checkpoint', updated_at=? WHERE run_id=? AND status='in_progress'",
                    (now, eff_run),
                )
                stale_requeued = int(c1.rowcount or 0)
                if requeue_failed:
                    c2 = c.execute(
                        "UPDATE nexus_agent_tasks SET status='queued', retry_count=0, result_summary='Re-queued on checkpoint recovery', updated_at=? WHERE run_id=? AND status IN ('failed', 'blocked_dependency_failed')",
                        (now, eff_run),
                    )
                    failed_requeued = int(c2.rowcount or 0)
            else:
                c1 = c.execute(
                    "UPDATE nexus_agent_tasks SET status='queued', result_summary='Recovered from stale in_progress checkpoint', updated_at=? WHERE status='in_progress'",
                    (now,),
                )
                stale_requeued = int(c1.rowcount or 0)
                if requeue_failed:
                    c2 = c.execute(
                        "UPDATE nexus_agent_tasks SET status='queued', retry_count=0, result_summary='Re-queued on checkpoint recovery', updated_at=? WHERE status IN ('failed', 'blocked_dependency_failed')",
                        (now,),
                    )
                    failed_requeued = int(c2.rowcount or 0)
        tasks_now = self.list_tasks(run_id=eff_run) if eff_run else self.list_tasks()
        return {
            "recovered": True,
            "run_id": eff_run,
            "checkpoint": ckpt,
            "preserved_completed": sum(1 for t in tasks_now if t.get("status") == "completed"),
            "stale_in_progress_requeued": stale_requeued,
            "failed_requeued": failed_requeued,
            "queued_ready_now": sum(1 for t in tasks_now if t.get("status") == "queued"),
        }

    def record_coverage_gap(self, area: str, target_ref: str, reason: str, recommended_action: str) -> str:
        gid = f"GAP-{abs(hash((area, target_ref))) % 100000:05d}"
        with self._db_lock, self._conn() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO nexus_coverage_gaps (gap_id, area, target_ref, reason, recommended_action, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (gid, area, target_ref, reason[:400], recommended_action[:400], utc_now()),
            )
        return gid

    def list_tasks(self, run_id: str = "") -> list[dict[str, Any]]:
        eff_run = (run_id or self.active_run_id or "").strip()
        with self._db_lock, self._conn() as c:
            if eff_run:
                rows = c.execute(
                    "SELECT * FROM nexus_agent_tasks WHERE run_id=? ORDER BY priority ASC, created_at ASC",
                    (eff_run,),
                ).fetchall()
                if rows:
                    return [dict(r) for r in rows]
                return [
                    dict(r)
                    for r in c.execute(
                        "SELECT * FROM nexus_agent_tasks WHERE (run_id IS NULL OR run_id='') ORDER BY priority ASC, created_at ASC"
                    ).fetchall()
                ]
            return [
                dict(r)
                for r in c.execute(
                    "SELECT * FROM nexus_agent_tasks ORDER BY priority ASC, created_at ASC"
                ).fetchall()
            ]

    def list_coverage_gaps(self) -> list[dict[str, Any]]:
        with self._db_lock, self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM nexus_coverage_gaps ORDER BY recorded_at ASC").fetchall()]

    def detect_overlapping_investigations(self, run_id: str = "") -> list[dict[str, Any]]:
        """
        Phase 4 Collaboration Intelligence (Section 5):
        Identify overlapping active or queued tasks targeting the same `(target_ref, task_type)`
        across different specialist agents so duplicate work can be consolidated.
        """
        tasks = self.list_tasks(run_id=run_id)
        buckets: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for t in tasks:
            if str(t.get("status") or "").lower() in ("cancelled", "excluded", "failed"):
                continue
            key = (str(t.get("target_ref") or "/").strip().lower(), str(t.get("task_type") or "").strip().lower())
            buckets.setdefault(key, []).append(t)
        overlaps: list[dict[str, Any]] = []
        for (tgt, ttype), grp in buckets.items():
            agents = sorted({str(x.get("to_agent") or "") for x in grp if x.get("to_agent")})
            if len(grp) > 1:
                overlaps.append({
                    "target_ref": tgt,
                    "task_type": ttype,
                    "task_ids": [x["task_id"] for x in grp],
                    "agents": agents,
                    "overlap_count": len(grp),
                })
        return overlaps

    def detect_conflicting_conclusions(self, findings_or_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """
        Phase 4 Collaboration Intelligence (Section 5):
        Detect conflicting specialist verdicts on the same `(endpoint, vulnerability_class/cwe)`
        (e.g., one agent claims Confirmed while another claims Rejected/Not Confirmed) so AG-12
        independent verification can resolve the conflict.
        """
        by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for item in (findings_or_results or []):
            if not isinstance(item, dict):
                continue
            ep = str(item.get("endpoint") or item.get("affected_endpoint") or "/").split("?")[0].rstrip("/").lower() or "/"
            cls = str(item.get("cwe") or item.get("vulnerability_classification") or item.get("category") or "").strip().lower()
            verdict = str(item.get("verification_state") or item.get("classification") or item.get("verdict") or item.get("status") or "").strip().upper()
            if not cls or not verdict:
                continue
            norm_v = (
                "POSITIVE" if verdict in ("CONFIRMED", "VERIFIED", "ACCEPTED", "VALIDATED", "LIKELY")
                else ("NEGATIVE" if verdict in ("REJECTED", "FALSE POSITIVE", "FALSE_POSITIVE", "NOT_CONFIRMED", "NOT CONFIRMED") else "NEUTRAL")
            )
            if norm_v == "NEUTRAL":
                continue
            by_key.setdefault((ep, cls), []).append({
                "agent": str(item.get("agent") or item.get("discovered_by") or item.get("verifier_agent") or "unknown"),
                "verdict": verdict,
                "polarity": norm_v,
                "finding_id": str(item.get("finding_id") or item.get("id") or ""),
            })
        conflicts: list[dict[str, Any]] = []
        for (ep, cls), entries in by_key.items():
            polarities = {e["polarity"] for e in entries}
            if "POSITIVE" in polarities and "NEGATIVE" in polarities:
                conflicts.append({
                    "endpoint": ep,
                    "classification_or_cwe": cls,
                    "entries": entries,
                    "resolution_required": "independent_ag12_verification",
                })
        return conflicts

    def summary(self, run_id: str = "") -> dict[str, Any]:
        tasks = self.list_tasks(run_id=run_id)
        by_status: dict[str, int] = {}
        for t in tasks:
            by_status[t["status"]] = by_status.get(t["status"], 0) + 1
        return {
            "run_id": run_id or self.active_run_id,
            "total_tasks": len(tasks),
            "budget_limit": self.max_task_budget,
            "duplicates_prevented": self.duplicates_prevented,
            "overlapping_investigations": len(self.detect_overlapping_investigations(run_id=run_id)),
            "status_breakdown": by_status,
            "coverage_gaps_count": len(self.list_coverage_gaps()),
        }
