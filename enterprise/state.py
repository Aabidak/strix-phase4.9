#!/usr/bin/env python3
"""
Persistent Assessment State & Audit Store (SQLite + JSON).

Maintains full auditability and resumability across interrupted runs:
- Project ID, Target ID, Phase ID, Execution ID
- Start/end timestamps, phase statuses, tool logs, results, errors
- Human approval history
- Normalized inventories (DNS, subdomains, IPs, ports, tech, web apps, endpoints, APIs, TLS, headers)
- Validated findings, 8-step validation records, evidence index, finding dependency graph, retests
"""

from __future__ import annotations

import contextlib
import datetime
import json
import os
import re
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Iterator

from .safety import ScopeManifest

PROJECTS_ROOT = Path(os.environ.get("STRIX_PROJECTS_ROOT", "") or (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "ctf_projects"))


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"


_INITIALIZED_DB_INODES: set[tuple[str, int]] = set()


class AssessmentStateStore:
    def __init__(self, project_dir: Path, *, read_only: bool = False):
        self.project_dir = project_dir
        self.read_only = bool(read_only)
        self.db_path = self.project_dir / "state.db"
        self._tx_local = threading.local()
        if not self.read_only:
            self.project_dir.mkdir(parents=True, exist_ok=True)
            for sub in ("evidence", "logs", "phases", "reports", "workspace_inject", "runs"):
                (self.project_dir / sub).mkdir(parents=True, exist_ok=True)
            need_init = True
            if self.db_path.is_file():
                try:
                    st_db = self.db_path.stat()
                    if st_db.st_size > 4096:
                        ino_key = (str(self.db_path.resolve()), int(st_db.st_ino))
                        if ino_key in _INITIALIZED_DB_INODES:
                            need_init = False
                except OSError:
                    need_init = True
            if need_init:
                self._init_db()
                try:
                    st_after = self.db_path.stat()
                    if st_after.st_size > 4096:
                        _INITIALIZED_DB_INODES.add((str(self.db_path.resolve()), int(st_after.st_ino)))
                except OSError:
                    pass

    @contextlib.contextmanager
    def _conn(self, *, statement_timeout_sec: float = 25.0) -> Iterator[sqlite3.Connection]:
        active_tx = getattr(getattr(self, "_tx_local", None), "active_conn", None)
        if active_tx is not None and not self.read_only:
            yield active_tx
            return
        if self.read_only:
            conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=15.0)
        else:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        if statement_timeout_sec and statement_timeout_sec > 0:
            _deadline = time.monotonic() + float(statement_timeout_sec)
            conn.set_progress_handler(lambda: 1 if time.monotonic() > _deadline else 0, 2000)
        try:
            if not self.read_only:
                conn.execute("PRAGMA busy_timeout=15000")
            with conn:
                yield conn
        finally:
            try:
                conn.set_progress_handler(None, 0)
            except Exception:
                pass
            conn.close()

    @contextlib.contextmanager
    def transaction(
        self,
        *,
        immediate: bool = True,
        max_retries: int = 5,
        statement_timeout_sec: float = 25.0,
    ) -> Iterator[sqlite3.Connection]:
        """
        Reliable SQLite transaction context manager with BEGIN IMMEDIATE lock acquisition,
        bounded exponential backoff on transient `database is locked`, statement timeout
        ceiling (adapted from PentAGI `statement_timeout.go`), and explicit ROLLBACK on error.
        """
        if self.read_only:
            raise RuntimeError("Cannot open write transaction on read-only AssessmentStateStore")
        conn = sqlite3.connect(str(self.db_path), timeout=20.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        if statement_timeout_sec and statement_timeout_sec > 0:
            _deadline = time.monotonic() + float(statement_timeout_sec)
            conn.set_progress_handler(lambda: 1 if time.monotonic() > _deadline else 0, 2000)
        try:
            conn.execute("PRAGMA busy_timeout=15000")
            begin_sql = "BEGIN IMMEDIATE" if immediate else "BEGIN"
            last_err: Exception | None = None
            for attempt in range(max(1, int(max_retries))):
                try:
                    conn.execute(begin_sql)
                    last_err = None
                    break
                except sqlite3.OperationalError as exc:
                    last_err = exc
                    if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                        raise
                    time.sleep(min(0.5, 0.04 * (2 ** attempt)))
            if last_err is not None:
                raise last_err
            tx_loc = getattr(self, "_tx_local", None)
            if tx_loc is None:
                tx_loc = threading.local()
                self._tx_local = tx_loc
            prev_conn = getattr(tx_loc, "active_conn", None)
            tx_loc.active_conn = conn
            try:
                yield conn
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            finally:
                tx_loc.active_conn = prev_conn
        finally:
            try:
                conn.set_progress_handler(None, 0)
            except Exception:
                pass
            conn.close()

    def _init_db(self) -> None:
        with self._conn() as c:
            try:
                c.execute("PRAGMA journal_mode=WAL")
                c.execute("PRAGMA synchronous=NORMAL")
                c.execute("PRAGMA wal_autocheckpoint=1000")
            except sqlite3.OperationalError:
                pass
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    project_id TEXT PRIMARY KEY,
                    target_id TEXT NOT NULL,
                    primary_domain TEXT NOT NULL,
                    seed_url TEXT NOT NULL,
                    workflow_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    manifest_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS phase_executions (
                    execution_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    phase_id TEXT NOT NULL,
                    phase_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    tool_log_path TEXT,
                    summary_json TEXT,
                    error_text TEXT
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    phase_id TEXT NOT NULL,
                    action_scope TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    approved_by TEXT NOT NULL,
                    justification TEXT,
                    timestamp TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tool_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id TEXT NOT NULL,
                    execution_id TEXT NOT NULL,
                    phase_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    command TEXT NOT NULL,
                    exit_code INTEGER,
                    started_at TEXT NOT NULL,
                    ended_at TEXT NOT NULL,
                    output_path TEXT,
                    summary TEXT
                );
                CREATE TABLE IF NOT EXISTS evidence_records (
                    evidence_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    finding_id TEXT,
                    phase_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    endpoint TEXT,
                    http_method TEXT,
                    tool_used TEXT,
                    validation_result TEXT,
                    file_path TEXT NOT NULL,
                    sha256 TEXT,
                    timestamp TEXT NOT NULL,
                    metadata_json TEXT
                );
                CREATE TABLE IF NOT EXISTS finding_dependencies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id TEXT NOT NULL,
                    source_finding_id TEXT NOT NULL,
                    triggered_surface TEXT NOT NULL,
                    recommended_phase TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS testing_history (
                    dedup_key TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    check_domain TEXT NOT NULL,
                    target_endpoint TEXT NOT NULL,
                    methodology TEXT NOT NULL,
                    status TEXT NOT NULL,
                    result_summary TEXT,
                    executed_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS finding_lifecycle (
                    finding_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    affected_asset TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    testing_methodology TEXT NOT NULL,
                    reproduction_conditions TEXT,
                    sanitized_evidence TEXT,
                    technical_explanation TEXT,
                    security_impact TEXT,
                    confidence TEXT NOT NULL,
                    remediation TEXT,
                    lifecycle_state TEXT NOT NULL,
                    history_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS assessment_runs (
                    run_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    run_kind TEXT NOT NULL,
                    preset TEXT,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    summary_json TEXT,
                    native_run_dir TEXT DEFAULT '',
                    native_run_name TEXT DEFAULT '',
                    parent_run_id TEXT DEFAULT '',
                    interrupted INTEGER DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS methodology_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    methodology_id TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    tool_version TEXT,
                    status TEXT NOT NULL,
                    evidence_ref TEXT,
                    provenance TEXT,
                    note TEXT,
                    UNIQUE(run_id, methodology_id)
                );
                CREATE TABLE IF NOT EXISTS methodology_run_state (
                    project_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    methodology_id TEXT NOT NULL,
                    current_attempt INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'selected',
                    truth_state TEXT NOT NULL DEFAULT 'Selected',
                    execution_stage TEXT NOT NULL DEFAULT 'selected',
                    native_agent_id TEXT DEFAULT '',
                    native_agents_json TEXT DEFAULT '[]',
                    native_run_dir TEXT DEFAULT '',
                    evidence_ref TEXT DEFAULT '',
                    coverage_records INTEGER NOT NULL DEFAULT 0,
                    verified_findings INTEGER NOT NULL DEFAULT 0,
                    note TEXT DEFAULT '',
                    started_at TEXT DEFAULT '',
                    updated_at TEXT NOT NULL,
                    completed_at TEXT DEFAULT '',
                    PRIMARY KEY (run_id, methodology_id)
                );
                CREATE TABLE IF NOT EXISTS methodology_execution_attempts (
                    attempt_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    methodology_id TEXT NOT NULL,
                    attempt_no INTEGER NOT NULL,
                    trigger_kind TEXT NOT NULL DEFAULT 'initial',
                    status TEXT NOT NULL DEFAULT 'selected',
                    truth_state TEXT NOT NULL DEFAULT 'Selected',
                    execution_stage TEXT NOT NULL DEFAULT 'selected',
                    native_agent_id TEXT DEFAULT '',
                    native_run_dir TEXT DEFAULT '',
                    evidence_ref TEXT DEFAULT '',
                    coverage_records INTEGER NOT NULL DEFAULT 0,
                    verified_findings INTEGER NOT NULL DEFAULT 0,
                    note TEXT DEFAULT '',
                    started_at TEXT NOT NULL,
                    ended_at TEXT DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS run_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    endpoint TEXT DEFAULT '',
                    classification TEXT NOT NULL DEFAULT 'AWAITING_VERIFICATION',
                    validation_method TEXT DEFAULT '',
                    evidence_ref TEXT DEFAULT '',
                    vrt_id TEXT DEFAULT '',
                    native_run_dir TEXT DEFAULT '',
                    raw_json TEXT DEFAULT '{}',
                    recorded_at TEXT NOT NULL,
                    UNIQUE(run_id, finding_id)
                );
                DROP TRIGGER IF EXISTS trg_guard_closed_run_findings_lifecycle;
                CREATE TRIGGER trg_guard_closed_run_findings_lifecycle
                AFTER UPDATE OF classification ON run_findings
                WHEN UPPER(TRIM(NEW.classification)) IN ('AWAITING_VERIFICATION', 'CANDIDATE', 'UNVERIFIED', 'LIKELY')
                 AND UPPER(REPLACE(TRIM(OLD.classification), ' ', '_')) IN (
                     'NOT_VERIFIED', 'INTERRUPTED', 'BLOCKED', 'CONFIRMED',
                     'FALSE_POSITIVE', 'REJECTED', 'INCONCLUSIVE', 'INDEPENDENTLY_ACCEPTED', 'NOT_CONFIRMED'
                 )
                 AND COALESCE(
                     (SELECT LOWER(TRIM(status)) FROM assessment_runs WHERE run_id = NEW.run_id ORDER BY rowid DESC LIMIT 1),
                     'running'
                 ) NOT IN ('running', 'executing', 'active', 'in_progress', 'started')
                BEGIN
                    UPDATE run_findings SET classification = OLD.classification WHERE id = NEW.id;
                END;
                """
            )
            # Safe idempotent migrations for existing databases (preserves 100% of historical rows)
            for tbl in ("phase_executions", "tool_logs", "evidence_records", "finding_lifecycle"):
                cols = {r["name"] for r in c.execute(f'PRAGMA table_info("{tbl}")').fetchall()}
                if "run_id" not in cols:
                    c.execute(f'ALTER TABLE "{tbl}" ADD COLUMN run_id TEXT DEFAULT ""')
            ar_cols = {r["name"] for r in c.execute('PRAGMA table_info("assessment_runs")').fetchall()}
            for col_name, col_def in (
                ("native_run_dir", "TEXT DEFAULT ''"),
                ("native_run_name", "TEXT DEFAULT ''"),
                ("parent_run_id", "TEXT DEFAULT ''"),
                ("interrupted", "INTEGER DEFAULT 0"),
            ):
                if col_name not in ar_cols:
                    c.execute(f'ALTER TABLE assessment_runs ADD COLUMN {col_name} {col_def}')
            # Strict indexes on (project_id, run_id, methodology_id) and run lookup keys
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS subdomain_assets (
                    project_id TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    root_domain TEXT NOT NULL,
                    scope_status TEXT NOT NULL DEFAULT 'scope_uncertain',
                    scope_reason TEXT DEFAULT '',
                    matched_rule TEXT DEFAULT '',
                    sources_json TEXT DEFAULT '[]',
                    evidence_refs_json TEXT DEFAULT '[]',
                    dns_records_json TEXT DEFAULT '{}',
                    resolved_ips_json TEXT DEFAULT '[]',
                    live_status TEXT DEFAULT 'unknown',
                    http_urls_json TEXT DEFAULT '[]',
                    http_status INTEGER DEFAULT 0,
                    web_server TEXT DEFAULT '',
                    technologies_json TEXT DEFAULT '[]',
                    frameworks_json TEXT DEFAULT '[]',
                    exposed_services_json TEXT DEFAULT '[]',
                    endpoints_json TEXT DEFAULT '[]',
                    api_routes_json TEXT DEFAULT '[]',
                    js_files_json TEXT DEFAULT '[]',
                    parameters_json TEXT DEFAULT '[]',
                    misconfigurations_json TEXT DEFAULT '[]',
                    sensitive_exposures_json TEXT DEFAULT '[]',
                    recommended_methodologies_json TEXT DEFAULT '[]',
                    methodologies_executed_json TEXT DEFAULT '[]',
                    assessment_status TEXT DEFAULT 'not_assessed',
                    findings_summary_json TEXT DEFAULT '{}',
                    first_seen_run_id TEXT DEFAULT '',
                    last_seen_run_id TEXT DEFAULT '',
                    change_status TEXT DEFAULT 'new',
                    changes_json TEXT DEFAULT '[]',
                    first_seen_at TEXT DEFAULT '',
                    last_seen_at TEXT DEFAULT '',
                    last_assessed_at TEXT DEFAULT '',
                    PRIMARY KEY (project_id, hostname)
                );
                CREATE TABLE IF NOT EXISTS dynamic_tool_executions (
                    exec_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    tool_name TEXT NOT NULL,
                    tool_version TEXT DEFAULT '',
                    agent TEXT DEFAULT 'native_strix',
                    command TEXT NOT NULL,
                    target TEXT NOT NULL,
                    scope_verified INTEGER NOT NULL DEFAULT 0,
                    scope_reason TEXT DEFAULT '',
                    input_options_json TEXT DEFAULT '{}',
                    started_at TEXT NOT NULL,
                    completed_at TEXT DEFAULT '',
                    duration_ms REAL DEFAULT 0.0,
                    exit_code INTEGER DEFAULT -1,
                    execution_status TEXT NOT NULL DEFAULT 'running',
                    output_summary TEXT DEFAULT '',
                    stderr_summary TEXT DEFAULT '',
                    evidence_id TEXT DEFAULT '',
                    evidence_path TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    methodology_id TEXT DEFAULT '',
                    findings_produced_json TEXT DEFAULT '[]',
                    followup_tasks_json TEXT DEFAULT '[]',
                    parent_finding_id TEXT DEFAULT '',
                    depth INTEGER DEFAULT 0,
                    dedup_key TEXT DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS tool_investigation_tasks (
                    task_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    parent_finding_id TEXT DEFAULT '',
                    parent_exec_id TEXT DEFAULT '',
                    depth INTEGER DEFAULT 1,
                    title TEXT NOT NULL,
                    hypothesis TEXT DEFAULT '',
                    target TEXT NOT NULL,
                    subdomain TEXT DEFAULT '',
                    endpoint TEXT DEFAULT '',
                    parameter TEXT DEFAULT '',
                    selected_tools_json TEXT DEFAULT '[]',
                    methodology_id TEXT DEFAULT '',
                    agent TEXT DEFAULT 'native_strix',
                    status TEXT NOT NULL DEFAULT 'queued',
                    outcome TEXT DEFAULT '',
                    findings_discovered_json TEXT DEFAULT '[]',
                    dedup_key TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    completed_at TEXT DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS agent_hierarchy_nodes (
                    node_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    agent_id TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    parent_agent_id TEXT DEFAULT '',
                    depth INTEGER NOT NULL DEFAULT 0,
                    team_lead_id TEXT DEFAULT '',
                    role TEXT DEFAULT '',
                    source TEXT DEFAULT 'native_strix',
                    status TEXT NOT NULL DEFAULT 'queued',
                    assigned_methodologies_json TEXT DEFAULT '[]',
                    executed_methodologies_json TEXT DEFAULT '[]',
                    tools_executed_json TEXT DEFAULT '[]',
                    findings_json TEXT DEFAULT '[]',
                    evidence_refs_json TEXT DEFAULT '[]',
                    blockers_json TEXT DEFAULT '[]',
                    summary TEXT DEFAULT '',
                    started_at TEXT DEFAULT '',
                    completed_at TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_mrs_proj_run_meth ON methodology_run_state(project_id, run_id, methodology_id);
                CREATE INDEX IF NOT EXISTS idx_mea_proj_run_meth ON methodology_execution_attempts(project_id, run_id, methodology_id, attempt_no);
                CREATE INDEX IF NOT EXISTS idx_rf_proj_run ON run_findings(project_id, run_id);
                CREATE INDEX IF NOT EXISTS idx_ar_proj_started ON assessment_runs(project_id, started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_ev_run ON evidence_records(run_id);
                CREATE INDEX IF NOT EXISTS idx_sub_proj_scope ON subdomain_assets(project_id, scope_status);
                CREATE INDEX IF NOT EXISTS idx_dte_proj_run ON dynamic_tool_executions(project_id, run_id, started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_dte_dedup ON dynamic_tool_executions(project_id, dedup_key);
                CREATE INDEX IF NOT EXISTS idx_tit_proj_run ON tool_investigation_tasks(project_id, run_id, depth);
                CREATE INDEX IF NOT EXISTS idx_ahn_proj_run ON agent_hierarchy_nodes(project_id, run_id, depth);
                CREATE TABLE IF NOT EXISTS finding_events (
                    event_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    finding_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    source_agent TEXT DEFAULT '',
                    payload_json TEXT DEFAULT '{}',
                    followup_task_ids_json TEXT DEFAULT '[]',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_fe_proj_run ON finding_events(project_id, run_id, created_at DESC);

                -- Phase 3: Autonomous Deep Investigation Sessions (12-stage lifecycle, Level 0-4 depth)
                CREATE TABLE IF NOT EXISTS investigation_sessions (
                    session_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    target_origin TEXT DEFAULT '',
                    endpoint TEXT DEFAULT '',
                    hypothesis_id TEXT DEFAULT '',
                    finding_id TEXT DEFAULT '',
                    assigned_specialist_id TEXT DEFAULT '',
                    depth_level INTEGER NOT NULL DEFAULT 0,
                    max_depth_level INTEGER NOT NULL DEFAULT 4,
                    current_stage TEXT NOT NULL DEFAULT 'initial_discovery',
                    status TEXT NOT NULL DEFAULT 'active',
                    stopped_reason TEXT DEFAULT '',
                    stage_records_json TEXT DEFAULT '[]',
                    evidence_refs_json TEXT DEFAULT '[]',
                    related_task_ids_json TEXT DEFAULT '[]',
                    budget_used_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    completed_at TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_inv_sess_proj_run ON investigation_sessions(project_id, run_id, status);

                -- Phase 3: Evidence-Backed Attack-Chain Intelligence
                CREATE TABLE IF NOT EXISTS attack_chains (
                    chain_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    title TEXT NOT NULL DEFAULT '',
                    related_finding_ids_json TEXT DEFAULT '[]',
                    endpoints_json TEXT DEFAULT '[]',
                    components_json TEXT DEFAULT '[]',
                    preconditions_json TEXT DEFAULT '[]',
                    auth_requirements_json TEXT DEFAULT '{}',
                    trust_boundaries_json TEXT DEFAULT '[]',
                    evidence_refs_json TEXT DEFAULT '[]',
                    confidence REAL NOT NULL DEFAULT 0.0,
                    validation_state TEXT NOT NULL DEFAULT 'DISCOVERED',
                    business_impact TEXT DEFAULT '',
                    independent_verification_state TEXT NOT NULL DEFAULT 'PENDING',
                    verified_by TEXT DEFAULT '',
                    verification_notes TEXT DEFAULT '',
                    steps_json TEXT DEFAULT '[]',
                    validation_checks_json TEXT DEFAULT '[]',
                    seal_sha256 TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ac_proj_run_state ON attack_chains(project_id, run_id, validation_state);

                -- Phase 3: Structured 15-Field Endpoint Intelligence Inventory
                CREATE TABLE IF NOT EXISTS endpoint_inventory (
                    endpoint_key TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    http_method TEXT NOT NULL DEFAULT 'GET',
                    url_path TEXT NOT NULL,
                    target_origin TEXT DEFAULT '',
                    query_parameters_json TEXT DEFAULT '[]',
                    request_headers_json TEXT DEFAULT '{}',
                    request_content_type TEXT DEFAULT '',
                    response_content_type TEXT DEFAULT '',
                    auth_requirements TEXT DEFAULT 'unknown',
                    authz_observations_json TEXT DEFAULT '[]',
                    input_fields_json TEXT DEFAULT '[]',
                    related_endpoints_json TEXT DEFAULT '[]',
                    response_patterns_json TEXT DEFAULT '[]',
                    discovery_source TEXT DEFAULT '',
                    last_tested_at TEXT DEFAULT '',
                    testing_status TEXT NOT NULL DEFAULT 'discovered',
                    associated_finding_ids_json TEXT DEFAULT '[]',
                    priority_score INTEGER NOT NULL DEFAULT 50,
                    workflow_group TEXT DEFAULT '',
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ep_inv_proj_run ON endpoint_inventory(project_id, run_id, priority_score DESC);

                -- Phase 3: Independent Verification Records (AG-12)
                CREATE TABLE IF NOT EXISTS verification_records (
                    verification_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    target_type TEXT NOT NULL DEFAULT 'finding',
                    target_id TEXT NOT NULL,
                    original_agent TEXT DEFAULT '',
                    verifier_agent TEXT NOT NULL DEFAULT 'Verification-Team-Lead',
                    verifier_specialist_id TEXT DEFAULT 'AG-12',
                    independent_verified INTEGER NOT NULL DEFAULT 0,
                    reproduced INTEGER NOT NULL DEFAULT 0,
                    preconditions_met INTEGER NOT NULL DEFAULT 0,
                    expected_secure_behavior TEXT DEFAULT '',
                    observed_behavior TEXT DEFAULT '',
                    verdict TEXT NOT NULL DEFAULT 'INCONCLUSIVE',
                    previous_state TEXT DEFAULT '',
                    resulting_state TEXT DEFAULT '',
                    independent_evidence_refs_json TEXT DEFAULT '[]',
                    false_positive_reason TEXT DEFAULT '',
                    notes TEXT DEFAULT '',
                    seal_sha256 TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ver_rec_proj_run ON verification_records(project_id, run_id, target_id);

                -- Phase 3: Live Cost, Token & Budget Ledger
                CREATE TABLE IF NOT EXISTS cost_budget_ledger (
                    entry_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    agent_name TEXT DEFAULT '',
                    specialist_id TEXT DEFAULT '',
                    investigation_id TEXT DEFAULT '',
                    event_type TEXT NOT NULL DEFAULT 'telemetry',
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    cached_tokens INTEGER NOT NULL DEFAULT 0,
                    estimated_cost_usd REAL NOT NULL DEFAULT 0.0,
                    http_requests INTEGER NOT NULL DEFAULT 0,
                    duplicate_requests INTEGER NOT NULL DEFAULT 0,
                    tool_exec_sec REAL NOT NULL DEFAULT 0.0,
                    is_verification INTEGER NOT NULL DEFAULT 0,
                    depth_level INTEGER NOT NULL DEFAULT 0,
                    details_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cbl_proj_run ON cost_budget_ledger(project_id, run_id, agent_name);
                """
            )
            # Safe idempotent schema migrations for structured 25-field specialist task ledger
            existing_tit_cols = {
                r["name"] for r in c.execute("PRAGMA table_info(tool_investigation_tasks)").fetchall()
            }
            tit_migrations = [
                ("parent_task_id", "TEXT DEFAULT ''"),
                ("assigned_specialist_id", "TEXT DEFAULT ''"),
                ("task_type", "TEXT DEFAULT 'investigation'"),
                ("methodology_ids_json", "TEXT DEFAULT '[]'"),
                ("target_origin", "TEXT DEFAULT ''"),
                ("authorized_scope_reference", "TEXT DEFAULT ''"),
                ("http_method", "TEXT DEFAULT 'GET'"),
                ("relevant_parameters_json", "TEXT DEFAULT '[]'"),
                ("technology_context_json", "TEXT DEFAULT '[]'"),
                ("intelligence_references_json", "TEXT DEFAULT '[]'"),
                ("related_finding_ids_json", "TEXT DEFAULT '[]'"),
                ("relevant_skills_json", "TEXT DEFAULT '[]'"),
                ("priority", "INTEGER DEFAULT 50"),
                ("dependencies_json", "TEXT DEFAULT '[]'"),
                ("execution_budget_json", "TEXT DEFAULT '{}'"),
                ("started_at", "TEXT DEFAULT ''"),
                ("evidence_references_json", "TEXT DEFAULT '[]'"),
                ("result_summary", "TEXT DEFAULT ''"),
                ("assignment_reason", "TEXT DEFAULT ''"),
                ("investigation_round", "INTEGER DEFAULT 1"),
                ("handoff_from_agent", "TEXT DEFAULT ''"),
                ("handoff_discovery_id", "TEXT DEFAULT ''"),
            ]
            for col_name, col_def in tit_migrations:
                if col_name not in existing_tit_cols:
                    try:
                        c.execute(f"ALTER TABLE tool_investigation_tasks ADD COLUMN {col_name} {col_def}")
                    except sqlite3.OperationalError:
                        pass
            try:
                c.execute("CREATE INDEX IF NOT EXISTS idx_tit_spec_prio ON tool_investigation_tasks(project_id, run_id, assigned_specialist_id, status, priority DESC)")
            except sqlite3.OperationalError:
                pass

            # Phase 4 Idempotent Schema Migration Governance (v4 — strictly additive, zero destructive DDL)
            c.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL,
                    checksum TEXT NOT NULL
                )
                """
            )
            _p4_ep_cols = {
                r["name"] for r in c.execute("PRAGMA table_info(endpoint_inventory)").fetchall()
            }
            for col_name, col_def in (
                ("access_class", "TEXT DEFAULT 'public'"),
                ("redirect_targets_json", "TEXT DEFAULT '[]'"),
                ("request_body_schema_json", "TEXT DEFAULT '{}'"),
                ("resource_ownership", "TEXT DEFAULT 'unknown'"),
                ("authorization_context", "TEXT DEFAULT ''"),
            ):
                if col_name not in _p4_ep_cols:
                    try:
                        c.execute(f"ALTER TABLE endpoint_inventory ADD COLUMN {col_name} {col_def}")
                    except sqlite3.OperationalError:
                        pass

            _p4_ac_cols = {
                r["name"] for r in c.execute("PRAGMA table_info(attack_chains)").fetchall()
            }
            for col_name, col_def in (
                ("potential_impact", "TEXT DEFAULT ''"),
                ("demonstrated_impact", "TEXT DEFAULT ''"),
                ("chain_classification", "TEXT DEFAULT 'THEORETICAL_CHAIN'"),
                ("severity_cap_reason", "TEXT DEFAULT ''"),
            ):
                if col_name not in _p4_ac_cols:
                    try:
                        c.execute(f"ALTER TABLE attack_chains ADD COLUMN {col_name} {col_def}")
                    except sqlite3.OperationalError:
                        pass

            # Phase 4.9 Unified CLI Security Tool Integration Engine (v5 — strictly additive)
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS shared_normalized_entities (
                    project_id TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    canonical_id TEXT NOT NULL,
                    canonical_value TEXT NOT NULL,
                    attributes_json TEXT NOT NULL DEFAULT '{}',
                    provenance_json TEXT NOT NULL DEFAULT '{}',
                    first_seen_run_id TEXT DEFAULT '',
                    last_seen_run_id TEXT DEFAULT '',
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    PRIMARY KEY (project_id, entity_type, canonical_id)
                );
                CREATE INDEX IF NOT EXISTS idx_sne_proj_type ON shared_normalized_entities(project_id, entity_type, last_seen_at DESC);

                CREATE TABLE IF NOT EXISTS normalized_tool_records (
                    record_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    exec_id TEXT NOT NULL,
                    tool_id TEXT NOT NULL,
                    agent_id TEXT DEFAULT '',
                    record_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ntr_proj_exec ON normalized_tool_records(project_id, exec_id, record_type);
                CREATE INDEX IF NOT EXISTS idx_ntr_proj_type ON normalized_tool_records(project_id, record_type, created_at DESC);

                CREATE TABLE IF NOT EXISTS cli_tool_scheduler_jobs (
                    job_id TEXT PRIMARY KEY,
                    scheduler_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    tool_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    execution_mode TEXT NOT NULL,
                    argv_json TEXT NOT NULL DEFAULT '[]',
                    dependencies_json TEXT NOT NULL DEFAULT '[]',
                    dedup_key TEXT NOT NULL DEFAULT '',
                    priority INTEGER NOT NULL DEFAULT 50,
                    max_retries INTEGER NOT NULL DEFAULT 0,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'queued',
                    exec_id TEXT DEFAULT '',
                    error_reason TEXT DEFAULT '',
                    result_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    started_at TEXT DEFAULT '',
                    completed_at TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_ctsj_proj_sched ON cli_tool_scheduler_jobs(project_id, scheduler_id, status);
                CREATE INDEX IF NOT EXISTS idx_ctsj_proj_dedup ON cli_tool_scheduler_jobs(project_id, dedup_key);

                CREATE TABLE IF NOT EXISTS cli_tool_scheduler_checkpoints (
                    scheduler_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    state TEXT NOT NULL DEFAULT 'idle',
                    paused INTEGER NOT NULL DEFAULT 0,
                    cancelled INTEGER NOT NULL DEFAULT 0,
                    counters_json TEXT NOT NULL DEFAULT '{}',
                    job_order_json TEXT NOT NULL DEFAULT '[]',
                    updated_at TEXT NOT NULL
                );
                """
            )
            _p49_dte_cols = {
                r["name"] for r in c.execute("PRAGMA table_info(dynamic_tool_executions)").fetchall()
            }
            for col_name, col_def in (
                ("execution_mode", "TEXT DEFAULT 'authorized_low_impact'"),
                ("policy_decision", "TEXT DEFAULT 'allowed'"),
                ("parser_status", "TEXT DEFAULT 'ok'"),
                ("raw_output_path", "TEXT DEFAULT ''"),
                ("raw_output_sha256", "TEXT DEFAULT ''"),
                ("normalized_record_counts_json", "TEXT DEFAULT '{}'"),
                ("cancelled", "INTEGER DEFAULT 0"),
                ("untrusted_output_tagged", "INTEGER DEFAULT 1"),
            ):
                if col_name not in _p49_dte_cols:
                    try:
                        c.execute(f"ALTER TABLE dynamic_tool_executions ADD COLUMN {col_name} {col_def}")
                    except sqlite3.OperationalError:
                        pass

            # Phase 4.9.1 Dynamic Reasoning, Target Profile, Hypotheses, Coverage & Decision Telemetry (v6 — additive)
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS dynamic_target_profiles (
                    project_id TEXT PRIMARY KEY,
                    run_id TEXT DEFAULT '',
                    profile_json TEXT NOT NULL DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS structured_hypotheses_v491 (
                    hypothesis_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    associated_asset TEXT NOT NULL,
                    security_control TEXT NOT NULL,
                    applicable_methodology TEXT NOT NULL,
                    confidence_level REAL NOT NULL DEFAULT 0.0,
                    verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
                    final_disposition TEXT NOT NULL DEFAULT 'OPEN',
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sh491_proj ON structured_hypotheses_v491(project_id, final_disposition, updated_at DESC);

                CREATE TABLE IF NOT EXISTS standards_coverage_matrix (
                    project_id TEXT NOT NULL,
                    category_or_methodology TEXT NOT NULL,
                    coverage_state TEXT NOT NULL,
                    standard_refs_json TEXT NOT NULL DEFAULT '[]',
                    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
                    reason TEXT DEFAULT '',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (project_id, category_or_methodology)
                );
                CREATE INDEX IF NOT EXISTS idx_scm_proj_state ON standards_coverage_matrix(project_id, coverage_state);

                CREATE TABLE IF NOT EXISTS reasoning_decision_telemetry (
                    decision_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    run_id TEXT DEFAULT '',
                    current_objective TEXT NOT NULL,
                    current_agent TEXT NOT NULL,
                    selected_methodology TEXT DEFAULT '',
                    selected_tool TEXT DEFAULT '',
                    concise_rationale TEXT NOT NULL,
                    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
                    hypothesis_status TEXT DEFAULT '',
                    tool_execution_status TEXT DEFAULT '',
                    policy_decision TEXT NOT NULL,
                    remaining_budget INTEGER NOT NULL DEFAULT 0,
                    coverage_progress TEXT DEFAULT '',
                    verification_progress TEXT DEFAULT '',
                    completion_state TEXT DEFAULT '',
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_rdt_proj_created ON reasoning_decision_telemetry(project_id, created_at DESC);
                """
            )

            _now_mig = utc_now()
            for _mver, _mname, _mchk in (
                (1, "core_enterprise_vapt_schema", "v1-core-tables"),
                (2, "run_isolation_and_methodology_ledger", "v2-run-isolation"),
                (3, "phase3_endpoints_chains_verification_cost", "v3-phase3-tables"),
                (4, "phase4_endpoint_classes_and_chain_impact", "v4-phase4-additive"),
                (5, "phase49_unified_cli_tool_engine_entities_scheduler", "v5-phase49-cli-tool-engine"),
                (6, "phase49_1_dynamic_reasoning_target_hypotheses_coverage_telemetry", "v6-phase49-1-reasoning"),
            ):
                c.execute(
                    """
                    INSERT OR IGNORE INTO schema_migrations (version, name, applied_at, checksum)
                    VALUES (?, ?, ?, ?)
                    """,
                    (_mver, _mname, _now_mig, _mchk),
                )

    def backup_database(self, backup_dir: Path | str | None = None, *, label: str = "manual") -> Path:
        """Create a transactionally consistent online SQLite backup with SHA-256 & integrity manifest."""
        import hashlib as _hl
        dst_dir = Path(backup_dir) if backup_dir else (self.project_dir / "backups")
        dst_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_lbl = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in str(label or "manual"))[:32]
        dst_path = dst_dir / f"state_{safe_lbl}_{stamp}.db"
        src = sqlite3.connect(str(self.db_path), timeout=15.0)
        try:
            dst = sqlite3.connect(str(dst_path), timeout=15.0)
            try:
                src.backup(dst)
                integ = dst.execute("PRAGMA integrity_check").fetchone()[0]
                if integ != "ok":
                    raise RuntimeError(f"Backup integrity check failed: {integ}")
            finally:
                dst.close()
        finally:
            src.close()
        h = _hl.sha256()
        with dst_path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        sha = h.hexdigest()
        meta_path = dst_path.with_suffix(".db.sha256.json")
        meta_path.write_text(json.dumps({
            "backup_file": dst_path.name,
            "sha256": sha,
            "size_bytes": dst_path.stat().st_size,
            "integrity_check": "ok",
            "created_at": utc_now(),
        }, indent=2), encoding="utf-8")
        return dst_path

    def verify_and_restore_database(self, backup_path: Path | str) -> dict[str, Any]:
        """
        Verify SHA-256 (if manifest present) and SQLite `PRAGMA integrity_check`, take a
        pre-restore safety snapshot of the active DB, and atomically restore `state.db`.
        """
        import hashlib as _hl
        import os as _os
        import shutil as _shutil

        if self.read_only:
            raise RuntimeError("Cannot restore database on read-only AssessmentStateStore")
        bpath = Path(backup_path)
        if not bpath.is_file():
            raise FileNotFoundError(f"Backup file not found: {bpath}")

        h = _hl.sha256()
        with bpath.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        actual_sha = h.hexdigest()

        meta_path = bpath.with_suffix(".db.sha256.json")
        if meta_path.is_file():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            exp_sha = str(meta.get("sha256") or "").strip().lower()
            if exp_sha and exp_sha != actual_sha:
                raise ValueError(f"Backup SHA-256 mismatch: expected {exp_sha}, got {actual_sha}")

        chk = sqlite3.connect(f"file:{bpath}?mode=ro", uri=True, timeout=10.0)
        try:
            integ = chk.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            chk.close()
        if integ != "ok":
            raise ValueError(f"Backup failed PRAGMA integrity_check: {integ}")

        pre_snap = self.backup_database(label="pre_restore") if self.db_path.is_file() else None
        tmp_dst = self.db_path.with_suffix(".db.restore_tmp")
        _shutil.copy2(str(bpath), str(tmp_dst))
        # Remove stale WAL/SHM sidecars before atomic replacement so SQLite opens clean restored snapshot
        for sidecar in (Path(f"{self.db_path}-wal"), Path(f"{self.db_path}-shm")):
            try:
                if sidecar.exists():
                    sidecar.unlink()
            except OSError:
                pass
        _os.replace(str(tmp_dst), str(self.db_path))
        return {
            "restored": True,
            "backup_path": str(bpath),
            "sha256": actual_sha,
            "integrity_check": "ok",
            "pre_restore_snapshot": str(pre_snap) if pre_snap else "",
        }

    def get_schema_migration_status(self) -> dict[str, Any]:
        """Return applied schema migrations, current version, table inventory, and PRAGMA integrity_check."""
        with self._conn() as c:
            tables = [
                r["name"]
                for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
            ]
            migs = (
                [
                    dict(r)
                    for r in c.execute("SELECT version, name, applied_at, checksum FROM schema_migrations ORDER BY version ASC").fetchall()
                ]
                if "schema_migrations" in tables
                else []
            )
            integ = [r[0] for r in c.execute("PRAGMA integrity_check").fetchall()]
        return {
            "db_path": str(self.db_path),
            "current_version": max((int(m["version"]) for m in migs), default=0),
            "applied_migrations": migs,
            "table_count": len(tables),
            "tables": tables,
            "integrity_ok": integ == ["ok"],
            "integrity_result": integ,
        }

    # ---------- Project & Manifest ----------

    def save_project(self, manifest: ScopeManifest, workflow_name: str = "full_enterprise_vapt", status: str = "initialized") -> None:
        now = utc_now()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO projects (project_id, target_id, primary_domain, seed_url, workflow_name, status, created_at, updated_at, manifest_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_id) DO UPDATE SET
                    status=excluded.status,
                    updated_at=excluded.updated_at,
                    manifest_json=excluded.manifest_json
                """,
                (
                    manifest.project_id, manifest.target_id, manifest.primary_domain,
                    manifest.seed_url, workflow_name, status, now, now,
                    json.dumps(manifest.to_dict(), indent=2),
                ),
            )
        (self.project_dir / "scope_manifest.json").write_text(
            json.dumps(manifest.to_dict(), indent=2) + "\n", encoding="utf-8"
        )

    def load_project(self) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM projects LIMIT 1").fetchone()
            if not row:
                return None
            d = dict(row)
            d["manifest"] = json.loads(d["manifest_json"])
            return d

    def update_project_status(self, status: str) -> None:
        with self._conn() as c:
            c.execute("UPDATE projects SET status=?, updated_at=?", (status, utc_now()))

    # ---------- Assessment Runs & Per-Run Methodology Execution Ledger ----------

    def start_assessment_run(
        self,
        project_id: str,
        target: str,
        mode: str,
        *,
        run_kind: str = "fresh",
        preset: str = "recommended",
        run_id: str = "",
        parent_run_id: str = "",
        native_run_dir: str = "",
        native_run_name: str = "",
    ) -> str:
        rid = run_id or new_id("RUN")
        now = utc_now()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO assessment_runs
                (run_id, project_id, target, mode, run_kind, preset, status, started_at, native_run_dir, native_run_name, parent_run_id, interrupted)
                VALUES (?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, 0)
                ON CONFLICT(run_id) DO UPDATE SET
                    mode=excluded.mode,
                    run_kind=excluded.run_kind,
                    preset=CASE WHEN excluded.preset != '' THEN excluded.preset ELSE assessment_runs.preset END,
                    status='running',
                    ended_at='',
                    interrupted=0,
                    native_run_dir=CASE WHEN excluded.native_run_dir != '' THEN excluded.native_run_dir ELSE assessment_runs.native_run_dir END,
                    native_run_name=CASE WHEN excluded.native_run_name != '' THEN excluded.native_run_name ELSE assessment_runs.native_run_name END
                """,
                (rid, project_id, target, mode, run_kind, preset, now, native_run_dir, native_run_name, parent_run_id),
            )
        meta = {
            "run_id": rid,
            "project_id": project_id,
            "target": target,
            "mode": mode,
            "run_kind": run_kind,
            "preset": preset,
            "engine": "native_strix",
            "started_at": now,
            "native_run_dir": native_run_dir,
            "native_run_name": native_run_name,
        }
        self.save_dataset("active_run_meta", meta)
        self.save_run_dataset(rid, "run_meta", meta)
        return rid

    def finish_assessment_run(
        self,
        run_id: str,
        status: str,
        summary: dict[str, Any] | str | None = None,
        *,
        interrupted: bool | None = None,
    ) -> None:
        if not run_id:
            return
        payload = {"note": summary} if isinstance(summary, str) else (summary or {})
        is_int = int(interrupted) if interrupted is not None else (1 if str(status).lower() in ("interrupted", "stopped", "paused") else 0)
        with self._conn() as c:
            c.execute(
                "UPDATE assessment_runs SET status=?, ended_at=?, summary_json=?, interrupted=? WHERE run_id=?",
                (status, utc_now(), json.dumps(payload, default=str), is_int, run_id),
            )

    def bind_native_run_dir(self, run_id: str, native_run_dir: str, native_run_name: str = "") -> None:
        if not run_id or not native_run_dir:
            return
        rname = native_run_name or Path(native_run_dir).name
        with self._conn() as c:
            c.execute(
                "UPDATE assessment_runs SET native_run_dir=?, native_run_name=? WHERE run_id=?",
                (str(native_run_dir), rname, run_id),
            )
        cur_meta = self.load_run_dataset(run_id, "run_meta", {})
        if isinstance(cur_meta, dict):
            cur_meta["native_run_dir"] = str(native_run_dir)
            cur_meta["native_run_name"] = rname
            self.save_run_dataset(run_id, "run_meta", cur_meta)
        act_meta = self.load_dataset("active_run_meta", {})
        if isinstance(act_meta, dict) and act_meta.get("run_id") == run_id:
            act_meta["native_run_dir"] = str(native_run_dir)
            act_meta["native_run_name"] = rname
            self.save_dataset("active_run_meta", act_meta)

    def get_assessment_run(self, run_id: str) -> dict[str, Any] | None:
        if not run_id:
            return None
        with self._conn() as c:
            row = c.execute("SELECT * FROM assessment_runs WHERE run_id=?", (run_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            try:
                d["summary"] = json.loads(d["summary_json"]) if d.get("summary_json") else {}
            except Exception:
                d["summary"] = {}
            return d

    def get_run_by_native_dir(self, native_run_dir: str) -> dict[str, Any] | None:
        """Check whether a native strix_runs/<name> folder is already owned by an assessment_runs record."""
        if not native_run_dir:
            return None
        rdir = str(Path(native_run_dir).expanduser())
        rname = Path(rdir).name
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM assessment_runs WHERE native_run_dir=? OR native_run_name=? ORDER BY started_at DESC LIMIT 1",
                (rdir, rname),
            ).fetchone()
            return dict(row) if row else None

    def get_active_run_id(self) -> str:
        meta = self.load_dataset("active_run_meta", {})
        if isinstance(meta, dict) and meta.get("run_id"):
            return str(meta["run_id"])
        latest = self.get_latest_run()
        return str((latest or {}).get("run_id") or "")

    def get_latest_run(self, *, incomplete_only: bool = False) -> dict[str, Any] | None:
        with self._conn() as c:
            if incomplete_only:
                row = c.execute(
                    "SELECT * FROM assessment_runs WHERE status NOT IN ('completed', 'completed_mode_a') OR interrupted=1 ORDER BY started_at DESC LIMIT 1"
                ).fetchone()
            else:
                row = c.execute("SELECT * FROM assessment_runs ORDER BY started_at DESC LIMIT 1").fetchone()
            return dict(row) if row else None

    def list_assessment_runs(self, project_id: str = "") -> list[dict[str, Any]]:
        with self._conn() as c:
            if project_id:
                rows = c.execute(
                    "SELECT * FROM assessment_runs WHERE project_id=? ORDER BY started_at DESC",
                    (project_id,),
                ).fetchall()
            else:
                rows = c.execute("SELECT * FROM assessment_runs ORDER BY started_at DESC").fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                try:
                    d["summary"] = json.loads(d["summary_json"]) if d.get("summary_json") else {}
                except Exception:
                    d["summary"] = {}
                out.append(d)
            return out

    # ---------- Strict Run-Scoped Methodology State & Attempt History ----------

    def init_run_methodology_states(
        self,
        project_id: str,
        run_id: str,
        target: str,
        selected_ids: list[str],
        excluded_ids: list[str],
        blocked_map: dict[str, tuple[str, str]] | None = None,
        *,
        initial_status: str = "selected",
        initial_truth: str = "Selected",
        initial_stage: str = "selected",
        note: str = "Selected for fresh assessment run",
    ) -> dict[str, dict[str, Any]]:
        """
        Initialize brand-new per-run methodology states for `run_id`.
        NEVER reads or inherits completions from any prior run_id!
        """
        if not run_id:
            raise ValueError("run_id is required for init_run_methodology_states")
        now = utc_now()
        bmap = blocked_map or {}
        states: dict[str, dict[str, Any]] = {}
        with self._conn() as c:
            for mid in selected_ids:
                if mid in bmap:
                    st, reason = bmap[mid]
                    t_st = "Unsupported" if "not_implemented" in st or "unavailable" in reason.lower() else "Blocked"
                    stg = "unsupported" if t_st == "Unsupported" else "blocked"
                else:
                    st = initial_status
                    t_st = initial_truth
                    stg = initial_stage
                    reason = note
                c.execute(
                    """
                    INSERT INTO methodology_run_state
                    (project_id, run_id, methodology_id, current_attempt, status, truth_state, execution_stage,
                     native_agent_id, native_agents_json, native_run_dir, evidence_ref,
                     coverage_records, verified_findings, note, started_at, updated_at, completed_at)
                    VALUES (?, ?, ?, 1, ?, ?, ?, '', '[]', '', '', 0, 0, ?, ?, ?, '')
                    ON CONFLICT(run_id, methodology_id) DO UPDATE SET
                        status=excluded.status,
                        truth_state=excluded.truth_state,
                        execution_stage=excluded.execution_stage,
                        note=excluded.note,
                        updated_at=excluded.updated_at,
                        completed_at=''
                    """,
                    (project_id, run_id, mid, st, t_st, stg, reason[:240], now, now),
                )
                existing_att = c.execute(
                    "SELECT attempt_id FROM methodology_execution_attempts WHERE run_id=? AND methodology_id=? AND attempt_no=1",
                    (run_id, mid),
                ).fetchone()
                if not existing_att:
                    c.execute(
                        """
                        INSERT INTO methodology_execution_attempts
                        (attempt_id, project_id, run_id, methodology_id, attempt_no, trigger_kind,
                         status, truth_state, execution_stage, native_agent_id, native_run_dir,
                         evidence_ref, coverage_records, verified_findings, note, started_at, ended_at)
                        VALUES (?, ?, ?, ?, 1, 'initial', ?, ?, ?, '', '', '', 0, 0, ?, ?, '')
                        """,
                        (new_id("ATT"), project_id, run_id, mid, st, t_st, stg, reason[:240], now),
                    )
                states[mid] = {
                    "project_id": project_id,
                    "run_id": run_id,
                    "methodology_id": mid,
                    "current_attempt": 1,
                    "status": st,
                    "truth_state": t_st,
                    "execution_stage": stg,
                    "native_agent_id": "",
                    "native_agents": [],
                    "native_run_dir": "",
                    "evidence_ref": "",
                    "coverage_records": 0,
                    "verified_findings": 0,
                    "note": reason[:240],
                    "started_at": now,
                    "updated_at": now,
                    "completed_at": "",
                }
            for mid in excluded_ids:
                c.execute(
                    """
                    INSERT INTO methodology_run_state
                    (project_id, run_id, methodology_id, current_attempt, status, truth_state, execution_stage,
                     native_agent_id, native_agents_json, native_run_dir, evidence_ref,
                     coverage_records, verified_findings, note, started_at, updated_at, completed_at)
                    VALUES (?, ?, ?, 1, 'excluded', 'Excluded', 'excluded', '', '[]', '', '', 0, 0, 'Not selected by operator', ?, ?, '')
                    ON CONFLICT(run_id, methodology_id) DO UPDATE SET
                        status='excluded', truth_state='Excluded', execution_stage='excluded', updated_at=excluded.updated_at
                    """,
                    (project_id, run_id, mid, now, now),
                )
                states[mid] = {
                    "project_id": project_id,
                    "run_id": run_id,
                    "methodology_id": mid,
                    "current_attempt": 1,
                    "status": "excluded",
                    "truth_state": "Excluded",
                    "execution_stage": "excluded",
                    "native_agent_id": "",
                    "native_agents": [],
                    "native_run_dir": "",
                    "evidence_ref": "",
                    "coverage_records": 0,
                    "verified_findings": 0,
                    "note": "Not selected by operator",
                    "started_at": now,
                    "updated_at": now,
                    "completed_at": "",
                }
        return states

    def upsert_run_methodology_state(
        self,
        *,
        project_id: str,
        run_id: str,
        methodology_id: str,
        status: str,
        truth_state: str,
        execution_stage: str = "",
        native_agent_id: str = "",
        native_agents: list[str] | None = None,
        native_run_dir: str = "",
        evidence_ref: str = "",
        coverage_records: int = 0,
        verified_findings: int = 0,
        note: str = "",
        completed_at: str = "",
        target: str = "",
    ) -> dict[str, Any]:
        """Update strict per-run methodology state & active attempt record for `(run_id, methodology_id)`."""
        if not run_id:
            raise ValueError("run_id is required for upsert_run_methodology_state")
        now = utc_now()
        stg = execution_stage or truth_state.lower().replace(" ", "_")
        ag_list = list(native_agents or ([] if not native_agent_id else [native_agent_id]))
        prim_ag = native_agent_id or (ag_list[0] if ag_list else "")
        is_terminal = status in ("completed", "failed", "blocked_unavailable", "blocked_approval", "blocked_config", "skipped") or truth_state in (
            "Passive analysis completed", "Active assessment completed", "Verification completed", "Failed", "Blocked", "Unsupported",
        )
        comp_ts = completed_at or (now if is_terminal else "")

        with self._conn() as c:
            prev = c.execute(
                "SELECT current_attempt, started_at, completed_at FROM methodology_run_state WHERE run_id=? AND methodology_id=?",
                (run_id, methodology_id),
            ).fetchone()
            att_no = int(prev["current_attempt"]) if prev else 1
            started_ts = (prev["started_at"] if prev and prev["started_at"] else now)
            final_comp = comp_ts or (prev["completed_at"] if prev and is_terminal else "")

            c.execute(
                """
                INSERT INTO methodology_run_state
                (project_id, run_id, methodology_id, current_attempt, status, truth_state, execution_stage,
                 native_agent_id, native_agents_json, native_run_dir, evidence_ref,
                 coverage_records, verified_findings, note, started_at, updated_at, completed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, methodology_id) DO UPDATE SET
                    status=excluded.status,
                    truth_state=excluded.truth_state,
                    execution_stage=excluded.execution_stage,
                    native_agent_id=CASE WHEN excluded.native_agent_id != '' THEN excluded.native_agent_id ELSE methodology_run_state.native_agent_id END,
                    native_agents_json=excluded.native_agents_json,
                    native_run_dir=CASE WHEN excluded.native_run_dir != '' THEN excluded.native_run_dir ELSE methodology_run_state.native_run_dir END,
                    evidence_ref=CASE WHEN excluded.evidence_ref != '' THEN excluded.evidence_ref ELSE methodology_run_state.evidence_ref END,
                    coverage_records=excluded.coverage_records,
                    verified_findings=excluded.verified_findings,
                    note=excluded.note,
                    updated_at=excluded.updated_at,
                    completed_at=excluded.completed_at
                """,
                (
                    project_id, run_id, methodology_id, att_no, status, truth_state, stg,
                    prim_ag[:120], json.dumps(ag_list[:6]), str(native_run_dir)[:260], str(evidence_ref)[:240],
                    int(coverage_records), int(verified_findings), str(note)[:240], started_ts, now, final_comp,
                ),
            )
            att_row = c.execute(
                "SELECT attempt_id FROM methodology_execution_attempts WHERE run_id=? AND methodology_id=? AND attempt_no=?",
                (run_id, methodology_id, att_no),
            ).fetchone()
            if att_row:
                c.execute(
                    """
                    UPDATE methodology_execution_attempts
                    SET status=?, truth_state=?, execution_stage=?,
                        native_agent_id=CASE WHEN ? != '' THEN ? ELSE native_agent_id END,
                        native_run_dir=CASE WHEN ? != '' THEN ? ELSE native_run_dir END,
                        evidence_ref=CASE WHEN ? != '' THEN ? ELSE evidence_ref END,
                        coverage_records=?, verified_findings=?, note=?,
                        ended_at=CASE WHEN ? != '' THEN ? ELSE ended_at END
                    WHERE attempt_id=?
                    """,
                    (
                        status, truth_state, stg,
                        prim_ag[:120], prim_ag[:120],
                        str(native_run_dir)[:260], str(native_run_dir)[:260],
                        str(evidence_ref)[:240], str(evidence_ref)[:240],
                        int(coverage_records), int(verified_findings), str(note)[:240],
                        final_comp, final_comp, att_row["attempt_id"],
                    ),
                )
            else:
                c.execute(
                    """
                    INSERT INTO methodology_execution_attempts
                    (attempt_id, project_id, run_id, methodology_id, attempt_no, trigger_kind,
                     status, truth_state, execution_stage, native_agent_id, native_run_dir,
                     evidence_ref, coverage_records, verified_findings, note, started_at, ended_at)
                    VALUES (?, ?, ?, ?, ?, 'initial', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        new_id("ATT"), project_id, run_id, methodology_id, att_no,
                        status, truth_state, stg, prim_ag[:120], str(native_run_dir)[:260],
                        str(evidence_ref)[:240], int(coverage_records), int(verified_findings),
                        str(note)[:240], started_ts, final_comp,
                    ),
                )
        # Keep legacy methodology_runs table synchronized for backwards compatibility
        self.record_methodology_run(
            project_id=project_id,
            run_id=run_id,
            target=target,
            methodology_id=methodology_id,
            status=status,
            started_at=started_ts,
            completed_at=final_comp,
            evidence_ref=evidence_ref,
            provenance=f"native_strix:attempt_{att_no}",
            note=note,
        )
        return {
            "project_id": project_id,
            "run_id": run_id,
            "methodology_id": methodology_id,
            "current_attempt": att_no,
            "status": status,
            "truth_state": truth_state,
            "execution_stage": stg,
            "native_agent_id": prim_ag,
            "native_agents": ag_list,
            "native_run_dir": str(native_run_dir),
            "evidence_ref": str(evidence_ref),
            "coverage_records": int(coverage_records),
            "verified_findings": int(verified_findings),
            "note": str(note)[:240],
            "started_at": started_ts,
            "updated_at": now,
            "completed_at": final_comp,
        }

    def start_methodology_rerun_attempt(
        self,
        project_id: str,
        run_id: str,
        methodology_id: str,
        *,
        reason: str = "Selective operator rerun",
        target: str = "",
    ) -> dict[str, Any]:
        """
        Create a NEW execution attempt (`attempt_no + 1`) for a methodology inside `run_id`,
        preserving ALL prior attempt history in `methodology_execution_attempts`, and reset
        current status to Selected until new current-attempt evidence arrives.
        """
        if not run_id:
            raise ValueError("run_id is required for start_methodology_rerun_attempt")
        now = utc_now()
        with self._conn() as c:
            row = c.execute(
                "SELECT current_attempt FROM methodology_run_state WHERE run_id=? AND methodology_id=?",
                (run_id, methodology_id),
            ).fetchone()
            max_row = c.execute(
                "SELECT COALESCE(MAX(attempt_no), 0) AS mx FROM methodology_execution_attempts WHERE run_id=? AND methodology_id=?",
                (run_id, methodology_id),
            ).fetchone()
            prev_att = max(int(row["current_attempt"]) if row else 0, int(max_row["mx"]) if max_row else 0)
            new_att = prev_att + 1

            # Close previous attempt cleanly if it lacked ended_at (never deleting or overwriting prior evidence!)
            if prev_att > 0:
                c.execute(
                    """
                    UPDATE methodology_execution_attempts
                    SET ended_at=CASE WHEN ended_at='' THEN ? ELSE ended_at END
                    WHERE run_id=? AND methodology_id=? AND attempt_no=?
                    """,
                    (now, run_id, methodology_id, prev_att),
                )

            att_id = new_id("ATT")
            c.execute(
                """
                INSERT INTO methodology_execution_attempts
                (attempt_id, project_id, run_id, methodology_id, attempt_no, trigger_kind,
                 status, truth_state, execution_stage, native_agent_id, native_run_dir,
                 evidence_ref, coverage_records, verified_findings, note, started_at, ended_at)
                VALUES (?, ?, ?, ?, ?, 'rerun', 'selected', 'Selected', 'selected', '', '', '', 0, 0, ?, ?, '')
                """,
                (att_id, project_id, run_id, methodology_id, new_att, reason[:240], now),
            )
            c.execute(
                """
                INSERT INTO methodology_run_state
                (project_id, run_id, methodology_id, current_attempt, status, truth_state, execution_stage,
                 native_agent_id, native_agents_json, native_run_dir, evidence_ref,
                 coverage_records, verified_findings, note, started_at, updated_at, completed_at)
                VALUES (?, ?, ?, ?, 'selected', 'Selected', 'selected', '', '[]', '', '', 0, 0, ?, ?, ?, '')
                ON CONFLICT(run_id, methodology_id) DO UPDATE SET
                    current_attempt=excluded.current_attempt,
                    status='selected',
                    truth_state='Selected',
                    execution_stage='selected',
                    native_agent_id='',
                    native_agents_json='[]',
                    native_run_dir='',
                    evidence_ref='',
                    coverage_records=0,
                    verified_findings=0,
                    note=excluded.note,
                    started_at=excluded.started_at,
                    updated_at=excluded.updated_at,
                    completed_at=''
                """,
                (project_id, run_id, methodology_id, new_att, f"Rerun attempt #{new_att}: {reason}"[:240], now, now),
            )
        self.record_methodology_run(
            project_id=project_id,
            run_id=run_id,
            target=target,
            methodology_id=methodology_id,
            status="selected",
            started_at=now,
            completed_at="",
            provenance=f"rerun:attempt_{new_att}",
            note=f"Rerun attempt #{new_att}: {reason}",
        )
        return {
            "attempt_id": att_id,
            "run_id": run_id,
            "methodology_id": methodology_id,
            "attempt_no": new_att,
            "status": "selected",
            "truth_state": "Selected",
            "started_at": now,
        }

    def get_run_methodology_states(self, run_id: str) -> dict[str, dict[str, Any]]:
        """Return methodology states strictly scoped to `run_id`. NEVER falls back to another run."""
        if not run_id:
            return {}
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM methodology_run_state WHERE run_id=? ORDER BY methodology_id ASC",
                (run_id,),
            ).fetchall()
            out: dict[str, dict[str, Any]] = {}
            for r in rows:
                d = dict(r)
                try:
                    d["native_agents"] = json.loads(d.get("native_agents_json") or "[]")
                except Exception:
                    d["native_agents"] = []
                out[d["methodology_id"]] = d
            return out

    def get_methodology_attempts(self, run_id: str = "", methodology_id: str = "") -> list[dict[str, Any]]:
        """Return full append-only execution attempt history."""
        with self._conn() as c:
            if run_id and methodology_id:
                rows = c.execute(
                    "SELECT * FROM methodology_execution_attempts WHERE run_id=? AND methodology_id=? ORDER BY attempt_no ASC",
                    (run_id, methodology_id),
                ).fetchall()
            elif run_id:
                rows = c.execute(
                    "SELECT * FROM methodology_execution_attempts WHERE run_id=? ORDER BY methodology_id ASC, attempt_no ASC",
                    (run_id,),
                ).fetchall()
            elif methodology_id:
                rows = c.execute(
                    "SELECT * FROM methodology_execution_attempts WHERE methodology_id=? ORDER BY started_at ASC, attempt_no ASC",
                    (methodology_id,),
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM methodology_execution_attempts ORDER BY started_at ASC, attempt_no ASC"
                ).fetchall()
            return [dict(r) for r in rows]

    # ---------- Per-Run & Historical Findings Ledger ----------

    def get_run_lifecycle_context(self, run_id: str = "") -> dict[str, Any]:
        """Return authoritative run liveness / closure classification for `run_id` (or latest run)."""
        from nexus.execution_state import resolve_authoritative_run_lifecycle

        eff_rid = str(run_id or self.get_active_run_id() or "").strip()
        emergency_stop = bool((self.project_dir / "EMERGENCY_STOP").is_file())
        with self._conn() as c:
            if eff_rid:
                row = c.execute(
                    "SELECT * FROM assessment_runs WHERE run_id=? ORDER BY rowid DESC LIMIT 1",
                    (eff_rid,),
                ).fetchone()
            else:
                row = c.execute(
                    "SELECT * FROM assessment_runs ORDER BY rowid DESC LIMIT 1"
                ).fetchone()
        if row is None:
            # Unregistered/synthetic unit-test run without assessment_runs row defaults to live in-progress
            return {
                "has_run_row": False,
                "run_id": eff_rid,
                "status": "blocked" if emergency_stop else "running",
                "is_live": not emergency_stop,
                "is_closed": emergency_stop,
                "terminal_kind": "blocked" if emergency_stop else "active",
                "ended_at": "",
                "interrupted": False,
                "emergency_stop": emergency_stop,
            }
        rd = dict(row)
        resolved_rid = str(rd.get("run_id") or eff_rid)
        st = str(rd.get("status") or "").strip().lower()
        ended_at = str(rd.get("ended_at") or "").strip()
        started_at = str(rd.get("started_at") or "").strip()
        interrupted_flag = bool(rd.get("interrupted"))
        nrd_s = str(rd.get("native_run_dir") or "").strip()
        sj_raw = rd.get("summary_json") or ""
        if not nrd_s and isinstance(sj_raw, str) and sj_raw.strip():
            try:
                _sj_p = json.loads(sj_raw)
                if isinstance(_sj_p, dict):
                    nrd_s = str(_sj_p.get("native_run_dir") or "").strip()
            except Exception:
                pass

        # Interactive TUI session resume detection
        tui_rerun_live = False
        if not emergency_stop and nrd_s:
            try:
                nrd_p = Path(nrd_s)
                aj_p = nrd_p / ".state" / "agents.json"
                adb_p = nrd_p / ".state" / "agents.db"
                if aj_p.is_file() and adb_p.is_file() and (time.time() - adb_p.stat().st_mtime) <= 180.0:
                    aj_obj = json.loads(aj_p.read_text(encoding="utf-8", errors="ignore"))
                    aj_stats = aj_obj.get("statuses") if isinstance(aj_obj, dict) else {}
                    if isinstance(aj_stats, dict) and any(
                        str(v or "").strip().lower() in ("running", "executing") for v in aj_stats.values()
                    ):
                        tui_rerun_live = True
            except Exception:
                pass

        # For real enterprise_projects (not temp-dir unit tests), check cached /proc ownership if DB claims running
        has_live_proc: bool | None = None
        if st in ("running", "executing", "active", "in_progress", "started") and not ended_at and not tui_rerun_live:
            try:
                default_ent = ((__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "ctf_projects")).resolve()
                is_prod_store = self.project_dir.resolve().parent == default_ent
            except Exception:
                is_prod_store = False
            if is_prod_store and Path("/proc").is_dir():
                try:
                    from nexus.resource_hygiene import discover_active_running_project_and_run_ids_cached

                    act_prjs, act_runs = discover_active_running_project_and_run_ids_cached()
                    lock_held = False
                    try:
                        import fcntl as _fcntl
                        for lf in self.project_dir.glob("*.lock"):
                            try:
                                with open(lf, "r+", encoding="utf-8", errors="ignore") as _lfh:
                                    try:
                                        _fcntl.flock(_lfh.fileno(), _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                                        _fcntl.flock(_lfh.fileno(), _fcntl.LOCK_UN)
                                    except BlockingIOError:
                                        lock_held = True
                                        break
                            except OSError:
                                continue
                    except Exception:
                        lock_held = False
                    pid_name = self.project_dir.name
                    if lock_held or (pid_name in act_prjs) or (resolved_rid in act_runs):
                        has_live_proc = True
                    else:
                        # Allow a brief 15s grace window if the row was just created milliseconds ago
                        age_sec = 9999.0
                        if started_at:
                            try:
                                age_sec = time.time() - datetime.fromisoformat(started_at.replace("Z", "+00:00")).timestamp()
                            except Exception:
                                pass
                        has_live_proc = True if age_sec < 15.0 else False
                except Exception:
                    has_live_proc = None

        resolved = resolve_authoritative_run_lifecycle(
            run_id=resolved_rid,
            db_status=st,
            ended_at=ended_at,
            started_at=started_at,
            interrupted_flag=interrupted_flag,
            native_run_dir=nrd_s,
            summary_json=sj_raw,
            emergency_stop=emergency_stop,
            tui_rerun_live=tui_rerun_live,
            has_live_process=has_live_proc,
        )
        return {
            "has_run_row": True,
            "run_id": resolved_rid,
            "status": resolved["status"],
            "is_live": resolved["is_live"],
            "is_closed": resolved["is_closed"],
            "terminal_kind": resolved["terminal_kind"],
            "ended_at": resolved["ended_at"],
            "interrupted": resolved["interrupted"],
            "emergency_stop": resolved["emergency_stop"],
        }

    def record_run_findings(
        self,
        project_id: str,
        run_id: str,
        findings: list[dict[str, Any]],
        *,
        native_run_dir: str = "",
    ) -> int:
        """Archive findings strictly scoped to `run_id`, preserving reconciled closed-run & AG-12 verification states."""
        if not run_id or not findings:
            return 0
        now = utc_now()
        cnt = 0
        run_ctx = self.get_run_lifecycle_context(run_id)
        is_closed = bool(run_ctx.get("is_closed"))
        term_kind = str(run_ctx.get("terminal_kind") or "completed")
        closed_default_cls = (
            "Blocked" if term_kind == "blocked"
            else ("Interrupted" if term_kind == "interrupted" else "Not_Verified")
        )
        preserved_terminal_cls = {
            "NOT_VERIFIED", "INTERRUPTED", "BLOCKED", "FALSE POSITIVE", "FALSE_POSITIVE",
            "REJECTED", "INCONCLUSIVE", "INDEPENDENTLY_ACCEPTED",
        }
        def _parse_authentic_finding_ts(raw_val: Any) -> str:
            s = str(raw_val or "").strip()
            if not s:
                return ""
            if s.endswith((" UTC", " GMT")):
                s = s[:-4].strip() + "+00:00"
            if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", s):
                s = s.replace(" ", "T", 1)
                if "+" not in s[10:] and not s.endswith("Z"):
                    s = f"{s}+00:00"
            elif s.endswith("Z"):
                s = f"{s[:-1]}+00:00"
            if len(s) >= 19 and s[4:5] == "-" and s[7:8] == "-":
                return s
            return ""

        with self._conn() as c:
            existing_rows: dict[str, tuple[str, dict[str, Any], str]] = {}
            for er in c.execute(
                "SELECT finding_id, classification, raw_json, recorded_at FROM run_findings WHERE run_id=?",
                (run_id,),
            ).fetchall():
                try:
                    er_raw = json.loads(er["raw_json"] or "{}") if er["raw_json"] else {}
                except Exception:
                    er_raw = {}
                existing_rows[str(er["finding_id"])] = (
                    str(er["classification"] or ""),
                    er_raw if isinstance(er_raw, dict) else {},
                    str(er["recorded_at"] or ""),
                )

            v_recs_by_tid: dict[str, list[dict[str, Any]]] = {}
            for vr in c.execute(
                "SELECT * FROM verification_records WHERE run_id=? AND target_type='finding' ORDER BY rowid ASC",
                (run_id,),
            ).fetchall():
                vd = dict(vr)
                tid_v = str(vd.get("target_id") or "")
                if tid_v:
                    v_recs_by_tid.setdefault(tid_v, []).append(vd)

            try:
                from nexus.finding_accuracy import select_authoritative_verification_record as _sel_vr_rec
            except Exception:
                _sel_vr_rec = None  # type: ignore[assignment]

            for idx, f in enumerate(findings):
                if not isinstance(f, dict):
                    continue
                f_copy = dict(f)
                fid = str(f_copy.get("id") or f_copy.get("finding_id") or f"{run_id}-F{idx+1:03d}")
                sev = str(f_copy.get("severity") or "info").upper()
                title = str(f_copy.get("title") or "Untitled Finding")[:240]
                ep = str(f_copy.get("endpoint") or f_copy.get("affected_asset") or "/")[:240]
                raw_cls = str(f_copy.get("classification") or f_copy.get("lifecycle_state") or "").strip()
                prev_cls, prev_raw, prev_recorded_at = existing_rows.get(fid, ("", {}, ""))

                # Preserve reconciled audit metadata from previous raw_json when raw incremental sync omits it
                for keep_k in (
                    "verification_state", "independent_verified", "verification_seal_sha256",
                    "verified_by", "lifecycle_audit",
                ):
                    if keep_k in prev_raw and keep_k not in f_copy:
                        f_copy[keep_k] = prev_raw[keep_k]

                verdict_state = ""
                vr_list = v_recs_by_tid.get(fid) or []
                if vr_list:
                    if _sel_vr_rec is not None:
                        _auth_vr, _auth_chk = _sel_vr_rec(
                            vr_list,
                            finding={**f_copy, "finding_id": fid, "project_id": project_id, "run_id": run_id},
                        )
                        if _auth_vr is not None and _auth_chk.get("valid"):
                            if _auth_chk.get("conflicting_verdicts"):
                                verdict_state = "Inconclusive"
                            else:
                                _vd = str(_auth_vr.get("verdict") or "").upper()
                                if _vd == "ACCEPTED" and bool(_auth_vr.get("independent_verified")):
                                    verdict_state = "Confirmed"
                                elif _vd == "REJECTED":
                                    verdict_state = "False Positive"
                                elif _vd == "INCONCLUSIVE":
                                    verdict_state = "Inconclusive"
                    else:
                        for vr in vr_list:
                            _vd = str(vr.get("verdict") or "").upper()
                            if _vd == "ACCEPTED" and bool(vr.get("independent_verified")):
                                verdict_state = "Confirmed"
                            elif _vd == "REJECTED" and not verdict_state:
                                verdict_state = "False Positive"
                            elif _vd == "INCONCLUSIVE" and not verdict_state:
                                verdict_state = "Inconclusive"

                if verdict_state:
                    cls = verdict_state
                elif not raw_cls or raw_cls.upper() in ("AWAITING_VERIFICATION", "CANDIDATE", "UNVERIFIED"):
                    if prev_cls and prev_cls.upper().replace(" ", "_") in preserved_terminal_cls:
                        cls = prev_cls
                    else:
                        cls = closed_default_cls if is_closed else "AWAITING_VERIFICATION"
                elif raw_cls.upper() in ("CONFIRMED", "VERIFIED", "ACCEPTED", "INDEPENDENTLY_ACCEPTED"):
                    # Never store 'Confirmed'/'Verified' in run_findings without an independent AG-12 ACCEPTED record
                    cls = closed_default_cls if is_closed else "AWAITING_VERIFICATION"
                elif is_closed and raw_cls.upper() == "LIKELY":
                    cls = closed_default_cls
                else:
                    cls = raw_cls

                if is_closed and str(f_copy.get("verification_state") or "").upper() in ("", "AWAITING_VERIFICATION") and verdict_state not in ("Confirmed", "False Positive"):
                    f_copy["verification_state"] = cls.upper().replace(" ", "_")

                auth_src_ts = ""
                for _ts_k in ("discovered_at", "created_at", "timestamp", "recorded_at"):
                    auth_src_ts = _parse_authentic_finding_ts(f_copy.get(_ts_k) or prev_raw.get(_ts_k))
                    if auth_src_ts:
                        break
                eff_recorded_at = auth_src_ts or _parse_authentic_finding_ts(prev_recorded_at) or prev_recorded_at or now

                vmeth = str(f_copy.get("validation_method") or f_copy.get("tool_used") or "native_strix")[:120]
                evref = str(f_copy.get("evidence_ref") or f_copy.get("evidence") or "")[:240]
                vrt_obj = f_copy.get("bugcrowd_vrt") if isinstance(f_copy.get("bugcrowd_vrt"), dict) else {}
                vrt_id = str(vrt_obj.get("vrt_id") or vrt_obj.get("id") or f_copy.get("vrt_id") or "")[:120]
                c.execute(
                    """
                    INSERT INTO run_findings
                    (project_id, run_id, finding_id, severity, title, endpoint, classification,
                     validation_method, evidence_ref, vrt_id, native_run_dir, raw_json, recorded_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(run_id, finding_id) DO UPDATE SET
                        severity=excluded.severity,
                        title=excluded.title,
                        endpoint=excluded.endpoint,
                        classification=excluded.classification,
                        validation_method=excluded.validation_method,
                        evidence_ref=excluded.evidence_ref,
                        vrt_id=excluded.vrt_id,
                        native_run_dir=excluded.native_run_dir,
                        raw_json=excluded.raw_json,
                        recorded_at=COALESCE(NULLIF(excluded.recorded_at, ''), run_findings.recorded_at)
                    """,
                    (
                        project_id, run_id, fid, sev, title, ep, cls, vmeth, evref, vrt_id,
                        str(native_run_dir)[:260], json.dumps(f_copy, default=str), eff_recorded_at,
                    ),
                )
                cnt += 1
        self.checkpoint_wal_if_large()
        return cnt

    def checkpoint_wal_if_large(self, max_wal_bytes: int = 16 * 1024 * 1024) -> None:
        """Keep SQLite WAL bounded via non-blocking PASSIVE checkpoint when -wal exceeds threshold."""
        if self.read_only:
            return
        wal_p = Path(f"{self.db_path}-wal")
        try:
            if wal_p.is_file() and wal_p.stat().st_size >= max_wal_bytes:
                with self._conn(statement_timeout_sec=5.0) as c:
                    c.execute("PRAGMA wal_checkpoint(PASSIVE)")
        except Exception:
            pass

    def get_run_findings(self, run_id: str) -> list[dict[str, Any]]:
        if not run_id:
            return []
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM run_findings WHERE run_id=? ORDER BY id ASC",
                (run_id,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["raw"] = json.loads(d.get("raw_json") or "{}")
                except Exception:
                    d["raw"] = {}
                out.append(d)
            return out

    def get_historical_findings(self, exclude_run_id: str = "") -> list[dict[str, Any]]:
        """
        Return findings from prior assessment runs (excluding `exclude_run_id`).
        Historical findings are strictly read-only intelligence and NEVER satisfy current-run completion.
        """
        with self._conn() as c:
            if exclude_run_id:
                rows = c.execute(
                    """
                    SELECT rf.*, COALESCE(ar.started_at, rf.recorded_at) AS run_started_at,
                           COALESCE(ar.mode, '') AS run_mode, COALESCE(ar.status, '') AS run_status
                    FROM run_findings rf
                    LEFT JOIN assessment_runs ar ON ar.run_id = rf.run_id
                    WHERE rf.run_id != ?
                    ORDER BY rf.recorded_at DESC, rf.id DESC
                    """,
                    (exclude_run_id,),
                ).fetchall()
            else:
                rows = c.execute(
                    """
                    SELECT rf.*, COALESCE(ar.started_at, rf.recorded_at) AS run_started_at,
                           COALESCE(ar.mode, '') AS run_mode, COALESCE(ar.status, '') AS run_status
                    FROM run_findings rf
                    LEFT JOIN assessment_runs ar ON ar.run_id = rf.run_id
                    ORDER BY rf.recorded_at DESC, rf.id DESC
                    """
                ).fetchall()
            out: list[dict[str, Any]] = []
            seen_keys: set[tuple[str, str]] = set()
            for r in rows:
                d = dict(r)
                try:
                    d["raw"] = json.loads(d.get("raw_json") or "{}")
                except Exception:
                    d["raw"] = {}
                out.append(d)
                seen_keys.add((str(d.get("run_id") or ""), str(d.get("finding_id") or "")))

            # Also surface legacy pre-migration findings from finding_lifecycle (tagged LEGACY)
            lc_rows = c.execute("SELECT * FROM finding_lifecycle ORDER BY updated_at DESC").fetchall()
            for lr in lc_rows:
                lrid = str(lr["run_id"] or "LEGACY")
                lfid = str(lr["finding_id"] or "")
                if exclude_run_id and lrid == exclude_run_id:
                    continue
                if (lrid, lfid) in seen_keys:
                    continue
                out.append({
                    "project_id": lr["project_id"],
                    "run_id": lrid,
                    "finding_id": lfid,
                    "severity": "INFO",
                    "title": lr["testing_methodology"] or lfid,
                    "endpoint": lr["endpoint"],
                    "classification": lr["lifecycle_state"],
                    "validation_method": lr["testing_methodology"],
                    "evidence_ref": (lr["sanitized_evidence"] or "")[:160],
                    "vrt_id": "",
                    "native_run_dir": "",
                    "recorded_at": lr["updated_at"],
                    "run_started_at": lr["updated_at"],
                    "run_mode": "legacy",
                    "run_status": "historical",
                    "raw": dict(lr),
                })
            return out

    def record_methodology_run(
        self,
        *,
        project_id: str,
        run_id: str,
        target: str,
        methodology_id: str,
        status: str,
        started_at: str = "",
        completed_at: str = "",
        tool_version: str = "",
        evidence_ref: str = "",
        provenance: str = "",
        note: str = "",
    ) -> None:
        now = utc_now()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO methodology_runs
                (project_id, run_id, target, methodology_id, started_at, completed_at, tool_version, status, evidence_ref, provenance, note)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, methodology_id) DO UPDATE SET
                    completed_at=CASE WHEN excluded.completed_at != '' THEN excluded.completed_at ELSE methodology_runs.completed_at END,
                    tool_version=CASE WHEN excluded.tool_version != '' THEN excluded.tool_version ELSE methodology_runs.tool_version END,
                    status=excluded.status,
                    evidence_ref=CASE WHEN excluded.evidence_ref != '' THEN excluded.evidence_ref ELSE methodology_runs.evidence_ref END,
                    provenance=CASE WHEN excluded.provenance != '' THEN excluded.provenance ELSE methodology_runs.provenance END,
                    note=excluded.note
                """,
                (
                    project_id, run_id or "LEGACY", target, methodology_id,
                    started_at or now, completed_at, tool_version[:120],
                    status, evidence_ref[:160], provenance[:120], note[:240],
                ),
            )

    def get_methodology_runs(self, run_id: str = "") -> list[dict[str, Any]]:
        with self._conn() as c:
            if run_id:
                rows = c.execute("SELECT * FROM methodology_runs WHERE run_id=? ORDER BY id ASC", (run_id,)).fetchall()
            else:
                rows = c.execute("SELECT * FROM methodology_runs ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    # ---------- Phase Execution Checkpoints ----------

    def start_phase(self, project_id: str, target_id: str, phase_id: str, phase_name: str, *, run_id: str = "") -> str:
        exec_id = new_id(f"EX-{phase_id}")
        log_path = str(self.project_dir / "logs" / f"{exec_id}.log")
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO phase_executions
                (execution_id, project_id, target_id, phase_id, phase_name, status, started_at, tool_log_path, run_id)
                VALUES (?, ?, ?, ?, ?, 'running', ?, ?, ?)
                """,
                (exec_id, project_id, target_id, phase_id, phase_name, utc_now(), log_path, run_id),
            )
        return exec_id

    def finish_phase(self, execution_id: str, status: str, summary: dict[str, Any], error_text: str = "") -> None:
        with self._conn() as c:
            c.execute(
                """
                UPDATE phase_executions
                SET status=?, ended_at=?, summary_json=?, error_text=?
                WHERE execution_id=?
                """,
                (status, utc_now(), json.dumps(summary, indent=2), error_text, execution_id),
            )

    def get_phase_executions(self, run_id: str = "") -> list[dict[str, Any]]:
        with self._conn() as c:
            if run_id:
                rows = c.execute("SELECT * FROM phase_executions WHERE run_id=? ORDER BY started_at ASC", (run_id,)).fetchall()
            else:
                rows = c.execute("SELECT * FROM phase_executions ORDER BY started_at ASC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["summary"] = json.loads(d["summary_json"]) if d.get("summary_json") else {}
                except Exception:
                    d["summary"] = {}
                out.append(d)
            return out

    def completed_phase_ids(self, run_id: str = "") -> set[str]:
        with self._conn() as c:
            if run_id:
                rows = c.execute(
                    "SELECT DISTINCT phase_id FROM phase_executions WHERE status='completed' AND run_id=?",
                    (run_id,),
                ).fetchall()
            else:
                rows = c.execute("SELECT DISTINCT phase_id FROM phase_executions WHERE status='completed'").fetchall()
            return {r["phase_id"] for r in rows}

    # ---------- Approvals ----------

    def record_approval(self, project_id: str, phase_id: str, action_scope: str, decision: str, approved_by: str, justification: str = "") -> str:
        aid = new_id("APR")
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO approvals (approval_id, project_id, phase_id, action_scope, decision, approved_by, justification, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (aid, project_id, phase_id, action_scope, decision.upper(), approved_by, justification, utc_now()),
            )
        return aid

    def is_phase_approved(self, phase_id: str) -> bool:
        with self._conn() as c:
            row = c.execute(
                "SELECT decision FROM approvals WHERE phase_id=? ORDER BY timestamp DESC LIMIT 1",
                (phase_id,),
            ).fetchone()
            return bool(row and row["decision"] == "APPROVED")

    def get_approvals(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM approvals ORDER BY timestamp ASC").fetchall()]

    # ---------- Tool Execution Audit Log ----------

    def record_tool_log(
        self,
        project_id: str,
        execution_id: str,
        phase_id: str,
        tool_name: str,
        command: str,
        exit_code: int,
        started_at: str,
        ended_at: str,
        output_path: str = "",
        summary: str = "",
        *,
        run_id: str = "",
    ) -> None:
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO tool_logs
                (project_id, execution_id, phase_id, tool_name, command, exit_code, started_at, ended_at, output_path, summary, run_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (project_id, execution_id, phase_id, tool_name, command, exit_code, started_at, ended_at, output_path, summary, run_id),
            )

    def get_tool_logs(self, run_id: str = "") -> list[dict[str, Any]]:
        with self._conn() as c:
            if run_id:
                return [dict(r) for r in c.execute("SELECT * FROM tool_logs WHERE run_id=? ORDER BY id ASC", (run_id,)).fetchall()]
            return [dict(r) for r in c.execute("SELECT * FROM tool_logs ORDER BY id ASC").fetchall()]

    # ---------- Evidence & Dependency Graph ----------

    def record_evidence(self, rec: dict[str, Any]) -> None:
        with self._conn() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO evidence_records
                (evidence_id, project_id, finding_id, phase_id, target, endpoint, http_method,
                 tool_used, validation_result, file_path, sha256, timestamp, metadata_json, run_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["evidence_id"], rec["project_id"], rec.get("finding_id", ""),
                    rec["phase_id"], rec["target"], rec.get("endpoint", ""),
                    rec.get("http_method", ""), rec.get("tool_used", ""),
                    rec.get("validation_result", ""), rec["file_path"],
                    rec.get("sha256", ""), rec["timestamp"],
                    json.dumps(rec.get("metadata", {})),
                    str(rec.get("run_id") or (rec.get("metadata") or {}).get("run_id") or ""),
                ),
            )

    def get_evidence(self, run_id: str = "") -> list[dict[str, Any]]:
        with self._conn() as c:
            out = []
            if run_id:
                rows = c.execute("SELECT * FROM evidence_records WHERE run_id=? ORDER BY timestamp ASC", (run_id,)).fetchall()
            else:
                rows = c.execute("SELECT * FROM evidence_records ORDER BY timestamp ASC").fetchall()
            for r in rows:
                d = dict(r)
                try:
                    d["metadata"] = json.loads(d["metadata_json"]) if d.get("metadata_json") else {}
                except Exception:
                    d["metadata"] = {}
                out.append(d)
            return out

    def get_evidence_for_refs(
        self,
        *,
        finding_id: str = "",
        ref_ids: set[str] | list[str] | tuple[str, ...] | None = None,
        run_id: str = "",
    ) -> list[dict[str, Any]]:
        """Indexed lightweight lookup of evidence hashes/paths for a single finding without deserializing unrelated rows."""
        fid_s = str(finding_id or "").strip()
        refs = [str(r).strip() for r in (ref_ids or ()) if str(r).strip()]
        if not fid_s and not refs:
            return []
        cols = "evidence_id, project_id, finding_id, file_path, sha256, run_id, timestamp"
        clauses: list[str] = []
        params: list[Any] = []
        if fid_s:
            clauses.append("finding_id=?")
            params.append(fid_s)
        for chunk_start in range(0, len(refs), 150):
            chunk = refs[chunk_start:chunk_start + 150]
            ph = ",".join("?" for _ in chunk)
            clauses.append(f"evidence_id IN ({ph})")
            params.extend(chunk)
            clauses.append(f"file_path IN ({ph})")
            params.extend(chunk)
        where_match = "(" + " OR ".join(clauses) + ")"
        if run_id:
            sql = f"SELECT {cols} FROM evidence_records WHERE run_id=? AND {where_match} ORDER BY timestamp ASC"
            q_params = [run_id, *params]
        else:
            sql = f"SELECT {cols} FROM evidence_records WHERE {where_match} ORDER BY timestamp ASC"
            q_params = params
        with self._conn() as c:
            return [dict(r) for r in c.execute(sql, tuple(q_params)).fetchall()]

    def add_dependency(self, project_id: str, source_finding_id: str, triggered_surface: str, recommended_phase: str, rationale: str, status: str = "queued") -> None:
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO finding_dependencies
                (project_id, source_finding_id, triggered_surface, recommended_phase, rationale, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (project_id, source_finding_id, triggered_surface, recommended_phase, rationale, status, utc_now()),
            )

    def get_dependencies(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM finding_dependencies ORDER BY id ASC").fetchall()]

    # ---------- Shared Testing History (Anti-Duplication Across Agents & Resume) ----------

    def record_test_check(
        self,
        project_id: str,
        agent_id: str,
        check_domain: str,
        target_endpoint: str,
        methodology: str,
        status: str = "completed",
        result_summary: str = "",
    ) -> str:
        dedup_key = f"{check_domain.strip().lower()}::{target_endpoint.strip().lower()}::{methodology.strip().lower()}"
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO testing_history
                (dedup_key, project_id, agent_id, check_domain, target_endpoint, methodology, status, result_summary, executed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(dedup_key) DO UPDATE SET
                    agent_id=excluded.agent_id,
                    status=excluded.status,
                    result_summary=excluded.result_summary,
                    executed_at=excluded.executed_at
                """,
                (dedup_key, project_id, agent_id, check_domain, target_endpoint, methodology, status, result_summary, utc_now()),
            )
        return dedup_key

    def has_completed_check(self, check_domain: str, target_endpoint: str, methodology: str) -> bool:
        dedup_key = f"{check_domain.strip().lower()}::{target_endpoint.strip().lower()}::{methodology.strip().lower()}"
        with self._conn() as c:
            row = c.execute("SELECT status FROM testing_history WHERE dedup_key=?", (dedup_key,)).fetchone()
            return bool(row and row["status"] == "completed")

    def get_testing_history(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM testing_history ORDER BY executed_at ASC").fetchall()]

    def get_completed_check_keys(self) -> set[str]:
        with self._conn() as c:
            rows = c.execute("SELECT dedup_key FROM testing_history WHERE status='completed'").fetchall()
            return {r["dedup_key"] for r in rows}

    # ---------- Evidence-Based Finding Lifecycle State Machine ----------

    def record_finding_lifecycle(self, project_id: str, finding: dict[str, Any], run_id: str = "") -> None:
        eff_run_id = str(run_id or finding.get("run_id") or "").strip()
        with self._conn() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO finding_lifecycle
                (finding_id, project_id, affected_asset, endpoint, testing_methodology,
                 reproduction_conditions, sanitized_evidence, technical_explanation,
                 security_impact, confidence, remediation, lifecycle_state, history_json, updated_at, run_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(finding.get("id", "")),
                    project_id,
                    str(finding.get("affected_asset") or finding.get("target") or ""),
                    str(finding.get("endpoint") or "/"),
                    str(finding.get("testing_methodology") or finding.get("tool_used") or "OWASP Controlled Validation"),
                    str(finding.get("reproduction_conditions") or finding.get("poc_description") or ""),
                    str(finding.get("sanitized_evidence") or finding.get("evidence") or ""),
                    str(finding.get("technical_explanation") or finding.get("description") or ""),
                    str(finding.get("security_impact") or ""),
                    str(finding.get("confidence") or "Medium"),
                    str(finding.get("remediation") or finding.get("remediation_steps") or ""),
                    str(finding.get("lifecycle_state") or "UNVERIFIED"),
                    json.dumps(finding.get("lifecycle_history") or []),
                    utc_now(),
                    eff_run_id,
                ),
            )

    def get_finding_lifecycles(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            out = []
            for r in c.execute("SELECT * FROM finding_lifecycle ORDER BY updated_at ASC").fetchall():
                d = dict(r)
                try:
                    d["lifecycle_history"] = json.loads(d["history_json"]) if d.get("history_json") else []
                except Exception:
                    d["lifecycle_history"] = []
                out.append(d)
            return out

    # ---------- Per-Subdomain Asset Inventory & Cross-Run Change Ledger ----------

    def upsert_subdomain_asset(
        self,
        project_id: str,
        asset: dict[str, Any],
        *,
        run_id: str = "",
    ) -> dict[str, Any]:
        """Deduplicate, merge, diff against previous run, and persist a subdomain asset dossier."""
        host = str(asset.get("hostname") or "").strip().lower().rstrip(".")
        if not host:
            return {}
        now = utc_now()
        eff_rid = run_id or str(asset.get("last_seen_run_id") or "")

        def _uniq(vals: list[Any]) -> list[Any]:
            seen: set[str] = set()
            res: list[Any] = []
            for v in vals:
                key = json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else str(v)
                if key and key not in seen:
                    seen.add(key)
                    res.append(v)
            return res

        with self._conn() as c:
            prev_row = c.execute(
                "SELECT * FROM subdomain_assets WHERE project_id=? AND hostname=?",
                (project_id, host),
            ).fetchone()
            prev = dict(prev_row) if prev_row else None

            def _prev_list(col: str) -> list[Any]:
                if not prev:
                    return []
                try:
                    v = json.loads(prev.get(col) or "[]")
                    return v if isinstance(v, list) else []
                except Exception:
                    return []

            def _prev_dict(col: str) -> dict[str, Any]:
                if not prev:
                    return {}
                try:
                    v = json.loads(prev.get(col) or "{}")
                    return v if isinstance(v, dict) else {}
                except Exception:
                    return {}

            def _normalize_sources(raw_items: list[Any]) -> list[str]:
                out_s: list[str] = []
                seen_s: set[str] = set()
                for it in raw_items:
                    for part in str(it or "").split(","):
                        clean = part.strip()
                        if clean and len(clean) <= 80 and clean not in seen_s:
                            seen_s.add(clean)
                            out_s.append(clean)
                            if len(out_s) >= 32:
                                return out_s
                return out_s

            sources = _normalize_sources(_prev_list("sources_json") + list(asset.get("sources") or []))
            ev_refs = _uniq(_prev_list("evidence_refs_json") + list(asset.get("evidence_refs") or []))
            dns_prev = _prev_dict("dns_records_json")
            dns_new = dict(asset.get("dns_records") or {})
            dns_merged = {**dns_prev, **{k: v for k, v in dns_new.items() if v}}
            ips = _uniq(list(asset.get("resolved_ips") or []) or _prev_list("resolved_ips_json"))
            http_urls = _uniq(_prev_list("http_urls_json") + list(asset.get("http_urls") or []))
            techs = _uniq(_prev_list("technologies_json") + list(asset.get("technologies") or []))
            frameworks = _uniq(_prev_list("frameworks_json") + list(asset.get("frameworks") or []))
            services = _uniq(_prev_list("exposed_services_json") + list(asset.get("exposed_services") or []))
            endpoints = _uniq(_prev_list("endpoints_json") + list(asset.get("endpoints") or []))
            api_routes = _uniq(_prev_list("api_routes_json") + list(asset.get("api_routes") or []))
            js_files = _uniq(_prev_list("js_files_json") + list(asset.get("js_files") or []))
            params = _uniq(_prev_list("parameters_json") + list(asset.get("parameters") or []))
            misconfigs = _uniq(_prev_list("misconfigurations_json") + list(asset.get("misconfigurations") or []))
            sens = _uniq(_prev_list("sensitive_exposures_json") + list(asset.get("sensitive_exposures") or []))
            rec_meths = _uniq(list(asset.get("recommended_methodologies") or []) or _prev_list("recommended_methodologies_json"))
            exec_meths = _uniq(_prev_list("methodologies_executed_json") + list(asset.get("methodologies_executed") or []))

            root_dom = str(asset.get("root_domain") or (prev or {}).get("root_domain") or host)
            scope_st = str(asset.get("scope_status") or (prev or {}).get("scope_status") or "scope_uncertain")
            scope_rsn = str(asset.get("scope_reason") or (prev or {}).get("scope_reason") or "")
            matched_rule = str(asset.get("matched_rule") or (prev or {}).get("matched_rule") or "")
            live_st = str(asset.get("live_status") or (prev or {}).get("live_status") or "unknown")
            http_st = int(asset.get("http_status") or (prev or {}).get("http_status") or 0)
            web_srv = str(asset.get("web_server") or (prev or {}).get("web_server") or "")
            assess_st = str(asset.get("assessment_status") or (prev or {}).get("assessment_status") or "not_assessed")
            find_sum = dict(asset.get("findings_summary") or _prev_dict("findings_summary_json") or {
                "confirmed": 0, "likely": 0, "unverified": 0, "not_confirmed": 0, "inconclusive": 0, "false_positive": 0, "total": 0,
            })
            last_assessed = str(asset.get("last_assessed_at") or (prev or {}).get("last_assessed_at") or "")

            changes: list[str] = []
            if prev is None:
                change_status = "new"
                changes.append(f"Discovered for the first time in {eff_rid or 'run'}")
                first_seen_rid = eff_rid
                first_seen_at = now
            else:
                first_seen_rid = str(prev.get("first_seen_run_id") or eff_rid)
                first_seen_at = str(prev.get("first_seen_at") or now)
                if prev.get("live_status") != live_st and live_st != "unknown":
                    changes.append(f"live_status: {prev.get('live_status')} -> {live_st}")
                if prev.get("scope_status") != scope_st:
                    changes.append(f"scope_status: {prev.get('scope_status')} -> {scope_st}")
                if set(ips) != set(_prev_list("resolved_ips_json")) and ips:
                    changes.append(f"resolved_ips updated ({len(ips)})")
                new_techs = set(techs) - set(_prev_list("technologies_json"))
                if new_techs:
                    changes.append(f"new technologies: {', '.join(sorted(new_techs)[:5])}")
                new_eps = len(endpoints) - len(_prev_list("endpoints_json"))
                if new_eps > 0:
                    changes.append(f"+{new_eps} new endpoint(s)")
                new_apis = set(api_routes) - set(_prev_list("api_routes_json"))
                if new_apis:
                    changes.append(f"+{len(new_apis)} new api_routes")
                new_js = set(js_files) - set(_prev_list("js_files_json"))
                if new_js:
                    changes.append(f"+{len(new_js)} new js_files")
                change_status = "changed" if changes else "unchanged"

            c.execute(
                """
                INSERT INTO subdomain_assets (
                    project_id, hostname, root_domain, scope_status, scope_reason, matched_rule,
                    sources_json, evidence_refs_json, dns_records_json, resolved_ips_json,
                    live_status, http_urls_json, http_status, web_server, technologies_json,
                    frameworks_json, exposed_services_json, endpoints_json, api_routes_json,
                    js_files_json, parameters_json, misconfigurations_json, sensitive_exposures_json,
                    recommended_methodologies_json, methodologies_executed_json, assessment_status,
                    findings_summary_json, first_seen_run_id, last_seen_run_id, change_status,
                    changes_json, first_seen_at, last_seen_at, last_assessed_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(project_id, hostname) DO UPDATE SET
                    root_domain=excluded.root_domain,
                    scope_status=excluded.scope_status,
                    scope_reason=excluded.scope_reason,
                    matched_rule=excluded.matched_rule,
                    sources_json=excluded.sources_json,
                    evidence_refs_json=excluded.evidence_refs_json,
                    dns_records_json=excluded.dns_records_json,
                    resolved_ips_json=excluded.resolved_ips_json,
                    live_status=excluded.live_status,
                    http_urls_json=excluded.http_urls_json,
                    http_status=excluded.http_status,
                    web_server=excluded.web_server,
                    technologies_json=excluded.technologies_json,
                    frameworks_json=excluded.frameworks_json,
                    exposed_services_json=excluded.exposed_services_json,
                    endpoints_json=excluded.endpoints_json,
                    api_routes_json=excluded.api_routes_json,
                    js_files_json=excluded.js_files_json,
                    parameters_json=excluded.parameters_json,
                    misconfigurations_json=excluded.misconfigurations_json,
                    sensitive_exposures_json=excluded.sensitive_exposures_json,
                    recommended_methodologies_json=excluded.recommended_methodologies_json,
                    methodologies_executed_json=excluded.methodologies_executed_json,
                    assessment_status=excluded.assessment_status,
                    findings_summary_json=excluded.findings_summary_json,
                    last_seen_run_id=excluded.last_seen_run_id,
                    change_status=excluded.change_status,
                    changes_json=excluded.changes_json,
                    last_seen_at=excluded.last_seen_at,
                    last_assessed_at=excluded.last_assessed_at
                """,
                (
                    project_id, host, root_dom, scope_st, scope_rsn, matched_rule,
                    json.dumps(sources), json.dumps(ev_refs), json.dumps(dns_merged), json.dumps(ips),
                    live_st, json.dumps(http_urls), http_st, web_srv, json.dumps(techs),
                    json.dumps(frameworks), json.dumps(services), json.dumps(endpoints), json.dumps(api_routes),
                    json.dumps(js_files), json.dumps(params), json.dumps(misconfigs), json.dumps(sens),
                    json.dumps(rec_meths), json.dumps(exec_meths), assess_st,
                    json.dumps(find_sum), first_seen_rid, eff_rid, change_status,
                    json.dumps(changes), first_seen_at, now, last_assessed,
                ),
            )
        return {
            "project_id": project_id,
            "hostname": host,
            "root_domain": root_dom,
            "scope_status": scope_st,
            "scope_reason": scope_rsn,
            "matched_rule": matched_rule,
            "sources": sources,
            "evidence_refs": ev_refs,
            "dns_records": dns_merged,
            "resolved_ips": ips,
            "ip_addresses": ips,
            "live_status": live_st,
            "http_urls": http_urls,
            "http_status": http_st,
            "web_server": web_srv,
            "technologies": techs,
            "frameworks": frameworks,
            "exposed_services": services,
            "endpoints": endpoints,
            "api_routes": api_routes,
            "js_files": js_files,
            "parameters": params,
            "misconfigurations": misconfigs,
            "sensitive_exposures": sens,
            "recommended_methodologies": rec_meths,
            "methodologies_executed": exec_meths,
            "assessment_status": assess_st,
            "findings_summary": find_sum,
            "first_seen_run_id": first_seen_rid,
            "last_seen_run_id": eff_rid,
            "change_status": change_status,
            "changes": changes,
            "first_seen_at": first_seen_at,
            "last_seen_at": now,
            "last_assessed_at": last_assessed,
        }

    def get_subdomain_assets(self, *, project_id: str = "") -> list[dict[str, Any]]:
        """Return all persisted subdomain asset dossiers ordered by scope priority and hostname."""
        with self._conn() as c:
            if project_id:
                rows = c.execute(
                    "SELECT * FROM subdomain_assets WHERE project_id=? ORDER BY CASE scope_status WHEN 'in_scope' THEN 0 WHEN 'scope_uncertain' THEN 1 ELSE 2 END, hostname ASC",
                    (project_id,),
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM subdomain_assets ORDER BY CASE scope_status WHEN 'in_scope' THEN 0 WHEN 'scope_uncertain' THEN 1 ELSE 2 END, hostname ASC"
                ).fetchall()
        out: list[dict[str, Any]] = []
        json_list_cols = (
            ("sources_json", "sources"), ("evidence_refs_json", "evidence_refs"),
            ("resolved_ips_json", "resolved_ips"), ("http_urls_json", "http_urls"),
            ("technologies_json", "technologies"), ("frameworks_json", "frameworks"),
            ("exposed_services_json", "exposed_services"), ("endpoints_json", "endpoints"),
            ("api_routes_json", "api_routes"), ("js_files_json", "js_files"),
            ("parameters_json", "parameters"), ("misconfigurations_json", "misconfigurations"),
            ("sensitive_exposures_json", "sensitive_exposures"),
            ("recommended_methodologies_json", "recommended_methodologies"),
            ("methodologies_executed_json", "methodologies_executed"),
            ("changes_json", "changes"),
        )
        for r in rows:
            d = dict(r)
            for src_col, dst_key in json_list_cols:
                try:
                    raw_col_val = d.pop(src_col) or "[]"
                    if dst_key == "sources" and len(raw_col_val) > 4096:
                        # Guard against legacy exponential comma-joined sources_json rows
                        _norm_s: list[str] = []
                        _seen_s: set[str] = set()
                        for _chunk in json.loads(raw_col_val):
                            for _part in str(_chunk or "").split(","):
                                _cl = _part.strip()
                                if _cl and len(_cl) <= 80 and _cl not in _seen_s:
                                    _seen_s.add(_cl)
                                    _norm_s.append(_cl)
                                    if len(_norm_s) >= 32:
                                        break
                            if len(_norm_s) >= 32:
                                break
                        d[dst_key] = _norm_s
                    else:
                        d[dst_key] = json.loads(raw_col_val)
                except Exception:
                    d[dst_key] = []
            for src_col, dst_key in (("dns_records_json", "dns_records"), ("findings_summary_json", "findings_summary")):
                try:
                    d[dst_key] = json.loads(d.pop(src_col) or "{}")
                except Exception:
                    d[dst_key] = {}
            d["ip_addresses"] = list(d.get("resolved_ips") or [])
            out.append(d)
        return out

    # ---------- Dynamic Kali Tool Execution & Finding-Driven Investigation Ledger ----------

    def record_dynamic_tool_execution(self, rec: dict[str, Any]) -> dict[str, Any]:
        """Persist a complete 12-field dynamic Kali tool execution & evidence record."""
        eid = str(rec.get("exec_id") or new_id("TEX"))
        now = utc_now()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO dynamic_tool_executions (
                    exec_id, project_id, run_id, tool_name, tool_version, agent, command,
                    target, scope_verified, scope_reason, input_options_json, started_at,
                    completed_at, duration_ms, exit_code, execution_status, output_summary,
                    stderr_summary, evidence_id, evidence_path, sha256, methodology_id,
                    findings_produced_json, followup_tasks_json, parent_finding_id, depth, dedup_key,
                    execution_mode, policy_decision, parser_status, raw_output_path,
                    raw_output_sha256, normalized_record_counts_json, cancelled, untrusted_output_tagged
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(exec_id) DO UPDATE SET
                    completed_at=excluded.completed_at,
                    duration_ms=excluded.duration_ms,
                    exit_code=excluded.exit_code,
                    execution_status=excluded.execution_status,
                    output_summary=excluded.output_summary,
                    stderr_summary=excluded.stderr_summary,
                    evidence_id=excluded.evidence_id,
                    evidence_path=excluded.evidence_path,
                    sha256=excluded.sha256,
                    findings_produced_json=excluded.findings_produced_json,
                    followup_tasks_json=excluded.followup_tasks_json,
                    execution_mode=excluded.execution_mode,
                    policy_decision=excluded.policy_decision,
                    parser_status=excluded.parser_status,
                    raw_output_path=excluded.raw_output_path,
                    raw_output_sha256=excluded.raw_output_sha256,
                    normalized_record_counts_json=excluded.normalized_record_counts_json,
                    cancelled=excluded.cancelled,
                    untrusted_output_tagged=excluded.untrusted_output_tagged
                """,
                (
                    eid,
                    str(rec.get("project_id") or ""),
                    str(rec.get("run_id") or ""),
                    str(rec.get("tool_name") or ""),
                    str(rec.get("tool_version") or ""),
                    str(rec.get("agent") or "native_strix"),
                    str(rec.get("command") or ""),
                    str(rec.get("target") or ""),
                    1 if rec.get("scope_verified") else 0,
                    str(rec.get("scope_reason") or ""),
                    json.dumps(rec.get("input_options") or {}),
                    str(rec.get("started_at") or now),
                    str(rec.get("completed_at") or now),
                    float(rec.get("duration_ms") or 0.0),
                    int(rec.get("exit_code") if rec.get("exit_code") is not None else -1),
                    str(rec.get("execution_status") or "completed"),
                    str(rec.get("output_summary") or "")[:1200],
                    str(rec.get("stderr_summary") or "")[:800],
                    str(rec.get("evidence_id") or ""),
                    str(rec.get("evidence_path") or ""),
                    str(rec.get("sha256") or ""),
                    str(rec.get("methodology_id") or ""),
                    json.dumps(list(rec.get("findings_produced") or [])),
                    json.dumps(list(rec.get("followup_tasks_generated") or [])),
                    str(rec.get("parent_finding_id") or ""),
                    int(rec.get("depth") or 0),
                    str(rec.get("dedup_key") or ""),
                    str(rec.get("execution_mode") or "authorized_low_impact"),
                    str(rec.get("policy_decision") or "allowed"),
                    str(rec.get("parser_status") or "ok"),
                    str(rec.get("raw_output_path") or ""),
                    str(rec.get("raw_output_sha256") or ""),
                    json.dumps(rec.get("normalized_record_counts") or {}),
                    1 if rec.get("cancelled") else 0,
                    1 if rec.get("untrusted_output_tagged", True) else 0,
                ),
            )
        out = dict(rec)
        out["exec_id"] = eid
        return out

    def has_dynamic_tool_dedup(self, project_id: str, dedup_key: str, *, run_id: str = "") -> bool:
        if not dedup_key:
            return False
        with self._conn() as c:
            if run_id:
                row = c.execute(
                    "SELECT 1 FROM dynamic_tool_executions WHERE project_id=? AND run_id=? AND dedup_key=? AND execution_status NOT IN ('blocked_scope','blocked_approval') LIMIT 1",
                    (project_id, run_id, dedup_key),
                ).fetchone()
            else:
                row = c.execute(
                    "SELECT 1 FROM dynamic_tool_executions WHERE project_id=? AND dedup_key=? AND execution_status NOT IN ('blocked_scope','blocked_approval') LIMIT 1",
                    (project_id, dedup_key),
                ).fetchone()
        return row is not None

    def get_dynamic_tool_executions(self, *, project_id: str = "", run_id: str = "", limit: int = 200) -> list[dict[str, Any]]:
        with self._conn() as c:
            clauses: list[str] = []
            params: list[Any] = []
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            params.append(int(limit))
            rows = c.execute(
                f"SELECT * FROM dynamic_tool_executions {where} ORDER BY started_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["scope_verified"] = bool(d.get("scope_verified"))
            if "cancelled" in d:
                d["cancelled"] = bool(d.get("cancelled"))
            if "untrusted_output_tagged" in d:
                d["untrusted_output_tagged"] = bool(d.get("untrusted_output_tagged"))
            for src_col, dst_key, default in (
                ("input_options_json", "input_options", {}),
                ("findings_produced_json", "findings_produced", []),
                ("followup_tasks_json", "followup_tasks_generated", []),
                ("normalized_record_counts_json", "normalized_record_counts", {}),
            ):
                if src_col in d:
                    try:
                        d[dst_key] = json.loads(d.pop(src_col) or json.dumps(default))
                    except Exception:
                        d[dst_key] = default
                else:
                    d.setdefault(dst_key, default)
            out.append(d)
        return out

    def upsert_tool_investigation_task(self, task: dict[str, Any]) -> dict[str, Any]:
        tid = str(task.get("task_id") or new_id("INV"))
        now = utc_now()
        meth_ids = list(task.get("methodology_ids") or [])
        mid_single = str(task.get("methodology_id") or "")
        if mid_single and mid_single not in meth_ids:
            meth_ids.insert(0, mid_single)
        elif not mid_single and meth_ids:
            mid_single = str(meth_ids[0])
        rel_params = list(task.get("relevant_parameters") or [])
        param_single = str(task.get("parameter") or "")
        if param_single and param_single not in rel_params:
            rel_params.insert(0, param_single)
        elif not param_single and rel_params:
            param_single = str(rel_params[0])
        rel_findings = list(task.get("related_finding_ids") or [])
        pfid = str(task.get("parent_finding_id") or "")
        if pfid and pfid not in rel_findings:
            rel_findings.insert(0, pfid)
        permitted_tools = list(task.get("permitted_tools") or task.get("selected_tools") or [])
        assigned_spec = str(task.get("assigned_specialist_id") or "")
        agent_lbl = str(task.get("agent") or assigned_spec or "native_strix")
        prio = int(task.get("priority") if task.get("priority") is not None else 50)
        prio = max(1, min(100, prio))
        res_sum = str(task.get("result_summary") or task.get("outcome") or "")[:600]
        outcome_val = str(task.get("outcome") or res_sum or "")[:600]
        ev_refs = list(task.get("evidence_references") or [])
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO tool_investigation_tasks (
                    task_id, project_id, run_id, parent_finding_id, parent_exec_id, depth,
                    title, hypothesis, target, subdomain, endpoint, parameter,
                    selected_tools_json, methodology_id, agent, status, outcome,
                    findings_discovered_json, dedup_key, created_at, completed_at,
                    parent_task_id, assigned_specialist_id, task_type, methodology_ids_json,
                    target_origin, authorized_scope_reference, http_method,
                    relevant_parameters_json, technology_context_json, intelligence_references_json,
                    related_finding_ids_json, relevant_skills_json, priority, dependencies_json,
                    execution_budget_json, started_at, evidence_references_json, result_summary,
                    assignment_reason, investigation_round, handoff_from_agent, handoff_discovery_id
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(task_id) DO UPDATE SET
                    agent=excluded.agent,
                    assigned_specialist_id=CASE WHEN excluded.assigned_specialist_id != '' THEN excluded.assigned_specialist_id ELSE tool_investigation_tasks.assigned_specialist_id END,
                    status=excluded.status,
                    outcome=excluded.outcome,
                    result_summary=CASE WHEN excluded.result_summary != '' THEN excluded.result_summary ELSE tool_investigation_tasks.result_summary END,
                    selected_tools_json=excluded.selected_tools_json,
                    findings_discovered_json=excluded.findings_discovered_json,
                    evidence_references_json=CASE WHEN excluded.evidence_references_json != '[]' THEN excluded.evidence_references_json ELSE tool_investigation_tasks.evidence_references_json END,
                    methodology_ids_json=CASE WHEN excluded.methodology_ids_json != '[]' THEN excluded.methodology_ids_json ELSE tool_investigation_tasks.methodology_ids_json END,
                    started_at=CASE WHEN excluded.started_at != '' THEN excluded.started_at ELSE tool_investigation_tasks.started_at END,
                    completed_at=excluded.completed_at,
                    priority=excluded.priority,
                    assignment_reason=CASE WHEN excluded.assignment_reason != '' THEN excluded.assignment_reason ELSE tool_investigation_tasks.assignment_reason END
                """,
                (
                    tid,
                    str(task.get("project_id") or ""),
                    str(task.get("run_id") or ""),
                    pfid,
                    str(task.get("parent_exec_id") or ""),
                    int(task.get("depth") or 1),
                    str(task.get("title") or tid),
                    str(task.get("hypothesis") or "")[:600],
                    str(task.get("target") or ""),
                    str(task.get("subdomain") or ""),
                    str(task.get("endpoint") or ""),
                    param_single,
                    json.dumps(permitted_tools),
                    mid_single,
                    agent_lbl,
                    str(task.get("status") or "queued"),
                    outcome_val,
                    json.dumps(list(task.get("findings_discovered") or [])),
                    str(task.get("dedup_key") or ""),
                    str(task.get("created_at") or now),
                    str(task.get("completed_at") or ""),
                    str(task.get("parent_task_id") or ""),
                    assigned_spec,
                    str(task.get("task_type") or "investigation"),
                    json.dumps(meth_ids),
                    str(task.get("target_origin") or task.get("target") or ""),
                    str(task.get("authorized_scope_reference") or ""),
                    str(task.get("http_method") or "GET").upper(),
                    json.dumps(rel_params),
                    json.dumps(list(task.get("technology_context") or [])),
                    json.dumps(list(task.get("intelligence_references") or [])),
                    json.dumps(rel_findings),
                    json.dumps(list(task.get("relevant_skills") or [])),
                    prio,
                    json.dumps(list(task.get("dependencies") or [])),
                    json.dumps(dict(task.get("execution_budget") or {})),
                    str(task.get("started_at") or ""),
                    json.dumps(ev_refs),
                    res_sum,
                    str(task.get("assignment_reason") or "")[:400],
                    int(task.get("investigation_round") or 1),
                    str(task.get("handoff_from_agent") or ""),
                    str(task.get("handoff_discovery_id") or ""),
                ),
            )
        out = dict(task)
        out["task_id"] = tid
        out["assigned_specialist_id"] = assigned_spec
        out["priority"] = prio
        out["methodology_ids"] = meth_ids
        out["permitted_tools"] = permitted_tools
        out["selected_tools"] = permitted_tools
        return out

    def get_tool_investigation_tasks(self, *, project_id: str = "", run_id: str = "", limit: int = 200) -> list[dict[str, Any]]:
        with self._conn() as c:
            clauses: list[str] = []
            params: list[Any] = []
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            params.append(int(limit))
            rows = c.execute(
                f"SELECT * FROM tool_investigation_tasks {where} ORDER BY priority DESC, depth ASC, created_at ASC LIMIT ?",
                tuple(params),
            ).fetchall()
        out: list[dict[str, Any]] = []
        json_list_cols = (
            ("selected_tools_json", "selected_tools"),
            ("findings_discovered_json", "findings_discovered"),
            ("methodology_ids_json", "methodology_ids"),
            ("relevant_parameters_json", "relevant_parameters"),
            ("technology_context_json", "technology_context"),
            ("intelligence_references_json", "intelligence_references"),
            ("related_finding_ids_json", "related_finding_ids"),
            ("relevant_skills_json", "relevant_skills"),
            ("dependencies_json", "dependencies"),
            ("evidence_references_json", "evidence_references"),
        )
        for r in rows:
            d = dict(r)
            for src_col, dst_key in json_list_cols:
                if src_col in d:
                    try:
                        d[dst_key] = json.loads(d.pop(src_col) or "[]")
                    except Exception:
                        d[dst_key] = []
            if "execution_budget_json" in d:
                try:
                    d["execution_budget"] = json.loads(d.pop("execution_budget_json") or "{}")
                except Exception:
                    d["execution_budget"] = {}
            d.setdefault("permitted_tools", list(d.get("selected_tools") or []))
            if not d.get("result_summary") and d.get("outcome"):
                d["result_summary"] = d["outcome"]
            out.append(d)
        return out

    def claim_specialist_task_atomic(
        self,
        *,
        project_id: str,
        run_id: str,
        caller_agent_name: str,
        caller_specialist_id: str,
        compatibility_fn: Any,
        preferred_task_ids: set[str] | None = None,
        max_tasks: int = 3,
    ) -> list[dict[str, Any]]:
        """
        Atomically claim up to `max_tasks` queued/assigned tasks matching the calling
        specialist's specialty using SQLite BEGIN IMMEDIATE isolation to prevent double-claiming
        and cross-specialty mis-claims.
        """
        now = utc_now()
        pref = preferred_task_ids or set()
        claimed: list[dict[str, Any]] = []
        c = sqlite3.connect(str(self.db_path), timeout=20.0, isolation_level=None)
        c.row_factory = sqlite3.Row
        try:
            c.execute("PRAGMA busy_timeout=15000")
            c.execute("BEGIN IMMEDIATE")
            rows = c.execute(
                """
                SELECT * FROM tool_investigation_tasks
                WHERE project_id=? AND run_id=? AND LOWER(status) IN ('queued', 'assigned')
                ORDER BY priority DESC, depth ASC, created_at ASC
                LIMIT 120
                """,
                (project_id, run_id),
            ).fetchall()

            # Build completed task ID set to verify dependencies before claiming
            done_rows = c.execute(
                """
                SELECT task_id FROM tool_investigation_tasks
                WHERE project_id=? AND run_id=? AND LOWER(status) IN ('completed', 'verified')
                """,
                (project_id, run_id),
            ).fetchall()
            done_ids = {str(r["task_id"]) for r in done_rows}

            candidates: list[tuple[int, int, dict[str, Any]]] = []
            for r in rows:
                d = dict(r)
                target_spec = str(d.get("assigned_specialist_id") or d.get("agent") or "").strip()
                if not target_spec or target_spec.lower() in ("unassigned", "native_strix"):
                    continue
                if not compatibility_fn(caller_specialist_id or caller_agent_name, target_spec):
                    continue
                # Enforce dependencies if any task_id dependencies exist
                try:
                    deps = json.loads(d.get("dependencies_json") or "[]")
                except Exception:
                    deps = []
                unmet = [dep for dep in deps if isinstance(dep, str) and dep.startswith("INV-") and dep not in done_ids]
                if unmet:
                    continue
                is_pref = 0 if str(d["task_id"]) in pref else 1
                prio = int(d.get("priority") or 50)
                candidates.append((is_pref, -prio, d))

            candidates.sort(key=lambda x: (x[0], x[1]))
            for _, _, d in candidates[: max(1, int(max_tasks))]:
                tid_c = str(d["task_id"])
                out_msg = f"Atomically claimed & running in specialist {caller_agent_name} ({caller_specialist_id}) at {now}"
                cur = c.execute(
                    """
                    UPDATE tool_investigation_tasks
                    SET status='running', agent=?, started_at=CASE WHEN started_at='' THEN ? ELSE started_at END, outcome=?
                    WHERE task_id=? AND LOWER(status) IN ('queued', 'assigned')
                    """,
                    (caller_agent_name, now, out_msg, tid_c),
                )
                if cur.rowcount == 1:
                    d["status"] = "running"
                    d["agent"] = caller_agent_name
                    d["started_at"] = d.get("started_at") or now
                    d["outcome"] = out_msg
                    for src_col, dst_key in (
                        ("selected_tools_json", "selected_tools"),
                        ("methodology_ids_json", "methodology_ids"),
                        ("relevant_parameters_json", "relevant_parameters"),
                        ("relevant_skills_json", "relevant_skills"),
                        ("related_finding_ids_json", "related_finding_ids"),
                    ):
                        if src_col in d:
                            try:
                                d[dst_key] = json.loads(d.pop(src_col) or "[]")
                            except Exception:
                                d[dst_key] = []
                    claimed.append(d)
            c.execute("COMMIT")
        except Exception:
            try:
                c.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            c.close()
        return claimed

    def record_finding_event(
        self,
        *,
        project_id: str,
        run_id: str,
        finding_id: str,
        event_type: str,
        source_agent: str = "",
        payload: dict[str, Any] | None = None,
        followup_task_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        eid = new_id("FEV")
        now = utc_now()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO finding_events (
                    event_id, project_id, run_id, finding_id, event_type,
                    source_agent, payload_json, followup_task_ids_json, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?)
                """,
                (
                    eid,
                    project_id,
                    run_id,
                    finding_id,
                    event_type,
                    source_agent,
                    json.dumps(payload or {}),
                    json.dumps(list(followup_task_ids or [])),
                    now,
                ),
            )
        return {
            "event_id": eid,
            "project_id": project_id,
            "run_id": run_id,
            "finding_id": finding_id,
            "event_type": event_type,
            "source_agent": source_agent,
            "followup_task_ids": list(followup_task_ids or []),
            "created_at": now,
        }

    def get_finding_events(self, *, project_id: str = "", run_id: str = "", limit: int = 100) -> list[dict[str, Any]]:
        with self._conn() as c:
            clauses, params = [], []
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            params.append(int(limit))
            rows = c.execute(
                f"SELECT * FROM finding_events {where} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["payload"] = json.loads(d.pop("payload_json") or "{}")
            except Exception:
                d["payload"] = {}
            try:
                d["followup_task_ids"] = json.loads(d.pop("followup_task_ids_json") or "[]")
            except Exception:
                d["followup_task_ids"] = []
            out.append(d)
        return out

    def upsert_agent_hierarchy_node(self, node: dict[str, Any]) -> dict[str, Any]:
        nid = str(node.get("node_id") or f"{node.get('run_id') or 'RUN'}:{node.get('agent_id') or new_id('AG')}")
        now = utc_now()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO agent_hierarchy_nodes (
                    node_id, project_id, run_id, agent_id, agent_name, parent_agent_id,
                    depth, team_lead_id, role, source, status, assigned_methodologies_json,
                    executed_methodologies_json, tools_executed_json, findings_json,
                    evidence_refs_json, blockers_json, summary, started_at, completed_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(node_id) DO UPDATE SET
                    agent_name=excluded.agent_name,
                    parent_agent_id=excluded.parent_agent_id,
                    depth=excluded.depth,
                    team_lead_id=excluded.team_lead_id,
                    role=excluded.role,
                    status=excluded.status,
                    assigned_methodologies_json=excluded.assigned_methodologies_json,
                    executed_methodologies_json=excluded.executed_methodologies_json,
                    tools_executed_json=excluded.tools_executed_json,
                    findings_json=excluded.findings_json,
                    evidence_refs_json=excluded.evidence_refs_json,
                    blockers_json=excluded.blockers_json,
                    summary=excluded.summary,
                    completed_at=excluded.completed_at
                """,
                (
                    nid,
                    str(node.get("project_id") or ""),
                    str(node.get("run_id") or ""),
                    str(node.get("agent_id") or nid),
                    str(node.get("agent_name") or node.get("agent_id") or nid),
                    str(node.get("parent_agent_id") or ""),
                    int(node.get("depth") or 0),
                    str(node.get("team_lead_id") or ""),
                    str(node.get("role") or ""),
                    str(node.get("source") or "native_strix"),
                    str(node.get("status") or "queued"),
                    json.dumps(list(node.get("assigned_methodologies") or [])),
                    json.dumps(list(node.get("executed_methodologies") or [])),
                    json.dumps(list(node.get("tools_executed") or [])),
                    json.dumps(list(node.get("findings") or [])),
                    json.dumps(list(node.get("evidence_refs") or [])),
                    json.dumps(list(node.get("blockers") or [])),
                    str(node.get("summary") or "")[:600],
                    str(node.get("started_at") or now),
                    str(node.get("completed_at") or ""),
                ),
            )
        out = dict(node)
        out["node_id"] = nid
        return out

    def get_agent_hierarchy_nodes(self, *, project_id: str = "", run_id: str = "") -> list[dict[str, Any]]:
        with self._conn() as c:
            clauses: list[str] = []
            params: list[Any] = []
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            rows = c.execute(
                f"SELECT * FROM agent_hierarchy_nodes {where} ORDER BY depth ASC, started_at ASC",
                tuple(params),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            for src_col, dst_key in (
                ("assigned_methodologies_json", "assigned_methodologies"),
                ("executed_methodologies_json", "executed_methodologies"),
                ("tools_executed_json", "tools_executed"),
                ("findings_json", "findings"),
                ("evidence_refs_json", "evidence_refs"),
                ("blockers_json", "blockers"),
            ):
                try:
                    d[dst_key] = json.loads(d.pop(src_col) or "[]")
                except Exception:
                    d[dst_key] = []
            out.append(d)
        return out

    # ---------- Phase 3: Investigation Sessions, Attack Chains, Endpoint Inventory, Verification & Cost Ledger ----------

    def upsert_investigation_session(self, session: dict[str, Any]) -> dict[str, Any]:
        now = utc_now()
        sid = str(session.get("session_id") or f"INVS-{uuid.uuid4().hex[:8].upper()}")
        proj = self.load_project() or {}
        pid = str(session.get("project_id") or proj.get("project_id") or "PRJ-UNKNOWN")
        rid = str(session.get("run_id") or self.get_active_run_id() or "")
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO investigation_sessions (
                    session_id, project_id, run_id, target_origin, endpoint, hypothesis_id, finding_id,
                    assigned_specialist_id, depth_level, max_depth_level, current_stage, status,
                    stopped_reason, stage_records_json, evidence_refs_json, related_task_ids_json,
                    budget_used_json, created_at, updated_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    depth_level=excluded.depth_level,
                    max_depth_level=excluded.max_depth_level,
                    current_stage=excluded.current_stage,
                    status=excluded.status,
                    stopped_reason=excluded.stopped_reason,
                    stage_records_json=excluded.stage_records_json,
                    evidence_refs_json=excluded.evidence_refs_json,
                    related_task_ids_json=excluded.related_task_ids_json,
                    budget_used_json=excluded.budget_used_json,
                    finding_id=CASE WHEN excluded.finding_id != '' THEN excluded.finding_id ELSE investigation_sessions.finding_id END,
                    updated_at=excluded.updated_at,
                    completed_at=CASE WHEN excluded.completed_at != '' THEN excluded.completed_at ELSE investigation_sessions.completed_at END
                """,
                (
                    sid, pid, rid,
                    str(session.get("target_origin") or ""),
                    str(session.get("endpoint") or ""),
                    str(session.get("hypothesis_id") or ""),
                    str(session.get("finding_id") or ""),
                    str(session.get("assigned_specialist_id") or ""),
                    int(session.get("depth_level") or 0),
                    int(session.get("max_depth_level") or 4),
                    str(session.get("current_stage") or "initial_discovery"),
                    str(session.get("status") or "active"),
                    str(session.get("stopped_reason") or ""),
                    json.dumps(list(session.get("stage_records") or []), default=str),
                    json.dumps(list(session.get("evidence_refs") or []), default=str),
                    json.dumps(list(session.get("related_task_ids") or []), default=str),
                    json.dumps(dict(session.get("budget_used") or {}), default=str),
                    str(session.get("created_at") or now),
                    now,
                    str(session.get("completed_at") or ""),
                ),
            )
        out = dict(session)
        out["session_id"] = sid
        out["project_id"] = pid
        out["run_id"] = rid
        return out

    def get_investigation_sessions(self, *, project_id: str = "", run_id: str = "", limit: int = 200) -> list[dict[str, Any]]:
        with self._conn() as c:
            clauses: list[str] = []
            params: list[Any] = []
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            params.append(int(limit))
            rows = c.execute(
                f"SELECT * FROM investigation_sessions {where} ORDER BY updated_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            for src_col, dst_key, default_val in (
                ("stage_records_json", "stage_records", []),
                ("evidence_refs_json", "evidence_refs", []),
                ("related_task_ids_json", "related_task_ids", []),
                ("budget_used_json", "budget_used", {}),
            ):
                try:
                    d[dst_key] = json.loads(d.pop(src_col) or json.dumps(default_val))
                except Exception:
                    d[dst_key] = default_val
            out.append(d)
        return out

    def upsert_attack_chain(self, chain: dict[str, Any]) -> dict[str, Any]:
        return self.upsert_attack_chains_batch([chain])[0]

    def upsert_attack_chains_batch(self, chains: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not chains:
            return []
        now = utc_now()
        fallback_pid = ""
        fallback_rid: str | None = None
        results: list[dict[str, Any]] = []
        rows_to_insert: list[tuple[Any, ...]] = []
        for chain in chains:
            cid = str(chain.get("chain_id") or f"CHAIN-{uuid.uuid4().hex[:8].upper()}")
            pid = str(chain.get("project_id") or "")
            if not pid:
                if not fallback_pid:
                    proj = self.load_project() or {}
                    fallback_pid = str(proj.get("project_id") or "PRJ-UNKNOWN")
                pid = fallback_pid
            rid_raw = chain.get("run_id")
            if rid_raw is None or str(rid_raw) == "":
                if fallback_rid is None:
                    fallback_rid = str(self.get_active_run_id() or "")
                rid = fallback_rid
            else:
                rid = str(rid_raw)
            rows_to_insert.append(
                (
                    cid, pid, rid,
                    str(chain.get("title") or "")[:300],
                    json.dumps(list(chain.get("related_finding_ids") or []), default=str),
                    json.dumps(list(chain.get("endpoints") or []), default=str),
                    json.dumps(list(chain.get("components") or []), default=str),
                    json.dumps(list(chain.get("preconditions") or []), default=str),
                    json.dumps(dict(chain.get("auth_requirements") or {}), default=str),
                    json.dumps(list(chain.get("trust_boundaries") or []), default=str),
                    json.dumps(list(chain.get("evidence_refs") or []), default=str),
                    float(chain.get("confidence") or 0.0),
                    str(chain.get("validation_state") or "DISCOVERED"),
                    str(chain.get("business_impact") or "")[:600],
                    str(chain.get("independent_verification_state") or "PENDING"),
                    str(chain.get("verified_by") or ""),
                    str(chain.get("verification_notes") or "")[:600],
                    json.dumps(list(chain.get("steps") or []), default=str),
                    json.dumps(list(chain.get("validation_checks") or []), default=str),
                    str(chain.get("seal_sha256") or ""),
                    str(chain.get("potential_impact") or chain.get("business_impact") or "")[:600],
                    str(chain.get("demonstrated_impact") or "")[:600],
                    str(chain.get("chain_classification") or "THEORETICAL_CHAIN"),
                    str(chain.get("severity_cap_reason") or "")[:300],
                    str(chain.get("created_at") or now),
                    now,
                )
            )
            out = dict(chain)
            out["chain_id"] = cid
            out["project_id"] = pid
            out["run_id"] = rid
            results.append(out)
        with self._conn() as c:
            c.executemany(
                """
                INSERT INTO attack_chains (
                    chain_id, project_id, run_id, title, related_finding_ids_json, endpoints_json,
                    components_json, preconditions_json, auth_requirements_json, trust_boundaries_json,
                    evidence_refs_json, confidence, validation_state, business_impact,
                    independent_verification_state, verified_by, verification_notes, steps_json,
                    validation_checks_json, seal_sha256, potential_impact, demonstrated_impact,
                    chain_classification, severity_cap_reason, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(chain_id) DO UPDATE SET
                    title=excluded.title,
                    related_finding_ids_json=excluded.related_finding_ids_json,
                    endpoints_json=excluded.endpoints_json,
                    components_json=excluded.components_json,
                    preconditions_json=excluded.preconditions_json,
                    auth_requirements_json=excluded.auth_requirements_json,
                    trust_boundaries_json=excluded.trust_boundaries_json,
                    evidence_refs_json=excluded.evidence_refs_json,
                    confidence=excluded.confidence,
                    validation_state=excluded.validation_state,
                    business_impact=excluded.business_impact,
                    independent_verification_state=excluded.independent_verification_state,
                    verified_by=excluded.verified_by,
                    verification_notes=excluded.verification_notes,
                    steps_json=excluded.steps_json,
                    validation_checks_json=excluded.validation_checks_json,
                    seal_sha256=excluded.seal_sha256,
                    potential_impact=excluded.potential_impact,
                    demonstrated_impact=excluded.demonstrated_impact,
                    chain_classification=excluded.chain_classification,
                    severity_cap_reason=excluded.severity_cap_reason,
                    updated_at=excluded.updated_at
                """,
                rows_to_insert,
            )
        return results

    def get_attack_chains(self, *, project_id: str = "", run_id: str = "", limit: int = 200) -> list[dict[str, Any]]:
        with self._conn() as c:
            clauses: list[str] = []
            params: list[Any] = []
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            params.append(int(limit))
            rows = c.execute(
                f"SELECT * FROM attack_chains {where} ORDER BY confidence DESC, updated_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            for src_col, dst_key, default_val in (
                ("related_finding_ids_json", "related_finding_ids", []),
                ("endpoints_json", "endpoints", []),
                ("components_json", "components", []),
                ("preconditions_json", "preconditions", []),
                ("auth_requirements_json", "auth_requirements", {}),
                ("trust_boundaries_json", "trust_boundaries", []),
                ("evidence_refs_json", "evidence_refs", []),
                ("steps_json", "steps", []),
                ("validation_checks_json", "validation_checks", []),
            ):
                try:
                    d[dst_key] = json.loads(d.pop(src_col) or json.dumps(default_val))
                except Exception:
                    d[dst_key] = default_val
            out.append(d)
        return out

    def upsert_endpoint_inventory(self, ep: dict[str, Any]) -> dict[str, Any]:
        now = utc_now()
        proj = self.load_project() or {}
        pid = str(ep.get("project_id") or proj.get("project_id") or "PRJ-UNKNOWN")
        rid = str(ep.get("run_id") or self.get_active_run_id() or "")
        method = str(ep.get("http_method") or ep.get("method") or "GET").upper().strip() or "GET"
        path = str(ep.get("url_path") or ep.get("path") or ep.get("endpoint") or "/").strip() or "/"
        ekey = str(ep.get("endpoint_key") or f"{rid or pid}:{method}:{path}")
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO endpoint_inventory (
                    endpoint_key, project_id, run_id, http_method, url_path, target_origin,
                    query_parameters_json, request_headers_json, request_content_type, response_content_type,
                    auth_requirements, authz_observations_json, input_fields_json, related_endpoints_json,
                    response_patterns_json, discovery_source, last_tested_at, testing_status,
                    associated_finding_ids_json, priority_score, workflow_group,
                    access_class, redirect_targets_json, request_body_schema_json,
                    resource_ownership, authorization_context, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_key) DO UPDATE SET
                    query_parameters_json=excluded.query_parameters_json,
                    request_headers_json=excluded.request_headers_json,
                    request_content_type=CASE WHEN excluded.request_content_type != '' THEN excluded.request_content_type ELSE endpoint_inventory.request_content_type END,
                    response_content_type=CASE WHEN excluded.response_content_type != '' THEN excluded.response_content_type ELSE endpoint_inventory.response_content_type END,
                    auth_requirements=CASE WHEN excluded.auth_requirements != 'unknown' THEN excluded.auth_requirements ELSE endpoint_inventory.auth_requirements END,
                    authz_observations_json=excluded.authz_observations_json,
                    input_fields_json=excluded.input_fields_json,
                    related_endpoints_json=excluded.related_endpoints_json,
                    response_patterns_json=excluded.response_patterns_json,
                    last_tested_at=CASE WHEN excluded.last_tested_at != '' THEN excluded.last_tested_at ELSE endpoint_inventory.last_tested_at END,
                    testing_status=excluded.testing_status,
                    associated_finding_ids_json=excluded.associated_finding_ids_json,
                    priority_score=MAX(endpoint_inventory.priority_score, excluded.priority_score),
                    workflow_group=CASE WHEN excluded.workflow_group != '' THEN excluded.workflow_group ELSE endpoint_inventory.workflow_group END,
                    access_class=CASE WHEN excluded.access_class != '' THEN excluded.access_class ELSE endpoint_inventory.access_class END,
                    redirect_targets_json=excluded.redirect_targets_json,
                    request_body_schema_json=excluded.request_body_schema_json,
                    resource_ownership=CASE WHEN excluded.resource_ownership != 'unknown' THEN excluded.resource_ownership ELSE endpoint_inventory.resource_ownership END,
                    authorization_context=CASE WHEN excluded.authorization_context != '' THEN excluded.authorization_context ELSE endpoint_inventory.authorization_context END,
                    updated_at=excluded.updated_at
                """,
                (
                    ekey, pid, rid, method, path,
                    str(ep.get("target_origin") or ""),
                    json.dumps(list(ep.get("query_parameters") or []), default=str),
                    json.dumps(dict(ep.get("request_headers") or {}), default=str),
                    str(ep.get("request_content_type") or ""),
                    str(ep.get("response_content_type") or ""),
                    str(ep.get("auth_requirements") or "unknown"),
                    json.dumps(list(ep.get("authz_observations") or []), default=str),
                    json.dumps(list(ep.get("input_fields") or []), default=str),
                    json.dumps(list(ep.get("related_endpoints") or []), default=str),
                    json.dumps(list(ep.get("response_patterns") or []), default=str),
                    str(ep.get("discovery_source") or "preflight"),
                    str(ep.get("last_tested_at") or ""),
                    str(ep.get("testing_status") or "discovered"),
                    json.dumps(list(ep.get("associated_finding_ids") or []), default=str),
                    int(ep.get("priority_score") or 50),
                    str(ep.get("workflow_group") or ""),
                    str(ep.get("access_class") or "public"),
                    json.dumps(list(ep.get("redirect_targets") or []), default=str),
                    json.dumps(dict(ep.get("request_body_schema") or {}), default=str),
                    str(ep.get("resource_ownership") or "unknown"),
                    str(ep.get("authorization_context") or ""),
                    now,
                ),
            )
        out = dict(ep)
        out["endpoint_key"] = ekey
        out["http_method"] = method
        out["url_path"] = path
        return out

    def get_endpoint_inventory(self, *, project_id: str = "", run_id: str = "", limit: int = 300) -> list[dict[str, Any]]:
        with self._conn() as c:
            clauses: list[str] = []
            params: list[Any] = []
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            params.append(int(limit))
            rows = c.execute(
                f"SELECT * FROM endpoint_inventory {where} ORDER BY priority_score DESC, url_path ASC LIMIT ?",
                tuple(params),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            for src_col, dst_key, default_val in (
                ("query_parameters_json", "query_parameters", []),
                ("request_headers_json", "request_headers", {}),
                ("authz_observations_json", "authz_observations", []),
                ("input_fields_json", "input_fields", []),
                ("related_endpoints_json", "related_endpoints", []),
                ("response_patterns_json", "response_patterns", []),
                ("associated_finding_ids_json", "associated_finding_ids", []),
                ("redirect_targets_json", "redirect_targets", []),
                ("request_body_schema_json", "request_body_schema", {}),
            ):
                try:
                    raw_j = d.pop(src_col, None)
                    d[dst_key] = json.loads(raw_j if raw_j else json.dumps(default_val))
                except Exception:
                    d[dst_key] = default_val
            d.setdefault("access_class", "public")
            d.setdefault("resource_ownership", "unknown")
            d.setdefault("authorization_context", "")
            out.append(d)
        return out

    def record_verification_result(self, rec: dict[str, Any]) -> dict[str, Any]:
        now = utc_now()
        vid = str(rec.get("verification_id") or f"VER-{uuid.uuid4().hex[:8].upper()}")
        proj = self.load_project() or {}
        pid = str(rec.get("project_id") or proj.get("project_id") or "PRJ-UNKNOWN")
        rid = str(rec.get("run_id") or self.get_active_run_id() or "")
        raw_notes_val = str(rec.get("notes") or "")
        if len(raw_notes_val) > 4000:
            _sm_idx = raw_notes_val.rfind("[seal_meta:")
            if _sm_idx >= 0:
                _sm_tail = raw_notes_val[_sm_idx:]
                _head_max = max(0, 4000 - len(_sm_tail) - 1)
                raw_notes_val = f"{raw_notes_val[:_head_max].rstrip()} {_sm_tail}".strip() if _head_max > 0 else _sm_tail
            else:
                raw_notes_val = raw_notes_val[:4000]
        raw_ver_agent = str(rec.get("verifier_agent") or "").strip()
        if not raw_ver_agent:
            raw_ver_agent = "" if str(rec.get("seal_sha256") or "").strip() else "MISSING_VERIFIER_IDENTITY"
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO verification_records (
                    verification_id, project_id, run_id, target_type, target_id, original_agent,
                    verifier_agent, verifier_specialist_id, independent_verified, reproduced,
                    preconditions_met, expected_secure_behavior, observed_behavior, verdict,
                    previous_state, resulting_state, independent_evidence_refs_json,
                    false_positive_reason, notes, seal_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(verification_id) DO UPDATE SET
                    verdict=excluded.verdict,
                    resulting_state=excluded.resulting_state,
                    independent_evidence_refs_json=excluded.independent_evidence_refs_json,
                    false_positive_reason=excluded.false_positive_reason,
                    notes=excluded.notes,
                    seal_sha256=excluded.seal_sha256
                """,
                (
                    vid, pid, rid,
                    str(rec.get("target_type") or "finding"),
                    str(rec.get("target_id") or ""),
                    str(rec.get("original_agent") or ""),
                    raw_ver_agent,
                    ("" if raw_ver_agent == "MISSING_VERIFIER_IDENTITY" else str(rec.get("verifier_specialist_id") or "AG-12")),
                    1 if rec.get("independent_verified") else 0,
                    1 if rec.get("reproduced") else 0,
                    1 if rec.get("preconditions_met") else 0,
                    str(rec.get("expected_secure_behavior") or "")[:1000],
                    str(rec.get("observed_behavior") or "")[:2000],
                    str(rec.get("verdict") or "INCONCLUSIVE"),
                    str(rec.get("previous_state") or ""),
                    str(rec.get("resulting_state") or ""),
                    json.dumps(list(rec.get("independent_evidence_refs") or []), default=str),
                    str(rec.get("false_positive_reason") or "")[:600],
                    raw_notes_val,
                    str(rec.get("seal_sha256") or ""),
                    str(rec.get("created_at") or now),
                ),
            )
        out = dict(rec)
        out["verification_id"] = vid
        return out

    @staticmethod
    def _unpack_verification_row(r: sqlite3.Row) -> dict[str, Any]:
        d = dict(r)
        d["independent_verified"] = bool(d.get("independent_verified"))
        d["reproduced"] = bool(d.get("reproduced"))
        d["preconditions_met"] = bool(d.get("preconditions_met"))
        raw_ev_j = d.pop("independent_evidence_refs_json", None)
        raw_s = str(raw_ev_j).strip() if raw_ev_j is not None else ""
        try:
            d["independent_evidence_refs"] = json.loads(raw_s or "[]")
        except Exception:
            if raw_s:
                d["_malformed_evidence_refs_json"] = True
            d["independent_evidence_refs"] = []
        return d

    def get_verification_records(self, *, project_id: str = "", run_id: str = "", target_id: str = "", limit: int = 200) -> list[dict[str, Any]]:
        with self._conn() as c:
            clauses: list[str] = []
            params: list[Any] = []
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            if target_id:
                clauses.append("target_id=?")
                params.append(target_id)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            params.append(int(limit))
            rows = c.execute(
                f"SELECT * FROM verification_records {where} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [self._unpack_verification_row(r) for r in rows]

    def record_cost_budget_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
        now = utc_now()
        eid = str(entry.get("entry_id") or f"COST-{uuid.uuid4().hex[:8].upper()}")
        proj = self.load_project() or {}
        pid = str(entry.get("project_id") or proj.get("project_id") or "PRJ-UNKNOWN")
        rid = str(entry.get("run_id") or self.get_active_run_id() or "")
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO cost_budget_ledger (
                    entry_id, project_id, run_id, agent_name, specialist_id, investigation_id,
                    event_type, input_tokens, output_tokens, cached_tokens, estimated_cost_usd,
                    http_requests, duplicate_requests, tool_exec_sec, is_verification, depth_level,
                    details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid, pid, rid,
                    str(entry.get("agent_name") or ""),
                    str(entry.get("specialist_id") or ""),
                    str(entry.get("investigation_id") or ""),
                    str(entry.get("event_type") or "telemetry"),
                    int(entry.get("input_tokens") or 0),
                    int(entry.get("output_tokens") or 0),
                    int(entry.get("cached_tokens") or 0),
                    float(entry.get("estimated_cost_usd") or 0.0),
                    int(entry.get("http_requests") or 0),
                    int(entry.get("duplicate_requests") or 0),
                    float(entry.get("tool_exec_sec") or 0.0),
                    1 if entry.get("is_verification") else 0,
                    int(entry.get("depth_level") or 0),
                    json.dumps(dict(entry.get("details") or {}), default=str),
                    str(entry.get("created_at") or now),
                ),
            )
        out = dict(entry)
        out["entry_id"] = eid
        return out

    def get_cost_budget_entries(self, *, project_id: str = "", run_id: str = "", agent_name: str = "", limit: int = 500) -> list[dict[str, Any]]:
        with self._conn() as c:
            clauses: list[str] = []
            params: list[Any] = []
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            if agent_name:
                clauses.append("agent_name=?")
                params.append(agent_name)
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            params.append(int(limit))
            rows = c.execute(
                f"SELECT * FROM cost_budget_ledger {where} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["is_verification"] = bool(d.get("is_verification"))
            try:
                d["details"] = json.loads(d.pop("details_json") or "{}")
            except Exception:
                d["details"] = {}
            out.append(d)
        return out

    # ---------- Structured Phase Artifact Store (JSON datasets for Workbook & Reports) ----------

    def run_dir_path(self, run_id: str) -> Path:
        safe_id = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in str(run_id or "LEGACY"))
        d = self.project_dir / "runs" / safe_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def save_run_dataset(self, run_id: str, name: str, data: Any) -> Path:
        p = self.run_dir_path(run_id) / f"{name}.json"
        p.write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8")
        return p

    def load_run_dataset(self, run_id: str, name: str, default: Any = None) -> Any:
        if not run_id:
            return default if default is not None else {}
        p = self.run_dir_path(run_id) / f"{name}.json"
        if not p.is_file():
            return default if default is not None else {}
        try:
            return json.loads(p.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            return default if default is not None else {}

    def save_dataset(self, name: str, data: Any) -> Path:
        p = self.project_dir / "phases" / f"{name}.json"
        p.write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8")
        return p

    def load_dataset(self, name: str, default: Any = None) -> Any:
        p = self.project_dir / "phases" / f"{name}.json"
        if not p.is_file():
            return default if default is not None else {}
        try:
            return json.loads(p.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            return default if default is not None else {}

    # ---------- Bounded Keyset (`rowid`) Batch Iterators for Unlimited-Row Lifecycle Accounting ----------

    def iter_run_findings_batches(
        self,
        *,
        run_id: str = "",
        batch_size: int = 500,
    ) -> Iterator[list[dict[str, Any]]]:
        """Stream all matching `run_findings` rows in bounded `batch_size` pages using `rowid > last_rowid`."""
        eff_batch = max(50, int(batch_size or 500))
        last_rowid = 0
        while True:
            with self._conn() as c:
                if run_id:
                    rows = c.execute(
                        "SELECT rowid AS _rid, * FROM run_findings WHERE run_id=? AND rowid > ? ORDER BY rowid ASC LIMIT ?",
                        (run_id, last_rowid, eff_batch),
                    ).fetchall()
                else:
                    rows = c.execute(
                        "SELECT rowid AS _rid, * FROM run_findings WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
                        (last_rowid, eff_batch),
                    ).fetchall()
            if not rows:
                break
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                last_rowid = int(d.pop("_rid", last_rowid))
                try:
                    d["raw"] = json.loads(d.get("raw_json") or "{}")
                except Exception:
                    d["raw"] = {}
                out.append(d)
            yield out

    def iter_verification_records_batches(
        self,
        *,
        project_id: str = "",
        run_id: str = "",
        target_type: str = "",
        batch_size: int = 500,
    ) -> Iterator[list[dict[str, Any]]]:
        """Stream all matching `verification_records` rows in bounded `batch_size` pages using `rowid > last_rowid`."""
        eff_batch = max(50, int(batch_size or 500))
        last_rowid = 0
        while True:
            clauses = ["rowid > ?"]
            params: list[Any] = [last_rowid]
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            if target_type:
                clauses.append("target_type=?")
                params.append(target_type)
            params.append(eff_batch)
            with self._conn() as c:
                rows = c.execute(
                    f"SELECT rowid AS _rid, * FROM verification_records WHERE {' AND '.join(clauses)} ORDER BY rowid ASC LIMIT ?",
                    tuple(params),
                ).fetchall()
            if not rows:
                break
            out: list[dict[str, Any]] = []
            for r in rows:
                d = self._unpack_verification_row(r)
                last_rowid = int(d.pop("_rid", last_rowid))
                out.append(d)
            yield out

    @staticmethod
    def _fast_check_sig(item: Any) -> Any:
        if isinstance(item, dict):
            return tuple((k, repr(v) if isinstance(v, (dict, list, set)) else v) for k, v in sorted(item.items()))
        if isinstance(item, (list, set)):
            return repr(item)
        return item

    def iter_attack_chains_batches(
        self,
        *,
        project_id: str = "",
        run_id: str = "",
        batch_size: int = 500,
        include_heavy_details: bool = True,
    ) -> Iterator[list[dict[str, Any]]]:
        """Stream all matching `attack_chains` rows in bounded `batch_size` pages using `rowid > last_rowid`."""
        eff_batch = max(50, int(batch_size or 500))
        last_rowid = 0
        heavy_cols = {"steps_json", "validation_checks_json"}
        json_cols = [
            ("related_finding_ids_json", "related_finding_ids", []),
            ("endpoints_json", "endpoints", []),
            ("components_json", "components", []),
            ("preconditions_json", "preconditions", []),
            ("auth_requirements_json", "auth_requirements", {}),
            ("trust_boundaries_json", "trust_boundaries", []),
            ("evidence_refs_json", "evidence_refs", []),
        ]
        if include_heavy_details:
            json_cols.extend([
                ("steps_json", "steps", []),
                ("validation_checks_json", "validation_checks", []),
            ])
        select_expr = "rowid AS _rid, *"
        if not include_heavy_details:
            with self._conn() as c_info:
                t_cols = [str(r[1]) for r in c_info.execute("PRAGMA table_info(attack_chains)").fetchall()]
            light_cols = [col for col in t_cols if col not in heavy_cols]
            if light_cols:
                extras = []
                if "validation_checks_json" in t_cols:
                    extras.append("(CASE WHEN validation_checks_json IS NOT NULL AND length(validation_checks_json) > 2 THEN 1 ELSE 0 END) AS _has_validation_checks")
                select_expr = "rowid AS _rid, " + ", ".join(light_cols + extras)
        while True:
            clauses = ["rowid > ?"]
            params: list[Any] = [last_rowid]
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            params.append(eff_batch)
            with self._conn() as c:
                rows = c.execute(
                    f"SELECT {select_expr} FROM attack_chains WHERE {' AND '.join(clauses)} ORDER BY rowid ASC LIMIT ?",
                    tuple(params),
                ).fetchall()
            if not rows:
                break
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                last_rowid = int(d.pop("_rid", last_rowid))
                if not include_heavy_details:
                    d.setdefault("steps", [])
                    d.setdefault("validation_checks", [])
                for src_col, dst_key, default_val in json_cols:
                    raw_val = d.pop(src_col, None)
                    try:
                        parsed = json.loads(raw_val) if raw_val else (list(default_val) if isinstance(default_val, list) else dict(default_val))
                    except Exception:
                        parsed = list(default_val) if isinstance(default_val, list) else dict(default_val)
                    if dst_key == "validation_checks" and isinstance(parsed, list) and len(parsed) > 8:
                        seen_vc: set[Any] = set()
                        dedup_vc: list[Any] = []
                        for vc_item in parsed:
                            vc_sig = self._fast_check_sig(vc_item)
                            if vc_sig not in seen_vc:
                                seen_vc.add(vc_sig)
                                dedup_vc.append(vc_item)
                        parsed = dedup_vc
                    d[dst_key] = parsed
                out.append(d)
            yield out

    def get_attack_chain_details_by_ids(self, chain_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Hydrate heavy `steps` and `validation_checks` only for requested displayed chain IDs."""
        cids = [str(x).strip() for x in (chain_ids or []) if str(x).strip()]
        if not cids:
            return {}
        out: dict[str, dict[str, Any]] = {}
        with self._conn() as c:
            for start in range(0, len(cids), 100):
                chunk = cids[start:start + 100]
                ph = ",".join("?" for _ in chunk)
                for r in c.execute(f"SELECT chain_id, steps_json, validation_checks_json FROM attack_chains WHERE chain_id IN ({ph})", tuple(chunk)).fetchall():
                    cid = str(r["chain_id"] or "")
                    try:
                        steps = json.loads(r["steps_json"]) if r["steps_json"] else []
                    except Exception:
                        steps = []
                    try:
                        checks = json.loads(r["validation_checks_json"]) if r["validation_checks_json"] else []
                    except Exception:
                        checks = []
                    if isinstance(checks, list) and len(checks) > 8:
                        seen_vc: set[Any] = set()
                        dedup_vc: list[Any] = []
                        for vc_item in checks:
                            vc_sig = self._fast_check_sig(vc_item)
                            if vc_sig not in seen_vc:
                                seen_vc.add(vc_sig)
                                dedup_vc.append(vc_item)
                        checks = dedup_vc
                    out[cid] = {"steps": steps, "validation_checks": checks}
        return out

    def iter_tool_investigation_tasks_batches(
        self,
        *,
        project_id: str = "",
        run_id: str = "",
        batch_size: int = 500,
    ) -> Iterator[list[dict[str, Any]]]:
        """Stream all matching `tool_investigation_tasks` rows in bounded `batch_size` pages using `rowid > last_rowid`."""
        eff_batch = max(50, int(batch_size or 500))
        last_rowid = 0
        json_list_cols = (
            ("selected_tools_json", "selected_tools"),
            ("findings_discovered_json", "findings_discovered"),
            ("methodology_ids_json", "methodology_ids"),
            ("relevant_parameters_json", "relevant_parameters"),
            ("technology_context_json", "technology_context"),
            ("intelligence_references_json", "intelligence_references"),
            ("related_finding_ids_json", "related_finding_ids"),
            ("relevant_skills_json", "relevant_skills"),
            ("dependencies_json", "dependencies"),
            ("evidence_references_json", "evidence_references"),
        )
        while True:
            clauses = ["rowid > ?"]
            params: list[Any] = [last_rowid]
            if project_id:
                clauses.append("project_id=?")
                params.append(project_id)
            if run_id:
                clauses.append("run_id=?")
                params.append(run_id)
            params.append(eff_batch)
            with self._conn() as c:
                rows = c.execute(
                    f"SELECT rowid AS _rid, * FROM tool_investigation_tasks WHERE {' AND '.join(clauses)} ORDER BY rowid ASC LIMIT ?",
                    tuple(params),
                ).fetchall()
            if not rows:
                break
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                last_rowid = int(d.pop("_rid", last_rowid))
                for src_col, dst_key in json_list_cols:
                    if src_col in d:
                        try:
                            d[dst_key] = json.loads(d.pop(src_col) or "[]")
                        except Exception:
                            d[dst_key] = []
                if "execution_budget_json" in d:
                    try:
                        d["execution_budget"] = json.loads(d.pop("execution_budget_json") or "{}")
                    except Exception:
                        d["execution_budget"] = {}
                d.setdefault("permitted_tools", list(d.get("selected_tools") or []))
                if not d.get("result_summary") and d.get("outcome"):
                    d["result_summary"] = d["outcome"]
                out.append(d)
            yield out

    # ==========================================================================
    # Phase 4.9 — Shared 13-Entity Asset/Evidence Model & Scheduler Persistence
    # ==========================================================================

    def _current_project_id(self) -> str:
        proj = self.load_project() or {}
        return str(proj.get("project_id") or self.project_dir.name)

    def upsert_shared_entities(
        self,
        entities: list[dict[str, Any]],
        *,
        project_id: str = "",
        run_id: str = "",
    ) -> int:
        """
        Upsert deduplicated Section 10 shared entities strictly scoped to `project_id`,
        accumulating tool/agent/execution provenance without cross-project leakage.
        """
        if not entities:
            return 0
        pid = str(project_id or self._current_project_id())
        now = utc_now()
        written = 0
        with self.transaction() as c:
            for ent in entities:
                etype = str(ent.get("entity_type") or "").strip()
                cid = str(ent.get("canonical_id") or "").strip()
                cval = str(ent.get("canonical_value") or "").strip()
                if not etype or not cid or not cval:
                    continue
                new_attrs = dict(ent.get("attributes") or {})
                new_prov = dict(ent.get("provenance") or {})
                row = c.execute(
                    "SELECT attributes_json, provenance_json, first_seen_run_id, first_seen_at FROM shared_normalized_entities WHERE project_id=? AND entity_type=? AND canonical_id=?",
                    (pid, etype, cid),
                ).fetchone()
                if row is None:
                    c.execute(
                        """
                        INSERT INTO shared_normalized_entities (
                            project_id, entity_type, canonical_id, canonical_value,
                            attributes_json, provenance_json, first_seen_run_id, last_seen_run_id,
                            first_seen_at, last_seen_at
                        ) VALUES (?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            pid,
                            etype,
                            cid,
                            cval,
                            json.dumps(new_attrs, sort_keys=True),
                            json.dumps(new_prov, sort_keys=True),
                            str(run_id or ""),
                            str(run_id or ""),
                            now,
                            now,
                        ),
                    )
                else:
                    try:
                        merged_attrs = json.loads(row["attributes_json"] or "{}")
                    except Exception:
                        merged_attrs = {}
                    merged_attrs.update({k: v for k, v in new_attrs.items() if v not in (None, "")})
                    try:
                        merged_prov = json.loads(row["provenance_json"] or "{}")
                    except Exception:
                        merged_prov = {}
                    for pk in ("tools", "agents", "execution_ids", "run_ids"):
                        cur_list = list(merged_prov.get(pk) or [])
                        for item in (new_prov.get(pk) or []):
                            if item and item not in cur_list:
                                cur_list.append(item)
                        merged_prov[pk] = cur_list
                    c.execute(
                        """
                        UPDATE shared_normalized_entities
                        SET attributes_json=?, provenance_json=?, last_seen_run_id=?, last_seen_at=?
                        WHERE project_id=? AND entity_type=? AND canonical_id=?
                        """,
                        (
                            json.dumps(merged_attrs, sort_keys=True),
                            json.dumps(merged_prov, sort_keys=True),
                            str(run_id or row["first_seen_run_id"] or ""),
                            now,
                            pid,
                            etype,
                            cid,
                        ),
                    )
                written += 1
        return written

    def get_shared_entities(
        self,
        *,
        project_id: str = "",
        entity_type: str = "",
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        pid = str(project_id or self._current_project_id())
        try:
            with self._conn() as c:
                if entity_type:
                    rows = c.execute(
                        "SELECT * FROM shared_normalized_entities WHERE project_id=? AND entity_type=? ORDER BY last_seen_at DESC LIMIT ?",
                        (pid, entity_type, int(limit)),
                    ).fetchall()
                else:
                    rows = c.execute(
                        "SELECT * FROM shared_normalized_entities WHERE project_id=? ORDER BY entity_type ASC, last_seen_at DESC LIMIT ?",
                        (pid, int(limit)),
                    ).fetchall()
        except sqlite3.OperationalError:
            return []
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            for col_j, key_j in (("attributes_json", "attributes"), ("provenance_json", "provenance")):
                try:
                    d[key_j] = json.loads(d.pop(col_j) or "{}")
                except Exception:
                    d[key_j] = {}
            out.append(d)
        return out

    def get_shared_entity_counts(self, *, project_id: str = "") -> dict[str, int]:
        pid = str(project_id or self._current_project_id())
        counts: dict[str, int] = {}
        try:
            with self._conn() as c:
                rows = c.execute(
                    "SELECT entity_type, COUNT(*) AS cnt FROM shared_normalized_entities WHERE project_id=? GROUP BY entity_type",
                    (pid,),
                ).fetchall()
                for r in rows:
                    counts[str(r["entity_type"])] = int(r["cnt"])
        except sqlite3.OperationalError:
            return {}
        return counts

    def record_normalized_tool_records(
        self,
        *,
        exec_id: str,
        tool_id: str,
        agent_id: str,
        bundle: dict[str, list[dict[str, Any]]],
        project_id: str = "",
        run_id: str = "",
    ) -> int:
        pid = str(project_id or self._current_project_id())
        now = utc_now()
        total = 0
        with self.transaction() as c:
            for rtype, items in (bundle or {}).items():
                if not isinstance(items, list):
                    continue
                for idx, payload in enumerate(items):
                    rid = f"NTR-{exec_id}-{rtype[:6].upper()}-{idx:04d}"
                    c.execute(
                        """
                        INSERT OR REPLACE INTO normalized_tool_records (
                            record_id, project_id, run_id, exec_id, tool_id, agent_id,
                            record_type, payload_json, created_at
                        ) VALUES (?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            rid,
                            pid,
                            str(run_id or ""),
                            str(exec_id),
                            str(tool_id),
                            str(agent_id),
                            str(rtype),
                            json.dumps(payload, sort_keys=True),
                            now,
                        ),
                    )
                    total += 1
        return total

    def get_normalized_tool_records(
        self,
        *,
        project_id: str = "",
        record_type: str = "",
        exec_id: str = "",
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        pid = str(project_id or self._current_project_id())
        clauses = ["project_id=?"]
        params: list[Any] = [pid]
        if record_type:
            clauses.append("record_type=?")
            params.append(record_type)
        if exec_id:
            clauses.append("exec_id=?")
            params.append(exec_id)
        params.append(int(limit))
        try:
            with self._conn() as c:
                rows = c.execute(
                    f"SELECT * FROM normalized_tool_records WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT ?",
                    tuple(params),
                ).fetchall()
        except sqlite3.OperationalError:
            return []
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                d["payload"] = json.loads(d.pop("payload_json") or "{}")
            except Exception:
                d["payload"] = {}
            out.append(d)
        return out

    def upsert_cli_scheduler_job(self, job: dict[str, Any]) -> dict[str, Any]:
        jid = str(job.get("job_id") or new_id("JOB"))
        pid = str(job.get("project_id") or self._current_project_id())
        now = utc_now()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO cli_tool_scheduler_jobs (
                    job_id, scheduler_id, project_id, run_id, tool_id, agent_id,
                    target, execution_mode, argv_json, dependencies_json, dedup_key,
                    priority, max_retries, attempt_count, status, exec_id, error_reason,
                    result_json, created_at, started_at, completed_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(job_id) DO UPDATE SET
                    attempt_count=excluded.attempt_count,
                    status=excluded.status,
                    exec_id=excluded.exec_id,
                    error_reason=excluded.error_reason,
                    result_json=excluded.result_json,
                    started_at=CASE WHEN excluded.started_at != '' THEN excluded.started_at ELSE cli_tool_scheduler_jobs.started_at END,
                    completed_at=excluded.completed_at
                """,
                (
                    jid,
                    str(job.get("scheduler_id") or "SCHED-DEFAULT"),
                    pid,
                    str(job.get("run_id") or ""),
                    str(job.get("tool_id") or ""),
                    str(job.get("agent_id") or ""),
                    str(job.get("target") or ""),
                    str(job.get("execution_mode") or "authorized_low_impact"),
                    json.dumps(list(job.get("argv") or [])),
                    json.dumps(list(job.get("dependencies") or [])),
                    str(job.get("dedup_key") or ""),
                    int(job.get("priority") if job.get("priority") is not None else 50),
                    int(job.get("max_retries") or 0),
                    int(job.get("attempt_count") or 0),
                    str(job.get("status") or "queued"),
                    str(job.get("exec_id") or ""),
                    str(job.get("error_reason") or ""),
                    json.dumps(job.get("result") or {}),
                    str(job.get("created_at") or now),
                    str(job.get("started_at") or ""),
                    str(job.get("completed_at") or ""),
                ),
            )
        out = dict(job)
        out["job_id"] = jid
        return out

    def get_cli_scheduler_jobs(
        self,
        *,
        project_id: str = "",
        scheduler_id: str = "",
        status: str = "",
    ) -> list[dict[str, Any]]:
        pid = str(project_id or self._current_project_id())
        clauses = ["project_id=?"]
        params: list[Any] = [pid]
        if scheduler_id:
            clauses.append("scheduler_id=?")
            params.append(scheduler_id)
        if status:
            clauses.append("status=?")
            params.append(status)
        try:
            with self._conn() as c:
                rows = c.execute(
                    f"SELECT * FROM cli_tool_scheduler_jobs WHERE {' AND '.join(clauses)} ORDER BY priority DESC, created_at ASC",
                    tuple(params),
                ).fetchall()
        except sqlite3.OperationalError:
            return []
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            for sc, dk, df in (
                ("argv_json", "argv", []),
                ("dependencies_json", "dependencies", []),
                ("result_json", "result", {}),
            ):
                try:
                    d[dk] = json.loads(d.pop(sc) or json.dumps(df))
                except Exception:
                    d[dk] = df
            out.append(d)
        return out

    def save_cli_scheduler_checkpoint(self, cp: dict[str, Any]) -> None:
        sid = str(cp.get("scheduler_id") or "SCHED-DEFAULT")
        pid = str(cp.get("project_id") or self._current_project_id())
        with self._conn() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO cli_tool_scheduler_checkpoints (
                    scheduler_id, project_id, run_id, state, paused, cancelled,
                    counters_json, job_order_json, updated_at
                ) VALUES (?,?,?,?,?,?,?,?,?)
                """,
                (
                    sid,
                    pid,
                    str(cp.get("run_id") or ""),
                    str(cp.get("state") or "idle"),
                    1 if cp.get("paused") else 0,
                    1 if cp.get("cancelled") else 0,
                    json.dumps(cp.get("counters") or {}),
                    json.dumps(list(cp.get("job_order") or [])),
                    utc_now(),
                ),
            )

    def load_cli_scheduler_checkpoint(self, scheduler_id: str, *, project_id: str = "") -> dict[str, Any] | None:
        pid = str(project_id or self._current_project_id())
        try:
            with self._conn() as c:
                row = c.execute(
                    "SELECT * FROM cli_tool_scheduler_checkpoints WHERE scheduler_id=? AND project_id=?",
                    (scheduler_id, pid),
                ).fetchone()
        except sqlite3.OperationalError:
            return None
        if row is None:
            return None
        d = dict(row)
        d["paused"] = bool(d.get("paused"))
        d["cancelled"] = bool(d.get("cancelled"))
        try:
            d["counters"] = json.loads(d.pop("counters_json") or "{}")
        except Exception:
            d["counters"] = {}
        try:
            d["job_order"] = json.loads(d.pop("job_order_json") or "[]")
        except Exception:
            d["job_order"] = []
        return d

    # ==========================================================================
    # Phase 4.9.1 — Dynamic Target Profile, Hypotheses, Coverage & Telemetry DB
    # ==========================================================================

    def save_dynamic_target_profile(self, profile: dict[str, Any], *, project_id: str = "", run_id: str = "") -> None:
        pid = str(project_id or self._current_project_id())
        with self._conn() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO dynamic_target_profiles (project_id, run_id, profile_json, updated_at)
                VALUES (?,?,?,?)
                """,
                (pid, str(run_id or ""), json.dumps(profile, sort_keys=True), utc_now()),
            )

    def load_dynamic_target_profile(self, *, project_id: str = "") -> dict[str, Any] | None:
        pid = str(project_id or self._current_project_id())
        try:
            with self._conn() as c:
                row = c.execute("SELECT profile_json FROM dynamic_target_profiles WHERE project_id=?", (pid,)).fetchone()
        except sqlite3.OperationalError:
            return None
        if not row:
            return None
        try:
            return json.loads(row["profile_json"] or "{}")
        except Exception:
            return None

    def upsert_structured_hypothesis_v491(self, hyp: dict[str, Any], *, project_id: str = "", run_id: str = "") -> dict[str, Any]:
        hid = str(hyp.get("hypothesis_id") or new_id("HYP"))
        pid = str(project_id or hyp.get("project_id") or self._current_project_id())
        now = utc_now()
        rec = dict(hyp)
        rec["hypothesis_id"] = hid
        rec["project_id"] = pid
        with self._conn() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO structured_hypotheses_v491 (
                    hypothesis_id, project_id, run_id, associated_asset, security_control,
                    applicable_methodology, confidence_level, verification_status,
                    final_disposition, payload_json, updated_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    hid,
                    pid,
                    str(run_id or hyp.get("run_id") or ""),
                    str(hyp.get("associated_asset") or ""),
                    str(hyp.get("security_control_under_assessment") or ""),
                    str(hyp.get("applicable_methodology") or ""),
                    float(hyp.get("confidence_level") or 0.0),
                    str(hyp.get("verification_status") or "UNVERIFIED"),
                    str(hyp.get("final_disposition") or "OPEN"),
                    json.dumps(rec, sort_keys=True),
                    now,
                ),
            )
        return rec

    def get_structured_hypotheses_v491(self, *, project_id: str = "", disposition: str = "") -> list[dict[str, Any]]:
        pid = str(project_id or self._current_project_id())
        try:
            with self._conn() as c:
                if disposition:
                    rows = c.execute(
                        "SELECT payload_json FROM structured_hypotheses_v491 WHERE project_id=? AND final_disposition=? ORDER BY updated_at DESC",
                        (pid, disposition),
                    ).fetchall()
                else:
                    rows = c.execute(
                        "SELECT payload_json FROM structured_hypotheses_v491 WHERE project_id=? ORDER BY updated_at DESC",
                        (pid,),
                    ).fetchall()
        except sqlite3.OperationalError:
            return []
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                out.append(json.loads(r["payload_json"] or "{}"))
            except Exception:
                continue
        return out

    def upsert_standards_coverage_rows(self, rows_data: list[dict[str, Any]], *, project_id: str = "") -> int:
        if not rows_data:
            return 0
        pid = str(project_id or self._current_project_id())
        now = utc_now()
        with self.transaction() as c:
            for r in rows_data:
                c.execute(
                    """
                    INSERT OR REPLACE INTO standards_coverage_matrix (
                        project_id, category_or_methodology, coverage_state,
                        standard_refs_json, evidence_refs_json, reason, updated_at
                    ) VALUES (?,?,?,?,?,?,?)
                    """,
                    (
                        pid,
                        str(r.get("category_or_methodology") or ""),
                        str(r.get("coverage_state") or "NOT_ASSESSED"),
                        json.dumps(list(r.get("standard_refs") or [])),
                        json.dumps(list(r.get("evidence_refs") or [])),
                        str(r.get("reason") or ""),
                        now,
                    ),
                )
        return len(rows_data)

    def get_standards_coverage_matrix(self, *, project_id: str = "") -> list[dict[str, Any]]:
        pid = str(project_id or self._current_project_id())
        try:
            with self._conn() as c:
                rows = c.execute(
                    "SELECT * FROM standards_coverage_matrix WHERE project_id=? ORDER BY category_or_methodology ASC",
                    (pid,),
                ).fetchall()
        except sqlite3.OperationalError:
            return []
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            for sc, dk in (("standard_refs_json", "standard_refs"), ("evidence_refs_json", "evidence_refs")):
                try:
                    d[dk] = json.loads(d.pop(sc) or "[]")
                except Exception:
                    d[dk] = []
            d["applicable"] = str(d.get("coverage_state") or "") != "NOT_APPLICABLE"
            out.append(d)
        return out

    def record_reasoning_decision_telemetry(self, rec: dict[str, Any], *, project_id: str = "", run_id: str = "") -> dict[str, Any]:
        did = str(rec.get("decision_id") or new_id("DEC"))
        pid = str(project_id or rec.get("project_id") or self._current_project_id())
        now = str(rec.get("created_at") or utc_now())
        full_rec = dict(rec)
        full_rec["decision_id"] = did
        full_rec["project_id"] = pid
        full_rec["created_at"] = now
        with self._conn() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO reasoning_decision_telemetry (
                    decision_id, project_id, run_id, current_objective, current_agent,
                    selected_methodology, selected_tool, concise_rationale, evidence_refs_json,
                    hypothesis_status, tool_execution_status, policy_decision, remaining_budget,
                    coverage_progress, verification_progress, completion_state, payload_json, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    did,
                    pid,
                    str(run_id or rec.get("run_id") or ""),
                    str(rec.get("current_assessment_objective") or ""),
                    str(rec.get("current_agent") or "AG-01"),
                    str(rec.get("selected_methodology") or ""),
                    str(rec.get("selected_tool") or ""),
                    str(rec.get("concise_selection_rationale") or ""),
                    json.dumps(list(rec.get("supporting_evidence_references") or [])),
                    str(rec.get("current_hypothesis_status") or ""),
                    str(rec.get("tool_execution_status") or ""),
                    str(rec.get("policy_decision") or ""),
                    int(rec.get("remaining_execution_budget") or 0),
                    str(rec.get("coverage_progress") or ""),
                    str(rec.get("verification_progress") or ""),
                    str(rec.get("completion_state") or ""),
                    json.dumps(full_rec, sort_keys=True),
                    now,
                ),
            )
        return full_rec

    def get_reasoning_decision_telemetry(self, *, project_id: str = "", limit: int = 150) -> list[dict[str, Any]]:
        pid = str(project_id or self._current_project_id())
        try:
            with self._conn() as c:
                rows = c.execute(
                    "SELECT payload_json FROM reasoning_decision_telemetry WHERE project_id=? ORDER BY created_at DESC LIMIT ?",
                    (pid, int(limit)),
                ).fetchall()
        except sqlite3.OperationalError:
            return []
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                out.append(json.loads(r["payload_json"] or "{}"))
            except Exception:
                continue
        return out


import threading

_PROJECTS_LIST_CACHE_LOCK = threading.Lock()
_PROJECTS_LIST_CACHE: dict[str, tuple[float, tuple[int, int], list[dict[str, Any]]]] = {}


def list_all_projects() -> list[dict[str, Any]]:
    """
    Read-only enumeration of enterprise projects without mutating SQLite `state.db`
    or project directory mtimes (prevents WAL checkpoint write-side mtime shuffling).
    """
    if not PROJECTS_ROOT.is_dir():
        return []
    root_key = str(PROJECTS_ROOT.resolve())
    pdirs: list[tuple[float, Path]] = []
    max_mtime_ns = 0
    for child in PROJECTS_ROOT.iterdir():
        if not child.is_dir() or child.name.startswith("_"):
            continue
        db_p = child / "state.db"
        if not db_p.is_file():
            continue
        try:
            st = db_p.stat()
            if st.st_mtime_ns > max_mtime_ns:
                max_mtime_ns = st.st_mtime_ns
            pdirs.append((st.st_mtime, child))
        except OSError:
            continue

    sig = (len(pdirs), max_mtime_ns)
    now_m = time.monotonic()
    with _PROJECTS_LIST_CACHE_LOCK:
        hit = _PROJECTS_LIST_CACHE.get(root_key)
        if hit is not None and (now_m - hit[0]) < 3.0 and hit[1] == sig:
            return [dict(p) for p in hit[2]]

    pdirs.sort(key=lambda item: item[0], reverse=True)
    out: list[dict[str, Any]] = []
    for db_mtime, child in pdirs:
        store = AssessmentStateStore(child, read_only=True)
        proj = store.load_project()
        if proj:
            proj = dict(proj)
            proj["project_dir"] = str(child)
            proj["completed_phases"] = sorted(store.completed_phase_ids())
            ts_str = str(proj.get("updated_at") or proj.get("created_at") or "").strip()
            sort_ts = db_mtime
            if ts_str:
                try:
                    sort_ts = datetime.datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()
                except ValueError:
                    sort_ts = db_mtime
            proj["_sort_ts"] = sort_ts
            out.append(proj)

    out.sort(key=lambda p: float(p.pop("_sort_ts", 0.0)), reverse=True)
    with _PROJECTS_LIST_CACHE_LOCK:
        _PROJECTS_LIST_CACHE[root_key] = (time.monotonic(), sig, [dict(p) for p in out])
    return out
