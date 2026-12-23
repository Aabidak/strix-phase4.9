#!/usr/bin/env python3
"""Regression tests for Web Dashboard parity, CTF:* resolution, AbortError safety,
idle token coherence, and stale documentation job reconciliation.
"""
from __future__ import annotations

import datetime
import json
import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest


def _create_minimal_state_db(pdir: Path, project_id: str, run_id: str, native_run_name: str) -> None:
    pdir.mkdir(parents=True, exist_ok=True)
    dbp = pdir / "state.db"
    con = sqlite3.connect(str(dbp))
    try:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS projects (
                project_id TEXT PRIMARY KEY,
                manifest_json TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL DEFAULT 'completed'
            );
            CREATE TABLE IF NOT EXISTS assessment_runs (
                run_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'completed',
                native_run_name TEXT DEFAULT '',
                native_run_dir TEXT DEFAULT '',
                started_at TEXT DEFAULT '',
                ended_at TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS run_findings (
                finding_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                project_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'medium',
                cwe TEXT DEFAULT '',
                endpoint TEXT DEFAULT '/',
                classification TEXT DEFAULT 'Not_Verified',
                verification_state TEXT DEFAULT 'NOT_VERIFIED',
                raw_json TEXT DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS verification_records (
                verification_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                run_id TEXT DEFAULT '',
                target_type TEXT DEFAULT 'finding',
                target_id TEXT NOT NULL,
                endpoint TEXT DEFAULT '/',
                original_agent TEXT DEFAULT '',
                verifier_agent TEXT DEFAULT '',
                verdict TEXT DEFAULT '',
                resulting_state TEXT DEFAULT '',
                reproduced INTEGER DEFAULT 0,
                independent_verified INTEGER DEFAULT 0,
                independent_evidence_refs TEXT DEFAULT '[]',
                observed_behavior TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                seal_sha256 TEXT DEFAULT '',
                created_at TEXT DEFAULT ''
            );
            """
        )
        con.execute(
            "INSERT INTO projects(project_id, manifest_json, status) VALUES (?, ?, 'completed')",
            (project_id, json.dumps({"project_id": project_id, "primary_domain": "lab.local"})),
        )
        con.execute(
            "INSERT INTO assessment_runs(run_id, project_id, status, native_run_name, native_run_dir) VALUES (?, ?, 'completed', ?, ?)",
            (run_id, project_id, native_run_name, f"/tmp/{native_run_name}"),
        )
        con.execute(
            """INSERT INTO run_findings
               (finding_id, run_id, project_id, title, severity, cwe, endpoint, classification, verification_state, raw_json)
               VALUES ('vuln-0001', ?, ?, 'SQL Injection (LAB-001)', 'high', 'CWE-89', '/c/LAB-001/', 'Not_Verified', 'NOT_VERIFIED', ?)""",
            (
                run_id,
                project_id,
                json.dumps({
                    "id": "vuln-0001",
                    "finding_id": "vuln-0001",
                    "title": "SQL Injection (LAB-001)",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "endpoint": "/c/LAB-001/",
                    "agent_name": "Worker-LAB-001",
                }),
            ),
        )
        con.commit()
    finally:
        con.close()


def _create_ctf_state_db(pdir: Path, ctf_id: str) -> None:
    pdir.mkdir(parents=True, exist_ok=True)
    dbp = pdir / "ctf_state.db"
    con = sqlite3.connect(str(dbp))
    try:
        con.executescript(
            """
            CREATE TABLE ctf_challenges (
                challenge_id TEXT PRIMARY KEY,
                project_id TEXT,
                title TEXT,
                description TEXT,
                category TEXT,
                status TEXT,
                target_url TEXT,
                started_at TEXT,
                completed_at TEXT
            );
            CREATE TABLE ctf_tasks (
                task_id TEXT PRIMARY KEY,
                challenge_id TEXT,
                specialist_id TEXT,
                specialist_name TEXT,
                status TEXT,
                genuinely_executed INTEGER DEFAULT 1
            );
            CREATE TABLE ctf_flag_candidates (
                candidate_id TEXT PRIMARY KEY,
                challenge_id TEXT,
                value TEXT,
                source_location TEXT,
                discovery_method TEXT,
                validation_status TEXT,
                validation_reason TEXT,
                confidence REAL DEFAULT 0.99,
                created_at TEXT,
                updated_at TEXT
            );
            CREATE TABLE ctf_evidence (
                evidence_id TEXT PRIMARY KEY,
                challenge_id TEXT,
                kind TEXT,
                source TEXT,
                sha256 TEXT,
                content_preview TEXT,
                file_path TEXT,
                created_at TEXT
            );
            CREATE TABLE ctf_tool_executions (
                exec_id TEXT PRIMARY KEY,
                challenge_id TEXT,
                specialist_id TEXT,
                tool_name TEXT,
                command_preview TEXT,
                exit_code INTEGER,
                created_at TEXT
            );
            """
        )
        con.execute(
            "INSERT INTO ctf_challenges VALUES ('CHAL-1', ?, 'Guided Cipher', 'Decode text', 'cryptography', 'solved_validated', '', '2026-12-21T10:00:00Z', '2026-12-21T10:01:00Z')",
            (ctf_id,),
        )
        con.execute(
            "INSERT INTO ctf_tasks VALUES ('CTFTK-1', 'CHAL-1', 'CTF-02', 'Cryptography-Analyst', 'completed', 1)"
        )
        con.execute(
            "INSERT INTO ctf_flag_candidates VALUES ('FLAG-1', 'CHAL-1', 'CTF{synthetic_unit_test_flag_ok}', 'input.txt:base64', 'decode', 'VALID', 'Confirmed against blind oracle.', 0.99, '2026-12-21T10:00:50Z', '2026-12-21T10:00:50Z')"
        )
        con.execute(
            "INSERT INTO ctf_evidence VALUES ('CTFEV-1', 'CHAL-1', 'tool_file', 'file input.txt', 'abc123', 'ASCII text', '/tmp/input.txt', '2026-12-21T10:00:10Z')"
        )
        con.commit()
    finally:
        con.close()


def test_bound_ctf_session_reconciles_in_accuracy_snapshot_and_stays_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ctf.session_documentation import CTFSessionDocumentationManager
    from enterprise.state import AssessmentStateStore
    from nexus.canonical_counts import get_canonical_project_findings
    from nexus.finding_accuracy import IndependentVerificationGuard

    strix_home = tmp_path / "strix_home"
    desktop_dir = tmp_path / "desktop"
    pdir = strix_home / "ctf_projects" / "PRJ-UNIT1"
    run_dir = strix_home / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    _create_minimal_state_db(pdir, "PRJ-UNIT1", "RUN-UNIT1", "native-lab-run")

    (run_dir / "ctf_session_bindings.json").write_text(
        json.dumps({"native-lab-run": "Unit_CTF_Session"}), encoding="utf-8"
    )
    monkeypatch.setenv("STRIX_CTF_HOME", str(strix_home))
    monkeypatch.setenv("STRIX_CTF_DESKTOP_DIR", str(desktop_dir))
    monkeypatch.setenv("STRIX_PROJECTS_ROOT", str(strix_home / "ctf_projects"))

    fake_session = {
        "session_name": "Unit_CTF_Session",
        "challenges": [
            {
                "challenge_id": "LAB-001",
                "title": "SQL Injection (LAB-001)",
                "category_folder": "SQL_Injection",
                "contributor_id": "Worker-LAB-001",
                "verifier_id": "AG-12-Verifier",
                "verification_status": "SOLVED_VERIFIED",
                "report_file": "02_Challenge_Writeups/Solved_Verified/LAB-001.md",
                "recorded_at_utc": "2026-12-22T01:00:00Z",
                "verification": {
                    "verifier_id": "AG-12-Verifier",
                    "verified_at_utc": "2026-12-22T01:00:00Z",
                    "ledger_entry_hash": "a" * 64,
                    "flag_masked": "CTF{sy****ok}",
                    "reasons": ["Platform acceptance receipt verified for CTF{synthetic_secret_do_not_expose}."],
                },
            },
            {
                "challenge_id": "LAB-002",
                "title": "Command Injection (CWE-78) (LAB-002)",
                "category_folder": "Command_Injection",
                "contributor_id": "Worker-LAB-002",
                "verifier_id": "AG-12-Verifier",
                "verification_status": "SOLVED_VERIFIED",
                "report_file": "02_Challenge_Writeups/Solved_Verified/LAB-002.md",
                "tools_used": ["curl", "python3"],
                "recorded_at_utc": "2026-12-22T01:05:00Z",
                "verification": {
                    "verifier_id": "AG-12-Verifier",
                    "verified_at_utc": "2026-12-22T01:05:00Z",
                    "ledger_entry_hash": "b" * 64,
                    "flag_masked": "CTF{cm****ok}",
                    "reasons": ["Verified CTF{synthetic_raw_token_must_redact}."],
                },
            },
            {
                "challenge_id": "LAB-003",
                "title": "Pending Candidate (LAB-003)",
                "category_folder": "XSS",
                "contributor_id": "Worker-LAB-003",
                "verification_status": "FLAG_UNVERIFIED",
                "report_file": "02_Challenge_Writeups/Unsolved_Or_In_Progress/LAB-003.md",
                "recorded_at_utc": "2026-12-22T01:10:00Z",
                "verification": {"flag_masked": "CTF{pe****nd}"},
            },
        ],
    }

    with patch.object(CTFSessionDocumentationManager, "get_session", return_value=fake_session):
        store = AssessmentStateStore(pdir, read_only=True)
        snap = IndependentVerificationGuard(store, run_id="RUN-UNIT1").get_accuracy_snapshot(
            findings_offset=0, findings_limit=50
        )
        assert snap["total_unique_findings"] == 3
        assert snap["findings_independently_verified"] == 2
        assert snap["verification_states_8_counts"]["verified"] == 2
        assert snap["verification_states_8_counts"]["not_verified"] == 1
        assert snap["raw_findings_count"] >= 3
        # Verify synthetic raw CTF{...} values were redacted
        blob = json.dumps(snap["findings"])
        assert "synthetic_raw_token_must_redact" not in blob
        assert "synthetic_secret_do_not_expose" not in blob
        # Verify findings_limit=0 returns metadata with empty findings list
        snap_meta = IndependentVerificationGuard(store, run_id="RUN-UNIT1").get_accuracy_snapshot(
            findings_limit=0
        )
        assert snap_meta["total_unique_findings"] == 3
        assert snap_meta["findings_independently_verified"] == 2
        assert snap_meta["findings"] == []

        # Verify canonical_counts stays 100% idempotent (no double-counting!)
        canon = get_canonical_project_findings(pdir, "PRJ-UNIT1")
        assert canon["canonical_unique_total"] == 3
        assert canon["buckets"]["confirmed"] == 2
        assert canon["buckets"]["unverified"] == 1


def test_ctf_workspace_parity_across_telemetry_and_canonical_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nexus import ctf_brain_graph
    from nexus.canonical_counts import get_canonical_project_findings
    from nexus.finding_accuracy import validate_verification_record_integrity

    proj_root = tmp_path / "ctf_projects"
    ctf_dir = proj_root / "CTF-WS-UNIT"
    _create_ctf_state_db(ctf_dir, "CTF-WS-UNIT")
    monkeypatch.setenv("STRIX_PROJECTS_ROOT", str(proj_root))
    monkeypatch.setattr(ctf_brain_graph, "CTF_PROJECTS_ROOT", proj_root)

    ctx = ctf_brain_graph.load_ctf_project_context_for_telemetry("CTF:CTF-WS-UNIT")
    assert ctx["available"] is True
    assert len(ctx["findings"]) == 1
    assert len(ctx["verification_records"]) == 1
    chk = validate_verification_record_integrity(
        ctx["verification_records"][0], finding=ctx["findings"][0]
    )
    assert chk["valid"] is True, f"Sealed CTF verification record failed integrity: {chk}"
    assert "synthetic_unit_test_flag_ok" not in json.dumps(ctx["findings"])

    canon = get_canonical_project_findings(ctf_dir, "CTF:CTF-WS-UNIT")
    assert canon["available"] is True
    assert canon["source"] == "ctf_state_db"
    assert canon["canonical_unique_total"] == 1
    assert canon["buckets"]["confirmed"] == 1


def test_api_tokens_live_idle_session_vs_all_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi import APIRouter
    from nexus import enterprise_ui_api

    fake_tok = {
        "session": {"prompt": 0, "completion": 0, "cached": 0, "calls": 0},
        "lifetime": {"calls": 100},
        "total_requests": 21758,
        "total_failovers": 3952,
        "providers": [],
        "models": [],
        "recent": [],
        "active_model": "standby",
        "ready_models": 4,
        "total_models": 10,
    }
    fake_st = {
        "queue": [],
        "reliability_accounting": {
            "production_successful_completions": 27547,
            "provider_failed_attempts_cooldown": 6165,
            "failover_chains_succeeded": 3952,
        },
    }
    fake_hist = {
        "runs": [
            {
                "day": "2026-12-22",
                "start_time": "2026-12-22T00:00:00Z",
                "input_tokens": 1000000,
                "output_tokens": 25000,
                "cached_tokens": 600000,
                "requests": 42,
                "reasoning_tokens": None,
            }
        ],
        "daily": {},
        "total_runs": 1,
        "tokens_historical": {"input_tokens": 1000000, "output_tokens": 25000},
    }
    router = APIRouter()
    monkeypatch.setattr(enterprise_ui_api, "_fetch_router_json", lambda path, timeout=2.0: fake_tok if path == "/tokens" else fake_st)
    monkeypatch.setattr(enterprise_ui_api, "_scan_historical_runs", lambda bypass_cache=False: fake_hist)
    enterprise_ui_api.create_enterprise_ui_router(resolve_store_fn=None)
    # Register fresh router to grab the endpoint callable
    api_router = enterprise_ui_api.create_enterprise_ui_router(resolve_store_fn=None)
    ep = next(r.endpoint for r in api_router.routes if getattr(r, "path", "") == "/api/ui/tokens-live")

    sess_res = ep(time_range="session", fresh=True)
    assert sess_res["has_active_session_tokens"] is False
    assert sess_res["historical_total_tokens"] == 1025000
    assert sess_res["summary"]["total_tokens"] == 0
    assert sess_res["summary"]["total_requests"] == 0
    assert sess_res["summary"]["successful_requests"] == 0
    assert sess_res["summary"]["failed_requests"] == 0
    assert sess_res["summary"]["failovers"] == 0
    assert sess_res["summary"]["lifetime_successful_requests"] == 27547

    all_res = ep(time_range="all", fresh=True)
    assert all_res["summary"]["total_tokens"] == 1025000
    assert all_res["summary"]["total_requests"] == 42
    assert all_res["summary"]["cache_hit_pct"] == 60.0


def test_lifecycle_engine_reconciles_only_stale_inflight_jobs(tmp_path: Path) -> None:
    from nexus.doc_platform.lifecycle_engine import DocumentationLifecycleEngine

    eng = DocumentationLifecycleEngine(state_root=tmp_path / "doc_state")
    stale_id, _, _ = eng.create_or_get_job(
        project_id="PRJ-T", run_id="R1", profile_id="executive_summary",
        appearance_id="enterprise_navy", trigger_source="manual",
        snapshot_sha256="1" * 64, document_version=1,
    )
    active_id, _, _ = eng.create_or_get_job(
        project_id="PRJ-T", run_id="R1", profile_id="complete_technical",
        appearance_id="enterprise_navy", trigger_source="manual",
        snapshot_sha256="2" * 64, document_version=1,
    )
    eng._transition_job(stale_id, "RENDERING")
    eng._transition_job(active_id, "RENDERING")

    old_ts = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=2)).isoformat()
    con = eng._connect_jobs()
    try:
        con.execute("UPDATE doc_jobs SET updated_at_utc=? WHERE job_id IN (?, ?)", (old_ts, stale_id, active_id))
        con.commit()
    finally:
        con.close()

    with eng._active_jobs_lock:
        eng._active_job_ids.add(active_id)
    try:
        jobs = eng.list_jobs(project_id="PRJ-T", limit=10)
    finally:
        with eng._active_jobs_lock:
            eng._active_job_ids.discard(active_id)

    by_id = {j["job_id"]: j for j in jobs}
    assert by_id[stale_id]["state"] == "INTERRUPTED"
    assert by_id[stale_id]["error_message"] == "stale_inflight_job_interrupted"
    assert by_id[active_id]["state"] == "RENDERING"


def test_frontend_abort_safety_and_cache_buster_invariants() -> None:
    root = Path(__file__).resolve().parent.parent
    app_js = (root / "enterprise_ui" / "app.js").read_text(encoding="utf-8")
    docs_js = (root / "enterprise_ui" / "docs-studio.js").read_text(encoding="utf-8")
    p694_js = (root / "enterprise_ui" / "p694-enhancements.js").read_text(encoding="utf-8")
    idx_html = (root / "enterprise_ui" / "index.html").read_text(encoding="utf-8")

    assert "function _isAbortErr(" in app_js
    assert "function _nonAbort(" in app_js
    assert "fgRenderBusy: false" in app_js
    assert "findings_limit=0" in app_js
    assert "tokenRangeUserSelected: false" in app_js
    assert "window.StrixDocsStudio.dispose()" in app_js
    assert "app.js?v=1.0.6" in idx_html
    assert "docs-studio.js?v=1.0.5" in app_js
    assert "p694-enhancements.js?v=1.0.5" in app_js
    assert "const _catchDoc = (fb) =>" in docs_js
    assert "report-designer.js?v=1.0.5" in docs_js
    assert "function _isAbortErr(" in p694_js
    assert "function _isStaleCtx(" in p694_js
