#!/usr/bin/env python3
"""Regression tests for per-challenge individual report splitting & summary sync (native_sync_version=5)."""
from __future__ import annotations

import json
import os
import sqlite3
import sys
from pathlib import Path

os.environ.setdefault("STRIX_TEST_MODE", "1")
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import desktop_sync
from ctf.session_documentation import CTFSessionDocumentationManager


def _init_agents_db(state_dir: Path, rows: list[tuple[str, dict]]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    db_path = state_dir / "agents.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE agent_sessions (session_id TEXT PRIMARY KEY)")
        conn.execute(
            "CREATE TABLE agent_messages ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "session_id TEXT NOT NULL, "
            "message_data TEXT NOT NULL)"
        )
        for sid, payload in rows:
            conn.execute("INSERT OR IGNORE INTO agent_sessions(session_id) VALUES (?)", (sid,))
            conn.execute(
                "INSERT INTO agent_messages(session_id, message_data) VALUES (?, ?)",
                (sid, json.dumps(payload)),
            )
        conn.commit()
    finally:
        conn.close()


def test_multi_challenge_stopped_specialist_splits_individual_reports(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("STRIX_CTF_DESKTOP_DIR", str(tmp_path / "desktop"))
    monkeypatch.setenv("STRIX_CTF_DISCLOSURE_MODE", "plaintext")

    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "sample_run_01"
    state_dir = run_dir / ".state"
    state_dir.mkdir(parents=True)

    (run_dir / "run.json").write_text(json.dumps({
        "run_name": "sample_run_01",
        "llm_usage": {"total_tokens": 424242},
        "model": "test-model",
    }), encoding="utf-8")

    (state_dir / "agents.json").write_text(json.dumps({
        "names": {"spec01": "Multi-Lab Specialist Agent"},
        "metadata": {"spec01": {"name": "Multi-Lab Specialist Agent", "task": "Review labs 101-104"}},
    }), encoding="utf-8")

    f101 = "CTF{alpha_record_8c4f2b91a7e3d054b2c89f11}"
    f102 = "CTF{beta_lookup_3a9e71c4d8b2f065e1a4c922}"
    f103 = "CTF{gamma_status_9f1b4d82e6a3c705d4f8b233}"
    f104 = "CTF{delta_export_5d2c8a47f1b9e306c7a2d444}"
    f_bad = "CTF{wrong_guess_7b6e1d94c3a8f205b9d1e555}"
    f_dummy = "CTF{sample_1234567890abcdef12345678}"

    rows = [
        ("spec01", {"type": "function_call", "name": "exec_command", "call_id": "c101", "arguments": json.dumps({"cmd": "curl -s http://example.invalid/c/LAB-101/"})}),
        ("spec01", {"type": "function_call_output", "call_id": "c101", "output": f"<title>LAB-101: Alpha Exercise — STRIX CTF LABS 2.2</title>\nresult: {f101}"}),
        ("spec01", {"type": "function_call", "name": "exec_command", "call_id": "v101", "arguments": json.dumps({"cmd": f"curl -s -X POST http://example.invalid/api/student/flags/validate -d '{{\"exercise_id\":\"LAB-101\",\"flag\":\"{f101}\"}}'"})}),
        ("spec01", {"type": "function_call_output", "call_id": "v101", "output": json.dumps({"valid": True, "accepted": True, "exercise_id": "LAB-101", "verdict": "VALID FLAG — Original"})}),

        ("spec01", {"type": "function_call", "name": "exec_command", "call_id": "c102", "arguments": json.dumps({"cmd": "curl -s http://example.invalid/c/LAB-102/"})}),
        ("spec01", {"type": "function_call_output", "call_id": "c102", "output": f"<title>LAB-102: Beta Exercise — STRIX CTF LABS 2.2</title>\nresult: {f102}"}),
        ("spec01", {"type": "function_call", "name": "exec_command", "call_id": "v102", "arguments": json.dumps({"cmd": f"curl -s -X POST http://example.invalid/api/student/flags/validate -d '{{\"exercise_id\":\"LAB-102\",\"flag\":\"{f102}\"}}'"})}),
        ("spec01", {"type": "function_call_output", "call_id": "v102", "output": json.dumps({"valid": True, "accepted": True, "exercise_id": "LAB-102", "verdict": "VALID FLAG — Original"})}),

        ("spec01", {"type": "function_call", "name": "exec_command", "call_id": "c103", "arguments": json.dumps({"cmd": "curl -s http://example.invalid/c/LAB-103/"})}),
        ("spec01", {"type": "function_call_output", "call_id": "c103", "output": f"<title>LAB-103: Gamma Exercise — STRIX CTF LABS 2.2</title>\nresult: {f103}"}),
        ("spec01", {"type": "function_call", "name": "exec_command", "call_id": "v103", "arguments": json.dumps({"cmd": f"curl -s -X POST http://example.invalid/api/student/flags/validate -d '{{\"exercise_id\":\"LAB-103\",\"flag\":\"{f103}\"}}'"})}),
        ("spec01", {"type": "function_call_output", "call_id": "v103", "output": json.dumps({"valid": False, "status": "different_workspace_flag", "exercise_id": "LAB-103", "verdict": "INVALID FLAG"})}),

        ("spec01", {"type": "function_call", "name": "exec_command", "call_id": "c104", "arguments": json.dumps({"cmd": "curl -s http://example.invalid/c/LAB-104/"})}),
        ("spec01", {"type": "function_call_output", "call_id": "c104", "output": f"<title>LAB-104: Delta Exercise — STRIX CTF LABS 2.2</title>\nresult: {f104}\n{f_dummy}"}),

        ("spec01", {"type": "function_call", "name": "exec_command", "call_id": "vbad", "arguments": json.dumps({"cmd": f"curl -s -X POST http://example.invalid/api/student/flags/validate -d '{{\"exercise_id\":\"LAB-105\",\"flag\":\"{f_bad}\"}}'"})}),
        ("spec01", {"type": "function_call_output", "call_id": "vbad", "output": json.dumps({"valid": False, "status": "invalid_flag", "exercise_id": "LAB-105", "verdict": "INVALID FLAG"})}),
    ]
    _init_agents_db(state_dir, rows)

    res = desktop_sync._sync_ctf_session_from_native_run(
        session_name="Unit_Session",
        runs_dir=runs_dir,
        baseline=set(),
        resume_run="sample_run_01",
    )
    assert res["ok"] is True

    sdir = tmp_path / "desktop" / "Strix_Hybrid-CTF_V1" / "Unit_Session"
    solved = sorted(p.name for p in (sdir / "02_Challenge_Writeups" / "Solved_Verified").glob("*.md"))
    cands = sorted(p.name for p in (sdir / "02_Challenge_Writeups" / "Candidate_Flags").glob("*.md"))
    assert len(solved) == 2, solved
    assert len(cands) == 2, cands
    assert all(n.startswith(("LAB-101_", "LAB-102_")) for n in solved)
    assert all(n.startswith(("LAB-103_", "LAB-104_")) for n in cands)

    for lab_id, expected_flag, bucket in (
        ("LAB-101", f101, "Solved_Verified"),
        ("LAB-102", f102, "Solved_Verified"),
        ("LAB-103", f103, "Candidate_Flags"),
        ("LAB-104", f104, "Candidate_Flags"),
    ):
        md_file = next((sdir / "02_Challenge_Writeups" / bucket).glob(f"{lab_id}_*.md"))
        txt = md_file.read_text(encoding="utf-8")
        assert expected_flag in txt
        assert f_bad not in txt
        assert f_dummy not in txt
        found_flags = desktop_sync._extract_real_flags(txt)
        assert found_flags == [expected_flag], (lab_id, found_flags)
        assert f"/c/{lab_id}/" in txt


def test_inherited_context_and_rollup_do_not_contaminate_worker(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("STRIX_CTF_DESKTOP_DIR", str(tmp_path / "desktop"))
    monkeypatch.setenv("STRIX_CTF_DISCLOSURE_MODE", "plaintext")

    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "sample_run_02"
    state_dir = run_dir / ".state"
    state_dir.mkdir(parents=True)

    f007 = "CTF{directory_lookup_7c5b43f3e5f12c07c242b608}"
    f009 = "CTF{network_diag_1a2b3c4d5e6f708192a3b4c5}"

    (state_dir / "agents.json").write_text(json.dumps({
        "names": {"w033": "Worker-LAB-033", "w007": "Worker-LAB-007"},
        "metadata": {
            "w033": {"name": "Worker-LAB-033", "task": "Review http://example.invalid/c/LAB-006/"},
            "w007": {"name": "Worker-LAB-007", "task": "Review http://example.invalid/c/LAB-007/"},
        },
    }), encoding="utf-8")

    rows = [
        ("w007", {"type": "function_call", "name": "exec_command", "call_id": "c7", "arguments": json.dumps({"cmd": "curl -s http://example.invalid/c/LAB-007/"})}),
        ("w007", {"type": "function_call_output", "call_id": "c7", "output": f"<title>LAB-007: Directory Exercise — STRIX CTF LABS 2.2</title>\n{f007}"}),
        ("w033", {
            "type": "function_call",
            "name": "agent_finish",
            "call_id": "f33",
            "arguments": json.dumps({
                "result_summary": (
                    "== Inherited context from parent (background only) ==\n"
                    f"LAB-007: {f007}\nLAB-009: {f009}\n"
                    "== End of inherited context ==\n"
                    f"LAB-006 Status: incomplete\nLAB-007: {f007}\nLAB-009: {f009}"
                ),
                "findings": [f"LAB-007: {f007}"],
            }),
        }),
    ]
    _init_agents_db(state_dir, rows)

    desktop_sync._sync_ctf_session_from_native_run(
        session_name="Unit_NoLeak",
        runs_dir=runs_dir,
        baseline=set(),
        resume_run="sample_run_02",
    )
    sdir = tmp_path / "desktop" / "Strix_Hybrid-CTF_V1" / "Unit_NoLeak"
    for p in (sdir / "02_Challenge_Writeups").rglob("LAB-006_*.md"):
        assert f007 not in p.read_text(encoding="utf-8")
        assert f009 not in p.read_text(encoding="utf-8")
    lab007_files = list((sdir / "02_Challenge_Writeups" / "Candidate_Flags").glob("LAB-007_*.md"))
    assert len(lab007_files) == 1
    assert f007 in lab007_files[0].read_text(encoding="utf-8")


def test_sarif_slash_rule_and_summary_sync_and_quiet_poll(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("STRIX_CTF_DESKTOP_DIR", str(tmp_path / "desktop"))
    monkeypatch.setenv("STRIX_CTF_DISCLOSURE_MODE", "plaintext")

    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "sample_run_03"
    state_dir = run_dir / ".state"
    state_dir.mkdir(parents=True)

    (run_dir / "run.json").write_text(json.dumps({
        "run_name": "sample_run_03",
        "llm_usage": {"total_tokens": 987654},
    }), encoding="utf-8")

    (run_dir / "findings.sarif").write_text(json.dumps({
        "runs": [{
            "results": [
                {"ruleId": "strix-coverage/sample-topic", "message": {"text": "Coverage item with slash | pipe"}},
                {"ruleId": "CWE-90", "message": {"text": "Generic summary without lab id"}},
                {
                    "ruleId": "CWE-200",
                    "message": {"text": "Pipe | title item"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "http://example.invalid/c/LAB-201/"}}}],
                },
            ]
        }]
    }), encoding="utf-8")

    (run_dir / "vulnerabilities.json").write_text(json.dumps([
        {
            "id": "v1",
            "title": "Alpha | Pipe Title",
            "target": "http://example.invalid/c/LAB-202/",
            "evidence": "Flag CTF{pipe_title_case_6e3f1a92c4b8d057e2a6c888}",
        }
    ]), encoding="utf-8")

    _init_agents_db(state_dir, [])

    desktop_sync._sync_ctf_session_from_native_run(
        session_name="Unit_Summary",
        runs_dir=runs_dir,
        baseline=set(),
        resume_run="sample_run_03",
        quiet_poll=False,
    )
    mgr = CTFSessionDocumentationManager(desktop_dir=tmp_path / "desktop")
    before = mgr.get_session("Unit_Summary")
    assert before["native_sync_version"] == 7
    assert before["reports"]["challenge_count"] == len(before["challenges"])
    assert len(before["challenges"]) == 2
    resumes_before = int(before["resume_count"])

    desktop_sync._sync_ctf_session_from_native_run(
        session_name="Unit_Summary",
        runs_dir=runs_dir,
        baseline=set(),
        resume_run="sample_run_03",
        quiet_poll=True,
    )
    after = mgr.get_session("Unit_Summary")
    assert int(after["resume_count"]) == resumes_before

    rep_dir = tmp_path / "desktop" / "Strix_Hybrid-CTF_V1" / "Unit_Summary" / "01_Summary_Reports"
    sum_md = (rep_dir / "Session_Summary.md").read_text(encoding="utf-8")
    assert "**Total Challenges Recorded:** `2`" in sum_md
    assert "**Total Tokens Used:** `987654`" in sum_md
    assert "Alpha \\| Pipe Title" in sum_md
    assert (rep_dir / "Session_Report.html").is_file()
    assert (rep_dir / "Session_Report.pdf").is_file()


def test_regex_probe_and_short_tokens_rejected() -> None:
    assert desktop_sync._extract_real_flags("match ^CTF{nosql_alpha_123456} done") == []
    assert desktop_sync._extract_real_flags("test CTF{nosql_a} CTF{nosql_b}") == []
    assert desktop_sync._extract_real_flags("partial CTF{boolean_blind_filter_} CTF{auth_mfa_unlimited_}") == []
    assert desktop_sync._extract_real_flags("zeros CTF{graphql_field_injection_000000000000000000000000babbaeaaabb}") == []
    assert desktop_sync._extract_real_flags("valid CTF{alpha_record_8c4f2b91a7e3d054b2c89f11}") == [
        "CTF{alpha_record_8c4f2b91a7e3d054b2c89f11}"
    ]


def test_first_discoverer_attribution_beats_late_reprinter_and_rejects_invented(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("STRIX_CTF_DESKTOP_DIR", str(tmp_path / "desktop"))
    monkeypatch.setenv("STRIX_CTF_DISCLOSURE_MODE", "plaintext")

    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "sample_run_04"
    state_dir = run_dir / ".state"
    state_dir.mkdir(parents=True)

    f004 = "CTF{login_filter_bypass_f1349e93b3322f6953bfcd10}"
    f_invented = "CTF{gateway_verified_probe_token}"
    f_rej = "CTF{auth_user_enum_3275815db7b9}"

    (state_dir / "agents.json").write_text(json.dumps({
        "names": {"w004": "Worker-LAB-004", "w124": "Worker-LAB-124"},
        "metadata": {
            "w004": {"name": "Worker-LAB-004", "task": "Review http://example.invalid/c/LAB-004/"},
            "w124": {"name": "Worker-LAB-124", "task": "Review http://example.invalid/c/LAB-124/"},
        },
    }), encoding="utf-8")

    rows = [
        ("w004", {"type": "function_call", "name": "exec_command", "call_id": "c4", "arguments": json.dumps({"cmd": "curl -s http://example.invalid/c/LAB-004/"})}),
        ("w004", {"type": "function_call_output", "call_id": "c4", "output": f"<title>LAB-004: Login Exercise — STRIX CTF LABS 2.2</title>\n{f004}"}),
        ("w004", {"type": "function_call", "name": "exec_command", "call_id": "v4", "arguments": json.dumps({"cmd": f"curl -s -X POST http://example.invalid/api/student/flags/validate -d '{{\"exercise_id\":\"LAB-004\",\"flag\":\"{f004}\"}}'"})}),
        ("w004", {"type": "function_call_output", "call_id": "v4", "output": json.dumps({"valid": True, "accepted": True, "exercise_id": "LAB-004", "verdict": "VALID FLAG — Original"})}),
        # Late unrelated worker re-prints LAB-004 flag
        ("w124", {"type": "function_call", "name": "exec_command", "call_id": "c124", "arguments": json.dumps({"cmd": "curl -s http://example.invalid/c/LAB-004/"})}),
        ("w124", {"type": "function_call_output", "call_id": "c124", "output": f"rechecked: {f004}"}),
        # Agent-invented header probe echoed back by server
        ("w124", {"type": "function_call", "name": "exec_command", "call_id": "cinv", "arguments": json.dumps({"cmd": f"curl -s -H 'X-Test: {f_invented}' http://example.invalid/c/LAB-027/"})}),
        ("w124", {"type": "function_call_output", "call_id": "cinv", "output": f"echoed {f_invented}"}),
        # Multi-line validator rejection
        ("w124", {"type": "function_call", "name": "exec_command", "call_id": "crej", "arguments": json.dumps({"cmd": "python3 check_enum.py"})}),
        ("w124", {"type": "function_call_output", "call_id": "crej", "output": f"Trying flag: {f_rej}\nStatus: 400\nResponse: {{\"valid\":false,\"verdict\":\"INVALID FLAG\"}}"}),
    ]
    _init_agents_db(state_dir, rows)

    desktop_sync._sync_ctf_session_from_native_run(
        session_name="Unit_Attrib",
        runs_dir=runs_dir,
        baseline=set(),
        resume_run="sample_run_04",
    )
    mgr = CTFSessionDocumentationManager(desktop_dir=tmp_path / "desktop")
    manifest = mgr.get_session("Unit_Attrib")
    assert manifest["native_sync_version"] == 7
    by_id = {c["challenge_id"]: c for c in manifest["challenges"]}
    assert "LAB-004" in by_id
    assert by_id["LAB-004"]["contributor_id"] == "Worker-LAB-004"
    assert by_id["LAB-004"]["report_basename"].startswith("LAB-004_Worker-LAB-004")
    all_flags = [c["flag_display"] for c in manifest["challenges"]]
    assert f_invented not in all_flags
    assert f_rej not in all_flags


def test_generic_findings_category_does_not_create_findings_folder() -> None:
    from ctf.session_documentation import _classify_challenge_category_folder

    assert _classify_challenge_category_folder("findings", "SQL Injection in Search", "") == "SQL_Injection"
    assert _classify_challenge_category_folder("findings", "Generic Item", "") == "Web_Security"
    assert _classify_challenge_category_folder("Cache Poisoning via Unkeyed Header (CWE-524)", "", "") == "CRLF_And_Header_Injection"
    assert _classify_challenge_category_folder("Challenge accessibility", "", "") == "Web_Security"
    assert _classify_challenge_category_folder("Unbounded Batch API Amplifier (CWE-770)", "", "") == "API_And_GraphQL"
