"""
STRIX Hybrid CTF V1 (V1.0.0) [Strix_Hybrid-CTF_V1] — Final Release Regression Suite.

Covers official V1 identity, Strix_Hybrid-CTF_V1/SESSION_NAME/evidence layout,
Documentation Studio standby/active/historical hygiene, canonical 33,755 KB count,
topbar search non-truncation, zero dead self._tls, and deployment exclusions.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_v1_official_product_identity_constants_and_configs(tmp_path: Path):
    import strix_paths

    assert strix_paths.APP_NAME == "STRIX Hybrid CTF V1"
    assert strix_paths.TECHNICAL_ID == "Strix_Hybrid-CTF_V1"
    assert strix_paths.APP_VERSION == "V1.0.0"
    assert strix_paths.TERMINAL_BRANDING == "STRIX Hybrid CTF"
    assert strix_paths.DASHBOARD_NAME == "STRIX Hybrid CTF Dashboard"
    assert strix_paths.VISUAL_BRAIN_NAME == "STRIX Hybrid CTF Visual Brain"
    assert strix_paths.DEFAULT_DESKTOP_ROOT_NAME == "Strix_Hybrid-CTF_V1"

    # In fresh source-only checkouts before ./install.sh runs, materialize secret-free 0600 defaults in tmp_path
    strix_paths.ensure_default_v1_config_files(strix_home=tmp_path, template_root=REPO_ROOT)

    for rel in ("cli-config.example.json", "config/cli-config.example.json", "config/cli-config.json", "config/providers.example.json", "config/providers.json"):
        cand = REPO_ROOT / rel
        if not cand.is_file():
            cand = tmp_path / rel
        obj = json.loads(cand.read_text(encoding="utf-8"))
        assert obj["product_name"] == "STRIX Hybrid CTF V1", rel
        assert obj["technical_id"] == "Strix_Hybrid-CTF_V1", rel
        assert obj["version"] == "V1.0.0", rel

    settings_p = REPO_ROOT / "config/settings.json"
    if not settings_p.is_file():
        settings_p = tmp_path / "config/settings.json"
    settings = json.loads(settings_p.read_text(encoding="utf-8"))
    assert settings["app_name"] == "STRIX Hybrid CTF V1"
    assert settings["technical_id"] == "Strix_Hybrid-CTF_V1"
    assert settings["version"] == "V1.0.0"


def test_v1_terminal_dashboard_and_visual_brain_branding():
    out = subprocess.check_output(["bash", str(REPO_ROOT / "bin/strix"), "--help"], text=True, stderr=subprocess.STDOUT)
    assert "STRIX Hybrid CTF — STRIX Hybrid CTF V1 (V1.0.0) [Strix_Hybrid-CTF_V1]" in out
    assert "~/Desktop/Strix_Hybrid-CTF_V1/<NAME>/" in out

    dash_html = (REPO_ROOT / "enterprise_ui/index.html").read_text(encoding="utf-8")
    assert "<title>STRIX Hybrid CTF Dashboard — V1.0.0</title>" in dash_html
    assert "<strong>V1.0.0</strong>" in dash_html
    assert "search-btn-text" in dash_html and "Ctrl K" in dash_html

    vb_html = (REPO_ROOT / "visual_brain/index.html").read_text(encoding="utf-8")
    assert "<title>STRIX Hybrid CTF Visual Brain — V1.0.0</title>" in vb_html
    assert "STRIX Hybrid CTF Visual Brain" in vb_html
    assert ">V1.0.0<" in vb_html


def test_v1_session_doc_structure_lowercase_evidence_and_collision_safety(tmp_path: Path):
    from ctf.session_documentation import CTFSessionDocumentationManager
    from ctf.verification_7state import sha256_text

    mgr = CTFSessionDocumentationManager(desktop_dir=tmp_path / "Desktop")
    assert mgr.phase_root == tmp_path / "Desktop" / "Strix_Hybrid-CTF_V1"

    m1 = mgr.create_or_resume_session("Alpha_Practice")
    assert m1["product_name"] == "STRIX Hybrid CTF V1"
    assert m1["technical_id"] == "Strix_Hybrid-CTF_V1"
    assert m1["release_version"] == "V1.0.0"

    sdir = Path(m1["session_dir"])
    assert (sdir / "evidence").is_dir()
    assert not (sdir / "Evidence").exists()
    assert (sdir.stat().st_mode & 0o777) == 0o700

    # Collision protection
    with pytest.raises(FileExistsError):
        mgr.create_or_resume_session("Alpha_Practice", resume_existing=False)
    m2 = mgr.create_or_resume_session("Alpha_Practice", resume_existing=False, allow_create_unique_on_collision=True)
    assert m2["session_name"] == "Alpha_Practice_02"

    # Record genuine artifact + 3 challenge docs
    art = tmp_path / "sample.txt"
    art.write_text("benign local evidence", encoding="utf-8")
    ev_rec = mgr.record_evidence_file("Alpha_Practice", art)
    assert ev_rec["relative_path"].startswith("evidence/")

    fl = "CTF{v1_unit_test_fixture_001}"
    mgr.record_challenge_finding(
        session_name="Alpha_Practice",
        challenge_id="V1-C1",
        title="Crypto Test",
        category="crypto",
        contributor_id="CryptoAgent",
        description="Unit fixture",
        candidate_flag=fl,
        expected_flag_sha256=sha256_text(fl),
    )
    mgr.record_challenge_finding(
        session_name="Alpha_Practice",
        challenge_id="V1-C2",
        title="Forensics Test",
        category="forensics",
        contributor_id="ForensicsAgent",
        description="Unit fixture",
        inconclusive_reason="benign",
    )
    mgr.record_challenge_finding(
        session_name="Alpha_Practice",
        challenge_id="V1-C3",
        title="Web Test",
        category="web",
        contributor_id="WebAgent",
        description="Unit fixture",
        inconclusive_reason="benign",
    )
    exp = mgr.export_session_reports("Alpha_Practice")
    assert (sdir / "Challenge1_CryptoAgent.md").is_file()
    assert (sdir / "Challenge2_ForensicsAgent.md").is_file()
    assert (sdir / "Challenge3_WebAgent.md").is_file()
    assert (sdir / "Session_Summary.md").is_file()
    assert (sdir / "Session_Report.html").is_file()
    assert (sdir / "Session_Report.pdf").is_file()
    assert (sdir / "Evidence_Manifest.json").is_file()
    assert (sdir / "evidence" / "verification_ledger.jsonl").is_file()
    assert (Path(exp["report_pdf"]).stat().st_mode & 0o777) == 0o600
    assert "Strix_Hybrid-CTF_V1" in (sdir / "Session_Summary.md").read_text(encoding="utf-8")


def test_v1_docs_studio_standby_empty_active_historical_contract():
    ds_js = (REPO_ROOT / "enterprise_ui/docs-studio.js").read_text(encoding="utf-8")
    assert "_cleanSessionId" in ds_js
    assert "Standby (No Session Selected)" in ds_js
    assert "Standby — No CTF session selected." in ds_js
    assert "Standby — No Active CTF Session Selected" in ds_js
    p610 = (REPO_ROOT / "enterprise_ui/p610-visual-intel.js").read_text(encoding="utf-8")
    assert "Standby — No Active CTF Session Selected" in p610

    app_js = (REPO_ROOT / "enterprise_ui/app.js").read_text(encoding="utf-8")
    assert 's.toUpperCase() === "UNKNOWN"' in app_js
    assert "Strix_Hybrid-CTF_V1" in app_js


def test_v1_canonical_kb_count_excludes_runtime_cve_cache():
    from nexus.canonical_counts import get_canonical_kb_counts

    counts = get_canonical_kb_counts()
    assert counts["curated_documents"] == 33755
    assert counts["per_db"]["cve_cache"]["curated_docs"] == 0
    assert counts["advisory_cache_rows"] >= 0


def test_v1_topbar_search_responsive_css_no_midword_clip():
    css = (REPO_ROOT / "enterprise_ui/app.css").read_text(encoding="utf-8")
    assert ".search-btn-inner" in css
    assert "@media (max-width: 1480px)" in css


def test_v1_knowledge_retriever_has_no_tls_attr():
    from intelligence.knowledge_retrieval import CTFKnowledgeRetriever

    kr = CTFKnowledgeRetriever()
    assert not hasattr(kr, "_tls")
    kr.close()


def test_v1_cutover_runbook_exclusions_complete():
    rb = json.loads((REPO_ROOT / "assurance/cutover/CONTROLLED_CUTOVER_RUNBOOK.json").read_text(encoding="utf-8"))
    assert rb["product_name"] == "STRIX Hybrid CTF V1"
    assert rb["version"] == "V1.0.0"
    excl = set(rb["deployment_exclusions"])
    for req in ("ctf_projects", "tests", ".pytest_cache", "__pycache__", "logs", "run", "config/api_keys.env", "config/cli-config.private.json", "*.db-wal", "*.db-shm"):
        assert req in excl, f"Missing exclusion: {req}"
    st3 = next(s for s in rb["stages"] if s["stage"] == "03_install_v1_clean_copy")
    cmd = " ".join(st3["commands"])
    assert "--exclude='ctf_projects'" in cmd
    assert "--exclude='*.db-wal'" in cmd


def test_v1_api_ctf_overview_identity_and_kb_count():
    from fastapi.testclient import TestClient
    import skill_dashboard

    client = TestClient(skill_dashboard.app)
    r = client.get("/api/ctf/overview")
    assert r.status_code == 200
    data = r.json()
    assert data["product_name"] == "STRIX Hybrid CTF V1"
    assert data["technical_id"] == "Strix_Hybrid-CTF_V1"
    assert data["version"] == "V1.0.0"
    assert data["desktop_root_name"] == "Strix_Hybrid-CTF_V1"
    assert data["knowledge_base_total"] == 33755


def test_v1_call_graph_cache_writes_strictly_to_run_dir_zero_source_drift():
    import hashlib
    from nexus import phase49_utilization_tracker as trk

    seed = REPO_ROOT / "nexus" / "p49_call_graph_cache.json"
    runtime_cache = REPO_ROOT / "run" / "p49_call_graph_cache.json"
    before_sha = hashlib.sha256(seed.read_bytes()).hexdigest()
    assert trk._CALL_GRAPH_DISK_CACHE == runtime_cache
    assert trk._CALL_GRAPH_SEED_CACHE == seed

    if runtime_cache.exists():
        runtime_cache.unlink()
    trk._CALL_GRAPH_CACHE = None
    graph = trk.inspect_defensive_call_graph()
    assert isinstance(graph, dict) and len(graph) > 0
    assert runtime_cache.is_file()
    after_sha = hashlib.sha256(seed.read_bytes()).hexdigest()
    assert before_sha == after_sha, "Source-tree nexus/p49_call_graph_cache.json must never be mutated at runtime"



def test_v1_in_engine_project_prompt_and_ctf_session_sync(tmp_path: Path):
    """Verify bare interactive run.json extraction, project-name sanitization, SIGSTOP-free fallback, and 4-source desktop sync."""
    import json
    import sys
    from types import SimpleNamespace

    stage_root = str(REPO_ROOT)
    if stage_root not in sys.path:
        sys.path.insert(0, stage_root)
    import desktop_sync
    from nexus import interactive_session_bridge as isb

    # 1. Extract URL + user_instruction directly from run.json
    runs_dir = tmp_path / "strix_runs"
    rdir = runs_dir / "demo_run_001"
    (rdir / ".state").mkdir(parents=True)
    (rdir / "run.json").write_text(
        json.dumps({
            "run_name": "demo_run_001",
            "user_instruction": "Analyze http://127.0.0.1:8088/lab and recover the flag",
            "targets_info": [],
        }),
        encoding="utf-8",
    )
    (rdir / "strix.log").write_text("interactive=True\nstarted\n", encoding="utf-8")
    targets, prompt_txt = isb._extract_all_run_targets_and_prompt(rdir)
    assert "http://127.0.0.1:8088/lab" in targets
    assert "recover the flag" in prompt_txt

    # 2. Validate interactive prompt helper sanitizes whitespace, rejects traversal/URLs, and creates session immediately
    fake_desk = tmp_path / "Desktop"
    fake_desk.mkdir()
    import io

    out_buf = io.StringIO()
    in_buf = io.StringIO("https://bad.example.com\n../escape\nMy Alpha Project\n")
    sname, sdir_str = isb._interactive_prompt_for_project_name(
        desktop_override=str(fake_desk),
        target_preview="http://127.0.0.1:8088/lab",
        prompt_preview=prompt_txt,
        default_name="Fallback_Proj",
        in_stream=in_buf,
        out_stream=out_buf,
    )
    assert sname == "My_Alpha_Project"
    sdir = Path(sdir_str)
    assert sdir == fake_desk / "Strix_Hybrid-CTF_V1" / "My_Alpha_Project"
    assert (sdir / "evidence" / "Evidence_Manifest.json").is_file()
    assert (sdir / "01_Summary_Reports" / "Session_Report.pdf").is_file()
    assert not any(p.is_file() for p in sdir.iterdir())
    assert not (fake_desk / "Strix-Reports").exists()
    assert "Invalid project name" in out_buf.getvalue()

    # 3. Verify _sync_ctf_session_from_native_run mirrors logs + extracts findings from JSON, MD, SARIF & flag notes
    (rdir / "vulnerabilities.json").write_text(
        json.dumps([{
            "id": "V-01",
            "title": "Demo JSON Finding",
            "category": "web",
            "agent_name": "WebAgent",
            "description": "Found CTF{synth_json_flag_101}",
        }]),
        encoding="utf-8",
    )
    (rdir / "vulnerabilities").mkdir()
    (rdir / "vulnerabilities" / "V-02.md").write_text(
        "# Demo Markdown Finding\nEvidence: CTF{synth_md_flag_202}\n",
        encoding="utf-8",
    )
    (rdir / "findings.sarif").write_text(
        json.dumps({"runs": [{"results": [{"ruleId": "SARIF-03", "message": {"text": "Found CTF{synth_sarif_flag_303}"}}]}]}),
        encoding="utf-8",
    )
    (rdir / ".state" / "notes.json").write_text(
        json.dumps({"n1": {"title": "Flag Discovery Note", "agent_name": "ReconAgent", "category": "misc", "content": "Recovered CTF{synth_note_flag_404}"}}),
        encoding="utf-8",
    )
    (rdir / "penetration_test_report.md").write_text("# Summary Report\nDone.\n", encoding="utf-8")

    old_desk = os.environ.get("STRIX_CTF_DESKTOP_DIR")
    os.environ["STRIX_CTF_DESKTOP_DIR"] = str(fake_desk)
    try:
        res = desktop_sync._sync_ctf_session_from_native_run("My_Alpha_Project", runs_dir, set(), "demo_run_001")
    finally:
        if old_desk is None:
            os.environ.pop("STRIX_CTF_DESKTOP_DIR", None)
        else:
            os.environ["STRIX_CTF_DESKTOP_DIR"] = old_desk

    assert res["ok"] is True and res["recorded"] == 4
    assert (sdir / "Logs" / "run.json").is_file()
    assert (sdir / "Logs" / "strix.log").is_file()
    assert (sdir / "03_Notes_And_Raw_Findings" / "NOTES.md").is_file()
    assert (sdir / "03_Notes_And_Raw_Findings" / "penetration_test_report.md").is_file()
    assert (sdir / "01_Summary_Reports" / "Session_Report.pdf").is_file()
    assert (sdir / "01_Summary_Reports" / "Session_Report.pdf").read_bytes().startswith(b"%PDF-")
    bucket_mds = [
        p for p in (sdir / "02_Challenge_Writeups").rglob("*.md")
        if "By_Category" not in p.parts
    ]
    assert len(bucket_mds) == 4, f"Expected 4 grouped challenge reports, got {bucket_mds}"
    assert not any(p.is_file() for p in sdir.iterdir()), f"Unexpected loose root files: {[p.name for p in sdir.iterdir() if p.is_file()]}"
    assert not (fake_desk / "Strix-Reports").exists()


def test_v1_live_agent_finish_extraction_sarif_dedup_and_no_placeholders(tmp_path: Path):
    """Verify native v2 sync extracts agent_finish flags, deduplicates SARIF CWE mirrors, rejects placeholders, and avoids cross-challenge flag mixups."""
    import json
    import os
    import sqlite3
    import sys

    stage_root = str(REPO_ROOT)
    if stage_root not in sys.path:
        sys.path.insert(0, stage_root)
    import desktop_sync

    runs_dir = tmp_path / "strix_runs"
    rdir = runs_dir / "live_sync_v2_001"
    st_dir = rdir / ".state"
    st_dir.mkdir(parents=True)
    fake_desk = tmp_path / "Desktop"
    fake_desk.mkdir()

    (st_dir / "agents.json").write_text(
        json.dumps({
            "names": {"a1": "Worker-LAB-001", "a2": "Worker-LAB-005", "rm": "Root Agent"},
            "metadata": {
                "a1": {"task": "Solve http://127.0.0.1:8080/c/LAB-001/"},
                "a2": {"task": "Solve http://127.0.0.1:8080/c/LAB-005/"},
                "rm": {"task": "Coordinate"},
            },
        }),
        encoding="utf-8",
    )
    # Placeholder planning note must be rejected!
    (st_dir / "notes.json").write_text(
        json.dumps({"n0": {"title": "Plan", "agent_name": "Root Agent", "content": "Format is CTF{<theme>_<24hex>}"}}),
        encoding="utf-8",
    )
    # vuln-0001 for LAB-001 + matching CWE-89 SARIF duplicate
    (rdir / "vulnerabilities.json").write_text(
        json.dumps([{
            "id": "vuln-0001",
            "title": "SQL Injection in Product Search (LAB-001)",
            "agent_id": "a1",
            "target": "http://127.0.0.1:8080/c/LAB-001/",
            "cwe": "CWE-89",
            "cvss": "7.5",
            "severity": "high",
            "description": "SQLi recovered CTF{lab001_own_flag_11111111}",
            "evidence": "Flag CTF{lab001_own_flag_11111111}",
            "poc_script_code": "r2 = requests.get('http://127.0.0.1:8080/c/LAB-001/')",
        }]),
        encoding="utf-8",
    )
    (rdir / "findings.sarif").write_text(
        json.dumps({"runs": [{"results": [{"ruleId": "CWE-89", "message": {"text": "SQL Injection in Product Search (LAB-001)\nDetails"}}]}]}),
        encoding="utf-8",
    )
    # agents.db: a1 has an unrelated accepted flag from another lab (must NOT overwrite LAB-001's own flag!),
    # while a2 (Worker-LAB-005) has no vulnerabilities.json entry — only agent_finish + VALID FLAG receipt!
    conn = sqlite3.connect(str(st_dir / "agents.db"))
    conn.execute("CREATE TABLE agent_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, message_data TEXT)")
    msgs = [
        ("a1", json.dumps({"name": "exec_command", "call_id": "c1", "arguments": json.dumps({"cmd": "curl -d 'CTF{other_lab_flag_99999999}' http://127.0.0.1:8080/validator"})})),
        ("a1", json.dumps({"type": "function_call_output", "call_id": "c1", "output": '{"valid":true,"accepted":true,"verdict":"VALID FLAG — Original"}'})),
        ("a2", json.dumps({"name": "exec_command", "call_id": "c2", "arguments": json.dumps({"cmd": "curl -s http://127.0.0.1:8080/c/LAB-005/ && python3 /tmp/x.py"})})),
        ("a2", json.dumps({"type": "function_call_output", "call_id": "c2", "output": '{"valid":true,"accepted":true,"verdict":"VALID FLAG — Original","flag":"CTF{lab005_finish_flag_55555555}"}'})),
        ("a2", json.dumps({"name": "agent_finish", "arguments": json.dumps({"result_summary": "Solved LAB-005 via NoSQL operator injection. Recovered CTF{lab005_finish_flag_55555555}. VALID FLAG — Original.", "findings": ["LAB-005 NoSQL Injection"], "success": True})})),
    ]
    conn.executemany("INSERT INTO agent_messages (session_id, message_data) VALUES (?, ?)", msgs)
    conn.commit()
    conn.close()

    old_desk = os.environ.get("STRIX_CTF_DESKTOP_DIR")
    os.environ["STRIX_CTF_DESKTOP_DIR"] = str(fake_desk)
    try:
        res = desktop_sync._sync_ctf_session_from_native_run("SyncV2_Test", runs_dir, set(), "live_sync_v2_001")
    finally:
        if old_desk is None:
            os.environ.pop("STRIX_CTF_DESKTOP_DIR", None)
        else:
            os.environ["STRIX_CTF_DESKTOP_DIR"] = old_desk

    assert res["ok"] is True and res["total"] == 2
    sdir = fake_desk / "Strix_Hybrid-CTF_V1" / "SyncV2_Test"
    manifest = json.loads((sdir / "evidence" / "Evidence_Manifest.json").read_text(encoding="utf-8"))
    assert manifest["native_sync_version"] == 7
    assert manifest["layout_mode"] == "grouped"
    assert manifest["disclosure_mode"] == "plaintext"
    by_id = {c["challenge_id"]: c for c in manifest["challenges"]}
    assert set(by_id.keys()) == {"LAB-001", "LAB-005"}
    # Cross-challenge isolation: LAB-001 kept its own flag & did not report python var 'r2' as radare2
    assert by_id["LAB-001"]["flag_display"] == "CTF{lab001_own_flag_11111111}"
    assert "r2" not in by_id["LAB-001"]["tools_used"]
    assert by_id["LAB-001"]["category_folder"] == "SQL_Injection"
    assert by_id["LAB-001"]["report_file"].startswith("02_Challenge_Writeups/Candidate_Flags/LAB-001_")
    # agent_finish extraction + validator receipt -> SOLVED_VERIFIED
    assert by_id["LAB-005"]["flag_display"] == "CTF{lab005_finish_flag_55555555}"
    assert by_id["LAB-005"]["verification_status"] == "SOLVED_VERIFIED"
    assert by_id["LAB-005"]["contributor_id"] == "Worker-LAB-005"
    assert by_id["LAB-005"]["category_folder"] == "NoSQL_LDAP_And_XPath"
    assert by_id["LAB-005"]["report_file"].startswith("02_Challenge_Writeups/Solved_Verified/LAB-005_")
    assert not any(p.is_file() for p in sdir.iterdir())


def test_v1_grouped_layout_root_sweep_and_enterprise_export_redirect(tmp_path: Path):
    """Verify Enterprise exports redirect to 04_Enterprise_Audit_Exports and legacy root clutter is swept cleanly."""
    import sys

    stage_root = str(REPO_ROOT)
    if stage_root not in sys.path:
        sys.path.insert(0, stage_root)
    import desktop_sync
    from ctf.session_documentation import _classify_challenge_category_folder
    from nexus.universal_hook import _redirect_ctf_desktop_dir

    # LDAP beats "credentials" in title
    assert (
        _classify_challenge_category_folder(
            "web", "LDAP Injection in Staff Directory exposes internal credentials", ""
        )
        == "NoSQL_LDAP_And_XPath"
    )
    # Enterprise hook redirect stays idempotent
    ctf_dir = str(tmp_path / "Desktop" / "Strix_Hybrid-CTF_V1" / "My_Proj")
    redir = _redirect_ctf_desktop_dir(ctf_dir)
    assert redir == str(Path(ctf_dir) / "04_Enterprise_Audit_Exports")
    assert _redirect_ctf_desktop_dir(redir) == redir
    non_ctf = str(tmp_path / "Desktop" / "Strix-Reports" / "example.com--web")
    assert _redirect_ctf_desktop_dir(non_ctf) == non_ctf

    # Root clutter sweep moves stray Enterprise exports, notes, raw vulns, and logs into grouped folders
    sdir = tmp_path / "Desktop" / "Strix_Hybrid-CTF_V1" / "Cluttered_Test"
    (sdir / "01_Summary_Reports").mkdir(parents=True)
    (sdir / "enterprise_evidence").mkdir()
    (sdir / "enterprise_evidence" / "ev1.md").write_text("ok", encoding="utf-8")
    (sdir / "vulnerabilities").mkdir()
    (sdir / "vulnerabilities" / "v1.md").write_text("ok", encoding="utf-8")
    (sdir / "ALL_FINDINGS_COMBINED.pdf").write_bytes(b"%PDF-1.4")
    (sdir / "STRIX_ENTERPRISE_VAPT_MASTER.xlsx").write_bytes(b"PK")
    (sdir / "demo-ctf.html").write_text("<html/>", encoding="utf-8")
    (sdir / "NOTES.md").write_text("note", encoding="utf-8")
    (sdir / "vulnerabilities.json").write_text("[]", encoding="utf-8")
    (sdir / ".sync.lock").write_text("", encoding="utf-8")

    moved = desktop_sync._sweep_root_clutter_into_grouped_folders(sdir)
    assert moved >= 8
    assert not any(p.is_file() for p in sdir.iterdir())
    assert (sdir / "04_Enterprise_Audit_Exports" / "enterprise_evidence" / "ev1.md").is_file()
    assert (sdir / "04_Enterprise_Audit_Exports" / "ALL_FINDINGS_COMBINED.pdf").is_file()
    assert (sdir / "04_Enterprise_Audit_Exports" / "STRIX_ENTERPRISE_VAPT_MASTER.xlsx").is_file()
    assert (sdir / "04_Enterprise_Audit_Exports" / "demo-ctf.html").is_file()
    assert (sdir / "03_Notes_And_Raw_Findings" / "NOTES.md").is_file()
    assert (sdir / "03_Notes_And_Raw_Findings" / "raw_vulnerabilities" / "v1.md").is_file()
    assert (sdir / "Logs" / "vulnerabilities.json").is_file()


def test_v1_terminate_session_backends_never_targets_unrelated_processes(tmp_path: Path):
    """Regression: dead/dummy session_pid must NEVER kill unrelated live processes or other installs' strix.real."""
    import sys
    from unittest.mock import patch

    stage_root = str(REPO_ROOT)
    if stage_root not in sys.path:
        sys.path.insert(0, stage_root)
    from nexus import resource_hygiene as rh

    fake_ppid = {1: 0, 500: 1, 501: 500, 600: 1, 601: 600}
    fake_cmd = {
        1: "/sbin/init",
        500: "bash /opt/strix-ctf/bin/strix",
        501: "/opt/strix-ctf/bin/strix.real --target http://127.0.0.1:8080",
        600: "bash /home/user/.strix/bin/strix",
        601: "/home/user/.strix/bin/strix.real --target http://127.0.0.1:9000",
    }
    fake_children = {0: [1], 1: [500, 600], 500: [501], 600: [601]}
    with patch.object(rh, "_read_proc_ppid_and_cmd", return_value=(fake_ppid, fake_cmd, fake_children)):
        res = rh.terminate_session_backends_immediately(
            session_pid=99999999,
            docker_sock="",
            tmp_root=tmp_path,
            dry_run=True,
            allow_in_test_mode=True,
        )
    assert 501 not in res["terminated_pids"]
    assert 601 not in res["terminated_pids"]
    assert 500 in res["other_live_sessions"] and 501 in res["other_live_sessions"]


def test_v1_five_mcp_servers_across_all_modes_and_worker_lab_dedup(tmp_path: Path):
    """Verify canonical 5-server CTF MCP attachment across CLI modes, bound-session auto-resume, Worker-LAB dedup, and zero-filled placeholder rejection."""
    import sqlite3
    import sys

    stage_root = str(REPO_ROOT)
    if stage_root not in sys.path:
        sys.path.insert(0, stage_root)
    import desktop_sync
    from ctf.session_documentation import record_run_session_binding, resolve_bound_session_for_run
    from strix_paths import (
        PERMITTED_CTF_NODE_TOOLS,
        build_canonical_mcp_servers,
        ensure_canonical_mcp_config_files,
    )

    # 1. Canonical builder emits all 5 CTF MCP servers (7, 4, 11, 20, 4 tools) with zero /.strix paths
    expected_counts = {
        "strix-knowledge-base": 7,
        "strix-tool-intelligence": 4,
        "strix-live-intelligence": 11,
        "strix-ctf-intelligence-node": len(PERMITTED_CTF_NODE_TOOLS),
        "strix-ctf-top100": 4,
    }
    mc_list = build_canonical_mcp_servers(strix_home=REPO_ROOT, ctf_enabled=True)
    assert {e["name"]: len(e["allowed_tools"]) for e in mc_list} == expected_counts
    assert "/.strix" not in json.dumps(mc_list) and "strix-portable" not in json.dumps(mc_list)
    # Non-CTF mode keeps exactly 3 core servers
    mc_core = build_canonical_mcp_servers(strix_home=REPO_ROOT, ctf_enabled=False)
    assert len(mc_core) == 3

    # 2. Materialized config/mcp-config.json & mcp-servers.json in isolated fake_home self-repair legacy dict
    fake_home = tmp_path / "fake_ctf"
    (fake_home / "config").mkdir(parents=True)
    (fake_home / "mcp_ctf_top100").mkdir(parents=True)
    for rel in (
        "mcp_kb_server.py",
        "mcp_tool_intel_server.py",
        "mcp_live_intel_server.py",
        "mcp_ctf_server.py",
        "mcp_ctf_top100/mcp_ctf_top100_server.py",
    ):
        (fake_home / rel).write_text("# stub\n", encoding="utf-8")
    (fake_home / "config" / "mcp-config.json").write_text(json.dumps({"mcpServers": {"legacy": {}}}), encoding="utf-8")
    link_p = Path(ensure_canonical_mcp_config_files(strix_home=fake_home, ctf_enabled=True))
    repaired = json.loads(link_p.read_text(encoding="utf-8"))
    assert isinstance(repaired, list) and {e["name"]: len(e["allowed_tools"]) for e in repaired} == expected_counts

    # 3. config/mcp-config.example.json ships as canonical 5-server JSON list with portable placeholders
    ex_raw = (REPO_ROOT / "config" / "mcp-config.example.json").read_text(encoding="utf-8")
    assert "/.strix" not in ex_raw and "${STRIX_CTF_HOME}" in ex_raw
    ex_obj = json.loads(ex_raw)
    assert isinstance(ex_obj, list) and {e["name"]: len(e["allowed_tools"]) for e in ex_obj} == expected_counts

    # 4. Dry-run CLI attaches 5 MCP servers across -t, -r (auto-resuming bound session), and --workspace-file
    fake_desk = tmp_path / "Desktop"
    (fake_desk / "Strix_Hybrid-CTF_V1" / "Bound_Lab").mkdir(parents=True)
    record_run_session_binding("unit_resume_run_99", "Bound_Lab", strix_home=REPO_ROOT)
    assert resolve_bound_session_for_run("unit_resume_run_99", desktop_dir=fake_desk, strix_home=REPO_ROOT) == "Bound_Lab"
    chal_file = tmp_path / "chal.bin"
    chal_file.write_bytes(b"ELF-stub")

    try:
        for label, cli_args in (
            ("target", ["-t", "http://127.0.0.1:9", "-n"]),
            ("resume", ["-r", "unit_resume_run_99"]),
            ("workspace", ["--workspace-file", str(chal_file), "-n"]),
        ):
            env = dict(os.environ)
            env.update({
                "STRIX_DRY_RUN": "1",
                "STRIX_NO_UNIVERSAL": "1",
                "STRIX_CTF_MODE": "1",
                "STRIX_CTF_DESKTOP_DIR": str(fake_desk),
                "STRIX_CTF_HOME": str(REPO_ROOT),
                "STRIX_HOME": str(REPO_ROOT),
            })
            proc = subprocess.run(["bash", str(REPO_ROOT / "bin" / "strix"), *cli_args], env=env, text=True, capture_output=True, timeout=20)
            assert proc.returncode == 0, (label, proc.stderr, proc.stdout)
            obj = json.loads(proc.stdout)
            mc = json.loads(Path(obj["mcp_config"]).read_text(encoding="utf-8"))
            assert {e["name"]: len(e["allowed_tools"]) for e in mc} == expected_counts, label
            if label == "resume":
                assert obj["ctf_session"] == "Bound_Lab", obj
    finally:
        # Clean synthetic binding from REPO_ROOT/run so test leaves zero state residue
        bfile = REPO_ROOT / "run" / "ctf_session_bindings.json"
        if bfile.is_file():
            cur = json.loads(bfile.read_text(encoding="utf-8"))
            cur.pop("unit_resume_run_99", None)
            if cur:
                bfile.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
            else:
                bfile.unlink(missing_ok=True)

    # 5. Zero-filled placeholder flag rejected & Worker-LAB-041 targeting /c/LAB-007/ collapses into LAB-007
    assert desktop_sync._extract_real_flags("CTF{auth_predictable_reset_000000000000000000000000}") == []
    assert desktop_sync._extract_authoritative_lab_code(
        target_url="https://example.test/c/LAB-007/directory",
        agent_name="Worker-LAB-041",
        title="LAB-041: LAB-007 LDAP Injection",
    ) == "LAB-007"

    runs_dir = tmp_path / "strix_runs"
    rdir = runs_dir / "dedup_worker_001"
    st_dir = rdir / ".state"
    st_dir.mkdir(parents=True)
    (st_dir / "agents.json").write_text(
        json.dumps({
            "names": {"w7": "Worker-LAB-007", "w41": "Worker-LAB-041"},
            "metadata": {
                "w7": {"task": "Solve https://example.test/c/LAB-007/"},
                "w41": {"task": "Re-test https://example.test/c/LAB-007/"},
            },
        }),
        encoding="utf-8",
    )
    conn = sqlite3.connect(str(st_dir / "agents.db"))
    conn.execute("CREATE TABLE agent_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, message_data TEXT)")
    msgs = [
        ("w7", json.dumps({"name": "exec_command", "call_id": "c1", "arguments": json.dumps({"cmd": "curl -s https://example.test/c/LAB-007/directory"})})),
        ("w7", json.dumps({"type": "function_call_output", "call_id": "c1", "output": '{"valid":true,"accepted":true,"flag":"CTF{ldap_support_lookup_111122223333444455556666}"}'})),
        ("w7", json.dumps({"name": "agent_finish", "arguments": json.dumps({"result_summary": "Solved /c/LAB-007/ with CTF{ldap_support_lookup_111122223333444455556666}. VALID FLAG — Original.", "findings": ["LAB-007 LDAP Injection"], "success": True})})),
        ("w41", json.dumps({"name": "agent_finish", "arguments": json.dumps({"result_summary": "Re-tested /c/LAB-007/ with CTF{ldap_support_lookup_aaaabbbbccccddddeeeeffff}.", "findings": ["LAB-041: LAB-007 LDAP Injection variant"], "success": True})})),
    ]
    conn.executemany("INSERT INTO agent_messages (session_id, message_data) VALUES (?, ?)", msgs)
    conn.commit()
    conn.close()

    old_desk = os.environ.get("STRIX_CTF_DESKTOP_DIR")
    os.environ["STRIX_CTF_DESKTOP_DIR"] = str(fake_desk)
    try:
        res = desktop_sync._sync_ctf_session_from_native_run("Dedup_Test", runs_dir, set(), "dedup_worker_001")
    finally:
        if old_desk is None:
            os.environ.pop("STRIX_CTF_DESKTOP_DIR", None)
        else:
            os.environ["STRIX_CTF_DESKTOP_DIR"] = old_desk
        # Clean test binding from REPO_ROOT/run
        bfile = REPO_ROOT / "run" / "ctf_session_bindings.json"
        if bfile.is_file():
            cur = json.loads(bfile.read_text(encoding="utf-8"))
            cur.pop("dedup_worker_001", None)
            if cur:
                bfile.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
            else:
                bfile.unlink(missing_ok=True)

    assert res["ok"] is True and res["total"] == 1
    m = json.loads((fake_desk / "Strix_Hybrid-CTF_V1" / "Dedup_Test" / "evidence" / "Evidence_Manifest.json").read_text(encoding="utf-8"))
    assert len(m["challenges"]) == 1
    ch = m["challenges"][0]
    assert ch["challenge_id"] == "LAB-007"
    assert ch["flag_display"] == "CTF{ldap_support_lookup_111122223333444455556666}"
    assert ch["verification_status"] == "SOLVED_VERIFIED"
    assert set(ch["contributing_agents"]) == {"Worker-LAB-007", "Worker-LAB-041"}


def test_v1_topbar_project_picker_never_clipped_and_sidebar_no_overlap():
    """Verify topbar project-picker CSS/JS prevent overflow clipping, focus scroll-trap, iframe bleed, and sidebar overlap."""
    import re

    app_css = (REPO_ROOT / "enterprise_ui/app.css").read_text(encoding="utf-8")
    ds_css = (REPO_ROOT / "enterprise_ui/design-system.css").read_text(encoding="utf-8")
    app_js = (REPO_ROOT / "enterprise_ui/app.js").read_text(encoding="utf-8")
    idx_html = (REPO_ROOT / "enterprise_ui/index.html").read_text(encoding="utf-8")

    # .header-left must never clip dropdown menus via overflow: hidden
    m_hl = re.search(r"\.header-left\s*\{([^}]+)\}", app_css)
    assert m_hl and "overflow: visible" in m_hl.group(1) and "overflow: hidden" not in m_hl.group(1)
    assert ".header-left { overflow: visible;" in ds_css
    assert ".header-left { overflow: hidden;" not in ds_css

    # .project-picker-menu must be fixed above Visual Brain iframe
    m_pm = re.search(r"\.project-picker-menu\s*\{([^}]+)\}", app_css)
    assert m_pm and "position: fixed" in m_pm.group(1) and "z-index: 1200" in m_pm.group(1)

    # Sidebar run pill truncates cleanly without overlapping version badge
    m_rp = re.search(r"#sidebar-run-pill\s*\{([^}]+)\}", app_css)
    assert m_rp and "text-overflow: ellipsis" in m_rp.group(1) and "white-space: nowrap" in m_rp.group(1)

    # JS positions menu from button rect, prevents focus scrolling, handles workspace switch + iframe blur
    assert "function positionProjectPickerMenu()" in app_js
    assert "preventScroll: true" in app_js
    assert 'document.activeElement.tagName === "IFRAME"' in app_js
    assert 'id="user-workspace-label"' in idx_html
    assert "app.css?v=1.0.7" in idx_html and "app.js?v=1.0.7" in idx_html
