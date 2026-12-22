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


def test_v1_official_product_identity_constants_and_configs():
    import strix_paths

    assert strix_paths.APP_NAME == "STRIX Hybrid CTF V1"
    assert strix_paths.TECHNICAL_ID == "Strix_Hybrid-CTF_V1"
    assert strix_paths.APP_VERSION == "V1.0.0"
    assert strix_paths.TERMINAL_BRANDING == "STRIX Hybrid CTF"
    assert strix_paths.DASHBOARD_NAME == "STRIX Hybrid CTF Dashboard"
    assert strix_paths.VISUAL_BRAIN_NAME == "STRIX Hybrid CTF Visual Brain"
    assert strix_paths.DEFAULT_DESKTOP_ROOT_NAME == "Strix_Hybrid-CTF_V1"

    for rel in ("cli-config.example.json", "config/cli-config.example.json", "config/cli-config.json", "config/providers.example.json", "config/providers.json"):
        obj = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
        assert obj["product_name"] == "STRIX Hybrid CTF V1", rel
        assert obj["technical_id"] == "Strix_Hybrid-CTF_V1", rel
        assert obj["version"] == "V1.0.0", rel

    settings = json.loads((REPO_ROOT / "config/settings.json").read_text(encoding="utf-8"))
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
    assert (sdir / "Evidence_Manifest.json").is_file()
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
    assert (sdir / "NOTES.md").is_file()
    assert (sdir / "penetration_test_report.md").is_file()
    assert (sdir / "Session_Report.pdf").is_file()
    assert (sdir / "Session_Report.pdf").read_bytes().startswith(b"%PDF-")
    ch_mds = sorted(sdir.glob("Challenge*.md"))
    assert len(ch_mds) == 4, f"Expected 4 Challenge*.md reports, got {ch_mds}"
    assert not (fake_desk / "Strix-Reports").exists()
