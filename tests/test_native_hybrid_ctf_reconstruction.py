"""Regression & acceptance tests for Native Hybrid STRIX CTF Architecture Reconstruction."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_STRIX_REAL_SHA256 = "4d1c8f24e191098c3c575fea34cea663cae3b6c557823927161e89cd0ef483e8"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _runtime_root() -> Path:
    if (ROOT / "bin" / "strix.real").is_file():
        return ROOT
    try:
        from strix_paths import get_strix_home

        h = get_strix_home()
        if (h / "bin" / "strix.real").is_file():
            return h
    except Exception:
        pass
    return ROOT


def test_native_binary_integrity_preserved() -> None:
    real_bin = _runtime_root() / "bin" / "strix.real"
    if not real_bin.is_file():
        pytest.skip("bin/strix.real is assembled by ./install.sh and absent from source-only clone")
    assert real_bin.is_file() and os.access(real_bin, os.X_OK)
    assert _sha256(real_bin) == EXPECTED_STRIX_REAL_SHA256
    out = subprocess.check_output([str(real_bin), "--version"], text=True, timeout=10)
    assert "strix" in out.lower()


def test_launcher_invokes_native_engine_not_wizard() -> None:
    launcher = (ROOT / "bin" / "strix").read_text(encoding="utf-8")
    assert "strix.real" in launcher
    assert "strix_app.py" not in launcher
    assert "8. Optional blind SHA-256" not in launcher
    assert "STRIX_CTF_MODE" in launcher
    rt_root = _runtime_root()
    if not (rt_root / "bin" / "strix.real").is_file():
        pytest.skip("bin/strix.real is assembled by ./install.sh and absent from source-only clone")
    out = subprocess.check_output([str(rt_root / "bin" / "strix"), "--version"], text=True, timeout=10)
    assert "strix" in out.lower()


def test_launcher_refuses_reserved_enterprise_ports() -> None:
    for port in ("9092", "9095", "9096"):
        env = dict(os.environ)
        env["STRIX_CTF_ROUTER_PORT"] = port
        proc = subprocess.run([str(ROOT / "bin" / "strix"), "--version"], env=env, capture_output=True, text=True, timeout=10)
        assert proc.returncode == 2
        assert "Refusing reserved Enterprise port" in proc.stderr


def test_launcher_dry_run_binds_session_and_ctf_ports(tmp_path: Path) -> None:
    env = dict(os.environ)
    env["STRIX_DRY_RUN"] = "1"
    env["STRIX_NO_UNIVERSAL"] = "1"
    env["STRIX_CTF_DESKTOP_DIR"] = str(tmp_path)
    proc = subprocess.run(
        [str(ROOT / "bin" / "strix"), "--session", "UnitTest_Session", "-t", "http://127.0.0.1:8088", "--non-interactive"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert '"ctf_mode": "1"' in proc.stdout
    assert '"ctf_session": "UnitTest_Session"' in proc.stdout
    assert str(ROOT / "bin" / "strix.real") in proc.stdout
    sess_root = tmp_path / __import__("strix_paths").DEFAULT_DESKTOP_ROOT_NAME / "UnitTest_Session"
    assert (sess_root / "evidence" / "Evidence_Manifest.json").is_file()
    assert not any(p.is_file() for p in sess_root.iterdir())


def test_verification_7state_all_statuses_and_anti_self_approval() -> None:
    from ctf.verification_7state import VERIFICATION_STATES_7, sha256_text, verify_challenge_outcome

    assert len(VERIFICATION_STATES_7) == 7
    flag = "CTF{deterministic_fixture_ok_42}"
    art_sha = hashlib.sha256(b"artifact-bytes").hexdigest()

    # Anti-self-approval blocks proposer == verifier
    r_self = verify_challenge_outcome(
        challenge_id="C1",
        proposer_id="CRY-001",
        verifier_id="cry-001",
        candidate_flag=flag,
        expected_flag_sha256=sha256_text(flag),
    )
    assert r_self["status"] == "FLAG_UNVERIFIED"
    assert r_self["checks"]["anti_self_approval_passed"] is False

    # Format match alone NEVER passes
    r_fmt = verify_challenge_outcome(
        challenge_id="C2",
        proposer_id="CRY-001",
        verifier_id="AG-12",
        candidate_flag=flag,
    )
    assert r_fmt["status"] == "FLAG_UNVERIFIED"
    assert r_fmt["checks"]["format_valid"] is True

    # Decoy rejected
    r_dec = verify_challenge_outcome(
        challenge_id="C3",
        proposer_id="CRY-001",
        verifier_id="AG-12",
        candidate_flag="CTF{fake_decoy_token_1234}",
    )
    assert r_dec["status"] == "FLAG_UNVERIFIED"
    assert r_dec["checks"]["decoy_check_passed"] is False

    # Local fixture verified without platform receipt -> FLAG_FOUND_UNSUBMITTED
    r_unsub = verify_challenge_outcome(
        challenge_id="C4",
        proposer_id="CRY-001",
        verifier_id="AG-12",
        candidate_flag=flag,
        fixture_proof={"verified": True, "method": "base64", "artifact_sha256": art_sha, "recomputed_flag_sha256": sha256_text(flag)},
    )
    assert r_unsub["status"] == "FLAG_FOUND_UNSUBMITTED"

    # Expected hash + platform acceptance -> SOLVED_VERIFIED
    r_ok = verify_challenge_outcome(
        challenge_id="C5",
        proposer_id="CRY-001",
        verifier_id="AG-12",
        candidate_flag=flag,
        expected_flag_sha256=sha256_text(flag),
        platform_receipt={"accepted": True, "challenge_id": "C5", "flag_sha256": sha256_text(flag)},
    )
    assert r_ok["status"] == "SOLVED_VERIFIED"
    assert r_ok["is_platform_accepted"] is True

    # Remaining 4 states
    assert verify_challenge_outcome(challenge_id="C6", proposer_id="A", verifier_id="B", partial_progress_notes="parsed header")["status"] == "PARTIALLY_SOLVED"
    assert verify_challenge_outcome(challenge_id="C7", proposer_id="A", verifier_id="B")["status"] == "UNSOLVED"
    assert verify_challenge_outcome(challenge_id="C8", proposer_id="A", verifier_id="B", inconclusive_reason="ambiguous")["status"] == "INCONCLUSIVE"
    assert verify_challenge_outcome(challenge_id="C9", proposer_id="A", verifier_id="B", interrupted=True)["status"] == "INTERRUPTED"


def test_session_docs_sanitization_17_fields_and_pdf(tmp_path: Path) -> None:
    from ctf.session_documentation import CTFSessionDocumentationManager, sanitize_identifier
    from ctf.verification_7state import sha256_text

    for bad in ("../escape", "a/b", "a\\b", "", "https://example.com", "127.0.0.1", "bad\x00name"):
        with pytest.raises(ValueError):
            sanitize_identifier(bad, kind="session")

    mgr = CTFSessionDocumentationManager(desktop_dir=tmp_path)
    ses = mgr.create_or_resume_session("College_CTF_2026", disclosure_mode="masked")
    assert ses["session_name"] == "College_CTF_2026"

    # Symlink rejection
    link_path = mgr.phase_root / "EvilLink"
    link_path.symlink_to(tmp_path)
    with pytest.raises(ValueError):
        mgr.create_or_resume_session("EvilLink")

    art = tmp_path / "fixture.txt"
    art.write_text("benign", encoding="utf-8")
    flag = "CTF{unit_test_verified_777}"
    rec = mgr.record_challenge_finding(
        session_name="College_CTF_2026",
        challenge_id="LAB-X1",
        title="Sample Unit Fixture",
        category="cryptography",
        contributor_id="CRY-007",
        verifier_id="AG-12-Verifier",
        description="Unit test fixture description.",
        observations=["Observed benign fixture."],
        local_artifacts=[str(art)],
        methodology="Deterministic unit verification.",
        tools_used=["python3"],
        commands_recorded=["python3 -c 'print(1)'"],
        supporting_output="ok",
        candidate_flag=flag,
        expected_flag_sha256=sha256_text(flag),
    )
    md_path = Path(ses["session_dir"]) / rec["report_file"]
    md = md_path.read_text(encoding="utf-8")
    for idx in range(1, 18):
        assert f"{idx}." in md, f"Missing Section-9 field {idx}"
    assert flag not in md, "Masked disclosure mode leaked plaintext flag!"
    assert rec["verification_status"] == "SOLVED_VERIFIED"

    # Interruption recovery preserves existing records
    mgr.mark_interrupted("College_CTF_2026", reason="simulated SIGINT")
    resumed = mgr.create_or_resume_session("College_CTF_2026", resume_existing=True)
    assert resumed["resume_count"] == 1
    assert len(resumed["challenges"]) == 1

    exp = mgr.export_session_reports("College_CTF_2026")
    pdf_raw = Path(exp["report_pdf"]).read_bytes()
    assert pdf_raw.startswith(b"%PDF-") and len(pdf_raw) > 1000
    assert Path(exp["summary_md"]).is_file()
    assert Path(exp["report_html"]).is_file()


def test_hardware_firmware_and_13_domains_present() -> None:
    from ctf.hardware_firmware_intel import CTF_13_DOMAINS, triage_firmware_blob_header

    assert len(CTF_13_DOMAINS) == 13
    for d in CTF_13_DOMAINS:
        skill_md = ROOT / "skills" / f"{d['skill_slug']}.md"
        assert skill_md.is_file(), f"Missing native skill markdown: {skill_md}"
    res = triage_firmware_blob_header(b"\x27\x05\x19\x56" + b"\x00" * 16 + b"hsqs")
    assert len(res["signatures_found"]) == 2


def test_inventory_reconciliation_14_figures_10_buckets() -> None:
    from ctf.inventory_reconciler import RECONCILIATION_BUCKETS_10, reconcile_intelligence_inventory

    rec = reconcile_intelligence_inventory(ROOT)
    assert len(rec["buckets_10"]) == 10
    assert set(rec["buckets_10"]) == set(RECONCILIATION_BUCKETS_10)
    assert len(rec["items"]) == 14
    assert rec["persistent_daemon_agents_spawned"] == 0
    by_name = {it["component"]: it for it in rec["items"]}
    assert by_name["specialist_profiles"]["observed_actual"] == 324
    assert by_name["kb_documents"]["observed_actual"] == 33755
    assert by_name["playbooks"]["observed_actual"] == 61
    assert by_name["mcp_tools"]["observed_actual"] == 56


def test_mcp_workspace_session_actions_and_7state_verify(tmp_path: Path) -> None:
    import mcp_ctf_server
    from ctf.verification_7state import sha256_text

    assert len(mcp_ctf_server.TOOLS_SCHEMA) == 56
    r_bind = mcp_ctf_server.handle_tool_call(
        "ctf_manage_workspace",
        {"action": "session_bind", "session_name": "MCP_Session_Test", "desktop_dir": str(tmp_path)},
    )
    assert r_bind["ok"] is True
    flag = "CTF{mcp_7state_check_55}"
    r_ver = mcp_ctf_server.handle_tool_call(
        "ctf_independent_verify",
        {
            "challenge_id": "MCP-1",
            "proposer_specialist_id": "CRY-001",
            "verifier_specialist_id": "CTF-11",
            "candidate_value": flag,
            "expected_flag_sha256": sha256_text(flag),
        },
    )
    assert r_ver["ok"] is True
    assert r_ver["verification_7state"]["status"] == "SOLVED_VERIFIED"
    r_rec = mcp_ctf_server.handle_tool_call(
        "ctf_manage_workspace",
        {"action": "reconcile_inventory"},
    )
    assert r_rec["ok"] is True and len(r_rec["reconciliation"]["items"]) == 14


def test_mode_separation_url_not_misleadingly_offline() -> None:
    from ctf.workspace_engine import detect_operating_mode

    m_url = detect_operating_mode(target_url="http://127.0.0.1:8088")
    assert m_url["target_mode"] == "AUTHORIZED_URL_TARGET"
    assert m_url["llm_mode"] in ("DETERMINISTIC_LOCAL", "AI_ROUTER_ONLINE")
    m_local = detect_operating_mode(target_url="")
    assert m_local["target_mode"] == "LOCAL_ARTIFACT_ONLY"


def test_observability_health_no_hardcoded_enterprise_ports() -> None:
    obs_py = (ROOT / "nexus" / "observability.py").read_text(encoding="utf-8")
    assert "llm_router_9092" not in obs_py
    assert "skill_dashboard_9095" not in obs_py
    assert "visual_brain_9096" not in obs_py
    assert "dual_kb_index.db" not in obs_py.split("def collect_service_health")[1][:1500]
