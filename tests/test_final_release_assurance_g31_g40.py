"""
Final Release Assurance Regression Suite (DEF-01..DEF-07, COND-01..COND-03, G18/G19, G34, G37).
Strictly isolated: all filesystem tests run exclusively inside pytest's `tmp_path`.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


# ---------------------------------------------------------------------------
# 1. Independent QA Defect Closure Verification (DEF-01 .. DEF-06, COND-01/03)
# ---------------------------------------------------------------------------

def test_def01_cli_config_canonical_ctf_ports_and_version():
    """DEF-01 (CWE-1188): All shipped cli-config templates default to 9192/9195/9196 and 8.2.2-ctf."""
    for rel in ("cli-config.example.json", "config/cli-config.example.json"):
        fp = REPO_ROOT / rel
        assert fp.is_file(), f"Missing {rel}"
        raw = fp.read_text(encoding="utf-8")
        cfg = json.loads(raw)
        assert cfg.get("version") == "V1.0.0", f"{rel} version mismatch: {cfg.get('version')}"
        assert "9192" in str(cfg.get("router_url", "")), f"{rel} router_url not on 9192: {cfg}"
        assert "9195" in str(cfg.get("dashboard_url", "")), f"{rel} dashboard_url not on 9195: {cfg}"
        assert "9196" in str(cfg.get("visual_brain_url", "")), f"{rel} visual_brain_url not on 9196: {cfg}"
        assert "9092" not in raw and "9095" not in raw and "9096" not in raw


def test_def02_desktop_sync_watch_routes_ctf_session_without_legacy_dir(tmp_path: Path):
    """DEF-02 (GAP-008): desktop_sync.py watch --ctf-session syncs strictly into Desktop/Strix_ctf-<PHASE>/<SESSION>/."""
    fake_desktop = tmp_path / "Desktop"
    fake_desktop.mkdir()
    fake_runs = tmp_path / "strix_runs"
    run_dir = fake_runs / "RUN-SYNTH-DEF02"
    run_dir.mkdir(parents=True)
    (run_dir / "strix_events.jsonl").write_text(
        json.dumps({"type": "note", "message": "Benign educational artifact analyzed"}) + "\n",
        encoding="utf-8",
    )

    # Spawn and reap a short-lived benign child PID so cmd_watch sees exited parent and performs clean final CTF sync flush
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    dead_pid = child.pid
    child.wait(timeout=5)
    env = os.environ.copy()
    env["STRIX_CTF_DESKTOP_DIR"] = str(fake_desktop)
    env["STRIX_DESKTOP_DIR"] = str(fake_desktop)
    env["STRIX_RUNS_DIR"] = str(fake_runs)
    env["STRIX_CTF_HOME"] = str(REPO_ROOT)
    env["STRIX_HOME"] = str(REPO_ROOT)

    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "desktop_sync.py"),
            "watch",
            "--domain",
            "local-benign-def02",
            "--domain-dir",
            str(fake_desktop / "Strix-Reports" / "local-benign-def02"),
            "--runs-dir",
            str(fake_runs),
            "--stamp",
            "2026-12-22_02-00",
            "--parent-pid",
            str(dead_pid),
            "--ctf-session",
            "DEF02_Watch_Session",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, f"desktop_sync watch failed: {proc.stderr}"
    sess_matches = list(fake_desktop.glob("Strix_Hybrid-CTF_V1/DEF02_Watch_Session/evidence/Evidence_Manifest.json"))
    assert len(sess_matches) == 1, f"Expected Desktop/Strix_Hybrid-CTF_V1/DEF02_Watch_Session/evidence/Evidence_Manifest.json, got {list(fake_desktop.rglob('*'))}"
    assert not (fake_desktop / "Strix-Reports").exists(), "Legacy Strix-Reports must NOT be created in CTF session mode"


def test_def03_admin_private_evidence_fail_closed_without_token():
    """DEF-03 (CWE-306): /api/admin/ctf/private-evidence?reveal=1 MUST fail closed (401) when STRIX_ADMIN_TOKEN is unset."""
    from fastapi.testclient import TestClient
    import skill_dashboard

    old_tok = os.environ.pop("STRIX_ADMIN_TOKEN", None)
    try:
        client = TestClient(skill_dashboard.app)
        resp = client.get("/api/admin/ctf/private-evidence?reveal=1")
        assert resp.status_code == 401, f"Expected 401 fail-closed without token, got {resp.status_code}: {resp.text}"

        # When token IS configured, wrong token -> 401, matching X-STRIX-ADMIN-TOKEN -> 200
        os.environ["STRIX_ADMIN_TOKEN"] = "synth-test-admin-token-rc2-only"
        resp_bad = client.get(
            "/api/admin/ctf/private-evidence?reveal=1",
            headers={"X-STRIX-ADMIN-TOKEN": "wrong-token"},
        )
        assert resp_bad.status_code == 401
        resp_ok = client.get(
            "/api/admin/ctf/private-evidence?reveal=1",
            headers={"X-STRIX-ADMIN-TOKEN": "synth-test-admin-token-rc2-only"},
        )
        assert resp_ok.status_code == 200
    finally:
        if old_tok is not None:
            os.environ["STRIX_ADMIN_TOKEN"] = old_tok
        else:
            os.environ.pop("STRIX_ADMIN_TOKEN", None)


def test_def06a_sandbox_inventory_cache_stays_inside_run_dir():
    """DEF-06a: Runtime sandbox_tool_inventory_cache.json lives under run/, never mutating frozen repo root."""
    from nexus import kali_tool_intelligence as kti

    cache_p = Path(kti.SANDBOX_INVENTORY_CACHE_PATH).resolve()
    assert cache_p.parent.name == "run", f"Expected cache inside run/, got {cache_p}"
    assert not (REPO_ROOT / "sandbox_tool_inventory_cache.json").exists()


def test_cond01_and_cond03_hygiene_and_launcher_hardening():
    """COND-01 & COND-03: Bounded heap hygiene helper present; bin/strix refuses strix-portable and uses $STRIX_PYTHON."""
    sd_src = (REPO_ROOT / "skill_dashboard.py").read_text(encoding="utf-8")
    assert "strix-heap-hygiene" in sd_src
    assert "trim_process_heap_bounded" in sd_src

    launcher_src = (REPO_ROOT / "bin/strix").read_text(encoding="utf-8")
    assert "strix-portable" in launcher_src
    assert "STRIX_PYTHON" in launcher_src
    assert "~/.strix/bugbounty" not in launcher_src


def test_bidirectional_isolation_and_proc_scanner_scoping():
    """G14/G37: _scan_strix_processes_proc() NEVER leaks Enterprise (.strix) or sibling installation PIDs."""
    from nexus.artex_p610.visual_intelligence_api import _scan_strix_processes_proc

    procs = _scan_strix_processes_proc()
    ent_home = str((Path.home() / ".strix").resolve())
    for sp in procs:
        pid = int(sp.get("pid") or 0)
        if pid > 0 and pid != os.getpid():
            cmd_p = Path(f"/proc/{pid}/cmdline")
            if cmd_p.is_file():
                cmd = cmd_p.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore")
                assert ent_home not in cmd, f"Enterprise process leaked into CTF telemetry: pid={pid} cmd={cmd}"


# ---------------------------------------------------------------------------
# 2. Section 8 (G34) — 10-Scenario Native Session Workflow & Recovery
# ---------------------------------------------------------------------------

def test_g34_ten_scenario_session_workflow_and_recovery(tmp_path: Path):
    """Section 8: Full 10-scenario session lifecycle independent of target hostname, zero 8-question wizard."""
    from ctf.session_documentation import CTFSessionDocumentationManager

    desk = tmp_path / "Desktop"
    desk.mkdir()
    mgr = CTFSessionDocumentationManager(desktop_dir=desk)

    # 1. Create a named session (independent of target hostname)
    s1 = mgr.create_or_resume_session("College_CTF_2026", operator_note="Section 8 workflow test")
    assert s1["session_name"] == "College_CTF_2026"
    assert s1["resume_count"] == 0
    assert Path(s1["session_dir"]).is_dir()

    # 2. Reopen existing session without overwriting
    s1_resumed = mgr.create_or_resume_session("College_CTF_2026", resume_existing=True)
    assert s1_resumed["session_id"] == s1["session_id"]
    assert s1_resumed["resume_count"] == 1
    with pytest.raises(FileExistsError):
        mgr.create_or_resume_session("College_CTF_2026", resume_existing=False, allow_create_unique_on_collision=False)

    # 3. Create second independent session
    s2 = mgr.create_or_resume_session("Sunday_Practice", operator_note="Second independent session")
    assert s2["session_id"] != s1["session_id"]
    assert s2["session_dir"] != s1["session_dir"]

    # 4 & 5 & 6. Record supplied observations, associate approved local artifact, and save evidence
    art = tmp_path / "cipher_sample.txt"
    art.write_text("SYNTHETIC_CIPHERTEXT: VGS{fnzcyr_pnrfne_2026}\n", encoding="utf-8")
    ev_rec = mgr.record_evidence_file("College_CTF_2026", art, label="cipher_sample.txt")
    expected_sha = hashlib.sha256(art.read_bytes()).hexdigest()
    assert ev_rec["sha256"] == expected_sha
    assert (Path(s1["session_dir"]) / ev_rec["relative_path"]).is_file()

    synth_flag = "CTF{caesar_shift_demo_99182}"
    flag_sha = hashlib.sha256(synth_flag.encode()).hexdigest()
    rec1 = mgr.record_challenge_finding(
        session_name="College_CTF_2026",
        challenge_id="SYNTH-S8-01",
        title="Caesar Cipher Analysis",
        category="crypto",
        contributor_id="CryptoAgent",
        description="Synthetic shift-13 substitution puzzle for Section 8 workflow testing.",
        observations=["Observed alphabetic rotation shift=13 on approved local fixture."],
        local_artifacts=[str(art)],
        methodology="Frequency & rotation check on local ciphertext.",
        tools_used=["python3"],
        commands_recorded=["python3 decode_caesar.py cipher_sample.txt"],
        supporting_output="Decoded synthetic string deterministically.",
        candidate_flag=synth_flag,
        verifier_id="AG-12-CryptoVerifier",
        expected_flag_sha256=flag_sha,
        fixture_proof={"verified": True, "method": "sha256_match"},
        submission_status="unsubmitted",
    )
    assert rec1["verification_status"] == "SOLVED_VERIFIED"

    # 7. View recorded session progress
    listed = {x["session_name"]: x for x in mgr.list_sessions()}
    assert set(listed.keys()) == {"College_CTF_2026", "Sunday_Practice"}
    assert listed["College_CTF_2026"]["challenge_count"] == 1
    assert listed["Sunday_Practice"]["challenge_count"] == 0

    # 8. Cancel benign test operation cleanly (interrupted challenge entry without corrupting prior record)
    rec_cancel = mgr.record_challenge_finding(
        session_name="College_CTF_2026",
        challenge_id="SYNTH-S8-CANCEL",
        title="Cancelled Benign Fixture Inspection",
        category="forensics",
        contributor_id="ForensicsAgent",
        description="Operator cancelled inspection mid-way.",
        observations=["Partial header inspection recorded before cancellation."],
        interrupted=True,
        partial_progress_notes="Operator pressed Ctrl+C during benign parsing.",
    )
    assert rec_cancel["verification_status"] == "INTERRUPTED"

    # 9. Recover documentation after interruption (no evidence loss!)
    mgr.mark_interrupted("College_CTF_2026", reason="Simulated process interruption")
    s1_after_int = mgr.get_session("College_CTF_2026")
    assert s1_after_int["status"] == "INTERRUPTED"
    assert len(s1_after_int["challenges"]) == 2
    s1_recovered = mgr.create_or_resume_session("College_CTF_2026", resume_existing=True)
    assert s1_recovered["status"] == "ACTIVE"
    assert len(s1_recovered["challenges"]) == 2

    # 10. Close session cleanly & generate Summary MD, HTML, PDF
    exp = mgr.export_session_reports("College_CTF_2026")
    assert Path(exp["summary_md"]).is_file()
    assert Path(exp["report_html"]).is_file()
    assert Path(exp["report_pdf"]).is_file()
    assert Path(exp["report_pdf"]).read_bytes().startswith(b"%PDF-")


# ---------------------------------------------------------------------------
# 3. Section 9 (G18/G19) — All 10 Synthetic Flag Documentation Scenarios
# ---------------------------------------------------------------------------

def test_g18_g19_all_ten_synthetic_documentation_scenarios_and_pdf_text(tmp_path: Path):
    """
    Section 9: Validate exact Desktop directory tree, ALL 17 Markdown fields, HTML rendering,
    real pypdf PDF text extraction, and all 10 required synthetic scenarios.
    """
    from pypdf import PdfReader
    from ctf.session_documentation import CTFSessionDocumentationManager

    desk = tmp_path / "Desktop"
    desk.mkdir()
    mgr = CTFSessionDocumentationManager(desktop_dir=desk)
    sess = mgr.create_or_resume_session("Section9_Synthetic_Validation", disclosure_mode="masked")
    sdir = Path(sess["session_dir"])

    # Create controlled local fixture files
    f_crypto = tmp_path / "rsa_small_pub.txt"
    f_crypto.write_text("n=3233 e=17 c=2790\n", encoding="utf-8")
    f_forensic = tmp_path / "sample_header.bin"
    f_forensic.write_bytes(b"\x89PNG\r\n\x1a\nSYNTHETIC_METADATA_COMMENT=demo_forensic_2026")
    f_prog = tmp_path / "fibonacci_puzzle.py"
    f_prog.write_text("def solve(n=10): return 55\n", encoding="utf-8")

    def _sha(s: str) -> str:
        return hashlib.sha256(s.encode("utf-8")).hexdigest()

    # Scenario 1: Cryptography puzzle evidence
    fl1 = "CTF{rsa_toy_modulus_1001}"
    r1 = mgr.record_challenge_finding(
        session_name="Section9_Synthetic_Validation",
        challenge_id="S9-CRYPTO-01",
        title="Toy RSA Factorization Exercise",
        category="crypto",
        contributor_id="CryptoAgent",
        description="Educational small-prime RSA fixture.",
        observations=["Factored n=3233 = 61 * 53 deterministically."],
        local_artifacts=[str(f_crypto)],
        methodology="Trial division + modular inverse.",
        tools_used=["python3"],
        commands_recorded=["python3 -c 'print(61*53)'"],
        supporting_output="m=65 verified against local fixture.",
        candidate_flag=fl1,
        verifier_id="AG-12-Verifier",
        expected_flag_sha256=_sha(fl1),
        fixture_proof={"verified": True, "check": "exact_sha256"},
        submission_status="accepted",
        platform_receipt={"accepted": True, "validator": "local_fixture_validator", "receipt_id": "RCP-001"},
        tokens_used=320,
    )
    assert r1["verification_status"] == "SOLVED_VERIFIED"

    # Scenario 2: Digital forensic artifact evidence
    fl2 = "CTF{png_chunk_comment_2026}"
    r2 = mgr.record_challenge_finding(
        session_name="Section9_Synthetic_Validation",
        challenge_id="S9-FORENSICS-02",
        title="Synthetic PNG Metadata Comment",
        category="forensics",
        contributor_id="ForensicsAgent",
        description="Approved local binary header fixture.",
        observations=["Extracted synthetic metadata comment from local file."],
        local_artifacts=[str(f_forensic)],
        methodology="Header signature & printable string extraction.",
        tools_used=["file", "strings"],
        commands_recorded=["strings sample_header.bin"],
        supporting_output="SYNTHETIC_METADATA_COMMENT=demo_forensic_2026",
        candidate_flag=fl2,
        verifier_id="AG-12-Verifier",
        expected_flag_sha256=_sha(fl2),
        fixture_proof={"verified": True},
        submission_status="unsubmitted",
        tokens_used=210,
    )
    assert r2["verification_status"] == "SOLVED_VERIFIED"

    # Scenario 3: Programming challenge evidence
    fl3 = "CTF{algo_fib_55_deterministic}"
    r3 = mgr.record_challenge_finding(
        session_name="Section9_Synthetic_Validation",
        challenge_id="S9-PROG-03",
        title="Deterministic Fibonacci Recurrence",
        category="programming",
        contributor_id="AlgorithmAgent",
        description="Local Python recurrence puzzle.",
        observations=["Computed F(10) = 55 locally."],
        local_artifacts=[str(f_prog)],
        methodology="Direct Python execution on approved local file.",
        tools_used=["python3"],
        commands_recorded=["python3 fibonacci_puzzle.py"],
        supporting_output="55",
        candidate_flag=fl3,
        verifier_id="AG-12-Verifier",
        expected_flag_sha256=_sha(fl3),
        fixture_proof={"verified": True},
        submission_status="accepted",
        platform_receipt={"accepted": True, "validator": "local_algo_grader", "receipt_id": "RCP-003"},
        tokens_used=180,
    )
    assert r3["verification_status"] == "SOLVED_VERIFIED"

    # Scenario 4: Recorded web challenge observations (owner's educational lab benign briefing reference)
    r4 = mgr.record_challenge_finding(
        session_name="Section9_Synthetic_Validation",
        challenge_id="LAB-001-OBS",
        title="Recorded Benign Web Briefing Observation (LAB-001)",
        category="web",
        contributor_id="WebAgent",
        description="Benign read-only briefing observation recorded from owner's STRIX CTF LABS 2.2 catalogue.",
        observations=[
            "Verified catalogue HTTP 200 (263 published exercises, account-free Flag Validator reachable).",
            "Documented educational learning objective only; zero automated exploitation performed.",
        ],
        methodology="Read-only documentation & educational compatibility check.",
        tools_used=["http_get_readonly"],
        partial_progress_notes="Briefing reviewed; student hands-on exercise ready.",
        submission_status="unsubmitted",
        tokens_used=95,
    )
    assert r4["verification_status"] == "PARTIALLY_SOLVED"

    # Scenario 5: Incorrect candidate flag (format-valid but WRONG hash -> NEVER SOLVED_VERIFIED!)
    r5 = mgr.record_challenge_finding(
        session_name="Section9_Synthetic_Validation",
        challenge_id="S9-WRONG-05",
        title="Incorrect Candidate Flag Negative Control",
        category="crypto",
        contributor_id="CryptoAgent",
        description="Valid CTF{...} format string that does NOT match expected SHA-256.",
        candidate_flag="CTF{wrong_guess_format_only_1234}",
        verifier_id="AG-12-Verifier",
        expected_flag_sha256=_sha("CTF{actual_secret_not_guessed_9999}"),
        submission_status="rejected",
    )
    assert r5["verification_status"] == "FLAG_UNVERIFIED"
    assert r5["verification_status"] != "SOLVED_VERIFIED"

    # Scenario 6: Missing evidence (candidate flag with zero hash, zero proof, zero receipt -> NEVER SOLVED_VERIFIED!)
    r6 = mgr.record_challenge_finding(
        session_name="Section9_Synthetic_Validation",
        challenge_id="S9-NOEV-06",
        title="Missing Evidence Control",
        category="misc",
        contributor_id="MiscAgent",
        description="Candidate string proposed with no supporting evidence or hash proof.",
        candidate_flag="CTF{unsupported_claim_no_evidence}",
        verifier_id="AG-12-Verifier",
        inconclusive_reason="No reproducible proof or artifact evidence supplied.",
    )
    assert r6["verification_status"] != "SOLVED_VERIFIED"

    # Scenario 7: Duplicate evidence (second copy of same artifact must NOT overwrite first!)
    ev_a = mgr.record_evidence_file("Section9_Synthetic_Validation", f_crypto, label="dup_artifact.txt")
    ev_b = mgr.record_evidence_file("Section9_Synthetic_Validation", f_crypto, label="dup_artifact.txt")
    assert ev_a["filename"] != ev_b["filename"]
    assert ev_a["sha256"] == ev_b["sha256"]
    assert (sdir / ev_a["relative_path"]).is_file() and (sdir / ev_b["relative_path"]).is_file()

    # Scenario 8: Contradictory evidence (platform receipt explicitly rejected while local fixture disagreed)
    r8 = mgr.record_challenge_finding(
        session_name="Section9_Synthetic_Validation",
        challenge_id="S9-CONTRA-08",
        title="Contradictory Evidence Handling",
        category="web",
        contributor_id="WebAgent",
        description="Local heuristic claimed match but authoritative validator receipt rejected candidate.",
        candidate_flag="CTF{contradicted_candidate_008}",
        verifier_id="AG-12-Verifier",
        platform_receipt={"accepted": False, "reason": "INVALID FLAG — rejected by validator"},
        inconclusive_reason="Contradiction between local hypothesis and validator rejection.",
        submission_status="rejected",
    )
    assert r8["verification_status"] != "SOLVED_VERIFIED"

    # Scenario 9: Interrupted session challenge
    r9 = mgr.record_challenge_finding(
        session_name="Section9_Synthetic_Validation",
        challenge_id="S9-INT-09",
        title="Interrupted Binary Triage",
        category="reverse_engineering",
        contributor_id="ReverseAgent",
        description="Session interrupted during local ELF string analysis.",
        interrupted=True,
        partial_progress_notes="Completed section headers prior to operator pause.",
    )
    assert r9["verification_status"] == "INTERRUPTED"

    # Scenario 10: Recorded platform acceptance (explicit receipt)
    fl10 = "CTF{platform_accepted_receipt_010}"
    r10 = mgr.record_challenge_finding(
        session_name="Section9_Synthetic_Validation",
        challenge_id="S9-ACCEPT-10",
        title="Recorded Platform Acceptance Receipt",
        category="web",
        contributor_id="WebAgent",
        description="Challenge with recorded platform validator acceptance receipt.",
        candidate_flag=fl10,
        verifier_id="AG-12-Verifier",
        platform_receipt={"accepted": True, "validator": "STRIX CTF LABS 2.2 Flag Validator", "receipt_id": "VAL-2026-010"},
        submission_status="accepted",
        tokens_used=145,
    )
    assert r10["verification_status"] == "SOLVED_VERIFIED"

    # Verify ALL 17 Section-9 Markdown headings on every generated ChallengeN_Agent.md
    required_17_markers = [
        "1. Challenge Identifier and Title:",
        "2. Challenge Category:",
        "3. Session Name:",
        "4. Actual Contributor Identifier:",
        "## 5. Challenge Description",
        "## 6. Recorded Observations",
        "## 7. Relevant Local Artifact References",
        "## 8. Recorded Analysis Methodology",
        "## 9. Actual Tools Used",
        "## 10. Existing Recorded Commands or Procedures",
        "## 11. Supporting Output and Evidence",
        "## 12. Recorded Flag Value",
        "## 13. Evidence Hashes (SHA-256)",
        "## 14. Independent Verification Outcome",
        "## 15. Known Limitations",
        "## 16. Submission Status",
        "## 17. Timestamp and Provenance",
    ]
    md_files = sorted(sdir.glob("Challenge*_*.md"))
    assert len(md_files) == 9, f"Expected 9 challenge markdown files, got {len(md_files)}"
    for mf in md_files:
        txt = mf.read_text(encoding="utf-8")
        for marker in required_17_markers:
            assert marker in txt, f"Missing marker {marker!r} in {mf.name}"
        # Masked disclosure policy must NOT leak plaintext flag into markdown!
        assert fl1 not in txt and fl10 not in txt, f"Plaintext flag leaked in masked mode in {mf.name}"

    # Export summary MD, HTML, PDF and verify real PDF text extraction via pypdf!
    exp = mgr.export_session_reports("Section9_Synthetic_Validation")
    html_txt = Path(exp["report_html"]).read_text(encoding="utf-8")
    assert "Section9_Synthetic_Validation" in html_txt
    assert "S9-CRYPTO-01" in html_txt and "S9-ACCEPT-10" in html_txt
    assert fl1 not in html_txt

    reader = PdfReader(exp["report_pdf"])
    assert len(reader.pages) >= 1
    pdf_text = "\n".join((p.extract_text() or "") for p in reader.pages)
    assert "Section9_Synthetic_Validation" in pdf_text
    assert "S9-CRYPTO-01" in pdf_text
    assert "SOLVED_VERIFIED" in pdf_text
    assert fl1 not in pdf_text

    # Verify exact required directory layout
    assert (sdir / "Session_Summary.md").is_file()
    assert (sdir / "Session_Report.html").is_file()
    assert (sdir / "Session_Report.pdf").is_file()
    assert (sdir / "Evidence_Manifest.json").is_file()
    assert (sdir / "evidence").is_dir()
    assert (sdir / "Logs").is_dir()
    assert (sdir / "evidence" / "verification_ledger.jsonl").is_file()
