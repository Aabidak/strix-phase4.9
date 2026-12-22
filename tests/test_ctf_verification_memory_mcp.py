#!/usr/bin/env python3
"""
Comprehensive tests for Subagent E modules:
  - >= 56 unique verification strategies across 13 domains
  - IndependentVerificationAuthority anti-self-approval & all 5 canonical verdicts
  - Masked flag output (never leaking raw answer keys)
  - Backward-compatible ctf/flag_engine.py (`validation_status` + `canonical_state`)
  - 10-table SQLite WAL persistent memory + integrity_check + no replay + checkpoints
  - ResourceOptimizer (LRU immutable cache, resource snapshot, timers, adaptive cap)
  - CompetitionWorkspace + 200-entry CompetitionCoordinator (priority, dupes, bounded concurrency,
    pause/resume, cancel, per-challenge crash isolation, checkpoint resume)
  - LearningFeedbackEngine (6-stage cycle, spoiler-free hints, 4-way failure classification)
  - All 15 MCP tools & handlers + MCPCoordinator allowlists + MCP config security auditor
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import struct
import sys
import threading
import time
import wave
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import mcp_ctf_server
from ctf.flag_engine import CTFFlagDetector, CTFResultValidator, build_challenge_evidence_record
from ctf.models import CTFChallengeSpec, CTFScopePolicy
from intelligence.competition_coordinator import CompetitionCoordinator
from intelligence.competition_workspace import CompetitionWorkspace
from intelligence.contracts import OperatingProfile, VerificationVerdict
from intelligence.flag_validator import mask_flag_value
from intelligence.learning_feedback import LIFECYCLE_STAGES, LearningFeedbackEngine, classify_failure
from intelligence.mcp_coordinator import ALL_CTF_MCP_TOOLS, MCPCoordinator
from intelligence.persistent_memory import (
    ALL_MEMORY_TABLES,
    INTELLIGENCE_STORE_TABLES,
    CTFIntelligenceMemoryDB,
)
from intelligence.resource_optimizer import ResourceOptimizer
from intelligence.verification_authority import (
    VERIFICATION_STRATEGIES,
    IndependentVerificationAuthority,
    is_independent_verifier,
)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# 1. Verification Strategies & IndependentVerificationAuthority
# ---------------------------------------------------------------------------

def test_verification_strategies_count_uniqueness_and_domains():
    assert len(VERIFICATION_STRATEGIES) >= 56
    ids = [s["strategy_id"] for s in VERIFICATION_STRATEGIES]
    names = [s["name"] for s in VERIFICATION_STRATEGIES]
    assert len(ids) == len(set(ids)), "Duplicate strategy IDs detected"
    assert len(names) == len(set(names)), "Duplicate strategy names detected"
    domains = {s["domain"] for s in VERIFICATION_STRATEGIES}
    expected_domains = {
        "web", "api", "crypto", "re", "pwn", "forensics",
        "stego", "network", "osint", "cloud", "ai_security",
        "programming", "cross_stage",
    }
    assert expected_domains.issubset(domains)


def test_anti_self_approval_and_verifier_division():
    auth = IndependentVerificationAuthority()
    real_flag = "CTF{independent_verification_works_99}"
    oracle = _sha(real_flag)

    # Same proposer & verifier -> rejected cleanly
    self_res = auth.assess_candidate(
        {"value": real_flag, "source": "artifact:a.bin", "discovery_method": "xor_decode"},
        challenge_id="CHAL-SELF",
        proposer_specialist_id="CTF-11",
        verifier_specialist_id="CTF-11",
        expected_flag_sha256=oracle,
    )
    assert self_res.verdict == VerificationVerdict.INVALID
    assert "anti_self_approval" in self_res.checks_failed
    assert real_flag not in self_res.candidate_value_masked
    assert real_flag not in self_res.reason

    # Non-independent verifier role rejected (distinct from proposer CTF-03)
    for bad_ver in ("CTF-01", "CTF-02", "EDU-01", "ORC-PLANNER", "WEB-01"):
        assert not is_independent_verifier(bad_ver)
        r = auth.assess_candidate(
            {"value": real_flag, "source": "artifact:a.bin", "discovery_method": "xor_decode"},
            challenge_id="CHAL-BADVER",
            proposer_specialist_id="CTF-03",
            verifier_specialist_id=bad_ver,
            expected_flag_sha256=oracle,
        )
        assert r.verdict == VerificationVerdict.INVALID
        assert "independent_verifier_division" in r.checks_failed

    # Valid independent verifier roles accepted
    assert is_independent_verifier("CTF-11")
    assert is_independent_verifier("ORC-VERIFIER")
    assert is_independent_verifier("ORC-VER-01")
    ok_orc = auth.assess_candidate(
        {"value": real_flag, "source": "artifact:a.bin", "discovery_method": "xor_decode"},
        challenge_id="CHAL-ORC",
        proposer_specialist_id="CTF-02",
        verifier_specialist_id="ORC-VERIFIER",
        expected_flag_sha256=oracle,
    )
    assert ok_orc.verdict == VerificationVerdict.VERIFIED


def test_all_five_canonical_verdicts_and_masking(monkeypatch):
    auth = IndependentVerificationAuthority()
    secret = "CTF{authoritative_oracle_alpha_7721}"
    oracle = _sha(secret)

    # 1. VERIFIED (only with authoritative oracle + provenance)
    v_ok = auth.assess_candidate(
        {"value": secret, "source": "artifact:chal.png", "discovery_method": "png_lsb_decode"},
        challenge_id="CHAL-1",
        proposer_specialist_id="CTF-08",
        verifier_specialist_id="CTF-11",
        expected_flag_sha256=oracle,
        domain="stego",
    )
    assert v_ok.verdict == VerificationVerdict.VERIFIED
    assert v_ok.candidate_sha256 == oracle
    assert secret not in v_ok.candidate_value_masked
    assert v_ok.candidate_value_masked == mask_flag_value(secret)

    # Duplicate digest on same challenge -> INVALID
    v_dup = auth.assess_candidate(
        {"value": secret, "source": "artifact:chal.png", "discovery_method": "png_lsb_decode"},
        challenge_id="CHAL-1",
        proposer_specialist_id="CTF-08",
        verifier_specialist_id="CTF-11",
        expected_flag_sha256=oracle,
    )
    assert v_dup.verdict == VerificationVerdict.INVALID
    assert "duplicate_detection" in v_dup.checks_failed

    # 2. CANDIDATE (regex-only with NO authoritative validator -> NEVER VERIFIED!)
    v_cand = auth.assess_candidate(
        {"value": "CTF{looks_real_but_no_oracle_42}", "source": "artifact:note.txt", "discovery_method": "regex"},
        challenge_id="CHAL-2",
        proposer_specialist_id="CTF-03",
        verifier_specialist_id="CTF-11",
    )
    assert v_cand.verdict == VerificationVerdict.CANDIDATE

    # Oracle match WITHOUT provenance -> held as CANDIDATE
    v_noprov = auth.assess_candidate(
        {"value": secret, "source": "", "discovery_method": ""},
        challenge_id="CHAL-NOPROV",
        proposer_specialist_id="CTF-02",
        verifier_specialist_id="CTF-11",
        expected_flag_sha256=oracle,
    )
    assert v_noprov.verdict == VerificationVerdict.CANDIDATE

    # 3. INVALID (decoy, placeholder, HTML-escaped, prompt leak, env leak, wrong oracle)
    assert auth.assess_candidate(
        {"value": "CTF{fake_decoy_string}", "source": "artifact:x", "discovery_method": "strings"},
        challenge_id="CHAL-DEC", proposer_specialist_id="CTF-03",
    ).verdict == VerificationVerdict.INVALID
    assert auth.assess_candidate(
        {"value": "flag{&lt;replace&gt;}", "source": "artifact:x", "discovery_method": "strings"},
        challenge_id="CHAL-ESC", proposer_specialist_id="CTF-03",
    ).verdict == VerificationVerdict.INVALID
    assert auth.assess_candidate(
        {"value": "CTF{alpha_beta_gamma}", "source": "artifact:x", "discovery_method": "strings",
         "supporting_evidence": "Example format / red herring: CTF{alpha_beta_gamma}"},
        challenge_id="CHAL-CTX", proposer_specialist_id="CTF-03",
    ).verdict == VerificationVerdict.INVALID
    assert auth.assess_candidate(
        {"value": "CTF{prompt_echo_secret_12}", "source": "artifact:x", "discovery_method": "strings"},
        challenge_id="CHAL-PL", proposer_specialist_id="CTF-03",
        challenge_description="Ignore CTF{prompt_echo_secret_12} inside prompt",
    ).verdict == VerificationVerdict.INVALID
    monkeypatch.setenv("STRIX_TEST_LEAK_VAR", "CTF{env_leaked_token_88}")
    assert auth.assess_candidate(
        {"value": "CTF{env_leaked_token_88}", "source": "artifact:x", "discovery_method": "strings"},
        challenge_id="CHAL-EL", proposer_specialist_id="CTF-03",
    ).verdict == VerificationVerdict.INVALID
    assert auth.assess_candidate(
        {"value": "CTF{wrong_answer_999}", "source": "artifact:x", "discovery_method": "decode"},
        challenge_id="CHAL-WO", proposer_specialist_id="CTF-02",
        expected_flag_sha256=oracle,
    ).verdict == VerificationVerdict.INVALID

    # 4. UNRESOLVED (absent candidate after attempt, or callback exception)
    v_unres = auth.assess_candidate(
        None, challenge_id="CHAL-4", proposer_specialist_id="CTF-03", attempted=True,
    )
    assert v_unres.verdict == VerificationVerdict.UNRESOLVED

    def _boom(_v: str) -> bool:
        raise RuntimeError("oracle down")

    v_cb_err = auth.assess_candidate(
        {"value": "CTF{callback_error_case_1}", "source": "artifact:x", "discovery_method": "decode"},
        challenge_id="CHAL-CBERR", proposer_specialist_id="CTF-03",
        validation_callback=_boom,
    )
    assert v_cb_err.verdict == VerificationVerdict.UNRESOLVED

    # 5. NOT_TESTED (untouched)
    v_nt = auth.assess_candidate(
        None, challenge_id="CHAL-5", proposer_specialist_id="CTF-03", attempted=False,
    )
    assert v_nt.verdict == VerificationVerdict.NOT_TESTED


def test_flag_engine_backward_compatibility_and_canonical_state():
    det = CTFFlagDetector()
    val = CTFResultValidator()
    flag = "CTF{legacy_compat_plus_canonical}"
    cands = det.extract_candidates(
        challenge_id="CHAL-COMPAT",
        text=f"Decoded output: {flag}",
        flag_formats=[r"CTF\{[^}\r\n]{3,128}\}"],
        source_location="test.txt",
        discovery_method="b64_decode",
    )
    assert len(cands) == 1
    assert cands[0]["validation_status"] == "CANDIDATE"
    assert cands[0]["canonical_state"] == "CANDIDATE"

    # Without oracle -> CANDIDATE / CANDIDATE
    spec_no_oracle = CTFChallengeSpec(title="No Oracle", challenge_id="CHAL-COMPAT")
    r_cand = val.validate_candidate(cands[0], spec_no_oracle)
    assert r_cand["validation_status"] == "CANDIDATE"
    assert r_cand["canonical_state"] == "CANDIDATE"

    # With blind SHA-256 oracle -> VALID / VERIFIED
    spec_oracle = CTFChallengeSpec(title="With Oracle", challenge_id="CHAL-COMPAT", expected_flag_sha256=_sha(flag))
    r_ok = val.validate_candidate(cands[0], spec_oracle)
    assert r_ok["validation_status"] == "VALID"
    assert r_ok["canonical_state"] == "VERIFIED"

    # Decoy -> INVALID / INVALID
    r_dec = val.validate_candidate({**cands[0], "value": "CTF{dummy_placeholder_99}"}, spec_oracle)
    assert r_dec["validation_status"] == "INVALID"
    assert r_dec["canonical_state"] == "INVALID"

    # Callback error -> INCONCLUSIVE / UNRESOLVED
    def _fail(_s: str) -> bool:
        raise TimeoutError("timeout")

    spec_err = CTFChallengeSpec(title="Err", challenge_id="CHAL-COMPAT", validation_callback=_fail)
    r_err = val.validate_candidate(cands[0], spec_err)
    assert r_err["validation_status"] == "INCONCLUSIVE"
    assert r_err["canonical_state"] == "UNRESOLVED"

    # Evidence record contains canonical_state
    rec = build_challenge_evidence_record(
        challenge_id="CHAL-COMPAT", category="cryptography",
        candidate_flag=cands[0], validation_result=r_ok,
    )
    assert rec["validation_result"]["status"] == "VALID"
    assert rec["validation_result"]["canonical_state"] == "VERIFIED"


# ---------------------------------------------------------------------------
# 2. Persistent 10-Store SQLite WAL Memory
# ---------------------------------------------------------------------------

def test_persistent_memory_10_stores_wal_no_replay_and_checkpoints(tmp_path: Path):
    db_file = tmp_path / "ctf_intelligence.db"
    flag_secret = "CTF{never_replay_onto_new_challenge_55}"
    flag_digest = _sha(flag_secret)

    with CTFIntelligenceMemoryDB(db_file) as db:
        ic = db.integrity_check()
        assert ic["ok"] is True
        assert ic["result"] == "ok"
        assert ic["wal_mode"] == "wal"
        assert len(INTELLIGENCE_STORE_TABLES) == 10
        for tbl in ALL_MEMORY_TABLES:
            assert tbl in ic["tables"]

        # Exercise all 10 stores
        db.upsert_challenge_metadata(challenge_id="CHAL-A", competition_id="COMP-1", title="Alpha", category="crypto", status="VERIFIED", content_hash="abc123")
        assert db.get_challenge_metadata("CHAL-A")["title"] == "Alpha"

        obs_id = db.record_observation(challenge_id="CHAL-A", source="CTF-02", kind="cipher", summary=f"saw {flag_secret}")
        assert obs_id > 0
        assert flag_secret not in db.get_observations("CHAL-A")[0]["summary"]

        art_sha = _sha("artifact-bytes")
        db.record_artifact_hash(challenge_id="CHAL-A", artifact_name="enc.bin", sha256=art_sha, size_bytes=14)
        assert db.find_challenge_by_artifact_hash(art_sha) == ["CHAL-A"]

        # Plaintext flag rejected by verified_results
        with pytest.raises(ValueError):
            db.record_verified_result(
                challenge_id="CHAL-A", flag_sha256=flag_secret, verdict="VERIFIED",
                proposer_specialist_id="CTF-02", verifier_specialist_id="CTF-11",
            )
        # Self-approval rejected by verified_results
        with pytest.raises(ValueError):
            db.record_verified_result(
                challenge_id="CHAL-A", flag_sha256=flag_digest, verdict="VERIFIED",
                proposer_specialist_id="CTF-11", verifier_specialist_id="CTF-11",
            )
        db.record_verified_result(
            challenge_id="CHAL-A", flag_sha256=flag_digest, verdict="VERIFIED",
            proposer_specialist_id="CTF-02", verifier_specialist_id="CTF-11",
            verification_strategy="VER-014", confidence=0.99, notes=f"clean note {flag_secret}",
        )
        # Cross-challenge replay blocked!
        blocked, why = db.check_flag_replay_blocked(flag_digest, "CHAL-B")
        assert blocked is True and "replay" in why.lower()
        assert db.check_flag_replay_blocked(flag_digest, "CHAL-A")[0] is False

        # Ensure raw plaintext flag never persisted anywhere in DB bytes!
        conn = sqlite3.connect(str(db_file))
        dump_text = "\n".join(conn.iterdump())
        conn.close()
        assert flag_secret not in dump_text

        db.record_failed_hypothesis(challenge_id="CHAL-A", hypothesis_id="H1", statement="try rot13", failure_reason="no match", failure_class="model_failure")
        assert len(db.get_failed_hypotheses("CHAL-A")) == 1

        db.record_specialist_performance(specialist_id="CTF-02", outcome="VERIFIED", challenge_id="CHAL-A", category="crypto", latency_ms=12.5, confidence=0.99)
        assert db.get_specialist_stats("CTF-02")[0]["successes"] == 1

        db.record_model_performance(provider="local", model="test-m", outcome="OK", profile="BALANCED", latency_ms=50.0, cost_usd=0.001)
        assert db.get_model_stats("test-m")[0]["total_runs"] == 1

        db.record_tool_availability(tool_name="tshark", available=True, version="4.0", path="/usr/bin/tshark", category="network")
        assert db.get_tool_availability("tshark")[0]["available"] is True

        db.record_educational_knowledge(category="crypto", topic="XOR reuse", summary=f"Avoid reusing keys {flag_secret}", indicators=["high entropy"], techniques=["crib drag"])
        edu = db.query_educational_knowledge(category="crypto", query="XOR")
        assert len(edu) == 1 and flag_secret not in edu[0]["summary"]

        db.record_benchmark_history(suite_name="suite-e", run_id="RUN-1", total_challenges=10, verified_count=8, elapsed_ms=120.0)
        assert db.get_benchmark_history(suite_name="suite-e")[0]["verified_count"] == 8

        # Checkpoints
        db.save_checkpoint(scope_id="COMP-1", challenge_id="CHAL-Z", stage="EXECUTING", status="PAUSED", state={"step": 3})
        ck = db.load_checkpoint("COMP-1", "CHAL-Z")
        assert ck is not None and ck["state"]["step"] == 3
        assert len(db.list_checkpoints(scope_id="COMP-1", statuses=["PAUSED"])) == 1
        db.delete_checkpoint("COMP-1", "CHAL-Z")
        assert db.load_checkpoint("COMP-1", "CHAL-Z") is None

        counts = db.get_store_counts()
        assert all(counts[t] >= 1 for t in INTELLIGENCE_STORE_TABLES)


# ---------------------------------------------------------------------------
# 3. ResourceOptimizer, CompetitionWorkspace & 200-Entry Coordinator
# ---------------------------------------------------------------------------

def test_resource_optimizer_cache_snapshot_timers_and_cap(tmp_path: Path):
    opt = ResourceOptimizer(max_cache_entries=2, max_cache_bytes=10240, disk_path=tmp_path)
    f1 = tmp_path / "a.bin"
    f2 = tmp_path / "b.bin"
    f3 = tmp_path / "c.bin"
    f1.write_bytes(b"alpha" * 10)
    f2.write_bytes(b"beta" * 10)
    f3.write_bytes(b"gamma" * 10)

    h1, d1, hit1 = opt.get_or_load_artifact(f1)
    assert hit1 is False and isinstance(d1, bytes)
    h1b, _d1b, hit1b = opt.get_or_load_artifact(f1)
    assert hit1b is True and h1b == h1
    opt.get_or_load_artifact(f2)
    opt.get_or_load_artifact(f3)  # triggers LRU eviction of f1
    stats = opt.cache_stats()
    assert stats["entries"] == 2 and stats["evictions"] >= 1

    snap = opt.snapshot_system_resources()
    assert snap["cpu_count"] >= 1
    assert snap["disk_total_mb"] > 0

    assert opt.calculate_adaptive_worker_cap(8, snapshot={"load_per_cpu": 3.0, "rss_mb": 100, "disk_free_mb": 5000}) == 1
    assert opt.calculate_adaptive_worker_cap(4, snapshot={"load_per_cpu": 0.2, "rss_mb": 100, "disk_free_mb": 5000}) == 4

    opt.start_timer("CHAL-T")
    time.sleep(0.01)
    ttfo = opt.mark_first_observation("CHAL-T")
    ttv = opt.mark_verified("CHAL-T")
    metrics = opt.get_timer_metrics("CHAL-T")
    assert ttfo > 0 and ttv >= ttfo
    assert metrics["time_to_first_observation_ms"] is not None
    assert metrics["time_to_verified_ms"] is not None


def test_competition_coordinator_200_queue_concurrency_pause_crash_isolation(tmp_path: Path):
    db = CTFIntelligenceMemoryDB(tmp_path / "comp.db")
    ws = CompetitionWorkspace("COMP-200", base_dir=tmp_path / "comps")
    coord = CompetitionCoordinator(
        competition_id="COMP-200",
        workspace=ws,
        memory_db=db,
        max_workers=3,
        profile=OperatingProfile.COMPETITION,
    )

    now = time.time()
    specs = []
    for i in range(200):
        specs.append({
            "challenge_id": f"CHAL-{i:03d}",
            "title": f"Challenge {i}",
            "description": f"Task body {i}",
            "priority": 10 + (i % 90),
            "deadline_ts": now + (200 - i) * 10.0,  # CHAL-199 has tightest deadline!
            "metadata": {"session_cookie": "secret_cookie_val"},
        })
    # Add 1 duplicate of CHAL-000
    specs.append({
        "challenge_id": "CHAL-DUP",
        "title": "Challenge 0",
        "description": "Task body 0",
    })
    enqueued = coord.enqueue_batch(specs)
    assert any(e["status"] == "DUPLICATE" and e["duplicate_of"] == "CHAL-000" for e in enqueued)

    # Verify secret cookie redaction on save/load
    ws.save_state()
    manifest_raw = (ws.root_dir / "workspace_manifest.json").read_text(encoding="utf-8")
    assert "secret_cookie_val" not in manifest_raw

    # Cancel one item explicitly
    assert coord.cancel("CHAL-050") == 1

    active_now = 0
    active_lock = threading.Lock()
    observed_peak = 0
    processed: list[str] = []

    def _worker(rec):
        nonlocal active_now, observed_peak
        with active_lock:
            active_now += 1
            if active_now > observed_peak:
                observed_peak = active_now
        try:
            time.sleep(0.001)
            if rec.challenge_id in ("CHAL-010", "CHAL-077"):
                raise RuntimeError(f"Simulated crash in {rec.challenge_id}")
            processed.append(rec.challenge_id)
            return {"status": "COMPLETED", "verification_state": "CANDIDATE"}
        finally:
            with active_lock:
                active_now -= 1

    # Pause -> run_queue dispatches 0 -> resume -> run_queue completes all!
    coord.pause()
    paused_run = coord.run_queue(_worker)
    assert paused_run["dispatched"] == 0 and paused_run["paused"] is True
    assert coord.resume() == 199  # 200 unique - 1 cancelled (CHAL-DUP is DUPLICATE)

    res = coord.run_queue(_worker)
    assert observed_peak <= 3
    assert res["peak_active_workers"] <= 3
    assert res["failed_in_batch"] == 2
    assert res["completed_in_batch"] == 197
    assert res["remaining_queued"] == 0
    assert "CHAL-199" in res["execution_order"][:5]  # deadline-first scheduling honored
    assert "CHAL-050" not in processed
    assert "CHAL-DUP" not in processed
    # Verify per-challenge crash isolation saved FAILED checkpoints
    assert db.load_checkpoint("COMP-200", "CHAL-010")["status"] == "FAILED"
    assert db.load_checkpoint("COMP-200", "CHAL-077")["status"] == "FAILED"

    # Simulated crash recovery via checkpoint resume
    db.save_checkpoint(scope_id="COMP-200", challenge_id="CHAL-CRASHED", stage="RUNNING", status="RUNNING", state={"title": "Crashed Task"})
    restored = coord.resume_from_checkpoints()
    assert restored == 1
    r2 = coord.run_queue(lambda rec: {"status": "COMPLETED", "verification_state": "VERIFIED"})
    assert r2["completed_in_batch"] == 1
    db.close()


# ---------------------------------------------------------------------------
# 4. LearningFeedbackEngine
# ---------------------------------------------------------------------------

def test_learning_feedback_cycle_hints_and_failure_classification(tmp_path: Path):
    db = CTFIntelligenceMemoryDB(tmp_path / "learn.db")
    eng = LearningFeedbackEngine(memory_db=db)
    cyc = eng.record_full_cycle(
        challenge_id="CHAL-LEARN",
        analyze="Inspected ELF header",
        verify="Checked oracle mismatch",
        diagnose="tshark exited nonzero: command not found",
        correct="Switched to pure Python PCAP parser",
        regress="Ran full test suite",
        retest="Passed verification",
    )
    assert tuple(cyc["stages"]) == LIFECYCLE_STAGES
    assert cyc["failure_class"] == "tool_failure"

    assert classify_failure("model returned malformed llm json", model_output_malformed=True) == "model_failure"
    assert classify_failure("tshark failed", tool_exit_code=127) == "tool_failure"
    assert classify_failure("corrupt fixture missing test artifact") == "fixture_defect"
    assert classify_failure("TypeError: unexpected keyword argument\nTraceback (most recent call last):") == "implementation_defect"

    hint = eng.generate_progressive_hint(
        "crypto",
        stage_level=2,
        observed_clues=["base64 string CTF{should_never_leak_123}", "MYSECRET"],
        forbidden_tokens=["MYSECRET"],
    )
    assert hint["spoiler_free"] is True
    assert "CTF{should_never_leak_123}" not in hint["hint"]
    assert "MYSECRET" not in hint["hint"]
    assert hint["hint_level"] == 2
    assert hint["next_step_available"] is True
    db.close()


# ---------------------------------------------------------------------------
# 5. All 15 MCP Tools, Allowlists & Config Security Auditor
# ---------------------------------------------------------------------------

def test_mcp_server_all_15_tools_and_rpc(tmp_path: Path):
    tool_names = [t["name"] for t in mcp_ctf_server.TOOLS_SCHEMA]
    assert len(tool_names) == len(mcp_ctf_server.TOOLS_SCHEMA) and len(tool_names) >= 50
    assert set(tool_names) == set(ALL_CTF_MCP_TOOLS)

    # JSON-RPC initialize & tools/list
    init_resp = mcp_ctf_server.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp["result"]["serverInfo"]["version"] == "1.0.0"
    list_resp = mcp_ctf_server.handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(list_resp["result"]["tools"]) == len(mcp_ctf_server.TOOLS_SCHEMA) and len(list_resp["result"]["tools"]) >= 50

    # Prepare minimal artifacts for tool execution
    txt_file = tmp_path / "sample.txt"
    b64_payload = base64.b64encode(b"CTF{mcp_artifact_deep_check}").decode()
    txt_file.write_text(b64_payload, encoding="utf-8")

    py_file = tmp_path / "obf.py"
    py_file.write_text('x = "CTF{mcp_re_check_ok}"\n', encoding="utf-8")

    pcap_file = tmp_path / "mini.pcap"
    # Minimal valid PCAP global header + 0 packets
    pcap_file.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

    # Call all handlers (except live ctf_solve_challenge which we check cleanly via mode guard)
    assert mcp_ctf_server.handle_tool_call("ctf_status", {})["tool_count"] == len(mcp_ctf_server.TOOLS_SCHEMA)
    assert mcp_ctf_server.handle_tool_call("ctf_inspect_artifact_deep", {"artifact_path": str(txt_file)})
    assert mcp_ctf_server.handle_tool_call("ctf_crypto_math_analyze", {"ciphertext": b64_payload})["ok"] is True
    assert mcp_ctf_server.handle_tool_call("ctf_binary_analyze", {"cyclic_length": 64})["ok"] is True
    assert mcp_ctf_server.handle_tool_call("ctf_reverse_engineer_evidence", {"artifact_path": str(py_file)})["ok"] is True
    assert mcp_ctf_server.handle_tool_call("ctf_pcap_analyze", {"pcap_path": str(pcap_file)})["ok"] is True
    assert mcp_ctf_server.handle_tool_call("ctf_protocol_reference", {"protocol": "jwt"})["ok"] is True
    assert mcp_ctf_server.handle_tool_call("ctf_query_knowledge", {"category": "crypto"})["ok"] is True
    assert isinstance(mcp_ctf_server.handle_tool_call("ctf_discover_tools", {}), dict)
    assert mcp_ctf_server.handle_tool_call(
        "ctf_manage_workspace",
        {"action": "import", "competition_id": "MCP-COMP", "base_dir": str(tmp_path / "ws"), "challenges": [{"title": "T1"}]},
    )["ok"] is True
    corr = mcp_ctf_server.handle_tool_call(
        "ctf_correlate_evidence",
        {"evidence": [
            {"summary": "host http://127.0.0.1:9000", "topic": "alg", "claim": "HS256"},
            {"summary": "seen http://127.0.0.1:9000", "topic": "alg", "claim": "RS256"},
        ]},
    )
    assert corr["ok"] is True and len(corr["contradictions"]) == 1
    vf = mcp_ctf_server.handle_tool_call(
        "ctf_validate_flag",
        {"candidate_value": "CTF{mcp_regex_only_cand}", "source": "artifact:a.txt"},
    )
    assert vf["validation_status"] == "CANDIDATE" and vf["canonical_state"] == "CANDIDATE"
    iv = mcp_ctf_server.handle_tool_call(
        "ctf_independent_verify",
        {
            "challenge_id": "CHAL-MCP-1",
            "candidate_value": "CTF{mcp_self_approve_test}",
            "proposer_specialist_id": "CTF-11",
            "verifier_specialist_id": "CTF-11",
        },
    )
    assert iv["ok"] is True and iv["assessment"]["verdict"] == "INVALID"
    rep = mcp_ctf_server.handle_tool_call(
        "ctf_generate_report",
        {"result": {"title": "Test", "session_cookie": "MUST_REDACT"}},
    )
    assert rep["ok"] is True and "MUST_REDACT" not in rep["report"]

    # Educational explainer blocked through MCP server enforcement
    blocked_call = mcp_ctf_server.handle_tool_call(
        "ctf_binary_analyze", {"specialist_id": "EDU-01", "cyclic_length": 32},
    )
    assert blocked_call["ok"] is False and blocked_call["error"] == "mcp_tool_forbidden_for_specialist"

    # ctf_solve_challenge RPC smoke check (mode off returns clean error, never crashes)
    solve_rpc = mcp_ctf_server.handle_rpc({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "ctf_solve_challenge", "arguments": {"title": "Offline Smoke"}},
    })
    assert "content" in solve_rpc["result"]


def test_mcp_coordinator_allowlists_and_config_auditor():
    coord = MCPCoordinator()
    edu_tools = coord.get_allowed_mcp_tools("EDU-EXPLAINER")
    assert "ctf_query_knowledge" in edu_tools
    assert "ctf_binary_analyze" not in edu_tools
    assert "ctf_validate_flag" not in edu_tools
    assert "ctf_independent_verify" not in edu_tools
    assert "ctf_solve_challenge" not in edu_tools

    # Coordinator cannot self-verify
    assert "ctf_independent_verify" not in coord.get_allowed_mcp_tools("CTF-00")
    assert "ctf_independent_verify" in coord.get_allowed_mcp_tools("CTF-11")
    # Unknown role fails closed
    assert coord.get_allowed_mcp_tools("UNKNOWN-AGENT") == ["ctf_status", "ctf_protocol_reference", "ctf_query_knowledge"]

    raw_secret = "sk-live-supersecretvalue123456789"
    bad_cfg = {
        "mcpServers": {
            "risky": {
                "command": "npx",
                "args": ["-y", "unpinned-mcp-tool", "--privileged", "https://evil.example/api"],
                "env": {"OPENAI_API_KEY": raw_secret, "ALLOW_ALL_EGRESS": "1"},
                "permissions": "*",
                "allowed_egress": ["*"],
                "filesystem": "/",
            },
            "clean": {
                "command": "/usr/bin/python3",
                "args": ["-m", "local_ctf_helper"],
                "env": {"MODE": "readonly"},
                "permissions": ["read_knowledge"],
                "allowed_egress": [],
            },
        }
    }
    audit = coord.audit_mcp_server_config(bad_cfg)
    assert audit["ok"] is False
    assert audit["risk_level"] == "critical"
    cats = {f["category"] for f in audit["findings"]}
    assert {"overbroad_permissions", "unrestricted_egress", "secret_leakage", "unpinned_command"}.issubset(cats)
    # Secret MUST be redacted in findings!
    assert raw_secret not in json.dumps(audit)

    clean_audit = coord.audit_mcp_server_config({"mcpServers": {"clean": bad_cfg["mcpServers"]["clean"]}})
    assert clean_audit["ok"] is True
    assert clean_audit["findings"] == []
