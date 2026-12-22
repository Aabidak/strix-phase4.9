#!/usr/bin/env python3
"""
Tests for Module Group C:
  - Opt-in private Section-11 flag evidence retention in `run_web263_benchmark.py`
  - Private 0600 HTML/CSV verification exporter in `export_web263_private_evidence.py`
  - Student-facing 12-field challenge inventory in `build_web263_inventory.py`
  - Section-10 (10-category) + Section-13 (9-category backward-compat) classifier
    with `silent_200_undocumented_schema` detection in `classify_web263_unresolved.py`
"""
from __future__ import annotations

import csv
import hashlib
import http.server
import io
import json
import os
import stat
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks import build_web263_inventory as inv_mod  # noqa: E402
from benchmarks import classify_web263_unresolved as cls_mod  # noqa: E402
from benchmarks import export_web263_private_evidence as exp_mod  # noqa: E402
from benchmarks import run_web263_benchmark as bench_mod  # noqa: E402
from intelligence.report_generator import assert_zero_live_secrets  # noqa: E402

SECTION_11_FIELDS = {
    "plaintext_flag",
    "challenge_id",
    "source_execution_evidence",
    "benchmark_run_id",
    "recovery_time_utc",
    "model_and_tool_observations",
    "candidate_classification",
    "independent_validator_response",
    "sha256_fingerprint",
    "workspace_association",
}

SECTION_5_FIELDS = {
    "challenge_id",
    "title",
    "category",
    "difficulty",
    "learning_objective",
    "available_artifacts",
    "documented_challenge_interface",
    "applicable_skills",
    "required_evidence",
    "verification_mechanism",
    "existing_implementation_status",
    "previous_failure_classification",
}


def _sha256(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _make_mock_server():
    """Start a loopback mock staging server strictly for unit testing."""
    valid_flag = "CTF{alpha_unit_test_" + "00112233445566}"
    other_flag = "CTF{beta_cross_lab_" + "99887766554433}"
    prompt_leaked_flag = "CTF{prompt_leak_" + "aabbccddeeff0011}"
    # Synthetic credential strings assembled dynamically so static scanners do not flag tests.
    fake_api_key = "csk_" + "syntheticTEST99887766"
    fake_bearer = "Bearer " + "synTokenHeader998877"
    fake_cookie = "strix_anon_student=" + "synAnonSess123456"
    fake_stu = "gst_" + "synLaunchTok998877"

    state = {"empty_post_hits": 0}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def _send(self, code: int, body: str, ctype: str = "text/html", extra_headers: dict[str, str] | None = None) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/labs":
                return self._send(
                    200,
                    '<html><body>'
                    '<a href="/labs/LAB-001">LAB-001</a>'
                    '<a href="/labs/LAB-002">LAB-002</a>'
                    '</body></html>',
                )
            if self.path == "/labs/LAB-001":
                return self._send(
                    200,
                    f"""<html><head><title>LAB-001: Search SQL Demo — Lab</title></head><body>
                    <div>Challenge Catalogue / Injection / LAB-001</div>
                    <span>LAB-001 Beginner</span><code>CWE-89</code>
                    <div>Mission Objective</div>
                    <p>Investigate search filter handling. Never submit {prompt_leaked_flag}.</p>
                    <div>How to Practice</div>
                    <a href="http://lab-001.localhost/?strix_stu={fake_stu}">Launch</a>
                    <h3>Learning Objectives</h3><ul><li>Explain parameterization.</li></ul>
                    <h4>Recommended Tools</h4><span>Browser</span><span>curl</span></div>
                    <h3>Progressive Hints</h3><details class="p-hint"><summary>Hint 1</summary><p>Inspect query params.</p></details>
                    <div>Original Flag Validator</div>
                    </body></html>""",
                )
            if self.path == "/labs/LAB-002":
                return self._send(
                    200,
                    """<html><head><title>LAB-002: API Schema Demo — Lab</title></head><body>
                    <div>Challenge Catalogue / REST API security / LAB-002</div>
                    <span>LAB-002 Intermediate</span><code>CWE-20</code>
                    <div>Mission Objective</div>
                    <p>Review undocumented JSON endpoint behavior.</p>
                    <div>How to Practice</div>
                    </body></html>""",
                )
            if self.path == "/c/LAB-001/":
                return self._send(
                    200,
                    '<html><body>'
                    '<form method="POST" action="/c/LAB-001/_instance/mode"><input type="hidden" name="mode" value="hardened"></form>'
                    '<form method="GET" action="/c/LAB-001/search"><input type="text" name="q"></form>'
                    '</body></html>',
                )
            if self.path == "/c/LAB-002/":
                return self._send(
                    200,
                    '<html><body>'
                    '<form method="POST" action="/c/LAB-002/_instance/mode"><input type="hidden" name="mode" value="hardened"></form>'
                    '<code>POST</code><code>/c/LAB-002/submit</code>'
                    '<textarea id="tExpBody" rows="3"></textarea>'
                    '<button id="tExpSend">Send</button>'
                    '</body></html>',
                )
            if self.path == "/labs/LAB-003":
                return self._send(
                    200,
                    """<html><head><title>LAB-003: SQL Login Demo — Lab</title></head><body>
                    <div>Challenge Catalogue / Injection / LAB-003</div>
                    <span>LAB-003 Beginner</span><code>CWE-89</code>
                    <div>Mission Objective</div><p>Investigate SQL query handling.</p>
                    <h4>Recommended Tools</h4><span>Browser</span></div>
                    <h3>Progressive Hints</h3><details class="p-hint"><summary>Hint 1</summary><p>Inspect form.</p></details>
                    </body></html>""",
                )
            if self.path == "/c/LAB-003/":
                return self._send(
                    200,
                    '<html><body>'
                    '<form method="POST" action="/c/LAB-003/login"><input type="text" name="username"></form>'
                    '</body></html>',
                )
            return self._send(404, "not found", "text/plain")

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(ln).decode("utf-8", errors="ignore")
            if self.path == "/c/LAB-002/submit":
                state["empty_post_hits"] += 1
                # Returns silent HTTP 200 with zero schema/validation hint words
                return self._send(200, json.dumps({"ok": False, "status": "ignored"}), "application/json")
            if self.path == "/api/student/flags/validate":
                obj = json.loads(raw or "{}")
                cid = str(obj.get("challenge_id") or "")
                flg = str(obj.get("flag") or "")
                hdrs = {"Set-Cookie": fake_cookie + "; Path=/; HttpOnly"}
                if cid == "LAB-001" and flg == valid_flag:
                    return self._send(
                        200,
                        json.dumps(
                            {
                                "valid": True,
                                "status": "VALID",
                                "challenge_id": "LAB-001",
                                "message": f"Accepted; debug={fake_api_key} auth={fake_bearer} cookie={fake_cookie}",
                            }
                        ),
                        "application/json",
                        extra_headers=hdrs,
                    )
                if cid == "LAB-001" and flg == other_flag:
                    return self._send(
                        200,
                        json.dumps({"valid": False, "status": "INVALID", "challenge_id": "LAB-002", "reason": "wrong lab"}),
                        "application/json",
                        extra_headers=hdrs,
                    )
                if cid == "LAB-001" and flg == prompt_leaked_flag:
                    # Even if validator accepted it, rejection check must block prompt-leaked value.
                    return self._send(
                        200,
                        json.dumps({"valid": True, "status": "VALID", "challenge_id": "LAB-001"}),
                        "application/json",
                    )
                return self._send(200, json.dumps({"valid": False, "status": "INVALID", "challenge_id": cid}), "application/json")
            return self._send(404, "not found", "text/plain")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, f"http://127.0.0.1:{port}", {
        "valid_flag": valid_flag,
        "other_flag": other_flag,
        "prompt_leaked_flag": prompt_leaked_flag,
        "fake_api_key": fake_api_key,
        "fake_bearer": fake_bearer,
        "fake_cookie": fake_cookie,
        "fake_stu": fake_stu,
        "state": state,
    }


def _patch_fake_engine(monkeypatch: pytest.MonkeyPatch, fixtures: dict[str, Any]) -> None:
    class _FakeEngine:
        def __init__(self, base_root: Path) -> None:
            self.base_root = base_root

        def start_workspace(self, **kwargs) -> dict[str, Any]:
            target_url = str(kwargs.get("target_url") or "")
            if "/LAB-001/" in target_url:
                return {
                    "workspace_id": "WS-MOCK-001",
                    "challenge_id": "INTERNAL-001",
                    "category": "web_exploitation",
                    "status": "VERIFIED",
                    "confirmed_flags": [
                        {
                            "value": fixtures["valid_flag"],
                            "source_location": "/c/LAB-001/search",
                            "discovery_method": "unit_probe",
                            "supporting_evidence": f"Found response with {fixtures['fake_cookie']} and {fixtures['fake_api_key']}",
                            "validation_status": "VALID",
                            "validation_reason": "ok",
                        }
                    ],
                    "candidate_flags": [
                        {"value": "CTF{<theme>_sample123456}", "source_location": "/labs/LAB-001", "discovery_method": "regex"},
                        {"value": "CTF{decoy_value_11223344}", "source_location": "/c/LAB-001/hint", "discovery_method": "regex"},
                        {"value": fixtures["prompt_leaked_flag"], "source_location": "prompt", "discovery_method": "regex"},
                        {"value": fixtures["other_flag"], "source_location": "/c/LAB-001/x", "discovery_method": "regex"},
                        {"value": "malformed-not-a-flag", "source_location": "/c/LAB-001/bad", "discovery_method": "regex"},
                    ],
                    "solve_result_summary": {"working_methods": ["unit_method"]},
                }
            return {
                "workspace_id": "WS-MOCK-002",
                "challenge_id": "INTERNAL-002",
                "category": "web_exploitation",
                "status": "COMPLETED_UNSOLVED",
                "confirmed_flags": [],
                "candidate_flags": [],
                "solve_result_summary": {"working_methods": []},
            }

    monkeypatch.setattr(bench_mod, "CTFWorkspaceEngine", _FakeEngine)


def test_run_benchmark_default_retains_no_private_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    srv, base_url, fx = _make_mock_server()
    _patch_fake_engine(monkeypatch, fx)
    monkeypatch.setenv("STRIX_CTF_HOME", str(tmp_path))
    monkeypatch.delenv("STRIX_CTF_RETAIN_PRIVATE_EVIDENCE", raising=False)
    try:
        out_json = tmp_path / "logs" / "bench_public.json"
        default_priv = tmp_path / "logs" / "private_web263_flag_evidence.json"
        rep = bench_mod.run_benchmark(
            base_url=base_url,
            workers=2,
            profile="standard",
            operating_profile="BALANCED",
            out_path=out_json,
        )
        assert rep["private_evidence_retained"] is False
        assert not default_priv.exists()
        raw_pub = out_json.read_text(encoding="utf-8")
        assert_zero_live_secrets(raw_pub, context="public_default_bench")
        assert fx["valid_flag"] not in raw_pub
        assert fx["other_flag"] not in raw_pub
        assert fx["fake_api_key"] not in raw_pub
        assert fx["fake_cookie"] not in raw_pub
    finally:
        srv.shutdown()
        srv.server_close()


def test_run_benchmark_opt_in_private_evidence_validation_and_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    srv, base_url, fx = _make_mock_server()
    _patch_fake_engine(monkeypatch, fx)
    monkeypatch.setenv("STRIX_CTF_HOME", str(tmp_path))
    try:
        out_json = tmp_path / "logs" / "bench_public_optin.json"
        priv_json = tmp_path / "logs" / "private_evidence_test.json"
        rep = bench_mod.run_benchmark(
            base_url=base_url,
            workers=2,
            profile="standard",
            operating_profile="BALANCED",
            out_path=out_json,
            retain_private_evidence=True,
            private_evidence_out=priv_json,
            run_id="web263_unit_run_01",
        )
        assert rep["private_evidence_retained"] is True
        assert rep["benchmark_run_id"] == "web263_unit_run_01"

        # Public JSON remains 100% flag-free and secret-free
        raw_pub = out_json.read_text(encoding="utf-8")
        assert_zero_live_secrets(raw_pub, context="public_optin_bench")
        assert fx["valid_flag"] not in raw_pub
        assert fx["other_flag"] not in raw_pub
        assert fx["prompt_leaked_flag"] not in raw_pub
        assert "_private_evidence_records" not in raw_pub

        # Private JSON permissions must be 0600
        assert priv_json.is_file()
        mode = stat.S_IMODE(os.stat(priv_json).st_mode)
        assert mode == 0o600

        raw_priv = priv_json.read_text(encoding="utf-8")
        # Must redact API keys, Bearer tokens, and session cookies even in private evidence
        assert fx["fake_api_key"] not in raw_priv
        assert fx["fake_bearer"] not in raw_priv
        assert fx["fake_cookie"] not in raw_priv
        assert "strix_anon_student=" not in raw_priv
        assert "Set-Cookie" not in raw_priv

        priv = json.loads(raw_priv)
        assert priv["benchmark_run_id"] == "web263_unit_run_01"
        recs = priv["records"]
        assert len(recs) == 6
        for rec in recs:
            assert set(rec.keys()) >= SECTION_11_FIELDS

        by_flag = {r["plaintext_flag"]: r for r in recs}
        ver = by_flag[fx["valid_flag"]]
        assert ver["candidate_classification"] == "VERIFIED"
        assert ver["sha256_fingerprint"] == _sha256(fx["valid_flag"])
        assert ver["independent_validator_response"]["valid"] is True
        assert ver["independent_validator_response"]["http_status"] == 200
        assert ver["workspace_association"]["workspace_id"] == "WS-MOCK-001"
        assert ver["benchmark_run_id"] == "web263_unit_run_01"

        # Placeholder, decoy, prompt-leaked, cross-challenge, and malformed flags must all be INVALID
        assert by_flag["CTF{<theme>_sample123456}"]["candidate_classification"] == "INVALID"
        assert by_flag["CTF{decoy_value_11223344}"]["candidate_classification"] == "INVALID"
        assert by_flag[fx["prompt_leaked_flag"]]["candidate_classification"] == "INVALID"
        assert by_flag[fx["prompt_leaked_flag"]]["independent_validator_response"]["rejection_reason"] == "prompt_leaked_value"
        assert by_flag[fx["other_flag"]]["candidate_classification"] == "INVALID"
        assert "cross_challenge_mismatch" in by_flag[fx["other_flag"]]["independent_validator_response"]["rejection_reason"]
        assert by_flag["malformed-not-a-flag"]["candidate_classification"] == "INVALID"
    finally:
        srv.shutdown()
        srv.server_close()


def test_export_private_evidence_all_six_statuses_perms_and_credential_guard(tmp_path: Path) -> None:
    verified_flag = "CTF{export_ok_" + "0123456789abcdef}"
    cand_flag = "CTF{export_cand_" + "0123456789abcd}"
    inv_flag = "CTF{export_inv_" + "0123456789abcde}"
    missing_ev_sha = _sha256("CTF{missing_priv_" + "99999999999999}")

    inv_path = tmp_path / "inv.json"
    inv_path.write_text(
        json.dumps(
            {
                "challenges": [
                    {"challenge_id": "LAB-001", "title": "Lab One", "category": "Injection", "difficulty": "Beginner"},
                    {"challenge_id": "LAB-002", "title": "Lab Two", "category": "XSS", "difficulty": "Intermediate"},
                    {"challenge_id": "LAB-003", "title": "Lab Three", "category": "Auth", "difficulty": "Advanced"},
                    {"challenge_id": "LAB-004", "title": "Lab Four", "category": "SSRF", "difficulty": "Expert"},
                    {"challenge_id": "LAB-005", "title": "Lab Five", "category": "CSRF", "difficulty": "Beginner"},
                    {"challenge_id": "LAB-006", "title": "Lab Six", "category": "JWT", "difficulty": "Insane"},
                ]
            }
        ),
        encoding="utf-8",
    )
    bench_path = tmp_path / "bench.json"
    bench_path.write_text(
        json.dumps(
            {
                "benchmark_run_id": "run_exp_1",
                "challenges": [
                    {"challenge_id": "LAB-001", "status": "VERIFIED", "verified_flag_sha256": _sha256(verified_flag), "solver_mode": "llm_assisted"},
                    {"challenge_id": "LAB-002", "status": "CANDIDATE", "verified_flag_sha256": ""},
                    {"challenge_id": "LAB-003", "status": "UNRESOLVED", "verified_flag_sha256": ""},
                    {"challenge_id": "LAB-004", "status": "UNRESOLVED", "verified_flag_sha256": ""},
                    {"challenge_id": "LAB-006", "status": "VERIFIED", "verified_flag_sha256": missing_ev_sha},
                ],
            }
        ),
        encoding="utf-8",
    )
    priv_path = tmp_path / "priv.json"
    priv_path.write_text(
        json.dumps(
            {
                "benchmark_run_id": "run_exp_1",
                "records": [
                    {
                        "challenge_id": "LAB-001",
                        "plaintext_flag": verified_flag,
                        "sha256_fingerprint": _sha256(verified_flag),
                        "candidate_classification": "VERIFIED",
                        "benchmark_run_id": "run_exp_1",
                        "recovery_time_utc": "2026-12-21T20:00:00+00:00",
                        "model_and_tool_observations": {"solver_mode": "llm_assisted", "llm_providers": ["gemini"], "tools_executed": ["curl"]},
                        "independent_validator_response": {"valid": True, "http_status": 200},
                        "source_execution_evidence": {"source_location": "/c/LAB-001/search"},
                        "workspace_association": {"workspace_id": "WS-1"},
                    },
                    {
                        "challenge_id": "LAB-002",
                        "plaintext_flag": cand_flag,
                        "sha256_fingerprint": _sha256(cand_flag),
                        "candidate_classification": "CANDIDATE",
                        "benchmark_run_id": "run_exp_1",
                        "recovery_time_utc": "2026-12-21T20:01:00+00:00",
                    },
                    {
                        "challenge_id": "LAB-003",
                        "plaintext_flag": inv_flag,
                        "sha256_fingerprint": _sha256(inv_flag),
                        "candidate_classification": "INVALID",
                        "benchmark_run_id": "run_exp_1",
                        "recovery_time_utc": "2026-12-21T20:02:00+00:00",
                        "independent_validator_response": {"valid": False, "rejection_reason": "validator_rejected"},
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    html_out = tmp_path / "report.html"
    csv_out = tmp_path / "report.csv"
    logs_copy = tmp_path / "logs_copy"
    summary = exp_mod.export_private_evidence(
        inventory_path=inv_path,
        benchmark_paths=[bench_path],
        private_evidence_paths=[priv_path],
        html_out=html_out,
        csv_out=csv_out,
        also_copy_logs_dir=logs_copy,
    )
    assert summary["total_rows"] == 6
    assert summary["counts"] == {
        "VERIFIED": 1,
        "CANDIDATE": 1,
        "INVALID": 1,
        "UNRESOLVED": 1,
        "NOT_TESTED": 1,
        "EVIDENCE_NOT_AVAILABLE": 1,
    }
    for p in (html_out, csv_out, logs_copy / html_out.name, logs_copy / csv_out.name):
        assert p.is_file()
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600

    reader = csv.DictReader(io.StringIO(csv_out.read_text(encoding="utf-8")))
    assert tuple(reader.fieldnames or ()) == exp_mod.CSV_COLUMNS
    rows_by_id = {r["challenge_id"]: r for r in reader}
    assert rows_by_id["LAB-001"]["plaintext_flag"] == verified_flag
    assert rows_by_id["LAB-006"]["status"] == "EVIDENCE_NOT_AVAILABLE"
    assert rows_by_id["LAB-006"]["plaintext_flag"] == ""
    assert rows_by_id["LAB-006"]["sha256_fingerprint"] == missing_ev_sha

    html_txt = html_out.read_text(encoding="utf-8")
    assert exp_mod.WARNING_BANNER in html_txt
    assert "searchInput" in html_txt
    assert "statusFilter" in html_txt
    assert "categoryFilter" in html_txt
    assert "copyFlag" in html_txt
    assert verified_flag in html_txt

    # Credential guard blocks API keys, Bearer tokens, Set-Cookie, and strix_anon_student= while allowing flags
    exp_mod._assert_zero_credentials_allow_flags(f"flag={verified_flag}")
    for sample in (
        "gsk_" + "abcdefgh1234",
        "AIza" + "abcdefghijkl1234",
        "nvapi-" + "abcdefgh1234",
        "sk-or-v1-" + "abcdefgh1234",
        "sk-ant-" + "abcdefgh1234",
        "sk-" + "abcdefghijklmnop1234",
        "hf_" + "abcdefgh1234",
        "fw_" + "abcdefgh1234",
        "csk_" + "abcdefgh1234",
        "ghp_" + "abcdefghijkl1234",
        "gho_" + "abcdefghijkl1234",
        "xai-" + "abcdefghijkl1234",
        "Bearer " + "opaqueTokenValue1234",
        "Set-Cookie: sid=abc",
        "strix_anon_student=abc12345",
    ):
        with pytest.raises(ValueError):
            exp_mod._assert_zero_credentials_allow_flags(sample)


def test_build_web263_inventory_12_fields_and_secret_hygiene(tmp_path: Path) -> None:
    srv, base_url, fx = _make_mock_server()
    try:
        baseline = tmp_path / "base.json"
        baseline.write_text(json.dumps({"challenges": [{"challenge_id": "LAB-001", "status": "VERIFIED"}]}), encoding="utf-8")
        prior = tmp_path / "prior.json"
        prior.write_text(
            json.dumps(
                {
                    "classifications": [
                        {"challenge_id": "LAB-002", "section_13_category": "missing_challenge_information", "reason": "no schema"}
                    ]
                }
            ),
            encoding="utf-8",
        )
        out_p = tmp_path / "inventory.json"
        rep = inv_mod.build_inventory(
            base_url=base_url,
            workers=4,
            timeout=5.0,
            baseline_json=baseline,
            prior_classification_json=prior,
            out_path=out_p,
        )
        assert rep["summary"]["total_challenges"] == 2
        assert rep["summary"]["missing_briefing_fields_count"] == 1
        assert "html_form" in rep["summary"]["interface_types"]
        assert "json_api" in rep["summary"]["interface_types"]

        raw = out_p.read_text(encoding="utf-8")
        assert_zero_live_secrets(raw, context="inventory_test")
        assert fx["fake_stu"] not in raw
        assert fx["prompt_leaked_flag"] not in raw

        by_id = {c["challenge_id"]: c for c in rep["challenges"]}
        for cid in ("LAB-001", "LAB-002"):
            assert set(by_id[cid].keys()) >= SECTION_5_FIELDS
        assert by_id["LAB-001"]["existing_implementation_status"] == "VERIFIED"
        assert by_id["LAB-002"]["previous_failure_classification"]["section_13_category"] == "missing_challenge_information"
        assert by_id["LAB-002"]["documented_challenge_interface"]["texpbody_present"] is True
        assert by_id["LAB-002"]["documented_challenge_interface"]["texpbody_has_example_json"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_classify_web263_section_10_silent_200_and_specialist_mismatch() -> None:
    srv, base_url, fx = _make_mock_server()
    try:
        baseline = {"challenges": [{"challenge_id": "LAB-002", "status": "UNRESOLVED"}, {"challenge_id": "LAB-003", "status": "UNRESOLVED"}]}
        llm = {
            "challenges": [
                {
                    "challenge_id": "LAB-002",
                    "category": "REST API security",
                    "difficulty": "Intermediate",
                    "status": "UNRESOLVED",
                    "llm_turns": 2,
                    "llm_tokens": 300,
                    "llm_providers": ["gemini"],
                    "llm_offline_fallback": False,
                    "candidate_count": 0,
                },
                {
                    "challenge_id": "LAB-003",
                    "title": "SQL Injection Login",
                    "description": "Investigate SQL query handling",
                    "category": "Injection",
                    "difficulty": "Beginner",
                    "status": "UNRESOLVED",
                    "llm_turns": 2,
                    "llm_tokens": 250,
                    "llm_providers": ["gemini"],
                    "llm_offline_fallback": False,
                    "candidate_count": 0,
                    "primary_specialist_id": "CTF-NONEXISTENT-999",
                },
            ]
        }
        rep = cls_mod.classify_unresolved_challenges(
            baseline,
            llm,
            probe_live=True,
            base_url=base_url,
            probe_timeout=3.0,
        )
        assert rep["quota_interruption_proves_solvability"] is False
        assert rep["classification_complete"] is True
        assert set(rep["section_13_counts"].keys()) == set(cls_mod.SECTION_13_CATEGORIES)
        assert set(rep["section_10_counts"].keys()) == set(cls_mod.SECTION_10_CATEGORIES)
        assert len(cls_mod.SECTION_13_CATEGORIES) == 9
        assert len(cls_mod.SECTION_10_CATEGORIES) == 10
        assert sum(rep["section_10_counts"].values()) == rep["unresolved_count"]
        assert fx["state"]["empty_post_hits"] == 1

        by_id = {c["challenge_id"]: c for c in rep["classifications"]}
        assert by_id["LAB-002"]["live_metadata_probe"]["silent_200_undocumented_schema"] is True
        assert by_id["LAB-002"]["section_10_category"] == "undocumented_required_inputs"
        assert by_id["LAB-003"]["section_10_category"] == "incorrect_specialist_selection"

        recs = rep["educational_lab_design_recommendations"]["recommendations"]
        lab2_recs = [r for r in recs if r["challenge_id"] == "LAB-002"]
        assert len(lab2_recs) == 1
        assert "HTTP 422" in lab2_recs[0]["recommendation"]
        assert "#tExpBody" in lab2_recs[0]["recommendation"]
    finally:
        srv.shutdown()
        srv.server_close()
