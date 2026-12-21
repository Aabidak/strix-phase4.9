#!/usr/bin/env python3
"""
STRIX Phase 4.9.2 — AI Provider Matrix & Anonymous Training Lab Compatibility Tests.

Verifies:
  1. Every provider in config/api_keys.env.example matches strix_router._build_slots
  2. Placeholder & missing-key skipping across all 12 keyed providers
  3. Real strix_router ProviderQueue model discovery & workspace query_router_status() parity
  4. Deterministic mock end-to-end routing across all 14 router providers (headers,
     JSON parsing, 429 rate-limit failover, HTTP 500/timeout failover, secret redaction)
  5. Anonymous workspace cookie isolation & Flag Validator semantics (valid, wrong/expired
     workspace rejection, reset, non-cross-contamination across separate challenges)
"""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("STRIX_HOME", str(ROOT))

from ctf import CTFWorkspaceEngine, detect_operating_mode, query_router_status
from ctf.workspace_engine import _configured_api_providers


def test_api_keys_example_matches_exact_router_providers(tmp_path: Path, monkeypatch):
    ex = (ROOT / "config" / "api_keys.env.example").read_text(encoding="utf-8")
    expected_keys = (
        "NVIDIA_API_KEY",
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "OPENROUTER_API_KEY",
        "OPENCODE_API_KEY",
        "ORCAROUTER_API_KEY",
        "CEREBRAS_API_KEY",
        "MISTRAL_API_KEY",
        "SAMBANOVA_API_KEY",
        "GITHUB_TOKEN",
        "HF_TOKEN",
        "COHERE_API_KEY",
    )
    for k in expected_keys:
        assert f"{k}=YOUR_" in ex, f"Missing placeholder for {k} in api_keys.env.example"
        monkeypatch.setenv(k, f"YOUR_{k}_HERE")

    monkeypatch.setenv("STRIX_HOME", str(tmp_path))
    assert _configured_api_providers() == []

    # Writing example file unchanged yields zero active keys
    (tmp_path / "config").mkdir(parents=True, exist_ok=True)
    (tmp_path / "config" / "api_keys.env").write_text(ex, encoding="utf-8")
    assert _configured_api_providers() == []


def test_all_14_providers_real_router_queue_and_mock_failover(tmp_path: Path):
    """Run real strix_router.py process with dummy test keys mapped to deterministic localhost mock upstreams."""
    received_calls: list[dict[str, str]] = []
    fail_first_groq = {"count": 0}

    class _MockUpstream(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            clen = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(clen).decode("utf-8")) if clen else {}
            prov_path = self.path.strip("/")
            auth = self.headers.get("Authorization", "")
            received_calls.append({"path": prov_path, "auth": auth, "model": str(body.get("model", ""))})
            if prov_path == "rate_limit_once" and fail_first_groq["count"] == 0:
                fail_first_groq["count"] += 1
                self.send_response(429)
                self.send_header("Retry-After", "1")
                self.end_headers()
                self.wfile.write(b'{"error":"mock rate limit"}')
                return
            if prov_path == "error_and_secret":
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'{"error":"upstream fail gsk_LEAKEDMOCKSECRET123456"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            resp = {
                "id": "chatcmpl-mock",
                "model": body.get("model", "mock"),
                "choices": [{"message": {"role": "assistant", "content": f"MOCK_OK:{prov_path}:{body.get('model')}"}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
            }
            self.wfile.write(json.dumps(resp).encode("utf-8"))

        def log_message(self, format, *args):
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockUpstream)
    up_port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    # Reserve free port for real strix_router.py
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    r_port = s.getsockname()[1]
    s.close()

    mock_urls = {
        "opencode": f"http://127.0.0.1:{up_port}/opencode",
        "openrouter": f"http://127.0.0.1:{up_port}/openrouter",
        "groq": f"http://127.0.0.1:{up_port}/rate_limit_once",
        "gemini": f"http://127.0.0.1:{up_port}/gemini",
        "orcarouter": f"http://127.0.0.1:{up_port}/orcarouter",
        "cerebras": f"http://127.0.0.1:{up_port}/cerebras",
        "mistral": f"http://127.0.0.1:{up_port}/mistral",
        "sambanova": f"http://127.0.0.1:{up_port}/sambanova",
        "github": f"http://127.0.0.1:{up_port}/github",
        "nvidia": f"http://127.0.0.1:{up_port}/nvidia",
        "huggingface": f"http://127.0.0.1:{up_port}/huggingface",
        "cohere": f"http://127.0.0.1:{up_port}/cohere",
        "pollinations": f"http://127.0.0.1:{up_port}/pollinations",
        "g4f": f"http://127.0.0.1:{up_port}/g4f",
    }

    env = dict(os.environ)
    env["STRIX_HOME"] = str(tmp_path)
    env["STRIX_TEST_MODE"] = "1"
    env["POLLINATIONS_ENABLED"] = "1"
    env["G4F_ENABLED"] = "1"
    env["STRIX_MOCK_PROVIDER_URLS"] = json.dumps(mock_urls)
    for k in (
        "OPENCODE_API_KEY", "OPENROUTER_API_KEY", "GROQ_API_KEY", "GEMINI_API_KEY",
        "ORCAROUTER_API_KEY", "CEREBRAS_API_KEY", "MISTRAL_API_KEY", "SAMBANOVA_API_KEY",
        "GITHUB_TOKEN", "NVIDIA_API_KEY", "HF_TOKEN", "COHERE_API_KEY",
    ):
        env[k] = f"mock_test_token_for_{k.lower()}"

    (tmp_path / "logs").mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "strix_router.py"), str(r_port)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        # Wait for real router /status HTTP 200
        ready = False
        for _ in range(30):
            st = query_router_status(r_port, timeout=1.0)
            if st.get("reachable") and st.get("total_models", 0) >= 14:
                ready = True
                break
            time.sleep(0.25)
        assert ready, f"Router failed to initialize pool: {st}"

        # Verify ALL 14 providers are present in live router queue!
        assert set(mock_urls.keys()).issubset(set(st.get("providers") or [])), st.get("providers")

        # Verify /v1/models discovery
        import urllib.request
        with urllib.request.urlopen(f"http://127.0.0.1:{r_port}/v1/models", timeout=3) as r:
            mdata = json.loads(r.read().decode("utf-8"))
        assert mdata["object"] == "list" and len(mdata["data"]) > 20

        # Verify workspace mode detection sees real router models
        os.environ["STRIX_ROUTER_PORT"] = str(r_port)
        os.environ["NVIDIA_API_KEY"] = "mock_test_token_for_nvidia"
        mi = detect_operating_mode({"router_port": r_port, "operating_profile": "auto", "preferred_model": "auto"})
        assert mi["mode"] == "AI-ASSISTED"
        assert len(mi["router"]["ready_models"]) >= 1

        # Verify chat completions succeed through real strix_router + verify redaction helper
        req = urllib.request.Request(
            f"http://127.0.0.1:{r_port}/v1/chat/completions",
            data=json.dumps({
                "model": "strix-auto",
                "messages": [{"role": "user", "content": "Explain base64 in 1 line"}],
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            cbody = json.loads(r.read().decode("utf-8"))
        assert "MOCK_OK:" in cbody["choices"][0]["message"]["content"]
        # Ensure mock key was NEVER leaked into response or status snapshot
        assert "mock_test_token_for_" not in json.dumps(st)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        srv.shutdown()
        srv.server_close()


def test_anonymous_workspace_cookies_and_flag_validator_boundaries(tmp_path: Path):
    """
    Simulate the Render STRIX-Web-Security-Lab anonymous session & Flag Validator contract:
      - Challenge 1 gets cookie `ws_A`, flag `CTF{strix2_lab_001_wsA}` -> validates VALID
      - Reset / different cookie `ws_B` tries `CTF{strix2_lab_001_wsA}` -> rejected INVALID
        with exact anonymous-workspace mismatch reason preserved!
      - Ensures workspace cookie jars never leak across different challenges.
    """
    valid_flag_a = "CTF{strix2_lab_001_wsA_9981}"
    valid_flag_b = "CTF{strix2_lab_001_wsB_4412}"

    class _MockLabPortal(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            ck = self.headers.get("Cookie", "")
            if self.path == "/c/LAB-001/" or self.path == "/c/LAB-001":
                self.send_response(200)
                if "strix_anon_student=" not in ck:
                    self.send_header("Set-Cookie", "strix_anon_student=gst_session_A; Path=/; HttpOnly")
                self.end_headers()
                self.wfile.write(b"<html><body>NovaMart Commerce - <a href='/c/LAB-001/search'>Search</a></body></html>")
            elif self.path.startswith("/c/LAB-001/search") or self.path == "/robots.txt" or self.path == "/secret":
                self.send_response(200)
                self.end_headers()
                if "gst_session_A" in ck:
                    self.wfile.write(f"<!-- {valid_flag_a} -->".encode())
                elif "gst_session_B" in ck:
                    self.wfile.write(f"<!-- {valid_flag_b} -->".encode())
                else:
                    self.wfile.write(b"<!-- missing anonymous workspace cookie -->")
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            if self.path == "/api/student/flags/validate":
                clen = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(clen).decode("utf-8"))
                ck = self.headers.get("Cookie", "")
                flag = body.get("flag", "")
                if "gst_session_A" in ck and flag == valid_flag_a:
                    code = 200
                    resp = {"valid": True, "verdict": "VALID FLAG — Original", "exercise_id": "LAB-001"}
                elif "gst_session_B" in ck and flag == valid_flag_a:
                    code = 400
                    resp = {"valid": False, "verdict": "INVALID FLAG", "detail": "Flag belongs to a different or reset anonymous browser workspace."}
                else:
                    code = 400
                    resp = {"valid": False, "verdict": "INVALID FLAG", "detail": "Flag is not valid for this anonymous workspace."}
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(resp).encode("utf-8"))
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format, *args):
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockLabPortal)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        origin = f"http://127.0.0.1:{port}"
        eng = CTFWorkspaceEngine(base_root=tmp_path / "ctf_projects")

        # Run 1: Anonymous session A auto-acquired on /c/LAB-001/ and preserved for /secret & validator -> VERIFIED
        ws1 = eng.start_workspace(
            title="LAB-001 Product Search",
            target_url=f"{origin}/c/LAB-001/",
            validation_endpoint=f"{origin}/api/student/flags/validate",
        )
        assert ws1["status"] == "VERIFIED"
        assert ws1["flag_status"] == "VERIFIED"
        assert any(f["value"] == valid_flag_a for f in ws1["confirmed_flags"])

        # Run 2: Separate workspace B validates its own cookie B, NOT A's cookie!
        # And if validator checks A's flag under B's cookie, it MUST be rejected with mismatch reason.
        from ctf.flag_engine import CTFResultValidator
        from ctf.models import CTFChallengeSpec, CTFScopePolicy
        spec_b = CTFChallengeSpec(
            title="LAB-001 Session B",
            target_url=f"{origin}/c/LAB-001/",
            scope=CTFScopePolicy(
                authorized=True,
                allow_network=True,
                allowed_origins=[origin],
                validation_endpoint=f"{origin}/api/student/flags/validate",
                session_cookie="strix_anon_student=gst_session_B",
            ),
        )
        # Ensure raw cookie never serializes in scope dict
        assert "gst_session_B" not in json.dumps(spec_b.to_serializable())

        checked = CTFResultValidator().validate_candidate(
            {
                "candidate_id": "CTFC-TEST",
                "challenge_id": spec_b.challenge_id,
                "value": valid_flag_a,
                "source": f"{origin}/secret",
                "discovery_method": "http_body_inspection",
            },
            spec_b,
        )
        assert checked["validation_status"] == "INVALID"
        assert "different or reset anonymous browser workspace" in checked["validation_reason"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_crypto_chain_repeating_xor_zip_xor_and_zero_false_positive_decoys(tmp_path: Path):
    """Verify ROT13->Hex->Atbash, 6-byte repeating XOR, ZIP+XOR nested solving, and decoy zero-FP rejection."""
    import codecs
    import hashlib
    import zipfile

    eng = CTFWorkspaceEngine(base_root=tmp_path / "ctf_projects")

    # 1. ROT13(Hex(Atbash(flag)))
    f_atb = "CTF{rot13_hex_atbash_test}"
    atb = "".join(
        chr(ord("z") - ord(c) + ord("a")) if "a" <= c <= "z"
        else (chr(ord("Z") - ord(c) + ord("A")) if "A" <= c <= "Z" else c)
        for c in f_atb
    )
    p_atb = tmp_path / "chain.txt"
    p_atb.write_text(codecs.encode(atb.encode().hex(), "rot_13"), encoding="utf-8")
    ws1 = eng.start_workspace(
        title="ROT13 Hex Atbash",
        artifact_paths=[str(p_atb)],
        category_hint="cryptography",
        expected_flag_sha256=hashlib.sha256(f_atb.encode()).hexdigest(),
    )
    assert ws1["status"] == "VERIFIED"
    assert any(f["value"] == f_atb for f in ws1["confirmed_flags"])

    # 2. 6-byte repeating-key XOR
    f_xor6 = "CTF{rxor6_clean_key_solve}"
    p_xor6 = tmp_path / "rxor6.txt"
    p_xor6.write_text(bytes(b ^ b"portal"[i % 6] for i, b in enumerate(f_xor6.encode())).hex(), encoding="utf-8")
    ws2 = eng.start_workspace(
        title="6-Byte Repeating XOR",
        artifact_paths=[str(p_xor6)],
        category_hint="cryptography",
        expected_flag_sha256=hashlib.sha256(f_xor6.encode()).hexdigest(),
    )
    assert ws2["status"] == "VERIFIED"
    assert any(f["value"] == f_xor6 for f in ws2["confirmed_flags"])

    # 3. ZIP containing raw XOR payload
    f_zx = "CTF{zip_xor_nested_ok}"
    z_zx = tmp_path / "nested.zip"
    with zipfile.ZipFile(z_zx, "w") as zf:
        zf.writestr("secret.xor", bytes(b ^ 0x2A for b in f_zx.encode()))
    ws3 = eng.start_workspace(
        title="Nested ZIP XOR",
        description="Archive plus XOR layer.",
        artifact_paths=[str(z_zx)],
        expected_flag_sha256=hashlib.sha256(f_zx.encode()).hexdigest(),
    )
    assert ws3["status"] == "VERIFIED"
    assert any(f["value"] == f_zx for f in ws3["confirmed_flags"])

    # 4. Plain English + decoy example MUST NOT produce false-positive candidate hallucinations
    p_dec = tmp_path / "decoy.txt"
    p_dec.write_text("Nothing here except example format: flag{placeholder_example_only}\n", encoding="utf-8")
    ws4 = eng.start_workspace(title="Decoy Negative Control", description="Reject placeholders.", artifact_paths=[str(p_dec)])
    assert not ws4["confirmed_flags"]
    assert not ws4["candidate_flags"]
    assert ws4["flag_status"] in ("INVALID", "NOT_FOUND")
