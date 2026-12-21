#!/usr/bin/env python3
"""
Regression & Integration Suite for STRIX Phase 4.9.2 Advanced CTF Investigation Upgrades:
  - Advanced Web CTF surface auditing (OpenAPI, GraphQL, JWT alg=none & weak HS256, source maps)
  - Multi-file cross-correlation (RC4, PEM RSA, Hastad e=3 broadcast, passworded ZIP)
  - Nested archive decompression (ZIP -> GZIP) & bounded inspection/KB caching
  - Evidence-driven classification (weakness domains, Beginner..Titan difficulty, stage trace)
  - Dynamic tailored TODO lists + Visual Brain unresolved-question & profile synchronization
  - Learning modes (guided / practice / analysis) & profiles (quick / standard / deep)
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import http.server
import io
import json
import sys
import threading
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ctf import CTFWorkspaceEngine  # noqa: E402
from nexus.ctf_brain_graph import build_ctf_full_graph  # noqa: E402


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _make_hs256_jwt(payload: dict, secret: str) -> str:
    h = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = _b64u(json.dumps(payload).encode())
    sig = _b64u(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def _encode_der_int(val: int) -> bytes:
    raw = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _encode_der_seq(inner: bytes) -> bytes:
    if len(inner) < 128:
        return b"\x30" + bytes([len(inner)]) + inner
    lb = len(inner).to_bytes((len(inner).bit_length() + 7) // 8, "big")
    return b"\x30" + bytes([0x80 | len(lb)]) + lb + inner


def test_advanced_web_ctf_openapi_graphql_jwt_and_sourcemap(tmp_path: Path):
    flag_gql = "CTF{web_graphql_jwt_openapi_ok}"
    weak_jwt = _make_hs256_jwt({"sub": "student", "note": flag_gql}, "supersecret")

    class _MockAdvancedWeb(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(200)
                self.send_header("X-Cache", "MISS")
                self.end_headers()
                self.wfile.write(b"<html><body><h1>Shop API</h1><script src='/app.js'></script></body></html>")
            elif self.path == "/openapi.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "openapi": "3.0.0",
                    "paths": {"/api/v2/internal_token": {"get": {"summary": "token"}}},
                }).encode())
            elif self.path == "/api/v2/internal_token":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(f'{{"token": "{weak_jwt}"}}'.encode())
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockAdvancedWeb)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        origin = f"http://127.0.0.1:{port}"
        eng = CTFWorkspaceEngine(base_root=tmp_path / "ctf_projects")
        ws = eng.start_workspace(
            title="Multi-Stage OpenAPI JWT Lab",
            description="Investigate the REST API and GraphQL backend JWT token handling.",
            target_url=f"{origin}/",
            expected_flag_sha256=hashlib.sha256(flag_gql.encode()).hexdigest(),
            learning_mode="practice",
            investigation_profile="deep",
            multi_stage_expected=True,
        )
        assert ws["status"] == "VERIFIED"
        assert any(f["value"] == flag_gql for f in ws["confirmed_flags"])
        assert "rest_api" in ws["weakness_domains"]
        assert ws["learning_mode"] == "practice"
        assert ws["investigation_profile"] == "deep"
        assert len(ws["guidance"]["progressive_hints"]) <= 2
    finally:
        srv.shutdown()
        srv.server_close()


def test_multifile_rc4_pem_rsa_and_hastad_broadcast(tmp_path: Path):
    from ctf.ctf_solvers_pro import arc4_crypt
    eng = CTFWorkspaceEngine(base_root=tmp_path / "ctf_projects")

    # 1. Multi-file RC4 + companion key
    flag_rc4 = "CTF{multifile_rc4_key_match}"
    k_file = tmp_path / "key.txt"
    k_file.write_text("key = strix_rc4_secret\n", encoding="utf-8")
    ct_file = tmp_path / "cipher.hex"
    ct_file.write_text(arc4_crypt(flag_rc4.encode(), b"strix_rc4_secret").hex(), encoding="utf-8")
    ws_rc4 = eng.start_workspace(
        title="Multi-File Stream Cipher",
        artifact_paths=[str(k_file), str(ct_file)],
        expected_flag_sha256=hashlib.sha256(flag_rc4.encode()).hexdigest(),
    )
    assert ws_rc4["status"] == "VERIFIED"
    assert any(f["value"] == flag_rc4 for f in ws_rc4["confirmed_flags"])

    # 2. PEM RSA Public Key + close primes Fermat factorization + cipher.txt
    flag_rsa = "CTF{pem_der_rsa}"
    p = 1000000000000000000000000000057
    q = 1000000000000000000000000000099
    n, e = p * q, 65537
    c = pow(int.from_bytes(flag_rsa.encode(), "big"), e, n)
    der = _encode_der_seq(_encode_der_int(n) + _encode_der_int(e))
    pem_txt = "-----BEGIN RSA PUBLIC KEY-----\n" + base64.encodebytes(der).decode() + "-----END RSA PUBLIC KEY-----\n"
    pub_f = tmp_path / "pubkey.pem"
    pub_f.write_text(pem_txt, encoding="utf-8")
    ct_rsa = tmp_path / "cipher_rsa.txt"
    ct_rsa.write_text(f"c = {c}\n", encoding="utf-8")
    ws_rsa = eng.start_workspace(
        title="PEM Pubkey Weak RSA",
        artifact_paths=[str(pub_f), str(ct_rsa)],
        category_hint="cryptography",
        expected_flag_sha256=hashlib.sha256(flag_rsa.encode()).hexdigest(),
    )
    assert ws_rsa["status"] == "VERIFIED"
    assert any(f["value"] == flag_rsa for f in ws_rsa["confirmed_flags"])

    # 3. Hastad broadcast RSA (e=3 across 3 files)
    flag_has = "CTF{hastad_e3_ok}"
    m_has = int.from_bytes(flag_has.encode(), "big")
    n_list = [
        (10**21 + 117) * (10**21 + 193),
        (10**21 + 213) * (10**21 + 217),
        (10**21 + 289) * (10**21 + 327),
    ]
    h_files = []
    for idx, ni in enumerate(n_list):
        hf = tmp_path / f"hastad_{idx+1}.txt"
        hf.write_text(f"n = {ni}\ne = 3\nc = {pow(m_has, 3, ni)}\n", encoding="utf-8")
        h_files.append(str(hf))
    ws_has = eng.start_workspace(
        title="Broadcast Encryption",
        artifact_paths=h_files,
        category_hint="cryptography",
        expected_flag_sha256=hashlib.sha256(flag_has.encode()).hexdigest(),
    )
    assert ws_has["status"] == "VERIFIED"
    assert any(f["value"] == flag_has for f in ws_has["confirmed_flags"])


def test_nested_zip_gzip_tailored_todos_and_visual_brain_trace(tmp_path: Path, monkeypatch):
    flag_nest = "CTF{nested_zip_gzip_multistage}"
    gz_buf = gzip.compress(flag_nest.encode())
    z_path = tmp_path / "outer.zip"
    with zipfile.ZipFile(z_path, "w") as zf:
        zf.writestr("layer2/flag.txt.gz", gz_buf)

    eng = CTFWorkspaceEngine(base_root=tmp_path / "ctf_projects")
    ws = eng.start_workspace(
        title="Nested Archive Forensics",
        description="Unpack nested archive layers and recover hidden payload.",
        artifact_paths=[str(z_path)],
        expected_flag_sha256=hashlib.sha256(flag_nest.encode()).hexdigest(),
        learning_mode="analysis",
        investigation_profile="quick",
    )
    assert ws["status"] == "VERIFIED"
    assert any(f["value"] == flag_nest for f in ws["confirmed_flags"])
    assert ws["todo_list"][0]["title"] != "Understand challenge objective & initialize workspace"
    assert "outer.zip" in ws["todo_list"][1]["title"]

    # Also test unresolved node creation in Visual Brain on a non-flag control
    bad_f = tmp_path / "opaque.bin"
    bad_f.write_bytes(b"\x99\x11\x22\x33" * 16)
    ws_u = eng.start_workspace(title="Opaque Unsolved", artifact_paths=[str(bad_f)], difficulty_hint="Titan")
    assert ws_u["estimated_difficulty"] == "Titan"
    assert ws_u["multi_stage_trace"]["unresolved_questions"]

    monkeypatch.setenv("STRIX_HOME", str(tmp_path))
    import nexus.ctf_brain_graph as cbg
    cbg._CTF_GRAPH_CACHE.clear()
    graph = build_ctf_full_graph()
    cbg._CTF_GRAPH_CACHE.clear()
    unres_nodes = [n for n in graph["nodes"] if str(n["id"]).startswith("ctf_unres:")]
    assert unres_nodes
