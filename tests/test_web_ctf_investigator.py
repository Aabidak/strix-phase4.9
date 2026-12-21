#!/usr/bin/env python3
"""Unit and local HTTP integration tests for `ctf.web_ctf_investigator`."""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ctf.web_ctf_investigator import (  # noqa: E402
    _compute_origin_and_prefix,
    _crack_short_hash,
    _forge_jwt_variants,
    _parse_html_forms,
    _resolve_challenge_url,
    _score_audit_control,
)
from ctf.workspace_engine import CTFWorkspaceEngine  # noqa: E402


def test_prefix_and_instance_guard() -> None:
    orig, pfx = _compute_origin_and_prefix("http://127.0.0.1:8088/c/LAB-034/")
    assert orig == "http://127.0.0.1:8088"
    assert pfx == "/c/LAB-034"
    assert _resolve_challenge_url("/orders/1002", "http://127.0.0.1:8088/c/LAB-034/", orig, pfx) == "http://127.0.0.1:8088/c/LAB-034/orders/1002"
    assert _resolve_challenge_url("/c/LAB-034/_instance/reset", "http://127.0.0.1:8088/c/LAB-034/", orig, pfx) == ""
    assert _resolve_challenge_url("/_instance/mode", "http://127.0.0.1:8088/c/LAB-034/", orig, pfx) == ""


def test_jwt_forgery_and_short_hash_cracker() -> None:
    tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJjdXN0b21lciJ9.sig"
    variants = _forge_jwt_variants(tok, ["RSA-DEMO-N:123"], ["secret"], ["key-2023-old"])
    labels = [lbl for lbl, _ in variants]
    assert "jwt_orig_replay" in labels
    assert "jwt_alg_none" in labels
    assert "jwt_alg_confusion_0" in labels
    assert "jwt_kid(key-2023-old)" in labels
    assert "jwt_jku_external" in labels

    h = hashlib.md5(b"0427").hexdigest()
    assert _crack_short_hash(h) == "0427"


def test_html_form_parser_and_audit_control_scoring() -> None:
    sample_html = (
        '<form method="POST" action="/c/LAB-137/_instance/reset"></form>'
        '<form method="POST" action="/c/LAB-137/audit-verify">'
        '<select name="control">'
        '<option value="missing_hsts">Missing Strict-Transport-Security</option>'
        '<option value="misc_verbose_server_header">Verbose server/framework version header</option>'
        '</select><input name="cwe_id" value="">'
        "</form>"
    )
    forms = _parse_html_forms(sample_html, "http://127.0.0.1:8088/c/LAB-137/audit-verify", "http://127.0.0.1:8088", "/c/LAB-137")
    assert len(forms) == 1
    assert forms[0]["action"] == "http://127.0.0.1:8088/c/LAB-137/audit-verify"
    sc_hsts = _score_audit_control("missing_hsts", "Missing Strict-Transport-Security", "Verbose Server Framework CWE-200", {"server": "Werkzeug/0.14"}, [])
    sc_srv = _score_audit_control("misc_verbose_server_header", "Verbose server/framework version header", "Response Headers Leak Server & Framework CWE-200", {"server": "Werkzeug/0.14"}, [{"server": "Werkzeug/0.14"}])
    assert sc_srv > sc_hsts


def test_e2e_local_mock_web_ctf_sqli_and_validator() -> None:
    expected_flag = "CTF{local_sqli_smoke_verify_9911}"
    observed_cookies: list[str] = []

    class MockHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            ck = self.headers.get("Cookie", "")
            if ck:
                observed_cookies.append(ck)
            if self.path == "/c/LAB-999/":
                body = (
                    '<html><body><h1>LAB-999 SQL Search (CWE-89)</h1>'
                    '<form method="GET" action="/c/LAB-999/search">'
                    '<input type="text" name="q"></form></body></html>'
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "strix_anon_student=sess_abc123; Path=/")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/c/LAB-999/search"):
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                q = (qs.get("q") or [""])[0]
                if "OR 1=1" in q and "sess_abc123" in ck:
                    body = f"<div>Hidden prototype: {expected_flag}</div>".encode()
                else:
                    body = b"<div>No hidden items</div>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(ln).decode("utf-8", "ignore")
            if self.path == "/api/student/flags/validate":
                obj = json.loads(raw)
                ok = obj.get("flag") == expected_flag and "sess_abc123" in self.headers.get("Cookie", "")
                self.send_response(200 if ok else 400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"valid": ok, "verdict": "VALID" if ok else "INVALID"}).encode())
                return
            self.send_response(404)
            self.end_headers()

    srv = HTTPServer(("127.0.0.1", 0), MockHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with tempfile.TemporaryDirectory() as td:
            eng = CTFWorkspaceEngine(base_root=Path(td))
            ws = eng.start_workspace(
                title="LAB-999: Local Mock SQLi",
                description="Test isolated HTTP cookie + form SQLi + validator",
                category_hint="web_exploitation",
                target_url=f"http://127.0.0.1:{port}/c/LAB-999/",
                validation_endpoint=f"http://127.0.0.1:{port}/api/student/flags/validate",
                investigation_profile="quick",
            )
            assert ws["status"] == "VERIFIED"
            assert len(ws["confirmed_flags"]) == 1
            assert ws["confirmed_flags"][0]["value"] == expected_flag
            assert any("sess_abc123" in c for c in observed_cookies)
    finally:
        srv.shutdown()
        srv.server_close()
