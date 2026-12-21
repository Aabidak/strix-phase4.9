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

from ctf.analyzer import CTFChallengeAnalyzer  # noqa: E402
from ctf.ctf_solvers_pro import recursive_decode_text, solve_weak_rsa  # noqa: E402
from ctf.memory_store import CTFMemoryStore  # noqa: E402
from ctf.models import CTFBudget, CTFChallengeSpec, CTFScopePolicy  # noqa: E402
from ctf.tool_selector import CTFToolSelector  # noqa: E402
from ctf.web_ctf_investigator import (  # noqa: E402
    MAX_BLOBS,
    MAX_BLOB_CHARS,
    _compute_origin_and_prefix,
    _crack_short_hash,
    _forge_jwt_variants,
    _parse_html_forms,
    _resolve_challenge_url,
    _score_audit_control,
    investigate_web_ctf,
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


def test_inspection_cache_fifo_eviction() -> None:
    analyzer = CTFChallengeAnalyzer()
    analyzer._INSPECTION_CACHE.clear()
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        store = CTFMemoryStore("FIFO-CACHE-TEST", base_root=root)
        tools = CTFToolSelector()
        created_keys: list[str] = []
        for idx in range(140):
            fpath = root / f"sample_{idx:03d}.txt"
            fpath.write_text(f"synthetic educational sample {idx}\n", encoding="utf-8")
            created_keys.append(str(fpath.resolve()))
            spec = CTFChallengeSpec(
                challenge_id=f"CACHE-{idx:03d}",
                project_id="FIFO-CACHE-TEST",
                title=f"Cache Test {idx}",
                artifact_paths=[str(fpath)],
            )
            analyzer.inspect_artifacts(spec, store, tools)
            assert len(analyzer._INSPECTION_CACHE) <= 128

        remaining_paths = {k[0] for k in analyzer._INSPECTION_CACHE}
        assert len(remaining_paths) == 128
        assert created_keys[0] not in remaining_paths
        assert created_keys[11] not in remaining_paths
        assert created_keys[12] in remaining_paths
        assert created_keys[-1] in remaining_paths


def test_web_investigator_bounded_evidence_storage() -> None:
    import http.cookiejar
    import urllib.request

    links = "".join(f'<a href="/c/LAB-800/item-{i}">item-{i}</a>' for i in range(110))
    root_html = f"<html><body><h1>Bounded Blob Test</h1>{links}</body></html>".encode()
    oversized = ("X" * 32768).encode()
    marker_body = (b"note: {retained_marker_sample} " + b"Y" * 20000)

    class LargeHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if self.path == "/c/LAB-800/":
                self.wfile.write(root_html)
            elif self.path == "/c/LAB-800/item-0":
                self.wfile.write(marker_body)
            else:
                self.wfile.write(oversized)

    srv = HTTPServer(("127.0.0.1", 0), LargeHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with tempfile.TemporaryDirectory() as td:
            url = f"http://127.0.0.1:{port}/c/LAB-800/"
            spec = CTFChallengeSpec(
                challenge_id="BLOB-CAP-800",
                project_id="BLOB-CAP-TEST",
                title="Bounded Storage Test",
                target_url=url,
                scope=CTFScopePolicy(authorized=True, allowed_origins=[f"http://127.0.0.1:{port}"], allow_network=True),
                budget=CTFBudget(max_http_requests=130, max_time_sec=20.0),
            )
            store = CTFMemoryStore("BLOB-CAP-TEST", base_root=Path(td))
            cjar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cjar))
            blobs, _tools, _evs, _note = investigate_web_ctf(
                spec=spec,
                store=store,
                http_opener=opener,
                cookie_jar=cjar,
                counters={"http_requests": 0, "tool_calls": 0, "rounds": 0},
                prior_blobs=[],
            )
            assert len(blobs) <= MAX_BLOBS
            assert all(len(b[2]) <= MAX_BLOB_CHARS for b in blobs)
            assert any("{retained_marker_sample}" in b[2] for b in blobs)
    finally:
        srv.shutdown()
        srv.server_close()


def test_existing_http_oauth_graphql_crypto_controlled_fixtures() -> None:
    import base64

    # 1. Existing offline crypto & encoding helpers (Base64 -> Hex + small RSA)
    sample_plain = "CTF{fixture_crypto_roundtrip_12}"
    encoded = base64.b64encode(sample_plain.encode("utf-8").hex().encode("ascii")).decode("ascii")
    decoded_items = recursive_decode_text(encoded)
    assert any(sample_plain in item["decoded"] for item in decoded_items)

    # Small textbook RSA check (p=1009, q=1013, e=65537)
    p, q, e = 1009, 1013, 65537
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    m_int = int.from_bytes(b"ok", "big")
    c_int = pow(m_int, e, n)
    rsa_res = solve_weak_rsa(n=n, e=e, c=c_int)
    assert rsa_res.get("solved") is True
    assert rsa_res.get("d") == d
    assert rsa_res.get("plaintext") == "ok"

    # 2. Controlled HTTP / OAuth / GraphQL positive & hardened negative-control fixtures
    gql_flag = "CTF{fixture_graphql_introspect_34}"
    oauth_flag = "CTF{fixture_oauth_state_check_56}"

    def _run_fixture(hardened: bool) -> dict:
        class FixtureHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/c/FIX-1/":
                    body = (
                        '<html><body><h1>API & OAuth Fixture</h1>'
                        '<a href="/c/FIX-1/oauth/authorize">OAuth</a>'
                        '<a href="/c/FIX-1/oauth/callback">Callback</a>'
                        '<code>POST</code><code>/c/FIX-1/graphql</code>'
                        "</body></html>"
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    if hardened:
                        self.send_header("X-Content-Type-Options", "nosniff")
                        self.send_header("Strict-Transport-Security", "max-age=31536000")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/c/FIX-1/oauth/authorize"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    if hardened:
                        self.wfile.write(json.dumps({"error": "invalid_redirect_uri"}).encode())
                    else:
                        self.wfile.write(json.dumps({"authorized": True, "notice": oauth_flag}).encode())
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def do_POST(self) -> None:
                ln = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(ln).decode("utf-8", "ignore")
                if self.path == "/c/FIX-1/graphql":
                    obj = json.loads(raw)
                    q = str(obj.get("query", ""))
                    if "__schema" in q:
                        res = (
                            {"errors": [{"message": "Introspection disabled"}]}
                            if hardened
                            else {"data": {"__schema": {"types": [{"name": "Query", "fields": [{"name": "vaultInfo"}]}]}}}
                        )
                    elif "vaultInfo" in q and not hardened:
                        res = {"data": {"vaultInfo": gql_flag}}
                    else:
                        res = {"data": {"ok": True}}
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(res).encode())
                    return
                if self.path == "/api/student/flags/validate":
                    obj = json.loads(raw)
                    ok = (not hardened) and obj.get("flag") in (gql_flag, oauth_flag)
                    self.send_response(200 if ok else 400)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"valid": ok, "verdict": "VALID" if ok else "INVALID"}).encode())
                    return
                self.send_response(404)
                self.end_headers()

        srv = HTTPServer(("127.0.0.1", 0), FixtureHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                eng = CTFWorkspaceEngine(base_root=Path(td))
                return eng.start_workspace(
                    title="FIX-1: Controlled HTTP/OAuth/GraphQL Fixture",
                    description="Validate GraphQL introspection and OAuth callback handling",
                    category_hint="web_exploitation",
                    target_url=f"http://127.0.0.1:{port}/c/FIX-1/",
                    validation_endpoint=f"http://127.0.0.1:{port}/api/student/flags/validate",
                    investigation_profile="quick",
                )
        finally:
            srv.shutdown()
            srv.server_close()

    vuln_ws = _run_fixture(hardened=False)
    assert vuln_ws["status"] == "VERIFIED"
    assert len(vuln_ws["confirmed_flags"]) == 1

    hardened_ws = _run_fixture(hardened=True)
    assert len(hardened_ws["confirmed_flags"]) == 0
