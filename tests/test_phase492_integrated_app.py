#!/usr/bin/env python3
"""
STRIX Phase 4.9.2 — Complete Integrated Application & CTF Workspace Test Suite.

Verifies that Terminal (`strix`), CTF Workspace, 6-State TODO DAG, Dynamic KB,
Tool Registry, MCP Interfaces, Offline & AI-Assisted Modes (with error recovery),
Web Dashboard APIs, Visual Brain Graph, and Writeup Reporting work together as
one integrated application.
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("STRIX_HOME", str(ROOT))

from ctf import (
    TODO_STATES,
    CTFWorkspaceEngine,
    collect_resource_snapshot,
    detect_operating_mode,
    load_strix_settings,
    save_strix_settings,
)


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def test_workspace_offline_10_step_lifecycle_and_verified_vs_candidate(tmp_path: Path):
    eng = CTFWorkspaceEngine(base_root=tmp_path / "ctf_projects")

    # 1. Verified offline challenge (inline encoded text, NO URL required, blind SHA-256 oracle)
    secret_flag = "CTF{phase492_integrated_verified}"
    b64_payload = base64.b64encode(secret_flag.encode()).decode()
    ws_ver = eng.start_workspace(
        title="Offline Verified Inline Crypto",
        description="Decode this intercepted payload.",
        inline_text=b64_payload,
        expected_flag_sha256=_sha256(secret_flag),
    )
    assert ws_ver["offline_challenge"] is True
    assert ws_ver["target_url"] == ""
    assert ws_ver["status"] == "VERIFIED"
    assert any(f["value"] == secret_flag for f in ws_ver["confirmed_flags"])
    assert len(ws_ver["knowledge_matches"]) >= 1
    assert Path(ws_ver["writeup_files"]["markdown"]).is_file()
    assert Path(ws_ver["writeup_files"]["html"]).is_file()
    # Every TODO task uses canonical 6-state enum and verification task reached VERIFIED
    states = {t["state"] for t in ws_ver["todo_list"]}
    assert states.issubset(set(TODO_STATES))
    assert "VERIFIED" in states and "COMPLETED" in states

    # 2. Unverified candidate challenge (NO oracle -> stays CANDIDATE, never falsely marked VERIFIED!)
    cand_flag = "CTF{phase492_unverified_candidate}"
    ws_cand = eng.start_workspace(
        title="Unverified Candidate Test",
        inline_text=base64.b64encode(cand_flag.encode()).decode(),
    )
    assert ws_cand["status"] == "CANDIDATE_FOUND"
    assert ws_cand["confirmed_flags"] == []
    assert any(f["value"] == cand_flag for f in ws_cand["candidate_flags"])
    assert ws_cand["guidance"]["incomplete_reason"] != ""

    # 3. Unauthorized challenge cleanly transitions to BLOCKED
    ws_blk = eng.start_workspace(
        title="Unauthorized Blocked Test",
        inline_text="test",
        authorized=False,
    )
    assert ws_blk["status"] == "BLOCKED"
    assert any(t["state"] == "BLOCKED" for t in ws_blk["todo_list"])

    # 4. Persistent checkpoints survive fresh engine reload
    eng2 = CTFWorkspaceEngine(base_root=tmp_path / "ctf_projects")
    listed = eng2.list_workspaces()
    assert len(listed) == 3
    reloaded = eng2.load_workspace(ws_ver["workspace_id"])
    assert reloaded is not None and reloaded["workspace_id"] == ws_ver["workspace_id"]


def test_interactive_strix_terminal_start_ctf_challenge(tmp_path: Path):
    """Simulate a real student launching `strix`, typing 'Start CTF challenge', inspecting todo/flags/kb/sessions."""
    flag = "CTF{terminal_guided_workspace_ok}"
    payload = base64.b64encode(flag.encode()).decode()
    scripted_input = "\n".join([
        "Start CTF challenge",
        "Guided Terminal Cipher",          # 1. title
        "Base64 intercepted text",         # 2. description
        "auto",                            # 3. category
        "",                                # 4. files (none)
        payload,                           # 5. inline text
        "",                                # 6. URL (skipped — offline!)
        "CTF",                             # 7. flag prefix
        _sha256(flag),                     # 8. blind SHA-256
        "todo",
        "flags",
        "evidence",
        "explain",
        "kb cryptography",
        "tools",
        "mcp",
        "sessions",
        "mode",
        "exit",
    ]) + "\n"

    env = dict(os.environ)
    env["STRIX_HOME"] = str(tmp_path)
    # Symlink read-only KB so isolated STRIX_HOME searches the real 9,425-doc KB
    (tmp_path / "knowledge-base").mkdir(parents=True, exist_ok=True)
    os.symlink(ROOT / "knowledge-base" / "strix_kb.db", tmp_path / "knowledge-base" / "strix_kb.db")
    for fn in ("mcp_ctf_server.py", "mcp_kb_server.py", "mcp_tool_intel_server.py", "mcp_live_intel_server.py"):
        os.symlink(ROOT / fn, tmp_path / fn)

    proc = subprocess.run(
        [sys.executable, str(ROOT / "strix_app.py")],
        input=scripted_input,
        text=True,
        capture_output=True,
        env=env,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    assert "STRIX CTF WORKSPACE" in out
    assert flag in out
    assert "[CONFIRMED / VERIFIED]" in out
    assert "TODO Investigation Plan" in out
    assert "Knowledge Base Search" in out
    assert "Saved CTF Workspaces" in out
    assert "OFFLINE" in out


def test_ai_assisted_mode_and_graceful_error_recovery(tmp_path: Path, monkeypatch):
    """Verify AI-ASSISTED mode via local mock router AND automatic fallback to OFFLINE on router failure."""
    fail_mode = {"fail": False}

    class _MockRouter(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/status":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"slots": [{"id": "mock/ctf-tutor", "state": "ready"}]}).encode())
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            if fail_mode["fail"]:
                self.send_response(503)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "model": "mock/ctf-tutor",
                "choices": [{"message": {"content": "Mock AI explanation: Base64 encoding is not encryption."}}],
            }).encode())

        def log_message(self, format, *args):
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockRouter)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("STRIX_HOME", str(tmp_path))
        monkeypatch.setenv("STRIX_ROUTER_PORT", str(port))
        monkeypatch.setenv("GROQ_API_KEY", "test_valid_non_placeholder_key_12345")
        mi = detect_operating_mode()
        assert mi["mode"] == "AI-ASSISTED"
        assert "mock/ctf-tutor" in mi["router"]["ready_models"]

        eng = CTFWorkspaceEngine(base_root=tmp_path / "ctf_projects")
        ws = eng.start_workspace(
            title="AI-Assisted Crypto",
            inline_text=base64.b64encode(b"CTF{ai_mode_test}").decode(),
        )
        assert ws["operating_mode"] == "AI-ASSISTED"
        assert "Base64 encoding is not encryption" in ws["ai_explanation"]

        # Trigger upstream failure -> verify graceful recovery to Offline guidance!
        fail_mode["fail"] = True
        ans = eng.explain_workspace(ws["workspace_id"], question="How do I solve this?")
        assert ans["ok"] is True
        assert ans["mode"] == "OFFLINE"
        assert "OFFLINE MODE" in ans["answer"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_dashboard_and_visual_brain_live_integration(tmp_path: Path, monkeypatch):
    """Verify Dashboard Workspace APIs and Functional Visual Brain CTF Graph reflect real workspace state."""
    from fastapi.testclient import TestClient

    monkeypatch.setenv("STRIX_HOME", str(tmp_path))
    (tmp_path / "knowledge-base").mkdir(parents=True, exist_ok=True)
    os.symlink(ROOT / "knowledge-base" / "strix_kb.db", tmp_path / "knowledge-base" / "strix_kb.db")
    (tmp_path / "ctf_projects").mkdir(parents=True, exist_ok=True)

    import skill_dashboard as sd
    client = TestClient(sd.app)

    # 1. Start a real CTF workspace via Dashboard API
    flag = "CTF{dashboard_to_visual_brain_real}"
    r_start = client.post("/api/ctf/workspaces/start", json={
        "title": "Dashboard Integrated Challenge",
        "description": "Encoded challenge submitted via Web Dashboard",
        "inline_text": base64.b64encode(flag.encode()).decode(),
        "expected_flag_sha256": _sha256(flag),
    })
    assert r_start.status_code == 200
    ws = r_start.json()
    wid = ws["workspace_id"]
    assert ws["status"] == "VERIFIED"

    # 2. Verify Dashboard system-status, workspace detail, and HTML writeup
    r_sys = client.get("/api/strix/system-status")
    assert r_sys.status_code == 200
    sys_data = r_sys.json()
    assert sys_data["active_workspace_id"] == wid
    assert sys_data["knowledge_base"]["documents"] >= 5000

    r_wup = client.get(f"/api/ctf/workspaces/{wid}/writeup")
    assert r_wup.status_code == 200
    assert flag in r_wup.text

    # 3. Verify Visual Brain `/api/brain/ctf` & `/api/brain/graph?mode=ctf` reflect REAL workspace state (zero fake nodes!)
    r_bctf = client.get("/api/brain/ctf")
    assert r_bctf.status_code == 200
    bctf = r_bctf.json()
    assert bctf["active_workspace"]["workspace_id"] == wid
    assert bctf["active_workspace"]["status"] == "VERIFIED"
    # Raw flag MUST be masked in public Visual Brain telemetry
    assert flag not in json.dumps(bctf)

    r_bg = client.get("/api/brain/graph?mode=ctf")
    assert r_bg.status_code == 200
    bg = r_bg.json()
    node_ids = {n["id"] for n in bg["nodes"]}
    assert any(nid.startswith("ctf_ws:") for nid in node_ids)
    assert any(nid.startswith("ctf_todo:") for nid in node_ids)
    assert any(nid.startswith("ctf_kb:") for nid in node_ids)
    assert any(e["origin_source"] == "ctf/workspace_engine.py (depends_on)" for e in bg["edges"])
    assert flag not in json.dumps(bg)
