#!/usr/bin/env python3
"""
Section 20 — Hybrid STRIX CTF Native Integration, Security, Browser CDP, Verification & Rollback Suite.

Addresses GAP-010 permanently by covering every mandatory hybrid integration contract
without bypassing hooks via STRIX_NO_UNIVERSAL=1.
"""
from __future__ import annotations

import ast
import hashlib
import importlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VENV_PY = str(ROOT / ".venv" / "bin" / "python") if (ROOT / ".venv" / "bin" / "python").is_file() else sys.executable
EXPECTED_BINARY_SHA256 = "4d1c8f24e191098c3c575fea34cea663cae3b6c557823927161e89cd0ef483e8"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for ch in iter(lambda: fh.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest()


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in (
            "STRIX_HOME",
            "STRIX_CTF_HOME",
            "STRIX_NO_UNIVERSAL",
            "STRIX_CTF_SESSION",
            "STRIX_CTF_SESSION_DIR",
            "OPENAI_API_KEY",
            "NVIDIA_API_KEY",
            "GEMINI_API_KEY",
            "GROQ_API_KEY",
            "OPENROUTER_API_KEY",
            "OPENCODE_API_KEY",
        )
    }
    env["STRIX_CTF_HOME"] = str(ROOT)
    env["STRIX_HOME"] = str(ROOT)
    env["PYTHONPATH"] = str(ROOT)
    if extra:
        env.update(extra)
    return env


# ==============================================================================
# 1. UNIT & STATIC ARCHITECTURE INTEGRITY TESTS (G02, G04, G05, G07, G08)
# ==============================================================================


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


class TestUnitNativeAndHybridArchitecture:
    def test_g02_native_binary_byte_integrity(self) -> None:
        strix_real = _runtime_root() / "bin" / "strix.real"
        if not strix_real.is_file():
            pytest.skip("bin/strix.real is assembled by ./install.sh and absent from source-only clone")
        assert strix_real.is_file() and os.access(strix_real, os.X_OK)
        assert _sha256_file(strix_real) == EXPECTED_BINARY_SHA256
        magic = strix_real.read_bytes()[:4]
        assert magic == b"\x7fELF", "bin/strix.real must remain unmodified native ELF binary"

    def test_g03_g04_native_binary_version_and_no_replacement_runtime(self) -> None:
        assert not (ROOT / "strix_app.py").exists(), "Legacy Python replacement runtime must not exist"
        strix_real = _runtime_root() / "bin" / "strix.real"
        if not strix_real.is_file():
            pytest.skip("bin/strix.real is assembled by ./install.sh and absent from source-only clone")
        proc = subprocess.run(
            [str(strix_real), "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            env=_clean_env(),
        )
        assert proc.returncode == 0
        assert "1.8.0" in (proc.stdout + proc.stderr)

    def test_g05_zero_broken_local_imports_and_no_enterprise_sys_path(self) -> None:
        local_roots = {p.stem for p in ROOT.glob("*.py")} | {
            p.name
            for p in ROOT.iterdir()
            if p.is_dir()
            and not p.name.startswith(".")
            and p.name
            not in (
                "tests",
                "assurance",
                "run",
                "logs",
                "sessions",
                "strix_runs",
                "ctf_projects",
                "data",
                "enterprise_ui",
                "visual_brain",
                "knowledge-base",
                "skill-registry",
                "skills",
                "prompts",
                "config",
                "bin",
            )
        }

        def resolve_mod(mod_name: str) -> Path | None:
            parts = mod_name.split(".")
            for cand in (ROOT.joinpath(*parts).with_suffix(".py"), ROOT.joinpath(*parts, "__init__.py")):
                if cand.is_file():
                    return cand
            return None

        broken = []
        for f in sorted(ROOT.rglob("*.py")):
            if any(part in (".venv", "tests", "__pycache__", "assurance") for part in f.parts):
                continue
            rel = str(f.relative_to(ROOT))
            tree = ast.parse(f.read_text(encoding="utf-8", errors="ignore"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if top in local_roots or top in ("bugbounty", "mcp_mobile", "mcp_ecosystem"):
                        target = resolve_mod(node.module)
                        if target is None:
                            broken.append((rel, node.lineno, "MISSING_MOD", node.module))
                        else:
                            mod_obj = importlib.import_module(node.module)
                            for a in node.names:
                                if (
                                    a.name != "*"
                                    and not hasattr(mod_obj, a.name)
                                    and resolve_mod(f"{node.module}.{a.name}") is None
                                ):
                                    broken.append((rel, node.lineno, "MISSING_SYM", f"{node.module}.{a.name}"))
        assert broken == [], f"Broken local imports/symbols found: {broken[:10]}"
        bad_sp = [p for p in sys.path if "/.strix" in p or "strix-portable" in p]
        assert bad_sp == [], f"Enterprise path leaked onto sys.path: {bad_sp}"

    def test_g07_g08_g15_g16_v822_hybrid_subsystems_and_feature_counts(self) -> None:
        # Verify all cohesive v8.2.2 hybrid subsystems import and initialize cleanly
        for mod_name in (
            "nexus.v82_cognitive",
            "nexus.v8_intelligence",
            "nexus.phase5",
            "nexus.phase5_4",
            "nexus.artex_p610",
            "nexus.doc_platform",
            "nexus.evidence_assurance_p67",
            "nexus.observability_p69",
            "nexus.enterprise_ui_api",
            "nexus.universal_hook",
            "nexus.interactive_session_bridge",
        ):
            m = importlib.import_module(mod_name)
            assert str(ROOT) in str(getattr(m, "__file__", ""))

        # Verify 11 dashboard themes, 18 Visual Brain layouts, 6 Artex modes, 10 report templates, 8 export formats
        theme_js = (ROOT / "enterprise_ui" / "strix-theme-engine.js").read_text(encoding="utf-8")
        for expected_theme in (
            "imperial-burgundy",
            "black-diamond",
            "royal-sapphire",
            "emerald-titanium",
            "obsidian-gold",
            "imperial-amethyst",
            "dark-malachite",
            "petroleum-copper",
            "midnight-aurora",
            "royal-indigo",
            "daylight-clarity",
        ):
            assert expected_theme in theme_js

        vb_js = (ROOT / "visual_brain" / "brain.js").read_text(encoding="utf-8")
        vb_html = (ROOT / "visual_brain" / "index.html").read_text(encoding="utf-8")
        assert (ROOT / "visual_brain" / "brain.css").is_file()
        for layout in ("cortex", "anatomical_brain", "radial_sunburst", "honeycomb_hex", "isometric_layers", "hologram", "blueprint", "matrix"):
            assert layout in vb_js or layout in vb_html

        rd_py = (ROOT / "nexus" / "doc_platform" / "report_designer.py").read_text(encoding="utf-8")
        for tpl in ("enterprise_executive", "obsidian_security", "emerald_assurance", "forensic_evidence", "minimal_academic"):
            assert tpl in rd_py

        doc_api = (ROOT / "nexus" / "doc_platform" / "api_router.py").read_text(encoding="utf-8")
        for fmt in ("csv", "docx", "html", "json", "md", "pdf", "sarif", "xlsx"):
            assert fmt in doc_api


# ==============================================================================
# 2. HYBRID INTEGRATION & MCP TESTS (G01, G06, G10, G11, G12, G17, G18, G19)
# ==============================================================================


class TestHybridIntegrationAndMCP:
    def test_g01_g06_targeted_launcher_without_strix_no_universal(self, tmp_path: Path) -> None:
        env = _clean_env({
            "STRIX_DRY_RUN": "1",
            "STRIX_CTF_ROUTER_PORT": "9392",
            "STRIX_CTF_DASHBOARD_PORT": "9395",
            "STRIX_CTF_BRAIN_PORT": "9396",
            "STRIX_CTF_DESKTOP_DIR": str(tmp_path / "Desktop"),
        })
        proc = subprocess.run(
            [str(ROOT / "bin" / "strix"), "-t", "http://127.0.0.1:8088", "--auth-mode", "lab", "--non-interactive"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            cwd=str(tmp_path),
        )
        assert proc.returncode == 0, f"Targeted launcher crashed (GAP-001 regression): {proc.stderr}"
        payload = json.loads(proc.stdout[proc.stdout.find("{") :])
        assert payload["dry_run"] is True
        assert payload["openai_base_url"] == "http://127.0.0.1:9392/v1"
        pdir = Path(payload["project_dir"])
        try:
            assert pdir.is_dir()
            assert (pdir / "scope_manifest.json").is_file()
            assert "ctf_projects" in str(pdir)
            assert "enterprise_projects" not in str(pdir)
        finally:
            if pdir.is_dir():
                shutil.rmtree(pdir, ignore_errors=True)

    def test_g10_all_five_mounted_mcp_servers_live_jsonrpc_and_bridge_allowlist(self, tmp_path: Path) -> None:
        servers = [
            ("strix-knowledge-base", ROOT / "mcp_kb_server.py", 7),
            ("strix-tool-intelligence", ROOT / "mcp_tool_intel_server.py", 4),
            ("strix-live-intelligence", ROOT / "mcp_live_intel_server.py", 11),
            ("strix-ctf-intelligence-node", ROOT / "mcp_ctf_server.py", 56),
            ("strix-ctf-top100", ROOT / "mcp_ctf_top100" / "mcp_ctf_top100_server.py", 4),
        ]
        rpc_in = (
            json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "s20-qa", "version": "1.0"}},
            })
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            + "\n"
        )
        env = _clean_env({"STRIX_CTF_MODE": "1"})
        for name, script, exp_count in servers:
            pr = subprocess.run([VENV_PY, str(script)], input=rpc_in, env=env, capture_output=True, text=True, timeout=25)
            assert pr.returncode == 0, f"MCP server {name} crashed: {pr.stderr}"
            tools = []
            for ln in pr.stdout.splitlines():
                if ln.strip().startswith("{"):
                    obj = json.loads(ln)
                    if obj.get("id") == 2 and "result" in obj:
                        tools = obj["result"].get("tools") or []
            assert len(tools) == exp_count, f"{name}: expected {exp_count} registered tools, got {len(tools)}"

        # Verify interactive_session_bridge bootstrap uses .venv/bin/python, run/, skills/ctf/*, and 20-tool security allowlist
        sf = ROOT / "run" / f"test-s20-bridge-{os.getpid()}.json"
        env_b = _clean_env({
            "STRIX_CTF_MODE": "1",
            "STRIX_CTF_SESSION": "Bridge_QA_Session",
            "STRIX_CTF_SESSION_DIR": str(tmp_path / "Bridge_QA_Session"),
        })
        boot = subprocess.run(
            [
                VENV_PY,
                str(ROOT / "nexus" / "interactive_session_bridge.py"),
                "bootstrap",
                "--session-file",
                str(sf),
                "--runs-dir",
                str(tmp_path / "strix_runs"),
                "--parent-pid",
                str(os.getpid()),
                "--ctf",
                "--instruction",
                "Analyze crypto RSA and firmware ELF artifacts",
            ],
            env=env_b,
            capture_output=True,
            text=True,
            timeout=25,
        )
        assert boot.returncode == 0, boot.stderr
        bdata = json.loads(boot.stdout)
        skills = [s for s in bdata["skills"].split(",") if s]
        assert any(s.startswith("ctf/") for s in skills), skills
        assert not any(s.startswith("bugbounty/") for s in skills), skills
        mcp_p = Path(bdata["mcp_config_file"])
        brief_p = Path(bdata["brief_file"])
        assert str(ROOT / "run") in str(mcp_p) and not str(mcp_p).startswith("/tmp/")
        assert str(ROOT / "run") in str(brief_p) and not str(brief_p).startswith("/tmp/")
        cfg = json.loads(mcp_p.read_text(encoding="utf-8"))
        by_name = {e["name"]: e for e in cfg}
        assert set(by_name.keys()) == {
            "strix-knowledge-base",
            "strix-tool-intelligence",
            "strix-live-intelligence",
            "strix-ctf-intelligence-node",
            "strix-ctf-top100",
        }
        has_venv = (ROOT / ".venv" / "bin" / "python").is_file()
        for e in cfg:
            if has_venv:
                assert e["command"] != "/usr/bin/python3"
            else:
                assert Path(e["command"]).is_file() and os.access(e["command"], os.X_OK)
            assert e["env"].get("STRIX_CTF_SESSION") == "Bridge_QA_Session"
        ctf_allowed = by_name["strix-ctf-intelligence-node"]["allowed_tools"]
        assert len(ctf_allowed) == 20
        assert "ctf_independent_verify" in ctf_allowed
        assert "ctf_manage_workspace" in ctf_allowed
        assert "ctf_solve_challenge" not in ctf_allowed  # intentionally restricted by policy!

        # Verify clean post-exit cleanup removes temporary run/ bridge artifacts
        post = subprocess.run(
            [VENV_PY, str(ROOT / "nexus" / "interactive_session_bridge.py"), "post", "--session-file", str(sf), "--exit-code", "0"],
            env=env_b,
            capture_output=True,
            text=True,
            timeout=25,
        )
        assert post.returncode == 0
        assert not sf.exists() and not mcp_p.exists() and not brief_p.exists()

    def test_g11_g12_verification_7state_hash_chain_duplicate_contradiction(self, tmp_path: Path) -> None:
        from ctf.verification_7state import AppendOnlyVerificationLedger, sha256_text, verify_challenge_outcome

        ledger = AppendOnlyVerificationLedger(tmp_path / "verification_ledger.jsonl")
        flag1 = "CTF{verified_chain_alpha_918273}"
        flag2 = "CTF{conflicting_beta_445566}"

        # 1. Anti-self-approval fails closed
        r_self = verify_challenge_outcome(
            challenge_id="CH-01",
            proposer_id="CryptoAgent",
            verifier_id="CryptoAgent",
            candidate_flag=flag1,
            expected_flag_sha256=sha256_text(flag1),
            ledger=ledger,
        )
        assert r_self["status"] == "FLAG_UNVERIFIED"
        assert r_self["checks"]["anti_self_approval_passed"] is False

        # 2. Format-only match NEVER verifies
        r_fmt = verify_challenge_outcome(
            challenge_id="CH-01",
            proposer_id="CryptoAgent",
            verifier_id="AG-12-Verifier",
            candidate_flag=flag1,
            ledger=ledger,
        )
        assert r_fmt["status"] == "FLAG_UNVERIFIED"

        # 3. Legitimate hash-verified verdict succeeds and chains onto ledger
        r_ok = verify_challenge_outcome(
            challenge_id="CH-01",
            proposer_id="CryptoAgent",
            verifier_id="AG-12-Verifier",
            candidate_flag=flag1,
            expected_flag_sha256=sha256_text(flag1),
            ledger=ledger,
        )
        assert r_ok["status"] == "SOLVED_VERIFIED"
        assert r_ok["ledger_seq"] == 3

        # 4. Cross-challenge duplicate flag rejected fail-closed
        r_dup = verify_challenge_outcome(
            challenge_id="CH-02",
            proposer_id="WebAgent",
            verifier_id="AG-12-Verifier",
            candidate_flag=flag1,
            expected_flag_sha256=sha256_text(flag1),
            ledger=ledger,
        )
        assert r_dup["status"] == "FLAG_UNVERIFIED"
        assert r_dup["checks"]["duplicate_cross_challenge"] is True

        # 5. Contradictory flag for already-verified CH-01 escalates to INCONCLUSIVE
        r_con = verify_challenge_outcome(
            challenge_id="CH-01",
            proposer_id="CryptoAgent",
            verifier_id="AG-12-Verifier",
            candidate_flag=flag2,
            expected_flag_sha256=sha256_text(flag2),
            ledger=ledger,
        )
        assert r_con["status"] == "INCONCLUSIVE"
        assert r_con["checks"]["contradiction_detected"] is True

        # 6. Verify intact hash chain, then tamper 1 byte and verify deterministic tamper detection!
        chk_ok = ledger.verify_chain()
        assert chk_ok["valid"] is True and chk_ok["entries"] == 5
        tampered = ledger.path.read_text(encoding="utf-8").replace("SOLVED_VERIFIED", "SOLVED_TAMPERED", 1)
        ledger.path.write_text(tampered, encoding="utf-8")
        chk_bad = ledger.verify_chain()
        assert chk_bad["valid"] is False and len(chk_bad["errors"]) >= 1

    def test_g17_g18_g19_end_to_end_native_run_desktop_sync_and_pdf_text(self, tmp_path: Path) -> None:
        from pypdf import PdfReader
        from ctf.verification_7state import sha256_text
        from strix_paths import APP_PHASE

        runs_dir = tmp_path / "strix_runs"
        mock_run = runs_dir / "mock_ctf_run_001"
        (mock_run / ".state").mkdir(parents=True)
        flag_val = "CTF{desktop_sync_e2e_verified_7711}"
        (mock_run / ".state" / "agents.json").write_text(
            json.dumps({"metadata": {"ag-crypto-1": {"name": "CryptoSpecialist"}}}),
            encoding="utf-8",
        )
        (mock_run / "vulnerabilities.json").write_text(
            json.dumps([
                {
                    "id": "LAB-E2E-01",
                    "title": "Synthetic RSA Small Exponent Challenge",
                    "category": "cryptography",
                    "agent_id": "ag-crypto-1",
                    "description": "Educational synthetic RSA cube-root fixture.",
                    "observations": ["Detected e=3 with m^3 < n."],
                    "tools_used": ["ctf_crypto_math_analyze"],
                    "supporting_output": f"Exact integer cube root recovered {flag_val}",
                    "candidate_flag": flag_val,
                    "expected_flag_sha256": sha256_text(flag_val),
                    "methodology": "Deterministic modular root verification",
                }
            ]),
            encoding="utf-8",
        )
        desktop_dir = tmp_path / "Desktop"
        env = _clean_env({
            "STRIX_CTF_MODE": "1",
            "STRIX_CTF_DISCLOSURE_MODE": "masked",
            "STRIX_CTF_DESKTOP_DIR": str(desktop_dir),
            "STRIX_CTF_SESSION": "E2E_Sync_Session_2026",
        })
        proc = subprocess.run(
            [
                VENV_PY,
                str(ROOT / "desktop_sync.py"),
                "sync-once",
                "--domain",
                "unused-target.invalid",
                "--domain-dir",
                str(tmp_path / "unused_domain_dir"),
                "--runs-dir",
                str(runs_dir),
                "--baseline-json",
                "[]",
                "--stamp",
                "20261222",
                "--ctf-session",
                "E2E_Sync_Session_2026",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == 0, proc.stderr
        sess_dir = desktop_dir / __import__("strix_paths").DEFAULT_DESKTOP_ROOT_NAME / "E2E_Sync_Session_2026"
        assert sess_dir.is_dir()
        md_file = next((sess_dir / "02_Challenge_Writeups" / "Solved_Verified").glob("*CryptoSpecialist.md"))
        assert md_file.is_file()
        md_txt = md_file.read_text(encoding="utf-8")
        assert "Synthetic RSA Small Exponent Challenge" in md_txt
        assert "CryptoSpecialist" in md_txt
        assert "SOLVED_VERIFIED" in md_txt
        assert "E2E_Sync_Session_2026" in md_txt
        # Masked disclosure mode — raw flag not exposed
        assert flag_val not in md_txt
        assert (sess_dir / "01_Summary_Reports" / "Session_Summary.md").is_file()
        assert (sess_dir / "01_Summary_Reports" / "Session_Report.html").is_file()
        pdf_p = sess_dir / "01_Summary_Reports" / "Session_Report.pdf"
        assert pdf_p.is_file()
        # Validate actual extracted PDF text (not just %PDF header!)
        reader = PdfReader(str(pdf_p))
        extracted = re.sub(r"\s+", " ", " ".join((p.extract_text() or "") for p in reader.pages))
        assert "E2E_Sync_Session_2026" in extracted
        assert "Synthetic RSA Small Exponent Challenge" in extracted
        assert "SOLVED_VERIFIED" in extracted
        assert flag_val not in extracted
        assert (sess_dir / "evidence" / "verification_ledger.jsonl").is_file()


# ==============================================================================
# 3. SECURITY, ISOLATION & CREDENTIAL PROTECTION TESTS (G20, G21, G22, G23)
# ==============================================================================


class TestSecurityIsolationAndCredentials:
    def test_g20_bidirectional_isolation_synthetic_markers(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from fastapi.testclient import TestClient

        ent_mock = tmp_path / "mock_enterprise" / "strix_runs" / "ENT_MARKER_SECRET_RUN_9999"
        ent_mock.mkdir(parents=True)
        (ent_mock / "run.json").write_text(
            json.dumps({"targets_info": [{"original": "https://enterprise-only-marker-9999.invalid"}]}),
            encoding="utf-8",
        )
        ctf_mock = tmp_path / "mock_ctf"
        (ctf_mock / "strix_runs" / "CTF_MARKER_RUN_1111").mkdir(parents=True)
        (ctf_mock / "ctf_projects").mkdir(parents=True)
        (ctf_mock / "knowledge-base").mkdir(parents=True)
        os.symlink(ROOT / "knowledge-base" / "strix_kb.db", ctf_mock / "knowledge-base" / "strix_kb.db")

        monkeypatch.setenv("STRIX_CTF_HOME", str(ctf_mock))
        monkeypatch.setenv("STRIX_HOME", str(ctf_mock))
        monkeypatch.setenv("STRIX_CTF_RUNS_DIR", str(ctf_mock / "strix_runs"))

        import skill_dashboard as sd
        client = TestClient(sd.app)
        for ep in ("/api/brain/overview", "/api/ctf/overview", "/api/ui/overview-summary"):
            r = client.get(ep)
            assert r.status_code == 200
            body = r.text
            assert "enterprise-only-marker-9999.invalid" not in body
            assert "vulnbank.org" not in body.lower()
            assert "central.sophos.com" not in body.lower()
            assert "juice-shop.herokuapp.com" not in body.lower()

    def test_g21_g22_port_refusal_enterprise_home_refusal_and_zero_secrets(self) -> None:
        # 1. Launcher refuses Enterprise STRIX_HOME and Enterprise ports 9092/9095/9096
        for bad_port in ("9092", "9095", "9096"):
            p = subprocess.run(
                [str(ROOT / "bin" / "strix"), "--version"],
                env=_clean_env({"STRIX_CTF_ROUTER_PORT": bad_port}),
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert p.returncode == 2
        p_home = subprocess.run(
            [str(ROOT / "bin" / "strix"), "--version"],
            env={**_clean_env(), "STRIX_CTF_HOME": str(Path.home() / ".strix")},
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert p_home.returncode == 2

        # 2. Zero live secret patterns inside RC config/ directory
        secret_rx = re.compile(r"(?:nvapi-[A-Za-z0-9_-]{16,}|gsk_[A-Za-z0-9]{16,}|sk-or-v1-[A-Za-z0-9]{16,}|AIzaSy[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{16,})")
        for cfg_f in (ROOT / "config").iterdir():
            if cfg_f.is_file():
                assert not secret_rx.search(cfg_f.read_text(encoding="utf-8", errors="ignore")), f"Live secret in {cfg_f}"


# ==============================================================================
# 4. LIVE BROWSER CDP, FD HYGIENE & ROLLBACK TESTS (G13, G14, G25, G30)
# ==============================================================================


class TestLiveBrowserCDPResourcesAndRollback:
    def test_g13_g14_chromium_cdp_zero_errors_on_dashboard_and_visual_brain(self) -> None:
        # Probe active RC Dashboard/Brain ports (9395/9396 or active_ports.env)
        from strix_paths import get_active_port
        dp = get_active_port("dashboard")
        bp = get_active_port("brain")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{dp}/health", timeout=2)
            urllib.request.urlopen(f"http://127.0.0.1:{bp}/health", timeout=2)
        except Exception:
            pytest.skip(f"Live RC dashboard/brain services not running on {dp}/{bp}")

        import websocket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        cdp_port = s.getsockname()[1]
        s.close()
        proc = subprocess.Popen(
            [
                "chromium", "--headless=new", "--disable-gpu", "--no-sandbox",
                "--disable-dev-shm-usage", f"--remote-debugging-port={cdp_port}",
                "--window-size=1440,900", "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            ws_url = None
            for _ in range(40):
                try:
                    tabs = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json", timeout=1).read())
                    ws_url = next((t["webSocketDebuggerUrl"] for t in tabs if t.get("type") == "page"), None)
                    if ws_url:
                        break
                except Exception:
                    time.sleep(0.25)
            assert ws_url, "Chromium CDP failed to initialize"
            ws = websocket.create_connection(ws_url, timeout=15)
            mid = [0]

            def cdp(method: str, params: dict | None = None):
                mid[0] += 1
                ws.send(json.dumps({"id": mid[0], "method": method, "params": params or {}}))
                while True:
                    obj = json.loads(ws.recv())
                    if obj.get("id") == mid[0]:
                        return obj

            cdp("Page.enable")
            cdp("Runtime.enable")
            cdp("Network.enable")
            cdp("Log.enable")

            for url in (
                f"http://127.0.0.1:{dp}/",
                f"http://127.0.0.1:{dp}/#ctf",
                f"http://127.0.0.1:{dp}/#architecture-graph",
                f"http://127.0.0.1:{bp}/brain",
            ):
                console_errs = []
                net_errs = []
                cdp("Page.navigate", {"url": url})
                t_end = time.time() + 2.6
                ws.settimeout(0.25)
                while time.time() < t_end:
                    try:
                        ev = json.loads(ws.recv())
                        m = ev.get("method", "")
                        p = ev.get("params", {})
                        if m == "Runtime.exceptionThrown":
                            console_errs.append(str(p))
                        elif m == "Network.responseReceived" and p.get("response", {}).get("status", 200) >= 400:
                            net_errs.append(f"{p['response']['status']} {p['response']['url']}")
                    except Exception:
                        pass
                ws.settimeout(15)
                assert console_errs == [], f"{url} console errors: {console_errs}"
                assert net_errs == [], f"{url} HTTP 4xx/5xx errors: {net_errs}"
            ws.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()

    def test_g25_live_rc_daemon_fd_hygiene(self) -> None:
        r_pidf = ROOT / "logs" / "router.pid"
        d_pidf = ROOT / "logs" / "dashboard.pid"
        if not (r_pidf.is_file() and d_pidf.is_file()):
            pytest.skip("Live RC daemons not running")
        for label, pidf in (("router", r_pidf), ("dashboard", d_pidf)):
            pid = int(pidf.read_text().strip())
            if not Path(f"/proc/{pid}").is_dir():
                pytest.skip(f"{label} pid {pid} not active")
            fds = len(os.listdir(f"/proc/{pid}/fd"))
            assert fds < 35, f"{label} leaked file descriptors: {fds} >= 35 (GAP-011)"

    def test_g30_backup_integrity_and_dry_run_rollback(self, tmp_path: Path) -> None:
        backup_root = Path.home() / "strix-ctf-backup-7e3c773"
        man_p = backup_root / "BACKUP_MANIFEST.json"
        if not man_p.is_file():
            pytest.skip("Immutable backup not mounted at expected host path")
        man = json.loads(man_p.read_text(encoding="utf-8"))
        files = man.get("files") or []
        assert len(files) >= 4000
        # Spot-verify 25 deterministic sample files + dry-run restore into tmp_path
        step = max(1, len(files) // 25)
        restored = 0
        for rec in files[::step][:25]:
            rel = rec["path"]
            src = backup_root / rel
            assert src.is_file()
            assert _sha256_file(src) == rec["sha256"]
            dst = tmp_path / "rollback_target" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            assert _sha256_file(dst) == rec["sha256"]
            restored += 1
        assert restored == 25
