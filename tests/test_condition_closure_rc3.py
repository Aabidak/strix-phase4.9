#!/usr/bin/env python3
"""
STRIX CTF v8.2.2 (RC3) — Dedicated Condition Closure & Regression Test Suite.

Covers all 8 documented maintenance closures, automatic CTF skill activation,
memory-hygiene cache purging, Section 5 private 0600 provider configuration &
NVIDIA NIM readiness (auth, 401, 429, timeout, attribution, token accounting,
credential redaction, honest standby), and harness boundary/FTS5 fixes.

Zero literal host usernames or Enterprise paths accessed.
"""
from __future__ import annotations

import hashlib
import http.server
import importlib.util
import json
import os
import re
import socketserver
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    drop_prefixes = ("OPENAI_", "NVIDIA_", "GEMINI_", "GROQ_", "OPENROUTER_", "OPENCODE_", "ANTHROPIC_", "DEEPSEEK_", "MISTRAL_", "CEREBRAS_", "TOGETHER_", "FIREWORKS_", "HF_", "HUGGINGFACE_")
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("STRIX_HOME", "STRIX_CTF_HOME", "STRIX_SKILLS_DIR", "STRIX_PRIVATE_CONFIG")
        and not k.startswith(drop_prefixes)
    }
    env["STRIX_CTF_MODE"] = "1"
    env["STRIX_CTF_HOME"] = str(ROOT)
    env["STRIX_HOME"] = str(ROOT)
    if extra:
        env.update(extra)
    return env


def test_rc3_targeted_session_cli_autosync_no_legacy_strix_reports(tmp_path: Path) -> None:
    """DEF-02 / G06 / G17: targeted `bin/strix --session <NAME> -t <target>` auto-syncs without Strix-Reports."""
    fake_home = tmp_path / "ctf_home"
    (fake_home / "bin").mkdir(parents=True)
    desk = tmp_path / "Desktop"
    runs_dir = tmp_path / "strix_runs"
    desk.mkdir()
    runs_dir.mkdir()

    # Copy real launcher & symlink supporting read-only modules into isolated fake_home so zero prod patch hooks exist
    (fake_home / "bin" / "strix").write_text((ROOT / "bin" / "strix").read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(fake_home / "bin" / "strix", 0o755)
    for item in ("desktop_sync.py", "strix_paths.py", "skill_selector.py", "ctf", "nexus", "intelligence", "knowledge", "enterprise", "config", ".venv"):
        src = ROOT / item
        if src.exists():
            os.symlink(src, fake_home / item)

    mock_bin = fake_home / "bin" / "strix.real"
    mock_bin.write_text(
        """#!/usr/bin/env python3
import json, os
from pathlib import Path
runs_dir = Path(os.environ["STRIX_CTF_RUNS_DIR"])
run_d = runs_dir / "rc3-targeted-run-001"
(run_d / ".state").mkdir(parents=True, exist_ok=True)
(run_d / ".state" / "agents.json").write_text(json.dumps({
    "metadata": {"ag-crypto-1": {"name": "CryptoAgent"}}
}), encoding="utf-8")
(run_d / "vulnerabilities.json").write_text(json.dumps([
    {
        "id": "SYNTH-RC3-01",
        "challenge_id": "SYNTH-RC3-01",
        "title": "Synthetic Targeted Sync Check",
        "category": "crypto",
        "agent_id": "ag-crypto-1",
        "description": "Controlled deterministic fixture for DEF-02 auto-sync verification.",
        "observations": ["Observed synthetic fixture output."],
        "tools_used": ["python3"],
        "commands_recorded": ["echo synth_rc3_ok"],
        "supporting_output": "synth_rc3_ok",
    }
]), encoding="utf-8")
""",
        encoding="utf-8",
    )
    os.chmod(mock_bin, 0o755)

    env = _clean_env({
        "STRIX_CTF_HOME": str(fake_home),
        "STRIX_HOME": str(fake_home),
        "STRIX_CTF_DESKTOP_DIR": str(desk),
        "STRIX_CTF_RUNS_DIR": str(runs_dir),
        "STRIX_RUNS_DIR": str(runs_dir),
        "STRIX_PROJECTS_ROOT": str(tmp_path / "ctf_projects"),
        "STRIX_NO_UNIVERSAL": "1",
        "STRIX_SKIP_DAEMON_AUTOSTART": "1",
        "STRIX_RAW": "1",
        "STRIX_NO_HUD": "1",
        "STRIX_EGRESS_GUARD": "0",
        "STRIX_CTF_ROUTER_PORT": "19392",
        "STRIX_CTF_DASHBOARD_PORT": "19395",
        "STRIX_CTF_BRAIN_PORT": "19396",
        "STRIX_DESKTOP_SYNC": "1",
    })
    proc = subprocess.run(
        ["bash", str(fake_home / "bin" / "strix"), "--session", "Targeted_Sync_RC3", "-t", "http://127.0.0.1:9", "--non-interactive"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    assert not (desk / "Strix-Reports").exists(), "Legacy Strix-Reports directory must never be created in CTF session mode"
    sess_dir = desk / "Strix_Hybrid-CTF_V1" / "Targeted_Sync_RC3"
    assert sess_dir.is_dir(), f"Missing session dir {sess_dir}; desk contents={list(desk.rglob('*'))}"
    md_files = sorted(sess_dir.glob("02_Challenge_Writeups/*/*.md"))
    assert md_files, f"Expected grouped Challenge writeup in {sess_dir / '02_Challenge_Writeups'}, found {list(sess_dir.rglob('*.md'))}"
    manifest_p = sess_dir / "evidence" / "Evidence_Manifest.json"
    assert manifest_p.is_file()
    assert not any(p.is_file() for p in sess_dir.iterdir()), f"Expected zero loose root files, got {[p.name for p in sess_dir.iterdir() if p.is_file()]}"
    manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
    assert manifest["session_name"] == "Targeted_Sync_RC3"
    assert manifest["layout_mode"] == "grouped"
    assert manifest["challenges"][0]["contributor_id"] == "CryptoAgent"


def test_rc3_process_directory_boundary_strict_isolation(tmp_path: Path) -> None:
    """G35 boundary fix: sibling prefixes like strix-ctf-native-hybrid-rc3 never match strix-ctf."""
    from nexus.artex_p610.visual_intelligence_api import _process_belongs_to_install_root

    own = str(tmp_path / "strix-ctf")
    assert _process_belongs_to_install_root(own, f"python {own}/skill_dashboard.py --ports 9195,9196")
    assert _process_belongs_to_install_root(own, f"python -m uvicorn --app-dir={own}/nexus", "")
    assert _process_belongs_to_install_root(own, "python skill_dashboard.py", cwd_str=own)
    assert not _process_belongs_to_install_root(own, f"python {tmp_path}/strix-ctf-native-hybrid-rc3/skill_dashboard.py")
    assert not _process_belongs_to_install_root(own, f"python {tmp_path}/strix-ctf-candidate/skill_dashboard.py")
    assert not _process_belongs_to_install_root(own, f"python {tmp_path}/.strix/skill_dashboard.py")
    assert not _process_belongs_to_install_root(
        own,
        "python skill_dashboard.py",
        cwd_str=f"{tmp_path}/strix-ctf-native-hybrid-rc2",
    )


def test_rc3_zero_bare_python3_and_clean_ctf_help_in_launcher() -> None:
    """COND-03 / G03: zero bare runtime python3 invocations and clean STRIX CTF --help."""
    launcher = ROOT / "bin" / "strix"
    chk = subprocess.run(["bash", "-n", str(launcher)], capture_output=True, text=True)
    assert chk.returncode == 0, chk.stderr

    bare_hits = []
    for idx, ln in enumerate(launcher.read_text(encoding="utf-8").splitlines(), 1):
        if ln.lstrip().startswith("#") or "command -v python3" in ln:
            continue
        if re.search(r'(?<!["\w/-])python3\b', ln):
            bare_hits.append((idx, ln.strip()))
    assert not bare_hits, f"Found bare runtime python3 invocations in bin/strix: {bare_hits}"

    env = _clean_env({"STRIX_CTF_ROUTER_PORT": "19392", "STRIX_CTF_DASHBOARD_PORT": "19395", "STRIX_CTF_BRAIN_PORT": "19396"})
    hp = subprocess.run(["bash", str(launcher), "--help"], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
    out = hp.stdout + hp.stderr
    assert "--session <NAME>" in out
    assert "--ctf-category <cat>" in out
    assert "Strix_Hybrid-CTF_V1" in out
    assert "skill_selector.py" in out
    for forbidden in ("strix bounty", "enterprise-vapt,bug-bounty", "Strix-Reports"):
        assert forbidden not in out, f"Legacy enterprise copy still in --help: {forbidden}"


def test_rc3_automatic_ctf_skill_selection_without_manual_flag() -> None:
    """Automatic CTF skill selection routes web/crypto/deser tasks cleanly without ~/.strix."""
    env = _clean_env()
    cases = [
        (["--instruction", "Analyze SQL injection and JWT alg none auth bypass"], "sql_injection", "authentication_jwt"),
        (["--ctf-category", "crypto", "--instruction", "RSA small exponent cube root cipher"], "custom/advanced_cryptography_and_session_audit", "python"),
        (["--instruction", "Inspect python pickle deserialization gadget chain"], "insecure_deserialization", "python"),
    ]
    for extra_args, exp1, exp2 in cases:
        p = subprocess.run(
            [sys.executable, str(ROOT / "skill_selector.py"), "--skills-dir", str(ROOT / "skills"), *extra_args],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p.returncode == 0, p.stderr
        data = json.loads(p.stdout)
        chosen = set(data["skills"]) | set(data["subagent_skills"])
        assert exp1 in chosen or any(exp1.split("/")[-1] in s for s in chosen), f"Missing {exp1} in {chosen}"
        assert exp2 in chosen or any(exp2.split("/")[-1] in s for s in chosen), f"Missing {exp2} in {chosen}"
        assert isinstance(data.get("specialist_agent_map"), dict)

    import importlib
    import skill_selector as ss
    os.environ["STRIX_CTF_MODE"] = "1"
    os.environ["STRIX_CTF_HOME"] = str(ROOT)
    ss_reloaded = importlib.reload(ss)
    assert ".strix" not in str(ss_reloaded.STRIX_DIR)


def test_rc3_expanded_ctf_kb_endpoint_and_no_155_project_dbs_copy() -> None:
    """G13 / G14 / G32: expanded CTF KB returns 24,330 docs count and stale copy removed."""
    from skill_dashboard import api_ctf_knowledge

    res_all = api_ctf_knowledge(limit=12)
    assert res_all["total_curated_ctf_kb_docs"] == 24330
    assert res_all["educational_concepts_count"] > 0

    res_q = api_ctf_knowledge(query="rsa cube root", limit=10)
    assert res_q["total_curated_ctf_kb_docs"] == 24330
    assert res_q["educational_concepts_count"] > 0

    vb_html = (ROOT / "visual_brain" / "index.html").read_text(encoding="utf-8")
    assert "5 CTF Servers · 46/82 Permitted Tools" in vb_html
    assert "7 Servers · 56 Tools" not in vb_html

    via_src = (ROOT / "nexus" / "artex_p610" / "visual_intelligence_api.py").read_text(encoding="utf-8")
    assert "155+ project DBs" not in via_src


def test_rc3_bounded_cache_expiration_purge_and_memory_hygiene() -> None:
    """Section 3 memory fix: expired BoundedTTLCache and UI cache entries are purged cleanly."""
    from nexus import cache_utils, enterprise_ui_api
    import skill_dashboard

    tc = cache_utils.BoundedTTLCache(maxsize=16, ttl_sec=0.05, swr_sec=0.05, name="rc3_mem_test")
    tc.set("stale_k", {"payload": "x" * 1024})
    assert len(tc) == 1
    with enterprise_ui_api._CACHE_LOCK:
        enterprise_ui_api._CACHE["rc3_stale_ui_key"] = (time.monotonic() - 300.0, {"k": "v"})
    time.sleep(0.15)
    stats = skill_dashboard.purge_all_dashboard_expired_caches()
    assert len(tc) == 0, f"Expected BoundedTTLCache purged, got {len(tc)} ({stats})"
    with enterprise_ui_api._CACHE_LOCK:
        assert "rc3_stale_ui_key" not in enterprise_ui_api._CACHE


def test_rc3_private_0600_provider_config_and_nvidia_adapter_readiness(tmp_path: Path) -> None:
    """Section 5: placeholder audit, 0600 private config loading, NVIDIA adapter auth/401/429/timeout/tokens/redaction/standby."""
    from intelligence.llm_providers import ProviderError, ProviderRegistry, redact_secrets
    from strix_paths import is_placeholder_secret

    # (a) Audit all distributed config files contain placeholders only
    real_key_rx = re.compile(r"\b(?:nvapi-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|gsk_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,})\b")
    for rel in (
        "cli-config.example.json",
        "config/cli-config.json",
        "config/cli-config.example.json",
        "config/providers.json",
        "config/providers.example.json",
        "config/api_keys.env.example",
    ):
        fp = ROOT / rel
        if fp.is_file():
            txt = fp.read_text(encoding="utf-8")
            assert not real_key_rx.search(txt), f"Potential real secret in distributed file {rel}"

    # (b) Local NVIDIA/OpenAI-compatible mock server
    mode = {"behavior": "ok"}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            if self.path.endswith("/models"):
                if self.headers.get("Authorization") != "Bearer nvapi-SYNTH-VALID-KEY-1234567890":
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"error":"invalid key"}')
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"data": [{"id": "nvidia/llama-3.1-nemotron-70b-instruct"}]}).encode())
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(ln).decode("utf-8"))
            b = mode["behavior"]
            if b == "401":
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":{"message":"Unauthorized nvapi-SYNTH-VALID-KEY-1234567890"}}')
                return
            if b == "429":
                self.send_response(429)
                self.send_header("Retry-After", "0")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":{"message":"rate limit exceeded"}}')
                return
            if b == "timeout":
                time.sleep(1.5)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "id": "chatcmpl-rc3-synth",
                "model": body.get("model") or "nvidia/llama-3.1-nemotron-70b-instruct",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "BENIGN_OK_42"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 4, "total_tokens": 15},
            }).encode())

    class ReuseServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = ReuseServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        # (c) Honest standby when placeholders only
        standby_reg = ProviderRegistry(
            env={"STRIX_CTF_HOME": str(ROOT)},
            config_dir=tmp_path / "empty_cfg",
            load_env_files=False,
        )
        assert is_placeholder_secret("YOUR_NVIDIA_API_KEY_HERE")
        assert standby_reg.get_adapter("nvidia_nim").is_configured is False

        # (d) Private 0600 JSON config loading via STRIX_PRIVATE_CONFIG
        priv_cfg = tmp_path / "cli-config.private.json"
        priv_cfg.write_text(json.dumps({
            "env": {"NVIDIA_API_KEY": "nvapi-SYNTH-VALID-KEY-1234567890"}
        }), encoding="utf-8")
        os.chmod(priv_cfg, 0o600)

        reg = ProviderRegistry(
            env={"STRIX_PRIVATE_CONFIG": str(priv_cfg)},
            base_url_overrides={"nvidia_nim": f"http://127.0.0.1:{port}/v1"},
            models_overrides={"nvidia_nim": ["nvidia/llama-3.1-nemotron-70b-instruct"]},
            config_dir=tmp_path / "empty_cfg",
            load_env_files=True,
        )
        ad = reg.get_adapter("nvidia_nim")
        assert ad is not None and ad.is_configured is True
        r_ok = ad.chat_completion([{"role": "user", "content": "Say OK"}], timeout=5.0)
        assert ad.name == "nvidia_nim"
        assert r_ok["model"] == "nvidia/llama-3.1-nemotron-70b-instruct"
        assert r_ok["usage"] == {"prompt_tokens": 11, "completion_tokens": 4, "total_tokens": 15}

        # (e) 401 -> auth failure & secret redaction
        mode["behavior"] = "401"
        with pytest.raises(ProviderError) as exc_401:
            ad.chat_completion([{"role": "user", "content": "auth test"}], timeout=5.0)
        assert exc_401.value.status_code == 401
        assert "nvapi-SYNTH-VALID-KEY-1234567890" not in str(exc_401.value)

        # (f) 429 -> rate limit classification
        mode["behavior"] = "429"
        with pytest.raises(ProviderError) as exc_429:
            ad.chat_completion([{"role": "user", "content": "rate test"}], timeout=5.0)
        assert exc_429.value.status_code == 429
        assert exc_429.value.retryable is True

        # (g) Timeout -> clean recovery
        mode["behavior"] = "timeout"
        with pytest.raises(ProviderError) as exc_to:
            ad.chat_completion([{"role": "user", "content": "timeout test"}], timeout=0.35)
        assert exc_to.value.status_code == 408
        assert exc_to.value.retryable is True

        # (h) Redaction helper across provider key formats
        sample = "nvapi-ABCDEFGHIJKLMNO1234 sk-ABCDEFGHIJKLMNOPQRSTUV gsk_ABCDEFGH12345678 AIzaSyABCDEFGHIJKLMNO12345"
        red = redact_secrets(sample)
        for tok in ("nvapi-ABCD", "sk-ABCD", "gsk_ABCD", "AIzaSyAB"):
            assert tok not in red
    finally:
        srv.shutdown()
        srv.server_close()


def test_rc3_g36_fts5_match_and_pid_finder_boundary() -> None:
    """G35/G36 harness fixes: strict _find_pids_for_root and FTS5 MATCH across all 6 topics."""
    script_p = ROOT / "assurance" / "scripts" / "run_g33_g35_g36_g39_assurance_suite.py"
    if not script_p.is_file():
        pytest.skip("local assurance harness script not bundled in source-only checkout")
    spec = importlib.util.spec_from_file_location(
        "g33_g35_g36_g39_mod",
        script_p,
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # _find_pids_for_root must not crash and must return dict
    res_fake = mod._find_pids_for_root("/nonexistent_strix_root_xyz")
    assert res_fake == {}

    # FTS5 MATCH across 6 held-out topics
    kb_ctf = ROOT / "knowledge-base" / "strix_ctf_expanded_kb.db"
    if not kb_ctf.is_file():
        kb_ctf = __import__("strix_paths").get_strix_home() / "knowledge-base" / "strix_ctf_expanded_kb.db"
    con = sqlite3.connect(f"file:{kb_ctf}?mode=ro", uri=True)
    try:
        for q in (
            "rsa OR cube OR root",
            "elf OR binary OR symbols",
            "png OR exif OR metadata",
            "http OR smuggling OR header",
            "pcap OR wireshark OR tls",
            "jwt OR signature OR token",
        ):
            rows = con.execute(
                "SELECT d.title FROM docs_fts f JOIN docs d ON d.id = f.rowid "
                "WHERE docs_fts MATCH ? ORDER BY bm25(docs_fts) LIMIT 3",
                (q,),
            ).fetchall()
            assert len(rows) > 0, f"No FTS5 MATCH rows for {q}"
    finally:
        con.close()


def test_rc3_zero_sqlite_fd_leak_on_inventory_reconciliation() -> None:
    """Section 3 memory fix: repeated multi-threaded inventory reconciliation never leaks SQLite FDs."""
    from concurrent.futures import ThreadPoolExecutor
    from fastapi.testclient import TestClient
    import skill_dashboard as sd

    def _sqlite_fd_count() -> int:
        cnt = 0
        for fd in Path("/proc/self/fd").iterdir():
            try:
                tgt = os.readlink(fd)
                if tgt.endswith((".db", ".sqlite", ".sqlite3", "-wal", "-shm")):
                    cnt += 1
            except OSError:
                continue
        return cnt

    client = TestClient(sd.app)
    # Warm up imports & module-level caches
    assert client.get("/api/ctf/inventory-reconciliation").status_code == 200
    before = _sqlite_fd_count()

    def _hit(_: int) -> int:
        return client.get("/api/ctf/inventory-reconciliation").status_code

    with ThreadPoolExecutor(max_workers=6) as ex:
        statuses = list(ex.map(_hit, range(24)))
    assert all(s == 200 for s in statuses)
    after = _sqlite_fd_count()
    assert after == before, f"Leaked SQLite FDs across threads: before={before}, after={after}"

