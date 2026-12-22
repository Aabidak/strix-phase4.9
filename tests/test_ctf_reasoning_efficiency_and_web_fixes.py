#!/usr/bin/env python3
"""
Regression and reliability tests for:
  - Rolling response_history + dedicated llm_turn_observations across 30+ probes
  - <script>/<style> HTML boilerplate stripping (>= 40% char reduction)
  - Stagnation & duplicate-(status, body_hash) early stop + duplicate_actions_skipped
  - Step-6 generic HTTP 400/422 schema-compliant required-field adaptation
  - Mutually exclusive 4-state execution_class telemetry (+ NO_ACTION)
  - LLMSpecialistReasoner SHA-256 LRU cache, adaptive max_tokens, non-CoT summaries,
    and compare_reasoning_modes
  - classify_web263_unresolved Section-13 9-category completeness
"""
from __future__ import annotations

import base64
import hashlib
import http.cookiejar
import http.server
import json
import sqlite3
import sys
import threading
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.classify_web263_unresolved import (  # noqa: E402
    SECTION_13_CATEGORIES,
    classify_unresolved_challenges,
)
from ctf.flag_engine import CTFFlagDetector, CTFResultValidator  # noqa: E402
from ctf.memory_store import CTFMemoryStore  # noqa: E402
from ctf.models import CTFBudget, CTFChallengeSpec, CTFScopePolicy  # noqa: E402
from ctf.web_ctf_investigator import (  # noqa: E402
    _adapt_payload_from_validation_error,
    _classify_execution_class,
    _clean_observation_snippet,
    investigate_web_ctf,
    strip_html_boilerplate,
)
from intelligence.llm_reasoner import (  # noqa: E402
    REASONING_CAPABILITIES,
    LLMSpecialistReasoner,
    compare_reasoning_modes,
)


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _read_llm_tel(store: CTFMemoryStore, challenge_id: str) -> dict[str, Any]:
    if not store.db_path.is_file():
        return {}
    conn = sqlite3.connect(f"file:{store.db_path}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT content_preview, file_path FROM ctf_evidence "
            "WHERE challenge_id = ? AND kind = 'llm_reasoning_telemetry' ORDER BY rowid DESC",
            (challenge_id,),
        ).fetchall()
    finally:
        conn.close()
    for row in rows:
        fp = row["file_path"]
        if fp and Path(fp).is_file():
            return json.loads(Path(fp).read_text(encoding="utf-8"))
        return json.loads(str(row["content_preview"] or "{}"))
    return {}


class _ScriptedRouter:
    def __init__(self, provider: str = "mock_provider", model: str = "mock-fast-v1", offline: bool = False) -> None:
        self._provider = provider
        self._model = model
        self._offline = offline

    def route_challenge(self, **kwargs):
        prov = self._provider
        mod = self._model
        off = self._offline

        class _Dec:
            provider = prov
            model = mod
            tier = "tier_2_balanced"
            fallback_chain: list[dict[str, str]] = []
            offline_fallback = off

        return _Dec()


class _ScriptedClient:
    def __init__(self, handler) -> None:
        self.handler = handler
        self.calls: list[dict[str, Any]] = []

    def chat(self, messages, *, targets=None, max_tokens=1024, **kwargs) -> dict[str, Any]:
        self.calls.append({"messages": list(messages), "targets": targets, "max_tokens": max_tokens})
        out = self.handler(len(self.calls), messages)
        if isinstance(out, dict) and "ok" in out:
            return out
        return {
            "ok": True,
            "provider": "mock_provider",
            "model": "mock-fast-v1",
            "content": json.dumps(out),
            "parsed_json": out,
            "usage": {"prompt_tokens": 110, "completion_tokens": 40, "total_tokens": 150},
            "latency_ms": 11.0,
            "cost_usd": 0.0,
            "offline_fallback": False,
        }


def test_rolling_response_history_and_llm_turn_observations_after_30_probes(tmp_path: Path) -> None:
    expected_flag = "CTF{rolling_obs_turn2_seen_42}"
    expected_hash = _sha256(expected_flag)
    links = "".join(f'<a href="/c/OBS-1/info-{i}">info-{i}</a>' for i in range(34))

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def _send(self, code: int, body: str, ctype: str = "text/html") -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/c/OBS-1/":
                return self._send(200, f"<html><body><main><h1>Rolling Test</h1>{links}</main></body></html>")
            if self.path.startswith("/c/OBS-1/info-"):
                return self._send(200, f"<html><body><p>Page {self.path}</p></body></html>")
            return self._send(404, "missing", "text/plain")

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(ln).decode("utf-8", errors="ignore")
            if self.path == "/c/OBS-1/verify":
                obj = json.loads(raw or "{}")
                if obj.get("stage") == "alpha" and obj.get("ref") == "REF-901":
                    return self._send(200, json.dumps({"ok": True, "receipt": expected_flag}), "application/json")
                return self._send(
                    400,
                    json.dumps({"error": "schema mismatch", "hint_stage": "alpha", "hint_ref": "REF-901"}),
                    "application/json",
                )
            return self._send(404, "missing", "text/plain")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        turn2_saw_turn1 = False

        def _script(call_idx: int, msgs):
            nonlocal turn2_saw_turn1
            user_txt = msgs[1]["content"]
            if call_idx == 1:
                return {
                    "reasoning_capability": "protocol_interpretation",
                    "hypothesis": "Probe /verify JSON schema",
                    "uncertainty": 0.5,
                    "actions": [
                        {"method": "POST", "path": "/verify", "content_type": "application/json", "body": {}, "rationale": "probe"}
                    ],
                }
            if "REF-901" in user_txt and "alpha" in user_txt:
                turn2_saw_turn1 = True
            return {
                "reasoning_capability": "protocol_interpretation",
                "hypothesis": "Submit Turn 1 schema values",
                "uncertainty": 0.1,
                "actions": [
                    {
                        "method": "POST",
                        "path": "/verify",
                        "content_type": "application/json",
                        "body": {"stage": "alpha", "ref": "REF-901"},
                        "rationale": "apply turn 1 feedback",
                    }
                ],
            }

        store = CTFMemoryStore("OBS-TEST", base_root=tmp_path)
        cjar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cjar))
        counters = {"http_requests": 0, "tool_calls": 0, "rounds": 0}
        spec = CTFChallengeSpec(
            challenge_id="OBS-1",
            project_id="OBS-TEST",
            title="Rolling Observation Test",
            description="Ensure Turn 2 observes Turn 1 even after 30+ earlier probes.",
            target_url=f"http://127.0.0.1:{port}/c/OBS-1/",
            expected_flag_sha256=expected_hash,
            scope=CTFScopePolicy(authorized=True, allowed_origins=[f"http://127.0.0.1:{port}"], allow_network=True),
            budget=CTFBudget(max_http_requests=80, max_time_sec=20.0),
            ai_assist=True,
            ai_max_turns=3,
        )
        reasoner = LLMSpecialistReasoner(router=_ScriptedRouter(), client=_ScriptedClient(_script))
        _blobs, tools, _evs, _note = investigate_web_ctf(
            spec=spec,
            store=store,
            http_opener=opener,
            cookie_jar=cjar,
            counters=counters,
            prior_blobs=[],
            flag_detector=CTFFlagDetector(),
            flag_validator=CTFResultValidator(),
            reasoner=reasoner,
        )
        assert counters["http_requests"] >= 35
        assert turn2_saw_turn1 is True
        assert "llm_web_reasoner" in tools
        tel = _read_llm_tel(store, "OBS-1")
        assert tel["execution_class"] == "MOCKED_MODEL"
        assert tel["solved_by_llm"] is True
        assert tel["time_to_first_evidence_ms"] is not None
        assert tel["time_to_verified_ms"] is not None
        assert tel["time_to_verified_ms"] >= tel["time_to_first_evidence_ms"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_html_boilerplate_stripping_saves_over_40_percent(tmp_path: Path) -> None:
    ui_script = (
        "<script>"
        + "document.querySelector('#tExpSend').addEventListener('click', function(){ console.log('ui'); });\n" * 40
        + "</script>"
    )
    ui_style = "<style>" + ".console-btn { color: #333; padding: 8px 12px; margin: 4px; }\n" * 35 + "</style>"
    raw_html = (
        "<html><head>" + ui_style + "</head><body><main>"
        "<!-- diagnostic comment preserved -->"
        "<h1>Protocol Console</h1><p>Check <code>/api/status</code>.</p>"
        '<form method="POST" action="/api/check"><input name="ticket"></form>'
        + ui_script
        + "</main></body></html>"
    )
    stripped = strip_html_boilerplate(raw_html)
    reduction = (len(raw_html) - len(stripped)) / len(raw_html)
    assert reduction >= 0.40, f"Expected >=40% reduction, got {reduction:.2%}"
    assert "<script" not in stripped.lower()
    assert "<style" not in stripped.lower()
    assert "diagnostic comment preserved" in stripped
    assert "/api/status" in stripped
    assert "/api/check" in stripped

    captured_prompts: list[str] = []

    def _capture(_idx: int, msgs):
        captured_prompts.append(msgs[1]["content"])
        return {"reasoning_capability": "protocol_interpretation", "hypothesis": "inspect", "actions": []}

    reasoner = LLMSpecialistReasoner(router=_ScriptedRouter(), client=_ScriptedClient(_capture))
    res = reasoner.propose_web_investigation_actions(
        challenge_title="UI Console",
        challenge_description="Check API",
        target_url="http://127.0.0.1:9999/c/UI-1/",
        landing_html_excerpt=raw_html,
    )
    assert res["ok"] is True
    assert "tExpSend" not in captured_prompts[0]
    assert "console-btn" not in captured_prompts[0]


def test_stagnation_early_stop_and_duplicate_action_skipping(tmp_path: Path) -> None:
    class _RepeatHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            body = b"<html><body><main><h1>Static Page</h1></main></body></html>"
            code = 200 if self.path == "/c/STAG-1/" else 404
            raw = body if code == 200 else b"same-not-found"
            self.send_response(code)
            self.send_header("Content-Type", "text/html" if code == 200 else "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RepeatHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        client = _ScriptedClient(
            lambda idx, _m: {
                "reasoning_capability": "hypothesis_generation",
                "hypothesis": f"try path {idx}",
                "actions": [
                    {"method": "GET", "path": "/missing-a", "rationale": "a"},
                    {"method": "GET", "path": "/missing-a", "rationale": "dup"},
                    {"method": "GET", "path": "/missing-b", "rationale": "b"},
                ],
            }
        )
        store = CTFMemoryStore("STAG-TEST", base_root=tmp_path)
        cjar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cjar))
        spec = CTFChallengeSpec(
            challenge_id="STAG-1",
            project_id="STAG-TEST",
            title="Stagnation Test",
            description="Stop after repeated 404 fingerprints.",
            target_url=f"http://127.0.0.1:{port}/c/STAG-1/",
            scope=CTFScopePolicy(authorized=True, allowed_origins=[f"http://127.0.0.1:{port}"], allow_network=True),
            budget=CTFBudget(max_http_requests=50, max_time_sec=15.0),
            ai_assist=True,
            ai_max_turns=3,
        )
        investigate_web_ctf(
            spec=spec,
            store=store,
            http_opener=opener,
            cookie_jar=cjar,
            counters={"http_requests": 0, "tool_calls": 0, "rounds": 0},
            prior_blobs=[],
            reasoner=LLMSpecialistReasoner(router=_ScriptedRouter(), client=client),
        )
        tel = _read_llm_tel(store, "STAG-1")
        # Turn 1 hits /missing-a (novel 404) and /missing-b (same 404), skips dup /missing-a.
        # Turn 2 proposes only /missing-a & /missing-b (already seen action sigs) -> stops before Turn 3!
        assert tel["turns"] <= 2
        assert tel["duplicate_actions_skipped"] >= 1
        assert tel["early_stop_reason"] in ("no_novel_actions", "duplicate_observations")
    finally:
        srv.shutdown()
        srv.server_close()


def test_step6_generic_required_field_json_adaptation(tmp_path: Path) -> None:
    adapted = _adapt_payload_from_validation_error(
        422,
        json.dumps({"error": "Missing required fields", "required": ["confirm", "quantity"]}),
        {},
    )
    assert adapted is not None
    assert adapted["confirm"] is True
    assert adapted["quantity"] == 1

    adapted_quoted = _adapt_payload_from_validation_error(
        400,
        "Invalid request: required field 'email' missing",
        {},
    )
    assert adapted_quoted is not None
    assert adapted_quoted["email"] == "student@local.test"

    seen_bodies: list[dict[str, Any]] = []

    class _SchemaHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/c/SCH-1/":
                raw = b"<html><body><code>POST</code><code>/c/SCH-1/submit</code></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(ln).decode("utf-8", errors="ignore") or "{}")
            seen_bodies.append(body)
            if self.path == "/c/SCH-1/submit":
                if "confirm" in body and "quantity" in body:
                    raw = json.dumps({"ok": True}).encode("utf-8")
                    self.send_response(200)
                else:
                    raw = json.dumps({"error": "missing required", "required": ["confirm", "quantity"]}).encode("utf-8")
                    self.send_response(422)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SchemaHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        store = CTFMemoryStore("SCH-TEST", base_root=tmp_path)
        cjar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cjar))
        spec = CTFChallengeSpec(
            challenge_id="SCH-1",
            project_id="SCH-TEST",
            title="Schema Adaptation Test",
            target_url=f"http://127.0.0.1:{port}/c/SCH-1/",
            scope=CTFScopePolicy(authorized=True, allowed_origins=[f"http://127.0.0.1:{port}"], allow_network=True),
            budget=CTFBudget(max_http_requests=25, max_time_sec=10.0),
        )
        investigate_web_ctf(
            spec=spec,
            store=store,
            http_opener=opener,
            cookie_jar=cjar,
            counters={"http_requests": 0, "tool_calls": 0, "rounds": 0},
            prior_blobs=[],
        )
        adapted_hits = [b for b in seen_bodies if b.get("confirm") is True and b.get("quantity") == 1]
        assert len(adapted_hits) == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_four_mutually_exclusive_execution_classes(tmp_path: Path) -> None:
    assert (
        _classify_execution_class(providers_used=["mock_provider"], live_turns=0, fallback_turns=0, mock_turns=2)
        == "MOCKED_MODEL"
    )
    assert (
        _classify_execution_class(providers_used=["gemini"], live_turns=2, fallback_turns=0, mock_turns=0)
        == "LIVE_LLM_COMPLETED"
    )
    assert (
        _classify_execution_class(providers_used=["gemini", "offline"], live_turns=1, fallback_turns=1, mock_turns=0)
        == "QUOTA_INTERRUPTED_PARTIAL_LIVE"
    )
    assert (
        _classify_execution_class(providers_used=["offline"], live_turns=0, fallback_turns=1, mock_turns=0)
        == "OFFLINE_FALLBACK_ZERO_TOKENS"
    )
    assert (
        _classify_execution_class(providers_used=[], live_turns=0, fallback_turns=0, mock_turns=0)
        == "NO_ACTION"
    )

    class _SimpleHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            raw = f"<html><body><p>{self.path}</p></body></html>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class _StubReasoner:
        def __init__(self, turns: list[dict[str, Any]]) -> None:
            self._turns = turns
            self._idx = 0

        def propose_web_investigation_actions(self, **kwargs) -> dict[str, Any]:
            rec = dict(self._turns[min(self._idx, len(self._turns) - 1)])
            self._idx += 1
            return rec

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SimpleHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        scenarios = [
            (
                "LIVE-1",
                [
                    {
                        "ok": True,
                        "offline_fallback": False,
                        "provider": "gemini",
                        "model": "gemini-2.5-flash",
                        "actions": [{"method": "GET", "path": "/step1", "query": {}, "content_type": "text/plain", "headers": {}, "body": None, "rationale": "r"}],
                        "prompt_tokens": 100,
                        "completion_tokens": 25,
                        "tokens_used": 125,
                        "estimated_cost_usd": 0.0001,
                        "cache_hit": False,
                        "latency_ms": 15.0,
                    }
                ],
                "LIVE_LLM_COMPLETED",
            ),
            (
                "PARTIAL-1",
                [
                    {
                        "ok": True,
                        "offline_fallback": False,
                        "provider": "groq",
                        "model": "qwen/qwen3.8-27b",
                        "actions": [{"method": "GET", "path": "/p1", "query": {}, "content_type": "text/plain", "headers": {}, "body": None, "rationale": "r"}],
                        "prompt_tokens": 80,
                        "completion_tokens": 20,
                        "tokens_used": 100,
                        "estimated_cost_usd": 0.0,
                        "cache_hit": False,
                        "latency_ms": 12.0,
                    },
                    {
                        "ok": False,
                        "offline_fallback": True,
                        "provider": "offline",
                        "model": "deterministic-offline",
                        "actions": [],
                        "tokens_used": 0,
                        "latency_ms": 1.0,
                    },
                ],
                "QUOTA_INTERRUPTED_PARTIAL_LIVE",
            ),
            (
                "OFF-1",
                [
                    {
                        "ok": False,
                        "offline_fallback": True,
                        "provider": "offline",
                        "model": "deterministic-offline",
                        "actions": [],
                        "tokens_used": 0,
                        "latency_ms": 1.0,
                    }
                ],
                "OFFLINE_FALLBACK_ZERO_TOKENS",
            ),
        ]
        for cid, turns, expected_cls in scenarios:
            store = CTFMemoryStore(f"CLS-{cid}", base_root=tmp_path)
            cjar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cjar))
            spec = CTFChallengeSpec(
                challenge_id=cid,
                project_id=f"CLS-{cid}",
                title=cid,
                target_url=f"http://127.0.0.1:{port}/c/{cid}/",
                scope=CTFScopePolicy(authorized=True, allowed_origins=[f"http://127.0.0.1:{port}"], allow_network=True),
                budget=CTFBudget(max_http_requests=25, max_time_sec=10.0),
                ai_assist=True,
                ai_max_turns=2,
            )
            investigate_web_ctf(
                spec=spec,
                store=store,
                http_opener=opener,
                cookie_jar=cjar,
                counters={"http_requests": 0, "tool_calls": 0, "rounds": 0},
                prior_blobs=[],
                reasoner=_StubReasoner(turns),
            )
            tel = _read_llm_tel(store, cid)
            assert tel["execution_class"] == expected_cls, f"{cid}: {tel}"
    finally:
        srv.shutdown()
        srv.server_close()


def test_reasoner_caching_adaptive_budget_non_cot_and_mode_comparison() -> None:
    # 1. Fast non-thinking model: web=950, artifact=750 + SHA-256 LRU cache hit
    fast_client = _ScriptedClient(
        lambda idx, _m: {
            "reasoning_capability": "protocol_interpretation",
            "hypothesis": "<think>internal hidden trace</think> Inspect status endpoint",
            "uncertainty": 0.25,
            "actions": [{"method": "GET", "path": "/status", "rationale": "check"}],
            "reasoning_content": "should not leak",
        }
    )
    fast_reasoner = LLMSpecialistReasoner(
        router=_ScriptedRouter(provider="gemini", model="gemini-2.5-flash"),
        client=fast_client,
    )
    r1 = fast_reasoner.propose_web_investigation_actions(
        challenge_title="Cache Test",
        challenge_description="Check caching",
        target_url="http://127.0.0.1:8888/c/C-1/",
    )
    r2 = fast_reasoner.propose_web_investigation_actions(
        challenge_title="Cache Test",
        challenge_description="Check caching",
        target_url="http://127.0.0.1:8888/c/C-1/",
    )
    assert fast_client.calls[0]["max_tokens"] == 950
    assert len(fast_client.calls) == 1
    assert r1["cache_hit"] is False and r1["tokens_used"] == 150
    assert r1["prompt_tokens"] == 110 and r1["completion_tokens"] == 40
    assert "internal hidden trace" not in r1["reasoning_summary"]
    assert "reasoning_content" not in r1
    assert r1["independent_review_status"] == "pending_deterministic_verification"
    assert r2["cache_hit"] is True and r2["tokens_used"] == 0 and r2["estimated_cost_usd"] == 0.0

    # Artifact non-thinking = 750
    art_client = _ScriptedClient(
        lambda _i, _m: {"reasoning_capability": "artifact_reconstruction", "hypothesis": "b64", "steps": [{"op": "base64_decode"}]}
    )
    art_fast = LLMSpecialistReasoner(
        router=_ScriptedRouter(provider="groq", model="qwen/qwen3.8-27b"),
        client=art_client,
    )
    art_res = art_fast.propose_artifact_transform_pipeline(artifact_excerpt="aGVsbG8=")
    assert art_client.calls[0]["max_tokens"] == 750
    assert art_res["max_tokens_budget"] == 750

    # 2. Thinking model: web=1400, artifact=1200
    think_client = _ScriptedClient(
        lambda _i, _m: {"reasoning_capability": "protocol_interpretation", "hypothesis": "ok", "actions": []}
    )
    think_reasoner = LLMSpecialistReasoner(
        router=_ScriptedRouter(provider="groq", model="openai/gpt-oss-120b"),
        client=think_client,
    )
    w_t = think_reasoner.propose_web_investigation_actions(
        challenge_title="Think Web",
        challenge_description="test",
        target_url="http://127.0.0.1:8888/c/T-1/",
        use_cache=False,
    )
    assert think_client.calls[0]["max_tokens"] == 1400 and w_t["max_tokens_budget"] == 1400

    think_art_client = _ScriptedClient(
        lambda _i, _m: {"reasoning_capability": "artifact_reconstruction", "hypothesis": "ok", "steps": []}
    )
    think_art = LLMSpecialistReasoner(
        router=_ScriptedRouter(provider="groq", model="deepseek-r1-distill"),
        client=think_art_client,
    )
    a_t = think_art.propose_artifact_transform_pipeline(artifact_excerpt="deadbeef", use_cache=False)
    assert think_art_client.calls[0]["max_tokens"] == 1200 and a_t["max_tokens_budget"] == 1200

    # 3. compare_reasoning_modes across math, constraint, protocol, and artifact fixtures
    sample_b64 = base64.b64encode(b"protocol-ok").decode("ascii")
    fixtures = [
        {
            "id": "fx-math",
            "domain": "math",
            "math_check": {"kind": "crt", "x": 23, "residues": [2, 3, 2], "moduli": [3, 5, 7]},
            "expected": 23,
        },
        {
            "id": "fx-constraint",
            "domain": "constraint",
            "expected": "x=4,y=2",
        },
        {
            "id": "fx-protocol",
            "domain": "protocol",
            "expected": "HTTP/422",
        },
        {
            "id": "fx-artifact",
            "domain": "artifact",
            "raw": sample_b64,
            "deterministic_steps": [{"op": "base64_decode"}],
            "expected": "protocol-ok",
        },
    ]
    cmp_rep = compare_reasoning_modes(
        fixtures,
        single_model_fn=lambda fx: {
            "answer": fx["expected"] if fx["id"] != "fx-constraint" else "wrong",
            "provider": "mock_single",
            "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
            "claimed_verified": fx["id"] == "fx-constraint",
        },
        multi_model_fn=lambda fx: {
            "answer": fx["expected"],
            "provider": "mock_multi",
            "usage": {"prompt_tokens": 90, "completion_tokens": 35, "total_tokens": 125},
            "reviewer_approved": True,
            "reasoning_summary": "<think>hidden</think> verified against schema",
        },
    )
    assert cmp_rep["fixture_count"] == 4
    assert cmp_rep["modes"]["deterministic_only"]["verified_count"] == 2
    assert cmp_rep["modes"]["deterministic_only"]["execution_origin"] == "deterministic"
    assert cmp_rep["modes"]["single_model_llm"]["verified_count"] == 3
    assert cmp_rep["modes"]["single_model_llm"]["false_positive_count"] == 1
    assert cmp_rep["modes"]["single_model_llm"]["execution_origin"] == "mocked_llm"
    assert cmp_rep["modes"]["single_model_llm"]["is_live"] is False
    assert cmp_rep["modes"]["coordinated_multimodel_verified"]["verified_count"] == 4
    assert cmp_rep["modes"]["coordinated_multimodel_verified"]["is_live"] is False
    assert cmp_rep["deltas"]["multi_vs_single_verified"] == 1


def test_classify_web263_unresolved_completeness_and_separation() -> None:
    baseline = {
        "challenges": [
            {"challenge_id": "L-1", "status": "VERIFIED", "error": ""},
            {"challenge_id": "L-2", "status": "UNRESOLVED", "error": ""},
            {"challenge_id": "L-3", "status": "UNRESOLVED", "error": ""},
            {"challenge_id": "L-4", "status": "UNRESOLVED", "error": "ModuleNotFoundError: playwright"},
            {"challenge_id": "L-5", "status": "UNRESOLVED", "error": ""},
            {"challenge_id": "L-6", "status": "UNRESOLVED", "error": ""},
            {"challenge_id": "L-7", "status": "UNRESOLVED", "error": ""},
        ]
    }
    llm = {
        "challenges": [
            {"challenge_id": "L-1", "category": "Injection", "difficulty": "Beginner", "status": "VERIFIED", "llm_turns": 1, "llm_tokens": 500, "llm_providers": ["gemini"], "llm_offline_fallback": False, "candidate_count": 0},
            {"challenge_id": "L-2", "category": "Injection", "difficulty": "Intermediate", "status": "UNRESOLVED", "llm_turns": 3, "llm_tokens": 1200, "llm_providers": ["gemini"], "llm_offline_fallback": False, "candidate_count": 0},
            {"challenge_id": "L-3", "category": "WebSocket security", "difficulty": "Expert", "status": "UNRESOLVED", "llm_turns": 3, "llm_tokens": 1100, "llm_providers": ["gemini"], "llm_offline_fallback": False, "candidate_count": 0},
            {"challenge_id": "L-4", "category": "Cross-site scripting", "difficulty": "Advanced", "status": "UNRESOLVED", "llm_turns": 1, "llm_tokens": 0, "llm_providers": ["offline"], "llm_offline_fallback": True, "candidate_count": 0, "error": "ModuleNotFoundError: playwright"},
            {"challenge_id": "L-5", "category": "JWT security", "difficulty": "Expert", "status": "UNRESOLVED", "llm_turns": 1, "llm_tokens": 0, "llm_providers": ["offline"], "llm_offline_fallback": True, "candidate_count": 2},
            {"challenge_id": "L-6", "category": "Authentication", "difficulty": "Insane", "status": "UNRESOLVED", "llm_turns": 2, "llm_tokens": 400, "llm_providers": ["groq", "offline"], "llm_offline_fallback": True, "candidate_count": 0},
            {"challenge_id": "L-7", "category": "REST API security", "difficulty": "Beginner", "status": "UNRESOLVED", "llm_turns": 1, "llm_tokens": 0, "llm_providers": ["offline"], "llm_offline_fallback": True, "candidate_count": 0},
        ]
    }
    rep = classify_unresolved_challenges(baseline, llm, probe_live=False)
    assert rep["unresolved_count"] == 6
    assert rep["classification_complete"] is True
    assert sum(rep["section_13_counts"].values()) == rep["unresolved_count"]
    assert set(rep["section_13_counts"].keys()) == set(SECTION_13_CATEGORIES)
    assert rep["section_13_counts"]["incorrect_evidence_interpretation"] == 1
    assert rep["section_13_counts"]["unsupported_workflow"] == 1
    assert rep["section_13_counts"]["tool_dependency_problem"] == 1
    assert rep["section_13_counts"]["verification_failure"] == 1
    assert rep["section_13_counts"]["rate_or_quota_limitation"] == 2
    assert "strix_ctf_software_scope" in rep
    assert "educational_lab_design_recommendations" in rep
    assert rep["strix_ctf_software_scope"]["affected_challenge_count"] == 6
    assert rep["educational_lab_design_recommendations"]["affected_challenge_count"] == 0

    # When NO live provider succeeded anywhere in the run, zero-token fallback => provider_unavailable
    llm_offline_only = {
        "challenges": [
            {"challenge_id": "O-1", "category": "Injection", "difficulty": "Beginner", "status": "UNRESOLVED", "llm_turns": 1, "llm_tokens": 0, "llm_providers": ["offline"], "llm_offline_fallback": True, "candidate_count": 0}
        ]
    }
    rep_off = classify_unresolved_challenges({"challenges": [{"challenge_id": "O-1", "status": "UNRESOLVED"}]}, llm_offline_only)
    assert rep_off["section_13_counts"]["provider_unavailable"] == 1


def test_clean_observation_snippet_preserves_main_error_past_large_style_head(tmp_path: Path) -> None:
    css_noise = ".panel-widget { color: #222; background: #fff; margin: 12px; padding: 16px; }\n" * 24
    assert len(css_noise) >= 1200
    html_doc = (
        f"<!doctype html><html><head><style>{css_noise}</style></head>"
        "<body><main>Error: missing field X</main></body></html>"
    )
    cleaned = _clean_observation_snippet(html_doc, is_json=False, limit=900)
    assert "Error: missing field X" in cleaned
    assert "panel-widget" not in cleaned
    assert "<style" not in cleaned.lower()
    assert len(cleaned) <= 900

    # Fallback without <main> still strips <style> noise and preserves body error text.
    no_main_html = f"<html><head><style>{css_noise}</style></head><body>Error: missing field Y</body></html>"
    cleaned_no_main = _clean_observation_snippet(no_main_html, is_json=False, limit=900)
    assert "Error: missing field Y" in cleaned_no_main
    assert "panel-widget" not in cleaned_no_main

    # JSON bodies and plain non-HTML text pass through directly.
    json_raw = json.dumps({"note": "<html><style>.keep{}</style></html>", "error": "bad"})
    assert _clean_observation_snippet(json_raw, is_json=True, limit=900) == json_raw
    assert _clean_observation_snippet("plain error text", is_json=False, limit=900) == "plain error text"

    # End-to-end check: Turn 2 receives "Error: missing field X" in prior_turn_observations.
    expected_flag = "CTF{style_head_trimmed_ok_77}"
    expected_hash = _sha256(expected_flag)

    class _StyledErrorHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def _send(self, code: int, body: str, ctype: str = "text/html") -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/c/CSS-1/":
                return self._send(200, "<html><body><main><h1>Styled Form</h1></main></body></html>")
            return self._send(404, "not found", "text/plain")

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or 0)
            obj = json.loads(self.rfile.read(ln).decode("utf-8", errors="ignore") or "{}")
            if self.path == "/c/CSS-1/check":
                if obj.get("field_x") == "present":
                    return self._send(200, json.dumps({"flag": expected_flag}), "application/json")
                return self._send(400, html_doc, "text/html")
            return self._send(404, "not found", "text/plain")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StyledErrorHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        turn2_saw_error = False

        def _script(call_idx: int, msgs):
            nonlocal turn2_saw_error
            user_txt = msgs[1]["content"]
            if call_idx == 1:
                return {
                    "reasoning_capability": "protocol_interpretation",
                    "hypothesis": "Probe /check",
                    "actions": [{"method": "POST", "path": "/check", "content_type": "application/json", "body": {}}],
                }
            if "Error: missing field X" in user_txt and "panel-widget" not in user_txt:
                turn2_saw_error = True
            return {
                "reasoning_capability": "protocol_interpretation",
                "hypothesis": "Provide missing field X",
                "actions": [{"method": "POST", "path": "/check", "content_type": "application/json", "body": {"field_x": "present"}}],
            }

        store = CTFMemoryStore("CSS-TEST", base_root=tmp_path)
        cjar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cjar))
        spec = CTFChallengeSpec(
            challenge_id="CSS-1",
            project_id="CSS-TEST",
            title="Styled HTML Error Test",
            description="Preserve main error past large style block.",
            target_url=f"http://127.0.0.1:{port}/c/CSS-1/",
            expected_flag_sha256=expected_hash,
            scope=CTFScopePolicy(authorized=True, allowed_origins=[f"http://127.0.0.1:{port}"], allow_network=True),
            budget=CTFBudget(max_http_requests=30, max_time_sec=15.0),
            ai_assist=True,
            ai_max_turns=3,
        )
        investigate_web_ctf(
            spec=spec,
            store=store,
            http_opener=opener,
            cookie_jar=cjar,
            counters={"http_requests": 0, "tool_calls": 0, "rounds": 0},
            prior_blobs=[],
            flag_detector=CTFFlagDetector(),
            flag_validator=CTFResultValidator(),
            reasoner=LLMSpecialistReasoner(router=_ScriptedRouter(), client=_ScriptedClient(_script)),
        )
        assert turn2_saw_error is True
        tel = _read_llm_tel(store, "CSS-1")
        assert tel["solved_by_llm"] is True
    finally:
        srv.shutdown()
        srv.server_close()


def test_duplicate_observations_requires_two_consecutive_stagnant_turns(tmp_path: Path) -> None:
    expected_flag = "CTF{turn2_recovers_after_non_novel_t1}"
    expected_hash = _sha256(expected_flag)
    landing_html = "<html><body><main><h1>Mirror Landing</h1></main></body></html>"

    class _MirrorHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def _send(self, code: int, body: str, ctype: str = "text/html") -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path in ("/c/DUP-1/", "/c/DUP-1/alias-a", "/c/DUP-1/alias-b", "/c/DUP-1/alias-c"):
                return self._send(200, landing_html)
            if self.path == "/c/DUP-1/solve":
                return self._send(200, json.dumps({"flag": expected_flag}), "application/json")
            return self._send(404, "missing", "text/plain")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MirrorHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        # Scenario A: Turn 1 gets a duplicate (non-novel) response matching landing_html;
        # Turn 2 MUST still execute and solve the fixture.
        def _recover_script(call_idx: int, _msgs):
            if call_idx == 1:
                return {"hypothesis": "hit alias", "actions": [{"method": "GET", "path": "/alias-a"}]}
            return {"hypothesis": "adapt to /solve", "actions": [{"method": "GET", "path": "/solve"}]}

        store_a = CTFMemoryStore("DUP-RECOVER", base_root=tmp_path)
        cjar_a = http.cookiejar.CookieJar()
        spec_a = CTFChallengeSpec(
            challenge_id="DUP-A",
            project_id="DUP-RECOVER",
            title="Non-Novel Turn 1 Recovery",
            target_url=f"http://127.0.0.1:{port}/c/DUP-1/",
            expected_flag_sha256=expected_hash,
            scope=CTFScopePolicy(authorized=True, allowed_origins=[f"http://127.0.0.1:{port}"], allow_network=True),
            budget=CTFBudget(max_http_requests=30, max_time_sec=15.0),
            ai_assist=True,
            ai_max_turns=3,
        )
        investigate_web_ctf(
            spec=spec_a,
            store=store_a,
            http_opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cjar_a)),
            cookie_jar=cjar_a,
            counters={"http_requests": 0, "tool_calls": 0, "rounds": 0},
            prior_blobs=[],
            flag_detector=CTFFlagDetector(),
            flag_validator=CTFResultValidator(),
            reasoner=LLMSpecialistReasoner(router=_ScriptedRouter(), client=_ScriptedClient(_recover_script)),
        )
        tel_a = _read_llm_tel(store_a, "DUP-A")
        assert tel_a["turns"] == 2
        assert tel_a["solved_by_llm"] is True
        assert tel_a["early_stop_reason"] == ""

        # Scenario B: Two consecutive non-novel turns DO trigger duplicate_observations before Turn 3.
        def _stagnant_script(call_idx: int, _msgs):
            path_map = {1: "/alias-a", 2: "/alias-b", 3: "/alias-c"}
            return {"hypothesis": f"try {call_idx}", "actions": [{"method": "GET", "path": path_map[call_idx]}]}

        store_b = CTFMemoryStore("DUP-STOP", base_root=tmp_path)
        cjar_b = http.cookiejar.CookieJar()
        spec_b = CTFChallengeSpec(
            challenge_id="DUP-B",
            project_id="DUP-STOP",
            title="Two Consecutive Non-Novel Turns Stop",
            target_url=f"http://127.0.0.1:{port}/c/DUP-1/",
            scope=CTFScopePolicy(authorized=True, allowed_origins=[f"http://127.0.0.1:{port}"], allow_network=True),
            budget=CTFBudget(max_http_requests=30, max_time_sec=15.0),
            ai_assist=True,
            ai_max_turns=3,
        )
        investigate_web_ctf(
            spec=spec_b,
            store=store_b,
            http_opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cjar_b)),
            cookie_jar=cjar_b,
            counters={"http_requests": 0, "tool_calls": 0, "rounds": 0},
            prior_blobs=[],
            reasoner=LLMSpecialistReasoner(router=_ScriptedRouter(), client=_ScriptedClient(_stagnant_script)),
        )
        tel_b = _read_llm_tel(store_b, "DUP-B")
        assert tel_b["turns"] == 2
        assert tel_b["early_stop_reason"] == "duplicate_observations"
    finally:
        srv.shutdown()
        srv.server_close()


def test_evaluate_hypotheses_and_verify_uncertainty_math_kb_and_non_cot() -> None:
    assert len(REASONING_CAPABILITIES) == 18

    class _VerboseStubRetriever:
        def search(self, query: str, category: str | None = None, limit: int = 4, include_kb: bool = True) -> list[dict[str, Any]]:
            # Intentionally omits exclude_metadata_stubs to verify graceful TypeError fallback.
            return [
                {"kind": "kb_doc", "title": f"Reference {i}: " + ("A" * 180)}
                for i in range(4)
            ]

    # 1. Valid CRT + RSA + modular congruence with zero contradictions => low uncertainty, 0 false positives.
    det_reasoner = LLMSpecialistReasoner(retriever=_VerboseStubRetriever())
    res_valid = det_reasoner.evaluate_hypotheses_and_verify(
        problem_statement="Verify CRT, RSA, and modular congruence invariants.",
        hypotheses=["Candidate satisfies all algebraic invariants"],
        evidence_items=["Recovered parameters n=3233, e=17, p=61, q=53, d=2753"],
        math_inputs=[
            {"kind": "modular_congruence", "label": "mod_ok", "a": 17, "b": 5, "modulus": 12},
            {"kind": "crt", "label": "crt_ok", "x": 23, "residues": [2, 3, 2], "moduli": [3, 5, 7]},
            {"kind": "rsa", "label": "rsa_ok", "n": 3233, "e": 17, "p": 61, "q": 53, "d": 2753, "m": 65, "c": 2790},
        ],
        category="cryptography",
        kb_max_tokens=2000,  # Must still be clamped <= 600
    )
    assert res_valid["ok"] is True
    assert res_valid["uncertainty_level"] == "low"
    assert res_valid["math_checks_all_valid"] is True
    assert len(res_valid["math_checks"]) == 3
    assert all(c["valid"] is True for c in res_valid["math_checks"])
    assert res_valid["contradictions_noted"] == []
    assert 0 <= res_valid["kb_context_tokens"] <= 600
    assert res_valid["independent_review_status"] == "verified_deterministic"

    # 2. Invalid CRT/RSA/modular cases => all flagged False, 0 false positives, high uncertainty, contradictions noted.
    res_invalid = det_reasoner.evaluate_hypotheses_and_verify(
        problem_statement="Check faulty candidate parameters.",
        hypotheses=[{"claim": "Parameters are valid", "verified": True}],
        evidence_items=["Candidate x=24 and d=1234"],
        math_inputs=[
            {"kind": "mod", "label": "mod_bad", "a": 18, "b": 5, "modulus": 12},
            {"kind": "crt", "label": "crt_bad", "x": 24, "residues": [2, 3, 2], "moduli": [3, 5, 7]},
            {"kind": "rsa", "label": "rsa_bad_d", "n": 3233, "e": 17, "p": 61, "q": 53, "d": 1234},
            {"kind": "rsa", "label": "rsa_incomplete", "n": 3233, "e": 17},
        ],
        category="cryptography",
    )
    assert res_invalid["uncertainty_level"] == "high"
    assert res_invalid["math_checks_all_valid"] is False
    assert all(c["valid"] is False for c in res_invalid["math_checks"])
    assert len(res_invalid["contradictions_noted"]) >= 4
    assert res_invalid["independent_review_status"] == "review_required"

    # 3. Medium uncertainty when evidence exists without deterministic math verification.
    res_medium = det_reasoner.evaluate_hypotheses_and_verify(
        problem_statement="Interpret ambiguous HTTP response.",
        hypotheses=["Endpoint requires header", "Endpoint requires cookie"],
        evidence_items=["HTTP 403 returned on /admin"],
        include_kb_context=False,
    )
    assert res_medium["uncertainty_level"] == "medium"
    assert res_medium["kb_context_tokens"] == 0
    assert res_medium["independent_review_status"] == "pending_deterministic_verification"

    # 4. Private <think> blocks (closed and unclosed) and reasoning_content never leak.
    stub_client = _ScriptedClient(
        lambda _i, _m: {
            "summary": "<think>secret chain one</think> Clean summary",
            "explanation": "<think>secret chain two</think> Clean explanation <think>unclosed tail",
            "conclusion": "<think>secret chain three</think> Needs review",
            "conclusions": ["<think>hidden</think> Item A"],
            "contradictions_noted": ["<think>hidden</think> Header disagrees with body"],
            "confidence": 0.92,
            "uncertainty": 0.12,
            "reasoning_content": "must never appear anywhere",
        }
    )
    llm_reasoner = LLMSpecialistReasoner(
        router=_ScriptedRouter(provider="mock_provider", model="mock-reasoner-v1"),
        client=stub_client,
        retriever=_VerboseStubRetriever(),
    )
    res_llm = llm_reasoner.evaluate_hypotheses_and_verify(
        problem_statement="Review hypothesis consistency.",
        hypotheses=["Single claim"],
        evidence_items=["Header X=1; body says X=2"],
    )
    assert "reasoning_content" not in res_llm
    for field in ("summary", "explanation", "conclusion"):
        assert "<think" not in res_llm[field].lower()
        assert "secret chain" not in res_llm[field].lower()
        assert "unclosed tail" not in res_llm[field].lower()
        assert "must never appear" not in res_llm[field].lower()
    assert res_llm["summary"] == "Clean summary"
    assert res_llm["explanation"] == "Clean explanation"
    assert res_llm["conclusion"] == "Needs review"
    assert res_llm["conclusions"] == ["Item A"]
    assert res_llm["contradictions_noted"] == ["Header disagrees with body"]
    # Contradiction must force high uncertainty even when the model reported low uncertainty (0.12)!
    assert res_llm["uncertainty_level"] == "high"
    assert res_llm["confidence"] <= 0.25
    assert 0 <= res_llm["kb_context_tokens"] <= 600
