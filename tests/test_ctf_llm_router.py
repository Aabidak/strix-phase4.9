#!/usr/bin/env python3
"""
STRIX CTF — Comprehensive 14-Provider LLM Router & Intelligence Test Suite.

Tests:
  1. All 14 provider adapters against a deterministic local ThreadingHTTPServer mock on 127.0.0.1:0:
     - OpenAI-compatible auth header, endpoint, JSON request/response parsing
     - Anthropic /v1/messages with x-api-key + anthropic-version: 2023-06-01 + top-level system + normalized output
     - Ollama /api/tags discovery + /v1/chat/completions when OLLAMA_ENABLED=1 (skipped when 0)
  2. Retry/backoff and automatic failover on HTTP 429, 503, and timeout
  3. Secret redaction in errors/logs
  4. Placeholder skipping (YOUR_*_HERE, .env.example, config/api_keys.env.example, config/providers.example.json)
  5. Deterministic SHA-256 bounded LRU response cache (hit + eviction)
  6. Structured JSON output validation (code-fence stripping, required keys, schema typing)
  7. QuotaIntelligence (input/output tokens, USD cost, RPM/TPM/RPD sliding limits, cooldown & 5 health states)
  8. 12-metric ModelPerformanceProfiler SQLite persistence & routing preference flip
  9. All 5 OperatingProfiles (FAST, BALANCED, DEEP, COMPETITION, LEARNING), single-target routing & offline fallback
 10. strix_router.py hardening: port 9192, log under STRIX_CTF_HOME/logs/strix_ctf_router.log,
     POLLINATIONS_ENABLED default "0", zero ~/.zshrc or ~/.bashrc reads, and live HTTP endpoints
     (/health, /status, /providers, /routing/preview, /v1/chat/completions 503 offline + 200 live mock).
"""
from __future__ import annotations

import builtins
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from intelligence.contracts import OperatingProfile
from intelligence.llm_providers import (
    ALL_PROVIDER_NAMES,
    ANTHROPIC_VERSION,
    LLMClient,
    LRUResponseCache,
    ProviderRegistry,
    classify_reasoning_tier,
    redact_secrets,
    validate_structured_json,
)
from intelligence.model_profiler import PROFILER_METRICS, ModelPerformanceProfiler
from intelligence.model_router import ModelRouter
from intelligence.quota_intelligence import (
    HEALTH_COOLDOWN,
    HEALTH_DEGRADED,
    HEALTH_HEALTHY,
    HEALTH_OFFLINE,
    HEALTH_UNCONFIGURED,
    QuotaIntelligence,
    RateLimitPolicy,
)


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class _MockLLMServer:
    """Thread-safe local mock HTTP server supporting OpenAI-compat, Anthropic, and Ollama."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self.fail_modes: dict[str, list[Any]] = {}
        self.ollama_models = ["qwen2.5-coder:14b-mock", "llama3.1:8b-mock"]
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                return

            def _send(self, code: int, obj: dict[str, Any], headers: dict[str, str] | None = None) -> None:
                data = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for hk, hv in (headers or {}).items():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with parent.lock:
                    parent.requests.append({"method": "GET", "path": path, "headers": hdrs, "body": None})
                if path.endswith("/api/tags"):
                    return self._send(
                        200,
                        {"models": [{"name": m, "model": m} for m in parent.ollama_models]},
                    )
                if path.endswith("/models"):
                    seg = path.strip("/").split("/")[0] if path.strip("/") else "mock"
                    return self._send(
                        200,
                        {"object": "list", "data": [{"id": f"{seg}-discovered-model"}]},
                    )
                return self._send(404, {"error": "not found"})

            def do_POST(self):
                path = self.path.split("?", 1)[0]
                clen = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(clen) if clen else b"{}"
                body = json.loads(raw.decode("utf-8")) if raw else {}
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with parent.lock:
                    parent.requests.append({"method": "POST", "path": path, "headers": hdrs, "body": body})
                    queue = parent.fail_modes.get(path)
                    action = queue.pop(0) if queue else None

                if action == "timeout":
                    time.sleep(0.6)
                    return
                if isinstance(action, tuple):
                    code, payload, extra_hdrs = action
                    return self._send(code, payload, headers=extra_hdrs)

                if path.endswith("/messages"):
                    if body.get("stream"):
                        events = [
                            {"type": "message_start", "message": {"id": "msg_stream_001", "model": body.get("model", "claude-mock"), "usage": {"input_tokens": 11}}},
                            {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "ANTH_"}},
                            {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "STREAM"}},
                            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 7}},
                            {"type": "message_stop"},
                        ]
                        payload = "".join(f"data: {json.dumps(ev)}\n\n" for ev in events).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(payload)
                        self.wfile.flush()
                        return
                    # Anthropic /v1/messages response format
                    return self._send(
                        200,
                        {
                            "id": "msg_mock_001",
                            "type": "message",
                            "role": "assistant",
                            "model": body.get("model", "claude-mock"),
                            "content": [{"type": "text", "text": f"ANTHROPIC_OK:{body.get('model')}"}],
                            "stop_reason": "end_turn",
                            "usage": {"input_tokens": 18, "output_tokens": 12},
                        },
                    )
                if body.get("stream"):
                    model_id = body.get("model", "mock-model")
                    omit_usage = bool(body.get("omit_usage"))
                    chunks = [
                        {
                            "id": "chatcmpl-stream-001",
                            "model": model_id,
                            "choices": [{"index": 0, "delta": {"role": "assistant", "reasoning_content": "step 1; "}, "finish_reason": None}],
                            "usage": None,
                        },
                        {
                            "id": "chatcmpl-stream-001",
                            "model": model_id,
                            "choices": [{"index": 0, "delta": {"reasoning_content": "step 2", "content": "HELLO_"}, "finish_reason": None}],
                        },
                        {
                            "id": "chatcmpl-stream-001",
                            "model": model_id,
                            "choices": [{"index": 0, "delta": {"content": "STREAM"}, "finish_reason": "stop"}],
                            **({} if omit_usage else {"usage": {"prompt_tokens": 21, "completion_tokens": 9, "total_tokens": 30}}),
                        },
                    ]
                    payload = ("".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n").encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(payload)
                    self.wfile.flush()
                    return
                return self._send(
                    200,
                    {
                        "id": "chatcmpl-mock-001",
                        "object": "chat.completion",
                        "model": body.get("model", "mock-model"),
                        "choices": [
                            {
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": f"OPENAI_OK:{path}:{body.get('model')}",
                                },
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {"prompt_tokens": 15, "completion_tokens": 9, "total_tokens": 24},
                    },
                )

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> "_MockLLMServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def mock_server():
    srv = _MockLLMServer().start()
    try:
        yield srv
    finally:
        srv.stop()


def test_all_14_provider_adapters_and_anthropic_ollama_contracts(mock_server: _MockLLMServer):
    assert len(ALL_PROVIDER_NAMES) == 14
    base = f"http://127.0.0.1:{mock_server.port}"

    overrides = {
        name: (f"{base}/{name}/v1" if name != "ollama" else f"{base}/ollama/v1")
        for name in ALL_PROVIDER_NAMES
    }
    env = {
        "NVIDIA_API_KEY": "nvapi-unit1",
        "OPENROUTER_API_KEY": "sk-or-unit1",
        "OPENAI_API_KEY": "sk-oa-unit1",
        "ANTHROPIC_API_KEY": "sk-ant-unit1",
        "GEMINI_API_KEY": "AIzaUnit1",
        "DEEPSEEK_API_KEY": "sk-ds-unit1",
        "GROQ_API_KEY": "gsk_unit1",
        "MISTRAL_API_KEY": "mis_unit1",
        "CEREBRAS_API_KEY": "csk-unit1",
        "TOGETHER_API_KEY": "tog_unit1",
        "FIREWORKS_API_KEY": "fw_unit1",
        "HF_TOKEN": "hf_unit1",
        "CUSTOM_OPENAI_BASE_URL": f"{base}/custom_openai/v1",
        "CUSTOM_OPENAI_API_KEY": "cust_unit1",
        "CUSTOM_OPENAI_MODEL": "my-local-ctf-model",
        "OLLAMA_ENABLED": "1",
        "OLLAMA_BASE_URL": f"{base}/ollama/v1",
    }

    reg = ProviderRegistry(env=env, base_url_overrides=overrides, load_env_files=False)
    try:
        configured = [a.name for a in reg.configured_providers()]
        assert set(configured) == set(ALL_PROVIDER_NAMES)

        messages = [
            {"role": "system", "content": "You are a CTF crypto assistant."},
            {"role": "user", "content": "Decode hello"},
        ]

        # Test every single one of the 14 adapters
        for pname in ALL_PROVIDER_NAMES:
            adapter = reg.get_adapter(pname)
            assert adapter is not None and adapter.is_configured
            resp = adapter.chat_completion(messages, max_tokens=64, temperature=0.1)
            assert resp["choices"][0]["message"]["role"] == "assistant"
            assert resp["usage"]["total_tokens"] > 0
            if pname == "anthropic":
                assert resp["choices"][0]["message"]["content"].startswith("ANTHROPIC_OK:")
                assert resp["usage"]["prompt_tokens"] == 18
                assert resp["usage"]["completion_tokens"] == 12
            else:
                assert f"OPENAI_OK:/{pname}/v1/chat/completions:" in resp["choices"][0]["message"]["content"]

        # Verify Anthropic wire contract specifically
        anth_reqs = [r for r in mock_server.requests if r["path"] == "/anthropic/v1/messages"]
        assert len(anth_reqs) == 1
        assert anth_reqs[0]["headers"]["x-api-key"] == "sk-ant-unit1"
        assert anth_reqs[0]["headers"]["anthropic-version"] == ANTHROPIC_VERSION
        assert "authorization" not in anth_reqs[0]["headers"]
        assert anth_reqs[0]["body"]["system"] == "You are a CTF crypto assistant."
        assert all(m["role"] != "system" for m in anth_reqs[0]["body"]["messages"])

        # Verify OpenAI-compatible Bearer header on e.g. openai, groq, nvidia_nim, custom_openai
        for pcheck, expected_tok in (
            ("openai", "sk-oa-unit1"),
            ("groq", "gsk_unit1"),
            ("nvidia_nim", "nvapi-unit1"),
            ("custom_openai", "cust_unit1"),
        ):
            hits = [r for r in mock_server.requests if r["path"] == f"/{pcheck}/v1/chat/completions"]
            assert hits and hits[0]["headers"]["authorization"] == f"Bearer {expected_tok}"

        # Verify Ollama /api/tags discovery
        ollama_disc = reg.discover_models("ollama")
        assert [d["id"] for d in ollama_disc] == mock_server.ollama_models
        assert reg.get_adapter("ollama").models == mock_server.ollama_models

        # Verify connectivity check
        ver = reg.verify_provider("openai")
        assert ver["ok"] is True and ver["status"] == "HEALTHY" and ver["models_found"] == 1
    finally:
        reg.close()


def test_placeholder_skipping_and_templates_have_zero_real_keys():
    # Config templates must exist, contain all 14 providers, and contain zero real keys
    dotenv_ex = (ROOT / ".env.example").read_text(encoding="utf-8")
    keys_ex = (ROOT / "config" / "api_keys.env.example").read_text(encoding="utf-8")
    prov_ex = json.loads((ROOT / "config" / "providers.example.json").read_text(encoding="utf-8"))

    assert set(prov_ex["providers"].keys()) == set(ALL_PROVIDER_NAMES)
    assert "STRIX_CTF_ROUTER_PORT=9192" in dotenv_ex
    assert "POLLINATIONS_ENABLED=0" in dotenv_ex
    assert "POLLINATIONS_ENABLED=0" in keys_ex
    assert "OLLAMA_ENABLED=0" in dotenv_ex

    placeholder_env = {
        "NVIDIA_API_KEY": "YOUR_NVIDIA_API_KEY_HERE",
        "OPENROUTER_API_KEY": "YOUR_OPENROUTER_API_KEY_HERE",
        "OPENAI_API_KEY": "YOUR_OPENAI_API_KEY_HERE",
        "ANTHROPIC_API_KEY": "YOUR_ANTHROPIC_API_KEY_HERE",
        "GEMINI_API_KEY": "YOUR_GEMINI_API_KEY_HERE",
        "DEEPSEEK_API_KEY": "YOUR_DEEPSEEK_API_KEY_HERE",
        "GROQ_API_KEY": "YOUR_GROQ_API_KEY_HERE",
        "MISTRAL_API_KEY": "YOUR_MISTRAL_API_KEY_HERE",
        "CEREBRAS_API_KEY": "YOUR_CEREBRAS_API_KEY_HERE",
        "TOGETHER_API_KEY": "YOUR_TOGETHER_API_KEY_HERE",
        "FIREWORKS_API_KEY": "YOUR_FIREWORKS_API_KEY_HERE",
        "HF_TOKEN": "YOUR_HUGGINGFACE_TOKEN_HERE",
        "CUSTOM_OPENAI_BASE_URL": "YOUR_CUSTOM_OPENAI_BASE_URL_HERE",
        "CUSTOM_OPENAI_API_KEY": "YOUR_CUSTOM_OPENAI_API_KEY_HERE",
        "OLLAMA_ENABLED": "0",
    }
    reg = ProviderRegistry(env=placeholder_env, load_env_files=False)
    try:
        assert reg.configured_providers() == []
        client = LLMClient(reg)
        res = client.chat([{"role": "user", "content": "hi"}])
        assert res["ok"] is False
        assert res["offline_fallback"] is True
        assert res["provider"] == "offline"
    finally:
        reg.close()

    # Loading providers.example.json directly yields zero configured providers
    reg2 = ProviderRegistry(env={}, load_env_files=False, providers_json_path=ROOT / "config" / "providers.example.json")
    try:
        assert reg2.configured_providers() == []
    finally:
        reg2.close()


def test_failover_on_429_503_timeout_and_secret_redaction(mock_server: _MockLLMServer):
    base = f"http://127.0.0.1:{mock_server.port}"
    secret_tok = "gsk_SUPERSECRETLEAKTEST999999"
    mock_server.fail_modes["/groq/v1/chat/completions"] = [
        (429, {"error": f"rate limit {secret_tok}"}, {"Retry-After": "0"}),
        (503, {"error": "service unavailable"}, {}),
    ]
    mock_server.fail_modes["/openai/v1/chat/completions"] = ["timeout", "timeout"]

    reg = ProviderRegistry(
        env={
            "GROQ_API_KEY": secret_tok,
            "OPENAI_API_KEY": "sk-testopenaikey123456789012",
            "GEMINI_API_KEY": "AIzaTestGeminiKey12345678901",
        },
        base_url_overrides={
            "groq": f"{base}/groq/v1",
            "openai": f"{base}/openai/v1",
            "gemini": f"{base}/gemini/v1",
        },
        load_env_files=False,
    )
    quota = QuotaIntelligence()
    quota.sync_registry(reg)
    client = LLMClient(reg, quota=quota, max_retries=1, backoff_base_sec=0.01, timeout=0.25)
    try:
        res = client.chat(
            [{"role": "user", "content": "ping"}],
            targets=[
                ("groq", "llama-3.1-8b-instant"),
                ("openai", "gpt-4o-mini"),
                ("gemini", "gemini-2.5-flash"),
            ],
            use_cache=False,
        )
        assert res["ok"] is True
        assert res["provider"] == "gemini"
        assert res["offline_fallback"] is False
        # Ensure secret never leaks in attempts or redacted error helper
        attempts_json = json.dumps(res["attempts"])
        assert secret_tok not in attempts_json
        assert "[REDACTED_API_KEY]" in attempts_json
        assert "[REDACTED_API_KEY]" in redact_secrets(f"Bearer {secret_tok} sk-ant-abcdef1234567890")
    finally:
        reg.close()


def test_lru_cache_and_structured_json_validation(mock_server: _MockLLMServer):
    base = f"http://127.0.0.1:{mock_server.port}"
    cache = LRUResponseCache(max_size=2, ttl_sec=60.0)
    cache.put("k1", {"v": 1})
    cache.put("k2", {"v": 2})
    assert cache.get("k1") == {"v": 1}  # k1 becomes most recent
    cache.put("k3", {"v": 3})  # evicts k2
    assert cache.get("k2") is None
    assert cache.get("k1") == {"v": 1}

    reg = ProviderRegistry(
        env={"OPENAI_API_KEY": "sk-cachetestkey123456789012"},
        base_url_overrides={"openai": f"{base}/openai/v1"},
        load_env_files=False,
    )
    client = LLMClient(reg, cache=LRUResponseCache(max_size=8))
    try:
        msg = [{"role": "user", "content": "deterministic prompt"}]
        r1 = client.chat(msg, targets=[("openai", "gpt-4o-mini")], use_cache=True)
        r2 = client.chat(msg, targets=[("openai", "gpt-4o-mini")], use_cache=True)
        assert r1["ok"] and r1["cached"] is False
        assert r2["ok"] and r2["cached"] is True
        hits = [r for r in mock_server.requests if r["path"] == "/openai/v1/chat/completions"]
        assert len(hits) == 1
    finally:
        reg.close()

    ok, obj, err = validate_structured_json(
        '```json\n{"category": "crypto", "confidence": 0.92}\n```',
        required_keys=("category", "confidence"),
        schema={"type": "object", "properties": {"category": {"type": "string"}, "confidence": {"type": "number"}}},
    )
    assert ok is True and obj == {"category": "crypto", "confidence": 0.92} and err == ""

    bad_ok, _, bad_err = validate_structured_json(
        '{"category": 123}',
        required_keys=("category", "confidence"),
        schema={"type": "object", "properties": {"category": {"type": "string"}}},
    )
    assert bad_ok is False and "Missing required" in bad_err


def test_quota_intelligence_limits_cost_and_health_states():
    fake_now = {"t": 100.0}
    qi = QuotaIntelligence(clock=lambda: fake_now["t"])
    assert qi.get_health("openai") == HEALTH_UNCONFIGURED

    qi.configure_provider("openai", configured=True, online=True)
    assert qi.get_health("openai") == HEALTH_HEALTHY

    qi.set_limit("openai", RateLimitPolicy(rpm=2, tpm=500, rpd=10, daily_usd_budget=0.05))
    c1 = qi.record_usage("openai", "gpt-4.1", input_tokens=100, output_tokens=100, latency_ms=250.0)
    assert c1 > 0.0
    assert qi.can_dispatch("openai", est_tokens=100)[0] is True

    # Exceed TPM
    allowed_tpm, why_tpm = qi.can_dispatch("openai", est_tokens=400)
    assert allowed_tpm is False and "TPM" in why_tpm

    # Second call hits RPM limit
    qi.record_usage("openai", "gpt-4.1", input_tokens=50, output_tokens=50, latency_ms=200.0)
    allowed_rpm, why_rpm = qi.can_dispatch("openai", est_tokens=10)
    assert allowed_rpm is False and "RPM" in why_rpm

    # Sliding window expires after 61s
    fake_now["t"] += 61.0
    assert qi.can_dispatch("openai", est_tokens=50)[0] is True

    # Health states: DEGRADED -> COOLDOWN -> OFFLINE
    qi.record_error("openai", "gpt-4.1", status_code=400, error="bad req")
    assert qi.get_health("openai") == HEALTH_DEGRADED
    qi.record_error("openai", "gpt-4.1", status_code=429, retry_after_sec=15.0)
    assert qi.get_health("openai") == HEALTH_COOLDOWN
    qi.clear_cooldown("openai")
    assert qi.get_health("openai") == HEALTH_HEALTHY
    qi.configure_provider("openai", configured=True, online=False)
    assert qi.get_health("openai") == HEALTH_OFFLINE

    snap = qi.snapshot()
    assert snap["totals"]["input_tokens"] == 150
    assert snap["totals"]["output_tokens"] == 150
    assert snap["totals"]["cost_usd"] > 0.0


def test_profiler_12_metrics_persistence_and_routing_impact(tmp_path: Path):
    assert len(PROFILER_METRICS) == 12
    db_file = tmp_path / "model_profiles.db"
    profiler = ModelPerformanceProfiler(db_path=db_file)

    # Record strong crypto/math scores for model B, weak + high hallucination for model A
    for _ in range(5):
        profiler.record_outcome(
            "openai",
            "gpt-4.1",
            category="cryptography",
            metrics={
                "classification_accuracy": 0.45,
                "crypto_reasoning": 0.25,
                "math_reasoning": 0.25,
                "source_comprehension": 0.50,
                "binary_interpretation": 0.40,
                "protocol_understanding": 0.50,
                "artifact_interpretation": 0.50,
            },
            latency_ms=4000.0,
            structured_ok=False,
            hallucinated=True,
            input_tokens=4000,
            output_tokens=2000,
            cost_usd=0.05,
        )
        profiler.record_outcome(
            "deepseek",
            "deepseek-reasoner",
            category="cryptography",
            metrics={
                "classification_accuracy": 0.96,
                "crypto_reasoning": 0.97,
                "math_reasoning": 0.98,
                "source_comprehension": 0.92,
                "binary_interpretation": 0.88,
                "protocol_understanding": 0.90,
                "artifact_interpretation": 0.91,
            },
            latency_ms=450.0,
            structured_ok=True,
            hallucinated=False,
            input_tokens=300,
            output_tokens=200,
            cost_usd=0.0006,
        )

    # Re-open from disk to prove SQLite persistence
    profiler_reloaded = ModelPerformanceProfiler(db_path=db_file)
    prof_ds = profiler_reloaded.get_profile("deepseek", "deepseek-reasoner")
    assert set(prof_ds.keys()) == set(PROFILER_METRICS)
    assert all(prof_ds[m]["measured"] is True for m in PROFILER_METRICS)
    assert (
        profiler_reloaded.score_model("deepseek", "deepseek-reasoner", "cryptography", OperatingProfile.DEEP)
        > profiler_reloaded.score_model("openai", "gpt-4.1", "cryptography", OperatingProfile.DEEP)
    )

    reg = ProviderRegistry(
        env={
            "OPENAI_API_KEY": "sk-dsunit0",
            "DEEPSEEK_API_KEY": "sk-dsunit0",
            "GROQ_API_KEY": "gsk_unit0",
        },
        load_env_files=False,
    )
    try:
        router = ModelRouter(reg, profiler=profiler_reloaded)
        d_crypto = router.route_challenge(
            category="cryptography",
            difficulty="Titan",
            artifact_complexity=0.9,
            profile=OperatingProfile.DEEP,
        )
        assert d_crypto.provider == "deepseek"
        assert d_crypto.model == "deepseek-reasoner"
        assert d_crypto.offline_fallback is False
    finally:
        reg.close()


def test_all_5_operating_profiles_and_single_target_selection(mock_server: _MockLLMServer):
    base = f"http://127.0.0.1:{mock_server.port}"
    reg = ProviderRegistry(
        env={
            "GROQ_API_KEY": "gsk_profilegroq12345678",
            "OPENAI_API_KEY": "sk-profileopenai123456789012",
            "ANTHROPIC_API_KEY": "sk-ant-profileanth12345678",
            "DEEPSEEK_API_KEY": "sk-profiledeepseek123456789",
        },
        base_url_overrides={
            "groq": f"{base}/groq/v1",
            "openai": f"{base}/openai/v1",
            "anthropic": f"{base}/anthropic/v1",
            "deepseek": f"{base}/deepseek/v1",
        },
        load_env_files=False,
    )
    try:
        router = ModelRouter(reg, profiler=ModelPerformanceProfiler(db_path=ROOT / "data" / ".tmp_test_unused.db"))
        # Clean temp db if created
        try:
            d_fast = router.route_challenge(category="miscellaneous", difficulty="Beginner", profile=OperatingProfile.FAST)
            d_bal = router.route_challenge(category="web_exploitation", difficulty="Intermediate", profile=OperatingProfile.BALANCED)
            d_deep = router.route_challenge(category="cryptography", difficulty="Titan", profile=OperatingProfile.DEEP)
            d_comp_tight = router.route_challenge(
                category="cryptography",
                difficulty="Hard",
                profile=OperatingProfile.COMPETITION,
                time_remaining_sec=45,
                token_budget=2000,
            )
            d_comp_ample = router.route_challenge(
                category="cryptography",
                difficulty="Hard",
                profile=OperatingProfile.COMPETITION,
                time_remaining_sec=3600,
                token_budget=100000,
            )
            d_learn = router.route_challenge(category="web_exploitation", difficulty="Easy", profile=OperatingProfile.LEARNING)

            assert d_fast.tier == "tier_1_fast"
            assert d_bal.profile == "BALANCED"
            assert d_deep.tier == "tier_3_deep_math_code"
            assert d_comp_tight.tier == "tier_1_fast"
            assert d_comp_ample.tier == "tier_3_deep_math_code"
            assert d_learn.profile == "LEARNING"

            # Verify execute_with_fallback calls ONLY ONE provider on success (no broadcast!)
            before = len(mock_server.requests)
            decision, resp = router.execute_with_fallback(
                [{"role": "user", "content": "single target check"}],
                category="cryptography",
                difficulty="Easy",
                profile=OperatingProfile.FAST,
            )
            after = [r for r in mock_server.requests[before:] if r["method"] == "POST"]
            assert resp["ok"] is True
            assert len(after) == 1
            assert decision.provider in resp["provider"]
        finally:
            tmp_db = ROOT / "data" / ".tmp_test_unused.db"
            if tmp_db.exists():
                tmp_db.unlink()
    finally:
        reg.close()


def test_strix_router_isolation_defaults_and_endpoints(tmp_path: Path, monkeypatch, mock_server: _MockLLMServer):
    import strix_router as router_mod

    # 1. Default log path is under STRIX_CTF_HOME/logs/strix_ctf_router.log (never /tmp/strix_router.log)
    assert router_mod.DEFAULT_PROD_LOG_FILE != "/tmp/strix_router.log"
    assert router_mod.DEFAULT_PROD_LOG_FILE.endswith(os.path.join("logs", "strix_ctf_router.log"))

    # 2. Zero ~/.zshrc or ~/.bashrc reads in load_key & validate_router_config_files
    real_open = builtins.open
    opened_paths: list[str] = []

    def _spy_open(file, *args, **kwargs):
        p = str(file)
        opened_paths.append(p)
        assert not p.endswith(".zshrc") and not p.endswith(".bashrc"), f"Forbidden rc read: {p}"
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", _spy_open)
    assert router_mod.validate_router_config_files(cli_cfg_path="/nonexistent", launcher_path="/nonexistent")["ok"] is True
    assert router_mod.load_key("NONEXISTENT_STRIX_CTF_KEY", cli_cfg_path="/nonexistent", launcher_path="/nonexistent") == ""
    assert not any(p.endswith(".zshrc") or p.endswith(".bashrc") for p in opened_paths)
    monkeypatch.undo()

    # 3. Real strix_router.py process with ZERO keys -> port override, 14 providers listed,
    #    POLLINATIONS_ENABLED defaults to "0", and POST /v1/chat/completions returns 503 offline notice
    r_port = _free_port()
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if not k.endswith(("_API_KEY", "_API_KEYS", "_TOKEN"))
        and k not in ("POLLINATIONS_ENABLED", "G4F_ENABLED", "OLLAMA_ENABLED", "CUSTOM_OPENAI_BASE_URL")
    }
    clean_env["STRIX_CTF_HOME"] = str(tmp_path)
    clean_env["STRIX_HOME"] = str(tmp_path)
    clean_env["STRIX_TEST_MODE"] = "1"
    clean_env["STRIX_CTF_ROUTER_PORT"] = str(r_port)

    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "strix_router.py")],
        env=clean_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        ready = False
        for _ in range(30):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{r_port}/health", timeout=1.0) as r:
                    health = json.loads(r.read().decode("utf-8"))
                ready = True
                break
            except Exception:
                time.sleep(0.2)
        assert ready, "strix_router.py did not start on STRIX_CTF_ROUTER_PORT"
        from strix_paths import APP_VERSION; assert health["version"] == APP_VERSION
        assert health["port"] == r_port
        assert len(health.get("queue") or []) == 0  # Pollinations & g4f MUST default to 0!
        assert health["ctf_providers_total"] == 14
        assert health["ctf_providers_configured"] == 0
        assert health["offline_mode"] is True

        # /providers returns all 14 STRIX CTF providers, zero secrets
        with urllib.request.urlopen(f"http://127.0.0.1:{r_port}/providers", timeout=2.0) as r:
            pdata = json.loads(r.read().decode("utf-8"))
        assert pdata["total_providers"] == 14
        assert set(p["provider"] for p in pdata["providers"]) == set(ALL_PROVIDER_NAMES)

        # /routing/preview returns offline ModelDecision
        req_prev = urllib.request.Request(
            f"http://127.0.0.1:{r_port}/routing/preview",
            data=json.dumps({"category": "cryptography", "difficulty": "Titan", "profile": "DEEP"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_prev, timeout=2.0) as r:
            prev = json.loads(r.read().decode("utf-8"))
        assert prev["offline_fallback"] is True and prev["profile"] == "DEEP"

        # /v1/chat/completions immediately returns 503 offline notice (does not hang!)
        req_chat = urllib.request.Request(
            f"http://127.0.0.1:{r_port}/v1/chat/completions",
            data=json.dumps({"model": "strix-auto", "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req_chat, timeout=5.0)
        assert exc_info.value.code == 503
        err_body = json.loads(exc_info.value.read().decode("utf-8"))
        assert err_body["offline_fallback"] is True
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    # 4. Also verify live Anthropic request routed through strix_router.py HTTP server
    r_port2 = _free_port()
    env2 = dict(clean_env)
    env2["STRIX_CTF_ROUTER_PORT"] = str(r_port2)
    env2["ANTHROPIC_API_KEY"] = "sk-ant-mocklive12345678"
    env2["STRIX_CTF_PROVIDER_URLS"] = json.dumps({"anthropic": f"http://127.0.0.1:{mock_server.port}/anthropic/v1"})
    proc2 = subprocess.Popen(
        [sys.executable, str(ROOT / "strix_router.py")],
        env=env2,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        for _ in range(30):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{r_port2}/health", timeout=1.0):
                    break
            except Exception:
                time.sleep(0.2)
        req_anth = urllib.request.Request(
            f"http://127.0.0.1:{r_port2}/v1/chat/completions",
            data=json.dumps({
                "model": "anthropic/claude-sonnet-4-20250514",
                "messages": [
                    {"role": "system", "content": "Be concise."},
                    {"role": "user", "content": "Hello"},
                ],
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_anth, timeout=5.0) as r:
            body2 = json.loads(r.read().decode("utf-8"))
        assert body2["choices"][0]["message"]["content"].startswith("ANTHROPIC_OK:")
        assert body2["provider"] == "anthropic"
    finally:
        proc2.terminate()
        try:
            proc2.wait(timeout=5)
        except Exception:
            proc2.kill()


def test_sse_streaming_reassembly_usage_fallback_and_errors(mock_server: _MockLLMServer):
    from intelligence.llm_providers import ProviderError

    base = f"http://127.0.0.1:{mock_server.port}"
    reg = ProviderRegistry(
        env={
            "NVIDIA_API_KEY": "nvapi-unit0",
            "ANTHROPIC_API_KEY": "sk-ant-unit0",
        },
        base_url_overrides={
            "nvidia_nim": f"{base}/nvidia_nim/v1",
            "anthropic": f"{base}/anthropic/v1",
        },
        load_env_files=False,
    )
    try:
        nv = reg.get_adapter("nvidia_nim")
        assert nv is not None
        msgs = [{"role": "user", "content": "Explain modular inverse concisely."}]

        # 1. Direct stream_chat_completion with explicit usage chunk
        s1 = nv.stream_chat_completion(msgs, model="nvidia/nemotron-3-nano-omni-30b-a3b-reasoning", max_tokens=64)
        assert s1["streamed"] is True
        assert s1["stream_chunks"] == 3
        assert s1["choices"][0]["message"]["content"] == "HELLO_STREAM"
        assert s1["choices"][0]["message"]["reasoning_content"] == "step 1; step 2"
        assert s1["usage"] == {"prompt_tokens": 21, "completion_tokens": 9, "total_tokens": 30}
        assert len(reg.pool._idle) == 0  # streaming socket must never be returned to pool

        nv_reqs = [r for r in mock_server.requests if r["path"] == "/nvidia_nim/v1/chat/completions"]
        assert nv_reqs[-1]["body"]["stream"] is True
        assert nv_reqs[-1]["headers"]["accept"] == "text/event-stream"

        # 2. LLMClient.chat(stream=True) propagates streamed & stream_chunks and handles omitted usage fallback
        client = LLMClient(reg, max_retries=0)
        r_stream = client.chat(
            msgs,
            targets=[("nvidia_nim", "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning")],
            max_tokens=64,
            use_cache=False,
            stream=True,
            extra={"omit_usage": True},
        )
        assert r_stream["ok"] is True
        assert r_stream["streamed"] is True
        assert r_stream["stream_chunks"] == 3
        assert r_stream["content"] == "HELLO_STREAM"
        # Fallback conservative char // 4 token estimate
        expected_pt = max(1, len(msgs[0]["content"]) // 4)
        expected_ct = max(1, (len("HELLO_STREAM") + len("step 1; step 2")) // 4)
        assert r_stream["usage"] == {
            "prompt_tokens": expected_pt,
            "completion_tokens": expected_ct,
            "total_tokens": expected_pt + expected_ct,
        }

        # 3. Non-2xx streaming error raises redacted ProviderError with Retry-After
        secret_tok = "gsk_SUPERSECRETSTREAM99999"
        mock_server.fail_modes["/nvidia_nim/v1/chat/completions"] = [
            (429, {"error": f"rate limited {secret_tok}"}, {"Retry-After": "2"}),
        ]
        with pytest.raises(ProviderError) as exc_info:
            nv.chat_completion(msgs, model="nvidia/nemotron-3-nano-omni-30b-a3b-reasoning", stream=True)
        err = exc_info.value
        assert err.status_code == 429
        assert err.retryable is True
        assert err.retry_after_sec == 2.0
        assert secret_tok not in str(err)
        assert "[REDACTED_API_KEY]" in str(err)

        # 4. Anthropic SSE streaming reassembly
        anth = reg.get_adapter("anthropic")
        assert anth is not None
        sa = anth.chat_completion(msgs, model="claude-sonnet-4-20250514", stream=True)
        assert sa["streamed"] is True
        assert sa["stream_chunks"] == 5
        assert sa["choices"][0]["message"]["content"] == "ANTH_STREAM"
        assert sa["usage"] == {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
    finally:
        reg.close()


def test_extract_content_trailing_json_from_reasoning_never_leaks_cot():
    # 1. Non-empty content returned verbatim even when reasoning_content exists
    r_direct = {
        "choices": [
            {"message": {"role": "assistant", "content": '{"x": 15}', "reasoning_content": "Secret CoT {not json}"}}
        ]
    }
    assert LLMClient._extract_content(r_direct) == '{"x": 15}'

    # 2. Empty/whitespace content + fenced ```json ... ``` block in reasoning_content
    r_fenced = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": "   \n",
                    "reasoning_content": 'Step 1: check.\n```json\n{"phi": 3120, "d": 2753}\n```\nDone.',
                }
            }
        ]
    }
    assert LLMClient._extract_content(r_fenced) == '{"phi": 3120, "d": 2753}'

    # 3. Empty content + trailing nested JSON object ignores earlier braces/JSON
    r_trailing = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "reasoning_content": 'Try set {1, 2} and draft {"old": 1}. Final: {"x": 15, "meta": {"ok": true}}',
                }
            }
        ]
    }
    assert LLMClient._extract_content(r_trailing) == '{"x": 15, "meta": {"ok": true}}'

    # 4. Raw CoT prose with no valid JSON returns "" (never leaks CoT)
    r_prose = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "reasoning_content": "Let me think carefully about 7*x = 1 mod 26 without emitting JSON yet",
                }
            }
        ]
    }
    assert LLMClient._extract_content(r_prose) == ""

    # 5. Trailing prose after JSON object is NOT treated as trailing JSON
    r_after = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "reasoning_content": 'Draft {"x": 15} maybe wrong',
                }
            }
        ]
    }
    assert LLMClient._extract_content(r_after) == ""

    # 6. Whitespace-only content with no reasoning_content returns ""
    assert LLMClient._extract_content({"choices": [{"message": {"content": "   "}}]}) == ""
