#!/usr/bin/env python3
"""
Tests for STRIX CTF 8-State Provider Reliability Audit, Per-Model Cooldown Isolation,
15-Dimension Empirical Model Profiler, Token-Aware Routing Calibration & Eval CLI.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from intelligence.contracts import OperatingProfile
from intelligence.llm_providers import (
    ALL_PROVIDER_NAMES,
    LLMClient,
    ProviderAdapter,
    ProviderError,
    ProviderRegistry,
    ProviderSpec,
)
from intelligence.model_profiler import (
    EXTENDED_15_MODEL_DIMENSIONS,
    PROFILER_METRICS,
    ModelPerformanceProfiler,
)
from intelligence.model_router import ModelRouter
from intelligence.provider_reliability import (
    PROVIDER_STATES,
    VERIFICATION_MODES,
    audit_all_providers,
    classify_provider_error,
    detect_key_prefix_mismatch,
)
from intelligence.quota_intelligence import HEALTH_COOLDOWN, HEALTH_HEALTHY, QuotaIntelligence


def test_constants_and_key_prefix_mismatch_redaction() -> None:
    assert PROVIDER_STATES == (
        "CONFIGURED",
        "AUTHENTICATED",
        "AVAILABLE",
        "RATE_LIMITED",
        "QUOTA_EXHAUSTED",
        "INVALID_CREDENTIALS",
        "MODEL_UNAVAILABLE",
        "NOT_CONFIGURED",
    )
    assert VERIFICATION_MODES == ("live_api_verified", "mock_only", "not_configured")

    fake_groq_key = "gsk_unit0"
    note = detect_key_prefix_mismatch("openai", fake_groq_key)
    assert note is not None
    assert "groq" in note and "gsk_*" in note and "openai" in note
    assert fake_groq_key not in note
    assert "unit0" not in note.lower()
    assert detect_key_prefix_mismatch("groq", fake_groq_key) is None

    # Check every documented prefix family
    for tok, owner in (
        ("AIzaUnit0", "gemini"),
        ("sk-or-v1-unit0", "openrouter"),
        ("sk-ant-unit0", "anthropic"),
        ("nvapi-unit0", "nvidia_nim"),
        ("hf_unit0", "huggingface"),
        ("fw_unit0", "fireworks"),
        ("csk-unit0", "cerebras"),
    ):
        assert detect_key_prefix_mismatch(owner, tok) is None
        bad = detect_key_prefix_mismatch("openai", tok)
        assert bad is not None and owner in bad and tok not in bad and "unit0" not in bad.lower()


def test_classify_provider_error_all_classes() -> None:
    c_401 = classify_provider_error(401, "Incorrect API key: gsk_SENSITIVE999999", provider="openai")
    assert c_401["state"] == "INVALID_CREDENTIALS"
    assert c_401["scope"] == "provider"
    assert c_401["cooldown_sec"] == "1800"
    assert "SENSITIVE999999" not in c_401["reason"]

    c_403 = classify_provider_error(403, "Forbidden", provider="anthropic")
    assert c_403["state"] == "INVALID_CREDENTIALS"
    assert c_403["scope"] == "provider"
    assert c_403["cooldown_sec"] == "1800"

    # OpenRouter HTTP 402 credit cap vs max_tokens explanation
    c_402 = classify_provider_error(
        402,
        "This request requires more credits, or fewer max_tokens.",
        provider="openrouter",
        model="openai/gpt-4o-mini",
    )
    assert c_402["state"] == "QUOTA_EXHAUSTED"
    assert c_402["scope"] == "provider"
    assert c_402["quota_kind"] == "credit_cap"
    assert "OpenRouter" in c_402["reason"] and "max_tokens" in c_402["reason"]

    # Daily free-tier quota 429 -> QUOTA_EXHAUSTED (per_day)
    c_day = classify_provider_error(
        429,
        "You exceeded your current quota, free_tier_requests per_day limit reached.",
        provider="gemini",
        model="gemini-2.5-flash",
    )
    assert c_day["state"] == "QUOTA_EXHAUSTED"
    assert c_day["quota_kind"] == "per_day"

    # Transient RPM/TPM 429 -> RATE_LIMITED
    c_429 = classify_provider_error(429, "Rate limit reached for requests per minute (RPM).", provider="groq")
    assert c_429["state"] == "RATE_LIMITED"
    assert c_429["scope"] == "provider"

    # Model-scoped failures -> MODEL_UNAVAILABLE (never poison sibling models)
    for code, txt in (
        (404, "model_not_found: old-model does not exist"),
        (400, "This model is no longer available"),
        (403, "This model requires terms acceptance before use"),
        (400, "Requested response modalities are not supported"),
    ):
        cm = classify_provider_error(code, txt, provider="groq", model="dead-model")
        assert cm["state"] == "MODEL_UNAVAILABLE", (code, txt, cm)
        assert cm["scope"] == "model"


def test_audit_all_providers_covers_all_8_states_and_never_fakes_live() -> None:
    env = {
        "OPENAI_API_KEY": "gsk_unit0",  # prefix mismatch -> INVALID_CREDENTIALS
        "GROQ_API_KEY": "gsk_unit0",  # AVAILABLE (sibling 1 ok, sibling 2 404)
        "OPENROUTER_API_KEY": "sk-or-v1-unit0",  # QUOTA_EXHAUSTED (402)
        "GEMINI_API_KEY": "AIzaUnit0",  # RATE_LIMITED (429)
        "DEEPSEEK_API_KEY": "sk-dsunit0",  # AUTHENTICATED (discovery ok, no models to probe)
        "MISTRAL_API_KEY": "misunit0",  # MODEL_UNAVAILABLE (all models 404)
        "ANTHROPIC_API_KEY": "sk-ant-unit0",  # CONFIGURED (checked with live_probe=False below)
    }
    reg = ProviderRegistry(
        env=env,
        models_overrides={
            "groq": ["qwen/qwen3.8-27b", "retired-model-404"],
            "deepseek": [],
            "mistral": ["gone-model-v0"],
        },
        load_env_files=False,
    )
    try:
        # 1. live_probe=False must NEVER claim live_api_verified
        offline_audit = audit_all_providers(registry=reg, live_probe=False)
        assert offline_audit["total_providers"] == 14
        assert offline_audit["verification_mode"] == "mock_only"
        assert offline_audit["providers"]["anthropic"]["state"] == "CONFIGURED"
        assert offline_audit["providers"]["anthropic"]["verification_mode"] == "mock_only"
        assert offline_audit["providers"]["openai"]["state"] == "INVALID_CREDENTIALS"
        assert "gsk_unit0" not in json.dumps(offline_audit)
        assert "OPENAI_API_KEY" in offline_audit["providers"]["openai"]["remediation"]
        assert "sk-*" in offline_audit["providers"]["openai"]["remediation"]
        assert "config/api_keys.env" in offline_audit["providers"]["openai"]["remediation"]
        assert offline_audit["providers"]["nvidia_nim"]["state"] == "NOT_CONFIGURED"
        assert offline_audit["providers"]["nvidia_nim"]["verification_mode"] == "not_configured"
        assert "NVIDIA_API_KEY" in offline_audit["providers"]["nvidia_nim"]["remediation"]
        assert "OLLAMA_ENABLED=1" in offline_audit["providers"]["ollama"]["remediation"]
        assert "CUSTOM_OPENAI_BASE_URL" in offline_audit["providers"]["custom_openai"]["remediation"]
        assert all(isinstance(p.get("remediation"), str) for p in offline_audit["providers"].values())

        # 2. Stub remote HTTP responses on live_probe=True to exercise all 8 states
        def _stub_discover_ok(models: list[str]):
            return lambda timeout=8.0: [{"id": m, "provider": "x"} for m in models]

        groq_a = reg.get_adapter("groq")
        groq_a.discover_models = _stub_discover_ok(["qwen/qwen3.8-27b", "retired-model-404"])  # type: ignore[method-assign]

        def _groq_chat(msgs, model=None, **kw):
            if model == "retired-model-404":
                raise ProviderError("model_not_found", provider="groq", status_code=404)
            return {"choices": [{"message": {"content": "OK"}}], "usage": {"prompt_tokens": 5, "completion_tokens": 1}}

        groq_a.chat_completion = _groq_chat  # type: ignore[method-assign]

        or_a = reg.get_adapter("openrouter")
        or_a.discover_models = _stub_discover_ok(["openai/gpt-4o-mini"])  # type: ignore[method-assign]

        def _or_chat(msgs, model=None, **kw):
            raise ProviderError("This request requires more credits, or fewer max_tokens.", provider="openrouter", status_code=402)

        or_a.chat_completion = _or_chat  # type: ignore[method-assign]

        gem_a = reg.get_adapter("gemini")
        gem_a.discover_models = _stub_discover_ok(["gemini-2.5-flash"])  # type: ignore[method-assign]

        def _gem_chat(msgs, model=None, **kw):
            raise ProviderError("Rate limit exceeded (RPM).", provider="gemini", status_code=429)

        gem_a.chat_completion = _gem_chat  # type: ignore[method-assign]

        ds_a = reg.get_adapter("deepseek")
        ds_a.discover_models = _stub_discover_ok([])  # type: ignore[method-assign]

        mis_a = reg.get_adapter("mistral")
        mis_a.discover_models = _stub_discover_ok(["gone-model-v0"])  # type: ignore[method-assign]

        def _mis_chat(msgs, model=None, **kw):
            raise ProviderError("does not exist", provider="mistral", status_code=404)

        mis_a.chat_completion = _mis_chat  # type: ignore[method-assign]

        # Make anthropic network-unreachable (status_code=0) so it stays CONFIGURED
        anth_a = reg.get_adapter("anthropic")

        def _anth_disc(timeout=8.0):
            raise ProviderError("connection refused", provider="anthropic", status_code=0)

        anth_a.discover_models = _anth_disc  # type: ignore[method-assign]

        quota = QuotaIntelligence()
        quota.sync_registry(reg)
        live_audit = audit_all_providers(registry=reg, quota=quota, live_probe=True, timeout=2.0)

        assert live_audit["total_providers"] == 14
        assert set(live_audit["providers"].keys()) == set(ALL_PROVIDER_NAMES)
        assert live_audit["providers"]["groq"]["state"] == "AVAILABLE"
        assert live_audit["providers"]["groq"]["available_models"] == ["qwen/qwen3.8-27b"]
        assert live_audit["providers"]["groq"]["unavailable_models"] == ["retired-model-404"]
        assert live_audit["providers"]["openrouter"]["state"] == "QUOTA_EXHAUSTED"
        assert live_audit["providers"]["gemini"]["state"] == "RATE_LIMITED"
        assert live_audit["providers"]["deepseek"]["state"] == "AUTHENTICATED"
        assert live_audit["providers"]["mistral"]["state"] == "MODEL_UNAVAILABLE"
        assert live_audit["providers"]["openai"]["state"] == "INVALID_CREDENTIALS"
        assert live_audit["providers"]["anthropic"]["state"] == "CONFIGURED"
        assert live_audit["providers"]["nvidia_nim"]["state"] == "NOT_CONFIGURED"

        # Confirm every single one of the 8 states was observed with count >= 1
        for st in PROVIDER_STATES:
            assert live_audit["state_counts"][st] >= 1, f"Missing state {st}: {live_audit['state_counts']}"

        # Verify remediation field present on every provider entry and accurately tailored
        for pname, pentry in live_audit["providers"].items():
            assert isinstance(pentry.get("remediation"), str), f"Missing remediation for {pname}"
            if pentry["state"] == "AVAILABLE":
                assert pentry["remediation"] == ""
            else:
                assert pentry["remediation"].strip() != "", f"Empty remediation for {pname} ({pentry['state']})"
        assert "OPENAI_API_KEY" in live_audit["providers"]["openai"]["remediation"]
        assert "gsk_unit0" not in json.dumps(live_audit)

        # Dead sibling cooled down, healthy sibling remains dispatchable
        assert quota.can_dispatch("groq", "retired-model-404")[0] is False
        assert quota.can_dispatch("groq", "qwen/qwen3.8-27b")[0] is True
        assert quota.get_health("groq") == HEALTH_HEALTHY
    finally:
        reg.close()


def test_per_model_404_isolation_and_remote_401_402_cooldowns() -> None:
    quota = QuotaIntelligence()
    reg = ProviderRegistry(env={}, load_env_files=False)
    try:
        groq_spec = ProviderSpec(
            name="groq",
            display_name="Groq",
            default_base_url="https://api.groq.com/openai/v1",
            api_key_env="GROQ_API_KEY",
            protocol="openai",
            default_models=("dead-model-v1", "healthy-sibling-v2"),
        )
        adapter = ProviderAdapter(
            spec=groq_spec,
            base_url="https://api.groq.com/openai/v1",
            api_key="gsk_unit0",
            models=["dead-model-v1", "healthy-sibling-v2"],
        )

        def _fake_chat(msgs, model=None, **kw):
            if model == "dead-model-v1":
                raise ProviderError("model_not_found: dead-model-v1 does not exist", provider="groq", status_code=404)
            return {
                "model": model,
                "choices": [{"message": {"role": "assistant", "content": "SIBLING_OK"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            }

        adapter.chat_completion = _fake_chat  # type: ignore[method-assign]
        reg._adapters["groq"] = adapter  # type: ignore[attr-defined]
        quota.sync_registry(reg)
        client = LLMClient(reg, quota=quota, max_retries=1)

        res = client.chat(
            [{"role": "user", "content": "hi"}],
            targets=[("groq", "dead-model-v1"), ("groq", "healthy-sibling-v2")],
            use_cache=False,
        )
        assert res["ok"] is True
        assert res["model"] == "healthy-sibling-v2"
        assert res["content"] == "SIBLING_OK"

        # Verify ONLY dead-model-v1 is cooled down; provider stays HEALTHY & sibling dispatchable!
        assert quota.get_health("groq") == HEALTH_HEALTHY
        assert quota.can_dispatch("groq", "dead-model-v1")[0] is False
        assert quota.can_dispatch("groq", "healthy-sibling-v2")[0] is True
        assert quota.get_model_cooldown("groq", "dead-model-v1") is not None
        assert quota.get_model_cooldown("groq", "healthy-sibling-v2") is None

        # Remote 402 cools down entire OpenRouter provider for 1800s
        or_adapter = ProviderAdapter(
            spec=ProviderSpec(
                name="openrouter",
                display_name="OpenRouter",
                default_base_url="https://openrouter.ai/api/v1",
                api_key_env="OPENROUTER_API_KEY",
                protocol="openai",
                default_models=("openai/gpt-4o-mini",),
            ),
            base_url="https://openrouter.ai/api/v1",
            api_key="sk-or-v1-testcreditcap123456",
            models=["openai/gpt-4o-mini"],
        )

        def _boom_402(msgs, model=None, **kw):
            raise ProviderError("This request requires more credits, or fewer max_tokens.", provider="openrouter", status_code=402)

        or_adapter.chat_completion = _boom_402  # type: ignore[method-assign]
        reg._adapters["openrouter"] = or_adapter  # type: ignore[attr-defined]
        quota.sync_registry(reg)
        r402 = client.chat([{"role": "user", "content": "hi"}], targets=[("openrouter", "openai/gpt-4o-mini")], use_cache=False)
        assert r402["ok"] is False
        assert quota.get_health("openrouter") == HEALTH_COOLDOWN
        snap_or = quota.provider_snapshot("openrouter")
        assert snap_or["last_state"] == "QUOTA_EXHAUSTED"
        assert snap_or["cooldown_remaining_sec"] > 1700
    finally:
        reg.close()


def test_15d_profiler_persistence_and_5_profile_routing_calibration(tmp_path: Path) -> None:
    assert len(PROFILER_METRICS) == 12
    assert len(EXTENDED_15_MODEL_DIMENSIONS) == 15

    db_path = tmp_path / "model_profiles_15d.db"
    profiler = ModelPerformanceProfiler(db_path=db_path)

    # Record live_api_verified 15D scores: fast low-token model matches accuracy at 200 tokens,
    # thinking 120b model uses 1100 tokens. Also ensure mock_only stays segregated!
    for dim in EXTENDED_15_MODEL_DIMENSIONS:
        profiler.record_dimension_result(
            "groq",
            "qwen/qwen3.8-27b",
            dim,
            passed=True,
            hallucinated=False,
            structured_ok=True,
            latency_ms=220.0,
            total_tokens=200,
            verification_mode="live_api_verified",
        )
        profiler.record_dimension_result(
            "groq",
            "openai/gpt-oss-120b",
            dim,
            passed=True,
            hallucinated=False,
            structured_ok=True,
            latency_ms=1400.0,
            total_tokens=1100,
            verification_mode="live_api_verified",
        )
    # Add a mock_only failure on qwen; live_api_verified query must NOT be polluted by it!
    profiler.record_dimension_result(
        "groq",
        "qwen/qwen3.8-27b",
        "mathematical_reasoning",
        passed=False,
        hallucinated=True,
        structured_ok=False,
        latency_ms=9999.0,
        total_tokens=9999,
        verification_mode="mock_only",
    )

    reloaded = ModelPerformanceProfiler(db_path=db_path)
    p_fast = reloaded.get_15d_profile("groq", "qwen/qwen3.8-27b")
    assert p_fast["verification_mode"] == "live_api_verified"
    assert p_fast["summary"]["measured_dimensions_count"] == 15
    assert p_fast["summary"]["overall_pass_rate"] == 1.0
    assert p_fast["summary"]["hallucination_rate"] == 0.0
    assert p_fast["summary"]["mean_total_tokens"] == 200.0

    p_mock = reloaded.get_15d_profile("groq", "qwen/qwen3.8-27b", verification_mode="mock_only")
    assert p_mock["verification_mode"] == "mock_only"
    assert p_mock["summary"]["overall_pass_rate"] == 0.0

    reg = ProviderRegistry(
        env={"GROQ_API_KEY": "gsk_routercaltest123456"},
        models_overrides={"groq": ["openai/gpt-oss-120b", "qwen/qwen3.8-27b"]},
        load_env_files=False,
    )
    try:
        router = ModelRouter(reg, profiler=reloaded)

        d_fast = router.route_challenge(category="miscellaneous", difficulty="Beginner", profile=OperatingProfile.FAST)
        d_bal = router.route_challenge(category="web_exploitation", difficulty="Intermediate", profile=OperatingProfile.BALANCED)
        d_comp = router.route_challenge(
            category="web_exploitation",
            difficulty="Intermediate",
            profile=OperatingProfile.COMPETITION,
            time_remaining_sec=1200,
            token_budget=50000,
        )
        d_learn = router.route_challenge(category="reverse_engineering", difficulty="Easy", profile=OperatingProfile.LEARNING)
        d_deep = router.route_challenge(
            category="cryptography",
            difficulty="Titan",
            artifact_complexity=0.95,
            reasoning_depth=0.95,
            profile=OperatingProfile.DEEP,
        )

        # Fast low-token model wins in FAST, BALANCED, and non-deep COMPETITION
        assert d_fast.model == "qwen/qwen3.8-27b"
        assert d_bal.model == "qwen/qwen3.8-27b"
        assert d_comp.model == "qwen/qwen3.8-27b"
        assert d_learn.profile == "LEARNING"
        # Deep thinking model is reserved for DEEP mode without token penalty
        assert d_deep.model == "openai/gpt-oss-120b"
        assert "tok_penalty=" not in d_deep.reason

        # Before-vs-after comparison covers all 5 OperatingProfiles
        cmp_rep = reloaded.compare_routing_before_after(router)
        assert set(cmp_rep["profiles_compared"]) == {p.value for p in OperatingProfile}
        assert cmp_rep["total_scenarios"] >= 5
    finally:
        reg.close()


def test_run_model_intelligence_eval_mock_cli(tmp_path: Path) -> None:
    out_file = tmp_path / "model_intelligence_eval.json"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "benchmarks" / "run_model_intelligence_eval.py"), "--mock", "--out", str(out_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    raw_text = out_file.read_text(encoding="utf-8")
    data = json.loads(raw_text)

    assert data["verification_mode"] == "mock_only"
    assert data["fixtures_count"] == 15
    assert tuple(data["dimensions"]) == EXTENDED_15_MODEL_DIMENSIONS
    assert data["provider_audit"]["total_providers"] == 14
    assert len(data["models_evaluated"]) == 2
    assert all(m["verification_mode"] == "mock_only" for m in data["models_evaluated"])
    assert set(data["routing_before_after"]["profiles_compared"]) == {p.value for p in OperatingProfile}
    assert data["streaming_verification"] == []
    # Ensure zero leaked keys and zero hardcoded user-home literals
    assert "gsk_mockevalplaceholder" not in raw_text
    assert "/home/" + "kali" not in raw_text


def test_groq_billing_footer_402_clamp_retry_and_gemini_models_prefix() -> None:
    # 1. Groq transient 429 mentioning console.groq.com/settings/billing must NOT become QUOTA_EXHAUSTED
    groq_429 = classify_provider_error(
        429,
        "Rate limit reached for model `qwen/qwen3.8-27b` in org. Please try again in 1.2s. "
        "Upgrade to Dev Tier today at https://console.groq.com/settings/billing",
        provider="groq",
        model="qwen/qwen3.8-27b",
    )
    assert groq_429["state"] == "RATE_LIMITED"
    assert groq_429["scope"] == "model"
    assert groq_429["cooldown_sec"] == "15"

    groq_tpd = classify_provider_error(
        429,
        "Rate limit reached for model `qwen/qwen3.8-27b`: tokens per day (TPD) exceeded.",
        provider="groq",
        model="qwen/qwen3.8-27b",
    )
    assert groq_tpd["state"] == "QUOTA_EXHAUSTED"
    assert groq_tpd["scope"] == "model"
    assert groq_tpd["quota_kind"] == "per_day"

    gem_pm = classify_provider_error(
        429,
        "You exceeded your current quota, generate_requests_per_model_per_day limit reached.",
        provider="gemini",
        model="gemini-2.5-flash",
    )
    assert gem_pm["state"] == "QUOTA_EXHAUSTED"
    assert gem_pm["scope"] == "model"
    assert gem_pm["quota_kind"] == "per_day"

    # 2. OpenRouter HTTP 402 "can only afford 523" auto-clamps max_tokens and retries once cleanly
    seen_max_tokens: list[int] = []
    reg = ProviderRegistry(
        env={"OPENROUTER_API_KEY": "sk-or-v1-unit0"},
        models_overrides={"openrouter": ["prime-intellect/intellect-4"]},
        load_env_files=False,
    )
    try:
        or_a = reg.get_adapter("openrouter")

        def _or_clamp_chat(msgs, model=None, max_tokens=1024, **kw):
            seen_max_tokens.append(int(max_tokens))
            if int(max_tokens) > 507:
                raise ProviderError(
                    "This request requires more credits, or fewer max_tokens. "
                    "You requested up to 950 tokens, but can only afford 523.",
                    provider="openrouter",
                    status_code=402,
                )
            return {
                "model": model,
                "choices": [{"message": {"content": '{"ok": true}'}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 5},
            }

        or_a.chat_completion = _or_clamp_chat  # type: ignore[method-assign]
        quota = QuotaIntelligence()
        quota.sync_registry(reg)
        client = LLMClient(reg, quota=quota, max_retries=0)
        res = client.chat(
            [{"role": "user", "content": "hi"}],
            targets=[("openrouter", "prime-intellect/intellect-4")],
            max_tokens=950,
            use_cache=False,
        )
        assert res["ok"] is True
        assert seen_max_tokens == [950, 507]
        assert any(a.get("status") == "clamp_max_tokens_retry" for a in res["attempts"])
        assert quota.can_dispatch("openrouter", "prime-intellect/intellect-4")[0] is True
    finally:
        reg.close()

    # 3. Gemini "models/" prefix normalization ensures default_models probe first
    reg2 = ProviderRegistry(
        env={"GEMINI_API_KEY": "AIzaUnit0"},
        load_env_files=False,
    )
    try:
        gem_a = reg2.get_adapter("gemini")
        probed: list[str] = []
        gem_a.discover_models = lambda timeout=8.0: [  # type: ignore[method-assign]
            {"id": "models/gemma-4-26b-a4b-it", "provider": "gemini"},
            {"id": "models/gemini-2.5-flash", "provider": "gemini"},
            {"id": "models/gemini-2.5-flash-lite", "provider": "gemini"},
        ]

        def _gem_chat(msgs, model=None, **kw):
            probed.append(str(model))
            return {"choices": [{"message": {"content": "OK"}}], "usage": {"prompt_tokens": 4, "completion_tokens": 1}}

        gem_a.chat_completion = _gem_chat  # type: ignore[method-assign]
        audit = audit_all_providers(registry=reg2, live_probe=True, timeout=2.0, max_models_to_probe=2)
        assert audit["providers"]["gemini"]["state"] == "AVAILABLE"
        assert probed == ["gemini-2.5-flash", "gemini-2.5-flash-lite"]
    finally:
        reg2.close()


def test_http_410_model_unavailable_isolation() -> None:
    c_410 = classify_provider_error(410, "Gone: model retired", provider="nvidia_nim", model="old-model-410")
    assert c_410["state"] == "MODEL_UNAVAILABLE"
    assert c_410["scope"] == "model"
    assert c_410["cooldown_sec"] == "1800"

    quota = QuotaIntelligence()
    reg = ProviderRegistry(
        env={"NVIDIA_API_KEY": "nvapi-unit0"},
        models_overrides={"nvidia_nim": ["old-model-410", "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning"]},
        load_env_files=False,
    )
    try:
        nv_a = reg.get_adapter("nvidia_nim")
        assert nv_a is not None

        def _fake_chat(msgs, model=None, **kw):
            if model == "old-model-410":
                raise ProviderError("HTTP 410 Gone", provider="nvidia_nim", status_code=410)
            return {
                "model": model,
                "choices": [{"message": {"role": "assistant", "content": "OK_410_FAILOVER"}}],
                "usage": {"prompt_tokens": 6, "completion_tokens": 3, "total_tokens": 9},
            }

        nv_a.chat_completion = _fake_chat  # type: ignore[method-assign]
        quota.sync_registry(reg)
        client = LLMClient(reg, quota=quota, max_retries=0)
        res = client.chat(
            [{"role": "user", "content": "ping"}],
            targets=[("nvidia_nim", "old-model-410"), ("nvidia_nim", "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning")],
            use_cache=False,
        )
        assert res["ok"] is True
        assert res["model"] == "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning"
        assert quota.get_health("nvidia_nim") == HEALTH_HEALTHY
        assert quota.can_dispatch("nvidia_nim", "old-model-410")[0] is False
        assert quota.can_dispatch("nvidia_nim", "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning")[0] is True
    finally:
        reg.close()


def test_nvidia_defaults_tiers_thinking_markers_quota_and_non_chat_filtering(monkeypatch) -> None:
    from benchmarks import run_model_intelligence_eval as eval_mod
    from intelligence.llm_providers import PROVIDER_SPECS, classify_reasoning_tier
    from intelligence.model_router import _has_high_token_thinking_marker, is_thinking_model_name
    from intelligence.quota_intelligence import DEFAULT_PROVIDER_POLICIES, get_nvidia_max_concurrency

    assert PROVIDER_SPECS["nvidia_nim"].default_models == (
        "thinkingmachines/inkling-2-mini",
        "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
        "nvidia/nemotron-3.5-super-vl-120b-a12b",
    )

    assert classify_reasoning_tier("nvidia/nemotron-3-nano-omni-30b-a3b-reasoning") == "tier_3_deep_math_code"
    assert classify_reasoning_tier("nvidia/nemotron-3.5-super-vl-120b-a12b") == "tier_3_deep_math_code"
    assert classify_reasoning_tier("qwen/qwen4-35b") == "tier_3_deep_math_code"
    assert classify_reasoning_tier("thinkingmachines/inkling-2-mini") == "tier_2_balanced"
    assert classify_reasoning_tier("poolside/laguna-xs-2.1") == "tier_2_balanced"
    assert classify_reasoning_tier("nvidia/nemotron-3.5-lightning-30b-a3b") == "tier_2_balanced"
    assert classify_reasoning_tier("thinkingmachines/inkling-2-small") == "tier_1_fast"
    assert classify_reasoning_tier("bolt-e4b") == "tier_1_fast"

    for m in (
        "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
        "nvidia/nemotron-3.5-super-vl-120b-a12b",
        "nvidia/nemotron-3.5-lightning-30b-a3b",
        "thinkingmachines/inkling-2-mini",
        "qwen/qwen4-35b",
        "moonshotai/kimi-k3",
    ):
        assert is_thinking_model_name(m) is True, m
    assert _has_high_token_thinking_marker("nvidia/nemotron-3-nano-omni-30b-a3b-reasoning") is False
    assert _has_high_token_thinking_marker("nvidia/nemotron-3.5-super-vl-120b-a12b") is True

    assert eval_mod.THINKING_MAX_TOKENS == 700

    monkeypatch.delenv("STRIX_CTF_NVIDIA_MAX_CONCURRENCY", raising=False)
    assert get_nvidia_max_concurrency() == 4
    assert DEFAULT_PROVIDER_POLICIES["nvidia_nim"].max_concurrent == 4
    monkeypatch.setenv("STRIX_CTF_NVIDIA_MAX_CONCURRENCY", "7")
    qi = QuotaIntelligence()
    assert get_nvidia_max_concurrency() == 7
    assert qi.provider_snapshot("nvidia_nim")["max_concurrent"] == 7
    assert qi.estimate_cost("nvidia_nim", "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning", 10000, 2000) == 0.0
    assert qi.estimate_cost("openrouter", "thinkingmachines/inkling-2-mini", 10000, 2000) == 0.0
    assert qi.estimate_cost("openrouter", "poolside/laguna-xs-2.1", 10000, 2000) == 0.0

    # Ensure all 9 new non_chat_markers are counted in discovery but excluded from chat probing
    non_chat_models = [
        "nvidia/nemoguard-content-safety",
        "nvidia/llama-3.1-safety-guard-8b",
        "nvidia/nemoretriever-parse",
        "nvidia/nv-embedqa-e5-v5",
        "nvidia/nvclip",
        "urchade/gliner-medium",
        "nvidia/video-detector-v1",
        "nvidia/ising-calibration-1b",
        "nvidia/riva-translate-4b",
    ]
    chat_model = "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning"
    reg = ProviderRegistry(env={"NVIDIA_API_KEY": "nvapi-unit0"}, load_env_files=False)
    try:
        nv_a = reg.get_adapter("nvidia_nim")
        assert nv_a is not None
        probed: list[str] = []
        nv_a.discover_models = lambda timeout=8.0: [  # type: ignore[method-assign]
            {"id": mid, "provider": "nvidia_nim"} for mid in (non_chat_models + [chat_model])
        ]

        def _nv_chat(msgs, model=None, **kw):
            probed.append(str(model))
            return {"choices": [{"message": {"content": "OK"}}], "usage": {"prompt_tokens": 5, "completion_tokens": 1}}

        nv_a.chat_completion = _nv_chat  # type: ignore[method-assign]
        audit = audit_all_providers(registry=reg, live_probe=True, timeout=2.0, max_models_to_probe=5)
        entry = audit["providers"]["nvidia_nim"]
        assert entry["state"] == "AVAILABLE"
        assert entry["models_discovered"] == len(non_chat_models) + 1
        assert probed == [chat_model]
        assert entry["remediation"] == ""
    finally:
        reg.close()


def test_dual_nvidia_key_round_robin_and_429_failover() -> None:
    """Dual NVIDIA keys rotate round-robin, fail over immediately on HTTP 429, and redact both keys."""
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from intelligence.llm_providers import ProviderError, ProviderRegistry
    from intelligence.quota_intelligence import QuotaIntelligence

    seen_auth: list[str] = []
    mode = {"fail_429_key_a": False, "fail_401_all": False}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or 0)
            _ = self.rfile.read(length)
            auth = self.headers.get("Authorization", "")
            seen_auth.append(auth)
            if mode["fail_401_all"]:
                body = json.dumps({"error": f"bad key {auth}"}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if mode["fail_429_key_a"] and auth == "Bearer nvapi-unitA":
                body = json.dumps({"error": "rate limited"}).encode("utf-8")
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = json.dumps(
                {
                    "id": "chatcmpl-test",
                    "object": "chat.completion",
                    "model": "test-model",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 4, "completion_tokens": 1, "total_tokens": 5},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    reg = ProviderRegistry(
        env={"NVIDIA_API_KEY": "nvapi-unitA", "NVIDIA_API_KEY_2": "nvapi-unitB"},
        base_url_overrides={"nvidia_nim": f"http://127.0.0.1:{port}/v1"},
        load_env_files=False,
    )
    try:
        adapter = reg.get_adapter("nvidia_nim")
        assert adapter is not None
        assert adapter.key_pool_size == 2
        assert adapter.metadata()["key_pool_size"] == 2

        qi = QuotaIntelligence()
        qi.sync_registry(reg)
        snap = qi.provider_snapshot("nvidia_nim")
        assert snap["rpm_limit"] == 120
        assert snap["max_concurrent"] == 8

        msgs = [{"role": "user", "content": "hi"}]
        r1 = adapter.chat_completion(msgs, model="test-model", timeout=5.0)
        r2 = adapter.chat_completion(msgs, model="test-model", timeout=5.0)
        assert r1["choices"][0]["message"]["content"] == "OK"
        assert r2["choices"][0]["message"]["content"] == "OK"
        assert seen_auth[:2] == ["Bearer nvapi-unitA", "Bearer nvapi-unitB"]

        seen_auth.clear()
        mode["fail_429_key_a"] = True
        r3 = adapter.chat_completion(msgs, model="test-model", timeout=5.0)
        assert r3["choices"][0]["message"]["content"] == "OK"
        assert seen_auth == ["Bearer nvapi-unitA", "Bearer nvapi-unitB"]

        seen_auth.clear()
        mode["fail_429_key_a"] = False
        mode["fail_401_all"] = True
        with pytest.raises(ProviderError) as exc_info:
            adapter.chat_completion(msgs, model="test-model", timeout=5.0)
        err_msg = str(exc_info.value)
        assert "nvapi-unitA" not in err_msg
        assert "nvapi-unitB" not in err_msg
    finally:
        reg.close()
        server.shutdown()
        server.server_close()
