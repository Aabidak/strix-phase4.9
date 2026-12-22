#!/usr/bin/env python3
"""
STRIX CTF — Quota Intelligence, Rate Limiting, Cost Accounting & Provider Health.

Tracks per-provider and per-model:
  - Input/output/total tokens
  - Sliding-window RPM (60s), TPM (60s), and RPD (86400s) limiters
  - USD cost estimation table and daily spend guardrails
  - Cooldown / exhaustion tracking
  - Health status snapshots: HEALTHY | DEGRADED | COOLDOWN | UNCONFIGURED | OFFLINE
"""
from __future__ import annotations

import os
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Mapping


HEALTH_HEALTHY = "HEALTHY"
HEALTH_DEGRADED = "DEGRADED"
HEALTH_COOLDOWN = "COOLDOWN"
HEALTH_UNCONFIGURED = "UNCONFIGURED"
HEALTH_OFFLINE = "OFFLINE"

VALID_HEALTH_STATES: tuple[str, ...] = (
    HEALTH_HEALTHY,
    HEALTH_DEGRADED,
    HEALTH_COOLDOWN,
    HEALTH_UNCONFIGURED,
    HEALTH_OFFLINE,
)

# USD per 1,000,000 tokens: (input_usd_per_1m, output_usd_per_1m)
MODEL_COST_TABLE_PER_1M: list[tuple[str, tuple[float, float]]] = [
    ("claude-sonnet-4", (3.00, 15.00)),
    ("claude-3-7-sonnet", (3.00, 15.00)),
    ("claude-3.5-sonnet", (3.00, 15.00)),
    ("claude-3-5-haiku", (0.80, 4.00)),
    ("gpt-4.1-mini", (0.40, 1.60)),
    ("gpt-4.1", (2.00, 8.00)),
    ("gpt-4o-mini", (0.15, 0.60)),
    ("gpt-4o", (2.50, 10.00)),
    ("o3-mini", (1.10, 4.40)),
    ("gemini-2.5-pro", (1.25, 10.00)),
    ("gemini-2.5-flash", (0.15, 0.60)),
    ("gemini-2.0-flash-lite", (0.075, 0.30)),
    ("deepseek-reasoner", (0.55, 2.19)),
    ("deepseek-r1", (0.55, 2.19)),
    ("deepseek-chat", (0.27, 1.10)),
    ("mistral-large", (2.00, 6.00)),
    ("codestral", (0.30, 0.90)),
    ("mistral-small", (0.10, 0.30)),
    ("llama-3.3-70b", (0.59, 0.79)),
    ("llama-3.1-8b", (0.05, 0.08)),
    ("llama3.1-8b", (0.05, 0.08)),
    ("qwen2.5-coder-32b", (0.20, 0.60)),
    ("qwq-32b", (0.29, 0.39)),
    ("nemotron-ultra", (0.00, 0.00)),
    ("nemotron-3", (0.00, 0.00)),
    ("inkling-2", (0.00, 0.00)),
    ("laguna-xs", (0.00, 0.00)),
]

PROVIDER_DEFAULT_COST_PER_1M: dict[str, tuple[float, float]] = {
    "ollama": (0.0, 0.0),
    "nvidia_nim": (0.0, 0.0),
    "huggingface": (0.10, 0.30),
    "custom_openai": (0.0, 0.0),
    "groq": (0.20, 0.40),
    "cerebras": (0.10, 0.10),
    "gemini": (0.15, 0.60),
    "deepseek": (0.27, 1.10),
    "mistral": (0.30, 0.90),
    "together": (0.40, 0.80),
    "fireworks": (0.40, 0.80),
    "openrouter": (0.50, 1.50),
    "openai": (1.00, 4.00),
    "anthropic": (3.00, 15.00),
}


def get_nvidia_max_concurrency(env: Mapping[str, str] | None = None) -> int:
    """Return configured max concurrent requests for nvidia_nim (default 4)."""
    src = env if env is not None else os.environ
    raw = str(src.get("STRIX_CTF_NVIDIA_MAX_CONCURRENCY", "") or "").strip()
    if raw:
        try:
            val = int(raw)
            if val >= 1:
                return val
        except ValueError:
            pass
    return 4


@dataclass
class RateLimitPolicy:
    """Sliding-window rate and daily cost limits for a provider."""

    rpm: int = 60
    tpm: int = 200_000
    rpd: int = 5_000
    daily_usd_budget: float = 0.0  # 0.0 means unlimited
    max_concurrent: int = 0  # 0 means unlimited


DEFAULT_PROVIDER_POLICIES: dict[str, RateLimitPolicy] = {
    "nvidia_nim": RateLimitPolicy(
        rpm=60,
        tpm=200_000,
        rpd=5_000,
        daily_usd_budget=0.0,
        max_concurrent=get_nvidia_max_concurrency(),
    ),
}


class _ProviderBucket:
    __slots__ = (
        "configured",
        "online",
        "policy",
        "input_tokens",
        "output_tokens",
        "total_cost_usd",
        "requests_ok",
        "requests_err",
        "consecutive_failures",
        "cooldown_until",
        "last_error",
        "last_status_code",
        "last_state",
        "last_latency_ms",
        "req_times",
        "day_times",
        "tok_events",
        "cost_events",
    )

    def __init__(self, configured: bool = False) -> None:
        self.configured = configured
        self.online = True
        self.policy = RateLimitPolicy()
        self.input_tokens = 0
        self.output_tokens = 0
        self.total_cost_usd = 0.0
        self.requests_ok = 0
        self.requests_err = 0
        self.consecutive_failures = 0
        self.cooldown_until = 0.0
        self.last_error = ""
        self.last_status_code = 0
        self.last_state = ""
        self.last_latency_ms = 0.0
        self.req_times: deque[float] = deque()
        self.day_times: deque[float] = deque()
        self.tok_events: deque[tuple[float, int]] = deque()
        self.cost_events: deque[tuple[float, float]] = deque()


class QuotaIntelligence:
    """Tracks token usage, sliding-window rate limits, USD cost & health across providers."""

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.RLock()
        self._providers: dict[str, _ProviderBucket] = {}
        self._models: dict[tuple[str, str], dict[str, Any]] = {}
        self._model_cooldowns: dict[tuple[str, str], tuple[float, str, str]] = {}

    def _bucket(self, provider: str) -> _ProviderBucket:
        key = str(provider or "").lower().strip()
        b = self._providers.get(key)
        if b is None:
            b = _ProviderBucket(configured=False)
            if key == "nvidia_nim":
                base = DEFAULT_PROVIDER_POLICIES["nvidia_nim"]
                b.policy = RateLimitPolicy(
                    rpm=base.rpm,
                    tpm=base.tpm,
                    rpd=base.rpd,
                    daily_usd_budget=base.daily_usd_budget,
                    max_concurrent=get_nvidia_max_concurrency(),
                )
            elif key in DEFAULT_PROVIDER_POLICIES:
                base = DEFAULT_PROVIDER_POLICIES[key]
                b.policy = RateLimitPolicy(
                    rpm=base.rpm,
                    tpm=base.tpm,
                    rpd=base.rpd,
                    daily_usd_budget=base.daily_usd_budget,
                    max_concurrent=base.max_concurrent,
                )
            self._providers[key] = b
        return b

    def _prune(self, b: _ProviderBucket, now: float) -> None:
        min_cut = now - 60.0
        day_cut = now - 86_400.0
        while b.req_times and b.req_times[0] <= min_cut:
            b.req_times.popleft()
        while b.tok_events and b.tok_events[0][0] <= min_cut:
            b.tok_events.popleft()
        while b.day_times and b.day_times[0] <= day_cut:
            b.day_times.popleft()
        while b.cost_events and b.cost_events[0][0] <= day_cut:
            b.cost_events.popleft()

    @staticmethod
    def estimate_cost(provider: str, model: str, input_tokens: int, output_tokens: int) -> float:
        """Estimate USD cost for (provider, model, input_tokens, output_tokens)."""
        p = str(provider or "").lower()
        m = str(model or "").lower()
        if p == "ollama":
            return 0.0
        rates = PROVIDER_DEFAULT_COST_PER_1M.get(p, (0.50, 1.50))
        for pattern, pat_rates in MODEL_COST_TABLE_PER_1M:
            if pattern in m:
                rates = pat_rates
                break
        in_cost = (max(0, int(input_tokens)) / 1_000_000.0) * rates[0]
        out_cost = (max(0, int(output_tokens)) / 1_000_000.0) * rates[1]
        return in_cost + out_cost

    def configure_provider(self, provider: str, configured: bool, online: bool = True) -> None:
        with self._lock:
            b = self._bucket(provider)
            b.configured = bool(configured)
            b.online = bool(online)

    def sync_registry(self, registry: Any) -> None:
        from intelligence.provider_reliability import detect_key_prefix_mismatch

        for adapter in registry.all_adapters():
            configured = bool(adapter.is_configured)
            if configured and hasattr(adapter, "_effective_key"):
                mismatch = detect_key_prefix_mismatch(adapter.name, adapter._effective_key())
                if mismatch:
                    self.configure_provider(adapter.name, True, online=False)
                    self.mark_cooldown(adapter.name, 1800.0, reason=mismatch)
                    continue
            if configured and adapter.name in DEFAULT_PROVIDER_POLICIES:
                pool_sz = max(1, int(getattr(adapter, "key_pool_size", 1) or 1))
                base_pol = DEFAULT_PROVIDER_POLICIES[adapter.name]
                self.set_limit(
                    adapter.name,
                    RateLimitPolicy(
                        rpm=base_pol.rpm * pool_sz,
                        tpm=base_pol.tpm * pool_sz,
                        rpd=base_pol.rpd * pool_sz,
                        daily_usd_budget=base_pol.daily_usd_budget,
                        max_concurrent=base_pol.max_concurrent * pool_sz,
                    ),
                )
            self.configure_provider(adapter.name, configured, online=True)

    def set_limit(self, provider: str, policy: RateLimitPolicy) -> None:
        with self._lock:
            b = self._bucket(provider)
            b.policy = policy

    def mark_cooldown(self, provider: str, seconds: float, reason: str = "") -> None:
        with self._lock:
            now = self._clock()
            b = self._bucket(provider)
            b.cooldown_until = max(b.cooldown_until, now + max(0.0, float(seconds)))
            if reason:
                b.last_error = str(reason)[:240]

    def clear_cooldown(self, provider: str) -> None:
        with self._lock:
            b = self._bucket(provider)
            b.cooldown_until = 0.0
            b.consecutive_failures = 0
            b.online = True

    def mark_model_cooldown(
        self,
        provider: str,
        model: str,
        cooldown_sec: float,
        state: str = "MODEL_UNAVAILABLE",
        reason: str = "",
    ) -> None:
        """Isolate a cooldown strictly to (provider, model) without poisoning sibling models."""
        prov = str(provider or "").lower().strip()
        mod = str(model or "").strip()
        if not prov or not mod:
            return
        with self._lock:
            now = self._clock()
            mkey = (prov, mod)
            prev = self._model_cooldowns.get(mkey)
            target_until = now + max(0.0, float(cooldown_sec))
            until_ts = max(prev[0], target_until) if prev is not None else target_until
            self._model_cooldowns[mkey] = (
                until_ts,
                str(state or "MODEL_UNAVAILABLE"),
                str(reason or "")[:240],
            )
            ms = self._models.setdefault(
                mkey,
                {
                    "provider": prov,
                    "model": mod,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "total_tokens": 0,
                    "cost_usd": 0.0,
                    "requests_ok": 0,
                    "requests_err": 0,
                    "avg_latency_ms": 0.0,
                },
            )
            ms["requests_err"] += 1

    def clear_model_cooldown(self, provider: str, model: str | None = None) -> None:
        """Clear cooldown for one (provider, model) pair, or all models under provider."""
        prov = str(provider or "").lower().strip()
        with self._lock:
            if model is None:
                for k in [mk for mk in self._model_cooldowns if mk[0] == prov]:
                    self._model_cooldowns.pop(k, None)
            else:
                self._model_cooldowns.pop((prov, str(model).strip()), None)

    def get_model_cooldown(self, provider: str, model: str) -> dict[str, Any] | None:
        """Return active cooldown info for (provider, model), or None if not cooled down."""
        prov = str(provider or "").lower().strip()
        mod = str(model or "").strip()
        with self._lock:
            now = self._clock()
            mkey = (prov, mod)
            entry = self._model_cooldowns.get(mkey)
            if entry is None:
                return None
            until_ts, state, reason = entry
            if until_ts <= now:
                self._model_cooldowns.pop(mkey, None)
                return None
            return {
                "provider": prov,
                "model": mod,
                "state": state,
                "reason": reason,
                "remaining_sec": round(until_ts - now, 2),
            }

    def can_dispatch(
        self,
        provider: str,
        model: str = "",
        *,
        est_tokens: int = 0,
    ) -> tuple[bool, str]:
        """Check whether provider (and specific model) can accept another request right now."""
        with self._lock:
            now = self._clock()
            b = self._bucket(provider)
            self._prune(b, now)

            if not b.configured:
                return False, f"{provider}: unconfigured"
            if not b.online:
                return False, f"{provider}: offline"
            if b.cooldown_until > now:
                rem = round(b.cooldown_until - now, 1)
                return False, f"{provider}: cooldown ({rem}s remaining)"

            if model:
                mkey = (str(provider or "").lower().strip(), str(model).strip())
                m_entry = self._model_cooldowns.get(mkey)
                if m_entry is not None:
                    m_until, m_state, m_reason = m_entry
                    if m_until > now:
                        rem = round(m_until - now, 1)
                        suffix = f": {m_reason}" if m_reason else ""
                        return False, f"{provider}/{model}: {m_state} cooldown ({rem}s remaining){suffix}"
                    self._model_cooldowns.pop(mkey, None)

            pol = b.policy
            if pol.rpm > 0 and len(b.req_times) >= pol.rpm:
                return False, f"{provider}: RPM limit reached ({len(b.req_times)}/{pol.rpm})"
            if pol.rpd > 0 and len(b.day_times) >= pol.rpd:
                return False, f"{provider}: RPD limit reached ({len(b.day_times)}/{pol.rpd})"
            cur_tpm = sum(t for _, t in b.tok_events)
            if pol.tpm > 0 and (cur_tpm + max(0, int(est_tokens))) > pol.tpm:
                return False, f"{provider}: TPM limit reached ({cur_tpm}+{est_tokens}/{pol.tpm})"
            if pol.daily_usd_budget > 0.0:
                spent_24h = sum(c for _, c in b.cost_events)
                if spent_24h >= pol.daily_usd_budget:
                    return False, f"{provider}: daily USD budget exhausted (${spent_24h:.4f}/${pol.daily_usd_budget:.4f})"
            return True, "ok"

    def record_usage(
        self,
        provider: str,
        model: str,
        *,
        input_tokens: int = 0,
        output_tokens: int = 0,
        latency_ms: float = 0.0,
        cost_usd: float | None = None,
    ) -> float:
        """Record a completed LLM request and return estimated/recorded USD cost."""
        in_tok = max(0, int(input_tokens))
        out_tok = max(0, int(output_tokens))
        tot_tok = in_tok + out_tok
        eff_cost = (
            float(cost_usd)
            if cost_usd is not None
            else self.estimate_cost(provider, model, in_tok, out_tok)
        )
        with self._lock:
            now = self._clock()
            b = self._bucket(provider)
            self._prune(b, now)
            b.configured = True
            b.online = True
            b.input_tokens += in_tok
            b.output_tokens += out_tok
            b.total_cost_usd += eff_cost
            b.requests_ok += 1
            b.consecutive_failures = 0
            b.last_latency_ms = float(latency_ms)
            b.req_times.append(now)
            b.day_times.append(now)
            if tot_tok > 0:
                b.tok_events.append((now, tot_tok))
            if eff_cost > 0:
                b.cost_events.append((now, eff_cost))

            mkey = (str(provider).lower().strip(), str(model).strip())
            ms = self._models.setdefault(
                mkey,
                {
                    "provider": mkey[0],
                    "model": mkey[1],
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "total_tokens": 0,
                    "cost_usd": 0.0,
                    "requests_ok": 0,
                    "requests_err": 0,
                    "avg_latency_ms": 0.0,
                },
            )
            ms["input_tokens"] += in_tok
            ms["output_tokens"] += out_tok
            ms["total_tokens"] += tot_tok
            ms["cost_usd"] += eff_cost
            ms["requests_ok"] += 1
            prev_n = ms["requests_ok"] - 1
            ms["avg_latency_ms"] = ((ms["avg_latency_ms"] * prev_n) + float(latency_ms)) / ms["requests_ok"]
        return eff_cost

    def record_error(
        self,
        provider: str,
        model: str = "",
        *,
        status_code: int = 0,
        error: str = "",
        retry_after_sec: float | None = None,
        cooldown_sec: float | None = None,
        error_state: str = "",
    ) -> None:
        """Record a failed request and apply health degradation or cooldown."""
        with self._lock:
            now = self._clock()
            b = self._bucket(provider)
            b.requests_err += 1
            b.consecutive_failures += 1
            b.last_status_code = int(status_code)
            b.last_error = str(error or "")[:240]
            if error_state:
                b.last_state = str(error_state)

            if cooldown_sec is not None and cooldown_sec > 0:
                b.cooldown_until = max(b.cooldown_until, now + float(cooldown_sec))
            elif status_code == 429:
                wait = float(retry_after_sec) if retry_after_sec is not None else 30.0
                b.cooldown_until = max(b.cooldown_until, now + max(1.0, min(300.0, wait)))
            elif status_code in (500, 502, 503, 504) and b.consecutive_failures >= 2:
                b.cooldown_until = max(b.cooldown_until, now + min(60.0, 10.0 * b.consecutive_failures))
            elif status_code == 0 and b.consecutive_failures >= 3:
                b.online = False

            if model:
                mkey = (str(provider).lower().strip(), str(model).strip())
                ms = self._models.setdefault(
                    mkey,
                    {
                        "provider": mkey[0],
                        "model": mkey[1],
                        "input_tokens": 0,
                        "output_tokens": 0,
                        "total_tokens": 0,
                        "cost_usd": 0.0,
                        "requests_ok": 0,
                        "requests_err": 0,
                        "avg_latency_ms": 0.0,
                    },
                )
                ms["requests_err"] += 1

    def get_health(self, provider: str) -> str:
        """Return HEALTHY | DEGRADED | COOLDOWN | UNCONFIGURED | OFFLINE."""
        with self._lock:
            now = self._clock()
            b = self._bucket(provider)
            if not b.configured:
                return HEALTH_UNCONFIGURED
            if not b.online:
                return HEALTH_OFFLINE
            if b.cooldown_until > now:
                return HEALTH_COOLDOWN
            if b.consecutive_failures > 0:
                return HEALTH_DEGRADED
            return HEALTH_HEALTHY

    def provider_snapshot(self, provider: str) -> dict[str, Any]:
        with self._lock:
            now = self._clock()
            prov = str(provider).lower().strip()
            b = self._bucket(prov)
            self._prune(b, now)
            active_model_cooldowns: dict[str, dict[str, Any]] = {}
            for (mp, mm), (until_ts, state, reason) in list(self._model_cooldowns.items()):
                if until_ts <= now:
                    self._model_cooldowns.pop((mp, mm), None)
                    continue
                if mp == prov:
                    active_model_cooldowns[mm] = {
                        "state": state,
                        "reason": reason,
                        "remaining_sec": round(until_ts - now, 2),
                    }
            return {
                "provider": prov,
                "health": self.get_health(prov),
                "configured": b.configured,
                "online": b.online,
                "input_tokens": b.input_tokens,
                "output_tokens": b.output_tokens,
                "total_tokens": b.input_tokens + b.output_tokens,
                "cost_usd": round(b.total_cost_usd, 8),
                "requests_ok": b.requests_ok,
                "requests_err": b.requests_err,
                "consecutive_failures": b.consecutive_failures,
                "cooldown_remaining_sec": round(max(0.0, b.cooldown_until - now), 2),
                "rpm_used": len(b.req_times),
                "rpm_limit": b.policy.rpm,
                "tpm_used": sum(t for _, t in b.tok_events),
                "tpm_limit": b.policy.tpm,
                "rpd_used": len(b.day_times),
                "rpd_limit": b.policy.rpd,
                "max_concurrent": b.policy.max_concurrent,
                "last_error": b.last_error,
                "last_status_code": b.last_status_code,
                "last_state": b.last_state,
                "last_latency_ms": round(b.last_latency_ms, 2),
                "model_cooldowns": active_model_cooldowns,
            }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            now = self._clock()
            provs = {name: self.provider_snapshot(name) for name in sorted(self._providers.keys())}
            total_in = sum(v["input_tokens"] for v in provs.values())
            total_out = sum(v["output_tokens"] for v in provs.values())
            total_cost = round(sum(v["cost_usd"] for v in provs.values()), 8)
            models = [
                {
                    **m,
                    "cost_usd": round(m["cost_usd"], 8),
                    "avg_latency_ms": round(m["avg_latency_ms"], 2),
                }
                for m in self._models.values()
            ]
            active_cooldowns = [
                {
                    "provider": mp,
                    "model": mm,
                    "state": state,
                    "reason": reason,
                    "remaining_sec": round(until_ts - now, 2),
                }
                for (mp, mm), (until_ts, state, reason) in sorted(self._model_cooldowns.items())
                if until_ts > now
            ]
            return {
                "totals": {
                    "input_tokens": total_in,
                    "output_tokens": total_out,
                    "total_tokens": total_in + total_out,
                    "cost_usd": total_cost,
                    "requests_ok": sum(v["requests_ok"] for v in provs.values()),
                    "requests_err": sum(v["requests_err"] for v in provs.values()),
                },
                "providers": provs,
                "models": models,
                "model_cooldowns": active_cooldowns,
            }
