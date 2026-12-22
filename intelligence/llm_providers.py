#!/usr/bin/env python3
"""
STRIX CTF — 14-Provider LLM Adapter Registry, Keep-Alive Pool & Resilience Client.

Implements clean, dependency-free (stdlib only) adapters for all 14 STRIX CTF providers:
  1. nvidia_nim     (https://integrate.api.nvidia.com/v1)
  2. openrouter     (https://openrouter.ai/api/v1)
  3. openai         (https://api.openai.com/v1)
  4. anthropic      (https://api.anthropic.com/v1/messages)
  5. gemini         (https://generativelanguage.googleapis.com/v1beta/openai)
  6. deepseek       (https://api.deepseek.com/v1)
  7. groq           (https://api.groq.com/openai/v1)
  8. mistral        (https://api.mistral.ai/v1)
  9. cerebras       (https://api.cerebras.ai/v1)
 10. together       (https://api.together.xyz/v1)
 11. fireworks      (https://api.fireworks.ai/inference/v1)
 12. huggingface    (https://router.huggingface.co/v1)
 13. custom_openai  (CUSTOM_OPENAI_BASE_URL / CUSTOM_OPENAI_API_KEY / CUSTOM_OPENAI_MODEL)
 14. ollama         (http://127.0.0.1:11434/v1 + /api/tags when OLLAMA_ENABLED=1)

Features:
  - Thread-safe warm HTTP/HTTPS keep-alive connection pool per host with bounded timeouts
  - Custom base_url override (for local proxies and deterministic mock testing)
  - Model capability discovery (/models and Ollama /api/tags) + connectivity verification
  - Reasoning tier classification (tier_1_fast, tier_2_balanced, tier_3_deep_math_code)
  - Context-window inference
  - Structured JSON output validation with fenced-block extraction & schema checks
  - Deterministic SHA-256 bounded LRU response cache
  - Retry with exponential backoff on 429/5xx/timeout errors
  - Automatic failover across healthy configured providers + clean offline_fallback
  - Strict placeholder skipping (YOUR_*_HERE) and secret redaction in errors/logs
  - Zero reads of ~/.bashrc or ~/.zshrc
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import socket
import threading
import time
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from strix_paths import get_strix_home, is_placeholder_secret

REASONING_TIERS: tuple[str, ...] = (
    "tier_1_fast",
    "tier_2_balanced",
    "tier_3_deep_math_code",
)

ANTHROPIC_VERSION = "2023-06-01"

_SECRET_REDACT_RX = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-ant-[A-Za-z0-9_*-]{4,}(?:\.\.\.[A-Za-z0-9_*-]*)?|"
    r"sk-or-v1-[A-Za-z0-9_*-]{4,}(?:\.\.\.[A-Za-z0-9_*-]*)?|"
    r"sk-(?=[A-Za-z0-9_*-]*\*)[A-Za-z0-9_*-]{6,}(?:\.\.\.[A-Za-z0-9_*-]*)?|"
    r"sk-[A-Za-z0-9_-]{6,}\.\.\.[A-Za-z0-9_*-]*|"
    r"sk-[A-Za-z0-9_-]{16,}|"
    r"gsk_[A-Za-z0-9_*-]{3,}(?:\.\.\.[A-Za-z0-9_*-]*)?|"
    r"AIza[0-9A-Za-z_*-]{16,}(?:\.\.\.[A-Za-z0-9_*-]*)?|"
    r"nvapi-[A-Za-z0-9_*-]{12,}(?:\.\.\.[A-Za-z0-9_*-]*)?|"
    r"hf_[A-Za-z0-9_*-]{12,}(?:\.\.\.[A-Za-z0-9_*-]*)?|"
    r"fw_[A-Za-z0-9_*-]{12,}(?:\.\.\.[A-Za-z0-9_*-]*)?|"
    r"csk-[A-Za-z0-9_*-]{12,}(?:\.\.\.[A-Za-z0-9_*-]*)?|"
    r"gh[po]_[A-Za-z0-9_*-]{12,}(?:\.\.\.[A-Za-z0-9_*-]*)?|"
    r"xai-[A-Za-z0-9_*-]{12,}(?:\.\.\.[A-Za-z0-9_*-]*)?"
    r")"
)


def redact_secrets(text: Any, extra_secrets: Sequence[str] = ()) -> str:
    """Redact API keys, bearer tokens, and explicit secret values from logs/errors."""
    s = str(text or "")
    s = _SECRET_REDACT_RX.sub("[REDACTED_API_KEY]", s)
    s = re.sub(r"(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}", r"\1[REDACTED_API_KEY]", s)
    for sec in extra_secrets:
        if sec and isinstance(sec, str) and len(sec) >= 6:
            s = s.replace(sec, "[REDACTED_API_KEY]")
    return s


def classify_reasoning_tier(model: str) -> str:
    """Classify a model name into tier_1_fast, tier_2_balanced, or tier_3_deep_math_code."""
    m = str(model or "").lower()
    fast_overrides = (
        "inkling-2-small",
        "bolt-e4b",
    )
    balanced_overrides = (
        "inkling-2-mini",
        "laguna-xs",
        "nemotron-3.5-lightning",
    )
    for tok in fast_overrides:
        if tok in m:
            return "tier_1_fast"
    for tok in balanced_overrides:
        if tok in m:
            return "tier_2_balanced"
    deep_markers = (
        "deepseek-r1",
        "deepseek-reasoner",
        "o1",
        "o3",
        "o4-mini",
        "qwq",
        "r1-",
        "nemotron-ultra",
        "nemotron-3-ultra",
        "nemotron-3-nano-omni-30b-a3b-reasoning",
        "nemotron-3.5-super-vl-120b",
        "qwen4-35b",
        "claude-sonnet-4",
        "claude-opus",
        "claude-3-7-sonnet",
        "claude-3.7-sonnet",
        "gemini-2.5-pro",
        "gemini-3-pro",
        "gpt-4.1",
        "gpt-4o",
        "gpt-5",
        "mistral-large",
        "codestral",
        "qwen2.5-coder-32b",
        "qwen3-coder",
        "480b",
        "253b",
        "235b",
        "671b",
        "120b",
        "thinking",
        "reasoner",
    )
    fast_markers = (
        "flash-lite",
        "lite",
        "mini",
        "haiku",
        "nano",
        "lightning",
        "instant",
        "small",
        "fast",
        "bolt",
        "e4b",
    )
    for tok in deep_markers:
        if tok in m:
            if "mini" in m and tok not in ("o3", "o4-mini", "o1"):
                return "tier_2_balanced"
            return "tier_3_deep_math_code"
    for tok in fast_markers:
        if tok in m:
            return "tier_1_fast"
    if re.search(r"(?:^|[^0-9])(?:1b|3b|7b|8b|20b)(?:[^0-9]|$)", m):
        return "tier_1_fast"
    return "tier_2_balanced"


def infer_context_window(provider: str, model: str) -> int:
    """Return conservative context window limit in tokens for (provider, model)."""
    p = str(provider or "").lower()
    m = str(model or "").lower()
    if "gemini" in m or p == "gemini":
        return 1_048_576
    if "gpt-4.1" in m:
        return 1_047_576
    if p == "anthropic" or "claude" in m:
        return 200_000
    if "o3" in m or "o1" in m:
        return 200_000
    if "deepseek" in m:
        return 65_536
    if p == "ollama":
        return 32_768
    if "8b" in m and p in ("groq", "cerebras"):
        return 131_072
    if "qwen" in m or "llama-3.3" in m or "mistral" in m or "codestral" in m or "nemotron" in m:
        return 131_072
    if p in ("openai", "openrouter", "groq", "cerebras", "together", "fireworks", "nvidia_nim"):
        return 128_000
    return 65_536


@dataclass(frozen=True)
class ProviderSpec:
    """Static definition of one of the 14 supported STRIX CTF LLM providers."""

    name: str
    display_name: str
    default_base_url: str
    api_key_env: str
    protocol: str  # "openai" | "anthropic" | "ollama"
    default_models: tuple[str, ...]
    requires_api_key: bool = True
    is_local: bool = False
    base_url_env: str = ""
    model_env: str = ""
    enable_env: str = ""
    context_window_env: str = ""
    extra_headers: tuple[tuple[str, str], ...] = ()
    default_context_window: int = 128_000


PROVIDER_SPECS: dict[str, ProviderSpec] = {
    "nvidia_nim": ProviderSpec(
        name="nvidia_nim",
        display_name="NVIDIA NIM",
        default_base_url="https://integrate.api.nvidia.com/v1",
        api_key_env="NVIDIA_API_KEY",
        protocol="openai",
        default_models=(
            "thinkingmachines/inkling-2-mini",
            "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
            "nvidia/nemotron-3.5-super-vl-120b-a12b",
        ),
        default_context_window=131_072,
    ),
    "openrouter": ProviderSpec(
        name="openrouter",
        display_name="OpenRouter",
        default_base_url="https://openrouter.ai/api/v1",
        api_key_env="OPENROUTER_API_KEY",
        protocol="openai",
        default_models=(
            "prime-intellect/intellect-4",
            "openai/gpt-4o-mini",
            "openai/gpt-4.1-mini",
            "anthropic/claude-3.5-sonnet",
        ),
        default_context_window=128_000,
    ),
    "openai": ProviderSpec(
        name="openai",
        display_name="OpenAI",
        default_base_url="https://api.openai.com/v1",
        api_key_env="OPENAI_API_KEY",
        protocol="openai",
        default_models=(
            "o3-mini",
            "gpt-4.1",
            "gpt-4.1-mini",
            "gpt-4o-mini",
        ),
        default_context_window=128_000,
    ),
    "anthropic": ProviderSpec(
        name="anthropic",
        display_name="Anthropic",
        default_base_url="https://api.anthropic.com/v1",
        api_key_env="ANTHROPIC_API_KEY",
        protocol="anthropic",
        default_models=(
            "claude-sonnet-4-20250514",
            "claude-3-7-sonnet-20250219",
            "claude-3-5-haiku-20241022",
        ),
        extra_headers=(("anthropic-version", ANTHROPIC_VERSION),),
        default_context_window=200_000,
    ),
    "gemini": ProviderSpec(
        name="gemini",
        display_name="Google Gemini",
        default_base_url="https://generativelanguage.googleapis.com/v1beta/openai",
        api_key_env="GEMINI_API_KEY",
        protocol="openai",
        default_models=(
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite",
        ),
        default_context_window=1_048_576,
    ),
    "deepseek": ProviderSpec(
        name="deepseek",
        display_name="DeepSeek",
        default_base_url="https://api.deepseek.com/v1",
        api_key_env="DEEPSEEK_API_KEY",
        protocol="openai",
        default_models=(
            "deepseek-reasoner",
            "deepseek-chat",
        ),
        default_context_window=65_536,
    ),
    "groq": ProviderSpec(
        name="groq",
        display_name="Groq",
        default_base_url="https://api.groq.com/openai/v1",
        api_key_env="GROQ_API_KEY",
        protocol="openai",
        default_models=(
            "qwen/qwen3.8-27b",
            "openai/gpt-oss-120b",
            "openai/gpt-oss-20b",
        ),
        default_context_window=131_072,
    ),
    "mistral": ProviderSpec(
        name="mistral",
        display_name="Mistral AI",
        default_base_url="https://api.mistral.ai/v1",
        api_key_env="MISTRAL_API_KEY",
        protocol="openai",
        default_models=(
            "mistral-large-latest",
            "codestral-latest",
            "mistral-small-latest",
        ),
        default_context_window=128_000,
    ),
    "cerebras": ProviderSpec(
        name="cerebras",
        display_name="Cerebras",
        default_base_url="https://api.cerebras.ai/v1",
        api_key_env="CEREBRAS_API_KEY",
        protocol="openai",
        default_models=(
            "llama-3.3-70b",
            "llama3.1-8b",
        ),
        default_context_window=131_072,
    ),
    "together": ProviderSpec(
        name="together",
        display_name="Together AI",
        default_base_url="https://api.together.xyz/v1",
        api_key_env="TOGETHER_API_KEY",
        protocol="openai",
        default_models=(
            "deepseek-ai/DeepSeek-R1",
            "Qwen/Qwen2.5-Coder-32B-Instruct",
            "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        ),
        default_context_window=131_072,
    ),
    "fireworks": ProviderSpec(
        name="fireworks",
        display_name="Fireworks AI",
        default_base_url="https://api.fireworks.ai/inference/v1",
        api_key_env="FIREWORKS_API_KEY",
        protocol="openai",
        default_models=(
            "accounts/fireworks/models/deepseek-r1",
            "accounts/fireworks/models/qwen2p5-coder-32b-instruct",
            "accounts/fireworks/models/llama-v3p3-70b-instruct",
        ),
        default_context_window=131_072,
    ),
    "huggingface": ProviderSpec(
        name="huggingface",
        display_name="Hugging Face Router",
        default_base_url="https://router.huggingface.co/v1",
        api_key_env="HF_TOKEN",
        protocol="openai",
        default_models=(
            "Qwen/Qwen2.5-Coder-32B-Instruct",
            "meta-llama/Llama-3.3-70B-Instruct",
        ),
        default_context_window=65_536,
    ),
    "custom_openai": ProviderSpec(
        name="custom_openai",
        display_name="Custom OpenAI-Compatible",
        default_base_url="",
        api_key_env="CUSTOM_OPENAI_API_KEY",
        protocol="openai",
        default_models=(),
        requires_api_key=False,
        base_url_env="CUSTOM_OPENAI_BASE_URL",
        model_env="CUSTOM_OPENAI_MODEL",
        context_window_env="CUSTOM_OPENAI_CONTEXT_WINDOW",
        default_context_window=65_536,
    ),
    "ollama": ProviderSpec(
        name="ollama",
        display_name="Ollama (Local)",
        default_base_url="http://127.0.0.1:11434/v1",
        api_key_env="",
        protocol="ollama",
        default_models=(
            "qwen2.5-coder:14b",
            "llama3.1:8b",
        ),
        requires_api_key=False,
        is_local=True,
        base_url_env="OLLAMA_BASE_URL",
        enable_env="OLLAMA_ENABLED",
        default_context_window=32_768,
    ),
}

ALL_PROVIDER_NAMES: tuple[str, ...] = tuple(PROVIDER_SPECS.keys())


def _is_truthy(val: str | None) -> bool:
    return str(val or "").strip().lower() in ("1", "true", "yes", "on")


def _extract_json_candidate(raw_text: str) -> str:
    txt = str(raw_text or "").strip()
    if not txt:
        return ""
    fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", txt, re.IGNORECASE)
    if fence:
        return fence.group(1).strip()
    return txt


def _check_json_type(val: Any, expected: str) -> bool:
    t = expected.lower()
    if t == "string":
        return isinstance(val, str)
    if t == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if t == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if t == "boolean":
        return isinstance(val, bool)
    if t == "array":
        return isinstance(val, list)
    if t == "object":
        return isinstance(val, dict)
    if t == "null":
        return val is None
    return True


def validate_structured_json(
    raw_text: str,
    required_keys: Sequence[str] = (),
    schema: Mapping[str, Any] | None = None,
) -> tuple[bool, Any, str]:
    """Validate structured JSON output from an LLM response.

    Returns (is_valid, parsed_obj_or_none, error_message).
    """
    cand = _extract_json_candidate(raw_text)
    if not cand:
        return False, None, "Empty response text; expected JSON"
    try:
        parsed = json.loads(cand)
    except json.JSONDecodeError as exc:
        return False, None, f"Invalid JSON at line {exc.lineno} col {exc.colno}: {exc.msg}"

    expected_type = str(schema.get("type", "object")) if isinstance(schema, Mapping) else "object"
    if not _check_json_type(parsed, expected_type):
        return False, None, f"Expected top-level JSON {expected_type}, got {type(parsed).__name__}"

    if isinstance(parsed, dict):
        req = list(required_keys)
        if isinstance(schema, Mapping) and isinstance(schema.get("required"), list):
            for rk in schema["required"]:
                if isinstance(rk, str) and rk not in req:
                    req.append(rk)
        missing = [k for k in req if k not in parsed]
        if missing:
            return False, None, f"Missing required JSON key(s): {', '.join(missing)}"

        if isinstance(schema, Mapping) and isinstance(schema.get("properties"), Mapping):
            for prop, rule in schema["properties"].items():
                if prop in parsed and isinstance(rule, Mapping) and "type" in rule:
                    rtype = rule["type"]
                    types = rtype if isinstance(rtype, list) else [rtype]
                    if not any(_check_json_type(parsed[prop], str(tp)) for tp in types):
                        return (
                            False,
                            None,
                            f"Field '{prop}' expected type {rtype}, got {type(parsed[prop]).__name__}",
                        )
    return True, parsed, ""


class LRUResponseCache:
    """Thread-safe deterministic SHA-256 bounded LRU cache for LLM responses."""

    def __init__(self, max_size: int = 256, ttl_sec: float | None = 3600.0) -> None:
        self.max_size = max(1, int(max_size))
        self.ttl_sec = ttl_sec
        self._store: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    @staticmethod
    def make_key(
        provider: str,
        model: str,
        messages: Sequence[Mapping[str, Any]],
        *,
        temperature: float = 0.0,
        max_tokens: int = 0,
        extra: Mapping[str, Any] | None = None,
    ) -> str:
        payload = {
            "provider": provider,
            "model": model,
            "messages": list(messages),
            "temperature": temperature,
            "max_tokens": max_tokens,
            "extra": dict(extra or {}),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self.misses += 1
                return None
            ts, val = entry
            if self.ttl_sec is not None and (time.monotonic() - ts) > self.ttl_sec:
                self._store.pop(key, None)
                self.misses += 1
                return None
            self._store.move_to_end(key)
            self.hits += 1
            return json.loads(json.dumps(val))

    def put(self, key: str, value: Mapping[str, Any]) -> None:
        with self._lock:
            cloned = json.loads(json.dumps(dict(value)))
            self._store[key] = (time.monotonic(), cloned)
            self._store.move_to_end(key)
            while len(self._store) > self.max_size:
                self._store.popitem(last=False)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "size": len(self._store),
                "max_size": self.max_size,
                "hits": self.hits,
                "misses": self.misses,
            }

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


class _KeepAlivePool:
    """Thread-safe warm HTTP/HTTPS keep-alive connection pool per (scheme, host, port)."""

    def __init__(self, max_idle_per_host: int = 4) -> None:
        self.max_idle_per_host = max(1, int(max_idle_per_host))
        self._idle: dict[tuple[str, str, int], list[http.client.HTTPConnection]] = {}
        self._lock = threading.Lock()

    def _checkout(
        self,
        scheme: str,
        host: str,
        port: int,
        timeout: float,
    ) -> http.client.HTTPConnection:
        key = (scheme, host, port)
        with self._lock:
            bucket = self._idle.get(key)
            if bucket:
                conn = bucket.pop()
                conn.timeout = timeout
                if conn.sock is not None:
                    try:
                        conn.sock.settimeout(timeout)
                    except OSError:
                        pass
                return conn
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout)
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def _checkin(
        self,
        scheme: str,
        host: str,
        port: int,
        conn: http.client.HTTPConnection,
        reusable: bool,
    ) -> None:
        if not reusable:
            try:
                conn.close()
            except Exception:
                pass
            return
        key = (scheme, host, port)
        with self._lock:
            bucket = self._idle.setdefault(key, [])
            if len(bucket) < self.max_idle_per_host:
                bucket.append(conn)
                return
        try:
            conn.close()
        except Exception:
            pass

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 30.0,
    ) -> tuple[int, dict[str, str], bytes]:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme: {scheme or '<empty>'}")
        host = parsed.hostname or ""
        if not host:
            raise ValueError(f"Invalid URL (missing host): {url}")
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        hdrs = dict(headers or {})
        hdrs.setdefault("Connection", "keep-alive")
        hdrs.setdefault("Accept", "application/json")
        hdrs.setdefault("User-Agent", "STRIX-CTF-Router/1.0")
        if body is not None:
            hdrs.setdefault("Content-Length", str(len(body)))

        # Try pooled socket first; retry once on stale keep-alive drop.
        last_exc: Exception | None = None
        for attempt in range(2):
            conn = self._checkout(scheme, host, port, timeout)
            reusable = False
            try:
                conn.request(method.upper(), path, body=body, headers=hdrs)
                resp = conn.getresponse()
                data = resp.read()
                resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
                conn_hdr = resp_hdrs.get("connection", "").lower()
                reusable = (resp.version == 11 and "close" not in conn_hdr and not resp.will_close)
                return int(resp.status), resp_hdrs, data
            except (
                http.client.RemoteDisconnected,
                http.client.BadStatusLine,
                ConnectionResetError,
                BrokenPipeError,
            ) as exc:
                last_exc = exc
                if attempt == 0:
                    continue
                raise
            except (socket.timeout, TimeoutError, OSError):
                raise
            finally:
                self._checkin(scheme, host, port, conn, reusable)
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("Keep-alive pool request failed")

    def _open_connection(
        self,
        scheme: str,
        host: str,
        port: int,
        timeout: float,
    ) -> http.client.HTTPConnection:
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout)
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def stream_request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 30.0,
    ) -> tuple[int, dict[str, str], list[str] | None, bytes]:
        """Execute an HTTP request for SSE streaming without reusing the streaming socket.

        Returns (status_code, lower_headers, sse_lines_or_none, raw_body_if_non_sse).
        Always marks the streaming socket reusable=False so closed or partial streams are
        never returned to the idle keep-alive pool.
        """
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme: {scheme or '<empty>'}")
        host = parsed.hostname or ""
        if not host:
            raise ValueError(f"Invalid URL (missing host): {url}")
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        hdrs = dict(headers or {})
        hdrs["Accept"] = "text/event-stream"
        hdrs["Connection"] = "close"
        hdrs.setdefault("User-Agent", "STRIX-CTF-Router/1.0")
        if body is not None:
            hdrs.setdefault("Content-Length", str(len(body)))

        conn = self._open_connection(scheme, host, port, timeout)
        reusable = False
        try:
            conn.request(method.upper(), path, body=body, headers=hdrs)
            resp = conn.getresponse()
            status = int(resp.status)
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            ctype = resp_hdrs.get("content-type", "").lower()
            if not (200 <= status < 300) or "application/json" in ctype:
                return status, resp_hdrs, None, resp.read()
            lines: list[str] = []
            while True:
                raw_line = resp.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line or line.startswith(":"):
                    continue
                if line.startswith("data:"):
                    payload_str = line[5:].strip()
                    if payload_str == "[DONE]":
                        break
                    if payload_str:
                        lines.append(payload_str)
            return status, resp_hdrs, lines, b""
        finally:
            self._checkin(scheme, host, port, conn, reusable)

    def close_all(self) -> None:
        with self._lock:
            for bucket in self._idle.values():
                for conn in bucket:
                    try:
                        conn.close()
                    except Exception:
                        pass
            self._idle.clear()


class ProviderError(RuntimeError):
    """Structured redacted error emitted by a provider adapter."""

    def __init__(
        self,
        message: str,
        *,
        provider: str,
        status_code: int = 0,
        retryable: bool = False,
        retry_after_sec: float | None = None,
    ) -> None:
        super().__init__(redact_secrets(message))
        self.provider = provider
        self.status_code = int(status_code)
        self.retryable = bool(retryable)
        self.retry_after_sec = retry_after_sec


def _load_env_file(path: Path) -> dict[str, str]:
    """Parse a dotenv-style config/api_keys.env file safely without shell eval."""
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    try:
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k:
                out[k] = v
    except OSError:
        return {}
    return out


@dataclass
class ProviderAdapter:
    """Adapter for one STRIX CTF LLM provider supporting chat, discovery & health check."""

    spec: ProviderSpec
    base_url: str
    api_key: str
    models: list[str] = field(default_factory=list)
    enabled: bool = True
    context_window: int = 0
    pool: _KeepAlivePool = field(default_factory=_KeepAlivePool, repr=False)
    api_keys: list[str] = field(default_factory=list, repr=False)
    _key_rr_idx: int = field(default=0, init=False, repr=False)
    _key_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    @property
    def name(self) -> str:
        return self.spec.name

    def _effective_keys(self) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        raw_items: list[str] = []
        for entry in self.api_keys or ():
            raw_items.extend(str(entry or "").split(","))
        if self.api_key:
            raw_items.extend(str(self.api_key).split(","))
        for tok in raw_items:
            cleaned = tok.strip()
            if not cleaned or is_placeholder_secret(cleaned) or cleaned in seen:
                continue
            seen.add(cleaned)
            out.append(cleaned)
        return out

    @property
    def key_pool_size(self) -> int:
        return len(self._effective_keys())

    @property
    def is_configured(self) -> bool:
        if not self.enabled:
            return False
        if not self.base_url or is_placeholder_secret(self.base_url):
            return False
        if self.spec.requires_api_key and not self._effective_keys():
            return False
        if self.spec.name == "custom_openai" and not self.base_url.strip():
            return False
        return True

    def _effective_key(self) -> str:
        keys = self._effective_keys()
        return keys[0] if keys else ""

    def _next_key(self) -> tuple[str, int]:
        keys = self._effective_keys()
        if not keys:
            return "", 0
        with self._key_lock:
            idx = self._key_rr_idx % len(keys)
            self._key_rr_idx += 1
        return keys[idx], idx

    def _chat_url(self) -> str:
        base = self.base_url.rstrip("/")
        if self.spec.protocol == "anthropic":
            if base.endswith("/messages"):
                return base
            if base.endswith("/v1"):
                return f"{base}/messages"
            return f"{base}/v1/messages"
        if base.endswith("/chat/completions"):
            return base
        return f"{base}/chat/completions"

    def _models_url(self) -> str:
        base = self.base_url.rstrip("/")
        if self.spec.protocol == "ollama":
            root = re.sub(r"/(?:v1(?:/chat/completions)?|api/tags)$", "", base)
            return f"{root}/api/tags"
        if base.endswith("/chat/completions"):
            base = base[: -len("/chat/completions")]
        elif base.endswith("/messages"):
            base = base[: -len("/messages")]
        return f"{base}/models"

    def _auth_headers(self, key_override: str | None = None) -> dict[str, str]:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        for hk, hv in self.spec.extra_headers:
            headers[hk] = hv
        key = key_override if key_override is not None else self._effective_key()
        if self.spec.protocol == "anthropic":
            if key:
                headers["x-api-key"] = key
            headers["anthropic-version"] = ANTHROPIC_VERSION
        elif key:
            headers["Authorization"] = f"Bearer {key}"
        return headers

    def _format_anthropic_payload(
        self,
        model: str,
        messages: Sequence[Mapping[str, Any]],
        *,
        temperature: float,
        max_tokens: int,
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        system_parts: list[str] = []
        convo: list[dict[str, Any]] = []
        for m in messages:
            role = str(m.get("role") or "user").lower()
            content = m.get("content", "")
            if isinstance(content, list):
                text_bits = [
                    str(p.get("text", ""))
                    for p in content
                    if isinstance(p, Mapping) and p.get("type") == "text"
                ]
                content_str = "\n".join(text_bits)
            else:
                content_str = str(content or "")
            if role in ("system", "developer"):
                if content_str.strip():
                    system_parts.append(content_str)
            elif role in ("user", "assistant"):
                convo.append({"role": role, "content": content_str})
            else:
                convo.append({"role": "user", "content": content_str})
        if not convo:
            convo.append({"role": "user", "content": ""})
        body: dict[str, Any] = {
            "model": model,
            "max_tokens": int(max_tokens or 1024),
            "messages": convo,
        }
        if temperature is not None:
            body["temperature"] = float(temperature)
        if system_parts:
            body["system"] = "\n\n".join(system_parts)
        if extra:
            for k, v in extra.items():
                if k not in ("messages", "model", "system", "max_tokens"):
                    body[k] = v
        return body

    def _normalize_anthropic_response(self, raw: Mapping[str, Any], requested_model: str) -> dict[str, Any]:
        content_blocks = raw.get("content") or []
        parts: list[str] = []
        if isinstance(content_blocks, list):
            for blk in content_blocks:
                if isinstance(blk, Mapping) and blk.get("type") == "text":
                    parts.append(str(blk.get("text", "")))
        elif isinstance(content_blocks, str):
            parts.append(content_blocks)
        usage_raw = raw.get("usage") if isinstance(raw.get("usage"), Mapping) else {}
        pt = int(usage_raw.get("input_tokens") or usage_raw.get("prompt_tokens") or 0)
        ct = int(usage_raw.get("output_tokens") or usage_raw.get("completion_tokens") or 0)
        return {
            "id": str(raw.get("id") or "msg_anthropic"),
            "object": "chat.completion",
            "model": str(raw.get("model") or requested_model),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "".join(parts)},
                    "finish_reason": str(raw.get("stop_reason") or "stop"),
                }
            ],
            "usage": {
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": pt + ct,
            },
        }

    def _raise_http_error(
        self,
        status: int,
        resp_hdrs: Mapping[str, str],
        text: str,
        eff_key: str | Sequence[str],
    ) -> None:
        retry_after: float | None = None
        ra_hdr = resp_hdrs.get("retry-after", "").strip()
        if ra_hdr:
            try:
                retry_after = max(0.0, float(ra_hdr))
            except ValueError:
                retry_after = None
        retryable = status in (408, 425, 429, 500, 502, 503, 504)
        secret_tuple = (eff_key,) if isinstance(eff_key, str) else tuple(eff_key)
        raise ProviderError(
            redact_secrets(f"{self.name} HTTP {status}: {text[:400]}", secret_tuple),
            provider=self.name,
            status_code=status,
            retryable=retryable,
            retry_after_sec=retry_after,
        )

    def _build_chat_payload(
        self,
        chosen_model: str,
        messages: Sequence[Mapping[str, Any]],
        *,
        temperature: float,
        max_tokens: int,
        extra: Mapping[str, Any] | None = None,
        stream: bool = False,
    ) -> dict[str, Any]:
        if self.spec.protocol == "anthropic":
            payload = self._format_anthropic_payload(
                chosen_model,
                messages,
                temperature=temperature,
                max_tokens=max_tokens,
                extra=extra,
            )
        else:
            payload = {
                "model": chosen_model,
                "messages": [dict(m) for m in messages],
                "temperature": float(temperature),
                "max_tokens": int(max_tokens or 1024),
            }
            if extra:
                for k, v in extra.items():
                    if k not in ("messages", "model"):
                        payload[k] = v
        if stream:
            payload["stream"] = True
        return payload

    def stream_chat_completion(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        model: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 1024,
        timeout: float = 30.0,
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute an SSE streaming chat completion and reassemble a normalized dict."""
        if not self.is_configured:
            raise ProviderError(
                f"Provider '{self.name}' is not configured",
                provider=self.name,
                status_code=0,
                retryable=False,
            )
        chosen_model = str(model or (self.models[0] if self.models else "") or "default").strip()
        payload = self._build_chat_payload(
            chosen_model,
            messages,
            temperature=temperature,
            max_tokens=max_tokens,
            extra=extra,
            stream=True,
        )
        body_bytes = json.dumps(payload).encode("utf-8")
        eff_key, key_idx = self._next_key()
        all_keys = tuple(self._effective_keys()) or ((eff_key,) if eff_key else ())
        headers = self._auth_headers(key_override=eff_key)
        headers["Accept"] = "text/event-stream"
        url = self._chat_url()
        try:
            status, resp_hdrs, sse_lines, raw_bytes = self.pool.stream_request(
                "POST",
                url,
                headers=headers,
                body=body_bytes,
                timeout=timeout,
            )
            if status == 429 and len(all_keys) > 1:
                alt_key = all_keys[(key_idx + 1) % len(all_keys)]
                alt_headers = self._auth_headers(key_override=alt_key)
                alt_headers["Accept"] = "text/event-stream"
                status, resp_hdrs, sse_lines, raw_bytes = self.pool.stream_request(
                    "POST",
                    url,
                    headers=alt_headers,
                    body=body_bytes,
                    timeout=timeout,
                )
        except (socket.timeout, TimeoutError) as exc:
            raise ProviderError(
                redact_secrets(f"{self.name} stream timed out: {exc}", all_keys),
                provider=self.name,
                status_code=408,
                retryable=True,
            ) from exc
        except OSError as exc:
            raise ProviderError(
                redact_secrets(f"{self.name} stream connection error: {exc}", all_keys),
                provider=self.name,
                status_code=503,
                retryable=True,
            ) from exc

        if not (200 <= status < 300):
            text = raw_bytes.decode("utf-8", errors="replace")
            self._raise_http_error(status, resp_hdrs, text, all_keys)

        if sse_lines is None:
            # Upstream ignored stream=True and returned application/json directly.
            text = raw_bytes.decode("utf-8", errors="replace")
            try:
                raw_obj = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ProviderError(
                    redact_secrets(f"{self.name} returned invalid JSON: {text[:240]}", all_keys),
                    provider=self.name,
                    status_code=502,
                    retryable=True,
                ) from exc
            if not isinstance(raw_obj, dict):
                raise ProviderError(
                    f"{self.name} returned non-object JSON payload",
                    provider=self.name,
                    status_code=502,
                    retryable=True,
                )
            norm = (
                self._normalize_anthropic_response(raw_obj, chosen_model)
                if self.spec.protocol == "anthropic"
                else dict(raw_obj)
            )
            norm["streamed"] = False
            norm["stream_chunks"] = 0
            return norm

        content_parts: list[str] = []
        reasoning_parts: list[str] = []
        chunk_count = 0
        resp_id = ""
        resp_model = chosen_model
        finish_reason = "stop"
        usage_obj: dict[str, int] | None = None
        anth_pt = 0
        anth_ct = 0
        anth_saw_usage = False

        for payload_str in sse_lines:
            try:
                event = json.loads(payload_str)
            except json.JSONDecodeError as exc:
                raise ProviderError(
                    redact_secrets(f"{self.name} SSE chunk invalid JSON: {payload_str[:200]}", all_keys),
                    provider=self.name,
                    status_code=502,
                    retryable=True,
                ) from exc
            if not isinstance(event, dict):
                continue
            chunk_count += 1

            if self.spec.protocol == "anthropic":
                ev_type = str(event.get("type") or "")
                if ev_type == "message_start" and isinstance(event.get("message"), Mapping):
                    msg_obj = event["message"]
                    if msg_obj.get("id"):
                        resp_id = str(msg_obj["id"])
                    if msg_obj.get("model"):
                        resp_model = str(msg_obj["model"])
                    if isinstance(msg_obj.get("usage"), Mapping):
                        anth_pt = int(msg_obj["usage"].get("input_tokens") or 0)
                        anth_saw_usage = True
                elif ev_type == "content_block_delta" and isinstance(event.get("delta"), Mapping):
                    delta = event["delta"]
                    if delta.get("type") == "text_delta" and isinstance(delta.get("text"), str):
                        content_parts.append(delta["text"])
                    elif delta.get("type") == "thinking_delta" and isinstance(delta.get("thinking"), str):
                        reasoning_parts.append(delta["thinking"])
                elif ev_type == "message_delta":
                    if isinstance(event.get("delta"), Mapping) and event["delta"].get("stop_reason"):
                        finish_reason = str(event["delta"]["stop_reason"])
                    if isinstance(event.get("usage"), Mapping):
                        anth_ct = int(event["usage"].get("output_tokens") or 0)
                        anth_saw_usage = True
                elif ev_type == "message_stop":
                    break
                continue

            if event.get("id"):
                resp_id = str(event["id"])
            if event.get("model"):
                resp_model = str(event["model"])
            u_raw = event.get("usage")
            if isinstance(u_raw, Mapping):
                pt = int(u_raw.get("prompt_tokens") or u_raw.get("input_tokens") or 0)
                ct = int(u_raw.get("completion_tokens") or u_raw.get("output_tokens") or 0)
                tt = int(u_raw.get("total_tokens") or (pt + ct))
                usage_obj = {
                    "prompt_tokens": pt,
                    "completion_tokens": ct,
                    "total_tokens": tt,
                }
            choices = event.get("choices")
            if isinstance(choices, list) and choices and isinstance(choices[0], Mapping):
                c0 = choices[0]
                if c0.get("finish_reason"):
                    finish_reason = str(c0["finish_reason"])
                delta = c0.get("delta")
                if isinstance(delta, Mapping):
                    dc = delta.get("content")
                    if isinstance(dc, str):
                        content_parts.append(dc)
                    elif isinstance(dc, list):
                        for p in dc:
                            if isinstance(p, Mapping) and p.get("type") == "text":
                                content_parts.append(str(p.get("text", "")))
                    rc = delta.get("reasoning_content")
                    if isinstance(rc, str):
                        reasoning_parts.append(rc)

        if self.spec.protocol == "anthropic" and anth_saw_usage:
            usage_obj = {
                "prompt_tokens": anth_pt,
                "completion_tokens": anth_ct,
                "total_tokens": anth_pt + anth_ct,
            }

        full_content = "".join(content_parts)
        full_reasoning = "".join(reasoning_parts)
        if usage_obj is None:
            prompt_chars = sum(len(str(m.get("content", ""))) for m in messages)
            out_chars = len(full_content) + len(full_reasoning)
            pt = max(1, prompt_chars // 4) if prompt_chars > 0 else 0
            ct = max(1, out_chars // 4) if out_chars > 0 else 0
            usage_obj = {
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": pt + ct,
            }

        message: dict[str, Any] = {
            "role": "assistant",
            "content": full_content,
        }
        if full_reasoning:
            message["reasoning_content"] = full_reasoning

        return {
            "id": resp_id or "chatcmpl-stream",
            "object": "chat.completion",
            "model": resp_model,
            "choices": [
                {
                    "index": 0,
                    "message": message,
                    "finish_reason": finish_reason,
                }
            ],
            "usage": usage_obj,
            "streamed": True,
            "stream_chunks": chunk_count,
        }

    def chat_completion(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        model: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 1024,
        timeout: float = 30.0,
        extra: Mapping[str, Any] | None = None,
        stream: bool = False,
    ) -> dict[str, Any]:
        """Execute a single chat completion request and return a normalized OpenAI-style dict."""
        if stream:
            return self.stream_chat_completion(
                messages,
                model=model,
                temperature=temperature,
                max_tokens=max_tokens,
                timeout=timeout,
                extra=extra,
            )
        if not self.is_configured:
            raise ProviderError(
                f"Provider '{self.name}' is not configured",
                provider=self.name,
                status_code=0,
                retryable=False,
            )
        chosen_model = str(model or (self.models[0] if self.models else "") or "default").strip()
        payload = self._build_chat_payload(
            chosen_model,
            messages,
            temperature=temperature,
            max_tokens=max_tokens,
            extra=extra,
            stream=False,
        )

        body_bytes = json.dumps(payload).encode("utf-8")
        eff_key, key_idx = self._next_key()
        all_keys = tuple(self._effective_keys()) or ((eff_key,) if eff_key else ())
        headers = self._auth_headers(key_override=eff_key)
        url = self._chat_url()
        try:
            status, resp_hdrs, resp_bytes = self.pool.request(
                "POST",
                url,
                headers=headers,
                body=body_bytes,
                timeout=timeout,
            )
            if status == 429 and len(all_keys) > 1:
                alt_key = all_keys[(key_idx + 1) % len(all_keys)]
                alt_headers = self._auth_headers(key_override=alt_key)
                status, resp_hdrs, resp_bytes = self.pool.request(
                    "POST",
                    url,
                    headers=alt_headers,
                    body=body_bytes,
                    timeout=timeout,
                )
        except (socket.timeout, TimeoutError) as exc:
            raise ProviderError(
                redact_secrets(f"{self.name} request timed out: {exc}", all_keys),
                provider=self.name,
                status_code=408,
                retryable=True,
            ) from exc
        except OSError as exc:
            raise ProviderError(
                redact_secrets(f"{self.name} connection error: {exc}", all_keys),
                provider=self.name,
                status_code=503,
                retryable=True,
            ) from exc

        text = resp_bytes.decode("utf-8", errors="replace")
        if status >= 400:
            self._raise_http_error(status, resp_hdrs, text, all_keys)

        try:
            raw_obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ProviderError(
                redact_secrets(f"{self.name} returned invalid JSON: {text[:240]}", all_keys),
                provider=self.name,
                status_code=502,
                retryable=True,
            ) from exc

        if not isinstance(raw_obj, dict):
            raise ProviderError(
                f"{self.name} returned non-object JSON payload",
                provider=self.name,
                status_code=502,
                retryable=True,
            )

        if self.spec.protocol == "anthropic":
            return self._normalize_anthropic_response(raw_obj, chosen_model)
        return raw_obj

    def discover_models(self, timeout: float = 8.0) -> list[dict[str, Any]]:
        """Query /models (OpenAI/Anthropic) or /api/tags (Ollama) and enrich capability metadata."""
        if not self.is_configured:
            return []
        url = self._models_url()
        eff_key = self._effective_key()
        try:
            status, _, data = self.pool.request(
                "GET",
                url,
                headers=self._auth_headers(),
                timeout=timeout,
            )
        except (OSError, socket.timeout, TimeoutError, ValueError) as exc:
            raise ProviderError(
                redact_secrets(f"{self.name} discovery failed: {exc}", (eff_key,)),
                provider=self.name,
                status_code=0,
                retryable=True,
            ) from exc

        text = data.decode("utf-8", errors="replace")
        if status >= 400:
            raise ProviderError(
                redact_secrets(f"{self.name} discovery HTTP {status}: {text[:240]}", (eff_key,)),
                provider=self.name,
                status_code=status,
                retryable=status in (429, 500, 502, 503, 504),
            )
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ProviderError(
                f"{self.name} discovery returned invalid JSON",
                provider=self.name,
                status_code=502,
                retryable=False,
            ) from exc

        ids: list[str] = []
        if self.spec.protocol == "ollama":
            for item in obj.get("models") or []:
                if isinstance(item, Mapping):
                    name = str(item.get("name") or item.get("model") or "").strip()
                    if name and name not in ids:
                        ids.append(name)
        else:
            for item in obj.get("data") or []:
                if isinstance(item, Mapping):
                    mid = str(item.get("id") or "").strip()
                    if mid and mid not in ids:
                        ids.append(mid)
                elif isinstance(item, str) and item.strip() not in ids:
                    ids.append(item.strip())

        if ids:
            self.models = list(ids)
        return [
            {
                "id": mid,
                "provider": self.name,
                "tier": classify_reasoning_tier(mid),
                "context_window": self.context_window or infer_context_window(self.name, mid),
            }
            for mid in ids
        ]

    def verify_connectivity(self, timeout: float = 5.0) -> dict[str, Any]:
        """Verify API reachability and auth without exposing credentials."""
        if not self.is_configured:
            return {"ok": False, "provider": self.name, "status": "UNCONFIGURED", "models_found": 0}
        t0 = time.monotonic()
        try:
            found = self.discover_models(timeout=timeout)
            return {
                "ok": True,
                "provider": self.name,
                "status": "HEALTHY",
                "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "models_found": len(found),
            }
        except ProviderError as exc:
            return {
                "ok": False,
                "provider": self.name,
                "status": "OFFLINE" if exc.status_code in (0, 502, 503, 504) else "DEGRADED",
                "status_code": exc.status_code,
                "error": str(exc),
                "models_found": 0,
            }

    def metadata(self, health: str | None = None) -> dict[str, Any]:
        """Zero-secret snapshot of adapter configuration & model capabilities."""
        configured = self.is_configured
        models_out = [
            {
                "id": mid,
                "tier": classify_reasoning_tier(mid),
                "context_window": self.context_window or infer_context_window(self.name, mid),
            }
            for mid in self.models
        ]
        return {
            "provider": self.name,
            "display_name": self.spec.display_name,
            "protocol": self.spec.protocol,
            "is_local": self.spec.is_local,
            "base_url": self.base_url if configured or self.spec.default_base_url else "",
            "api_key_env": self.spec.api_key_env,
            "configured": configured,
            "enabled": self.enabled,
            "key_pool_size": self.key_pool_size,
            "health": health or ("HEALTHY" if configured else "UNCONFIGURED"),
            "models": models_out,
        }


class ProviderRegistry:
    """Registry managing all 14 STRIX CTF LLM provider adapters."""

    def __init__(
        self,
        *,
        env: Mapping[str, str] | None = None,
        base_url_overrides: Mapping[str, str] | None = None,
        key_overrides: Mapping[str, str] | None = None,
        models_overrides: Mapping[str, Sequence[str]] | None = None,
        config_dir: Path | str | None = None,
        load_env_files: bool = True,
        providers_json_path: Path | str | None = None,
    ) -> None:
        self.pool = _KeepAlivePool()
        self._adapters: dict[str, ProviderAdapter] = {}
        merged_env: dict[str, str] = {}

        src_env = env if env is not None else os.environ
        base_dir = Path(config_dir) if config_dir else (get_strix_home() / "config")

        def _load_private_json_env(path_obj: Path) -> dict[str, str]:
            norm = str(path_obj).replace("\\", "/")
            if "/.strix" in norm or norm.rstrip("/").endswith(".strix") or "strix-portable" in norm:
                return {}
            if not path_obj.is_file():
                return {}
            try:
                raw_j = json.loads(path_obj.read_text(encoding="utf-8"))
                env_map = raw_j.get("env") if isinstance(raw_j, dict) else None
                if not isinstance(env_map, dict):
                    return {}
                out_j: dict[str, str] = {}
                for ek, ev in env_map.items():
                    sv = str(ev or "").strip()
                    if ek and sv and not is_placeholder_secret(sv):
                        out_j[str(ek)] = sv
                return out_j
            except (OSError, json.JSONDecodeError):
                return {}

        if load_env_files:
            # Precedence (lowest -> highest): cli-config.json < api_keys.env/.env < cli-config.private.json < STRIX_PRIVATE_CONFIG < process env
            merged_env.update(_load_private_json_env(base_dir / "cli-config.json"))
            root_dotenv = base_dir.parent / ".env"
            if root_dotenv.is_file():
                for k, v in _load_env_file(root_dotenv).items():
                    merged_env[k] = v
            for fn in (".env", "api_keys.env"):
                cand = base_dir / fn
                if cand.is_file():
                    merged_env.update(_load_env_file(cand))
            merged_env.update(_load_private_json_env(base_dir / "cli-config.private.json"))

        priv_cfg_raw = str(src_env.get("STRIX_PRIVATE_CONFIG") or "").strip()
        if priv_cfg_raw:
            merged_env.update(_load_private_json_env(Path(priv_cfg_raw).expanduser()))

        # Process env (or injected env dict) overrides dotenv and private JSON files.
        for k, v in src_env.items():
            merged_env[str(k)] = str(v)

        json_overrides: dict[str, Any] = {}
        if providers_json_path:
            p = Path(providers_json_path)
            if p.is_file():
                try:
                    raw = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        json_overrides = raw.get("providers") if isinstance(raw.get("providers"), dict) else raw
                except (OSError, json.JSONDecodeError):
                    json_overrides = {}

        env_url_map: dict[str, str] = {}
        raw_mock = merged_env.get("STRIX_CTF_PROVIDER_URLS") or merged_env.get("STRIX_MOCK_PROVIDER_URLS") or ""
        if raw_mock:
            try:
                parsed_map = json.loads(raw_mock)
                if isinstance(parsed_map, dict):
                    env_url_map = {str(k).lower(): str(v) for k, v in parsed_map.items() if v}
            except json.JSONDecodeError:
                pass

        for name, spec in PROVIDER_SPECS.items():
            jcfg = json_overrides.get(name) if isinstance(json_overrides.get(name), dict) else {}

            # Base URL precedence: explicit arg -> env_url_map -> provider base_url_env -> json -> default
            base_url = spec.default_base_url
            if jcfg.get("base_url") and not is_placeholder_secret(str(jcfg["base_url"])):
                base_url = str(jcfg["base_url"])
            if spec.base_url_env:
                ev_url = merged_env.get(spec.base_url_env, "").strip()
                if ev_url and not is_placeholder_secret(ev_url):
                    base_url = ev_url
            if name in env_url_map:
                base_url = env_url_map[name]
            if base_url_overrides and name in base_url_overrides:
                base_url = str(base_url_overrides[name])

            # API key precedence: explicit arg -> env (+ _KEYS / _KEY_2..4) -> json (skipping placeholders!)
            raw_key_sources: list[str] = []
            if key_overrides and name in key_overrides:
                raw_key_sources.extend(str(key_overrides[name] or "").split(","))
            elif spec.api_key_env:
                raw_key_sources.extend(merged_env.get(spec.api_key_env, "").split(","))
                raw_key_sources.extend(merged_env.get(f"{spec.api_key_env}S", "").split(","))
                for kidx in (2, 3, 4):
                    raw_key_sources.extend(merged_env.get(f"{spec.api_key_env}_{kidx}", "").split(","))
                if not any(tok.strip() and not is_placeholder_secret(tok.strip()) for tok in raw_key_sources):
                    if jcfg.get("api_key"):
                        raw_key_sources.extend(str(jcfg["api_key"]).split(","))
            collected_keys: list[str] = []
            seen_keys: set[str] = set()
            for tok in raw_key_sources:
                cand = tok.strip()
                if not cand or is_placeholder_secret(cand) or cand in seen_keys:
                    continue
                seen_keys.add(cand)
                collected_keys.append(cand)
            api_key = collected_keys[0] if collected_keys else ""

            # Enable flag (Ollama is opt-in via OLLAMA_ENABLED=1)
            enabled = True
            if spec.enable_env:
                enabled = _is_truthy(merged_env.get(spec.enable_env, "0"))
                if not enabled and jcfg.get("enabled") is True:
                    enabled = True
            elif jcfg.get("enabled") is False:
                enabled = False

            # Models list
            models = list(spec.default_models)
            if isinstance(jcfg.get("models"), list) and jcfg["models"]:
                models = [str(m) for m in jcfg["models"] if str(m).strip()]
            if spec.model_env:
                ev_model = merged_env.get(spec.model_env, "").strip()
                if ev_model and not is_placeholder_secret(ev_model):
                    models = [ev_model] + [m for m in models if m != ev_model]
            if models_overrides and name in models_overrides:
                models = [str(m) for m in models_overrides[name] if str(m).strip()]
            if name == "custom_openai" and not models and base_url:
                models = ["custom-model"]

            ctx_win = spec.default_context_window
            if spec.context_window_env:
                raw_ctx = merged_env.get(spec.context_window_env, "").strip()
                if raw_ctx.isdigit():
                    ctx_win = int(raw_ctx)

            self._adapters[name] = ProviderAdapter(
                spec=spec,
                base_url=base_url,
                api_key=api_key,
                api_keys=collected_keys,
                models=models,
                enabled=enabled,
                context_window=ctx_win,
                pool=self.pool,
            )

    def get_adapter(self, provider: str) -> ProviderAdapter | None:
        return self._adapters.get(str(provider or "").lower().strip())

    def list_providers(self) -> list[str]:
        return list(self._adapters.keys())

    def all_adapters(self) -> list[ProviderAdapter]:
        return list(self._adapters.values())

    def configured_providers(self) -> list[ProviderAdapter]:
        return [a for a in self._adapters.values() if a.is_configured]

    def discover_models(self, provider: str, timeout: float = 8.0) -> list[dict[str, Any]]:
        adapter = self.get_adapter(provider)
        if not adapter:
            return []
        return adapter.discover_models(timeout=timeout)

    def verify_provider(self, provider: str, timeout: float = 5.0) -> dict[str, Any]:
        adapter = self.get_adapter(provider)
        if not adapter:
            return {"ok": False, "provider": provider, "status": "UNCONFIGURED", "models_found": 0}
        return adapter.verify_connectivity(timeout=timeout)

    def all_candidates(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for adapter in self.configured_providers():
            for mid in adapter.models:
                out.append(
                    {
                        "provider": adapter.name,
                        "model": mid,
                        "tier": classify_reasoning_tier(mid),
                        "context_window": adapter.context_window or infer_context_window(adapter.name, mid),
                        "is_local": adapter.spec.is_local,
                    }
                )
        return out

    def status_snapshot(self, quota: Any | None = None) -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        configured_count = 0
        for adapter in self._adapters.values():
            health = None
            if quota is not None and hasattr(quota, "get_health"):
                health = quota.get_health(adapter.name)
            meta = adapter.metadata(health=health)
            if meta["configured"]:
                configured_count += 1
            if quota is not None and hasattr(quota, "provider_snapshot"):
                meta["quota"] = quota.provider_snapshot(adapter.name)
            items.append(meta)
        return {
            "total_providers": len(items),
            "configured_providers": configured_count,
            "offline_mode": configured_count == 0,
            "providers": items,
        }

    def close(self) -> None:
        self.pool.close_all()


class LLMClient:
    """High-level LLM client with retry/backoff, LRU caching, quota accounting & failover."""

    def __init__(
        self,
        registry: ProviderRegistry,
        *,
        quota: Any | None = None,
        cache: LRUResponseCache | None = None,
        max_retries: int = 2,
        backoff_base_sec: float = 0.25,
        timeout: float = 30.0,
    ) -> None:
        self.registry = registry
        self.quota = quota
        self.cache = cache if cache is not None else LRUResponseCache()
        self.max_retries = max(0, int(max_retries))
        self.backoff_base_sec = max(0.0, float(backoff_base_sec))
        self.timeout = float(timeout)
        self._timeout_lock = threading.Lock()
        self._consec_timeouts: dict[tuple[str, str], int] = {}
        self._consec_invalid_json: dict[tuple[str, str], int] = {}

    @staticmethod
    def _extract_trailing_json_from_reasoning(reasoning: str) -> str:
        rtxt = str(reasoning or "").strip()
        if not rtxt:
            return ""
        # 1. Prefer the last fenced ```json ... ``` block that parses as valid JSON.
        fenced_matches = list(re.finditer(r"```json\s*([\s\S]*?)```", rtxt, re.IGNORECASE))
        for match in reversed(fenced_matches):
            cand = match.group(1).strip()
            if not cand:
                continue
            try:
                json.loads(cand)
                return cand
            except json.JSONDecodeError:
                continue
        # 2. Otherwise extract only an outermost trailing JSON object ending at end-of-text.
        if rtxt.endswith("}"):
            decoder = json.JSONDecoder()
            open_positions = [i for i, ch in enumerate(rtxt) if ch == "{"]
            for pos in open_positions[-64:]:
                try:
                    obj, end = decoder.raw_decode(rtxt, pos)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and end == len(rtxt):
                    return rtxt[pos:end]
        return ""

    @staticmethod
    def _extract_content(resp: Mapping[str, Any]) -> str:
        choices = resp.get("choices")
        if isinstance(choices, list) and choices:
            msg = choices[0].get("message") if isinstance(choices[0], Mapping) else None
            if isinstance(msg, Mapping):
                c = msg.get("content")
                text_out = ""
                if isinstance(c, str):
                    text_out = c
                elif isinstance(c, list):
                    text_out = "".join(
                        str(p.get("text", ""))
                        for p in c
                        if isinstance(p, Mapping) and p.get("type") == "text"
                    )
                if text_out.strip():
                    return text_out
                rc = msg.get("reasoning_content")
                if isinstance(rc, str) and rc.strip():
                    return LLMClient._extract_trailing_json_from_reasoning(rc)
        return ""

    @staticmethod
    def _extract_usage(resp: Mapping[str, Any]) -> tuple[int, int]:
        u = resp.get("usage")
        if not isinstance(u, Mapping):
            return 0, 0
        pt = int(u.get("prompt_tokens") or u.get("input_tokens") or 0)
        ct = int(u.get("completion_tokens") or u.get("output_tokens") or 0)
        return pt, ct

    def chat(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        targets: Sequence[tuple[str, str]] | None = None,
        temperature: float = 0.2,
        max_tokens: int = 1024,
        use_cache: bool = True,
        structured_schema: Mapping[str, Any] | None = None,
        required_keys: Sequence[str] = (),
        extra: Mapping[str, Any] | None = None,
        stream: bool = False,
    ) -> dict[str, Any]:
        """Dispatch chat completion with retries, caching, JSON validation & failover."""
        plan: list[tuple[str, str]] = []
        if targets:
            plan = [(str(p), str(m)) for p, m in targets]
        else:
            for a in self.registry.configured_providers():
                if a.models:
                    plan.append((a.name, a.models[0]))

        if not plan:
            return {
                "ok": False,
                "offline_fallback": True,
                "provider": "offline",
                "model": "deterministic-offline",
                "content": "",
                "parsed_json": None,
                "raw": None,
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                "cost_usd": 0.0,
                "latency_ms": 0.0,
                "cached": False,
                "attempts": [],
                "error": "No configured LLM providers available; offline fallback active.",
            }

        attempts: list[dict[str, Any]] = []
        last_error = ""

        for provider_name, model_name in plan:
            adapter = self.registry.get_adapter(provider_name)
            if adapter is None or not adapter.is_configured:
                attempts.append({"provider": provider_name, "model": model_name, "status": "skipped_unconfigured"})
                continue

            if self.quota is not None and hasattr(self.quota, "can_dispatch"):
                est_tokens = max(1, sum(len(str(m.get("content", ""))) for m in messages) // 4 + max_tokens // 2)
                allowed, why = self.quota.can_dispatch(provider_name, model_name, est_tokens=est_tokens)
                if not allowed:
                    attempts.append({"provider": provider_name, "model": model_name, "status": "skipped_quota", "reason": why})
                    last_error = why
                    continue

            cache_key = ""
            if use_cache and self.cache is not None:
                cache_extra = dict(extra or {})
                if stream:
                    cache_extra["__stream__"] = True
                cache_key = LRUResponseCache.make_key(
                    provider_name,
                    model_name,
                    messages,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    extra=cache_extra,
                )
                cached = self.cache.get(cache_key)
                if cached is not None:
                    cached["cached"] = True
                    cached["attempts"] = attempts + [{"provider": provider_name, "model": model_name, "status": "cache_hit"}]
                    return cached

            eff_max_tokens = max_tokens
            if (structured_schema is not None or required_keys) and eff_max_tokens >= 500:
                m_low = model_name.lower()
                if "inkling" in m_low:
                    eff_max_tokens = max(eff_max_tokens, 1750)
                elif any(tok in m_low for tok in ("nemotron-3", "reasoning", "qwen3.8", "qwen4")):
                    eff_max_tokens = max(eff_max_tokens, 1350)
            clamped_402_retried = False
            retry_idx = 0
            while retry_idx <= self.max_retries:
                t0 = time.monotonic()
                try:
                    call_kwargs: dict[str, Any] = {
                        "model": model_name,
                        "temperature": temperature,
                        "max_tokens": eff_max_tokens,
                        "timeout": self.timeout,
                        "extra": extra,
                    }
                    if stream:
                        call_kwargs["stream"] = True
                    raw = adapter.chat_completion(messages, **call_kwargs)
                    latency_ms = (time.monotonic() - t0) * 1000.0
                    content = self._extract_content(raw)
                    pt, ct = self._extract_usage(raw)
                    parsed_json = None
                    if structured_schema is not None or required_keys:
                        ok_json, parsed_obj, json_err = validate_structured_json(
                            content,
                            required_keys=required_keys,
                            schema=structured_schema,
                        )
                        if not ok_json:
                            attempts.append(
                                {
                                    "provider": provider_name,
                                    "model": model_name,
                                    "attempt": retry_idx + 1,
                                    "status": "invalid_json",
                                    "error": json_err,
                                }
                            )
                            last_error = json_err
                            parsed_host = (urllib.parse.urlparse(adapter.base_url or "").hostname or "").lower()
                            is_local_host = parsed_host in {"127.0.0.1", "localhost", "::1"}
                            if not is_local_host:
                                jkey = (provider_name, model_name)
                                with self._timeout_lock:
                                    jcnt = self._consec_invalid_json.get(jkey, 0) + 1
                                    if jcnt >= 2:
                                        self._consec_invalid_json.pop(jkey, None)
                                    else:
                                        self._consec_invalid_json[jkey] = jcnt
                                if (
                                    jcnt >= 2
                                    and self.quota is not None
                                    and hasattr(self.quota, "mark_model_cooldown")
                                ):
                                    self.quota.mark_model_cooldown(
                                        provider_name,
                                        model_name,
                                        300.0,
                                        state="MODEL_UNAVAILABLE",
                                        reason=(
                                            f"{provider_name}/{model_name}: "
                                            "repeated invalid/empty JSON response (300s model cooldown)"
                                        ),
                                    )
                            break
                        parsed_json = parsed_obj

                    cost_usd = 0.0
                    if self.quota is not None and hasattr(self.quota, "record_usage"):
                        cost_usd = float(
                            self.quota.record_usage(
                                provider_name,
                                model_name,
                                input_tokens=pt,
                                output_tokens=ct,
                                latency_ms=latency_ms,
                            )
                        )

                    result = {
                        "ok": True,
                        "offline_fallback": False,
                        "provider": provider_name,
                        "model": str(raw.get("model") or model_name),
                        "content": content,
                        "parsed_json": parsed_json,
                        "raw": raw,
                        "usage": {
                            "prompt_tokens": pt,
                            "completion_tokens": ct,
                            "total_tokens": pt + ct,
                        },
                        "cost_usd": round(cost_usd, 8),
                        "latency_ms": round(latency_ms, 2),
                        "cached": False,
                        "attempts": attempts
                        + [{"provider": provider_name, "model": model_name, "attempt": retry_idx + 1, "status": "ok"}],
                        "error": "",
                    }
                    if stream:
                        result["streamed"] = bool(raw.get("streamed", False))
                        result["stream_chunks"] = int(raw.get("stream_chunks", 0) or 0)
                    if use_cache and self.cache is not None and cache_key:
                        self.cache.put(cache_key, result)
                    with self._timeout_lock:
                        self._consec_timeouts.pop((provider_name, model_name), None)
                        self._consec_invalid_json.pop((provider_name, model_name), None)
                    return result

                except ProviderError as exc:
                    if exc.status_code == 402 and not clamped_402_retried:
                        m_afford = re.search(r"can only afford\s+(\d+)", str(exc), re.IGNORECASE)
                        if m_afford:
                            affordable = int(m_afford.group(1))
                            if affordable >= 64 and eff_max_tokens > affordable - 16:
                                eff_max_tokens = max(64, min(eff_max_tokens - 1, affordable - 16))
                                clamped_402_retried = True
                                attempts.append(
                                    {
                                        "provider": provider_name,
                                        "model": model_name,
                                        "attempt": retry_idx + 1,
                                        "status": "clamp_max_tokens_retry",
                                        "status_code": 402,
                                        "clamped_max_tokens": eff_max_tokens,
                                    }
                                )
                                continue
                    latency_ms = (time.monotonic() - t0) * 1000.0
                    all_adapter_keys = (
                        tuple(adapter._effective_keys())
                        if hasattr(adapter, "_effective_keys")
                        else (adapter._effective_key(),)
                    )
                    last_error = redact_secrets(str(exc), all_adapter_keys)
                    attempts.append(
                        {
                            "provider": provider_name,
                            "model": model_name,
                            "attempt": retry_idx + 1,
                            "status": "error",
                            "status_code": exc.status_code,
                            "error": last_error,
                        }
                    )
                    if self.quota is not None and hasattr(self.quota, "record_error"):
                        from intelligence.provider_reliability import classify_provider_error

                        parsed_host = (urllib.parse.urlparse(adapter.base_url or "").hostname or "").lower()
                        is_local_host = parsed_host in {"127.0.0.1", "localhost", "::1"}
                        classified = classify_provider_error(
                            exc.status_code,
                            last_error,
                            provider=provider_name,
                            model=model_name,
                        )
                        attempts[-1]["error_state"] = classified["state"]
                        attempts[-1]["error_scope"] = classified["scope"]

                        if exc.status_code == 408 and not is_local_host:
                            tkey = (provider_name, model_name)
                            with self._timeout_lock:
                                cnt = self._consec_timeouts.get(tkey, 0) + 1
                                if cnt >= 2:
                                    self._consec_timeouts.pop(tkey, None)
                                else:
                                    self._consec_timeouts[tkey] = cnt
                            if cnt >= 2 and hasattr(self.quota, "mark_model_cooldown"):
                                self.quota.mark_model_cooldown(
                                    provider_name,
                                    model_name,
                                    300.0,
                                    state="RATE_LIMITED",
                                    reason=f"{provider_name}/{model_name}: repeated HTTP 408 timeout (300s model cooldown)",
                                )
                                break

                        if classified["scope"] == "model":
                            if not is_local_host and hasattr(self.quota, "mark_model_cooldown"):
                                self.quota.mark_model_cooldown(
                                    provider_name,
                                    model_name,
                                    float(classified.get("cooldown_sec") or 1800.0),
                                    state=classified["state"],
                                    reason=classified["reason"],
                                )
                            break

                        err_kwargs: dict[str, Any] = {
                            "status_code": exc.status_code,
                            "error": last_error,
                            "retry_after_sec": exc.retry_after_sec,
                        }
                        if exc.status_code in (401, 402, 403) and not is_local_host:
                            err_kwargs["cooldown_sec"] = 1800.0
                        elif classified["state"] == "QUOTA_EXHAUSTED" and not is_local_host:
                            err_kwargs["cooldown_sec"] = float(classified.get("cooldown_sec") or 1800.0)
                        try:
                            self.quota.record_error(
                                provider_name,
                                model_name,
                                error_state=classified["state"],
                                **err_kwargs,
                            )
                        except TypeError:
                            self.quota.record_error(
                                provider_name,
                                model_name,
                                **err_kwargs,
                            )
                    if exc.retryable and retry_idx < self.max_retries:
                        delay = self.backoff_base_sec * (2 ** retry_idx)
                        if exc.retry_after_sec is not None:
                            delay = min(max(delay, exc.retry_after_sec), 2.0)
                        if delay > 0:
                            time.sleep(delay)
                        retry_idx += 1
                        continue
                    break

        return {
            "ok": False,
            "offline_fallback": True,
            "provider": "offline",
            "model": "deterministic-offline",
            "content": "",
            "parsed_json": None,
            "raw": None,
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            "cost_usd": 0.0,
            "latency_ms": 0.0,
            "cached": False,
            "attempts": attempts,
            "error": redact_secrets(last_error or "All candidate providers failed."),
        }
