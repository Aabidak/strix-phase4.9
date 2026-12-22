#!/usr/bin/env python3
"""
STRIX CTF — 8-State Provider Reliability Auditor & Error Classifier.

Classifies every one of the 14 STRIX CTF LLM provider adapters into exactly one of
8 canonical states without ever exposing raw API keys or claiming live verification
for unconfigured or mock-only endpoints:
  - CONFIGURED
  - AUTHENTICATED
  - AVAILABLE
  - RATE_LIMITED
  - QUOTA_EXHAUSTED
  - INVALID_CREDENTIALS
  - MODEL_UNAVAILABLE
  - NOT_CONFIGURED
"""
from __future__ import annotations

import datetime
import time
import urllib.parse
from typing import Any

PROVIDER_STATES: tuple[str, ...] = (
    "CONFIGURED",
    "AUTHENTICATED",
    "AVAILABLE",
    "RATE_LIMITED",
    "QUOTA_EXHAUSTED",
    "INVALID_CREDENTIALS",
    "MODEL_UNAVAILABLE",
    "NOT_CONFIGURED",
)

VERIFICATION_MODES: tuple[str, ...] = (
    "live_api_verified",
    "mock_only",
    "not_configured",
)

# Ordered longest-prefix-first so e.g. sk-or-v1- / sk-ant- match cleanly before shorter forms.
KNOWN_KEY_PREFIX_OWNERS: tuple[tuple[str, str, str], ...] = (
    ("sk-or-v1-", "openrouter", "sk-or-v1-*"),
    ("sk-ant-", "anthropic", "sk-ant-*"),
    ("nvapi-", "nvidia_nim", "nvapi-*"),
    ("gsk_", "groq", "gsk_*"),
    ("AIza", "gemini", "AIza*"),
    ("csk-", "cerebras", "csk-*"),
    ("hf_", "huggingface", "hf_*"),
    ("fw_", "fireworks", "fw_*"),
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_QUOTA_PHRASES: tuple[str, ...] = (
    "requires more credits",
    "insufficient_quota",
    "insufficient quota",
    "billing hard limit",
    "billing limit",
    "billing balance",
    "billing not active",
    "account is deactivated",
    "credit balance",
    "credits exhausted",
    "out of credits",
    "free_tier_requests",
)

_DAILY_QUOTA_MARKERS: tuple[str, ...] = (
    "per_day",
    "per day",
    "daily",
    "rpd",
    "free_tier_requests",
    "requests per day",
    "generate_requests_per_model_per_day",
)

_MODEL_UNAVAILABLE_PHRASES: tuple[str, ...] = (
    "model_not_found",
    "model not found",
    "does not exist",
    "no longer available",
    "model_decommissioned",
    "decommissioned",
    "deprecated",
    "terms acceptance",
    "model_terms_required",
    "accept the terms",
    "response modalities",
    "modalities",
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _is_loopback_url(url: str) -> bool:
    host = (urllib.parse.urlparse(str(url or "")).hostname or "").lower().strip()
    return host in _LOOPBACK_HOSTS


def _redact(text: Any, extra_secrets: tuple[str, ...] = ()) -> str:
    from intelligence.llm_providers import redact_secrets

    return redact_secrets(text, extra_secrets)


def detect_key_prefix_mismatch(provider: str, api_key: str) -> str | None:
    """Detect incompatible API-key prefix for a provider without ever returning the raw key."""
    prov = str(provider or "").lower().strip()
    key = str(api_key or "").strip()
    if not prov or not key or prov in ("custom_openai", "ollama"):
        return None
    for prefix, owner, redacted_label in KNOWN_KEY_PREFIX_OWNERS:
        if key.startswith(prefix):
            if prov != owner:
                return f"key prefix belongs to {owner} ({redacted_label}), incompatible with {prov}"
            return None
    return None


def classify_provider_error(
    status_code: int,
    error_text: str,
    provider: str = "",
    model: str = "",
) -> dict[str, str]:
    """Classify a provider HTTP/runtime error into a canonical reliability state & scope.

    Returns dict[str, str] with keys:
      state, scope, cooldown_sec, quota_kind, reason
    """
    code = int(status_code or 0)
    prov = str(provider or "").lower().strip()
    mod = str(model or "").strip()
    safe_text = _redact(error_text or "")
    low = safe_text.lower()
    target_label = f"{prov}/{mod}" if (prov and mod) else (prov or mod or "provider")

    # 1. Quota exhaustion (HTTP 402 or explicit quota/credit/billing/daily exhaustion).
    has_exceeded_quota = "exceeded your current quota" in low and any(
        tok in low
        for tok in ("quota", "credit", "credits", "billing", "free_tier_requests", "per_day", "per day", "daily")
    )
    if code == 402 or any(tok in low for tok in _QUOTA_PHRASES) or has_exceeded_quota:
        is_per_day = any(tok in low for tok in _DAILY_QUOTA_MARKERS)
        quota_kind = "per_day" if is_per_day else "credit_cap"
        if code == 402 or prov == "openrouter":
            detail = (
                "OpenRouter HTTP 402 credit cap: requested max_tokens may exceed remaining credit balance "
                "or account credits are exhausted; lower max_tokens or top up credits"
                if prov == "openrouter" or "max_tokens" in low or "more credits" in low
                else "HTTP 402 credit cap or billing balance exhausted"
            )
            return {
                "state": "QUOTA_EXHAUSTED",
                "scope": "provider",
                "cooldown_sec": "1800",
                "quota_kind": quota_kind,
                "reason": f"{target_label}: {detail} ({quota_kind})",
            }
        q_scope = "model" if (mod and "per_model" in low) else "provider"
        return {
            "state": "QUOTA_EXHAUSTED",
            "scope": q_scope,
            "cooldown_sec": "1800",
            "quota_kind": quota_kind,
            "reason": f"{target_label}: quota exhausted ({quota_kind}): {safe_text[:180]}",
        }

    # 2. Model-scoped unavailability on terms acceptance / 403 model gate.
    if code == 403 and any(tok in low for tok in ("terms acceptance", "model_terms_required", "accept the terms")):
        return {
            "state": "MODEL_UNAVAILABLE",
            "scope": "model",
            "cooldown_sec": "1800",
            "quota_kind": "none",
            "reason": f"{target_label}: model requires terms acceptance (isolated to model): {safe_text[:160]}",
        }

    # 3. Authentication / authorization failure (provider-scoped, 1800s cooldown).
    if code in (401, 403):
        return {
            "state": "INVALID_CREDENTIALS",
            "scope": "provider",
            "cooldown_sec": "1800",
            "quota_kind": "none",
            "reason": f"{target_label}: HTTP {code} invalid or unauthorized credentials: {safe_text[:180]}",
        }

    # 4. Model-scoped unavailability (404 / 410 / retired / terms / modalities) — NEVER poison siblings!
    if code in (404, 410) or any(tok in low for tok in _MODEL_UNAVAILABLE_PHRASES):
        return {
            "state": "MODEL_UNAVAILABLE",
            "scope": "model",
            "cooldown_sec": "1800",
            "quota_kind": "none",
            "reason": f"{target_label}: model unavailable (isolated to model): {safe_text[:180]}",
        }

    # 5. Transient RPM/TPM rate limiting (respects Retry-After with bounded backoff).
    if code == 429:
        if "rate limit reached for model" in low:
            if any(tok in low for tok in ("per day", "(tpd)", "(rpd)", "tokens per day", "requests per day")):
                return {
                    "state": "QUOTA_EXHAUSTED",
                    "scope": "model",
                    "cooldown_sec": "1800",
                    "quota_kind": "per_day",
                    "reason": f"{target_label}: daily model quota reached (isolated to model): {safe_text[:180]}",
                }
            return {
                "state": "RATE_LIMITED",
                "scope": "model",
                "cooldown_sec": "15",
                "quota_kind": "transient_rpm_tpm",
                "reason": f"{target_label}: transient HTTP 429 model rate limit; isolated short cooldown",
            }
        return {
            "state": "RATE_LIMITED",
            "scope": "provider",
            "cooldown_sec": "30",
            "quota_kind": "transient_rpm_tpm",
            "reason": f"{target_label}: transient HTTP 429 rate limit; respect Retry-After with bounded backoff",
        }

    # 6. Other transient/runtime errors stay provider-scoped without fabricating an auth/quota failure.
    return {
        "state": "CONFIGURED",
        "scope": "provider",
        "cooldown_sec": "30",
        "quota_kind": "none",
        "reason": f"{target_label}: HTTP {code} transient error: {safe_text[:180]}",
    }


def _infer_state_from_quota(provider: str, quota: Any | None) -> tuple[str, str]:
    """Read any already-recorded reliability state from QuotaIntelligence without probing."""
    if quota is None or not hasattr(quota, "provider_snapshot"):
        return "", ""
    snap = quota.provider_snapshot(provider)
    last_err = str(snap.get("last_error") or "")
    last_code = int(snap.get("last_status_code") or 0)
    last_state = str(snap.get("last_state") or "")
    cooldown_rem = float(snap.get("cooldown_remaining_sec") or 0.0)
    if cooldown_rem > 0.0:
        if last_state in PROVIDER_STATES and last_state != "CONFIGURED":
            return last_state, last_err
        if last_code or last_err:
            classified = classify_provider_error(last_code, last_err, provider=provider)
            if classified["scope"] == "provider" and classified["state"] in PROVIDER_STATES:
                return classified["state"], classified["reason"]
    return "", ""


def _build_remediation(
    provider: str,
    state: str,
    *,
    api_key_env: str = "",
    prefix_mismatch: str | None = None,
) -> str:
    """Return a concise, secret-free remediation hint for a provider audit entry."""
    prov = str(provider or "").lower().strip()
    env_var = str(api_key_env or "").strip() or f"{prov.upper()}_API_KEY"
    if state == "AVAILABLE":
        return ""
    if state == "NOT_CONFIGURED":
        if prov == "ollama":
            return "Set OLLAMA_ENABLED=1 (and ensure Ollama is running at OLLAMA_BASE_URL) to enable local inference."
        if prov == "custom_openai":
            return "Set CUSTOM_OPENAI_BASE_URL (and optionally CUSTOM_OPENAI_API_KEY / CUSTOM_OPENAI_MODEL) in config/api_keys.env."
        return f"Set {env_var} in config/api_keys.env."
    if state == "INVALID_CREDENTIALS":
        if prefix_mismatch:
            expected_hint = "sk-*" if prov == "openai" else f"a valid {prov}"
            for prefix, owner, label in KNOWN_KEY_PREFIX_OWNERS:
                if owner == prov:
                    expected_hint = label
                    break
            return (
                f"Unset inherited shell {env_var} or configure a valid {expected_hint} key "
                f"in config/api_keys.env."
            )
        return f"Verify or rotate {env_var} in config/api_keys.env (provider rejected credentials)."
    if state == "QUOTA_EXHAUSTED":
        return "Top up credits, wait for daily quota reset, or lower max_tokens (for HTTP 402 credit caps)."
    if state == "RATE_LIMITED":
        return "Wait for rate-limit reset (respect Retry-After), reduce concurrency, or fail over to another provider."
    if state == "MODEL_UNAVAILABLE":
        return "Switch to an active model from /models discovery (404/410/gated models are isolated on cooldown)."
    if state == "AUTHENTICATED":
        return "Discovery succeeded, but no chat candidate models were available to probe; configure an active chat model."
    return "Run with live_probe=True or check network reachability to verify endpoint availability."


def audit_all_providers(
    registry: Any | None = None,
    quota: Any | None = None,
    *,
    live_probe: bool = False,
    timeout: float = 8.0,
    max_models_to_probe: int = 3,
) -> dict[str, Any]:
    """Audit all 14 STRIX CTF provider adapters into the 8 canonical PROVIDER_STATES.

    `verification_mode` is set to `"live_api_verified"` ONLY when a remote (non-loopback)
    API endpoint was actually probed during this call. Unconfigured adapters are labeled
    `"not_configured"`, and unprobed or loopback/local checks are labeled `"mock_only"`.
    """
    from intelligence.llm_providers import ALL_PROVIDER_NAMES, PROVIDER_SPECS, ProviderError, ProviderRegistry

    owns_registry = registry is None
    reg = registry if registry is not None else ProviderRegistry()
    try:
        state_counts: dict[str, int] = {st: 0 for st in PROVIDER_STATES}
        providers_out: dict[str, dict[str, Any]] = {}
        configured_count = 0
        authenticated_count = 0
        available_count = 0
        any_live_remote_probe = False
        any_configured_mock_check = False

        for pname in ALL_PROVIDER_NAMES:
            adapter = reg.get_adapter(pname)
            if adapter is None or not adapter.is_configured:
                spec_env = adapter.spec.api_key_env if adapter is not None else (
                    PROVIDER_SPECS[pname].api_key_env if pname in PROVIDER_SPECS else ""
                )
                entry = {
                    "provider": pname,
                    "state": "NOT_CONFIGURED",
                    "verification_mode": "not_configured",
                    "configured": False,
                    "authenticated": False,
                    "available": False,
                    "is_local": bool(adapter.spec.is_local) if adapter is not None else (pname == "ollama"),
                    "models_discovered": 0,
                    "tested_models": [],
                    "available_models": [],
                    "unavailable_models": [],
                    "key_prefix_mismatch": None,
                    "diagnostic_notes": ["provider not configured (missing key/URL or disabled)"],
                    "remediation": _build_remediation(pname, "NOT_CONFIGURED", api_key_env=spec_env),
                    "latency_ms": 0.0,
                }
                state_counts["NOT_CONFIGURED"] += 1
                providers_out[pname] = entry
                continue

            configured_count += 1
            eff_key = adapter._effective_key()
            prefix_mismatch = detect_key_prefix_mismatch(pname, eff_key) if eff_key else None
            is_loopback = _is_loopback_url(adapter.base_url)
            notes: list[str] = []
            if prefix_mismatch:
                notes.append(prefix_mismatch)

            tested_models: list[dict[str, Any]] = []
            available_models: list[str] = []
            unavailable_models: list[str] = []
            models_discovered = 0
            latency_ms = 0.0
            authenticated = False
            available = False
            state = "CONFIGURED"
            ver_mode = "mock_only"

            if prefix_mismatch:
                state = "INVALID_CREDENTIALS"
                any_configured_mock_check = True
                if quota is not None and not is_loopback and hasattr(quota, "mark_cooldown"):
                    quota.mark_cooldown(pname, 1800.0, reason=prefix_mismatch)
            elif not live_probe:
                any_configured_mock_check = True
                q_state, q_note = _infer_state_from_quota(pname, quota)
                if q_state:
                    state = q_state
                    if q_state in ("QUOTA_EXHAUSTED", "RATE_LIMITED", "MODEL_UNAVAILABLE"):
                        authenticated = True
                    if q_note:
                        notes.append(_redact(q_note, (eff_key,)))
                else:
                    notes.append("configured locally; live_probe=False (not probed against remote API)")
            else:
                ver_mode = "mock_only" if (is_loopback or adapter.spec.is_local) else "live_api_verified"
                if ver_mode == "live_api_verified":
                    any_live_remote_probe = True
                else:
                    any_configured_mock_check = True

                t0 = time.monotonic()
                discovered_ids: list[str] = []
                discovery_failed_fatal = False
                try:
                    found = adapter.discover_models(timeout=timeout)
                    latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
                    discovered_ids = [str(item.get("id") or "").strip() for item in found if item.get("id")]
                    models_discovered = len(discovered_ids)
                    authenticated = True
                    state = "AUTHENTICATED"
                    notes.append(f"model discovery ok ({models_discovered} models)")
                except ProviderError as exc:
                    latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
                    safe_err = _redact(str(exc), (eff_key,))
                    classified = classify_provider_error(exc.status_code, safe_err, provider=pname)
                    notes.append(classified["reason"])
                    if classified["state"] == "INVALID_CREDENTIALS":
                        state = "INVALID_CREDENTIALS"
                        authenticated = False
                        discovery_failed_fatal = True
                    elif classified["state"] == "QUOTA_EXHAUSTED":
                        state = "QUOTA_EXHAUSTED"
                        authenticated = True
                        discovery_failed_fatal = True
                    elif classified["state"] == "RATE_LIMITED":
                        state = "RATE_LIMITED"
                        authenticated = True
                        discovery_failed_fatal = True
                    elif exc.status_code == 404:
                        notes.append("discovery endpoint returned HTTP 404; attempting direct model probe")
                    else:
                        state = "CONFIGURED"
                        if exc.status_code == 0:
                            # Network unreachable: cannot confirm live remote response
                            ver_mode = "mock_only"
                        discovery_failed_fatal = True

                if not discovery_failed_fatal:
                    non_chat_markers = (
                        "whisper",
                        "orpheus",
                        "tts",
                        "prompt-guard",
                        "safeguard",
                        "image",
                        "embed",
                        "rerank",
                        "moderation",
                        "audio",
                        "dall-e",
                        "sora",
                        "veo",
                        "imagen",
                        "aqa",
                        "lyria",
                        "nemoguard",
                        "safety-guard",
                        "nemoretriever",
                        "embedqa",
                        "nvclip",
                        "gliner",
                        "video-detector",
                        "ising-calibration",
                        "riva-translate",
                    )
                    preferred_order = (
                        (list(getattr(adapter.spec, "default_models", ()) or ()) + list(adapter.models) + discovered_ids)
                        if discovered_ids
                        else list(adapter.models)
                    )
                    discovered_norm = (
                        {d for d in discovered_ids}
                        | {d.removeprefix("models/") for d in discovered_ids}
                    )
                    probe_candidates: list[str] = []
                    for mid in preferred_order:
                        clean_m = str(mid or "").strip()
                        if not clean_m or clean_m in probe_candidates:
                            continue
                        low_m = clean_m.lower()
                        if any(tok in low_m for tok in non_chat_markers):
                            continue
                        if (
                            discovered_ids
                            and clean_m not in discovered_norm
                            and clean_m.removeprefix("models/") not in discovered_norm
                        ):
                            # Skip static defaults not advertised by this live account's /models endpoint
                            continue
                        probe_candidates.append(clean_m)
                        if len(probe_candidates) >= max(1, int(max_models_to_probe)):
                            break

                    if not probe_candidates:
                        notes.append("no candidate models available to probe")
                    else:
                        for mid in probe_candidates:
                            mt0 = time.monotonic()
                            try:
                                adapter.chat_completion(
                                    [{"role": "user", "content": "Reply with OK."}],
                                    model=mid,
                                    temperature=0.0,
                                    max_tokens=16,
                                    timeout=timeout,
                                )
                                mlat = round((time.monotonic() - mt0) * 1000.0, 2)
                                authenticated = True
                                available = True
                                available_models.append(mid)
                                tested_models.append(
                                    {"model": mid, "state": "AVAILABLE", "latency_ms": mlat, "note": "ok"}
                                )
                            except ProviderError as exc:
                                mlat = round((time.monotonic() - mt0) * 1000.0, 2)
                                safe_err = _redact(str(exc), (eff_key,))
                                classified = classify_provider_error(
                                    exc.status_code,
                                    safe_err,
                                    provider=pname,
                                    model=mid,
                                )
                                m_state = classified["state"]
                                tested_models.append(
                                    {
                                        "model": mid,
                                        "state": m_state,
                                        "status_code": exc.status_code,
                                        "latency_ms": mlat,
                                        "note": classified["reason"],
                                    }
                                )
                                if m_state == "MODEL_UNAVAILABLE":
                                    unavailable_models.append(mid)
                                    authenticated = True
                                    notes.append(classified["reason"])
                                    if quota is not None and hasattr(quota, "mark_model_cooldown"):
                                        quota.mark_model_cooldown(
                                            pname,
                                            mid,
                                            float(classified.get("cooldown_sec") or 1800.0),
                                            state="MODEL_UNAVAILABLE",
                                            reason=classified["reason"],
                                        )
                                    continue
                                if m_state == "INVALID_CREDENTIALS":
                                    state = "INVALID_CREDENTIALS"
                                    authenticated = False
                                    notes.append(classified["reason"])
                                    break
                                if m_state == "QUOTA_EXHAUSTED":
                                    state = "QUOTA_EXHAUSTED"
                                    authenticated = True
                                    notes.append(classified["reason"])
                                    break
                                if m_state == "RATE_LIMITED":
                                    state = "RATE_LIMITED"
                                    authenticated = True
                                    notes.append(classified["reason"])
                                    break
                                notes.append(classified["reason"])

                        if available_models:
                            state = "AVAILABLE"
                        elif state not in ("INVALID_CREDENTIALS", "QUOTA_EXHAUSTED", "RATE_LIMITED"):
                            if unavailable_models and len(unavailable_models) == len(tested_models):
                                state = "MODEL_UNAVAILABLE"

            if authenticated:
                authenticated_count += 1
            if available:
                available_count += 1
            state_counts[state] = state_counts.get(state, 0) + 1

            providers_out[pname] = {
                "provider": pname,
                "state": state,
                "verification_mode": ver_mode,
                "configured": True,
                "authenticated": authenticated,
                "available": available,
                "is_local": bool(adapter.spec.is_local),
                "models_discovered": models_discovered,
                "tested_models": tested_models,
                "available_models": available_models,
                "unavailable_models": unavailable_models,
                "key_prefix_mismatch": prefix_mismatch,
                "diagnostic_notes": [_redact(n, (eff_key,)) for n in notes],
                "remediation": _redact(
                    _build_remediation(
                        pname,
                        state,
                        api_key_env=adapter.spec.api_key_env,
                        prefix_mismatch=prefix_mismatch,
                    ),
                    (eff_key,),
                ),
                "latency_ms": latency_ms,
            }

        if any_live_remote_probe:
            overall_mode = "live_api_verified"
        elif any_configured_mock_check:
            overall_mode = "mock_only"
        else:
            overall_mode = "not_configured"

        return {
            "timestamp_utc": _utc_now(),
            "live_probe": bool(live_probe),
            "verification_mode": overall_mode,
            "total_providers": len(ALL_PROVIDER_NAMES),
            "configured_count": configured_count,
            "authenticated_count": authenticated_count,
            "available_count": available_count,
            "state_counts": state_counts,
            "providers": providers_out,
        }
    finally:
        if owns_registry:
            reg.close()
