#!/usr/bin/env python3
"""
STRIX CTF — Context-, Budget-, Time- & Profiler-Aware Model Router.

Selects a single optimal (provider, model) + bounded fallback chain (never broadcasting
every challenge to all models) using:
  - Challenge category
  - Difficulty (Beginner .. Titan)
  - Artifact complexity (0.0 .. 1.0)
  - Required reasoning depth (0.0 .. 1.0)
  - Context tokens needed
  - Live provider health & quota availability (QuotaIntelligence)
  - 12-metric empirical score (ModelPerformanceProfiler)
  - Remaining competition time (time_remaining_sec) & token budget
  - 5 OperatingProfiles: FAST | BALANCED | DEEP | COMPETITION | LEARNING
"""
from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from intelligence.contracts import ModelDecision, OperatingProfile
from intelligence.llm_providers import (
    LLMClient,
    ProviderRegistry,
    classify_reasoning_tier,
    infer_context_window,
)
from intelligence.model_profiler import ModelPerformanceProfiler
from intelligence.quota_intelligence import (
    HEALTH_DEGRADED,
    HEALTH_HEALTHY,
    QuotaIntelligence,
)

DIFFICULTY_RANK: dict[str, int] = {
    "beginner": 1,
    "trivial": 1,
    "easy": 2,
    "intermediate": 3,
    "medium": 3,
    "hard": 4,
    "advanced": 4,
    "insane": 5,
    "elite": 5,
    "titan": 5,
}

_TIER_ORDER: dict[str, int] = {
    "tier_1_fast": 1,
    "tier_2_balanced": 2,
    "tier_3_deep_math_code": 3,
}

_DEEP_CATEGORIES = frozenset(
    {
        "cryptography",
        "crypto",
        "reverse_engineering",
        "rev",
        "reverse",
        "binary_exploitation",
        "pwn",
        "programming_algorithmic",
        "algo",
    }
)

_HIGH_TOKEN_MARKER_RX = re.compile(r"(?:^|[-_/.:])(?:120b|oss)(?:$|[-_/.:])", re.IGNORECASE)
_THINKING_MARKER_RX = re.compile(
    r"(?:^|[-_/.:])(?:120b|oss|thinking|reasoner|qwq|intellect-\d+)(?:$|[-_/.:])"
    r"|deepseek-r1|gpt-oss|nemotron-3\.5|nemotron-3|inkling-2|qwen4|kimi-k3",
    re.IGNORECASE,
)


def is_thinking_model_name(model: str) -> bool:
    """Return True if model name matches known thinking/high-token model markers."""
    m = str(model or "").lower().strip()
    return bool(_THINKING_MARKER_RX.search(m))


def _has_high_token_thinking_marker(model: str) -> bool:
    m = str(model or "").lower().strip()
    return ("120b" in m) or ("gpt-oss" in m) or bool(_HIGH_TOKEN_MARKER_RX.search(m))


def _normalize_profile(profile: OperatingProfile | str | None) -> OperatingProfile:
    if isinstance(profile, OperatingProfile):
        return profile
    raw = str(profile or "BALANCED").upper().strip()
    try:
        return OperatingProfile(raw)
    except ValueError:
        return OperatingProfile.BALANCED


def _difficulty_value(difficulty: str | None) -> int:
    return DIFFICULTY_RANK.get(str(difficulty or "intermediate").lower().strip(), 3)


def _desired_tier(
    *,
    category: str,
    diff_rank: int,
    artifact_complexity: float,
    reasoning_depth: float,
    profile: OperatingProfile,
    time_remaining_sec: float | None,
    token_budget: int | None,
) -> tuple[str, str]:
    """Return (desired_tier, rationale_fragment)."""
    cat = str(category or "").lower().strip()
    is_deep_cat = cat in _DEEP_CATEGORIES
    if profile == OperatingProfile.FAST:
        return "tier_1_fast", "FAST profile prioritizes low latency"
    if profile == OperatingProfile.DEEP:
        return "tier_3_deep_math_code", "DEEP profile prioritizes maximum reasoning depth"
    if profile == OperatingProfile.LEARNING:
        if diff_rank >= 5 or reasoning_depth >= 0.85:
            return "tier_2_balanced", "LEARNING profile uses balanced clarity for advanced topic"
        return "tier_2_balanced", "LEARNING profile favors clear structured explanations"
    if profile == OperatingProfile.COMPETITION:
        if time_remaining_sec is not None and time_remaining_sec < 180:
            return "tier_1_fast", f"COMPETITION time pressure ({int(time_remaining_sec)}s left)"
        if token_budget is not None and token_budget < 4000:
            return "tier_1_fast", f"COMPETITION tight token budget ({token_budget} tokens)"
        if diff_rank >= 4 or is_deep_cat or reasoning_depth >= 0.75:
            return "tier_3_deep_math_code", "COMPETITION escalating high-value/hard challenge"
        return "tier_2_balanced", "COMPETITION balanced speed-accuracy trade-off"

    # BALANCED
    if diff_rank >= 4 or artifact_complexity >= 0.75 or reasoning_depth >= 0.75 or (is_deep_cat and diff_rank >= 3):
        return "tier_3_deep_math_code", "BALANCED escalated for hard/deep reasoning task"
    if diff_rank <= 1 and artifact_complexity <= 0.35 and reasoning_depth <= 0.35:
        return "tier_1_fast", "BALANCED downgraded to fast tier for beginner/low-complexity task"
    return "tier_2_balanced", "BALANCED standard tier selection"


class ModelRouter:
    """Single-target intelligent model router with bounded failover & offline fallback."""

    def __init__(
        self,
        registry: ProviderRegistry,
        *,
        quota: QuotaIntelligence | None = None,
        profiler: ModelPerformanceProfiler | None = None,
        client: LLMClient | None = None,
    ) -> None:
        self.registry = registry
        self.quota = quota if quota is not None else QuotaIntelligence()
        self.profiler = profiler if profiler is not None else ModelPerformanceProfiler()
        self.client = client if client is not None else LLMClient(registry, quota=self.quota)
        self.quota.sync_registry(self.registry)

    def _estimate_cost(
        self,
        provider: str,
        model: str,
        context_tokens_needed: int,
        profile: OperatingProfile,
    ) -> float:
        out_est = {
            OperatingProfile.FAST: 350,
            OperatingProfile.BALANCED: 700,
            OperatingProfile.DEEP: 1800,
            OperatingProfile.COMPETITION: 600,
            OperatingProfile.LEARNING: 1000,
        }[profile]
        return self.quota.estimate_cost(provider, model, context_tokens_needed, out_est)

    def route_challenge(
        self,
        *,
        category: str = "miscellaneous",
        difficulty: str = "Intermediate",
        artifact_complexity: float = 0.5,
        reasoning_depth: float | None = None,
        context_tokens_needed: int = 4096,
        profile: OperatingProfile | str = OperatingProfile.BALANCED,
        time_remaining_sec: float | None = None,
        token_budget: int | None = None,
        preferred_provider: str | None = None,
        preferred_model: str | None = None,
        excluded: Sequence[tuple[str, str]] = (),
        max_fallbacks: int = 7,
        use_token_calibration: bool = True,
    ) -> ModelDecision:
        """Choose the single optimal model + bounded fallback chain for a challenge."""
        prof = _normalize_profile(profile)
        diff_rank = _difficulty_value(difficulty)
        art_c = max(0.0, min(1.0, float(artifact_complexity)))
        r_depth = (
            max(0.0, min(1.0, float(reasoning_depth)))
            if reasoning_depth is not None
            else min(1.0, 0.15 + 0.16 * diff_rank + 0.20 * art_c)
        )
        ctx_needed = max(256, int(context_tokens_needed or 4096))
        excluded_set = {(str(p).lower(), str(m)) for p, m in (excluded or ())}
        self.quota.sync_registry(self.registry)

        target_tier, tier_reason = _desired_tier(
            category=category,
            diff_rank=diff_rank,
            artifact_complexity=art_c,
            reasoning_depth=r_depth,
            profile=prof,
            time_remaining_sec=time_remaining_sec,
            token_budget=token_budget,
        )
        target_tier_num = _TIER_ORDER[target_tier]

        all_cands = self.registry.all_candidates()
        dispatchable: list[dict[str, Any]] = []
        for cand in all_cands:
            pkey = (cand["provider"].lower(), cand["model"])
            if pkey in excluded_set:
                continue
            ok, _ = self.quota.can_dispatch(cand["provider"], cand["model"], est_tokens=ctx_needed)
            if not ok:
                continue
            dispatchable.append(cand)

        if not dispatchable:
            return ModelDecision(
                provider="offline",
                model="deterministic-offline",
                tier="offline",
                profile=prof.value,
                reason=f"No healthy configured providers available ({tier_reason}); engaging deterministic offline fallback.",
                estimated_cost_usd=0.0,
                context_window=0,
                fallback_chain=[],
                empirical_score=0.0,
                offline_fallback=True,
            )

        # Prefer models meeting required context window; if none fit, keep largest available.
        ctx_fit = [c for c in dispatchable if int(c["context_window"]) >= ctx_needed]
        pool = ctx_fit if ctx_fit else sorted(dispatchable, key=lambda x: -int(x["context_window"]))

        cat_norm = str(category or "").lower().strip().replace(" ", "_").replace("-", "_")
        is_deep_specialty = (prof == OperatingProfile.DEEP) or (
            cat_norm in _DEEP_CATEGORIES and diff_rank >= 4 and r_depth >= 0.75
        )
        has_15d = hasattr(self.profiler, "get_15d_profile")

        cand_stats: dict[tuple[str, str], dict[str, Any]] = {}
        if use_token_calibration and has_15d:
            for cand in pool:
                pkey = (cand["provider"].lower(), cand["model"])
                p15 = self.profiler.get_15d_profile(cand["provider"], cand["model"])
                summ = p15.get("summary") or {}
                n_samp = int(summ.get("total_samples") or 0)
                mean_tok = float(summ.get("mean_total_tokens") or 0.0) if n_samp > 0 else 0.0
                pass_rate = float(summ.get("overall_pass_rate") or 0.0) if n_samp > 0 else None
                cand_stats[pkey] = {
                    "samples": n_samp,
                    "mean_tokens": mean_tok,
                    "pass_rate": pass_rate,
                    "dims": p15.get("dimensions") or {},
                    "is_high_token_thinking": (mean_tok > 700.0) or _has_high_token_thinking_marker(cand["model"]),
                }
        else:
            for cand in pool:
                pkey = (cand["provider"].lower(), cand["model"])
                cand_stats[pkey] = {
                    "samples": 0,
                    "mean_tokens": 0.0,
                    "pass_rate": None,
                    "dims": {},
                    "is_high_token_thinking": _has_high_token_thinking_marker(cand["model"]),
                }

        pref_p = str(preferred_provider or "").lower().strip()
        pref_m = str(preferred_model or "").strip()

        scored: list[tuple[float, dict[str, Any], float, float, float]] = []
        for cand in pool:
            prov = cand["provider"]
            mod = cand["model"]
            pkey = (prov.lower(), mod)
            tier = cand.get("tier") or classify_reasoning_tier(mod)
            tier_num = _TIER_ORDER.get(tier, 2)
            ctx_win = int(cand.get("context_window") or infer_context_window(prov, mod))
            est_cost = self._estimate_cost(prov, mod, ctx_needed, prof)
            emp_score = self.profiler.score_model(prov, mod, category=category, profile=prof)
            health = self.quota.get_health(prov)

            # Tier alignment score (0..1)
            tier_dist = abs(tier_num - target_tier_num)
            tier_fit = 1.0 if tier_dist == 0 else (0.55 if tier_dist == 1 else 0.20)
            if prof == OperatingProfile.DEEP and tier_num > target_tier_num:
                tier_fit = 1.0
            if prof == OperatingProfile.FAST and tier_num < target_tier_num:
                tier_fit = 1.0

            # Cost efficiency score (0..1)
            cost_score = 1.0 / (1.0 + (est_cost / 0.02))
            if token_budget is not None and token_budget < 8000 and est_cost > 0.01:
                cost_score *= 0.5

            # Health score
            health_score = 1.0 if health == HEALTH_HEALTHY else (0.65 if health == HEALTH_DEGRADED else 0.2)

            # Context margin score (avoid wasting huge models when unneeded or starving tight ones)
            ctx_score = 1.0 if ctx_win >= ctx_needed else max(0.1, ctx_win / float(ctx_needed))

            if prof == OperatingProfile.FAST:
                final = 0.36 * emp_score + 0.34 * tier_fit + 0.16 * cost_score + 0.10 * health_score + 0.04 * ctx_score
            elif prof == OperatingProfile.DEEP:
                final = 0.44 * emp_score + 0.34 * tier_fit + 0.04 * cost_score + 0.10 * health_score + 0.08 * ctx_score
            elif prof == OperatingProfile.COMPETITION:
                final = 0.40 * emp_score + 0.28 * tier_fit + 0.14 * cost_score + 0.12 * health_score + 0.06 * ctx_score
            elif prof == OperatingProfile.LEARNING:
                final = 0.42 * emp_score + 0.24 * tier_fit + 0.16 * cost_score + 0.10 * health_score + 0.08 * ctx_score
            else:
                final = 0.40 * emp_score + 0.28 * tier_fit + 0.12 * cost_score + 0.12 * health_score + 0.08 * ctx_score

            # Soft token-consumption calibration: penalize high-token thinking models (>700 mean tokens/call
            # or "120b"/"oss" markers) inside FAST, BALANCED, and non-deep COMPETITION when a faster
            # low-token candidate achieves equal or higher empirical correctness.
            tok_penalty = 0.0
            cinfo = cand_stats[pkey]
            if (
                use_token_calibration
                and cinfo["is_high_token_thinking"]
                and prof in (OperatingProfile.FAST, OperatingProfile.BALANCED, OperatingProfile.COMPETITION)
                and not is_deep_specialty
            ):
                this_pr = cinfo["pass_rate"]
                fast_peer_ok = False
                for ok_key, ok_info in cand_stats.items():
                    if ok_key == pkey or ok_info["is_high_token_thinking"]:
                        continue
                    peer_pr = ok_info["pass_rate"]
                    if this_pr is None or peer_pr is None or peer_pr >= (this_pr - 0.02):
                        fast_peer_ok = True
                        break
                if fast_peer_ok:
                    base_pen = {
                        OperatingProfile.FAST: 0.14,
                        OperatingProfile.BALANCED: 0.14,
                        OperatingProfile.COMPETITION: 0.12,
                    }[prof]
                    excess_ratio = max(0.0, (cinfo["mean_tokens"] - 700.0) / 1400.0)
                    tok_penalty = min(0.24, base_pen + 0.08 * min(1.0, excess_ratio))
                    final -= tok_penalty
            elif use_token_calibration and is_deep_specialty and cinfo["samples"] > 0:
                # In DEEP or hard math/crypto/assembly, reward empirically strong deep dimensions slightly.
                dims = cinfo["dims"]
                deep_scores = [
                    float(dims[d]["pass_rate"])
                    for d in (
                        "mathematical_reasoning",
                        "cryptographic_artifact_interpretation",
                        "assembly_interpretation",
                    )
                    if isinstance(dims.get(d), Mapping) and dims[d].get("measured")
                ]
                if deep_scores:
                    final += 0.08 * (sum(deep_scores) / len(deep_scores))

            # Explicit user/caller preference bonus (honors preferred choice when healthy & dispatchable).
            if pref_p and prov.lower() == pref_p:
                final += 0.20
            if pref_m and mod == pref_m:
                final += 0.35

            scored.append((final, cand, est_cost, emp_score, tok_penalty))

        scored.sort(key=lambda item: (-item[0], item[2], item[1]["provider"], item[1]["model"]))
        best_total, best, best_cost, best_emp, best_pen = scored[0]

        # Build bounded fallback chain preferring distinct providers first.
        fallbacks: list[dict[str, str]] = []
        seen_provs = {best["provider"]}
        for _, cand, _, _, _ in scored[1:]:
            if len(fallbacks) >= max(0, int(max_fallbacks)):
                break
            if cand["provider"] not in seen_provs:
                fallbacks.append({"provider": cand["provider"], "model": cand["model"], "tier": cand["tier"]})
                seen_provs.add(cand["provider"])
        for _, cand, _, _, _ in scored[1:]:
            if len(fallbacks) >= max(0, int(max_fallbacks)):
                break
            entry = {"provider": cand["provider"], "model": cand["model"], "tier": cand["tier"]}
            if entry not in fallbacks:
                fallbacks.append(entry)

        pen_note = f", tok_penalty={best_pen:.3f}" if best_pen > 0.0 else ""
        reason = (
            f"{tier_reason}; selected {best['provider']}/{best['model']} "
            f"(tier={best['tier']}, empirical={best_emp:.3f}, composite={best_total:.3f}{pen_note}, "
            f"category={category}, difficulty={difficulty})"
        )
        return ModelDecision(
            provider=best["provider"],
            model=best["model"],
            tier=best["tier"],
            profile=prof.value,
            reason=reason,
            estimated_cost_usd=round(best_cost, 8),
            context_window=int(best["context_window"]),
            fallback_chain=fallbacks,
            empirical_score=round(best_emp, 6),
            offline_fallback=False,
        )

    def execute_with_fallback(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        category: str = "miscellaneous",
        difficulty: str = "Intermediate",
        profile: OperatingProfile | str = OperatingProfile.BALANCED,
        artifact_complexity: float = 0.5,
        reasoning_depth: float | None = None,
        context_tokens_needed: int | None = None,
        time_remaining_sec: float | None = None,
        token_budget: int | None = None,
        temperature: float = 0.2,
        max_tokens: int = 1024,
        structured_schema: Mapping[str, Any] | None = None,
        required_keys: Sequence[str] = (),
        use_cache: bool = True,
    ) -> tuple[ModelDecision, dict[str, Any]]:
        """Route to one primary model with bounded failover and record empirical metrics."""
        ctx_est = context_tokens_needed or max(
            1024,
            sum(len(str(m.get("content", ""))) for m in messages) // 4 + int(max_tokens),
        )
        decision = self.route_challenge(
            category=category,
            difficulty=difficulty,
            artifact_complexity=artifact_complexity,
            reasoning_depth=reasoning_depth,
            context_tokens_needed=ctx_est,
            profile=profile,
            time_remaining_sec=time_remaining_sec,
            token_budget=token_budget,
            max_fallbacks=7,
        )
        if decision.offline_fallback:
            return decision, {
                "ok": False,
                "offline_fallback": True,
                "provider": "offline",
                "model": "deterministic-offline",
                "content": "",
                "parsed_json": None,
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                "cost_usd": 0.0,
                "latency_ms": 0.0,
                "cached": False,
                "attempts": [],
                "error": decision.reason,
            }

        targets = [(decision.provider, decision.model)] + [
            (fb["provider"], fb["model"]) for fb in decision.fallback_chain
        ]
        result = self.client.chat(
            messages,
            targets=targets,
            temperature=temperature,
            max_tokens=max_tokens,
            use_cache=use_cache,
            structured_schema=structured_schema,
            required_keys=required_keys,
        )
        if result.get("ok") and not result.get("cached"):
            usage = result.get("usage") or {}
            self.profiler.record_outcome(
                str(result["provider"]),
                str(result["model"]),
                category=category,
                latency_ms=float(result.get("latency_ms") or 0.0),
                structured_ok=(
                    result.get("parsed_json") is not None
                    if (structured_schema is not None or required_keys)
                    else None
                ),
                input_tokens=int(usage.get("prompt_tokens") or 0),
                output_tokens=int(usage.get("completion_tokens") or 0),
                cost_usd=float(result.get("cost_usd") or 0.0),
            )
        return decision, result
