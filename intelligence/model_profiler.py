#!/usr/bin/env python3
"""
STRIX CTF — 12-Metric Empirical Model Performance Profiler.

Persists measured outcomes in SQLite under $STRIX_CTF_HOME/data/model_profiles.db
(configurable db_path for tests) across all 12 canonical metrics:
  1. classification_accuracy
  2. crypto_reasoning
  3. math_reasoning
  4. source_comprehension
  5. binary_interpretation
  6. protocol_understanding
  7. artifact_interpretation
  8. hallucination_rate        (lower is better)
  9. structured_output_rate
 10. latency_ms                (lower is better)
 11. token_efficiency
 12. cost_efficiency
"""
from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Mapping

from intelligence.contracts import OperatingProfile
from strix_paths import get_strix_home

PROFILER_METRICS: tuple[str, ...] = (
    "classification_accuracy",
    "crypto_reasoning",
    "math_reasoning",
    "source_comprehension",
    "binary_interpretation",
    "protocol_understanding",
    "artifact_interpretation",
    "hallucination_rate",
    "structured_output_rate",
    "latency_ms",
    "token_efficiency",
    "cost_efficiency",
)

EXTENDED_15_MODEL_DIMENSIONS: tuple[str, ...] = (
    "mathematical_reasoning",
    "cryptographic_artifact_interpretation",
    "encoding_analysis",
    "source_code_comprehension",
    "binary_format_understanding",
    "assembly_interpretation",
    "file_format_analysis",
    "network_capture_interpretation",
    "standards_protocol_analysis",
    "evidence_correlation",
    "structured_output_correctness",
    "hallucination_frequency",
    "independent_result_correctness",
    "response_latency_ms",
    "token_consumption",
)

_VALID_VERIFICATION_MODES: tuple[str, ...] = (
    "live_api_verified",
    "mock_only",
    "not_configured",
)

_DIMENSION_TO_12_METRIC: dict[str, str] = {
    "mathematical_reasoning": "math_reasoning",
    "cryptographic_artifact_interpretation": "crypto_reasoning",
    "encoding_analysis": "artifact_interpretation",
    "source_code_comprehension": "source_comprehension",
    "binary_format_understanding": "binary_interpretation",
    "assembly_interpretation": "binary_interpretation",
    "file_format_analysis": "artifact_interpretation",
    "network_capture_interpretation": "protocol_understanding",
    "standards_protocol_analysis": "protocol_understanding",
    "evidence_correlation": "classification_accuracy",
    "structured_output_correctness": "structured_output_rate",
    "hallucination_frequency": "hallucination_rate",
    "independent_result_correctness": "classification_accuracy",
    "response_latency_ms": "latency_ms",
    "token_consumption": "token_efficiency",
}

# Neutral baseline priors used when a metric has not yet been empirically measured.
METRIC_PRIORS: dict[str, float] = {
    "classification_accuracy": 0.75,
    "crypto_reasoning": 0.70,
    "math_reasoning": 0.70,
    "source_comprehension": 0.75,
    "binary_interpretation": 0.65,
    "protocol_understanding": 0.72,
    "artifact_interpretation": 0.72,
    "hallucination_rate": 0.15,
    "structured_output_rate": 0.85,
    "latency_ms": 1500.0,
    "token_efficiency": 0.75,
    "cost_efficiency": 0.75,
}

CATEGORY_METRIC_WEIGHTS: dict[str, dict[str, float]] = {
    "cryptography": {
        "crypto_reasoning": 0.30,
        "math_reasoning": 0.25,
        "classification_accuracy": 0.08,
        "hallucination_rate": 0.12,
        "structured_output_rate": 0.08,
        "latency_ms": 0.07,
        "token_efficiency": 0.05,
        "cost_efficiency": 0.05,
    },
    "crypto": {
        "crypto_reasoning": 0.30,
        "math_reasoning": 0.25,
        "classification_accuracy": 0.08,
        "hallucination_rate": 0.12,
        "structured_output_rate": 0.08,
        "latency_ms": 0.07,
        "token_efficiency": 0.05,
        "cost_efficiency": 0.05,
    },
    "reverse_engineering": {
        "binary_interpretation": 0.32,
        "source_comprehension": 0.20,
        "math_reasoning": 0.08,
        "classification_accuracy": 0.08,
        "hallucination_rate": 0.12,
        "structured_output_rate": 0.06,
        "latency_ms": 0.06,
        "token_efficiency": 0.04,
        "cost_efficiency": 0.04,
    },
    "binary_exploitation": {
        "binary_interpretation": 0.34,
        "source_comprehension": 0.16,
        "protocol_understanding": 0.10,
        "math_reasoning": 0.08,
        "hallucination_rate": 0.12,
        "structured_output_rate": 0.06,
        "latency_ms": 0.06,
        "token_efficiency": 0.04,
        "cost_efficiency": 0.04,
    },
    "web_exploitation": {
        "source_comprehension": 0.28,
        "protocol_understanding": 0.22,
        "classification_accuracy": 0.10,
        "artifact_interpretation": 0.08,
        "hallucination_rate": 0.10,
        "structured_output_rate": 0.08,
        "latency_ms": 0.06,
        "token_efficiency": 0.04,
        "cost_efficiency": 0.04,
    },
    "digital_forensics": {
        "artifact_interpretation": 0.32,
        "protocol_understanding": 0.16,
        "classification_accuracy": 0.12,
        "source_comprehension": 0.08,
        "hallucination_rate": 0.12,
        "structured_output_rate": 0.06,
        "latency_ms": 0.06,
        "token_efficiency": 0.04,
        "cost_efficiency": 0.04,
    },
    "steganography": {
        "artifact_interpretation": 0.32,
        "math_reasoning": 0.14,
        "classification_accuracy": 0.12,
        "crypto_reasoning": 0.10,
        "hallucination_rate": 0.12,
        "structured_output_rate": 0.06,
        "latency_ms": 0.06,
        "token_efficiency": 0.04,
        "cost_efficiency": 0.04,
    },
    "network_analysis": {
        "protocol_understanding": 0.34,
        "artifact_interpretation": 0.20,
        "classification_accuracy": 0.10,
        "hallucination_rate": 0.12,
        "structured_output_rate": 0.08,
        "latency_ms": 0.08,
        "token_efficiency": 0.04,
        "cost_efficiency": 0.04,
    },
    "programming_algorithmic": {
        "math_reasoning": 0.28,
        "source_comprehension": 0.26,
        "classification_accuracy": 0.08,
        "hallucination_rate": 0.12,
        "structured_output_rate": 0.08,
        "latency_ms": 0.08,
        "token_efficiency": 0.05,
        "cost_efficiency": 0.05,
    },
    "general": {
        "classification_accuracy": 0.14,
        "crypto_reasoning": 0.08,
        "math_reasoning": 0.08,
        "source_comprehension": 0.12,
        "binary_interpretation": 0.06,
        "protocol_understanding": 0.08,
        "artifact_interpretation": 0.10,
        "hallucination_rate": 0.10,
        "structured_output_rate": 0.08,
        "latency_ms": 0.06,
        "token_efficiency": 0.05,
        "cost_efficiency": 0.05,
    },
}

_CATEGORY_ALIASES: dict[str, str] = {
    "web": "web_exploitation",
    "pwn": "binary_exploitation",
    "rev": "reverse_engineering",
    "reverse": "reverse_engineering",
    "re": "reverse_engineering",
    "forensics": "digital_forensics",
    "stego": "steganography",
    "network": "network_analysis",
    "pcap": "network_analysis",
    "misc": "general",
    "miscellaneous": "general",
    "algo": "programming_algorithmic",
    "programming": "programming_algorithmic",
    "osint": "general",
    "linux": "general",
}


def _normalize_category(category: str) -> str:
    c = str(category or "general").lower().strip().replace(" ", "_").replace("-", "_")
    if c in CATEGORY_METRIC_WEIGHTS:
        return c
    return _CATEGORY_ALIASES.get(c, "general")


def _normalize_profile(profile: OperatingProfile | str) -> OperatingProfile:
    if isinstance(profile, OperatingProfile):
        return profile
    try:
        return OperatingProfile(str(profile or "BALANCED").upper().strip())
    except ValueError:
        return OperatingProfile.BALANCED


def _metric_to_goodness(metric: str, value: float) -> float:
    """Convert raw metric value into [0.0, 1.0] where higher is always better."""
    if metric == "hallucination_rate":
        return max(0.0, min(1.0, 1.0 - float(value)))
    if metric == "latency_ms":
        # 50ms -> ~0.98, 1000ms -> ~0.67, 2000ms -> 0.50, 10000ms -> ~0.17
        ms = max(0.0, float(value))
        return 1.0 / (1.0 + (ms / 2000.0))
    return max(0.0, min(1.0, float(value)))


class ModelPerformanceProfiler:
    """SQLite-backed empirical 12-metric profiler influencing ModelRouter decisions."""

    def __init__(self, db_path: Path | str | None = None, *, ewma_alpha: float = 0.35) -> None:
        self.db_path = Path(db_path) if db_path else (get_strix_home() / "data" / "model_profiles.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.ewma_alpha = max(0.05, min(1.0, float(ewma_alpha)))
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS model_metric_stats (
                        provider TEXT NOT NULL,
                        model TEXT NOT NULL,
                        metric TEXT NOT NULL,
                        sample_count INTEGER NOT NULL DEFAULT 0,
                        value_sum REAL NOT NULL DEFAULT 0.0,
                        value_ewma REAL NOT NULL DEFAULT 0.0,
                        last_value REAL NOT NULL DEFAULT 0.0,
                        updated_at REAL NOT NULL,
                        PRIMARY KEY (provider, model, metric)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS model_observations (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        provider TEXT NOT NULL,
                        model TEXT NOT NULL,
                        category TEXT NOT NULL,
                        metric TEXT NOT NULL,
                        value REAL NOT NULL,
                        created_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS model_dimensions_15 (
                        provider TEXT NOT NULL,
                        model TEXT NOT NULL,
                        dimension TEXT NOT NULL,
                        verification_mode TEXT NOT NULL DEFAULT 'mock_only',
                        sample_count INTEGER NOT NULL DEFAULT 0,
                        passed_count INTEGER NOT NULL DEFAULT 0,
                        hallucinated_count INTEGER NOT NULL DEFAULT 0,
                        structured_ok_count INTEGER NOT NULL DEFAULT 0,
                        latency_ms_sum REAL NOT NULL DEFAULT 0.0,
                        total_tokens_sum INTEGER NOT NULL DEFAULT 0,
                        score_ewma REAL NOT NULL DEFAULT 0.0,
                        updated_at REAL NOT NULL,
                        PRIMARY KEY (provider, model, dimension, verification_mode)
                    )
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def record_metric(
        self,
        provider: str,
        model: str,
        metric: str,
        value: float,
        *,
        category: str = "general",
    ) -> None:
        """Record one empirical observation for one of the 12 canonical metrics."""
        if metric not in PROFILER_METRICS:
            raise ValueError(f"Unknown profiler metric '{metric}'. Expected one of {PROFILER_METRICS}")
        prov = str(provider or "").lower().strip()
        mod = str(model or "").strip()
        cat = _normalize_category(category)
        val = float(value)
        if metric != "latency_ms":
            val = max(0.0, min(1.0, val))
        else:
            val = max(0.0, val)
        now = time.time()

        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT sample_count, value_sum, value_ewma FROM model_metric_stats "
                    "WHERE provider=? AND model=? AND metric=?",
                    (prov, mod, metric),
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO model_metric_stats "
                        "(provider, model, metric, sample_count, value_sum, value_ewma, last_value, updated_at) "
                        "VALUES (?, ?, ?, 1, ?, ?, ?, ?)",
                        (prov, mod, metric, val, val, val, now),
                    )
                else:
                    n = int(row["sample_count"]) + 1
                    vsum = float(row["value_sum"]) + val
                    ewma = (self.ewma_alpha * val) + ((1.0 - self.ewma_alpha) * float(row["value_ewma"]))
                    conn.execute(
                        "UPDATE model_metric_stats "
                        "SET sample_count=?, value_sum=?, value_ewma=?, last_value=?, updated_at=? "
                        "WHERE provider=? AND model=? AND metric=?",
                        (n, vsum, ewma, val, now, prov, mod, metric),
                    )
                conn.execute(
                    "INSERT INTO model_observations (provider, model, category, metric, value, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (prov, mod, cat, metric, val, now),
                )
                conn.commit()
            finally:
                conn.close()

    def record_outcome(
        self,
        provider: str,
        model: str,
        *,
        category: str = "general",
        metrics: Mapping[str, float] | None = None,
        latency_ms: float | None = None,
        structured_ok: bool | None = None,
        hallucinated: bool | None = None,
        accuracy: float | None = None,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
    ) -> None:
        """Convenience helper recording multiple empirical metrics from a single call outcome."""
        if metrics:
            for mname, mval in metrics.items():
                if mname in PROFILER_METRICS:
                    self.record_metric(provider, model, mname, float(mval), category=category)
        if latency_ms is not None:
            self.record_metric(provider, model, "latency_ms", float(latency_ms), category=category)
        if structured_ok is not None:
            self.record_metric(
                provider, model, "structured_output_rate", 1.0 if structured_ok else 0.0, category=category
            )
        if hallucinated is not None:
            self.record_metric(
                provider, model, "hallucination_rate", 1.0 if hallucinated else 0.0, category=category
            )
        if accuracy is not None:
            self.record_metric(
                provider, model, "classification_accuracy", float(accuracy), category=category
            )
        tot_tok = max(0, int(input_tokens)) + max(0, int(output_tokens))
        if tot_tok > 0:
            # Compactness score: 250 tok -> ~0.91, 2500 tok -> 0.50, 10000 tok -> 0.20
            tok_eff = 1.0 / (1.0 + (tot_tok / 2500.0))
            self.record_metric(provider, model, "token_efficiency", tok_eff, category=category)
        if cost_usd >= 0.0 and tot_tok > 0:
            cost_eff = 1.0 / (1.0 + (float(cost_usd) / 0.01))
            self.record_metric(provider, model, "cost_efficiency", cost_eff, category=category)

    def get_profile(self, provider: str, model: str) -> dict[str, dict[str, Any]]:
        """Return all 12 metrics for (provider, model), filling neutral priors where unmeasured."""
        prov = str(provider or "").lower().strip()
        mod = str(model or "").strip()
        measured: dict[str, sqlite3.Row] = {}
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT metric, sample_count, value_sum, value_ewma, last_value, updated_at "
                    "FROM model_metric_stats WHERE provider=? AND model=?",
                    (prov, mod),
                ).fetchall()
                for r in rows:
                    measured[str(r["metric"])] = r
            finally:
                conn.close()

        out: dict[str, dict[str, Any]] = {}
        for m in PROFILER_METRICS:
            row = measured.get(m)
            if row is None or int(row["sample_count"]) == 0:
                prior = METRIC_PRIORS[m]
                out[m] = {
                    "value": prior,
                    "mean": prior,
                    "ewma": prior,
                    "count": 0,
                    "measured": False,
                }
            else:
                cnt = int(row["sample_count"])
                mean = float(row["value_sum"]) / cnt
                ewma = float(row["value_ewma"])
                out[m] = {
                    "value": round(ewma, 4),
                    "mean": round(mean, 4),
                    "ewma": round(ewma, 4),
                    "last": round(float(row["last_value"]), 4),
                    "count": cnt,
                    "measured": True,
                }
        return out

    def score_model(
        self,
        provider: str,
        model: str,
        category: str = "general",
        profile: OperatingProfile | str = OperatingProfile.BALANCED,
    ) -> float:
        """Compute weighted empirical quality score in [0.0, 1.0] for routing."""
        cat = _normalize_category(category)
        prof = _normalize_profile(profile)
        weights = dict(CATEGORY_METRIC_WEIGHTS.get(cat, CATEGORY_METRIC_WEIGHTS["general"]))

        # Adjust metric emphasis per operating profile.
        if prof == OperatingProfile.FAST:
            weights["latency_ms"] = weights.get("latency_ms", 0.06) + 0.30
            weights["token_efficiency"] = weights.get("token_efficiency", 0.05) + 0.12
            weights["cost_efficiency"] = weights.get("cost_efficiency", 0.05) + 0.10
        elif prof == OperatingProfile.DEEP:
            weights["hallucination_rate"] = weights.get("hallucination_rate", 0.10) + 0.18
            for deep_m in ("crypto_reasoning", "math_reasoning", "binary_interpretation", "source_comprehension"):
                if deep_m in weights:
                    weights[deep_m] *= 1.5
            weights["latency_ms"] = weights.get("latency_ms", 0.06) * 0.25
        elif prof == OperatingProfile.COMPETITION:
            weights["latency_ms"] = weights.get("latency_ms", 0.06) + 0.16
            weights["cost_efficiency"] = weights.get("cost_efficiency", 0.05) + 0.10
            weights["structured_output_rate"] = weights.get("structured_output_rate", 0.08) + 0.08
        elif prof == OperatingProfile.LEARNING:
            weights["source_comprehension"] = weights.get("source_comprehension", 0.12) + 0.16
            weights["structured_output_rate"] = weights.get("structured_output_rate", 0.08) + 0.14
            weights["hallucination_rate"] = weights.get("hallucination_rate", 0.10) + 0.12

        stats = self.get_profile(provider, model)
        wsum = sum(weights.values()) or 1.0
        total = 0.0
        for metric, w in weights.items():
            raw_val = float(stats[metric]["value"])
            total += (w / wsum) * _metric_to_goodness(metric, raw_val)
        return round(max(0.0, min(1.0, total)), 6)

    def list_profiles(self) -> list[dict[str, Any]]:
        """List all (provider, model) pairs that have at least one persisted measurement."""
        with self._lock:
            conn = self._connect()
            try:
                pairs = conn.execute(
                    "SELECT DISTINCT provider, model FROM model_metric_stats ORDER BY provider, model"
                ).fetchall()
            finally:
                conn.close()
        return [
            {
                "provider": str(r["provider"]),
                "model": str(r["model"]),
                "metrics": self.get_profile(str(r["provider"]), str(r["model"])),
            }
            for r in pairs
        ]

    def record_dimension_result(
        self,
        provider: str,
        model: str,
        dimension: str,
        *,
        passed: bool,
        hallucinated: bool = False,
        structured_ok: bool = True,
        latency_ms: float = 0.0,
        total_tokens: int = 0,
        verification_mode: str = "live_api_verified",
    ) -> None:
        """Persist one measurement for one of the 15 extended model-intelligence dimensions."""
        dim = str(dimension or "").strip()
        if dim not in EXTENDED_15_MODEL_DIMENSIONS:
            raise ValueError(
                f"Unknown 15D dimension '{dim}'. Expected one of {EXTENDED_15_MODEL_DIMENSIONS}"
            )
        ver_mode = str(verification_mode or "mock_only").strip()
        if ver_mode not in _VALID_VERIFICATION_MODES:
            raise ValueError(
                f"Unknown verification_mode '{ver_mode}'. Expected one of {_VALID_VERIFICATION_MODES}"
            )
        prov = str(provider or "").lower().strip()
        mod = str(model or "").strip()
        p_int = 1 if passed else 0
        h_int = 1 if hallucinated else 0
        s_int = 1 if structured_ok else 0
        lat = max(0.0, float(latency_ms))
        tok = max(0, int(total_tokens))
        score_val = 1.0 if passed else 0.0
        now = time.time()

        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT sample_count, passed_count, hallucinated_count, structured_ok_count, "
                    "latency_ms_sum, total_tokens_sum, score_ewma "
                    "FROM model_dimensions_15 "
                    "WHERE provider=? AND model=? AND dimension=? AND verification_mode=?",
                    (prov, mod, dim, ver_mode),
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO model_dimensions_15 "
                        "(provider, model, dimension, verification_mode, sample_count, passed_count, "
                        "hallucinated_count, structured_ok_count, latency_ms_sum, total_tokens_sum, "
                        "score_ewma, updated_at) "
                        "VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)",
                        (prov, mod, dim, ver_mode, p_int, h_int, s_int, lat, tok, score_val, now),
                    )
                else:
                    n = int(row["sample_count"]) + 1
                    pc = int(row["passed_count"]) + p_int
                    hc = int(row["hallucinated_count"]) + h_int
                    sc = int(row["structured_ok_count"]) + s_int
                    ls = float(row["latency_ms_sum"]) + lat
                    ts = int(row["total_tokens_sum"]) + tok
                    ewma = (self.ewma_alpha * score_val) + ((1.0 - self.ewma_alpha) * float(row["score_ewma"]))
                    conn.execute(
                        "UPDATE model_dimensions_15 "
                        "SET sample_count=?, passed_count=?, hallucinated_count=?, structured_ok_count=?, "
                        "latency_ms_sum=?, total_tokens_sum=?, score_ewma=?, updated_at=? "
                        "WHERE provider=? AND model=? AND dimension=? AND verification_mode=?",
                        (n, pc, hc, sc, ls, ts, ewma, now, prov, mod, dim, ver_mode),
                    )
                conn.commit()
            finally:
                conn.close()

        # Feed strictly live_api_verified observations into the canonical 12-metric store too
        # so mock_only runs never contaminate live routing priors.
        if ver_mode == "live_api_verified":
            mapped = _DIMENSION_TO_12_METRIC.get(dim)
            if mapped == "latency_ms":
                self.record_metric(prov, mod, "latency_ms", lat)
            elif mapped == "token_efficiency":
                tok_eff = 1.0 / (1.0 + (tok / 2500.0)) if tok > 0 else 1.0
                self.record_metric(prov, mod, "token_efficiency", tok_eff)
            elif mapped == "hallucination_rate":
                self.record_metric(prov, mod, "hallucination_rate", 1.0 if hallucinated else 0.0)
            elif mapped == "structured_output_rate":
                self.record_metric(prov, mod, "structured_output_rate", 1.0 if structured_ok else 0.0)
            elif mapped:
                self.record_metric(prov, mod, mapped, 1.0 if passed else 0.0)
            if lat > 0.0 and mapped != "latency_ms":
                self.record_metric(prov, mod, "latency_ms", lat)
            if tok > 0 and mapped != "token_efficiency":
                self.record_metric(prov, mod, "token_efficiency", 1.0 / (1.0 + (tok / 2500.0)))
            if mapped != "hallucination_rate":
                self.record_metric(prov, mod, "hallucination_rate", 1.0 if hallucinated else 0.0)
            if mapped != "structured_output_rate":
                self.record_metric(prov, mod, "structured_output_rate", 1.0 if structured_ok else 0.0)

    def get_15d_profile(
        self,
        provider: str,
        model: str,
        *,
        verification_mode: str | None = None,
    ) -> dict[str, Any]:
        """Return 15-dimension empirical profile for (provider, model).

        When verification_mode is omitted, prefers live_api_verified rows if any exist,
        otherwise falls back to mock_only rows and clearly reports verification_mode.
        """
        prov = str(provider or "").lower().strip()
        mod = str(model or "").strip()
        with self._lock:
            conn = self._connect()
            try:
                if verification_mode is not None:
                    selected_mode = str(verification_mode)
                    rows = conn.execute(
                        "SELECT * FROM model_dimensions_15 "
                        "WHERE provider=? AND model=? AND verification_mode=?",
                        (prov, mod, selected_mode),
                    ).fetchall()
                else:
                    live_rows = conn.execute(
                        "SELECT * FROM model_dimensions_15 "
                        "WHERE provider=? AND model=? AND verification_mode='live_api_verified'",
                        (prov, mod),
                    ).fetchall()
                    if live_rows:
                        rows = live_rows
                        selected_mode = "live_api_verified"
                    else:
                        mock_rows = conn.execute(
                            "SELECT * FROM model_dimensions_15 "
                            "WHERE provider=? AND model=? AND verification_mode='mock_only'",
                            (prov, mod),
                        ).fetchall()
                        if mock_rows:
                            rows = mock_rows
                            selected_mode = "mock_only"
                        else:
                            rows = []
                            selected_mode = "not_configured"
            finally:
                conn.close()

        by_dim = {str(r["dimension"]): r for r in rows}
        dims_out: dict[str, dict[str, Any]] = {}
        tot_samples = 0
        tot_passed = 0
        tot_hallu = 0
        tot_struct = 0
        tot_lat = 0.0
        tot_tok = 0
        measured_dims = 0

        for dim in EXTENDED_15_MODEL_DIMENSIONS:
            r = by_dim.get(dim)
            if r is None or int(r["sample_count"]) == 0:
                dims_out[dim] = {
                    "measured": False,
                    "sample_count": 0,
                    "pass_rate": 0.0,
                    "score_ewma": 0.0,
                    "hallucination_rate": 0.0,
                    "structured_output_rate": 0.0,
                    "mean_latency_ms": 0.0,
                    "mean_total_tokens": 0.0,
                }
                continue
            n = int(r["sample_count"])
            pc = int(r["passed_count"])
            hc = int(r["hallucinated_count"])
            sc = int(r["structured_ok_count"])
            ls = float(r["latency_ms_sum"])
            ts = int(r["total_tokens_sum"])
            tot_samples += n
            tot_passed += pc
            tot_hallu += hc
            tot_struct += sc
            tot_lat += ls
            tot_tok += ts
            measured_dims += 1
            dims_out[dim] = {
                "measured": True,
                "sample_count": n,
                "pass_rate": round(pc / n, 4),
                "score_ewma": round(float(r["score_ewma"]), 4),
                "hallucination_rate": round(hc / n, 4),
                "structured_output_rate": round(sc / n, 4),
                "mean_latency_ms": round(ls / n, 2),
                "mean_total_tokens": round(ts / n, 2),
            }

        return {
            "provider": prov,
            "model": mod,
            "verification_mode": selected_mode,
            "dimensions": dims_out,
            "summary": {
                "total_samples": tot_samples,
                "measured_dimensions_count": measured_dims,
                "overall_pass_rate": round(tot_passed / tot_samples, 4) if tot_samples else 0.0,
                "hallucination_rate": round(tot_hallu / tot_samples, 4) if tot_samples else 0.0,
                "structured_output_rate": round(tot_struct / tot_samples, 4) if tot_samples else 0.0,
                "mean_latency_ms": round(tot_lat / tot_samples, 2) if tot_samples else 0.0,
                "mean_total_tokens": round(tot_tok / tot_samples, 2) if tot_samples else 0.0,
            },
        }

    def compare_routing_before_after(
        self,
        router: Any,
        scenarios: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Compare ModelRouter decisions before vs after empirical 15D calibration across all 5 profiles."""
        import tempfile

        from intelligence.model_router import ModelRouter

        default_scenarios: list[dict[str, Any]] = [
            {
                "scenario": "fast_misc_beginner",
                "profile": OperatingProfile.FAST.value,
                "category": "miscellaneous",
                "difficulty": "Beginner",
                "artifact_complexity": 0.2,
                "reasoning_depth": 0.25,
            },
            {
                "scenario": "balanced_web_intermediate",
                "profile": OperatingProfile.BALANCED.value,
                "category": "web_exploitation",
                "difficulty": "Intermediate",
                "artifact_complexity": 0.45,
                "reasoning_depth": 0.45,
            },
            {
                "scenario": "deep_crypto_titan",
                "profile": OperatingProfile.DEEP.value,
                "category": "cryptography",
                "difficulty": "Titan",
                "artifact_complexity": 0.9,
                "reasoning_depth": 0.95,
            },
            {
                "scenario": "competition_web_intermediate",
                "profile": OperatingProfile.COMPETITION.value,
                "category": "web_exploitation",
                "difficulty": "Intermediate",
                "artifact_complexity": 0.5,
                "reasoning_depth": 0.5,
                "time_remaining_sec": 1200,
                "token_budget": 50000,
            },
            {
                "scenario": "competition_crypto_hard",
                "profile": OperatingProfile.COMPETITION.value,
                "category": "cryptography",
                "difficulty": "Hard",
                "artifact_complexity": 0.85,
                "reasoning_depth": 0.9,
                "time_remaining_sec": 3600,
                "token_budget": 100000,
            },
            {
                "scenario": "learning_rev_easy",
                "profile": OperatingProfile.LEARNING.value,
                "category": "reverse_engineering",
                "difficulty": "Easy",
                "artifact_complexity": 0.3,
                "reasoning_depth": 0.35,
            },
        ]
        plan = scenarios if scenarios is not None else default_scenarios
        comparisons: list[dict[str, Any]] = []
        changed_count = 0

        with tempfile.TemporaryDirectory(prefix="strix_ctf_cmp_") as tmp_dir:
            neutral_profiler = ModelPerformanceProfiler(db_path=Path(tmp_dir) / "neutral.db")
            before_router = ModelRouter(
                router.registry,
                quota=router.quota,
                profiler=neutral_profiler,
                client=getattr(router, "client", None),
            )
            for sc in plan:
                route_kwargs = {
                    "category": sc.get("category", "miscellaneous"),
                    "difficulty": sc.get("difficulty", "Intermediate"),
                    "artifact_complexity": float(sc.get("artifact_complexity", 0.5)),
                    "reasoning_depth": sc.get("reasoning_depth"),
                    "context_tokens_needed": int(sc.get("context_tokens_needed", 4096)),
                    "profile": sc.get("profile", OperatingProfile.BALANCED.value),
                    "time_remaining_sec": sc.get("time_remaining_sec"),
                    "token_budget": sc.get("token_budget"),
                }
                d_before = before_router.route_challenge(use_token_calibration=False, **route_kwargs)
                d_after = router.route_challenge(use_token_calibration=True, **route_kwargs)
                changed = (d_before.provider, d_before.model) != (d_after.provider, d_after.model)
                if changed:
                    changed_count += 1
                comparisons.append(
                    {
                        "scenario": str(sc.get("scenario") or sc.get("profile")),
                        "profile": str(sc.get("profile")),
                        "category": str(route_kwargs["category"]),
                        "difficulty": str(route_kwargs["difficulty"]),
                        "before": {
                            "provider": d_before.provider,
                            "model": d_before.model,
                            "tier": d_before.tier,
                            "empirical_score": d_before.empirical_score,
                            "reason": d_before.reason,
                        },
                        "after": {
                            "provider": d_after.provider,
                            "model": d_after.model,
                            "tier": d_after.tier,
                            "empirical_score": d_after.empirical_score,
                            "reason": d_after.reason,
                        },
                        "changed": changed,
                    }
                )

        return {
            "profiles_compared": [p.value for p in OperatingProfile],
            "total_scenarios": len(comparisons),
            "changed_count": changed_count,
            "scenarios": comparisons,
        }

    def close(self) -> None:
        """No persistent open handle to leak; kept for clean lifecycle symmetry."""
        return None
