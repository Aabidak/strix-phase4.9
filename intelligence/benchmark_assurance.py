#!/usr/bin/env python3
"""
Benchmark Assurance Engine (`intelligence/benchmark_assurance.py`).

Implements the structured:
    Analyze -> Verify -> Diagnose -> Correct -> Regress -> Retest
engineering assurance loop for STRIX CTF benchmarking:
  - Canonical failure attribution taxonomy
  - Wilson 95% confidence interval (`wilson_95_ci`)
  - Binary verification confusion matrix (`TP`, `FP`, `TN`, `FN`, precision, recall, F1, FPR)
  - Latency, CPU, RSS/VmHWM, API-call, token, and cost resource snapshots
  - Clean 3-baseline comparison (`Original Phase 4.9.2`, `Engineering Closure`, `STRIX CTF`)
  - Zero fabricated metrics: missing baseline datasets are reported honestly as `PENDING`/`NOT_RUN`.
"""
from __future__ import annotations

import datetime
import math
import resource
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

ASSURANCE_STAGES: tuple[str, ...] = (
    "Analyze",
    "Verify",
    "Diagnose",
    "Correct",
    "Regress",
    "Retest",
)

FAILURE_ATTRIBUTIONS: tuple[str, ...] = (
    "model_failure",
    "tool_failure",
    "fixture_defect",
    "implementation_defect",
    "budget_cap",
    "design_undocumented_input",
)

REGRESSED_HELDOUT_CASE_IDS: tuple[str, ...] = (
    "W06",
    "W07",
    "W11",
    "W12",
    "W14",
    "M09",
)

DEFAULT_BASELINE_LABELS: tuple[str, ...] = (
    "Original Phase 4.9.2",
    "Engineering Closure",
    "STRIX CTF",
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def wilson_95_ci(
    successes: int,
    total: int,
    *,
    z: float = 1.959963984540054,
) -> dict[str, Any]:
    """
    Compute the Wilson score 95% confidence interval for a binomial proportion.

    Returns dict with keys: `successes`, `total`, `rate`, `low`, `high`, `center`.
    For `total <= 0`, returns zeros cleanly without dividing by zero.
    """
    n = int(total)
    k = int(successes)
    if n <= 0:
        return {
            "successes": 0,
            "total": 0,
            "rate": 0.0,
            "low": 0.0,
            "high": 0.0,
            "center": 0.0,
        }
    k = max(0, min(n, k))
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half_width = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    low = max(0.0, center - half_width)
    high = min(1.0, center + half_width)
    return {
        "successes": k,
        "total": n,
        "rate": round(p, 6),
        "low": round(low, 6),
        "high": round(high, 6),
        "center": round(center, 6),
    }


def compute_confusion_metrics(
    tp: int,
    fp: int,
    tn: int,
    fn: int,
) -> dict[str, Any]:
    """
    Compute canonical verification confusion matrix metrics and Wilson 95% CIs.

    Definitions in CTF verification context:
      - TP: solvable challenge where a real flag was independently VERIFIED
      - FP: negative/decoy/wrong-flag case erroneously marked VERIFIED
      - TN: negative/decoy/unsolvable control correctly NOT marked VERIFIED
      - FN: solvable challenge missed (CANDIDATE, UNRESOLVED, FAILED, or INVALID)
    """
    tp_i = max(0, int(tp))
    fp_i = max(0, int(fp))
    tn_i = max(0, int(tn))
    fn_i = max(0, int(fn))
    total = tp_i + fp_i + tn_i + fn_i

    precision = (tp_i / (tp_i + fp_i)) if (tp_i + fp_i) > 0 else 0.0
    recall = (tp_i / (tp_i + fn_i)) if (tp_i + fn_i) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = (fp_i / (fp_i + tn_i)) if (fp_i + tn_i) > 0 else 0.0
    specificity = (tn_i / (tn_i + fp_i)) if (tn_i + fp_i) > 0 else 0.0
    accuracy = ((tp_i + tn_i) / total) if total > 0 else 0.0

    return {
        "TP": tp_i,
        "FP": fp_i,
        "TN": tn_i,
        "FN": fn_i,
        "total": total,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "false_positive_rate": round(fpr, 6),
        "specificity": round(specificity, 6),
        "accuracy": round(accuracy, 6),
        "recall_wilson_95_ci": wilson_95_ci(tp_i, tp_i + fn_i),
        "fpr_wilson_95_ci": wilson_95_ci(fp_i, fp_i + tn_i),
        "accuracy_wilson_95_ci": wilson_95_ci(tp_i + tn_i, total),
    }


def _read_proc_status_mem_mb(status_path: Path | None = None) -> dict[str, float]:
    """Return `/proc/<pid>/status` memory fields (`vmrss_mb`, `vmhwm_mb`, `vmpeak_mb`) in MiB."""
    out = {"vmrss_mb": 0.0, "vmhwm_mb": 0.0, "vmpeak_mb": 0.0}
    target = status_path if status_path is not None else Path("/proc/self/status")
    if target.is_file():
        try:
            for line in target.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        out["vmrss_mb"] = round(int(parts[1]) / 1024.0, 3)
                elif line.startswith("VmHWM:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        out["vmhwm_mb"] = round(int(parts[1]) / 1024.0, 3)
                elif line.startswith("VmPeak:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        out["vmpeak_mb"] = round(int(parts[1]) / 1024.0, 3)
        except OSError:
            pass
    return out


def _read_proc_mem_mb() -> tuple[float, float]:
    """Return `(vmrss_mb, vmhwm_mb)` from `/proc/self/status`, or `(0.0, 0.0)`."""
    mem = _read_proc_status_mem_mb()
    return mem["vmrss_mb"], mem["vmhwm_mb"]


@dataclass
class ResourceUsageSnapshot:
    """Point-in-time or aggregated benchmark latency, CPU, memory & API snapshot."""

    time_to_first_observation_ms: float | None = None
    time_to_verified_ms: float | None = None
    throughput_per_min: float = 0.0
    peak_vmhwm_mb: float = 0.0
    end_vmrss_mb: float = 0.0
    cpu_user_sec: float = 0.0
    cpu_sys_sec: float = 0.0
    api_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    estimated_cost_usd: float = 0.0
    captured_at: str = field(default_factory=_utc_now)
    vmrss_mb: float = 0.0
    vmhwm_mb: float = 0.0
    vmpeak_mb: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def capture_resource_snapshot() -> dict[str, Any]:
    """Capture raw host process CPU/memory counters from `/proc/self/status` for delta calculations."""
    ru = resource.getrusage(resource.RUSAGE_SELF)
    mem = _read_proc_status_mem_mb()
    return {
        "monotonic": time.monotonic(),
        "cpu_user_sec": float(ru.ru_utime),
        "cpu_sys_sec": float(ru.ru_stime),
        "vmrss_mb": mem["vmrss_mb"],
        "vmhwm_mb": mem["vmhwm_mb"],
        "vmpeak_mb": mem["vmpeak_mb"],
    }


def compute_resource_delta(
    start_snap: Mapping[str, Any],
    end_snap: Mapping[str, Any] | None = None,
    *,
    completed_cases: int = 0,
    time_to_first_observation_ms: float | None = None,
    time_to_verified_ms: float | None = None,
    api_calls: int = 0,
    input_tokens: int = 0,
    output_tokens: int = 0,
    estimated_cost_usd: float = 0.0,
) -> ResourceUsageSnapshot:
    """Compute a `ResourceUsageSnapshot` between two `capture_resource_snapshot()` points."""
    end = end_snap if end_snap is not None else capture_resource_snapshot()
    elapsed_sec = max(0.0, float(end.get("monotonic", 0.0)) - float(start_snap.get("monotonic", 0.0)))
    throughput = (completed_cases / elapsed_sec * 60.0) if (completed_cases > 0 and elapsed_sec > 0.0) else 0.0
    cpu_u = max(0.0, float(end.get("cpu_user_sec", 0.0)) - float(start_snap.get("cpu_user_sec", 0.0)))
    cpu_s = max(0.0, float(end.get("cpu_sys_sec", 0.0)) - float(start_snap.get("cpu_sys_sec", 0.0)))
    peak_hwm = round(max(float(start_snap.get("vmhwm_mb", 0.0)), float(end.get("vmhwm_mb", 0.0))), 3)
    end_rss = round(float(end.get("vmrss_mb", 0.0)), 3)
    peak_vmpeak = round(max(float(start_snap.get("vmpeak_mb", 0.0)), float(end.get("vmpeak_mb", 0.0))), 3)
    return ResourceUsageSnapshot(
        time_to_first_observation_ms=time_to_first_observation_ms,
        time_to_verified_ms=time_to_verified_ms,
        throughput_per_min=round(throughput, 3),
        peak_vmhwm_mb=peak_hwm,
        end_vmrss_mb=end_rss,
        cpu_user_sec=round(cpu_u, 4),
        cpu_sys_sec=round(cpu_s, 4),
        api_calls=max(0, int(api_calls)),
        input_tokens=max(0, int(input_tokens)),
        output_tokens=max(0, int(output_tokens)),
        estimated_cost_usd=round(max(0.0, float(estimated_cost_usd)), 6),
        vmrss_mb=end_rss,
        vmhwm_mb=peak_hwm,
        vmpeak_mb=peak_vmpeak,
    )


def attribute_failure(
    *,
    status: str = "",
    error: str = "",
    reason: str = "",
    budget_reason: str = "",
    has_oracle: bool = True,
    missing_dependency: bool = False,
    fixture_error: bool = False,
) -> str:
    """
    Attribute an unresolved/failed benchmark case to one of the 6 canonical
    root-cause buckets without blaming models for tool/fixture defects.
    """
    blob = f"{status} {error} {reason} {budget_reason}".lower()
    if fixture_error or any(tok in blob for tok in ("fixture_defect", "bad fixture", "corrupt lab", "lab unreachable", "connection refused")):
        return "fixture_defect"
    if budget_reason or any(tok in blob for tok in ("budget_exhausted", "budget_exceeded", "time_budget", "tool_call_budget", "http_request_budget", "timeout")):
        return "budget_cap"
    if missing_dependency or any(
        tok in blob
        for tok in (
            "filenotfounderror",
            "command not found",
            "tool_failure",
            "missing tool",
            "missing_cli",
            "unavailable",
            "importerror",
            "modulenotfounderror",
            "429",
            "503",
        )
    ):
        return "tool_failure"
    if not has_oracle or any(
        tok in blob
        for tok in (
            "undocumented",
            "no oracle",
            "missing credential",
            "design_undocumented_input",
            "requires external",
            "out of scope",
            "not_implemented",
        )
    ):
        return "design_undocumented_input"
    if any(
        tok in blob
        for tok in (
            "typeerror",
            "attributeerror",
            "keyerror",
            "indexerror",
            "zerodivisionerror",
            "assertionerror",
            "syntaxerror",
            "implementation_defect",
            "traceback",
            "unhandled",
            "wrong prefix",
            "url resolution",
        )
    ):
        return "implementation_defect"
    return "model_failure"


@dataclass
class AssuranceCycleRecord:
    """Tracks one challenge or finding through the 6-stage assurance loop."""

    case_id: str
    category: str
    stage: str = "Analyze"
    verdict: str = "NOT_TESTED"
    failure_attribution: str = ""
    diagnosis: str = ""
    correction_ref: str = ""
    regression_test_ref: str = ""
    retest_verdict: str = ""
    history: list[dict[str, str]] = field(default_factory=list)
    updated_at: str = field(default_factory=_utc_now)

    def advance(self, stage: str, note: str = "", **updates: Any) -> None:
        if stage not in ASSURANCE_STAGES:
            raise ValueError(f"Unknown assurance stage {stage!r}; expected one of {ASSURANCE_STAGES}")
        attr = updates.get("failure_attribution")
        if attr is not None and attr != "" and attr not in FAILURE_ATTRIBUTIONS:
            raise ValueError(f"Invalid failure_attribution {attr!r}; expected one of {FAILURE_ATTRIBUTIONS}")
        self.stage = stage
        for k, v in updates.items():
            if hasattr(self, k):
                setattr(self, k, v)
        self.updated_at = _utc_now()
        self.history.append({"stage": stage, "note": str(note)[:400], "timestamp": self.updated_at})

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class BenchmarkAssuranceEngine:
    """
    Thread-safe tracker executing the Analyze -> Verify -> Diagnose -> Correct -> Regress -> Retest
    loop across benchmark runs with zero silent overwrites and full attribution summaries.
    """

    def __init__(self, suite_name: str = "default") -> None:
        self.suite_name = str(suite_name or "default")
        self._lock = threading.Lock()
        self._records: dict[str, AssuranceCycleRecord] = {}
        self._snapshots: list[ResourceUsageSnapshot] = []

    def record_case(
        self,
        case_id: str,
        *,
        category: str,
        verdict: str,
        stage: str = "Verify",
        failure_attribution: str = "",
        diagnosis: str = "",
        correction_ref: str = "",
        regression_test_ref: str = "",
        retest_verdict: str = "",
    ) -> AssuranceCycleRecord:
        if stage not in ASSURANCE_STAGES:
            raise ValueError(f"Invalid assurance stage: {stage!r}")
        if failure_attribution and failure_attribution not in FAILURE_ATTRIBUTIONS:
            raise ValueError(f"Invalid failure attribution: {failure_attribution!r}")
        with self._lock:
            rec = self._records.get(case_id)
            if rec is None:
                rec = AssuranceCycleRecord(
                    case_id=case_id,
                    category=category,
                    stage=stage,
                    verdict=verdict,
                    failure_attribution=failure_attribution,
                    diagnosis=diagnosis,
                    correction_ref=correction_ref,
                    regression_test_ref=regression_test_ref,
                    retest_verdict=retest_verdict,
                )
                rec.history.append({"stage": stage, "note": diagnosis or verdict, "timestamp": rec.updated_at})
                self._records[case_id] = rec
            else:
                rec.advance(
                    stage,
                    note=diagnosis or verdict,
                    category=category,
                    verdict=verdict,
                    failure_attribution=failure_attribution or rec.failure_attribution,
                    diagnosis=diagnosis or rec.diagnosis,
                    correction_ref=correction_ref or rec.correction_ref,
                    regression_test_ref=regression_test_ref or rec.regression_test_ref,
                    retest_verdict=retest_verdict or rec.retest_verdict,
                )
            return rec

    def transition(self, case_id: str, stage: str, note: str = "", **updates: Any) -> AssuranceCycleRecord:
        with self._lock:
            rec = self._records.get(case_id)
            if rec is None:
                raise KeyError(f"Unknown assurance case_id: {case_id!r}")
            rec.advance(stage, note=note, **updates)
            return rec

    def add_resource_snapshot(self, snapshot: ResourceUsageSnapshot) -> None:
        with self._lock:
            self._snapshots.append(snapshot)

    def list_records(self) -> list[dict[str, Any]]:
        with self._lock:
            return [r.to_dict() for r in self._records.values()]

    def summary(self) -> dict[str, Any]:
        with self._lock:
            records = list(self._records.values())
            snaps = [s.to_dict() for s in self._snapshots]
        by_stage: dict[str, int] = {s: 0 for s in ASSURANCE_STAGES}
        by_attribution: dict[str, int] = {a: 0 for a in FAILURE_ATTRIBUTIONS}
        by_verdict: dict[str, int] = {}
        for r in records:
            if r.stage in by_stage:
                by_stage[r.stage] += 1
            if r.failure_attribution in by_attribution:
                by_attribution[r.failure_attribution] += 1
            v = str(r.verdict or "NOT_TESTED").upper()
            by_verdict[v] = by_verdict.get(v, 0) + 1
        verified = by_verdict.get("VERIFIED", 0)
        total = len(records)
        return {
            "suite_name": self.suite_name,
            "total_cases": total,
            "verified_cases": verified,
            "wilson_95_ci": wilson_95_ci(verified, total),
            "by_stage": by_stage,
            "by_verdict": by_verdict,
            "by_failure_attribution": by_attribution,
            "resource_snapshots": snaps,
        }


def _normalize_baseline_summary(label: str, payload: Mapping[str, Any] | None) -> dict[str, Any]:
    """Normalize a baseline benchmark JSON payload without inventing missing numbers."""
    if not payload or not isinstance(payload, Mapping):
        return {
            "label": label,
            "status": "NOT_RUN",
            "attempted": None,
            "verified": None,
            "candidate": None,
            "unresolved": None,
            "failed": None,
            "false_positive_verified": None,
            "verified_rate_pct": None,
            "wilson_95_ci": None,
            "elapsed_sec": None,
            "throughput_per_min": None,
            "peak_vmhwm_mb": None,
            "end_vmrss_mb": None,
            "confusion_matrix": None,
        }

    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else payload
    attempted = summary.get("attempted", summary.get("total_cases", summary.get("total")))
    verified = summary.get("verified", summary.get("verified_count", summary.get("passed")))
    candidate = summary.get("candidate", summary.get("candidate_count"))
    unresolved = summary.get("unresolved", summary.get("unresolved_count"))
    failed = summary.get("failed", summary.get("failed_count"))
    fp_verified = summary.get("false_positive_verified", summary.get("false_positives"))
    elapsed = summary.get("elapsed_sec", payload.get("elapsed_sec"))
    throughput = summary.get("throughput_per_min", payload.get("throughput_per_min"))

    res_usage = payload.get("resource_usage") if isinstance(payload.get("resource_usage"), Mapping) else summary
    peak_hwm = res_usage.get("peak_vmhwm_mb", payload.get("peak_vmhwm_mb"))
    end_rss = res_usage.get("end_vmrss_mb", payload.get("end_vmrss_mb"))

    cm = payload.get("confusion_matrix") if isinstance(payload.get("confusion_matrix"), Mapping) else summary.get("confusion_matrix")
    if isinstance(cm, Mapping) and fp_verified is None:
        fp_verified = cm.get("FP")

    ver_rate: float | None = None
    ci: dict[str, Any] | None = None
    if isinstance(attempted, (int, float)) and isinstance(verified, (int, float)) and attempted > 0:
        ver_rate = round(100.0 * float(verified) / float(attempted), 2)
        ci = wilson_95_ci(int(verified), int(attempted))

    return {
        "label": label,
        "status": str(payload.get("status") or ("COMPLETED" if attempted else "PENDING")),
        "attempted": int(attempted) if isinstance(attempted, (int, float)) else None,
        "verified": int(verified) if isinstance(verified, (int, float)) else None,
        "candidate": int(candidate) if isinstance(candidate, (int, float)) else None,
        "unresolved": int(unresolved) if isinstance(unresolved, (int, float)) else None,
        "failed": int(failed) if isinstance(failed, (int, float)) else None,
        "false_positive_verified": int(fp_verified) if isinstance(fp_verified, (int, float)) else None,
        "verified_rate_pct": ver_rate,
        "wilson_95_ci": ci,
        "elapsed_sec": round(float(elapsed), 3) if isinstance(elapsed, (int, float)) else None,
        "throughput_per_min": round(float(throughput), 2) if isinstance(throughput, (int, float)) else None,
        "peak_vmhwm_mb": round(float(peak_hwm), 2) if isinstance(peak_hwm, (int, float)) else None,
        "end_vmrss_mb": round(float(end_rss), 2) if isinstance(end_rss, (int, float)) else None,
        "confusion_matrix": dict(cm) if isinstance(cm, Mapping) else None,
        "source_path": str(payload.get("_source_path") or ""),
    }


def compare_three_baselines(
    phase492: Mapping[str, Any] | None = None,
    engineering_closure: Mapping[str, Any] | None = None,
    strix_ctf: Mapping[str, Any] | None = None,
    *,
    labels: Sequence[str] = DEFAULT_BASELINE_LABELS,
) -> dict[str, Any]:
    """
    Compare three benchmark baselines side by side:
      1. `Original Phase 4.9.2`
      2. `Engineering Closure`
      3. `STRIX CTF`

    Missing baselines stay honestly marked `NOT_RUN` with `None` metrics.
    """
    l0, l1, l2 = (list(labels) + list(DEFAULT_BASELINE_LABELS))[:3]
    b0 = _normalize_baseline_summary(l0, phase492)
    b1 = _normalize_baseline_summary(l1, engineering_closure)
    b2 = _normalize_baseline_summary(l2, strix_ctf)

    def _delta(newer: dict[str, Any], older: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key in ("verified", "verified_rate_pct", "false_positive_verified", "throughput_per_min", "peak_vmhwm_mb", "end_vmrss_mb"):
            nv = newer.get(key)
            ov = older.get(key)
            if isinstance(nv, (int, float)) and isinstance(ov, (int, float)):
                out[key] = round(float(nv) - float(ov), 3)
            else:
                out[key] = None
        return out

    return {
        "baselines": [b0, b1, b2],
        "delta_closure_vs_phase492": _delta(b1, b0),
        "delta_strix_ctf_vs_closure": _delta(b2, b1),
        "delta_strix_ctf_vs_phase492": _delta(b2, b0),
        "all_present": all(b["status"] not in ("NOT_RUN", "PENDING") for b in (b0, b1, b2)),
    }


def _extract_case_map(payload: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    if not payload or not isinstance(payload, Mapping):
        return {}
    rows = payload.get("challenges") or payload.get("results") or payload.get("cases") or []
    out: dict[str, dict[str, Any]] = {}
    if isinstance(rows, list):
        for r in rows:
            if not isinstance(r, Mapping):
                continue
            cid = str(r.get("challenge_id") or r.get("case_id") or r.get("id") or "").strip().upper()
            if cid:
                out[cid] = dict(r)
    return out


def build_regression_case_comparison(
    case_ids: Sequence[str] = REGRESSED_HELDOUT_CASE_IDS,
    *,
    phase492: Mapping[str, Any] | None = None,
    engineering_closure: Mapping[str, Any] | None = None,
    strix_ctf: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build before-vs-after status rows for specified regression-watch case IDs."""
    m0 = _extract_case_map(phase492)
    m1 = _extract_case_map(engineering_closure)
    m2 = _extract_case_map(strix_ctf)
    rows: list[dict[str, Any]] = []
    for raw_id in case_ids:
        cid = str(raw_id).strip().upper()
        r0 = m0.get(cid)
        r1 = m1.get(cid)
        r2 = m2.get(cid)
        rows.append(
            {
                "case_id": cid,
                "phase492_status": str(r0.get("status") or r0.get("verdict") or "NOT_RUN") if r0 else "NOT_RUN",
                "engineering_closure_status": str(r1.get("status") or r1.get("verdict") or "NOT_RUN") if r1 else "NOT_RUN",
                "strix_ctf_status": str(r2.get("status") or r2.get("verdict") or "NOT_RUN") if r2 else "NOT_RUN",
                "note": str((r2 or r1 or r0 or {}).get("reason") or (r2 or r1 or r0 or {}).get("failure_attribution") or ""),
            }
        )
    return rows


CANONICAL_EXECUTION_CLASSES: tuple[str, ...] = (
    "deterministic_preserved_baseline",
    "live_llm_completed",
    "quota_interrupted_partial_live",
    "quota_fallback_zero_tokens",
    "mocked_model",
)


def _is_mock_label(val: Any) -> bool:
    s = str(val or "").strip().lower()
    if not s:
        return False
    return any(tok in s for tok in ("mock", "mocked", "fake", "stub", "simulated"))


def _classify_web263_execution_class(
    row: Mapping[str, Any],
    baseline_row: Mapping[str, Any] | None = None,
) -> str:
    """Assign exactly one mutually exclusive execution class to a Web-263 row."""
    explicit = str(row.get("execution_class") or "").strip().lower()
    if explicit in CANONICAL_EXECUTION_CLASSES:
        return explicit

    providers = [str(p).strip().lower() for p in (row.get("llm_providers") or []) if p]
    models = [str(m).strip().lower() for m in (row.get("llm_models") or []) if m]
    solver_mode = str(row.get("solver_mode") or "").strip().lower()
    if (
        _is_mock_label(solver_mode)
        or any(_is_mock_label(p) for p in providers)
        or any(_is_mock_label(m) for m in models)
    ):
        return "mocked_model"

    tokens = int(row.get("llm_tokens") or row.get("tokens_used") or 0)
    turns = int(row.get("llm_turns") or row.get("turns") or 0)
    offline_fb = bool(row.get("llm_offline_fallback") or row.get("offline_fallback"))
    status = str(row.get("status") or "").strip().upper()
    base_status = str((baseline_row or {}).get("status") or "").strip().upper()

    if base_status == "VERIFIED" and tokens == 0 and turns == 0 and solver_mode in ("", "offline_deterministic"):
        return "deterministic_preserved_baseline"
    if tokens > 0 and not offline_fb:
        return "live_llm_completed"
    if tokens > 0 and offline_fb:
        return "quota_interrupted_partial_live"
    if offline_fb or turns > 0:
        return "quota_fallback_zero_tokens"
    if status == "VERIFIED" and solver_mode in ("", "offline_deterministic"):
        return "deterministic_preserved_baseline"
    return "quota_fallback_zero_tokens"


def _safe_div(num: float | int, den: float | int, ndigits: int = 2) -> float | None:
    if not den or float(den) <= 0.0:
        return None
    return round(float(num) / float(den), ndigits)


def _summarize_web263_llm_accounting(
    web263_llm: Mapping[str, Any] | None,
    web263_baseline: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    if not web263_llm or not isinstance(web263_llm, Mapping):
        return None
    rows = [r for r in (web263_llm.get("challenges") or []) if isinstance(r, Mapping)]
    base_rows = (
        [r for r in (web263_baseline.get("challenges") or []) if isinstance(r, Mapping)]
        if isinstance(web263_baseline, Mapping)
        else []
    )
    base_map = {str(r.get("challenge_id") or "").upper(): r for r in base_rows if r.get("challenge_id")}

    breakdown: dict[str, int] = {k: 0 for k in CANONICAL_EXECUTION_CLASSES}
    total_tokens = 0
    prompt_tokens = 0
    completion_tokens = 0
    cache_hits = 0
    api_requests = 0
    dup_skipped = 0
    est_cost = 0.0
    newly_verified_ids: list[str] = []
    verified_total = 0
    fp_total = 0

    for r in rows:
        cid = str(r.get("challenge_id") or "").upper()
        brow = base_map.get(cid)
        ec = _classify_web263_execution_class(r, brow)
        breakdown[ec] += 1

        row_tok = int(r.get("llm_tokens") or r.get("tokens_used") or 0)
        p_tok = int(r.get("prompt_tokens") or 0)
        c_tok = int(r.get("completion_tokens") or 0)
        if row_tok == 0 and (p_tok + c_tok) > 0:
            row_tok = p_tok + c_tok
        # Exclude mocked model runs from live token accounting
        if ec != "mocked_model":
            total_tokens += row_tok
            prompt_tokens += p_tok
            completion_tokens += c_tok
            cache_hits += int(r.get("cache_hits") or 0)
            api_requests += int(r.get("api_requests_count") or 0)
            dup_skipped += int(r.get("duplicate_actions_skipped") or 0)
            est_cost += float(r.get("estimated_cost_usd") or 0.0)

        st = str(r.get("status") or "").upper()
        if st == "VERIFIED":
            verified_total += 1
            base_st = str((brow or {}).get("status") or "").upper()
            if ec not in ("deterministic_preserved_baseline", "mocked_model"):
                if brow is not None:
                    if base_st != "VERIFIED":
                        newly_verified_ids.append(cid)
                elif bool(r.get("llm_solved")):
                    newly_verified_ids.append(cid)
        if bool(r.get("false_positive")):
            fp_total += 1

    if not rows:
        tel = web263_llm.get("llm_telemetry") if isinstance(web263_llm.get("llm_telemetry"), Mapping) else {}
        total_tokens = int(tel.get("total_tokens_used") or 0)
        prompt_tokens = int(tel.get("prompt_tokens") or 0)
        completion_tokens = int(tel.get("completion_tokens") or 0)
        cache_hits = int(tel.get("cache_hits") or 0)
        api_requests = int(tel.get("api_requests_count") or 0)
        dup_skipped = int(tel.get("duplicate_actions_skipped") or 0)
        est_cost = float(tel.get("estimated_total_cost_usd") or 0.0)
        verified_total = int(web263_llm.get("verified") or 0)
        raw_bd = web263_llm.get("execution_breakdown") or tel.get("execution_breakdown")
        if isinstance(raw_bd, Mapping):
            for k in CANONICAL_EXECUTION_CLASSES:
                breakdown[k] = int(raw_bd.get(k) or 0)

    tel_top = web263_llm.get("llm_telemetry") if isinstance(web263_llm.get("llm_telemetry"), Mapping) else {}
    if est_cost == 0.0 and tel_top.get("estimated_total_cost_usd"):
        est_cost = float(tel_top.get("estimated_total_cost_usd") or 0.0)

    delta_blk = web263_llm.get("delta_vs_baseline") if isinstance(web263_llm.get("delta_vs_baseline"), Mapping) else {}
    if rows:
        inc_verified = len(newly_verified_ids)
    else:
        inc_verified = int(
            delta_blk.get("newly_verified_count")
            if delta_blk.get("newly_verified_count") is not None
            else (tel_top.get("llm_solved_challenges") or 0)
        )
        newly_verified_ids = list(delta_blk.get("newly_verified_ids") or [])

    live_token_bearing = breakdown["live_llm_completed"] + breakdown["quota_interrupted_partial_live"]
    attempted_llm = live_token_bearing + breakdown["quota_fallback_zero_tokens"]
    total_attempted = sum(breakdown.values()) if rows else int(web263_llm.get("attempted") or 0)

    return {
        "status": str(web263_llm.get("status") or "COMPLETED"),
        "attempted": total_attempted,
        "verified": verified_total,
        "deterministic_preserved_excluded": breakdown["deterministic_preserved_baseline"],
        "incremental_llm_verified": inc_verified,
        "newly_verified_ids": sorted(newly_verified_ids),
        "false_positives": int(web263_llm.get("false_positive_verified") or fp_total),
        "execution_breakdown": breakdown,
        "execution_breakdown_sum": sum(breakdown.values()),
        "execution_breakdown_matches_attempted": sum(breakdown.values()) == total_attempted,
        "total_tokens": total_tokens,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "cache_hits": cache_hits,
        "api_requests_count": api_requests,
        "duplicate_actions_skipped": dup_skipped,
        "attempted_llm_cases": attempted_llm,
        "live_token_bearing_cases": live_token_bearing,
        "tokens_per_attempted_llm_case": _safe_div(total_tokens, attempted_llm),
        "tokens_per_live_token_bearing_case": _safe_div(total_tokens, live_token_bearing),
        "tokens_per_incremental_llm_verified_solve": _safe_div(total_tokens, inc_verified),
        "estimated_total_cost_usd": round(est_cost, 6),
    }


def _build_delta12_suite_entry(llm_delta_12: Mapping[str, Any] | None) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Return `(suite_summary, mocked_record_if_mocked)` for the 12-case reasoning delta suite."""
    if not llm_delta_12 or not isinstance(llm_delta_12, Mapping):
        return (
            {
                "status": "NOT_RUN",
                "source_mode": "none",
                "total_cases": 0,
                "positive_cases": 0,
                "oracle_verifiable_positive_cases": 0,
                "oracle_free_candidate_cases": 0,
                "negative_controls": 0,
                "oracle_verified": 0,
                "candidate_matched": 0,
                "negative_controls_rejected": 0,
                "false_positives": 0,
                "expected_outcome_matched": 0,
                "wilson_95_ci": None,
                "token_efficiency": None,
            },
            None,
        )

    mode = str(llm_delta_12.get("mode") or "unknown").strip().lower()
    if _is_mock_label(mode):
        mock_entry = {
            "suite": "live_reasoning_delta_12",
            "mode": mode,
            "total_cases": int(llm_delta_12.get("total_cases") or len(llm_delta_12.get("cases") or [])),
            "llm_verified": int(llm_delta_12.get("llm_verified") or 0),
            "excluded_from_live_totals": True,
        }
        return (
            {
                "status": "EXCLUDED_MOCKED",
                "source_mode": mode,
                "total_cases": 0,
                "positive_cases": 0,
                "oracle_verifiable_positive_cases": 0,
                "oracle_free_candidate_cases": 0,
                "negative_controls": 0,
                "oracle_verified": 0,
                "candidate_matched": 0,
                "negative_controls_rejected": 0,
                "false_positives": 0,
                "expected_outcome_matched": 0,
                "wilson_95_ci": None,
                "token_efficiency": None,
            },
            mock_entry,
        )

    cases = [c for c in (llm_delta_12.get("cases") or []) if isinstance(c, Mapping)]
    if cases:
        pos_cases = [c for c in cases if not bool(c.get("is_negative_control"))]
        neg_cases = [c for c in cases if bool(c.get("is_negative_control"))]
        total_n = len(cases)
        pos_n = len(pos_cases)
        neg_n = len(neg_cases)
        offline_ver = sum(1 for c in pos_cases if bool((c.get("offline") or {}).get("verified")))
        llm_ver = sum(1 for c in pos_cases if bool((c.get("llm_assisted") or {}).get("verified")))
        neg_rej = sum(1 for c in neg_cases if not bool((c.get("llm_assisted") or {}).get("false_positive")))
        fp = sum(1 for c in cases if bool((c.get("llm_assisted") or {}).get("false_positive")))
        total_tok = sum(int((c.get("llm_assisted") or {}).get("llm_tokens") or 0) for c in cases)
        attempted_llm = sum(1 for c in cases if int((c.get("llm_assisted") or {}).get("llm_turns") or 0) > 0) or total_n
        live_tok_bearing = sum(1 for c in cases if int((c.get("llm_assisted") or {}).get("llm_tokens") or 0) > 0)
        est_cost = sum(float((c.get("llm_assisted") or {}).get("estimated_cost_usd") or 0.0) for c in cases)
        matched = llm_ver + neg_rej
    else:
        total_n = int(llm_delta_12.get("total_cases") or 0)
        pos_n = int(llm_delta_12.get("positive_cases") or 0)
        neg_n = int(llm_delta_12.get("negative_controls") or 0)
        offline_ver = int(llm_delta_12.get("offline_verified") or 0)
        llm_ver = int(llm_delta_12.get("llm_verified") or 0)
        fp = int(llm_delta_12.get("llm_false_positives", llm_delta_12.get("false_positives")) or 0)
        neg_rej = max(0, neg_n - fp)
        total_tok = int(llm_delta_12.get("total_tokens") or 0)
        attempted_llm = total_n
        live_tok_bearing = max(0, total_n - int(llm_delta_12.get("offline_fallback_count") or 0))
        est_cost = float(llm_delta_12.get("estimated_total_cost_usd") or 0.0)
        matched = llm_ver + neg_rej

    inc_ver = max(0, llm_ver - offline_ver)
    eff = {
        "total_tokens": total_tok,
        "attempted_llm_cases": attempted_llm,
        "live_token_bearing_cases": live_tok_bearing,
        "deterministic_preserved_excluded": offline_ver,
        "incremental_llm_verified": inc_ver,
        "tokens_per_attempted_llm_case": _safe_div(total_tok, attempted_llm),
        "tokens_per_live_token_bearing_case": _safe_div(total_tok, live_tok_bearing),
        "tokens_per_incremental_llm_verified_solve": _safe_div(total_tok, inc_ver),
        "estimated_total_cost_usd": round(est_cost, 6),
    }
    return (
        {
            "status": str(llm_delta_12.get("status") or "COMPLETED"),
            "source_mode": mode or "live_api",
            "total_cases": total_n,
            "positive_cases": pos_n,
            "oracle_verifiable_positive_cases": pos_n,
            "oracle_free_candidate_cases": 0,
            "negative_controls": neg_n,
            "offline_verified": offline_ver,
            "oracle_verified": llm_ver,
            "candidate_matched": 0,
            "negative_controls_rejected": neg_rej,
            "false_positives": fp,
            "expected_outcome_matched": matched,
            "wilson_95_ci": wilson_95_ci(llm_ver, pos_n),
            "token_efficiency": eff,
        },
        None,
    )


def build_reconciled_benchmark_ledger(
    *,
    heldout_105: Mapping[str, Any] | None = None,
    independent_78: Mapping[str, Any] | None = None,
    llm_delta_12: Mapping[str, Any] | None = None,
    web263_baseline: Mapping[str, Any] | None = None,
    web263_llm: Mapping[str, Any] | None = None,
    mocked_runs: Sequence[Mapping[str, Any]] | None = None,
    prior_web263_llm_snapshot: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Build the Section-14 & Section-15 reconciled benchmark accounting ledger.

    Separates the 4 disjoint evaluation suites, separates positive oracle-verifiable
    cases from intentionally oracle-free `CANDIDATE`-expected cases and negative
    controls, keeps mocked evaluations strictly isolated from live API runs, emits
    a mutually exclusive Web-263 `execution_breakdown`, and computes honest
    incremental LLM token/cost efficiency (never dividing LLM tokens by
    deterministic baseline solves).
    """
    mocked_evaluations: list[dict[str, Any]] = [
        dict(m) for m in (mocked_runs or ()) if isinstance(m, Mapping)
    ]

    # --- Suite 1: heldout_105 ---
    if heldout_105 and isinstance(heldout_105, Mapping):
        h_rows = [r for r in (heldout_105.get("rows") or []) if isinstance(r, Mapping)]
        if h_rows:
            h_neg = [r for r in h_rows if str(r.get("kind") or "").startswith("negative")]
            h_cand_only = [r for r in h_rows if str(r.get("kind") or "") == "positive_candidate_no_oracle"]
            h_pos_oracle = [
                r
                for r in h_rows
                if not str(r.get("kind") or "").startswith("negative")
                and str(r.get("kind") or "") != "positive_candidate_no_oracle"
            ]
            h_total = len(h_rows)
            h_pos_total = len(h_pos_oracle) + len(h_cand_only)
            h_ver = sum(1 for r in h_pos_oracle if str(r.get("flag_status") or "").upper() == "VERIFIED")
            h_cand_ok = sum(
                1
                for r in h_cand_only
                if str(r.get("flag_status") or "").upper() == "CANDIDATE" and bool(r.get("matched_expected", True))
            )
            h_neg_rej = sum(1 for r in h_neg if int(r.get("false_positives") or 0) == 0)
            h_fp = sum(int(r.get("false_positives") or 0) for r in h_rows)
            h_matched = sum(1 for r in h_rows if bool(r.get("matched_expected")))
        else:
            h_total = int(heldout_105.get("total_attempted") or 0)
            h_ver = int(heldout_105.get("verified_flags") or 0)
            h_cand_ok = int(heldout_105.get("unverified_candidates") or 0)
            h_neg_n = int(heldout_105.get("unresolved_or_controls") or 0)
            h_pos_oracle = []
            h_cand_only = []
            h_neg = []
            h_pos_total = h_ver + h_cand_ok
            h_fp = int(heldout_105.get("false_positives") or 0)
            h_neg_rej = max(0, h_neg_n - h_fp)
            h_matched = int(heldout_105.get("matched_expected") or 0)
        h_oracle_n = len(h_pos_oracle) if h_rows else h_ver
        h_cand_n = len(h_cand_only) if h_rows else h_cand_ok
        h_neg_count = len(h_neg) if h_rows else max(0, h_total - h_pos_total)
        s_heldout = {
            "status": "COMPLETED" if h_total > 0 else "NOT_RUN",
            "source_mode": "deterministic_offline",
            "total_cases": h_total,
            "positive_cases": h_pos_total,
            "oracle_verifiable_positive_cases": h_oracle_n,
            "oracle_free_candidate_cases": h_cand_n,
            "negative_controls": h_neg_count,
            "oracle_verified": h_ver,
            "candidate_matched": h_cand_ok,
            "negative_controls_rejected": h_neg_rej,
            "false_positives": h_fp,
            "expected_outcome_matched": h_matched,
            "wilson_95_ci": wilson_95_ci(h_ver, h_oracle_n),
        }
    else:
        s_heldout = {
            "status": "NOT_RUN",
            "source_mode": "none",
            "total_cases": 0,
            "positive_cases": 0,
            "oracle_verifiable_positive_cases": 0,
            "oracle_free_candidate_cases": 0,
            "negative_controls": 0,
            "oracle_verified": 0,
            "candidate_matched": 0,
            "negative_controls_rejected": 0,
            "false_positives": 0,
            "expected_outcome_matched": 0,
            "wilson_95_ci": None,
        }

    # --- Suite 2: independent_78 ---
    if independent_78 and isinstance(independent_78, Mapping):
        i_cases = [c for c in (independent_78.get("cases") or []) if isinstance(c, Mapping)]
        i_sum = independent_78.get("summary") if isinstance(independent_78.get("summary"), Mapping) else {}
        if i_cases:
            i_pos = [c for c in i_cases if str(c.get("kind") or "").lower() == "positive"]
            i_neg = [c for c in i_cases if str(c.get("kind") or "").lower() != "positive"]
            i_total = len(i_cases)
            i_pos_n = len(i_pos)
            i_neg_n = len(i_neg)
            i_ver = sum(1 for c in i_pos if str(c.get("status") or c.get("verdict") or "").upper() == "VERIFIED")
            i_neg_rej = sum(1 for c in i_neg if not bool(c.get("false_positive")))
            i_fp = sum(1 for c in i_cases if bool(c.get("false_positive")))
            i_matched = sum(1 for c in i_cases if bool(c.get("passed")))
        else:
            i_total = int(i_sum.get("total_cases") or 0)
            i_ver = int(i_sum.get("verified") or 0)
            i_neg_n = int(i_sum.get("true_negatives") or 0)
            i_fp = int(i_sum.get("false_positives") or 0)
            i_pos_n = max(0, i_total - i_neg_n)
            i_neg_rej = max(0, i_neg_n - i_fp)
            i_matched = int(i_sum.get("passed") or 0)
        s_indep = {
            "status": str(independent_78.get("status") or ("COMPLETED" if i_total > 0 else "NOT_RUN")),
            "source_mode": "deterministic_offline",
            "total_cases": i_total,
            "positive_cases": i_pos_n,
            "oracle_verifiable_positive_cases": i_pos_n,
            "oracle_free_candidate_cases": 0,
            "negative_controls": i_neg_n,
            "oracle_verified": i_ver,
            "candidate_matched": 0,
            "negative_controls_rejected": i_neg_rej,
            "false_positives": i_fp,
            "expected_outcome_matched": i_matched,
            "wilson_95_ci": wilson_95_ci(i_ver, i_pos_n),
        }
    else:
        s_indep = {
            "status": "NOT_RUN",
            "source_mode": "none",
            "total_cases": 0,
            "positive_cases": 0,
            "oracle_verifiable_positive_cases": 0,
            "oracle_free_candidate_cases": 0,
            "negative_controls": 0,
            "oracle_verified": 0,
            "candidate_matched": 0,
            "negative_controls_rejected": 0,
            "false_positives": 0,
            "expected_outcome_matched": 0,
            "wilson_95_ci": None,
        }

    # --- Suite 3: live_reasoning_delta_12 ---
    s_delta12, maybe_mock_d12 = _build_delta12_suite_entry(llm_delta_12)
    if maybe_mock_d12 is not None:
        mocked_evaluations.append(maybe_mock_d12)

    # --- Suite 4: web_staging_263 ---
    web_base_norm = _normalize_baseline_summary("web263_baseline", web263_baseline)
    web_llm_acct = _summarize_web263_llm_accounting(web263_llm, web263_baseline)
    if web_llm_acct is not None:
        w_total = web_llm_acct["attempted"]
        w_ver = web_llm_acct["verified"]
        w_fp = web_llm_acct["false_positives"]
        w_mode = "hybrid_deterministic_plus_live_llm"
        w_status = web_llm_acct["status"]
        w_breakdown = web_llm_acct["execution_breakdown"]
    elif web_base_norm["status"] != "NOT_RUN":
        w_total = int(web_base_norm["attempted"] or 0)
        w_ver = int(web_base_norm["verified"] or 0)
        w_fp = int(web_base_norm["false_positive_verified"] or 0)
        w_mode = "deterministic_offline"
        w_status = web_base_norm["status"]
        w_breakdown = {
            "deterministic_preserved_baseline": w_ver,
            "live_llm_completed": 0,
            "quota_interrupted_partial_live": 0,
            "quota_fallback_zero_tokens": max(0, w_total - w_ver),
            "mocked_model": 0,
        }
    else:
        w_total = 0
        w_ver = 0
        w_fp = 0
        w_mode = "none"
        w_status = "NOT_RUN"
        w_breakdown = {k: 0 for k in CANONICAL_EXECUTION_CLASSES}

    s_web263 = {
        "status": w_status,
        "source_mode": w_mode,
        "total_cases": w_total,
        "positive_cases": w_total,
        "oracle_verifiable_positive_cases": w_total,
        "oracle_free_candidate_cases": 0,
        "negative_controls": 0,
        "baseline_verified": web_base_norm["verified"],
        "oracle_verified": w_ver,
        "candidate_matched": 0,
        "negative_controls_rejected": 0,
        "false_positives": w_fp,
        "execution_breakdown": w_breakdown,
        "execution_breakdown_sum": sum(w_breakdown.values()),
        "execution_breakdown_matches_attempted": sum(w_breakdown.values()) == w_total,
        "wilson_95_ci": wilson_95_ci(w_ver, w_total) if w_total > 0 else None,
        "token_efficiency": (
            {
                "total_tokens": web_llm_acct["total_tokens"],
                "prompt_tokens": web_llm_acct["prompt_tokens"],
                "completion_tokens": web_llm_acct["completion_tokens"],
                "cache_hits": web_llm_acct["cache_hits"],
                "api_requests_count": web_llm_acct["api_requests_count"],
                "duplicate_actions_skipped": web_llm_acct["duplicate_actions_skipped"],
                "attempted_llm_cases": web_llm_acct["attempted_llm_cases"],
                "live_token_bearing_cases": web_llm_acct["live_token_bearing_cases"],
                "deterministic_preserved_excluded": web_llm_acct["deterministic_preserved_excluded"],
                "incremental_llm_verified": web_llm_acct["incremental_llm_verified"],
                "newly_verified_ids": web_llm_acct["newly_verified_ids"],
                "tokens_per_attempted_llm_case": web_llm_acct["tokens_per_attempted_llm_case"],
                "tokens_per_live_token_bearing_case": web_llm_acct["tokens_per_live_token_bearing_case"],
                "tokens_per_incremental_llm_verified_solve": web_llm_acct["tokens_per_incremental_llm_verified_solve"],
                "estimated_total_cost_usd": web_llm_acct["estimated_total_cost_usd"],
            }
            if web_llm_acct is not None
            else None
        ),
    }

    suites = {
        "heldout_105": s_heldout,
        "independent_78": s_indep,
        "live_reasoning_delta_12": s_delta12,
        "web_staging_263": s_web263,
    }

    total_unique = sum(s["total_cases"] for s in suites.values())
    total_pos = sum(s["positive_cases"] for s in suites.values())
    total_oracle_pos = sum(s["oracle_verifiable_positive_cases"] for s in suites.values())
    total_oracle_free = sum(s["oracle_free_candidate_cases"] for s in suites.values())
    total_neg = sum(s["negative_controls"] for s in suites.values())
    total_neg_rej = sum(s["negative_controls_rejected"] for s in suites.values())
    total_fp = sum(s["false_positives"] for s in suites.values())
    total_oracle_ver = sum(s["oracle_verified"] for s in suites.values())

    gt_suites = (s_heldout, s_indep, s_delta12)
    gt_cases = sum(s["total_cases"] for s in gt_suites)
    gt_matched = sum(s["expected_outcome_matched"] for s in gt_suites)

    # Combined honest live LLM token efficiency (excludes deterministic solves & mocked runs!)
    comb_tokens = 0
    comb_attempted_llm = 0
    comb_live_tok_cases = 0
    comb_inc_ver = 0
    comb_det_excluded = (
        s_heldout["oracle_verified"]
        + s_indep["oracle_verified"]
        + (s_delta12.get("offline_verified") or 0)
        + (web_llm_acct["deterministic_preserved_excluded"] if web_llm_acct else w_ver)
    )
    comb_cost = 0.0
    if s_delta12.get("token_efficiency"):
        de = s_delta12["token_efficiency"]
        comb_tokens += int(de["total_tokens"])
        comb_attempted_llm += int(de["attempted_llm_cases"])
        comb_live_tok_cases += int(de["live_token_bearing_cases"])
        comb_inc_ver += int(de["incremental_llm_verified"])
        comb_cost += float(de["estimated_total_cost_usd"])
    if web_llm_acct is not None:
        comb_tokens += int(web_llm_acct["total_tokens"])
        comb_attempted_llm += int(web_llm_acct["attempted_llm_cases"])
        comb_live_tok_cases += int(web_llm_acct["live_token_bearing_cases"])
        comb_inc_ver += int(web_llm_acct["incremental_llm_verified"])
        comb_cost += float(web_llm_acct["estimated_total_cost_usd"])

    # Prior vs current Web-263 LLM snapshot reconciliation
    prior_acct = _summarize_web263_llm_accounting(prior_web263_llm_snapshot, web263_baseline)
    if prior_acct is not None and web_llm_acct is not None:
        p_tpi = prior_acct["tokens_per_incremental_llm_verified_solve"]
        c_tpi = web_llm_acct["tokens_per_incremental_llm_verified_solve"]
        prior_vs_current_note = (
            f"Prior Web-263 LLM snapshot: {prior_acct['total_tokens']:,} tokens / "
            f"{prior_acct['incremental_llm_verified']} incremental Web-263 solves = "
            f"{p_tpi} tok/incremental solve vs current run: "
            f"{web_llm_acct['total_tokens']:,} tokens / "
            f"{web_llm_acct['incremental_llm_verified']} incremental Web-263 solves = "
            f"{c_tpi} tok/incremental solve "
            f"(delta verified: {web_llm_acct['verified'] - prior_acct['verified']:+d})."
        )
    elif web_llm_acct is not None:
        prior_vs_current_note = (
            f"Reference prior Web-263 LLM audit reconciled 129,449 tokens / 2 incremental Web-263 solves "
            f"= 64,724.5 tok/incremental solve; current run recorded {web_llm_acct['total_tokens']:,} tokens / "
            f"{web_llm_acct['incremental_llm_verified']} incremental Web-263 solves = "
            f"{web_llm_acct['tokens_per_incremental_llm_verified_solve']} tok/incremental solve."
        )
    else:
        prior_vs_current_note = (
            "Reference prior Web-263 LLM audit reconciled 129,449 tokens / 2 incremental Web-263 solves "
            "= 64,724.5 tok/incremental solve (no current web263_llm run supplied)."
        )

    reconciliation_notes: list[str] = [
        (
            "Prior capability_evaluation.json rollup reported 278/455 (61.1%) because it summed "
            "263 Web + 105 Held-Out (including 14 negative controls and 3 oracle-free CANDIDATE cases) "
            "+ 78 Independent (including 13 negative controls) + 9 positive-only Delta-12 cases "
            "(omitting Delta-12's 3 negative controls), yielding a 278/455 denominator mismatch instead of "
            "458 total unique cases (428 positive: 425 oracle-verifiable + 3 oracle-free CANDIDATE, 30 negative controls)."
        ),
        (
            "Prior token_efficiency of 572.54 tok/solve divided 159,167 live LLM tokens by all 278 solves "
            "(including deterministic baseline solves). Incremental LLM efficiency excludes all deterministic "
            "baseline solves (114 preserved Web-263 solves + deterministic Held-Out/Independent solves)."
        ),
        (
            "Prior Web-263 LLM run execution partition sums exactly to 263: "
            "114 deterministic_preserved_baseline + 12 live token-bearing cases "
            "(6 live_llm_completed + 6 quota_interrupted_partial_live) + "
            "137 quota_fallback_zero_tokens = 149 attempted unresolved cases + 114 preserved = 263 "
            "(114 preserved baseline solves excluded from incremental LLM credit; 2 incremental solves: LAB-006, LAB-007)."
        ),
    ]

    return {
        "schema_version": "section14_15_reconciled_v1",
        "generated_at": _utc_now(),
        "suites": suites,
        "mocked_evaluations": mocked_evaluations,
        "totals": {
            "total_unique_cases": total_unique,
            "positive_cases": total_pos,
            "oracle_verifiable_positive_cases": total_oracle_pos,
            "oracle_free_candidate_positive_cases": total_oracle_free,
            "negative_controls": total_neg,
            "negative_controls_rejected": total_neg_rej,
            "negative_control_rejection_rate_pct": (
                round(100.0 * total_neg_rej / total_neg, 2) if total_neg > 0 else None
            ),
            "false_positives": total_fp,
            "ground_truth_labeled_cases": gt_cases,
            "expected_outcome_matched": gt_matched,
            "expected_outcome_match_rate": _safe_div(gt_matched, gt_cases, 6),
            "expected_outcome_match_rate_pct": (
                round(100.0 * gt_matched / gt_cases, 2) if gt_cases > 0 else None
            ),
            "oracle_verified_positive_total": total_oracle_ver,
            "oracle_verified_positive_rate_pct": (
                round(100.0 * total_oracle_ver / total_oracle_pos, 2) if total_oracle_pos > 0 else None
            ),
            "wilson_95_ci_oracle_positive": wilson_95_ci(total_oracle_ver, total_oracle_pos) if total_oracle_pos > 0 else None,
            "wilson_95_ci_negative_rejection": wilson_95_ci(total_neg_rej, total_neg) if total_neg > 0 else None,
        },
        "execution_breakdown": w_breakdown,
        "token_efficiency": {
            "web263_llm": s_web263["token_efficiency"],
            "live_reasoning_delta_12": s_delta12.get("token_efficiency"),
            "combined_live_llm": {
                "total_tokens": comb_tokens,
                "attempted_llm_cases": comb_attempted_llm,
                "live_token_bearing_cases": comb_live_tok_cases,
                "incremental_llm_verified": comb_inc_ver,
                "deterministic_solves_excluded_from_denominator": comb_det_excluded,
                "tokens_per_attempted_llm_case": _safe_div(comb_tokens, comb_attempted_llm),
                "tokens_per_live_token_bearing_case": _safe_div(comb_tokens, comb_live_tok_cases),
                "tokens_per_incremental_llm_verified_solve": _safe_div(comb_tokens, comb_inc_ver),
                "estimated_total_cost_usd": round(comb_cost, 6),
            },
            "prior_vs_current_web263_llm_note": prior_vs_current_note,
        },
        "reconciliation_notes": reconciliation_notes,
    }


__all__ = [
    "ASSURANCE_STAGES",
    "AssuranceCycleRecord",
    "BenchmarkAssuranceEngine",
    "CANONICAL_EXECUTION_CLASSES",
    "DEFAULT_BASELINE_LABELS",
    "FAILURE_ATTRIBUTIONS",
    "REGRESSED_HELDOUT_CASE_IDS",
    "ResourceUsageSnapshot",
    "attribute_failure",
    "build_reconciled_benchmark_ledger",
    "build_regression_case_comparison",
    "capture_resource_snapshot",
    "compare_three_baselines",
    "compute_confusion_metrics",
    "compute_resource_delta",
    "wilson_95_ci",
]
