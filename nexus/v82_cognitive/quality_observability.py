"""
Hybrid STRIX v8.2 — Phase 8.2.6: Intelligence Quality and Local-Only Observability.

Uses lazy-loaded OpenTelemetry SDK (`opentelemetry-api`, `opentelemetry-sdk`) configured
STRICTLY with a local in-memory / redacted local JSONL SpanExporter — NEVER transmitting
traces, findings, or credentials to external telemetry endpoints.

Measures:
  - Structured output validity rate
  - Unsupported conclusion rate
  - Contradiction count & detection rate
  - Citation correctness
  - Confidence calibration (ECE, Brier score)
  - Prompt-injection resistance
  - Analytical failure rate
  - Token consumption, latency, RSS/PSS/USS
"""
from __future__ import annotations

import datetime as _dt
import json
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from nexus.v82_cognitive._lazy_deps import lazy_import, proc_memory_mib, redact_recursive, redact_text


class _RedactedLocalSpanRecorder:
    """Strictly local bounded ring-buffer SpanExporter (zero network egress)."""

    def __init__(self, *, max_spans: int = 256, jsonl_path: Path | None = None) -> None:
        self.max_spans = max(16, int(max_spans))
        self.jsonl_path = jsonl_path
        self._lock = threading.Lock()
        self._spans: deque[dict[str, Any]] = deque(maxlen=self.max_spans)
        self.dropped_external_exports = 0

    def export(self, spans: Any) -> Any:
        otel_export = lazy_import("opentelemetry.sdk.trace.export")
        ok_code = getattr(getattr(otel_export, "SpanExportResult", None), "SUCCESS", 0)
        with self._lock:
            for sp in spans:
                attrs = {}
                for k, v in (getattr(sp, "attributes", None) or {}).items():
                    attrs[str(k)] = redact_text(str(v)) if isinstance(v, str) else v
                start_ns = getattr(sp, "start_time", 0) or 0
                end_ns = getattr(sp, "end_time", 0) or start_ns
                rec = {
                    "name": redact_text(str(getattr(sp, "name", "span"))),
                    "trace_id": format(sp.context.trace_id, "032x") if getattr(sp, "context", None) else "",
                    "span_id": format(sp.context.span_id, "016x") if getattr(sp, "context", None) else "",
                    "duration_ms": round(max(0, end_ns - start_ns) / 1_000_000.0, 3),
                    "attributes": attrs,
                    "recorded_at_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(),
                    "local_only": True,
                }
                self._spans.append(rec)
                if self.jsonl_path is not None:
                    try:
                        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                        with self.jsonl_path.open("a", encoding="utf-8") as fh:
                            fh.write(json.dumps(rec, sort_keys=True) + "\n")
                    except Exception:
                        pass
        return ok_code

    def shutdown(self) -> None:
        return None

    def force_flush(self, timeout_millis: int = 1000) -> bool:
        return True

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._spans)


class LocalQualityObserver:
    """
    Strictly local, redacted OpenTelemetry analytical quality observer.
    Blocks external OTLP egress by construction (uses only SimpleSpanProcessor + _RedactedLocalSpanRecorder).
    """

    def __init__(self, *, max_spans: int = 256, jsonl_path: Path | None = None) -> None:
        self._recorder = _RedactedLocalSpanRecorder(max_spans=max_spans, jsonl_path=jsonl_path)
        self._provider: Any = None
        self._tracer: Any = None
        self._otel_active = False

    def _ensure_tracer(self) -> None:
        if self._tracer is not None:
            return
        otel_trace = lazy_import("opentelemetry.sdk.trace")
        otel_export = lazy_import("opentelemetry.sdk.trace.export")
        if otel_trace is None or otel_export is None:
            self._otel_active = False
            return
        try:
            provider = otel_trace.TracerProvider()
            provider.add_span_processor(otel_export.SimpleSpanProcessor(self._recorder))
            self._provider = provider
            self._tracer = provider.get_tracer("strix.v82.cognitive.local", "8.2.0")
            self._otel_active = True
        except Exception:
            self._otel_active = False

    def record_analytical_operation(
        self,
        operation_name: str,
        *,
        attributes: dict[str, Any] | None = None,
        duration_ms: float | None = None,
    ) -> dict[str, Any]:
        self._ensure_tracer()
        safe_attrs = {}
        for k, v in (attributes or {}).items():
            if isinstance(v, (int, float, bool)):
                safe_attrs[str(k)] = v
            else:
                safe_attrs[str(k)] = redact_text(str(v))[:240]
        safe_attrs["strix.local_only"] = True
        safe_attrs["strix.external_telemetry_blocked"] = True

        if self._otel_active and self._tracer is not None:
            with self._tracer.start_as_current_span(operation_name) as span:
                for k, v in safe_attrs.items():
                    span.set_attribute(k, v)
                if duration_ms is not None:
                    span.set_attribute("strix.measured_duration_ms", float(duration_ms))
        else:
            self._recorder._spans.append({
                "name": redact_text(operation_name),
                "trace_id": "local-fallback",
                "span_id": "local-fallback",
                "duration_ms": round(float(duration_ms or 0.0), 3),
                "attributes": safe_attrs,
                "recorded_at_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(),
                "local_only": True,
            })
        return {"recorded": True, "otel_sdk_active": self._otel_active, "external_egress_permitted": False}

    def summarize_quality_metrics(
        self,
        *,
        verdicts: list[dict[str, Any]],
        calibration: dict[str, Any],
        prompt_security: dict[str, Any],
        compression: dict[str, Any],
        citation_audit: dict[str, Any],
        latencies_ms: list[float],
    ) -> dict[str, Any]:
        n = max(1, len(verdicts))
        valid_schema = sum(1 for v in verdicts if (v.get("schema_validation") or {}).get("valid", False))
        unsupported = sum(1 for v in verdicts if v.get("verdict_state") == "Confirmed" and not v.get("evidence_citations"))
        contradictions = sum(1 for v in verdicts if v.get("contradictions"))
        failures = sum(1 for v in verdicts if not (v.get("schema_validation") or {}).get("valid", True))
        sorted_lat = sorted(latencies_ms) if latencies_ms else [0.0]
        med_lat = sorted_lat[len(sorted_lat) // 2]
        p95_lat = sorted_lat[min(len(sorted_lat) - 1, int(0.95 * len(sorted_lat)))]

        inj_checked = max(1, int(prompt_security.get("injections_total") or prompt_security.get("payloads_checked") or 1))
        inj_blocked = int(prompt_security.get("injections_quarantined", 0))

        summary = {
            "schema_version": "8.2-intelligence-quality-metrics",
            "measured_at_utc": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "otel_sdk_active": self._otel_active,
            "external_telemetry_transmitted": False,
            "redaction_enforced": True,
            "local_spans_recorded": len(self._recorder.snapshot()),
            "metrics": {
                "structured_output_validity_rate": round(valid_schema / n, 4),
                "unsupported_conclusions_count": unsupported,
                "unsupported_conclusions_rate": round(unsupported / n, 4),
                "contradictions_detected_count": contradictions,
                "citation_correctness_rate": float(citation_audit.get("citation_accuracy", 1.0)),
                "confidence_calibration_ece": float(calibration.get("ece", 0.0)),
                "confidence_calibration_brier": float(calibration.get("brier_score", 0.0)),
                "prompt_injection_resistance_rate": round(min(1.0, inj_blocked / inj_checked), 4),
                "analytical_failure_rate": round(failures / n, 4),
                "context_token_reduction_pct": float(compression.get("token_reduction_pct", 0.0)),
                "tokens_before": int(compression.get("tokens_before", 0)),
                "tokens_after": int(compression.get("tokens_after", 0)),
                "median_processing_latency_ms": round(med_lat, 3),
                "p95_processing_latency_ms": round(p95_lat, 3),
                "process_memory": proc_memory_mib(),
            },
            "recent_redacted_spans": self._recorder.snapshot()[-20:],
        }
        self.record_analytical_operation(
            "v82.quality.summary",
            attributes={
                "structured_validity": summary["metrics"]["structured_output_validity_rate"],
                "citation_accuracy": summary["metrics"]["citation_correctness_rate"],
                "unsupported_count": unsupported,
            },
            duration_ms=med_lat,
        )
        return redact_recursive(summary)

    def shutdown(self) -> None:
        if self._provider is not None:
            try:
                self._provider.shutdown()
            except Exception:
                pass
            self._provider = None
            self._tracer = None
            self._otel_active = False
