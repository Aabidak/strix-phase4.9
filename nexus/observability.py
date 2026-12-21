#!/usr/bin/env python3
"""
STRIX Unified Observability, Optional OTLP/Langfuse Exporters, Service Health,
Prometheus Metrics & Admin LoginGuard (`nexus/observability.py`).

Selectively adapted from PentAGI (MIT License, commit `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b`):
  - `backend/pkg/observability/{obs.go, otelclient.go, lfclient.go, langfuse/noop.go}`
  - `backend/pkg/server/auth/login_guard.go`

Design Invariants:
  1. Zero new third-party dependencies (stdlib HTTP/JSON + optional already-installed `opentelemetry`).
  2. External exporters (OTLP / Langfuse) are DISABLED by default and enforce a strict
     localhost-only URL policy (`127.0.0.1`, `localhost`, `::1`) unless
     `STRIX_OBSERVABILITY_ALLOW_REMOTE=1` is explicitly set by the operator.
  3. Every span attribute, error message, and generation record is scrubbed via
     `nexus.execution_trace.redact_sensitive_text()` BEFORE persistence or export.
  4. Strict test vs operational telemetry separation: `run_bound` spans write to
     `logs/otel_spans.jsonl`; `test_scoped`/`unscoped` spans write to `logs/otel_test_spans.jsonl`.
  5. Bounded non-blocking background flush queue so an unreachable collector NEVER stalls STRIX.
"""

from __future__ import annotations

import base64
import collections
import datetime
import hmac
import json
import os
import queue
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

STRIX_HOME = Path(os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent.parent if (Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox")) else (os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent))
OTEL_SPANS_LOG = STRIX_HOME / "logs" / "otel_spans.jsonl"
OTEL_TEST_SPANS_LOG = STRIX_HOME / "logs" / "otel_test_spans.jsonl"

_LOCALHOST_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_PROJECT_ID_RE = re.compile(r"^PRJ-[A-Za-z0-9_-]{4,48}$")
_RUN_ID_RE = re.compile(r"^RUN-[A-Za-z0-9_-]{4,48}$")
_DEFAULT_LOG_MAX_BYTES = 10 * 1024 * 1024  # 10 MiB per JSONL file
_DEFAULT_LOG_KEEP_FILES = 3
_ROTATE_LOCK = threading.Lock()


def rotate_jsonl_if_needed(
    path: Path,
    *,
    max_bytes: int | None = None,
    keep_files: int = _DEFAULT_LOG_KEEP_FILES,
) -> bool:
    """
    Bounded, atomic size-based rotation for STRIX JSONL telemetry logs.
    Preserves `.1`..`.keep_files` rotated archives without silently discarding recent history.
    Returns True if a rotation was performed.
    """
    limit = int(
        max_bytes
        if max_bytes is not None
        else int(os.environ.get("STRIX_OBS_LOG_MAX_BYTES", str(_DEFAULT_LOG_MAX_BYTES)) or _DEFAULT_LOG_MAX_BYTES)
    )
    if limit <= 0:
        return False
    keep = max(1, min(20, int(keep_files)))
    p = Path(path)
    with _ROTATE_LOCK:
        try:
            if not p.is_file() or p.stat().st_size < limit:
                return False
            for idx in range(keep, 1, -1):
                older = p.with_name(f"{p.name}.{idx - 1}")
                dest = p.with_name(f"{p.name}.{idx}")
                if older.exists():
                    os.replace(older, dest)
            os.replace(p, p.with_name(f"{p.name}.1"))
            return True
        except OSError:
            return False


def sanitize_attribution_headers(
    raw_project_id: str,
    raw_run_id: str,
    *,
    source: str = "unauthenticated_client_header",
) -> tuple[str, str, str]:
    """
    Validate incoming project/run attribution identifiers from untrusted local HTTP headers.
    Returns `(project_id, run_id, attribution_provenance)`:
      - Malformed or mismatched IDs are rejected to `("", "", "rejected_invalid_header")`
      - Empty IDs return `("", "", "unattributed")`
      - Syntactically valid IDs return `(pid, rid, source)` — explicitly marked as
        unauthenticated client headers rather than cryptographically verified identities.
    """
    pid = str(raw_project_id or "").strip()
    rid = str(raw_run_id or "").strip()
    if not pid and not rid:
        return "", "", "unattributed"
    if not (_PROJECT_ID_RE.match(pid) and _RUN_ID_RE.match(rid)):
        return "", "", "rejected_invalid_header"
    return pid, rid, str(source or "unauthenticated_client_header")


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _utc_now_ns() -> int:
    return time.time_ns()


def _redact(val: Any, max_len: int = 320) -> str:
    try:
        from nexus.execution_trace import redact_sensitive_text
        return redact_sensitive_text(val, max_len=max_len)
    except Exception:
        s = str(val or "")
        return s[:max_len]


def _classify_scope(project_id: str, run_id: str, name: str = "") -> str:
    """
    Classify span scope strictly into 3 distinct categories:
      - `test_scoped`: test processes / synthetic test prefixes -> `otel_test_spans.jsonl` ONLY
      - `run_bound`: non-test operational calls with valid (project_id, run_id) -> `otel_spans.jsonl`
      - `unattributed`: non-test live daemon calls lacking bound project/run IDs -> `otel_spans.jsonl`
        (NEVER mixed into `otel_test_spans.jsonl` and NEVER exported as a fake bound run)
    """
    try:
        from nexus.mcp_observability import classify_telemetry_scope
        raw = classify_telemetry_scope(project_id, run_id, name)
        if raw == "unscoped":
            return "unattributed"
        return raw
    except Exception:
        if os.environ.get("STRIX_TEST_MODE", "").strip() == "1":
            return "test_scoped"
        if not str(project_id or "").strip() or not str(run_id or "").strip():
            return "unattributed"
        return "run_bound"


def is_allowed_observability_url(url: str, *, allow_remote: bool | None = None) -> tuple[bool, str]:
    """
    Fail-closed privacy guard: allow ONLY `http`/`https` endpoints targeting localhost
    (`127.0.0.1`, `localhost`, `::1`) unless `STRIX_OBSERVABILITY_ALLOW_REMOTE=1` is set.
    Prevents accidental exfiltration of assessment metadata to external SaaS endpoints.
    """
    u = str(url or "").strip()
    if not u:
        return False, "empty_url"
    parsed = urllib.parse.urlparse(u)
    if parsed.scheme not in ("http", "https"):
        return False, f"unsupported_scheme:{parsed.scheme or 'none'}"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "missing_hostname"
    remote_ok = (
        bool(allow_remote)
        if allow_remote is not None
        else (os.environ.get("STRIX_OBSERVABILITY_ALLOW_REMOTE", "").strip() == "1")
    )
    if not remote_ok and host not in _LOCALHOST_HOSTS:
        return False, f"remote_observability_blocked:{host}"
    return True, "ok"


def parse_traceparent(header_val: str) -> tuple[str, str]:
    """Parse W3C traceparent (`00-<32hex trace_id>-<16hex parent_span_id>-<2hex flags>`)."""
    raw = str(header_val or "").strip().lower()
    parts = raw.split("-")
    if len(parts) == 4 and len(parts[1]) == 32 and len(parts[2]) == 16:
        if all(c in "0123456789abcdef" for c in parts[1]) and all(c in "0123456789abcdef" for c in parts[2]):
            if parts[1] != "0" * 32 and parts[2] != "0" * 16:
                return parts[1], parts[2]
    return secrets.token_hex(16), ""


def sanitize_attributes(attrs: dict[str, Any] | None) -> dict[str, Any]:
    """Redact all string values and strip disallowed secret keys before telemetry emission."""
    out: dict[str, Any] = {}
    if not isinstance(attrs, dict):
        return out
    blocked_key_substrings = ("password", "secret", "authorization", "cookie", "api_key", "apikey", "private_key", "access_token", "refresh_token")
    for k, v in attrs.items():
        ks = str(k or "").strip()[:80]
        if not ks:
            continue
        kl = ks.lower()
        if any(b in kl for b in blocked_key_substrings):
            out[ks] = "[REDACTED]"
            continue
        if isinstance(v, (bool, int, float)):
            out[ks] = v
        elif v is None:
            continue
        else:
            out[ks] = _redact(v, max_len=240)
    return out


# ==============================================================================
# 1. ADMIN AUTHENTICATION & BRUTE-FORCE LOGIN GUARD
#    Adapted from PentAGI `backend/pkg/server/auth/login_guard.go` (MIT)
# ==============================================================================

class LoginGuard:
    """
    Bounded, thread-safe sliding-window brute-force guard (adapted from PentAGI `LoginGuard`).
    Enforces per-client attempt limits and temporary lockouts with O(1) bounded memory (`max_entries=4096`).
    """

    MAX_ENTRIES = 4096

    def __init__(
        self,
        *,
        limit: int = 10,
        window_sec: float = 60.0,
        lockout_sec: float = 300.0,
        clock: Any = None,
    ) -> None:
        self.limit = max(1, int(limit))
        self.window_sec = max(1.0, float(window_sec))
        self.lockout_sec = max(1.0, float(lockout_sec))
        self._now = clock or time.monotonic
        self._lock = threading.Lock()
        # key -> {"attempts": int, "window_ends": float, "locked_until": float}
        self._entries: dict[str, dict[str, Any]] = {}

    def _evict_if_full_locked(self, now: float) -> None:
        if len(self._entries) < self.MAX_ENTRIES:
            return
        expired = [k for k, e in self._entries.items() if now >= max(e["window_ends"], e["locked_until"])]
        for k in expired:
            self._entries.pop(k, None)
        if len(self._entries) >= self.MAX_ENTRIES:
            oldest_k = min(self._entries.items(), key=lambda kv: max(kv[1]["window_ends"], kv[1]["locked_until"]))[0]
            self._entries.pop(oldest_k, None)

    def take(self, key: str) -> tuple[float, bool]:
        """Record an authentication attempt. Returns `(retry_after_sec, allowed)`."""
        k = str(key or "").strip()
        if not k:
            return 0.0, True
        with self._lock:
            now = float(self._now())
            entry = self._entries.get(k)
            if entry is None:
                self._evict_if_full_locked(now)
                entry = {"attempts": 0, "window_ends": now + self.window_sec, "locked_until": 0.0}
                self._entries[k] = entry
            if now < entry["locked_until"]:
                return round(entry["locked_until"] - now, 2), False
            if now > entry["window_ends"]:
                entry["attempts"] = 0
                entry["window_ends"] = now + self.window_sec
            entry["attempts"] += 1
            if entry["attempts"] > self.limit:
                entry["attempts"] = 0
                entry["locked_until"] = now + self.lockout_sec
                return round(self.lockout_sec, 2), False
            return 0.0, True

    def reset(self, key: str) -> None:
        k = str(key or "").strip()
        if not k:
            return
        with self._lock:
            self._entries.pop(k, None)

    def relax(self, key: str) -> None:
        k = str(key or "").strip()
        if not k:
            return
        with self._lock:
            entry = self._entries.get(k)
            if not entry:
                return
            entry["attempts"] //= 2
            if entry["attempts"] == 0 and float(self._now()) >= entry["locked_until"]:
                self._entries.pop(k, None)

    def refund(self, key: str) -> None:
        k = str(key or "").strip()
        if not k:
            return
        with self._lock:
            entry = self._entries.get(k)
            if entry and entry["attempts"] > 0:
                entry["attempts"] -= 1


def verify_admin_token(provided_token: str, expected_token: str | None = None) -> bool:
    """Constant-time administrative token verification (`hmac.compare_digest`)."""
    exp = str(expected_token if expected_token is not None else os.environ.get("STRIX_ADMIN_TOKEN", "")).strip()
    if not exp:
        return True  # Opt-in disabled when STRIX_ADMIN_TOKEN is unset
    prov = str(provided_token or "").strip()
    if prov.lower().startswith("bearer "):
        prov = prov[7:].strip()
    if not prov:
        return False
    return hmac.compare_digest(prov.encode("utf-8"), exp.encode("utf-8"))


# ==============================================================================
# 2. OPTIONAL NON-BLOCKING OTLP/HTTP & LANGFUSE EXPORTERS + UNIFIED OBSERVER
#    Adapted from PentAGI `obs.go`, `otelclient.go`, `lfclient.go`, `noop.go` (MIT)
# ==============================================================================

class StrixObserver:
    """
    Lightweight, zero-bloat observability hub for STRIX:
      - Always maintains bounded in-memory metrics + redacted span ring buffer.
      - Persists redacted spans locally to `otel_spans.jsonl` (operational) or
        `otel_test_spans.jsonl` (test/unscoped) with strict run/project separation.
      - Optionally forwards OTLP/HTTP JSON spans (`STRIX_OTEL_ENDPOINT`) and/or
        Langfuse v2 ingestion batches (`STRIX_LANGFUSE_BASE_URL` + keys) over a
        bounded async queue with localhost-only privacy enforcement and clean
        `force_flush()` / `shutdown()` lifecycle.
    """

    def __init__(
        self,
        *,
        service_name: str = "strix",
        otel_endpoint: str | None = None,
        langfuse_base_url: str | None = None,
        langfuse_public_key: str | None = None,
        langfuse_secret_key: str | None = None,
        allow_remote: bool | None = None,
        prod_log_path: Path = OTEL_SPANS_LOG,
        test_log_path: Path = OTEL_TEST_SPANS_LOG,
        queue_size: int = 128,
        export_timeout_sec: float = 3.0,
        max_log_bytes: int | None = None,
        keep_rotated_files: int = _DEFAULT_LOG_KEEP_FILES,
    ) -> None:
        self.service_name = service_name
        self.prod_log_path = Path(prod_log_path)
        self.test_log_path = Path(test_log_path)
        self.export_timeout_sec = max(0.5, float(export_timeout_sec))
        self.max_log_bytes = max_log_bytes
        self.keep_rotated_files = max(1, int(keep_rotated_files))

        raw_otel = str(otel_endpoint if otel_endpoint is not None else os.environ.get("STRIX_OTEL_ENDPOINT", "")).strip()
        raw_lf = str(langfuse_base_url if langfuse_base_url is not None else os.environ.get("STRIX_LANGFUSE_BASE_URL", "")).strip()
        self._lf_pub = str(langfuse_public_key if langfuse_public_key is not None else os.environ.get("STRIX_LANGFUSE_PUBLIC_KEY", "")).strip()
        self._lf_sec = str(langfuse_secret_key if langfuse_secret_key is not None else os.environ.get("STRIX_LANGFUSE_SECRET_KEY", "")).strip()

        otel_ok, otel_why = is_allowed_observability_url(raw_otel, allow_remote=allow_remote) if raw_otel else (False, "disabled")
        lf_ok, lf_why = (
            is_allowed_observability_url(raw_lf, allow_remote=allow_remote)
            if (raw_lf and self._lf_pub and self._lf_sec)
            else (False, "disabled" if not raw_lf else "missing_keys")
        )

        self.otel_endpoint = raw_otel.rstrip("/") if otel_ok else ""
        self.otel_status = "enabled" if otel_ok else otel_why
        self.langfuse_base_url = raw_lf.rstrip("/") if lf_ok else ""
        self.langfuse_status = "enabled" if lf_ok else lf_why

        self._lock = threading.Lock()
        self._recent_spans: collections.deque[dict[str, Any]] = collections.deque(maxlen=200)
        self._metrics: dict[str, Any] = {
            "spans_recorded": 0,
            "spans_prod": 0,
            "spans_unattributed": 0,
            "spans_test_isolated": 0,
            "llm_requests_total": 0,
            "llm_errors_total": 0,
            "llm_tokens_prompt": 0,
            "llm_tokens_completion": 0,
            "llm_tokens_cached": 0,
            "llm_latency_ms_sum": 0.0,
            "llm_by_provider": {},
            "llm_errors_by_class": {},
            "otel_exported": 0,
            "otel_export_errors": 0,
            "langfuse_exported": 0,
            "langfuse_export_errors": 0,
            "queue_dropped": 0,
            "log_rotations": 0,
        }

        self._queue: queue.Queue[tuple[str, dict[str, Any]] | None] = queue.Queue(maxsize=max(16, int(queue_size)))
        self._stop_evt = threading.Event()
        self._worker: threading.Thread | None = None
        if self.otel_endpoint or self.langfuse_base_url:
            self._worker = threading.Thread(target=self._export_loop, name="strix-obs-exporter", daemon=True)
            self._worker.start()

    def _enqueue_export(self, kind: str, payload: dict[str, Any]) -> None:
        if not (self.otel_endpoint or self.langfuse_base_url) or self._stop_evt.is_set():
            return
        try:
            self._queue.put_nowait((kind, payload))
        except queue.Full:
            with self._lock:
                self._metrics["queue_dropped"] += 1

    def _post_json(self, url: str, body_obj: dict[str, Any], headers: dict[str, str]) -> bool:
        raw = json.dumps(body_obj).encode("utf-8")
        req = urllib.request.Request(url, data=raw, headers={"Content-Type": "application/json", **headers}, method="POST")
        for _attempt in range(2):
            try:
                with urllib.request.urlopen(req, timeout=self.export_timeout_sec) as resp:
                    if 200 <= resp.status < 300:
                        return True
            except Exception:
                time.sleep(0.15)
        return False

    def _export_otel_span(self, span: dict[str, Any]) -> None:
        if not self.otel_endpoint:
            return
        url = self.otel_endpoint if self.otel_endpoint.endswith("/v1/traces") else f"{self.otel_endpoint}/v1/traces"
        otlp_attrs = []
        for k, v in (span.get("attributes") or {}).items():
            if isinstance(v, bool):
                otlp_attrs.append({"key": k, "value": {"boolValue": v}})
            elif isinstance(v, int):
                otlp_attrs.append({"key": k, "value": {"intValue": str(v)}})
            elif isinstance(v, float):
                otlp_attrs.append({"key": k, "value": {"doubleValue": v}})
            else:
                otlp_attrs.append({"key": k, "value": {"stringValue": str(v)}})
        otlp_payload = {
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": self.service_name}},
                        {"key": "strix.telemetry_scope", "value": {"stringValue": str(span.get("telemetry_scope") or "unscoped")}},
                    ]
                },
                "scopeSpans": [{
                    "scope": {"name": "strix.observability", "version": "1.0.0"},
                    "spans": [{
                        "traceId": span["trace_id"],
                        "spanId": span["span_id"],
                        "parentSpanId": span.get("parent_span_id") or "",
                        "name": span["name"],
                        "kind": 1,
                        "startTimeUnixNano": str(span["start_time_ns"]),
                        "endTimeUnixNano": str(span["end_time_ns"]),
                        "attributes": otlp_attrs,
                        "status": {
                            "code": 2 if span.get("status") == "error" else 1,
                            "message": str(span.get("error") or ""),
                        },
                    }],
                }],
            }]
        }
        ok = self._post_json(url, otlp_payload, {})
        with self._lock:
            self._metrics["otel_exported" if ok else "otel_export_errors"] += 1

    def _export_langfuse_generation(self, gen: dict[str, Any]) -> None:
        if not self.langfuse_base_url:
            return
        url = f"{self.langfuse_base_url}/api/public/ingestion"
        token = base64.b64encode(f"{self._lf_pub}:{self._lf_sec}".encode("utf-8")).decode("ascii")
        now_iso = gen.get("timestamp") or _utc_now_iso()
        batch = {
            "batch": [
                {
                    "id": f"tr-{gen['span_id']}",
                    "type": "trace-create",
                    "timestamp": now_iso,
                    "body": {
                        "id": gen["trace_id"],
                        "name": gen["name"],
                        "sessionId": gen.get("run_id") or "",
                        "userId": gen.get("project_id") or "",
                        "metadata": sanitize_attributes({
                            "project_id": gen.get("project_id", ""),
                            "run_id": gen.get("run_id", ""),
                            "request_id": gen.get("request_id", ""),
                            "telemetry_scope": gen.get("telemetry_scope", ""),
                        }),
                    },
                },
                {
                    "id": f"gen-{gen['span_id']}",
                    "type": "generation-create",
                    "timestamp": now_iso,
                    "body": {
                        "id": gen["span_id"],
                        "traceId": gen["trace_id"],
                        "name": gen["name"],
                        "model": gen.get("model", ""),
                        "startTime": gen.get("start_time_iso") or now_iso,
                        "endTime": gen.get("end_time_iso") or now_iso,
                        "level": "ERROR" if gen.get("status") == "error" else "DEFAULT",
                        "statusMessage": _redact(gen.get("error", ""), max_len=160),
                        "usage": {
                            "input": int(gen.get("prompt_tokens") or 0),
                            "output": int(gen.get("completion_tokens") or 0),
                            "total": int(gen.get("total_tokens") or 0),
                        },
                        "metadata": sanitize_attributes({
                            "provider": gen.get("provider", ""),
                            "slot_id": gen.get("slot_id", ""),
                            "retry_hops": int(gen.get("retry_hops") or 0),
                            "error_class": gen.get("error_class", ""),
                            "latency_ms": float(gen.get("latency_ms") or 0.0),
                            "privacy_mode": "redacted_metadata_only",
                        }),
                    },
                },
            ]
        }
        ok = self._post_json(url, batch, {"Authorization": f"Basic {token}"})
        with self._lock:
            self._metrics["langfuse_exported" if ok else "langfuse_export_errors"] += 1

    def _export_loop(self) -> None:
        while not self._stop_evt.is_set():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                self._queue.task_done()
                break
            kind, payload = item
            try:
                if kind == "otel":
                    self._export_otel_span(payload)
                elif kind == "langfuse":
                    self._export_langfuse_generation(payload)
            finally:
                self._queue.task_done()

    def _write_local_span(self, span: dict[str, Any]) -> None:
        scope_tag = str(span.get("telemetry_scope") or "unattributed")
        # Strictly isolate synthetic test spans (`test_scoped`) from operational spans (`run_bound` & `unattributed`)
        target = self.test_log_path if scope_tag == "test_scoped" else self.prod_log_path
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if rotate_jsonl_if_needed(target, max_bytes=self.max_log_bytes, keep_files=self.keep_rotated_files):
                with self._lock:
                    self._metrics["log_rotations"] += 1
            with target.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(span) + "\n")
        except Exception:
            pass

    def record_span(
        self,
        *,
        name: str,
        duration_ms: float,
        project_id: str = "",
        run_id: str = "",
        request_id: str = "",
        traceparent: str = "",
        status: str = "ok",
        error: str = "",
        attributes: dict[str, Any] | None = None,
        persist_local: bool = True,
    ) -> dict[str, Any]:
        end_ns = _utc_now_ns()
        dur_ms = max(0.0, round(float(duration_ms or 0.0), 2))
        start_ns = max(0, end_ns - int(dur_ms * 1_000_000))
        trace_id, parent_span_id = parse_traceparent(traceparent)
        span_id = secrets.token_hex(8)
        scope_tag = _classify_scope(project_id, run_id, name)

        clean_attrs = sanitize_attributes({
            "strix.project_id": project_id,
            "strix.run_id": run_id,
            "strix.request_id": request_id,
            "strix.telemetry_scope": scope_tag,
            **(attributes or {}),
        })
        span = {
            "timestamp": _utc_now_iso(),
            "trace_id": trace_id,
            "span_id": span_id,
            "parent_span_id": parent_span_id,
            "name": str(name or "strix.op")[:120],
            "service": self.service_name,
            "project_id": str(project_id or "").strip(),
            "run_id": str(run_id or "").strip(),
            "request_id": str(request_id or "").strip(),
            "telemetry_scope": scope_tag,
            "duration_ms": dur_ms,
            "start_time_ns": start_ns,
            "end_time_ns": end_ns,
            "status": "error" if str(status or "ok").lower() != "ok" else "ok",
            "error": _redact(error, max_len=200) if error else "",
            "attributes": clean_attrs,
        }
        with self._lock:
            self._recent_spans.append(span)
            self._metrics["spans_recorded"] += 1
            if scope_tag == "run_bound":
                self._metrics["spans_prod"] += 1
            elif scope_tag == "unattributed":
                self._metrics["spans_unattributed"] += 1
            else:
                self._metrics["spans_test_isolated"] += 1
        if persist_local:
            self._write_local_span(span)
        if self.otel_endpoint and scope_tag == "run_bound":
            self._enqueue_export("otel", span)
        return span

    def record_llm_request(
        self,
        *,
        provider: str,
        slot_id: str,
        model: str,
        latency_ms: float,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        cached_tokens: int = 0,
        retry_hops: int = 0,
        status: str = "ok",
        error_class: str = "",
        error: str = "",
        project_id: str = "",
        run_id: str = "",
        request_id: str = "",
        traceparent: str = "",
        attribution_provenance: str = "",
        persist_local: bool = True,
    ) -> dict[str, Any]:
        pt = max(0, int(prompt_tokens or 0))
        ct = max(0, int(completion_tokens or 0))
        cached = max(0, int(cached_tokens or 0))
        tot = pt + ct
        is_err = str(status or "ok").lower() != "ok"
        ecls = str(error_class or ("unknown_error" if is_err else "ok")).strip()[:48]
        attr_prov = str(attribution_provenance or ("bound_context" if (project_id and run_id) else "unattributed")).strip()[:48]

        span = self.record_span(
            name=f"llm.chat_completion:{provider}",
            duration_ms=latency_ms,
            project_id=project_id,
            run_id=run_id,
            request_id=request_id,
            traceparent=traceparent,
            status="error" if is_err else "ok",
            error=error,
            attributes={
                "llm.provider": provider,
                "llm.slot_id": slot_id,
                "llm.model": model,
                "llm.prompt_tokens": pt,
                "llm.completion_tokens": ct,
                "llm.cached_tokens": cached,
                "llm.total_tokens": tot,
                "llm.retry_hops": int(retry_hops or 0),
                "llm.error_class": ecls,
                "strix.attribution_provenance": attr_prov,
            },
            persist_local=persist_local,
        )
        with self._lock:
            self._metrics["llm_requests_total"] += 1
            if is_err:
                self._metrics["llm_errors_total"] += 1
                ec = self._metrics["llm_errors_by_class"]
                ec[ecls] = ec.get(ecls, 0) + 1
            self._metrics["llm_tokens_prompt"] += pt
            self._metrics["llm_tokens_completion"] += ct
            self._metrics["llm_tokens_cached"] += cached
            self._metrics["llm_latency_ms_sum"] += float(span["duration_ms"])
            pb = self._metrics["llm_by_provider"].setdefault(
                provider, {"requests": 0, "errors": 0, "tokens": 0, "latency_ms_sum": 0.0}
            )
            pb["requests"] += 1
            if is_err:
                pb["errors"] += 1
            pb["tokens"] += tot
            pb["latency_ms_sum"] += float(span["duration_ms"])

        if self.langfuse_base_url and span["telemetry_scope"] == "run_bound":
            self._enqueue_export("langfuse", {
                "timestamp": span["timestamp"],
                "start_time_iso": span["timestamp"],
                "end_time_iso": _utc_now_iso(),
                "trace_id": span["trace_id"],
                "span_id": span["span_id"],
                "name": span["name"],
                "project_id": span["project_id"],
                "run_id": span["run_id"],
                "request_id": span["request_id"],
                "telemetry_scope": span["telemetry_scope"],
                "provider": provider,
                "slot_id": slot_id,
                "model": model,
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "total_tokens": tot,
                "retry_hops": int(retry_hops or 0),
                "latency_ms": span["duration_ms"],
                "status": span["status"],
                "error_class": ecls,
                "error": span["error"],
            })
        return span

    def force_flush(self, timeout_sec: float = 3.0) -> bool:
        if not self._worker or not self._worker.is_alive():
            return True
        deadline = time.monotonic() + max(0.1, float(timeout_sec))
        while self._queue.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        return self._queue.unfinished_tasks == 0

    def shutdown(self, timeout_sec: float = 3.0) -> bool:
        flushed = self.force_flush(timeout_sec=timeout_sec)
        self._stop_evt.set()
        if self._worker and self._worker.is_alive():
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
            self._worker.join(timeout=max(0.5, float(timeout_sec)))
        return flushed

    def status_snapshot(self) -> dict[str, Any]:
        with self._lock:
            m = json.loads(json.dumps(self._metrics))
            recent = list(self._recent_spans)[-20:]
        return {
            "service_name": self.service_name,
            "otel_status": self.otel_status,
            "otel_endpoint": self.otel_endpoint,
            "langfuse_status": self.langfuse_status,
            "langfuse_base_url": self.langfuse_base_url,
            "remote_export_allowed": os.environ.get("STRIX_OBSERVABILITY_ALLOW_REMOTE", "").strip() == "1",
            "admin_auth_enabled": bool(os.environ.get("STRIX_ADMIN_TOKEN", "").strip()),
            "prod_span_log": str(self.prod_log_path),
            "test_span_log": str(self.test_log_path),
            "metrics": m,
            "recent_spans": recent,
        }

    def render_prometheus_metrics(self) -> str:
        with self._lock:
            m = json.loads(json.dumps(self._metrics))
        lines = [
            "# HELP strix_observability_spans_total Total redacted spans recorded by STRIX observability.",
            "# TYPE strix_observability_spans_total counter",
            f'strix_observability_spans_total{{scope="run_bound"}} {m["spans_prod"]}',
            f'strix_observability_spans_total{{scope="unattributed"}} {m.get("spans_unattributed", 0)}',
            f'strix_observability_spans_total{{scope="test_isolated"}} {m["spans_test_isolated"]}',
            "# HELP strix_observability_queue_dropped_total Total async export spans dropped due to full queue.",
            "# TYPE strix_observability_queue_dropped_total counter",
            f'strix_observability_queue_dropped_total {m.get("queue_dropped", 0)}',
            "# HELP strix_llm_requests_total Total LLM requests observed.",
            "# TYPE strix_llm_requests_total counter",
            f'strix_llm_requests_total {m["llm_requests_total"]}',
            "# HELP strix_llm_errors_total Total LLM request errors observed.",
            "# TYPE strix_llm_errors_total counter",
            f'strix_llm_errors_total {m["llm_errors_total"]}',
            "# HELP strix_llm_tokens_total Total LLM tokens observed by type.",
            "# TYPE strix_llm_tokens_total counter",
            f'strix_llm_tokens_total{{type="prompt"}} {m["llm_tokens_prompt"]}',
            f'strix_llm_tokens_total{{type="completion"}} {m["llm_tokens_completion"]}',
            f'strix_llm_tokens_total{{type="cached"}} {m["llm_tokens_cached"]}',
            "# HELP strix_observability_exports_total Optional external exporter deliveries and errors.",
            "# TYPE strix_observability_exports_total counter",
            f'strix_observability_exports_total{{backend="otel",result="ok"}} {m["otel_exported"]}',
            f'strix_observability_exports_total{{backend="otel",result="error"}} {m["otel_export_errors"]}',
            f'strix_observability_exports_total{{backend="langfuse",result="ok"}} {m["langfuse_exported"]}',
            f'strix_observability_exports_total{{backend="langfuse",result="error"}} {m["langfuse_export_errors"]}',
        ]
        for ecls, ecnt in sorted((m.get("llm_errors_by_class") or {}).items()):
            safe_e = str(ecls).replace('"', "")
            lines.append(f'strix_llm_errors_by_class_total{{error_class="{safe_e}"}} {ecnt}')
        for prov, pstats in sorted((m.get("llm_by_provider") or {}).items()):
            safe_p = str(prov).replace('"', "")
            lines.append(f'strix_llm_provider_requests_total{{provider="{safe_p}"}} {pstats["requests"]}')
            lines.append(f'strix_llm_provider_errors_total{{provider="{safe_p}"}} {pstats["errors"]}')
            lines.append(f'strix_llm_provider_tokens_total{{provider="{safe_p}"}} {pstats["tokens"]}')
        return "\n".join(lines) + "\n"


_DEFAULT_OBSERVER: StrixObserver | None = None
_DEFAULT_OBS_LOCK = threading.Lock()


def get_observer(service_name: str = "strix") -> StrixObserver:
    global _DEFAULT_OBSERVER
    with _DEFAULT_OBS_LOCK:
        if _DEFAULT_OBSERVER is None:
            _DEFAULT_OBSERVER = StrixObserver(service_name=service_name)
        return _DEFAULT_OBSERVER


# ==============================================================================
# 3. UNIFIED SERVICE HEALTH AGGREGATOR
# ==============================================================================

def _probe_http(url: str, timeout_sec: float = 1.5) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(url, timeout=timeout_sec) as r:
            return {"healthy": 200 <= r.status < 400, "http_status": r.status, "latency_ms": round((time.monotonic() - t0) * 1000.0, 1)}
    except Exception as exc:
        return {"healthy": False, "http_status": 0, "latency_ms": round((time.monotonic() - t0) * 1000.0, 1), "error": str(exc)[:100]}


def _probe_sqlite_ro(db_path: Path) -> dict[str, Any]:
    if not db_path.is_file():
        return {"healthy": False, "error": "missing"}
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        try:
            qc = con.execute("PRAGMA quick_check").fetchone()[0]
        finally:
            con.close()
        return {"healthy": qc == "ok", "quick_check": qc, "size_bytes": db_path.stat().st_size}
    except Exception as exc:
        return {"healthy": False, "error": str(exc)[:100]}


def collect_service_health() -> dict[str, Any]:
    """Read-only localhost health summary for STRIX core services, DBs, and optional observability."""
    obs = get_observer()
    router = _probe_http("http://127.0.0.1:9092/health")
    dashboard = _probe_http("http://127.0.0.1:9095/")
    visual_brain = _probe_http("http://127.0.0.1:9096/brain")
    strix_kb = _probe_sqlite_ro(STRIX_HOME / "knowledge-base" / "strix_kb.db")
    dual_kb = _probe_sqlite_ro(STRIX_HOME / "external_knowledge" / "dual_kb_index.db")

    overall = "healthy" if (router["healthy"] and strix_kb["healthy"] and dual_kb["healthy"]) else "degraded"
    return {
        "timestamp": _utc_now_iso(),
        "overall_status": overall,
        "services": {
            "llm_router_9092": router,
            "skill_dashboard_9095": dashboard,
            "visual_brain_9096": visual_brain,
        },
        "databases": {
            "strix_kb": strix_kb,
            "dual_kb_index": dual_kb,
        },
        "observability": {
            "otel_status": obs.otel_status,
            "langfuse_status": obs.langfuse_status,
            "admin_auth_enabled": bool(os.environ.get("STRIX_ADMIN_TOKEN", "").strip()),
            "monitoring_compose_present": (STRIX_HOME / "observability" / "docker-compose.strix-monitoring.yml").is_file(),
        },
    }


# ==============================================================================
# 4. PHASE 4.8.1 LIGHTWEIGHT COMPONENT UTILIZATION ACCOUNTING
# ==============================================================================

UTILIZATION_STATES_11: tuple[str, ...] = (
    "installed",
    "initialized",
    "available",
    "applicable",
    "invoked",
    "result_returned",
    "result_consumed",
    "skipped",
    "failed",
    "unavailable",
    "not_verified",
)


ALL_26_MCP_TOOLS: tuple[tuple[str, str], ...] = (
    # mcp_kb_server.py (7)
    ("strix_kb_search", "strix-knowledge-base"),
    ("strix_kb_lookup_id", "strix-knowledge-base"),
    ("strix_route_skills", "strix-knowledge-base"),
    ("strix_methodology_lookup", "strix-knowledge-base"),
    ("strix_vrt_lookup", "strix-knowledge-base"),
    ("strix_cve_lookup", "strix-knowledge-base"),
    ("strix_dual_kb_query", "strix-knowledge-base"),
    # mcp_tool_intel_server.py (4)
    ("strix_kali_tools_discover", "strix-tool-intelligence"),
    ("strix_select_tools", "strix-tool-intelligence"),
    ("strix_plan_finding_investigation", "strix-tool-intelligence"),
    ("strix_check_missing_tools", "strix-tool-intelligence"),
    # mcp_live_intel_server.py (11)
    ("strix_get_domain_intelligence", "strix-live-intelligence"),
    ("strix_investigate_finding", "strix-live-intelligence"),
    ("strix_coordinate_specialist_work", "strix-live-intelligence"),
    ("strix_check_methodology_coverage", "strix-live-intelligence"),
    ("strix_reason_attack_surface", "strix-live-intelligence"),
    ("strix_get_specialist_dispatch_plan", "strix-live-intelligence"),
    ("strix_get_specialist_context", "strix-live-intelligence"),
    ("strix_manage_attack_chains", "strix-live-intelligence"),
    ("strix_verify_finding_independently", "strix-live-intelligence"),
    ("strix_manage_endpoint_inventory", "strix-live-intelligence"),
    ("strix_check_budget_and_depth", "strix-live-intelligence"),
    # mcp_ctf_server.py (4)
    ("ctf_status", "strix-ctf-intelligence"),
    ("ctf_discover_tools", "strix-ctf-intelligence"),
    ("ctf_query_knowledge", "strix-ctf-intelligence"),
    ("ctf_solve_challenge", "strix-ctf-intelligence"),
)
_KNOWN_MCP_TOOL_SET = {t for t, _ in ALL_26_MCP_TOOLS}
_HIST_UTIL_CACHE_LOCK = threading.Lock()
_HIST_UTIL_CACHE: tuple[float, dict[str, Any]] | None = None


def _compute_historical_corpus_accounting() -> dict[str, Any]:
    """
    Read-only historical utilization & specialist-attribution accounting across all
    canonical `strix_runs/*/.state/agents.db` and `enterprise_projects/PRJ-*/state.db`.
    Never modifies historical evidence. Cached for 30s to keep dashboard latency <5ms.
    """
    global _HIST_UTIL_CACHE
    now_m = time.monotonic()
    with _HIST_UTIL_CACHE_LOCK:
        if _HIST_UTIL_CACHE is not None and (now_m - _HIST_UTIL_CACHE[0]) < 30.0:
            return _HIST_UTIL_CACHE[1]

    import glob as _glob
    from nexus.specialist_registry import attribute_native_agent_identity

    workspace_files_7 = (
        "scope_manifest.json",
        "methodology_plan.json",
        "nexus_brief.md",
        "agent_hierarchy_plan.json",
        "domain_intelligence.json",
        "kali_tool_inventory.json",
        "investigation_followup_plan.json",
    )
    run_dbs = sorted(
        _glob.glob("$HOME/strix_runs/*/.state/agents.db")
        + _glob.glob(str(STRIX_HOME / "strix_runs" / "*" / ".state" / "agents.db"))
    )
    populated_dbs = 0
    empty_dbs = 0
    hist_fn_calls: dict[str, int] = {}
    hist_mcp_calls: dict[str, int] = {}
    hist_ws_reads: dict[str, int] = {wf: 0 for wf in workspace_files_7}
    create_agent_total = 0
    create_agent_kali_runs = 0
    create_agent_strix_home_runs = 0
    attr_counts = {
        "explicit_canonical_id": 0,
        "role_or_skill_mapped": 0,
        "unattributed_freeform": 0,
    }
    team_lead_counts: dict[str, int] = {}

    for db_p in run_dbs:
        is_home_strix = str(db_p).startswith(str(STRIX_HOME))
        try:
            con = sqlite3.connect(f"file:{db_p}?mode=ro", uri=True, timeout=1.5)
            try:
                has_t = con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_messages' LIMIT 1"
                ).fetchone()
                if not has_t:
                    empty_dbs += 1
                    continue
                populated_dbs += 1
                for (raw_m,) in con.execute("SELECT message_data FROM agent_messages"):
                    if not isinstance(raw_m, str):
                        continue
                    try:
                        m = json.loads(raw_m)
                    except Exception:
                        continue
                    if not isinstance(m, dict) or m.get("type") != "function_call":
                        continue
                    fn = str(m.get("name") or "")
                    hist_fn_calls[fn] = hist_fn_calls.get(fn, 0) + 1
                    try:
                        args = json.loads(m.get("arguments") or "{}")
                        if not isinstance(args, dict):
                            args = {}
                    except Exception:
                        args = {}
                    fn_tail = fn.split("__")[-1] if "__" in fn else fn
                    if fn == "call_mcp":
                        tname = str(args.get("tool") or args.get("tool_name") or args.get("name") or "").strip()
                        if tname:
                            hist_mcp_calls[tname] = hist_mcp_calls.get(tname, 0) + 1
                    elif fn_tail in _KNOWN_MCP_TOOL_SET:
                        hist_mcp_calls[fn_tail] = hist_mcp_calls.get(fn_tail, 0) + 1
                    elif fn in ("exec_command", "terminal_execute"):
                        cmd_s = str(args.get("cmd") or args.get("command") or "")
                        for wf in workspace_files_7:
                            if wf in cmd_s:
                                hist_ws_reads[wf] += 1
                    elif fn == "create_agent":
                        create_agent_total += 1
                        if is_home_strix:
                            create_agent_strix_home_runs += 1
                        else:
                            create_agent_kali_runs += 1
                        aname = str(args.get("name") or args.get("agent_name") or "")
                        atask = str(args.get("task") or args.get("instructions") or args.get("prompt") or "")
                        askills_raw = args.get("skills") or args.get("skill_names") or []
                        if isinstance(askills_raw, str):
                            askills = [s.strip() for s in askills_raw.split(",") if s.strip()]
                        elif isinstance(askills_raw, list):
                            askills = [str(s) for s in askills_raw]
                        else:
                            askills = []
                        att = attribute_native_agent_identity(aname, role_or_task=atask, skills=askills, depth=1)
                        atype = str(att.get("attribution_type") or "unattributed_freeform")
                        attr_counts[atype] = attr_counts.get(atype, 0) + 1
                        tl = str(att.get("team_lead_id") or "unattributed_native")
                        team_lead_counts[tl] = team_lead_counts.get(tl, 0) + 1
            finally:
                con.close()
        except Exception:
            empty_dbs += 1

    prj_dbs = sorted(_glob.glob(str(STRIX_HOME / "enterprise_projects" / "PRJ-*" / "state.db")))
    meth_all: dict[str, int] = {}
    meth_non_test: dict[str, int] = {}
    non_test_prjs = 0
    for pdb in prj_dbs:
        try:
            con = sqlite3.connect(f"file:{pdb}?mode=ro", uri=True, timeout=1.5)
            try:
                tabs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                targets: list[str] = []
                if "targets" in tabs:
                    tcols = [r[1] for r in con.execute("PRAGMA table_info(targets)")]
                    for c in ("primary_domain", "seed_url", "domain", "url"):
                        if c in tcols:
                            targets += [str(r[0] or "") for r in con.execute(f"SELECT {c} FROM targets")]
                if "assessment_runs" in tabs:
                    acols = [r[1] for r in con.execute("PRAGMA table_info(assessment_runs)")]
                    for c in ("target", "seed_url", "scope_json"):
                        if c in acols:
                            targets += [str(r[0] or "") for r in con.execute(f"SELECT {c} FROM assessment_runs")]
                t_blob = " ".join(targets).lower()
                is_test = (not targets) or any(
                    k in t_blob for k in ("127.0.0.1", "localhost", "example.com", "test.local", "fixture", "mock", "dummy")
                )
                if not is_test:
                    non_test_prjs += 1
                if "methodology_run_state" in tabs:
                    for st_m, c_m in con.execute("SELECT status, COUNT(*) FROM methodology_run_state GROUP BY status"):
                        sk = str(st_m or "unknown")
                        meth_all[sk] = meth_all.get(sk, 0) + int(c_m)
                        if not is_test:
                            meth_non_test[sk] = meth_non_test.get(sk, 0) + int(c_m)
            finally:
                con.close()
        except Exception:
            pass

    out = {
        "agents_db_files_total": len(run_dbs),
        "agents_db_populated": populated_dbs,
        "agents_db_empty_or_aborted": empty_dbs,
        "historical_create_agent_calls_total": create_agent_total,
        "historical_create_agent_by_root": {
            "$HOME/strix_runs": create_agent_kali_runs,
            str(Path(os.environ.get("STRIX_HOME") or Path.home() / ".strix-phase49") / "strix_runs"): create_agent_strix_home_runs,
        },
        "reconciled_specialist_attribution": {
            "counts_by_attribution_type": attr_counts,
            "counts_by_team_lead": dict(sorted(team_lead_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
            "historical_evidence_rewritten": False,
        },
        "historical_native_function_calls": dict(sorted(hist_fn_calls.items(), key=lambda kv: (-kv[1], kv[0]))),
        "historical_mcp_tool_calls": dict(sorted(hist_mcp_calls.items(), key=lambda kv: (-kv[1], kv[0]))),
        "historical_uninvoked_mcp_tools": [t for t, _ in ALL_26_MCP_TOOLS if hist_mcp_calls.get(t, 0) == 0],
        "historical_workspace_file_reads": hist_ws_reads,
        "enterprise_project_dbs_total": len(prj_dbs),
        "enterprise_project_dbs_non_test": non_test_prjs,
        "methodology_state_subtotals_all_projects": {
            "total_rows": sum(meth_all.values()),
            "by_status": dict(sorted(meth_all.items(), key=lambda kv: (-kv[1], kv[0]))),
        },
        "methodology_state_subtotals_non_test_projects": {
            "total_rows": sum(meth_non_test.values()),
            "by_status": dict(sorted(meth_non_test.items(), key=lambda kv: (-kv[1], kv[0]))),
        },
    }
    with _HIST_UTIL_CACHE_LOCK:
        _HIST_UTIL_CACHE = (time.monotonic(), out)
    return out


def compute_utilization_accounting_snapshot(
    *,
    native_run_dir: str | Path | None = None,
    project_db_path: str | Path | None = None,
    include_historical_summary: bool = False,
) -> dict[str, Any]:
    """
    Phase 4.8.2 — Truthful, zero-secret 12-state component utilization accounting.
    Strictly distinguishes all 12 lifecycle classifications:
      installed, initialized, available, applicable, invoked, result_returned,
      result_consumed, skipped, failed, unavailable, not_verified, unknown.
    Never classifies prompt injection (`--instruction-file`), file creation, Python
    imports, database rows, or MCP tool registration as meaningful model consumption.
    """
    workspace_files_7 = (
        "scope_manifest.json",
        "methodology_plan.json",
        "nexus_brief.md",
        "agent_hierarchy_plan.json",
        "domain_intelligence.json",
        "kali_tool_inventory.json",
        "investigation_followup_plan.json",
    )
    native_mcp_calls: dict[str, int] = {}
    native_mcp_errors: dict[str, int] = {}
    workspace_reads: dict[str, int] = {wf: 0 for wf in workspace_files_7}
    native_tools_called: dict[str, int] = {}
    agents_db_inspected = False

    if native_run_dir:
        rdir = Path(native_run_dir)
        adb = rdir / ".state" / "agents.db"
        if adb.is_file():
            try:
                con = sqlite3.connect(f"file:{adb}?mode=ro", uri=True, timeout=1.5)
                try:
                    has_msgs = con.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_messages' LIMIT 1"
                    ).fetchone()
                    if has_msgs:
                        agents_db_inspected = True
                        call_id_to_mcp_tool: dict[str, str] = {}
                        for (raw_m,) in con.execute("SELECT message_data FROM agent_messages"):
                            if not isinstance(raw_m, str):
                                continue
                            try:
                                m = json.loads(raw_m)
                            except Exception:
                                continue
                            if not isinstance(m, dict):
                                continue
                            mtype = m.get("type")
                            if mtype == "function_call":
                                fn = str(m.get("name") or "")
                                native_tools_called[fn] = native_tools_called.get(fn, 0) + 1
                                try:
                                    args = json.loads(m.get("arguments") or "{}")
                                    if not isinstance(args, dict):
                                        args = {}
                                except Exception:
                                    args = {}
                                fn_tail = fn.split("__")[-1] if "__" in fn else fn
                                if fn == "call_mcp":
                                    tname = str(args.get("tool") or args.get("tool_name") or args.get("name") or "").strip()
                                    if tname:
                                        native_mcp_calls[tname] = native_mcp_calls.get(tname, 0) + 1
                                        cid = str(m.get("call_id") or "")
                                        if cid:
                                            call_id_to_mcp_tool[cid] = tname
                                elif fn_tail in _KNOWN_MCP_TOOL_SET:
                                    native_mcp_calls[fn_tail] = native_mcp_calls.get(fn_tail, 0) + 1
                                    cid = str(m.get("call_id") or "")
                                    if cid:
                                        call_id_to_mcp_tool[cid] = fn_tail
                                elif fn in ("exec_command", "terminal_execute"):
                                    cmd_s = str(args.get("cmd") or args.get("command") or "")
                                    for wf in workspace_files_7:
                                        if wf in cmd_s:
                                            workspace_reads[wf] += 1
                            elif mtype == "function_call_output":
                                cid = str(m.get("call_id") or "")
                                if cid and cid in call_id_to_mcp_tool:
                                    out_s = str(m.get("output") or "")
                                    tname = call_id_to_mcp_tool[cid]
                                    if '"isError": true' in out_s or '"error":' in out_s[:120]:
                                        native_mcp_errors[tname] = native_mcp_errors.get(tname, 0) + 1
                finally:
                    con.close()
            except Exception:
                pass

    components: list[dict[str, Any]] = []

    total_fn_calls = sum(native_tools_called.values())
    # 1. Workspace artifact accounting (written != consumed; prompt injection != verified consumption!)
    for wf in workspace_files_7:
        present_on_disk = bool(native_run_dir and (Path(native_run_dir) / wf).is_file())
        reads = workspace_reads[wf]
        if not agents_db_inspected:
            state = "initialized" if present_on_disk else "installed"
            consumed: str | bool = "unknown"
        elif reads > 0 and total_fn_calls > reads:
            state = "result_consumed"
            consumed = True
        elif reads > 0:
            state = "result_returned"
            consumed = "unknown"
        else:
            state = "available" if present_on_disk else "skipped"
            consumed = False
        components.append({
            "component_id": f"workspace:{wf}",
            "category": "workspace_context_file",
            "installed": True,
            "initialized": present_on_disk,
            "available": present_on_disk,
            "applicable": True,
            "invoked": reads > 0,
            "result_returned": reads > 0,
            "result_consumed": consumed,
            "highest_verified_state": state,
            "observed_count": reads,
            "prompt_injected_not_counted_as_consumed": (wf == "nexus_brief.md"),
        })

    # 2. Core Intelligence, Optional Reasoning, CTF & Outcome Ledger Modules accounting
    outcomes_p = STRIX_HOME / "external_knowledge" / "normalized" / "knowledge_outcomes.json"
    outcomes_events_cnt = 0
    if outcomes_p.is_file():
        try:
            outcomes_events_cnt = len((json.loads(outcomes_p.read_text(encoding="utf-8")).get("events") or []))
        except Exception:
            outcomes_events_cnt = 0

    ctf_invoked = any(native_mcp_calls.get(t, 0) > 0 for t in ("ctf_status", "ctf_discover_tools", "ctf_query_knowledge", "ctf_solve_challenge"))
    static_checks = [
        ("nexus/reasoning_support.py", "reasoning_module", STRIX_HOME / "nexus" / "reasoning_support.py", False, "not_verified", False),
        ("ctf/node.py", "optional_ctf_subsystem", STRIX_HOME / "ctf" / "node.py", ctf_invoked, "invoked" if ctf_invoked else "available", bool(ctf_invoked)),
        ("external_knowledge/normalized/knowledge_outcomes.json", "outcome_feedback_ledger", outcomes_p, outcomes_events_cnt > 0, "invoked" if outcomes_events_cnt > 0 else "initialized", True),
        ("knowledge-base/strix_kb.db", "knowledge_store", STRIX_HOME / "knowledge-base" / "strix_kb.db", native_mcp_calls.get("strix_kb_search", 0) > 0, "invoked" if native_mcp_calls.get("strix_kb_search", 0) > 0 else "available", True),
        ("external_knowledge/dual_kb_index.db", "knowledge_store", STRIX_HOME / "external_knowledge" / "dual_kb_index.db", native_mcp_calls.get("strix_dual_kb_query", 0) > 0, "invoked" if native_mcp_calls.get("strix_dual_kb_query", 0) > 0 else "available", True),
    ]
    for cid, cat, pth, inv_flag, default_st, is_app in static_checks:
        ex = pth.exists()
        st = "unavailable" if not ex else default_st
        components.append({
            "component_id": cid,
            "category": cat,
            "installed": ex,
            "initialized": ex and default_st != "not_verified",
            "available": ex,
            "applicable": is_app,
            "invoked": bool(inv_flag),
            "result_returned": bool(inv_flag),
            "result_consumed": ("unknown" if inv_flag else False) if agents_db_inspected else "unknown",
            "highest_verified_state": st,
        })

    # 3. Complete 26-tool MCP inventory + any dynamic MCP calls (registration != consumption!)
    registered_names = {t for t, _ in ALL_26_MCP_TOOLS}
    for tname, srv_name in ALL_26_MCP_TOOLS:
        cnt = native_mcp_calls.get(tname, 0)
        errs = native_mcp_errors.get(tname, 0)
        ok_cnt = max(0, cnt - errs)
        is_ctf_tool = (srv_name == "strix-ctf-intelligence")
        if cnt > 0:
            st = "result_returned" if ok_cnt > 0 else "failed"
            r_consumed: str | bool = "unknown" if ok_cnt > 0 else False
        else:
            st = "available" if not is_ctf_tool else ("skipped" if agents_db_inspected else "available")
            r_consumed = False if agents_db_inspected else "unknown"
        components.append({
            "component_id": f"mcp_tool:{tname}",
            "server": srv_name,
            "category": "mcp_tool",
            "installed": True,
            "initialized": True,
            "available": True,
            "applicable": (not is_ctf_tool) or cnt > 0,
            "invoked": cnt > 0,
            "result_returned": ok_cnt > 0,
            "result_consumed": r_consumed,
            "failed_calls": errs,
            "observed_count": cnt,
            "highest_verified_state": st,
        })
    for tname, cnt in sorted(native_mcp_calls.items()):
        if tname in registered_names:
            continue
        errs = native_mcp_errors.get(tname, 0)
        ok_cnt = max(0, cnt - errs)
        st = "result_returned" if ok_cnt > 0 else "failed"
        components.append({
            "component_id": f"mcp_tool:{tname}",
            "category": "mcp_tool",
            "installed": True,
            "initialized": True,
            "available": True,
            "applicable": True,
            "invoked": True,
            "result_returned": ok_cnt > 0,
            "result_consumed": "unknown" if ok_cnt > 0 else False,
            "failed_calls": errs,
            "observed_count": cnt,
            "highest_verified_state": st,
        })

    # 4. Methodology applicability accounting from project state.db when provided
    methodology_states: dict[str, int] = {}
    if project_db_path and Path(project_db_path).is_file():
        try:
            con = sqlite3.connect(f"file:{project_db_path}?mode=ro", uri=True, timeout=1.5)
            try:
                has_m = con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='methodology_run_state' LIMIT 1"
                ).fetchone()
                if has_m:
                    for st_m, c_m in con.execute("SELECT status, COUNT(*) FROM methodology_run_state GROUP BY status"):
                        methodology_states[str(st_m or "unknown")] = int(c_m)
            finally:
                con.close()
        except Exception:
            pass

    state_summary_12: dict[str, int] = {k: 0 for k in (list(UTILIZATION_STATES_11) + ["unknown"])}
    for comp in components:
        hv = str(comp.get("highest_verified_state") or "unknown")
        state_summary_12[hv] = state_summary_12.get(hv, 0) + 1

    result: dict[str, Any] = {
        "schema_version": "4.8.2",
        "supported_states": list(UTILIZATION_STATES_11) + ["unknown"],
        "state_summary_12": state_summary_12,
        "consumption_semantics_policy": (
            "Prompt injection (--instruction-file), file creation on disk, Python module imports, "
            "SQLite database rows, and MCP tool registration are strictly classified as installed/initialized/available "
            "and NEVER counted as model consumption. Where compiled strix.real does not expose internal LLM attention, "
            "result_consumed remains 'unknown'."
        ),
        "agents_db_inspected": agents_db_inspected,
        "native_function_calls": native_tools_called,
        "native_mcp_tool_calls": native_mcp_calls,
        "workspace_file_reads": workspace_reads,
        "methodology_state_counts": methodology_states,
        "components": components,
        "privacy_notice": "Redacted utilization counters only; zero credentials, prompts, or target payloads stored.",
    }
    if include_historical_summary:
        result["historical_corpus_accounting"] = _compute_historical_corpus_accounting()
    return result


def compute_lifecycle_accounting_snapshot(
    store: Any,
    *,
    run_id: str = "",
) -> dict[str, Any]:
    """
    Phase 4.8.3 Single Authoritative Lifecycle Accounting Snapshot shared across:
      - Skill Dashboard (`:9095` `/api/lifecycle-accounting`, `/api/phase3-summary`, `/api/phase4-observability`)
      - Visual Brain (`:9096` `/api/brain/overview`, `/api/brain/findings`, `/api/brain/attack-chains`)

    Strictly distinguishes active work from historical unresolved items without inflating completion percentages
    or fabricating verification outcomes.
    """
    from enterprise.safety import ScopeManifest
    from nexus.attack_chain_engine import AttackChainEngine, normalize_endpoint_identity
    from nexus.finding_accuracy import VERIFICATION_LIFECYCLE_STATES, IndependentVerificationGuard
    from nexus.knowledge_graph import (
        HYPOTHESIS_LIFECYCLE_STATES,
        TASK_LIFECYCLE_STATES,
        classify_hypothesis_lifecycle,
        classify_task_lifecycle,
    )

    eff_rid = str(run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "") or "").strip()
    proj = (store.load_project() if hasattr(store, "load_project") else None) or {}
    pid = str(proj.get("project_id") or getattr(getattr(store, "project_dir", None), "name", "") or "PRJ-UNKNOWN")

    if hasattr(store, "get_run_lifecycle_context"):
        run_ctx = store.get_run_lifecycle_context(eff_rid)
    else:
        run_ctx = {
            "run_id": eff_rid,
            "status": "unknown",
            "is_live": False,
            "is_closed": True,
            "terminal_kind": "completed",
        }
    is_live = bool(run_ctx.get("is_live"))
    term_kind = str(run_ctx.get("terminal_kind") or ("active" if is_live else "completed"))

    # 1. Findings & 8-state verification accounting
    iv_guard = IndependentVerificationGuard(store, run_id=eff_rid)
    fa_snap = iv_guard.get_accuracy_snapshot()
    ver_8 = {k: 0 for k in VERIFICATION_LIFECYCLE_STATES}
    for k, v in (fa_snap.get("verification_lifecycle_counts") or {}).items():
        if k in ver_8:
            ver_8[k] = int(v or 0)

    total_findings = int(
        fa_snap.get("total_unique_findings")
        if fa_snap.get("total_unique_findings") is not None
        else (fa_snap.get("total_findings") or 0)
    )
    indep_accepted = int(ver_8.get("independently_accepted") or 0)
    indep_rejected = int(ver_8.get("independently_rejected") or 0)
    awaiting_ver = int(ver_8.get("awaiting_verification") or 0) if is_live else 0
    ver_active = int(ver_8.get("verification_in_progress") or 0) if is_live else 0
    unverified_closed = (
        0 if is_live
        else int(ver_8.get("not_verified", 0) + ver_8.get("interrupted", 0) + ver_8.get("blocked", 0))
    )
    inconclusive_findings = int(ver_8.get("inconclusive") or 0)

    # 2. Investigation task 9-state accounting (streamed in bounded 500-row pages — zero 5,000-row ceiling)
    task_counts_9 = {k: 0 for k in TASK_LIFECYCLE_STATES}
    total_tasks = 0
    active_exec_endpoints: set[str] = set()
    if hasattr(store, "iter_tool_investigation_tasks_batches"):
        try:
            for tbatch in store.iter_tool_investigation_tasks_batches(project_id=pid, run_id=eff_rid, batch_size=500):
                for t in tbatch:
                    total_tasks += 1
                    cls_t = classify_task_lifecycle(
                        t,
                        is_run_live=is_live,
                        run_terminal_kind=term_kind,
                    )
                    task_counts_9[cls_t] = task_counts_9.get(cls_t, 0) + 1
                    if is_live and cls_t == "running":
                        tgt_e = str(t.get("target") or t.get("endpoint") or "").strip()
                        if tgt_e:
                            ne = normalize_endpoint_identity(tgt_e)
                            active_exec_endpoints.add(ne)
                            active_exec_endpoints.add(ne.split(" ", 1)[-1].split("?", 1)[0])
        except Exception:
            pass
    elif hasattr(store, "get_tool_investigation_tasks"):
        try:
            for t in (store.get_tool_investigation_tasks(project_id=pid, run_id=eff_rid, limit=5000) or []):
                total_tasks += 1
                cls_t = classify_task_lifecycle(t, is_run_live=is_live, run_terminal_kind=term_kind)
                task_counts_9[cls_t] = task_counts_9.get(cls_t, 0) + 1
        except Exception:
            pass

    if is_live and hasattr(store, "db_path") and Path(store.db_path).is_file():
        try:
            con_d = sqlite3.connect(f"file:{store.db_path}?mode=ro", uri=True, timeout=2.0)
            try:
                has_dte = con_d.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dynamic_tool_executions' LIMIT 1"
                ).fetchone()
                if has_dte:
                    q_dte = "SELECT command FROM dynamic_tool_executions WHERE run_id=? ORDER BY rowid DESC LIMIT 200" if eff_rid else "SELECT command FROM dynamic_tool_executions ORDER BY rowid DESC LIMIT 200"
                    for (cmd_s,) in con_d.execute(q_dte, (eff_rid,) if eff_rid else ()):
                        if cmd_s:
                            for tok in str(cmd_s).split():
                                if tok.startswith(("http://", "https://", "/")):
                                    ne = normalize_endpoint_identity(tok.strip("'\""))
                                    active_exec_endpoints.add(ne)
                                    active_exec_endpoints.add(ne.split(" ", 1)[-1].split("?", 1)[0])
            finally:
                con_d.close()
        except Exception:
            pass

    # 3. Attack-chain lifecycle accounting (deduplicated & streamed across all rows)
    man_raw = proj.get("manifest") if isinstance(proj.get("manifest"), dict) else {}
    if not man_raw or not man_raw.get("project_id"):
        man_raw = {
            "project_id": pid,
            "target_id": "TGT-0",
            "primary_domain": "example.invalid",
            "seed_url": "https://example.invalid",
        }
    manifest = ScopeManifest.from_dict(man_raw)
    ace = AttackChainEngine(store, manifest, run_id=eff_rid)
    chain_snap = ace.get_snapshot()
    active_chain_inv = int(chain_snap.get("active_investigations") or 0) if is_live else 0
    closed_inc_chains = int(chain_snap.get("closed_inconclusive_investigations") or 0)
    candidate_rels = int(chain_snap.get("candidate_relationships") or 0)
    unprobed_cand_chains = int(chain_snap.get("unprobed_candidate_chains") or 0)
    established_rels = int(chain_snap.get("independently_established_relationships") or 0)

    # 4. Hypothesis 7-state accounting (streamed via rowid cursor; pre-seeded candidates require execution evidence to count as active)
    hyp_counts_7 = {k: 0 for k in HYPOTHESIS_LIFECYCLE_STATES}
    seen_hyp_sigs: set[str] = set()
    unique_hyps = 0
    try:
        if hasattr(store, "db_path") and Path(store.db_path).is_file():
            con = sqlite3.connect(f"file:{store.db_path}?mode=ro", uri=True, timeout=2.0)
            con.row_factory = sqlite3.Row
            try:
                has_nh = con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='nexus_hypotheses' LIMIT 1"
                ).fetchone()
                if has_nh:
                    last_h_rid = 0
                    while True:
                        h_batch = con.execute(
                            "SELECT rowid AS _rid, * FROM nexus_hypotheses WHERE rowid > ? ORDER BY rowid ASC LIMIT 500",
                            (last_h_rid,),
                        ).fetchall()
                        if not h_batch:
                            break
                        for hr in h_batch:
                            h = dict(hr)
                            last_h_rid = int(h.pop("_rid", last_h_rid))
                            st_raw = str(h.get("status") or "").strip().lower()
                            if "superseded duplicate" in st_raw:
                                continue
                            h_concept = str(h.get("title") or h.get("security_concept") or h.get("concept") or "").strip().lower()
                            h_ep = str(h.get("endpoint") or h.get("target_asset") or "").strip().lower()
                            sig = f"{h_concept}|{h_ep}"
                            if sig != "|" and sig in seen_hyp_sigs:
                                continue
                            if sig != "|":
                                seen_hyp_sigs.add(sig)
                            unique_hyps += 1
                            cls_h = classify_hypothesis_lifecycle(
                                h,
                                is_project_live=is_live,
                                run_terminal_kind=term_kind,
                            )
                            # Item 4: A pre-seeded candidate hypothesis on a live run MUST NOT be counted as an
                            # actively executing investigation without supporting execution records.
                            if is_live and cls_h == "active_investigation":
                                try:
                                    s_l = json.loads(str(h.get("supporting_json") or "[]"))
                                except Exception:
                                    s_l = []
                                try:
                                    c_l = json.loads(str(h.get("contradicting_json") or "[]"))
                                except Exception:
                                    c_l = []
                                has_obs = any(str(x).strip() and not str(x).startswith("[phase48_") for x in (s_l + c_l))
                                norm_hep = normalize_endpoint_identity(h_ep) if h_ep else ""
                                norm_hpath = norm_hep.split(" ", 1)[-1].split("?", 1)[0] if norm_hep else ""
                                has_exec_ep = bool(norm_hep and (norm_hep in active_exec_endpoints or norm_hpath in active_exec_endpoints))
                                if not (has_obs or has_exec_ep):
                                    cls_h = "untested_hypothesis"
                            hyp_counts_7[cls_h] = hyp_counts_7.get(cls_h, 0) + 1
            finally:
                con.close()
    except Exception:
        pass

    active_hyp_inv = int(hyp_counts_7.get("active_investigation") or 0) if is_live else 0
    closed_inc_hyps = (
        0 if is_live
        else int(hyp_counts_7.get("inconclusive_hypothesis", 0) + hyp_counts_7.get("interrupted_investigation", 0))
    )

    completed_doc_tasks = int(task_counts_9.get("completed_with_documented_outcome") or 0)
    interrupted_tasks = int(task_counts_9.get("interrupted") or 0)
    unexecuted_tasks = int(task_counts_9.get("not_executed") or 0)
    active_running_tasks = int(task_counts_9.get("running") or 0) if is_live else 0
    task_completion_pct = round((completed_doc_tasks / total_tasks) * 100.0, 1) if total_tasks > 0 else 0.0

    # 11 Canonical Separate Dashboard Lifecycle Counters (Section 7)
    counters_11 = {
        "total_findings": total_findings,
        "independently_verified_findings": indep_accepted,
        "rejected_findings": indep_rejected,
        "awaiting_verification": awaiting_ver,
        "verification_currently_active": ver_active,
        "unverified_closed_findings": unverified_closed,
        "inconclusive_findings": inconclusive_findings,
        "active_investigations": active_chain_inv + active_hyp_inv,
        "closed_inconclusive_investigations": closed_inc_chains + closed_inc_hyps,
        "interrupted_tasks": interrupted_tasks,
        "unexecuted_tasks": unexecuted_tasks,
    }

    return {
        "schema_version": "4.8.5",
        "project_id": pid,
        "run_id": eff_rid,
        "run_context": run_ctx,
        "counters_11": counters_11,
        "candidate_vs_active": {
            "candidate_relationships": candidate_rels,
            "unprobed_candidate_chains": unprobed_cand_chains,
            "independently_established_relationships": established_rels,
            "preseeded_untested_hypotheses": int(hyp_counts_7.get("untested_hypothesis") or 0),
            "active_chain_investigations": active_chain_inv,
            "active_hypothesis_investigations": active_hyp_inv,
            "active_running_tasks": active_running_tasks,
            "active_investigations_total": active_chain_inv + active_hyp_inv,
        },
        "verification_8": ver_8,
        "review_states_10": fa_snap.get("review_states_10") or {},
        "verification_diagnostics_11": fa_snap.get("verification_diagnostics_11") or {},
        "review_completeness_summary": fa_snap.get("review_completeness_summary") or {},
        "session_review_status": fa_snap.get("session_review_status") or {},
        "verification_provenance_audit": fa_snap.get("verification_provenance_audit") or {},
        "unverified_reasons_summary": fa_snap.get("unverified_reasons_summary") or {},
        "findings_deduplication": {
            "raw_findings_rows_preserved": int(fa_snap.get("raw_findings_count") or total_findings),
            "total_unique_findings": total_findings,
            "duplicate_findings_suppressed": int(fa_snap.get("duplicate_findings") or 0),
        },
        "independently_evaluated_findings": indep_accepted + indep_rejected,
        "chains": {
            "total_unique_chains": int(chain_snap.get("total_chains") or 0),
            "raw_historical_rows_preserved": int(chain_snap.get("raw_historical_chain_rows") or chain_snap.get("total_chains") or 0),
            "duplicate_rows_suppressed_in_reporting": int(chain_snap.get("duplicate_rows_suppressed_in_reporting") or 0),
            "candidate_relationships": candidate_rels,
            "unprobed_candidate_chains": unprobed_cand_chains,
            "independently_established_relationships": established_rels,
            "active_chain_investigations": active_chain_inv,
            "closed_inconclusive_chain_investigations": closed_inc_chains,
            "state_counts": chain_snap.get("state_counts") or {},
            "closure_substate_counts": chain_snap.get("closure_substate_counts") or {},
        },
        "hypotheses_7": hyp_counts_7,
        "hypotheses_total_unique": unique_hyps,
        "active_hypothesis_investigations": active_hyp_inv,
        "closed_inconclusive_hypothesis_investigations": closed_inc_hyps,
        "tasks_9": task_counts_9,
        "tasks_total": total_tasks,
        "task_completion_pct": task_completion_pct,
    }


def validate_and_normalize_ocsf_telemetry(
    raw_event: str | dict[str, Any],
    *,
    telemetry_format: str = "ocsf",
    invocation_context: str = "",
) -> dict[str, Any]:
    """
    Offline defensive OCSF / STIX 2.1 security telemetry validator & attribute redactor (Section 6).
    Delegates schema validation to `parse_and_validate_detection_rule` and redacts sensitive fields.
    """
    from nexus.phase49_defensive_integrations import parse_and_validate_detection_rule

    serialized = json.dumps(raw_event) if isinstance(raw_event, dict) else raw_event
    val = parse_and_validate_detection_rule(
        serialized,
        rule_format=telemetry_format,
        invocation_context=invocation_context,
    )
    if not val.get("ok"):
        return {"ok": False, "error": val.get("error"), "validation": val}
    parsed_dict = raw_event if isinstance(raw_event, dict) else json.loads(str(serialized))
    return {
        "ok": True,
        "format": val.get("format"),
        "validation": val,
        "sanitized_event": sanitize_attributes(parsed_dict),
    }
