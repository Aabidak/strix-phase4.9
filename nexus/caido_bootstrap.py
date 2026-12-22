#!/usr/bin/env python3
"""
STRIX Phase 1.7 — Bounded Caido Bootstrap & Capability Controller (`nexus/caido_bootstrap.py`).

Eliminates the 95–99s Caido `loginAsGuest` 10x retry waste while preserving:
  - Strict scope/egress enforcement (`egress_guard.py` + Docker `--network none`)
  - Honest authentication state (NEVER reports Caido authenticated when it is not)
  - Fast capability detection before any login attempt
  - Bounded retries with exponential backoff ONLY for genuine transient failures
  - Immediate documented fallback to the authorized egress pass-through workflow
    when Caido guest auth is unsupported, disabled, or blocked by enforced `--network none`.
"""
from __future__ import annotations

import datetime
import json
import os
import socket
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


# Capability & session status constants
CAP_SUPPORTED = "GUEST_AUTH_SUPPORTED"
CAP_UNSUPPORTED = "GUEST_AUTH_UNSUPPORTED"
CAP_DISABLED_PASSTHROUGH = "DISABLED_ENFORCED_PASSTHROUGH"
CAP_TRANSIENT = "TRANSIENT_UNAVAILABLE"

MODE_CAIDO_AUTHENTICATED = "caido_authenticated"
MODE_EGRESS_PASSTHROUGH = "egress_guard_passthrough"


@dataclass
class CaidoBootstrapConfig:
    """Configurable bounded authentication parameters for Caido bootstrap."""

    endpoint_url: str = "http://127.0.0.1:48080/graphql"
    max_retries: int = 2
    base_backoff_sec: float = 0.5
    max_backoff_sec: float = 2.0
    per_attempt_timeout_sec: float = 2.5
    total_timeout_sec: float = 6.0
    proxy_disabled: bool = False
    egress_enforced_network_none: bool = False
    allow_passthrough_fallback: bool = True

    @classmethod
    def from_env(cls, endpoint_url: str = "http://127.0.0.1:48080/graphql") -> "CaidoBootstrapConfig":
        def _env_int(name: str, default: int, lo: int, hi: int) -> int:
            try:
                return max(lo, min(hi, int(os.environ.get(name, str(default)))))
            except (TypeError, ValueError):
                return default

        def _env_float(name: str, default: float, lo: float, hi: float) -> float:
            try:
                return max(lo, min(hi, float(os.environ.get(name, str(default)))))
            except (TypeError, ValueError):
                return default

        caido_mode = os.environ.get("STRIX_CAIDO_MODE", "").strip().lower()
        net_mode = os.environ.get("STRIX_DOCKER_NETWORK_MODE", os.environ.get("STRIX_NETWORK_MODE", "")).strip().lower()
        disable_env = os.environ.get("STRIX_DISABLE_PROXY", "").strip()
        explicit_bridge = (
            (caido_mode == "bridge" and disable_env != "1")
            or (net_mode == "bridge" and disable_env != "1" and caido_mode != "passthrough")
            or (disable_env == "0" and caido_mode != "passthrough")
        )
        docker_enforced = (
            os.environ.get("STRIX_EGRESS_ENFORCED", "").strip() == "1"
            or os.environ.get("STRIX_DOCKER_EGRESS_ENFORCED", "").strip() == "1"
            or bool(os.environ.get("STRIX_DOCKER_GUARD_SOCK", "").strip())
        )
        return cls(
            endpoint_url=endpoint_url,
            max_retries=_env_int("STRIX_CAIDO_MAX_RETRIES", 2, 0, 3),
            base_backoff_sec=_env_float("STRIX_CAIDO_BACKOFF_SEC", 0.5, 0.05, 3.0),
            max_backoff_sec=_env_float("STRIX_CAIDO_MAX_BACKOFF_SEC", 2.0, 0.1, 5.0),
            per_attempt_timeout_sec=_env_float("STRIX_CAIDO_ATTEMPT_TIMEOUT_SEC", 2.5, 0.2, 10.0),
            total_timeout_sec=_env_float("STRIX_CAIDO_TOTAL_TIMEOUT_SEC", 6.0, 0.5, 15.0),
            proxy_disabled=(disable_env == "1") or (caido_mode == "passthrough" and disable_env != "0"),
            egress_enforced_network_none=(docker_enforced and not explicit_bridge),
            allow_passthrough_fallback=os.environ.get("STRIX_CAIDO_ALLOW_FALLBACK", "1").strip() != "0",
        )


@dataclass
class CaidoSessionState:
    """Authoritative, honest Caido authentication and integration session state."""

    authenticated: bool
    integration_mode: str
    capability_status: str
    fallback_activated: bool
    fallback_reason: str
    attempts: int
    retry_count: int
    elapsed_ms: int
    endpoint_url: str
    access_token_present: bool = False
    error_history: list[dict[str, Any]] = field(default_factory=list)
    specialist_guidance: str = ""
    timestamp: str = field(default_factory=_utc_now)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # Hard invariant: never report authenticated=True without a real access token
        if not self.access_token_present:
            d["authenticated"] = False
            if d["integration_mode"] == MODE_CAIDO_AUTHENTICATED:
                d["integration_mode"] = MODE_EGRESS_PASSTHROUGH
        return d


def _default_graphql_post(url: str, payload: dict[str, Any], timeout: float) -> tuple[int, str]:
    """Direct loopback GraphQL POST bypassing external HTTP_PROXY for local Caido probes."""
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json", "Connection": "close"},
        method="POST",
    )
    # Bypass HTTP_PROXY strictly for local loopback Caido control-plane checks
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(resp.status), resp.read(65536).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as he:
        txt = he.read(32768).decode("utf-8", errors="ignore") if he.fp else ""
        return int(he.code), txt
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
        return 0, f"transport_error: {exc}"


def _classify_http_or_graphql_error(status: int, body: str) -> tuple[str, str]:
    """Classify a Caido response into ('unsupported', reason) or ('transient', reason) or ('ok', '')."""
    low = (body or "").lower()
    if status in (401, 403, 404, 405, 501):
        return "unsupported", f"http_{status}:guest_auth_unavailable_or_forbidden"
    if status == 200:
        try:
            doc = json.loads(body)
        except Exception:
            return "unsupported", "invalid_json_response"
        errs = doc.get("errors") or []
        if errs:
            msg = " ".join(str((e or {}).get("message") or "") for e in errs if isinstance(e, dict)).lower()
            if any(k in msg for k in (
                "guest", "disabled", "not enabled", "cannot query field", "unknown field",
                "unauthorized", "forbidden", "unsupported", "not allowed", "authentication required",
            )):
                return "unsupported", f"graphql_unsupported:{msg[:120]}"
            return "transient", f"graphql_error:{msg[:120]}"
        return "ok", ""
    if status in (0, 408, 429, 500, 502, 503, 504):
        return "transient", f"transient_status_{status}:{low[:100]}"
    return "unsupported", f"http_{status}:{low[:100]}"


def probe_caido_auth_capability(
    cfg: CaidoBootstrapConfig,
    *,
    http_post: Callable[[str, dict[str, Any], float], tuple[int, str]] = _default_graphql_post,
) -> tuple[str, str]:
    """
    Step 1: Determine whether Caido guest authentication is supported BEFORE attempting login retries.
    Returns `(capability_status, detail_reason)`.
    """
    if cfg.proxy_disabled or cfg.egress_enforced_network_none:
        why = (
            "STRIX_DISABLE_PROXY=1 set; sandbox routes exclusively through authorized egress_guard pass-through."
            if cfg.proxy_disabled
            else "Docker --network none enforced egress pass-through active; in-container Caido proxy intentionally disabled."
        )
        return CAP_DISABLED_PASSTHROUGH, why

    cap_query = {"query": "{ __schema { mutationType { fields { name } } } }"}
    status, body = http_post(cfg.endpoint_url, cap_query, cfg.per_attempt_timeout_sec)
    kind, reason = _classify_http_or_graphql_error(status, body)
    if kind == "unsupported":
        return CAP_UNSUPPORTED, reason
    if kind == "transient":
        return CAP_TRANSIENT, reason

    # Inspect GraphQL schema mutations if introspection succeeded
    try:
        doc = json.loads(body)
        fields = (
            (((doc.get("data") or {}).get("__schema") or {}).get("mutationType") or {}).get("fields")
            or []
        )
        names = {str((f or {}).get("name") or "") for f in fields if isinstance(f, dict)}
        if fields and "loginAsGuest" not in names:
            return CAP_UNSUPPORTED, "graphql_schema_lacks_loginAsGuest_mutation"
    except Exception:
        pass
    return CAP_SUPPORTED, "loginAsGuest_capability_detected"


def bootstrap_caido_bounded(
    cfg: CaidoBootstrapConfig | None = None,
    *,
    http_post: Callable[[str, dict[str, Any], float], tuple[int, str]] = _default_graphql_post,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> CaidoSessionState:
    """
    Bounded Caido authentication controller:
      1. Inspect capability first (0 login attempts when disabled or unsupported).
      2. Retry ONLY transient failures with bounded exponential backoff respecting total_timeout_sec.
      3. Stop immediately on repeated identical non-transient failures.
      4. Fall back cleanly to authorized egress pass-through with honest authenticated=False.
    """
    c = cfg or CaidoBootstrapConfig.from_env()
    t0 = time.monotonic()
    deadline = t0 + c.total_timeout_sec
    errors: list[dict[str, Any]] = []

    def _elapsed_ms() -> int:
        return int(round((time.monotonic() - t0) * 1000))

    def _passthrough_state(cap_status: str, reason: str, attempts: int, retries: int) -> CaidoSessionState:
        return CaidoSessionState(
            authenticated=False,
            integration_mode=MODE_EGRESS_PASSTHROUGH,
            capability_status=cap_status,
            fallback_activated=True,
            fallback_reason=reason,
            attempts=attempts,
            retry_count=retries,
            elapsed_ms=_elapsed_ms(),
            endpoint_url=c.endpoint_url,
            access_token_present=False,
            error_history=errors,
            specialist_guidance=(
                "Authorized egress_guard pass-through active ($HTTP_PROXY -> 127.0.0.1:18080). "
                "Use curl, python3, httpx, nuclei, or agent-browser directly; do NOT call Caido proxy tools."
            ),
        )

    # Attempt 0: Capability inspection (fast-path zero-retry exit when unsupported or disabled)
    cap_status, cap_reason = probe_caido_auth_capability(c, http_post=http_post)
    if cap_status in (CAP_DISABLED_PASSTHROUGH, CAP_UNSUPPORTED):
        errors.append({"stage": "capability_probe", "status": cap_status, "reason": cap_reason})
        if c.allow_passthrough_fallback:
            return _passthrough_state(cap_status, cap_reason, attempts=0, retries=0)
        raise RuntimeError(f"Caido guest authentication unavailable ({cap_status}): {cap_reason}")

    # Bounded loginAsGuest loop (1 initial attempt + up to max_retries ONLY for transient failures)
    login_mutation = {
        "query": "mutation { loginAsGuest { token { accessToken } error { __typename } } }"
    }
    max_attempts = 1 + max(0, int(c.max_retries))
    attempts = 0
    retries = 0
    last_error_sig = ""

    for idx in range(max_attempts):
        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            errors.append({"stage": "timeout_guard", "attempt": idx + 1, "reason": "total_timeout_exceeded"})
            break

        attempts += 1
        req_timeout = min(c.per_attempt_timeout_sec, max(0.1, remaining))
        status, body = http_post(c.endpoint_url, login_mutation, req_timeout)
        kind, reason = _classify_http_or_graphql_error(status, body)

        if kind == "ok":
            try:
                doc = json.loads(body)
                login_res = (doc.get("data") or {}).get("loginAsGuest") or {}
                token = str(((login_res.get("token") or {}).get("accessToken") or "")).strip()
                login_err = login_res.get("error")
                if token and not login_err:
                    return CaidoSessionState(
                        authenticated=True,
                        integration_mode=MODE_CAIDO_AUTHENTICATED,
                        capability_status=CAP_SUPPORTED,
                        fallback_activated=False,
                        fallback_reason="",
                        attempts=attempts,
                        retry_count=retries,
                        elapsed_ms=_elapsed_ms(),
                        endpoint_url=c.endpoint_url,
                        access_token_present=True,
                        error_history=errors,
                        specialist_guidance="Caido guest session authenticated; proxy inspection available.",
                    )
                err_name = str((login_err or {}).get("__typename") or "missing_access_token")
                errors.append({"stage": "loginAsGuest", "attempt": attempts, "kind": "unsupported", "reason": err_name})
                return _passthrough_state(
                    CAP_UNSUPPORTED,
                    f"loginAsGuest_rejected:{err_name}",
                    attempts=attempts,
                    retries=retries,
                )
            except Exception as exc:
                errors.append({"stage": "loginAsGuest", "attempt": attempts, "kind": "unsupported", "reason": str(exc)})
                return _passthrough_state(
                    CAP_UNSUPPORTED,
                    f"loginAsGuest_parse_error:{exc}",
                    attempts=attempts,
                    retries=retries,
                )

        errors.append({"stage": "loginAsGuest", "attempt": attempts, "kind": kind, "status": status, "reason": reason})

        # Permanent / unsupported failure -> immediate fallback, zero retries!
        if kind == "unsupported":
            return _passthrough_state(CAP_UNSUPPORTED, reason, attempts=attempts, retries=retries)

        # Transient failure -> avoid endless identical loops; bounded exponential backoff
        err_sig = f"{status}:{reason[:60]}"
        if idx + 1 >= max_attempts:
            break
        # If same exact error repeated twice already, stop early
        if err_sig == last_error_sig and retries >= 1:
            errors.append({"stage": "dedup_stop", "attempt": attempts, "reason": f"repeated_identical_failure:{err_sig}"})
            break
        last_error_sig = err_sig

        delay = min(c.max_backoff_sec, c.base_backoff_sec * (2 ** idx))
        remaining_after = deadline - time.monotonic()
        if remaining_after <= 0.05:
            break
        retries += 1
        sleep_fn(min(delay, max(0.0, remaining_after - 0.05)))

    final_reason = errors[-1]["reason"] if errors else "caido_bootstrap_timeout"
    if c.allow_passthrough_fallback:
        return _passthrough_state(CAP_TRANSIENT, f"bounded_retry_exhausted:{final_reason}", attempts=attempts, retries=retries)
    raise RuntimeError(f"Caido guest authentication failed after {attempts} attempts: {final_reason}")


def persist_caido_session_state(project_dir: str | Path, state: CaidoSessionState, *, run_id: str = "") -> Path:
    """Persist honest Caido session & fallback state to `<project_dir>/phases/caido_session_state.json`."""
    pdir = Path(project_dir)
    out_dir = pdir / "phases"
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = state.to_dict()
    if run_id:
        payload["run_id"] = run_id
    out_file = out_dir / "caido_session_state.json"
    out_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out_file


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="STRIX Bounded Caido Bootstrap Capability Check")
    ap.add_argument("--project-dir", default="")
    ap.add_argument("--run-id", default="")
    ap.add_argument("--endpoint", default="http://127.0.0.1:48080/graphql")
    args = ap.parse_args()
    cfg = CaidoBootstrapConfig.from_env(endpoint_url=args.endpoint)
    st = bootstrap_caido_bounded(cfg)
    if args.project_dir:
        persist_caido_session_state(args.project_dir, st, run_id=args.run_id)
    print(json.dumps(st.to_dict()))
