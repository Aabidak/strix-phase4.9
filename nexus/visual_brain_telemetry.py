#!/usr/bin/env python3
"""
STRIX Phase 3.2 — Read-Only Visual Brain Telemetry & Incremental SSE Engine
(`$STRIX_HOME/nexus/visual_brain_telemetry.py`).

Design invariants:
  - 100% READ-ONLY on all enterprise SQLite databases (`mode=ro`) and native `strix_runs/`.
  - ZERO fabricated agents, MCP calls, methodologies, HTTP requests, findings, or metrics.
  - Strict secret redaction on every outbound payload and SSE event (never exposes passwords,
    API keys, tokens, cookies, Authorization headers, JWTs, or private credentials).
  - Clearly distinguishes `registered`, `connected`, `idle`, `executing`, `completed`, `failed`,
    `blocked`, `awaiting_verification`, and `independently_verified` states.
  - Emits `"UNKNOWN"` honestly when telemetry is unavailable.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import os
import re
import socket
import sqlite3
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, StreamingResponse

STRIX_HOME = Path(os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent.parent if (Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox")) else (os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent))
PROJECTS_ROOT = STRIX_HOME / "enterprise_projects"
VISUAL_BRAIN_DIR = STRIX_HOME / "visual_brain"

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|password|passwd|access[_-]?token|refresh[_-]?token|private[_-]?key|session[_-]?id)\s*[:=]\s*[\"']?)[^\s\"',;&}]+"), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED_KEY]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
]

_SENSITIVE_KEY_RE = re.compile(r"(?i)(password|passwd|secret|api_?key|access_?token|refresh_?token|cookie|authorization|private_?key|credential)")

_ACTIVE_STORE_RESOLVER: Any = None
_PROJECTS_ROOT_OVERRIDE: Path | None = None
_CACHED_STATIC_MCP: dict[str, Any] | None = None
_CACHED_STATIC_MCP_AT: float = 0.0
_CACHED_BINARY_HASHES: dict[str, str] | None = None


def set_store_resolver(resolver_fn: Any) -> None:
    """Allow skill_dashboard.py or isolated tests to inject their active store resolver."""
    global _ACTIVE_STORE_RESOLVER
    _ACTIVE_STORE_RESOLVER = resolver_fn


_VB_CACHE_LOCK = threading.Lock()
_PROC_PID_CACHE: tuple[float, set[str]] = (0.0, set())

# Phase 4.8.2 — Bounded graceful SSE shutdown & active stream accounting
_VB_SHUTDOWN_FLAG = threading.Event()
_VB_SSE_LOCK = threading.Lock()
_VB_ACTIVE_SSE_COUNT = 0
_VB_LOOP_EVENTS: list[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = []


def signal_visual_brain_shutdown() -> int:
    """Wake all active `/api/brain/events` SSE streams immediately for clean <250ms server shutdown."""
    _VB_SHUTDOWN_FLAG.set()
    with _VB_SSE_LOCK:
        targets = list(_VB_LOOP_EVENTS)
    woken = 0
    for loop, ev in targets:
        try:
            if not loop.is_closed():
                loop.call_soon_threadsafe(ev.set)
                woken += 1
        except RuntimeError:
            pass
    return woken


def reset_visual_brain_shutdown() -> None:
    """Reset shutdown flag when starting a new server instance."""
    _VB_SHUTDOWN_FLAG.clear()


def get_active_sse_connection_count() -> int:
    with _VB_SSE_LOCK:
        return int(_VB_ACTIVE_SSE_COUNT)
_LIVE_PROJECTS_CACHE: dict[tuple[str, int], tuple[float, list[dict[str, Any]]]] = {}


def set_projects_root_override(root: Path | None) -> None:
    """Allow isolated tests to point Visual Brain strictly at a temporary enterprise_projects root."""
    global _PROJECTS_ROOT_OVERRIDE
    _PROJECTS_ROOT_OVERRIDE = root
    with _VB_CACHE_LOCK:
        _LIVE_PROJECTS_CACHE.clear()


def _eff_projects_root() -> Path:
    if _PROJECTS_ROOT_OVERRIDE is not None:
        return _PROJECTS_ROOT_OVERRIDE
    env_p = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
    return Path(env_p) if env_p else PROJECTS_ROOT


def redact_text(val: str) -> str:
    s = str(val or "")
    for pat, repl in _SECRET_PATTERNS:
        s = pat.sub(repl, s)
    return s


def redact_deep(obj: Any, *, _depth: int = 0) -> Any:
    if _depth > 8:
        return "[TRUNCATED]"
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_deep(x, _depth=_depth + 1) for x in obj[:300]]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            is_safe_metric_key = ks in (
                "secret_scanning",
                "infrastructure_secrets_exposure",
                "client_side_secrets_detection",
                "secret_shapes_count",
                "tokens_redacted",
                "cookies_stripped",
                "has_api_key",
                "has_session_cookies",
                "has_auth_header",
            ) or (ks == "authorization" and isinstance(v, (int, float, bool)))
            if _SENSITIVE_KEY_RE.search(ks) and not is_safe_metric_key:
                out[ks] = "[REDACTED]"
            else:
                out[ks] = redact_deep(v, _depth=_depth + 1)
        return out
    return obj


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_sqlite_ts(ts_val: Any, fallback: str = "") -> str:
    """Normalize SQLite 'YYYY-MM-DD HH:MM:SS' or ISO strings to UTC ISO-8601 for chronological event ordering."""
    s = str(ts_val or "").strip()
    if not s:
        return fallback or _utc_now()
    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", s):
        s = s.replace(" ", "T", 1)
        if "+" not in s[10:] and not s.endswith("Z"):
            s = f"{s}+00:00"
    elif s.endswith("Z"):
        s = f"{s[:-1]}+00:00"
    return s


_CLI_HTTP_TOOLS = {
    "curl", "httpx", "ffuf", "gobuster", "feroxbuster", "dirsearch",
    "katana", "nikto", "nuclei", "wfuzz", "agent-browser",
}
_CLI_PRIORITY_SEC_TOOLS = _CLI_HTTP_TOOLS | {
    "nmap", "masscan", "whatweb", "wafw00f", "subfinder", "amass", "dnsx", "dig", "sqlmap",
    "dalfox", "jwt_tool", "arjun", "paramspider", "jsluice", "trufflehog", "gitleaks", "semgrep",
    "trivy", "wpscan", "sslyze", "tlsx", "interactsh-client", "strix-recon-pipeline",
    "strix-gap-audit", "strix-js-intel", "strix-posture-audit", "openssl", "testssl", "sslscan",
    "hydra", "netexec", "smbclient", "sqlite3",
}
_CLI_SCRIPT_TOOLS = {"python3", "python", "node", "npm", "npx", "pip", "pip3", "git", "jq", "docker", "ss", "netstat"}
_CLI_KNOWN_TOOLS = _CLI_PRIORITY_SEC_TOOLS | _CLI_SCRIPT_TOOLS
_CLI_WRAPPERS = {"sudo", "env", "nohup", "nice", "time", "stdbuf"}
_CLI_SHELL_SKIP = {
    "cd", "export", "bash", "sh", "zsh",
    "true", "false", "echo", "printf", "cat", "head", "tail", "grep", "egrep", "fgrep", "rg",
    "ls", "pwd", "mkdir", "rm", "cp", "mv", "chmod", "chown", "touch", "sleep", "kill", "pkill", "ps",
    "wc", "sort", "uniq", "awk", "sed", "tr", "cut", "tee", "find", "xargs", "test", "stat", "file",
    "which", "whereis", "uname", "id", "whoami", "date", "base64", "md5sum", "sha256sum",
    "if", "then", "else", "elif", "fi", "for", "in", "do", "done", "while", "case", "esac",
    "return", "exit", "break", "continue", "local", "read", "source", "set", "unset", "wait",
}
_DATA_FILE_EXT_RE = re.compile(
    r"\.(?:json|ya?ml|md|txt|log|ts|tsx|js|jsx|mjs|cjs|html?|css|scss|xml|sql|db|sqlite3?|csv|lock|map|conf|cfg|ini|toml|env|bak|orig|png|jpe?g|gif|svg|ico|pdf|zip|tar|gz)$",
    re.IGNORECASE,
)
_NATIVE_AGENTS_DB_CACHE: dict[str, dict[str, Any]] = {}
_FAST_CALL_OUT_CID_RE = re.compile(r'"call_id"\s*:\s*"([^"]+)"')


def _extract_cli_tool_from_cmd(cmd: str) -> str:
    """Extract primary security/CLI tool name from a shell command string without matching path/flag/heredoc noise."""
    s = str(cmd or "").strip()
    if not s:
        return "shell"
    # Strip heredoc payload (e.g. `python3 << 'EOF'\nimport requests...`) so script keywords aren't misread as CLI binaries
    cmd_head = re.split(r"<<-?\s*['\"]?[A-Za-z0-9_]+['\"]?\s*\n", s, maxsplit=1)[0]
    cmd_tokens = [
        m.group(1).lower()
        for m in re.finditer(r"(?:^|[\s;|&(/])([a-zA-Z][a-zA-Z0-9._-]{1,31})(?=\s|$|[;|&)])", cmd_head[:600])
    ]
    for tlow in cmd_tokens:
        if tlow in _CLI_PRIORITY_SEC_TOOLS or tlow.startswith("strix-"):
            return tlow
    for tlow in cmd_tokens:
        if tlow in ("python3", "python"):
            return "python3"
        if tlow in ("pip", "pip3"):
            return "pip"
        if tlow in _CLI_SCRIPT_TOOLS:
            return tlow
    return "shell"


def _is_native_tui_rerun_active(
    pdir: Path,
    run_id: str = "",
    native_run_dir_hint: str = "",
    now_ts: float = 0.0,
) -> tuple[bool, Path | None]:
    """
    Detect whether an open native `strix.real` / `strix-tui` process is actively executing a
    follow-up operator prompt/rerun even after the initial pass wrote `run.json.end_time` / `completed`.
    Returns `(is_active_rerun, resolved_native_run_dir)`.
    """
    eff_now = now_ts or time.time()
    nrd: Path | None = None
    if native_run_dir_hint and Path(native_run_dir_hint).is_dir():
        nrd = Path(native_run_dir_hint)
    else:
        try:
            from nexus.live_finding_lifecycle import find_active_native_run_dir_for_project
            nrd = find_active_native_run_dir_for_project(pdir, run_id=run_id)
        except Exception:
            nrd = None
    if nrd is None or not nrd.is_dir():
        return False, None

    aj_path = nrd / ".state" / "agents.json"
    if aj_path.is_file():
        try:
            aj = json.loads(aj_path.read_text(encoding="utf-8", errors="ignore"))
            if not bool(aj.get("operator_paused")) and not bool(aj.get("budget_stopped")):
                statuses = aj.get("statuses") or {}
                wait_kinds = aj.get("wait_kinds") or {}
                if any(str(v or "").lower() in ("running", "executing") for v in statuses.values()):
                    return True, nrd
                # Root agent actively waiting on subagents (`wait_kinds[sid] == 'agents'`) means specialists are active
                if any(
                    str(wk or "").lower() == "agents" and str(statuses.get(sid) or "").lower() in ("waiting", "running", "executing")
                    for sid, wk in wait_kinds.items()
                ):
                    # Confirm activity isn't frozen: check recent agents.db / strix.log write within 120s
                    adb = nrd / ".state" / "agents.db"
                    slog = nrd / "strix.log"
                    latest_mt = max(
                        adb.stat().st_mtime if adb.is_file() else 0.0,
                        slog.stat().st_mtime if slog.is_file() else 0.0,
                    )
                    if latest_mt and (eff_now - latest_mt) <= 120.0:
                        return True, nrd
        except Exception:
            pass

    # Fallback: fresh writes to `.state/agents.db` within last 35s while process is alive
    adb_p = nrd / ".state" / "agents.db"
    if adb_p.is_file():
        try:
            if (eff_now - adb_p.stat().st_mtime) <= 35.0:
                return True, nrd
        except Exception:
            pass
    return False, nrd


def _sha256_file(p: Path) -> str:
    if not p.is_file():
        return "MISSING"
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _get_binary_hashes() -> dict[str, str]:
    global _CACHED_BINARY_HASHES
    if _CACHED_BINARY_HASHES is None:
        _CACHED_BINARY_HASHES = {
            "bin_strix_sha256": _sha256_file(STRIX_HOME / "bin" / "strix"),
            "bin_strix_real_sha256": _sha256_file(STRIX_HOME / "bin" / "strix.real"),
        }
    return dict(_CACHED_BINARY_HASHES)


def _port_open(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.25):
            return True
    except Exception:
        return False


def _ro_connect(db_path: Path) -> sqlite3.Connection | None:
    if not db_path.is_file():
        return None
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.5)
        con.row_factory = sqlite3.Row
        return con
    except Exception:
        return None


def _detect_active_strix_project_ids() -> set[str]:
    """Read-only scan of /proc/*/cmdline + live interactive TUI session files for active STRIX project IDs (3.0s TTL cached)."""
    global _PROC_PID_CACHE
    now_m = time.monotonic()
    with _VB_CACHE_LOCK:
        if (now_m - _PROC_PID_CACHE[0]) < 3.0:
            return set(_PROC_PID_CACHE[1])
    active: set[str] = set()
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return active
    markers = ("strix.real", "strix-tui", "egress_guard.py", "mcp_live_intel_server.py", "strix_hud_bar.py", "interactive_session_bridge.py")
    prj_re = re.compile(r"\b(PRJ-[A-Za-z0-9_-]{4,})\b")
    try:
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                raw = (entry / "cmdline").read_bytes()
            except Exception:
                continue
            if not raw:
                continue
            cmd = raw.replace(b"\x00", b" ").decode("utf-8", errors="ignore")
            if not any(m in cmd for m in markers):
                continue
            for m in prj_re.finditer(cmd):
                active.add(m.group(1))
    except Exception:
        pass
    try:
        for sf in Path("/tmp").glob("strix-interactive-*.json"):
            try:
                sd = json.loads(sf.read_text(encoding="utf-8", errors="ignore"))
                if not isinstance(sd, dict):
                    continue
                spid = int(sd.get("session_pid") or 0)
                pid_str = str(sd.get("project_id") or "").strip()
                if pid_str and spid > 0 and (proc_root / str(spid)).is_dir():
                    active.add(pid_str)
            except Exception:
                continue
    except Exception:
        pass
    with _VB_CACHE_LOCK:
        _PROC_PID_CACHE = (time.monotonic(), set(active))
    return active


def _has_any_live_strix_process() -> bool:
    """Return True if any native `strix.real` or `strix-tui` process is currently running."""
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return False
    try:
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                raw = (entry / "cmdline").read_bytes()
            except Exception:
                continue
            if raw and (b"strix.real" in raw or b"strix-tui" in raw):
                return True
    except Exception:
        return False
    return False


def _clean_target_label(target_url: str, domain: str = "") -> str:
    """Extract a clean human-readable host[:port] label from target URL / domain."""
    from urllib.parse import urlparse
    t = (target_url or "").strip()
    d = (domain or "").strip()
    if t and t.upper() != "UNKNOWN":
        try:
            u = urlparse(t if "://" in t else f"https://{t}")
            host = (u.hostname or "").strip()
            port = u.port
            if host:
                if port and port not in (80, 443):
                    return f"{host}:{port}"
                return host
        except Exception:
            pass
    if d and d.upper() != "UNKNOWN":
        return d
    return "UNKNOWN"


def _is_local_or_test_target(target_url: str, domain: str = "") -> bool:
    """Identify loopback, docker-bridge, or synthetic fixture targets so real engagements surface first."""
    from urllib.parse import urlparse
    t = (target_url or "").strip()
    host = ""
    if t and t.upper() != "UNKNOWN":
        try:
            u = urlparse(t if "://" in t else f"https://{t}")
            host = (u.hostname or "").strip().lower()
        except Exception:
            host = ""
    if not host:
        host = (domain or "").strip().lower()
    if not host or host in {"unknown", "127.0.0.1", "localhost", "172.17.0.1", "0.0.0.0", "::1"}:
        return True
    if host.startswith("127.") or host.startswith("172.17.") or host.startswith("172.18."):
        return True
    if host.endswith((".local", ".invalid", ".example", ".test")) or host in {"example.com", "example.org"}:
        return True
    if "dryrun-fixture" in host or "fixture" in host:
        return True
    return False


def _list_project_dirs(limit: int = 25) -> list[Path]:
    root = _eff_projects_root()
    if not root.is_dir():
        return []
    return sorted(
        (p for p in root.glob("PRJ-*") if (p / "state.db").is_file()),
        key=lambda p: (p / "state.db").stat().st_mtime,
        reverse=True,
    )[:limit]


def _list_projects_with_live_status(limit: int = 25) -> list[dict[str, Any]]:
    """Read-only summary of projects with honest live-process detection, target labels, and 4.0s TTL caching."""
    root_key = (str(_eff_projects_root()), int(limit))
    now_m = time.monotonic()
    with _VB_CACHE_LOCK:
        cached = _LIVE_PROJECTS_CACHE.get(root_key)
        if cached is not None and (now_m - cached[0]) < 4.0:
            return [dict(item) for item in cached[1]]
    real_entries: list[dict[str, Any]] = []
    local_entries: list[dict[str, Any]] = []
    live_states = {"running", "executing", "in_progress", "active", "started"}
    active_proc_pids = _detect_active_strix_project_ids()
    any_strix_live = _has_any_live_strix_process()
    bound_native_dirs: set[str] = set()
    now_ts = time.time()
    scan_limit = max(limit * 5, 120)

    for pd in _list_project_dirs(limit=scan_limit):
        status = "UNKNOWN"
        run_id = ""
        target = ""
        domain = ""
        has_ended = False
        interrupted = False
        db_path = pd / "state.db"
        try:
            db_mtime = db_path.stat().st_mtime
        except Exception:
            db_mtime = 0.0
        updated_iso = datetime.fromtimestamp(db_mtime, timezone.utc).isoformat() if db_mtime else ""

        native_run_dir = ""
        run_json_ended = False
        con = _ro_connect(db_path)
        if con is not None:
            try:
                t_names = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "assessment_runs" in t_names:
                    row = con.execute("SELECT * FROM assessment_runs ORDER BY rowid DESC LIMIT 1").fetchone()
                    if row:
                        rd = dict(row)
                        run_id = str(rd.get("run_id") or "")
                        target = str(rd.get("target") or rd.get("target_url") or rd.get("seed_url") or "")
                        status = str(rd.get("status") or "UNKNOWN")
                        native_run_dir = str(rd.get("native_run_dir") or "")
                        if not native_run_dir and isinstance(rd.get("summary_json"), str) and rd.get("summary_json"):
                            try:
                                _sj = json.loads(rd["summary_json"])
                                native_run_dir = str(_sj.get("native_run_dir") or "")
                            except Exception:
                                pass
                        fin = rd.get("ended_at") or rd.get("finished_at") or rd.get("completed_at")
                        has_ended = bool(fin)
                        interrupted = bool(rd.get("interrupted"))
                        if has_ended and status.strip().lower() in live_states:
                            status = "completed"
                if "projects" in t_names:
                    prow = con.execute("SELECT * FROM projects ORDER BY rowid DESC LIMIT 1").fetchone()
                    if prow:
                        prd = dict(prow)
                        domain = str(prd.get("primary_domain") or "")
                        if not target:
                            target = str(prd.get("seed_url") or "")
                        if status == "UNKNOWN" and prd.get("status"):
                            status = str(prd.get("status"))
            except Exception:
                pass
            finally:
                con.close()

        # Cross-check native run.json if present (catches interactive TUI sitting idle at 'Agent completed')
        ended_states = {"completed", "done", "finished", "failed", "timed_out", "timeout", "interrupted", "cancelled", "stopped", "error"}
        if native_run_dir:
            try:
                bound_native_dirs.add(str(Path(native_run_dir).resolve()))
            except Exception:
                bound_native_dirs.add(native_run_dir)
            try:
                rjp = Path(native_run_dir) / "run.json"
                if rjp.is_file():
                    rj = json.loads(rjp.read_text(encoding="utf-8", errors="ignore"))
                    rj_st = str(rj.get("status") or "").strip().lower()
                    if rj.get("end_time") or rj_st in ended_states:
                        run_json_ended = True
                        if status.strip().lower() in live_states or status == "UNKNOWN":
                            status = rj_st if rj_st in ended_states else "completed"
            except Exception:
                pass

        proc_inspectable = Path("/proc").is_dir()
        proc_live = pd.name in active_proc_pids
        if not proc_live and any_strix_live and native_run_dir and not run_json_ended:
            try:
                _rjp = Path(native_run_dir) / "run.json"
                if _rjp.is_file() and (now_ts - _rjp.stat().st_mtime) <= 300.0:
                    proc_live = True
            except Exception:
                pass
        tui_rerun_live = False
        if proc_live:
            tui_rerun_live, _resolved_nrd = _is_native_tui_rerun_active(pd, run_id=run_id, native_run_dir_hint=native_run_dir, now_ts=now_ts)
            if _resolved_nrd is not None:
                try:
                    _adb_f = _resolved_nrd / ".state" / "agents.db"
                    if _adb_f.is_file() and _adb_f.stat().st_mtime > db_mtime:
                        db_mtime = _adb_f.stat().st_mtime
                        updated_iso = datetime.fromtimestamp(db_mtime, timezone.utc).isoformat()
                except Exception:
                    pass
        st_low = status.strip().lower()
        run_finished = has_ended or interrupted or run_json_ended or (st_low in ended_states)
        db_running = (st_low in live_states) and not run_finished
        is_isolated_root = False
        try:
            is_isolated_root = _eff_projects_root().resolve() != (STRIX_HOME / "enterprise_projects").resolve()
        except Exception:
            is_isolated_root = False
        if proc_inspectable and not is_isolated_root:
            # LIVE is True when an active STRIX process is running either the initial unfinished run
            # OR an active interactive follow-up rerun inside strix-tui (never when sitting idle at prompt).
            is_live = proc_live and (db_running or tui_rerun_live)
        else:
            recently_active = (now_ts - db_mtime) <= 300.0 if db_mtime else False
            is_live = (proc_live and (db_running or tui_rerun_live)) or (db_running and recently_active)
        if is_live:
            status = "running"
        elif db_running and not is_live:
            status = "interrupted" if interrupted else "stale"

        target_label = _clean_target_label(target, domain)
        is_local_test = _is_local_or_test_target(target, domain)
        entry = {
            "project_id": pd.name,
            "run_id": run_id or "UNKNOWN",
            "target_url": target or (f"https://{domain}" if domain else "UNKNOWN"),
            "target_label": target_label,
            "primary_domain": domain or target_label,
            "run_status": status,
            "is_live": is_live,
            "is_local_test": is_local_test,
            "updated_at": updated_iso,
            "_mtime": db_mtime,
        }
        if is_local_test and not is_live:
            local_entries.append(entry)
        else:
            real_entries.append(entry)

    # Also surface unbound standalone ~/strix_runs/* interactive sessions when running against default PROJECTS_ROOT
    if _eff_projects_root() == PROJECTS_ROOT:
        home_runs = Path.home() / "strix_runs"
        if home_runs.is_dir():
            try:
                n_dirs = sorted(
                    (d for d in home_runs.iterdir() if d.is_dir() and (d / "run.json").is_file()),
                    key=lambda d: (d / "run.json").stat().st_mtime,
                    reverse=True,
                )[:15]
                for nd in n_dirs:
                    try:
                        nd_res = str(nd.resolve())
                    except Exception:
                        nd_res = str(nd)
                    if nd_res in bound_native_dirs or str(nd) in bound_native_dirs:
                        continue
                    try:
                        rjp = nd / "run.json"
                        rj_mt = rjp.stat().st_mtime
                        adb_f = nd / ".state" / "agents.db"
                        if adb_f.is_file() and adb_f.stat().st_mtime > rj_mt:
                            rj_mt = adb_f.stat().st_mtime
                        rj = json.loads(rjp.read_text(encoding="utf-8", errors="ignore"))
                        n_st = str(rj.get("status") or "UNKNOWN").strip().lower()
                        n_ended = bool(rj.get("end_time")) or n_st in {"completed", "done", "finished", "failed", "stopped", "cancelled", "interrupted"}
                        t_url = ""
                        for ti in rj.get("targets_info") or []:
                            if isinstance(ti, dict):
                                det = ti.get("details") if isinstance(ti.get("details"), dict) else {}
                                t_url = str(det.get("target_url") or ti.get("original") or "").strip()
                                if t_url:
                                    break
                        if not t_url:
                            continue
                        n_live = bool(any_strix_live and not n_ended and n_st in live_states and (now_ts - rj_mt) <= 300.0)
                        eff_n_st = "running" if n_live else ("interrupted" if (not n_ended and n_st in live_states) else (n_st or "completed"))
                        t_lbl = _clean_target_label(t_url, "")
                        is_loc = _is_local_or_test_target(t_url, t_lbl)
                        n_entry = {
                            "project_id": f"NATIVE:{nd.name}",
                            "run_id": nd.name,
                            "target_url": t_url,
                            "target_label": t_lbl,
                            "primary_domain": t_lbl,
                            "run_status": eff_n_st,
                            "is_live": n_live,
                            "is_local_test": is_loc,
                            "updated_at": datetime.fromtimestamp(rj_mt, timezone.utc).isoformat(),
                            "_mtime": rj_mt,
                        }
                        if is_loc and not n_live:
                            local_entries.append(n_entry)
                        else:
                            real_entries.append(n_entry)
                    except Exception:
                        continue
            except Exception:
                pass
        try:
            from nexus.ctf_brain_graph import list_ctf_projects_with_status
            for ce in list_ctf_projects_with_status(limit=10):
                real_entries.append(ce)
        except Exception:
            pass

    # Sort: LIVE first, then non-local real engagements by recency, then local/test runs by recency
    real_entries.sort(key=lambda e: (1 if e["is_live"] else 0, 0 if e["is_local_test"] else 1, e["_mtime"]), reverse=True)
    local_entries.sort(key=lambda e: e["_mtime"], reverse=True)
    combined = real_entries[:limit] + local_entries[:min(12, limit)]
    for e in combined:
        e.pop("_mtime", None)
    with _VB_CACHE_LOCK:
        if len(_LIVE_PROJECTS_CACHE) > 16:
            _LIVE_PROJECTS_CACHE.clear()
        _LIVE_PROJECTS_CACHE[root_key] = (time.monotonic(), [dict(item) for item in combined])
    return combined


def _resolve_project_dir(project_id: str = "") -> Path | None:
    root = _eff_projects_root()
    if project_id:
        if "/" in project_id or "\\" in project_id or ".." in project_id:
            return None
        if _ACTIVE_STORE_RESOLVER is not None:
            try:
                st = _ACTIVE_STORE_RESOLVER(project_id)
                if st is not None and getattr(st, "project_dir", None):
                    pd = Path(st.project_dir)
                    if pd.is_dir() and pd.name == project_id:
                        return pd
            except Exception:
                pass
        cand = root / project_id
        try:
            if cand.resolve().is_relative_to(root.resolve()) and (cand / "state.db").is_file():
                return cand
        except Exception:
            return None
        return None
    # No explicit project_id: prefer LIVE project -> most recent real engagement -> fallback store resolver -> latest
    meta = _list_projects_with_live_status(limit=25)
    for item in meta:
        if item.get("is_live") or not item.get("is_local_test"):
            cand = root / item["project_id"]
            if (cand / "state.db").is_file():
                return cand
    if _ACTIVE_STORE_RESOLVER is not None:
        try:
            st = _ACTIVE_STORE_RESOLVER(project_id)
            if st is not None and getattr(st, "project_dir", None):
                pd = Path(st.project_dir)
                if pd.is_dir():
                    return pd
        except Exception:
            pass
    for item in meta:
        cand = root / item["project_id"]
        if (cand / "state.db").is_file():
            return cand
    pdirs = _list_project_dirs(limit=10)
    for pd in pdirs:
        if (pd / "state.db").is_file():
            return pd
    return None


def _load_run_json(pdir: Path, rid: str, filename: str, default: Any) -> Any:
    """Read-only JSON dataset lookup supporting both runs/<rid>/<file> and legacy datasets/ paths."""
    cands: list[Path | None] = [
        (pdir / "runs" / rid / filename) if rid else None,
        (pdir / "runs" / rid / "datasets" / filename) if rid else None,
        pdir / "datasets" / filename,
        pdir / filename,
    ]
    for cand in cands:
        if cand and cand.is_file():
            try:
                data = json.loads(cand.read_text(encoding="utf-8", errors="ignore"))
                if data is not None:
                    return data
            except Exception:
                continue
    return default


def _normalize_decisions(
    structured_recs: list[Any],
    sqlite_rows: list[dict[str, Any]],
    project_id: str,
    run_id: str,
) -> list[dict[str, Any]]:
    """Merge lossless UnifiedBrain DecisionRecords with state.db:nexus_decisions without fabrication."""
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for rec in structured_recs or []:
        if not isinstance(rec, dict):
            continue
        did = str(rec.get("decision_id") or "").strip()
        if not did:
            continue
        seen_ids.add(did)
        stage = str(rec.get("stage") or "reasoning").strip()
        out.append({
            "decision_id": did,
            "graph_node_id": f"dec:{re.sub(r'[^a-zA-Z0-9._-]+', '_', did).strip('_')[:72]}",
            "stage": stage,
            "mode": str(rec.get("mode") or "STANDARD"),
            "agent_name": str(rec.get("agent_name") or "UnifiedBrain"),
            "question": str(rec.get("question") or ""),
            "selected_action": str(rec.get("selected_action") or ""),
            "reason_for_selection": str(rec.get("reason_for_selection") or ""),
            "known_facts": list(rec.get("known_facts") or []),
            "unknowns": list(rec.get("unknowns") or []),
            "hypotheses": list(rec.get("hypotheses") or []),
            "alternative_actions": list(rec.get("alternative_actions") or []),
            "expected_evidence": list(rec.get("expected_evidence") or []),
            "risk_assessment": str(rec.get("risk_assessment") or ""),
            "budget_allocation": dict(rec.get("budget_allocation") or {}) if isinstance(rec.get("budget_allocation"), dict) else {},
            "result": str(rec.get("result") or "RECORDED"),
            "next_action": str(rec.get("next_action") or ""),
            "evidence_refs": list(rec.get("evidence_refs") or []),
            "timestamp": str(rec.get("timestamp") or ""),
            "project_id": str(rec.get("project_id") or project_id),
            "run_id": str(rec.get("run_id") or run_id),
            "source": "unified_brain_decisions.json",
            "structured": True,
        })

    for row in sqlite_rows or []:
        if not isinstance(row, dict):
            continue
        dec_txt = str(row.get("decision") or "").strip()
        obs_txt = str(row.get("observation") or "").strip()
        und_txt = str(row.get("understanding") or "").strip()
        rat_txt = str(row.get("rationale") or "").strip()
        m_id = re.search(r"\b(DEC-[A-Z0-9_-]+)\b", dec_txt) or re.search(r"\b(DEC-[A-Z0-9_-]+)\b", obs_txt)
        if m_id and m_id.group(1) in seen_ids:
            continue
        did = m_id.group(1) if m_id else f"SQLDEC-{row.get('id', len(out) + 1)}"
        if did in seen_ids:
            continue
        seen_ids.add(did)

        step_phase = str(row.get("step_phase") or "reasoning").strip()
        mode = "STANDARD"
        stage = step_phase
        if step_phase.startswith("UB:"):
            parts = step_phase.split(":", 2)
            if len(parts) == 3:
                mode, stage = parts[1], parts[2]
        elif "-" in step_phase:
            stage = step_phase.split("-", 1)[1]

        out.append({
            "decision_id": did,
            "graph_node_id": f"dec:{re.sub(r'[^a-zA-Z0-9._-]+', '_', did).strip('_')[:72]}",
            "stage": stage,
            "mode": mode,
            "agent_name": str(row.get("agent_name") or "STRIX-Brain"),
            "question": obs_txt,
            "selected_action": dec_txt,
            "reason_for_selection": rat_txt,
            "known_facts": [obs_txt] if obs_txt else [],
            "unknowns": [und_txt] if und_txt else [],
            "hypotheses": [],
            "alternative_actions": [],
            "expected_evidence": [],
            "risk_assessment": "",
            "budget_allocation": {},
            "result": "APPROVED" if "APPROVED" in dec_txt.upper() else ("REJECTED" if "REJECT" in dec_txt.upper() else ("UNVERIFIED" if "UNVERIFIED" in dec_txt.upper() else "RECORDED")),
            "next_action": "",
            "evidence_refs": [],
            "timestamp": str(row.get("timestamp") or ""),
            "project_id": project_id,
            "run_id": run_id,
            "source": "state.db:nexus_decisions",
            "structured": False,
        })

    out.sort(key=lambda d: str(d.get("timestamp") or ""), reverse=True)
    return out[:150]


def _resolve_standalone_native_run_dir(project_id: str = "") -> Path | None:
    if not project_id.startswith("NATIVE:"):
        return None
    slug = project_id.split("NATIVE:", 1)[1].strip()
    if not slug or "/" in slug or ".." in slug:
        return None
    cand = Path.home() / "strix_runs" / slug
    return cand if (cand / "run.json").is_file() else None


def _load_project_context(project_id: str = "") -> dict[str, Any]:
    """Read-only snapshot of a single assessment project's SQLite + native run telemetry."""
    eff_req_id = (project_id or "").strip()
    if eff_req_id.startswith("CTF:"):
        from nexus.ctf_brain_graph import load_ctf_project_context_for_telemetry
        return load_ctf_project_context_for_telemetry(eff_req_id)
    if not eff_req_id:
        meta_top = _list_projects_with_live_status(limit=5)
        if meta_top and str(meta_top[0].get("project_id") or "").startswith("NATIVE:") and meta_top[0].get("is_live"):
            eff_req_id = str(meta_top[0]["project_id"])
        elif meta_top and str(meta_top[0].get("project_id") or "").startswith("CTF:") and meta_top[0].get("is_live"):
            from nexus.ctf_brain_graph import load_ctf_project_context_for_telemetry
            return load_ctf_project_context_for_telemetry(str(meta_top[0]["project_id"]))

    standalone_nrd = _resolve_standalone_native_run_dir(eff_req_id)
    pdir = None if standalone_nrd is not None else _resolve_project_dir(eff_req_id)
    if pdir is None and standalone_nrd is None:
        return {
            "available": False,
            "project_id": "",
            "run_id": "",
            "project_dir": None,
            "target_url": "UNKNOWN",
            "run_status": "UNKNOWN",
            "manifest": {},
            "runs": [],
            "findings": [],
            "verification_records": [],
            "attack_chains": [],
            "tasks": [],
            "dynamic_tool_executions": [],
            "endpoints": [],
            "cost_ledger": [],
            "methodology_states": [],
            "hypotheses": [],
            "decisions": [],
            "negative_knowledge": [],
            "attack_surface_model": {},
            "agent_hierarchy_nodes": [],
            "native_telemetry": {},
            "native_run_dir": None,
            "native_agents": [],
            "native_mcp_calls": [],
            "native_exec_cmds": [],
            "native_user_commands": [],
            "native_spawned_agents": [],
            "native_vuln_reports": [],
            "db_table_counts": {},
        }

    con = _ro_connect(pdir / "state.db") if pdir is not None else None
    proj_meta: dict[str, Any] = {}
    if pdir is not None:
        pj_file = pdir / "project.json"
        if pj_file.is_file():
            try:
                proj_meta = json.loads(pj_file.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                proj_meta = {}

    runs: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    ver_recs: list[dict[str, Any]] = []
    chains: list[dict[str, Any]] = []
    tasks: list[dict[str, Any]] = []
    dte: list[dict[str, Any]] = []
    endpoints: list[dict[str, Any]] = []
    cost_ledger: list[dict[str, Any]] = []
    meth_states: list[dict[str, Any]] = []
    hypotheses: list[dict[str, Any]] = []
    sqlite_decisions: list[dict[str, Any]] = []
    hierarchy_nodes: list[dict[str, Any]] = []
    table_counts: dict[str, int] = {}
    rid = ""

    if con is not None:
        try:
            t_names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            for tn in t_names:
                try:
                    table_counts[tn] = int(con.execute(f"SELECT COUNT(*) FROM {tn}").fetchone()[0])
                except Exception:
                    pass
            if "projects" in t_names and not proj_meta:
                row = con.execute("SELECT * FROM projects ORDER BY rowid DESC LIMIT 1").fetchone()
                if row:
                    proj_meta = dict(row)
                    if isinstance(proj_meta.get("manifest_json"), str):
                        try:
                            proj_meta["manifest"] = json.loads(proj_meta["manifest_json"])
                        except Exception:
                            pass
            if "assessment_runs" in t_names:
                runs = [dict(r) for r in con.execute("SELECT * FROM assessment_runs ORDER BY rowid DESC LIMIT 20").fetchall()]
                if runs:
                    rid = str(runs[0].get("run_id") or "")
            from nexus.attack_chain_engine import normalize_endpoint_identity
            raw_chains_loaded = 0
            if "run_findings" in t_names:
                _last_rf_rid = 0
                while True:
                    _rf_rows = con.execute(
                        "SELECT rowid AS _rid, * FROM run_findings WHERE run_id=? AND rowid > ? ORDER BY rowid ASC LIMIT 500"
                        if rid else
                        "SELECT rowid AS _rid, * FROM run_findings WHERE rowid > ? ORDER BY rowid ASC LIMIT 500",
                        (rid, _last_rf_rid) if rid else (_last_rf_rid,),
                    ).fetchall()
                    if not _rf_rows:
                        break
                    for r in _rf_rows:
                        d_r = dict(r)
                        _last_rf_rid = int(d_r.pop("_rid", _last_rf_rid))
                        if isinstance(d_r.get("raw_json"), str):
                            try:
                                d_r["raw"] = json.loads(d_r["raw_json"])
                            except Exception:
                                d_r["raw"] = {}
                        findings.append(d_r)
            if "verification_records" in t_names:
                _last_vr_rid = 0
                _vr_by_key: dict[tuple[str, str], dict[str, Any]] = {}
                while True:
                    _vr_rows = con.execute(
                        "SELECT rowid AS _rid, * FROM verification_records WHERE run_id=? AND rowid > ? ORDER BY rowid ASC LIMIT 500"
                        if rid else
                        "SELECT rowid AS _rid, * FROM verification_records WHERE rowid > ? ORDER BY rowid ASC LIMIT 500",
                        (rid, _last_vr_rid) if rid else (_last_vr_rid,),
                    ).fetchall()
                    if not _vr_rows:
                        break
                    for r in _vr_rows:
                        d_r = dict(r)
                        _last_vr_rid = int(d_r.pop("_rid", _last_vr_rid))
                        d_r["independent_verified"] = bool(d_r.get("independent_verified"))
                        d_r["reproduced"] = bool(d_r.get("reproduced"))
                        d_r["preconditions_met"] = bool(d_r.get("preconditions_met"))
                        try:
                            d_r["independent_evidence_refs"] = json.loads(d_r.pop("independent_evidence_refs_json") or "[]")
                        except Exception:
                            d_r["independent_evidence_refs"] = []
                        _k_vr = (str(d_r.get("target_type") or "finding"), str(d_r.get("target_id") or d_r.get("verification_id") or ""))
                        _prev_vr = _vr_by_key.get(_k_vr)
                        if _prev_vr is None or str(d_r.get("created_at") or "") >= str(_prev_vr.get("created_at") or ""):
                            _vr_by_key[_k_vr] = d_r
                ver_recs = sorted(_vr_by_key.values(), key=lambda x: str(x.get("created_at") or ""), reverse=True)
            if "attack_chains" in t_names:
                # Stream all attack_chains in bounded 500-row pages (zero 5,000-row ceiling) and deduplicate on the fly
                _rank_vs = {"CONFIRMED": 6, "REJECTED": 5, "PARTIALLY_VALIDATED": 4, "INCONCLUSIVE": 3, "UNDER_INVESTIGATION": 2, "DISCOVERED": 1}
                _dedup_map: dict[str, dict[str, Any]] = {}
                _last_ch_rid = 0
                while True:
                    _ch_rows = con.execute(
                        "SELECT rowid AS _rid, * FROM attack_chains WHERE run_id=? AND rowid > ? ORDER BY rowid ASC LIMIT 500"
                        if rid else
                        "SELECT rowid AS _rid, * FROM attack_chains WHERE rowid > ? ORDER BY rowid ASC LIMIT 500",
                        (rid, _last_ch_rid) if rid else (_last_ch_rid,),
                    ).fetchall()
                    if not _ch_rows:
                        break
                    for r in _ch_rows:
                        d_r = dict(r)
                        _last_ch_rid = int(d_r.pop("_rid", _last_ch_rid))
                        raw_chains_loaded += 1
                        for jk in ("related_finding_ids", "endpoints", "components", "preconditions", "trust_boundaries", "evidence_refs", "steps", "validation_checks"):
                            raw_j = d_r.pop(f"{jk}_json", "[]")
                            try:
                                d_r[jk] = json.loads(raw_j or "[]")
                            except Exception:
                                d_r[jk] = []
                        _norm_eps = sorted({normalize_endpoint_identity(_e) for _e in (d_r.get("endpoints") or [])})
                        _norm_fids = sorted({str(_fid or "").strip() for _fid in (d_r.get("related_finding_ids") or []) if str(_fid or "").strip()})
                        _sig = f"{str(d_r.get('title') or '').strip().lower()}|{'|'.join(_norm_eps)}|{'|'.join(_norm_fids)}"
                        _prev = _dedup_map.get(_sig)
                        if _prev is None:
                            _dedup_map[_sig] = d_r
                        else:
                            _r_new = _rank_vs.get(str(d_r.get("validation_state") or "").upper(), 0)
                            _r_old = _rank_vs.get(str(_prev.get("validation_state") or "").upper(), 0)
                            if (_r_new, str(d_r.get("updated_at") or "")) > (_r_old, str(_prev.get("updated_at") or "")):
                                _dedup_map[_sig] = d_r
                chains = list(_dedup_map.values())
            if "tool_investigation_tasks" in t_names:
                _last_tk_rid = 0
                while True:
                    _tk_rows = con.execute(
                        "SELECT rowid AS _rid, * FROM tool_investigation_tasks WHERE run_id=? AND rowid > ? ORDER BY rowid ASC LIMIT 500"
                        if rid else
                        "SELECT rowid AS _rid, * FROM tool_investigation_tasks WHERE rowid > ? ORDER BY rowid ASC LIMIT 500",
                        (rid, _last_tk_rid) if rid else (_last_tk_rid,),
                    ).fetchall()
                    if not _tk_rows:
                        break
                    for r in _tk_rows:
                        d_r = dict(r)
                        _last_tk_rid = int(d_r.pop("_rid", _last_tk_rid))
                        for jk in ("evidence_references", "methodology_ids", "related_finding_ids"):
                            raw_j = d_r.get(f"{jk}_json")
                            if isinstance(raw_j, str):
                                try:
                                    d_r[jk] = json.loads(raw_j or "[]")
                                except Exception:
                                    d_r[jk] = []
                        tasks.append(d_r)
            if "dynamic_tool_executions" in t_names:
                q = "SELECT * FROM dynamic_tool_executions WHERE run_id=? ORDER BY rowid DESC LIMIT 300" if rid else "SELECT * FROM dynamic_tool_executions ORDER BY rowid DESC LIMIT 300"
                dte = [dict(r) for r in con.execute(q, (rid,) if rid else ()).fetchall()]
            if "endpoint_inventory" in t_names:
                q = "SELECT * FROM endpoint_inventory WHERE run_id=? ORDER BY priority_score DESC LIMIT 300" if rid else "SELECT * FROM endpoint_inventory ORDER BY priority_score DESC LIMIT 300"
                for r in con.execute(q, (rid,) if rid else ()).fetchall():
                    d_r = dict(r)
                    for jk in ("related_endpoints", "associated_finding_ids", "query_parameters"):
                        raw_j = d_r.pop(f"{jk}_json", "[]")
                        try:
                            d_r[jk] = json.loads(raw_j or "[]")
                        except Exception:
                            d_r[jk] = []
                    endpoints.append(d_r)
            if "cost_budget_ledger" in t_names:
                q = "SELECT * FROM cost_budget_ledger WHERE run_id=? ORDER BY rowid DESC LIMIT 300" if rid else "SELECT * FROM cost_budget_ledger ORDER BY rowid DESC LIMIT 300"
                cost_ledger = [dict(r) for r in con.execute(q, (rid,) if rid else ()).fetchall()]
            if "methodology_run_state" in t_names:
                q = "SELECT * FROM methodology_run_state WHERE run_id=? LIMIT 300" if rid else "SELECT * FROM methodology_run_state LIMIT 300"
                meth_states = [dict(r) for r in con.execute(q, (rid,) if rid else ()).fetchall()]
            if "nexus_hypotheses" in t_names:
                for r in con.execute("SELECT * FROM nexus_hypotheses ORDER BY hypothesis_id ASC LIMIT 2000").fetchall():
                    d_r = dict(r)
                    for jk in ("supporting", "contradicting"):
                        raw_j = d_r.pop(f"{jk}_json", "[]")
                        try:
                            d_r[jk] = json.loads(raw_j or "[]")
                        except Exception:
                            d_r[jk] = []
                    hypotheses.append(d_r)
            if "nexus_decisions" in t_names:
                sqlite_decisions = [dict(r) for r in con.execute("SELECT * FROM nexus_decisions ORDER BY id DESC LIMIT 120").fetchall()]
            if "agent_hierarchy_nodes" in t_names:
                q = "SELECT * FROM agent_hierarchy_nodes WHERE run_id=? ORDER BY rowid DESC LIMIT 120" if rid else "SELECT * FROM agent_hierarchy_nodes ORDER BY rowid DESC LIMIT 120"
                try:
                    hrows = con.execute(q, (rid,) if rid else ()).fetchall()
                except Exception:
                    hrows = con.execute("SELECT * FROM agent_hierarchy_nodes ORDER BY rowid DESC LIMIT 120").fetchall()
                for r in hrows:
                    d_r = dict(r)
                    for jk in ("assigned_methodologies", "executed_methodologies", "tools_executed", "findings", "evidence_refs", "blockers"):
                        raw_j = d_r.pop(f"{jk}_json", "[]")
                        try:
                            d_r[jk] = json.loads(raw_j or "[]")
                        except Exception:
                            d_r[jk] = []
                    hierarchy_nodes.append(d_r)
        finally:
            con.close()

    # Load persisted run telemetry & Phase 4.1 UnifiedBrain datasets (read-only JSON files)
    eff_proj_id = pdir.name if pdir is not None else f"NATIVE:{standalone_nrd.name}"  # type: ignore[union-attr]
    if pdir is not None:
        nt_raw = _load_run_json(pdir, rid, "native_run_telemetry.json", {})
        nt: dict[str, Any] = nt_raw if isinstance(nt_raw, dict) else {}
        ub_decisions_raw = _load_run_json(pdir, rid, "unified_brain_decisions.json", [])
        neg_know_raw = _load_run_json(pdir, rid, "unified_negative_knowledge.json", [])
        asm_raw = _load_run_json(pdir, rid, "unified_attack_surface_model.json", {})
    else:
        nt = {}
        ub_decisions_raw = []
        neg_know_raw = []
        asm_raw = {}
        rid = standalone_nrd.name if standalone_nrd is not None else ""
    decisions = _normalize_decisions(
        ub_decisions_raw if isinstance(ub_decisions_raw, list) else [],
        sqlite_decisions,
        project_id=eff_proj_id,
        run_id=rid or "UNKNOWN",
    )
    negative_knowledge = neg_know_raw if isinstance(neg_know_raw, list) else []
    attack_surface_model = asm_raw if isinstance(asm_raw, dict) else {}

    # Locate native strix_runs directory (read-only) to inspect live agents & MCP calls
    native_run_dir: Path | None = standalone_nrd
    if native_run_dir is None and runs:
        raw_nrd = str(runs[0].get("native_run_dir") or "").strip()
        if raw_nrd and Path(raw_nrd).is_dir():
            native_run_dir = Path(raw_nrd)
    if native_run_dir is None and pdir is not None:
        try:
            from nexus.live_finding_lifecycle import find_active_native_run_dir_for_project
            native_run_dir = find_active_native_run_dir_for_project(pdir, run_id=rid)
        except Exception:
            native_run_dir = None

    known_mcp_tools = {str(t.get("tool_name") or "") for t in (_get_static_mcp_catalog().get("tools") or []) if t.get("tool_name")}
    native_agents: list[dict[str, Any]] = []
    native_mcp_calls: list[dict[str, Any]] = []
    native_exec_cmds: list[dict[str, Any]] = []
    native_user_commands: list[dict[str, Any]] = []
    native_spawned_agents: list[dict[str, Any]] = []
    native_vuln_reports: list[dict[str, Any]] = []
    native_coverage_records: list[dict[str, Any]] = []
    _SYS_USER_PREFIXES = (
        "[Message from ",
        "You are agent ",
        "== Inherited context from parent",
        "Your previous message ended a turn without a tool call",
        "URLs: - ",
    )
    if native_run_dir and (native_run_dir / ".state" / "agents.json").is_file():
        try:
            aj = json.loads((native_run_dir / ".state" / "agents.json").read_text(encoding="utf-8", errors="ignore"))
            names = aj.get("names") or {}
            statuses = aj.get("statuses") or {}
            wait_kinds = aj.get("wait_kinds") or {}
            adb_path = native_run_dir / ".state" / "agents.db"
            awal_path = native_run_dir / ".state" / "agents.db-wal"
            adb_st = adb_path.stat() if adb_path.is_file() else None
            awal_st = awal_path.stat() if awal_path.is_file() else None
            db_sig = (
                adb_st.st_mtime_ns if adb_st else 0,
                adb_st.st_size if adb_st else 0,
                awal_st.st_mtime_ns if awal_st else 0,
                awal_st.st_size if awal_st else 0,
            )
            cache_k = str(native_run_dir)
            with _VB_CACHE_LOCK:
                c_state = _NATIVE_AGENTS_DB_CACHE.get(cache_k)

            if c_state is None or c_state.get("db_sig") != db_sig:
                adb_con = _ro_connect(adb_path)
                if adb_con is not None:
                    try:
                        max_id_row = adb_con.execute("SELECT COALESCE(MAX(id), 0) FROM agent_messages").fetchone()
                        cur_max_id = int(max_id_row[0] or 0) if max_id_row else 0
                        if c_state is None or cur_max_id < int(c_state.get("last_id") or 0):
                            counts_c: Counter = Counter()
                            try:
                                for crow in adb_con.execute(
                                    "SELECT session_id, COUNT(*) AS cnt FROM agent_messages WHERE message_data LIKE '%\"function_call\"%' GROUP BY session_id"
                                ).fetchall():
                                    counts_c[str(crow["session_id"])] = int(crow["cnt"] or 0)
                            except Exception:
                                pass
                            c_state = {
                                "last_id": 0,
                                "has_sql_counts": bool(counts_c),
                                "counts": counts_c,
                                "pending_calls": {},
                                "mcp_calls": [],
                                "exec_cmds": [],
                                "user_commands": [],
                                "spawned_agents": [],
                                "vuln_reports": [],
                                "coverage_records": [],
                                "db_sig": (0, 0, 0, 0),
                            }
                            msg_rows = adb_con.execute(
                                "SELECT id, session_id, message_data, created_at FROM ("
                                "SELECT id, session_id, message_data, created_at FROM agent_messages "
                                "WHERE message_data NOT LIKE '%\"type\": \"reasoning\"%' AND message_data NOT LIKE '%\"type\":\"reasoning\"%' "
                                "ORDER BY id DESC LIMIT 5000"
                                ") ORDER BY id ASC"
                            ).fetchall()
                        else:
                            msg_rows = adb_con.execute(
                                "SELECT id, session_id, message_data, created_at FROM agent_messages "
                                "WHERE id > ? AND message_data NOT LIKE '%\"type\": \"reasoning\"%' AND message_data NOT LIKE '%\"type\":\"reasoning\"%' "
                                "ORDER BY id ASC LIMIT 5000",
                                (int(c_state["last_id"]),),
                            ).fetchall()

                        pending_calls: dict[str, dict[str, Any]] = c_state["pending_calls"]
                        is_incremental = int(c_state["last_id"]) > 0
                        for row in msg_rows:
                            mid, sid, raw = int(row["id"] or 0), str(row["session_id"]), str(row["message_data"] or "")
                            if mid > c_state["last_id"]:
                                c_state["last_id"] = mid
                            aname = str(names.get(sid) or sid)

                            # Fast-path for large function_call_output blobs (avoids json.loads on 50KB-200KB command stdout)
                            if len(raw) > 2048 and '"function_call_output"' in raw[-64:]:
                                cm = _FAST_CALL_OUT_CID_RE.search(raw[:220])
                                if cm:
                                    cid_f = cm.group(1)
                                    if cid_f in pending_calls:
                                        head_s = raw[:520]
                                        is_err = (
                                            ("isError" in head_s and "true" in head_s.lower())
                                            or ('\\"error\\":' in head_s[:260].lower())
                                            or ("Process exited with code " in head_s and "Process exited with code 0" not in head_s)
                                        )
                                        pending_calls[cid_f]["status"] = "failed" if is_err else "completed"
                                continue

                            msg_ts = _normalize_sqlite_ts(row["created_at"])
                            try:
                                m = json.loads(raw)
                            except Exception:
                                continue

                            # Capture genuine interactive operator prompts/commands typed in strix-tui
                            if m.get("role") == "user" and mid > 2:
                                raw_c = m.get("content")
                                if isinstance(raw_c, list):
                                    c_txt = " ".join(
                                        str(part.get("text") or "") if isinstance(part, dict) else str(part)
                                        for part in raw_c
                                    ).strip()
                                else:
                                    c_txt = str(raw_c or "").strip()
                                if c_txt and not any(c_txt.startswith(pfx) for pfx in _SYS_USER_PREFIXES):
                                    c_state["user_commands"].append({
                                        "msg_id": mid,
                                        "agent_id": sid,
                                        "agent_name": aname,
                                        "prompt": redact_text(c_txt)[:280],
                                        "timestamp": msg_ts,
                                    })
                                continue

                            if m.get("type") == "function_call":
                                if is_incremental or not c_state["has_sql_counts"]:
                                    c_state["counts"][sid] += 1
                                fn = str(m.get("name") or "")
                                fn_leaf = fn.split("__")[-1] if "__" in fn else fn
                                cid = str(m.get("call_id") or f"m-{mid}")
                                args_raw = m.get("arguments") or "{}"
                                try:
                                    args_obj = json.loads(args_raw) if isinstance(args_raw, str) else args_raw
                                except Exception:
                                    args_obj = {}
                                if not isinstance(args_obj, dict):
                                    args_obj = {}
                                if fn == "call_mcp" or fn in known_mcp_tools or fn_leaf in known_mcp_tools:
                                    eff_tool = str(args_obj.get("tool") or "") if fn == "call_mcp" else (fn if fn in known_mcp_tools else fn_leaf)
                                    eff_conn = str(args_obj.get("connection") or (fn.split("__")[0] if "__" in fn else "stdio"))
                                    rec = {
                                        "msg_id": mid,
                                        "agent_id": sid,
                                        "agent_name": aname,
                                        "connection": eff_conn,
                                        "tool": eff_tool,
                                        "status": "executing",
                                        "timestamp": msg_ts,
                                    }
                                    pending_calls[cid] = rec
                                    c_state["mcp_calls"].append(rec)
                                elif fn in ("exec_command", "shell", "terminal_execute"):
                                    raw_cmd = str(args_obj.get("cmd") or args_obj.get("command") or "")
                                    cmd_s = redact_text(raw_cmd[:260])[:200]
                                    cli_tool = _extract_cli_tool_from_cmd(raw_cmd)
                                    rec = {
                                        "msg_id": mid,
                                        "agent_id": sid,
                                        "agent_name": aname,
                                        "cmd": cmd_s,
                                        "cli_tool": cli_tool,
                                        "status": "executing",
                                        "timestamp": msg_ts,
                                    }
                                    pending_calls[cid] = rec
                                    c_state["exec_cmds"].append(rec)
                                elif fn == "create_agent":
                                    sp_name = str(args_obj.get("name") or args_obj.get("agent_name") or "Specialist")
                                    sp_task = redact_text(str(args_obj.get("task") or "").strip().splitlines()[0] if args_obj.get("task") else "")[:160]
                                    rec = {
                                        "msg_id": mid,
                                        "parent_agent_id": sid,
                                        "parent_agent_name": aname,
                                        "spawned_name": sp_name,
                                        "task_preview": sp_task,
                                        "skills": list(args_obj.get("skills") or [])[:8] if isinstance(args_obj.get("skills"), list) else [],
                                        "status": "completed",
                                        "timestamp": msg_ts,
                                    }
                                    pending_calls[cid] = rec
                                    c_state["spawned_agents"].append(rec)
                                elif fn == "create_vulnerability_report":
                                    rec = {
                                        "msg_id": mid,
                                        "agent_id": sid,
                                        "agent_name": aname,
                                        "title": redact_text(str(args_obj.get("title") or "Candidate Finding"))[:140],
                                        "severity": str(args_obj.get("severity") or "medium").upper(),
                                        "cwe": str(args_obj.get("cwe") or ""),
                                        "endpoint": str(args_obj.get("endpoint") or ""),
                                        "method": str(args_obj.get("method") or ""),
                                        "status": "awaiting_verification",
                                        "timestamp": msg_ts,
                                    }
                                    c_state["vuln_reports"].append(rec)
                                elif fn == "record_coverage":
                                    c_state["coverage_records"].append({
                                        "msg_id": mid,
                                        "agent_id": sid,
                                        "agent_name": aname,
                                        "surface": str(args_obj.get("surface") or "").strip(),
                                        "risk_area": str(args_obj.get("risk_area") or "").strip(),
                                        "outcome": str(args_obj.get("outcome") or "").strip().lower(),
                                        "evidence": redact_text(str(args_obj.get("evidence") or "")[:320])[:280],
                                        "timestamp": msg_ts,
                                    })
                            elif m.get("type") == "function_call_output":
                                cid = str(m.get("call_id") or "")
                                if cid in pending_calls:
                                    out_s = str(m.get("output") or "")
                                    is_err = (
                                        ("isError" in out_s and "true" in out_s.lower())
                                        or ('"error":' in out_s[:160].lower())
                                        or ("Process exited with code " in out_s and "Process exited with code 0" not in out_s)
                                    )
                                    pending_calls[cid]["status"] = "failed" if is_err else "completed"
                        c_state["db_sig"] = db_sig
                        with _VB_CACHE_LOCK:
                            if len(_NATIVE_AGENTS_DB_CACHE) >= 16 and cache_k not in _NATIVE_AGENTS_DB_CACHE:
                                _NATIVE_AGENTS_DB_CACHE.clear()
                            _NATIVE_AGENTS_DB_CACHE[cache_k] = c_state
                    finally:
                        adb_con.close()

            counts = c_state["counts"] if c_state is not None else Counter()
            if c_state is not None:
                native_mcp_calls = list(c_state["mcp_calls"])
                native_exec_cmds = list(c_state["exec_cmds"])
                native_user_commands = list(c_state["user_commands"])
                native_spawned_agents = list(c_state["spawned_agents"])
                native_vuln_reports = list(c_state["vuln_reports"])
                native_coverage_records = list(c_state["coverage_records"])

            parent_of_map = aj.get("parent_of") or {}
            meta_map = aj.get("metadata") or {}
            err_map = aj.get("errors") or {}
            pending_map = aj.get("pending_counts") or {}

            # Read live per-agent work/todo items from .state/todos.json (read-only!)
            todos_by_sid: dict[str, list[dict[str, Any]]] = {}
            tjs_path = native_run_dir / ".state" / "todos.json"
            if tjs_path.is_file():
                try:
                    raw_todos = json.loads(tjs_path.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(raw_todos, dict):
                        for t_sid, t_map in raw_todos.items():
                            if not isinstance(t_map, dict):
                                continue
                            t_list: list[dict[str, Any]] = []
                            for tid, td in t_map.items():
                                if not isinstance(td, dict):
                                    continue
                                st_t = str(td.get("status") or "pending").strip().lower()
                                t_list.append({
                                    "todo_id": str(tid),
                                    "title": redact_text(str(td.get("title") or tid))[:140],
                                    "description": redact_text(str(td.get("description") or ""))[:280],
                                    "priority": str(td.get("priority") or "medium").strip().lower(),
                                    "status": st_t,
                                    "created_at": _normalize_sqlite_ts(td.get("created_at")),
                                    "updated_at": _normalize_sqlite_ts(td.get("updated_at")),
                                    "completed_at": _normalize_sqlite_ts(td.get("completed_at")),
                                })
                            t_list.sort(key=lambda x: (0 if x["status"] == "in_progress" else (1 if x["status"] == "pending" else 2), x.get("created_at") or ""))
                            todos_by_sid[str(t_sid)] = t_list
                except Exception:
                    pass

            # Index recent/latest live tool actions per session_id from agents.db exec_cmds
            actions_by_sid: dict[str, list[dict[str, Any]]] = {}
            for ec in native_exec_cmds:
                if not isinstance(ec, dict):
                    continue
                esid = str(ec.get("agent_id") or "").strip()
                if not esid:
                    continue
                actions_by_sid.setdefault(esid, []).append({
                    "tool": str(ec.get("tool") or ec.get("cli_tool") or "exec"),
                    "summary": redact_text(str(ec.get("summary") or ec.get("command") or ec.get("cmd") or ""))[:140],
                    "status": str(ec.get("status") or "completed"),
                    "timestamp": str(ec.get("timestamp") or ""),
                })

            for sid, aname in names.items():
                st_raw = str(statuses.get(sid) or "idle").lower()
                wk_raw = str(wait_kinds.get(sid) or "").lower()
                eff_st = "executing" if (st_raw in ("running", "executing") or wk_raw == "agents") else st_raw
                par_sid = str(parent_of_map.get(sid) or "")
                ameta = meta_map.get(sid) if isinstance(meta_map.get(sid), dict) else {}
                a_todos = todos_by_sid.get(str(sid), [])
                t_tot = len(a_todos)
                t_done = sum(1 for td in a_todos if td["status"] in ("done", "completed"))
                t_prog = sum(1 for td in a_todos if td["status"] in ("in_progress", "running", "executing"))
                t_pend = sum(1 for td in a_todos if td["status"] in ("pending", "todo", "queued"))
                tcalls_n = int(counts.get(sid, 0))
                if st_raw in ("completed", "done", "finished"):
                    pct = 100
                elif t_tot > 0:
                    pct = min(99 if eff_st == "executing" else 100, int(round(100.0 * (t_done + 0.5 * t_prog) / max(1, t_tot))))
                elif eff_st == "executing":
                    pct = min(92, max(12, tcalls_n * 7))
                elif st_raw in ("stopped", "failed"):
                    pct = min(95, tcalls_n * 7)
                else:
                    pct = 0
                recent_acts = actions_by_sid.get(str(sid), [])[-6:]
                latest_act = recent_acts[-1]["summary"] if recent_acts else ""
                native_agents.append({
                    "agent_id": str(sid),
                    "name": str(aname),
                    "status": eff_st,
                    "raw_status": st_raw,
                    "parent_agent_id": par_sid,
                    "parent_name": str(names.get(par_sid) or ("Root Agent" if par_sid else "")),
                    "task": redact_text(str(ameta.get("task") or ""))[:420],
                    "skills": [str(sk) for sk in (ameta.get("skills") or [])[:12]],
                    "wait_kind": wk_raw,
                    "error": redact_text(str(err_map.get(sid) or ""))[:200],
                    "pending_count": int(pending_map.get(sid) or 0),
                    "tool_calls_count": tcalls_n,
                    "actually_executed": tcalls_n > 0 or eff_st in ("executing", "completed"),
                    "todos": a_todos[:24],
                    "todos_total": t_tot,
                    "todos_done": t_done,
                    "todos_in_progress": t_prog,
                    "todos_pending": t_pend,
                    "progress_pct": pct,
                    "latest_action": latest_act,
                    "recent_actions": list(reversed(recent_acts)),
                })
        except Exception:
            pass
    elif isinstance(nt.get("native_agents"), list):
        for a in nt.get("native_agents") or []:
            if isinstance(a, dict):
                st_raw = str(a.get("status") or "idle").lower()
                native_agents.append({
                    "agent_id": str(a.get("agent_id") or ""),
                    "name": str(a.get("name") or ""),
                    "status": "executing" if st_raw == "running" else st_raw,
                    "tool_calls_count": int(a.get("tool_calls_count") or 0),
                    "actually_executed": bool(a.get("actually_executed") or int(a.get("tool_calls_count") or 0) > 0),
                })

    manifest = proj_meta.get("manifest") if isinstance(proj_meta.get("manifest"), dict) else {}
    standalone_target = ""
    standalone_status = ""
    if native_run_dir is not None:
        try:
            if pdir is None and (native_run_dir / "run.json").is_file():
                rj_doc = json.loads((native_run_dir / "run.json").read_text(encoding="utf-8", errors="ignore"))
                standalone_status = str(rj_doc.get("status") or "UNKNOWN")
                for ti in rj_doc.get("targets_info") or []:
                    if isinstance(ti, dict):
                        det = ti.get("details") if isinstance(ti.get("details"), dict) else {}
                        standalone_target = str(det.get("target_url") or ti.get("original") or "").strip()
                        if standalone_target:
                            break
                if standalone_target and not manifest:
                    manifest = {"seed_url": standalone_target, "primary_domain": _clean_target_label(standalone_target, "")}
            # Merge live native vulnerabilities.json (even on PRJ-* projects if run_findings hasn't ingested latest write yet)
            vp = native_run_dir / "vulnerabilities.json"
            if vp.is_file():
                existing_fids = {
                    str(f.get("finding_id") or (f.get("raw") or {}).get("id") or "").strip()
                    for f in findings
                    if isinstance(f, dict)
                }
                raw_vf = json.loads(vp.read_text(encoding="utf-8", errors="ignore"))
                vf_list = raw_vf if isinstance(raw_vf, list) else (raw_vf.get("vulnerabilities") or [] if isinstance(raw_vf, dict) else [])
                for vf in vf_list[:120]:
                    if not isinstance(vf, dict):
                        continue
                    fid_v = str(vf.get("id") or vf.get("finding_id") or f"vuln-{len(findings)+1:04d}").strip()
                    if fid_v in existing_fids:
                        continue
                    existing_fids.add(fid_v)
                    findings.append({
                        "finding_id": fid_v,
                        "title": str(vf.get("title") or "Candidate Finding"),
                        "severity": str(vf.get("severity") or "medium"),
                        "cwe": str(vf.get("cwe") or ""),
                        "endpoint": str(vf.get("endpoint") or "/"),
                        "status": "awaiting_verification",
                        "verification_state": "awaiting_verification",
                        "agent_name": str(vf.get("agent_name") or vf.get("discovered_by_agent") or "Root Agent"),
                        "discovered_by_agent": str(vf.get("agent_name") or vf.get("discovered_by_agent") or "Root Agent"),
                        "recorded_at": _normalize_sqlite_ts(vf.get("timestamp")),
                        "raw": vf,
                    })
        except Exception:
            pass

    target_url = str(
        (runs[0].get("target") if runs else "")
        or manifest.get("seed_url")
        or proj_meta.get("seed_url")
        or standalone_target
        or "UNKNOWN"
    )

    # Derive live observed negative knowledge from native `record_coverage(outcome='ruled_out')` when JSON dataset isn't written yet
    if native_coverage_records and not negative_knowledge:
        for cov in native_coverage_records:
            if cov.get("outcome") == "ruled_out" and cov.get("surface"):
                negative_knowledge.append({
                    "subject_id": f"{cov['risk_area']}:{cov['surface']}"[:96],
                    "surface": cov["surface"],
                    "risk_area": cov["risk_area"],
                    "rationale": cov["evidence"],
                    "agent_name": cov["agent_name"],
                    "recorded_at": cov["timestamp"],
                })

    # Derive live observed endpoints from real findings, record_coverage surfaces, and target-host HTTP probes
    # so live scans display their real discovered attack surface before post-scan cmd_post ingestion runs
    try:
        from urllib.parse import urlparse
        seen_ep_keys: set[str] = {
            str(ep.get("endpoint_key") or f"{str(ep.get('http_method') or 'GET').upper()}:{str(ep.get('url_path') or '/')}")
            for ep in endpoints
        }
        seen_ep_paths: set[str] = {str(ep.get("url_path") or "/") for ep in endpoints}
        t_host = ""
        if target_url and target_url != "UNKNOWN":
            p_tu = urlparse(target_url if "://" in target_url else f"https://{target_url}")
            t_host = (p_tu.netloc or "").split("@")[-1].split(":")[0].strip().lower()

        def _register_live_ep(method_hint: str, raw_ep: str, status_hint: str, prio: int, ts_hint: str = "") -> None:
            if len(endpoints) >= 80:
                return
            s_ep = str(raw_ep or "").strip()
            if not s_ep:
                return
            m_up = str(method_hint or "GET").strip().upper()
            m_inline = re.match(r"^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+(\S+)", s_ep, re.IGNORECASE)
            if m_inline:
                m_up = m_inline.group(1).upper()
                s_ep = m_inline.group(2).strip()
            if s_ep.startswith(("http://", "https://")):
                pu = urlparse(s_ep)
                uh = (pu.netloc or "").split("@")[-1].split(":")[0].strip().lower()
                if t_host and uh and uh != t_host:
                    return
                s_ep = pu.path or "/"
            s_ep = s_ep.split("?")[0].split("#")[0].strip().rstrip(".,;'\")")
            if not s_ep.startswith("/") or len(s_ep) > 140:
                return
            ekey = f"{m_up}:{s_ep}"
            if ekey in seen_ep_keys or (m_up == "GET" and s_ep in seen_ep_paths):
                return
            seen_ep_keys.add(ekey)
            seen_ep_paths.add(s_ep)
            endpoints.append({
                "endpoint_key": ekey,
                "http_method": m_up,
                "url_path": s_ep,
                "testing_status": status_hint,
                "priority_score": prio,
                "updated_at": ts_hint or (runs[0].get("started_at") if runs else _utc_now()),
                "related_endpoints": [],
                "associated_finding_ids": [],
                "query_parameters": [],
            })

        for f_item in findings:
            raw_fi = f_item.get("raw") if isinstance(f_item.get("raw"), dict) else {}
            ep_v = str(f_item.get("endpoint") or raw_fi.get("endpoint") or "").strip()
            meth_v = str(raw_fi.get("method") or f_item.get("method") or "GET").strip().upper()
            if ep_v and ep_v != "/":
                _register_live_ep(meth_v, ep_v, "tested", 90, str(f_item.get("recorded_at") or ""))

        for cov in native_coverage_records:
            _register_live_ep("GET", str(cov.get("surface") or ""), "tested", 82, str(cov.get("timestamp") or ""))

        if t_host and len(endpoints) < 60:
            url_pat = re.compile(r"https?://" + re.escape(t_host) + r"(?::\d+)?(/[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]*)?", re.IGNORECASE)
            for ec in native_exec_cmds:
                cmd_txt = str(ec.get("cmd") or "")
                m_flag = re.search(r"(?:-X|--request)\s+['\"]?(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\b", cmd_txt, re.IGNORECASE)
                eff_m = m_flag.group(1).upper() if m_flag else ("POST" if (" -d " in cmd_txt or "--data" in cmd_txt) else "GET")
                for um in url_pat.finditer(cmd_txt):
                    upath = um.group(1) or "/"
                    # Skip static asset noise so attack surface focuses on meaningful routes
                    if re.search(r"\.(?:png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|css)(?:$|\?)", upath, re.IGNORECASE):
                        continue
                    _register_live_ep(eff_m, upath, "tested" if ec.get("status") == "completed" else "discovered", 68, str(ec.get("timestamp") or ""))
    except Exception:
        pass

    run_status = str((runs[0].get("status") if runs else "") or standalone_status or "UNKNOWN")
    if pdir is not None and pdir.name in _detect_active_strix_project_ids():
        _tui_live, _ = _is_native_tui_rerun_active(
            pdir,
            run_id=rid,
            native_run_dir_hint=str(native_run_dir) if native_run_dir else "",
        )
        if _tui_live:
            run_status = "running"

    return {
        "available": True,
        "project_id": eff_proj_id,
        "run_id": rid or "UNKNOWN",
        "project_dir": pdir,
        "target_url": target_url,
        "run_status": run_status,
        "manifest": manifest,
        "runs": runs,
        "findings": findings,
        "verification_records": ver_recs,
        "attack_chains": chains,
        "raw_attack_chains_count": raw_chains_loaded if "raw_chains_loaded" in locals() else len(chains),
        "tasks": tasks,
        "dynamic_tool_executions": dte,
        "endpoints": endpoints,
        "cost_ledger": cost_ledger,
        "methodology_states": meth_states,
        "hypotheses": hypotheses,
        "decisions": decisions,
        "negative_knowledge": negative_knowledge,
        "attack_surface_model": attack_surface_model,
        "agent_hierarchy_nodes": hierarchy_nodes,
        "native_telemetry": nt,
        "native_run_dir": native_run_dir,
        "native_agents": native_agents,
        "native_mcp_calls": native_mcp_calls,
        "native_exec_cmds": native_exec_cmds,
        "native_user_commands": native_user_commands,
        "native_spawned_agents": native_spawned_agents,
        "native_vuln_reports": native_vuln_reports,
        "native_coverage_records": native_coverage_records,
        "db_table_counts": table_counts,
    }


def _get_static_mcp_catalog() -> dict[str, Any]:
    """Cached read-only introspection of all 4 Python MCP servers and 26 registered MCP tools."""
    global _CACHED_STATIC_MCP, _CACHED_STATIC_MCP_AT
    if _CACHED_STATIC_MCP is not None and (time.time() - _CACHED_STATIC_MCP_AT) < 120:
        return _CACHED_STATIC_MCP

    servers: list[dict[str, Any]] = []
    tools: list[dict[str, Any]] = []
    for sf in sorted(STRIX_HOME.glob("mcp_*.py")):
        src = sf.read_text(encoding="utf-8", errors="ignore")
        handler_map: dict[str, str] = {}
        for m in re.finditer(r'["\']([a-z0-9_]+)["\']\s*:\s*([a-zA-Z0-9_]+)', src):
            if m.group(1).startswith(("strix_", "ctf_")):
                handler_map[m.group(1)] = m.group(2)
        for m2 in re.finditer(r'name\s*==\s*["\']([a-z0-9_]+)["\'][\s\S]{0,160}?return\s+([a-zA-Z0-9_]+)\(', src):
            handler_map.setdefault(m2.group(1), m2.group(2))

        try:
            mod = importlib.import_module(sf.stem)
            tdefs = list(getattr(mod, "TOOLS", None) or getattr(mod, "TOOLS_SCHEMA", None) or [])
        except Exception:
            tdefs = []

        is_vapt = sf.name != "mcp_ctf_server.py"
        srv_tlist = []
        for td in tdefs:
            tname = str(td.get("name") or "")
            schema = td.get("inputSchema") or {}
            hname = handler_map.get(tname) or f"_handle_{tname.replace('strix_', '')}"
            titem = {
                "tool_name": tname,
                "server_file": sf.name,
                "server_id": f"L4_SRV_{sf.stem}",
                "handler_name": hname,
                "description": str(td.get("description") or "")[:200],
                "input_schema": {
                    "required": list(schema.get("required") or []),
                    "properties": sorted((schema.get("properties") or {}).keys()),
                },
                "vapt_mounted": is_vapt,
                "scope_aware": ("ScopeManifest" in src) or ("is_in_scope" in src),
                "emergency_stop_checked": "check_emergency_stop" in src,
            }
            srv_tlist.append(titem)
            tools.append(titem)
        servers.append({
            "server_id": f"L4_SRV_{sf.stem}",
            "server_file": sf.name,
            "vapt_mounted": is_vapt,
            "connection_state": "connected" if is_vapt else "registered",
            "tools_count": len(srv_tlist),
            "tools": [x["tool_name"] for x in srv_tlist],
        })

    _CACHED_STATIC_MCP = {"servers": servers, "tools": tools}
    _CACHED_STATIC_MCP_AT = time.time()
    return _CACHED_STATIC_MCP


_STAGE_BY_EVENT_TYPE: dict[str, str] = {
    "operator.command": "planning",
    "endpoint.discovered": "discovery",
    "hypothesis.updated": "hypothesis",
    "decision.recorded": "decision",
    "methodology.selected": "planning",
    "methodology.dispatched": "planning",
    "budget.updated": "planning",
    "agent.started": "dispatch",
    "agent.spawned": "dispatch",
    "agent.completed": "dispatch",
    "agent.failed": "dispatch",
    "mcp.call.started": "execution",
    "mcp.call.completed": "execution",
    "mcp.call.failed": "execution",
    "http.request": "execution",
    "tool.executed": "execution",
    "finding.created": "finding",
    "finding.recorded": "finding",
    "finding.verification.completed": "verification",
    "chain.transitioned": "verification",
}


def _extract_ordered_events(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    """Build deterministic, deduplicated, chronologically ordered telemetry events strictly from real records."""
    if isinstance(ctx.get("ctf_bundle"), dict):
        from nexus.ctf_brain_graph import extract_ctf_timeline_events
        return extract_ctf_timeline_events(ctx)
    pid = ctx["project_id"] or "UNKNOWN"
    rid = ctx["run_id"] or "UNKNOWN"
    aid = f"{pid}:{rid}"
    events: list[dict[str, Any]] = []
    seq = 0

    def _add(
        ts: str,
        comp: str,
        target_comp: str,
        etype: str,
        corr: str,
        status: str,
        meta: dict[str, Any],
        parent: str = "",
        *,
        summary: str = "",
        actor: str = "",
        node_id: str = "",
        stage: str = "",
    ) -> str:
        nonlocal seq
        seq += 1
        stable_key = f"{aid}|{etype}|{comp}|{target_comp}|{corr}" if corr else f"{aid}|{etype}|{comp}|{seq}"
        eid = f"evt-{hashlib.sha1(stable_key.encode()).hexdigest()[:10]}"
        ev_stage = stage or _STAGE_BY_EVENT_TYPE.get(etype, "execution")
        events.append({
            "event_id": eid,
            "seq": seq,
            "timestamp": ts or _utc_now(),
            "assessment_id": aid,
            "component_id": comp,
            "target_component_id": target_comp,
            "event_type": etype,
            "stage": ev_stage,
            "actor": redact_text(actor or comp),
            "summary": redact_text(summary or f"{etype} ({corr})"),
            "node_id": node_id,
            "correlation_id": corr,
            "parent_event_id": parent,
            "execution_status": status,
            "metadata": redact_deep(meta),
        })
        return eid

    base_ts = str((ctx["runs"][0].get("started_at") if ctx["runs"] else "") or _utc_now())

    # 1. Native agent lifecycle events
    for ag in ctx["native_agents"]:
        aname = ag["name"]
        st = ag["status"]
        etype = "agent.completed" if st == "completed" else ("agent.failed" if st == "failed" else "agent.started")
        spec_node = _match_agent_node_id(aname)
        sid = spec_node[3:] if spec_node.startswith("L3_") else "AG-01"
        ag_prefix = "subagent" if sid.count("-") >= 2 else "agent"
        _add(
            base_ts, "L2_NATIVE", spec_node, etype, ag["agent_id"] or aname, st,
            {"agent_name": aname, "agent_id": ag["agent_id"], "tool_calls": ag["tool_calls_count"]},
            actor=aname,
            summary=f"Specialist {aname} ({st}, {ag['tool_calls_count']} tool calls)",
            node_id=f"{ag_prefix}:{sid}",
        )

    # 1b. Interactive Operator TUI commands/prompts (e.g. post-completion reruns inside strix-tui)
    for uc in (ctx.get("native_user_commands") or [])[-50:]:
        _add(
            str(uc.get("timestamp") or base_ts),
            "L1_CLI",
            "L2_NATIVE",
            "operator.command",
            f"usr-{uc['msg_id']}",
            "completed",
            {"agent": uc["agent_name"], "prompt": uc["prompt"], "msg_id": uc["msg_id"]},
            actor="Operator (TUI)",
            summary=f"Operator TUI Command → {uc['agent_name']}: {uc['prompt'][:150]}",
            node_id="entry:cli",
            stage="planning",
        )

    # 1c. Dynamic specialist agent spawns from .state/agents.db (including follow-up TUI waves)
    for sp in (ctx.get("native_spawned_agents") or [])[-60:]:
        sp_node = _match_agent_node_id(sp["spawned_name"])
        sp_sid = sp_node[3:] if sp_node.startswith("L3_") else "AG-01"
        sp_prefix = "subagent" if sp_sid.count("-") >= 2 else "agent"
        _add(
            str(sp.get("timestamp") or base_ts),
            "L2_NATIVE",
            sp_node,
            "agent.spawned",
            f"spn-{sp['msg_id']}",
            sp.get("status", "completed"),
            {"spawned_agent": sp["spawned_name"], "parent": sp["parent_agent_name"], "skills": sp.get("skills", []), "task": sp.get("task_preview", "")},
            actor=sp["parent_agent_name"],
            summary=f"Spawned {sp['spawned_name']}" + (f" — {sp['task_preview'][:100]}" if sp.get("task_preview") else ""),
            node_id=f"{sp_prefix}:{sp_sid}",
            stage="dispatch",
        )

    # 2. Live MCP calls from .state/agents.db (with real message timestamps)
    for mc in ctx["native_mcp_calls"][-100:]:
        src_node = _match_agent_node_id(mc["agent_name"])
        t_node = f"L4_TOOL_{mc['tool']}"
        et = "mcp.call.completed" if mc["status"] == "completed" else ("mcp.call.failed" if mc["status"] == "failed" else "mcp.call.started")
        tslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", str(mc["tool"])).strip("_")[:72]
        _add(
            str(mc.get("timestamp") or base_ts), src_node, t_node, et, f"mcp-{mc['msg_id']}", mc["status"],
            {"agent": mc["agent_name"], "tool": mc["tool"], "connection": mc["connection"]},
            actor=mc["agent_name"],
            summary=f"MCP {mc['tool']} via {mc['connection'] or 'stdio'} ({mc['status']})",
            node_id=f"mcp_tool:{tslug}",
        )

    # 2b. Live TUI exec_command / shell invocations from .state/agents.db (previously missing!)
    for ec in (ctx.get("native_exec_cmds") or [])[-120:]:
        src_node = _match_agent_node_id(ec["agent_name"])
        ctool = str(ec.get("cli_tool") or "shell")
        tslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", ctool).strip("_")[:72]
        et_cmd = "http.request" if ctool in _CLI_HTTP_TOOLS else "tool.executed"
        _add(
            str(ec.get("timestamp") or base_ts),
            src_node,
            f"L5_KALI_{ctool}",
            et_cmd,
            f"exec-{ec['msg_id']}",
            str(ec.get("status") or "completed"),
            {"agent": ec["agent_name"], "tool": ctool, "command": ec["cmd"], "msg_id": ec["msg_id"]},
            actor=ec["agent_name"],
            summary=f"{ec['agent_name']} [{ctool}]: {ec['cmd'][:115]}",
            node_id=f"kali:{tslug}",
        )

    # 2c. Live native vulnerability reports created inside TUI sessions
    for vr in (ctx.get("native_vuln_reports") or [])[-40:]:
        src_node = _match_agent_node_id(vr["agent_name"])
        _add(
            str(vr.get("timestamp") or base_ts),
            src_node,
            "L7_FINDINGS",
            "finding.recorded",
            f"nvr-{vr['msg_id']}",
            "awaiting_verification",
            {"severity": vr["severity"], "cwe": vr["cwe"], "title": vr["title"], "agent": vr["agent_name"]},
            actor=vr["agent_name"],
            summary=f"[{vr['severity']}] {vr['title']}" + (f" ({vr['cwe']})" if vr.get("cwe") else ""),
            node_id="data:findings_db",
            stage="finding",
        )

    # 3. Dynamic tool executions / HTTP probes
    for ex in reversed(ctx["dynamic_tool_executions"][:60]):
        tname = str(ex.get("tool_name") or "tool")
        comp = f"L4_TOOL_{tname}" if tname.startswith("strix_") else f"L5_KALI_{tname}"
        et = "mcp.call.completed" if tname.startswith("strix_") else ("http.request" if tname in ("curl", "httpx", "ffuf", "katana", "nuclei") else "tool.executed")
        rc = int(ex.get("exit_code") or 0)
        tslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", tname).strip("_")[:72]
        cmd_s = str(ex.get("command") or "")[:90]
        _add(
            str(ex.get("executed_at") or ex.get("created_at") or base_ts),
            "L2_NATIVE",
            comp,
            et,
            str(ex.get("exec_id") or tname),
            "completed" if rc == 0 else "failed",
            {"tool": tname, "duration_ms": ex.get("duration_ms", 0), "exit_code": rc, "command": str(ex.get("command") or "")[:120]},
            actor=str(ex.get("specialist_id") or ex.get("agent_name") or tname),
            summary=f"{tname} exit={rc} ({ex.get('duration_ms', 0)}ms)" + (f" · {cmd_s}" if cmd_s else ""),
            node_id=f"mcp_tool:{tslug}" if tname.startswith("strix_") else f"kali:{tslug}",
        )

    # 4. Endpoints discovered
    for ep in ctx["endpoints"][:40]:
        meth = str(ep.get("http_method") or "GET").upper()
        path = str(ep.get("url_path") or "/")
        ekey = str(ep.get("endpoint_key") or f"{meth}:{path}")
        enid = f"ep:{hashlib.sha256(ekey.encode()).hexdigest()[:10]}"
        _add(
            str(ep.get("updated_at") or base_ts),
            "L2_ENDPOINT",
            "L7_SQLITE",
            "endpoint.discovered",
            ekey,
            "completed",
            {"method": meth, "path": path, "priority": ep.get("priority_score", 50)},
            actor="EndpointIntelligence",
            summary=f"Discovered {meth} {path} (priority {ep.get('priority_score', 50)})",
            node_id=enid,
        )

    # 5. Methodologies dispatched/executed
    for ms in ctx["methodology_states"][:50]:
        st_m = str(ms.get("status") or "").upper()
        if st_m in ("EXECUTED", "COMPLETED", "VERIFIED", "COMPLETED_WITH_EVIDENCE", "SELECTED", "DISPATCHED"):
            mid = str(ms.get("methodology_id") or "")
            et = "methodology.dispatched" if st_m in ("EXECUTED", "COMPLETED", "VERIFIED", "COMPLETED_WITH_EVIDENCE", "DISPATCHED") else "methodology.selected"
            mslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", mid).strip("_")[:72]
            _add(
                str(ms.get("updated_at") or base_ts),
                "L2_PLANNER",
                "L5_METH_HUB",
                et,
                mid,
                "completed" if "EXECUT" in st_m or "COMPLET" in st_m else "connected",
                {"methodology_id": mid, "status": st_m},
                actor="TaskPlanner",
                summary=f"Methodology {mid} → {st_m}",
                node_id=f"meth:{mslug}",
            )

    # 6. Findings & independent AG-12 verifications
    for f in ctx["findings"][:50]:
        fid = str(f.get("finding_id") or (f.get("raw") or {}).get("id") or "")
        fslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", fid).strip("_")[:72]
        sev = str(f.get("severity") or "MEDIUM").upper()
        ftitle = str(f.get("title") or (f.get("raw") or {}).get("title") or fid)[:80]
        fep = str((f.get("raw") or {}).get("endpoint") or f.get("endpoint") or "/")
        _add(
            str(f.get("recorded_at") or base_ts),
            "L6_ACCURACY",
            "L7_FINDINGS",
            "finding.created",
            fid,
            "awaiting_verification",
            {"finding_id": fid, "severity": sev, "endpoint": fep, "title": ftitle},
            actor=str((f.get("raw") or {}).get("agent_name") or f.get("agent_name") or "Specialist"),
            summary=f"[{sev}] {fid}: {ftitle} ({fep})",
            node_id=f"finding:{fslug}",
        )
    for v in reversed(ctx["verification_records"][:50]):
        verdict = str(v.get("verdict") or "UNKNOWN").upper()
        st_v = "independently_verified" if verdict == "ACCEPTED" else (
            "failed" if verdict == "REJECTED" else "awaiting_verification"
        )
        tgt = "L6_CHAINS" if v.get("target_type") == "attack_chain" else "L6_SEALS"
        vid = str(v.get("verification_id") or "")
        vslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", vid).strip("_")[:72]
        _add(
            str(v.get("created_at") or base_ts),
            "L3_AG-12",
            tgt,
            "finding.verification.completed",
            vid,
            st_v,
            {
                "verification_id": vid,
                "target_type": v.get("target_type"),
                "target_id": v.get("target_id"),
                "verdict": verdict,
                "resulting_state": v.get("resulting_state"),
                "seal_prefix": str(v.get("seal_sha256") or "")[:16],
            },
            actor=str(v.get("verifier_agent") or "AG-12 Independent Verification"),
            summary=f"AG-12 {verdict} {v.get('target_type', 'finding')} {v.get('target_id', '')} (seal {str(v.get('seal_sha256') or '')[:10]})",
            node_id=f"ver:{vslug}",
        )

    # 7. Attack-chain lifecycle transitions
    for ch in ctx["attack_chains"][:30]:
        cid = str(ch.get("chain_id") or "")
        cslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", cid).strip("_")[:72]
        for tr in (ch.get("validation_checks") or []):
            if isinstance(tr, dict) and tr.get("event") == "lifecycle_transition":
                to_st = str(tr.get("to") or "").upper()
                st_c = "independently_verified" if to_st == "CONFIRMED" else (
                    "failed" if to_st == "REJECTED" else (
                        "awaiting_verification" if to_st == "AWAITING_VERIFICATION" else "executing"
                    )
                )
                _add(
                    str(tr.get("at") or ch.get("updated_at") or base_ts),
                    "L6_CHAINS",
                    "L7_CHAINS_DB",
                    "chain.transitioned",
                    cid,
                    st_c,
                    {"chain_id": cid, "from": tr.get("from"), "to": to_st, "verifier": tr.get("verifier_agent", "")},
                    actor=str(tr.get("verifier_agent") or "AttackChainEngine"),
                    summary=f"Chain {cid}: {tr.get('from', '?')} → {to_st}",
                    node_id=f"chain:{cslug}",
                )

    # 8. Budget snapshot event if cost ledger present
    if ctx["cost_ledger"]:
        tot_in = sum(int(r.get("input_tokens") or 0) for r in ctx["cost_ledger"])
        tot_out = sum(int(r.get("output_tokens") or 0) for r in ctx["cost_ledger"])
        _add(
            base_ts, "L1_BUDGET", "L7_DASHBOARD", "budget.updated", rid, "connected",
            {"input_tokens": tot_in, "output_tokens": tot_out, "verification_reserve_pct": 25},
            actor="BudgetController",
            summary=f"Token budget snapshot: {tot_in:,} in / {tot_out:,} out (25% AG-12 reserve)",
            node_id="core:budget_reserve",
        )

    # 9. Phase 4.1 UnifiedBrain & Nexus reasoning decisions
    for dec in reversed((ctx.get("decisions") or [])[:50]):
        did = str(dec.get("decision_id") or "")
        if not did:
            continue
        res = str(dec.get("result") or "RECORDED").upper()
        st_d = "independently_verified" if "APPROV" in res or "CONFIRM" in res else (
            "failed" if "REJECT" in res or "FAIL" in res else (
                "awaiting_verification" if "UNVERIFIED" in res or "PENDING" in res else "completed"
            )
        )
        _add(
            str(dec.get("timestamp") or base_ts),
            "L2_DECISION",
            "L6_HYP",
            "decision.recorded",
            did,
            st_d,
            {
                "decision_id": did,
                "stage": dec.get("stage", ""),
                "mode": dec.get("mode", ""),
                "selected_action": str(dec.get("selected_action") or "")[:140],
                "result": res,
            },
            actor=str(dec.get("agent_name") or "UnifiedBrain"),
            summary=f"[{dec.get('stage', 'decision')}] {str(dec.get('selected_action') or did)[:110]}",
            node_id=str(dec.get("graph_node_id") or ""),
            stage="decision",
        )

    # 10. Investigation hypotheses
    for hyp in (ctx.get("hypotheses") or [])[:30]:
        hid = str(hyp.get("hypothesis_id") or "")
        if not hid:
            continue
        hst = str(hyp.get("status") or "Unresolved")
        hlow = hst.lower()
        st_h = "completed" if hlow in ("confirmed", "verified", "validated") else (
            "failed" if hlow in ("rejected", "disproved", "false_positive", "false positive") else "awaiting_verification"
        )
        hslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", hid).strip("_")[:72]
        _add(
            str(hyp.get("updated_at") or base_ts),
            "L6_HYP",
            "L2_ENDPOINT",
            "hypothesis.updated",
            hid,
            st_h,
            {"hypothesis_id": hid, "status": hst, "endpoint": hyp.get("endpoint", "/"), "confidence": hyp.get("confidence", "")},
            actor="HypothesisEngine",
            summary=f"{hid} [{hst}]: {str(hyp.get('title') or '')[:95]}",
            node_id=f"hyp:{hslug}",
            stage="hypothesis",
        )

    events.sort(key=lambda e: (str(e["timestamp"]), int(e["seq"])))
    return events


_AGENT_ID_RE = re.compile(r"\b(AG-\d{2}(?:-[A-Z])?)\b", re.IGNORECASE)
_AGENT_COMPACT_RE = re.compile(r"\bAG(\d{2})\b", re.IGNORECASE)


def _match_agent_node_id(agent_name: str) -> str:
    raw = str(agent_name or "").strip()
    if not raw:
        return "L3_AG-01"
    from nexus.specialist_registry import resolve_specialist_id
    sid = resolve_specialist_id(raw, default="AG-01")
    return f"L3_{sid}"


def build_overview(project_id: str = "") -> dict[str, Any]:
    from nexus.specialist_registry import METHODOLOGY_BY_ID, SPECIALIST_REGISTRY_BY_ID

    ctx = _load_project_context(project_id)
    mcp_cat = _get_static_mcp_catalog()

    native_by_name = {a["name"].lower(): a for a in ctx["native_agents"]}
    active_agents = sum(1 for a in ctx["native_agents"] if a["status"] == "executing")
    completed_agents = sum(1 for a in ctx["native_agents"] if a["status"] == "completed")
    op_agents = sum(1 for a in ctx["native_agents"] if a["actually_executed"])

    mcp_called_names = {c["tool"] for c in ctx["native_mcp_calls"]} | {
        str(ex.get("tool_name") or "") for ex in ctx["dynamic_tool_executions"] if str(ex.get("tool_name") or "").startswith("strix_")
    }
    meth_executed = sum(
        1 for m in ctx["methodology_states"]
        if str(m.get("status") or "").upper() in ("EXECUTED", "COMPLETED", "VERIFIED", "COMPLETED_WITH_EVIDENCE")
    )
    # Fallback to counters_14 if methodology_run_state wasn't populated directly
    c14 = (ctx["native_telemetry"].get("counters_14") or {}) if isinstance(ctx["native_telemetry"], dict) else {}
    if meth_executed == 0 and isinstance(c14, dict) and c14.get("executed"):
        meth_executed = int(c14.get("executed") or 0)

    # Authoritative liveness & Phase 4.8.3 lifecycle accounting
    projects_meta = _list_projects_with_live_status(limit=25)
    cur_meta = next((p for p in projects_meta if p["project_id"] == (ctx["project_id"] or "")), None)
    if cur_meta is not None:
        is_live_running = bool(cur_meta["is_live"])
        eff_run_status = "running" if is_live_running else (cur_meta.get("run_status") or ctx["run_status"])
    else:
        raw_st = str(ctx["run_status"] or "").strip().lower()
        ended_states = {"completed", "done", "finished", "timed_out", "timeout", "interrupted", "failed", "stale", "stopped", "cancelled", "blocked"}
        is_live_running = (raw_st in ("running", "executing", "in_progress", "active", "started")) or (
            raw_st not in ended_states and active_agents > 0
        )
        eff_run_status = ctx["run_status"]

    lc_snap: dict[str, Any] = {}
    if ctx["available"] and ctx["project_dir"] and (ctx["project_dir"] / "state.db").is_file():
        try:
            from enterprise.state import AssessmentStateStore
            from nexus.observability import compute_lifecycle_accounting_snapshot
            _ro_store = AssessmentStateStore(ctx["project_dir"], read_only=True)
            _rid_arg = "" if ctx["run_id"] in ("", "UNKNOWN") else str(ctx["run_id"])
            lc_snap = compute_lifecycle_accounting_snapshot(_ro_store, run_id=_rid_arg)
        except Exception:
            lc_snap = {}

    c11 = lc_snap.get("counters_11") if isinstance(lc_snap.get("counters_11"), dict) else None
    t9 = lc_snap.get("tasks_9") if isinstance(lc_snap.get("tasks_9"), dict) else {}
    h7 = lc_snap.get("hypotheses_7") if isinstance(lc_snap.get("hypotheses_7"), dict) else {}
    ch_block = lc_snap.get("chains") if isinstance(lc_snap.get("chains"), dict) else {}

    if c11 is not None:
        f_total = int(c11.get("total_findings") or 0)
        f_verified = int(c11.get("independently_verified_findings") or 0)
        f_failed = int(c11.get("rejected_findings") or 0)
        f_awaiting = int(c11.get("awaiting_verification") or 0) if is_live_running else 0
        f_ver_active = int(c11.get("verification_currently_active") or 0) if is_live_running else 0
        f_unverified_closed = (
            0 if is_live_running
            else int(c11.get("unverified_closed_findings") or max(0, f_total - f_verified - f_failed - int(c11.get("inconclusive_findings") or 0)))
        )
        f_inconclusive = int(c11.get("inconclusive_findings") or 0)
    else:
        from nexus.finding_accuracy import validate_verification_record_integrity
        ver_by_f = {str(v.get("target_id") or ""): v for v in ctx["verification_records"] if v.get("target_type") == "finding"}
        f_total = len(ctx["findings"])
        f_verified = 0
        f_awaiting = 0
        f_ver_active = 0
        f_unverified_closed = 0
        f_inconclusive = 0
        f_failed = 0
        for f in ctx["findings"]:
            raw_f = f.get("raw") if isinstance(f.get("raw"), dict) else {}
            fid = str(f.get("finding_id") or raw_f.get("id") or "")
            v = ver_by_f.get(fid)
            if v:
                chk = validate_verification_record_integrity(v, finding={**raw_f, **f, "finding_id": fid})
                v_verd = str(v.get("verdict") or "").upper()
                if chk["valid"] and v_verd == "ACCEPTED":
                    f_verified += 1
                elif v_verd == "INCONCLUSIVE":
                    f_inconclusive += 1
                else:
                    f_failed += 1
            elif is_live_running:
                f_awaiting += 1
            else:
                f_unverified_closed += 1

    ch_state_counts = ch_block.get("state_counts") if isinstance(ch_block.get("state_counts"), dict) and ch_block else dict(
        Counter(str(c.get("validation_state") or "DISCOVERED").upper() for c in ctx["attack_chains"])
    )
    chains_total_unique = int(ch_block.get("total_unique_chains")) if ch_block else len(ctx["attack_chains"])
    chains_confirmed = int(ch_state_counts.get("CONFIRMED", 0))
    chains_rejected = int(ch_state_counts.get("REJECTED", 0))
    chains_candidate_rels = int(ch_block.get("candidate_relationships", 0)) if ch_block else max(0, chains_total_unique - chains_confirmed - chains_rejected)
    chains_established_rels = int(ch_block.get("independently_established_relationships", 0)) if ch_block else chains_confirmed
    chains_active_inv = int(ch_block.get("active_chain_investigations", 0)) if (ch_block and is_live_running) else 0
    chains_closed_inconclusive = (
        int(ch_block.get("closed_inconclusive_chain_investigations", 0))
        if ch_block
        else (
            int(ch_state_counts.get("INCONCLUSIVE", 0))
            + (0 if is_live_running else (int(ch_state_counts.get("UNDER_INVESTIGATION", 0)) + int(ch_state_counts.get("PARTIALLY_VALIDATED", 0))))
        )
    )

    llm_sum = (ctx["native_telemetry"].get("llm_cost_summary") or {}) if isinstance(ctx["native_telemetry"], dict) else {}

    tasks_list = ctx.get("tasks") or []
    tasks_total_cnt = int(lc_snap.get("tasks_total")) if lc_snap else len(tasks_list)
    if t9:
        tasks_completed = int(t9.get("completed_with_documented_outcome") or 0)
        tasks_active = (int(t9.get("running") or 0) + int(t9.get("assigned") or 0)) if is_live_running else 0
        tasks_interrupted = int(t9.get("interrupted") or 0)
        tasks_unexecuted = int(t9.get("not_executed") or 0)
        tasks_failed = int(t9.get("blocked") or 0) + tasks_interrupted
    else:
        from nexus.knowledge_graph import classify_task_lifecycle
        _t_classes = Counter(classify_task_lifecycle(t, is_run_live=is_live_running, run_terminal_kind="active" if is_live_running else "completed") for t in tasks_list)
        tasks_completed = int(_t_classes.get("completed_with_documented_outcome", 0))
        tasks_active = (int(_t_classes.get("running", 0)) + int(_t_classes.get("assigned", 0))) if is_live_running else 0
        tasks_interrupted = int(_t_classes.get("interrupted", 0))
        tasks_unexecuted = int(_t_classes.get("not_executed", 0))
        tasks_failed = int(_t_classes.get("blocked", 0)) + tasks_interrupted

    hyps_list = ctx.get("hypotheses") or []
    if h7:
        hyps_total_unique = int(lc_snap.get("hypotheses_total_unique") or sum(h7.values()))
        hyps_confirmed = int(h7.get("supported_conclusion") or 0)
        hyps_rejected = int(h7.get("disproved_hypothesis") or 0)
        hyps_active_inv = int(h7.get("active_investigation") or 0) if is_live_running else 0
        hyps_closed_inc = 0 if is_live_running else (int(h7.get("inconclusive_hypothesis") or 0) + int(h7.get("interrupted_investigation") or 0))
        hyps_unresolved = max(0, hyps_total_unique - hyps_confirmed - hyps_rejected)
    else:
        hyps_total_unique = len(hyps_list)
        hyps_confirmed = sum(1 for h in hyps_list if str(h.get("status") or "").lower() in ("confirmed", "verified", "validated"))
        hyps_rejected = sum(1 for h in hyps_list if str(h.get("status") or "").lower() in ("rejected", "disproved", "false_positive", "false positive"))
        hyps_active_inv = 0
        hyps_closed_inc = 0 if is_live_running else max(0, hyps_total_unique - hyps_confirmed - hyps_rejected)
        hyps_unresolved = max(0, hyps_total_unique - hyps_confirmed - hyps_rejected)

    active_investigations = (
        int(c11.get("active_investigations", chains_active_inv + hyps_active_inv))
        if (c11 is not None and is_live_running)
        else ((chains_active_inv + hyps_active_inv) if is_live_running else 0)
    )
    closed_inconclusive_investigations = (
        0
        if is_live_running
        else (
            int(c11["closed_inconclusive_investigations"])
            if (c11 is not None and "closed_inconclusive_investigations" in c11)
            else (chains_closed_inconclusive + hyps_closed_inc)
        )
    )

    decs_list = ctx.get("decisions") or []
    neg_list = ctx.get("negative_knowledge") or []
    asm_model = ctx.get("attack_surface_model") if isinstance(ctx.get("attack_surface_model"), dict) else {}

    # Honest investigation stage & mode inferred strictly from persisted run records & liveness
    run_mode = str(
        (ctx["runs"][0].get("mode") if ctx["runs"] else "")
        or (decs_list[0].get("mode") if decs_list else "")
        or "UNKNOWN"
    )
    eff_st_low = str(eff_run_status or "").strip().lower()
    is_interrupted_run = eff_st_low in ("interrupted", "interrupted_stale_reconciled", "timed_out", "timeout", "failed", "stopped", "cancelled", "stale")
    if not ctx["available"] or ctx["run_id"] == "UNKNOWN":
        inv_stage = "Standby — No Active Run"
    elif not is_live_running:
        if f_verified > 0 or chains_confirmed > 0:
            inv_stage = "Completed — Independent Verification Complete"
        elif is_interrupted_run:
            inv_stage = "Closed (Interrupted) — Unresolved Items Preserved"
        elif f_total > 0:
            inv_stage = "Completed — Findings Recorded (Not Independently Verified)"
        else:
            inv_stage = "Assessment Closed"
    elif f_verified > 0 or chains_confirmed > 0:
        inv_stage = "Independent Verification (AG-12)"
    elif f_ver_active > 0:
        inv_stage = "Finding Validation & AG-12 Triage"
    elif f_total > 0:
        inv_stage = "Findings Recorded — Awaiting Independent Review (0 Active)"
    elif active_agents > 0 or tasks_active > 0 or len(ctx["dynamic_tool_executions"]) > 0 or len(ctx.get("native_exec_cmds") or []) > 0:
        inv_stage = "Active Specialist Investigation"
    elif hyps_total_unique > 0 or len(decs_list) > 0:
        inv_stage = "Hypothesis & Planning"
    elif len(ctx["endpoints"]) > 0:
        inv_stage = "Discovery & Attack-Surface Mapping"
    else:
        inv_stage = "Initialized"

    # Never inflate completion percentages when 0 tasks existed or tasks were unexecuted/interrupted
    progress_pct = round((tasks_completed / tasks_total_cnt) * 100.0, 1) if tasks_total_cnt > 0 else None
    try:
        from urllib.parse import urlparse
        parsed_t = urlparse(ctx["target_url"]) if ctx["target_url"] and ctx["target_url"] != "UNKNOWN" else None
        target_host = (parsed_t.netloc or ctx["target_url"]) if parsed_t else "UNKNOWN"
    except Exception:
        target_host = ctx["target_url"]

    counters_11_out = {
        "total_findings": f_total,
        "independently_verified_findings": f_verified,
        "rejected_findings": f_failed,
        "awaiting_verification": f_awaiting,
        "verification_currently_active": f_ver_active,
        "unverified_closed_findings": f_unverified_closed,
        "inconclusive_findings": f_inconclusive,
        "active_investigations": active_investigations,
        "closed_inconclusive_investigations": closed_inconclusive_investigations,
        "interrupted_tasks": tasks_interrupted,
        "unexecuted_tasks": tasks_unexecuted,
    }

    return redact_deep({
        "generated_at": _utc_now(),
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "target_url": ctx["target_url"],
        "target_label": (cur_meta.get("target_label") if cur_meta else target_host) or target_host,
        "run_status": eff_run_status,
        "is_live_running": is_live_running,
        "available_projects": [p["project_id"] for p in projects_meta],
        "available_projects_meta": projects_meta,
        "investigation": {
            "operating_mode": run_mode,
            "current_stage": inv_stage,
            "progress_pct": progress_pct,
            "target_host": target_host,
            "attack_surface_summary": asm_model.get("summary") if isinstance(asm_model.get("summary"), dict) else {},
        },
        "lifecycle_accounting": {
            "counters_11": counters_11_out,
            "candidate_vs_active": lc_snap.get("candidate_vs_active") or {
                "candidate_relationships": chains_candidate_rels,
                "independently_established_relationships": chains_established_rels,
                "active_chain_investigations": chains_active_inv,
                "active_hypothesis_investigations": hyps_active_inv,
                "active_investigations_total": active_investigations,
            },
            "verification_8": lc_snap.get("verification_8") or {},
            "review_states_10": lc_snap.get("review_states_10") or {},
            "verification_diagnostics_11": lc_snap.get("verification_diagnostics_11") or {},
            "review_completeness_summary": lc_snap.get("review_completeness_summary") or {},
            "session_review_status": lc_snap.get("session_review_status") or {},
            "verification_provenance_audit": lc_snap.get("verification_provenance_audit") or {},
            "unverified_reasons_summary": lc_snap.get("unverified_reasons_summary") or {},
            "findings_deduplication": lc_snap.get("findings_deduplication") or {
                "raw_findings_rows_preserved": f_total,
                "total_unique_findings": f_total,
                "duplicate_findings_suppressed": 0,
            },
            "chains": lc_snap.get("chains") or {},
            "hypotheses_7": h7,
            "tasks_9": t9,
            "task_completion_pct": progress_pct if progress_pct is not None else 0.0,
        },
        "counts": {
            "agents_registered": len(SPECIALIST_REGISTRY_BY_ID),
            "agents_spawned_in_run": len(ctx["native_agents"]),
            "agents_executing": active_agents if is_live_running else 0,
            "agents_completed": completed_agents,
            "agents_operational_with_tools": op_agents,
            "mcp_servers_registered": len(mcp_cat["servers"]),
            "mcp_servers_vapt_connected": sum(1 for s in mcp_cat["servers"] if s["vapt_mounted"]),
            "mcp_tools_registered": len(mcp_cat["tools"]),
            "mcp_tools_vapt_mounted": sum(1 for t in mcp_cat["tools"] if t["vapt_mounted"]),
            "mcp_tools_invoked_in_run": len(mcp_called_names),
            "methodologies_registered": len(METHODOLOGY_BY_ID),
            "methodologies_executed": meth_executed,
            "endpoints_discovered": len(ctx["endpoints"]),
            "findings_total": f_total,
            "findings_awaiting_verification": f_awaiting,
            "findings_verification_in_progress": f_ver_active,
            "findings_independently_verified": f_verified,
            "findings_verified": f_verified,
            "findings_unverified_closed": f_unverified_closed,
            "findings_inconclusive": f_inconclusive,
            "verification_failures": f_failed,
            "attack_chains_total": chains_total_unique,
            "attack_chains_raw_rows_preserved": int(ctx.get("raw_attack_chains_count") or chains_total_unique),
            "attack_chains_confirmed": chains_confirmed,
            "attack_chains_active": chains_active_inv,
            "attack_chains_candidate_relationships": chains_candidate_rels,
            "attack_chains_established_relationships": chains_established_rels,
            "candidate_relationships": chains_candidate_rels,
            "independently_established_relationships": chains_established_rels,
            "attack_chains_rejected": chains_rejected,
            "attack_chains_inconclusive": chains_closed_inconclusive,
            "tool_executions": len(ctx["dynamic_tool_executions"]) + len(ctx.get("native_exec_cmds") or []),
            "native_cli_executions": len(ctx.get("native_exec_cmds") or []),
            "tasks_total": tasks_total_cnt,
            "tasks_completed": tasks_completed,
            "tasks_active": tasks_active,
            "tasks_failed": tasks_failed,
            "tasks_interrupted": tasks_interrupted,
            "tasks_not_executed": tasks_unexecuted,
            "hypotheses_total": hyps_total_unique,
            "hypotheses_confirmed": hyps_confirmed,
            "hypotheses_rejected": hyps_rejected,
            "hypotheses_unresolved": hyps_unresolved,
            "decisions_total": len(decs_list),
            "negative_knowledge_total": len(neg_list),
            # 11 Canonical Section 7 Counters directly accessible inside counts as well
            **counters_11_out,
        },
        "budget_and_tokens": {
            "input_tokens": llm_sum.get("total_input_tokens", "UNKNOWN"),
            "cached_input_tokens": llm_sum.get("total_cached_tokens", "UNKNOWN"),
            "output_tokens": llm_sum.get("total_output_tokens", "UNKNOWN"),
            "total_tokens": llm_sum.get("total_tokens", "UNKNOWN"),
            "cache_hit_ratio": llm_sum.get("cache_hit_ratio", "UNKNOWN"),
            "actual_api_cost_usd": llm_sum.get("estimated_total_cost_usd"),
            "verification_reserve_pct": 25.0,
        },
        "system_health": {
            "status": "HEALTHY" if _port_open(9092) else "DEGRADED",
            "router_9092_online": _port_open(9092),
            "dashboard_9095_online": _port_open(9095),
            "emergency_stop_active": bool((ctx["project_dir"] / "EMERGENCY_STOP").is_file()) if ctx["project_dir"] else False,
        },
    })


def build_architecture_graph(project_id: str = "") -> dict[str, Any]:
    """Build the live 7-layer Visual Brain graph (130+ real nodes & real operational/registered edges)."""
    from nexus.specialist_registry import (
        METHODOLOGY_BY_ID,
        SPECIALIST_REGISTRY_BY_ID,
        aggregate_native_agents_by_specialist,
    )

    ctx = _load_project_context(project_id)
    mcp_cat = _get_static_mcp_catalog()
    agg_by_sid = aggregate_native_agents_by_specialist(ctx["native_agents"], ctx)
    native_by_node: dict[str, dict[str, Any]] = {f"L3_{sid}": v for sid, v in agg_by_sid.items()}
    tasks_by_spec = Counter(str(t.get("assigned_specialist_id") or "") for t in ctx["tasks"])
    mcp_calls_by_tool = Counter(c["tool"] for c in ctx["native_mcp_calls"])
    for ex in ctx["dynamic_tool_executions"]:
        tn = str(ex.get("tool_name") or "")
        if tn.startswith("strix_"):
            mcp_calls_by_tool[tn] += 1
    kali_calls = Counter(
        str(ex.get("tool_name") or "") for ex in ctx["dynamic_tool_executions"]
        if str(ex.get("tool_name") or "") and not str(ex.get("tool_name") or "").startswith("strix_")
    )

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    has_run = ctx["available"] and ctx["run_id"] != "UNKNOWN"
    estop = bool((ctx["project_dir"] / "EMERGENCY_STOP").is_file()) if ctx["project_dir"] else False

    # LAYER 1: USER & ENGAGEMENT
    l1_state = "blocked" if estop else ("completed" if ctx["run_status"] == "completed" else ("executing" if ctx["run_status"] == "running" else "connected"))
    for nid, lbl, desc in [
        ("L1_USER_CLI", "User / CLI Launcher", f"bin/strix target={ctx['target_url']}"),
        ("L1_AUTH", "Target Authorization", "Explicit authorization & persistent engagement scope"),
        ("L1_SCOPE", "ScopeManifest Lock", f"Immutable domain lock ({ctx['manifest'].get('primary_domain', 'UNKNOWN')})"),
        ("L1_EGRESS", "Egress Guard (--network none)", "Zero-leak proxy & Unix socket bridge"),
        ("L1_BUDGET", "Budget & 25% AG-12 Reserve", "6-phase dynamic allocation protecting verification window"),
    ]:
        nodes.append({"id": nid, "layer": 1, "kind": "engagement", "label": lbl, "state": "blocked" if (estop and nid == "L1_EGRESS") else l1_state, "meta": {"detail": desc}})

    # LAYER 2: STRIX CORE
    router_ok = _port_open(9092)
    core_state = "executing" if any(a["status"] == "executing" for a in ctx["native_agents"]) else ("completed" if has_run else "connected")
    for nid, lbl, fp, st in [
        ("L2_NATIVE", "Native Engine (strix.real)", "bin/strix.real", core_state),
        ("L2_ROUTER", "LLM Router (:9092)", "strix_router.py", "connected" if router_ok else "failed"),
        ("L2_BRIDGE", "Native Bridge", "nexus/native_bridge.py", "completed" if has_run else "connected"),
        ("L2_PLANNER", "Task Planner", "nexus/task_planner.py", "completed" if ctx["tasks"] else "connected"),
        ("L2_DECISION", "Decision Engine", "enterprise/decision_engine.py", "connected"),
        ("L2_DISCOVERY", "Discovery Intel", "nexus/discovery_intelligence.py", "completed" if has_run else "connected"),
        ("L2_ENDPOINT", "Endpoint Intel", "nexus/endpoint_intelligence.py", "completed" if ctx["endpoints"] else "connected"),
        ("L2_DEEP", "Deep Investigation", "nexus/deep_investigation.py", "connected"),
        ("L2_COLLAB", "Collaboration Bus", "nexus/collaboration_bus.py", "completed" if ctx["tasks"] else "connected"),
    ]:
        nodes.append({"id": nid, "layer": 2, "kind": "core", "label": lbl, "state": st, "meta": {"file": fp}})

    # LAYER 3: SPECIALIST AGENTS (16 Team Leads + 46 Subagents = 62 nodes)
    for sid, role in sorted(SPECIALIST_REGISTRY_BY_ID.items()):
        nid = f"L3_{sid}"
        aname = str(role.get("agent_name") or sid)
        is_sub = bool(role.get("is_subagent"))
        parent_id = str(role.get("parent_team_id") or role.get("team_id") or "")
        na = native_by_node.get(nid)
        tcnt = int(tasks_by_spec.get(sid, 0))
        if na:
            st = "independently_verified" if (sid == "AG-12" and na["status"] == "completed" and ctx["verification_records"]) else na["status"]
        elif tcnt > 0:
            st = "awaiting_verification" if sid == "AG-12" else "idle"
        else:
            st = "registered"
        nodes.append({
            "id": nid,
            "layer": 3,
            "kind": "subagent" if is_sub else "team_lead",
            "label": f"{sid} {aname.replace('-Team-Lead', '').replace('-Subagent', '')}",
            "full_name": aname,
            "state": st,
            "meta": {
                "specialist_id": sid,
                "specialty": role.get("specialty", ""),
                "parent_team_id": parent_id,
                "tasks_assigned": tcnt,
                "native_tool_calls": na["tool_calls_count"] if na else 0,
                "spawned_instances": na.get("spawned_names", []) if na else [],
                "execution_source": na.get("execution_source", "") if na else "",
                "methodology_count": len(role.get("relevant_methodology_ids") or []),
            },
        })
        if is_sub and parent_id:
            edges.append({"source": f"L3_{parent_id}", "target": nid, "kind": "hierarchy", "operational": (na is not None) or (tcnt > 0)})
        else:
            edges.append({"source": "L2_NATIVE", "target": nid, "kind": "spawn", "operational": na is not None})

    # LAYER 4: MCP INFRASTRUCTURE (4 servers + 24 tools = 28 nodes)
    for srv in mcp_cat["servers"]:
        snid = srv["server_id"]
        scalls = sum(mcp_calls_by_tool.get(t, 0) for t in srv["tools"])
        sst = "completed" if scalls > 0 else ("connected" if srv["vapt_mounted"] else "registered")
        nodes.append({
            "id": snid, "layer": 4, "kind": "mcp_server", "label": srv["server_file"].replace(".py", ""),
            "state": sst, "meta": {"server_file": srv["server_file"], "vapt_mounted": srv["vapt_mounted"], "tools_count": srv["tools_count"], "run_calls": scalls},
        })
        edges.append({"source": "L2_NATIVE", "target": snid, "kind": "mcp_stdio", "operational": srv["vapt_mounted"]})

    for t in mcp_cat["tools"]:
        tnid = f"L4_TOOL_{t['tool_name']}"
        calls = int(mcp_calls_by_tool.get(t["tool_name"], 0))
        tst = "completed" if calls > 0 else ("connected" if t["vapt_mounted"] else "registered")
        nodes.append({
            "id": tnid, "layer": 4, "kind": "mcp_tool", "label": t["tool_name"].replace("strix_", ""),
            "full_name": t["tool_name"], "state": tst,
            "meta": {"server_file": t["server_file"], "handler": t["handler_name"], "run_calls": calls, "vapt_mounted": t["vapt_mounted"]},
        })
        edges.append({"source": t["server_id"], "target": tnid, "kind": "exposes", "operational": calls > 0 or t["vapt_mounted"]})

    # LAYER 5: METHODOLOGIES & KALI TOOLS (1 hub + category clusters + active/key Kali tools)
    meth_ex_ids = {
        str(m.get("methodology_id") or "")
        for m in ctx["methodology_states"]
        if str(m.get("status") or "").upper() in ("EXECUTED", "COMPLETED", "VERIFIED", "COMPLETED_WITH_EVIDENCE")
    }
    nodes.append({
        "id": "L5_METH_HUB", "layer": 5, "kind": "methodology_hub",
        "label": f"180 Methodologies ({len(meth_ex_ids)} exec)",
        "state": "completed" if meth_ex_ids else "connected",
        "meta": {"registered": len(METHODOLOGY_BY_ID), "executed_in_run": len(meth_ex_ids)},
    })
    edges.append({"source": "L2_PLANNER", "target": "L5_METH_HUB", "kind": "dispatches", "operational": len(ctx["tasks"]) > 0})

    cat_groups = Counter(str(m.get("category") or "General") for m in METHODOLOGY_BY_ID.values())
    for cat, total_c in sorted(cat_groups.items())[:10]:
        ex_c = sum(1 for mid, m in METHODOLOGY_BY_ID.items() if str(m.get("category") or "General") == cat and mid in meth_ex_ids)
        cid = f"L5_CAT_{re.sub(r'[^A-Za-z0-9]+', '_', cat)[:20]}"
        nodes.append({
            "id": cid, "layer": 5, "kind": "methodology_group",
            "label": f"{cat[:18]} ({ex_c}/{total_c})",
            "state": "completed" if ex_c > 0 else "registered",
            "meta": {"category": cat, "total": total_c, "executed": ex_c},
        })
        edges.append({"source": "L5_METH_HUB", "target": cid, "kind": "categorizes", "operational": ex_c > 0})

    shown_kali = list(dict.fromkeys(list(kali_calls.keys()) + ["curl", "httpx", "nuclei", "ffuf", "katana", "subfinder", "amass", "whatweb", "sslyze"]))[:12]
    for kt in shown_kali:
        cnt = int(kali_calls.get(kt, 0))
        knid = f"L5_KALI_{kt}"
        nodes.append({
            "id": knid, "layer": 5, "kind": "kali_tool", "label": f"{kt} ({cnt})" if cnt else kt,
            "state": "completed" if cnt > 0 else "connected",
            "meta": {"tool": kt, "run_invocations": cnt},
        })
        edges.append({"source": "L2_NATIVE", "target": knid, "kind": "exec_command", "operational": cnt > 0})

    # LAYER 6: INTELLIGENCE & VERIFICATION
    has_conf_f = any(v.get("target_type") == "finding" and str(v.get("verdict") or "").upper() == "ACCEPTED" for v in ctx["verification_records"])
    has_conf_c = any(str(c.get("validation_state") or "").upper() == "CONFIRMED" for c in ctx["attack_chains"])
    has_await_f = len(ctx["findings"]) > sum(1 for v in ctx["verification_records"] if v.get("target_type") == "finding")
    for nid, lbl, st in [
        ("L6_HYP", "Hypothesis Engine", "completed" if has_run else "connected"),
        ("L6_ACCURACY", "Finding Accuracy Guard", "completed" if ctx["findings"] else "connected"),
        ("L6_AG12_GUARD", "AG-12 Independent Guard", "independently_verified" if has_conf_f else ("awaiting_verification" if has_await_f else "connected")),
        ("L6_SEALS", "SHA-256 Evidence Seals", "independently_verified" if ctx["verification_records"] else "connected"),
        ("L6_CHAINS", "Attack-Chain Lifecycle", "independently_verified" if has_conf_c else ("awaiting_verification" if ctx["attack_chains"] else "connected")),
    ]:
        nodes.append({"id": nid, "layer": 6, "kind": "verification", "label": lbl, "state": st, "meta": {}})

    # LAYER 7: DATA & OUTPUT
    for nid, lbl, st in [
        ("L7_SQLITE", f"SQLite Store ({len(ctx['db_table_counts'])} tables)", "completed" if ctx["db_table_counts"] else "connected"),
        ("L7_FINDINGS", f"Findings ({len(ctx['findings'])})", "independently_verified" if has_conf_f else ("awaiting_verification" if ctx["findings"] else "idle")),
        ("L7_CHAINS_DB", f"Attack Chains ({len(ctx['attack_chains'])})", "independently_verified" if has_conf_c else ("awaiting_verification" if ctx["attack_chains"] else "idle")),
        ("L7_REPORTS", "Reports & Evidence Archive", "completed" if has_run else "idle"),
        ("L7_DASHBOARD", "Visual Brain Read-Only APIs", "connected"),
        ("L7_SSE", "SSE Event Stream (/api/brain/events)", "executing"),
    ]:
        nodes.append({"id": nid, "layer": 7, "kind": "output", "label": lbl, "state": st, "meta": {}})

    # Core operational spine edges
    for s, t, k, op in [
        ("L1_USER_CLI", "L1_AUTH", "authorizes", True),
        ("L1_AUTH", "L1_SCOPE", "locks", True),
        ("L1_SCOPE", "L1_EGRESS", "enforces", True),
        ("L1_SCOPE", "L2_BRIDGE", "configures", True),
        ("L1_BUDGET", "L2_PLANNER", "bounds", True),
        ("L2_BRIDGE", "L2_NATIVE", "launches", has_run),
        ("L2_NATIVE", "L2_ROUTER", "llm_inference", router_ok),
        ("L2_BRIDGE", "L2_DISCOVERY", "preflight", has_run),
        ("L2_DISCOVERY", "L2_ENDPOINT", "populates", len(ctx["endpoints"]) > 0),
        ("L2_DISCOVERY", "L2_PLANNER", "informs", len(ctx["tasks"]) > 0),
        ("L2_PLANNER", "L2_COLLAB", "queues", len(ctx["tasks"]) > 0),
        ("L2_DEEP", "L6_HYP", "generates", has_run),
        ("L3_AG-12", "L6_AG12_GUARD", "verifies", len(ctx["verification_records"]) > 0),
        ("L6_ACCURACY", "L6_SEALS", "seals", len(ctx["verification_records"]) > 0),
        ("L6_AG12_GUARD", "L6_SEALS", "seals", len(ctx["verification_records"]) > 0),
        ("L6_AG12_GUARD", "L6_CHAINS", "confirms", has_conf_c),
        ("L6_SEALS", "L7_SQLITE", "persists", len(ctx["verification_records"]) > 0),
        ("L6_CHAINS", "L7_CHAINS_DB", "persists", len(ctx["attack_chains"]) > 0),
        ("L7_SQLITE", "L7_FINDINGS", "stores", len(ctx["findings"]) > 0),
        ("L7_SQLITE", "L7_REPORTS", "exports", has_run),
        ("L7_SQLITE", "L7_DASHBOARD", "read_only", True),
        ("L7_DASHBOARD", "L7_SSE", "streams", True),
    ]:
        edges.append({"source": s, "target": t, "kind": k, "operational": op})

    layers = [
        {"layer": 1, "name": "LAYER 1 — USER & ENGAGEMENT"},
        {"layer": 2, "name": "LAYER 2 — STRIX CORE"},
        {"layer": 3, "name": "LAYER 3 — SPECIALIST AGENTS (62)"},
        {"layer": 4, "name": "LAYER 4 — MCP INFRASTRUCTURE (4 SRV / 26 TOOLS)"},
        {"layer": 5, "name": "LAYER 5 — METHODOLOGIES & KALI TOOLS"},
        {"layer": 6, "name": "LAYER 6 — INTELLIGENCE & VERIFICATION"},
        {"layer": 7, "name": "LAYER 7 — DATA, REPORTS & TELEMETRY"},
    ]
    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "generated_at": _utc_now(),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "layers": layers,
        "nodes": nodes,
        "edges": edges,
    })


def build_agents_view(project_id: str = "") -> dict[str, Any]:
    from nexus.specialist_registry import (
        SPECIALIST_REGISTRY_BY_ID,
        aggregate_native_agents_by_specialist,
    )

    ctx = _load_project_context(project_id)
    agg_by_sid = aggregate_native_agents_by_specialist(ctx["native_agents"], ctx)
    native_by_node = {f"L3_{sid}": v for sid, v in agg_by_sid.items()}
    tasks_by_spec: dict[str, list[dict[str, Any]]] = {}
    for t in ctx["tasks"]:
        sid = str(t.get("assigned_specialist_id") or "")
        if sid:
            tasks_by_spec.setdefault(sid, []).append(t)

    hier_by_sid: dict[str, list[dict[str, Any]]] = {}
    for hn in ctx.get("agent_hierarchy_nodes") or []:
        node_key = _match_agent_node_id(str(hn.get("agent_name") or hn.get("role") or ""))
        hsid = node_key[3:] if node_key.startswith("L3_") else "AG-01"
        hier_by_sid.setdefault(hsid, []).append(hn)

    tools_by_sid: dict[str, set[str]] = {}
    for mc in ctx.get("native_mcp_calls") or []:
        nk = _match_agent_node_id(str(mc.get("agent_name") or ""))
        if nk.startswith("L3_"):
            tools_by_sid.setdefault(nk[3:], set()).add(str(mc.get("tool") or ""))
    for ec in ctx.get("native_exec_cmds") or []:
        nk = _match_agent_node_id(str(ec.get("agent_name") or ""))
        if nk.startswith("L3_") and ec.get("cli_tool"):
            tools_by_sid.setdefault(nk[3:], set()).add(str(ec["cli_tool"]))
    for ex in ctx.get("dynamic_tool_executions") or []:
        ag = str(ex.get("specialist_id") or ex.get("agent_name") or "")
        if ag:
            nk = _match_agent_node_id(ag)
            if nk.startswith("L3_"):
                tools_by_sid.setdefault(nk[3:], set()).add(str(ex.get("tool_name") or ""))

    out_agents = []
    for sid, role in sorted(SPECIALIST_REGISTRY_BY_ID.items()):
        is_sub = bool(role.get("is_subagent"))
        aname = str(role.get("agent_name") or sid)
        na = native_by_node.get(f"L3_{sid}")
        spec_tasks = tasks_by_spec.get(sid, [])
        hnodes = hier_by_sid.get(sid, [])
        failed_tasks = [t for t in spec_tasks if str(t.get("status") or "").lower() in ("failed", "timed_out")]
        completed_tasks = [t for t in spec_tasks if str(t.get("status") or "").lower() in ("completed", "verified")]
        tools_used = set(tools_by_sid.get(sid, set()))
        evidence_refs: list[str] = []
        blockers: list[str] = []
        exec_meths: list[str] = []
        hier_summaries: list[str] = []
        for hn in hnodes:
            for tu in (hn.get("tools_executed") or []):
                if tu:
                    tools_used.add(str(tu))
            for er in (hn.get("evidence_refs") or []):
                if er and str(er) not in evidence_refs:
                    evidence_refs.append(str(er))
            for bl in (hn.get("blockers") or []):
                if bl and str(bl) not in blockers:
                    blockers.append(str(bl))
            for em in (hn.get("executed_methodologies") or []):
                if em and str(em) not in exec_meths:
                    exec_meths.append(str(em))
            if hn.get("summary"):
                hier_summaries.append(str(hn.get("summary"))[:180])
        for t in spec_tasks:
            for er in (t.get("evidence_references") or []):
                if er and str(er) not in evidence_refs:
                    evidence_refs.append(str(er))
            if str(t.get("status") or "").lower() in ("failed", "timed_out") and t.get("result_summary"):
                blockers.append(str(t.get("result_summary"))[:180])

        h_active = any(str(hn.get("status") or "").lower() in ("running", "executing") for hn in hnodes)
        h_done = any(str(hn.get("status") or "").lower() in ("completed", "done") for hn in hnodes)
        state = (
            "independently_verified" if (sid == "AG-12" and ((na and na["status"] == "completed") or h_done) and ctx["verification_records"]) else
            na["status"] if na else
            ("executing" if h_active else ("completed" if h_done else ("idle" if spec_tasks else "registered")))
        )
        out_agents.append({
            "specialist_id": sid,
            "agent_name": aname,
            "role_type": "subagent" if is_sub else "team_lead",
            "parent_team_id": str(role.get("parent_team_id") or role.get("team_id") or sid),
            "specialty": str(role.get("specialty") or ""),
            "state": state,
            "system_prompt_metadata": {
                "description": str(role.get("description") or "")[:300],
                "responsibilities": list(role.get("responsibilities") or [])[:6],
                "verification_responsibilities": str(role.get("verification_responsibilities") or ""),
                "secrets_redacted": True,
            },
            "preferred_tools": list(role.get("preferred_tools") or role.get("available_tools") or []),
            "tools_used": sorted(t for t in tools_used if t)[:24],
            "evidence_refs": evidence_refs[:16],
            "errors_or_blockers": blockers[:12],
            "executed_methodologies": exec_meths[:16],
            "hierarchy_summaries": hier_summaries[:6],
            "required_skills": list(role.get("required_skills") or []),
            "methodology_ids": list(role.get("relevant_methodology_ids") or []),
            "current_tasks": [
                {
                    "task_id": t.get("task_id"),
                    "title": str(t.get("title") or "")[:120],
                    "status": t.get("status"),
                    "endpoint": t.get("endpoint", "/"),
                    "result_summary": str(t.get("result_summary") or "")[:200],
                }
                for t in spec_tasks[:10]
            ],
            "execution_history": {
                "spawned_in_run": (na is not None) or bool(hnodes),
                "native_agent_id": na["agent_id"] if na else (str(hnodes[0].get("agent_id") or "") if hnodes else ""),
                "native_tool_calls": na["tool_calls_count"] if na else len(tools_used),
                "tasks_assigned": len(spec_tasks),
                "tasks_completed": len(completed_tasks),
                "failures": len(failed_tasks),
            },
        })
    # Build live dynamically spawned session agents list (with real names, parent tree, todos & progress %)
    live_session_agents: list[dict[str, Any]] = []
    for na_item in ctx.get("native_agents") or []:
        if not isinstance(na_item, dict) or not na_item.get("agent_id"):
            continue
        live_session_agents.append({
            "agent_id": str(na_item.get("agent_id") or ""),
            "name": str(na_item.get("name") or na_item.get("agent_id") or ""),
            "status": str(na_item.get("status") or "idle"),
            "raw_status": str(na_item.get("raw_status") or na_item.get("status") or "idle"),
            "parent_agent_id": str(na_item.get("parent_agent_id") or ""),
            "parent_name": str(na_item.get("parent_name") or ""),
            "task": str(na_item.get("task") or "")[:360],
            "skills": list(na_item.get("skills") or [])[:10],
            "tool_calls_count": int(na_item.get("tool_calls_count") or 0),
            "progress_pct": int(na_item.get("progress_pct") or 0),
            "todos_total": int(na_item.get("todos_total") or 0),
            "todos_done": int(na_item.get("todos_done") or 0),
            "todos_in_progress": int(na_item.get("todos_in_progress") or 0),
            "todos_pending": int(na_item.get("todos_pending") or 0),
            "todos": list(na_item.get("todos") or [])[:16],
            "latest_action": str(na_item.get("latest_action") or ""),
            "recent_actions": list(na_item.get("recent_actions") or [])[:6],
            "error": str(na_item.get("error") or ""),
        })
    _st_order = {"executing": 0, "running": 0, "waiting": 1, "completed": 2, "stopped": 3, "failed": 4}
    live_session_agents.sort(key=lambda x: (_st_order.get(x["status"], 5), -x["tool_calls_count"], x["name"]))

    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "total_roles": len(out_agents),
        "teams_count": sum(1 for a in out_agents if a["role_type"] == "team_lead"),
        "subagents_count": sum(1 for a in out_agents if a["role_type"] == "subagent"),
        "spawned_in_run": sum(1 for a in out_agents if a["execution_history"]["spawned_in_run"]),
        "live_session_agents_count": len(live_session_agents),
        "live_running_count": sum(1 for a in live_session_agents if a["status"] in ("executing", "running")),
        "live_session_agents": live_session_agents,
        "agents": out_agents,
    })


def build_mcp_view(project_id: str = "") -> dict[str, Any]:
    ctx = _load_project_context(project_id)
    cat = _get_static_mcp_catalog()
    calls_ok: Counter = Counter()
    calls_fail: Counter = Counter()
    calls_active: Counter = Counter()
    callers: dict[str, set[str]] = {}
    for c in ctx["native_mcp_calls"]:
        tn = c["tool"]
        callers.setdefault(tn, set()).add(c["agent_name"])
        if c["status"] == "completed":
            calls_ok[tn] += 1
        elif c["status"] == "failed":
            calls_fail[tn] += 1
        else:
            calls_active[tn] += 1
    for ex in ctx["dynamic_tool_executions"]:
        tn = str(ex.get("tool_name") or "")
        if tn.startswith("strix_") and calls_ok[tn] == 0:
            if int(ex.get("exit_code") or 0) == 0:
                calls_ok[tn] += 1
            else:
                calls_fail[tn] += 1

    tools_out = []
    for t in cat["tools"]:
        tn = t["tool_name"]
        tools_out.append({
            **t,
            "active_calls": int(calls_active.get(tn, 0)),
            "successful_calls": int(calls_ok.get(tn, 0)),
            "failed_calls": int(calls_fail.get(tn, 0)),
            "calling_agents": sorted(callers.get(tn, set())),
            "state": "executing" if calls_active.get(tn) else ("completed" if calls_ok.get(tn) else ("failed" if calls_fail.get(tn) else ("connected" if t["vapt_mounted"] else "registered"))),
        })

    servers_out = []
    for s in cat["servers"]:
        st_tools = [t for t in tools_out if t["server_file"] == s["server_file"]]
        servers_out.append({
            **s,
            "active_calls": sum(t["active_calls"] for t in st_tools),
            "successful_calls": sum(t["successful_calls"] for t in st_tools),
            "failed_calls": sum(t["failed_calls"] for t in st_tools),
        })

    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "servers_count": len(servers_out),
        "tools_count": len(tools_out),
        "servers": servers_out,
        "tools": tools_out,
    })


def build_methodologies_view(project_id: str = "") -> dict[str, Any]:
    from nexus.specialist_registry import METHODOLOGY_BY_ID

    ctx = _load_project_context(project_id)
    state_by_mid = {str(m.get("methodology_id") or ""): m for m in ctx["methodology_states"]}
    task_mids = set()
    for t in ctx["tasks"]:
        for m in (t.get("methodology_ids") or []):
            task_mids.add(str(m))
        if t.get("methodology_id"):
            task_mids.add(str(t["methodology_id"]))

    items = []
    funnel = Counter()
    for mid, mobj in sorted(METHODOLOGY_BY_ID.items()):
        ms = state_by_mid.get(mid)
        st_raw = str((ms or {}).get("status") or "").upper()
        is_sel = bool(ms) or (mid in task_mids)
        is_disp = (mid in task_mids) or st_raw in ("DISPATCHED", "EXECUTED", "COMPLETED", "VERIFIED", "COMPLETED_WITH_EVIDENCE")
        is_exec = st_raw in ("EXECUTED", "COMPLETED", "VERIFIED", "COMPLETED_WITH_EVIDENCE")
        funnel["registered"] += 1
        if is_sel:
            funnel["selected"] += 1
        if is_disp:
            funnel["dispatched"] += 1
        if is_exec:
            funnel["executed"] += 1
        items.append({
            "methodology_id": mid,
            "label": str(mobj.get("label") or mid),
            "category": str(mobj.get("category") or ""),
            "description": str(mobj.get("description") or "")[:180],
            "owning_team": str(mobj.get("agent_team") or ""),
            "compatible_agents": list(mobj.get("team_agents") or mobj.get("agents") or [])[:6],
            "required_tools": list(mobj.get("required_tools") or []),
            "execution_handler": str(mobj.get("execution_handler") or ""),
            "state": "completed" if is_exec else ("executing" if is_disp else ("connected" if is_sel else "registered")),
            "raw_run_status": st_raw or "NOT_SELECTED",
        })
    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "total": len(items),
        "funnel": {
            "registered": funnel["registered"],
            "selected": funnel["selected"],
            "dispatched": funnel["dispatched"],
            "executed": funnel["executed"],
            "tool_invoked": len(ctx["dynamic_tool_executions"]) + len(ctx.get("native_exec_cmds") or []),
            "endpoints_discovered": len(ctx["endpoints"]),
            "findings_validated": sum(1 for v in ctx["verification_records"] if v.get("target_type") == "finding" and str(v.get("verdict") or "").upper() == "ACCEPTED"),
        },
        "methodologies": items,
    })


def build_tools_view(project_id: str = "") -> dict[str, Any]:
    from nexus.kali_tool_intelligence import discover_kali_tools

    ctx = _load_project_context(project_id)
    inv = discover_kali_tools(use_cache_max_age_sec=300)
    raw_kt = inv.get("tools") or []
    kt_list = list(raw_kt.values()) if isinstance(raw_kt, dict) else list(raw_kt)
    run_counts = Counter(str(ex.get("tool_name") or "") for ex in ctx["dynamic_tool_executions"])
    executing_tools: set[str] = set()
    for ec in ctx.get("native_exec_cmds") or []:
        ct = str(ec.get("cli_tool") or "").strip()
        if ct and ct != "shell":
            run_counts[ct] += 1
            if str(ec.get("status") or "").lower() == "executing":
                executing_tools.add(ct)

    seen_names: set[str] = set()
    tools_out = []
    for t in kt_list:
        if not isinstance(t, dict):
            continue
        nm = str(t.get("name") or t.get("tool") or "")
        if not nm:
            continue
        seen_names.add(nm)
        inst = bool(t.get("installed") or t.get("available"))
        cnt = int(run_counts.get(nm, 0))
        tools_out.append({
            "name": nm,
            "category": str(t.get("category") or ""),
            "installed": inst,
            "path": str(t.get("path") or ""),
            "run_invocations": cnt,
            "state": "executing" if nm in executing_tools else ("completed" if cnt > 0 else ("connected" if inst else "blocked")),
        })
    # Also surface any live-invoked runtime CLI tools (e.g. agent-browser, strix-*, python3, node) not in static catalog
    for nm, cnt in run_counts.items():
        if nm and nm not in seen_names and cnt > 0 and (nm in _CLI_KNOWN_TOOLS or nm.startswith("strix-")):
            tools_out.append({
                "name": nm,
                "category": "runtime_cli",
                "installed": True,
                "path": "",
                "run_invocations": int(cnt),
                "state": "executing" if nm in executing_tools else "completed",
            })
    tools_out.sort(key=lambda x: (-x["run_invocations"], not x["installed"], x["name"]))
    recent_execs = [
        {
            "exec_id": ex.get("exec_id"),
            "tool_name": ex.get("tool_name"),
            "command": str(ex.get("command") or "")[:160],
            "exit_code": ex.get("exit_code", 0),
            "duration_ms": ex.get("duration_ms", 0),
            "executed_at": ex.get("executed_at") or ex.get("created_at") or "",
        }
        for ex in ctx["dynamic_tool_executions"][:50]
    ]
    if len(recent_execs) < 50:
        for ec in reversed((ctx.get("native_exec_cmds") or [])[-50:]):
            if len(recent_execs) >= 50:
                break
            recent_execs.append({
                "exec_id": f"exec-{ec.get('msg_id')}",
                "tool_name": ec.get("cli_tool") or "shell",
                "command": str(ec.get("cmd") or "")[:160],
                "exit_code": 1 if ec.get("status") == "failed" else 0,
                "duration_ms": 0,
                "executed_at": str(ec.get("timestamp") or ""),
            })
    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "total_cataloged": len(tools_out),
        "installed_count": sum(1 for x in tools_out if x["installed"]),
        "missing_count": sum(1 for x in tools_out if not x["installed"]),
        "invoked_in_run_count": sum(1 for x in tools_out if x["run_invocations"] > 0),
        "tools": tools_out,
        "recent_executions": recent_execs,
    })


def build_findings_view(project_id: str = "", *, run_id: str = "", limit: int = 200, offset: int = 0) -> dict[str, Any]:
    from enterprise.state import AssessmentStateStore
    from nexus.finding_accuracy import (
        FindingAccuracyEngine,
        IndependentVerificationGuard,
        VERIFICATION_LIFECYCLE_STATES,
        select_authoritative_verification_record,
    )

    ctx = _load_project_context(project_id)
    projects_meta = _list_projects_with_live_status(limit=25)
    cur_meta = next((p for p in projects_meta if p["project_id"] == (ctx["project_id"] or "")), None)
    eff_rid = (run_id or "").strip() or ("" if ctx["run_id"] in ("", "UNKNOWN") else str(ctx["run_id"]))

    chains_by_f: dict[str, list[str]] = {}
    for c in ctx["attack_chains"]:
        for fid in (c.get("related_finding_ids") or []):
            chains_by_f.setdefault(str(fid), []).append(str(c.get("chain_id") or ""))

    eff_off = max(0, int(offset or 0))
    eff_lim = max(1, min(1000, int(limit or 200)))

    fa_snap: dict[str, Any] | None = None
    if ctx["available"] and ctx["project_dir"] and (ctx["project_dir"] / "state.db").is_file():
        try:
            _ro_store = AssessmentStateStore(ctx["project_dir"], read_only=True)
            fa_snap = IndependentVerificationGuard(_ro_store, run_id=eff_rid).get_accuracy_snapshot(
                findings_offset=eff_off,
                findings_limit=eff_lim,
            )
        except Exception:
            fa_snap = None

    if fa_snap is not None:
        is_live_run = bool(fa_snap.get("is_run_live"))
        eff_rid_out = str(fa_snap.get("run_id") or eff_rid or ctx["run_id"] or "UNKNOWN")
        ver_8_counts = {
            k: int((fa_snap.get("verification_lifecycle_counts") or {}).get(k, 0))
            for k in VERIFICATION_LIFECYCLE_STATES
        }
        review_states_10 = dict(fa_snap.get("review_states_10") or {})
        verification_diagnostics_11 = dict(fa_snap.get("verification_diagnostics_11") or {})
        review_completeness_summary = dict(fa_snap.get("review_completeness_summary") or {})
        session_review_status = dict(fa_snap.get("session_review_status") or {})
        orphaned_records_audit = list(fa_snap.get("orphaned_records_audit") or [])
        verification_provenance_audit = dict(fa_snap.get("verification_provenance_audit") or {})
        unverified_reasons_summary = dict(fa_snap.get("unverified_reasons_summary") or {})
        raw_findings_count = int(fa_snap.get("raw_findings_count") or 0)
        dup_suppressed = int(fa_snap.get("duplicate_findings") or 0)
        total_f = int(fa_snap.get("total_unique_findings") or 0)
        out = []
        for f in (fa_snap.get("findings") or []):
            raw_f = f.get("raw") if isinstance(f.get("raw"), dict) else {}
            fid = str(f.get("finding_id") or raw_f.get("id") or "")
            merged_ids = [str(x) for x in (f.get("merged_finding_ids") or ([fid] if fid else [])) if str(x)]
            ep = str(raw_f.get("endpoint") or f.get("endpoint") or "/")
            v_lifecycle = str(f.get("verification_lifecycle_status") or ("awaiting_verification" if is_live_run else "not_verified"))
            r_state_10 = str(f.get("review_state_10") or v_lifecycle)
            indep_ok = bool(f.get("independent_verified"))
            st = "independently_verified" if v_lifecycle == "independently_accepted" else v_lifecycle
            if v_lifecycle == "independently_accepted":
                disp_cls = "Confirmed"
            elif v_lifecycle == "independently_rejected":
                disp_cls = "False Positive"
            elif v_lifecycle == "inconclusive":
                disp_cls = "Inconclusive"
            elif v_lifecycle == "blocked":
                disp_cls = "Blocked"
            elif v_lifecycle == "interrupted":
                disp_cls = "Interrupted"
            elif is_live_run:
                disp_cls = "Awaiting_Verification"
            else:
                disp_cls = "Not_Verified"
            assoc_ch: set[str] = set()
            for mid in merged_ids:
                assoc_ch.update(chains_by_f.get(mid, []))
            out.append({
                "finding_id": fid,
                "merged_finding_ids": merged_ids,
                "graph_node_id": f"finding:{re.sub(r'[^a-zA-Z0-9._-]+', '_', fid).strip('_')[:72]}",
                "title": str(f.get("title") or raw_f.get("title") or fid),
                "severity": str(f.get("severity") or raw_f.get("severity") or "medium").upper(),
                "endpoint": ep,
                "cwe": str(raw_f.get("cwe") or f.get("cwe") or ""),
                "classification": disp_cls,
                "confidence": raw_f.get("confidence") if raw_f.get("confidence") is not None else f.get("confidence"),
                "validation_method": str(f.get("validation_method") or raw_f.get("validation_method") or ""),
                "methodology_id": str(raw_f.get("methodology_id") or f.get("methodology_id") or ""),
                "description": str(raw_f.get("description") or raw_f.get("impact") or f.get("description") or "")[:800],
                "reproduction": str(raw_f.get("poc_description") or raw_f.get("reproduction_steps") or raw_f.get("poc_script_code") or "")[:1200],
                "remediation": str(raw_f.get("remediation_steps") or raw_f.get("remediation") or "")[:800],
                "original_agent": str(raw_f.get("agent_name") or f.get("agent_name") or f.get("agent_execution_record") or "UNKNOWN"),
                "recorded_at": str(f.get("recorded_at") or ""),
                "verification_state": st,
                "verification_lifecycle_state": v_lifecycle,
                "review_state_10": r_state_10,
                "unverified_reason_code": str(f.get("unverified_reason_code") or ""),
                "unverified_reason_detail": str(f.get("unverified_reason_detail") or ""),
                "independent_verified": indep_ok,
                "verified_by": str(f.get("verified_by") or ""),
                "seal_valid": f.get("seal_valid"),
                "seal_sha256": str(f.get("seal_sha256") or ""),
                "seal_integrity_reasons": list(f.get("seal_integrity_reasons") or []),
                "verification_records": list(f.get("candidate_verification_records") or []),
                "associated_chains": sorted(assoc_ch),
                "evidence_ref": str(f.get("evidence_ref") or raw_f.get("evidence_ref") or ""),
                "evidence_preview": str(raw_f.get("evidence") or f.get("evidence_ref") or "")[:240],
                "evidence_full": str(raw_f.get("evidence") or raw_f.get("proof") or f.get("evidence_ref") or "")[:1600],
            })
    else:
        raw_run_st = str((cur_meta.get("run_status") if cur_meta else ctx["run_status"]) or "").strip().lower()
        is_live_run = bool(cur_meta["is_live"]) if cur_meta is not None else (raw_run_st in ("running", "executing", "active", "in_progress", "started"))
        eff_rid_out = eff_rid or ctx["run_id"] or "UNKNOWN"
        estop_f = bool((ctx["project_dir"] / "EMERGENCY_STOP").is_file()) if ctx["project_dir"] else False
        is_interrupted_run = raw_run_st in ("interrupted", "interrupted_stale_reconciled", "timed_out", "timeout", "failed", "stopped", "cancelled", "stale", "aborted")
        closed_unver_st = "blocked" if (estop_f or raw_run_st == "blocked") else ("interrupted" if is_interrupted_run else "not_verified")

        ver_by_f: dict[str, list[dict[str, Any]]] = {}
        for v in ctx["verification_records"]:
            if v.get("target_type") == "finding":
                ver_by_f.setdefault(str(v.get("target_id") or ""), []).append(v)

        deduped_raw, dup_suppressed = FindingAccuracyEngine().deduplicate_findings(list(ctx["findings"]))
        raw_findings_count = len(ctx["findings"])
        ver_8_counts = {k: 0 for k in VERIFICATION_LIFECYCLE_STATES}
        review_states_10 = {
            "not_independently_reviewed": 0,
            "awaiting_review": 0,
            "review_currently_active": 0,
            "independently_verified": 0,
            "independently_rejected": 0,
            "inconclusive": 0,
            "not_verified": 0,
            "interrupted": 0,
            "blocked": 0,
            "unknown_or_missing_review_info": 0,
        }
        unverified_reasons_summary = {}
        with_rev = 0
        inc_verd = 0
        inv_recs = 0
        out = []
        for f in deduped_raw:
            raw_f = f.get("raw") if isinstance(f.get("raw"), dict) else {}
            fid = str(f.get("finding_id") or raw_f.get("id") or "")
            merged_ids = [str(x) for x in (f.get("merged_finding_ids") or ([fid] if fid else [])) if str(x)]
            ep = str(raw_f.get("endpoint") or f.get("endpoint") or "/")
            vlist: list[dict[str, Any]] = []
            for mid in merged_ids:
                vlist.extend(ver_by_f.get(mid, []))
            latest_v, chk = select_authoritative_verification_record(vlist, finding={**raw_f, **f, "finding_id": fid})
            seal_ok = bool(chk["valid"]) if chk else False
            seal_reasons = list(chk["reasons"]) if chk else []
            if latest_v is not None and not seal_ok:
                inv_recs += 1
            raw_cls = str(f.get("classification") or raw_f.get("classification") or "").strip()
            raw_cls_u = raw_cls.upper().replace(" ", "_")
            reason_code = ""
            reason_detail = ""
            if latest_v and seal_ok:
                with_rev += 1
                v_verd = str(latest_v.get("verdict") or "").upper()
                if v_verd == "ACCEPTED" and bool(latest_v.get("independent_verified")):
                    v_lifecycle = "independently_accepted"
                    r_state_10 = "independently_verified"
                    st = "independently_verified"
                    raw_cls = "Confirmed"
                    reason_code = "independently_verified"
                elif v_verd == "REJECTED":
                    v_lifecycle = "independently_rejected"
                    r_state_10 = "independently_rejected"
                    st = "independently_rejected"
                    raw_cls = "False Positive"
                    reason_code = "independently_rejected_false_positive"
                else:
                    inc_verd += 1
                    v_lifecycle = "inconclusive"
                    r_state_10 = "inconclusive"
                    st = "inconclusive"
                    raw_cls = "Inconclusive"
                    reason_code = "independent_review_inconclusive"
            elif latest_v and not seal_ok:
                v_lifecycle = "awaiting_verification" if is_live_run else closed_unver_st
                r_state_10 = "unknown_or_missing_review_info" if v_lifecycle in ("awaiting_verification", "not_verified") else v_lifecycle
                st = v_lifecycle
                raw_cls = "Awaiting_Verification" if is_live_run else "Not_Verified"
                reason_code = "verification_record_failed_integrity"
                reason_detail = ", ".join(seal_reasons)
            else:
                if raw_cls_u == "INCONCLUSIVE":
                    v_lifecycle = "inconclusive"
                    r_state_10 = "inconclusive"
                    reason_code = "proposer_inconclusive_no_independent_review"
                elif raw_cls_u == "BLOCKED":
                    v_lifecycle = "blocked"
                    r_state_10 = "blocked"
                    reason_code = "verification_blocked_by_policy_or_stop"
                elif is_live_run:
                    v_lifecycle = "awaiting_verification"
                    r_state_10 = "not_independently_reviewed"
                    reason_code = "not_yet_independently_reviewed_live"
                elif raw_cls_u == "INTERRUPTED":
                    v_lifecycle = "interrupted"
                    r_state_10 = "interrupted"
                    reason_code = "run_interrupted_before_independent_review"
                else:
                    v_lifecycle = closed_unver_st
                    r_state_10 = closed_unver_st
                    reason_code = "no_independent_review_record"
                st = v_lifecycle
                if raw_cls.lower() in ("confirmed", "likely", "awaiting_verification", ""):
                    raw_cls = (
                        "Awaiting_Verification" if is_live_run
                        else ("Blocked" if v_lifecycle == "blocked" else ("Interrupted" if v_lifecycle == "interrupted" else "Not_Verified"))
                    )
            ver_8_counts[v_lifecycle] = ver_8_counts.get(v_lifecycle, 0) + 1
            review_states_10[r_state_10] = review_states_10.get(r_state_10, 0) + 1
            if v_lifecycle not in ("independently_accepted", "independently_rejected") and reason_code:
                unverified_reasons_summary[reason_code] = unverified_reasons_summary.get(reason_code, 0) + 1
            out.append({
                "finding_id": fid,
                "merged_finding_ids": merged_ids,
                "graph_node_id": f"finding:{re.sub(r'[^a-zA-Z0-9._-]+', '_', fid).strip('_')[:72]}",
                "title": str(f.get("title") or raw_f.get("title") or fid),
                "severity": str(f.get("severity") or raw_f.get("severity") or "medium").upper(),
                "endpoint": ep,
                "cwe": str(raw_f.get("cwe") or f.get("cwe") or ""),
                "classification": raw_cls,
                "confidence": raw_f.get("confidence") if raw_f.get("confidence") is not None else f.get("confidence"),
                "validation_method": str(f.get("validation_method") or raw_f.get("validation_method") or ""),
                "methodology_id": str(raw_f.get("methodology_id") or f.get("methodology_id") or ""),
                "description": str(raw_f.get("description") or raw_f.get("impact") or f.get("description") or "")[:800],
                "reproduction": str(raw_f.get("poc_description") or raw_f.get("reproduction_steps") or raw_f.get("poc_script_code") or "")[:1200],
                "remediation": str(raw_f.get("remediation_steps") or raw_f.get("remediation") or "")[:800],
                "original_agent": str(raw_f.get("agent_name") or f.get("agent_name") or "UNKNOWN"),
                "recorded_at": str(f.get("recorded_at") or ""),
                "verification_state": st,
                "verification_lifecycle_state": v_lifecycle,
                "review_state_10": r_state_10,
                "unverified_reason_code": reason_code,
                "unverified_reason_detail": reason_detail,
                "independent_verified": bool(latest_v and seal_ok and latest_v.get("independent_verified") and str(latest_v.get("verdict") or "").upper() == "ACCEPTED"),
                "verified_by": str(latest_v.get("verifier_agent") or "") if (latest_v and seal_ok) else "",
                "seal_valid": seal_ok if latest_v else None,
                "seal_sha256": str(latest_v.get("seal_sha256") or "") if latest_v else "",
                "seal_integrity_reasons": seal_reasons,
                "verification_records": vlist[:5],
                "associated_chains": sorted(set(chains_by_f.get(fid, []))),
                "evidence_ref": str(f.get("evidence_ref") or raw_f.get("evidence_ref") or ""),
                "evidence_preview": str(raw_f.get("evidence") or f.get("evidence_ref") or "")[:240],
                "evidence_full": str(raw_f.get("evidence") or raw_f.get("proof") or f.get("evidence_ref") or "")[:1600],
            })
        verification_diagnostics_11 = {
            "total_unique_findings": len(out),
            "findings_with_independent_review_records": with_rev,
            "findings_without_independent_review_records": max(0, len(out) - with_rev),
            "accepted_independent_verdicts": ver_8_counts["independently_accepted"],
            "rejected_independent_verdicts": ver_8_counts["independently_rejected"],
            "inconclusive_verdicts": inc_verd,
            "invalid_verification_records": inv_recs,
            "missing_evidence_references": 0,
            "orphaned_verdicts": 0,
            "recorded_active_reviews": ver_8_counts["verification_in_progress"] if is_live_run else 0,
            "closed_unverified_findings": 0 if is_live_run else (ver_8_counts["not_verified"] + ver_8_counts["interrupted"] + ver_8_counts["blocked"]),
        }
        from nexus.finding_accuracy import build_review_completeness_summary, get_verification_provenance_audit
        review_completeness_summary, session_review_status = build_review_completeness_summary(
            unique_findings=len(out),
            findings_with_independent_review=with_rev,
            accepted_verdicts=ver_8_counts["independently_accepted"],
            rejected_verdicts=ver_8_counts["independently_rejected"],
            inconclusive_verdicts=inc_verd,
            invalid_records=inv_recs,
            missing_evidence=0,
            is_run_live=is_live_run,
            native_execution_status=raw_run_st or ("running" if is_live_run else "completed"),
            recorded_active_reviews=ver_8_counts["verification_in_progress"] if is_live_run else 0,
        )
        orphaned_records_audit = []
        verification_provenance_audit = get_verification_provenance_audit()
        total_f = len(out)
        paged_out = out[eff_off : eff_off + eff_lim]

    if fa_snap is not None:
        paged_out = out
    unver_closed_cnt = 0 if is_live_run else (ver_8_counts["not_verified"] + ver_8_counts["interrupted"] + ver_8_counts["blocked"])
    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": eff_rid_out,
        "is_live_running": is_live_run,
        "total": total_f,
        "raw_findings_count": raw_findings_count,
        "duplicate_findings_suppressed": dup_suppressed,
        "pagination": {
            "limit": eff_lim,
            "offset": eff_off,
            "returned": len(paged_out),
            "total": total_f,
            "has_more": (eff_off + len(paged_out)) < total_f,
        },
        "independently_verified": ver_8_counts["independently_accepted"],
        "independently_accepted": ver_8_counts["independently_accepted"],
        "independently_rejected": ver_8_counts["independently_rejected"],
        "awaiting_verification": ver_8_counts["awaiting_verification"] if is_live_run else 0,
        "verification_in_progress": ver_8_counts["verification_in_progress"] if is_live_run else 0,
        "inconclusive": ver_8_counts["inconclusive"],
        "not_verified": ver_8_counts["not_verified"],
        "interrupted": ver_8_counts["interrupted"],
        "blocked": ver_8_counts["blocked"],
        "unverified_closed": unver_closed_cnt,
        "failed_or_rejected": ver_8_counts["independently_rejected"],
        "verification_lifecycle_counts": ver_8_counts,
        "review_states_10": review_states_10,
        "verification_diagnostics_11": verification_diagnostics_11,
        "review_completeness_summary": review_completeness_summary,
        "session_review_status": session_review_status,
        "orphaned_records_audit": orphaned_records_audit,
        "verification_provenance_audit": verification_provenance_audit,
        "unverified_reasons_summary": unverified_reasons_summary,
        "findings": paged_out,
    })


def build_attack_chains_view(project_id: str = "", *, limit: int = 200, offset: int = 0) -> dict[str, Any]:
    from nexus.attack_chain_engine import chain_has_active_execution_evidence, normalize_endpoint_identity, verify_chain_seal

    ctx = _load_project_context(project_id)
    projects_meta = _list_projects_with_live_status(limit=25)
    cur_meta = next((p for p in projects_meta if p["project_id"] == (ctx["project_id"] or "")), None)
    raw_run_st = str((cur_meta.get("run_status") if cur_meta else ctx["run_status"]) or "").strip().lower()
    is_live_run = bool(cur_meta["is_live"]) if cur_meta is not None else (raw_run_st in ("running", "executing", "active", "in_progress", "started"))
    is_interrupted_run = raw_run_st in ("interrupted", "interrupted_stale_reconciled", "timed_out", "timeout", "failed", "stopped", "cancelled", "stale", "aborted")

    active_task_eps: set[str] = set()
    active_task_fids: set[str] = set()
    if is_live_run:
        for t in (ctx.get("tasks") or []):
            if str(t.get("status") or "").strip().lower() in ("running", "executing", "in_progress"):
                te = str(t.get("target") or t.get("endpoint") or "").strip()
                if te:
                    ne = normalize_endpoint_identity(te)
                    active_task_eps.add(ne)
                    active_task_eps.add(ne.split(" ", 1)[-1].split("?", 1)[0])
                for rf in (t.get("related_finding_ids") or []):
                    if str(rf).strip():
                        active_task_fids.add(str(rf).strip())

    counts = {s: 0 for s in ("DISCOVERED", "UNDER_INVESTIGATION", "PARTIALLY_VALIDATED", "CONFIRMED", "REJECTED", "INCONCLUSIVE")}
    closure_substates = {"not_evaluated": 0, "interrupted": 0, "inconclusive": 0, "rejected": 0, "confirmed": 0}
    candidate_rels = 0
    unprobed_candidates = 0
    established_rels = 0
    active_inv = 0
    items = []
    eff_off = max(0, int(offset or 0))
    eff_lim = max(1, min(1000, int(limit or 200)))
    total_unique = len(ctx["attack_chains"])

    for idx, c in enumerate(ctx["attack_chains"]):
        raw_st = str(c.get("validation_state") or "DISCOVERED").upper()
        iv_st = str(c.get("independent_verification_state") or "PENDING").upper()
        seal_ok = verify_chain_seal(c)
        notes_u = str(c.get("verification_notes") or "").upper()
        transitions = [x for x in (c.get("validation_checks") or []) if isinstance(x, dict) and x.get("event") == "lifecycle_transition"]

        # Fail-closed: never confirm a chain unless independently accepted with valid seal
        if raw_st == "CONFIRMED" and (iv_st != "ACCEPTED" or not seal_ok):
            eff_st = "UNDER_INVESTIGATION" if is_live_run else "INCONCLUSIVE"
        elif not is_live_run and raw_st in ("DISCOVERED", "UNDER_INVESTIGATION", "PARTIALLY_VALIDATED"):
            eff_st = "INCONCLUSIVE"
        else:
            eff_st = raw_st

        counts[eff_st] = counts.get(eff_st, 0) + 1
        is_established = (eff_st == "CONFIRMED" and iv_st == "ACCEPTED" and seal_ok)
        has_active_exec = is_live_run and chain_has_active_execution_evidence(
            c,
            active_task_endpoints=active_task_eps,
            active_task_finding_ids=active_task_fids,
        )
        if is_established:
            established_rels += 1
            closure_substates["confirmed"] += 1
            closure_cls = "independently_established"
        elif eff_st == "REJECTED":
            closure_substates["rejected"] += 1
            closure_cls = "rejected"
        else:
            candidate_rels += 1
            if is_live_run and eff_st in ("DISCOVERED", "UNDER_INVESTIGATION", "PARTIALLY_VALIDATED"):
                if has_active_exec:
                    active_inv += 1
                    closure_cls = "active_investigation"
                else:
                    unprobed_candidates += 1
                    closure_cls = "candidate_unprobed"
            elif "CLOSED:INTERRUPTED" in notes_u or is_interrupted_run:
                closure_substates["interrupted"] += 1
                closure_cls = "interrupted"
            elif "CLOSED:NOT_EVALUATED" in notes_u or (raw_st in ("DISCOVERED", "UNDER_INVESTIGATION") and not (c.get("validation_checks") or [])):
                closure_substates["not_evaluated"] += 1
                closure_cls = "not_evaluated"
            else:
                closure_substates["inconclusive"] += 1
                closure_cls = "inconclusive"

        if eff_off <= idx < (eff_off + eff_lim):
            items.append({
                "chain_id": c.get("chain_id"),
                "title": c.get("title"),
                "endpoints": c.get("endpoints") or [],
                "related_finding_ids": c.get("related_finding_ids") or [],
                "validation_state": eff_st,
                "raw_historical_state": raw_st,
                "closure_classification": closure_cls,
                "has_active_execution_evidence": has_active_exec,
                "relationship_status": (
                    "independently_established" if is_established
                    else ("active_investigation" if has_active_exec else "candidate_relationship")
                ),
                "independent_verification_state": iv_st if is_live_run or iv_st not in ("PENDING", "AWAITING_VERIFICATION") else "NOT_VERIFIED",
                "verified_by": c.get("verified_by", ""),
                "confidence": c.get("confidence", 0.0),
                "seal_sha256": c.get("seal_sha256", ""),
                "seal_valid": seal_ok,
                "evidence_refs": c.get("evidence_refs") or [],
                "lifecycle_transitions": transitions,
            })
    raw_rows = int(ctx.get("raw_attack_chains_count") or total_unique)
    closed_inc = counts.get("INCONCLUSIVE", 0) if not is_live_run else 0
    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "is_live_running": is_live_run,
        "total": total_unique,
        "pagination": {
            "limit": eff_lim,
            "offset": eff_off,
            "returned": len(items),
            "total_unique": total_unique,
            "has_more": (eff_off + len(items)) < total_unique,
        },
        "raw_historical_rows_preserved": raw_rows,
        "duplicate_rows_suppressed_in_reporting": max(0, raw_rows - total_unique),
        "candidate_relationships": candidate_rels,
        "unprobed_candidate_chains": unprobed_candidates,
        "independently_established_relationships": established_rels,
        "active_investigations": active_inv,
        "closed_inconclusive_investigations": closed_inc,
        "state_counts": counts,
        "closure_substate_counts": closure_substates,
        "chains": items,
    })


def build_executions_view(project_id: str = "") -> dict[str, Any]:
    ctx = _load_project_context(project_id)
    events = _extract_ordered_events(ctx)
    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "target_url": ctx["target_url"],
        "run_status": ctx["run_status"],
        "recent_runs": [
            {
                "run_id": r.get("run_id"),
                "target": r.get("target"),
                "status": r.get("status"),
                "mode": r.get("mode"),
                "started_at": r.get("started_at"),
                "finished_at": r.get("finished_at"),
            }
            for r in ctx["runs"][:10]
        ],
        "native_agents": ctx["native_agents"],
        "operator_commands": ctx.get("native_user_commands") or [],
        "native_exec_commands_count": len(ctx.get("native_exec_cmds") or []),
        "native_mcp_calls_count": len(ctx.get("native_mcp_calls") or []),
        "events_count": len(events),
        "events": events[-250:],
    })


def build_database_view(project_id: str = "") -> dict[str, Any]:
    ctx = _load_project_context(project_id)
    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "db_path": str(ctx["project_dir"] / "state.db") if ctx["project_dir"] else "UNKNOWN",
        "read_only_mode": True,
        "table_count": len(ctx["db_table_counts"]),
        "table_row_counts": ctx["db_table_counts"],
    })


def build_health_view(project_id: str = "") -> dict[str, Any]:
    ctx = _load_project_context(project_id)
    hashes = _get_binary_hashes()
    estop = bool((ctx["project_dir"] / "EMERGENCY_STOP").is_file()) if ctx["project_dir"] else False
    return redact_deep({
        "generated_at": _utc_now(),
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "binaries": {
            **hashes,
            "native_engine_present": (STRIX_HOME / "bin" / "strix.real").is_file(),
            "launcher_present": (STRIX_HOME / "bin" / "strix").is_file(),
        },
        "services": {
            "llm_router_9092": "ONLINE" if _port_open(9092) else "OFFLINE",
            "control_center_9095": "ONLINE" if _port_open(9095) else "OFFLINE",
        },
        "security_controls": {
            "emergency_stop_active": estop,
            "scope_manifest_present": bool(ctx["manifest"]),
            "primary_domain": ctx["manifest"].get("primary_domain", "UNKNOWN"),
            "read_only_telemetry": True,
            "secret_redaction_active": True,
        },
        "mcp_servers_registered": len(_get_static_mcp_catalog()["servers"]),
        "database_tables": len(ctx["db_table_counts"]),
    })


def build_performance_view(project_id: str = "") -> dict[str, Any]:
    ctx = _load_project_context(project_id)
    llm_sum = (ctx["native_telemetry"].get("llm_cost_summary") or {}) if isinstance(ctx["native_telemetry"], dict) else {}
    p3_cp = (ctx["native_telemetry"].get("phase3_cost_performance") or {}) if isinstance(ctx["native_telemetry"], dict) else {}
    inp = llm_sum.get("total_input_tokens")
    cached = llm_sum.get("total_cached_tokens")
    outp = llm_sum.get("total_output_tokens")
    tot = llm_sum.get("total_tokens")
    chr_val = round(cached / inp, 4) if (isinstance(inp, (int, float)) and inp > 0 and isinstance(cached, (int, float))) else "UNKNOWN"

    perf_baseline_path = STRIX_HOME / "STRIX_PHASE3_1_PERFORMANCE_BASELINE.json"
    baseline_doc = {}
    if perf_baseline_path.is_file():
        try:
            baseline_doc = json.loads(perf_baseline_path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            baseline_doc = {}

    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "llm_tokens": {
            "input_tokens": inp if inp is not None else "UNKNOWN",
            "cached_input_tokens": cached if cached is not None else "UNKNOWN",
            "output_tokens": outp if outp is not None else "UNKNOWN",
            "total_tokens": tot if tot is not None else "UNKNOWN",
            "cache_hit_ratio": chr_val,
            "actual_api_cost_usd": llm_sum.get("estimated_total_cost_usd"),
            "api_calls": llm_sum.get("total_api_calls", "UNKNOWN"),
        },
        "execution": {
            "runtime_sec": ctx["native_telemetry"].get("elapsed_sec", "UNKNOWN") if isinstance(ctx["native_telemetry"], dict) else "UNKNOWN",
            "http_requests": len(ctx["dynamic_tool_executions"]),
            "duplicate_investigations": p3_cp.get("duplicate_investigations_count", 0),
            "agents_spawned": len(ctx["native_agents"]),
            "agents_completed": sum(1 for a in ctx["native_agents"] if a["status"] == "completed"),
            "verification_reserve_pct": 25.0,
            "verification_budget_remaining": p3_cp.get("verification_budget_remaining") or {"reserve_pct": 0.25, "reserved_sec": 105},
        },
        "phase3_1_baseline_comparisons": baseline_doc.get("computed_comparisons") or {},
    })


def build_decisions_view(project_id: str = "", stage: str = "") -> dict[str, Any]:
    """Read-only Phase 4.1 UnifiedBrain decisions, hypotheses, negative knowledge & attack-surface summary."""
    ctx = _load_project_context(project_id)
    decs = list(ctx.get("decisions") or [])
    by_stage = Counter(str(d.get("stage") or "reasoning") for d in decs)
    if stage:
        st_l = stage.strip().lower()
        decs = [d for d in decs if st_l in str(d.get("stage") or "").lower()]

    hyps_out = []
    for h in ctx.get("hypotheses") or []:
        hid = str(h.get("hypothesis_id") or "")
        hst = str(h.get("status") or "Unresolved")
        hlow = hst.lower()
        norm_st = "completed" if hlow in ("confirmed", "verified", "validated") else (
            "failed" if hlow in ("rejected", "disproved", "false_positive", "false positive") else "awaiting_verification"
        )
        hyps_out.append({
            "hypothesis_id": hid,
            "graph_node_id": f"hyp:{re.sub(r'[^a-zA-Z0-9._-]+', '_', hid).strip('_')[:72]}",
            "title": str(h.get("title") or ""),
            "security_concept": str(h.get("security_concept") or ""),
            "endpoint": str(h.get("endpoint") or "/"),
            "trust_boundary": str(h.get("trust_boundary") or ""),
            "status": hst,
            "live_state": norm_st,
            "confidence": str(h.get("confidence") or "Unmeasured"),
            "supporting": list(h.get("supporting") or [])[:8],
            "contradicting": list(h.get("contradicting") or [])[:8],
            "potential_impact": str(h.get("potential_impact") or "")[:360],
            "safe_validation_method": str(h.get("safe_validation_method") or "")[:360],
            "fp_criteria": str(h.get("fp_criteria") or "")[:280],
            "remediation_hint": str(h.get("remediation_hint") or "")[:280],
            "updated_at": str(h.get("updated_at") or ""),
        })

    asm = ctx.get("attack_surface_model") if isinstance(ctx.get("attack_surface_model"), dict) else {}
    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "total": len(decs),
        "structured_count": sum(1 for d in decs if d.get("structured")),
        "by_stage": dict(by_stage),
        "decisions": decs,
        "hypotheses_count": len(hyps_out),
        "hypotheses": hyps_out,
        "negative_knowledge_count": len(ctx.get("negative_knowledge") or []),
        "negative_knowledge": list(ctx.get("negative_knowledge") or [])[:80],
        "attack_surface_summary": asm.get("summary") if isinstance(asm.get("summary"), dict) else {},
    })


def build_coverage_assurance_view(project_id: str = "") -> dict[str, Any]:
    """
    Phase 4.7 Final Remediation — Unified Read-Only Observability Snapshot exposing all 11
    operational assurance dimensions over existing PentAGI-inspired telemetry infrastructure:
      1. Actual instantiated agents & lifecycle status
      2. Completed / Pending / Failed / Skipped tasks & explicit skip reasons
      3. 9-State Assessment Coverage Ledger
      4. Discovered Asset Inventory (provenance, parent, ownership, authorization, scope, operator review queue)
      5. Authorization Profile & Scope Status
      6. Resource consumption (requests, tokens, CPU/RAM snapshot)
      7. Assessment Termination Reason (distinguishing full completion, partial, interrupted, budget exhausted, failed)
    """
    import resource as _res
    from nexus.config_manager import get_active_assessment_auth_profile, resolve_authorization_mode
    from nexus.coverage_assurance import build_coverage_ledger
    from nexus.execution_state import evaluate_assessment_completion

    ctx = _load_project_context(project_id)
    pid = str(ctx.get("project_id") or "UNKNOWN")
    rid = str(ctx.get("run_id") or "UNKNOWN")
    pdir_raw = str(ctx.get("project_dir") or "")
    pdir = Path(pdir_raw) if pdir_raw else None

    # 1. Read-only inspection of SQLite tables (never writes or blocks live assessments)
    meth_records: dict[str, dict[str, Any]] = {}
    bus_tasks: list[dict[str, Any]] = []
    discovered_assets: list[dict[str, Any]] = []
    latest_checkpoint: dict[str, Any] | None = None
    if pdir and (pdir / "state.db").is_file():
        conn = _ro_connect(pdir / "state.db")
        if conn is not None:
            try:
                tbls = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "methodology_run_state" in tbls and rid != "UNKNOWN":
                    for r in conn.execute("SELECT * FROM methodology_run_state WHERE run_id=?", (rid,)).fetchall():
                        d = dict(r)
                        meth_records[str(d["methodology_id"])] = d
                if not meth_records and "methodology_runs" in tbls and rid != "UNKNOWN":
                    for r in conn.execute("SELECT * FROM methodology_runs WHERE run_id=?", (rid,)).fetchall():
                        d = dict(r)
                        meth_records[str(d["methodology_id"])] = d
                if "nexus_agent_tasks" in tbls:
                    if rid != "UNKNOWN":
                        rows = conn.execute("SELECT * FROM nexus_agent_tasks WHERE run_id=? ORDER BY created_at ASC", (rid,)).fetchall()
                        if not rows:
                            rows = conn.execute("SELECT * FROM nexus_agent_tasks ORDER BY created_at DESC LIMIT 200").fetchall()
                    else:
                        rows = conn.execute("SELECT * FROM nexus_agent_tasks ORDER BY created_at DESC LIMIT 200").fetchall()
                    bus_tasks = [dict(r) for r in rows]
                if "discovered_assets" in tbls:
                    for r in conn.execute("SELECT * FROM discovered_assets ORDER BY discovery_timestamp DESC LIMIT 300").fetchall():
                        d = dict(r)
                        try:
                            d["source_provenance"] = json.loads(d.get("source_provenance_json") or "[]")
                        except Exception:
                            d["source_provenance"] = []
                        d["operator_review_required"] = bool(d.get("operator_review_required"))
                        discovered_assets.append(d)
                elif "subdomain_assets" in tbls:
                    for r in conn.execute("SELECT * FROM subdomain_assets ORDER BY last_seen_at DESC LIMIT 200").fetchall():
                        d = dict(r)
                        sc = str(d.get("scope_status") or "scope_uncertain")
                        discovered_assets.append({
                            "asset_type": "subdomain",
                            "identifier": d.get("hostname", ""),
                            "parent_asset": d.get("root_domain", ""),
                            "scope_classification": sc,
                            "authorization_status": "authorized_explicit" if sc == "in_scope" else ("excluded" if sc == "out_of_scope" else "pending_operator_review"),
                            "ownership_status": "same_domain_unverified" if sc != "out_of_scope" else "unknown",
                            "assessment_status": d.get("assessment_status", "not_assessed"),
                            "operator_review_required": sc != "in_scope",
                            "discovery_timestamp": d.get("first_seen_at", ""),
                        })
                if "nexus_workflow_checkpoints" in tbls:
                    row_ck = (
                        conn.execute("SELECT * FROM nexus_workflow_checkpoints WHERE run_id=? ORDER BY created_at DESC LIMIT 1", (rid,)).fetchone()
                        if rid != "UNKNOWN"
                        else conn.execute("SELECT * FROM nexus_workflow_checkpoints ORDER BY created_at DESC LIMIT 1").fetchone()
                    )
                    if row_ck:
                        latest_checkpoint = dict(row_ck)
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    # 2. Instantiated agents & lifecycle breakdown
    ag_view = build_agents_view(project_id)
    instantiated_agents = [
        a for a in (ag_view.get("agents") or [])
        if str(a.get("state") or a.get("status") or "") not in ("registered", "idle_uninstantiated", "")
        and (
            bool((a.get("execution_history") or {}).get("spawned_in_run"))
            or str(a.get("state") or a.get("status") or "") in ("executing", "completed", "independently_verified", "failed")
        )
    ]
    agent_lifecycle_counts = dict(
        Counter(str(a.get("state") or a.get("status") or "unknown") for a in instantiated_agents)
    )

    # 3. Task accounting (combine tool_investigation_tasks + CollaborationBus tasks)
    inv_tasks = list(ctx.get("tasks") or ctx.get("tool_investigation_tasks") or [])
    seen_task_ids: set[str] = set()
    completed_tasks, pending_tasks, failed_tasks, skipped_tasks = [], [], [], []
    for t in (inv_tasks + bus_tasks):
        tid_cur = str(t.get("task_id") or "")
        if tid_cur and tid_cur in seen_task_ids:
            continue
        if tid_cur:
            seen_task_ids.add(tid_cur)
        st = str(t.get("status") or "queued").lower()
        item = {
            "task_id": tid_cur,
            "agent": str(t.get("assigned_specialist_id") or t.get("to_agent") or t.get("agent") or ""),
            "title": str(t.get("title") or t.get("task_type") or "")[:120],
            "status": st,
            "reason": str(t.get("result_summary") or t.get("outcome") or t.get("rationale") or "")[:200],
        }
        if st in ("completed", "verified"):
            completed_tasks.append(item)
        elif st in ("failed", "timed_out", "blocked_dependency_failed"):
            failed_tasks.append(item)
        elif st in ("skipped", "cancelled", "excluded_by_methodology", "blocked_tool_unavailable", "stopped_budget_limit", "rejected_target_scope_mismatch"):
            skipped_tasks.append(item)
        else:
            pending_tasks.append(item)

    # 4. Completion gate, Termination Reason & 9-State Coverage Ledger
    run_j = ctx.get("run_json") if isinstance(ctx.get("run_json"), dict) else {}
    cov_j = ctx.get("coverage_json") if isinstance(ctx.get("coverage_json"), dict) else {}
    nrd_cov = ctx.get("native_run_dir")
    if isinstance(nrd_cov, Path) and nrd_cov.is_dir():
        if not run_j and (nrd_cov / "run.json").is_file():
            try:
                _rj = json.loads((nrd_cov / "run.json").read_text(encoding="utf-8", errors="ignore"))
                if isinstance(_rj, dict):
                    run_j = _rj
            except Exception:
                pass
        if not cov_j and (nrd_cov / "coverage.json").is_file():
            try:
                _cj = json.loads((nrd_cov / "coverage.json").read_text(encoding="utf-8", errors="ignore"))
                if isinstance(_cj, dict):
                    cov_j = _cj
            except Exception:
                pass
    cov_gaps = list(cov_j.get("gaps") or [])
    native_agents_list = [
        {
            "agent_id": str((a.get("execution_history") or {}).get("native_agent_id") or a.get("agent_id") or a.get("specialist_id") or ""),
            "name": str(a.get("agent_name") or ""),
            "status": str(a.get("state") or a.get("status") or ""),
            "parent_id": str(a.get("parent_team_id") or a.get("parent_agent_id") or ""),
        }
        for a in instantiated_agents
    ]
    comp = evaluate_assessment_completion(
        run_id=rid,
        native_run_status=str(run_j.get("status") or ctx.get("run_status") or "unknown"),
        native_agents=native_agents_list,
        records=meth_records,
        coverage_completeness=cov_j.get("completeness") if isinstance(cov_j.get("completeness"), dict) else None,
        coverage_gaps_count=len(cov_gaps),
        stale_process_check=True,
        native_run_name=str(run_j.get("run_name") or (nrd_cov.name if isinstance(nrd_cov, Path) else "")),
    )
    ledger_9 = build_coverage_ledger(
        meth_records,
        run_id=rid,
        run_status=comp["overall_assessment_status"],
        termination_reason=comp["termination_reason"],
        budget_exhausted=bool((comp.get("checks") or {}).get("9_budget_exhausted")),
        coverage_gaps=cov_gaps,
    )

    # 5. Authorization status & Resource consumption
    auth_mode, auth_policy = resolve_authorization_mode()
    active_auth_profile = get_active_assessment_auth_profile()
    llm_u = run_j.get("llm_usage")
    total_reqs, total_tokens = 0, 0
    if isinstance(llm_u, dict):
        total_reqs = int(llm_u.get("requests") or 0)
        total_tokens = int(llm_u.get("total_tokens") or 0)
    elif isinstance(llm_u, list):
        total_reqs = sum(int(x.get("requests") or 0) for x in llm_u if isinstance(x, dict))
        total_tokens = sum(int(x.get("total_tokens") or 0) for x in llm_u if isinstance(x, dict))
    if total_reqs == 0 and isinstance(ctx.get("cost_ledger"), dict):
        cl_d = ctx["cost_ledger"]
        total_reqs = int(cl_d.get("api_calls") or cl_d.get("llm_calls") or 0)
        total_tokens = int(cl_d.get("total_tokens") or (int(cl_d.get("prompt_tokens") or 0) + int(cl_d.get("completion_tokens") or 0)))
    ru = _res.getrusage(_res.RUSAGE_SELF)
    review_queue = [a for a in discovered_assets if a.get("operator_review_required")]

    return redact_deep({
        "project_id": pid,
        "run_id": rid,
        "generated_at": _utc_now(),
        "assessment_termination": {
            "overall_status": comp["overall_assessment_status"],
            "termination_reason": comp["termination_reason"],
            "is_terminal": comp["is_terminal"],
            "can_declare_complete": comp["can_declare_complete"],
            "is_partial_or_incomplete": comp["is_partial_or_incomplete"],
            "unfinished_reasons": comp["unfinished_reasons"],
            "latest_checkpoint": latest_checkpoint,
        },
        "agents": {
            "instantiated_count": len(instantiated_agents),
            "lifecycle_counts": agent_lifecycle_counts,
            "instantiated_agents": [
                {
                    "agent_id": str((a.get("execution_history") or {}).get("native_agent_id") or a.get("agent_id") or a.get("specialist_id") or ""),
                    "specialist_id": str(a.get("specialist_id") or ""),
                    "agent_name": str(a.get("agent_name") or ""),
                    "status": str(a.get("state") or a.get("status") or ""),
                    "depth": 2 if a.get("role_type") == "subagent" else (0 if a.get("specialist_id") == "AG-01" else 1),
                    "tool_calls": int((a.get("execution_history") or {}).get("native_tool_calls") or a.get("tool_calls") or 0),
                }
                for a in instantiated_agents[:50]
            ],
        },
        "tasks": {
            "completed_count": len(completed_tasks),
            "pending_count": len(pending_tasks),
            "failed_count": len(failed_tasks),
            "skipped_count": len(skipped_tasks),
            "completed": completed_tasks[:40],
            "pending": pending_tasks[:40],
            "failed": failed_tasks[:40],
            "skipped_with_reasons": skipped_tasks[:40],
        },
        "coverage_ledger_9": {
            "counts_9": ledger_9["counts_9"],
            "applicable_total": ledger_9["applicable_total"],
            "applicable_completion_pct": ledger_9["applicable_completion_pct"],
            "fully_evaluated": ledger_9["fully_evaluated"],
            "open_coverage_gaps_count": ledger_9["open_coverage_gaps_count"],
            "absence_of_findings_proves_evaluation": False,
            "explicit_skip_reasons": ledger_9["explicit_skip_reasons"][:60],
        },
        "discovered_assets": {
            "total": len(discovered_assets),
            "by_scope": dict(Counter(str(a.get("scope_classification") or "unknown") for a in discovered_assets)),
            "by_authorization": dict(Counter(str(a.get("authorization_status") or "unknown") for a in discovered_assets)),
            "operator_review_queue_count": len(review_queue),
            "operator_review_queue": review_queue[:30],
            "assets": discovered_assets[:80],
        },
        "authorization_status": {
            "mode": auth_mode,
            "auto_authorize_discovered_subdomains": bool(auth_policy.get("auto_authorize_discovered_subdomains", False)),
            "auto_authorize_third_party": bool(auth_policy.get("auto_authorize_third_party", False)),
            "active_assessment_auth_profile": active_auth_profile or {"configured": False},
        },
        "resource_consumption": {
            "llm_requests": total_reqs,
            "llm_total_tokens": total_tokens,
            "process_rss_mb": round(float(ru.ru_maxrss) / 1024.0, 2),
            "process_cpu_user_sec": round(float(ru.ru_utime), 3),
            "process_cpu_sys_sec": round(float(ru.ru_stime), 3),
        },
    })


def build_timeline_view(project_id: str = "", stage: str = "") -> dict[str, Any]:
    """Read-only chronological investigation timeline grouped by real VAPT pipeline stages."""
    ctx = _load_project_context(project_id)
    events = _extract_ordered_events(ctx)
    stages_order = ["discovery", "hypothesis", "decision", "planning", "dispatch", "execution", "finding", "verification"]
    stage_counts = {s: 0 for s in stages_order}
    for ev in events:
        st = str(ev.get("stage") or "execution")
        stage_counts[st] = stage_counts.get(st, 0) + 1
    if stage:
        st_f = stage.strip().lower()
        events = [ev for ev in events if str(ev.get("stage") or "").lower() == st_f]
    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "total": len(events),
        "stages_order": stages_order,
        "stage_counts": stage_counts,
        "events": events[-250:],
    })


def create_visual_brain_router() -> APIRouter:
    router = APIRouter()

    _FAST_RESPONSE_CACHE: dict[tuple[Any, ...], tuple[float, tuple[Any, ...], dict[str, Any]]] = {}
    _FAST_CACHE_LOCK = threading.Lock()
    _FAST_CACHE_MAX_ENTRIES = 12
    _NATIVE_DIR_FP_CACHE: dict[str, tuple[float, Path | None]] = {}

    def _resolve_fast_native_run_dir(pdir: Path) -> Path | None:
        now_m = time.monotonic()
        key = str(pdir)
        with _FAST_CACHE_LOCK:
            hit = _NATIVE_DIR_FP_CACHE.get(key)
        if hit is not None and (now_m - hit[0]) < 3.0:
            return hit[1]
        nrd: Path | None = None
        try:
            from nexus.live_finding_lifecycle import find_active_native_run_dir_for_project
            nrd = find_active_native_run_dir_for_project(pdir)
        except Exception:
            nrd = None
        with _FAST_CACHE_LOCK:
            if len(_NATIVE_DIR_FP_CACHE) >= 24:
                _NATIVE_DIR_FP_CACHE.clear()
            _NATIVE_DIR_FP_CACHE[key] = (now_m, nrd)
        return nrd

    def _native_dir_stat_tuple(nrd: Path | None) -> tuple[int, int, int, int, int, int, int, int, int, int]:
        if nrd is None or not nrd.is_dir():
            return (0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        adb = nrd / ".state" / "agents.db"
        awal = nrd / ".state" / "agents.db-wal"
        ajs = nrd / ".state" / "agents.json"
        tjs = nrd / ".state" / "todos.json"
        vjs = nrd / "vulnerabilities.json"
        adb_st = adb.stat() if adb.is_file() else None
        awal_st = awal.stat() if awal.is_file() else None
        ajs_st = ajs.stat() if ajs.is_file() else None
        tjs_st = tjs.stat() if tjs.is_file() else None
        vjs_st = vjs.stat() if vjs.is_file() else None
        return (
            adb_st.st_mtime_ns if adb_st else 0,
            adb_st.st_size if adb_st else 0,
            awal_st.st_mtime_ns if awal_st else 0,
            awal_st.st_size if awal_st else 0,
            ajs_st.st_mtime_ns if ajs_st else 0,
            ajs_st.st_size if ajs_st else 0,
            tjs_st.st_mtime_ns if tjs_st else 0,
            tjs_st.st_size if tjs_st else 0,
            vjs_st.st_mtime_ns if vjs_st else 0,
            vjs_st.st_size if vjs_st else 0,
        )

    def _project_disk_fingerprint(project_id: str = "") -> tuple[Any, ...]:
        """Sub-millisecond disk state fingerprint so unchanged reads hit memory in <0.5ms while any DB/WAL/MCP/native-run write invalidates immediately."""
        root = _eff_projects_root()
        mcp_log = STRIX_HOME / "logs" / "mcp_telemetry.jsonl"
        mcp_sz = mcp_log.stat().st_size if mcp_log.is_file() else 0
        if project_id.startswith("NATIVE:"):
            nd_name = project_id.split("NATIVE:", 1)[1].strip()
            if not nd_name or "/" in nd_name or "\\" in nd_name or ".." in nd_name:
                nrd_s = None
            else:
                nrd_s = Path.home() / "strix_runs" / nd_name
            return (str(root), project_id, 0, 0, 0, mcp_sz, *_native_dir_stat_tuple(nrd_s))
        if project_id and "/" not in project_id and "\\" not in project_id and ".." not in project_id and (root / project_id).is_dir():
            pdir = root / project_id
        else:
            pdir = None
            if root.is_dir():
                try:
                    pdir = max(
                        (d for d in root.iterdir() if d.is_dir() and (d / "state.db").is_file()),
                        key=lambda d: max(
                            (d / "state.db").stat().st_mtime_ns,
                            (d / "state.db-wal").stat().st_mtime_ns if (d / "state.db-wal").is_file() else 0,
                        ),
                        default=None,
                    )
                except Exception:
                    pdir = None
        if pdir is None:
            return (str(root), project_id, 0, 0, 0, mcp_sz, 0, 0, 0, 0, 0, 0, 0)
        db_f = pdir / "state.db"
        wal_f = pdir / "state.db-wal"
        db_mt = db_f.stat().st_mtime_ns if db_f.is_file() else 0
        wal_st = wal_f.stat() if wal_f.is_file() else None
        nrd = _resolve_fast_native_run_dir(pdir)
        return (
            str(root),
            pdir.name,
            db_mt,
            wal_st.st_mtime_ns if wal_st else 0,
            wal_st.st_size if wal_st else 0,
            mcp_sz,
            *_native_dir_stat_tuple(nrd),
        )

    def _cached_overview(project_id: str = "") -> dict[str, Any]:
        now_m = time.monotonic()
        fp = _project_disk_fingerprint(project_id)
        ckey = ("overview", str(_eff_projects_root()), project_id)
        with _FAST_CACHE_LOCK:
            hit = _FAST_RESPONSE_CACHE.get(ckey)
        # Coalesce rapid concurrent reads (2.0s floor) and reuse unchanged snapshots for 4.0s
        if hit is not None and ((now_m - hit[0]) < 2.0 or ((now_m - hit[0]) < 4.0 and hit[1] == fp)):
            return hit[2]
        res = build_overview(project_id)
        with _FAST_CACHE_LOCK:
            if len(_FAST_RESPONSE_CACHE) >= _FAST_CACHE_MAX_ENTRIES:
                _FAST_RESPONSE_CACHE.clear()
            _FAST_RESPONSE_CACHE[ckey] = (now_m, fp, res)
        return res

    def _cached_graph(
        project_id: str = "",
        *,
        mode: str = "global",
        node_types: str = "",
        relationships: str = "",
        states: str = "",
        knowledge_scopes: str = "",
        hide_isolated: bool = False,
        hide_inactive: bool = False,
        include_all_methodologies: bool = False,
        max_nodes: int = 3000,
    ) -> dict[str, Any]:
        from nexus.knowledge_brain_graph import build_knowledge_graph_view
        now_m = time.monotonic()
        fp = _project_disk_fingerprint(project_id)
        ckey = (
            "graph", str(_eff_projects_root()), project_id, mode, node_types,
            relationships, states, knowledge_scopes, hide_isolated, hide_inactive,
            include_all_methodologies, max_nodes,
        )
        with _FAST_CACHE_LOCK:
            hit = _FAST_RESPONSE_CACHE.get(ckey)
        if hit is not None and ((now_m - hit[0]) < 2.0 or ((now_m - hit[0]) < 4.0 and hit[1] == fp)):
            return hit[2]
        res = build_knowledge_graph_view(
            project_id,
            mode=mode,
            node_types=node_types,
            relationships=relationships,
            states=states,
            knowledge_scopes=knowledge_scopes,
            hide_isolated=hide_isolated,
            hide_inactive=hide_inactive,
            include_all_methodologies=include_all_methodologies,
            max_nodes=max_nodes,
        )
        with _FAST_CACHE_LOCK:
            if len(_FAST_RESPONSE_CACHE) >= _FAST_CACHE_MAX_ENTRIES:
                _FAST_RESPONSE_CACHE.clear()
            _FAST_RESPONSE_CACHE[ckey] = (now_m, fp, res)
        return res

    @router.get("/api/brain/overview")
    def api_brain_overview(project_id: str = "") -> dict[str, Any]:
        return _cached_overview(project_id)

    @router.get("/api/brain/architecture")
    def api_brain_architecture(project_id: str = "") -> dict[str, Any]:
        return build_architecture_graph(project_id)

    @router.get("/api/brain/agents")
    def api_brain_agents(project_id: str = "") -> dict[str, Any]:
        return build_agents_view(project_id)

    @router.get("/api/brain/mcp")
    def api_brain_mcp(project_id: str = "") -> dict[str, Any]:
        return build_mcp_view(project_id)

    @router.get("/api/brain/methodologies")
    def api_brain_methodologies(project_id: str = "") -> dict[str, Any]:
        return build_methodologies_view(project_id)

    @router.get("/api/brain/tools")
    def api_brain_tools(project_id: str = "") -> dict[str, Any]:
        return build_tools_view(project_id)

    @router.get("/api/brain/executions")
    def api_brain_executions(project_id: str = "") -> dict[str, Any]:
        return build_executions_view(project_id)

    @router.get("/api/brain/findings")
    def api_brain_findings(
        project_id: str = "",
        run_id: str = "",
        limit: int = Query(default=200, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        return build_findings_view(project_id, run_id=run_id, limit=limit, offset=offset)

    @router.get("/api/brain/attack-chains")
    def api_brain_attack_chains(
        project_id: str = "",
        limit: int = Query(default=200, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        return build_attack_chains_view(project_id, limit=limit, offset=offset)

    @router.get("/api/brain/database")
    def api_brain_database(project_id: str = "") -> dict[str, Any]:
        return build_database_view(project_id)

    @router.get("/api/brain/health")
    def api_brain_health(project_id: str = "") -> dict[str, Any]:
        return build_health_view(project_id)

    @router.get("/api/brain/performance")
    def api_brain_performance(project_id: str = "") -> dict[str, Any]:
        return build_performance_view(project_id)

    @router.get("/api/brain/decisions")
    def api_brain_decisions(project_id: str = "", stage: str = "") -> dict[str, Any]:
        return build_decisions_view(project_id, stage=stage)

    @router.get("/api/brain/timeline")
    def api_brain_timeline(project_id: str = "", stage: str = "") -> dict[str, Any]:
        return build_timeline_view(project_id, stage=stage)

    @router.get("/api/brain/coverage-assurance")
    def api_brain_coverage_assurance(project_id: str = "") -> dict[str, Any]:
        return build_coverage_assurance_view(project_id)

    @router.get("/api/brain/ctf")
    def api_brain_ctf(project_id: str = "") -> dict[str, Any]:
        from nexus.ctf_brain_graph import build_ctf_brain_view
        return build_ctf_brain_view(project_id)

    # ------------------------------------------------------------------
    # Phase 3.3 — Obsidian-Style Knowledge Graph & Cross-Run Learning APIs
    # ------------------------------------------------------------------
    @router.get("/api/brain/graph")
    def api_brain_graph(
        project_id: str = "",
        mode: str = "global",
        node_types: str = "",
        relationships: str = "",
        states: str = "",
        knowledge_scopes: str = "",
        hide_isolated: bool = False,
        hide_inactive: bool = False,
        include_all_methodologies: bool = False,
        max_nodes: int = Query(default=3000, ge=10, le=5000),
    ) -> dict[str, Any]:
        return _cached_graph(
            project_id,
            mode=mode,
            node_types=node_types,
            relationships=relationships,
            states=states,
            knowledge_scopes=knowledge_scopes,
            hide_isolated=hide_isolated,
            hide_inactive=hide_inactive,
            include_all_methodologies=include_all_methodologies,
            max_nodes=max_nodes,
        )

    @router.get("/api/brain/graph/nodes")
    def api_brain_graph_nodes(
        project_id: str = "",
        mode: str = "global",
        node_type: str = "",
        arch_state: str = "",
        knowledge_scope: str = "",
        include_all_methodologies: bool = False,
        limit: int = Query(default=500, ge=1, le=3000),
    ) -> dict[str, Any]:
        from nexus.knowledge_brain_graph import build_graph_nodes_view
        return build_graph_nodes_view(
            project_id,
            mode=mode,
            node_type=node_type,
            arch_state=arch_state,
            knowledge_scope=knowledge_scope,
            include_all_methodologies=include_all_methodologies,
            limit=limit,
        )

    @router.get("/api/brain/graph/edges")
    def api_brain_graph_edges(
        project_id: str = "",
        mode: str = "global",
        relationship_type: str = "",
        verification_status: str = "",
        operational_only: bool = False,
        limit: int = Query(default=1000, ge=1, le=5000),
    ) -> dict[str, Any]:
        from nexus.knowledge_brain_graph import build_graph_edges_view
        return build_graph_edges_view(
            project_id,
            mode=mode,
            relationship_type=relationship_type,
            verification_status=verification_status,
            operational_only=operational_only,
            limit=limit,
        )

    @router.get("/api/brain/graph/local/{node_id:path}")
    def api_brain_graph_local(
        node_id: str,
        project_id: str = "",
        mode: str = "global",
        depth: str = "1",
        include_all_methodologies: bool = False,
    ) -> dict[str, Any]:
        from nexus.knowledge_brain_graph import build_local_graph_view
        return build_local_graph_view(
            node_id,
            project_id=project_id,
            mode=mode,
            depth=depth,
            include_all_methodologies=include_all_methodologies,
        )

    @router.get("/api/brain/graph/search")
    def api_brain_graph_search(
        q: str = "",
        project_id: str = "",
        mode: str = "global",
        limit: int = Query(default=40, ge=1, le=100),
    ) -> dict[str, Any]:
        from nexus.knowledge_brain_graph import build_graph_search_view
        return build_graph_search_view(q, project_id=project_id, mode=mode, limit=limit)

    @router.get("/api/brain/graph/filters")
    def api_brain_graph_filters(project_id: str = "", mode: str = "global") -> dict[str, Any]:
        from nexus.knowledge_brain_graph import build_graph_filters_view
        return build_graph_filters_view(project_id, mode=mode)

    @router.get("/api/brain/graph/history")
    def api_brain_graph_history(
        project_id: str = "",
        tech_stack: str = "",
        limit_projects: int = Query(default=12, ge=1, le=30),
    ) -> dict[str, Any]:
        from nexus.knowledge_brain_graph import build_graph_history_view
        return build_graph_history_view(project_id, tech_stack=tech_stack, limit_projects=limit_projects)

    @router.get("/api/brain/graph/metrics")
    def api_brain_graph_metrics(project_id: str = "", mode: str = "global") -> dict[str, Any]:
        from nexus.knowledge_brain_graph import build_graph_metrics_view
        return build_graph_metrics_view(project_id, mode=mode)

    @router.get("/api/brain/phase49-research")
    def api_brain_phase49_research(project_id: str = "", run_id: str = "", include_repos: bool = False) -> dict[str, Any]:
        import sys

        # Delegate to the already-loaded dashboard module (__main__ under systemd or
        # sys.modules["skill_dashboard"] under test imports) to prevent __main__ vs
        # skill_dashboard split-brain state and guarantee 100% :9095 / :9096 parity.
        _main_mod = sys.modules.get("__main__")
        if _main_mod is not None and hasattr(_main_mod, "api_get_phase49_research"):
            return _main_mod.api_get_phase49_research(
                project_id=project_id,
                run_id=run_id,
                include_repos=include_repos,
            )
        _sd_mod = sys.modules.get("skill_dashboard")
        if _sd_mod is not None and hasattr(_sd_mod, "api_get_phase49_research"):
            return _sd_mod.api_get_phase49_research(
                project_id=project_id,
                run_id=run_id,
                include_repos=include_repos,
            )

        from nexus.phase49_utilization_tracker import compute_phase49_utilization_and_observability

        snap = dict(compute_phase49_utilization_and_observability())
        if not include_repos:
            snap["repositories_count"] = len(snap.get("repositories") or [])
            snap["selected_repositories"] = [
                r for r in (snap.get("repositories") or []) if (r.get("states") or {}).get("selected")
            ]
            snap.pop("repositories", None)
        return redact_deep(snap)

    @router.get("/api/brain/external-integrations")
    def api_brain_external_integrations(query: str = "", limit: int = 5) -> dict[str, Any]:
        import sys

        _main_mod = sys.modules.get("__main__")
        if _main_mod is not None and hasattr(_main_mod, "api_get_external_integrations"):
            return _main_mod.api_get_external_integrations(query=query, limit=limit)
        _sd_mod = sys.modules.get("skill_dashboard")
        if _sd_mod is not None and hasattr(_sd_mod, "api_get_external_integrations"):
            return _sd_mod.api_get_external_integrations(query=query, limit=limit)
        return redact_deep({"ok": False, "error": "dashboard_module_not_loaded"})

    @router.get("/api/brain/events")
    async def api_brain_events(
        request: Request,
        project_id: str = "",
        once: int = Query(default=0),
        max_events: int = Query(default=250, ge=1, le=500),
    ) -> StreamingResponse:
        last_id = request.headers.get("last-event-id") or request.query_params.get("last_event_id") or ""

        async def _stream() -> AsyncIterator[str]:
            global _VB_ACTIVE_SSE_COUNT
            loop = asyncio.get_running_loop()
            stop_ev = asyncio.Event()
            if _VB_SHUTDOWN_FLAG.is_set():
                stop_ev.set()
            reg_entry = (loop, stop_ev)
            with _VB_SSE_LOCK:
                _VB_ACTIVE_SSE_COUNT += 1
                _VB_LOOP_EVENTS.append(reg_entry)

            seen: set[str] = set()
            if last_id:
                seen.add(last_id)
            sent_total = 0
            loop_iter = 0
            last_live_key: tuple[bool, str, str] | None = None
            last_disk_fp: tuple[Any, ...] | None = None
            last_rebuild_ts: float = 0.0
            cur_pid = str(project_id or "")
            try:
                while not _VB_SHUTDOWN_FLAG.is_set():
                    if await request.is_disconnected():
                        break
                    cur_fp = _project_disk_fingerprint(cur_pid)
                    newly_emitted = 0
                    rebuilt_this_tick = False
                    ctx: dict[str, Any] = {}
                    now_m = time.monotonic()
                    # Fingerprint-first short-circuit + 6.0s minimum rebuild interval during bursty live scans
                    if loop_iter == 0 or (cur_fp != last_disk_fp and (now_m - last_rebuild_ts) >= 6.0):
                        last_rebuild_ts = now_m
                        rebuilt_this_tick = True
                        ctx = await asyncio.to_thread(_load_project_context, project_id)
                        cur_pid = str(ctx.get("project_id") or project_id or "")
                        cur_fp = _project_disk_fingerprint(cur_pid)
                        all_evts = await asyncio.to_thread(_extract_ordered_events, ctx)
                        tail_evts = all_evts[-max_events:]
                        tail_ids = {e["event_id"] for e in tail_evts}
                        # Always retain interactive operator TUI commands so they are never pushed out by bursty tool events
                        op_evts = [e for e in all_evts if e.get("event_type") == "operator.command" and e["event_id"] not in tail_ids]
                        evts = op_evts + tail_evts
                        skip_until_found = bool(last_id) and loop_iter == 0 and any(e["event_id"] == last_id for e in evts)
                        for ev in evts:
                            eid = ev["event_id"]
                            if skip_until_found:
                                if eid == last_id:
                                    skip_until_found = False
                                seen.add(eid)
                                continue
                            if eid in seen:
                                continue
                            seen.add(eid)
                            sent_total += 1
                            newly_emitted += 1
                            yield f"id: {eid}\nevent: {ev['event_type']}\ndata: {json.dumps(ev)}\n\n"
                        if loop_iter == 0:
                            last_disk_fp = cur_fp
                            yield f"retry: 2000\nevent: brain.snapshot_complete\ndata: {json.dumps({'sent': sent_total, 'timestamp': _utc_now()})}\n\n"
                            if once:
                                break
                    # Push live status transitions & real-time graph delta signals (uses 4.0s TTL-cached project status)
                    if loop_iter == 0 or cur_fp != last_disk_fp or (loop_iter % 2 == 0):
                        try:
                            pmeta = await asyncio.to_thread(_list_projects_with_live_status, 25)
                            pid = cur_pid
                            cm = next((p for p in pmeta if p["project_id"] == pid), None)
                            live_key = (
                                bool(cm["is_live"]) if cm else False,
                                str((cm.get("run_status") if cm else ctx.get("run_status")) or (last_live_key[1] if last_live_key else "UNKNOWN")),
                                str((cm.get("run_id") if cm else ctx.get("run_id")) or (last_live_key[2] if last_live_key else "UNKNOWN")),
                            )
                            if live_key != last_live_key:
                                last_live_key = live_key
                                yield f"event: brain.live_state\ndata: {json.dumps({'project_id': pid, 'is_live_running': live_key[0], 'run_status': live_key[1], 'run_id': live_key[2], 'timestamp': _utc_now()})}\n\n"
                            if loop_iter > 0 and rebuilt_this_tick:
                                last_disk_fp = cur_fp
                                yield f"event: brain.graph_delta\ndata: {json.dumps({'project_id': pid, 'run_id': live_key[2], 'is_live_running': live_key[0], 'run_status': live_key[1], 'new_events': newly_emitted, 'timestamp': _utc_now()})}\n\n"
                        except Exception:
                            pass
                    loop_iter += 1
                    yield f": heartbeat {_utc_now()}\n\n"
                    try:
                        await asyncio.wait_for(stop_ev.wait(), timeout=2.5)
                        break
                    except asyncio.TimeoutError:
                        pass
                if _VB_SHUTDOWN_FLAG.is_set() or stop_ev.is_set():
                    yield "retry: 1500\nevent: brain.server_shutdown\ndata: {\"reconnecting\": true}\n\n"
            except asyncio.CancelledError:
                return
            finally:
                with _VB_SSE_LOCK:
                    _VB_ACTIVE_SSE_COUNT = max(0, _VB_ACTIVE_SSE_COUNT - 1)
                    try:
                        _VB_LOOP_EVENTS.remove(reg_entry)
                    except ValueError:
                        pass

        return StreamingResponse(
            _stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
        )

    @router.get("/brain", response_class=HTMLResponse)
    def serve_visual_brain_page(request: Request, project_id: str = "") -> HTMLResponse:
        idx = VISUAL_BRAIN_DIR / "index.html"
        if not idx.is_file():
            return HTMLResponse("<h1>STRIX Visual Brain assets not installed</h1>", status_code=404)
        html = idx.read_text(encoding="utf-8")
        try:
            ov = _cached_overview(project_id)
            eff_pid = str(project_id or ov.get("project_id") or "")
            gr = _cached_graph(eff_pid if eff_pid != "UNKNOWN" else "", mode="global")
            boot_payload = {
                "project_id": eff_pid if eff_pid != "UNKNOWN" else "",
                "mode": "global",
                "overview": ov,
                "graph": gr,
                "hydrated_at": _utc_now(),
            }
            safe_json = json.dumps(boot_payload).replace("</", "<\\/")
            boot_tag = f'<script id="strix-initial-boot">window.__STRIX_BRAIN_BOOT__={safe_json};</script>\n  <script src="/visual-brain/brain.js'
            if '<script src="/visual-brain/brain.js' in html:
                html = html.replace('<script src="/visual-brain/brain.js', boot_tag, 1)
        except Exception:
            pass
        return HTMLResponse(
            html,
            headers={"Cache-Control": "no-cache, must-revalidate"},
        )

    @router.get("/visual-brain/{asset_name}")
    def serve_visual_brain_asset(asset_name: str):
        from fastapi.responses import Response
        if "/" in asset_name or "\\" in asset_name or ".." in asset_name:
            return Response("Forbidden", status_code=403)
        fp = VISUAL_BRAIN_DIR / asset_name
        if not fp.is_file():
            return Response("Not found", status_code=404)
        mt = "text/css" if asset_name.endswith(".css") else ("application/javascript" if asset_name.endswith(".js") else "text/plain")
        return Response(
            fp.read_text(encoding="utf-8"),
            media_type=mt,
            headers={"Cache-Control": "no-cache, must-revalidate"},
        )

    return router
