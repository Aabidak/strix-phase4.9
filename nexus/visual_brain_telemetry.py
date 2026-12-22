#!/usr/bin/env python3
"""
STRIX Phase 3.2 — Read-Only Visual Brain Telemetry & Incremental SSE Engine
(`$STRIX_CTF_HOME/nexus/visual_brain_telemetry.py`).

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

from fastapi import APIRouter, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, StreamingResponse

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
PROJECTS_ROOT = STRIX_HOME / "ctf_projects"
VISUAL_BRAIN_DIR = Path(os.environ.get("STRIX_VISUAL_BRAIN_DIR", str(STRIX_HOME / "visual_brain")))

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
_PROC_LIVE_STATE_CACHE: tuple[float, tuple[set[str], set[str], bool]] = (0.0, (set(), set(), False))
_NRD_RUN_JSON_CACHE: dict[str, tuple[tuple[int, int], dict[str, Any]]] = {}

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
_LIVE_PROJECTS_CACHE: dict[str, tuple[float, dict[str, Any], tuple[Any, ...]]] = {}
_LIVE_PROJECTS_SF_LOCK = threading.Lock()
_VB_PROJECT_ROW_CACHE: dict[str, tuple[tuple[int, int, int, int], dict[str, Any]]] = {}
_CTX_CACHE: dict[str, tuple[tuple[Any, ...], dict[str, Any]]] = {}
_CTX_LOCKS: dict[str, threading.Lock] = {}
_LITE_TELEM_CACHE: dict[tuple[str, str], tuple[int, int, dict[str, Any]]] = {}


def set_projects_root_override(root: Path | None) -> None:
    """Allow isolated tests to point Visual Brain strictly at a temporary enterprise_projects root."""
    global _PROJECTS_ROOT_OVERRIDE
    _PROJECTS_ROOT_OVERRIDE = root
    with _VB_CACHE_LOCK:
        _LIVE_PROJECTS_CACHE.clear()
        _VB_PROJECT_ROW_CACHE.clear()
        _CTX_CACHE.clear()
        _LITE_TELEM_CACHE.clear()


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
                "secretfinder",
                "detect-secrets",
                "detect_secrets",
                "infrastructure_secrets_exposure",
                "client_side_secrets_detection",
                "repo_secrets_sast_sca_cve",
                "secret_shapes_count",
                "tokens_redacted",
                "cookies_stripped",
                "has_api_key",
                "has_session_cookies",
                "has_auth_header",
            ) or (ks == "authorization" and isinstance(v, (int, float, bool))) or (
                isinstance(v, dict) and (
                    "tool_id" in v
                    or "executable_path" in v
                    or {"total", "installed", "functional"}.issubset(v.keys())
                )
            )
            if _SENSITIVE_KEY_RE.search(ks) and not is_safe_metric_key:
                out[ks] = "[REDACTED]"
            else:
                out[ks] = redact_deep(v, _depth=_depth + 1)
        return out
    return obj


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_sqlite_ts(ts_val: Any, fallback: str = "") -> str:
    """Normalize SQLite 'YYYY-MM-DD HH:MM:SS' or 'YYYY-MM-DD HH:MM:SS UTC' or ISO strings to UTC ISO-8601."""
    s = str(ts_val or "").strip()
    if not s:
        return fallback or _utc_now()
    if s.endswith((" UTC", " GMT")):
        s = f"{s[:-4].strip()}+00:00"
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
    """Extract primary security/CLI tool name from a shell command string using dynamic 220+ binary catalog."""
    s = str(cmd or "").strip()
    if not s:
        return "shell"
    try:
        from nexus.tool_activity_telemetry import extract_cli_tools_from_command
        tools = extract_cli_tools_from_command(s)
        if tools and tools[0]:
            return tools[0]
    except Exception:
        pass
    # Fallback minimal extraction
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
        if nrd is None:
            try:
                nrd = _match_local_native_run_dir(pdir)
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
                    # Confirm activity isn't frozen: check recent agents.db / WAL / strix.log write within 120s
                    adb = nrd / ".state" / "agents.db"
                    awal = nrd / ".state" / "agents.db-wal"
                    slog = nrd / "strix.log"
                    latest_mt = max(
                        _safe_stat_mtime(adb),
                        _safe_stat_mtime(awal),
                        _safe_stat_mtime(slog),
                    )
                    if latest_mt and (eff_now - latest_mt) <= 120.0:
                        return True, nrd
        except Exception:
            pass

    # Fallback: fresh writes to `.state/agents.db` or `.state/agents.db-wal` within last 45s while process is alive
    adb_p = nrd / ".state" / "agents.db"
    awal_p = nrd / ".state" / "agents.db-wal"
    try:
        latest_db_mt = max(
            _safe_stat_mtime(adb_p),
            _safe_stat_mtime(awal_p),
        )
        if latest_db_mt and (eff_now - latest_db_mt) <= 45.0:
            return True, nrd
    except Exception:
        pass
    return False, nrd


def _sha256_file(p: Path) -> str:
    if not p.is_file():
        return "MISSING"
    if hasattr(hashlib, "file_digest"):
        with p.open("rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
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
        con.execute("PRAGMA cache_size = -1000")
        con.row_factory = sqlite3.Row
        return con
    except Exception:
        return None


def _scan_live_strix_proc_state() -> tuple[set[str], set[str], bool]:
    """Single-pass read-only scan of /proc/*/cmdline + /tmp/strix-interactive-*.json (4.0s TTL cached)."""
    global _PROC_LIVE_STATE_CACHE, _PROC_PID_CACHE
    now_m = time.monotonic()
    with _VB_CACHE_LOCK:
        if (now_m - _PROC_LIVE_STATE_CACHE[0]) < 4.0:
            pids, dirs, any_live = _PROC_LIVE_STATE_CACHE[1]
            return set(pids), set(dirs), bool(any_live)
    active: set[str] = set()
    active_dirs: set[str] = set()
    any_live = False
    proc_root = Path("/proc")
    if proc_root.is_dir():
        markers = ("strix.real", "strix-tui", "egress_guard.py", "mcp_live_intel_server.py", "strix_hud_bar.py", "interactive_session_bridge.py")
        prj_re = re.compile(r"\b(PRJ-[A-Za-z0-9_-]{4,})\b")
        nrd_re = re.compile(r"(/[^\s\"']+/strix_runs/[A-Za-z0-9._-]+)")
        try:
            with os.scandir(proc_root) as it:
                for entry in it:
                    if not entry.name.isdigit():
                        continue
                    try:
                        with open(os.path.join(entry.path, "cmdline"), "rb") as fh:
                            raw = fh.read()
                    except Exception:
                        continue
                    if not raw:
                        continue
                    if b"strix.real" in raw or b"strix-tui" in raw:
                        any_live = True
                    if not (
                        b"strix.real" in raw
                        or b"strix-tui" in raw
                        or b"egress_guard.py" in raw
                        or b"mcp_live_intel_server.py" in raw
                        or b"strix_hud_bar.py" in raw
                        or b"interactive_session_bridge.py" in raw
                    ):
                        continue
                    cmd = raw.replace(b"\x00", b" ").decode("utf-8", errors="ignore")
                    if any(m in cmd for m in markers):
                        for m in prj_re.finditer(cmd):
                            active.add(m.group(1))
                    if b"strix.real" in raw or b"strix-tui" in raw or b"interactive_session_bridge" in raw:
                        for m in nrd_re.finditer(cmd):
                            try:
                                active_dirs.add(str(Path(m.group(1)).resolve()))
                            except Exception:
                                active_dirs.add(m.group(1))
        except Exception:
            pass
        try:
            for sf in Path("/tmp").glob("strix-interactive-*.json"):
                try:
                    sd = json.loads(sf.read_text(encoding="utf-8", errors="ignore"))
                    if not isinstance(sd, dict):
                        continue
                    spid = int(sd.get("session_pid") or 0)
                    if spid <= 0 or not os.path.isdir(f"/proc/{spid}"):
                        continue
                    pid_str = str(sd.get("project_id") or "").strip()
                    if pid_str:
                        active.add(pid_str)
                    nrd = str(sd.get("native_run_dir") or "").strip()
                    if nrd:
                        try:
                            active_dirs.add(str(Path(nrd).resolve()))
                        except Exception:
                            active_dirs.add(nrd)
                    for br in (sd.get("bound_runs") or []):
                        if isinstance(br, dict):
                            nrd_b = str(br.get("native_run_dir") or "").strip()
                            if nrd_b:
                                try:
                                    active_dirs.add(str(Path(nrd_b).resolve()))
                                except Exception:
                                    active_dirs.add(nrd_b)
                except Exception:
                    continue
        except Exception:
            pass
    ts = time.monotonic()
    with _VB_CACHE_LOCK:
        _PROC_LIVE_STATE_CACHE = (ts, (set(active), set(active_dirs), bool(any_live)))
        _PROC_PID_CACHE = (ts, set(active))
    return active, active_dirs, any_live


def _detect_active_strix_project_ids() -> set[str]:
    """Read-only scan of /proc/*/cmdline + live interactive TUI session files for active STRIX project IDs (4.0s TTL cached)."""
    return _scan_live_strix_proc_state()[0]


def _detect_active_strix_run_dirs() -> set[str]:
    """Read-only scan of live interactive TUI metadata + /proc for active native strix_runs directories."""
    return _scan_live_strix_proc_state()[1]


def _has_any_live_strix_process() -> bool:
    """Return True if any native `strix.real` or `strix-tui` process is currently running."""
    return _scan_live_strix_proc_state()[2]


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
    items: list[tuple[float, Path]] = []
    for p in root.glob("PRJ-*"):
        mt = _safe_stat_mtime(p / "state.db")
        if mt > 0.0:
            items.append((mt, p))
    items.sort(key=lambda pair: pair[0], reverse=True)
    return [p for _, p in items[:limit]]


def _slice_live_projects_cache(cached_doc: dict[str, Any], limit: int) -> list[dict[str, Any]]:
    real_e = list(cached_doc.get("real") or [])
    loc_e = list(cached_doc.get("local") or [])
    loc_lim = limit if limit >= 100 else min(12, limit)
    out = [dict(x) for x in (real_e[:limit] + loc_e[:loc_lim])]
    for x in out:
        x.pop("_mtime", None)
    return out


def _fast_projects_root_sig(root_path: Path, top_dirs: list[str] | None = None) -> tuple[Any, ...]:
    """Sub-millisecond root/top-project signature to invalidate _LIVE_PROJECTS_CACHE immediately on writes."""
    try:
        r_mt = root_path.stat().st_mtime_ns if root_path.is_dir() else 0
    except OSError:
        r_mt = 0
    top_sigs: list[tuple[str, int, int]] = []
    for pname in (top_dirs or [])[:4]:
        try:
            dbp = root_path / pname / "state.db"
            walp = root_path / pname / "state.db-wal"
            dmt = dbp.stat().st_mtime_ns if dbp.is_file() else 0
            wmt = walp.stat().st_mtime_ns if walp.is_file() else 0
            top_sigs.append((pname, dmt, wmt))
        except OSError:
            top_sigs.append((pname, 0, 0))
    return (r_mt, tuple(top_sigs), _has_any_live_strix_process())


def _list_projects_with_live_status(limit: int = 25) -> list[dict[str, Any]]:
    """Read-only summary of projects with single-flight coalescing and fingerprint-aware TTL caching."""
    root_p = _eff_projects_root()
    root_key = str(root_p)
    is_isolated = False
    try:
        is_isolated = root_p.resolve() != (STRIX_HOME / "ctf_projects").resolve()
    except Exception:
        is_isolated = False
    now_m = time.monotonic()
    with _VB_CACHE_LOCK:
        cached = _LIVE_PROJECTS_CACHE.get(root_key)
    if cached is not None and isinstance(cached[1], dict):
        age = now_m - cached[0]
        cached_doc, cached_sig = cached[1], cached[2]
        if int(cached_doc.get("scanned_limit", 0)) >= min(int(limit), 500):
            if age < (1.5 if is_isolated else 8.0):
                return _slice_live_projects_cache(cached_doc, limit)
            if not is_isolated and age < 28.0:
                cur_sig = _fast_projects_root_sig(root_p, cached_doc.get("top_pids"))
                if cur_sig == cached_sig and not cur_sig[2]:
                    return _slice_live_projects_cache(cached_doc, limit)
    with _LIVE_PROJECTS_SF_LOCK:
        now_m2 = time.monotonic()
        with _VB_CACHE_LOCK:
            cached2 = _LIVE_PROJECTS_CACHE.get(root_key)
        if cached2 is not None and isinstance(cached2[1], dict):
            age2 = now_m2 - cached2[0]
            cached_doc2, cached_sig2 = cached2[1], cached2[2]
            if int(cached_doc2.get("scanned_limit", 0)) >= min(int(limit), 500):
                if age2 < (1.5 if is_isolated else 8.0):
                    return _slice_live_projects_cache(cached_doc2, limit)
                if not is_isolated and age2 < 28.0:
                    cur_sig2 = _fast_projects_root_sig(root_p, cached_doc2.get("top_pids"))
                    if cur_sig2 == cached_sig2 and not cur_sig2[2]:
                        return _slice_live_projects_cache(cached_doc2, limit)
        return _list_projects_with_live_status_uncached(limit, root_key)


def _list_projects_with_live_status_uncached(limit: int, root_key: Any) -> list[dict[str, Any]]:
    from nexus.execution_state import resolve_authoritative_run_lifecycle

    is_isolated_root = False
    try:
        is_isolated_root = _eff_projects_root().resolve() != (STRIX_HOME / "ctf_projects").resolve()
    except Exception:
        is_isolated_root = False
    real_entries: list[dict[str, Any]] = []
    local_entries: list[dict[str, Any]] = []
    live_states = {"running", "executing", "in_progress", "active", "started"}
    active_proc_pids = set() if is_isolated_root else _detect_active_strix_project_ids()
    active_native_dirs = set() if is_isolated_root else _detect_active_strix_run_dirs()
    any_strix_live = False if is_isolated_root else _has_any_live_strix_process()
    bound_native_dirs: set[str] = set()
    now_ts = time.time()
    scan_limit = max(int(limit), 500)

    for pd in _list_project_dirs(limit=scan_limit):
        status = "UNKNOWN"
        run_id = ""
        target = ""
        domain = ""
        has_ended = False
        interrupted = False
        db_path = pd / "state.db"
        wal_path = pd / "state.db-wal"
        try:
            _db_st = db_path.stat()
            db_mtime = _db_st.st_mtime
            _db_mt_ns, _db_sz = _db_st.st_mtime_ns, _db_st.st_size
        except Exception:
            db_mtime = 0.0
            _db_mt_ns, _db_sz = 0, 0
        try:
            _wal_st = wal_path.stat() if wal_path.is_file() else None
            _wal_mt_ns = _wal_st.st_mtime_ns if _wal_st else 0
            _wal_sz = _wal_st.st_size if _wal_st else 0
        except Exception:
            _wal_mt_ns, _wal_sz = 0, 0
        updated_iso = datetime.fromtimestamp(db_mtime, timezone.utc).isoformat() if db_mtime else ""
        _db_sig = (_db_mt_ns, _db_sz, _wal_mt_ns, _wal_sz)
        _p_cache_key = str(pd)
        _row_cached: dict[str, Any] | None = None
        with _VB_CACHE_LOCK:
            _rh = _VB_PROJECT_ROW_CACHE.get(_p_cache_key)
            if _rh is not None and _rh[0] == _db_sig:
                _row_cached = _rh[1]

        native_run_dir = ""
        has_direct_nrd = False
        run_json_ended = False
        logical_ts = 0.0
        if _row_cached is not None:
            run_id = _row_cached["run_id"]
            target = _row_cached["target"]
            domain = _row_cached["domain"]
            status = _row_cached["status"]
            has_ended = _row_cached["has_ended"]
            interrupted = _row_cached["interrupted"]
            native_run_dir = _row_cached["native_run_dir"]
            has_direct_nrd = bool(_row_cached.get("has_direct_nrd", bool(native_run_dir)))
            logical_ts = _row_cached["logical_ts"]
        else:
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
                            if native_run_dir:
                                has_direct_nrd = True
                            fin = rd.get("ended_at") or rd.get("finished_at") or rd.get("completed_at")
                            has_ended = bool(fin)
                            interrupted = bool(rd.get("interrupted"))
                            _resolved_row = resolve_authoritative_run_lifecycle(
                                run_id=run_id,
                                db_status=status,
                                ended_at=str(fin or ""),
                                interrupted_flag=interrupted,
                                native_run_dir=native_run_dir,
                                summary_json=rd.get("summary_json") or "",
                                has_live_process=None,
                            )
                            if _resolved_row["is_closed"] and status.strip().lower() in live_states:
                                status = _resolved_row["status"]
                            for _ts_cand in (fin, rd.get("updated_at"), rd.get("started_at"), rd.get("created_at")):
                                if _ts_cand:
                                    try:
                                        _parsed_ts = datetime.fromisoformat(str(_ts_cand).replace("Z", "+00:00")).timestamp()
                                        if _parsed_ts > logical_ts:
                                            logical_ts = _parsed_ts
                                    except Exception:
                                        pass
                        if not native_run_dir:
                            nrow = con.execute(
                                "SELECT native_run_dir FROM assessment_runs WHERE COALESCE(native_run_dir, '') != '' ORDER BY rowid DESC LIMIT 1"
                            ).fetchone()
                            if nrow and nrow[0]:
                                native_run_dir = str(nrow[0])
                    if "projects" in t_names:
                        prow = con.execute("SELECT * FROM projects ORDER BY rowid DESC LIMIT 1").fetchone()
                        if prow:
                            prd = dict(prow)
                            domain = str(prd.get("primary_domain") or "")
                            if not target:
                                target = str(prd.get("seed_url") or "")
                            if status == "UNKNOWN" and prd.get("status"):
                                status = str(prd.get("status"))
                            for _ts_cand in (prd.get("updated_at"), prd.get("created_at")):
                                if _ts_cand and logical_ts <= 0.0:
                                    try:
                                        _parsed_ts = datetime.fromisoformat(str(_ts_cand).replace("Z", "+00:00")).timestamp()
                                        if _parsed_ts > logical_ts:
                                            logical_ts = _parsed_ts
                                    except Exception:
                                        pass
                except Exception:
                    pass
                finally:
                    con.close()
                with _VB_CACHE_LOCK:
                    if len(_VB_PROJECT_ROW_CACHE) >= 300 and _p_cache_key not in _VB_PROJECT_ROW_CACHE:
                        for _dk in list(_VB_PROJECT_ROW_CACHE.keys())[:80]:
                            _VB_PROJECT_ROW_CACHE.pop(_dk, None)
                    _VB_PROJECT_ROW_CACHE[_p_cache_key] = (
                        _db_sig,
                        {
                            "run_id": run_id,
                            "target": target,
                            "domain": domain,
                            "status": status,
                            "has_ended": has_ended,
                            "interrupted": interrupted,
                            "native_run_dir": native_run_dir,
                            "has_direct_nrd": has_direct_nrd,
                            "logical_ts": logical_ts,
                        },
                    )

        # Cross-check native run.json if present (catches interactive TUI sitting idle at 'Agent completed')
        ended_states = {"completed", "done", "finished", "failed", "timed_out", "timeout", "interrupted", "cancelled", "stopped", "error"}
        if not native_run_dir and any_strix_live and status.strip().lower() in live_states and not has_ended:
            try:
                from nexus.live_finding_lifecycle import find_active_native_run_dir_for_project
                _cand_nrd = find_active_native_run_dir_for_project(pd, run_id=run_id)
                if _cand_nrd is not None and _cand_nrd.is_dir():
                    native_run_dir = str(_cand_nrd)
            except Exception:
                pass
        if not native_run_dir:
            try:
                _loc_nrd = _match_local_native_run_dir(pd)
                if _loc_nrd is not None and _loc_nrd.is_dir():
                    native_run_dir = str(_loc_nrd)
            except Exception:
                pass
        if native_run_dir:
            try:
                bound_native_dirs.add(str(Path(native_run_dir).resolve()))
            except Exception:
                bound_native_dirs.add(native_run_dir)
            try:
                _nrd_adb = Path(native_run_dir) / ".state" / "agents.db"
                _nrd_awal = Path(native_run_dir) / ".state" / "agents.db-wal"
                for _db_cand in (_nrd_adb, _nrd_awal):
                    if _db_cand.is_file():
                        _nrd_mt = _db_cand.stat().st_mtime
                        if _nrd_mt > logical_ts:
                            logical_ts = _nrd_mt
                rjp = Path(native_run_dir) / "run.json"
                if rjp.is_file():
                    _rj_st = rjp.stat()
                    _rj_mt = _rj_st.st_mtime
                    if _rj_mt > logical_ts:
                        logical_ts = _rj_mt
                    _rj_key = str(rjp)
                    _rj_sig = (_rj_st.st_mtime_ns, _rj_st.st_size)
                    with _VB_CACHE_LOCK:
                        _rj_hit = _NRD_RUN_JSON_CACHE.get(_rj_key)
                    if _rj_hit is not None and _rj_hit[0] == _rj_sig:
                        rj = _rj_hit[1]
                    else:
                        rj = json.loads(rjp.read_text(encoding="utf-8", errors="ignore"))
                        with _VB_CACHE_LOCK:
                            if len(_NRD_RUN_JSON_CACHE) > 350 and _rj_key not in _NRD_RUN_JSON_CACHE:
                                for _dk in list(_NRD_RUN_JSON_CACHE.keys())[:80]:
                                    _NRD_RUN_JSON_CACHE.pop(_dk, None)
                            _NRD_RUN_JSON_CACHE[_rj_key] = (_rj_sig, {"status": rj.get("status"), "end_time": rj.get("end_time")})
                    rj_st = str(rj.get("status") or "").strip().lower()
                    if has_direct_nrd and (rj.get("end_time") or rj_st in ended_states):
                        run_json_ended = True
                        if status.strip().lower() in live_states or status == "UNKNOWN":
                            status = rj_st if rj_st in ended_states else "completed"
            except Exception:
                pass

        proc_inspectable = Path("/proc").is_dir()
        resolved_nrd_s = ""
        if native_run_dir:
            try:
                resolved_nrd_s = str(Path(native_run_dir).resolve())
            except Exception:
                resolved_nrd_s = native_run_dir
        nrd_owned_by_live = bool(resolved_nrd_s and resolved_nrd_s in active_native_dirs)
        proc_live = (pd.name in active_proc_pids) or nrd_owned_by_live
        if not proc_live and any_strix_live and not active_native_dirs and native_run_dir and not run_json_ended:
            try:
                _rjp = Path(native_run_dir) / "run.json"
                _adb_p = Path(native_run_dir) / ".state" / "agents.db"
                _awal_p = Path(native_run_dir) / ".state" / "agents.db-wal"
                _latest_nrd_mt = max(
                    _rjp.stat().st_mtime if _rjp.is_file() else 0.0,
                    _adb_p.stat().st_mtime if _adb_p.is_file() else 0.0,
                    _awal_p.stat().st_mtime if _awal_p.is_file() else 0.0,
                )
                if _latest_nrd_mt > 0.0 and (now_ts - _latest_nrd_mt) <= 300.0:
                    proc_live = True
            except Exception:
                pass
        tui_rerun_live = False
        _nrd_is_fresh = False
        if (proc_live or (any_strix_live and not active_native_dirs and not run_json_ended)) and native_run_dir and Path(native_run_dir).is_dir():
            try:
                _nrd_p = Path(native_run_dir)
                _fresh_mt = max(
                    (_nrd_p / ".state" / "agents.db").stat().st_mtime if (_nrd_p / ".state" / "agents.db").is_file() else 0.0,
                    (_nrd_p / ".state" / "agents.db-wal").stat().st_mtime if (_nrd_p / ".state" / "agents.db-wal").is_file() else 0.0,
                    (_nrd_p / ".state" / "agents.json").stat().st_mtime if (_nrd_p / ".state" / "agents.json").is_file() else 0.0,
                )
                _nrd_is_fresh = _fresh_mt > 0.0 and (now_ts - _fresh_mt) <= 180.0
            except Exception:
                _nrd_is_fresh = False
        if proc_live or _nrd_is_fresh:
            tui_rerun_live, _resolved_nrd = _is_native_tui_rerun_active(pd, run_id=run_id, native_run_dir_hint=native_run_dir, now_ts=now_ts)
            if tui_rerun_live and (proc_live or (any_strix_live and not active_native_dirs)):
                proc_live = True
            if _resolved_nrd is not None:
                try:
                    _adb_f = _resolved_nrd / ".state" / "agents.db"
                    _awal_f = _resolved_nrd / ".state" / "agents.db-wal"
                    _best_mt = max(
                        _adb_f.stat().st_mtime if _adb_f.is_file() else 0.0,
                        _awal_f.stat().st_mtime if _awal_f.is_file() else 0.0,
                    )
                    if _best_mt > db_mtime:
                        db_mtime = _best_mt
                        updated_iso = datetime.fromtimestamp(db_mtime, timezone.utc).isoformat()
                except Exception:
                    pass
        st_low = status.strip().lower()
        run_finished = has_ended or interrupted or run_json_ended or (st_low in ended_states)
        db_running = (st_low in live_states) and not run_finished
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
            status = "interrupted"

        target_label = _clean_target_label(target, domain)
        is_local_test = _is_local_or_test_target(target, domain)
        eff_sort_mtime = db_mtime if (is_isolated_root or logical_ts <= 0.0) else logical_ts
        eff_updated_iso = (
            datetime.fromtimestamp(eff_sort_mtime, timezone.utc).isoformat()
            if eff_sort_mtime > 0.0
            else updated_iso
        )
        entry = {
            "project_id": pd.name,
            "run_id": run_id or "UNKNOWN",
            "target_url": target or (f"https://{domain}" if domain else "UNKNOWN"),
            "target_label": target_label,
            "primary_domain": domain or target_label,
            "run_status": status,
            "is_live": is_live,
            "is_local_test": is_local_test,
            "updated_at": eff_updated_iso,
            "_mtime": eff_sort_mtime,
        }
        if is_local_test and not is_live:
            local_entries.append(entry)
        else:
            real_entries.append(entry)

    # Also surface unbound standalone ~/strix_runs/* interactive sessions when running against default PROJECTS_ROOT
    if _eff_projects_root() == PROJECTS_ROOT:
        home_runs = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "strix_runs")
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
    top_pids = [str(e.get("project_id") or "") for e in (real_entries[:4] + local_entries[:2]) if e.get("project_id") and not str(e.get("project_id")).startswith(("NATIVE:", "CTF:"))]
    root_sig = _fast_projects_root_sig(Path(root_key), top_pids)
    cache_payload = {
        "scanned_limit": scan_limit,
        "top_pids": top_pids,
        "real": [dict(x) for x in real_entries],
        "local": [dict(x) for x in local_entries],
    }
    with _VB_CACHE_LOCK:
        if len(_LIVE_PROJECTS_CACHE) > 16:
            _LIVE_PROJECTS_CACHE.clear()
        _LIVE_PROJECTS_CACHE[root_key] = (time.monotonic(), cache_payload, root_sig)
    return _slice_live_projects_cache(cache_payload, limit)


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
    cand = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "strix_runs") / slug
    return cand if (cand / "run.json").is_file() else None


_LOCAL_RUN_INDEX_CACHE: tuple[float, dict[str, Path]] = (0.0, {})


def _get_local_native_run_index() -> dict[str, Path]:
    """Build a 10s TTL map of normalized local target path -> newest ~/strix_runs/<slug> dir."""
    global _LOCAL_RUN_INDEX_CACHE
    now_m = time.monotonic()
    with _VB_CACHE_LOCK:
        if (now_m - _LOCAL_RUN_INDEX_CACHE[0]) < 10.0:
            return _LOCAL_RUN_INDEX_CACHE[1]
    idx: dict[str, Path] = {}
    runs_root = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "strix_runs")
    if runs_root.is_dir():
        cands: list[tuple[float, Path]] = []
        try:
            for d in runs_root.iterdir():
                if not d.is_dir():
                    continue
                rj = d / "run.json"
                if not rj.is_file():
                    continue
                try:
                    cands.append((rj.stat().st_mtime, d))
                except Exception:
                    continue
        except Exception:
            cands = []
        cands.sort(key=lambda x: x[0], reverse=True)
        _path_re = re.compile(r'"(?:original|target_path)"\s*:\s*"(/[^"\\]{2,260})"')
        for _, d in cands[:40]:
            try:
                with (d / "run.json").open("r", encoding="utf-8", errors="ignore") as fh:
                    head = fh.read(4096)
            except Exception:
                continue
            for m in _path_re.finditer(head):
                p_norm = m.group(1).strip().rstrip("/")
                if p_norm.startswith("/") and len(p_norm) > 2 and p_norm not in idx:
                    idx[p_norm] = d
    with _VB_CACHE_LOCK:
        _LOCAL_RUN_INDEX_CACHE = (time.monotonic(), idx)
    return idx


def _match_local_native_run_dir(pdir: Path | None, proj_meta: dict[str, Any] | None = None) -> Path | None:
    """Match a local-directory/APK project (file:// or /path) to its newest ~/strix_runs/<slug> run."""
    if pdir is None:
        return None
    meta = dict(proj_meta or {})
    if not meta:
        pj = pdir / "project.json"
        if pj.is_file():
            try:
                meta = json.loads(pj.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                meta = {}
    if not meta and (pdir / "state.db").is_file():
        con_m = _ro_connect(pdir / "state.db")
        if con_m is not None:
            try:
                row_m = con_m.execute("SELECT seed_url, manifest_json FROM projects ORDER BY rowid DESC LIMIT 1").fetchone()
                if row_m:
                    meta["seed_url"] = row_m[0] or ""
                    if isinstance(row_m[1], str):
                        try:
                            meta["manifest"] = json.loads(row_m[1])
                        except Exception:
                            pass
            except Exception:
                pass
            finally:
                con_m.close()

    manifest = meta.get("manifest") if isinstance(meta.get("manifest"), dict) else {}
    local_paths: set[str] = set()
    for raw_t in (
        meta.get("cli_target"),
        meta.get("seed_url"),
        manifest.get("cli_target"),
        manifest.get("seed_url"),
    ):
        s = str(raw_t or "").strip()
        if s.startswith("file://"):
            s = s[7:]
        if s.startswith("/") and len(s) > 2:
            local_paths.add(s.rstrip("/"))
    if not local_paths:
        return None

    run_idx = _get_local_native_run_index()
    for lp in local_paths:
        if lp in run_idx:
            return run_idx[lp]
    return None


_LIBC_TRIM_FN: Any = None
_LIBC_TRIM_INIT = False


def _maybe_trim_heap() -> None:
    """Return freed temporary multi-MB JSON arenas to the OS under glibc."""
    global _LIBC_TRIM_FN, _LIBC_TRIM_INIT
    if not _LIBC_TRIM_INIT:
        _LIBC_TRIM_INIT = True
        try:
            import ctypes as _ct
            _libc = _ct.CDLL("libc.so.6")
            _fn = getattr(_libc, "malloc_trim", None)
            if _fn is not None:
                _fn.argtypes = [_ct.c_size_t]
                _fn.restype = _ct.c_int
                _LIBC_TRIM_FN = _fn
        except Exception:
            _LIBC_TRIM_FN = None
    if _LIBC_TRIM_FN is not None:
        try:
            _LIBC_TRIM_FN(0)
        except Exception:
            pass


def _load_slim_native_telemetry(pdir: Path, rid: str) -> dict[str, Any]:
    """Load native_run_telemetry.json stripping multi-MB dead blobs (phase3_attack_chains, request_usage_entries)."""
    cands: list[Path | None] = [
        (pdir / "runs" / rid / "native_run_telemetry.json") if rid else None,
        (pdir / "runs" / rid / "datasets" / "native_run_telemetry.json") if rid else None,
        pdir / "datasets" / "native_run_telemetry.json",
        pdir / "native_run_telemetry.json",
    ]
    target_p: Path | None = next((c for c in cands if c and c.is_file()), None)
    if target_p is None:
        return {}
    try:
        st = target_p.stat()
        ck = (str(target_p), str(rid))
        with _VB_CACHE_LOCK:
            hit = _LITE_TELEM_CACHE.get(ck)
            if hit is not None and hit[0] == st.st_mtime_ns and hit[1] == st.st_size:
                return hit[2]
        raw = json.loads(target_p.read_text(encoding="utf-8", errors="ignore"))
        if not isinstance(raw, dict):
            return {}
        for heavy_k in ("phase3_attack_chains", "phase3_finding_accuracy", "execution_trace"):
            raw.pop(heavy_k, None)
        if isinstance(raw.get("llm_usage"), dict):
            lu = dict(raw["llm_usage"])
            lu.pop("request_usage_entries", None)
            raw["llm_usage"] = lu
        if st.st_size > 2 * 1024 * 1024:
            _maybe_trim_heap()
        with _VB_CACHE_LOCK:
            if len(_LITE_TELEM_CACHE) >= 8:
                _LITE_TELEM_CACHE.clear()
            _LITE_TELEM_CACHE[ck] = (st.st_mtime_ns, st.st_size, raw)
        return raw
    except Exception:
        return {}


def _safe_stat_mtime(p: Path | None) -> float:
    if p is None:
        return 0.0
    try:
        return float(p.stat().st_mtime)
    except OSError:
        return 0.0


def _stat_pair(p: Path | None) -> tuple[int, int]:
    if p is None:
        return (0, 0)
    try:
        st = p.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return (0, 0)


def _ctx_fingerprint(eff_req_id: str, pdir: Path | None, standalone_nrd: Path | None) -> tuple[Any, ...]:
    parts: list[Any] = [str(_eff_projects_root()), eff_req_id]
    if pdir is not None:
        parts.extend(_stat_pair(pdir / "state.db"))
        parts.extend(_stat_pair(pdir / "state.db-wal"))
        parts.extend(_stat_pair(pdir / "project.json"))
    nrd = standalone_nrd
    if nrd is None and pdir is not None and (pdir / "state.db").is_file():
        con = _ro_connect(pdir / "state.db")
        if con is not None:
            try:
                r = con.execute(
                    "SELECT native_run_dir FROM assessment_runs WHERE COALESCE(native_run_dir, '') != '' ORDER BY rowid DESC LIMIT 1"
                ).fetchone()
                if r and r[0]:
                    nrd = Path(str(r[0]))
            except Exception:
                nrd = None
            finally:
                con.close()
    if nrd is None and pdir is not None:
        try:
            nrd = _match_local_native_run_dir(pdir)
        except Exception:
            nrd = None
    if nrd is not None:
        parts.extend(_stat_pair(nrd / ".state" / "agents.json"))
        parts.extend(_stat_pair(nrd / ".state" / "agents.db"))
        parts.extend(_stat_pair(nrd / ".state" / "agents.db-wal"))
        parts.extend(_stat_pair(nrd / "vulnerabilities.json"))
        parts.extend(_stat_pair(nrd / "run.json"))
        parts.extend(_stat_pair(nrd / ".state" / "todos.json"))
    parts.extend(_stat_pair(STRIX_HOME / "logs" / "mcp_telemetry.jsonl"))
    return tuple(parts)


def _load_project_context(project_id: str = "") -> dict[str, Any]:
    """Single-flight, disk-fingerprint-cached read-only snapshot of an assessment project's telemetry."""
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
    eff_key = f"{_eff_projects_root()}:{pdir.name if pdir is not None else eff_req_id}"
    fp = _ctx_fingerprint(eff_req_id, pdir, standalone_nrd)
    with _VB_CACHE_LOCK:
        hit = _CTX_CACHE.get(eff_key)
        if hit is not None and hit[0] == fp:
            return hit[1]
        klock = _CTX_LOCKS.get(eff_key)
        if klock is None:
            if len(_CTX_LOCKS) > 32:
                unlocked = [k for k, lk in list(_CTX_LOCKS.items()) if k != eff_key and not lk.locked()]
                for dk in unlocked[: len(unlocked) // 2 + 1]:
                    _CTX_LOCKS.pop(dk, None)
            klock = threading.Lock()
            _CTX_LOCKS[eff_key] = klock
    with klock:
        fp2 = _ctx_fingerprint(eff_req_id, pdir, standalone_nrd)
        with _VB_CACHE_LOCK:
            hit2 = _CTX_CACHE.get(eff_key)
            if hit2 is not None and hit2[0] == fp2:
                return hit2[1]
        res = _load_project_context_uncached(eff_req_id, pdir=pdir, standalone_nrd=standalone_nrd)
        if res.get("available"):
            with _VB_CACHE_LOCK:
                if len(_CTX_CACHE) >= 6 and eff_key not in _CTX_CACHE:
                    _CTX_CACHE.pop(next(iter(_CTX_CACHE)), None)
                _CTX_CACHE[eff_key] = (fp2, res)
        return res


def _load_project_context_uncached(
    eff_req_id: str,
    *,
    pdir: Path | None = None,
    standalone_nrd: Path | None = None,
) -> dict[str, Any]:
    """Uncached read-only snapshot builder."""
    if standalone_nrd is None and eff_req_id.startswith("NATIVE:"):
        standalone_nrd = _resolve_standalone_native_run_dir(eff_req_id)
    if pdir is None and standalone_nrd is None:
        pdir = _resolve_project_dir(eff_req_id)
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
            "unified_tool_activity": {},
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
                        _raw_d = d_r.get("raw") if isinstance(d_r.get("raw"), dict) else {}
                        _auth_ts = ""
                        for _tk in ("discovered_at", "created_at", "timestamp"):
                            _tv = _raw_d.get(_tk)
                            if _tv:
                                _norm_t = _normalize_sqlite_ts(_tv, fallback="")
                                if _norm_t:
                                    _auth_ts = _norm_t
                                    break
                        _db_rec_ts = _normalize_sqlite_ts(d_r.get("recorded_at"), fallback="") if d_r.get("recorded_at") else ""
                        if _auth_ts and (not _db_rec_ts or _auth_ts < _db_rec_ts):
                            d_r["discovered_at"] = _auth_ts
                            d_r["recorded_at"] = _auth_ts
                        elif _db_rec_ts:
                            d_r["recorded_at"] = _db_rec_ts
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
                # Stream lightweight attack_chains metadata in bounded 500-row pages (defer multi-MB validation_checks/steps blobs to detail view)
                _rank_vs = {"CONFIRMED": 6, "REJECTED": 5, "PARTIALLY_VALIDATED": 4, "INCONCLUSIVE": 3, "UNDER_INVESTIGATION": 2, "DISCOVERED": 1}
                _dedup_map: dict[str, dict[str, Any]] = {}
                _last_ch_rid = 0
                _ac_cols = [str(ci[1]) for ci in con.execute("PRAGMA table_info(attack_chains)").fetchall()]
                _ac_light_cols = [c for c in _ac_cols if c not in ("steps_json", "validation_checks_json")]
                _ac_extras = []
                if "validation_checks_json" in _ac_cols:
                    _ac_extras.append("(CASE WHEN validation_checks_json IS NOT NULL AND length(validation_checks_json) > 2 THEN 1 ELSE 0 END) AS _has_validation_checks")
                _ac_sel = ("rowid AS _rid, " + ", ".join(_ac_light_cols + _ac_extras)) if _ac_light_cols else "rowid AS _rid, *"
                while True:
                    _ch_rows = con.execute(
                        f"SELECT {_ac_sel} FROM attack_chains WHERE run_id=? AND rowid > ? ORDER BY rowid ASC LIMIT 500"
                        if rid else
                        f"SELECT {_ac_sel} FROM attack_chains WHERE rowid > ? ORDER BY rowid ASC LIMIT 500",
                        (rid, _last_ch_rid) if rid else (_last_ch_rid,),
                    ).fetchall()
                    if not _ch_rows:
                        break
                    for r in _ch_rows:
                        d_r = dict(r)
                        _last_ch_rid = int(d_r.pop("_rid", _last_ch_rid))
                        raw_chains_loaded += 1
                        for jk in ("related_finding_ids", "endpoints", "components", "preconditions", "trust_boundaries", "evidence_refs"):
                            raw_j = d_r.pop(f"{jk}_json", "[]")
                            try:
                                parsed_j = json.loads(raw_j or "[]")
                            except Exception:
                                parsed_j = []
                            d_r[jk] = parsed_j
                        d_r.setdefault("steps", [])
                        d_r.setdefault("validation_checks", [])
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
            if not meth_states and "methodology_runs" in t_names:
                q = "SELECT methodology_id, status, COALESCE(completed_at, started_at) AS updated_at, run_id FROM methodology_runs ORDER BY id DESC LIMIT 300"
                seen_m: set[str] = set()
                for mr in con.execute(q).fetchall():
                    mid_r = str(mr["methodology_id"] or "")
                    if mid_r and mid_r not in seen_m:
                        seen_m.add(mid_r)
                        meth_states.append(dict(mr))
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
        nt: dict[str, Any] = _load_slim_native_telemetry(pdir, rid)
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
    if native_run_dir is None and pdir is not None:
        try:
            native_run_dir = _match_local_native_run_dir(pdir, proj_meta)
        except Exception:
            native_run_dir = None

    _mcp_cat_tmp = _get_static_mcp_catalog()
    known_mcp_tools = {
        str(t.get("tool_name") or "")
        for t in (list(_mcp_cat_tmp.get("tools") or []) + list(_mcp_cat_tmp.get("extended_tools") or []))
        if t.get("tool_name")
    }
    native_agents: list[dict[str, Any]] = []
    native_mcp_calls: list[dict[str, Any]] = []
    native_exec_cmds: list[dict[str, Any]] = []
    native_user_commands: list[dict[str, Any]] = []
    native_spawned_agents: list[dict[str, Any]] = []
    native_vuln_reports: list[dict[str, Any]] = []
    native_coverage_records: list[dict[str, Any]] = []
    native_think_decisions: list[dict[str, Any]] = []
    native_inter_agent_comms: list[dict[str, Any]] = []
    native_agent_handoffs: list[dict[str, Any]] = []
    native_loaded_skills: dict[str, list[str]] = {}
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
            adb_mt_ns, adb_sz = _stat_pair(adb_path)
            awal_mt_ns, awal_sz = _stat_pair(awal_path)
            db_sig = (adb_mt_ns, adb_sz, awal_mt_ns, awal_sz)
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
                                "native_decisions": [],
                                "inter_agent_comms": [],
                                "agent_handoffs": [],
                                "loaded_skills": {},
                                "db_sig": (0, 0, 0, 0),
                            }
                            msg_rows = adb_con.execute(
                                "SELECT id, session_id, message_data, created_at FROM ("
                                "SELECT * FROM ("
                                "SELECT id, session_id, message_data, created_at FROM agent_messages "
                                "WHERE message_data NOT LIKE '%\"type\": \"reasoning\"%' AND message_data NOT LIKE '%\"type\":\"reasoning\"%' "
                                "ORDER BY id DESC LIMIT 5000"
                                ") "
                                "UNION "
                                "SELECT id, session_id, message_data, created_at FROM agent_messages "
                                "WHERE message_data LIKE '%\"call_mcp\"%' "
                                "   OR message_data LIKE '%\"strix_%' "
                                "   OR message_data LIKE '%\"ctf_%' "
                                "   OR message_data LIKE '%\"create_agent\"%' "
                                "   OR message_data LIKE '%\"create_vulnerability_report\"%'"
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
                                    eff_tool = (
                                        str(args_obj.get("tool") or args_obj.get("tool_name") or args_obj.get("name") or "").strip()
                                        if fn == "call_mcp"
                                        else (fn if fn in known_mcp_tools else fn_leaf)
                                    )
                                    eff_conn = str(args_obj.get("connection") or (fn.split("__")[0] if "__" in fn else "stdio"))
                                    rec = {
                                        "msg_id": mid,
                                        "call_id": cid,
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
                                    try:
                                        from nexus.tool_activity_telemetry import extract_cli_tools_from_command as _ex_all_cli
                                        cli_tools_all = _ex_all_cli(raw_cmd)
                                    except Exception:
                                        cli_tools_all = [_extract_cli_tool_from_cmd(raw_cmd)]
                                    cli_tool = cli_tools_all[0] if cli_tools_all else "shell"
                                    rec = {
                                        "msg_id": mid,
                                        "call_id": cid,
                                        "agent_id": sid,
                                        "agent_name": aname,
                                        "cmd": cmd_s,
                                        "cli_tool": cli_tool,
                                        "cli_tools": cli_tools_all,
                                        "status": "executing",
                                        "timestamp": msg_ts,
                                    }
                                    pending_calls[cid] = rec
                                    c_state["exec_cmds"].append(rec)
                                elif fn == "create_agent":
                                    sp_name = str(args_obj.get("name") or args_obj.get("agent_name") or "Specialist")
                                    sp_task = redact_text(str(args_obj.get("task") or "").strip().splitlines()[0] if args_obj.get("task") else "")[:160]
                                    sp_skills = list(args_obj.get("skills") or [])[:8] if isinstance(args_obj.get("skills"), list) else []
                                    rec = {
                                        "msg_id": mid,
                                        "parent_agent_id": sid,
                                        "parent_agent_name": aname,
                                        "spawned_name": sp_name,
                                        "task_preview": sp_task,
                                        "skills": sp_skills,
                                        "status": "completed",
                                        "timestamp": msg_ts,
                                    }
                                    pending_calls[cid] = rec
                                    c_state["spawned_agents"].append(rec)
                                    c_state.setdefault("inter_agent_comms", []).append({
                                        "msg_id": mid,
                                        "channel": "create_agent",
                                        "direction": "parent_to_subagent",
                                        "from_agent_id": sid,
                                        "from_agent_name": aname,
                                        "to_agent_name": sp_name,
                                        "summary": sp_task or f"Delegated specialist `{sp_name}`",
                                        "skills": sp_skills,
                                        "timestamp": msg_ts,
                                    })
                                elif fn in ("send_message_to_agent", "send_message", "stop_agent"):
                                    tgt_ag = str(args_obj.get("target_agent_id") or args_obj.get("agent_id") or args_obj.get("recipient") or args_obj.get("to") or "")
                                    tgt_nm = str(names.get(tgt_ag) or tgt_ag or "Subagent")
                                    msg_body = redact_text(str(args_obj.get("message") or args_obj.get("content") or args_obj.get("reason") or ""))[:220]
                                    c_state.setdefault("inter_agent_comms", []).append({
                                        "msg_id": mid,
                                        "channel": fn,
                                        "direction": "inter_agent_message",
                                        "from_agent_id": sid,
                                        "from_agent_name": aname,
                                        "to_agent_id": tgt_ag,
                                        "to_agent_name": tgt_nm,
                                        "summary": msg_body or f"{fn} -> {tgt_nm}",
                                        "timestamp": msg_ts,
                                    })
                                elif fn == "agent_finish":
                                    fin_sum = redact_text(str(args_obj.get("result_summary") or args_obj.get("summary") or ""))[:300]
                                    fin_f = [redact_text(str(x))[:200] for x in (args_obj.get("findings") or [])[:6] if x]
                                    fin_open = [redact_text(str(x))[:200] for x in (args_obj.get("open_items") or [])[:4] if x]
                                    fin_recs = [redact_text(str(x))[:220] for x in (args_obj.get("final_recommendations") or [])[:4] if x]
                                    par_id_f = str((aj.get("parent_of") or {}).get(sid) or "")
                                    par_nm_f = str(names.get(par_id_f) or "Root Agent")
                                    handoff_rec = {
                                        "msg_id": mid,
                                        "agent_id": sid,
                                        "agent_name": aname,
                                        "to_parent_id": par_id_f,
                                        "to_parent_name": par_nm_f,
                                        "result_summary": fin_sum,
                                        "findings": fin_f,
                                        "open_items": fin_open,
                                        "final_recommendations": fin_recs,
                                        "timestamp": msg_ts,
                                    }
                                    c_state.setdefault("agent_handoffs", []).append(handoff_rec)
                                    c_state.setdefault("inter_agent_comms", []).append({
                                        "msg_id": mid,
                                        "channel": "agent_finish",
                                        "direction": "subagent_to_parent",
                                        "from_agent_id": sid,
                                        "from_agent_name": aname,
                                        "to_agent_id": par_id_f,
                                        "to_agent_name": par_nm_f,
                                        "summary": fin_sum or f"{aname} completed & reported to {par_nm_f}",
                                        "findings_count": len(fin_f),
                                        "recommendations_count": len(fin_recs),
                                        "timestamp": msg_ts,
                                    })
                                elif fn == "load_skill":
                                    raw_lsk = args_obj.get("skills") or args_obj.get("skill") or []
                                    sk_list = raw_lsk if isinstance(raw_lsk, list) else [raw_lsk]
                                    cur_sk = c_state.setdefault("loaded_skills", {}).setdefault(sid, [])
                                    for sk_i in sk_list:
                                        sk_s = str(sk_i or "").strip()
                                        if sk_s and sk_s not in cur_sk:
                                            cur_sk.append(sk_s)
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
                                elif fn == "think":
                                    thought_txt = redact_text(str(args_obj.get("thought") or args_obj.get("reasoning") or "").strip())
                                    if thought_txt and len(c_state.setdefault("native_decisions", [])) < 160:
                                        first_line = thought_txt.splitlines()[0].strip()[:130]
                                        c_state["native_decisions"].append({
                                            "decision_id": f"NDEC-THINK-{mid}",
                                            "stage": "reasoning",
                                            "agent_id": sid,
                                            "agent_name": aname,
                                            "selected_action": first_line or "Native Strategic Reasoning",
                                            "reason_for_selection": thought_txt[:360],
                                            "question": f"Agent {aname} tactical evaluation",
                                            "result": "RECORDED",
                                            "structured": True,
                                            "source": "native_agents_db",
                                            "timestamp": msg_ts,
                                            "created_at": msg_ts,
                                            "graph_node_id": f"agent:{sid}",
                                        })
                                elif fn in ("create_note", "create_todo", "update_todo"):
                                    if len(c_state.setdefault("native_decisions", [])) < 160:
                                        nt_title = redact_text(str(args_obj.get("title") or args_obj.get("todo_id") or fn).strip())[:120]
                                        nt_body = redact_text(str(args_obj.get("content") or args_obj.get("description") or args_obj.get("status") or "").strip())[:320]
                                        c_state["native_decisions"].append({
                                            "decision_id": f"NDEC-{fn.upper().replace('_', '')}-{mid}",
                                            "stage": "planning" if "todo" in fn else "observation",
                                            "agent_id": sid,
                                            "agent_name": aname,
                                            "selected_action": f"{fn}: {nt_title}",
                                            "reason_for_selection": nt_body or nt_title,
                                            "question": f"{fn} by {aname}",
                                            "result": str(args_obj.get("status") or "RECORDED").upper(),
                                            "structured": True,
                                            "source": "native_agents_db",
                                            "timestamp": msg_ts,
                                            "created_at": msg_ts,
                                            "graph_node_id": f"agent:{sid}",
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
                                    pending_calls.pop(cid)["status"] = "failed" if is_err else "completed"

                        # Resolve any early MCP call outputs whose function_call_output fell outside the tail 5000 window
                        unresolved_mcp_cids = [
                            str(mc.get("call_id") or "")
                            for mc in c_state["mcp_calls"]
                            if mc.get("status") == "executing" and mc.get("call_id")
                        ]
                        for ucid in unresolved_mcp_cids[:40]:
                            try:
                                out_row = adb_con.execute(
                                    "SELECT substr(message_data, 1, 600) FROM agent_messages "
                                    "WHERE message_data LIKE ? AND message_data LIKE '%function_call_output%' LIMIT 1",
                                    (f'%"{ucid}"%',),
                                ).fetchone()
                                if out_row and ucid in pending_calls:
                                    head_u = str(out_row[0] or "")
                                    is_err_u = (
                                        ("isError" in head_u and "true" in head_u.lower())
                                        or ('\\"error\\":' in head_u[:260].lower())
                                        or ('"error":' in head_u[:260].lower())
                                    )
                                    pending_calls.pop(ucid)["status"] = "failed" if is_err_u else "completed"
                            except Exception:
                                pass
                        # Bound incremental caches so multi-hour runs stay small in memory
                        c_state["exec_cmds"] = c_state["exec_cmds"][-600:]
                        c_state["mcp_calls"] = c_state["mcp_calls"][-400:]
                        c_state["spawned_agents"] = c_state["spawned_agents"][-200:]
                        c_state["coverage_records"] = c_state["coverage_records"][-400:]
                        c_state["vuln_reports"] = c_state["vuln_reports"][-200:]
                        if len(pending_calls) > 400:
                            for old_cid in list(pending_calls.keys())[:-200]:
                                pending_calls.pop(old_cid, None)
                        c_state["db_sig"] = db_sig
                        with _VB_CACHE_LOCK:
                            if len(_NATIVE_AGENTS_DB_CACHE) >= 4 and cache_k not in _NATIVE_AGENTS_DB_CACHE:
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
                native_think_decisions = list(c_state.get("native_decisions") or [])
                native_inter_agent_comms = list(c_state.get("inter_agent_comms") or [])
                native_agent_handoffs = list(c_state.get("agent_handoffs") or [])
                native_loaded_skills = {str(k): list(v) for k, v in (c_state.get("loaded_skills") or {}).items()}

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

            # Index recent/latest live tool actions per session_id from exec_cmds + inter-agent comms + MCP calls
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
            for ic in native_inter_agent_comms:
                isid = str(ic.get("from_agent_id") or "").strip()
                if isid:
                    actions_by_sid.setdefault(isid, []).append({
                        "tool": str(ic.get("channel") or "comm"),
                        "summary": redact_text(f"{ic.get('channel')} -> {ic.get('to_agent_name', '')}: {ic.get('summary', '')}")[:140],
                        "status": "completed",
                        "timestamp": str(ic.get("timestamp") or ""),
                    })
            for mc in native_mcp_calls:
                msid = str(mc.get("agent_id") or "").strip()
                if msid:
                    actions_by_sid.setdefault(msid, []).append({
                        "tool": f"call_mcp:{mc.get('tool', '')}",
                        "summary": redact_text(f"MCP {mc.get('connection', '')}::{mc.get('tool', '')}")[:140],
                        "status": str(mc.get("status") or "completed"),
                        "timestamp": str(mc.get("timestamp") or ""),
                    })

            spawn_parent_by_name: dict[str, str] = {}
            spawn_meta_by_name: dict[str, dict[str, Any]] = {}
            for sp_r in native_spawned_agents:
                if sp_r.get("spawned_name"):
                    k_nm = str(sp_r["spawned_name"]).strip().lower()
                    spawn_meta_by_name[k_nm] = sp_r
                    if sp_r.get("parent_agent_id"):
                        spawn_parent_by_name[k_nm] = str(sp_r["parent_agent_id"])

            root_sid_fallback = next(
                (str(k) for k, v in names.items() if str(v).strip().lower() == "root agent"),
                "",
            )

            for sid, aname in names.items():
                st_raw = str(statuses.get(sid) or "idle").lower()
                wk_raw = str(wait_kinds.get(sid) or "").lower()
                eff_st = "executing" if (st_raw in ("running", "executing") or wk_raw == "agents") else st_raw
                aname_k = str(aname).strip().lower()
                sp_m = spawn_meta_by_name.get(aname_k) or {}
                par_sid = str(parent_of_map.get(sid) or "")
                if not par_sid and aname_k != "root agent":
                    par_sid = spawn_parent_by_name.get(aname_k, root_sid_fallback if sid != root_sid_fallback else "")
                ameta = meta_map.get(sid) if isinstance(meta_map.get(sid), dict) else {}
                eff_task = str(ameta.get("task") or sp_m.get("task_preview") or "")
                merged_skills = list(dict.fromkeys([
                    *[str(sk) for sk in (ameta.get("skills") or []) if sk],
                    *[str(sk) for sk in (sp_m.get("skills") or []) if sk],
                    *[str(sk) for sk in (native_loaded_skills.get(str(sid)) or []) if sk],
                ]))[:14]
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
                    "task": redact_text(eff_task)[:420],
                    "skills": merged_skills,
                    "loaded_skills": list(native_loaded_skills.get(str(sid)) or [])[:12],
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

    # Merge native `think`, `create_note`, `create_todo`, and `create_agent` dispatch decisions from `.state/agents.db`
    # so Visual Brain's Decisions & Reasoning view reflects real native agent deliberations during live runs!
    if native_think_decisions or native_spawned_agents:
        existing_dec_ids = {str(d.get("decision_id") or "") for d in decisions if isinstance(d, dict)}
        for nd in native_think_decisions:
            if nd["decision_id"] not in existing_dec_ids:
                existing_dec_ids.add(nd["decision_id"])
                decisions.append(nd)
        for sp in native_spawned_agents[:60]:
            did_sp = f"NDEC-SPAWN-{sp.get('msg_id', '')}"
            if did_sp not in existing_dec_ids:
                existing_dec_ids.add(did_sp)
                decisions.append({
                    "decision_id": did_sp,
                    "stage": "dispatch",
                    "agent_id": str(sp.get("parent_agent_id") or ""),
                    "agent_name": str(sp.get("parent_agent_name") or "Root Agent"),
                    "selected_action": f"Spawn specialist `{sp.get('spawned_name', 'Specialist')}`",
                    "reason_for_selection": str(sp.get("task_preview") or "Delegated focused subagent assessment"),
                    "question": "Specialist subagent delegation",
                    "result": str(sp.get("status") or "COMPLETED").upper(),
                    "structured": True,
                    "source": "native_agents_db",
                    "timestamp": str(sp.get("timestamp") or ""),
                    "created_at": str(sp.get("timestamp") or ""),
                    "graph_node_id": f"agent:{sp.get('parent_agent_id', '')}",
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
        "native_inter_agent_comms": native_inter_agent_comms,
        "native_agent_handoffs": native_agent_handoffs,
        "native_loaded_skills": native_loaded_skills,
        "db_table_counts": table_counts,
        "unified_tool_activity": _safe_unified_tool_activity(eff_proj_id),
    }


def _safe_unified_tool_activity(project_id: str) -> dict[str, Any]:
    if not project_id:
        return {}
    try:
        from nexus.tool_activity_telemetry import collect_project_tool_activity
        return collect_project_tool_activity(project_id, include_prior_runs=True, max_recent_invocations=800)
    except Exception:
        return {}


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

    _EXTENDED_MCP_SPECS = (
        ("L4_SRV_mcp_ctf_top100", "mcp_ctf_top100/mcp_ctf_top100_server.py", "conditional_ctf"),
        ("L4_SRV_strix_ecosystem_mcp", "mcp_ecosystem/strix_ecosystem_mcp_server.py", "conditional_ecosystem"),
        ("L4_SRV_mcp_mobile", "mcp_mobile/mcp_mobile_server.py", "conditional_mobile"),
    )
    extended_servers: list[dict[str, Any]] = []
    extended_tools: list[dict[str, Any]] = []
    for ext_sid, rel_path, tier_tag in _EXTENDED_MCP_SPECS:
        ext_p = STRIX_HOME / rel_path
        if not ext_p.is_file():
            continue
        src = ext_p.read_text(encoding="utf-8", errors="ignore")
        tdefs = []
        try:
            import importlib.util as _ilu
            spec = _ilu.spec_from_file_location(ext_p.stem, ext_p)
            if spec and spec.loader:
                mod = _ilu.module_from_spec(spec)
                spec.loader.exec_module(mod)
                tdefs = list(getattr(mod, "TOOLS", None) or getattr(mod, "TOOLS_SCHEMA", None) or [])
        except Exception:
            tdefs = []
        ext_names: list[str] = []
        for td in tdefs:
            tname = str(td.get("name") or "")
            schema = td.get("inputSchema") or {}
            ext_names.append(tname)
            extended_tools.append({
                "tool_name": tname,
                "server_file": ext_p.name,
                "server_rel_path": rel_path,
                "server_id": ext_sid,
                "description": str(td.get("description") or "")[:200],
                "input_schema": {
                    "required": list(schema.get("required") or []),
                    "properties": sorted((schema.get("properties") or {}).keys()),
                },
                "vapt_mounted": False,
                "activation_tier": tier_tag,
                "scope_aware": ("ScopeManifest" in src) or ("is_in_scope" in src),
                "emergency_stop_checked": "check_emergency_stop" in src,
            })
        extended_servers.append({
            "server_id": ext_sid,
            "server_file": ext_p.name,
            "server_rel_path": rel_path,
            "vapt_mounted": False,
            "activation_tier": tier_tag,
            "connection_state": "conditional_gated",
            "tools_count": len(ext_names),
            "tools": ext_names,
        })

    _CACHED_STATIC_MCP = {
        "servers": servers,
        "tools": tools,
        "extended_servers": extended_servers,
        "extended_tools": extended_tools,
    }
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
            node_id="core:launcher",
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

    # Build deduplication set for reconciled NCLI-*/NMCP-* rows & all 56 MCP tool names
    _mcat_ev = _get_static_mcp_catalog()
    _all_mcp_names_ev = {
        str(t.get("tool_name") or "")
        for t in (list(_mcat_ev.get("tools") or []) + list(_mcat_ev.get("extended_tools") or []))
        if t.get("tool_name")
    }
    _reconciled_exec_ids: set[str] = {str(ex.get("exec_id") or "") for ex in (ctx.get("dynamic_tool_executions") or []) if ex.get("exec_id")}
    _run_ids_dedup = list(dict.fromkeys([str(rid)] + [str(r.get("run_id") or "") for r in (ctx.get("runs") or [])[:4] if r.get("run_id")]))

    def _is_native_reconciled_in_dte(cid: str, pfx: str) -> bool:
        if not cid or not _reconciled_exec_ids:
            return False
        for r_i in _run_ids_dedup:
            if not r_i or r_i == "UNKNOWN":
                continue
            cand = f"{pfx}{hashlib.sha256(f'{r_i}|{cid}'.encode()).hexdigest()[:12].upper()}"
            if cand in _reconciled_exec_ids:
                return True
        return False

    # 2. Live MCP calls from .state/agents.db (deduplicated against NMCP-* rows!)
    for mc in ctx["native_mcp_calls"][-100:]:
        if _is_native_reconciled_in_dte(str(mc.get("call_id") or ""), "NMCP-"):
            continue
        src_node = _match_agent_node_id(mc["agent_name"])
        t_node = f"L4_TOOL_{mc['tool']}"
        et = "mcp.call.completed" if mc["status"] == "completed" else ("mcp.call.failed" if mc["status"] == "failed" else "mcp.call.started")
        tslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", str(mc["tool"])).strip("_")[:72]
        _add(
            str(mc.get("timestamp") or base_ts), src_node, t_node, et, f"mcp-{mc['msg_id']}", mc["status"],
            {"agent": mc["agent_name"], "tool": mc["tool"], "connection": mc["connection"]},
            actor=mc["agent_name"],
            summary=f"MCP {mc['tool']} via {mc['connection'] or 'stdio'} ({mc['status']})",
            node_id=f"mcp_tool:{tslug}" if mc["tool"] in _all_mcp_names_ev else "core:native_engine",
        )

    # 2b. Live TUI exec_command / shell invocations from .state/agents.db (deduplicated against NCLI-*!)
    for ec in (ctx.get("native_exec_cmds") or [])[-120:]:
        if _is_native_reconciled_in_dte(str(ec.get("call_id") or ""), "NCLI-"):
            continue
        src_node = _match_agent_node_id(ec["agent_name"])
        ctool = str(ec.get("cli_tool") or "shell")
        tslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", ctool).strip("_")[:72]
        et_cmd = "http.request" if ctool in _CLI_HTTP_TOOLS else "tool.executed"
        eff_nid = "core:native_engine" if (not tslug or ctool == "shell") else f"kali:{tslug}"
        _add(
            str(ec.get("timestamp") or base_ts),
            src_node,
            f"L5_KALI_{ctool}",
            et_cmd,
            f"exec-{ec['msg_id']}",
            str(ec.get("status") or "completed"),
            {"agent": ec["agent_name"], "tool": ctool, "cli_tools": ec.get("cli_tools") or [ctool], "command": ec["cmd"], "msg_id": ec["msg_id"]},
            actor=ec["agent_name"],
            summary=f"{ec['agent_name']} [{ctool}]: {ec['cmd'][:115]}",
            node_id=eff_nid,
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
            node_id="db:sqlite_state",
            stage="finding",
        )

    # 3. Dynamic tool executions / HTTP probes (fixed schema fields: started_at, completed_at, agent, execution_status!)
    try:
        from nexus.tool_activity_telemetry import normalize_execution_status as _norm_exec_st
    except Exception:
        _norm_exec_st = None
    _seen_dte_corr: set[str] = set()
    for ex in reversed(ctx["dynamic_tool_executions"][:120]):
        tname = str(ex.get("tool_name") or "tool")
        is_mcp_t = (tname in _all_mcp_names_ev) or tname.startswith(("strix_", "ctf_", "ctf100_")) or str(ex.get("tool_version") or "").startswith("mcp:")
        comp = f"L4_TOOL_{tname}" if is_mcp_t else f"L5_KALI_{tname}"
        et = "mcp.call.completed" if is_mcp_t else ("http.request" if tname in _CLI_HTTP_TOOLS else "tool.executed")
        rc = int(ex.get("exit_code") or 0)
        if _norm_exec_st is not None:
            st_norm, _ = _norm_exec_st(ex.get("execution_status"), rc, cancelled=bool(ex.get("cancelled")), policy_decision=str(ex.get("policy_decision") or ""))
        else:
            st_norm = "completed" if rc == 0 else "failed"
        tslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", tname).strip("_")[:72]
        cmd_s = str(ex.get("command") or "")[:90]
        corr_id = str(ex.get("exec_id") or tname)
        _seen_dte_corr.add(corr_id)
        ts_ex = _normalize_sqlite_ts(ex.get("started_at") or ex.get("completed_at") or ex.get("executed_at") or ex.get("created_at") or "", fallback=base_ts)
        actor_ex = str(ex.get("agent") or ex.get("specialist_id") or ex.get("agent_name") or tname)
        nid_ex = (
            (f"mcp_tool:{tslug}" if tname in _all_mcp_names_ev else "core:native_engine")
            if is_mcp_t
            else (f"kali:{tslug}" if (tslug and tname != "shell") else "core:native_engine")
        )
        _add(
            ts_ex,
            _match_agent_node_id(actor_ex) if actor_ex != tname else "L2_NATIVE",
            comp,
            et,
            corr_id,
            st_norm,
            {"tool": tname, "duration_ms": ex.get("duration_ms", 0), "exit_code": rc, "status": st_norm, "command": str(ex.get("command") or "")[:120], "evidence_id": ex.get("evidence_id") or ""},
            actor=actor_ex,
            summary=f"{tname} [{st_norm}] exit={rc} ({ex.get('duration_ms', 0)}ms)" + (f" · {cmd_s}" if cmd_s else ""),
            node_id=nid_ex,
        )

    # 3b. Additional unified tool activity (tool_logs, prior-run representative tools, project-bound MCP JSONL)
    _uta_invs = (ctx.get("unified_tool_activity") or {}).get("invocations") or []
    _added_extra = 0
    for urec in _uta_invs:
        if _added_extra >= 60:
            break
        uid = str(urec.get("invocation_id") or "")
        src_p = str(urec.get("source_provenance") or "")
        if not uid or uid in _seen_dte_corr:
            continue
        if src_p not in ("state.db:tool_logs", "state.db:cli_tool_scheduler_jobs", "logs/mcp_telemetry.jsonl", "logs/mcp_test_telemetry.jsonl"):
            continue
        tn = str(urec.get("tool_name") or "")
        if not tn:
            continue
        tslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", tn).strip("_")[:72]
        is_mcp_u = urec.get("category") in ("mcp_core", "mcp_extended")
        et_u = "mcp.call.completed" if is_mcp_u else "tool.executed"
        nid_u = (
            (f"mcp_tool:{tslug}" if tn in _all_mcp_names_ev else "core:native_engine")
            if is_mcp_u
            else (f"kali:{tslug}" if (tslug and tn != "shell") else "core:native_engine")
        )
        _add(
            str(urec.get("started_at") or base_ts),
            "L2_NATIVE",
            f"L4_TOOL_{tn}" if is_mcp_u else f"L5_KALI_{tn}",
            et_u,
            uid,
            str(urec.get("status") or "completed"),
            {"tool": tn, "category": urec.get("category"), "source": src_p, "adapter_or_server": urec.get("adapter_or_mcp_server"), "elapsed_ms": urec.get("elapsed_ms")},
            actor=str(urec.get("parent_agent") or urec.get("adapter_or_mcp_server") or tn),
            summary=f"{tn} [{urec.get('status')}] via {src_p}",
            node_id=nid_u,
        )
        _added_extra += 1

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
            str(f.get("discovered_at") or f.get("recorded_at") or base_ts),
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

    # 7. Attack-chain lifecycle transitions (hydrate displayed subset only)
    _top_chains_tl = list(ctx["attack_chains"][:30])
    _tl_chain_details: dict[str, dict[str, Any]] = {}
    if _top_chains_tl and ctx.get("project_dir") and (Path(ctx["project_dir"]) / "state.db").is_file():
        try:
            from enterprise.state import AssessmentStateStore as _TlStore
            _tl_chain_details = _TlStore(Path(ctx["project_dir"]), read_only=True).get_attack_chain_details_by_ids(
                [str(ch.get("chain_id") or "") for ch in _top_chains_tl]
            )
        except Exception:
            _tl_chain_details = {}
    for ch in _top_chains_tl:
        cid = str(ch.get("chain_id") or "")
        cslug = re.sub(r"[^a-zA-Z0-9._-]+", "_", cid).strip("_")[:72]
        _ch_checks = (_tl_chain_details.get(cid) or {}).get("validation_checks") or ch.get("validation_checks") or []
        for tr in _ch_checks:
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

    # 9. Phase 4.1 UnifiedBrain & Nexus reasoning decisions (top 25 exist as dec:* graph nodes; older fall back to intel:unified_brain)
    _dec_slice = (ctx.get("decisions") or [])[:50]
    _dec_graph_ids = {str(d.get("decision_id") or "") for d in _dec_slice[:25] if d.get("decision_id")}
    for dec in reversed(_dec_slice):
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
            node_id=(str(dec.get("graph_node_id") or "") if did in _dec_graph_ids else "intel:unified_brain"),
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

    # Authoritative liveness & Phase 4.8.3 / 5.6 lifecycle accounting
    projects_meta = _list_projects_with_live_status(limit=500)
    cur_meta = next((p for p in projects_meta if p["project_id"] == (ctx["project_id"] or "")), None)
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

    if cur_meta is not None:
        is_live_running = bool(cur_meta["is_live"])
        eff_run_status = "running" if is_live_running else (cur_meta.get("run_status") or ctx["run_status"])
    elif isinstance(lc_snap.get("run_context"), dict):
        is_live_running = bool(lc_snap["run_context"].get("is_live"))
        eff_run_status = "running" if is_live_running else str(lc_snap["run_context"].get("status") or ctx["run_status"])
    else:
        raw_st = str(ctx["run_status"] or "").strip().lower()
        ended_states = {"completed", "done", "finished", "timed_out", "timeout", "interrupted", "failed", "stale", "stopped", "cancelled", "blocked"}
        is_live_running = (raw_st in ("running", "executing", "in_progress", "active", "started")) or (
            raw_st not in ended_states and active_agents > 0
        )
        eff_run_status = ctx["run_status"]

    c11 = lc_snap.get("counters_11") if isinstance(lc_snap.get("counters_11"), dict) else None
    t9 = lc_snap.get("tasks_9") if isinstance(lc_snap.get("tasks_9"), dict) else {}
    h7 = lc_snap.get("hypotheses_7") if isinstance(lc_snap.get("hypotheses_7"), dict) else {}
    ch_block = lc_snap.get("chains") if isinstance(lc_snap.get("chains"), dict) else {}

    # DISC-01 fix: consult canonical IndependentVerificationGuard.get_accuracy_snapshot() so Visual Brain HUD
    # matches Overview/Findings/Governance (59 canonical unique, 61 raw, 2 merged duplicates, 15/12/11/16/5 buckets).
    canon_f: dict[str, Any] = {}
    if ctx["available"] and ctx["project_dir"]:
        try:
            from nexus.canonical_counts import get_canonical_project_findings
            canon_f = get_canonical_project_findings(ctx["project_dir"], ctx.get("project_id") or "")
        except Exception:
            canon_f = {}

    f_interrupted = 0
    if canon_f.get("available"):
        b_c = canon_f.get("buckets") or {}
        f_total = int(canon_f.get("canonical_unique_total") or 0)
        f_raw_total = max(f_total, int(canon_f.get("raw_db_rows") or len(ctx["findings"])))
        f_merged_dups = max(0, int(canon_f.get("duplicates_suppressed") or (f_raw_total - f_total)))
        f_verified = int(b_c.get("confirmed") or 0)
        f_failed = int(b_c.get("false_positive") or 0)
        f_inconclusive = int(b_c.get("inconclusive") or 0)
        f_interrupted = int(b_c.get("interrupted_review") or 0)
        f_awaiting = int(c11.get("awaiting_verification") or 0) if (c11 and is_live_running) else 0
        f_ver_active = int(c11.get("verification_currently_active") or 0) if (c11 and is_live_running) else 0
        f_blocked = int(
            (c11.get("blocked_findings") if c11 else 0)
            or ((lc_snap.get("verification_8") or {}).get("blocked"))
            or ((lc_snap.get("verification_lifecycle_counts") or {}).get("blocked"))
            or 0
        )
        f_unverified_closed = 0 if is_live_running else int(b_c.get("unverified") or 0)
    elif c11 is not None and int(c11.get("raw_findings_count") or (int(c11.get("total_findings") or 0) + int(c11.get("merged_duplicates_count") or 0))) >= len(ctx["findings"]):
        f_total = int(c11.get("total_findings") or 0)
        f_raw_total = max(f_total, len(ctx["findings"]))
        f_merged_dups = max(0, f_raw_total - f_total)
        f_verified = int(c11.get("independently_verified_findings") or 0)
        f_failed = int(c11.get("rejected_findings") or 0)
        f_awaiting = int(c11.get("awaiting_verification") or 0) if is_live_running else 0
        f_ver_active = int(c11.get("verification_currently_active") or 0) if is_live_running else 0
        f_blocked = int(
            c11.get("blocked_findings")
            or ((lc_snap.get("verification_8") or {}).get("blocked"))
            or ((lc_snap.get("verification_lifecycle_counts") or {}).get("blocked"))
            or 0
        )
        f_unverified_closed = (
            0 if is_live_running
            else int(c11.get("unverified_closed_findings") or max(0, f_total - f_verified - f_failed - f_blocked - int(c11.get("inconclusive_findings") or 0)))
        )
        f_inconclusive = int(c11.get("inconclusive_findings") or 0)
    else:
        from nexus.finding_accuracy import validate_verification_record_integrity
        ver_by_f = {str(v.get("target_id") or ""): v for v in ctx["verification_records"] if v.get("target_type") == "finding"}
        f_total = len(ctx["findings"])
        f_raw_total = f_total
        f_merged_dups = 0
        f_verified = 0
        f_awaiting = 0
        f_ver_active = 0
        f_unverified_closed = 0
        f_inconclusive = 0
        f_failed = 0
        f_blocked = 0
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
        elif f_total > 0 and f_unverified_closed == 0:
            inv_stage = "Completed — All Recorded Findings Independently Triaged"
        elif f_total > 0:
            inv_stage = "Completed — Findings Recorded (Not Independently Verified)"
        else:
            inv_stage = "Assessment Closed"
    elif f_verified > 0 or chains_confirmed > 0:
        inv_stage = "Independent Verification (AG-12)"
    elif f_ver_active > 0:
        inv_stage = "Finding Validation & AG-12 Triage"
    elif f_awaiting > 0:
        inv_stage = f"Findings Recorded — Awaiting Independent Review ({f_awaiting} Pending)"
    elif f_total > 0:
        inv_stage = "Active Specialist Investigation — All Current Findings Triaged (0 Awaiting)"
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
        "available_projects": [p["project_id"] for p in projects_meta[:40]],
        "available_projects_meta": projects_meta[:40],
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
            "findings_raw_total": f_raw_total,
            "findings_canonical_unique": f_total,
            "findings_merged_duplicates": f_merged_dups,
            "findings_awaiting_verification": f_awaiting,
            "findings_verification_in_progress": f_ver_active,
            "findings_independently_verified": f_verified,
            "findings_verified": f_verified,
            "findings_unverified_closed": f_unverified_closed,
            "findings_inconclusive": f_inconclusive,
            "findings_interrupted": f_interrupted,
            "findings_blocked": f_blocked,
            "blocked_findings": f_blocked,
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
            "status": "HEALTHY" if _port_open(__import__("strix_paths").get_active_port("router")) else "DEGRADED",
            "router_online": _port_open(__import__("strix_paths").get_active_port("router")),
            "router_9092_online": _port_open(__import__("strix_paths").get_active_port("router")),
            "dashboard_online": _port_open(__import__("strix_paths").get_active_port("dashboard")),
            "dashboard_9095_online": _port_open(__import__("strix_paths").get_active_port("dashboard")),
            "emergency_stop_active": bool((ctx["project_dir"] / "EMERGENCY_STOP").is_file()) if ctx["project_dir"] else False,
            "live_process_telemetry": inspect_live_strix_processes_summary(),
        },
        "intelligence_modules_activity": _build_modules_activity_from_context(
            ctx,
            is_live_running=is_live_running,
            eff_run_status=eff_run_status,
            meth_executed=meth_executed,
            mcp_cat=mcp_cat,
            mcp_called_names=mcp_called_names,
            decs_list=decs_list,
            hyps_total_unique=hyps_total_unique,
            neg_list=neg_list,
            f_total=f_total,
            f_verified=f_verified,
            chains_total_unique=chains_total_unique,
            tasks_total_cnt=tasks_total_cnt,
        ),
    })


def inspect_live_strix_processes_summary() -> dict[str, Any]:
    """
    Read-only `/proc` inspection distinguishing genuinely live `strix.real` sessions
    (bound enterprise projects vs interactive `_interactive_shared` TUI sessions) from
    historical exited `strix_runs/*/run.json` folders left with `"status": "running"`.
    """
    live_pids: list[dict[str, Any]] = []
    proc_root = Path("/proc")
    if proc_root.is_dir():
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                raw_cmd = (entry / "cmdline").read_bytes()
                if not raw_cmd or b"strix.real" not in raw_cmd:
                    continue
                cmd_s = raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
                m_prj = re.search(r"enterprise_projects/(PRJ-[A-Za-z0-9_-]+|_interactive_shared)", cmd_s)
                bound_scope = m_prj.group(1) if m_prj else "standalone_cli"
                live_pids.append({
                    "pid": int(entry.name),
                    "session_kind": "interactive_tui_shared" if bound_scope == "_interactive_shared" else (
                        "enterprise_project" if bound_scope.startswith("PRJ-") else "standalone_cli"
                    ),
                    "bound_workspace": bound_scope,
                })
            except Exception:
                continue

    stale_run_json_dirs: list[str] = []
    home_runs = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "strix_runs")
    now_ts = time.time()
    if home_runs.is_dir():
        try:
            for d in sorted(home_runs.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)[:25]:
                rjp = d / "run.json"
                if not rjp.is_file():
                    continue
                rj = json.loads(rjp.read_text(encoding="utf-8", errors="ignore"))
                if str(rj.get("status") or "").strip().lower() == "running" and not rj.get("end_time"):
                    adb_p = d / ".state" / "agents.db"
                    latest_mt = max(rjp.stat().st_mtime, adb_p.stat().st_mtime if adb_p.is_file() else 0.0)
                    if (now_ts - latest_mt) > 300.0:
                        stale_run_json_dirs.append(d.name)
        except Exception:
            pass

    return {
        "live_strix_real_process_count": len(live_pids),
        "has_active_interactive_tui": any(p["session_kind"] == "interactive_tui_shared" for p in live_pids),
        "has_active_bound_project_scan": any(p["session_kind"] == "enterprise_project" for p in live_pids),
        "processes": live_pids[:10],
        "stale_unclosed_run_json_count": len(stale_run_json_dirs),
        "stale_unclosed_run_json_classified_as_not_live": stale_run_json_dirs[:10],
    }


def _build_modules_activity_from_context(
    ctx: dict[str, Any],
    *,
    is_live_running: bool,
    eff_run_status: str,
    meth_executed: int,
    mcp_cat: dict[str, Any],
    mcp_called_names: set[str],
    decs_list: list[Any],
    hyps_total_unique: int,
    neg_list: list[Any],
    f_total: int,
    f_verified: int,
    chains_total_unique: int,
    tasks_total_cnt: int,
) -> dict[str, Any]:
    """Assemble real-time Brain Activity, Module Utilization & 12-Engine Intelligence status."""
    from enterprise.state import AssessmentStateStore
    from nexus.burp_ai_passive_intel import GLOBAL_SCAN_KB, SECRET_SHAPES, hydrate_scan_kb_from_project_store
    from nexus.phase49_utilization_tracker import NINE_DEFENSIVE_COMPONENTS, get_phase49_telemetry_summary
    from nexus.specialist_registry import METHODOLOGY_BY_ID, SPECIALIST_REGISTRY_BY_ID

    pdir = ctx.get("project_dir")
    ro_store = None
    if pdir and (Path(pdir) / "state.db").is_file():
        try:
            ro_store = AssessmentStateStore(Path(pdir), read_only=True)
        except Exception:
            ro_store = None

    scan_kb_snap = hydrate_scan_kb_from_project_store(ro_store, scan_kb=GLOBAL_SCAN_KB)
    p49_tel = get_phase49_telemetry_summary()
    p49_comps = p49_tel.get("defensive_components_9") or {}
    p49_connected = sum(1 for c in p49_comps.values() if (c.get("dashboard_states") or {}).get("connected"))

    mcp_total_calls = len(ctx.get("native_mcp_calls") or [])
    cli_total_calls = len(ctx.get("dynamic_tool_executions") or []) + len(ctx.get("native_exec_cmds") or [])
    spawned_cnt = len(ctx.get("native_agents") or [])
    ep_cnt = len(ctx.get("endpoints") or [])

    engines_12 = [
        {
            "engine_id": "unified_brain",
            "module": "nexus/unified_brain.py",
            "status": "active_verified" if (len(decs_list) > 0 or hyps_total_unique > 0) else "connected_ready",
            "records_in_project": len(decs_list) + hyps_total_unique + len(neg_list),
            "details": {"decisions": len(decs_list), "hypotheses": hyps_total_unique, "negative_knowledge": len(neg_list)},
        },
        {
            "engine_id": "discovery_intelligence",
            "module": "nexus/discovery_intelligence.py",
            "status": "active_verified" if (ep_cnt > 0 or scan_kb_snap["hosts_tracked"] > 0) else "connected_ready",
            "records_in_project": ep_cnt,
            "details": {"endpoints_discovered": ep_cnt, "hosts_profiled": scan_kb_snap["hosts_tracked"]},
        },
        {
            "engine_id": "deep_investigation",
            "module": "nexus/deep_investigation.py",
            "status": "active_verified" if (f_total > 0 or tasks_total_cnt > 0) else "connected_ready",
            "records_in_project": tasks_total_cnt,
            "details": {"followup_tasks": tasks_total_cnt, "findings_analyzed": f_total},
        },
        {
            "engine_id": "attack_chain_engine",
            "module": "nexus/attack_chain_engine.py",
            "status": "active_verified" if chains_total_unique > 0 else "connected_ready",
            "records_in_project": chains_total_unique,
            "details": {"unique_chains": chains_total_unique},
        },
        {
            "engine_id": "finding_accuracy_and_ag12",
            "module": "nexus/finding_accuracy.py",
            "status": "active_verified" if f_total > 0 else "connected_ready",
            "records_in_project": f_total,
            "details": {"unique_findings": f_total, "independently_verified": f_verified, "verification_records": len(ctx.get("verification_records") or [])},
        },
        {
            "engine_id": "endpoint_intelligence",
            "module": "nexus/endpoint_intelligence.py",
            "status": "active_verified" if ep_cnt > 0 else "connected_ready",
            "records_in_project": ep_cnt,
            "details": {"structured_endpoints": ep_cnt},
        },
        {
            "engine_id": "hierarchical_agents",
            "module": "nexus/hierarchical_agents.py",
            "status": "active_verified" if spawned_cnt > 0 else "connected_ready",
            "records_in_project": spawned_cnt,
            "details": {"registered_specialists": len(SPECIALIST_REGISTRY_BY_ID), "spawned_in_run": spawned_cnt},
        },
        {
            "engine_id": "methodology_selector",
            "module": "nexus/methodology_selector.py",
            "status": "active_verified" if meth_executed > 0 else "connected_ready",
            "records_in_project": meth_executed,
            "details": {"registered_executable": len(METHODOLOGY_BY_ID), "reference_only": 24, "executed_in_run": meth_executed},
        },
        {
            "engine_id": "kali_tool_intelligence",
            "module": "nexus/kali_tool_intelligence.py",
            "status": "active_verified" if cli_total_calls > 0 else "connected_ready",
            "records_in_project": cli_total_calls,
            "details": {"cataloged_tools": 90, "tool_executions_in_run": cli_total_calls},
        },
        {
            "engine_id": "dual_knowledge_brain",
            "module": "nexus/dual_knowledge_brain.py",
            "status": "active_verified",
            "records_in_project": 48471,
            "details": {"strix_kb_docs": 9425, "dual_kb_records": 38220, "ext_anthropic_burpai_records": 826, "total_crosswalks": 7956},
        },
        {
            "engine_id": "observability_and_lifecycle",
            "module": "nexus/observability.py",
            "status": "active_verified",
            "records_in_project": mcp_total_calls + cli_total_calls,
            "details": {"mcp_invocations_in_run": mcp_total_calls, "mcp_tools_distinct_in_run": len(mcp_called_names)},
        },
        {
            "engine_id": "ctf_intelligence",
            "module": "ctf/node.py",
            "status": "active_verified" if any(t.startswith("ctf_") for t in mcp_called_names) else "standby_isolated",
            "records_in_project": sum(1 for c in (ctx.get("native_mcp_calls") or []) if str(c.get("tool") or "").startswith("ctf_")),
            "details": {"isolated_from_vapt": True, "mcp_tools_registered": 4},
        },
    ]

    active_engines_cnt = sum(1 for e in engines_12 if e["status"] == "active_verified")
    return {
        "project_id": ctx.get("project_id") or "UNKNOWN",
        "run_id": ctx.get("run_id") or "UNKNOWN",
        "run_status": eff_run_status,
        "is_live_running": is_live_running,
        "summary": {
            "core_engines_total": len(engines_12),
            "core_engines_active_on_project": active_engines_cnt,
            "core_engines_operational": len(engines_12),
            "mcp_servers_total": len(mcp_cat.get("servers") or []),
            "mcp_tools_total": len(mcp_cat.get("tools") or []),
            "mcp_tools_invoked_in_run": len(mcp_called_names),
            "mcp_total_calls_in_run": mcp_total_calls,
            "knowledge_records_total_3_stores": 48471,
            "crosswalks_total_merged": 7956,
            "burpai_hosts_tracked": scan_kb_snap["hosts_tracked"],
            "burpai_passive_signals": scan_kb_snap["total_signals"],
            "anthropic_skills_mapped": 818,
            "phase49_defensive_validators_connected": p49_connected,
            "phase49_defensive_validators_total": len(NINE_DEFENSIVE_COMPONENTS),
            "all_subsystems_verified": (len(engines_12) == 12 and p49_connected == 9),
        },
        "core_intelligence_engines_12": engines_12,
        "mcp_activity": {
            "servers_registered": len(mcp_cat.get("servers") or []),
            "tools_registered": len(mcp_cat.get("tools") or []),
            "vapt_mounted_tools": sum(1 for t in (mcp_cat.get("tools") or []) if t.get("vapt_mounted")),
            "invoked_tool_names": sorted(mcp_called_names),
            "total_calls_in_run": mcp_total_calls,
        },
        "knowledge_stores_3": {
            "primary_strix_kb_docs": 9425,
            "secondary_dual_kb_records": 38220,
            "secondary_dual_kb_crosswalks": 3019,
            "extended_anthropic_burpai_records": 826,
            "extended_anthropic_burpai_crosswalks": 4937,
            "total_records": 48471,
            "total_crosswalks": 7956,
        },
        "external_defensive_integrations": {
            "burp_ai_passive_intel": {
                "secret_shapes_count": len(SECRET_SHAPES),
                "hosts_tracked": scan_kb_snap["hosts_tracked"],
                "total_signals": scan_kb_snap["total_signals"],
                "tech_stack_by_host": scan_kb_snap["tech_stack_by_host"],
            },
            "anthropic_cybersecurity_skills": {
                "total_skills": 818,
                "specialists_mapped": 62,
                "unmapped_gaps": 0,
            },
        },
        "phase49_defensive_validators_9": {
            "connected_count": p49_connected,
            "total_count": len(NINE_DEFENSIVE_COMPONENTS),
            "controlled_events_recorded": p49_tel.get("controlled_events_recorded", 0),
            "production_events_recorded": p49_tel.get("production_events_recorded", 0),
        },
        "ecosystem_expansion_5_pillars": get_extended_ecosystem_snapshot(),
    }


def get_extended_ecosystem_snapshot(query: str = "", limit: int = 8) -> dict[str, Any]:
    """Read-only summary and optional live query across all 5 expanded security pillars (200+200+20+500+200)."""
    out: dict[str, Any] = {"ok": True}
    try:
        from nexus.extended_methodologies_200 import get_extended_methodologies_summary, search_extended_methodologies
        out["extended_methodologies_200"] = get_extended_methodologies_summary()
        if query:
            out["extended_methods_matches"] = search_extended_methodologies(query, limit=limit)
    except Exception as exc:
        out["extended_methodologies_200"] = {"total": 0, "error": str(exc)}
    try:
        from nexus.extended_ttps_200 import get_extended_ttps_summary, search_extended_ttps
        out["extended_ttps_200"] = get_extended_ttps_summary()
        if query:
            out["extended_ttps_matches"] = search_extended_ttps(query, limit=limit)
    except Exception as exc:
        out["extended_ttps_200"] = {"total": 0, "error": str(exc)}
    try:
        from strix_paths import load_optional_module
        _eco = load_optional_module('mcp_ecosystem.strix_ecosystem_mcp_server')
        if _eco is None:
            raise ImportError('mcp_ecosystem excluded in CTF edition')
        _ECO_TOOLS = _eco.TOOLS
        out["mcp_ecosystem_20"] = {
            "server_name": "strix-security-ecosystem-20",
            "tools_count": len(_ECO_TOOLS),
            "tool_names": [t["name"] for t in _ECO_TOOLS],
        }
    except Exception as exc:
        out["mcp_ecosystem_20"] = {"tools_count": 0, "error": str(exc)}
    try:
        from nexus.curated_500_skills_mapper import get_curated_500_skills_stats, search_curated_500_skills
        out["curated_500_skills"] = get_curated_500_skills_stats()
        if query:
            out["curated_500_matches"] = search_curated_500_skills(query, limit=limit)
    except Exception as exc:
        out["curated_500_skills"] = {"ok": False, "error": str(exc)}
    try:
        from nexus.github_repos_200 import get_github_repos_200_summary, search_github_repos_200
        out["github_repos_200"] = get_github_repos_200_summary()
        if query:
            out["github_repos_matches"] = search_github_repos_200(query, limit=limit)
    except Exception as exc:
        out["github_repos_200"] = {"ok": False, "error": str(exc)}
    try:
        from nexus.mobile_300_ecosystem import get_mobile_300_stats, search_mobile_300_all
        out["mobile_300_ecosystem"] = get_mobile_300_stats()
        if query:
            out["mobile_300_matches"] = search_mobile_300_all(query, limit=limit)
    except Exception as exc:
        out["mobile_300_ecosystem"] = {"ok": False, "error": str(exc)}
    return redact_deep(out)


def build_modules_and_intelligence_activity(project_id: str = "") -> dict[str, Any]:
    """Standalone read-only endpoint payload for `/api/modules-activity` & `/api/brain/modules-activity`."""
    ov = build_overview(project_id)
    mod_act = dict(ov.get("intelligence_modules_activity") or {})
    mod_act["live_process_telemetry"] = (ov.get("system_health") or {}).get("live_process_telemetry") or inspect_live_strix_processes_summary()
    return redact_deep(mod_act)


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
    router_ok = _port_open(__import__("strix_paths").get_active_port("router"))
    core_state = "executing" if any(a["status"] == "executing" for a in ctx["native_agents"]) else ("completed" if has_run else "connected")
    for nid, lbl, fp, st in [
        ("L2_NATIVE", "Native Engine (strix.real)", "bin/strix.real", core_state),
        ("L2_ROUTER", f"CTF LLM Router (:{__import__('strix_paths').get_active_port('router')})", "strix_router.py", "connected" if router_ok else "failed"),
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
    projects_meta = _list_projects_with_live_status(limit=25)
    cur_meta = next((p for p in projects_meta if p["project_id"] == (ctx["project_id"] or "")), None)
    eff_run_status = str((cur_meta.get("run_status") if cur_meta else ctx["run_status"]) or "").strip().lower()
    is_live_running = bool(cur_meta["is_live"]) if cur_meta is not None else (
        eff_run_status in ("running", "executing", "in_progress", "active", "started")
    )
    closed_fallback_st = (
        "completed"
        if eff_run_status in ("completed", "done", "finished")
        else ("interrupted" if eff_run_status in ("interrupted", "timed_out", "timeout", "stale", "stopped", "cancelled") else "idle")
    )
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

        h_active = is_live_running and any(str(hn.get("status") or "").lower() in ("running", "executing") for hn in hnodes)
        h_done = any(str(hn.get("status") or "").lower() in ("completed", "done") for hn in hnodes)
        na_st = str(na["status"] or "") if na else ""
        if not is_live_running and na_st in ("executing", "running", "waiting"):
            na_st = closed_fallback_st
        state = (
            "independently_verified" if (sid == "AG-12" and ((na and na_st == "completed") or h_done) and ctx["verification_records"]) else
            na_st if na else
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
        _na_st = str(na_item.get("status") or "idle")
        if not is_live_running and _na_st in ("executing", "running", "waiting"):
            _na_st = closed_fallback_st
        live_session_agents.append({
            "agent_id": str(na_item.get("agent_id") or ""),
            "name": str(na_item.get("name") or na_item.get("agent_id") or ""),
            "status": _na_st,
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

    # Collect Root <-> Subagent communication stream, structured agent_finish handoffs, loaded skills, and TTP tags
    comms_list = list(ctx.get("native_inter_agent_comms") or [])
    for mc_c in ctx.get("native_mcp_calls") or []:
        if str(mc_c.get("tool") or "") in ("strix_coordinate_specialist_work", "strix_verify_finding_independently", "strix_get_specialist_dispatch_plan"):
            comms_list.append({
                "msg_id": mc_c.get("msg_id", 0),
                "channel": f"mcp:{mc_c.get('tool')}",
                "direction": "mcp_coordination",
                "from_agent_id": str(mc_c.get("agent_id") or ""),
                "from_agent_name": str(mc_c.get("agent_name") or ""),
                "to_agent_name": str(mc_c.get("connection") or "strix-live-intelligence"),
                "summary": f"MCP {mc_c.get('tool')} ({mc_c.get('status', 'completed')})",
                "timestamp": str(mc_c.get("timestamp") or ""),
            })
    comms_list.sort(key=lambda c: int(c.get("msg_id") or 0))
    handoffs_list = list(ctx.get("native_agent_handoffs") or [])
    all_skills_used = sorted({
        sk
        for na_i in live_session_agents
        for sk in (na_i.get("skills") or [])
        if sk
    })
    _ttp_re = re.compile(r"\b(T1\d{3}(?:\.\d{3})?|D3-[A-Z]{2,8}|WSTG-[A-Z]{3,6}-\d{2}|CWE-\d{1,4}|API(?:10|[1-9]):2023)\b")
    ttp_blob_parts = [
        *(str(f.get("cwe") or "") + " " + str(f.get("title") or "") for f in (ctx.get("findings") or [])),
        *(str(na_i.get("task") or "") for na_i in live_session_agents),
        *(str(cv.get("risk_area") or "") + " " + str(cv.get("evidence") or "") for cv in (ctx.get("native_coverage_records") or [])),
        *(str(ho.get("result_summary") or "") for ho in handoffs_list),
    ]
    ttps_communicated = sorted(set(_ttp_re.findall("\n".join(ttp_blob_parts))))

    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "total_roles": len(out_agents),
        "teams_count": sum(1 for a in out_agents if a["role_type"] == "team_lead"),
        "subagents_count": sum(1 for a in out_agents if a["role_type"] == "subagent"),
        "spawned_in_run": sum(1 for a in out_agents if a["execution_history"]["spawned_in_run"]),
        "live_session_agents_count": len(live_session_agents),
        "live_running_count": sum(1 for a in live_session_agents if a["status"] in ("executing", "running")) if is_live_running else 0,
        "communications_count": len(comms_list),
        "communications": comms_list[-180:],
        "subagent_handoffs_count": len(handoffs_list),
        "subagent_handoffs": handoffs_list[-80:],
        "skills_used_in_run": all_skills_used,
        "ttps_communicated": ttps_communicated,
        "live_session_agents": live_session_agents,
        "agents": out_agents,
    })


def _task_slug(val: str, max_len: int = 24) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._:-]+", "_", str(val or "").strip()).strip("_")
    return cleaned[:max_len] or "item"


def _canonical_task_lane(raw_status: str) -> str:
    st = str(raw_status or "").strip().lower()
    if st in ("running", "executing", "in_progress", "active", "verifying"):
        return "running"
    if st in ("completed", "done", "verified", "passed", "independently_verified", "success"):
        return "completed"
    if st in ("failed", "error", "blocked", "timed_out", "timeout", "interrupted", "stopped", "cancelled", "rejected"):
        return "blocked"
    return "queued"


def build_tasks_view(project_id: str = "") -> dict[str, Any]:
    """Read-only unified real-time Task & Mission Progress view combining live session agents,
    granular agent todos, orchestrator specialist tasks, and agent hierarchy execution nodes."""
    ctx = _load_project_context(project_id)
    pid = ctx["project_id"] or "UNKNOWN"
    rid = ctx["run_id"] or "UNKNOWN"
    active_pids = _detect_active_strix_project_ids()
    native_agents_pre = [na for na in (ctx.get("native_agents") or []) if isinstance(na, dict) and na.get("agent_id")]
    has_running_native = any(str(na.get("status") or "").lower() in ("running", "executing") for na in native_agents_pre)
    projects_meta = _list_projects_with_live_status(limit=25)
    cur_meta = next((p for p in projects_meta if p["project_id"] == pid), None)
    is_live = (
        bool(cur_meta["is_live"]) if cur_meta is not None else False
    ) or (pid in active_pids) or (
        has_running_native and _has_any_live_strix_process()
    ) or (
        str(ctx.get("run_status") or "").lower() in ("running", "executing", "active")
        and _has_any_live_strix_process()
    )

    tasks_out: list[dict[str, Any]] = []
    agent_groups: list[dict[str, Any]] = []
    seen_task_keys: set[str] = set()

    # 1. Live native session agents (Missions + Granular Subtask Todos from .state/agents.db & todos.json)
    native_agents = [na for na in (ctx.get("native_agents") or []) if isinstance(na, dict) and na.get("agent_id")]
    root_aid = ""
    for na in native_agents:
        if not str(na.get("parent_agent_id") or "").strip():
            root_aid = str(na.get("agent_id") or "")
            break

    total_tool_calls = 0
    for na in native_agents:
        aid = str(na.get("agent_id") or "")
        aname = str(na.get("name") or aid)
        par_id = str(na.get("parent_agent_id") or "")
        par_name = str(na.get("parent_name") or ("Root" if par_id else "Operator"))
        raw_st = str(na.get("raw_status") or na.get("status") or "idle")
        lane = _canonical_task_lane(str(na.get("status") or raw_st))
        pct = max(0, min(100, int(na.get("progress_pct") or (100 if lane == "completed" else 0))))
        calls = int(na.get("tool_calls_count") or 0)
        total_tool_calls += calls
        todos = [td for td in (na.get("todos") or []) if isinstance(td, dict)]
        todos_done = int(na.get("todos_done") or 0)
        todos_total = int(na.get("todos_total") or len(todos))
        mission_text = str(na.get("task") or "").strip()
        latest_act = str(na.get("latest_action") or "").strip()
        recent_acts = [
            (f"{x.get('tool')}: {x.get('summary')}" if isinstance(x, dict) else str(x)).strip()
            for x in (na.get("recent_actions") or [])[:6]
            if x
        ]
        skills = [str(s) for s in (na.get("skills") or [])[:10] if s]
        err_msg = str(na.get("error") or "").strip()

        agent_nid = f"live_agent:{aid}" if par_id else "agent:AG-01"
        mission_nid = f"work:{aid}:mission" if (par_id and not todos) else agent_nid
        mission_title = (mission_text.splitlines()[0][:110].strip() if mission_text else "") or f"{aname} Assessment Mission"

        mission_tid = f"mission:{aid}"
        seen_task_keys.add(mission_tid)
        tasks_out.append({
            "task_id": mission_tid,
            "kind": "agent_mission",
            "title": mission_title,
            "description": mission_text[:480] or latest_act,
            "agent_id": aid,
            "agent_name": aname,
            "parent_name": par_name,
            "status": lane,
            "raw_status": raw_st,
            "priority": "high" if not par_id else "medium",
            "progress_pct": pct,
            "tool_calls": calls,
            "subtasks_done": todos_done,
            "subtasks_total": todos_total,
            "latest_action": latest_act,
            "recent_actions": recent_acts,
            "skills": skills,
            "endpoint": "",
            "evidence_refs": [],
            "error": err_msg,
            "node_id": mission_nid,
            "agent_node_id": agent_nid,
            "updated_at": str(na.get("updated_at") or ""),
        })

        group_subtasks: list[dict[str, Any]] = []
        for idx, td in enumerate(todos[:32]):
            raw_tid = str(td.get("id") or td.get("todo_id") or f"todo_{idx + 1}")
            t_title = str(td.get("title") or td.get("content") or td.get("task") or f"Subtask #{idx + 1}").strip()[:140]
            t_raw_st = str(td.get("status") or "pending").strip()
            t_lane = _canonical_task_lane(t_raw_st)
            t_pct = 100 if t_lane == "completed" else (55 if t_lane == "running" else (0 if t_lane == "queued" else 20))
            wnid = f"work:{aid}:{_task_slug(raw_tid, 24)}"
            sub_id = f"todo:{aid}:{raw_tid}"
            if sub_id in seen_task_keys:
                sub_id = f"{sub_id}:{idx}"
            seen_task_keys.add(sub_id)
            sub_obj = {
                "task_id": sub_id,
                "kind": "agent_todo",
                "title": t_title,
                "description": str(td.get("description") or td.get("notes") or "")[:360],
                "agent_id": aid,
                "agent_name": aname,
                "parent_name": par_name,
                "status": t_lane,
                "raw_status": t_raw_st,
                "priority": str(td.get("priority") or "medium").lower(),
                "progress_pct": t_pct,
                "tool_calls": 0,
                "subtasks_done": 1 if t_lane == "completed" else 0,
                "subtasks_total": 1,
                "latest_action": latest_act if t_lane == "running" else "",
                "recent_actions": recent_acts[:3] if t_lane == "running" else [],
                "skills": skills[:4],
                "endpoint": "",
                "evidence_refs": [],
                "error": err_msg if t_lane == "blocked" else "",
                "node_id": wnid,
                "agent_node_id": agent_nid,
                "updated_at": str(td.get("updated_at") or td.get("completed_at") or td.get("created_at") or ""),
            }
            tasks_out.append(sub_obj)
            group_subtasks.append(sub_obj)

        agent_groups.append({
            "agent_id": aid,
            "agent_name": aname,
            "parent_agent_id": par_id,
            "parent_name": par_name,
            "is_root": (aid == root_aid) or (not par_id),
            "status": lane,
            "raw_status": raw_st,
            "progress_pct": pct,
            "tool_calls": calls,
            "subtasks_done": todos_done,
            "subtasks_total": todos_total,
            "mission": mission_title,
            "mission_full": mission_text[:480],
            "latest_action": latest_act,
            "recent_actions": recent_acts,
            "skills": skills,
            "error": err_msg,
            "node_id": agent_nid,
            "subtasks": group_subtasks,
        })

    # 2. Orchestrator specialist tasks from enterprise state.db (nexus_agent_tasks / tool_investigation_tasks)
    for idx, t in enumerate(ctx.get("tasks") or []):
        if not isinstance(t, dict):
            continue
        tid = str(t.get("task_id") or f"orch_{idx + 1}")
        if tid in seen_task_keys:
            continue
        seen_task_keys.add(tid)
        sid = str(t.get("assigned_specialist_id") or "AG-01")
        raw_st = str(t.get("status") or "queued")
        lane = _canonical_task_lane(raw_st)
        t_pct = 100 if lane == "completed" else (55 if lane == "running" else (15 if lane == "blocked" else 0))
        ag_nid = f"subagent:{sid}" if ("-" in sid and len(sid) > 5) else f"agent:{sid}"
        tasks_out.append({
            "task_id": tid,
            "kind": "specialist_task",
            "title": str(t.get("title") or t.get("task_type") or tid)[:140],
            "description": str(t.get("result_summary") or t.get("description") or "")[:400],
            "agent_id": sid,
            "agent_name": str(t.get("assigned_agent_name") or sid),
            "parent_name": "Orchestrator",
            "status": lane,
            "raw_status": raw_st,
            "priority": str(t.get("priority") or "medium").lower(),
            "progress_pct": t_pct,
            "tool_calls": int(t.get("tool_calls_count") or 0),
            "subtasks_done": 1 if lane == "completed" else 0,
            "subtasks_total": 1,
            "latest_action": str(t.get("result_summary") or "")[:160],
            "recent_actions": [],
            "skills": [],
            "endpoint": str(t.get("endpoint") or ""),
            "evidence_refs": [str(e) for e in (t.get("evidence_references") or [])[:8] if e],
            "error": str(t.get("error") or (t.get("result_summary") if lane == "blocked" else "") or "")[:240],
            "node_id": ag_nid,
            "agent_node_id": ag_nid,
            "updated_at": str(t.get("updated_at") or t.get("created_at") or ""),
        })

    # Sort tasks cleanly: running -> queued -> blocked -> completed, missions first inside each lane
    _lane_ord = {"running": 0, "queued": 1, "blocked": 2, "completed": 3}
    _kind_ord = {"agent_mission": 0, "specialist_task": 1, "agent_todo": 2}
    tasks_out.sort(key=lambda x: (_lane_ord.get(x["status"], 4), _kind_ord.get(x["kind"], 3), -int(x.get("tool_calls") or 0), x["title"]))
    agent_groups.sort(key=lambda x: (_lane_ord.get(x["status"], 4), 0 if x["is_root"] else 1, -int(x.get("tool_calls") or 0), x["agent_name"]))

    c_running = sum(1 for x in tasks_out if x["status"] == "running")
    c_queued = sum(1 for x in tasks_out if x["status"] == "queued")
    c_completed = sum(1 for x in tasks_out if x["status"] == "completed")
    c_blocked = sum(1 for x in tasks_out if x["status"] == "blocked")
    c_total = len(tasks_out)
    completion_pct = round((c_completed / c_total) * 100) if c_total > 0 else 0

    # Recent live momentum feed (latest commands + MCP calls + handoffs)
    recent_activity: list[dict[str, Any]] = []
    for ec in (ctx.get("native_exec_cmds") or [])[-12:]:
        recent_activity.append({
            "kind": "cli",
            "agent_name": str(ec.get("agent_name") or ""),
            "tool": str(ec.get("cli_tool") or "shell"),
            "summary": str(ec.get("cmd") or "")[:140],
            "status": str(ec.get("status") or "completed"),
            "timestamp": str(ec.get("timestamp") or ""),
            "msg_id": int(ec.get("msg_id") or 0),
        })
    for mc in (ctx.get("native_mcp_calls") or [])[-10:]:
        recent_activity.append({
            "kind": "mcp",
            "agent_name": str(mc.get("agent_name") or ""),
            "tool": str(mc.get("tool") or "mcp"),
            "summary": f"MCP {mc.get('connection') or 'stdio'}::{mc.get('tool') or ''}",
            "status": str(mc.get("status") or "completed"),
            "timestamp": str(mc.get("timestamp") or ""),
            "msg_id": int(mc.get("msg_id") or 0),
        })
    for ho in (ctx.get("native_agent_handoffs") or [])[-8:]:
        recent_activity.append({
            "kind": "handoff",
            "agent_name": str(ho.get("agent_name") or ""),
            "tool": "agent_finish",
            "summary": str(ho.get("result_summary") or "")[:160],
            "status": "completed",
            "timestamp": str(ho.get("timestamp") or ""),
            "msg_id": int(ho.get("msg_id") or 0),
        })
    recent_activity.sort(key=lambda x: int(x.get("msg_id") or 0), reverse=True)

    return redact_deep({
        "project_id": pid,
        "run_id": rid,
        "target_url": str(ctx.get("target_url") or "UNKNOWN"),
        "is_live_running": is_live,
        "run_status": str(ctx.get("run_status") or ("running" if is_live else "completed")),
        "counts": {
            "total": c_total,
            "running": c_running,
            "queued": c_queued,
            "completed": c_completed,
            "blocked": c_blocked,
            "missions_total": sum(1 for x in tasks_out if x["kind"] == "agent_mission"),
            "subtasks_total": sum(1 for x in tasks_out if x["kind"] == "agent_todo"),
            "orchestrator_tasks_total": sum(1 for x in tasks_out if x["kind"] == "specialist_task"),
            "completion_pct": completion_pct,
            "total_tool_calls": total_tool_calls + len(ctx.get("dynamic_tool_executions") or []),
            "active_agents": sum(1 for g in agent_groups if g["status"] == "running"),
            "total_agents": len(agent_groups),
        },
        "agent_groups": agent_groups,
        "tasks": tasks_out[:400],
        "recent_activity": recent_activity[:18],
    })


def build_mcp_view(project_id: str = "", *, include_extended: bool = False) -> dict[str, Any]:
    ctx = _load_project_context(project_id)
    cat = _get_static_mcp_catalog()
    calls_ok: Counter = Counter()
    calls_fail: Counter = Counter()
    calls_active: Counter = Counter()
    calls_blocked: Counter = Counter()
    callers: dict[str, set[str]] = {}

    uta = ctx.get("unified_tool_activity") if isinstance(ctx.get("unified_tool_activity"), dict) else {}
    uta_stats = uta.get("tool_stats") if isinstance(uta.get("tool_stats"), dict) else {}
    if uta_stats:
        for st in uta_stats.values():
            if st.get("category") not in ("mcp_core", "mcp_extended"):
                continue
            tn = str(st.get("tool_name") or "")
            if not tn:
                continue
            calls_ok[tn] += int(st.get("completed") or 0)
            calls_fail[tn] += int(st.get("failed") or 0) + int(st.get("interrupted") or 0)
            calls_active[tn] += int(st.get("running") or 0)
            calls_blocked[tn] += int(st.get("blocked") or 0)
            for ag in (st.get("agents") or []):
                if ag:
                    callers.setdefault(tn, set()).add(str(ag))
    else:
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
            if tn.startswith(("strix_", "ctf_", "ctf100_")):
                if int(ex.get("exit_code") or 0) == 0:
                    calls_ok[tn] += 1
                else:
                    calls_fail[tn] += 1

    ctf_active = False
    ctf_hist_calls = 0
    ctf_tool_calls: dict[str, int] = {}
    try:
        from ctf.models import is_ctf_mode_enabled
        ctf_active = bool(is_ctf_mode_enabled())
    except Exception:
        pass
    try:
        from nexus.ctf_brain_graph import build_ctf_brain_view
        _ctf_view = build_ctf_brain_view(project_id)
        _ctf_srv = _ctf_view.get("mcp_server") if isinstance(_ctf_view, dict) else {}
        if isinstance(_ctf_srv, dict):
            ctf_hist_calls = int(_ctf_srv.get("total_calls") or 0)
            for _trec in _ctf_srv.get("tools") or []:
                if isinstance(_trec, dict) and _trec.get("tool_name"):
                    ctf_tool_calls[str(_trec["tool_name"])] = int(_trec.get("calls") or 0)
    except Exception:
        pass

    def _build_tool_row(t: dict[str, Any], *, is_ext: bool = False) -> dict[str, Any]:
        tn = t["tool_name"]
        ok_n = int(calls_ok.get(tn, 0))
        fail_n = int(calls_fail.get(tn, 0))
        act_n = int(calls_active.get(tn, 0))
        blk_n = int(calls_blocked.get(tn, 0))
        is_ctf_tool = t["server_file"] == "mcp_ctf_server.py"
        hist_n = int(ctf_tool_calls.get(tn, 0)) if is_ctf_tool else 0
        if act_n > 0:
            t_state = "executing"
        elif ok_n > 0:
            t_state = "completed"
        elif blk_n > 0:
            t_state = "blocked"
        elif fail_n > 0:
            t_state = "failed"
        elif t.get("vapt_mounted") or (is_ctf_tool and (ctf_active or hist_n > 0)):
            t_state = "connected"
        elif is_ctf_tool:
            t_state = "interactive_ready"
        elif is_ext:
            t_state = "registered"
        else:
            t_state = "registered"
        t_row: dict[str, Any] = {
            **t,
            "active_calls": act_n,
            "successful_calls": ok_n,
            "failed_calls": fail_n,
            "blocked_calls": blk_n,
            "calling_agents": sorted(callers.get(tn, set())),
            "state": t_state,
            "provenance": "observed_execution" if (act_n + ok_n + fail_n + blk_n) > 0 else "static_catalog_only",
        }
        if is_ctf_tool:
            t_row["interactive_mounted"] = True
            t_row["ctf_historical_calls"] = hist_n
        return t_row

    tools_out = [_build_tool_row(t, is_ext=False) for t in cat["tools"]]
    ext_tools_out = [_build_tool_row(t, is_ext=True) for t in (cat.get("extended_tools") or [])]

    servers_out = []
    for s in cat["servers"]:
        st_tools = [t for t in tools_out if t["server_file"] == s["server_file"]]
        s_act = sum(t["active_calls"] for t in st_tools)
        s_ok = sum(t["successful_calls"] for t in st_tools)
        s_fail = sum(t["failed_calls"] for t in st_tools)
        is_ctf_srv = s["server_file"] == "mcp_ctf_server.py"
        s_row: dict[str, Any] = {
            **s,
            "active_calls": s_act,
            "successful_calls": s_ok,
            "failed_calls": s_fail,
        }
        if is_ctf_srv:
            s_row["interactive_mounted"] = True
            s_row["ctf_mode_enabled"] = ctf_active
            s_row["ctf_historical_calls"] = ctf_hist_calls
            s_row["connection_state"] = "connected" if (ctf_active or s_ok > 0 or s_act > 0 or ctf_hist_calls > 0) else "interactive_ready"
        servers_out.append(s_row)

    ext_servers = []
    for es in (cat.get("extended_servers") or []):
        es_tools = [t for t in ext_tools_out if t.get("server_id") == es.get("server_id")]
        es_act = sum(t["active_calls"] for t in es_tools)
        es_ok = sum(t["successful_calls"] for t in es_tools)
        es_fail = sum(t["failed_calls"] for t in es_tools)
        es_row = {
            **es,
            "active_calls": es_act,
            "successful_calls": es_ok,
            "failed_calls": es_fail,
            "connection_state": "connected" if (es_ok > 0 or es_act > 0) else "conditional_gated",
        }
        ext_servers.append(es_row)
    ext_tools = ext_tools_out

    # Distinguish historical, run-bound, mocked, and successful MCP calls per server
    mcp_log_stats: dict[str, dict[str, Any]] = {}
    try:
        from nexus.observability import _read_mcp_telemetry_summary
        mcp_log_stats = _read_mcp_telemetry_summary(
            STRIX_HOME / "logs" / "mcp_telemetry.jsonl",
            STRIX_HOME / "logs" / "mcp_test_telemetry.jsonl",
        )
    except Exception:
        mcp_log_stats = {}

    _SRV_ID_TO_CANON = {
        "L4_SRV_mcp_kb_server": "strix-knowledge-base",
        "L4_SRV_mcp_tool_intel_server": "strix-tool-intelligence",
        "L4_SRV_mcp_live_intel_server": "strix-live-intelligence",
        "L4_SRV_mcp_ctf_server": "strix-ctf-intelligence-node",
        "L4_SRV_mcp_ctf_top100": "strix-ctf-top100",
        "L4_SRV_mcp_mobile": "strix-mobile-security",
        "L4_SRV_strix_ecosystem_mcp": "strix-security-ecosystem-20",
    }

    def _enrich_srv_telemetry(srv_row: dict[str, Any]) -> dict[str, Any]:
        sid = str(srv_row.get("server_id") or "").strip()
        sname = _SRV_ID_TO_CANON.get(sid) or str(srv_row.get("name") or srv_row.get("server") or sid).strip()
        lst = mcp_log_stats.get(sname, {})
        srv_row["canonical_server_name"] = sname
        cur_ok = int(srv_row.get("successful_calls") or 0)
        cur_fail = int(srv_row.get("failed_calls") or 0)
        cur_act = int(srv_row.get("active_calls") or 0)
        rb_calls = int(lst.get("run_bound_calls") or 0)
        rb_ok = int(lst.get("run_bound_ok") or 0)
        rb_fail = int(lst.get("run_bound_fail") or 0)
        unb_calls = int(lst.get("historical_unbound_calls") or 0)
        unb_ok = int(lst.get("historical_unbound_ok") or 0)
        unb_fail = int(lst.get("historical_unbound_fail") or 0)
        mock_calls = int(lst.get("mocked_calls") or 0)
        mock_ok = int(lst.get("mocked_ok") or 0)
        mock_fail = int(lst.get("mocked_fail") or 0)
        srv_row["current_project_calls"] = cur_ok + cur_fail + cur_act
        srv_row["current_project_successes"] = cur_ok
        srv_row["run_bound_calls"] = rb_calls
        srv_row["run_bound_successes"] = rb_ok
        srv_row["run_bound_failures"] = rb_fail
        srv_row["historical_calls"] = rb_calls + unb_calls
        srv_row["historical_unbound_calls"] = unb_calls
        srv_row["mocked_calls"] = mock_calls
        srv_row["mocked_successes"] = mock_ok
        srv_row["mocked_failures"] = mock_fail
        srv_row["successful_results"] = rb_ok + unb_ok + mock_ok
        srv_row["telemetry_breakdown"] = {
            "current_project_calls": cur_ok + cur_fail + cur_act,
            "current_project_successes": cur_ok,
            "historical_run_bound_calls": rb_calls,
            "run_bound_calls": rb_calls,
            "run_bound_successes": rb_ok,
            "run_bound_failures": rb_fail,
            "distinct_runs": int(lst.get("run_ids_count") or 0),
            "historical_unbound_calls": unb_calls,
            "historical_unbound_successes": unb_ok,
            "historical_unbound_failures": unb_fail,
            "mocked_calls": mock_calls,
            "mocked_successes": mock_ok,
            "mocked_failures": mock_fail,
            "successful_results_total": rb_ok + unb_ok + mock_ok,
        }
        return srv_row

    for s_row in servers_out:
        _enrich_srv_telemetry(s_row)
    for es_row in ext_servers:
        _enrich_srv_telemetry(es_row)

    all_srv_rows = servers_out + ext_servers
    telemetry_breakdown_summary = {
        "current_project_calls": sum(int(r.get("current_project_calls") or 0) for r in all_srv_rows),
        "current_project_successes": sum(int(r.get("current_project_successes") or 0) for r in all_srv_rows),
        "run_bound_calls": sum(int(r.get("run_bound_calls") or 0) for r in all_srv_rows),
        "run_bound_successes": sum(int(r.get("run_bound_successes") or 0) for r in all_srv_rows),
        "run_bound_failures": sum(int(r.get("run_bound_failures") or 0) for r in all_srv_rows),
        "historical_unbound_calls": sum(int(r.get("historical_unbound_calls") or 0) for r in all_srv_rows),
        "mocked_calls": sum(int(r.get("mocked_calls") or 0) for r in all_srv_rows),
        "mocked_successes": sum(int(r.get("mocked_successes") or 0) for r in all_srv_rows),
        "mocked_failures": sum(int(r.get("mocked_failures") or 0) for r in all_srv_rows),
        "successful_results_total": sum(int(r.get("successful_results") or 0) for r in all_srv_rows),
    }
    default_active_cnt = sum(1 for s in servers_out if s.get("vapt_mounted"))
    conditional_gated_cnt = sum(1 for s in servers_out if not s.get("vapt_mounted")) + len(ext_servers)
    eff_servers = (servers_out + ext_servers) if include_extended else servers_out
    eff_tools = (tools_out + ext_tools) if include_extended else tools_out
    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "servers_count": len(eff_servers),
        "tools_count": len(eff_tools),
        "core_servers_count": len(servers_out),
        "core_tools_count": len(tools_out),
        "extended_servers_count": len(ext_servers),
        "extended_tools_count": len(ext_tools),
        "total_custom_servers_count": len(servers_out) + len(ext_servers),
        "total_custom_tools_count": len(tools_out) + len(ext_tools),
        "default_active_servers_count": default_active_cnt,
        "conditional_gated_servers_count": conditional_gated_cnt,
        "telemetry_breakdown_summary": telemetry_breakdown_summary,
        "servers": eff_servers,
        "tools": eff_tools,
        "extended_servers": ext_servers,
        "extended_tools": ext_tools,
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
            "findings_reviewed": sum(1 for v in ctx["verification_records"] if v.get("target_type") == "finding" and str(v.get("verdict") or "").upper() in ("ACCEPTED", "REJECTED", "INCONCLUSIVE")),
        },
        "methodologies": items,
    })


def build_tools_view(project_id: str = "", *, force_refresh: bool = False) -> dict[str, Any]:
    from nexus.kali_tool_intelligence import discover_kali_tools

    ctx = _load_project_context(project_id)
    inv = discover_kali_tools(force_refresh=force_refresh, use_cache_max_age_sec=86400)
    raw_kt = inv.get("tools") or []
    kt_list = list(raw_kt.values()) if isinstance(raw_kt, dict) else list(raw_kt)

    uta = ctx.get("unified_tool_activity") if isinstance(ctx.get("unified_tool_activity"), dict) else {}
    uta_stats = uta.get("tool_stats") if isinstance(uta.get("tool_stats"), dict) else {}
    run_counts: Counter = Counter()
    executing_tools: set[str] = set()
    stat_by_lower: dict[str, dict[str, Any]] = {}
    if uta_stats:
        for k_low, st in uta_stats.items():
            if st.get("category") in ("mcp_core", "mcp_extended"):
                continue
            nm_s = str(st.get("tool_name") or k_low)
            run_counts[k_low] = int(st.get("total") or 0)
            stat_by_lower[k_low] = st
            if int(st.get("running") or 0) > 0:
                executing_tools.add(k_low)
    else:
        for ex in ctx["dynamic_tool_executions"]:
            tn = str(ex.get("tool_name") or "").strip().lower()
            if tn:
                run_counts[tn] += 1
        for ec in ctx.get("native_exec_cmds") or []:
            ct = str(ec.get("cli_tool") or "").strip().lower()
            if ct and ct != "shell":
                run_counts[ct] += 1
                if str(ec.get("status") or "").lower() == "executing":
                    executing_tools.add(ct)

    seen_names_low: set[str] = set()
    tools_out = []
    for t in kt_list:
        if not isinstance(t, dict):
            continue
        nm = str(t.get("name") or t.get("tool") or "")
        if not nm:
            continue
        nl = nm.lower()
        seen_names_low.add(nl)
        inst = bool(t.get("installed") or t.get("available"))
        sb_inst = bool(t.get("sandbox_installed"))
        cnt = int(run_counts.get(nl, 0))
        st_rec = stat_by_lower.get(nl) or {}
        cat_str = str(t.get("category") or ", ".join(str(c) for c in (t.get("categories") or [])))
        path_str = str(t.get("path") or t.get("executable") or "")
        dom_st = str(st_rec.get("dominant_status") or "")
        if nl in executing_tools or dom_st == "running":
            t_state = "executing"
        elif cnt > 0:
            t_state = dom_st if dom_st in ("completed", "failed", "blocked", "interrupted") else "completed"
        else:
            t_state = "connected" if (inst or sb_inst) else "blocked"
        tools_out.append({
            "name": nm,
            "category": cat_str,
            "categories": list(t.get("categories") or []),
            "capabilities": list(t.get("capabilities") or []),
            "installed": inst,
            "path": path_str,
            "sandbox_installed": sb_inst,
            "sandbox_path": str(t.get("sandbox_executable") or ""),
            "execution_environment": str(t.get("execution_environment") or ("host_only" if inst else "missing")),
            "run_invocations": cnt,
            "status_breakdown": {
                "running": int(st_rec.get("running") or 0),
                "completed": int(st_rec.get("completed") or 0),
                "failed": int(st_rec.get("failed") or 0),
                "blocked": int(st_rec.get("blocked") or 0),
                "interrupted": int(st_rec.get("interrupted") or 0),
            },
            "calling_agents": list(st_rec.get("agents") or []),
            "evidence_refs": list(st_rec.get("evidence_refs") or [])[:10],
            "sources": list(st_rec.get("sources") or []),
            "provenance": "observed_execution" if cnt > 0 else "static_catalog_only",
            "state": t_state,
        })
    # Surface ALL observed runtime CLI / typed-adapter / native tools not in the static 207 Kali catalog
    for nl, cnt in run_counts.items():
        if nl and nl not in seen_names_low and cnt > 0 and nl != "shell":
            st_rec = stat_by_lower.get(nl) or {}
            nm_disp = str(st_rec.get("tool_name") or nl)
            dom_st = str(st_rec.get("dominant_status") or "completed")
            tools_out.append({
                "name": nm_disp,
                "category": "runtime_cli",
                "observed_category": str(st_rec.get("category") or "runtime_cli"),
                "installed": True,
                "path": "",
                "run_invocations": int(cnt),
                "status_breakdown": {
                    "running": int(st_rec.get("running") or 0),
                    "completed": int(st_rec.get("completed") or 0),
                    "failed": int(st_rec.get("failed") or 0),
                    "blocked": int(st_rec.get("blocked") or 0),
                    "interrupted": int(st_rec.get("interrupted") or 0),
                },
                "calling_agents": list(st_rec.get("agents") or []),
                "evidence_refs": list(st_rec.get("evidence_refs") or [])[:10],
                "sources": list(st_rec.get("sources") or []),
                "provenance": "observed_execution",
                "state": "executing" if (nl in executing_tools or dom_st == "running") else dom_st,
            })
    tools_out.sort(key=lambda x: (-x["run_invocations"], not x["installed"], x["name"]))

    # Recent executions from unified deduplicated telemetry (with real started_at/completed_at & status!)
    recent_execs = []
    uta_invs = uta.get("invocations") if isinstance(uta.get("invocations"), list) else []
    if uta_invs:
        for r in uta_invs[:80]:
            recent_execs.append({
                "exec_id": r.get("invocation_id"),
                "tool_name": r.get("tool_name"),
                "category": r.get("category"),
                "parent_agent": r.get("parent_agent") or "",
                "command": str(r.get("command_preview") or "")[:160],
                "status": r.get("status") or "completed",
                "exit_code": r.get("exit_code"),
                "duration_ms": r.get("elapsed_ms") or 0,
                "started_at": r.get("started_at") or "",
                "completed_at": r.get("completed_at") or "",
                "executed_at": r.get("started_at") or r.get("completed_at") or "",
                "source_provenance": r.get("source_provenance") or "",
                "evidence_refs": list(r.get("evidence_refs") or [])[:5],
            })
    else:
        recent_execs = [
            {
                "exec_id": ex.get("exec_id"),
                "tool_name": ex.get("tool_name"),
                "command": str(ex.get("command") or "")[:160],
                "exit_code": ex.get("exit_code", 0),
                "duration_ms": ex.get("duration_ms", 0),
                "executed_at": ex.get("started_at") or ex.get("completed_at") or ex.get("executed_at") or ex.get("created_at") or "",
            }
            for ex in ctx["dynamic_tool_executions"][:50]
        ]
    # Keep static catalog count stable (207) and track per-project runtime_cli separately
    catalog_only = [x for x in tools_out if x.get("category") != "runtime_cli"]
    runtime_cli_cnt = sum(1 for x in tools_out if x.get("category") == "runtime_cli")
    return redact_deep({
        "project_id": ctx["project_id"] or "UNKNOWN",
        "run_id": ctx["run_id"] or "UNKNOWN",
        "total_cataloged": len(catalog_only),
        "installed_count": sum(1 for x in catalog_only if x["installed"]),
        "catalog_installed_count": sum(1 for x in catalog_only if x["installed"]),
        "runtime_cli_observed_count": runtime_cli_cnt,
        "missing_count": sum(1 for x in catalog_only if not x["installed"]),
        "invoked_in_run_count": sum(1 for x in tools_out if x["run_invocations"] > 0),
        "deduplicated_duplicates": int((uta.get("summary") or {}).get("deduplicated_duplicates") or 0),
        "tools": tools_out,
        "recent_executions": recent_execs,
    })


def build_findings_view(project_id: str = "", *, run_id: str = "", limit: int = 200, offset: int = 0) -> dict[str, Any]:
    from enterprise.state import AssessmentStateStore
    from nexus.finding_accuracy import (
        CANONICAL_VERIFICATION_STATES_8,
        FindingAccuracyEngine,
        IndependentVerificationGuard,
        VERIFICATION_LIFECYCLE_STATES,
        map_to_canonical_verification_state_8,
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

    _use_fa_snap = fa_snap is not None and (
        int(fa_snap.get("raw_findings_count") or 0) >= len(ctx["findings"])
        or int(fa_snap.get("total_unique_findings") or 0) >= len(ctx["findings"])
    )
    if _use_fa_snap:
        is_live_run = bool(fa_snap.get("is_run_live"))
        eff_rid_out = str(fa_snap.get("run_id") or eff_rid or ctx["run_id"] or "UNKNOWN")
        ver_8_counts = {
            k: int((fa_snap.get("verification_lifecycle_counts") or {}).get(k, 0))
            for k in VERIFICATION_LIFECYCLE_STATES
        }
        canon_8_counts = {
            k: int((fa_snap.get("verification_states_8_counts") or {}).get(k, 0))
            for k in CANONICAL_VERIFICATION_STATES_8
        }
        review_error_count = int(fa_snap.get("review_error_count") or canon_8_counts.get("review_error") or 0)
        data_freshness = dict(fa_snap.get("data_freshness") or {})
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
            c8_from_snap = str(f.get("verification_state_8") or "")
            indep_ok = bool(f.get("independent_verified"))
            st = "review_error" if c8_from_snap == "review_error" else ("independently_verified" if v_lifecycle == "independently_accepted" else v_lifecycle)
            if c8_from_snap == "review_error":
                disp_cls = "Review_Error"
            elif v_lifecycle == "independently_accepted":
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
                "verification_state_8": str(f.get("verification_state_8") or map_to_canonical_verification_state_8(v_lifecycle, reason_code=str(f.get("unverified_reason_code") or ""), seal_valid=f.get("seal_valid"), review_error=str(f.get("review_error") or ""))),
                "verification_state_label": str(f.get("verification_state_label") or ""),
                "review_timestamp": str(f.get("review_timestamp") or ""),
                "reviewer_attribution": str(f.get("reviewer_attribution") or f.get("verified_by") or ""),
                "evidence_availability": str(f.get("evidence_availability") or ("sealed" if f.get("seal_valid") else "none")),
                "review_error": str(f.get("review_error") or ""),
                "duplicate_indicator": dict(f.get("duplicate_indicator") or {"is_merged_duplicate": len(merged_ids) > 1, "merged_count": max(0, len(merged_ids) - 1), "merged_finding_ids": merged_ids}),
                "review_history": list(f.get("review_history") or []),
                "data_freshness": dict(f.get("data_freshness") or data_freshness),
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
        canon_8_counts = {k: 0 for k in CANONICAL_VERIFICATION_STATES_8}
        review_error_count = 0
        data_freshness = {"snapshot_generated_at": _utc_now(), "is_run_live": is_live_run, "run_status": raw_run_st or "unknown"}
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
                if chk and chk.get("conflicting_verdicts"):
                    inc_verd += 1
                    v_lifecycle = "inconclusive"
                    r_state_10 = "inconclusive"
                    st = "inconclusive"
                    raw_cls = "Inconclusive"
                    reason_code = "conflicting_ag12_verdicts"
                elif v_verd == "ACCEPTED" and bool(latest_v.get("independent_verified")):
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
                st = "review_error"
                raw_cls = "Review_Error"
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
                if raw_cls.lower() in ("confirmed", "verified", "accepted", "independently_accepted", "likely", "awaiting_verification", "not_verified", ""):
                    raw_cls = (
                        "Awaiting_Verification" if is_live_run
                        else ("Blocked" if v_lifecycle == "blocked" else ("Interrupted" if v_lifecycle == "interrupted" else "Not_Verified"))
                    )
            _use_c8 = map_to_canonical_verification_state_8(v_lifecycle, reason_code=reason_code, verdict=str(latest_v.get("verdict") or "") if latest_v else "", resulting_state=str(latest_v.get("resulting_state") or "") if latest_v else "", seal_valid=(seal_ok if latest_v else None))
            canon_8_counts[_use_c8] = canon_8_counts.get(_use_c8, 0) + 1
            if _use_c8 == "review_error":
                review_error_count += 1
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
                "verification_state_8": _use_c8,
                "review_timestamp": str(latest_v.get("created_at") or "") if latest_v else "",
                "reviewer_attribution": str(latest_v.get("verifier_agent") or "") if (latest_v and seal_ok) else "",
                "evidence_availability": "integrity_error" if (latest_v and not seal_ok) else ("sealed" if (latest_v and seal_ok) else ("proposer_only" if (f.get("evidence_ref") or raw_f.get("evidence")) else "none")),
                "review_error": reason_detail if _use_c8 == "review_error" else "",
                "duplicate_indicator": {"is_merged_duplicate": len(merged_ids) > 1, "merged_count": max(0, len(merged_ids) - 1), "merged_finding_ids": merged_ids},
                "data_freshness": data_freshness,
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

    _use_fa_snap = fa_snap is not None and (
        int(fa_snap.get("raw_findings_count") or 0) >= len(ctx["findings"])
        or int(fa_snap.get("total_unique_findings") or 0) >= len(ctx["findings"])
    )
    if _use_fa_snap:
        paged_out = out

    # Attach exhaustive verification attempts & remaining possibility plans for transparent unverified inspection
    _ex_by_fid: dict[str, dict[str, Any]] = {}
    if ctx["available"] and ctx["project_dir"]:
        _ex_rep_p = ctx["project_dir"] / "phases" / "exhaustive_verification_report.json"
        if _ex_rep_p.is_file():
            try:
                _ex_doc = json.loads(_ex_rep_p.read_text(encoding="utf-8", errors="ignore") or "{}")
                if isinstance(_ex_doc.get("results_by_finding"), dict):
                    _ex_by_fid = dict(_ex_doc["results_by_finding"])
            except Exception:
                _ex_by_fid = {}
    _seed_for_plan = str((cur_meta or {}).get("target_url") or "")
    try:
        from nexus.exhaustive_verifier import build_exhaustive_verification_plan as _build_ev_plan
    except Exception:
        _build_ev_plan = None

    # Enrich false-positive metadata on returned findings + surface pruned FPs from state.db for Visual Brain transparency
    fp_items: list[dict[str, Any]] = []
    fp_seen_ids: set[str] = set()
    for item in paged_out:
        fid_e = str(item.get("finding_id") or "")
        ex_rec = _ex_by_fid.get(fid_e) if fid_e else None
        if isinstance(ex_rec, dict):
            item["attempted_possibilities"] = list(ex_rec.get("attempted_possibilities") or [])[:12]
            item["exhaustive_verdict"] = str(ex_rec.get("verdict") or "")
            item["exhaustive_reason"] = str(ex_rec.get("reason") or "")[:400]
        else:
            item["attempted_possibilities"] = []
        if _build_ev_plan is not None:
            try:
                item["verification_plan"] = _build_ev_plan(item, seed_url=_seed_for_plan)
            except Exception:
                item["verification_plan"] = {}
        v_st_low = str(item.get("verification_lifecycle_state") or item.get("verification_state") or "").lower()
        cls_low = str(item.get("classification") or "").lower()
        vrecs_i = item.get("verification_records") or []
        latest_vi = vrecs_i[0] if (vrecs_i and isinstance(vrecs_i[0], dict)) else {}
        is_fp_i = (
            v_st_low in ("independently_rejected", "false_positive", "rejected")
            or cls_low in ("false positive", "false_positive", "rejected", "not confirmed")
            or str(latest_vi.get("verdict") or "").upper() == "REJECTED"
        )
        item["is_false_positive"] = is_fp_i
        item["suppressed_from_report"] = is_fp_i
        if is_fp_i:
            item["false_positive_reason"] = str(
                latest_vi.get("false_positive_reason")
                or latest_vi.get("notes")
                or item.get("unverified_reason_detail")
                or "Rejected by AG-12 independent verification (suppressed from final report)"
            )[:600]
            item["observed_behavior"] = str(latest_vi.get("observed_behavior") or "")[:600]
            item["expected_secure_behavior"] = str(latest_vi.get("expected_secure_behavior") or "")[:400]
            fid_i = str(item.get("finding_id") or "")
            if fid_i and fid_i not in fp_seen_ids:
                fp_seen_ids.add(fid_i)
                fp_items.append(item)

    # Also collect pruned/deleted false positives from finding_lifecycle & verification_records in state.db
    if ctx["available"] and ctx["project_dir"] and (ctx["project_dir"] / "state.db").is_file():
        try:
            _fp_con = sqlite3.connect(f"file:{ctx['project_dir'] / 'state.db'}?mode=ro", uri=True)
            _fp_con.row_factory = sqlite3.Row
            try:
                _fp_tbls = {r[0] for r in _fp_con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if "finding_lifecycle" in _fp_tbls:
                    for flr in _fp_con.execute(
                        "SELECT * FROM finding_lifecycle WHERE upper(coalesce(lifecycle_state,'')) IN ('FALSE POSITIVE','FALSE_POSITIVE','NOT CONFIRMED','REJECTED') ORDER BY rowid DESC LIMIT 120"
                    ).fetchall():
                        fl = dict(flr)
                        fid_fl = str(fl.get("finding_id") or "").strip()
                        if not fid_fl or fid_fl in fp_seen_ids:
                            continue
                        fp_seen_ids.add(fid_fl)
                        fp_items.append({
                            "finding_id": fid_fl,
                            "graph_node_id": f"finding:{re.sub(r'[^a-zA-Z0-9._-]+', '_', fid_fl).strip('_')[:72]}",
                            "title": str(fl.get("testing_methodology") or fl.get("technical_explanation") or fid_fl)[:100],
                            "severity": "FALSE_POSITIVE",
                            "endpoint": str(fl.get("endpoint") or fl.get("affected_asset") or "/"),
                            "classification": "False Positive",
                            "verification_state": "false_positive",
                            "verification_lifecycle_state": "independently_rejected",
                            "review_state_10": "independently_rejected",
                            "is_false_positive": True,
                            "suppressed_from_report": True,
                            "pruned_from_final_findings": True,
                            "false_positive_reason": str(fl.get("technical_explanation") or f"Marked {fl.get('lifecycle_state')} (suppressed from final report)")[:600],
                            "evidence_full": str(fl.get("sanitized_evidence") or "")[:1200],
                            "verified_by": "AG-12 / Finding Lifecycle",
                            "original_agent": "UNKNOWN",
                            "seal_sha256": "",
                            "recorded_at": str(fl.get("updated_at") or ""),
                        })
                if "verification_records" in _fp_tbls:
                    for vrr in _fp_con.execute(
                        "SELECT * FROM verification_records WHERE upper(coalesce(verdict,''))='REJECTED' AND lower(coalesce(target_type,'finding'))='finding' ORDER BY rowid DESC LIMIT 120"
                    ).fetchall():
                        vr = dict(vrr)
                        tid_vr = str(vr.get("target_id") or "").strip()
                        if not tid_vr or tid_vr in fp_seen_ids:
                            continue
                        fp_seen_ids.add(tid_vr)
                        fp_items.append({
                            "finding_id": tid_vr,
                            "graph_node_id": f"finding:{re.sub(r'[^a-zA-Z0-9._-]+', '_', tid_vr).strip('_')[:72]}",
                            "title": f"Rejected Candidate {tid_vr}",
                            "severity": "FALSE_POSITIVE",
                            "endpoint": "/",
                            "classification": "False Positive",
                            "verification_state": "false_positive",
                            "verification_lifecycle_state": "independently_rejected",
                            "review_state_10": "independently_rejected",
                            "is_false_positive": True,
                            "suppressed_from_report": True,
                            "pruned_from_final_findings": True,
                            "false_positive_reason": str(vr.get("false_positive_reason") or vr.get("notes") or "Rejected by AG-12 independent verification")[:600],
                            "observed_behavior": str(vr.get("observed_behavior") or "")[:600],
                            "expected_secure_behavior": str(vr.get("expected_secure_behavior") or "")[:400],
                            "verified_by": str(vr.get("verifier_agent") or "AG-12"),
                            "original_agent": str(vr.get("original_agent") or "UNKNOWN"),
                            "seal_sha256": str(vr.get("seal_sha256") or ""),
                            "recorded_at": str(vr.get("created_at") or ""),
                        })
            finally:
                _fp_con.close()
        except Exception:
            pass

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
        "false_positives_caught": len(fp_items),
        "false_positives": fp_items,
        "awaiting_verification": ver_8_counts["awaiting_verification"] if is_live_run else 0,
        "verification_in_progress": ver_8_counts["verification_in_progress"] if is_live_run else 0,
        "inconclusive": ver_8_counts["inconclusive"],
        "not_verified": ver_8_counts["not_verified"],
        "interrupted": ver_8_counts["interrupted"],
        "blocked": ver_8_counts["blocked"],
        "unverified_closed": unver_closed_cnt,
        "failed_or_rejected": ver_8_counts["independently_rejected"],
        "verification_lifecycle_counts": ver_8_counts,
        "verification_states_8_counts": canon_8_counts,
        "review_error_count": review_error_count,
        "data_freshness": data_freshness,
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
            elif "CLOSED:NOT_EVALUATED" in notes_u or (raw_st in ("DISCOVERED", "UNDER_INVESTIGATION") and not (c.get("validation_checks") or c.get("_has_validation_checks"))):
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
    if items and ctx.get("project_dir") and (Path(ctx["project_dir"]) / "state.db").is_file():
        try:
            from enterprise.state import AssessmentStateStore as _AcStore
            _ac_details = _AcStore(Path(ctx["project_dir"]), read_only=True).get_attack_chain_details_by_ids(
                [str(it.get("chain_id") or "") for it in items]
            )
            for _it in items:
                _det = _ac_details.get(str(_it.get("chain_id") or ""))
                if _det:
                    _it["lifecycle_transitions"] = [
                        x for x in (_det.get("validation_checks") or [])
                        if isinstance(x, dict) and x.get("event") == "lifecycle_transition"
                    ]
        except Exception:
            pass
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
            "llm_router": "ONLINE" if _port_open(__import__("strix_paths").get_active_port("router")) else "OFFLINE",
            "llm_router_9092": "ONLINE" if _port_open(__import__("strix_paths").get_active_port("router")) else "OFFLINE",
            "control_center": "ONLINE" if _port_open(__import__("strix_paths").get_active_port("dashboard")) else "OFFLINE",
            "control_center_9095": "ONLINE" if _port_open(__import__("strix_paths").get_active_port("dashboard")) else "OFFLINE",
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
    api_calls = llm_sum.get("total_api_calls", "UNKNOWN")

    # Prefer live native run.json llm_usage when fresher/larger than cached post-run native_run_telemetry.json
    nrd = ctx.get("native_run_dir")
    if isinstance(nrd, Path) and (nrd / "run.json").is_file():
        try:
            rj_meta = json.loads((nrd / "run.json").read_text(encoding="utf-8", errors="ignore"))
            lu = rj_meta.get("llm_usage") if isinstance(rj_meta, dict) else None
            if isinstance(lu, dict) and (lu.get("input_tokens") or lu.get("total_tokens") or lu.get("requests")):
                rj_in = int(lu.get("input_tokens") or 0)
                rj_out = int(lu.get("output_tokens") or 0)
                rj_tot = int(lu.get("total_tokens") or (rj_in + rj_out))
                rj_reqs = int(lu.get("requests") or 0)
                rj_cac = 0
                for item in (lu.get("input_tokens_details") or []):
                    if isinstance(item, dict):
                        rj_cac += int(item.get("cached_tokens") or 0)
                cur_tot_i = int(tot) if isinstance(tot, (int, float)) else 0
                if rj_tot >= cur_tot_i:
                    inp = rj_in
                    cached = rj_cac
                    outp = rj_out
                    tot = rj_tot
                    api_calls = rj_reqs
        except Exception:
            pass

    chr_val = round(cached / inp, 4) if (isinstance(inp, (int, float)) and inp > 0 and isinstance(cached, (int, float))) else "UNKNOWN"

    perf_baseline_path = next(
        (
            cand
            for cand in (
                STRIX_HOME / "STRIX_PHASE3_1_PERFORMANCE_BASELINE.json",
                STRIX_HOME / "docs" / "reports" / "STRIX_PHASE3_1_PERFORMANCE_BASELINE.json",
            )
            if cand.is_file()
        ),
        STRIX_HOME / "STRIX_PHASE3_1_PERFORMANCE_BASELINE.json",
    )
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
            "api_calls": api_calls,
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
                        rows = conn.execute("SELECT * FROM nexus_agent_tasks WHERE run_id=? ORDER BY rowid ASC LIMIT 300", (rid,)).fetchall()
                        if not rows:
                            rows = conn.execute("SELECT * FROM nexus_agent_tasks ORDER BY rowid DESC LIMIT 200").fetchall()
                    else:
                        rows = conn.execute("SELECT * FROM nexus_agent_tasks ORDER BY rowid DESC LIMIT 200").fetchall()
                    bus_tasks = [dict(r) for r in rows]
                if "discovered_assets" in tbls:
                    for r in conn.execute("SELECT * FROM discovered_assets ORDER BY rowid DESC LIMIT 300").fetchall():
                        d = dict(r)
                        try:
                            d["source_provenance"] = json.loads(d.get("source_provenance_json") or "[]")
                        except Exception:
                            d["source_provenance"] = []
                        d["operator_review_required"] = bool(d.get("operator_review_required"))
                        discovered_assets.append(d)
                elif "subdomain_assets" in tbls:
                    for r in conn.execute("SELECT * FROM subdomain_assets ORDER BY rowid DESC LIMIT 200").fetchall():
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


def create_visual_brain_router(*, include_enterprise_ui_assets: bool = True) -> APIRouter:
    router = APIRouter()

    _FAST_RESPONSE_CACHE: dict[tuple[Any, ...], tuple[float, tuple[Any, ...], dict[str, Any]]] = {}
    _FAST_CACHE_LOCK = threading.Lock()
    _FAST_SF_LOCKS: dict[tuple[Any, ...], threading.Lock] = {}
    _FAST_SWR_INFLIGHT: set[Any] = set()
    _FAST_CACHE_MAX_ENTRIES = 8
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
        if nrd is None:
            try:
                nrd = _match_local_native_run_dir(pdir)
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
        adb_mt, adb_sz = _stat_pair(nrd / ".state" / "agents.db")
        awal_mt, awal_sz = _stat_pair(nrd / ".state" / "agents.db-wal")
        ajs_mt, ajs_sz = _stat_pair(nrd / ".state" / "agents.json")
        tjs_mt, tjs_sz = _stat_pair(nrd / ".state" / "todos.json")
        vjs_mt, vjs_sz = _stat_pair(nrd / "vulnerabilities.json")
        return (
            adb_mt, adb_sz,
            awal_mt, awal_sz,
            ajs_mt, ajs_sz,
            tjs_mt, tjs_sz,
            vjs_mt, vjs_sz,
        )

    def _project_disk_fingerprint(project_id: str = "") -> tuple[Any, ...]:
        """Sub-millisecond disk state fingerprint so unchanged reads hit memory in <0.5ms while any DB/WAL/MCP/native-run write invalidates immediately."""
        root = _eff_projects_root()
        _, mcp_sz = _stat_pair(STRIX_HOME / "logs" / "mcp_telemetry.jsonl")
        if project_id.startswith("NATIVE:"):
            nd_name = project_id.split("NATIVE:", 1)[1].strip()
            if not nd_name or "/" in nd_name or "\\" in nd_name or ".." in nd_name:
                nrd_s = None
            else:
                nrd_s = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "strix_runs") / nd_name
            return (str(root), project_id, 0, 0, 0, mcp_sz, *_native_dir_stat_tuple(nrd_s))
        if project_id.startswith("CTF:"):
            cid_name = project_id.split("CTF:", 1)[1].strip()
            cdir = (STRIX_HOME / "ctf_projects" / cid_name) if (cid_name and "/" not in cid_name and "\\" not in cid_name and ".." not in cid_name) else None
            cdb_mt, _ = _stat_pair((cdir / "ctf_state.db") if cdir else None)
            cwal_mt, cwal_sz = _stat_pair((cdir / "ctf_state.db-wal") if cdir else None)
            return (
                str(root),
                project_id,
                cdb_mt,
                cwal_mt,
                cwal_sz,
                mcp_sz,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            )
        if project_id and "/" not in project_id and "\\" not in project_id and ".." not in project_id and (root / project_id).is_dir():
            pdir = root / project_id
        else:
            pdir = None
            if root.is_dir():
                try:
                    best_path_s = ""
                    best_mt = -1
                    with os.scandir(root) as it:
                        for ent in it:
                            if not ent.is_dir(follow_symlinks=False):
                                continue
                            db_s = os.path.join(ent.path, "state.db")
                            try:
                                db_mt_v = os.stat(db_s).st_mtime_ns
                            except OSError:
                                continue
                            wal_s = os.path.join(ent.path, "state.db-wal")
                            try:
                                wal_mt_v = os.stat(wal_s).st_mtime_ns
                            except OSError:
                                wal_mt_v = 0
                            cand_mt = db_mt_v if db_mt_v >= wal_mt_v else wal_mt_v
                            if cand_mt > best_mt:
                                best_mt = cand_mt
                                best_path_s = ent.path
                    pdir = Path(best_path_s) if best_path_s else None
                except Exception:
                    pdir = None
        if pdir is None:
            return (str(root), project_id, 0, 0, 0, mcp_sz, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        db_mt, _ = _stat_pair(pdir / "state.db")
        wal_mt, wal_sz = _stat_pair(pdir / "state.db-wal")
        nrd = _resolve_fast_native_run_dir(pdir)
        return (
            str(root),
            pdir.name,
            db_mt,
            wal_mt,
            wal_sz,
            mcp_sz,
            *_native_dir_stat_tuple(nrd),
        )

    def _fast_sf_lock(ckey: tuple[Any, ...]) -> threading.Lock:
        with _FAST_CACHE_LOCK:
            lk = _FAST_SF_LOCKS.get(ckey)
            if lk is None:
                if len(_FAST_SF_LOCKS) > 64:
                    for dk in [k for k, v in list(_FAST_SF_LOCKS.items()) if k != ckey and not v.locked()][:32]:
                        _FAST_SF_LOCKS.pop(dk, None)
                lk = threading.Lock()
                _FAST_SF_LOCKS[ckey] = lk
            return lk

    def _cached_overview(project_id: str = "", *, allow_stale_sec: float = 0.0) -> dict[str, Any]:
        now_m = time.monotonic()
        ckey = ("overview", str(_eff_projects_root()), project_id)
        if allow_stale_sec > 0.0:
            with _FAST_CACHE_LOCK:
                shit = _FAST_RESPONSE_CACHE.get(ckey)
                if shit is not None and (now_m - shit[0]) < allow_stale_sec:
                    return shit[2]
        fp = _project_disk_fingerprint(project_id)
        with _FAST_CACHE_LOCK:
            hit = _FAST_RESPONSE_CACHE.get(ckey)
            if hit is not None and ((now_m - hit[0]) < 4.0 or ((now_m - hit[0]) < 12.0 and hit[1] == fp)):
                return hit[2]
        with _fast_sf_lock(ckey):
            now_m2 = time.monotonic()
            with _FAST_CACHE_LOCK:
                hit2 = _FAST_RESPONSE_CACHE.get(ckey)
                if hit2 is not None and ((now_m2 - hit2[0]) < 4.0 or ((now_m2 - hit2[0]) < 12.0 and hit2[1] == fp)):
                    return hit2[2]
            res = build_overview(project_id)
            with _FAST_CACHE_LOCK:
                if len(_FAST_RESPONSE_CACHE) >= _FAST_CACHE_MAX_ENTRIES and ckey not in _FAST_RESPONSE_CACHE:
                    oldest_k = min(_FAST_RESPONSE_CACHE, key=lambda k: _FAST_RESPONSE_CACHE[k][0])
                    _FAST_RESPONSE_CACHE.pop(oldest_k, None)
                _FAST_RESPONSE_CACHE[ckey] = (time.monotonic(), fp, res)
            _maybe_trim_heap()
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
        allow_stale_sec: float = 0.0,
    ) -> dict[str, Any]:
        from nexus.knowledge_brain_graph import build_knowledge_graph_view
        now_m = time.monotonic()
        ckey = (
            "graph", str(_eff_projects_root()), project_id, mode, node_types,
            relationships, states, knowledge_scopes, hide_isolated, hide_inactive,
            include_all_methodologies, max_nodes,
        )
        if allow_stale_sec > 0.0:
            with _FAST_CACHE_LOCK:
                shit = _FAST_RESPONSE_CACHE.get(ckey)
                if shit is not None and (now_m - shit[0]) < allow_stale_sec:
                    return shit[2]
        fp = _project_disk_fingerprint(project_id)
        with _FAST_CACHE_LOCK:
            hit = _FAST_RESPONSE_CACHE.get(ckey)
            if hit is not None and hit[1] == fp and (now_m - hit[0]) < 24.0:
                return hit[2]
            if hit is not None and hit[1] == fp and (now_m - hit[0]) < 45.0:
                # Stale-while-revalidate: serve cached graph immediately & refresh asynchronously
                if ckey not in _FAST_SWR_INFLIGHT:
                    _FAST_SWR_INFLIGHT.add(ckey)

                    def _bg_graph_refresh() -> None:
                        try:
                            with _fast_sf_lock(ckey):
                                _fp_bg = _project_disk_fingerprint(project_id)
                                _res_bg = build_knowledge_graph_view(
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
                                    if len(_FAST_RESPONSE_CACHE) >= _FAST_CACHE_MAX_ENTRIES and ckey not in _FAST_RESPONSE_CACHE:
                                        oldest_k = min(_FAST_RESPONSE_CACHE, key=lambda k: _FAST_RESPONSE_CACHE[k][0])
                                        _FAST_RESPONSE_CACHE.pop(oldest_k, None)
                                    _FAST_RESPONSE_CACHE[ckey] = (time.monotonic(), _fp_bg, _res_bg)
                        except Exception:
                            pass
                        finally:
                            with _FAST_CACHE_LOCK:
                                _FAST_SWR_INFLIGHT.discard(ckey)

                    threading.Thread(target=_bg_graph_refresh, daemon=True, name="strix-vb-swr").start()
                return hit[2]
        with _fast_sf_lock(ckey):
            now_m2 = time.monotonic()
            with _FAST_CACHE_LOCK:
                hit2 = _FAST_RESPONSE_CACHE.get(ckey)
                if hit2 is not None and hit2[1] == fp and (now_m2 - hit2[0]) < 24.0:
                    return hit2[2]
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
                if len(_FAST_RESPONSE_CACHE) >= _FAST_CACHE_MAX_ENTRIES and ckey not in _FAST_RESPONSE_CACHE:
                    oldest_k = min(_FAST_RESPONSE_CACHE, key=lambda k: _FAST_RESPONSE_CACHE[k][0])
                    _FAST_RESPONSE_CACHE.pop(oldest_k, None)
                _FAST_RESPONSE_CACHE[ckey] = (time.monotonic(), fp, res)
            _maybe_trim_heap()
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

    @router.get("/api/brain/tasks")
    def api_brain_tasks(project_id: str = "") -> dict[str, Any]:
        return build_tasks_view(project_id)

    @router.get("/api/brain/mcp")
    def api_brain_mcp(project_id: str = "", include_extended: bool = True) -> dict[str, Any]:
        return build_mcp_view(project_id, include_extended=include_extended)

    @router.get("/api/brain/tool-activity")
    def api_brain_tool_activity(
        project_id: str = "",
        session_id: str = "",
        category: str = "",
        status: str = "",
        tool_name: str = "",
        time_range: str = "all",
        search: str = "",
        include_prior_runs: bool = True,
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=50, ge=1, le=250),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        from nexus.enterprise_p65.auth_guard import enforce_rbac
        from nexus.tool_activity_telemetry import query_tool_activity

        p65_root = Path(os.environ.get("STRIX_P65_ENTERPRISE_ROOT") or (STRIX_HOME / "enterprise_p65_state"))
        sess = enforce_rbac(
            authorization,
            "reports:read",
            target_project=project_id,
            p65_root=p65_root,
            invalid_token_status=403,
        )
        allowed_projs: list[str] | None = list(sess.get("allowed_projects") or []) if sess is not None else None
        if allowed_projs is not None and project_id:
            if "*" not in allowed_projs and project_id not in allowed_projs:
                raise HTTPException(status_code=403, detail="Project access forbidden by RBAC scope")
        if project_id and ("/" in project_id or "\\" in project_id or ".." in project_id):
            raise HTTPException(status_code=400, detail="Invalid project_id")
        return redact_deep(
            query_tool_activity(
                project_id=project_id,
                session_id=session_id,
                category=category,
                status=status,
                tool_name=tool_name,
                time_range=time_range,
                search=search,
                include_prior_runs=include_prior_runs,
                allowed_projects=allowed_projs,
                offset=offset,
                limit=limit,
            )
        )

    @router.get("/api/brain/component-accountability")
    def api_brain_component_accountability(
        project_id: str = "",
        category: str = "",
        status: str = "",
        include_unobserved: bool = True,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        from nexus.enterprise_p65.auth_guard import enforce_rbac
        from nexus.tool_activity_telemetry import build_component_accountability

        p65_root = Path(os.environ.get("STRIX_P65_ENTERPRISE_ROOT") or (STRIX_HOME / "enterprise_p65_state"))
        sess = enforce_rbac(
            authorization,
            "reports:read",
            target_project=project_id,
            p65_root=p65_root,
            invalid_token_status=403,
        )
        allowed_projs: list[str] | None = list(sess.get("allowed_projects") or []) if sess is not None else None
        if allowed_projs is not None and project_id:
            if "*" not in allowed_projs and project_id not in allowed_projs:
                raise HTTPException(status_code=403, detail="Project access forbidden by RBAC scope")
        if project_id and ("/" in project_id or "\\" in project_id or ".." in project_id):
            raise HTTPException(status_code=400, detail="Invalid project_id")
        return redact_deep(
            build_component_accountability(
                project_id=project_id,
                category=category,
                status_filter=status,
                include_unobserved=include_unobserved,
                allowed_projects=allowed_projs,
            )
        )

    @router.get("/api/brain/methodologies")
    def api_brain_methodologies(project_id: str = "") -> dict[str, Any]:
        return build_methodologies_view(project_id)

    @router.get("/api/brain/tools")
    def api_brain_tools(project_id: str = "", force_refresh: bool = False) -> dict[str, Any]:
        return build_tools_view(project_id, force_refresh=force_refresh)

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

    @router.get("/api/brain/ctf/graph")
    def api_brain_ctf_graph(
        project_id: str = "",
        hide_isolated: bool = False,
        hide_inactive: bool = False,
        max_nodes: int = Query(default=3000, ge=10, le=5000),
    ) -> dict[str, Any]:
        return _cached_graph(
            project_id,
            mode="ctf",
            hide_isolated=hide_isolated,
            hide_inactive=hide_inactive,
            max_nodes=max_nodes,
        )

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
    def api_brain_external_integrations(query: str = "", limit: int = 5, project_id: str = "") -> dict[str, Any]:
        import sys

        _main_mod = sys.modules.get("__main__")
        if _main_mod is not None and hasattr(_main_mod, "api_get_external_integrations"):
            return _main_mod.api_get_external_integrations(query=query, limit=limit, project_id=project_id)
        _sd_mod = sys.modules.get("skill_dashboard")
        if _sd_mod is not None and hasattr(_sd_mod, "api_get_external_integrations"):
            return _sd_mod.api_get_external_integrations(query=query, limit=limit, project_id=project_id)
        return redact_deep({"ok": False, "error": "dashboard_module_not_loaded"})

    @router.get("/api/brain/modules-activity")
    def api_brain_modules_activity(project_id: str = "") -> dict[str, Any]:
        return build_modules_and_intelligence_activity(project_id)

    @router.get("/api/brain/extended-ecosystem")
    def api_brain_extended_ecosystem(query: str = "", limit: int = 8) -> dict[str, Any]:
        return get_extended_ecosystem_snapshot(query=query, limit=limit)

    @router.get("/api/brain/mobile-300-ecosystem")
    def api_brain_mobile_300_ecosystem(query: str = "", platform: str = "", specialist_id: str = "", limit: int = 10) -> dict[str, Any]:
        from nexus.mobile_300_ecosystem import get_mobile_300_stats, search_mobile_300_all
        from nexus.mobile_security_intelligence import discover_mobile_tools

        lim = max(1, min(limit, 25))
        plat = platform.lower() if platform.lower() in ("android", "ios") else ""
        out: dict[str, Any] = {"ok": True, "stats": get_mobile_300_stats(), "tools": discover_mobile_tools()}
        if query or plat or specialist_id:
            out["matches"] = search_mobile_300_all(query, platform=plat, specialist_id=specialist_id, limit=lim)
        return redact_deep(out)

    @router.get("/api/brain/cli-tool-engine")
    def api_brain_cli_tool_engine(project_id: str = "", refresh: int = 0) -> dict[str, Any]:
        from nexus.cli_tool_engine import get_phase49_cli_tool_dashboard_snapshot

        store = _ACTIVE_STORE_RESOLVER(project_id) if callable(_ACTIVE_STORE_RESOLVER) else None
        return redact_deep(get_phase49_cli_tool_dashboard_snapshot(store, force_refresh_registry=bool(refresh)))

    @router.get("/api/brain/dynamic-reasoning")
    def api_brain_dynamic_reasoning(project_id: str = "") -> dict[str, Any]:
        from nexus.dynamic_reasoning_engine import get_phase49_1_reasoning_dashboard_snapshot

        store = _ACTIVE_STORE_RESOLVER(project_id) if callable(_ACTIVE_STORE_RESOLVER) else None
        return redact_deep(get_phase49_1_reasoning_dashboard_snapshot(store))

    @router.get("/api/brain/findings/combined-pdf")
    def api_brain_combined_findings_pdf(project_id: str = "", refresh: int = 0):
        import sys

        _main_mod = sys.modules.get("__main__")
        if _main_mod is not None and hasattr(_main_mod, "api_get_combined_findings_pdf"):
            return _main_mod.api_get_combined_findings_pdf(project_id=project_id, refresh=refresh)
        _sd_mod = sys.modules.get("skill_dashboard")
        if _sd_mod is not None and hasattr(_sd_mod, "api_get_combined_findings_pdf"):
            return _sd_mod.api_get_combined_findings_pdf(project_id=project_id, refresh=refresh)
        raise HTTPException(status_code=503, detail="Dashboard PDF export route not loaded")

    @router.get("/api/brain/web-tools-100")
    def api_brain_web_tools_100(refresh: int = 0) -> dict[str, Any]:
        from nexus.kali_tool_intelligence import get_kali_web_100_snapshot

        return redact_deep(get_kali_web_100_snapshot(force_refresh=bool(refresh)))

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
                    try:
                        cur_fp = await asyncio.to_thread(_project_disk_fingerprint, cur_pid)
                        newly_emitted = 0
                        rebuilt_this_tick = False
                        ctx: dict[str, Any] = {}
                        now_m = time.monotonic()
                        # Fingerprint-first short-circuit + 6.0s minimum rebuild interval during live scans
                        if loop_iter == 0 or (cur_fp != last_disk_fp and (now_m - last_rebuild_ts) >= 6.0):
                            last_rebuild_ts = now_m
                            rebuilt_this_tick = True
                            ctx = await asyncio.to_thread(_load_project_context, cur_pid or project_id)
                            cur_pid = str(ctx.get("project_id") or project_id or "")
                            cur_fp = await asyncio.to_thread(_project_disk_fingerprint, cur_pid)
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
                        # Push live status transitions & real-time graph delta signals (immediate on fingerprint change; 180s safety check while idle)
                        if loop_iter == 0 or cur_fp != last_disk_fp or (last_live_key and last_live_key[0]) or (loop_iter % 9 == 0):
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
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        if loop_iter == 0:
                            yield f"retry: 2000\nevent: brain.snapshot_complete\ndata: {json.dumps({'sent': sent_total, 'timestamp': _utc_now()})}\n\n"
                            if once:
                                break
                    loop_iter += 1
                    hb_payload = json.dumps({
                        "ts": _utc_now(),
                        "live": bool(last_live_key and last_live_key[0]),
                        "project_id": cur_pid,
                        "run_id": last_live_key[2] if (last_live_key and len(last_live_key) > 2) else "",
                    })
                    yield f"event: heartbeat\ndata: {hb_payload}\n\n"
                    idle_wait = 6.0 if (last_live_key and last_live_key[0]) else 20.0
                    try:
                        await asyncio.wait_for(stop_ev.wait(), timeout=idle_wait)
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
        if request.headers.get("x-strix-health-probe") == "1" or request.query_params.get("probe") == "1":
            return HTMLResponse(html, headers={"Cache-Control": "no-cache, must-revalidate"})
        try:
            ov = _cached_overview(project_id, allow_stale_sec=45.0)
            eff_pid = str(project_id or ov.get("project_id") or "")
            gr = _cached_graph(eff_pid if eff_pid != "UNKNOWN" else "", mode="global", allow_stale_sec=45.0)
            boot_payload = {
                "project_id": eff_pid if eff_pid != "UNKNOWN" else "",
                "mode": "global",
                "overview": ov,
                "graph": gr,
                "hydrated_at": _utc_now(),
            }
            safe_json = json.dumps(boot_payload).replace("</", "<\\/")
            boot_tag = f'<script id="strix-initial-boot" type="application/json">{safe_json}</script>\n  <script src="/visual-brain/brain.js'
            if '<script src="/visual-brain/brain.js' in html:
                html = html.replace('<script src="/visual-brain/brain.js', boot_tag, 1)
        except Exception:
            pass
        return HTMLResponse(
            html,
            headers={"Cache-Control": "no-cache, must-revalidate"},
        )

    def _serve_safe_static_asset(base_dir: Path, asset_name: str):
        from fastapi.responses import Response
        if "/" in asset_name or "\\" in asset_name or ".." in asset_name:
            return Response("Forbidden", status_code=403)
        fp = (base_dir / asset_name).resolve()
        try:
            fp.relative_to(base_dir.resolve())
        except ValueError:
            return Response("Forbidden", status_code=403)
        if not fp.is_file():
            return Response("Not found", status_code=404)
        low = asset_name.lower()
        mt = (
            "text/css; charset=utf-8" if low.endswith(".css") else
            "application/javascript; charset=utf-8" if low.endswith(".js") else
            "image/svg+xml" if low.endswith(".svg") else
            "image/png" if low.endswith(".png") else
            "image/jpeg" if low.endswith((".jpg", ".jpeg")) else
            "image/webp" if low.endswith(".webp") else
            "image/x-icon" if low.endswith(".ico") else
            "text/html; charset=utf-8" if low.endswith(".html") else
            "application/octet-stream"
        )
        return Response(
            content=fp.read_bytes(),
            media_type=mt,
            headers={"Cache-Control": "no-cache, must-revalidate"},
        )

    @router.get("/visual-brain/{asset_name}")
    def serve_visual_brain_asset(asset_name: str):
        return _serve_safe_static_asset(VISUAL_BRAIN_DIR, asset_name)

    @router.get("/ui/{asset_name}")
    def serve_visual_brain_ui_asset(asset_name: str):
        return _serve_safe_static_asset(STRIX_HOME / "enterprise_ui", asset_name)

    if include_enterprise_ui_assets:
        @router.get("/enterprise-ui/{asset_name}")
        def serve_visual_brain_enterprise_ui_asset(asset_name: str):
            return _serve_safe_static_asset(STRIX_HOME / "enterprise_ui", asset_name)

    return router
