#!/usr/bin/env python3
"""
Portable path, port, host-tool safety & credential-placeholder helpers for STRIX CTF.

Resolves STRIX_CTF_HOME dynamically from:
  1. $STRIX_CTF_HOME environment variable (if set and not pointing at ~/.strix)
  2. $STRIX_HOME environment variable (if set and not pointing at ~/.strix)
  3. The repository / installation root containing this module

Never accesses the separate Enterprise directory (~/.strix) or hardcodes machine-specific usernames.
"""
from __future__ import annotations

import importlib
import importlib.util
import os
import re
import sys
from pathlib import Path
from typing import Any

APP_NAME = "STRIX Hybrid CTF V1"
TECHNICAL_ID = "Strix_Hybrid-CTF_V1"
APP_VERSION = "V1.0.0"
APP_PHASE = "V1.0.0"
TERMINAL_BRANDING = "STRIX Hybrid CTF"
DASHBOARD_NAME = "STRIX Hybrid CTF Dashboard"
VISUAL_BRAIN_NAME = "STRIX Hybrid CTF Visual Brain"
DEFAULT_DESKTOP_ROOT_NAME = "Strix_Hybrid-CTF_V1"

# Dedicated default ports (strictly isolated from STRIX Enterprise 8.2.2 ports 9092/9095/9096)
DEFAULT_ROUTER_PORT = 9192
DEFAULT_DASHBOARD_PORT = 9195
DEFAULT_BRAIN_PORT = 9196
RESERVED_ENTERPRISE_PORTS = frozenset({9092, 9095, 9096})

_PLACEHOLDER_PATTERNS = (
    re.compile(r"^YOUR_[A-Z0-9_]+_HERE$", re.IGNORECASE),
    re.compile(r"^REPLACE_WITH_", re.IGNORECASE),
    re.compile(r"^PUT_YOUR_", re.IGNORECASE),
    re.compile(r"^CHANGE_ME", re.IGNORECASE),
    re.compile(r"^PASTE_YOUR_", re.IGNORECASE),
    re.compile(r"^<[^>]+>$"),
)


def _is_forbidden_enterprise_path(path_str: str) -> bool:
    norm = str(path_str or "").replace("\\", "/")
    return "/.strix" in norm or norm.endswith(".strix") or "strix-portable" in norm


def get_strix_home() -> Path:
    repo_root = Path(__file__).resolve().parent
    env_ctf = os.environ.get("STRIX_CTF_HOME", "").strip()
    env_home = os.environ.get("STRIX_HOME", "").strip()
    if os.environ.get("PYTEST_CURRENT_TEST") and env_home and not _is_forbidden_enterprise_path(env_home):
        p_home = Path(env_home).expanduser().resolve()
        if p_home != repo_root:
            return p_home
    if env_ctf and not _is_forbidden_enterprise_path(env_ctf):
        return Path(env_ctf).expanduser().resolve()
    if env_home and not _is_forbidden_enterprise_path(env_home):
        return Path(env_home).expanduser().resolve()
    return repo_root


STRIX_HOME: Path = get_strix_home()
STRIX_CTF_HOME: Path = STRIX_HOME


def get_port(service: str) -> int:
    """Resolve service port honoring env overrides, logs/active_ports.env, else STRIX CTF defaults."""
    svc = service.lower().strip()
    mapping = {
        "router": (("STRIX_CTF_ROUTER_PORT", "STRIX_ROUTER_PORT"), DEFAULT_ROUTER_PORT),
        "dashboard": (("STRIX_CTF_DASHBOARD_PORT", "STRIX_DASHBOARD_PORT"), DEFAULT_DASHBOARD_PORT),
        "brain": (("STRIX_CTF_BRAIN_PORT", "STRIX_BRAIN_PORT"), DEFAULT_BRAIN_PORT),
        "visual_brain": (("STRIX_CTF_BRAIN_PORT", "STRIX_BRAIN_PORT"), DEFAULT_BRAIN_PORT),
    }
    env_keys, default = mapping.get(svc, ((), 0))
    for k in env_keys:
        v = os.environ.get(k, "").strip()
        if v.isdigit():
            p = int(v)
            if p not in RESERVED_ENTERPRISE_PORTS:
                return p
    # Check logs/active_ports.env written by start_strix_ctf.sh (e.g. STRIX_AUTO_PORT=1)
    active_env = get_strix_home() / "logs" / "active_ports.env"
    if active_env.is_file():
        try:
            for line in active_env.read_text(encoding="utf-8", errors="ignore").splitlines():
                if "=" not in line or line.strip().startswith("#"):
                    continue
                ek, ev = line.split("=", 1)
                ek = ek.strip()
                ev = ev.strip().strip('"').strip("'")
                if ek in env_keys and ev.isdigit():
                    p = int(ev)
                    if p not in RESERVED_ENTERPRISE_PORTS:
                        return p
        except Exception:
            pass
    return default


def get_active_port(service: str) -> int:
    """Alias for get_port() highlighting active_ports.env awareness."""
    return get_port(service)


def get_strix_runs_dir() -> Path:
    """Isolated CTF native run traces directory (never reads global ~/strix_runs)."""
    override = os.environ.get("STRIX_CTF_RUNS_DIR", "").strip()
    if override and not _is_forbidden_enterprise_path(override):
        p = Path(override).expanduser().resolve()
    else:
        p = get_strix_home() / "strix_runs"
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_ctf_projects_dir() -> Path:
    """Isolated CTF projects workspace directory (never uses enterprise_projects)."""
    p = get_strix_home() / "ctf_projects"
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_run_dir() -> Path:
    """Isolated runtime temp/PID/IPC directory inside STRIX_CTF_HOME/run (never /tmp/strix-*)."""
    p = get_strix_home() / "run"
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_venv_python() -> str:
    """Resolve isolated installation Python interpreter (.venv/bin/python preferred over /usr/bin/python3)."""
    cand = get_strix_home() / ".venv" / "bin" / "python"
    if cand.is_file() and os.access(cand, os.X_OK):
        return str(cand)
    return sys.executable


def get_router_url() -> str:
    return f"http://127.0.0.1:{get_active_port('router')}"


def get_dashboard_url() -> str:
    return f"http://127.0.0.1:{get_active_port('dashboard')}"


def get_brain_url() -> str:
    return f"http://127.0.0.1:{get_active_port('brain')}"


def load_optional_module(module_name: str) -> Any | None:
    """
    Explicitly check and import an optional/excluded module without raising broken static imports.
    Returns None cleanly when a non-CTF Enterprise module (e.g. bugbounty, mcp_mobile, mcp_ecosystem)
    is intentionally excluded from STRIX CTF.
    """
    try:
        top = module_name.split(".")[0]
        if importlib.util.find_spec(top) is None:
            return None
        if importlib.util.find_spec(module_name) is None:
            return None
        return importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError, ValueError):
        return None


def get_sanitized_host_path(raw_path: str | None = None) -> str:
    """Strip any directory referencing /.strix or strix-portable from PATH."""
    src = os.environ.get("PATH", "") if raw_path is None else raw_path
    kept = [
        entry
        for entry in src.split(os.pathsep)
        if entry and not _is_forbidden_enterprise_path(entry)
    ]
    return os.pathsep.join(kept)


def is_safe_host_executable(path: str, *, max_hops: int = 8) -> bool:
    """
    Verify executable path does NOT symlink into /.strix or strix-portable
    without ever stat()-ing or opening anything inside /.strix.
    """
    if not path:
        return False
    cur = str(path)
    if _is_forbidden_enterprise_path(cur):
        return False
    for _ in range(max_hops):
        if _is_forbidden_enterprise_path(cur):
            return False
        if os.path.islink(cur):
            try:
                tgt = os.readlink(cur)
            except OSError:
                return False
            if _is_forbidden_enterprise_path(tgt):
                return False
            cur = tgt if os.path.isabs(tgt) else os.path.normpath(os.path.join(os.path.dirname(cur), tgt))
            if _is_forbidden_enterprise_path(cur):
                return False
        else:
            break
    return not _is_forbidden_enterprise_path(cur)


def is_placeholder_secret(value: str | None) -> bool:
    """Return True if value is empty or an untouched template placeholder."""
    if not value or not isinstance(value, str):
        return True
    v = value.strip()
    if not v:
        return True
    for rx in _PLACEHOLDER_PATTERNS:
        if rx.match(v):
            return True
    up = v.upper()
    if "YOUR_" in up and ("_HERE" in up or "_KEY" in up or "_TOKEN" in up):
        return True
    return False
