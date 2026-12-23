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
import json
import os
import re
import sys
import tempfile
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


# Canonical security-reviewed 20-tool allowlist for strix-ctf-intelligence-node
PERMITTED_CTF_NODE_TOOLS: tuple[str, ...] = (
    "ctf_status",
    "ctf_discover_tools",
    "ctf_query_knowledge",
    "ctf_knowledge_stats",
    "ctf_classify_challenge",
    "ctf_lookup_skill",
    "ctf_discover_specialists",
    "ctf_protocol_reference",
    "ctf_inspect_artifact_deep",
    "ctf_crypto_math_analyze",
    "ctf_math_reasoning",
    "ctf_binary_analyze",
    "ctf_reverse_engineer_evidence",
    "ctf_pcap_analyze",
    "ctf_correlate_evidence",
    "ctf_contradiction_check",
    "ctf_validate_flag",
    "ctf_independent_verify",
    "ctf_manage_workspace",
    "ctf_generate_report",
)

CORE_MCP_TOOL_LISTS: dict[str, tuple[str, ...]] = {
    "strix-knowledge-base": (
        "strix_kb_search",
        "strix_kb_lookup_id",
        "strix_route_skills",
        "strix_methodology_lookup",
        "strix_vrt_lookup",
        "strix_cve_lookup",
        "strix_dual_kb_query",
    ),
    "strix-tool-intelligence": (
        "strix_kali_tools_discover",
        "strix_select_tools",
        "strix_plan_finding_investigation",
        "strix_check_missing_tools",
    ),
    "strix-live-intelligence": (
        "strix_get_domain_intelligence",
        "strix_get_specialist_dispatch_plan",
        "strix_get_specialist_context",
        "strix_investigate_finding",
        "strix_coordinate_specialist_work",
        "strix_check_methodology_coverage",
        "strix_reason_attack_surface",
        "strix_manage_attack_chains",
        "strix_verify_finding_independently",
        "strix_manage_endpoint_inventory",
        "strix_check_budget_and_depth",
    ),
    "strix-ctf-top100": (
        "ctf100_status",
        "ctf100_query_skills",
        "ctf100_query_ttps",
        "ctf100_re_pwn_triage",
    ),
}

_NO_PROXY_ENV: dict[str, str] = {
    "HTTP_PROXY": "",
    "HTTPS_PROXY": "",
    "http_proxy": "",
    "https_proxy": "",
    "ALL_PROXY": "",
    "all_proxy": "",
}


def build_canonical_mcp_servers(
    *,
    strix_home: Path | None = None,
    project_id: str = "",
    run_id: str = "",
    session_file: str = "",
    ctf_enabled: bool | None = None,
    allow_intrusive: bool = False,
    include_top100: bool | None = None,
) -> list[dict[str, Any]]:
    """Build the canonical isolated STRIX Hybrid CTF V1 MCP server JSON list."""
    home = Path(strix_home).expanduser().resolve() if strix_home is not None else get_strix_home()
    if _is_forbidden_enterprise_path(str(home)):
        raise ValueError(f"Refusing forbidden Enterprise path for MCP config: {home}")
    cand_py = home / ".venv" / "bin" / "python"
    py_exe = str(cand_py) if (cand_py.is_file() and os.access(cand_py, os.X_OK)) else get_venv_python()
    if _is_forbidden_enterprise_path(py_exe):
        py_exe = sys.executable

    eff_ctf = (os.environ.get("STRIX_CTF_MODE", "1").strip() == "1") if ctf_enabled is None else bool(ctf_enabled)
    eff_top100 = (
        (os.environ.get("STRIX_CTF_TOP100_MCP", "1").strip() != "0")
        if include_top100 is None
        else bool(include_top100)
    )
    ctf_session = str(os.environ.get("STRIX_CTF_SESSION") or "").strip()
    ctf_session_dir = str(os.environ.get("STRIX_CTF_SESSION_DIR") or "").strip()

    base_env: dict[str, str] = {
        "STRIX_CTF_HOME": str(home),
        "STRIX_HOME": str(home),
        "STRIX_CTF_MODE": "1" if eff_ctf else "0",
        "STRIX_CTF_ROUTER_PORT": str(get_active_port("router")),
        "STRIX_CTF_DASHBOARD_PORT": str(get_active_port("dashboard")),
        "STRIX_CTF_BRAIN_PORT": str(get_active_port("brain")),
    }
    if project_id:
        base_env["STRIX_ACTIVE_PROJECT_ID"] = project_id
    if run_id:
        base_env["STRIX_ACTIVE_RUN_ID"] = run_id
    if session_file:
        base_env["STRIX_INTERACTIVE_SESSION_FILE"] = session_file
    if ctf_session:
        base_env["STRIX_CTF_SESSION"] = ctf_session
    if ctf_session_dir:
        base_env["STRIX_CTF_SESSION_DIR"] = ctf_session_dir
    if allow_intrusive:
        base_env["STRIX_ALLOW_INTRUSIVE"] = "1"

    stdio_env = {**base_env, **_NO_PROXY_ENV}
    pr_args = ["--project-id", project_id, "--run-id", run_id] if (project_id and run_id) else []

    entries: list[dict[str, Any]] = [
        {
            "name": "strix-knowledge-base",
            "transport": "stdio",
            "command": py_exe,
            "args": [str(home / "mcp_kb_server.py"), *pr_args],
            "allowed_tools": list(CORE_MCP_TOOL_LISTS["strix-knowledge-base"]),
            "env": dict(stdio_env),
            "notes": "Local read-only STRIX Knowledge Base (33,755 docs across strix_kb.db + strix_ctf_expanded_kb.db), Methodology Library & Contextual Skill Router",
        },
        {
            "name": "strix-tool-intelligence",
            "transport": "stdio",
            "command": py_exe,
            "args": [str(home / "mcp_tool_intel_server.py"), *pr_args],
            "allowed_tools": list(CORE_MCP_TOOL_LISTS["strix-tool-intelligence"]),
            "env": dict(stdio_env),
            "notes": "Read-only Local Tool Discovery, Adapter Schemas & Investigation Planner",
        },
        {
            "name": "strix-live-intelligence",
            "transport": "stdio",
            "command": py_exe,
            "args": [str(home / "mcp_live_intel_server.py"), *pr_args],
            "allowed_tools": list(CORE_MCP_TOOL_LISTS["strix-live-intelligence"]),
            "env": dict(stdio_env),
            "notes": "Run-scoped live Domain Intelligence, Attack-Chain Intelligence, AG-12 Verification, Endpoint Inventory & Budget Control",
        },
    ]

    ctf_py = home / "mcp_ctf_server.py"
    if eff_ctf and ctf_py.is_file():
        entries.append({
            "name": "strix-ctf-intelligence-node",
            "transport": "stdio",
            "command": py_exe,
            "args": [str(ctf_py)],
            "allowed_tools": list(PERMITTED_CTF_NODE_TOOLS),
            "env": dict(stdio_env),
            "notes": "Isolated CTF Intelligence Node (20 security-reviewed read-only/static/verification/session tools permitted; 36 restricted by policy)",
        })
        ctf100_py = home / "mcp_ctf_top100" / "mcp_ctf_top100_server.py"
        if eff_top100 and ctf100_py.is_file():
            entries.append({
                "name": "strix-ctf-top100",
                "transport": "stdio",
                "command": py_exe,
                "args": [str(ctf100_py)],
                "allowed_tools": list(CORE_MCP_TOOL_LISTS["strix-ctf-top100"]),
                "env": dict(stdio_env),
                "notes": "STRIX Top-100 CTF Skills, Methods, TTPs & Static RE/Pwn MCP Server",
            })

    for ent in entries:
        if _is_forbidden_enterprise_path(str(ent.get("command") or "")):
            raise ValueError(f"Forbidden Enterprise path in MCP command: {ent['name']}")
        for a in ent.get("args") or []:
            if _is_forbidden_enterprise_path(str(a)):
                raise ValueError(f"Forbidden Enterprise path in MCP args: {ent['name']}")
    return entries


def _is_valid_canonical_mcp_file(path: Path, home: Path, *, expected_names: set[str]) -> bool:
    if not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(data, list) or not data:
        return False
    home_str = str(home.resolve())
    seen: set[str] = set()
    for ent in data:
        if not isinstance(ent, dict):
            return False
        nm = str(ent.get("name") or "")
        cmd = str(ent.get("command") or "")
        args = [str(x) for x in (ent.get("args") or [])]
        if not nm or not cmd or not args:
            return False
        if _is_forbidden_enterprise_path(cmd) or any(_is_forbidden_enterprise_path(a) for a in args):
            return False
        if not Path(args[0]).is_file() or not args[0].startswith(home_str):
            return False
        if nm == "strix-ctf-intelligence-node" and len(ent.get("allowed_tools") or []) < len(PERMITTED_CTF_NODE_TOOLS):
            return False
        seen.add(nm)
    return expected_names.issubset(seen)


def ensure_canonical_mcp_config_files(strix_home: Path | None = None, *, ctf_enabled: bool | None = None) -> str:
    """Ensure `<home>/config/mcp-config.json` (valid JSON list) and `<home>/mcp-servers.json` exist and are isolated."""
    home = Path(strix_home).expanduser().resolve() if strix_home is not None else get_strix_home()
    if _is_forbidden_enterprise_path(str(home)):
        raise ValueError(f"Refusing forbidden Enterprise path: {home}")
    eff_ctf = (os.environ.get("STRIX_CTF_MODE", "1").strip() == "1") if ctf_enabled is None else bool(ctf_enabled)
    entries = build_canonical_mcp_servers(strix_home=home, ctf_enabled=eff_ctf)
    expected = {str(e["name"]) for e in entries}

    cfg_dir = home / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    cfg_file = cfg_dir / "mcp-config.json"
    link_file = home / "mcp-servers.json"

    if not _is_valid_canonical_mcp_file(cfg_file, home, expected_names=expected):
        fd, tmp_name = tempfile.mkstemp(prefix=".mcp-config.", suffix=".tmp", dir=str(cfg_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(entries, indent=2) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, str(cfg_file))
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    need_link = True
    if link_file.is_symlink():
        try:
            if Path(os.path.realpath(str(link_file))) == cfg_file.resolve():
                need_link = False
        except OSError:
            need_link = True
    if need_link:
        try:
            if link_file.exists() or link_file.is_symlink():
                link_file.unlink(missing_ok=True)
            os.symlink(str(cfg_file), str(link_file))
        except OSError:
            link_file.write_text(cfg_file.read_text(encoding="utf-8"), encoding="utf-8")
            os.chmod(link_file, 0o600)
    return str(link_file)


def ensure_default_v1_config_files(
    strix_home: Path | None = None,
    *,
    template_root: Path | None = None,
) -> list[str]:
    """Idempotently materialize secret-free 0600 V1 config files from *.example.json when absent.

    Never executes on import, refuses Enterprise ~/.strix paths, and never overwrites existing files.
    """
    home = Path(strix_home).expanduser().resolve() if strix_home is not None else get_strix_home()
    if _is_forbidden_enterprise_path(str(home)):
        raise ValueError(f"Refusing forbidden Enterprise path: {home}")
    troot = Path(template_root).expanduser().resolve() if template_root is not None else home
    cfg_dir = home / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    created: list[str] = []
    for src_rel, dst_rel in (
        ("config/cli-config.example.json", "config/cli-config.json"),
        ("config/providers.example.json", "config/providers.json"),
        ("config/settings.example.json", "config/settings.json"),
    ):
        dst = home / dst_rel
        src = troot / src_rel
        if dst.exists() or not src.is_file():
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        payload = src.read_bytes()
        fd, tmp_name = tempfile.mkstemp(prefix=".cfg.", suffix=".tmp", dir=str(dst.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, str(dst))
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        created.append(dst_rel)
    return created
