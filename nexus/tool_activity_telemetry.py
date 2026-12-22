#!/usr/bin/env python3
"""
Hybrid STRIX — Unified Read-Only Tool Activity Telemetry & Dynamic Component Accountability
===========================================================================================
Strictly read-only (`?mode=ro`), non-executing telemetry normalization layer that reconciles
authorized execution records across:
  - Enterprise SQLite `state.db`:
      * `dynamic_tool_executions` (unbounded SQL GROUP BY aggregates + paginated details)
      * `tool_logs` (typed tool_registry & Docker adapters)
      * `normalized_tool_records`
      * `cli_tool_scheduler_jobs`
      * `evidence_records.tool_used`
      * `methodology_runs`
  - Native STRIX `.state/agents.db` & `.state/agents.json` (multi-segment shell extraction,
    native built-ins such as Caido/proxy/web-intel/threat-model, MCP calls, and exact
    NCLI/NMCP deduplication against reconciled SQLite records)
  - `logs/mcp_telemetry.jsonl` (+ real project-scoped records from `mcp_test_telemetry.jsonl`
    excluding synthetic PRJ-TEST*/RUN-TEST* fixtures) across ALL 7 MCP servers / 56 tools
  - `runs/*/execution_trace.jsonl` (optional read-only fallback/enrichment)

Security & Accountability Invariants:
  1. NEVER executes tools, subprocesses, shell commands, or network calls.
  2. NEVER fabricates execution from installed/registered/available status.
  3. ALWAYS redacts credentials, API keys, tokens, cookies, passwords, JWTs, and sensitive args.
  4. Enforces bounded caches invalidated immediately by disk fingerprints.
  5. Enforces strict project/session isolation and CWE-22 path containment.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any

from nexus.cache_utils import BoundedTTLCache

STRIX_HOME = Path(os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent.parent)
SCHEMA_VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Strict Redaction (credentials, API keys, tokens, passwords, sensitive flags)
# ---------------------------------------------------------------------------
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token|apikey|digest)\s+)([^\s'\"`;&|,]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:x-api-key|api[-_]?key|x-auth-token|x-access-token|cookie|set-cookie|token|secret|password|passwd|pwd|access_token|refresh_token|client_secret|sessionid|session_id|jwt)\s*[:=]\s*['\"]?)([^\s'\"`;&|,]{4,})"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(-(?:H|u|p|P)\s+['\"]?(?:authorization|cookie|x-api-key|x-auth-token)[^'\"\n]{0,240})"), "[REDACTED_HEADER]"),
    (re.compile(r"(?i)(--(?:password|passwd|token|api-key|apikey|secret|auth|cookie|header)\s*(?:=|\s+)\s*['\"]?)([^\s'\"`;&|]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(-u\s+['\"]?(?!https?://)[^:\s'\"]+:)([^\s'\"]+)(['\"]?)"), r"\1[REDACTED]\3"),
    (re.compile(r"\b(?:sk-[a-zA-Z0-9_-]{12,}|sk-or-v1-[a-zA-Z0-9]{16,}|gsk_[a-zA-Z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|nvapi-[a-zA-Z0-9_-]{16,}|hf_[a-zA-Z0-9]{16,}|gh[pousr]_[a-zA-Z0-9]{16,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)"), r"\1[REDACTED]\3"),
)


def redact_telemetry_text(text: Any, max_len: int = 0) -> str:
    """Redact credentials, tokens, cookies, and sensitive CLI arguments BEFORE any truncation."""
    s = str(text or "")
    if not s:
        return ""
    try:
        from enterprise.safety import redact_sensitive
        s = redact_sensitive(s)
    except Exception:
        pass
    for pat, repl in _SECRET_PATTERNS:
        s = pat.sub(repl, s)
    if max_len > 0 and len(s) > max_len:
        return s[:max_len] + "…"
    return s


def redact_telemetry_obj(obj: Any, *, depth: int = 0) -> Any:
    if depth > 6:
        return "[TRUNCATED]"
    if isinstance(obj, str):
        return redact_telemetry_text(obj)
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(sk in kl for sk in ("password", "secret", "api_key", "apikey", "auth_token", "private_key", "cookie", "bearer")):
                out[k] = "[REDACTED]" if v else v
            else:
                out[k] = redact_telemetry_obj(v, depth=depth + 1)
        return out
    if isinstance(obj, list):
        return [redact_telemetry_obj(x, depth=depth + 1) for x in obj[:250]]
    return obj


# ---------------------------------------------------------------------------
# Timestamp & Duration Helpers
# ---------------------------------------------------------------------------
def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def normalize_iso_ts(val: Any, fallback: str = "") -> str:
    s = str(val or "").strip()
    if not s:
        return fallback
    if s.endswith((" UTC", " GMT")):
        s = f"{s[:-4].strip()}+00:00"
    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", s):
        s = s.replace(" ", "T", 1)
        if "+" not in s[10:] and not s.endswith("Z"):
            s = f"{s}+00:00"
    elif s.endswith("Z"):
        s = f"{s[:-1]}+00:00"
    return s


def parse_iso_epoch(ts: str) -> float | None:
    s = normalize_iso_ts(ts)
    if not s:
        return None
    try:
        dt = _dt.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def compute_elapsed_ms(started_at: str, completed_at: str, recorded_duration_ms: Any = None) -> float | None:
    try:
        if recorded_duration_ms is not None and float(recorded_duration_ms) > 0:
            return round(float(recorded_duration_ms), 2)
    except Exception:
        pass
    t0 = parse_iso_epoch(started_at)
    t1 = parse_iso_epoch(completed_at)
    if t0 is not None and t1 is not None and t1 >= t0:
        return round((t1 - t0) * 1000.0, 2)
    if recorded_duration_ms is not None:
        try:
            v = float(recorded_duration_ms)
            if v >= 0:
                return round(v, 2)
        except Exception:
            pass
    return None


def normalize_execution_status(raw_status: Any, exit_code: Any = None, *, cancelled: bool = False, policy_decision: str = "") -> tuple[str, str]:
    """
    Canonicalize execution status into the 5 observed execution states:
      running | completed | failed | blocked | interrupted
    Returns (canonical_status, error_category).
    """
    st = str(raw_status or "").strip().lower()
    pd = str(policy_decision or "").strip().lower()
    if cancelled or st in ("cancelled", "canceled", "interrupted", "interrupted_stale_reconciled", "aborted", "stopped", "stale", "killed"):
        return "interrupted", "interrupted"
    if "block" in st or "denied" in st or "scope" in st and "fail" in st or pd in ("deny", "denied", "blocked", "out_of_scope", "approval_required"):
        err_cat = "scope_blocked" if "scope" in st or "scope" in pd else ("egress_blocked" if "egress" in st else "policy_denied")
        return "blocked", err_cat
    if st in ("running", "executing", "in_progress", "active", "started", "queued", "pending"):
        return "running", ""
    if st in ("timeout", "timed_out"):
        return "interrupted", "timeout"
    if st in ("failed", "error", "errored", "exception", "crash", "crashed"):
        return "failed", "runtime_error"
    if st in ("success", "succeeded", "completed", "ok", "done", "passed", "empty_output"):
        return "completed", ("empty_output" if st == "empty_output" else "")
    # Fall back to exit_code if explicit status missing
    if exit_code is not None and str(exit_code).strip() != "":
        try:
            rc = int(exit_code)
            if rc == 0:
                return "completed", ""
            if rc in (124, 130, 137, 143):
                return "interrupted", ("timeout" if rc == 124 else "interrupted")
            return "failed", "nonzero_exit"
        except Exception:
            pass
    return "completed", ""


# ---------------------------------------------------------------------------
# Dynamic Catalog Inventory (ZERO Hardcoded Tool Counts!)
# ---------------------------------------------------------------------------
_CATALOG_LOCK = threading.Lock()
_CATALOG_CACHE: dict[str, Any] = {}
_CATALOG_BUILT_AT: float = 0.0
_CATALOG_TTL_SEC = 180.0

_SHELL_WRAPPERS = frozenset({
    "sudo", "env", "nohup", "nice", "time", "stdbuf", "timeout", "command", "exec", "setsid", "unbuffer",
})
_SHELL_SKIP_TOKENS = frozenset({
    "cd", "export", "bash", "sh", "zsh", "dash", "fish",
    "true", "false", "echo", "printf", "cat", "head", "tail", "grep", "egrep", "fgrep", "rg",
    "ls", "pwd", "mkdir", "rm", "cp", "mv", "chmod", "chown", "touch", "sleep", "kill", "pkill", "ps",
    "wc", "sort", "uniq", "awk", "sed", "tr", "cut", "tee", "find", "xargs", "test", "stat", "file",
    "which", "whereis", "uname", "id", "whoami", "date", "base64", "md5sum", "sha256sum", "sha1sum",
    "if", "then", "else", "elif", "fi", "for", "in", "do", "done", "while", "until", "case", "esac",
    "return", "exit", "break", "continue", "local", "read", "source", "set", "unset", "wait", "eval",
    "mkdir", "rmdir", "ln", "du", "df", "tar", "gzip", "gunzip", "zip", "unzip", "jq", "yq",
})
_RUNTIME_SCRIPT_BINARIES = frozenset({
    "python3", "python", "node", "npm", "npx", "pip", "pip3", "git", "jq", "docker",
    "ss", "netstat", "sqlite3", "agent-browser", "playwright", "curl", "wget", "openssl",
})
_HTTP_CATEGORY_TOOLS = frozenset({
    "curl", "httpx", "httpx-toolkit", "ffuf", "gobuster", "feroxbuster", "dirsearch",
    "katana", "nikto", "nuclei", "wfuzz", "agent-browser", "gospider", "hakrawler", "whatweb", "wafw00f",
})
_NATIVE_BUILTIN_TOOLS: dict[str, str] = {
    "exec_command": "Native Shell / Terminal Executor",
    "shell": "Native Shell Command",
    "terminal_execute": "Native Terminal Executor",
    "call_mcp": "Native MCP Tool Dispatcher",
    "list_mcp_tools": "Native MCP Tool Discovery",
    "list_mcp_connections": "Native MCP Connection Inspector",
    "create_agent": "Native Multi-Agent Spawner",
    "send_message_to_agent": "Native Inter-Agent Messaging",
    "send_message": "Native Inter-Agent Messaging",
    "stop_agent": "Native Agent Lifecycle Control",
    "agent_finish": "Native Agent Handoff / Completion",
    "create_vulnerability_report": "Native Finding Reporter",
    "list_requests": "Caido HTTP Proxy History",
    "view_request": "Caido HTTP Request Inspector",
    "send_request": "Caido HTTP Request Repeater",
    "repeat_request": "Caido HTTP Request Repeater",
    "scope_rules": "Caido Proxy Scope Rules",
    "set_proxy_intercept": "Caido Intercept Controller",
    "web_search": "Native Web Search",
    "fetch_url": "Native URL Fetcher",
    "read_file": "Native Workspace File Reader",
    "write_file": "Native Workspace File Writer",
    "list_files": "Native Workspace Directory Lister",
    "search_files": "Native Workspace Search",
    "create_note": "Native Investigation Notes",
    "list_notes": "Native Investigation Notes",
    "update_note": "Native Investigation Notes",
    "think": "Native Structured Reasoning Step",
}

_EXTENDED_MCP_SERVER_NAMES = frozenset({
    "strix-ctf-top100",
    "strix-mobile-security",
    "strix-security-ecosystem-20",
    "mcp_ctf_top100",
    "mcp_mobile",
    "strix_ecosystem_mcp",
})

_CANONICAL_MCP_SERVER_BY_ID: dict[str, str] = {
    "L4_SRV_mcp_kb_server": "strix-knowledge-base",
    "L4_SRV_mcp_tool_intel_server": "strix-tool-intelligence",
    "L4_SRV_mcp_live_intel_server": "strix-live-intelligence",
    "L4_SRV_mcp_ctf_server": "strix-ctf-intelligence-node",
    "L4_SRV_mcp_ctf_top100": "strix-ctf-top100",
    "L4_SRV_mcp_mobile": "strix-mobile-security",
    "L4_SRV_strix_ecosystem_mcp": "strix-security-ecosystem-20",
}


def _eff_strix_home() -> Path:
    return Path(os.environ.get("STRIX_HOME") or STRIX_HOME)


def _eff_projects_root() -> Path:
    try:
        import nexus.visual_brain_telemetry as _vbt
        ov = getattr(_vbt, "_PROJECTS_ROOT_OVERRIDE", None)
        if ov is not None:
            return Path(ov)
    except Exception:
        pass
    env = os.environ.get("STRIX_PROJECTS_ROOT") or os.environ.get("STRIX_PROJECTS_DIR")
    if env:
        return Path(env)
    return _eff_strix_home() / "ctf_projects"


def _eff_native_runs_root() -> Path:
    env = os.environ.get("STRIX_NATIVE_RUNS_ROOT")
    if env:
        return Path(env)
    h = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "strix_runs")
    if h.is_dir():
        return h
    return _eff_strix_home() / "strix_runs"


def _ro_sqlite(db_path: Path) -> sqlite3.Connection | None:
    if not db_path or not db_path.is_file():
        return None
    try:
        con = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True, timeout=2.0)
        con.row_factory = sqlite3.Row
        try:
            con.execute("PRAGMA query_only = ON")
        except Exception:
            pass
        return con
    except Exception:
        return None


def _get_dynamic_catalog(force_refresh: bool = False) -> dict[str, Any]:
    """
    Dynamically inventory EVERY registered STRIX component without hardcoded counts:
      - Kali & CTF toolchain (kali_tool_intelligence)
      - Curated web tools (kali_web_100_catalog)
      - Typed & Docker tool adapters (tool_registry)
      - CLI tool engine blueprints (cli_tool_engine)
      - All 7 MCP servers & 56 MCP tools (4 core + 3 extended conditional)
      - Native STRIX engine built-in tools
      - Analytical / Intelligence subsystems
    """
    global _CATALOG_CACHE, _CATALOG_BUILT_AT
    now = time.monotonic()
    with _CATALOG_LOCK:
        if not force_refresh and _CATALOG_CACHE and (now - _CATALOG_BUILT_AT) < _CATALOG_TTL_SEC:
            return _CATALOG_CACHE

    components: dict[str, dict[str, Any]] = {}
    cli_binaries: set[str] = set()
    binary_aliases: dict[str, str] = {}
    mcp_tool_to_server: dict[str, dict[str, Any]] = {}
    mcp_servers: list[dict[str, Any]] = []

    def _upsert(comp_id: str, rec: dict[str, Any]) -> None:
        if comp_id not in components:
            components[comp_id] = rec
        else:
            cur = components[comp_id]
            cur["installed"] = bool(cur.get("installed") or rec.get("installed"))
            cur["sandbox_installed"] = bool(cur.get("sandbox_installed") or rec.get("sandbox_installed"))
            cur["available"] = bool(cur.get("available") or rec.get("available"))
            cur["registered"] = bool(cur.get("registered") or rec.get("registered"))
            srcs = list(dict.fromkeys(list(cur.get("catalog_sources") or []) + list(rec.get("catalog_sources") or [])))
            cur["catalog_sources"] = srcs
            if not cur.get("path") and rec.get("path"):
                cur["path"] = rec["path"]

    # 1. Kali & CTF toolchain (discover_kali_tools — uses cached inventory, never executes tools)
    try:
        from nexus.kali_tool_intelligence import discover_kali_tools
        inv = discover_kali_tools(force_refresh=False, use_cache_max_age_sec=86400)
        raw_kt = inv.get("tools") or []
        kt_items = list(raw_kt.values()) if isinstance(raw_kt, dict) else list(raw_kt)
        for t in kt_items:
            if not isinstance(t, dict):
                continue
            nm = str(t.get("name") or t.get("tool") or "").strip()
            if not nm:
                continue
            nl = nm.lower()
            cli_binaries.add(nl)
            binary_aliases[nl] = nm
            for cand in (t.get("binary_candidates") or []):
                cl = str(cand).strip().lower()
                if cl:
                    cli_binaries.add(cl)
                    binary_aliases[cl] = nm
            inst = bool(t.get("installed") or t.get("available"))
            sb_inst = bool(t.get("sandbox_installed"))
            _upsert(f"kali:{nl}", {
                "component_id": f"kali:{nl}",
                "name": nm,
                "canonical_key": nl,
                "category": "kali_cli",
                "subcategory": str(t.get("category") or ", ".join(str(c) for c in (t.get("categories") or [])) or "security_cli"),
                "adapter_or_server": "kali_cli",
                "registered": True,
                "installed": inst,
                "sandbox_installed": sb_inst,
                "available": inst or sb_inst,
                "path": str(t.get("path") or t.get("executable") or ""),
                "catalog_sources": ["kali_tool_intelligence"],
            })
    except Exception:
        pass

    # 2. Curated Kali Web 100 Catalog
    try:
        from nexus.kali_web_100_catalog import TOP_100_KALI_WEB_TOOLS
        for item in TOP_100_KALI_WEB_TOOLS:
            if not isinstance(item, dict):
                continue
            tid = str(item.get("tool_id") or "").strip()
            if not tid:
                continue
            tl = tid.lower()
            cli_binaries.add(tl)
            binary_aliases.setdefault(tl, tid)
            bins = [str(b).strip() for b in (item.get("binary_candidates") or [tid]) if str(b).strip()]
            found_path = ""
            for b in bins:
                bl = b.lower()
                cli_binaries.add(bl)
                binary_aliases.setdefault(bl, tid)
                if not found_path:
                    found_path = shutil.which(b) or ""
            _upsert(f"kali:{tl}", {
                "component_id": f"kali:{tl}",
                "name": tid,
                "canonical_key": tl,
                "category": "kali_cli",
                "subcategory": str(item.get("domain") or "web_security"),
                "adapter_or_server": "kali_web_100",
                "registered": True,
                "installed": bool(found_path),
                "sandbox_installed": False,
                "available": bool(found_path),
                "path": found_path,
                "catalog_sources": ["kali_web_100_catalog"],
            })
    except Exception:
        pass

    # 3. Typed Tool Adapters & Docker Adapters (tool_registry)
    try:
        from nexus.tool_registry import TOOL_CATALOG, ADAPTER_SCHEMAS
        for entry in (TOOL_CATALOG or []):
            if not isinstance(entry, dict):
                continue
            nm = str(entry.get("name") or entry.get("tool_id") or entry.get("id") or "").strip()
            if not nm:
                continue
            nl = nm.lower()
            cli_binaries.add(nl)
            binary_aliases.setdefault(nl, nm)
            bname = str(entry.get("binary") or entry.get("executable") or nm).strip()
            if bname:
                cli_binaries.add(bname.lower())
                binary_aliases.setdefault(bname.lower(), nm)
            found_path = shutil.which(bname) or ""
            is_adapter = (nm in (ADAPTER_SCHEMAS or {})) or bool(entry.get("adapter"))
            _upsert(f"kali:{nl}" if f"kali:{nl}" in components else f"adapter:{nl}", {
                "component_id": f"kali:{nl}" if f"kali:{nl}" in components else f"adapter:{nl}",
                "name": nm,
                "canonical_key": nl,
                "category": "typed_adapter" if is_adapter and f"kali:{nl}" not in components else "kali_cli",
                "subcategory": str(entry.get("category") or "typed_adapter"),
                "adapter_or_server": "tool_registry",
                "registered": True,
                "installed": bool(found_path),
                "sandbox_installed": False,
                "available": bool(found_path),
                "path": found_path,
                "catalog_sources": ["tool_registry"],
            })
    except Exception:
        pass

    # 4. CLI Tool Engine Blueprints
    try:
        from nexus.cli_tool_engine import RAW_81_TOOL_BLUEPRINTS
        for bp in (RAW_81_TOOL_BLUEPRINTS or []):
            if not isinstance(bp, dict):
                continue
            tid = str(bp.get("tool_id") or "").strip()
            if not tid:
                continue
            tl = tid.lower()
            cli_binaries.add(tl)
            binary_aliases.setdefault(tl, tid)
            ex = str(bp.get("executable_path") or "").strip()
            found_path = ex if (ex and Path(ex).is_file()) else (shutil.which(tid) or "")
            _upsert(f"kali:{tl}", {
                "component_id": f"kali:{tl}",
                "name": tid,
                "canonical_key": tl,
                "category": "kali_cli",
                "subcategory": str(bp.get("category_code") or bp.get("category") or "cli_tool_engine"),
                "adapter_or_server": "cli_tool_engine",
                "registered": True,
                "installed": bool(found_path),
                "sandbox_installed": False,
                "available": bool(found_path),
                "path": found_path,
                "catalog_sources": ["cli_tool_engine"],
            })
    except Exception:
        pass

    # 5. Extra known Kali/mobile/RE/CTF/web binaries & STRIX helper scripts
    _EXTRA_KNOWN_BINS = (
        "httpx-toolkit", "naabu", "gau", "waybackurls", "gospider", "hakrawler", "katana",
        "assetfinder", "dnsrecon", "fierce", "whois", "host", "dig", "sublist3r", "knockpy",
        "testssl.sh", "testssl", "sslscan", "sslyze", "tlsx", "ssh-audit", "openssl",
        "jadx", "apktool", "aapt", "aapt2", "frida", "objection", "mobsfscan", "apksigner", "dex2jar",
        "checksec", "radare2", "r2", "gdb", "objdump", "readelf", "strings", "binwalk", "exiftool",
        "steghide", "zsteg", "john", "hashcat", "hydra", "medusa", "netexec", "crackmapexec",
        "smbclient", "enum4linux", "enum4linux-ng", "rpcclient", "ldapsearch", "impacket-secretsdump",
        "syft", "grype", "osv-scanner", "trivy", "semgrep", "gitleaks", "trufflehog", "bandit",
        "interactsh-client", "jwt_tool", "paramspider", "arjun", "jsluice", "dalfox", "sqlmap",
        "wpscan", "nikto", "nuclei", "ffuf", "feroxbuster", "gobuster", "dirsearch", "wfuzz",
        "strix-recon-pipeline", "strix-gap-audit", "strix-js-intel", "strix-posture-audit", "strix-api-audit",
        "agent-browser", "nmap", "masscan", "rustscan", "whatweb", "wafw00f", "curl", "wget",
    )
    for b in _EXTRA_KNOWN_BINS:
        bl = b.lower()
        cli_binaries.add(bl)
        canon = "testssl.sh" if bl in ("testssl", "testssl.sh") else ("httpx" if bl == "httpx-toolkit" else bl)
        binary_aliases.setdefault(bl, canon)
        if f"kali:{canon}" not in components:
            fp = shutil.which(b) or ""
            _upsert(f"kali:{canon}", {
                "component_id": f"kali:{canon}",
                "name": canon,
                "canonical_key": canon,
                "category": "kali_cli",
                "subcategory": "security_cli",
                "adapter_or_server": "kali_cli",
                "registered": True,
                "installed": bool(fp),
                "sandbox_installed": False,
                "available": bool(fp),
                "path": fp,
                "catalog_sources": ["dynamic_binary_index"],
            })

    for sb in _RUNTIME_SCRIPT_BINARIES:
        if f"kali:{sb}" not in components:
            fp = shutil.which(sb) or ""
            _upsert(f"runtime_cli:{sb}", {
                "component_id": f"runtime_cli:{sb}",
                "name": sb,
                "canonical_key": sb,
                "category": "runtime_cli",
                "subcategory": "runtime_utility",
                "adapter_or_server": "runtime_cli",
                "registered": True,
                "installed": bool(fp),
                "sandbox_installed": False,
                "available": bool(fp),
                "path": fp,
                "catalog_sources": ["runtime_cli"],
            })

    # 6. All 7 MCP Servers & 56 Registered MCP Tools (4 core + 3 extended conditional)
    try:
        from nexus.visual_brain_telemetry import _get_static_mcp_catalog
        mcat = _get_static_mcp_catalog()
        all_srvs = list(mcat.get("servers") or []) + list(mcat.get("extended_servers") or [])
        all_mtools = list(mcat.get("tools") or []) + list(mcat.get("extended_tools") or [])
        seen_sids: set[str] = set()
        for srv in all_srvs:
            sid = str(srv.get("server_id") or "")
            if not sid or sid in seen_sids:
                continue
            seen_sids.add(sid)
            canon_srv = _CANONICAL_MCP_SERVER_BY_ID.get(sid, sid)
            is_ext = (not bool(srv.get("vapt_mounted"))) and (
                str(srv.get("activation_tier") or "").startswith("conditional_")
                or canon_srv in _EXTENDED_MCP_SERVER_NAMES
            )
            mcp_servers.append({
                "server_id": sid,
                "canonical_server_name": canon_srv,
                "server_file": str(srv.get("server_file") or ""),
                "vapt_mounted": bool(srv.get("vapt_mounted")),
                "extended": is_ext,
                "activation_tier": str(srv.get("activation_tier") or ("default_core" if srv.get("vapt_mounted") else "interactive_ready")),
                "tools_count": int(srv.get("tools_count") or len(srv.get("tools") or [])),
                "tools": list(srv.get("tools") or []),
            })
        seen_t: set[str] = set()
        for mt in all_mtools:
            tn = str(mt.get("tool_name") or "").strip()
            if not tn or tn in seen_t:
                continue
            seen_t.add(tn)
            sid = str(mt.get("server_id") or "")
            canon_srv = _CANONICAL_MCP_SERVER_BY_ID.get(sid, str(mt.get("server_file") or sid))
            is_ext = str(mt.get("activation_tier") or "").startswith("conditional_") or canon_srv in _EXTENDED_MCP_SERVER_NAMES
            mcp_tool_to_server[tn] = {
                "server_id": sid,
                "canonical_server_name": canon_srv,
                "server_file": str(mt.get("server_file") or ""),
                "extended": is_ext,
                "vapt_mounted": bool(mt.get("vapt_mounted")),
                "activation_tier": str(mt.get("activation_tier") or ("default_core" if mt.get("vapt_mounted") else "conditional_gated")),
            }
            _upsert(f"mcp_tool:{tn}", {
                "component_id": f"mcp_tool:{tn}",
                "name": tn,
                "canonical_key": tn.lower(),
                "category": "mcp_extended" if is_ext else "mcp_core",
                "subcategory": canon_srv,
                "adapter_or_server": canon_srv,
                "registered": True,
                "installed": True,
                "sandbox_installed": False,
                "available": bool(mt.get("vapt_mounted")) or True,
                "vapt_mounted": bool(mt.get("vapt_mounted")),
                "activation_tier": mcp_tool_to_server[tn]["activation_tier"],
                "path": str(mt.get("server_rel_path") or mt.get("server_file") or ""),
                "catalog_sources": ["mcp_extended_catalog" if is_ext else "mcp_core_catalog"],
            })
    except Exception:
        pass

    # 7. Native STRIX Engine Built-in Tools
    for bn, desc in _NATIVE_BUILTIN_TOOLS.items():
        _upsert(f"native_tool:{bn}", {
            "component_id": f"native_tool:{bn}",
            "name": bn,
            "canonical_key": bn.lower(),
            "category": "native_builtin",
            "subcategory": desc,
            "adapter_or_server": "bin/strix.real",
            "registered": True,
            "installed": (_eff_strix_home() / "bin" / "strix.real").is_file(),
            "sandbox_installed": False,
            "available": (_eff_strix_home() / "bin" / "strix.real").is_file(),
            "path": "bin/strix.real",
            "catalog_sources": ["native_strix_engine"],
        })

    # Precompile dynamic regex for reconciliation & fast scanning
    sorted_bins = sorted((b for b in cli_binaries if len(b) >= 2 and b not in _SHELL_SKIP_TOKENS), key=len, reverse=True)
    escaped = [re.escape(b) for b in sorted_bins]
    dynamic_re = re.compile(
        r"(?:^|[;&|(\n\s])(?:/[\w./-]+/)?(" + "|".join(escaped) + r"|strix-[a-z0-9-]+)(?=\s|$|[;&|)])",
        re.IGNORECASE,
    ) if escaped else re.compile(r"(?!x)x")

    result = {
        "components": components,
        "cli_binaries": frozenset(cli_binaries),
        "binary_aliases": binary_aliases,
        "mcp_tool_to_server": mcp_tool_to_server,
        "mcp_servers": mcp_servers,
        "dynamic_cli_re": dynamic_re,
        "built_at_utc": _utc_now(),
    }
    with _CATALOG_LOCK:
        _CATALOG_CACHE = result
        _CATALOG_BUILT_AT = now
    return result


def get_known_cli_binaries() -> frozenset[str]:
    return _get_dynamic_catalog()["cli_binaries"]


def get_dynamic_cli_tool_regex() -> re.Pattern[str]:
    return _get_dynamic_catalog()["dynamic_cli_re"]


# ---------------------------------------------------------------------------
# Multi-Segment Shell Command Tool Extractor (Fixes Gap 1!)
# ---------------------------------------------------------------------------
_HEREDOC_SPLIT_RE = re.compile(r"<<-?\s*['\"]?[A-Za-z0-9_]+['\"]?\s*\n")
_SEGMENT_SPLIT_RE = re.compile(r"(?:&&|\|\||[|;\n])")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_DATA_FILE_EXT_RE = re.compile(
    r"\.(?:json|ya?ml|md|txt|log|ts|tsx|js|jsx|mjs|cjs|html?|css|scss|xml|sql|db|sqlite3?|csv|lock|map|conf|cfg|ini|toml|env|bak|orig|png|jpe?g|gif|svg|ico|pdf|zip|tar|gz|apk|ipa|jar|war|class|so|dll|exe|bin|pcap|pcapng)$",
    re.IGNORECASE,
)


def extract_cli_tools_from_command(cmd: str) -> list[str]:
    """
    Extract ALL invoked security/CLI binaries from a shell command (including pipelines,
    chained commands, path-qualified binaries, sudo/timeout/env wrappers, and `python3 -m <tool>`).
    Returns deduplicated ordered list of canonical tool names (or `["shell"]` if purely shell builtins).
    """
    s = str(cmd or "").strip()
    if not s:
        return ["shell"]
    cat = _get_dynamic_catalog()
    cli_bins: frozenset[str] = cat["cli_binaries"]
    aliases: dict[str, str] = cat["binary_aliases"]

    # Strip heredoc bodies so embedded Python/text doesn't pollute binary detection
    head = _HEREDOC_SPLIT_RE.split(s, maxsplit=1)[0][:2400]

    sec_found: list[str] = []
    script_found: list[str] = []

    def _record(tok_raw: str) -> None:
        t = tok_raw.strip().strip("\"'`()[]{}").split("/")[-1].lower()
        if not t or len(t) < 2 or t.startswith("-") or _ENV_ASSIGN_RE.match(t):
            return
        if _DATA_FILE_EXT_RE.search(t) and t not in ("testssl.sh",):
            return
        if t in _SHELL_SKIP_TOKENS:
            return
        if t in cli_bins or t.startswith("strix-"):
            canon = aliases.get(t, t)
            if canon not in sec_found:
                sec_found.append(canon)
        elif t in ("python3", "python"):
            if "python3" not in script_found:
                script_found.append("python3")
        elif t in ("pip", "pip3"):
            if "pip" not in script_found:
                script_found.append("pip")
        elif t in _RUNTIME_SCRIPT_BINARIES:
            if t not in script_found:
                script_found.append(t)

    for seg in _SEGMENT_SPLIT_RE.split(head):
        seg_s = seg.strip()
        if not seg_s or seg_s.startswith("#"):
            continue
        try:
            parts = shlex.split(seg_s, posix=True)
        except Exception:
            parts = seg_s.split()
        i = 0
        while i < len(parts):
            p = parts[i]
            pl = p.split("/")[-1].lower()
            if _ENV_ASSIGN_RE.match(p):
                i += 1
                continue
            if pl in _SHELL_WRAPPERS:
                i += 1
                # Skip wrapper flags/args (e.g., `timeout 30`, `sudo -u root`, `stdbuf -oL`)
                while i < len(parts):
                    nx = parts[i]
                    if nx.startswith("-"):
                        i += 1
                        if pl in ("sudo", "nice", "timeout") and nx in ("-u", "-g", "-n", "-s", "-k") and i < len(parts):
                            i += 1
                        continue
                    if pl == "timeout" and re.match(r"^\d+(?:\.\d+)?[smhd]?$", nx):
                        i += 1
                        continue
                    break
                continue
            # Handle `bash -c "..."` / `sh -c "..."` inner command
            if pl in ("bash", "sh", "zsh") and i + 2 < len(parts) and parts[i + 1] in ("-c", "-lc"):
                for inner in extract_cli_tools_from_command(parts[i + 2]):
                    if inner != "shell":
                        _record(inner)
                break
            # Handle `python3 -m <module>` (e.g., `python3 -m sqlmap`, `python3 -m arjun`, `python3 -m sslyze`)
            if pl in ("python3", "python") and i + 2 < len(parts) and parts[i + 1] == "-m":
                mod_name = parts[i + 2].split(".")[0].lower()
                if mod_name in cli_bins:
                    _record(mod_name)
                else:
                    _record("python3")
                break
            # Handle `python3 /path/to/jwt_tool.py ...`
            if pl in ("python3", "python") and i + 1 < len(parts):
                scr = parts[i + 1].split("/")[-1].lower()
                scr_stem = scr[:-3] if scr.endswith(".py") else scr
                if scr_stem in cli_bins:
                    _record(scr_stem)
                else:
                    _record("python3")
                break
            _record(p)
            # Also inspect immediate subcommand if first token was `xargs` or `find` -exec
            if pl in ("xargs", "parallel"):
                j = i + 1
                while j < len(parts) and parts[j].startswith("-"):
                    j += 2 if parts[j] in ("-I", "-n", "-P", "-L", "-d", "-a") else 1
                if j < len(parts):
                    _record(parts[j])
            break

    # Secondary safety regex sweep on head for subshells `$(tool ...)`
    if not sec_found:
        for m in cat["dynamic_cli_re"].finditer(head):
            _record(m.group(1))

    if sec_found:
        return sec_found
    if script_found:
        return script_found
    return ["shell"]


# ---------------------------------------------------------------------------
# Project Directory & Disk Fingerprint Helpers (CWE-22 Safe)
# ---------------------------------------------------------------------------
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _safe_project_dir(project_id: str) -> Path | None:
    pid = str(project_id or "").strip()
    if not pid or pid.startswith(("NATIVE:", "CTF:")) or "/" in pid or "\\" in pid or ".." in pid:
        return None
    if not _SAFE_ID_RE.match(pid):
        return None
    root = _eff_projects_root().resolve()
    cand = (root / pid).resolve()
    try:
        cand.relative_to(root)
    except ValueError:
        return None
    return cand if cand.is_dir() else None


def _stat_sig(p: Path | None) -> tuple[int, int]:
    if p is None:
        return (0, 0)
    try:
        st = p.stat()
        return (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return (0, 0)


def _find_native_run_dir_for_project(pdir: Path | None, project_id: str, latest_run_nrd: str = "") -> Path | None:
    if project_id.startswith("NATIVE:"):
        rname = project_id[7:].strip()
        if rname and "/" not in rname and "\\" not in rname and ".." not in rname and _SAFE_ID_RE.match(rname):
            root_res = _eff_native_runs_root().resolve()
            cand = (root_res / rname).resolve()
            try:
                cand.relative_to(root_res)
            except ValueError:
                return None
            return cand if cand.is_dir() else None
        return None
    if latest_run_nrd:
        p = Path(latest_run_nrd)
        if p.is_dir():
            return p
    if pdir is not None:
        try:
            from nexus.visual_brain_telemetry import _match_local_native_run_dir
            m = _match_local_native_run_dir(pdir)
            if m and m.is_dir():
                return m
        except Exception:
            pass
    return None


def compute_tool_telemetry_fingerprint(project_id: str = "") -> tuple[Any, ...]:
    """Fast stat-only disk fingerprint covering state.db(+wal), agents.db(+wal), mcp logs, and traces."""
    sh = _eff_strix_home()
    pdir = _safe_project_dir(project_id)
    parts: list[Any] = [str(sh), str(project_id)]
    if pdir is not None:
        parts.extend(_stat_sig(pdir / "state.db"))
        parts.extend(_stat_sig(pdir / "state.db-wal"))
        # Include native run dir if recorded
        nrd = _find_native_run_dir_for_project(pdir, project_id)
        if nrd is not None:
            parts.extend(_stat_sig(nrd / ".state" / "agents.db"))
            parts.extend(_stat_sig(nrd / ".state" / "agents.db-wal"))
            parts.extend(_stat_sig(nrd / ".state" / "agents.json"))
    elif project_id.startswith("NATIVE:"):
        nrd = _find_native_run_dir_for_project(None, project_id)
        if nrd is not None:
            parts.extend(_stat_sig(nrd / ".state" / "agents.db"))
            parts.extend(_stat_sig(nrd / ".state" / "agents.db-wal"))
            parts.extend(_stat_sig(nrd / ".state" / "agents.json"))
    parts.extend(_stat_sig(sh / "logs" / "mcp_telemetry.jsonl"))
    parts.extend(_stat_sig(sh / "logs" / "mcp_test_telemetry.jsonl"))
    return tuple(parts)


# ---------------------------------------------------------------------------
# Bounded Cache for Unified Project Tool Telemetry (fp stored inline inside bounded cache!)
# ---------------------------------------------------------------------------
_TELEMETRY_CACHE = BoundedTTLCache(maxsize=6, ttl_sec=25.0, swr_sec=0.0, name="unified_tool_activity")
_AGENTS_FULL_SCAN_CACHE = BoundedTTLCache(maxsize=4, ttl_sec=60.0, swr_sec=0.0, name="agents_db_tool_summary")


# ---------------------------------------------------------------------------
# MCP JSONL Reader (Read-Only, Project-Aware, RBAC-Scoped, Redacted)
# ---------------------------------------------------------------------------
def _read_mcp_jsonl_records(
    project_id: str = "",
    *,
    allowed_projects: list[str] | None = None,
    max_records: int = 2500,
) -> list[dict[str, Any]]:
    """
    Read MCP invocation telemetry from `logs/mcp_telemetry.jsonl` plus real project-scoped records
    accidentally routed to `logs/mcp_test_telemetry.jsonl` (strictly excluding synthetic test prefixes
    and strictly enforcing RBAC `allowed_projects` scoping to prevent CWE-284/CWE-639 cross-project leaks).
    """
    sh = _eff_strix_home()
    cat = _get_dynamic_catalog()
    mcp_map = cat["mcp_tool_to_server"]
    out: list[dict[str, Any]] = []
    synth_prefixes = ("PRJ-TEST", "PRJ-SYNTH", "PRJ-MOCK", "PRJ-SMOKE", "RUN-TEST", "RUN-MOCK")
    scoped_allow: set[str] | None = (
        None if (allowed_projects is None or "*" in allowed_projects) else set(allowed_projects)
    )

    sources = [
        (sh / "logs" / "mcp_telemetry.jsonl", "logs/mcp_telemetry.jsonl", False),
        (sh / "logs" / "mcp_test_telemetry.jsonl", "logs/mcp_test_telemetry.jsonl", True),
    ]
    for fpath, src_label, is_test_file in sources:
        if not fpath.is_file():
            continue
        try:
            sz = fpath.stat().st_size
            # Read up to last 4 MiB safely (covers >10,000 JSONL lines without high RSS)
            with fpath.open("rb") as fh:
                if sz > 4 * 1024 * 1024:
                    fh.seek(sz - 4 * 1024 * 1024)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="ignore").splitlines()
        except Exception:
            continue

        for idx, line in enumerate(raw_lines):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            rpid = str(obj.get("project_id") or "").strip()
            rrid = str(obj.get("run_id") or "").strip()
            scope = str(obj.get("telemetry_scope") or "").strip().lower()
            # Never mix synthetic test fixtures into operational telemetry!
            if rpid.upper().startswith(synth_prefixes) or rrid.upper().startswith(synth_prefixes):
                continue
            # Strict RBAC tenant isolation (CWE-284/CWE-639): scoped tokens NEVER see other projects or unscoped records
            if scoped_allow is not None:
                if not rpid or rpid not in scoped_allow:
                    continue
            if is_test_file:
                if scope == "test_scoped":
                    continue
                # In test file, only recover real project-bound or real unscoped records (not synthetic)
                if project_id and rpid != project_id:
                    continue
                if not project_id and not rpid and scope != "unscoped":
                    continue
            else:
                if project_id and rpid != project_id:
                    continue

            tname = str(obj.get("tool") or obj.get("tool_name") or "").strip()
            if not tname:
                continue
            srv = str(obj.get("server") or "").strip()
            tinfo = mcp_map.get(tname) or {}
            canon_srv = srv or tinfo.get("canonical_server_name") or "mcp_server"
            is_ext = bool(tinfo.get("extended")) or (canon_srv in _EXTENDED_MCP_SERVER_NAMES)
            raw_st = str(obj.get("status") or obj.get("outcome") or "").strip().lower()
            ok_flag = (obj.get("ok") is not False) and (raw_st not in ("error", "failed", "denied", "blocked", "timeout")) and not obj.get("error")
            if not ok_flag:
                ec = str(obj.get("error_class") or "").strip().lower()
                if ec in ("policy_denied", "scope_blocked") or "blocked" in raw_st or "denied" in raw_st:
                    status, err_cat = "blocked", ec or "policy_denied"
                elif ec == "timeout" or "timeout" in raw_st:
                    status, err_cat = "interrupted", "timeout"
                else:
                    status, err_cat = "failed", ec or "mcp_error"
            else:
                status, err_cat = "completed", ""

            ts = normalize_iso_ts(obj.get("timestamp") or obj.get("ts") or "")
            dur = None
            try:
                if obj.get("duration_ms") is not None:
                    dur = round(float(obj["duration_ms"]), 2)
            except Exception:
                dur = None
            call_id = str(obj.get("call_id") or f"MCPJSONL-{hashlib.sha1(f'{src_label}|{idx}|{ts}|{tname}|{rpid}'.encode()).hexdigest()[:12].upper()}")
            out.append({
                "invocation_id": call_id,
                "native_call_id": str(obj.get("call_id") or ""),
                "tool_name": tname,
                "canonical_key": tname.lower(),
                "category": "mcp_extended" if is_ext else "mcp_core",
                "project_id": rpid,
                "session_id": rrid,
                "from_prior_run": False,
                "parent_agent": str(obj.get("agent") or obj.get("caller") or "MCP Client"),
                "parent_agent_id": "",
                "started_at": ts,
                "completed_at": ts,
                "elapsed_ms": dur,
                "status": status,
                "exit_code": 0 if status == "completed" else 1,
                "adapter_or_mcp_server": canon_srv,
                "resource_consumption": {"duration_ms": dur} if dur is not None else {},
                "evidence_refs": [],
                "error_category": err_cat,
                "source_provenance": src_label,
                "command_preview": redact_telemetry_text(f"mcp:{canon_srv}/{tname}({obj.get('action') or obj.get('query') or ''})", max_len=180),
            })

    if len(out) > max_records:
        out = out[-max_records:]
    return out


# ---------------------------------------------------------------------------
# Native `.state/agents.db` Full-Run Watermarked Tool Scanner (Fixes Gap 2!)
# ---------------------------------------------------------------------------
def _scan_native_agents_db(native_run_dir: Path | None, *, project_id: str, run_id: str, max_detail: int = 800) -> dict[str, Any]:
    """
    Scan ALL `function_call` & `function_call_output` rows in `.state/agents.db` read-only
    (never dropping early-phase calls via `LIMIT 5000`!).
    Maintains exact per-tool counters across the ENTIRE run + a bounded recent detail list.
    Cached strictly by `(agents.db, agents.db-wal, agents.json)` stat signature.
    """
    empty = {
        "invocations": [],
        "tool_counts": {},
        "total_exec_calls": 0,
        "total_mcp_calls": 0,
        "total_builtin_calls": 0,
        "secondary_pipeline_tools": 0,
        "active_tools": [],
        "native_run_dir": str(native_run_dir) if native_run_dir else "",
    }
    if native_run_dir is None or not native_run_dir.is_dir():
        return empty
    adb = native_run_dir / ".state" / "agents.db"
    if not adb.is_file():
        return empty

    sig = (
        str(native_run_dir.resolve()),
        _stat_sig(adb),
        _stat_sig(native_run_dir / ".state" / "agents.db-wal"),
        _stat_sig(native_run_dir / ".state" / "agents.json"),
    )
    c_hit, cached = _AGENTS_FULL_SCAN_CACHE.get(sig)
    if c_hit and cached is not None:
        return cached

    names: dict[str, str] = {}
    statuses: dict[str, str] = {}
    aj = native_run_dir / ".state" / "agents.json"
    if aj.is_file():
        try:
            aj_obj = json.loads(aj.read_text(encoding="utf-8", errors="ignore"))
            names = dict(aj_obj.get("names") or {})
            statuses = dict(aj_obj.get("statuses") or {})
        except Exception:
            pass

    cat = _get_dynamic_catalog()
    mcp_map = cat["mcp_tool_to_server"]
    known_mcp = set(mcp_map.keys())

    con = _ro_sqlite(adb)
    if con is None:
        return empty

    calls_by_cid: dict[str, dict[str, Any]] = {}
    tool_counts: dict[str, dict[str, Any]] = {}
    invocations: list[dict[str, Any]] = []
    total_exec = 0
    total_mcp = 0
    total_builtin = 0
    secondary_pipe = 0
    active_tools: set[str] = set()

    def _bump(tname: str, category: str, status: str, agent_name: str, server: str, ts: str, dur_ms: float | None = None) -> None:
        key = tname.lower()
        ent = tool_counts.get(key)
        if ent is None:
            ent = {
                "tool_name": tname,
                "category": category,
                "adapter_or_server": server,
                "total": 0,
                "running": 0,
                "completed": 0,
                "failed": 0,
                "blocked": 0,
                "interrupted": 0,
                "agents": set(),
                "first_seen": ts,
                "last_seen": ts,
                "total_duration_ms": 0.0,
            }
            tool_counts[key] = ent
        ent["total"] += 1
        ent[status] = ent.get(status, 0) + 1
        if agent_name:
            ent["agents"].add(agent_name)
        if ts:
            if not ent["first_seen"] or ts < ent["first_seen"]:
                ent["first_seen"] = ts
            if not ent["last_seen"] or ts > ent["last_seen"]:
                ent["last_seen"] = ts
        if dur_ms is not None and dur_ms > 0:
            ent["total_duration_ms"] += dur_ms

    try:
        # Stream only function_call and function_call_output rows in bounded batches (no LIMIT 5000 drop!)
        last_id = 0
        while True:
            rows = con.execute(
                "SELECT id, session_id, message_data, created_at FROM agent_messages "
                "WHERE id > ? AND (message_data LIKE '%\"function_call\"%' OR message_data LIKE '%\"function_call_output\"%') "
                "ORDER BY id ASC LIMIT 2000",
                (last_id,),
            ).fetchall()
            if not rows:
                break
            for r in rows:
                mid = int(r["id"] or 0)
                if mid > last_id:
                    last_id = mid
                sid = str(r["session_id"] or "")
                raw = str(r["message_data"] or "")
                ts = normalize_iso_ts(r["created_at"] or "")
                aname = str(names.get(sid) or sid or "native_strix")

                # Fast-path for large function_call_output blobs
                if '"function_call_output"' in raw[-80:] or '"type": "function_call_output"' in raw[:120] or '"type":"function_call_output"' in raw[:120]:
                    m_cid = re.search(r'"call_id"\s*:\s*"([^"]+)"', raw[:320])
                    if not m_cid:
                        continue
                    cid = m_cid.group(1)
                    rec = calls_by_cid.get(cid)
                    if rec is None:
                        continue
                    head_s = raw[:1200]
                    m_rc = re.search(r"Process exited with code\s+(-?\d+)", head_s)
                    m_wt = re.search(r"Wall time:\s*([0-9.]+)\s*seconds", head_s)
                    rc = int(m_rc.group(1)) if m_rc else None
                    wt_ms = round(float(m_wt.group(1)) * 1000.0, 2) if m_wt else None
                    is_blocked = any(k in head_s.lower() for k in ("out of scope", "scope denied", "egress blocked", "policy_denied", "approval required"))
                    is_err = (
                        (rc is not None and rc != 0)
                        or ("isError" in head_s and "true" in head_s.lower())
                        or ('\\"error\\":' in head_s[:360].lower())
                        or ("Tool call_mcp failed" in head_s)
                    )
                    if is_blocked:
                        rec["status"] = "blocked"
                        rec["error_category"] = "scope_blocked" if "scope" in head_s.lower() else "policy_denied"
                    elif rc in (124, 130, 137, 143):
                        rec["status"] = "interrupted"
                        rec["error_category"] = "timeout" if rc == 124 else "interrupted"
                    elif is_err:
                        rec["status"] = "failed"
                        rec["error_category"] = "nonzero_exit" if rc else "runtime_error"
                    else:
                        rec["status"] = "completed"
                        rec["error_category"] = ""
                    rec["exit_code"] = rc if rc is not None else (0 if rec["status"] == "completed" else 1)
                    rec["completed_at"] = ts or rec["started_at"]
                    rec["elapsed_ms"] = compute_elapsed_ms(rec["started_at"], rec["completed_at"], wt_ms)
                    rec["resource_consumption"] = {
                        "duration_ms": rec["elapsed_ms"],
                        "output_bytes": len(raw),
                    }
                    continue

                if '"function_call"' not in raw:
                    continue
                try:
                    m = json.loads(raw)
                except Exception:
                    continue
                if m.get("type") != "function_call":
                    continue
                fn = str(m.get("name") or "").strip()
                fn_leaf = fn.split("__")[-1] if "__" in fn else fn
                cid = str(m.get("call_id") or f"msg-{mid}")
                args_raw = m.get("arguments") or "{}"
                try:
                    args_obj = json.loads(args_raw) if isinstance(args_raw, str) else args_raw
                except Exception:
                    args_obj = {}
                if not isinstance(args_obj, dict):
                    args_obj = {}

                ag_live = str(statuses.get(sid) or "").lower() in ("running", "executing", "active")
                init_status = "running" if ag_live else "interrupted"

                if fn == "call_mcp" or fn in known_mcp or fn_leaf in known_mcp:
                    total_mcp += 1
                    eff_tool = (
                        str(args_obj.get("tool") or args_obj.get("tool_name") or args_obj.get("name") or "").strip()
                        if fn == "call_mcp"
                        else (fn if fn in known_mcp else fn_leaf)
                    )
                    if not eff_tool:
                        continue
                    tinfo = mcp_map.get(eff_tool) or {}
                    srv_name = str(args_obj.get("connection") or tinfo.get("canonical_server_name") or (fn.split("__")[0] if "__" in fn else "stdio"))
                    is_ext = bool(tinfo.get("extended")) or (srv_name in _EXTENDED_MCP_SERVER_NAMES)
                    rec = {
                        "invocation_id": f"AGMCP-{mid}",
                        "native_call_id": cid,
                        "msg_id": mid,
                        "tool_name": eff_tool,
                        "canonical_key": eff_tool.lower(),
                        "secondary_tools": [],
                        "category": "mcp_extended" if is_ext else "mcp_core",
                        "project_id": project_id,
                        "session_id": run_id or native_run_dir.name,
                        "from_prior_run": False,
                        "parent_agent": aname,
                        "parent_agent_id": sid,
                        "started_at": ts,
                        "completed_at": "",
                        "elapsed_ms": None,
                        "status": init_status,
                        "exit_code": None,
                        "adapter_or_mcp_server": srv_name,
                        "resource_consumption": {},
                        "evidence_refs": [],
                        "error_category": "" if init_status == "running" else "interrupted",
                        "source_provenance": "agents.db:agent_messages",
                        "command_preview": redact_telemetry_text(f"call_mcp({srv_name}/{eff_tool})", max_len=180),
                    }
                    calls_by_cid[cid] = rec
                    invocations.append(rec)
                elif fn in ("exec_command", "shell", "terminal_execute"):
                    total_exec += 1
                    raw_cmd = str(args_obj.get("cmd") or args_obj.get("command") or "")
                    tools_found = extract_cli_tools_from_command(raw_cmd)
                    primary = tools_found[0]
                    sec_tools = tools_found[1:]
                    if sec_tools:
                        secondary_pipe += len(sec_tools)
                    is_rt = primary in _RUNTIME_SCRIPT_BINARIES and primary not in ("curl", "openssl")
                    cat_tag = "runtime_cli" if (is_rt or primary == "shell") else "kali_cli"
                    rec = {
                        "invocation_id": f"AGCLI-{mid}",
                        "native_call_id": cid,
                        "msg_id": mid,
                        "tool_name": primary,
                        "canonical_key": primary.lower(),
                        "secondary_tools": sec_tools,
                        "category": cat_tag,
                        "project_id": project_id,
                        "session_id": run_id or native_run_dir.name,
                        "from_prior_run": False,
                        "parent_agent": aname,
                        "parent_agent_id": sid,
                        "started_at": ts,
                        "completed_at": "",
                        "elapsed_ms": None,
                        "status": init_status,
                        "exit_code": None,
                        "adapter_or_mcp_server": "kali_cli" if cat_tag == "kali_cli" else "runtime_cli",
                        "resource_consumption": {},
                        "evidence_refs": [],
                        "error_category": "" if init_status == "running" else "interrupted",
                        "source_provenance": "agents.db:agent_messages",
                        "command_preview": redact_telemetry_text(raw_cmd, max_len=200),
                    }
                    calls_by_cid[cid] = rec
                    invocations.append(rec)
                elif fn:
                    # Capture ALL native built-in tools (Caido proxy, web intel, threat model, etc.)
                    total_builtin += 1
                    rec = {
                        "invocation_id": f"AGNAT-{mid}",
                        "native_call_id": cid,
                        "msg_id": mid,
                        "tool_name": fn,
                        "canonical_key": fn.lower(),
                        "secondary_tools": [],
                        "category": "native_builtin",
                        "project_id": project_id,
                        "session_id": run_id or native_run_dir.name,
                        "from_prior_run": False,
                        "parent_agent": aname,
                        "parent_agent_id": sid,
                        "started_at": ts,
                        "completed_at": "",
                        "elapsed_ms": None,
                        "status": init_status,
                        "exit_code": None,
                        "adapter_or_mcp_server": "bin/strix.real",
                        "resource_consumption": {},
                        "evidence_refs": [],
                        "error_category": "" if init_status == "running" else "interrupted",
                        "source_provenance": "agents.db:agent_messages",
                        "command_preview": redact_telemetry_text(f"{fn}({list(args_obj.keys())[:6]})", max_len=160),
                    }
                    calls_by_cid[cid] = rec
                    invocations.append(rec)
    finally:
        con.close()

    # Roll up accurate full-run counters (including secondary piped tools!)
    for rec in invocations:
        _bump(rec["tool_name"], rec["category"], rec["status"], rec["parent_agent"], rec["adapter_or_mcp_server"], rec["started_at"], rec["elapsed_ms"])
        if rec["status"] == "running":
            active_tools.add(rec["tool_name"])
        for st_tool in rec.get("secondary_tools") or []:
            st_cat = "runtime_cli" if (st_tool in _RUNTIME_SCRIPT_BINARIES and st_tool not in ("curl", "openssl")) else "kali_cli"
            _bump(st_tool, st_cat, rec["status"], rec["parent_agent"], "kali_cli", rec["started_at"], rec["elapsed_ms"])
            if rec["status"] == "running":
                active_tools.add(st_tool)

    # Convert agent sets to sorted lists for JSON serialization & caching
    for ent in tool_counts.values():
        ent["agents"] = sorted(ent["agents"])[:25]
        ent["total_duration_ms"] = round(ent["total_duration_ms"], 2)

    # Store compact tuples (10x lower RSS than retaining 10k full invocation dicts!)
    compact_calls = [
        (
            r.get("native_call_id") or "",
            r["tool_name"],
            r["canonical_key"],
            r["category"],
            r["status"],
            r["parent_agent"],
            r["adapter_or_mcp_server"],
            r["started_at"],
            r["completed_at"] or r["started_at"],
            r["elapsed_ms"] or 0.0,
            tuple(r.get("secondary_tools") or ()),
        )
        for r in invocations
        if r.get("native_call_id")
    ]
    out = {
        "invocations": invocations[-min(max_detail, 300):],
        "compact_calls": compact_calls,
        "tool_counts": tool_counts,
        "total_exec_calls": total_exec,
        "total_mcp_calls": total_mcp,
        "total_builtin_calls": total_builtin,
        "secondary_pipeline_tools": secondary_pipe,
        "active_tools": sorted(active_tools),
        "native_run_dir": str(native_run_dir),
    }
    _AGENTS_FULL_SCAN_CACHE.set(sig, out)
    return out


# ---------------------------------------------------------------------------
# Unified Project Telemetry Collector (Zero Truncation on Aggregates, Exact Dedup!)
# ---------------------------------------------------------------------------
def collect_project_tool_activity(
    project_id: str = "",
    *,
    include_prior_runs: bool = True,
    max_recent_invocations: int = 1200,
    allowed_projects: list[str] | None = None,
) -> dict[str, Any]:
    """
    Build a unified, deduplicated, strictly read-only tool activity snapshot for a project
    (or native standalone run). Combines:
      1. SQLite `dynamic_tool_executions` (unbounded GROUP BY across latest + all runs + recent detail rows)
      2. SQLite `tool_logs` (typed adapters / docker adapters)
      3. SQLite `normalized_tool_records`
      4. SQLite `cli_tool_scheduler_jobs`
      5. SQLite `evidence_records.tool_used` (evidence provenance attribution!)
      6. Native `agents.db` (deduplicated against `NCLI-*` / `NMCP-*` rows!)
      7. `logs/mcp_telemetry.jsonl` (+ project-bound non-synthetic entries in `mcp_test_telemetry.jsonl`)
      8. `runs/*/execution_trace.jsonl` (only if SQLite + agents.db had no CLI entries, bounded tail)
    """
    eff_pid = str(project_id or "").strip()
    scope_key = "*" if (allowed_projects is None or "*" in allowed_projects) else ",".join(sorted(set(allowed_projects)))
    fp = compute_tool_telemetry_fingerprint(eff_pid)
    ck = f"{eff_pid}|prior={int(include_prior_runs)}|max={max_recent_invocations}|scope={scope_key}"
    t_hit, cached_entry = _TELEMETRY_CACHE.get(ck)
    if t_hit and isinstance(cached_entry, tuple) and len(cached_entry) == 2 and cached_entry[0] == fp:
        return cached_entry[1]

    cat = _get_dynamic_catalog()
    mcp_map = cat["mcp_tool_to_server"]
    known_mcp = set(mcp_map.keys())
    aliases = cat["binary_aliases"]

    pdir = _safe_project_dir(eff_pid)
    if eff_pid and allowed_projects is not None and "*" not in allowed_projects and eff_pid not in allowed_projects:
        pdir = None
    latest_run_id = ""
    latest_run_nrd = ""
    all_runs: list[str] = []

    # Per-tool aggregated stats (exact, never truncated!)
    tool_stats: dict[str, dict[str, Any]] = {}
    recent_invocations: list[dict[str, Any]] = []
    evidence_by_tool: dict[str, list[str]] = {}
    evidence_count_by_tool: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    reconciled_ncli_ids: set[str] = set()
    unbounded_mcp_ts_keys: set[tuple[str, str]] = set()
    reconciled_nmcp_ids: set[str] = set()
    reconciled_native_cids: set[str] = set()
    dte_total_all_runs = 0
    dte_total_latest_run = 0
    dte_prior_runs_rows = 0
    dedup_merged_count = 0

    def _classify_tool(tname: str, tool_version: str = "", default_cat: str = "kali_cli") -> tuple[str, str]:
        tn = str(tname or "").strip()
        tl = tn.lower()
        tv = str(tool_version or "").strip()
        if tn in known_mcp or tl.startswith(("strix_", "ctf_", "ctf100_")) or tv.startswith("mcp:"):
            tinfo = mcp_map.get(tn) or {}
            srv = tinfo.get("canonical_server_name") or (tv[4:] if tv.startswith("mcp:") else "mcp_server")
            is_ext = bool(tinfo.get("extended")) or (srv in _EXTENDED_MCP_SERVER_NAMES) or tl.startswith(("ctf100_", "strix_eco_", "strix_mobile_"))
            return ("mcp_extended" if is_ext else "mcp_core"), srv
        if tl in _NATIVE_BUILTIN_TOOLS:
            return "native_builtin", "bin/strix.real"
        if tl == "shell" or (tl in _RUNTIME_SCRIPT_BINARIES and tl not in ("curl", "openssl")):
            return "runtime_cli", "runtime_cli"
        return default_cat, ("tool_registry" if default_cat == "typed_adapter" else "kali_cli")

    def _merge_tool_stat(
        tname: str,
        *,
        category: str,
        adapter_or_server: str,
        status: str,
        count: int = 1,
        agent: str = "",
        first_seen: str = "",
        last_seen: str = "",
        duration_ms: float = 0.0,
        from_prior_run: bool = False,
        source: str = "",
        evidence_id: str = "",
    ) -> None:
        key = tname.lower()
        ent = tool_stats.get(key)
        if ent is None:
            ent = {
                "tool_name": tname,
                "canonical_key": key,
                "category": category,
                "adapter_or_server": adapter_or_server,
                "total": 0,
                "latest_run_count": 0,
                "prior_runs_count": 0,
                "running": 0,
                "completed": 0,
                "failed": 0,
                "blocked": 0,
                "interrupted": 0,
                "agents": set(),
                "sources": set(),
                "evidence_refs": [],
                "first_seen": first_seen,
                "last_seen": last_seen,
                "total_duration_ms": 0.0,
            }
            tool_stats[key] = ent
        ent["total"] += count
        if from_prior_run:
            ent["prior_runs_count"] += count
        else:
            ent["latest_run_count"] += count
        if status in ("running", "completed", "failed", "blocked", "interrupted"):
            ent[status] += count
        if agent:
            ent["agents"].add(agent)
        if source:
            ent["sources"].add(source)
        if evidence_id and evidence_id not in ent["evidence_refs"] and len(ent["evidence_refs"]) < 25:
            ent["evidence_refs"].append(evidence_id)
        if first_seen and (not ent["first_seen"] or first_seen < ent["first_seen"]):
            ent["first_seen"] = first_seen
        if last_seen and (not ent["last_seen"] or last_seen > ent["last_seen"]):
            ent["last_seen"] = last_seen
        if duration_ms > 0:
            ent["total_duration_ms"] += duration_ms

    # 1. Read Enterprise Project SQLite `state.db` (?mode=ro)
    con = _ro_sqlite(pdir / "state.db") if pdir is not None else None
    if con is not None:
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "assessment_runs" in tables:
                rrows = con.execute("SELECT run_id, native_run_dir FROM assessment_runs ORDER BY rowid DESC LIMIT 50").fetchall()
                all_runs = [str(r["run_id"] or "") for r in rrows if r["run_id"]]
                if rrows:
                    latest_run_id = str(rrows[0]["run_id"] or "")
                    latest_run_nrd = str(rrows[0]["native_run_dir"] or "").strip()

            # 1a. `dynamic_tool_executions` — UNBOUNDED SQL aggregation (never loses early-phase tools!)
            if "dynamic_tool_executions" in tables:
                dte_cols = {c[1] for c in con.execute("PRAGMA table_info(dynamic_tool_executions)").fetchall()}
                has_status = "execution_status" in dte_cols
                has_agent = "agent" in dte_cols
                has_started = "started_at" in dte_cols
                has_completed = "completed_at" in dte_cols
                has_cancelled = "cancelled" in dte_cols
                has_policy = "policy_decision" in dte_cols

                # Check if latest_run has 0 rows while prior runs have rows (Gap 2 PRJ-244CCC90!)
                row_cnts = con.execute("SELECT COUNT(*), SUM(CASE WHEN run_id=? THEN 1 ELSE 0 END) FROM dynamic_tool_executions", (latest_run_id,)).fetchone()
                dte_total_all_runs = int(row_cnts[0] or 0)
                dte_total_latest_run = int(row_cnts[1] or 0) if latest_run_id else dte_total_all_runs
                dte_prior_runs_rows = max(0, dte_total_all_runs - dte_total_latest_run)

                # Unbounded GROUP BY across ALL rows (or latest run only if include_prior_runs=False)
                where_sql = "" if include_prior_runs else ("WHERE run_id = ?" if latest_run_id else "")
                params = () if include_prior_runs else ((latest_run_id,) if latest_run_id else ())
                grp_sql = (
                    f"SELECT tool_name, COALESCE(tool_version, '') AS tv, "
                    f"COALESCE(run_id, '') AS rid, "
                    f"{'COALESCE(agent, \"\")' if has_agent else '\"\"'} AS ag, "
                    f"{'COALESCE(execution_status, \"\")' if has_status else '\"\"'} AS st, "
                    f"COALESCE(exit_code, 0) AS rc, "
                    f"{'COALESCE(cancelled, 0)' if has_cancelled else '0'} AS canc, "
                    f"{'COALESCE(policy_decision, \"\")' if has_policy else '\"\"'} AS pol, "
                    f"COUNT(*) AS cnt, "
                    f"SUM(COALESCE(duration_ms, 0)) AS tot_dur, "
                    f"{'MIN(started_at)' if has_started else 'NULL'} AS min_ts, "
                    f"{'MAX(COALESCE(completed_at, started_at))' if (has_started and has_completed) else 'NULL'} AS max_ts "
                    f"FROM dynamic_tool_executions {where_sql} "
                    f"GROUP BY tool_name, tv, rid, ag, st, rc, canc, pol"
                )
                for gr in con.execute(grp_sql, params).fetchall():
                    raw_tn = str(gr["tool_name"] or "").strip()
                    if not raw_tn:
                        continue
                    tn = aliases.get(raw_tn.lower(), raw_tn) if raw_tn.lower() not in known_mcp else raw_tn
                    cnt = int(gr["cnt"] or 0)
                    st_norm, _ = normalize_execution_status(gr["st"], gr["rc"], cancelled=bool(gr["canc"]), policy_decision=str(gr["pol"] or ""))
                    cat_tag, srv = _classify_tool(tn, str(gr["tv"] or ""))
                    is_prior = bool(latest_run_id and str(gr["rid"] or "") != latest_run_id)
                    _merge_tool_stat(
                        tn,
                        category=cat_tag,
                        adapter_or_server=srv,
                        status=st_norm,
                        count=cnt,
                        agent=str(gr["ag"] or ""),
                        first_seen=normalize_iso_ts(gr["min_ts"] or ""),
                        last_seen=normalize_iso_ts(gr["max_ts"] or ""),
                        duration_ms=float(gr["tot_dur"] or 0.0),
                        from_prior_run=is_prior,
                        source="state.db:dynamic_tool_executions",
                    )
                    source_counts["state.db:dynamic_tool_executions"] += cnt

                # Collect reconciled NCLI-*/NMCP-* IDs for exact deduplication with agents.db
                for er in con.execute(
                    "SELECT exec_id, input_options_json FROM dynamic_tool_executions "
                    "WHERE exec_id LIKE 'NCLI-%' OR exec_id LIKE 'NMCP-%'"
                ).fetchall():
                    eid = str(er["exec_id"] or "")
                    if eid.startswith("NCLI-"):
                        reconciled_ncli_ids.add(eid)
                    elif eid.startswith("NMCP-"):
                        reconciled_nmcp_ids.add(eid)
                    ioj = str(er["input_options_json"] or "")
                    if "native_call_id" in ioj:
                        try:
                            nc = json.loads(ioj).get("native_call_id")
                            if nc:
                                reconciled_native_cids.add(str(nc))
                        except Exception:
                            pass

                # Collect unbounded (tool_name_lower, started_at[:19]) for MCP DTE rows so JSONL dedup is window-invariant!
                if has_started:
                    for mr_dte in con.execute(
                        f"SELECT LOWER(tool_name) AS tn, COALESCE(started_at, completed_at, '') AS ts "
                        f"FROM dynamic_tool_executions {where_sql + ' AND ' if where_sql else 'WHERE '}"
                        f"(COALESCE(tool_version, '') LIKE 'mcp:%' OR LOWER(tool_name) LIKE 'strix_%' "
                        f" OR LOWER(tool_name) LIKE 'ctf_%' OR LOWER(tool_name) LIKE 'ctf100_%')",
                        params,
                    ).fetchall():
                        mtn = str(mr_dte["tn"] or "").strip()
                        mts = normalize_iso_ts(mr_dte["ts"] or "")[:19]
                        if mtn and mts:
                            unbounded_mcp_ts_keys.add((mtn, mts))

                # Paginated recent detail rows (prefer latest run + include distinct early tools so nothing is blind)
                det_sql = (
                    f"SELECT * FROM dynamic_tool_executions {where_sql} "
                    f"ORDER BY rowid DESC LIMIT ?"
                )
                det_rows = con.execute(det_sql, (*params, max_recent_invocations)).fetchall()
                seen_det_tools: set[str] = set()
                for dr in det_rows:
                    d = dict(dr)
                    raw_tn = str(d.get("tool_name") or "").strip()
                    if not raw_tn:
                        continue
                    tn = aliases.get(raw_tn.lower(), raw_tn) if raw_tn.lower() not in known_mcp else raw_tn
                    seen_det_tools.add(tn.lower())
                    st_norm, err_cat = normalize_execution_status(
                        d.get("execution_status"),
                        d.get("exit_code"),
                        cancelled=bool(d.get("cancelled")),
                        policy_decision=str(d.get("policy_decision") or ""),
                    )
                    cat_tag, srv = _classify_tool(tn, str(d.get("tool_version") or ""))
                    st_ts = normalize_iso_ts(d.get("started_at") or d.get("executed_at") or d.get("created_at") or "")
                    co_ts = normalize_iso_ts(d.get("completed_at") or st_ts)
                    el_ms = compute_elapsed_ms(st_ts, co_ts, d.get("duration_ms"))
                    ev_refs = [str(d["evidence_id"])] if d.get("evidence_id") else []
                    is_prior = bool(latest_run_id and str(d.get("run_id") or "") != latest_run_id)
                    recent_invocations.append({
                        "invocation_id": str(d.get("exec_id") or f"DTE-{len(recent_invocations)+1}"),
                        "tool_name": tn,
                        "canonical_key": tn.lower(),
                        "category": cat_tag,
                        "project_id": str(d.get("project_id") or eff_pid),
                        "session_id": str(d.get("run_id") or ""),
                        "from_prior_run": is_prior,
                        "parent_agent": str(d.get("agent") or d.get("specialist_id") or d.get("agent_name") or ""),
                        "parent_agent_id": "",
                        "started_at": st_ts,
                        "completed_at": co_ts,
                        "elapsed_ms": el_ms,
                        "status": st_norm,
                        "exit_code": d.get("exit_code"),
                        "adapter_or_mcp_server": srv,
                        "resource_consumption": {"duration_ms": el_ms} if el_ms is not None else {},
                        "evidence_refs": ev_refs,
                        "error_category": err_cat,
                        "source_provenance": "state.db:dynamic_tool_executions",
                        "command_preview": redact_telemetry_text(d.get("command") or "", max_len=200),
                    })
                    if ev_refs and tn.lower() in tool_stats:
                        if ev_refs[0] not in tool_stats[tn.lower()]["evidence_refs"] and len(tool_stats[tn.lower()]["evidence_refs"]) < 25:
                            tool_stats[tn.lower()]["evidence_refs"].append(ev_refs[0])

                # Also fetch 1 representative recent row for any tool pushed out by late-phase curl bursts!
                missing_detail_tools = [k for k in tool_stats if k not in seen_det_tools]
                for mtk in missing_detail_tools[:80]:
                    t_exact = tool_stats[mtk]["tool_name"]
                    sample_r = con.execute(
                        "SELECT * FROM dynamic_tool_executions WHERE LOWER(tool_name)=? ORDER BY rowid DESC LIMIT 1",
                        (mtk,),
                    ).fetchone()
                    if sample_r:
                        d = dict(sample_r)
                        st_norm, err_cat = normalize_execution_status(d.get("execution_status"), d.get("exit_code"), cancelled=bool(d.get("cancelled")), policy_decision=str(d.get("policy_decision") or ""))
                        cat_tag, srv = _classify_tool(t_exact, str(d.get("tool_version") or ""))
                        st_ts = normalize_iso_ts(d.get("started_at") or "")
                        co_ts = normalize_iso_ts(d.get("completed_at") or st_ts)
                        el_ms = compute_elapsed_ms(st_ts, co_ts, d.get("duration_ms"))
                        recent_invocations.append({
                            "invocation_id": str(d.get("exec_id") or f"DTE-REP-{mtk}"),
                            "tool_name": t_exact,
                            "canonical_key": mtk,
                            "category": cat_tag,
                            "project_id": str(d.get("project_id") or eff_pid),
                            "session_id": str(d.get("run_id") or ""),
                            "from_prior_run": bool(latest_run_id and str(d.get("run_id") or "") != latest_run_id),
                            "parent_agent": str(d.get("agent") or ""),
                            "parent_agent_id": "",
                            "started_at": st_ts,
                            "completed_at": co_ts,
                            "elapsed_ms": el_ms,
                            "status": st_norm,
                            "exit_code": d.get("exit_code"),
                            "adapter_or_mcp_server": srv,
                            "resource_consumption": {"duration_ms": el_ms} if el_ms is not None else {},
                            "evidence_refs": [str(d["evidence_id"])] if d.get("evidence_id") else [],
                            "error_category": err_cat,
                            "source_provenance": "state.db:dynamic_tool_executions",
                            "command_preview": redact_telemetry_text(d.get("command") or "", max_len=200),
                        })

            # 1b. `tool_logs` (Typed tool_registry & Docker adapters — previously completely unread!)
            if "tool_logs" in tables:
                for tr in con.execute("SELECT * FROM tool_logs ORDER BY id DESC LIMIT 400").fetchall():
                    d = dict(tr)
                    raw_tn = str(d.get("tool_name") or "").strip()
                    if not raw_tn:
                        continue
                    tn = aliases.get(raw_tn.lower(), raw_tn)
                    st_norm, err_cat = normalize_execution_status("", d.get("exit_code"))
                    cat_tag, srv = _classify_tool(tn, "", default_cat="typed_adapter")
                    st_ts = normalize_iso_ts(d.get("started_at") or "")
                    co_ts = normalize_iso_ts(d.get("ended_at") or st_ts)
                    el_ms = compute_elapsed_ms(st_ts, co_ts)
                    is_prior = bool(latest_run_id and d.get("run_id") and str(d.get("run_id")) != latest_run_id)
                    _merge_tool_stat(
                        tn,
                        category=cat_tag,
                        adapter_or_server=srv,
                        status=st_norm,
                        count=1,
                        agent=str(d.get("phase_id") or "tool_registry"),
                        first_seen=st_ts,
                        last_seen=co_ts,
                        duration_ms=el_ms or 0.0,
                        from_prior_run=is_prior,
                        source="state.db:tool_logs",
                    )
                    source_counts["state.db:tool_logs"] += 1
                    recent_invocations.append({
                        "invocation_id": str(d.get("execution_id") or f"TLOG-{d.get('id')}"),
                        "tool_name": tn,
                        "canonical_key": tn.lower(),
                        "category": cat_tag,
                        "project_id": str(d.get("project_id") or eff_pid),
                        "session_id": str(d.get("run_id") or ""),
                        "from_prior_run": is_prior,
                        "parent_agent": str(d.get("phase_id") or "tool_registry"),
                        "parent_agent_id": "",
                        "started_at": st_ts,
                        "completed_at": co_ts,
                        "elapsed_ms": el_ms,
                        "status": st_norm,
                        "exit_code": d.get("exit_code"),
                        "adapter_or_mcp_server": srv,
                        "resource_consumption": {"duration_ms": el_ms} if el_ms is not None else {},
                        "evidence_refs": [str(d["output_path"])] if d.get("output_path") else [],
                        "error_category": err_cat,
                        "source_provenance": "state.db:tool_logs",
                        "command_preview": redact_telemetry_text(d.get("command") or d.get("summary") or "", max_len=200),
                    })

            # 1c. `cli_tool_scheduler_jobs` (avoid double-counting jobs whose exec_id is already in DTE)
            if "cli_tool_scheduler_jobs" in tables:
                dte_eids = {r["invocation_id"] for r in recent_invocations if r["source_provenance"] == "state.db:dynamic_tool_executions"}
                for jr in con.execute("SELECT * FROM cli_tool_scheduler_jobs ORDER BY rowid DESC LIMIT 300").fetchall():
                    d = dict(jr)
                    ex_ref = str(d.get("exec_id") or "").strip()
                    if ex_ref and ex_ref in dte_eids:
                        dedup_merged_count += 1
                        continue
                    tn = str(d.get("tool_id") or "").strip()
                    if not tn:
                        continue
                    st_norm, err_cat = normalize_execution_status(d.get("status"), None)
                    st_ts = normalize_iso_ts(d.get("started_at") or d.get("created_at") or "")
                    co_ts = normalize_iso_ts(d.get("completed_at") or st_ts)
                    el_ms = compute_elapsed_ms(st_ts, co_ts)
                    is_prior = bool(latest_run_id and d.get("run_id") and str(d.get("run_id")) != latest_run_id)
                    _merge_tool_stat(
                        tn,
                        category="cli_scheduler",
                        adapter_or_server="cli_tool_scheduler",
                        status=st_norm,
                        count=1,
                        agent=str(d.get("agent_id") or ""),
                        first_seen=st_ts,
                        last_seen=co_ts,
                        duration_ms=el_ms or 0.0,
                        from_prior_run=is_prior,
                        source="state.db:cli_tool_scheduler_jobs",
                    )
                    source_counts["state.db:cli_tool_scheduler_jobs"] += 1
                    recent_invocations.append({
                        "invocation_id": str(d.get("job_id") or f"SCHED-{len(recent_invocations)+1}"),
                        "tool_name": tn,
                        "canonical_key": tn.lower(),
                        "category": "cli_scheduler",
                        "project_id": str(d.get("project_id") or eff_pid),
                        "session_id": str(d.get("run_id") or ""),
                        "from_prior_run": is_prior,
                        "parent_agent": str(d.get("agent_id") or ""),
                        "parent_agent_id": str(d.get("agent_id") or ""),
                        "started_at": st_ts,
                        "completed_at": co_ts,
                        "elapsed_ms": el_ms,
                        "status": st_norm,
                        "exit_code": None,
                        "adapter_or_mcp_server": "cli_tool_scheduler",
                        "resource_consumption": {"duration_ms": el_ms} if el_ms is not None else {},
                        "evidence_refs": [],
                        "error_category": str(d.get("error_reason") or err_cat)[:64],
                        "source_provenance": "state.db:cli_tool_scheduler_jobs",
                        "command_preview": redact_telemetry_text(d.get("argv_json") or d.get("target") or "", max_len=200),
                    })

            # 1d. `normalized_tool_records` (counts per tool_id)
            if "normalized_tool_records" in tables:
                for nr in con.execute("SELECT tool_id, COUNT(*) AS cnt FROM normalized_tool_records GROUP BY tool_id").fetchall():
                    tid = str(nr["tool_id"] or "").strip()
                    if tid:
                        source_counts["state.db:normalized_tool_records"] += int(nr["cnt"] or 0)

            # 1e. `evidence_records.tool_used` (Fixes Gap 3 — actual column name is `tool_used`!)
            if "evidence_records" in tables:
                ev_cols = {c[1] for c in con.execute("PRAGMA table_info(evidence_records)").fetchall()}
                if "tool_used" in ev_cols:
                    for er in con.execute(
                        "SELECT tool_used, COUNT(*) AS cnt FROM evidence_records "
                        "WHERE tool_used IS NOT NULL AND TRIM(tool_used) != '' GROUP BY tool_used"
                    ).fetchall():
                        raw_tu = str(er["tool_used"] or "").strip()
                        cnt = int(er["cnt"] or 0)
                        # Normalize `mcp:<conn>:<tool>` or plain binary name
                        if raw_tu.startswith("mcp:"):
                            parts = raw_tu.split(":")
                            norm_tu = parts[-1].strip() if len(parts) >= 3 else raw_tu[4:].strip()
                        else:
                            norm_tu = aliases.get(raw_tu.lower(), raw_tu)
                        evidence_count_by_tool[norm_tu.lower()] += cnt
                    for er in con.execute(
                        "SELECT evidence_id, tool_used FROM evidence_records "
                        "WHERE tool_used IS NOT NULL AND TRIM(tool_used) != '' ORDER BY rowid DESC LIMIT 300"
                    ).fetchall():
                        raw_tu = str(er["tool_used"] or "").strip()
                        norm_tu = raw_tu.split(":")[-1].strip() if raw_tu.startswith("mcp:") else aliases.get(raw_tu.lower(), raw_tu)
                        lst = evidence_by_tool.setdefault(norm_tu.lower(), [])
                        if len(lst) < 20:
                            lst.append(str(er["evidence_id"] or ""))
        finally:
            con.close()

    # 2. Native `.state/agents.db` — Deduplicated cleanly against `NCLI-*` / `NMCP-*`!
    native_run_dir = _find_native_run_dir_for_project(pdir, eff_pid, latest_run_nrd)
    agents_scan = _scan_native_agents_db(native_run_dir, project_id=eff_pid, run_id=latest_run_id)
    if agents_scan["invocations"] or agents_scan["tool_counts"]:
        # Identify which native calls are ALREADY reconciled into state.db:dynamic_tool_executions
        # Reconciler formula (nexus/kali_tool_intelligence.py:4832 & :4925):
        #   NMCP-<sha256(f"{run_id}|{cid}")[:12].upper()>
        #   NCLI-<sha256(f"{run_id}|{cid}")[:12].upper()>
        candidate_run_ids = list(dict.fromkeys([r for r in ([latest_run_id] + all_runs[:5]) if r]))
        reconciled_keys_by_tool: Counter[str] = Counter()
        seen_cids_dedup: set[str] = set()

        def _is_already_reconciled(cid: str, cat_s: str) -> bool:
            if not cid:
                return False
            if cid in reconciled_native_cids:
                return True
            if not (reconciled_ncli_ids or reconciled_nmcp_ids):
                return False
            pfx = "NMCP-" if cat_s in ("mcp_core", "mcp_extended") else "NCLI-"
            target_set = reconciled_nmcp_ids if pfx == "NMCP-" else reconciled_ncli_ids
            if not target_set:
                return False
            for r_id in candidate_run_ids:
                h = f"{pfx}{hashlib.sha256(f'{r_id}|{cid}'.encode()).hexdigest()[:12].upper()}"
                if h in target_set:
                    return True
            return False

        # Scan compact native call tuples for exact deduplication (low memory footprint!)
        for cid, t_nm, t_ck, t_cat, t_st, t_ag, t_srv, t_start, t_end, t_dur, t_secs in (agents_scan.get("compact_calls") or []):
            if _is_already_reconciled(cid, t_cat):
                dedup_merged_count += 1
                seen_cids_dedup.add(cid)
                reconciled_keys_by_tool[t_ck] += 1
                # Still credit secondary piped tools (reconciler only saved matched_tools[0]!)
                for sec_t in t_secs:
                    sec_cat = "runtime_cli" if (sec_t in _RUNTIME_SCRIPT_BINARIES and sec_t not in ("curl", "openssl")) else "kali_cli"
                    _merge_tool_stat(
                        sec_t,
                        category=sec_cat,
                        adapter_or_server="kali_cli",
                        status=t_st,
                        count=1,
                        agent=t_ag,
                        first_seen=t_start,
                        last_seen=t_end,
                        duration_ms=t_dur,
                        from_prior_run=False,
                        source="agents.db:pipeline_secondary",
                    )
                    source_counts["agents.db:pipeline_secondary"] += 1
                # Enrich existing DTE tool stat with agent attribution if missing
                if t_ck in tool_stats and t_ag:
                    tool_stats[t_ck]["agents"].add(t_ag)
                continue

            # Not in DTE -> count it cleanly without duplication!
            _merge_tool_stat(
                t_nm,
                category=t_cat,
                adapter_or_server=t_srv,
                status=t_st,
                count=1,
                agent=t_ag,
                first_seen=t_start,
                last_seen=t_end,
                duration_ms=t_dur,
                from_prior_run=False,
                source="agents.db:agent_messages",
            )
            source_counts["agents.db:agent_messages"] += 1
            for sec_t in t_secs:
                sec_cat = "runtime_cli" if (sec_t in _RUNTIME_SCRIPT_BINARIES and sec_t not in ("curl", "openssl")) else "kali_cli"
                _merge_tool_stat(
                    sec_t,
                    category=sec_cat,
                    adapter_or_server="kali_cli",
                    status=t_st,
                    count=1,
                    agent=t_ag,
                    first_seen=t_start,
                    last_seen=t_end,
                    duration_ms=t_dur,
                    from_prior_run=False,
                    source="agents.db:pipeline_secondary",
                )
                source_counts["agents.db:pipeline_secondary"] += 1

        # Add unreconciled recent native invocations to timeline details
        for rec in agents_scan["invocations"]:
            if rec.get("native_call_id") in seen_cids_dedup:
                continue
            recent_invocations.append(rec)

    # 3. Project-Bound `logs/mcp_telemetry.jsonl` (+ recovered non-synthetic entries, RBAC-scoped!)
    mcp_jsonl_recs = _read_mcp_jsonl_records(eff_pid, allowed_projects=allowed_projects)
    # Deduplicate MCP JSONL entries against UNBOUNDED DTE + agents.db MCP timestamps (window-invariant!)
    existing_mcp_ts_keys: set[tuple[str, str]] = set(unbounded_mcp_ts_keys)
    for _cid, _tnm, _tck, _tcat, _tst, _tag, _tsrv, _tstart, _tend, _tdur, _tsecs in (agents_scan.get("compact_calls") or []):
        if _tcat in ("mcp_core", "mcp_extended") and _tstart:
            existing_mcp_ts_keys.add((_tck, str(_tstart)[:19]))
    for r in recent_invocations:
        if r["category"] in ("mcp_core", "mcp_extended"):
            existing_mcp_ts_keys.add((r["canonical_key"], str(r.get("started_at") or "")[:19]))
    for mr in mcp_jsonl_recs:
        tkey = (mr["canonical_key"], str(mr.get("started_at") or "")[:19])
        if tkey in existing_mcp_ts_keys:
            dedup_merged_count += 1
            continue
        existing_mcp_ts_keys.add(tkey)
        _merge_tool_stat(
            mr["tool_name"],
            category=mr["category"],
            adapter_or_server=mr["adapter_or_mcp_server"],
            status=mr["status"],
            count=1,
            agent=mr["parent_agent"],
            first_seen=mr["started_at"],
            last_seen=mr["completed_at"],
            duration_ms=mr["elapsed_ms"] or 0.0,
            from_prior_run=bool(latest_run_id and mr["session_id"] and mr["session_id"] != latest_run_id),
            source=mr["source_provenance"],
        )
        source_counts[mr["source_provenance"]] += 1
        recent_invocations.append(mr)

    # 4. Attach evidence_records.tool_used counts & refs to tool_stats
    for tkey, ev_cnt in evidence_count_by_tool.items():
        if tkey in tool_stats:
            tool_stats[tkey]["evidence_count"] = int(ev_cnt)
            for eid in (evidence_by_tool.get(tkey) or []):
                if eid not in tool_stats[tkey]["evidence_refs"] and len(tool_stats[tkey]["evidence_refs"]) < 25:
                    tool_stats[tkey]["evidence_refs"].append(eid)

    # Finalize serializable tool_stats
    final_tool_stats: dict[str, dict[str, Any]] = {}
    for k, ent in tool_stats.items():
        avg_ms = round(ent["total_duration_ms"] / ent["total"], 2) if ent["total"] > 0 and ent["total_duration_ms"] > 0 else None
        # Determine canonical dominant observed state: running > failed > blocked > interrupted > completed
        if ent["running"] > 0:
            dom_status = "running"
        elif ent["completed"] > 0:
            dom_status = "completed"
        elif ent["failed"] > 0:
            dom_status = "failed"
        elif ent["blocked"] > 0:
            dom_status = "blocked"
        elif ent["interrupted"] > 0:
            dom_status = "interrupted"
        else:
            dom_status = "completed"
        final_tool_stats[k] = {
            "tool_name": ent["tool_name"],
            "canonical_key": k,
            "category": ent["category"],
            "adapter_or_server": ent["adapter_or_server"],
            "total": int(ent["total"]),
            "latest_run_count": int(ent["latest_run_count"]),
            "prior_runs_count": int(ent["prior_runs_count"]),
            "running": int(ent["running"]),
            "completed": int(ent["completed"]),
            "failed": int(ent["failed"]),
            "blocked": int(ent["blocked"]),
            "interrupted": int(ent["interrupted"]),
            "dominant_status": dom_status,
            "agents": sorted(ent["agents"])[:25],
            "sources": sorted(ent["sources"]),
            "evidence_count": int(ent.get("evidence_count") or len(ent["evidence_refs"])),
            "evidence_refs": list(ent["evidence_refs"]),
            "first_seen": ent["first_seen"],
            "last_seen": ent["last_seen"],
            "avg_duration_ms": avg_ms,
        }

    # Sort recent invocations newest-first
    recent_invocations.sort(key=lambda r: (str(r.get("started_at") or ""), str(r.get("invocation_id") or "")), reverse=True)
    if len(recent_invocations) > max_recent_invocations:
        recent_invocations = recent_invocations[:max_recent_invocations]

    by_category: Counter[str] = Counter()
    by_status: Counter[str] = Counter()
    total_invocations = 0
    for st in final_tool_stats.values():
        by_category[st["category"]] += st["total"]
        total_invocations += st["total"]
        for sk in ("running", "completed", "failed", "blocked", "interrupted"):
            by_status[sk] += st[sk]

    snapshot = {
        "schema_version": SCHEMA_VERSION,
        "measured_at_utc": _utc_now(),
        "project_id": eff_pid or "ALL",
        "latest_run_id": latest_run_id,
        "runs_count": len(all_runs),
        "native_run_dir": str(native_run_dir) if native_run_dir else "",
        "summary": {
            "total_invocations": total_invocations,
            "distinct_observed_tools": len(final_tool_stats),
            "dte_total_all_runs": dte_total_all_runs,
            "dte_total_latest_run": dte_total_latest_run,
            "dte_prior_runs_rows": dte_prior_runs_rows,
            "deduplicated_duplicates": dedup_merged_count,
            "secondary_pipeline_tools_captured": int(agents_scan.get("secondary_pipeline_tools") or 0),
            "by_category": dict(by_category),
            "by_status": dict(by_status),
            "by_source": dict(source_counts),
        },
        "tool_stats": final_tool_stats,
        "evidence_count_by_tool": dict(evidence_count_by_tool),
        "invocations": recent_invocations,
    }

    _TELEMETRY_CACHE.set(ck, (fp, snapshot))
    return snapshot


# ---------------------------------------------------------------------------
# Public Query API Helpers (Filtered, Paginated, RBAC-Scoped, Redacted)
# ---------------------------------------------------------------------------
def query_tool_activity(
    *,
    project_id: str = "",
    session_id: str = "",
    category: str = "",
    status: str = "",
    tool_name: str = "",
    time_range: str = "all",
    search: str = "",
    include_prior_runs: bool = True,
    allowed_projects: list[str] | None = None,
    offset: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """Filtered, paginated read-only view of normalized tool activity telemetry."""
    snap = collect_project_tool_activity(
        project_id,
        include_prior_runs=include_prior_runs,
        allowed_projects=allowed_projects,
    )
    invs = snap["invocations"]

    cutoff_epoch: float | None = None
    tr = str(time_range or "all").strip().lower()
    now_ep = time.time()
    if tr == "1h":
        cutoff_epoch = now_ep - 3600.0
    elif tr == "24h":
        cutoff_epoch = now_ep - 86400.0
    elif tr == "7d":
        cutoff_epoch = now_ep - 7 * 86400.0
    elif tr == "30d":
        cutoff_epoch = now_ep - 30 * 86400.0

    cat_l = category.strip().lower()
    st_l = status.strip().lower()
    tn_l = tool_name.strip().lower()
    sess_l = session_id.strip()
    q_l = search.strip().lower()

    filtered = []
    for r in invs:
        if sess_l and str(r.get("session_id") or "") != sess_l:
            continue
        if tr == "latest_run" and r.get("from_prior_run"):
            continue
        if cat_l and str(r.get("category") or "").lower() != cat_l:
            continue
        if st_l and str(r.get("status") or "").lower() != st_l:
            continue
        if tn_l and str(r.get("tool_name") or "").lower() != tn_l:
            continue
        if cutoff_epoch is not None:
            ep = parse_iso_epoch(str(r.get("started_at") or ""))
            if ep is not None and ep < cutoff_epoch:
                continue
        if q_l:
            hay = f"{r.get('tool_name','')} {r.get('parent_agent','')} {r.get('adapter_or_mcp_server','')} {r.get('command_preview','')} {r.get('source_provenance','')} {r.get('invocation_id','')}".lower()
            if q_l not in hay:
                continue
        filtered.append(r)

    safe_off = max(0, int(offset))
    safe_lim = max(1, min(250, int(limit)))
    page = filtered[safe_off : safe_off + safe_lim]

    # Filter tool_stats rollup cleanly by category/status/search
    tools_rollup = []
    for ts in snap["tool_stats"].values():
        if cat_l and ts["category"].lower() != cat_l:
            continue
        if st_l and int(ts.get(st_l) or 0) == 0:
            continue
        if tn_l and ts["tool_name"].lower() != tn_l:
            continue
        if q_l and q_l not in f"{ts['tool_name']} {ts['category']} {ts['adapter_or_server']}".lower():
            continue
        tools_rollup.append(ts)
    tools_rollup.sort(key=lambda x: (-x["total"], x["tool_name"]))

    return {
        "schema_version": SCHEMA_VERSION,
        "measured_at_utc": snap["measured_at_utc"],
        "project_id": snap["project_id"],
        "latest_run_id": snap["latest_run_id"],
        "provenance_policy": "strictly_observed_zero_fabrication",
        "filters": {
            "project_id": project_id,
            "session_id": session_id,
            "category": category,
            "status": status,
            "tool_name": tool_name,
            "time_range": time_range,
            "include_prior_runs": include_prior_runs,
        },
        "summary": snap["summary"],
        "pagination": {
            "offset": safe_off,
            "limit": safe_lim,
            "total_matched": len(filtered),
            "returned": len(page),
            "has_more": (safe_off + safe_lim) < len(filtered),
        },
        "tools_rollup": tools_rollup,
        "invocations": page,
    }


def build_component_accountability(
    project_id: str = "",
    *,
    category: str = "",
    status_filter: str = "",
    include_unobserved: bool = True,
    allowed_projects: list[str] | None = None,
) -> dict[str, Any]:
    """
    Dynamic component accountability registry separating static capability states
    (installed, registered, available) from actual observed execution states
    (historically_observed, currently_running, completed, failed, blocked, interrupted, unobserved).
    NEVER marks an installed/available component as observed without actual execution records.
    """
    cat = _get_dynamic_catalog()
    snap = collect_project_tool_activity(
        project_id,
        include_prior_runs=True,
        allowed_projects=allowed_projects,
    )
    tstats = snap["tool_stats"]

    rows: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    for comp in cat["components"].values():
        ck = comp["canonical_key"]
        seen_keys.add(ck)
        obs = tstats.get(ck)
        if obs is not None and obs["total"] > 0:
            hist_obs = True
            running = obs["running"] > 0
            completed = obs["completed"]
            failed = obs["failed"]
            blocked = obs["blocked"]
            interrupted = obs["interrupted"]
            obs_status = obs["dominant_status"]
            total_calls = obs["total"]
            evidence_refs = obs["evidence_refs"]
            sources = obs["sources"]
            agents = obs["agents"]
            last_seen = obs["last_seen"]
            provenance = "observed_execution"
        else:
            hist_obs = False
            running = False
            completed = 0
            failed = 0
            blocked = 0
            interrupted = 0
            obs_status = "unobserved"
            total_calls = 0
            evidence_refs = []
            sources = []
            agents = []
            last_seen = ""
            provenance = "static_catalog_only"

        row = {
            "component_id": comp["component_id"],
            "name": comp["name"],
            "category": comp["category"],
            "subcategory": comp.get("subcategory", ""),
            "adapter_or_server": comp.get("adapter_or_server", ""),
            "installed": bool(comp.get("installed")),
            "sandbox_installed": bool(comp.get("sandbox_installed")),
            "registered": bool(comp.get("registered")),
            "available": bool(comp.get("available")),
            "historically_observed": hist_obs,
            "currently_running": running,
            "observed_status": obs_status,
            "counts": {
                "total": total_calls,
                "running": obs["running"] if obs else 0,
                "completed": completed,
                "failed": failed,
                "blocked": blocked,
                "interrupted": interrupted,
            },
            "calling_agents": agents,
            "evidence_refs": evidence_refs,
            "sources": sources,
            "last_seen": last_seen,
            "provenance": provenance,
            "catalog_sources": comp.get("catalog_sources") or [],
        }
        rows.append(row)

    # Include any runtime-observed tools that were not in static catalogs (honest runtime discovery)
    for ck, obs in tstats.items():
        if ck in seen_keys:
            continue
        rows.append({
            "component_id": f"observed:{ck}",
            "name": obs["tool_name"],
            "category": obs["category"],
            "subcategory": "runtime_observed_uncataloged",
            "adapter_or_server": obs["adapter_or_server"],
            "installed": bool(shutil.which(obs["tool_name"])),
            "sandbox_installed": False,
            "registered": False,
            "available": bool(shutil.which(obs["tool_name"])),
            "historically_observed": True,
            "currently_running": obs["running"] > 0,
            "observed_status": obs["dominant_status"],
            "counts": {
                "total": obs["total"],
                "running": obs["running"],
                "completed": obs["completed"],
                "failed": obs["failed"],
                "blocked": obs["blocked"],
                "interrupted": obs["interrupted"],
            },
            "calling_agents": obs["agents"],
            "evidence_refs": obs["evidence_refs"],
            "sources": obs["sources"],
            "last_seen": obs["last_seen"],
            "provenance": "observed_execution",
            "catalog_sources": ["runtime_telemetry_only"],
        })

    # Summary BEFORE filtering
    summary = {
        "total_components": len(rows),
        "installed": sum(1 for r in rows if r["installed"]),
        "registered": sum(1 for r in rows if r["registered"]),
        "available": sum(1 for r in rows if r["available"]),
        "historically_observed": sum(1 for r in rows if r["historically_observed"]),
        "currently_running": sum(1 for r in rows if r["currently_running"]),
        "completed": sum(1 for r in rows if r["observed_status"] == "completed"),
        "failed": sum(1 for r in rows if r["observed_status"] == "failed"),
        "blocked": sum(1 for r in rows if r["observed_status"] == "blocked"),
        "interrupted": sum(1 for r in rows if r["observed_status"] == "interrupted"),
        "unobserved": sum(1 for r in rows if r["observed_status"] == "unobserved"),
        "mcp_servers_total": len(cat["mcp_servers"]),
        "by_category": dict(Counter(r["category"] for r in rows)),
    }

    # Apply optional filters
    cat_l = category.strip().lower()
    st_l = status_filter.strip().lower()
    filtered = []
    for r in rows:
        if not include_unobserved and not r["historically_observed"]:
            continue
        if cat_l and r["category"].lower() != cat_l:
            continue
        if st_l and r["observed_status"].lower() != st_l:
            continue
        filtered.append(r)

    filtered.sort(key=lambda r: (-r["counts"]["total"], not r["available"], r["name"].lower()))

    return {
        "schema_version": SCHEMA_VERSION,
        "measured_at_utc": _utc_now(),
        "project_id": project_id or "ALL",
        "zero_fabrication_guarantee": "Installed/available components with 0 execution records are strictly classified as unobserved.",
        "summary": summary,
        "mcp_servers": cat["mcp_servers"],
        "components": filtered,
    }


def reconcile_all_projects_readonly(*, sample_limit: int = 0) -> dict[str, Any]:
    """
    Read-only historical reconciliation across all enterprise project SQLite DBs.
    Never modifies any DB; compares raw SQLite counts against unified telemetry counts.
    """
    proot = _eff_projects_root()
    if not proot.is_dir():
        return {"projects_scanned": 0, "projects": []}
    pdirs = sorted(p for p in proot.iterdir() if p.is_dir() and p.name.startswith("PRJ-"))
    if sample_limit > 0:
        pdirs = pdirs[:sample_limit]

    totals = Counter()
    project_rows = []
    for pdir in pdirs:
        db = pdir / "state.db"
        if not db.is_file():
            continue
        con = _ro_sqlite(db)
        if con is None:
            continue
        raw_dte = 0
        raw_dte_distinct = 0
        raw_tlogs = 0
        raw_ev_tools = 0
        try:
            tbls = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "dynamic_tool_executions" in tbls:
                raw_dte = int(con.execute("SELECT COUNT(*) FROM dynamic_tool_executions").fetchone()[0] or 0)
                raw_dte_distinct = int(con.execute("SELECT COUNT(DISTINCT LOWER(tool_name)) FROM dynamic_tool_executions WHERE tool_name IS NOT NULL AND TRIM(tool_name)!=''").fetchone()[0] or 0)
            if "tool_logs" in tbls:
                raw_tlogs = int(con.execute("SELECT COUNT(*) FROM tool_logs").fetchone()[0] or 0)
            if "evidence_records" in tbls:
                ecols = {c[1] for c in con.execute("PRAGMA table_info(evidence_records)").fetchall()}
                if "tool_used" in ecols:
                    raw_ev_tools = int(con.execute("SELECT COUNT(*) FROM evidence_records WHERE tool_used IS NOT NULL AND TRIM(tool_used)!=''").fetchone()[0] or 0)
        finally:
            con.close()

        totals["projects_scanned"] += 1
        totals["raw_dte_rows"] += raw_dte
        totals["raw_tool_logs_rows"] += raw_tlogs
        totals["raw_evidence_with_tool_used"] += raw_ev_tools
        if raw_dte > 0 or raw_tlogs > 0:
            totals["projects_with_tool_records"] += 1
            snap = collect_project_tool_activity(pdir.name, include_prior_runs=True, max_recent_invocations=200)
            s = snap["summary"]
            totals["unified_total_invocations"] += s["total_invocations"]
            totals["unified_deduplicated_duplicates"] += s["deduplicated_duplicates"]
            totals["unified_secondary_pipeline_tools"] += s["secondary_pipeline_tools_captured"]
            # Check exact parity: unified must cover 100% of raw DTE + tool_logs rows!
            raw_sql_sum = raw_dte + raw_tlogs
            sql_covered = int(s["by_source"].get("state.db:dynamic_tool_executions", 0)) + int(s["by_source"].get("state.db:tool_logs", 0))
            if sql_covered == raw_sql_sum:
                totals["exact_sqlite_parity_projects"] += 1
            project_rows.append({
                "project_id": pdir.name,
                "raw_dte_rows": raw_dte,
                "raw_dte_distinct_tools": raw_dte_distinct,
                "raw_tool_logs_rows": raw_tlogs,
                "raw_evidence_with_tool_used": raw_ev_tools,
                "unified_sqlite_covered": sql_covered,
                "unified_total_invocations": s["total_invocations"],
                "unified_distinct_tools": s["distinct_observed_tools"],
                "deduplicated_duplicates": s["deduplicated_duplicates"],
                "sqlite_parity": sql_covered == raw_sql_sum,
            })

    return {
        "measured_at_utc": _utc_now(),
        "totals": dict(totals),
        "projects": project_rows,
    }
