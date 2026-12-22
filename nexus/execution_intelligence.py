#!/usr/bin/env python3
"""
STRIX — Intelligent Execution, Error Recovery, Tech Optimization, Caching,
Effectiveness Learning & Process Lifecycle Engine (`nexus/execution_intelligence.py`).

Additive intelligence layer integrated directly into:
  - `nexus/kali_tool_intelligence.py` (`execute_kali_tool`, `select_tools_for_task`)
  - `nexus/collaboration.py` (`TargetRateLimiter`)
  - `mcp_tool_intel_server.py`

Strict invariants:
  - Never introduces `shell=True`, arbitrary host package installation, or a second orchestrator.
  - Strictly respects `ScopeManifest`, `EMERGENCY_STOP`, non-intrusive policy, and per-run isolation.
  - Process cleanup ONLY touches PIDs/process groups explicitly spawned and registered by this manager.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

# ==============================================================================
# 1. 13-CLASS TOOL ERROR CLASSIFICATION & SAFE FALLBACK CHAINS
# ==============================================================================

ERROR_CLASSES_13: tuple[str, ...] = (
    "command_timeout",
    "missing_binary",
    "invalid_arguments",
    "unsupported_flag",
    "permission_error",
    "network_failure",
    "dns_failure",
    "connection_reset",
    "waf_block",
    "rate_limit",
    "tool_crash",
    "malformed_output",
    "resource_exhaustion",
)

# Feature-compatible, semantically verified fallback chains (ordered by fidelity).
# Each entry lists required semantics so incompatible tools are NEVER substituted blindly.
TOOL_FALLBACK_CHAINS: dict[str, list[dict[str, Any]]] = {
    "ffuf": [
        {"tool": "feroxbuster", "supports_auth": True, "supports_wordlist": True, "intrusive": True, "role": "content_discovery"},
        {"tool": "gobuster", "supports_auth": True, "supports_wordlist": True, "intrusive": True, "role": "content_discovery"},
        {"tool": "dirsearch", "supports_auth": True, "supports_wordlist": True, "intrusive": True, "role": "content_discovery"},
    ],
    "feroxbuster": [
        {"tool": "ffuf", "supports_auth": True, "supports_wordlist": True, "intrusive": True, "role": "content_discovery"},
        {"tool": "gobuster", "supports_auth": True, "supports_wordlist": True, "intrusive": True, "role": "content_discovery"},
    ],
    "gobuster": [
        {"tool": "ffuf", "supports_auth": True, "supports_wordlist": True, "intrusive": True, "role": "content_discovery"},
        {"tool": "feroxbuster", "supports_auth": True, "supports_wordlist": True, "intrusive": True, "role": "content_discovery"},
    ],
    "katana": [
        {"tool": "hakrawler", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "web_crawl"},
        {"tool": "gau", "supports_auth": False, "supports_wordlist": False, "intrusive": False, "role": "passive_urls"},
        {"tool": "curl", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "http_probe"},
    ],
    "hakrawler": [
        {"tool": "katana", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "web_crawl"},
        {"tool": "curl", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "http_probe"},
    ],
    "whatweb": [
        {"tool": "httpx-toolkit", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "tech_fingerprint"},
        {"tool": "httpx", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "tech_fingerprint"},
        {"tool": "curl", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "http_headers"},
    ],
    "httpx": [
        {"tool": "httpx-toolkit", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "http_probe"},
        {"tool": "curl", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "http_probe"},
    ],
    "httpx-toolkit": [
        {"tool": "httpx", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "http_probe"},
        {"tool": "curl", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "http_probe"},
    ],
    "dalfox": [
        {"tool": "xsstrike", "supports_auth": True, "supports_wordlist": False, "intrusive": True, "role": "xss_check"},
        {"tool": "curl", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "reflection_check"},
    ],
    "nuclei": [
        {"tool": "nikto", "supports_auth": True, "supports_wordlist": False, "intrusive": True, "role": "web_audit"},
        {"tool": "curl", "supports_auth": True, "supports_wordlist": False, "intrusive": False, "role": "http_probe"},
    ],
    "sslscan": [
        {"tool": "sslyze", "supports_auth": False, "supports_wordlist": False, "intrusive": False, "role": "tls_audit"},
        {"tool": "openssl", "supports_auth": False, "supports_wordlist": False, "intrusive": False, "role": "tls_audit"},
    ],
    "sslyze": [
        {"tool": "sslscan", "supports_auth": False, "supports_wordlist": False, "intrusive": False, "role": "tls_audit"},
        {"tool": "openssl", "supports_auth": False, "supports_wordlist": False, "intrusive": False, "role": "tls_audit"},
    ],
    "nmap": [
        {"tool": "naabu", "supports_auth": False, "supports_wordlist": False, "intrusive": False, "role": "port_discovery"},
        {"tool": "rustscan", "supports_auth": False, "supports_wordlist": False, "intrusive": False, "role": "port_discovery"},
    ],
    "wafw00f": [
        {"tool": "httpx-toolkit", "supports_auth": False, "supports_wordlist": False, "intrusive": False, "role": "edge_headers"},
        {"tool": "curl", "supports_auth": False, "supports_wordlist": False, "intrusive": False, "role": "edge_headers"},
    ],
}

_WAF_SIGS: tuple[tuple[str, str], ...] = (
    ("cloudflare", r"cf-ray|cloudflare|__cf_bm|attention required! \| cloudflare|error 1020|error 1015"),
    ("akamai", r"akamai|reference #[0-9a-f\.]+|access denied.*edgesuite"),
    ("aws_waf", r"awselb|x-amzn-errortype|request blocked.*waf|awswaf"),
    ("imperva_incapsula", r"incapsula|_incap_|visid_incap|imperva"),
    ("modsecurity", r"mod_security|modsecurity|not acceptable!.*apache"),
    ("f5_bigip", r"bigip|the requested url was rejected\. please consult"),
    ("sucuri", r"sucuri website firewall|access denied - sucuri"),
)


def detect_waf_and_rate_limit(
    *,
    status_code: int = 0,
    headers: dict[str, Any] | None = None,
    body: str = "",
    stderr: str = "",
) -> dict[str, Any]:
    """Detect HTTP 429/503, Retry-After, connection resets, and WAF block signatures."""
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    blob = f"{body or ''}\n{stderr or ''}\n" + "\n".join(f"{k}: {v}" for k, v in hdrs.items())
    low = blob.lower()

    retry_after_sec = 0.0
    ra_raw = hdrs.get("retry-after", "").strip()
    if not ra_raw:
        m_ra = re.search(r"retry-after\s*[:=]\s*(\d+)", low)
        if m_ra:
            ra_raw = m_ra.group(1)
    if ra_raw:
        try:
            retry_after_sec = max(0.0, min(120.0, float(ra_raw)))
        except ValueError:
            retry_after_sec = 5.0

    rate_limited = (
        status_code in (429, 503)
        or "http/1.1 429" in low
        or "http/2 429" in low
        or "too many requests" in low
        or "rate limit" in low
        or "rate-limit" in low
        or "throttl" in low
        or retry_after_sec > 0
    )

    waf_vendor = ""
    for vendor, pat in _WAF_SIGS:
        if re.search(pat, low, re.I):
            waf_vendor = vendor
            break

    waf_blocked = bool(
        waf_vendor
        and (
            status_code in (403, 406, 429, 503)
            or any(k in low for k in ("access denied", "blocked", "captcha", "challenge", "forbidden", "rejected"))
        )
    )
    conn_reset = any(
        k in low
        for k in ("connection reset by peer", "econnreset", "broken pipe", "remote end closed connection", "unexpected eof")
    )

    return {
        "rate_limited": rate_limited,
        "waf_blocked": waf_blocked,
        "waf_vendor": waf_vendor,
        "retry_after_sec": retry_after_sec,
        "connection_reset": conn_reset,
    }


def classify_tool_error(
    *,
    tool_name: str,
    exit_code: int,
    stdout: str = "",
    stderr: str = "",
    status: str = "",
    parse_error: str = "",
    status_code: int = 0,
    headers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Deterministically classify any CLI/tool failure into one of the 13 canonical classes,
    returning recovery policy (`retryable`, `allow_fallback`, `backoff_recommended`, etc.).
    """
    st_low = str(status or "").lower()
    blob = f"{stderr or ''}\n{stdout or ''}\n{parse_error or ''}"
    low = blob.lower()
    rl_info = detect_waf_and_rate_limit(status_code=status_code, headers=headers, body=stdout, stderr=stderr)

    err_class = "tool_crash"
    retryable = False
    allow_fallback = True
    backoff = False
    reason = f"{tool_name} exited with code {exit_code}"

    if st_low == "timeout" or exit_code == 124 or any(k in low for k in ("timed out", "timeout expired", "context deadline exceeded", "i/o timeout")):
        err_class = "command_timeout"
        retryable = True
        allow_fallback = True
        backoff = True
        reason = "Command exceeded execution timeout."
    elif st_low == "tool_unavailable" or exit_code == 127 or any(k in low for k in ("command not found", "no such file or directory: '/", "executable file not found", "not installed")):
        err_class = "missing_binary"
        retryable = False
        allow_fallback = True
        reason = f"Binary '{tool_name}' is unavailable or not executable."
    elif any(k in low for k in ("unknown flag", "unrecognized option", "invalid option", "flag provided but not defined", "unexpected argument", "no such option")):
        err_class = "unsupported_flag"
        retryable = False
        allow_fallback = True
        reason = "Tool rejected an unsupported CLI flag."
    elif any(k in low for k in ("invalid argument", "missing required", "usage:", "error: argument", "bad parameter")):
        err_class = "invalid_arguments"
        retryable = False
        allow_fallback = True
        reason = "Invalid or incompatible CLI arguments supplied."
    elif any(k in low for k in ("permission denied", "operation not permitted", "eacces", "eperm", "must be root")):
        err_class = "permission_error"
        retryable = False
        allow_fallback = True
        reason = "Insufficient permissions to execute tool or read resource."
    elif rl_info["rate_limited"]:
        err_class = "rate_limit"
        retryable = True
        allow_fallback = False  # Never hammer with another tool when rate-limited!
        backoff = True
        reason = f"Target rate-limiting detected (retry_after={rl_info['retry_after_sec']}s)."
    elif rl_info["waf_blocked"]:
        err_class = "waf_block"
        retryable = False
        allow_fallback = False  # Respect WAF/defensive controls; reduce rate instead of bypassing
        backoff = True
        reason = f"WAF/edge block detected ({rl_info['waf_vendor'] or 'unknown'})."
    elif any(k in low for k in ("could not resolve host", "name or service not known", "no such host", "temporary failure in name resolution", "nxdomain")):
        err_class = "dns_failure"
        retryable = True
        allow_fallback = False
        backoff = True
        reason = "DNS resolution failed for target."
    elif rl_info["connection_reset"]:
        err_class = "connection_reset"
        retryable = True
        allow_fallback = True
        backoff = True
        reason = "Target closed or reset the network connection."
    elif any(k in low for k in ("connection refused", "network is unreachable", "no route to host", "tls handshake", "failed to connect")):
        err_class = "network_failure"
        retryable = True
        allow_fallback = True
        backoff = True
        reason = "Network transport failure reaching target."
    elif any(k in low for k in ("out of memory", "cannot allocate memory", "killed", "memoryerror", "too many open files", "enomem", "enospc")) or exit_code == 137:
        err_class = "resource_exhaustion"
        retryable = False
        allow_fallback = True
        backoff = True
        reason = "Subprocess hit memory, file-descriptor, or resource limits."
    elif parse_error or any(k in low for k in ("jsondecodeerror", "malformed json", "invalid json", "xml syntax error", "failed to parse")):
        err_class = "malformed_output"
        retryable = False
        allow_fallback = True
        reason = f"Tool returned unparseable output ({parse_error or 'parse failure'})."
    elif exit_code != 0:
        err_class = "tool_crash"
        retryable = False
        allow_fallback = True
        reason = f"Tool terminated unexpectedly (exit_code={exit_code})."

    return {
        "tool_name": tool_name,
        "error_class": err_class,
        "exit_code": exit_code,
        "retryable": retryable,
        "allow_fallback": allow_fallback,
        "backoff_recommended": backoff,
        "retry_after_sec": rl_info["retry_after_sec"],
        "waf_vendor": rl_info["waf_vendor"],
        "reason": reason,
    }


def select_safe_fallback_tool(
    failed_tool: str,
    error_classification: dict[str, Any],
    *,
    inventory: dict[str, Any] | None = None,
    requires_auth: bool = False,
    allow_intrusive: bool = False,
    attempted_tools: set[str] | None = None,
    max_fallback_hops: int = 2,
) -> dict[str, Any]:
    """
    Select an approved, installed, semantically compatible fallback tool.
    Enforces non-intrusive policy, auth semantics, and finite hop limits (no infinite loops).
    """
    tried = set(attempted_tools or set())
    tried.add(failed_tool)
    if len(tried) > max(1, max_fallback_hops) + 1:
        return {"selected": None, "reason": "max_fallback_hops_reached", "checked": []}
    if not error_classification.get("allow_fallback", False):
        return {
            "selected": None,
            "reason": f"fallback_disallowed_for_{error_classification.get('error_class', 'error')}",
            "checked": [],
        }

    inv_map = {t.get("name"): t for t in ((inventory or {}).get("tools") or []) if isinstance(t, dict)}
    candidates = TOOL_FALLBACK_CHAINS.get(failed_tool, [])
    checked: list[dict[str, Any]] = []

    for cand in candidates:
        cname = cand["tool"]
        if cname in tried:
            checked.append({"tool": cname, "skipped": "already_attempted"})
            continue
        if cand.get("intrusive") and not allow_intrusive:
            checked.append({"tool": cname, "skipped": "requires_allow_intrusive"})
            continue
        if requires_auth and not cand.get("supports_auth"):
            checked.append({"tool": cname, "skipped": "auth_context_not_supported"})
            continue

        # Check actual availability in inventory OR host PATH
        tinfo = inv_map.get(cname)
        is_avail = bool(
            (tinfo and tinfo.get("functional") and tinfo.get("executable"))
            or shutil.which(cname)
        )
        if not is_avail:
            checked.append({"tool": cname, "skipped": "binary_not_available"})
            continue

        return {
            "selected": cname,
            "role": cand.get("role", ""),
            "reason": (
                f"Recovered from {failed_tool} ({error_classification.get('error_class')}) "
                f"using semantically compatible installed fallback '{cname}'."
            ),
            "checked": checked,
        }

    return {"selected": None, "reason": "no_compatible_installed_fallback_available", "checked": checked}


# ==============================================================================
# 2. TECHNOLOGY-AWARE PARAMETER OPTIMIZER (EVIDENCE-BASED)
# ==============================================================================

_BACKEND_TECH_PROFILES: dict[str, dict[str, Any]] = {
    "nodejs": {
        "signals": ("node.js", "nodejs", "express", "nestjs", "koa", "fastify", "next.js", "nuxt"),
        "extensions": ["js", "json", "map", "ts", "env"],
        "priority_paths": ["/api", "/graphql", "/metrics", "/health", "/package.json", "/swagger", "/api-docs"],
        "api_oriented": True,
        "wordlist_tier": "api_and_js",
    },
    "php": {
        "signals": ("php", "laravel", "symfony", "wordpress", "drupal", "joomla", "codeigniter"),
        "extensions": ["php", "phtml", "inc", "bak", "env", "json"],
        "priority_paths": ["/wp-json", "/wp-login.php", "/composer.json", "/.env", "/phpinfo.php", "/config.php"],
        "api_oriented": False,
        "wordlist_tier": "php_web",
    },
    "java": {
        "signals": ("java", "spring", "tomcat", "jetty", "jboss", "wildfly", "struts", "jsp", "servlet"),
        "extensions": ["jsp", "do", "action", "json", "xml", "properties"],
        "priority_paths": ["/actuator", "/actuator/health", "/actuator/env", "/v3/api-docs", "/swagger-ui.html", "/manager"],
        "api_oriented": True,
        "wordlist_tier": "java_enterprise",
    },
    "aspnet": {
        "signals": ("asp.net", "iis", "dotnet", ".net", "blazor", "kestrel"),
        "extensions": ["aspx", "ashx", "asmx", "config", "json", "axd"],
        "priority_paths": ["/swagger/index.html", "/web.config", "/api", "/elmah.axd", "/trace.axd"],
        "api_oriented": True,
        "wordlist_tier": "aspnet_web",
    },
    "python": {
        "signals": ("python", "django", "flask", "fastapi", "gunicorn", "uvicorn", "werkzeug", "basehttp"),
        "extensions": ["json", "py", "yaml", "yml", "txt"],
        "priority_paths": ["/openapi.json", "/docs", "/redoc", "/admin", "/api", "/metrics", "/health"],
        "api_oriented": True,
        "wordlist_tier": "python_api",
    },
}

_FRONTEND_ONLY_SIGNALS = ("react", "angular", "vue", "svelte", "webpack", "vite", "jquery", "bootstrap", "tailwind")


def optimize_tool_parameters(
    tool_name: str,
    *,
    domain_intel: dict[str, Any] | None = None,
    technologies: list[str] | None = None,
    endpoints: list[str] | None = None,
    waf_vendor: str = "",
    rate_limited: bool = False,
    base_threads: int = 10,
    base_timeout: int = 35,
) -> dict[str, Any]:
    """
    Evidence-based parameter optimizer using detected backend/frontend technologies,
    discovered endpoints, and live WAF/rate-limit state. Never assumes a frontend SPA
    framework determines the backend runtime.
    """
    di = domain_intel or {}
    raw_techs = list(technologies or []) + list(di.get("technologies") or [])
    headers = di.get("live_headers") or {}
    if isinstance(headers, dict):
        for hk in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
            if headers.get(hk):
                raw_techs.append(str(headers[hk]))

    tech_blob = " ".join(str(t) for t in raw_techs).lower()
    ep_list = list(endpoints or []) + list(di.get("api_routes") or [])
    ep_blob = " ".join(str(e) for e in ep_list).lower()

    frontend_detected = sorted({f for f in _FRONTEND_ONLY_SIGNALS if f in tech_blob})
    backend_detected: list[str] = []
    extensions: list[str] = []
    priority_paths: list[str] = []
    reasons: list[str] = []
    wordlist_tier = "general_web"
    api_oriented = False

    for stack_name, prof in _BACKEND_TECH_PROFILES.items():
        matched = [sig for sig in prof["signals"] if sig in tech_blob]
        if matched:
            backend_detected.append(stack_name)
            for ext in prof["extensions"]:
                if ext not in extensions:
                    extensions.append(ext)
            for pp in prof["priority_paths"]:
                if pp not in priority_paths:
                    priority_paths.append(pp)
            if prof["api_oriented"]:
                api_oriented = True
            wordlist_tier = prof["wordlist_tier"]
            reasons.append(f"Backend runtime '{stack_name}' evidenced by {matched}; selected extensions={prof['extensions']} and tier='{wordlist_tier}'.")

    if not backend_detected and frontend_detected:
        extensions = ["js", "json", "map"]
        api_oriented = True
        wordlist_tier = "spa_js_api"
        reasons.append(
            f"Only frontend framework(s) {frontend_detected} detected (backend runtime unknown — not assumed); "
            "prioritizing JS/JSON/sourcemap and API route discovery."
        )
    elif not backend_detected:
        extensions = ["json", "js", "txt", "xml"]
        reasons.append("No specific backend runtime fingerprinted; using balanced low-noise web/API defaults.")

    has_graphql = "graphql" in ep_blob or "graphql" in tech_blob
    if has_graphql:
        api_oriented = True
        if "/graphql" not in priority_paths:
            priority_paths.insert(0, "/graphql")
        reasons.append("GraphQL endpoint signal present; enabling GraphQL schema/query-oriented discovery.")

    threads = max(1, min(int(base_threads or 10), 20))
    timeout = max(10, min(int(base_timeout or 35), 120))
    crawl_depth = 3 if (api_oriented or frontend_detected) else 2
    delay_ms = 0

    if rate_limited or waf_vendor:
        threads = max(1, min(threads, 2 if rate_limited else 4))
        delay_ms = 400 if rate_limited else 200
        crawl_depth = min(crawl_depth, 2)
        reasons.append(
            f"Adaptive throttling active (rate_limited={rate_limited}, waf='{waf_vendor or 'none'}'): "
            f"reduced threads={threads}, delay_ms={delay_ms}, crawl_depth={crawl_depth}."
        )

    tool_flags: dict[str, Any] = {
        "extensions": extensions[:8],
        "wordlist_tier": wordlist_tier,
        "threads": threads,
        "timeout": timeout,
        "crawl_depth": crawl_depth,
        "delay_ms": delay_ms,
        "api_oriented": api_oriented,
        "priority_paths": priority_paths[:12],
    }

    t_low = str(tool_name or "").lower()
    recommended_cli_flags: list[str] = []
    if t_low in ("ffuf", "feroxbuster", "gobuster", "dirsearch"):
        if t_low == "ffuf":
            recommended_cli_flags = ["-t", str(threads), "-timeout", str(min(15, timeout))]
            if extensions:
                recommended_cli_flags += ["-e", ",".join(f".{e}" for e in extensions[:5])]
            if delay_ms > 0:
                recommended_cli_flags += ["-p", f"{delay_ms / 1000.0:.2f}"]
        elif t_low == "feroxbuster":
            recommended_cli_flags = ["-t", str(threads), "-d", str(crawl_depth), "-T", str(min(15, timeout))]
            if extensions:
                recommended_cli_flags += ["-x", ",".join(extensions[:5])]
        elif t_low == "gobuster":
            recommended_cli_flags = ["-t", str(threads), "--timeout", f"{min(15, timeout)}s"]
            if extensions:
                recommended_cli_flags += ["-x", ",".join(extensions[:5])]
    elif t_low in ("katana", "hakrawler"):
        recommended_cli_flags = ["-d", str(crawl_depth), "-c", str(threads)]
        if frontend_detected or api_oriented:
            recommended_cli_flags.append("-jc")
    elif t_low in ("httpx", "httpx-toolkit"):
        recommended_cli_flags = ["-threads", str(threads), "-timeout", str(min(15, timeout)), "-td", "-status-code"]
    elif t_low == "nuclei":
        recommended_cli_flags = ["-c", str(threads), "-timeout", str(min(15, timeout)), "-rl", str(max(2, threads * 2))]
        if backend_detected:
            recommended_cli_flags += ["-tags", ",".join(backend_detected[:3])]

    return {
        "tool_name": tool_name,
        "backend_detected": backend_detected,
        "frontend_detected": frontend_detected,
        "parameters": tool_flags,
        "recommended_cli_flags": recommended_cli_flags,
        "optimization_reasons": reasons,
    }


# ==============================================================================
# 3. PER-RUN CONCURRENCY-SAFE EXECUTION CACHE (STRICT RUN ISOLATION)
# ==============================================================================

def compute_tool_cache_key(
    *,
    project_id: str,
    run_id: str,
    tool_name: str,
    target: str,
    options: dict[str, Any] | None = None,
    auth_context: str = "",
    methodology_id: str = "",
) -> str:
    """Normalized, target/auth/config/run-isolated SHA-256 fingerprint for per-run tool caching."""
    if not run_id:
        raise ValueError("Per-run execution cache strictly requires a non-empty run_id.")
    norm_target = str(target or "").strip().rstrip("/")
    norm_opts = json.dumps(options or {}, sort_keys=True, separators=(",", ":"), default=str)
    auth_hash = hashlib.sha256(str(auth_context or "anonymous").encode("utf-8")).hexdigest()[:16]
    raw = "|".join([
        str(project_id or ""),
        str(run_id),
        str(tool_name or "").lower().strip(),
        norm_target,
        auth_hash,
        norm_opts,
        str(methodology_id or "").strip(),
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


class PerRunToolCache:
    """
    Thread-safe, strictly per-run TTL cache backed by SQLite `dynamic_tool_executions`
    plus an in-memory fast path. Never shares entries across distinct `run_id` values
    and never returns failed or stale entries as current verification evidence.
    """

    def __init__(self, default_ttl_sec: int = 600):
        self.default_ttl_sec = max(10, int(default_ttl_sec))
        self._lock = threading.Lock()
        self._mem: dict[tuple[str, str], dict[str, Any]] = {}
        self.hits = 0
        self.misses = 0
        self.bypasses = 0

    def get(
        self,
        *,
        store: Any,
        project_id: str,
        run_id: str,
        cache_key: str,
        ttl_sec: int | None = None,
        bypass_cache: bool = False,
    ) -> dict[str, Any] | None:
        if not run_id:
            return None
        if bypass_cache:
            with self._lock:
                self.bypasses += 1
            return None

        eff_ttl = self.default_ttl_sec if ttl_sec is None else max(1, int(ttl_sec))
        now = time.time()
        mem_k = (run_id, cache_key)
        with self._lock:
            entry = self._mem.get(mem_k)
            if entry is not None:
                if (now - float(entry.get("_cached_ts", 0.0))) <= eff_ttl:
                    self.hits += 1
                    rec = dict(entry["record"])
                    rec["cache_hit"] = True
                    rec["cache_source"] = "memory_run_cache"
                    return rec
                self._mem.pop(mem_k, None)

        # Fallback to run-scoped SQLite `dynamic_tool_executions` (NEVER cross-run!)
        if store is not None and hasattr(store, "get_dynamic_tool_executions"):
            try:
                rows = store.get_dynamic_tool_executions(project_id=project_id, run_id=run_id, limit=250)
                for row in rows:
                    if str(row.get("run_id") or "") != run_id:
                        continue
                    if str(row.get("dedup_key") or "") != cache_key:
                        continue
                    if str(row.get("execution_status") or "").lower() not in ("success", "succeeded", "completed"):
                        continue
                    # Enforce TTL using completed_at timestamp
                    comp_s = str(row.get("completed_at") or "")
                    if comp_s:
                        try:
                            dt = datetime.datetime.fromisoformat(comp_s.replace("Z", "+00:00"))
                            age = (datetime.datetime.now(datetime.timezone.utc) - dt).total_seconds()
                            if age > eff_ttl:
                                continue
                        except Exception:
                            pass
                    with self._lock:
                        self.hits += 1
                        self._mem[mem_k] = {"_cached_ts": now, "record": dict(row)}
                    rec = dict(row)
                    rec["cache_hit"] = True
                    rec["cache_source"] = "sqlite_run_cache"
                    return rec
            except Exception:
                pass

        with self._lock:
            self.misses += 1
        return None

    def put(self, *, run_id: str, cache_key: str, record: dict[str, Any]) -> None:
        if not run_id or not cache_key:
            return
        if str(record.get("execution_status") or "").lower() not in ("success", "succeeded", "completed"):
            return
        with self._lock:
            self._mem[(run_id, cache_key)] = {"_cached_ts": time.time(), "record": dict(record)}

    def invalidate_run(self, run_id: str) -> int:
        with self._lock:
            keys = [k for k in self._mem if k[0] == run_id]
            for k in keys:
                self._mem.pop(k, None)
            return len(keys)

    def telemetry(self) -> dict[str, Any]:
        with self._lock:
            total = self.hits + self.misses
            return {
                "cache_hits": self.hits,
                "cache_misses": self.misses,
                "cache_bypasses": self.bypasses,
                "cache_hit_ratio": round(self.hits / total, 4) if total else 0.0,
                "in_memory_entries": len(self._mem),
            }


GLOBAL_RUN_TOOL_CACHE = PerRunToolCache()


# ==============================================================================
# 4. TOOL EFFECTIVENESS LEARNING ENGINE
# ==============================================================================

def compute_tool_effectiveness_scores(store: Any, *, run_id: str = "") -> dict[str, Any]:
    """
    Measure per-tool execution quality from persisted `dynamic_tool_executions` and `run_findings`:
      - success_rate, useful_discovery_rate, duplicate_rate, avg_duration_ms,
      - timeout_rate, fp_contribution_rate, verification_success_rate, cost_per_useful_discovery.
    Rewards verified security evidence — NEVER output volume alone.
    """
    if store is None or not hasattr(store, "get_dynamic_tool_executions"):
        return {"tools": {}, "total_executions_analyzed": 0}

    proj = store.load_project() or {} if hasattr(store, "load_project") else {}
    pid = str(proj.get("project_id") or "")
    execs = store.get_dynamic_tool_executions(project_id=pid, run_id=run_id or None, limit=500) if pid else []
    findings = store.get_run_findings(run_id) if (run_id and hasattr(store, "get_run_findings")) else []
    fp_titles = {
        str(f.get("title") or "").strip().lower()
        for f in findings
        if str(f.get("classification") or "").strip().lower() in ("false positive", "false_positive", "rejected")
    }
    conf_titles = {
        str(f.get("title") or "").strip().lower()
        for f in findings
        if str(f.get("classification") or "").strip().lower() in ("confirmed", "verified")
    }

    by_tool: dict[str, list[dict[str, Any]]] = {}
    for ex in execs:
        tn = str(ex.get("tool_name") or "").strip()
        if tn:
            by_tool.setdefault(tn, []).append(ex)

    scores: dict[str, Any] = {}
    for tn, rows in by_tool.items():
        n = len(rows)
        succ = sum(1 for r in rows if str(r.get("execution_status") or "").lower() in ("success", "succeeded", "completed"))
        timeouts = sum(1 for r in rows if str(r.get("execution_status") or "").lower() == "timeout" or int(r.get("exit_code") or 0) == 124)
        dups = sum(1 for r in rows if str(r.get("execution_status") or "").lower() == "skipped_duplicate" or r.get("cache_hit"))
        durs = [float(r.get("duration_ms") or 0.0) for r in rows if float(r.get("duration_ms") or 0.0) > 0]
        avg_dur = round(sum(durs) / len(durs), 2) if durs else 0.0

        useful_runs = 0
        fp_hits = 0
        verified_hits = 0
        total_produced = 0
        for r in rows:
            f_list = r.get("findings_produced") or []
            if isinstance(f_list, str):
                try:
                    f_list = json.loads(f_list)
                except Exception:
                    f_list = []
            if f_list:
                useful_runs += 1
                total_produced += len(f_list)
                for ft in f_list:
                    tl = str(ft or "").strip().lower()
                    if tl in fp_titles:
                        fp_hits += 1
                    elif tl in conf_titles:
                        verified_hits += 1

        success_rate = round(succ / n, 4)
        timeout_rate = round(timeouts / n, 4)
        duplicate_rate = round(dups / n, 4)
        useful_rate = round(useful_runs / max(1, succ), 4)
        fp_rate = round(fp_hits / max(1, total_produced), 4) if total_produced else 0.0
        ver_rate = round(verified_hits / max(1, total_produced), 4) if total_produced else 0.0
        cost_sec_per_disc = round((sum(durs) / 1000.0) / max(1, useful_runs), 2) if useful_runs else round(sum(durs) / 1000.0, 2)

        # Composite score [0..100]: rewards verified evidence & reliability; penalizes timeouts, FPs & bloat
        composite = round(
            max(
                0.0,
                min(
                    100.0,
                    (40.0 * success_rate)
                    + (30.0 * useful_rate)
                    + (25.0 * ver_rate)
                    + (5.0 * (1.0 - duplicate_rate))
                    - (25.0 * timeout_rate)
                    - (30.0 * fp_rate),
                ),
            ),
            2,
        )
        scores[tn] = {
            "executions": n,
            "success_rate": success_rate,
            "useful_discovery_rate": useful_rate,
            "duplicate_rate": duplicate_rate,
            "avg_duration_ms": avg_dur,
            "timeout_rate": timeout_rate,
            "fp_contribution_rate": fp_rate,
            "verification_success_rate": ver_rate,
            "cost_sec_per_useful_discovery": cost_sec_per_disc,
            "effectiveness_score": composite,
        }

    return {
        "run_id": run_id,
        "total_executions_analyzed": len(execs),
        "tools": dict(sorted(scores.items(), key=lambda kv: -kv[1]["effectiveness_score"])),
    }


# ==============================================================================
# 5. RUN-SCOPED PROCESS & RESOURCE LIFECYCLE MANAGER
# ==============================================================================

class ProcessLifecycleManager:
    """
    Run-scoped subprocess lifecycle tracker.
    Guarantees every spawned child runs in its own session (`start_new_session=True`),
    cleans up timed-out/orphaned process groups via `os.killpg` STRICTLY for PIDs
    registered by this manager (NEVER touches unrelated system processes), and cleans
    up run-scoped temp directories.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: dict[int, dict[str, Any]] = {}
        self._temp_dirs: dict[str, list[Path]] = {}
        self.cleaned_count = 0
        self.timeouts_reaped = 0

    def register_temp_dir(self, run_id: str, path: Path) -> None:
        with self._lock:
            self._temp_dirs.setdefault(run_id or "default", []).append(Path(path))

    def run_managed(
        self,
        cmd: list[str],
        *,
        run_id: str = "",
        tool_name: str = "",
        timeout: int = 35,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> dict[str, Any]:
        """Execute a command list (NEVER shell=True) with tracked process-group lifecycle & clean reaping."""
        if not isinstance(cmd, list) or not cmd:
            raise ValueError("cmd must be a non-empty argument list (shell=True is forbidden).")
        t0 = time.monotonic()
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            cwd=cwd,
            start_new_session=True,
        )
        pid = proc.pid
        with self._lock:
            self._active[pid] = {
                "pid": pid,
                "run_id": run_id,
                "tool_name": tool_name or str(cmd[0]),
                "started_ts": t0,
                "timeout": timeout,
            }
        timed_out = False
        stdout = ""
        stderr = ""
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            rc = int(proc.returncode or 0)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._terminate_owned_pg(pid)
            try:
                stdout, stderr = proc.communicate(timeout=3)
            except Exception:
                stdout, stderr = "", "Process timed out and process group was terminated."
            rc = 124
            with self._lock:
                self.timeouts_reaped += 1
        finally:
            with self._lock:
                self._active.pop(pid, None)
        return {
            "pid": pid,
            "exit_code": rc,
            "stdout": stdout or "",
            "stderr": stderr or "",
            "timed_out": timed_out,
            "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }

    def _terminate_owned_pg(self, pid: int) -> bool:
        try:
            pgid = os.getpgid(pid)
            os.killpg(pgid, signal.SIGTERM)
            time.sleep(0.15)
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            with self._lock:
                self.cleaned_count += 1
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return False

    def cleanup_run(self, run_id: str) -> dict[str, Any]:
        """Safely terminate ONLY active subprocesses registered under `run_id` and remove its temp dirs."""
        reaped_pids: list[int] = []
        removed_dirs: list[str] = []
        with self._lock:
            target_pids = [pid for pid, meta in self._active.items() if meta.get("run_id") == run_id]
            tdirs = list(self._temp_dirs.pop(run_id, []))
        for pid in target_pids:
            if self._terminate_owned_pg(pid):
                reaped_pids.append(pid)
            with self._lock:
                self._active.pop(pid, None)
        for td in tdirs:
            try:
                if td.exists():
                    shutil.rmtree(td, ignore_errors=True)
                    removed_dirs.append(str(td))
            except Exception:
                pass
        return {
            "run_id": run_id,
            "reaped_pids": reaped_pids,
            "removed_temp_dirs": removed_dirs,
            "active_tracked_remaining": len(self._active),
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_processes": list(self._active.values()),
                "active_count": len(self._active),
                "total_cleaned": self.cleaned_count,
                "timeouts_reaped": self.timeouts_reaped,
            }


GLOBAL_PROCESS_MANAGER = ProcessLifecycleManager()


# ==============================================================================
# 7. PHASE 4.7 — CONTROLLED HTTP/API RESPONSE COLLECTION & BEHAVIORAL ANALYSIS
# ==============================================================================

_SENSITIVE_HEADER_KEYS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-access-token",
    "api-key",
})

_SENSITIVE_FIELD_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|jwt|session|cookie|credential|private[_-]?key)"
)

_LOCAL_FIXTURE_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _redact_value(val: Any) -> str:
    s = str(val or "")
    if not s:
        return ""
    if len(s) <= 8:
        return "[REDACTED]"
    return f"{s[:3]}...[REDACTED:len={len(s)}]"


def sanitize_request_metadata(
    *,
    method: str,
    url: str,
    headers: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    body: Any = None,
) -> dict[str, Any]:
    """Sanitize request headers, query parameters, and body before persisting or reporting."""
    parsed = urllib.parse.urlsplit(str(url or ""))
    q_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    clean_q: list[tuple[str, str]] = []
    for k, v in q_pairs:
        if _SENSITIVE_FIELD_RE.search(k):
            clean_q.append((k, _redact_value(v)))
        else:
            clean_q.append((k, v[:256]))

    clean_headers: dict[str, str] = {}
    for k, v in (headers or {}).items():
        kl = str(k).strip().lower()
        if kl in _SENSITIVE_HEADER_KEYS or _SENSITIVE_FIELD_RE.search(kl):
            clean_headers[str(k)] = _redact_value(v)
        else:
            clean_headers[str(k)] = str(v)[:256]

    clean_params: dict[str, str] = {}
    for k, v in (params or {}).items():
        if _SENSITIVE_FIELD_RE.search(str(k)):
            clean_params[str(k)] = _redact_value(v)
        else:
            clean_params[str(k)] = str(v)[:256]

    body_summary: Any = None
    if isinstance(body, dict):
        body_summary = {
            str(k): (_redact_value(v) if _SENSITIVE_FIELD_RE.search(str(k)) else str(v)[:256])
            for k, v in body.items()
        }
    elif isinstance(body, (bytes, bytearray)):
        body_summary = f"<bytes len={len(body)} sha256={hashlib.sha256(bytes(body)).hexdigest()[:16]}>"
    elif body is not None:
        raw_s = str(body)
        raw_s = re.sub(
            r'(?i)("?(?:password|secret|token|api_key|authorization)"?\s*[:=]\s*"?)([^",\s&}]+)',
            r"\1[REDACTED]",
            raw_s,
        )
        body_summary = raw_s[:512]

    sanitized_query = urllib.parse.urlencode(clean_q)
    sanitized_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", sanitized_query, ""))
    return {
        "method": str(method or "GET").upper(),
        "endpoint": parsed.path or "/",
        "sanitized_url": sanitized_url,
        "headers": clean_headers,
        "params": clean_params,
        "body": body_summary,
    }


def sanitize_response_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    """Sanitize response headers, redacting session cookies and auth tokens."""
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        kl = str(k).strip().lower()
        if kl in _SENSITIVE_HEADER_KEYS:
            out[str(k)] = _redact_value(v)
        else:
            out[str(k)] = str(v)[:512]
    return out


def validate_untrusted_content_policy(
    content: str,
    *,
    source_type: str = "imported_doc",
    auto_execute: bool = False,
) -> dict[str, Any]:
    """
    Enforce Phase 4.7 untrusted-content policy:
    Imported documentation, snippets, and scripts are treated strictly as untrusted data
    and must NEVER be automatically executed.
    """
    text = str(content or "")
    risk_signals: list[str] = []
    if re.search(r"(?i)\b(curl|wget)\b.+\|\s*(sh|bash|python)", text):
        risk_signals.append("piped_remote_execution_pattern")
    if re.search(r"(?i)\b(rm\s+-rf|mkfs|dd\s+if=|shutdown|reboot)\b", text):
        risk_signals.append("destructive_host_command_pattern")
    if re.search(r"(?i)\b(eval\(|exec\(|os\.system|subprocess\.Popen\(.+shell\s*=\s*True)", text):
        risk_signals.append("dynamic_code_execution_pattern")
    if re.search(r"(?i)(drop\s+table|truncate\s+table|delete\s+from\s+\w+\s*;)", text):
        risk_signals.append("destructive_data_modification_pattern")

    blocked = bool(auto_execute) or bool(risk_signals)
    return {
        "source_type": source_type,
        "trusted": False,
        "auto_execution_allowed": False,
        "blocked": blocked,
        "risk_signals": risk_signals,
        "policy_action": "BLOCK_AUTO_EXECUTION" if blocked else "REFERENCE_ONLY_MANUAL_REVIEW",
        "reason": (
            "Automatic execution of imported/untrusted content is prohibited by STRIX policy."
            if auto_execute
            else (
                f"Untrusted content flagged with risk signals: {', '.join(risk_signals)}."
                if risk_signals
                else "Treated as untrusted reference material only; never auto-executed."
            )
        ),
    }


def _check_target_authorization(
    url: str,
    *,
    allowed_hosts: set[str] | list[str] | None = None,
    allow_local_fixture_only: bool = True,
) -> tuple[bool, str]:
    parsed = urllib.parse.urlsplit(str(url or ""))
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https"):
        return False, f"unsupported_scheme:{scheme or 'empty'}"
    if not host:
        return False, "missing_hostname"
    if allowed_hosts:
        norm_allowed = {str(h).strip().lower() for h in allowed_hosts if str(h).strip()}
        if host not in norm_allowed:
            return False, f"host_outside_authorized_scope:{host}"
        return True, "authorized_explicit_scope"
    if allow_local_fixture_only and host not in _LOCAL_FIXTURE_HOSTS:
        return False, f"non_local_host_blocked_by_fixture_policy:{host}"
    return True, "authorized_local_fixture"


def _extract_observable_state(status: int, headers: dict[str, str], body: str, content_type: str) -> dict[str, Any]:
    ct_low = str(content_type or "").lower()
    hdr_low = {k.lower(): v for k, v in headers.items()}
    state: dict[str, Any] = {
        "status_family": f"{status // 100}xx" if status > 0 else "transport_error",
        "is_json": "json" in ct_low,
        "is_html": "html" in ct_low,
        "json_keys": [],
        "has_auth_challenge": status in (401, 403) or "www-authenticate" in hdr_low,
        "has_set_cookie": "set-cookie" in hdr_low,
        "has_csp": "content-security-policy" in hdr_low,
        "has_error_indicator": False,
        "error_indicators": [],
    }
    if state["is_json"] and body:
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                state["json_keys"] = sorted(str(k) for k in list(parsed.keys())[:30])
            elif isinstance(parsed, list):
                state["json_list_length"] = len(parsed)
        except Exception:
            state["json_parse_error"] = True

    body_low = (body or "").lower()
    err_pats = (
        ("sql_error", r"(sqlite3?\.|syntax error|sqlstate|unrecognized token|ora-\d+|mysql|postgresql)"),
        ("stack_trace", r"(traceback \(most recent call last\)|at [a-z0-9_.]+\([a-z0-9_./]+:\d+\)|exception in thread)"),
        ("auth_error", r"(unauthorized|forbidden|invalid token|invalid signature|access denied|insufficient permission)"),
        ("validation_error", r"(invalid input|validation failed|bad request|disallowed|rejected|invalid mime|invalid file)"),
    )
    for label, pat in err_pats:
        if re.search(pat, body_low):
            state["error_indicators"].append(label)
    state["has_error_indicator"] = bool(state["error_indicators"]) or status >= 400
    return state


def collect_controlled_http_response(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    body: Any = None,
    timeout: float = 8.0,
    max_redirects: int = 5,
    max_body_chars: int = 4096,
    allowed_hosts: set[str] | list[str] | None = None,
    allow_local_fixture_only: bool = True,
    manifest: Any = None,
) -> dict[str, Any]:
    """
    Execute a bounded, scope-checked HTTP/API request and collect full structured
    Phase 4.7 response telemetry with sensitive metadata redacted.
    """
    import urllib.error
    import urllib.request

    full_url = str(url or "")
    if params:
        sp = urllib.parse.urlsplit(full_url)
        q = urllib.parse.parse_qsl(sp.query, keep_blank_values=True)
        for k, v in params.items():
            q.append((str(k), str(v)))
        full_url = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", urllib.parse.urlencode(q), ""))

    sanitized_req = sanitize_request_metadata(
        method=method,
        url=full_url,
        headers=headers,
        params=params,
        body=body,
    )
    auth_ok, auth_reason = _check_target_authorization(
        full_url,
        allowed_hosts=allowed_hosts,
        allow_local_fixture_only=allow_local_fixture_only,
    )
    if auth_ok and manifest is not None:
        from enterprise.safety import is_in_scope
        sc_ok, sc_why = is_in_scope(full_url, manifest)
        if not sc_ok:
            auth_ok, auth_reason = False, sc_why
    if not auth_ok:
        return {
            "executed": False,
            "blocked_by_scope": True,
            "scope_reason": auth_reason,
            "method": sanitized_req["method"],
            "endpoint": sanitized_req["endpoint"],
            "sanitized_request": sanitized_req,
            "status": 0,
            "headers": {},
            "body_excerpt": "",
            "body_length": 0,
            "body_sha256": "",
            "content_type": "",
            "redirects": [],
            "elapsed_ms": 0.0,
            "observable_state": {"status_family": "scope_blocked"},
            "error_info": {
                "error_class": "permission_error",
                "reason": f"Blocked by STRIX target authorization scope: {auth_reason}",
                "retryable": False,
            },
            "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }

    req_headers = {str(k): str(v) for k, v in (headers or {}).items()}
    data_bytes: bytes | None = None
    if isinstance(body, dict):
        data_bytes = json.dumps(body).encode("utf-8")
        if not any(k.lower() == "content-type" for k in req_headers):
            req_headers["Content-Type"] = "application/json"
    elif isinstance(body, (bytes, bytearray)):
        data_bytes = bytes(body)
    elif isinstance(body, str):
        data_bytes = body.encode("utf-8")

    redirects: list[dict[str, Any]] = []

    class _NoAutoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            return None

    opener = urllib.request.build_opener(_NoAutoRedirect)
    current_url = full_url
    current_method = sanitized_req["method"]
    current_data = data_bytes
    t0 = time.monotonic()

    status_code = 0
    resp_headers: dict[str, str] = {}
    body_text = ""
    raw_len = 0
    raw_sha = ""
    error_info: dict[str, Any] | None = None

    try:
        for hop in range(max(0, int(max_redirects)) + 1):
            hop_ok, hop_reason = _check_target_authorization(
                current_url,
                allowed_hosts=allowed_hosts,
                allow_local_fixture_only=allow_local_fixture_only,
            )
            if hop_ok and manifest is not None:
                from enterprise.safety import is_in_scope
                sc_hop_ok, sc_hop_why = is_in_scope(current_url, manifest)
                if not sc_hop_ok:
                    hop_ok, hop_reason = False, sc_hop_why
            if not hop_ok:
                error_info = {
                    "error_class": "permission_error",
                    "reason": f"Redirect target outside authorized scope: {hop_reason}",
                    "retryable": False,
                }
                break

            req = urllib.request.Request(
                current_url,
                data=current_data,
                headers=req_headers,
                method=current_method,
            )
            try:
                with opener.open(req, timeout=float(timeout)) as resp:
                    status_code = int(getattr(resp, "status", resp.getcode()) or 0)
                    resp_headers = dict(resp.headers.items())
                    raw_bytes = resp.read(max(4096, max_body_chars * 4))
                    raw_len = len(raw_bytes)
                    raw_sha = hashlib.sha256(raw_bytes).hexdigest()
                    body_text = raw_bytes.decode("utf-8", errors="replace")
            except urllib.error.HTTPError as he:
                try:
                    status_code = int(he.code or 0)
                    resp_headers = dict(he.headers.items()) if he.headers else {}
                    raw_bytes = he.read(max(4096, max_body_chars * 4)) if hasattr(he, "read") else b""
                    raw_len = len(raw_bytes)
                    raw_sha = hashlib.sha256(raw_bytes).hexdigest() if raw_bytes else ""
                    body_text = raw_bytes.decode("utf-8", errors="replace")
                finally:
                    try:
                        he.close()
                    except Exception:
                        pass

            loc = ""
            for hk, hv in resp_headers.items():
                if hk.lower() == "location":
                    loc = hv
                    break
            if status_code in (301, 302, 303, 307, 308) and loc and hop < int(max_redirects):
                next_url = urllib.parse.urljoin(current_url, loc)
                redirects.append({
                    "hop": hop + 1,
                    "status": status_code,
                    "from_url": sanitize_request_metadata(method=current_method, url=current_url)["sanitized_url"],
                    "location": loc,
                })
                current_url = next_url
                if status_code in (301, 302, 303):
                    current_method = "GET"
                    current_data = None
                continue
            break
    except Exception as exc:
        err_str = f"{type(exc).__name__}: {exc}"
        error_info = classify_tool_error(
            tool_name="http_client",
            exit_code=1,
            stderr=err_str,
            status="timeout" if "timed out" in err_str.lower() else "error",
        )

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    clean_resp_headers = sanitize_response_headers(resp_headers)
    content_type = ""
    for hk, hv in clean_resp_headers.items():
        if hk.lower() == "content-type":
            content_type = hv
            break

    waf_rl = detect_waf_and_rate_limit(status_code=status_code, headers=clean_resp_headers, body=body_text)
    if error_info is None and (waf_rl["rate_limited"] or waf_rl["waf_blocked"]):
        error_info = classify_tool_error(
            tool_name="http_client",
            exit_code=1,
            stdout=body_text[:1024],
            status_code=status_code,
            headers=clean_resp_headers,
        )

    obs_state = _extract_observable_state(status_code, clean_resp_headers, body_text, content_type)
    obs_state["waf_or_rate_limit"] = waf_rl

    return {
        "executed": error_info is None or status_code > 0,
        "blocked_by_scope": False,
        "scope_reason": auth_reason,
        "method": sanitized_req["method"],
        "endpoint": sanitized_req["endpoint"],
        "sanitized_request": sanitized_req,
        "status": status_code,
        "headers": clean_resp_headers,
        "body_excerpt": body_text[:max_body_chars],
        "body_length": raw_len,
        "body_sha256": raw_sha,
        "content_type": content_type,
        "redirects": redirects,
        "elapsed_ms": elapsed_ms,
        "observable_state": obs_state,
        "error_info": error_info,
        "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


def analyze_response_behavior(
    *,
    probe_response: dict[str, Any],
    baseline_response: dict[str, Any] | None = None,
    expected_behavior: str = "",
    hypothesis_class: str = "general",
    marker: str = "",
    evidence_indicators: list[str] | None = None,
    contradiction_indicators: list[str] | None = None,
    require_independent_confirmation: bool = True,
) -> dict[str, Any]:
    """
    Phase 4.7 Response Intelligence:
    Compare baseline and probe HTTP responses and produce structured behavioral
    reasoning (expected vs actual, supporting vs contradictory evidence,
    alternative explanations, remaining uncertainty).
    NEVER equates HTTP 200 alone with a confirmed vulnerability.
    """
    base = baseline_response or {}
    probe = probe_response or {}

    p_status = int(probe.get("status") or 0)
    b_status = int(base.get("status") or 0)
    p_len = int(probe.get("body_length") or 0)
    b_len = int(base.get("body_length") or 0)
    p_body = str(probe.get("body_excerpt") or "")
    b_body = str(base.get("body_excerpt") or "")
    p_ct = str(probe.get("content_type") or "")
    b_ct = str(base.get("content_type") or "")
    p_ms = float(probe.get("elapsed_ms") or 0.0)
    b_ms = float(base.get("elapsed_ms") or 0.0)
    p_err = probe.get("error_info")

    # Header diffs (ignoring volatile headers like Date / ETag)
    volatile_hdrs = {"date", "etag", "x-request-id", "content-length"}
    b_hdrs = {k.lower(): v for k, v in (base.get("headers") or {}).items() if k.lower() not in volatile_hdrs}
    p_hdrs = {k.lower(): v for k, v in (probe.get("headers") or {}).items() if k.lower() not in volatile_hdrs}
    header_diffs: dict[str, dict[str, str]] = {}
    for hk in sorted(set(b_hdrs) | set(p_hdrs)):
        if b_hdrs.get(hk) != p_hdrs.get(hk):
            header_diffs[hk] = {"before": b_hdrs.get(hk, ""), "after": p_hdrs.get(hk, "")}

    diff = {
        "has_baseline": bool(base),
        "status_before": b_status,
        "status_after": p_status,
        "status_changed": bool(base) and (b_status != p_status),
        "body_length_before": b_len,
        "body_length_after": p_len,
        "body_length_delta": (p_len - b_len) if base else 0,
        "body_hash_changed": bool(base) and (base.get("body_sha256") != probe.get("body_sha256")),
        "content_type_changed": bool(base) and (b_ct.split(";")[0].strip().lower() != p_ct.split(";")[0].strip().lower()),
        "redirect_count_before": len(base.get("redirects") or []),
        "redirect_count_after": len(probe.get("redirects") or []),
        "timing_delta_ms": round(p_ms - b_ms, 2) if base else 0.0,
        "header_diffs": header_diffs,
    }

    supporting: list[str] = []
    contradictory: list[str] = []
    alternatives: list[str] = []
    uncertainty: list[str] = []

    if probe.get("blocked_by_scope"):
        return {
            "hypothesis_class": hypothesis_class,
            "expected_behavior": expected_behavior or "Scoped authorized test execution",
            "actual_behavior": f"Request blocked by scope policy ({probe.get('scope_reason')}).",
            "before_after_diff": diff,
            "supporting_evidence": [],
            "contradictory_evidence": [],
            "alternative_explanations": ["Target fell outside explicit authorization manifest."],
            "remaining_uncertainty": ["Target was not tested; authorization scope must be verified."],
            "behavior_verdict": "not_tested",
            "recommended_evidence_strength": "not_tested",
            "http_200_alone_not_confirmation": True,
        }

    if p_status == 0 and p_err:
        return {
            "hypothesis_class": hypothesis_class,
            "expected_behavior": expected_behavior or "Application returns a measurable HTTP response.",
            "actual_behavior": f"Execution failed before HTTP response ({p_err.get('error_class')}: {p_err.get('reason')}).",
            "before_after_diff": diff,
            "supporting_evidence": [],
            "contradictory_evidence": [],
            "alternative_explanations": [
                "Service may be offline, unreachable, or timed out during the request.",
                "Failed test execution does NOT prove absence of a security weakness.",
            ],
            "remaining_uncertainty": [
                f"Execution prerequisite failed ({p_err.get('error_class')}); re-run when target is reachable."
            ],
            "behavior_verdict": "execution_failed",
            "recommended_evidence_strength": "inconclusive",
            "http_200_alone_not_confirmation": True,
        }

    p_body_low = p_body.lower()
    p_obs = probe.get("observable_state") or {}
    err_inds = list(p_obs.get("error_indicators") or [])

    # Check explicit caller-supplied indicators
    for ind in (evidence_indicators or []):
        if ind and ind.lower() in p_body_low:
            supporting.append(f"Response contained expected behavioral evidence indicator '{ind}'.")
    for cind in (contradiction_indicators or []):
        if cind and cind.lower() in p_body_low:
            contradictory.append(f"Response contained defensive control indicator '{cind}'.")

    # Marker reflection & output-encoding analysis
    if marker:
        import html as _html
        escaped_marker = _html.escape(marker, quote=True)
        if marker in p_body and marker != escaped_marker:
            supporting.append(f"Unescaped marker reflected in response body (content-type={p_ct or 'unknown'}).")
            if "html" not in p_ct.lower():
                alternatives.append(f"Response content-type is '{p_ct or 'unknown'}', which may prevent HTML/DOM rendering.")
        elif escaped_marker in p_body and marker != escaped_marker:
            contradictory.append("Marker was HTML-encoded in the response body, indicating output encoding is active.")
        elif marker in p_body:
            alternatives.append("Benign marker appeared verbatim in response; structural/context check required.")
        else:
            contradictory.append("Test marker was not reflected in the response body.")

    # Status-based & class-aware behavioral analysis
    hclass = str(hypothesis_class or "general").lower()
    if p_status in (401, 403):
        if hclass in ("bola", "idor", "jwt", "authz", "authn", "access_control"):
            contradictory.append(f"Endpoint enforced access control with HTTP {p_status}.")
        else:
            alternatives.append(f"Endpoint returned HTTP {p_status}; authorization prerequisite may have blocked test input.")
            uncertainty.append("HTTP 401/403 prevented reaching deeper handler logic; authenticated context may be required.")
    elif p_status == 404:
        contradictory.append("Endpoint returned HTTP 404 Not Found; route may not exist or parameter routing differs.")
        uncertainty.append("Route existence should be reconciled against application discovery.")
    elif p_status == 400 or p_status == 422:
        if "validation_error" in err_inds or hclass in ("file_upload", "business_logic", "command_handling", "sqli", "ssrf"):
            contradictory.append(f"Server rejected malformed/disallowed input with HTTP {p_status}.")
    elif p_status >= 500:
        if "sql_error" in err_inds or "stack_trace" in err_inds:
            supporting.append(f"Server returned HTTP {p_status} with diagnostic error indicator ({', '.join(err_inds)}).")
        else:
            alternatives.append(f"Server returned generic HTTP {p_status}; could be an unhandled input error rather than a security flaw.")
            uncertainty.append("Generic 5xx without differential proof requires follow-up verification.")

    if diff["has_baseline"] and diff["body_hash_changed"] and abs(diff["body_length_delta"]) > 0:
        if hclass in ("sqli", "bola", "business_logic") and p_status == 200 and not contradictory:
            supporting.append(
                f"Differential response observed vs baseline (status {b_status}->{p_status}, length delta {diff['body_length_delta']:+d} bytes)."
            )

    if p_status == 200 and not supporting and not contradictory:
        alternatives.append("HTTP 200 OK alone only proves request delivery, NOT a security vulnerability.")
        uncertainty.append("No concrete security-impact indicator observed; additional differential evidence is required.")

    # Decide verdict and recommended evidence strength
    if supporting and not contradictory:
        verdict = "supports_hypothesis"
        if len(supporting) >= 2 or not require_independent_confirmation:
            strength = "strong_evidence" if require_independent_confirmation else "confirmed"
        else:
            strength = "potential"
        if require_independent_confirmation:
            uncertainty.append("Independent AG-12 verification is required before confirming this finding.")
    elif contradictory and not supporting:
        verdict = "contradicts_hypothesis"
        strength = "rejected"
    elif supporting and contradictory:
        verdict = "inconclusive"
        strength = "inconclusive"
        uncertainty.append("Both supporting and contradictory signals were observed; manual or differential follow-up needed.")
    else:
        verdict = "inconclusive"
        strength = "inconclusive"

    actual_behavior = (
        f"{probe.get('method', 'GET')} {probe.get('endpoint', '/')} returned HTTP {p_status} "
        f"({p_len} bytes, {p_ct or 'no-content-type'}, {p_ms}ms"
        + (f", {len(probe.get('redirects') or [])} redirect(s)" if probe.get("redirects") else "")
        + ")."
    )

    return {
        "hypothesis_class": hypothesis_class,
        "expected_behavior": expected_behavior or "Application enforces secure input handling and authorization controls.",
        "actual_behavior": actual_behavior,
        "before_after_diff": diff,
        "supporting_evidence": supporting,
        "contradictory_evidence": contradictory,
        "alternative_explanations": alternatives,
        "remaining_uncertainty": uncertainty,
        "behavior_verdict": verdict,
        "recommended_evidence_strength": strength,
        "http_200_alone_not_confirmation": True,
    }


def evaluate_execution_monitor_state(
    messages: list[dict[str, Any]],
    *,
    window: int = 8,
    repeat_threshold: int = 3,
) -> dict[str, Any]:
    """
    Combine PentAGI ExecutionMonitor loop/CLI-hang analysis with STRIX's verified
    feature-compatible `TOOL_FALLBACK_CHAINS`.
    """
    from nexus.pentagi_engine import analyze_execution_loop

    res = analyze_execution_loop(messages, window=window, repeat_threshold=repeat_threshold)
    rep_tool = str(res.get("repeated_tool") or "").strip().lower()
    fallbacks: list[str] = []
    if rep_tool in TOOL_FALLBACK_CHAINS:
        fallbacks = [str(fb["tool"]) for fb in TOOL_FALLBACK_CHAINS[rep_tool] if fb.get("tool")]
    res["recommended_fallbacks"] = fallbacks
    return res

