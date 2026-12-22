#!/usr/bin/env python3
"""
STRIX NEXUS — 3-Layer Memory Architecture.

Layer A: Working Memory    — Current run state, active agent, immediate observations/tasks.
Layer B: Assessment Memory — Project-isolated SQLite/JSON history (never shared across clients).
Layer C: Knowledge Memory  — Global reusable non-client methodology lessons & tool statistics.
                             STRICT ISOLATION: NEVER stores client domains, IPs, secrets, or evidence!
"""

from __future__ import annotations

import contextlib
import copy
import datetime
import hashlib
import ipaddress
import json
import math
import os
import re
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path
from typing import Any, Iterator

from enterprise.state import AssessmentStateStore, utc_now

GLOBAL_KNOWLEDGE_PATH = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "nexus_knowledge_memory.json"

_TX_LOCAL = threading.local()
_MEM_LOCKS_GUARD = threading.Lock()
_MEM_THREAD_LOCKS: dict[tuple[int, str], threading.RLock] = {}
_PROCESS_WRITE_COUNTS: dict[str, int] = {}


def _reset_memory_locks_after_fork() -> None:
    global _MEM_LOCKS_GUARD
    _MEM_LOCKS_GUARD = threading.Lock()
    _MEM_THREAD_LOCKS.clear()


if hasattr(os, "register_at_fork"):
    try:
        os.register_at_fork(after_in_child=_reset_memory_locks_after_fork)
    except Exception:
        pass


def _get_memory_rlock(resolved_lock: str) -> threading.RLock:
    key = (os.getpid(), resolved_lock)
    with _MEM_LOCKS_GUARD:
        lk = _MEM_THREAD_LOCKS.get(key)
        if lk is None:
            lk = threading.RLock()
            _MEM_THREAD_LOCKS[key] = lk
        return lk


def _get_env_memory_path() -> str:
    return (
        os.environ.get("STRIX_GLOBAL_MEMORY_PATH", "").strip()
        or os.environ.get("STRIX_KNOWLEDGE_MEMORY_PATH", "").strip()
    )

# Strict allowlist of generic technology tokens permitted in Layer C global anonymized learning
_GENERIC_TECH_TOKENS: frozenset[str] = frozenset({
    "express", "node", "nodejs", "angular", "react", "vue", "nextjs", "svelte", "spa",
    "django", "flask", "fastapi", "python", "rails", "ruby", "spring", "java", "tomcat",
    "laravel", "php", "wordpress", "drupal", "aspnet", "dotnet", "iis", "nginx", "apache",
    "cloudflare", "aws", "gcp", "azure", "docker", "kubernetes", "sqlite", "postgres",
    "postgresql", "mysql", "mariadb", "mongodb", "redis", "graphql", "rest_api", "soap",
    "jwt", "oauth", "oidc", "websocket", "http_web", "swagger", "openapi",
})

_BENIGN_DOTTED_ARTIFACTS: frozenset[str] = frozenset({
    "node.js", "next.js", "vue.js", "nuxt.js", "react.js", "express.js", "angular.js",
    "ember.js", "backbone.js", "d3.js", "asp.net", "robots.txt", "security.txt",
    "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml", "package.json",
    "composer.json", "tsconfig.json", "openapi.json", "swagger.json", "swagger.yaml",
    "openapi.yaml", "web.config", "wp-config.php", "index.html",
    "testssl.sh", "linpeas.sh", "jwt_tool.py", "sqlmap.py", "xsstrike.py",
    "sublist3r.py", "dirsearch.py", "nikto.pl",
})

_GENERIC_SURFACE_BUCKETS: frozenset[str] = frozenset({
    "api", "rest", "graphql", "auth", "login", "oauth", "oidc", "admin",
    "v1", "v2", "v3", "v4", "web", "ws", "upload", "webhook", "health", "public", "root",
})

_UNVERIFIED_PROVENANCE_TOKENS: tuple[str, ...] = (
    "unverified", "llm_guess", "speculative", "unconfirmed",
    "tentative", "hallucinat", "awaiting_verification",
)

_DISQUALIFYING_FINDING_STATES: frozenset[str] = frozenset({
    "unverified", "candidate", "candidate_found", "discovered", "awaiting_verification",
    "validating", "likely", "inconclusive", "rejected", "false_positive",
    "not_confirmed", "duplicate", "out_of_scope", "failed", "pending",
    "speculative", "tentative",
})


def _safe_nonneg_int(val: Any, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return max(0, int(val)) if isinstance(val, bool) else default
    try:
        f = float(val)
        if not math.isfinite(f):
            return default
        return max(0, int(f))
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_nonneg_float(val: Any, default: float = 0.0) -> float:
    if val is None or isinstance(val, bool):
        return default
    try:
        f = float(val)
        if not math.isfinite(f) or f < 0.0:
            return default
        return f
    except (TypeError, ValueError, OverflowError):
        return default


def _is_truthy_verified_flag(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return math.isfinite(float(val)) and int(val) == 1
    if isinstance(val, str):
        return val.strip().lower() in ("true", "1", "yes", "verified", "confirmed")
    return False


def _is_explicit_negative_verified_flag(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, bool):
        return not val
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return not math.isfinite(float(val)) or int(val) == 0
    if isinstance(val, str):
        return val.strip().lower() in ("false", "0", "no", "none", "null", "unverified", "pending", "rejected", "inconclusive")
    return True


def _unquote_up_to_twice(text: str) -> str:
    s = text
    for _ in range(2):
        if "%" not in s or not re.search(r"%[0-9A-Fa-f]{2}", s):
            break
        dec = urllib.parse.unquote(s)
        if dec == s:
            break
        s = dec
    return s


def _is_valid_ipv6_token(candidate: str) -> bool:
    tok = candidate.strip()
    if tok.startswith("["):
        m_br = re.match(r"^\[([^\]]+)\](?::\d{1,5})?$", tok)
        if not m_br:
            return False
        tok = m_br.group(1)
    if "/" in tok:
        base, prefix = tok.split("/", 1)
        if not prefix.isdigit() or not (0 <= int(prefix) <= 128):
            return False
        tok = base
    if "%" in tok:
        tok = tok.split("%", 1)[0]
    if tok.count(":") < 2:
        return False
    try:
        return isinstance(ipaddress.ip_address(tok), ipaddress.IPv6Address)
    except ValueError:
        if ":" in tok:
            head, tail = tok.rsplit(":", 1)
            if tail.isdigit() and 1 <= int(tail) <= 65535 and head.count(":") >= 2:
                try:
                    return isinstance(ipaddress.ip_address(head), ipaddress.IPv6Address)
                except ValueError:
                    return False
        return False


def _redact_ipv6_addresses(text: str) -> str:
    def _repl_bracketed(m: re.Match[str]) -> str:
        raw_tok = m.group(0)
        return "<IP>" if _is_valid_ipv6_token(raw_tok) else raw_tok

    s = re.sub(
        r"\[[0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.-]+)?\](?::\d{1,5})?",
        _repl_bracketed,
        text,
    )

    def _repl_bare(m: re.Match[str]) -> str:
        raw_tok = m.group(0)
        return "<IP>" if _is_valid_ipv6_token(raw_tok) else raw_tok

    return re.sub(
        r"(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4})(?:%[A-Za-z0-9_.-]+)?(?:/\d{1,3}|:\d{1,5})?(?![A-Za-z0-9])",
        _repl_bare,
        s,
    )


def _redact_hostnames(text: str) -> str:
    def _repl_host(m: re.Match[str]) -> str:
        full = m.group(0)
        host_only = full.split(":", 1)[0].lower()
        if host_only in _BENIGN_DOTTED_ARTIFACTS and ":" not in full:
            return full
        return "<HOST>"

    s = re.sub(r"(?<![a-z0-9_-])localhost(?::\d{1,5})?(?![a-z0-9-])", "<HOST>", text, flags=re.I)
    return re.sub(
        r"(?<![a-z0-9_-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,24})(?::\d{1,5})?(?![a-z0-9-])",
        _repl_host,
        s,
        flags=re.I,
    )


def _sanitize_tech_tokens(tech_stack: list[str] | None) -> list[str]:
    """Extract ONLY generic technology identifiers; NEVER persist domains, IPs, URLs, or secrets."""
    out: list[str] = []
    for raw in (tech_stack or []):
        low = str(raw or "").lower()
        for tok in re.findall(r"[a-z][a-z0-9_]{1,24}", low):
            if tok in _GENERIC_TECH_TOKENS and tok not in out:
                out.append(tok)
    return out[:10] if out else ["http_web"]


def _sanitize_ident(raw: str, max_len: int = 48) -> str:
    raw_str = _unquote_up_to_twice(str(raw or "").strip())
    if not raw_str or "://" in raw_str or "@" in raw_str:
        return ""
    if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw_str) or _is_valid_ipv6_token(raw_str):
        return ""
    s = re.sub(r"[^a-zA-Z0-9_./:-]+", "_", raw_str)
    if "://" in s or "@" in s:
        return ""
    return s[:max_len]


def _sanitize_layer_c_ident(raw: str, max_len: int = 48, *, allow_rel_slash: bool = False) -> str:
    """
    Strict Layer C global identifier sanitizer.
    Blocks URLs, URL-encoded credentials/endpoints, IPv4/IPv6, arbitrary/custom-TLD domains
    (`.corp`, `.bank`, `.localdomain`, etc.), query strings, secrets/JWTs/flags, raw paths,
    and long numeric client identifiers from entering global Layer C dictionary keys.
    """
    raw_str = str(raw or "").strip()
    if not raw_str:
        return ""
    dec = _unquote_up_to_twice(raw_str)
    for candidate in (raw_str, dec):
        if not candidate:
            return ""
        if "://" in candidate or "@" in candidate or "?" in candidate or "=" in candidate or "&" in candidate or "\\" in candidate:
            return ""
        if candidate.startswith("/") or re.match(r"^[A-Za-z]:/", candidate):
            return ""
        if re.search(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/", candidate, flags=re.I):
            return ""
        if re.search(r"(?<![0-9])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])", candidate):
            return ""
        if "<IP>" in _redact_ipv6_addresses(candidate):
            return ""
        if "<HOST>" in _redact_hostnames(candidate):
            return ""
        if re.search(r"(?<![A-Za-z0-9-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}", candidate):
            return ""
        if re.search(
            r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{10,}|sk_live_[A-Za-z0-9]{10,}|rk_live_[A-Za-z0-9]{10,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{12,}|glpat-[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})",
            candidate,
        ):
            return ""
        if re.search(r"^(?:(?:Proxy-)?Authorization\s*[:=]\s*)?(?:Bearer|Basic|Token|ApiKey|Api-Key|Negotiate|NTLM)\s+\S+", candidate, flags=re.I):
            return ""
        if re.search(r"^(?:Set-Cookie|Cookie)\s*:", candidate, flags=re.I):
            return ""
        if re.search(r"\b[A-Za-z0-9_-]{2,24}\{[^}\r\n]{1,180}\}", candidate):
            return ""
        if re.search(r"\d{6,}", candidate):
            return ""
    if not allow_rel_slash and "/" in dec:
        return ""
    if allow_rel_slash and dec.count("/") > 1:
        return ""
    if dec.lower() in _BENIGN_DOTTED_ARTIFACTS:
        return dec.lower()[:max_len]
    allowed_pat = r"[^a-zA-Z0-9_/-]+" if allow_rel_slash else r"[^a-zA-Z0-9_-]+"
    cleaned = re.sub(allowed_pat, "_", dec).strip("_/")
    if not cleaned:
        return ""
    return cleaned[:max_len]


def _normalize_engagement_id(raw_engagement_id: str) -> str:
    """
    Preserve clean alphanumeric engagement IDs (`PRJ-CLIENT-ALPHA`) while deterministically
    hashing tainted engagement strings that embed domains, URLs, IPs, paths, or credentials.
    """
    raw = str(raw_engagement_id or "").strip()
    if not raw:
        return ""
    clean = _sanitize_layer_c_ident(raw, max_len=64, allow_rel_slash=False)
    if clean and clean == re.sub(r"[^a-zA-Z0-9_-]+", "_", raw).strip("_")[:64]:
        return clean
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"ENG-{digest}"


def _extract_clean_tool_key(raw_tool: Any) -> str:
    """
    Extract a canonical tool identifier from a string, dict (`{"tool": ...}`),
    or legacy stringified-dict artifact (`_tool_:_exec_command_count_:_110_`).
    Prevents malformed stringified dicts from polluting `performance_priors.by_tool`.
    """
    if isinstance(raw_tool, dict):
        return _sanitize_layer_c_ident(str(raw_tool.get("tool") or raw_tool.get("name") or ""))
    s = str(raw_tool or "").strip()
    if not s:
        return ""
    m_dict = re.search(r"tool['\"]?[:_\s]+['\"]?([a-zA-Z0-9_./-]+?)(?:_count(?=_|:|$)|['\"]?\s*,\s*['\"]?count\b|$)", s)
    if m_dict and ("count" in s or s.startswith("{") or s.startswith("_tool_")):
        return _sanitize_layer_c_ident(re.sub(r"_co(?:u(?:n(?:t)?)?)?$", "", m_dict.group(1).strip("_")))
    return _sanitize_layer_c_ident(s)


def _is_test_process_writing_prod_memory(resolved_path: Path, explicit_memory_path: Path | str | None) -> bool:
    """
    Prevent unit/integration test runners from silently mutating production
    `~/.strix/nexus_knowledge_memory.json`. Checks resolved target equality first so
    isolated temp paths are always permitted, while any test process targeting the
    production memory file is blocked cleanly.
    """
    try:
        is_prod = resolved_path.resolve() == GLOBAL_KNOWLEDGE_PATH.resolve()
    except Exception:
        is_prod = resolved_path == GLOBAL_KNOWLEDGE_PATH
    if not is_prod:
        return False
    argv0 = Path(sys.argv[0]).name.lower() if sys.argv else ""
    if (
        os.environ.get("STRIX_TEST_MODE", "").strip() == "1"
        or argv0.startswith("test_")
        or "pytest" in argv0
        or "unittest" in argv0
        or "pytest" in sys.modules
        or "unittest" in sys.modules
    ):
        return True
    return False


_CANONICAL_VULN_PLAYBOOKS: dict[str, tuple[str, str]] = {
    "bola_idor": (
        "differential_owner_a_vs_owner_b_check",
        "Verify cross-account object access using paired Owner-A vs Owner-B sessions and non-SPA JSON body comparison.",
    ),
    "bfla": (
        "low_priv_vs_admin_role_replay",
        "Replay privileged administrative routes/verbs with low-privilege and anonymous sessions against canary soft-200 baseline.",
    ),
    "sql_injection": (
        "paired_boolean_and_error_differential_probe",
        "Compare paired boolean true/false and syntax-escaped control requests for deterministic row-count or DB parser divergence.",
    ),
    "ssrf": (
        "url_routing_redirect_and_internal_boundary_check",
        "Test URL/webhook/import parameters for internal address resolution, scheme confusion, and post-redirect boundary enforcement.",
    ),
    "xss": (
        "context_escaped_dom_and_reflection_sink_check",
        "Confirm unencoded executable sink reflection (HTML/attribute/JS DOM sink) with matching Content-Type rather than raw text echo.",
    ),
    "authentication_jwt": (
        "jwt_alg_claim_and_token_binding_verification",
        "Validate server-side JWT signature enforcement, alg/kid handling, audience/issuer scoping, and tampered-claim rejection.",
    ),
    "oauth_oidc": (
        "oauth_redirect_uri_state_and_pkce_validation",
        "Verify strict redirect_uri matching, state CSRF binding, code replay prevention, and PKCE verifier enforcement.",
    ),
    "path_traversal_lfi": (
        "normalized_traversal_vs_benign_file_control",
        "Compare traversal sequences against benign path baselines for deterministic file-read or parser boundary escape.",
    ),
    "file_upload": (
        "upload_content_type_magic_byte_and_storage_origin_audit",
        "Check server-side MIME/magic-byte validation, filename traversal sanitization, and execution isolation on retrieval origin.",
    ),
    "cors_misconfiguration": (
        "credentialed_origin_reflection_differential_check",
        "Confirm Access-Control-Allow-Credentials: true paired with arbitrary or prefix/suffix untrusted Origin reflection on private data.",
    ),
    "business_logic": (
        "workflow_state_transition_and_invariant_replay",
        "Test multi-step state skipping, negative/boundary quantities, and low-concurrency idempotency invariants.",
    ),
    "ssti": (
        "harmless_template_expression_evaluation_diff",
        "Compare template arithmetic/expression evaluation against literal string control across server rendering engines.",
    ),
    "xxe": (
        "xml_entity_parser_hardening_differential",
        "Verify external entity / DTD resolution handling using harmless internal entity expansion vs literal XML control.",
    ),
    "graphql": (
        "graphql_field_authz_and_alias_batch_audit",
        "Test per-resolver authorization parity, introspection exposure, and mutation object-ownership enforcement.",
    ),
    "command_injection": (
        "benign_argument_and_delimiter_differential_probe",
        "Compare harmless metacharacter/option-injection boundaries against benign input baselines without destructive execution.",
    ),
    "information_disclosure": (
        "authenticated_vs_public_sensitive_artifact_verification",
        "Distinguish genuine non-public secret/config/sourcemap exposure from intentionally public client assets.",
    ),
}

_CWE_TO_CANONICAL_CLASS: dict[str, str] = {
    "CWE-639": "bola_idor",
    "CWE-284": "bola_idor",
    "CWE-285": "bfla",
    "CWE-862": "bfla",
    "CWE-863": "bola_idor",
    "CWE-269": "bfla",
    "CWE-89": "sql_injection",
    "CWE-943": "sql_injection",
    "CWE-918": "ssrf",
    "CWE-79": "xss",
    "CWE-80": "xss",
    "CWE-287": "authentication_jwt",
    "CWE-347": "authentication_jwt",
    "CWE-384": "authentication_jwt",
    "CWE-601": "oauth_oidc",
    "CWE-22": "path_traversal_lfi",
    "CWE-434": "file_upload",
    "CWE-942": "cors_misconfiguration",
    "CWE-362": "business_logic",
    "CWE-840": "business_logic",
    "CWE-841": "business_logic",
    "CWE-1336": "ssti",
    "CWE-94": "ssti",
    "CWE-611": "xxe",
    "CWE-78": "command_injection",
    "CWE-77": "command_injection",
    "CWE-200": "information_disclosure",
    "CWE-209": "information_disclosure",
    "CWE-540": "information_disclosure",
    "CWE-798": "information_disclosure",
}


def _sanitize_free_text_anonymized(raw: str, max_len: int = 200) -> str:
    """
    Strip URLs (all schemes + percent-encoded), arbitrary/custom-TLD domains (`.corp`, `.bank`,
    `.localdomain`, etc.), IPv4/IPv6 addresses, credentials, emails, query-string tokens, secrets,
    JWTs, CTF flags, project/run IDs, and raw client endpoints from free text.
    """
    s = _unquote_up_to_twice(str(raw or ""))
    # 1. All URI schemes (http/https/ws/wss/ftp/sftp/ldap/redis/postgres/mongodb/ssh/file/etc.) & protocol-relative URLs
    s = re.sub(
        r"(?:(?<![a-z0-9+.-])(?:https?|wss?|s?ftp|ldaps?|redis|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|amqp|ssh|gopher|file)|\b[a-z][a-z0-9+.-]{1,15})://[^\s\"'<>)\]]+",
        "<URL>",
        s,
        flags=re.I,
    )
    s = re.sub(r"(?<![A-Za-z0-9_:])//(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,24}[^\s\"'<>)\]]*", "<URL>", s, flags=re.I)
    # 2. Generic CTF / canary flag formats (`flag{...}`, `DUCTF{...}`, `HTB{...}`, etc.)
    s = re.sub(r"\b[A-Za-z0-9_-]{2,24}\{[^}\r\n]{1,180}\}", "<FLAG>", s)
    # 3. Credentials (`user:password@host`), emails, JWTs, Auth/Cookie headers, API/cloud keys
    s = re.sub(r"(?<![A-Za-z0-9.%+-])[A-Za-z0-9._%+-]{1,64}:[^\s@\"'<>]{2,128}@[A-Za-z0-9.\[\]:_-]{2,128}", "<CRED>", s)
    s = re.sub(r"(?<![A-Za-z0-9.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9._-]+\.[A-Za-z]{2,24}(?![A-Za-z0-9-])", "<EMAIL>", s)
    s = re.sub(r"(?<![A-Za-z0-9-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?", "<JWT>", s)
    s = re.sub(
        r"(?<![A-Za-z0-9-])(?:Proxy-)?Authorization\s*[:=]\s*(?:Digest|AWS4-HMAC-SHA256)\s+[^\r\n\"'<>]+",
        "<SECRET>",
        s,
        flags=re.I,
    )
    s = re.sub(
        r"(?<![A-Za-z0-9-])(?:Proxy-)?Authorization\s*[:=]\s*[A-Za-z0-9._-]+\s+[^\s,;'\"\r\n<>)\]]+",
        "<SECRET>",
        s,
        flags=re.I,
    )
    s = re.sub(
        r"(?<![A-Za-z0-9-])(?:Set-Cookie|Cookie)\s*:\s*[^\r\n\"'<>]+",
        "<SECRET>",
        s,
        flags=re.I,
    )
    s = re.sub(
        r"\b(?:Bearer|ApiKey|Api-Key|Negotiate|NTLM|Digest|AWS4-HMAC-SHA256)\s+[A-Za-z0-9._~+/=-]{6,}",
        "<SECRET>",
        s,
        flags=re.I,
    )
    s = re.sub(
        r"\bBasic\s+(?![a-z]+\b)[A-Za-z0-9._~+/=-]{6,}",
        "<SECRET>",
        s,
        flags=re.I,
    )
    s = re.sub(
        r"\bToken\s+(?=[A-Za-z0-9._~+/=-]*[0-9_+/=-])[A-Za-z0-9._~+/=-]{8,}",
        "<SECRET>",
        s,
        flags=re.I,
    )
    s = re.sub(
        r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{12,}|sk_live_[A-Za-z0-9]{10,}|rk_live_[A-Za-z0-9]{10,}|pk_live_[A-Za-z0-9]{10,}|gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|glpat-[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})",
        "<SECRET>",
        s,
    )
    # 4. Query-string parameters & sensitive key=value / header assignments
    s = re.sub(
        r"(?<![A-Za-z0-9])(?:access_token|refresh_token|id_token|reset_token|csrf_token|auth_token|api[_-]?key|apikey|client_secret|private[_-]?key|secret|password|passwd|pwd|session(?:_id|id)?|jsessionid|phpsessid|sid|authorization|cookie|set-cookie|x-api-key|x-auth-token|x-amz-[a-z0-9-]+|token|jwt|signature|sig)\s*[:=]\s*[^\s&;\"',<>)\]]+",
        "<SECRET>",
        s,
        flags=re.I,
    )
    s = re.sub(r"\?[A-Za-z0-9_.-]{1,48}=[^\s\"'<>)\]]+", "<QUERY>", s)
    # 5. Windows drive/UNC paths (before hostname redaction so UNC shares redact cleanly to <PATH>)
    s = re.sub(r"(?<![A-Za-z0-9])[A-Za-z]:(?:\\|/)[^\s\"'<>)\]]+", "<PATH>", s)
    s = re.sub(r"\\\\[A-Za-z0-9_.-]+\\[^\s\"'<>)\]]+", "<PATH>", s)
    # 6. IPv6 (bracketed, compressed, zone-ID, CIDR, IPv4-mapped) and IPv4 (with optional :port or /CIDR)
    s = _redact_ipv6_addresses(s)
    s = re.sub(r"(?<![0-9])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5}|/\d{1,2})?(?![0-9])", "<IP>", s)
    # 7. Internal Strix project / run / target / finding / evidence IDs
    s = re.sub(r"\b(?:PRJ|RUN|TGT|EV|CAND|FIND)-[A-Za-z0-9_.-]+\b", "<ID>", s)
    # 8. Hostnames & arbitrary/custom enterprise TLDs (`.corp`, `.bank`, `.localdomain`, `_`-prefixed internal hosts)
    s = _redact_hostnames(s)
    # 8. Raw HTTP endpoints & multi-segment / parameterized paths (preserving `/strix-canary-404*` and English `A/B/C`)
    s = re.sub(
        r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/(?!strix-canary-404)[A-Za-z0-9._~:%+{}/-]*",
        "<PATH>",
        s,
        flags=re.I,
    )
    s = re.sub(
        r"(?:^|(?<=[\s\"'`(\[<,=]))/(?!strix-canary-404)(?:[A-Za-z0-9._~:%+-]+|\{[A-Za-z0-9_.-]+\})(?:/(?:[A-Za-z0-9._~:%+-]*|\{[A-Za-z0-9_.-]+\}))+",
        "<PATH>",
        s,
    )
    s = re.sub(
        r"(?:^|(?<=[\s\"'`(\[<,=]))/(?!strix-canary-404)[A-Za-z0-9._-]{2,}(?=$|[\s\"'`)\]>.,;:])",
        "<PATH>",
        s,
    )
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


def _canonicalize_vuln_class_and_technique(
    *,
    cwe: str = "",
    category: str = "",
    methodology_id: str = "",
    title: str = "",
) -> tuple[str, str, str]:
    """
    Deterministically map finding metadata onto (vuln_class, recommended_technique, generic_rationale)
    using strictly whitelisted templates so zero client data can enter Layer C global memory.
    """
    m_cwe = re.search(r"CWE-\d+", str(cwe or "").upper())
    vc = _CWE_TO_CANONICAL_CLASS.get(m_cwe.group(0), "") if m_cwe else ""
    # Match keywords only on sanitized metadata so embedded URLs/domains/paths in titles cannot skew or leak
    clean_blob = " ".join([
        _sanitize_free_text_anonymized(category, max_len=120),
        _sanitize_free_text_anonymized(methodology_id, max_len=120),
        _sanitize_free_text_anonymized(title, max_len=200),
    ]).lower()
    if not vc:
        if any(k in clean_blob for k in ("idor", "bola", "horizontal", "object_level", "ownership")):
            vc = "bola_idor"
        elif any(k in clean_blob for k in ("bfla", "function_level", "vertical", "admin_route", "privilege")):
            vc = "bfla"
        elif any(k in clean_blob for k in ("sqli", "sql_injection", "sql injection", "nosql")):
            vc = "sql_injection"
        elif "ssrf" in clean_blob:
            vc = "ssrf"
        elif any(k in clean_blob for k in ("xss", "cross-site scripting", "dom_sink")):
            vc = "xss"
        elif any(k in clean_blob for k in ("jwt", "session", "authn", "authentication")):
            vc = "authentication_jwt"
        elif any(k in clean_blob for k in ("oauth", "oidc", "redirect_uri", "pkce")):
            vc = "oauth_oidc"
        elif any(k in clean_blob for k in ("traversal", "lfi", "rfi", "local file")):
            vc = "path_traversal_lfi"
        elif "upload" in clean_blob:
            vc = "file_upload"
        elif "cors" in clean_blob:
            vc = "cors_misconfiguration"
        elif any(k in clean_blob for k in ("ssti", "template injection")):
            vc = "ssti"
        elif "xxe" in clean_blob:
            vc = "xxe"
        elif "graphql" in clean_blob:
            vc = "graphql"
        elif any(k in clean_blob for k in ("command_injection", "rce", "os command")):
            vc = "command_injection"
        elif any(k in clean_blob for k in ("race", "business_logic", "workflow", "state_transition")):
            vc = "business_logic"
        elif any(k in clean_blob for k in ("secret", "disclosure", "sourcemap", "exposure")):
            vc = "information_disclosure"
        else:
            cand_vc = _sanitize_layer_c_ident(category, max_len=40).lower() or _sanitize_layer_c_ident(methodology_id, max_len=40).lower()
            vc = cand_vc or "general_web_security"

    if vc in _CANONICAL_VULN_PLAYBOOKS:
        tech, rat = _CANONICAL_VULN_PLAYBOOKS[vc]
    else:
        safe_mid = _sanitize_layer_c_ident(methodology_id, max_len=40).lower() or vc
        tech = f"differential_verification_{safe_mid}"
        rat = f"Perform paired baseline vs test-case differential verification and independent AG-12 reproduction for {vc}."
    return vc, tech, rat


class ThreeLayerMemory:
    def __init__(self, store: AssessmentStateStore):
        self.store = store
        self.working: dict[str, Any] = {
            "started_at": utc_now(),
            "active_agent": "Master Orchestrator",
            "mode": "MODE_B_VALIDATION",
            "observations": [],
            "completed_tools": [],
            "decisions_count": 0,
        }

    # ---------- Layer A: Working Memory ----------
    def note_observation(self, agent: str, text: str) -> None:
        self.working["active_agent"] = agent
        self.working["observations"].append({"ts": utc_now(), "agent": agent, "text": text[:300]})
        self.working["observations"] = self.working["observations"][-50:]

    def mark_tool_done(self, tool_name: str) -> None:
        if tool_name not in self.working["completed_tools"]:
            self.working["completed_tools"].append(tool_name)

    def flush_working_memory(self) -> None:
        self.store.save_dataset("nexus_working_memory", self.working)

    # ---------- Layer B: Assessment Memory (Per-Project Strictly Client-Isolated) ----------
    def get_assessment_memory(self) -> dict[str, Any]:
        proj = self.store.load_project() or {}
        p03 = self.store.load_dataset("p03_attack_surface", {})
        p08 = self.store.load_dataset("p08_validated_findings", {})
        working_snap = self.store.load_dataset("nexus_working_memory", {})
        ev = self.store.get_evidence()
        hyps = []
        try:
            from .knowledge_graph import KnowledgeGraph
            kg = KnowledgeGraph(self.store.db_path)
            hyps = [h for h in kg.get_hypotheses() if h.get("status") not in ("validated", "refuted")]
        except Exception:
            pass
        return {
            "target_info": {
                "project_id": proj.get("project_id", ""),
                "primary_domain": proj.get("primary_domain", ""),
                "seed_url": proj.get("seed_url", ""),
                "environment": (proj.get("manifest") or {}).get("environment", ""),
                "program_slug": (proj.get("manifest") or {}).get("program_slug", ""),
            },
            "completed_phases": sorted(self.store.completed_phase_ids()),
            "discovered_assets": p03.get("assets") or [],
            "previous_observations": working_snap.get("observations") or [],
            "testing_history": self.store.get_testing_history(),
            "unresolved_hypotheses": hyps,
            "confirmed_findings": p08.get("confirmed") or [],
            "finding_lifecycles": self.store.get_finding_lifecycles(),
            "evidence_references": [{"evidence_id": e["evidence_id"], "finding_id": e.get("finding_id"), "sha256": e.get("sha256"), "file_path": e["file_path"]} for e in ev],
            "execution_status": proj.get("status", "initialized"),
            "approvals": self.store.get_approvals(),
            "tool_logs_count": len(self.store.get_tool_logs()),
            "evidence_count": len(ev),
            "working_snapshot": working_snap,
            # Phase 4.9.1 Project-Isolated Reasoning & Coverage State (never exported to Layer C)
            "dynamic_target_profile": (
                self.store.load_dynamic_target_profile(project_id=proj.get("project_id", ""))
                if hasattr(self.store, "load_dynamic_target_profile")
                else None
            ),
            "structured_hypotheses_v491": (
                self.store.get_structured_hypotheses_v491(project_id=proj.get("project_id", ""))
                if hasattr(self.store, "get_structured_hypotheses_v491")
                else []
            ),
            "standards_coverage_matrix": (
                self.store.get_standards_coverage_matrix(project_id=proj.get("project_id", ""))
                if hasattr(self.store, "get_standards_coverage_matrix")
                else []
            ),
            "reasoning_decision_telemetry": (
                self.store.get_reasoning_decision_telemetry(project_id=proj.get("project_id", ""), limit=50)
                if hasattr(self.store, "get_reasoning_decision_telemetry")
                else []
            ),
        }

    # ---------- Layer C: Global Knowledge Memory (Strictly Anonymized, Zero Client Data) ----------
    @staticmethod
    def _default_knowledge_dict(*, v1_compat: bool = False) -> dict[str, Any]:
        if v1_compat:
            return {
                "schema_version": "1.0",
                "policy": "STRICT_CLIENT_ISOLATION: No domains, IPs, credentials, tokens, or client evidence permitted.",
                "stats": {
                    "assessments_completed": 0,
                    "spa_soft_200_fps_blocked": 0,
                    "confirmed_patterns": {},
                    "effective_techniques": {},
                },
                "reusable_lessons": [
                    "Always baseline /strix-canary-404-check-98765 before reporting HTTP 200 API/BFLA findings to eliminate SPA Soft-200 false positives.",
                    "Never report vulnerabilities solely from server/framework version banners without behavioral or reachability verification.",
                    "Group repeated missing-auth or header weaknesses under one architectural root cause while preserving all affected endpoints.",
                ],
            }
        return {
            "schema_version": "2.0",
            "policy": "STRICT_CLIENT_ISOLATION: No domains, IPs, credentials, tokens, or client evidence permitted.",
            "stats": {
                "assessments_completed": 0,
                "spa_soft_200_fps_blocked": 0,
                "confirmed_patterns": {},
                "effective_techniques": {},
            },
            "performance_priors": {
                "by_methodology": {},
                "by_tech_methodology": {},
                "by_tool": {},
                "by_skill": {},
            },
            "reusable_lessons": [],
        }

    @classmethod
    def _normalize_knowledge_schema(cls, raw: Any, *, v1_compat: bool = False) -> dict[str, Any]:
        if not isinstance(raw, dict):
            return cls._default_knowledge_dict(v1_compat=v1_compat)
        km = dict(raw)
        if not isinstance(km.get("schema_version"), str) or not km["schema_version"].strip():
            km["schema_version"] = "1.0" if v1_compat else "2.0"
        if not isinstance(km.get("policy"), str) or not km["policy"].strip():
            km["policy"] = "STRICT_CLIENT_ISOLATION: No domains, IPs, credentials, tokens, or client evidence permitted."
        st = km.get("stats")
        if not isinstance(st, dict):
            st = {
                "assessments_completed": 0,
                "spa_soft_200_fps_blocked": 0,
                "confirmed_patterns": {},
                "effective_techniques": {},
            }
            km["stats"] = st
        else:
            st["assessments_completed"] = _safe_nonneg_int(st.get("assessments_completed"), 0)
            st["spa_soft_200_fps_blocked"] = _safe_nonneg_int(st.get("spa_soft_200_fps_blocked"), 0)
            if not isinstance(st.get("confirmed_patterns"), dict):
                st["confirmed_patterns"] = {}
            if not isinstance(st.get("effective_techniques"), dict):
                st["effective_techniques"] = {}
            if "verification_totals" in st and not isinstance(st.get("verification_totals"), dict):
                st["verification_totals"] = {"verified": 0, "rejected": 0, "inconclusive": 0}
        if "performance_priors" in km:
            pp = km.get("performance_priors")
            if not isinstance(pp, dict):
                pp = {"by_methodology": {}, "by_tech_methodology": {}, "by_tool": {}, "by_skill": {}}
                km["performance_priors"] = pp
            else:
                for subk in ("by_methodology", "by_tech_methodology", "by_tool", "by_skill"):
                    if not isinstance(pp.get(subk), dict):
                        pp[subk] = {}
        for dict_sec in ("negative_knowledge", "lessons_by_namespace", "technique_effectiveness"):
            if dict_sec in km and not isinstance(km.get(dict_sec), dict):
                km[dict_sec] = {}
        if "reusable_lessons" in km and not isinstance(km.get("reusable_lessons"), list):
            km["reusable_lessons"] = []
        return km

    @classmethod
    def get_process_write_count(cls, memory_path: Path | str | None = None) -> int:
        p = cls._resolve_memory_path(memory_path)
        try:
            key = str(p.resolve())
        except Exception:
            key = str(p)
        return int(_PROCESS_WRITE_COUNTS.get(key, 0))

    @classmethod
    def load_global_knowledge(cls) -> dict[str, Any]:
        p = cls._resolve_memory_path(None)
        if p.is_file():
            raw = cls._read_json_dict_shared(p)
            if isinstance(raw, dict):
                return cls._normalize_knowledge_schema(raw, v1_compat=True)
        return cls._default_knowledge_dict(v1_compat=True)

    @classmethod
    def update_global_knowledge_anonymized(
        cls,
        *,
        confirmed_classes: list[str],
        fp_spa_count: int,
        techniques_used: list[str],
        memory_path: Path | str | None = None,
    ) -> None:
        """Update ONLY anonymized aggregate counters — never writes any target-identifying data."""
        p = cls._resolve_memory_path(memory_path)
        if _is_test_process_writing_prod_memory(p, memory_path):
            return
        with cls._locked_memory_transaction(p, skip_write_if_unchanged=True) as km:
            st = km.setdefault("stats", {})
            st["assessments_completed"] = _safe_nonneg_int(st.get("assessments_completed"), 0) + 1
            st["spa_soft_200_fps_blocked"] = _safe_nonneg_int(st.get("spa_soft_200_fps_blocked"), 0) + _safe_nonneg_int(fp_spa_count, 0)
            cp = st.setdefault("confirmed_patterns", {})
            for c in (confirmed_classes or []):
                safe_c = _sanitize_layer_c_ident(str(c), max_len=48)
                if safe_c:
                    cp[safe_c] = _safe_nonneg_int(cp.get(safe_c), 0) + 1
            et = st.setdefault("effective_techniques", {})
            for t in (techniques_used or []):
                safe_t = _sanitize_layer_c_ident(str(t), max_len=48)
                if safe_t:
                    et[safe_t] = _safe_nonneg_int(et.get(safe_t), 0) + 1
            km["updated_at"] = utc_now()

    @staticmethod
    def _write_temp_unlocked(path: Path, data: dict[str, Any]) -> None:
        import time as _time
        if not isinstance(data, dict):
            raise TypeError("Global knowledge payload must be a JSON object (dict)")
        # Serialize & validate strictly (rejecting NaN/Infinity/unserializable types) BEFORE touching disk
        payload = json.dumps(data, indent=2, allow_nan=False) + "\n"
        path.parent.mkdir(parents=True, exist_ok=True)
        now_s = _time.time()
        for stale in path.parent.glob(".km_*"):
            try:
                if stale.is_file() and (now_s - stale.stat().st_mtime) > 600:
                    stale.unlink(missing_ok=True)
            except OSError:
                pass
        fd, tmp = tempfile.mkstemp(prefix=f".km_{path.name}_", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
            try:
                dfd = os.open(str(path.parent), os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            except OSError:
                pass
            try:
                rkey = str(path.resolve())
            except Exception:
                rkey = str(path)
            with _MEM_LOCKS_GUARD:
                _PROCESS_WRITE_COUNTS[rkey] = _PROCESS_WRITE_COUNTS.get(rkey, 0) + 1
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    @classmethod
    def _atomic_write(cls, path: Path, data: dict[str, Any]) -> None:
        import fcntl
        path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = path.with_suffix(path.suffix + ".lock")
        try:
            resolved_lock = str(lock_path.resolve())
        except Exception:
            resolved_lock = str(lock_path)
        tx_key = (os.getpid(), resolved_lock)
        active_map: dict[tuple[int, str], dict[str, Any]] | None = getattr(_TX_LOCAL, "active_txs", None)
        if active_map and tx_key in active_map:
            cls._write_temp_unlocked(path, data)
            return
        rlock = _get_memory_rlock(resolved_lock)
        with rlock:
            with open(lock_path, "a+", encoding="utf-8") as lfh:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
                try:
                    cls._write_temp_unlocked(path, data)
                finally:
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)

    @classmethod
    @contextlib.contextmanager
    def _locked_memory_transaction(
        cls,
        memory_path: Path | str | None = None,
        *,
        skip_write_if_unchanged: bool = False,
    ) -> Iterator[dict[str, Any]]:
        """
        Concurrency-safe, exception-rollback-safe read-modify-write transaction across
        concurrent OS processes (`multiprocessing`) and threads.
        Holds intra-process fork-safe RLock + exclusive `fcntl.flock` across
        load -> mutate -> validate -> fsync/replace so parallel assessments never
        experience lost-update races or partial reads.
        """
        import fcntl
        p = cls._resolve_memory_path(memory_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        lock_path = p.with_suffix(p.suffix + ".lock")
        try:
            resolved_lock = str(lock_path.resolve())
        except Exception:
            resolved_lock = str(lock_path)
        tx_key = (os.getpid(), resolved_lock)
        active_map: dict[tuple[int, str], dict[str, Any]] | None = getattr(_TX_LOCAL, "active_txs", None)
        if active_map is None:
            active_map = {}
            _TX_LOCAL.active_txs = active_map

        # Fork-safe, thread-local re-entrant savepoint (prevents self-deadlock on nested calls)
        if tx_key in active_map:
            parent_km = active_map[tx_key]
            savepoint = copy.deepcopy(parent_km)
            active_map[tx_key] = savepoint
            try:
                yield savepoint
                if not isinstance(savepoint, dict):
                    raise TypeError("Knowledge memory root must remain a dict")
                json.dumps(savepoint, allow_nan=False)
            except BaseException:
                active_map[tx_key] = parent_km
                raise
            else:
                parent_km.clear()
                parent_km.update(savepoint)
                active_map[tx_key] = parent_km
            return

        rlock = _get_memory_rlock(resolved_lock)
        with rlock:
            with open(lock_path, "a+", encoding="utf-8") as lfh:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
                try:
                    km = cls._load_global_knowledge_unlocked(p)
                    before_snap = json.dumps(km, sort_keys=True, default=str) if skip_write_if_unchanged else ""
                    active_map[tx_key] = km
                    yield km
                    if skip_write_if_unchanged and p.is_file():
                        after_snap = json.dumps(km, sort_keys=True, default=str)
                        if after_snap == before_snap:
                            return
                    cls._write_temp_unlocked(p, km)
                finally:
                    active_map.pop(tx_key, None)
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)

    @classmethod
    def _resolve_memory_path(cls, memory_path: Path | str | None = None) -> Path:
        if memory_path is not None and str(memory_path).strip():
            return Path(memory_path)
        env_p = _get_env_memory_path()
        if env_p:
            return Path(env_p)
        if os.environ.get("STRIX_TEST_MODE", "").strip() == "1":
            return GLOBAL_KNOWLEDGE_PATH.parent / "test_global_knowledge.json"
        return GLOBAL_KNOWLEDGE_PATH

    @classmethod
    def _read_json_dict_shared(cls, p: Path) -> dict[str, Any] | None:
        """Read-only shared-lock JSON loader that never creates lock files or mutates disk."""
        import fcntl
        import time as _time

        if not p.is_file():
            return None
        lock_path = p.with_suffix(p.suffix + ".lock")
        try:
            resolved_lock = str(lock_path.resolve())
        except Exception:
            resolved_lock = str(lock_path)
        tx_key = (os.getpid(), resolved_lock)
        active_map: dict[tuple[int, str], dict[str, Any]] | None = getattr(_TX_LOCAL, "active_txs", None)
        in_tx = bool(active_map and tx_key in active_map)

        for attempt in range(2):
            try:
                if (not in_tx) and lock_path.is_file():
                    rlock = _get_memory_rlock(resolved_lock)
                    with rlock:
                        with open(lock_path, "rb") as lfh:
                            fcntl.flock(lfh.fileno(), fcntl.LOCK_SH)
                            try:
                                raw = p.read_text(encoding="utf-8", errors="ignore")
                            finally:
                                fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)
                else:
                    raw = p.read_text(encoding="utf-8", errors="ignore")
                parsed = json.loads(raw)
                return parsed if isinstance(parsed, dict) else None
            except Exception:
                if attempt == 0:
                    _time.sleep(0.005)
                    continue
                return None
        return None

    @classmethod
    def _load_global_knowledge_unlocked(cls, p: Path) -> dict[str, Any]:
        if p.is_file():
            try:
                parsed = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(parsed, dict):
                    return cls._normalize_knowledge_schema(parsed, v1_compat=False)
            except Exception:
                pass
        return cls._default_knowledge_dict(v1_compat=False)

    @classmethod
    def load_global_knowledge_from(cls, memory_path: Path | str | None = None) -> dict[str, Any]:
        p = cls._resolve_memory_path(memory_path)
        if p.is_file():
            parsed = cls._read_json_dict_shared(p)
            if isinstance(parsed, dict):
                return cls._normalize_knowledge_schema(parsed, v1_compat=False)
        is_default_prod = (
            memory_path is None
            and not _get_env_memory_path()
            and os.environ.get("STRIX_TEST_MODE", "").strip() != "1"
            and p == GLOBAL_KNOWLEDGE_PATH
        )
        if is_default_prod:
            return cls.load_global_knowledge()
        return cls._default_knowledge_dict(v1_compat=False)

    @classmethod
    def record_native_run_learning(
        cls,
        *,
        tech_stack: list[str] | None = None,
        methodology_outcomes: dict[str, dict[str, Any]] | None = None,
        tool_outcomes: dict[str, dict[str, Any]] | None = None,
        skill_outcomes: dict[str, dict[str, Any]] | None = None,
        verification_summary: dict[str, Any] | None = None,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Stage 5 Closed-Loop Learning Writer (Layer C — Strictly Anonymized).
        Updates aggregate methodology, tech×methodology, tool, and skill effectiveness counters
        from verified native run outcomes. NEVER writes domains, IPs, secrets, or client evidence.
        """
        p = cls._resolve_memory_path(memory_path)
        if _is_test_process_writing_prod_memory(p, memory_path):
            return {
                "recorded": False,
                "memory_path": str(p),
                "skipped_test_isolation": True,
                "tech_tokens_recorded": [],
                "methodologies_updated": 0,
                "tools_updated": 0,
                "skills_updated": 0,
                "assessments_completed": 0,
            }
        techs = _sanitize_tech_tokens(tech_stack)
        now_iso = utc_now()
        m_updated = 0
        t_updated = 0
        s_updated = 0

        with cls._locked_memory_transaction(p, skip_write_if_unchanged=True) as km:
            km["schema_version"] = "2.0"
            st = km.setdefault("stats", {})
            st["assessments_completed"] = _safe_nonneg_int(st.get("assessments_completed"), 0) + 1
            priors = km.setdefault("performance_priors", {})
            by_m = priors.setdefault("by_methodology", {})
            by_tm = priors.setdefault("by_tech_methodology", {})
            by_t = priors.setdefault("by_tool", {})
            by_s = priors.setdefault("by_skill", {})

            for raw_mid, mrec in (methodology_outcomes or {}).items():
                mid = _sanitize_layer_c_ident(raw_mid)
                if not mid or not isinstance(mrec, dict):
                    continue
                state = str(mrec.get("state_17") or mrec.get("outcome") or "").upper().strip()
                if state not in ("CONFIRMED", "NOT_CONFIRMED", "EXECUTED", "REJECTED", "FALSE_POSITIVE", "NOT_APPLICABLE", "BLOCKED_CONFIG", "FAILED", "INCONCLUSIVE"):
                    continue
                row = by_m.setdefault(mid, {
                    "attempts": 0, "confirmed_tp": 0, "rejected_fp": 0, "not_confirmed": 0,
                    "not_applicable": 0, "blocked_config": 0, "failed": 0, "avg_duration_ms": 0.0, "last_seen": now_iso,
                })
                row["attempts"] = _safe_nonneg_int(row.get("attempts"), 0) + 1
                if state == "CONFIRMED":
                    row["confirmed_tp"] = _safe_nonneg_int(row.get("confirmed_tp"), 0) + 1
                elif state in ("REJECTED", "FALSE_POSITIVE"):
                    row["rejected_fp"] = _safe_nonneg_int(row.get("rejected_fp"), 0) + 1
                elif state in ("NOT_CONFIRMED", "EXECUTED"):
                    row["not_confirmed"] = _safe_nonneg_int(row.get("not_confirmed"), 0) + 1
                elif state == "NOT_APPLICABLE":
                    row["not_applicable"] = _safe_nonneg_int(row.get("not_applicable"), 0) + 1
                elif state == "BLOCKED_CONFIG":
                    row["blocked_config"] = _safe_nonneg_int(row.get("blocked_config"), 0) + 1
                elif state == "FAILED":
                    row["failed"] = _safe_nonneg_int(row.get("failed"), 0) + 1
                dur = _safe_nonneg_float(mrec.get("duration_ms"), 0.0)
                if dur > 0:
                    prev_a = max(1, row["attempts"] - 1)
                    row["avg_duration_ms"] = round(((_safe_nonneg_float(row.get("avg_duration_ms"), 0.0) * prev_a) + dur) / row["attempts"], 1)
                row["last_seen"] = now_iso
                m_updated += 1

                if state in ("CONFIRMED", "NOT_CONFIRMED", "EXECUTED", "REJECTED", "FALSE_POSITIVE"):
                    for tk in techs[:4]:
                        tkey = f"{tk}::{mid}"
                        trow = by_tm.setdefault(tkey, {"attempts": 0, "confirmed_tp": 0, "rejected_fp": 0, "last_seen": now_iso})
                        trow["attempts"] = _safe_nonneg_int(trow.get("attempts"), 0) + 1
                        if state == "CONFIRMED":
                            trow["confirmed_tp"] = _safe_nonneg_int(trow.get("confirmed_tp"), 0) + 1
                        elif state in ("REJECTED", "FALSE_POSITIVE"):
                            trow["rejected_fp"] = _safe_nonneg_int(trow.get("rejected_fp"), 0) + 1
                        trow["last_seen"] = now_iso

            for raw_tool, trec in (tool_outcomes or {}).items():
                tname = _extract_clean_tool_key(raw_tool)
                if not tname or not isinstance(trec, dict):
                    continue
                row = by_t.setdefault(tname, {
                    "attempts": 0, "evidence_producing": 0, "failures": 0, "timeouts": 0, "avg_duration_ms": 0.0, "last_seen": now_iso,
                })
                raw_att = trec.get("attempts")
                att = max(1, _safe_nonneg_int(raw_att, 1)) if raw_att is None else _safe_nonneg_int(raw_att, 0)
                if att == 0 and raw_att is None:
                    att = 1
                row["attempts"] = _safe_nonneg_int(row.get("attempts"), 0) + att
                row["evidence_producing"] = _safe_nonneg_int(row.get("evidence_producing"), 0) + _safe_nonneg_int(trec.get("evidence_producing"), 0)
                row["failures"] = _safe_nonneg_int(row.get("failures"), 0) + _safe_nonneg_int(trec.get("failures"), 0)
                row["timeouts"] = _safe_nonneg_int(row.get("timeouts"), 0) + _safe_nonneg_int(trec.get("timeouts"), 0)
                dur = _safe_nonneg_float(trec.get("avg_duration_ms"), 0.0)
                if dur > 0:
                    prev_dur = _safe_nonneg_float(row.get("avg_duration_ms"), 0.0)
                    row["avg_duration_ms"] = round((prev_dur + dur) / (2.0 if prev_dur else 1.0), 1)
                row["last_seen"] = now_iso
                t_updated += 1

            for raw_sk, srec in (skill_outcomes or {}).items():
                sk = _sanitize_layer_c_ident(raw_sk, max_len=64, allow_rel_slash=True)
                if not sk or not isinstance(srec, dict):
                    continue
                row = by_s.setdefault(sk, {
                    "loaded": 0, "applied": 0, "evidence_producing": 0, "contributed_to_finding": 0, "last_seen": now_iso,
                })
                row["loaded"] = _safe_nonneg_int(row.get("loaded"), 0) + _safe_nonneg_int(srec.get("loaded"), 0)
                row["applied"] = _safe_nonneg_int(row.get("applied"), 0) + _safe_nonneg_int(srec.get("applied"), 0)
                row["evidence_producing"] = _safe_nonneg_int(row.get("evidence_producing"), 0) + _safe_nonneg_int(srec.get("evidence_producing"), 0)
                row["contributed_to_finding"] = _safe_nonneg_int(row.get("contributed_to_finding"), 0) + _safe_nonneg_int(srec.get("contributed_to_finding"), 0)
                row["last_seen"] = now_iso
                s_updated += 1

            if isinstance(verification_summary, dict):
                vs = st.setdefault("verification_totals", {"verified": 0, "rejected": 0, "inconclusive": 0})
                vs["verified"] = _safe_nonneg_int(vs.get("verified"), 0) + _safe_nonneg_int(verification_summary.get("verified"), 0)
                vs["rejected"] = _safe_nonneg_int(vs.get("rejected"), 0) + _safe_nonneg_int(verification_summary.get("rejected"), 0)
                vs["inconclusive"] = _safe_nonneg_int(vs.get("inconclusive"), 0) + _safe_nonneg_int(verification_summary.get("inconclusive"), 0)

            km["updated_at"] = now_iso
            assessments_total = st["assessments_completed"]

        return {
            "memory_path": str(p),
            "tech_tokens_recorded": techs,
            "methodologies_updated": m_updated,
            "tools_updated": t_updated,
            "skills_updated": s_updated,
            "assessments_completed": assessments_total,
        }

    @classmethod
    def record_incremental_run_learning(
        cls,
        *,
        prior_checkpoint: dict[str, Any] | None = None,
        is_final_termination: bool = False,
        tech_stack: list[str] | None = None,
        methodology_outcomes: dict[str, dict[str, Any]] | None = None,
        tool_outcomes: dict[str, dict[str, Any]] | None = None,
        skill_outcomes: dict[str, dict[str, Any]] | None = None,
        verification_summary: dict[str, Any] | None = None,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Phase 5.4 Crash-Resilient Incremental Delta Learning Writer.
        Flushes ONLY newly observed methodology, tool, skill, and verification deltas since
        `prior_checkpoint`, preventing both mid-scan crash loss (`kill -9` / power loss) AND
        double-counting when the scan later completes cleanly.
        """
        p = cls._resolve_memory_path(memory_path)
        ckpt = copy.deepcopy(prior_checkpoint) if isinstance(prior_checkpoint, dict) else {}
        raw_fm = ckpt.get("flushed_methodologies")
        flushed_m: dict[str, str] = {str(k): str(v).upper().strip() for k, v in (raw_fm.items() if isinstance(raw_fm, dict) else [])}
        raw_fmt = ckpt.get("flushed_methodology_techs")
        flushed_m_techs: dict[str, list[str]] = (
            {str(k): [str(x) for x in v if x][:4] for k, v in raw_fmt.items() if isinstance(v, list)}
            if isinstance(raw_fmt, dict)
            else {}
        )
        raw_ft = ckpt.get("flushed_tools")
        flushed_t: dict[str, dict[str, int]] = dict(raw_ft) if isinstance(raw_ft, dict) else {}
        raw_fs = ckpt.get("flushed_skills")
        flushed_s: dict[str, dict[str, int]] = dict(raw_fs) if isinstance(raw_fs, dict) else {}
        raw_fv = ckpt.get("flushed_verification")
        flushed_v: dict[str, int] = (
            {
                "verified": _safe_nonneg_int(raw_fv.get("verified"), 0),
                "rejected": _safe_nonneg_int(raw_fv.get("rejected"), 0),
                "inconclusive": _safe_nonneg_int(raw_fv.get("inconclusive"), 0),
            }
            if isinstance(raw_fv, dict)
            else {"verified": 0, "rejected": 0, "inconclusive": 0}
        )
        assessment_counted = bool(ckpt.get("assessment_counted", False))
        was_finalized = bool(ckpt.get("finalized", False))

        if _is_test_process_writing_prod_memory(p, memory_path):
            return {
                "recorded": False,
                "memory_path": str(p),
                "skipped_test_isolation": True,
                "checkpoint": ckpt,
                "tech_tokens_recorded": [],
                "methodologies_updated": 0,
                "tools_updated": 0,
                "skills_updated": 0,
                "assessments_completed": 0,
            }

        techs = _sanitize_tech_tokens(tech_stack)
        cur_tm_techs = list(techs[:4])
        now_iso = utc_now()
        state_rank: dict[str, int] = {
            "NOT_APPLICABLE": 1,
            "BLOCKED_CONFIG": 1,
            "FAILED": 1,
            "EXECUTED": 2,
            "INCONCLUSIVE": 3,
            "NOT_CONFIRMED": 3,
            "REJECTED": 4,
            "FALSE_POSITIVE": 4,
            "CONFIRMED": 5,
        }
        active_tm_states = {"CONFIRMED", "NOT_CONFIRMED", "EXECUTED", "REJECTED", "FALSE_POSITIVE"}

        def _state_bucket(st_val: str) -> str:
            if st_val == "CONFIRMED":
                return "confirmed_tp"
            if st_val in ("REJECTED", "FALSE_POSITIVE"):
                return "rejected_fp"
            if st_val in ("NOT_CONFIRMED", "EXECUTED"):
                return "not_confirmed"
            if st_val == "NOT_APPLICABLE":
                return "not_applicable"
            if st_val == "BLOCKED_CONFIG":
                return "blocked_config"
            if st_val == "FAILED":
                return "failed"
            return ""

        # Pre-aggregate colliding sanitized methodology keys (keeping highest-precedence state)
        agg_m: dict[str, tuple[str, float]] = {}
        for raw_mid, mrec in (methodology_outcomes or {}).items():
            mid = _sanitize_layer_c_ident(raw_mid)
            if not mid or not isinstance(mrec, dict):
                continue
            state = str(mrec.get("state_17") or mrec.get("outcome") or "").upper().strip()
            if state not in state_rank:
                continue
            dur = _safe_nonneg_float(mrec.get("duration_ms"), 0.0)
            prev_agg = agg_m.get(mid)
            if prev_agg is None or state_rank[state] > state_rank[prev_agg[0]] or (
                state_rank[state] == state_rank[prev_agg[0]] and state == "CONFIRMED"
            ):
                agg_m[mid] = (state, max(dur, prev_agg[1] if prev_agg else 0.0))
            else:
                agg_m[mid] = (prev_agg[0], max(dur, prev_agg[1]))

        m_deltas: list[tuple[str, str, str, float]] = []
        for mid, (state, dur) in agg_m.items():
            prev_state = flushed_m.get(mid, "")
            if prev_state and prev_state not in state_rank:
                prev_state = ""
            if prev_state == state:
                continue
            if prev_state:
                # Strict monotonic state-transition algebra: never downgrade to a lower-precedence state
                if state_rank[state] < state_rank[prev_state]:
                    continue
                # Skip equivalent-bucket peer alias (`REJECTED` <-> `FALSE_POSITIVE`)
                if (
                    state_rank[state] == state_rank[prev_state]
                    and _state_bucket(state) == _state_bucket(prev_state)
                    and (state in active_tm_states) == (prev_state in active_tm_states)
                ):
                    continue
            m_deltas.append((mid, prev_state, state, dur))

        # Pre-aggregate colliding sanitized tool keys before computing monotonic deltas
        agg_t: dict[str, dict[str, float]] = {}
        for raw_tool, trec in (tool_outcomes or {}).items():
            tname = _extract_clean_tool_key(raw_tool)
            if not tname or not isinstance(trec, dict):
                continue
            slot = agg_t.setdefault(tname, {"att": 0.0, "ev": 0.0, "fail": 0.0, "to": 0.0, "dur": 0.0})
            slot["att"] += _safe_nonneg_int(trec.get("attempts"), 0)
            slot["ev"] += _safe_nonneg_int(trec.get("evidence_producing"), 0)
            slot["fail"] += _safe_nonneg_int(trec.get("failures"), 0)
            slot["to"] += _safe_nonneg_int(trec.get("timeouts"), 0)
            slot["dur"] = max(slot["dur"], _safe_nonneg_float(trec.get("avg_duration_ms"), 0.0))

        t_deltas: list[tuple[str, dict[str, int], float]] = []
        for tname, slot in agg_t.items():
            prev_t = flushed_t.get(tname) if isinstance(flushed_t.get(tname), dict) else {}
            p_att = _safe_nonneg_int(prev_t.get("attempts"), 0)
            p_ev = _safe_nonneg_int(prev_t.get("evidence_producing"), 0)
            p_fail = _safe_nonneg_int(prev_t.get("failures"), 0)
            p_to = _safe_nonneg_int(prev_t.get("timeouts"), 0)
            cur_att = int(slot["att"])
            cur_ev = int(slot["ev"])
            cur_fail = int(slot["fail"])
            cur_to = int(slot["to"])
            d_att = max(0, cur_att - p_att)
            d_ev = max(0, cur_ev - p_ev)
            d_fail = max(0, cur_fail - p_fail)
            d_to = max(0, cur_to - p_to)
            if d_att or d_ev or d_fail or d_to:
                t_deltas.append((
                    tname,
                    {
                        "d_att": d_att, "d_ev": d_ev, "d_fail": d_fail, "d_to": d_to,
                        "cur_att": max(cur_att, p_att),
                        "cur_ev": max(cur_ev, p_ev),
                        "cur_fail": max(cur_fail, p_fail),
                        "cur_to": max(cur_to, p_to),
                    },
                    float(slot["dur"]),
                ))

        # Pre-aggregate colliding sanitized skill keys before computing monotonic deltas
        agg_s: dict[str, dict[str, int]] = {}
        for raw_sk, srec in (skill_outcomes or {}).items():
            sk = _sanitize_layer_c_ident(raw_sk, max_len=64, allow_rel_slash=True)
            if not sk or not isinstance(srec, dict):
                continue
            slot_s = agg_s.setdefault(sk, {"ld": 0, "ap": 0, "ev": 0, "cf": 0})
            slot_s["ld"] += _safe_nonneg_int(srec.get("loaded"), 0)
            slot_s["ap"] += _safe_nonneg_int(srec.get("applied"), 0)
            slot_s["ev"] += _safe_nonneg_int(srec.get("evidence_producing"), 0)
            slot_s["cf"] += _safe_nonneg_int(srec.get("contributed_to_finding"), 0)

        s_deltas: list[tuple[str, dict[str, int]]] = []
        for sk, slot_s in agg_s.items():
            prev_s = flushed_s.get(sk) if isinstance(flushed_s.get(sk), dict) else {}
            p_ld = _safe_nonneg_int(prev_s.get("loaded"), 0)
            p_ap = _safe_nonneg_int(prev_s.get("applied"), 0)
            p_ev = _safe_nonneg_int(prev_s.get("evidence_producing"), 0)
            p_cf = _safe_nonneg_int(prev_s.get("contributed_to_finding"), 0)
            cur_ld, cur_ap, cur_ev, cur_cf = slot_s["ld"], slot_s["ap"], slot_s["ev"], slot_s["cf"]
            d_ld = max(0, cur_ld - p_ld)
            d_ap = max(0, cur_ap - p_ap)
            d_ev = max(0, cur_ev - p_ev)
            d_cf = max(0, cur_cf - p_cf)
            if d_ld or d_ap or d_ev or d_cf:
                s_deltas.append((
                    sk,
                    {
                        "d_ld": d_ld, "d_ap": d_ap, "d_ev": d_ev, "d_cf": d_cf,
                        "cur_ld": max(cur_ld, p_ld),
                        "cur_ap": max(cur_ap, p_ap),
                        "cur_ev": max(cur_ev, p_ev),
                        "cur_cf": max(cur_cf, p_cf),
                    },
                ))

        v_deltas = {"verified": 0, "rejected": 0, "inconclusive": 0}
        if isinstance(verification_summary, dict):
            for vk in ("verified", "rejected", "inconclusive"):
                cur_v = _safe_nonneg_int(verification_summary.get(vk), 0)
                prev_v = _safe_nonneg_int(flushed_v.get(vk), 0)
                if cur_v > prev_v:
                    v_deltas[vk] = cur_v - prev_v

        need_count_on_term = bool(is_final_termination and not assessment_counted and not was_finalized)
        has_any_delta = bool(m_deltas or t_deltas or s_deltas or any(v_deltas.values()) or need_count_on_term)
        if not has_any_delta:
            km_ro = cls.load_global_knowledge_from(p)
            noop_ckpt = {
                "flushed_methodologies": flushed_m,
                "flushed_methodology_techs": flushed_m_techs,
                "flushed_tools": flushed_t,
                "flushed_skills": flushed_s,
                "flushed_verification": flushed_v,
                "assessment_counted": assessment_counted,
                "finalized": bool(is_final_termination or was_finalized),
                "updated_at": str(ckpt.get("updated_at") or now_iso),
            }
            return {
                "recorded": False,
                "finalized": noop_ckpt["finalized"],
                "reason": "no_new_learning_delta",
                "memory_path": str(p),
                "tech_tokens_recorded": techs,
                "methodologies_updated": 0,
                "tools_updated": 0,
                "skills_updated": 0,
                "assessments_completed": _safe_nonneg_int((km_ro.get("stats") or {}).get("assessments_completed"), 0),
                "checkpoint": noop_ckpt,
            }

        with cls._locked_memory_transaction(p, skip_write_if_unchanged=True) as km:
            km["schema_version"] = "2.0"
            st = km.setdefault("stats", {})
            if not assessment_counted and (is_final_termination or m_deltas or t_deltas or s_deltas or any(v_deltas.values())):
                st["assessments_completed"] = _safe_nonneg_int(st.get("assessments_completed"), 0) + 1
                assessment_counted = True
            priors = km.setdefault("performance_priors", {})
            by_m = priors.setdefault("by_methodology", {})
            by_tm = priors.setdefault("by_tech_methodology", {})
            by_t = priors.setdefault("by_tool", {})
            by_s = priors.setdefault("by_skill", {})

            for mid, prev_state, state, dur in m_deltas:
                row = by_m.setdefault(mid, {
                    "attempts": 0, "confirmed_tp": 0, "rejected_fp": 0, "not_confirmed": 0,
                    "not_applicable": 0, "blocked_config": 0, "failed": 0, "avg_duration_ms": 0.0, "last_seen": now_iso,
                })
                if not prev_state:
                    row["attempts"] = _safe_nonneg_int(row.get("attempts"), 0) + 1
                else:
                    old_b = _state_bucket(prev_state)
                    if old_b:
                        row[old_b] = max(0, _safe_nonneg_int(row.get(old_b), 0) - 1)
                new_b = _state_bucket(state)
                if new_b:
                    row[new_b] = _safe_nonneg_int(row.get(new_b), 0) + 1
                if dur > 0 and not prev_state:
                    prev_a = max(1, row["attempts"] - 1)
                    row["avg_duration_ms"] = round(((_safe_nonneg_float(row.get("avg_duration_ms"), 0.0) * prev_a) + dur) / max(1, row["attempts"]), 1)
                row["last_seen"] = now_iso

                # Telescoping tech x methodology update: undo prior active state on prior techs, apply new active state on current techs
                if prev_state in active_tm_states:
                    prev_tm_techs = flushed_m_techs.get(mid) or cur_tm_techs
                    for ptk in prev_tm_techs:
                        ptkey = f"{ptk}::{mid}"
                        ptrow = by_tm.get(ptkey)
                        if isinstance(ptrow, dict):
                            ptrow["attempts"] = max(0, _safe_nonneg_int(ptrow.get("attempts"), 0) - 1)
                            if prev_state == "CONFIRMED":
                                ptrow["confirmed_tp"] = max(0, _safe_nonneg_int(ptrow.get("confirmed_tp"), 0) - 1)
                            elif prev_state in ("REJECTED", "FALSE_POSITIVE"):
                                ptrow["rejected_fp"] = max(0, _safe_nonneg_int(ptrow.get("rejected_fp"), 0) - 1)
                            ptrow["last_seen"] = now_iso

                if state in active_tm_states:
                    for tk in cur_tm_techs:
                        tkey = f"{tk}::{mid}"
                        trow = by_tm.setdefault(tkey, {"attempts": 0, "confirmed_tp": 0, "rejected_fp": 0, "last_seen": now_iso})
                        trow["attempts"] = _safe_nonneg_int(trow.get("attempts"), 0) + 1
                        if state == "CONFIRMED":
                            trow["confirmed_tp"] = _safe_nonneg_int(trow.get("confirmed_tp"), 0) + 1
                        elif state in ("REJECTED", "FALSE_POSITIVE"):
                            trow["rejected_fp"] = _safe_nonneg_int(trow.get("rejected_fp"), 0) + 1
                        trow["last_seen"] = now_iso

                flushed_m[mid] = state
                flushed_m_techs[mid] = list(cur_tm_techs)

            for tname, td, dur in t_deltas:
                row = by_t.setdefault(tname, {
                    "attempts": 0, "evidence_producing": 0, "failures": 0, "timeouts": 0, "avg_duration_ms": 0.0, "last_seen": now_iso,
                })
                row["attempts"] = _safe_nonneg_int(row.get("attempts"), 0) + td["d_att"]
                row["evidence_producing"] = _safe_nonneg_int(row.get("evidence_producing"), 0) + td["d_ev"]
                row["failures"] = _safe_nonneg_int(row.get("failures"), 0) + td["d_fail"]
                row["timeouts"] = _safe_nonneg_int(row.get("timeouts"), 0) + td["d_to"]
                if dur > 0:
                    prev_dur = _safe_nonneg_float(row.get("avg_duration_ms"), 0.0)
                    row["avg_duration_ms"] = round((prev_dur + dur) / (2.0 if prev_dur else 1.0), 1)
                row["last_seen"] = now_iso
                flushed_t[tname] = {
                    "attempts": td["cur_att"],
                    "evidence_producing": td["cur_ev"],
                    "failures": td["cur_fail"],
                    "timeouts": td["cur_to"],
                }

            for sk, sd in s_deltas:
                row = by_s.setdefault(sk, {
                    "loaded": 0, "applied": 0, "evidence_producing": 0, "contributed_to_finding": 0, "last_seen": now_iso,
                })
                row["loaded"] = _safe_nonneg_int(row.get("loaded"), 0) + sd["d_ld"]
                row["applied"] = _safe_nonneg_int(row.get("applied"), 0) + sd["d_ap"]
                row["evidence_producing"] = _safe_nonneg_int(row.get("evidence_producing"), 0) + sd["d_ev"]
                row["contributed_to_finding"] = _safe_nonneg_int(row.get("contributed_to_finding"), 0) + sd["d_cf"]
                row["last_seen"] = now_iso
                flushed_s[sk] = {
                    "loaded": sd["cur_ld"],
                    "applied": sd["cur_ap"],
                    "evidence_producing": sd["cur_ev"],
                    "contributed_to_finding": sd["cur_cf"],
                }

            if any(v_deltas.values()):
                vs = st.setdefault("verification_totals", {"verified": 0, "rejected": 0, "inconclusive": 0})
                for vk, dv in v_deltas.items():
                    if dv > 0:
                        vs[vk] = _safe_nonneg_int(vs.get(vk), 0) + dv
                        flushed_v[vk] = _safe_nonneg_int(flushed_v.get(vk), 0) + dv

            km["updated_at"] = now_iso
            assessments_total = _safe_nonneg_int(st.get("assessments_completed"), 0)

        new_ckpt = {
            "flushed_methodologies": flushed_m,
            "flushed_methodology_techs": flushed_m_techs,
            "flushed_tools": flushed_t,
            "flushed_skills": flushed_s,
            "flushed_verification": flushed_v,
            "assessment_counted": assessment_counted,
            "finalized": bool(is_final_termination or was_finalized),
            "updated_at": now_iso,
        }
        return {
            "recorded": True,
            "incremental_checkpoint": True,
            "finalized": new_ckpt["finalized"],
            "memory_path": str(p),
            "tech_tokens_recorded": techs,
            "methodologies_updated": len(m_deltas),
            "tools_updated": len(t_deltas),
            "skills_updated": len(s_deltas),
            "verification_deltas": v_deltas,
            "assessments_completed": assessments_total,
            "checkpoint": new_ckpt,
        }

    @staticmethod
    def _extract_ttl_days(row: dict[str, Any], default_ttl: float) -> float:
        raw_ttl = row.get("ttl_days")
        if raw_ttl is None or isinstance(raw_ttl, bool):
            return default_ttl
        try:
            f = float(raw_ttl)
            if not math.isfinite(f):
                return 0.0
            return f
        except (TypeError, ValueError, OverflowError):
            return 0.0

    @staticmethod
    def _compute_age_days(
        ts_str: str,
        now_dt: datetime.datetime,
        *,
        fallback_ts: str = "",
        corrupt_age: float = 1e9,
    ) -> float:
        for candidate in (str(ts_str or "").strip(), str(fallback_ts or "").strip()):
            if not candidate:
                continue
            try:
                dt = datetime.datetime.fromisoformat(candidate.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=datetime.timezone.utc)
                return max(0.0, (now_dt - dt).total_seconds() / 86400.0)
            except Exception:
                continue
        if str(ts_str or "").strip() or str(fallback_ts or "").strip():
            return corrupt_age
        return 0.0

    @classmethod
    def get_historical_priors(
        cls,
        *,
        tech_stack: list[str] | None = None,
        min_samples: int = 2,
        half_life_days: float = 30.0,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Stage 5 Historical Retrieval Reader.
        Computes confidence-weighted, time-decayed priority multipliers bounded strictly
        to [0.70, 1.35] so historical outcomes influence ranking without ever blacklisting
        any vulnerability class or dictating certainty.
        """
        km = cls.load_global_knowledge_from(memory_path)
        priors = km.get("performance_priors") or {}
        by_m = priors.get("by_methodology") or {}
        by_tm = priors.get("by_tech_methodology") or {}
        by_t = priors.get("by_tool") or {}
        by_s = priors.get("by_skill") or {}
        techs = _sanitize_tech_tokens(tech_stack)
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        eff_min_samples = max(1, _safe_nonneg_int(min_samples, 2))
        eff_half_life = max(1.0, _safe_nonneg_float(half_life_days, 30.0))

        def _decay(ts_str: str) -> float:
            if not ts_str:
                return 1.0
            age_days = cls._compute_age_days(ts_str, now_dt, corrupt_age=eff_half_life * 10.0)
            return round(0.5 ** (age_days / eff_half_life), 4)

        meth_mults: dict[str, float] = {}
        rationale: dict[str, str] = {}
        for mid, row in by_m.items():
            if not isinstance(row, dict):
                continue
            att = _safe_nonneg_int(row.get("attempts"), 0)
            tp = _safe_nonneg_int(row.get("confirmed_tp"), 0)
            fp = _safe_nonneg_int(row.get("rejected_fp"), 0)
            # Blend tech-specific observations when available (2x weight)
            t_att, t_tp, t_fp = 0, 0, 0
            for tk in techs:
                trow = by_tm.get(f"{tk}::{mid}")
                if isinstance(trow, dict):
                    t_att += _safe_nonneg_int(trow.get("attempts"), 0)
                    t_tp += _safe_nonneg_int(trow.get("confirmed_tp"), 0)
                    t_fp += _safe_nonneg_int(trow.get("rejected_fp"), 0)
            eff_att = att + t_att
            if eff_att < eff_min_samples:
                continue
            # Laplace-smoothed yield minus FP penalty, scaled by confidence & time decay
            yield_rate = (tp + 2 * t_tp + 0.5) / (att + 2 * t_att + 2.0)
            fp_rate = (fp + 2 * t_fp) / max(1.0, float(att + 2 * t_att))
            conf = min(1.0, eff_att / 6.0) * _decay(str(row.get("last_seen") or ""))
            delta = conf * ((yield_rate - 0.25) * 0.70 - fp_rate * 0.35)
            mult = round(max(0.70, min(1.35, 1.0 + delta)), 3)
            if abs(mult - 1.0) >= 0.02:
                meth_mults[mid] = mult
                rationale[mid] = f"hist_prior(att={eff_att}, tp={tp + t_tp}, fp={fp + t_fp}, tech_hits={t_att}) -> x{mult}"

        tool_mults: dict[str, float] = {}
        for tname, row in by_t.items():
            if not isinstance(row, dict):
                continue
            att = _safe_nonneg_int(row.get("attempts"), 0)
            if att < eff_min_samples:
                continue
            ev_p = _safe_nonneg_int(row.get("evidence_producing"), 0)
            fail_to = _safe_nonneg_int(row.get("failures"), 0) + _safe_nonneg_int(row.get("timeouts"), 0)
            conf = min(1.0, att / 5.0) * _decay(str(row.get("last_seen") or ""))
            score = (ev_p / max(1, att)) * 0.35 - (fail_to / max(1, att)) * 0.30
            tool_mults[tname] = round(max(0.70, min(1.30, 1.0 + conf * score)), 3)

        skill_mults: dict[str, float] = {}
        for sk, row in by_s.items():
            if not isinstance(row, dict):
                continue
            ld = _safe_nonneg_int(row.get("loaded"), 0)
            if ld < eff_min_samples:
                continue
            app = _safe_nonneg_int(row.get("applied"), 0)
            fnd = _safe_nonneg_int(row.get("contributed_to_finding"), 0)
            conf = min(1.0, ld / 5.0) * _decay(str(row.get("last_seen") or ""))
            score = (app / max(1, ld)) * 0.20 + (fnd / max(1, ld)) * 0.25 - (0.12 if app == 0 else 0.0)
            skill_mults[sk] = round(max(0.75, min(1.30, 1.0 + conf * score)), 3)

        return {
            "tech_tokens": techs,
            "assessments_seen": _safe_nonneg_int((km.get("stats") or {}).get("assessments_completed"), 0),
            "methodology_multipliers": meth_mults,
            "tool_multipliers": tool_mults,
            "skill_multipliers": skill_mults,
            "rationale": rationale,
        }

    @classmethod
    def record_negative_knowledge(
        cls,
        *,
        pattern_key: str,
        reason_category: str = "disproved_hypothesis",
        tech_stack: list[str] | None = None,
        ttl_days: int = 30,
        target_fingerprint: str = "",
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Phase 4.1 Layer C Strictly Anonymized Negative Knowledge Writer.
        Records ONLY sanitized aggregate disproof / FP pattern counters (never domains,
        IPs, endpoints, secrets, or engagement-specific evidence).
        """
        safe_key = _sanitize_layer_c_ident(pattern_key, max_len=64)
        safe_cat = _sanitize_layer_c_ident(reason_category, max_len=48) or "disproved_hypothesis"
        safe_fp = _sanitize_layer_c_ident(target_fingerprint, max_len=64) if target_fingerprint else ""
        if not safe_key:
            return {"recorded": False, "reason": "invalid_pattern_key"}
        p = cls._resolve_memory_path(memory_path)
        if _is_test_process_writing_prod_memory(p, memory_path):
            return {
                "recorded": False,
                "memory_path": str(p),
                "skipped_test_isolation": True,
                "tech_tokens_recorded": [],
                "methodologies_updated": 0,
                "tools_updated": 0,
                "skills_updated": 0,
                "assessments_completed": 0,
            }
        techs = _sanitize_tech_tokens(tech_stack)
        now_iso = utc_now()
        clamped_ttl = int(max(1, min(180, _safe_nonneg_int(ttl_days, 30) or 1)))
        with cls._locked_memory_transaction(p, skip_write_if_unchanged=True) as km:
            neg = km.setdefault("negative_knowledge", {})
            row = neg.setdefault(safe_key, {
                "pattern_key": safe_key,
                "categories": {},
                "tech_tokens": [],
                "disproved_count": 0,
                "ttl_days": clamped_ttl,
                "target_fingerprint": safe_fp,
                "invalidated": False,
                "first_seen": now_iso,
                "last_seen": now_iso,
                "is_proof": False,
            })
            row["disproved_count"] = _safe_nonneg_int(row.get("disproved_count"), 0) + 1
            row["ttl_days"] = clamped_ttl
            row["invalidated"] = False
            if safe_fp:
                row["target_fingerprint"] = safe_fp
            cats = row.get("categories")
            if not isinstance(cats, dict):
                cats = {}
                row["categories"] = cats
            cats[safe_cat] = _safe_nonneg_int(cats.get(safe_cat), 0) + 1
            existing_techs = list(row.get("tech_tokens") or []) if isinstance(row.get("tech_tokens"), list) else []
            for tk in techs:
                if tk not in existing_techs:
                    existing_techs.append(tk)
            row["tech_tokens"] = existing_techs[:12]
            row["last_seen"] = now_iso
            km["updated_at"] = now_iso
            d_cnt = row["disproved_count"]
            t_toks = list(row["tech_tokens"])
        return {"recorded": True, "pattern_key": safe_key, "disproved_count": d_cnt, "tech_tokens": t_toks}

    @classmethod
    def invalidate_negative_knowledge(
        cls,
        *,
        pattern_key: str = "",
        tech_stack: list[str] | None = None,
        new_target_fingerprint: str = "",
        reason: str = "context_or_target_changed",
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Invalidate Layer C negative knowledge entries when target stack/fingerprint changes."""
        p = cls._resolve_memory_path(memory_path)
        if _is_test_process_writing_prod_memory(p, memory_path):
            return {"invalidated_count": 0, "invalidated_keys": [], "skipped_test_isolation": True}
        safe_key = _sanitize_layer_c_ident(pattern_key, max_len=64) if pattern_key else ""
        safe_fp = _sanitize_layer_c_ident(new_target_fingerprint, max_len=64) if new_target_fingerprint else ""
        want_techs = set(_sanitize_tech_tokens(tech_stack)) if tech_stack else set()
        now_iso = utc_now()
        invalidated_keys: list[str] = []
        with cls._locked_memory_transaction(p, skip_write_if_unchanged=True) as km:
            neg = km.get("negative_knowledge") or {}
            for k, row in neg.items():
                if not isinstance(row, dict) or row.get("invalidated"):
                    continue
                match = False
                if safe_key and k == safe_key:
                    match = True
                elif safe_fp and row.get("target_fingerprint") and row.get("target_fingerprint") != safe_fp:
                    match = True
                elif want_techs and (want_techs & set(row.get("tech_tokens") or [])):
                    match = True
                if match:
                    row["invalidated"] = True
                    row["invalidated_at"] = now_iso
                    row["invalidation_reason"] = _sanitize_layer_c_ident(reason, max_len=64) or "context_changed"
                    invalidated_keys.append(k)
            if invalidated_keys:
                km["updated_at"] = now_iso
        return {"invalidated_count": len(invalidated_keys), "invalidated_keys": invalidated_keys}

    @classmethod
    def get_negative_knowledge(
        cls,
        *,
        tech_stack: list[str] | None = None,
        current_target_fingerprint: str = "",
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Read fresh, non-invalidated Layer C negative knowledge patterns."""
        km = cls.load_global_knowledge_from(memory_path)
        neg = km.get("negative_knowledge") or {}
        want_techs = set(_sanitize_tech_tokens(tech_stack)) if tech_stack else set()
        safe_fp = _sanitize_layer_c_ident(current_target_fingerprint, max_len=64) if current_target_fingerprint else ""
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        fresh: dict[str, dict[str, Any]] = {}
        for k, row in neg.items():
            if not isinstance(row, dict) or row.get("invalidated"):
                continue
            if safe_fp and row.get("target_fingerprint") and row.get("target_fingerprint") != safe_fp:
                continue
            ttl = cls._extract_ttl_days(row, 30.0)
            if ttl <= 0.0:
                continue
            age_days = cls._compute_age_days(
                str(row.get("last_seen") or ""),
                now_dt,
                fallback_ts=str(row.get("first_seen") or ""),
            )
            if age_days > ttl:
                continue
            if want_techs and row.get("tech_tokens") and not (want_techs & set(row.get("tech_tokens") or [])):
                continue
            fresh[k] = {**row, "age_days": round(age_days, 2)}
        return {"count": len(fresh), "patterns": fresh}

    # ---- Phase 4.4.4: 6-Namespace Reusable Lesson Store & Technique Effectiveness ----
    LESSON_NAMESPACES_6: tuple[str, ...] = (
        "general_security",
        "technology_specific",
        "methodology_specific",
        "engagement_specific",
        "target_specific",
        "verified_evidence",
    )
    _GLOBAL_REUSABLE_NAMESPACES = {"general_security", "technology_specific", "methodology_specific"}
    _SCOPED_ISOLATED_NAMESPACES = ("engagement_specific", "target_specific", "verified_evidence")

    @classmethod
    def record_reusable_lesson(
        cls,
        *,
        namespace: str,
        lesson_key: str,
        vuln_class: str,
        recommended_technique: str,
        rationale: str,
        technologies: list[str] | None = None,
        engagement_id: str = "",
        confidence: float = 0.75,
        provenance: str = "",
        verified: bool = True,
        ttl_days: int = 60,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Persist a structured investigation lesson separated across 6 namespaces.
        Strictly isolates `engagement_specific`, `target_specific`, and `verified_evidence`
        from global cross-engagement retrieval so engagement data NEVER leaks.
        Phase 4.8 + 5.4: Blocks unverified/speculative conclusions, runs inside an atomic
        flock transaction, sanitizes client artifacts across all 6 namespaces, merges duplicate
        `(vuln_class, recommended_technique)` signatures within global and per-engagement scopes,
        and increments `reuse_count` when re-observed.
        """
        prov_low = str(provenance or "").strip().lower()
        if not _is_truthy_verified_flag(verified) or any(tok in prov_low for tok in _UNVERIFIED_PROVENANCE_TOKENS):
            return {
                "recorded": False,
                "reason": "unverified_conclusion_blocked",
                "namespace": str(namespace or "general_security").strip().lower(),
                "verified": False,
            }
        ns = str(namespace or "general_security").strip().lower()
        if ns not in cls.LESSON_NAMESPACES_6:
            ns = "general_security"
        safe_key = _sanitize_layer_c_ident(lesson_key, max_len=64)
        safe_vc = _sanitize_layer_c_ident(vuln_class, max_len=48)
        safe_techs = _sanitize_tech_tokens(technologies)
        if not safe_key or not safe_vc:
            return {"recorded": False, "reason": "invalid_lesson_key" if not safe_key else "invalid_vuln_class"}
        norm_eng_id = _normalize_engagement_id(engagement_id) if ns not in cls._GLOBAL_REUSABLE_NAMESPACES else ""
        if ns not in cls._GLOBAL_REUSABLE_NAMESPACES and not norm_eng_id:
            return {"recorded": False, "reason": "missing_engagement_id_for_scoped_namespace", "namespace": ns}
        p = cls._resolve_memory_path(memory_path)
        if _is_test_process_writing_prod_memory(p, memory_path):
            return {
                "recorded": False,
                "memory_path": str(p),
                "skipped_test_isolation": True,
                "tech_tokens_recorded": [],
                "methodologies_updated": 0,
                "tools_updated": 0,
                "skills_updated": 0,
                "assessments_completed": 0,
            }
        # Always anonymize free-text fields across ALL 6 namespaces before persisting to global Layer C file
        clean_tech = _sanitize_free_text_anonymized(recommended_technique, max_len=120)
        clean_rat = _sanitize_free_text_anonymized(rationale, max_len=280)
        if not clean_tech:
            return {"recorded": False, "reason": "empty_recommended_technique"}
        now_iso = utc_now()
        entry_id = f"{norm_eng_id}:{safe_key}" if ns not in cls._GLOBAL_REUSABLE_NAMESPACES else safe_key
        sig_target = f"{safe_vc}|{clean_tech.lower().strip()}"
        safe_conf = min(1.0, max(0.0, _safe_nonneg_float(confidence, 0.75)))
        clamped_ttl = int(max(1, min(365, _safe_nonneg_int(ttl_days, 60) or 1)))

        with cls._locked_memory_transaction(p, skip_write_if_unchanged=True) as km:
            store_map = km.setdefault("lessons_by_namespace", {})
            # Prevent duplicate signatures across global namespaces OR within the same engagement's scoped namespaces
            if ns in cls._GLOBAL_REUSABLE_NAMESPACES:
                found_dup = False
                for g_ns in ("general_security", "technology_specific", "methodology_specific"):
                    g_bkt = store_map.get(g_ns) or {}
                    if not isinstance(g_bkt, dict):
                        continue
                    for ex_id, ex_row in list(g_bkt.items()):
                        if isinstance(ex_row, dict) and f"{ex_row.get('vuln_class','')}|{str(ex_row.get('recommended_technique','')).lower().strip()}" == sig_target:
                            ns = g_ns
                            entry_id = ex_id
                            found_dup = True
                            break
                    if found_dup:
                        break
            else:
                found_scoped_dup = False
                for s_ns in cls._SCOPED_ISOLATED_NAMESPACES:
                    s_bkt = store_map.get(s_ns) or {}
                    if not isinstance(s_bkt, dict):
                        continue
                    for ex_id, ex_row in list(s_bkt.items()):
                        if (
                            isinstance(ex_row, dict)
                            and str(ex_row.get("engagement_id") or "") == norm_eng_id
                            and f"{ex_row.get('vuln_class','')}|{str(ex_row.get('recommended_technique','')).lower().strip()}" == sig_target
                        ):
                            ns = s_ns
                            entry_id = ex_id
                            found_scoped_dup = True
                            break
                    if found_scoped_dup:
                        break

            ns_bucket = store_map.setdefault(ns, {})
            if not isinstance(ns_bucket, dict):
                ns_bucket = {}
                store_map[ns] = ns_bucket
            prev = ns_bucket.get(entry_id) if isinstance(ns_bucket.get(entry_id), dict) else {}
            merged_techs = list(dict.fromkeys(list(prev.get("technologies") or []) + safe_techs))[:12]
            prev_reuse = _safe_nonneg_int(prev.get("reuse_count"), 0)
            new_reuse = (prev_reuse + 1) if prev else 0
            prev_conf = _safe_nonneg_float(prev.get("confidence"), 0.0)
            ns_bucket[entry_id] = {
                "lesson_id": entry_id,
                "namespace": ns,
                "vuln_class": safe_vc,
                "recommended_technique": clean_tech,
                "rationale": clean_rat,
                "technologies": merged_techs,
                "engagement_id": norm_eng_id if ns not in cls._GLOBAL_REUSABLE_NAMESPACES else "",
                "confidence": round(max(prev_conf, safe_conf), 3),
                "provenance": _sanitize_free_text_anonymized(provenance, max_len=120),
                "verified": True,
                "reuse_count": new_reuse,
                "ttl_days": clamped_ttl,
                "created_at": str(prev.get("created_at") or now_iso),
                "updated_at": now_iso,
            }
            km["updated_at"] = now_iso
        return {
            "recorded": True,
            "lesson_id": entry_id,
            "namespace": ns,
            "reuse_count": new_reuse,
            "reusable_globally": ns in cls._GLOBAL_REUSABLE_NAMESPACES,
        }

    @classmethod
    def retrieve_reusable_lessons(
        cls,
        *,
        technologies: list[str] | None = None,
        vuln_classes: list[str] | None = None,
        engagement_id: str = "",
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Retrieve fresh reusable lessons while STRICTLY blocking engagement-specific
        lessons from unrelated engagements.
        """
        km = cls.load_global_knowledge_from(memory_path)
        store_map = km.get("lessons_by_namespace") or {}
        want_techs = set(_sanitize_tech_tokens(technologies)) if technologies is not None else set()
        want_vcs: set[str] = set()
        for v in (vuln_classes or []):
            if not v:
                continue
            sv = _sanitize_layer_c_ident(str(v), max_len=48) or _sanitize_ident(str(v), max_len=48)
            if sv:
                want_vcs.add(sv)
            canon_vc, _, _ = _canonicalize_vuln_class_and_technique(methodology_id=str(v), category=str(v))
            if canon_vc in _CANONICAL_VULN_PLAYBOOKS:
                want_vcs.add(canon_vc)
        norm_eng_id = _normalize_engagement_id(engagement_id)
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        matched: list[dict[str, Any]] = []
        blocked_cross_engagement = 0

        for ns, bucket in store_map.items():
            if not isinstance(bucket, dict):
                continue
            for row in bucket.values():
                if not isinstance(row, dict):
                    continue
                if "verified" in row and not _is_truthy_verified_flag(row.get("verified")):
                    continue
                prov_low = str(row.get("provenance") or "").lower()
                if any(tok in prov_low for tok in _UNVERIFIED_PROVENANCE_TOKENS):
                    continue
                if ns not in cls._GLOBAL_REUSABLE_NAMESPACES:
                    row_eng = _normalize_engagement_id(str(row.get("engagement_id") or ""))
                    if not norm_eng_id or not row_eng or row_eng != norm_eng_id:
                        blocked_cross_engagement += 1
                        continue
                ttl = cls._extract_ttl_days(row, 60.0)
                if ttl <= 0.0:
                    continue
                age_days = cls._compute_age_days(
                    str(row.get("updated_at") or ""),
                    now_dt,
                    fallback_ts=str(row.get("created_at") or ""),
                )
                if age_days > ttl:
                    continue
                row_techs = set(row.get("technologies") or []) if isinstance(row.get("technologies"), list) else set()
                tech_overlap = len(want_techs & row_techs) if want_techs else 0
                row_vc = str(row.get("vuln_class") or "")
                vc_match = False
                if want_vcs:
                    if row_vc in want_vcs:
                        vc_match = True
                    else:
                        row_canon, _, _ = _canonicalize_vuln_class_and_technique(category=row_vc)
                        if row_canon in _CANONICAL_VULN_PLAYBOOKS and row_canon in want_vcs:
                            vc_match = True
                if (want_techs or want_vcs) and not (tech_overlap > 0 or vc_match):
                    continue
                freshness = max(0.2, 1.0 - (age_days / max(1.0, ttl)))
                reuse_bonus = min(0.15, 0.03 * _safe_nonneg_int(row.get("reuse_count"), 0))
                conf_val = min(1.0, max(0.0, _safe_nonneg_float(row.get("confidence"), 0.5)))
                rank_score = round(conf_val * freshness + (0.25 if vc_match else 0.0) + (0.15 * tech_overlap) + reuse_bonus, 3)
                safe_row = {
                    **row,
                    "recommended_technique": _sanitize_free_text_anonymized(str(row.get("recommended_technique") or ""), max_len=120),
                    "rationale": _sanitize_free_text_anonymized(str(row.get("rationale") or ""), max_len=280),
                    "rank_score": rank_score,
                    "age_days": round(age_days, 2),
                }
                matched.append(safe_row)

        matched.sort(key=lambda x: (-x["rank_score"], str(x.get("lesson_id") or "")))
        return {
            "count": len(matched),
            "blocked_cross_engagement_leaks": blocked_cross_engagement,
            "lessons": matched[:20],
        }

    @classmethod
    def record_technique_outcome(
        cls,
        *,
        technique: str,
        technology: str = "",
        confirmed: bool = False,
        false_positive: bool = False,
        duration_ms: float = 0.0,
        failure_reason: str = "",
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Track anonymized per-technique effectiveness (precision, FP rate, time to evidence)."""
        safe_t = _sanitize_layer_c_ident(technique, max_len=64)
        if not safe_t:
            return {"recorded": False}
        p = cls._resolve_memory_path(memory_path)
        if _is_test_process_writing_prod_memory(p, memory_path):
            return {
                "recorded": False,
                "memory_path": str(p),
                "skipped_test_isolation": True,
                "tech_tokens_recorded": [],
                "methodologies_updated": 0,
                "tools_updated": 0,
                "skills_updated": 0,
                "assessments_completed": 0,
            }
        with cls._locked_memory_transaction(p, skip_write_if_unchanged=True) as km:
            te = km.setdefault("technique_effectiveness", {})
            row = te.setdefault(safe_t, {
                "technique": safe_t,
                "runs": 0,
                "confirmed": 0,
                "false_positives": 0,
                "total_duration_ms": 0.0,
                "technologies": [],
                "failure_reasons": {},
            })
            row["runs"] = _safe_nonneg_int(row.get("runs"), 0) + 1
            if confirmed:
                row["confirmed"] = _safe_nonneg_int(row.get("confirmed"), 0) + 1
            if false_positive:
                row["false_positives"] = _safe_nonneg_int(row.get("false_positives"), 0) + 1
            row["total_duration_ms"] = round(_safe_nonneg_float(row.get("total_duration_ms"), 0.0) + _safe_nonneg_float(duration_ms, 0.0), 2)
            if technology:
                if not isinstance(row.get("technologies"), list):
                    row["technologies"] = []
                for tk in _sanitize_tech_tokens([technology]):
                    if tk not in row["technologies"]:
                        row["technologies"].append(tk)
            if failure_reason:
                if not isinstance(row.get("failure_reasons"), dict):
                    row["failure_reasons"] = {}
                fk = _sanitize_layer_c_ident(failure_reason, max_len=48) or "other"
                row["failure_reasons"][fk] = _safe_nonneg_int(row["failure_reasons"].get(fk), 0) + 1
            row["precision"] = round(row["confirmed"] / max(1, row["confirmed"] + row["false_positives"]), 3)
            row["fp_rate"] = round(row["false_positives"] / max(1, row["runs"]), 3)
            row["avg_duration_ms"] = round(row["total_duration_ms"] / max(1, row["runs"]), 2)
            km["updated_at"] = utc_now()
            out_row = dict(row)
        return out_row

    @staticmethod
    def _is_genuinely_verified_finding(f: dict[str, Any]) -> bool:
        """
        Strict AG-12 verification gate for finding synthesis.
        Blocks stringified falsy bypasses (`"independent_verified": "false"`), explicit negative
        flags (`false_positive=True`, `ag12_gate_rejection_reasons`), unverified/candidate/inconclusive
        lifecycle states, and speculative model guesses.
        """
        if _is_truthy_verified_flag(f.get("false_positive")) or _is_truthy_verified_flag(f.get("rejected")) or _is_truthy_verified_flag(f.get("speculative")):
            return False
        if f.get("ag12_gate_rejection_reasons"):
            return False
        if "independent_verified" in f and _is_explicit_negative_verified_flag(f.get("independent_verified")):
            return False
        for state_field in ("lifecycle_state", "verification_state", "validation_status", "classification", "status"):
            raw_st = str(f.get(state_field) or "").strip().lower().replace(" ", "_")
            if raw_st and raw_st in _DISQUALIFYING_FINDING_STATES:
                return False
        for prov_field in ("provenance", "source", "confidence_label"):
            p_low = str(f.get(prov_field) or "").strip().lower()
            if p_low and any(tok in p_low for tok in _UNVERIFIED_PROVENANCE_TOKENS):
                return False
        has_indep = _is_truthy_verified_flag(f.get("independent_verified"))
        has_conf_status = (
            str(f.get("validation_status") or "").strip().lower() == "confirmed"
            or str(f.get("classification") or "").strip().upper() == "CONFIRMED"
            or str(f.get("lifecycle_state") or "").strip().upper() == "CONFIRMED"
        )
        return bool(has_indep or has_conf_status)

    @staticmethod
    def _anonymized_surface_bucket(raw_endpoint: Any) -> str:
        """
        Map an endpoint or URL onto a strictly whitelisted generic surface token (`api`, `graphql`,
        `admin`, `root`, etc.) or an irreversible 8-hex SHA-256 surface digest so custom tenant
        slugs, hostnames, query tokens, and numeric object IDs NEVER enter Layer C JSON.
        """
        raw = _unquote_up_to_twice(str(raw_endpoint or "/").strip())
        if not raw or raw == "/":
            return "root"
        # Strip scheme/netloc/query/fragment cleanly
        if "://" in raw or raw.startswith("//"):
            parsed = urllib.parse.urlsplit(raw if "://" in raw else f"https:{raw}")
            path = parsed.path or "/"
        else:
            path = urllib.parse.urlsplit(raw).path or "/"
            # Strip bare host prefix if caller omitted scheme (e.g. `privbank.bank/api/v2`)
            segs_raw = [s for s in path.strip("/").split("/") if s]
            if segs_raw and ("<HOST>" in _redact_hostnames(segs_raw[0]) or "<IP>" in _redact_ipv6_addresses(segs_raw[0]) or re.match(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?$", segs_raw[0])):
                path = "/" + "/".join(segs_raw[1:])
        segs = [s.strip().lower() for s in path.strip("/").split("/") if s.strip()]
        if not segs:
            return "root"
        if segs[0] in _GENERIC_SURFACE_BUCKETS:
            return segs[0]
        # Anonymize non-generic route segment deterministically
        norm_first = re.sub(r"\d+", "{id}", segs[0])
        return "surf_" + hashlib.sha256(norm_first.encode("utf-8")).hexdigest()[:8]

    @classmethod
    def synthesize_lessons_from_verified_findings(
        cls,
        *,
        confirmed_findings: list[dict[str, Any]] | None = None,
        rejected_findings: list[dict[str, Any]] | None = None,
        tech_stack: list[str] | None = None,
        engagement_id: str = "",
        prior_synthesized_ids: list[str] | None = None,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Phase 5.4 Closed-Loop Verified Finding Synthesizer.
        Automatically populates `lessons_by_namespace`, `technique_effectiveness`, and
        `negative_knowledge` from independently verified (`AG-12`) findings and rejected
        false positives while guaranteeing ZERO cross-client leakage (all global entries use
        canonical whitelisted playbooks + sanitized tech/CWE/methodology tokens).
        """
        p = cls._resolve_memory_path(memory_path)
        already = {str(x) for x in (prior_synthesized_ids or []) if x}
        if _is_test_process_writing_prod_memory(p, memory_path):
            return {
                "recorded": False,
                "skipped_test_isolation": True,
                "lessons_recorded": 0,
                "negative_patterns_recorded": 0,
                "technique_outcomes_recorded": 0,
                "synthesized_ids": sorted(already),
            }

        techs = _sanitize_tech_tokens(tech_stack)
        primary_tech = techs[0] if techs else "http_web"
        norm_eng_id = _normalize_engagement_id(engagement_id)
        lessons_recorded = 0
        neg_recorded = 0
        tech_out_recorded = 0

        for idx, f in enumerate(confirmed_findings or []):
            if not isinstance(f, dict):
                continue
            raw_fid = str(f.get("id") or f.get("finding_id") or f.get("vuln_id") or "")
            safe_fid = _sanitize_layer_c_ident(raw_fid, max_len=48)
            if not safe_fid:
                safe_fid = "CF-" + hashlib.sha256(
                    f"{raw_fid}|{f.get('title','')}|{f.get('endpoint','')}|{f.get('cwe','')}|{idx}".encode("utf-8")
                ).hexdigest()[:12]
            synth_tag = f"CONF:{safe_fid}"
            if synth_tag in already or (raw_fid and f"CONF:{raw_fid}" in already):
                continue
            if not cls._is_genuinely_verified_finding(f):
                continue

            cwe = str(f.get("cwe") or "")
            mid = str(f.get("methodology_id") or "")
            cat = str(f.get("category") or f.get("vulnerability_type") or "")
            title = str(f.get("title") or "")
            vc, rec_tech, generic_rat = _canonicalize_vuln_class_and_technique(
                cwe=cwe, category=cat, methodology_id=mid, title=title
            )
            safe_mid = _sanitize_layer_c_ident(mid, max_len=48)
            safe_cwe = _sanitize_layer_c_ident(cwe, max_len=24)
            has_specific_tech = any(t != "http_web" for t in techs)
            ns = "technology_specific" if has_specific_tech else ("methodology_specific" if safe_mid else "general_security")
            lkey = f"auto_{vc}"
            res_g = cls.record_reusable_lesson(
                namespace=ns,
                lesson_key=lkey,
                vuln_class=vc,
                recommended_technique=rec_tech,
                rationale=generic_rat,
                technologies=techs,
                confidence=0.88 if _is_truthy_verified_flag(f.get("independent_verified")) else 0.80,
                provenance="ag12_verified_finding_synthesis",
                verified=True,
                ttl_days=90,
                memory_path=p,
            )
            if res_g.get("recorded"):
                lessons_recorded += 1

            # Also record engagement-isolated recall entry (anonymized surface bucket, never visible to other clients)
            if norm_eng_id:
                ep_hint = cls._anonymized_surface_bucket(f.get("endpoint"))
                eng_hash = hashlib.sha256(norm_eng_id.encode("utf-8")).hexdigest()[:10]
                cls.record_reusable_lesson(
                    namespace="verified_evidence",
                    lesson_key=f"eng_{vc}_{ep_hint}",
                    vuln_class=vc,
                    recommended_technique=f"engagement_regression_reverify_{eng_hash}_{vc}_{ep_hint}",
                    rationale=f"Previously confirmed {vc} within this authorized engagement; verify remediation regression on re-scan.",
                    technologies=techs,
                    engagement_id=norm_eng_id,
                    confidence=0.92,
                    provenance="ag12_verified_engagement_record",
                    verified=True,
                    ttl_days=120,
                    memory_path=p,
                )

            t_key = safe_mid or safe_cwe or vc
            cls.record_technique_outcome(
                technique=t_key,
                technology=primary_tech,
                confirmed=True,
                false_positive=False,
                memory_path=p,
            )
            tech_out_recorded += 1
            already.add(synth_tag)

        for idx, rf in enumerate(rejected_findings or []):
            if not isinstance(rf, dict):
                continue
            raw_rfid = str(rf.get("id") or rf.get("finding_id") or rf.get("vuln_id") or "")
            safe_rfid = _sanitize_layer_c_ident(raw_rfid, max_len=48)
            if not safe_rfid:
                safe_rfid = "RJ-" + hashlib.sha256(
                    f"{raw_rfid}|{rf.get('title','')}|{rf.get('endpoint','')}|{rf.get('cwe','')}|{idx}".encode("utf-8")
                ).hexdigest()[:12]
            synth_tag = f"REJ:{safe_rfid}"
            if synth_tag in already or (raw_rfid and f"REJ:{raw_rfid}" in already):
                continue
            cwe = str(rf.get("cwe") or "")
            mid = str(rf.get("methodology_id") or "")
            cat = str(rf.get("category") or rf.get("vulnerability_type") or "")
            title = str(rf.get("title") or "")
            vc, _, _ = _canonicalize_vuln_class_and_technique(
                cwe=cwe, category=cat, methodology_id=mid, title=title
            )
            safe_mid = _sanitize_layer_c_ident(mid, max_len=64)
            safe_cwe = _sanitize_layer_c_ident(cwe, max_len=24)
            pat_key = safe_mid or vc
            reason_raw = str(rf.get("rejection_reason") or rf.get("false_positive_reason") or rf.get("validation_notes") or "ag12_rejected_fp").lower()
            if "soft" in reason_raw or "200" in reason_raw or "spa" in reason_raw:
                rcat = "spa_soft_200_fp"
            elif "public" in reason_raw:
                rcat = "intentionally_public_surface"
            elif "benign" in reason_raw or "control" in reason_raw:
                rcat = "matches_benign_control"
            else:
                rcat = "ag12_rejected_false_positive"

            n_res = cls.record_negative_knowledge(
                pattern_key=pat_key,
                reason_category=rcat,
                tech_stack=techs,
                ttl_days=30,
                memory_path=p,
            )
            if n_res.get("recorded"):
                neg_recorded += 1
            cls.record_technique_outcome(
                technique=safe_mid or safe_cwe or vc,
                technology=primary_tech,
                confirmed=False,
                false_positive=True,
                failure_reason=rcat,
                memory_path=p,
            )
            tech_out_recorded += 1
            already.add(synth_tag)

        return {
            "recorded": bool(lessons_recorded or neg_recorded or tech_out_recorded),
            "lessons_recorded": lessons_recorded,
            "negative_patterns_recorded": neg_recorded,
            "technique_outcomes_recorded": tech_out_recorded,
            "synthesized_ids": sorted(already),
        }

    @classmethod
    def build_historical_intelligence_digest(
        cls,
        *,
        tech_stack: list[str] | None = None,
        engagement_id: str = "",
        max_items: int = 4,
        memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Phase 5.4 Read-Path Intelligence Digest Builder.
        Produces a compact, token-efficient (<600 chars) anonymized historical summary
        combining boosted methodologies, high-yield tools, verified reusable lessons,
        and active FP/negative-knowledge warnings for a target's detected technology stack.
        """
        eff_max = min(10, _safe_nonneg_int(max_items, 4))
        priors = cls.get_historical_priors(tech_stack=tech_stack, memory_path=memory_path)
        lessons_pack = cls.retrieve_reusable_lessons(
            technologies=tech_stack,
            engagement_id=engagement_id,
            memory_path=memory_path,
        )
        neg_pack = cls.get_negative_knowledge(tech_stack=tech_stack, memory_path=memory_path)

        m_mults = priors.get("methodology_multipliers") or {}
        t_mults = priors.get("tool_multipliers") or {}
        boosted_m = sorted(
            [(m, v) for m, v in m_mults.items() if v >= 1.04],
            key=lambda x: (-x[1], x[0]),
        )[:eff_max]
        moderated_m = sorted(
            [(m, v) for m, v in m_mults.items() if v <= 0.92],
            key=lambda x: (x[1], x[0]),
        )[:eff_max]
        boosted_tools = sorted(
            [(t, v) for t, v in t_mults.items() if v >= 1.03 and t not in ("exec_command", "call_mcp", "agent_finish", "record_coverage")],
            key=lambda x: (-x[1], x[0]),
        )[:eff_max]
        top_lessons = [
            {
                "vuln_class": _sanitize_free_text_anonymized(str(l.get("vuln_class") or ""), max_len=48),
                "recommended_technique": _sanitize_free_text_anonymized(str(l.get("recommended_technique") or ""), max_len=120),
                "namespace": l.get("namespace"),
                "confidence": l.get("confidence"),
            }
            for l in (lessons_pack.get("lessons") or [])[:eff_max]
        ]
        fp_warnings = []
        for k, v in sorted(
            (neg_pack.get("patterns") or {}).items(),
            key=lambda kv: (-_safe_nonneg_int((kv[1] or {}).get("disproved_count"), 0), str(kv[0])),
        )[:eff_max]:
            if not isinstance(v, dict):
                continue
            d_cnt = _safe_nonneg_int(v.get("disproved_count"), 0)
            if d_cnt < 1:
                continue
            cats = v.get("categories") if isinstance(v.get("categories"), dict) else {}
            top_reason = max(
                cats.items(),
                key=lambda kv: (_safe_nonneg_int(kv[1], 0), str(kv[0])),
                default=("disproved_hypothesis", 0),
            )[0]
            fp_warnings.append({
                "pattern_key": _sanitize_free_text_anonymized(str(k), max_len=64),
                "disproved_count": d_cnt,
                "top_reason": _sanitize_free_text_anonymized(str(top_reason), max_len=48),
            })

        md_lines: list[str] = []
        assessments_seen = _safe_nonneg_int(priors.get("assessments_seen"), 0)
        if boosted_m or top_lessons or fp_warnings or boosted_tools:
            tech_lbl = ", ".join((priors.get("tech_tokens") or ["http_web"])[:4])
            runs_lbl = f"{assessments_seen} prior runs" if assessments_seen > 0 else "verified lessons"
            md_lines.append(f"## Cross-Scan Learned Intelligence (Layer C — {runs_lbl} | Stack: `{tech_lbl}`)")
            if boosted_m:
                md_lines.append("- **High-Yield Methodologies on Stack:** " + ", ".join(f"`{m}` (`x{v}`)" for m, v in boosted_m[:3]))
            if boosted_tools:
                md_lines.append("- **High-Yield Tools:** " + ", ".join(f"`{t}` (`x{v}`)" for t, v in boosted_tools[:3]))
            if top_lessons:
                md_lines.append("- **Verified Playbooks:** " + "; ".join(f"`{l['vuln_class']}` → `{str(l['recommended_technique'])[:64]}`" for l in top_lessons[:3]))
            if fp_warnings:
                md_lines.append("- **Historical FP / Disproof Guards (Verify Differential Controls):** " + ", ".join(
                    f"`{w['pattern_key']}` ({w['disproved_count']}x `{w['top_reason']}`)" for w in fp_warnings[:3]
                ))
            md_lines.append("")

        return {
            "assessments_seen": assessments_seen,
            "tech_tokens": priors.get("tech_tokens") or [],
            "boosted_methodologies": [{"methodology_id": m, "multiplier": v} for m, v in boosted_m],
            "moderated_methodologies": [{"methodology_id": m, "multiplier": v} for m, v in moderated_m],
            "boosted_tools": [{"tool": t, "multiplier": v} for t, v in boosted_tools],
            "reusable_lessons": top_lessons,
            "fp_warnings": fp_warnings,
            "brief_lines": md_lines,
        }

    @staticmethod
    def _detect_client_leak_reason(raw_val: Any, *, allow_canary: bool = True) -> str:
        """
        Inspect a persisted Layer C key/value string for unredacted client-identifying data
        (URLs, custom/standard-TLD hostnames, IPv4/IPv6, emails/credentials, secrets/tokens,
        CTF flags, or raw endpoints). Returns empty string when clean.
        """
        s = str(raw_val or "").strip()
        if not s:
            return ""
        if allow_canary:
            s = re.sub(r"/strix-canary-404[A-Za-z0-9_-]*", "", s)
        # Strip intentional redaction placeholders before scanning for unredacted artifacts
        s_clean = re.sub(r"<(?:URL|HOST|IP|EMAIL|CRED|ID|JWT|SECRET|FLAG|PATH|QUERY)>", " ", s)
        dec = _unquote_up_to_twice(s_clean)
        for text in (s_clean, dec):
            if re.search(r"\b[a-z][a-z0-9+.-]{1,15}://\S+", text, flags=re.I):
                return "raw_url"
            if re.search(r"\b(?:flag|ctf|htb|thm|picoctf|ductf|uiuctf|sekai|csaw|corctf)\{[^}\r\n]{1,180}\}", text, flags=re.I):
                return "ctf_flag"
            if re.search(r"\b[A-Za-z0-9._%+-]{1,64}:[^\s@\"'<>]{2,128}@[A-Za-z0-9.\[\]:-]{2,128}", text):
                return "url_credential"
            if re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b", text):
                return "email_address"
            if re.search(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}", text):
                return "jwt_token"
            if re.search(
                r"(?:(?<![A-Za-z0-9-])(?:Proxy-)?Authorization\s*[:=]\s*[A-Za-z0-9._-]+\s+\S+|(?<![A-Za-z0-9-])(?:Set-Cookie|Cookie)\s*:\s*\S+|\b(?:Bearer|ApiKey|Api-Key|Negotiate|NTLM)\s+[A-Za-z0-9._~+/=-]{6,}|\bBasic\s+(?![a-z]+\b)[A-Za-z0-9+/=._-]{6,}|sk-[A-Za-z0-9_-]{12,}|sk_live_[A-Za-z0-9]{10,}|gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})",
                text,
                flags=re.I,
            ):
                return "secret_or_token"
            if re.search(r"(?<![A-Za-z0-9])[A-Za-z]:(?:\\|/)[^\s\"'<>)\]]+|\\\\[A-Za-z0-9_.-]+\\[^\s\"'<>)\]]+", text):
                return "windows_path"
            if re.search(r"\?[A-Za-z0-9_.-]{1,48}=[^\s\"'<>)\]]+", text):
                return "query_string_token"
            if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5}|/\d{1,2})?\b", text):
                return "ipv4_address"
            # Mask `tech::methodology` keys before IPv6 check
            no_tm = re.sub(r"\b[a-z][a-z0-9_]{1,24}::[a-zA-Z0-9_-]+", " ", text)
            if "<IP>" in _redact_ipv6_addresses(no_tm):
                return "ipv6_address"
            if "<HOST>" in _redact_hostnames(no_tm):
                return "hostname_or_domain"
            if re.search(r"(?:^|(?<=[\s\"'`(\[<,=]))/(?:[A-Za-z0-9._~:%+-]+|\{[A-Za-z0-9_.-]+\})(?:/(?:[A-Za-z0-9._~:%+-]+|\{[A-Za-z0-9_.-]+\}))+", text):
                return "raw_endpoint_path"
        return ""

    @classmethod
    def audit_memory_hygiene(
        cls,
        *,
        memory_path: Path | str | None = None,
        _km: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Phase 4.8 + 5.4 Memory Hygiene & Client-Isolation Audit.
        Detects duplicate reusable lessons across all 6 namespaces, expired/stale negative
        knowledge & lessons, unverified/pre-isolation records, and client-data leakage
        indicators without mutating files.
        """
        p = cls._resolve_memory_path(memory_path)
        km = _km if isinstance(_km, dict) else cls.load_global_knowledge_from(p)
        neg = km.get("negative_knowledge") or {}
        ns_map = km.get("lessons_by_namespace") or {}
        priors = km.get("performance_priors") or {}
        te_map = km.get("technique_effectiveness") or {}
        now_dt = datetime.datetime.now(datetime.timezone.utc)

        stale_neg: list[str] = []
        pre_iso_neg: list[str] = []
        client_leaks: list[str] = []

        for k, row in neg.items():
            leak_k = cls._detect_client_leak_reason(k)
            if leak_k:
                client_leaks.append(f"negative_knowledge.{k}:{leak_k}")
            if not isinstance(row, dict):
                continue
            prov_tag = str(
                row.get("provenance_status")
                or row.get("isolation_status")
                or row.get("historical_provenance")
                or ""
            ).lower()
            if prov_tag.startswith("pre_isolation"):
                pre_iso_neg.append(k)
            ttl = cls._extract_ttl_days(row, 30.0)
            age = cls._compute_age_days(
                str(row.get("last_seen") or ""),
                now_dt,
                fallback_ts=str(row.get("first_seen") or ""),
            )
            if ttl <= 0.0 or age > ttl:
                stale_neg.append(k)

        dup_lessons: list[str] = []
        unverified_lessons: list[str] = []
        stale_lessons: list[str] = []
        seen_sigs: set[str] = set()
        total_ns_lessons = 0
        for ns, bucket in ns_map.items():
            if not isinstance(bucket, dict):
                continue
            is_global_ns = ns in cls._GLOBAL_REUSABLE_NAMESPACES
            for lid, row in bucket.items():
                if not isinstance(row, dict):
                    continue
                total_ns_lessons += 1
                scope_prefix = "GLOBAL" if is_global_ns else f"SCOPED:{row.get('engagement_id','')}"
                sig = f"{scope_prefix}|{row.get('vuln_class','')}|{str(row.get('recommended_technique','')).lower().strip()}"
                if sig in seen_sigs:
                    dup_lessons.append(f"{ns}:{lid}")
                else:
                    seen_sigs.add(sig)
                prov = str(row.get("provenance") or "").lower()
                if (
                    ("verified" in row and not _is_truthy_verified_flag(row.get("verified")))
                    or any(t in prov for t in _UNVERIFIED_PROVENANCE_TOKENS)
                    or (not is_global_ns and not str(row.get("engagement_id") or "").strip())
                ):
                    unverified_lessons.append(f"{ns}:{lid}")
                l_ttl = cls._extract_ttl_days(row, 60.0)
                l_age = cls._compute_age_days(
                    str(row.get("updated_at") or ""),
                    now_dt,
                    fallback_ts=str(row.get("created_at") or ""),
                )
                if l_ttl <= 0.0 or l_age > l_ttl:
                    stale_lessons.append(f"{ns}:{lid}")
                for fld in ("lesson_id", "vuln_class", "recommended_technique", "rationale", "provenance", "engagement_id"):
                    l_rsn = cls._detect_client_leak_reason(row.get(fld))
                    if l_rsn:
                        client_leaks.append(f"lessons.{ns}.{lid}.{fld}:{l_rsn}")

        for sec_name in ("by_methodology", "by_tech_methodology", "by_tool", "by_skill"):
            sec = priors.get(sec_name)
            if isinstance(sec, dict):
                for k in sec.keys():
                    rsn = cls._detect_client_leak_reason(k)
                    if rsn:
                        client_leaks.append(f"performance_priors.{sec_name}.{k}:{rsn}")
        if isinstance(te_map, dict):
            for k in te_map.keys():
                rsn = cls._detect_client_leak_reason(k)
                if rsn:
                    client_leaks.append(f"technique_effectiveness.{k}:{rsn}")
        for idx, rl in enumerate(km.get("reusable_lessons") or []):
            rsn = cls._detect_client_leak_reason(rl, allow_canary=True)
            if rsn:
                client_leaks.append(f"reusable_lessons[{idx}]:{rsn}")

        return {
            "memory_path": str(p),
            "total_namespace_lessons": total_ns_lessons,
            "duplicate_lessons": dup_lessons,
            "unverified_lessons": unverified_lessons,
            "stale_lessons": stale_lessons,
            "client_data_leaks": client_leaks,
            "negative_knowledge_total": len(neg),
            "negative_knowledge_stale": stale_neg,
            "negative_knowledge_pre_isolation": pre_iso_neg,
            "hygiene_ok": len(dup_lessons) == 0 and len(unverified_lessons) == 0 and len(client_leaks) == 0,
        }

    @classmethod
    def search_procedural_guides(
        cls,
        query: str,
        *,
        category: str = "",
        limit: int = 3,
        db_path: Path | str | None = None,
    ) -> list[dict[str, Any]]:
        """Query anonymized Layer-C procedural playbooks (`AnonymizedGuideStore`)."""
        from nexus.pentagi_engine import AnonymizedGuideStore

        return AnonymizedGuideStore(db_path=db_path).search_guides(query, category=category, limit=limit)

    @classmethod
    def store_procedural_guide(
        cls,
        *,
        title: str,
        problem: str,
        steps: str,
        category: str = "general_procedure",
        tags: list[str] | None = None,
        extra_targets: list[str] | None = None,
        db_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Persist an automatically anonymized procedural playbook into Layer-C SQLite FTS5."""
        from nexus.pentagi_engine import AnonymizedGuideStore

        return AnonymizedGuideStore(db_path=db_path).store_guide(
            title=title,
            problem=problem,
            steps=steps,
            category=category,
            tags=tags,
            extra_targets=extra_targets,
        )

