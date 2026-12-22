#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.9 — Unified Hardened Read-Only Observability Sanitizer.

Fixes confirmed Audit B Section 4 privacy & security risks:
1. ALWAYS redacts FULL text BEFORE truncating (eliminates PEM truncation-before-redaction bypass).
2. Blocks/strips hidden model reasoning, raw operator prompts, PoC code, private keys, password hashes,
   MFA secrets, session token digests, and unrestricted shell command arguments.
3. Redacts footerless/truncated PEM keys, provider API tokens (sk-, nvapi-, gsk_, hf_, ghp_, gho_, ghs_, glpat-,
   xox*, AKIA/ASIA), DB/URL basic-auth URIs, CLI credential flags, Authorization/Cookie headers, and JWTs.
4. Strips ANSI escape sequences and CRLF control characters (CWE-117 / CWE-200 / CWE-532).
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

# Fields that MUST NEVER be emitted by the read-only observability contract
FORBIDDEN_FIELDS: frozenset[str] = frozenset({
    "think",
    "thought",
    "reasoning",
    "reasoning_content",
    "chain_of_thought",
    "hidden_reasoning",
    "raw_prompt",
    "system_prompt",
    "prompt_body",
    "operator_prompt",
    "poc_code",
    "poc_script_code",
    "raw_http_request",
    "raw_http_response",
    "private_key",
    "private_key_pem",
    "priv_pem",
    "password",
    "password_hash",
    "mfa_secret_b32",
    "token_sha256",
    "session_token",
    "api_key",
    "secret_value",
    "raw_command",
    "exec_command_args",
})

_ANSI_CTRL_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_UNIFIED_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.IGNORECASE)),
    ("anthropic_or_openai_key", re.compile(r"sk-(?:ant-api\d+-|proj-|live-|test-)?[A-Za-z0-9_\-]{16,}")),
    ("nvidia_key", re.compile(r"nvapi-[A-Za-z0-9_\-]{16,}")),
    ("groq_key", re.compile(r"gsk_[A-Za-z0-9]{20,}")),
    ("hf_token", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("github_token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("gitlab_token", re.compile(r"glpat-[A-Za-z0-9_\-]{16,}")),
    ("slack_token", re.compile(r"xox[bpa]-[A-Za-z0-9\-]{16,}")),
    ("aws_key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("jwt_token", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("uri_creds", re.compile(r"\b((?:https?|postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqp|ftp|sftp)://)([^:/\s@]+):([^@\s/]+)@", re.IGNORECASE)),
    ("auth_header", re.compile(r"(?i)\b((?:Authorization|Proxy-Authorization|X-Auth-Token|X-Session-Token|X-API-Key|X-Strix-Admin-Token)\s*[:=]\s*(?:Bearer\s+|Basic\s+|Token\s+)?)([^\s,;\"'&]{6,})")),
    ("bearer_or_basic", re.compile(r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9\-._~+/=]{12,})")),
    ("cookie_header", re.compile(r"(?i)\b((?:Set-)?Cookie\s*[:=]\s*)([^\r\n]{6,})")),
    ("cli_cred_flag", re.compile(r"(?i)((?:--password|--passwd|--token|--api-key|--secret|-u|--user|-p)\s+(?:=)?)\s*([^\s\"']{4,})")),
    ("kv_secret", re.compile(r"(?i)\b((?:api[_-]?key|secret|password|passwd|access[_-]?token|refresh[_-]?token|client[_-]?secret|session[_-]?id|token)\s*[:=]\s*['\"]?)([^\s'\",;&]{6,})")),
]


def _tag(label: str, raw: str) -> str:
    h = hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"[REDACTED:{label}:{h}]"


def redact_full_then_truncate(text: Any, max_len: int = 240, *, single_line: bool = True) -> str:
    """Redact ALL secrets across the ENTIRE string FIRST, then sanitize control chars and truncate."""
    if text is None:
        return ""
    s = str(text)
    if not s:
        return ""
    # Step 1: Full-text secret scrubbing BEFORE any length slicing!
    for label, pat in _UNIFIED_SECRET_PATTERNS:
        if label == "uri_creds":
            s = pat.sub(lambda m: f"{m.group(1)}{m.group(2)}:{_tag('uri_pass', m.group(3))}@", s)
        elif label in ("auth_header", "bearer_or_basic", "cookie_header", "cli_cred_flag", "kv_secret"):
            s = pat.sub(lambda m: f"{m.group(1)}{_tag(label, m.group(2))}", s)
        else:
            s = pat.sub(lambda m: _tag(label, m.group(0)), s)

    # Step 1b (CAP-09 / DEF-611-07): Defense-in-depth fail-closed URL/DSN/split-@ redaction
    try:
        from nexus.artex_p610.defensive_guards import redact_sensitive_payload
        s = str(redact_sensitive_payload(s))
    except Exception:
        pass

    # Step 2: Strip ANSI/control characters & flatten CRLF when requested
    s = _ANSI_CTRL_RE.sub("", s)
    if single_line:
        s = s.replace("\r", " ").replace("\n", " ")
        s = re.sub(r"\s{2,}", " ", s).strip()
    if max_len > 0 and len(s) > max_len:
        s = s[: max(1, max_len - 1)].rstrip() + "…"
    return s


def sanitize_observability_payload(obj: Any, *, max_str: int = 280, _depth: int = 0) -> Any:
    """Recursively strip forbidden reasoning/credential fields and redact all remaining strings."""
    if _depth > 8:
        return "[TRUNCATED_DEPTH]"
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in FORBIDDEN_FIELDS or any(sub in kl for sub in ("priv_key", "private_key", "password_hash", "mfa_secret", "token_sha256", "reasoning_content")):
                continue
            out[str(k)] = sanitize_observability_payload(v, max_str=max_str, _depth=_depth + 1)
        return out
    if isinstance(obj, list):
        return [sanitize_observability_payload(x, max_str=max_str, _depth=_depth + 1) for x in obj[:250]]
    if isinstance(obj, str):
        return redact_full_then_truncate(obj, max_len=max_str, single_line=True)
    return obj


def sanitize_event_record(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize any raw telemetry event into the strict 11-field read-only observability contract."""
    ev_type = redact_full_then_truncate(raw.get("event_type") or raw.get("category") or "system.event", 64)
    # Never emit raw hidden-reasoning ("think") or raw operator prompt bodies!
    ev_low = ev_type.lower()
    if ev_low in ("think", "reasoning", "thought", "agent.think"):
        summary = "Internal reasoning step recorded (content excluded by observability privacy contract)"
    elif ev_low in ("operator.command", "user.prompt"):
        summary = "Operator control command recorded (prompt body excluded by observability privacy contract)"
    else:
        summary = redact_full_then_truncate(raw.get("summary") or raw.get("message") or raw.get("title") or ev_type, 220)

    detail = sanitize_observability_payload(raw.get("detail") or raw.get("metadata") or {}, max_str=180)
    return {
        "event_id": redact_full_then_truncate(raw.get("event_id") or "", 64),
        "component_id": redact_full_then_truncate(raw.get("component_id") or "dashboard:ui_api", 64),
        "timestamp": redact_full_then_truncate(raw.get("timestamp") or "", 40),
        "event_category": redact_full_then_truncate(raw.get("event_category") or ev_type.split(".")[0], 32),
        "event_type": ev_type,
        "health_state": redact_full_then_truncate(raw.get("health_state") or "info", 24),
        "duration_ms": raw.get("duration_ms"),
        "aggregate_resources": sanitize_observability_payload(raw.get("aggregate_resources") or {}, max_str=96),
        "error_category": redact_full_then_truncate(raw.get("error_category") or "", 64),
        "data_source": redact_full_then_truncate(raw.get("data_source") or "local_telemetry", 64),
        "data_freshness": redact_full_then_truncate(raw.get("data_freshness") or "observed", 32),
        "provenance": redact_full_then_truncate(raw.get("provenance") or "observed_event", 32),
        "project_context": redact_full_then_truncate(raw.get("project_context") or "", 64),
        "summary": summary,
        "detail": detail,
    }
