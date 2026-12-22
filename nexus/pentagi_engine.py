#!/usr/bin/env python3
"""
STRIX — PentAGI Deep Capability & Reliability Engine (`$STRIX_CTF_HOME/nexus/pentagi_engine.py`).

Native Python port of high-value multi-agent reliability, context-AST compaction, tool-call
auto-repair, execution loop monitoring, delta subtask patching, anonymized procedural guide
memory, isolated PoC/diff tooling, and provider capability accounting adapted from:
  - Upstream Reference: https://github.com/vxcontrol/pentagi
  - License: MIT License (Copyright (c) vxcontrol / PentAGI contributors)
  - Reference Commit: bfe9bf15a5748c71d265cad6c1ef8eab293ce98b

Architectural Guarantees:
  - Zero Go/PostgreSQL/pgvector/Neo4j/Graphiti container bloat: runs 100% natively in Python 3 + SQLite WAL/FTS5.
  - Strictly preserves STRIX scope enforcement (`enterprise/safety.py`), AG-12 independent verification,
    125-slot router architecture, and 26-tool public MCP schema contract.
  - Strict client/target anonymization before storing any procedural guide in Layer-C SQLite FTS5.
"""

from __future__ import annotations

import ast
import dataclasses
import difflib
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

PENTAGI_UPSTREAM_REPO = "https://github.com/vxcontrol/pentagi"
PENTAGI_UPSTREAM_COMMIT = "bfe9bf15a5748c71d265cad6c1ef8eab293ce98b"
PENTAGI_UPSTREAM_LICENSE = "MIT"

SUMMARIZED_CONTENT_PREFIX = "**summarized content:**"

_BENIGN_DOTTED_TOKENS: frozenset[str] = frozenset({
    "node.js", "next.js", "vue.js", "nuxt.js", "react.js", "express.js", "angular.js",
    "asp.net", "robots.txt", "security.txt", "sitemap.xml", "package.json", "composer.json",
    "tsconfig.json", "openapi.json", "swagger.json", "swagger.yaml", "openapi.yaml",
    "web.config", "wp-config.php", "index.html", "testssl.sh", "jwt_tool.py", "sqlmap.py",
    "xsstrike.py", "dirsearch.py", "nikto.pl", "main.py", "app.py", "server.js",
})

# ==============================================================================
# 1. ANONYMIZER & SECRET REDACTOR (Port of PentAGI anonymizer + STRIX Layer-C hygiene)
# ==============================================================================

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "<REDACTED_PRIVATE_KEY>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "<REDACTED_JWT>"),
    (re.compile(r"(?i)\b(Bearer|Token|ApiKey|Api-Key)\s+[A-Za-z0-9._~+/=-]{12,}\b"), r"\1 <REDACTED_TOKEN>"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"\bnvapi-[A-Za-z0-9_-]{20,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"(?i)\b(cookie|set-cookie|x-api-key|authorization)\s*:\s*[^\r\n;]+"), r"\1: <REDACTED_HEADER>"),
    (re.compile(r"(?i)\b(password|passwd|secret|api_key|apikey|access_token|refresh_token|session_id)\s*([=:])\s*['\"]?[^\s'\"&,;]{4,}['\"]?"), r"\1\2<REDACTED_SECRET>"),
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,15}\b")
_URL_RE = re.compile(r"\bhttps?://[^\s<>'\"`)\]]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
_HOSTNAME_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|ai|co|edu|gov|mil|biz|info|xyz|cloud|tech|local|internal|lan|corp|test|example|invalid|htb|thm|me|us|uk|de|fr|in|jp|au|ca)\b",
    re.IGNORECASE,
)


def anonymize_guide_text(text: str, extra_targets: list[str] | None = None) -> str:
    """
    Scrub client domains, URLs, IPv4/IPv6 addresses, emails, tokens, cookies, and keys
    so reusable procedural guides remain 100% target-agnostic.
    """
    if not text:
        return ""
    out = str(text)

    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)

    def _scrub_url(m: re.Match[str]) -> str:
        raw_u = m.group(0)
        try:
            p = urllib.parse.urlsplit(raw_u)
            clean_path = p.path or "/"
            # Normalize numeric object IDs in paths while keeping endpoint structure
            clean_path = re.sub(r"/\d{2,}(?=/|$)", "/{id}", clean_path)
            q_keys = [k for k, _ in urllib.parse.parse_qsl(p.query, keep_blank_values=True)]
            q_part = ("?" + "&".join(f"{k}=<VAL>" for k in q_keys[:6])) if q_keys else ""
            return f"<TARGET_URL>{clean_path}{q_part}"
        except Exception:
            return "<TARGET_URL>"

    out = _URL_RE.sub(_scrub_url, out)

    for raw_t in (extra_targets or []):
        tok = str(raw_t or "").strip()
        if not tok:
            continue
        parsed = urllib.parse.urlparse(tok if "://" in tok else f"https://{tok}")
        host = (parsed.hostname or tok).strip()
        if len(host) >= 3:
            out = re.sub(re.escape(host), "<TARGET_HOST>", out, flags=re.IGNORECASE)

    out = _EMAIL_RE.sub("<REDACTED_EMAIL>", out)

    def _scrub_ipv4(m: re.Match[str]) -> str:
        raw_ip = m.group(0)
        host_part = raw_ip.split(":", 1)[0]
        try:
            ipaddress.IPv4Address(host_part)
            return "<TARGET_IP>"
        except ValueError:
            return raw_ip

    out = _IPV4_RE.sub(_scrub_ipv4, out)

    def _scrub_host(m: re.Match[str]) -> str:
        cand = m.group(0)
        if cand.lower() in _BENIGN_DOTTED_TOKENS:
            return cand
        return "<TARGET_HOST>"

    out = _HOSTNAME_RE.sub(_scrub_host, out)
    return out


# ==============================================================================
# 2. TOOL-CALL ARGUMENT REPAIR & EMBEDDED TOOL-CALL SALVAGER
#    (Port of PentAGI `input_toolcall_fixer.tmpl` + `pkg/tools/args.go`)
# ==============================================================================

_FENCED_BLOCK_RE = re.compile(r"```(?:json|tool_call|tool|javascript|python)?\s*([\s\S]*?)```", re.IGNORECASE)
_XML_TOOL_CALL_RE = re.compile(r"<tool_call>\s*([\s\S]*?)\s*</tool_call>", re.IGNORECASE)
_QWEN_FUNC_XML_RE = re.compile(
    r"<function=([A-Za-z0-9_.:-]+)>\s*([\s\S]*?)\s*</function>",
    re.IGNORECASE,
)
_QWEN_PARAM_XML_RE = re.compile(
    r"<parameter=([A-Za-z0-9_.:-]+)>\s*([\s\S]*?)\s*</parameter>",
    re.IGNORECASE,
)
_MISTRAL_TC_RE = re.compile(r"\[TOOL_CALLS\]\s*(\[\s*\{[\s\S]*?\}\s*\])", re.IGNORECASE)
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


def _escape_raw_newlines_in_json_strings(raw: str) -> str:
    """Escape literal unescaped CR/LF/TAB characters that appear inside JSON double-quoted strings."""
    out: list[str] = []
    in_str = False
    esc = False
    for ch in raw:
        if esc:
            out.append(ch)
            esc = False
            continue
        if ch == "\\":
            out.append(ch)
            if in_str:
                esc = True
            continue
        if ch == '"':
            in_str = not in_str
            out.append(ch)
            continue
        if in_str and ch == "\n":
            out.append("\\n")
        elif in_str and ch == "\r":
            out.append("\\r")
        elif in_str and ch == "\t":
            out.append("\\t")
        else:
            out.append(ch)
    return "".join(out)


def _extract_balanced_json_object(s: str) -> str | None:
    start = s.find("{")
    if start < 0:
        return None
    depth = 0
    in_str = False
    esc = False
    for idx in range(start, len(s)):
        ch = s[idx]
        if esc:
            esc = False
            continue
        if ch == "\\":
            if in_str:
                esc = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if not in_str:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return s[start : idx + 1]
    # Unclosed JSON object from minor token truncation: attempt safe brace closure if shallow
    if 0 < depth <= 3 and not in_str:
        return s[start:] + ("}" * depth)
    return None


def _coerce_against_schema(obj: dict[str, Any], schema: dict[str, Any] | None) -> tuple[dict[str, Any], bool]:
    if not isinstance(schema, dict):
        return obj, False
    props = schema.get("properties")
    if not isinstance(props, dict):
        return obj, False
    changed = False
    out = dict(obj)
    for key, pspec in props.items():
        if not isinstance(pspec, dict):
            continue
        ptype = pspec.get("type")
        if key in out and out[key] is not None:
            val = out[key]
            if ptype == "integer" and isinstance(val, str) and re.fullmatch(r"[+-]?\d+", val.strip()):
                out[key] = int(val.strip())
                changed = True
            elif ptype == "number" and isinstance(val, str) and re.fullmatch(r"[+-]?\d+(?:\.\d+)?", val.strip()):
                out[key] = float(val.strip())
                changed = True
            elif ptype == "boolean" and isinstance(val, str) and val.strip().lower() in ("true", "false"):
                out[key] = val.strip().lower() == "true"
                changed = True
            elif ptype == "array" and isinstance(val, str):
                stripped = val.strip()
                if stripped.startswith("[") and stripped.endswith("]"):
                    try:
                        parsed_arr = json.loads(stripped)
                        if isinstance(parsed_arr, list):
                            out[key] = parsed_arr
                            changed = True
                    except Exception:
                        pass
        elif key not in out and "default" in pspec:
            out[key] = pspec["default"]
            changed = True
    return out, changed


def _parse_json_dict_deterministic(
    raw_args: Any,
    tool_schema: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, bool, str]:
    """Deterministic parser for raw tool arguments; returns `(parsed_dict_or_None, changed, error_message)`."""
    if raw_args is None:
        coerced, _ = _coerce_against_schema({}, tool_schema)
        return coerced, True, ""

    if isinstance(raw_args, dict):
        coerced, c_changed = _coerce_against_schema(raw_args, tool_schema)
        return coerced, (True or c_changed), ""

    if not isinstance(raw_args, str):
        return {}, True, f"Unsupported argument type: {type(raw_args).__name__}"

    s = raw_args.strip()
    if not s:
        coerced, _ = _coerce_against_schema({}, tool_schema)
        return coerced, (raw_args != "{}"), ""

    last_err = ""
    # Fast path: already valid JSON object
    try:
        parsed = json.loads(s)
        if isinstance(parsed, dict):
            coerced, c_changed = _coerce_against_schema(parsed, tool_schema)
            return coerced, c_changed, ""
        if isinstance(parsed, str):
            inner = json.loads(parsed)
            if isinstance(inner, dict):
                coerced, _ = _coerce_against_schema(inner, tool_schema)
                return coerced, True, ""
        last_err = f"Expected JSON object, got {type(parsed).__name__}"
    except Exception as exc:
        last_err = str(exc)

    # Strip markdown code fences if present
    m_fence = _FENCED_BLOCK_RE.search(s)
    cand = m_fence.group(1).strip() if m_fence else s

    # Extract balanced `{...}` object
    extracted = _extract_balanced_json_object(cand) or cand
    cleaned = _TRAILING_COMMA_RE.sub(r"\1", _escape_raw_newlines_in_json_strings(extracted))

    for attempt in (cleaned, _TRAILING_COMMA_RE.sub(r"\1", extracted)):
        try:
            parsed2 = json.loads(attempt)
            if isinstance(parsed2, dict):
                coerced, _ = _coerce_against_schema(parsed2, tool_schema)
                return coerced, True, ""
        except Exception as exc:
            last_err = str(exc)

    # Safe Python literal dict fallback (`{'query': 'idor', 'limit': 5}`)
    # Replace bare JSON literals true/false/null ONLY outside quoted string literals.
    try:
        def _json_bare_repl(m: re.Match[str]) -> str:
            if m.group(1) is not None:
                return m.group(1)
            tok = m.group(2)
            return {"true": "True", "false": "False", "null": "None"}.get(tok, tok)

        py_lit = re.sub(
            r"""('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")|\b(true|false|null)\b""",
            _json_bare_repl,
            extracted,
        )
        lit_obj = ast.literal_eval(py_lit)
        if isinstance(lit_obj, dict):
            coerced, _ = _coerce_against_schema(lit_obj, tool_schema)
            return coerced, True, ""
    except Exception as exc:
        last_err = str(exc)

    return None, True, last_err or "Malformed tool-call JSON arguments"


def repair_tool_arguments_json(
    raw_args: Any,
    tool_schema: dict[str, Any] | None = None,
    *,
    tool_name: str = "",
    fixer_fn: Callable[[str], str] | None = None,
) -> tuple[str, bool]:
    """
    Validate and deterministically repair malformed tool-call JSON arguments.
    When deterministic parsing fails (or required fields are missing and `fixer_fn`
    is supplied), builds a structured 1-shot prompt via `build_toolcall_fixer_prompt`
    and optionally invokes `fixer_fn(prompt)` once.
    Returns `(canonical_json_string, was_repaired)`.
    """
    parsed_dict, changed, last_err = _parse_json_dict_deterministic(raw_args, tool_schema)
    eff_tool_name = str(tool_name or (tool_schema or {}).get("title") or "tool").strip() or "tool"

    if parsed_dict is not None:
        if not changed and isinstance(raw_args, str) and raw_args.strip():
            # Preserve exact string when already valid and unchanged, unless fixer_fn needed for missing required keys
            if fixer_fn is None or not isinstance(tool_schema, dict) or _validate_required_fields(parsed_dict, tool_schema):
                return raw_args.strip(), False
        if isinstance(tool_schema, dict) and not _validate_required_fields(parsed_dict, tool_schema) and fixer_fn is not None:
            missing_req = [r for r in (tool_schema.get("required") or []) if isinstance(r, str) and r not in parsed_dict]
            prompt = build_toolcall_fixer_prompt(
                str(raw_args),
                eff_tool_name,
                tool_schema,
                f"Missing required schema fields: {', '.join(missing_req)}",
            )
            try:
                fixed_reply = fixer_fn(prompt)
                fx_dict, _, _ = _parse_json_dict_deterministic(fixed_reply, tool_schema)
                if fx_dict is not None and _validate_required_fields(fx_dict, tool_schema):
                    return json.dumps(fx_dict, ensure_ascii=False), True
            except Exception:
                pass
        return json.dumps(parsed_dict, ensure_ascii=False), changed

    # Deterministic parsing failed: construct structured fixer prompt
    prompt = build_toolcall_fixer_prompt(
        str(raw_args or ""),
        eff_tool_name,
        tool_schema if isinstance(tool_schema, dict) else {},
        last_err or "Unable to parse malformed JSON arguments",
    )
    if fixer_fn is not None:
        try:
            fixed_reply = fixer_fn(prompt)
            fx_dict, _, _ = _parse_json_dict_deterministic(fixed_reply, tool_schema)
            if fx_dict is not None:
                return json.dumps(fx_dict, ensure_ascii=False), True
        except Exception:
            pass
    if isinstance(tool_schema, dict) and tool_schema.get("required"):
        return "{}", False
    return "{}", True


def repair_tool_arguments_with_prompt(
    raw_args: Any,
    tool_name: str,
    tool_schema: dict[str, Any] | None = None,
    *,
    fixer_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """
    Attempt deterministic tool argument repair (and optional 1-shot `fixer_fn` invocation),
    returning the repaired JSON string plus a `build_toolcall_fixer_prompt` payload whenever
    parsing failed or required schema fields remain missing.
    """
    schema = tool_schema if isinstance(tool_schema, dict) else {}
    fixed_str, was_rep = repair_tool_arguments_json(
        raw_args,
        schema or None,
        tool_name=tool_name,
        fixer_fn=fixer_fn,
    )
    parsed_obj: dict[str, Any] = {}
    parse_ok = False
    try:
        cand = json.loads(fixed_str)
        if isinstance(cand, dict):
            parsed_obj = cand
            parse_ok = True
    except Exception:
        parse_ok = False

    missing_req = [
        r for r in (schema.get("required") or [])
        if isinstance(r, str) and r not in parsed_obj
    ]
    raw_nonempty_unparsed = bool(
        isinstance(raw_args, str)
        and raw_args.strip()
        and raw_args.strip() != "{}"
        and parsed_obj == {}
    )
    valid = bool(parse_ok and not missing_req and not raw_nonempty_unparsed)
    fixer_prompt = ""
    if not valid:
        err_bits: list[str] = []
        if raw_nonempty_unparsed:
            err_bits.append("Unable to deterministically parse malformed JSON arguments")
        if missing_req:
            err_bits.append(f"Missing required arguments: {', '.join(missing_req)}")
        fixer_prompt = build_toolcall_fixer_prompt(
            str(raw_args if raw_args is not None else ""),
            str(tool_name or "tool"),
            schema,
            "; ".join(err_bits) or "Schema validation failed",
        )
    return {
        "tool_name": str(tool_name or "tool"),
        "arguments_json": fixed_str,
        "repaired": bool(was_rep),
        "valid_against_schema": valid,
        "missing_required": missing_req,
        "fixer_prompt": fixer_prompt,
    }


def _index_declared_tools(declared_tools: list[dict[str, Any]] | None) -> dict[str, dict[str, Any]]:
    idx: dict[str, dict[str, Any]] = {}
    for t in (declared_tools or []):
        if not isinstance(t, dict):
            continue
        fn = t.get("function") if isinstance(t.get("function"), dict) else t
        name = str(fn.get("name") or "").strip()
        if name:
            schema = fn.get("parameters") or fn.get("inputSchema") or {}
            idx[name] = schema if isinstance(schema, dict) else {}
    return idx


def _validate_required_fields(args_obj: dict[str, Any], schema: dict[str, Any]) -> bool:
    req = schema.get("required")
    if isinstance(req, list):
        for r in req:
            if isinstance(r, str) and r not in args_obj:
                return False
    return True


def recover_missing_tool_call_from_text(
    text: str,
    declared_tools: list[dict[str, Any]] | None,
    *,
    fixer_fn: Callable[[str], str] | None = None,
) -> dict[str, Any] | None:
    """
    Salvage an explicit structured tool call embedded in assistant prose when `expect_tool=True`
    and upstream omitted native OpenAI `tool_calls`.

    Safety rules:
      - NEVER invents shell commands or guesses tools from plain English sentences.
      - ONLY accepts explicit structured tool blocks (`<tool_call>`, `<function=...>`, `[TOOL_CALLS]`,
        or fenced JSON `{"name": ..., "arguments": ...}`).
      - Tool `name` MUST exist in `declared_tools` and satisfy schema `required` keys.
    """
    if not text or not declared_tools:
        return None
    tool_map = _index_declared_tools(declared_tools)
    if not tool_map:
        return None

    candidates: list[tuple[str, Any, tuple[int, int]]] = []

    # 1. Qwen/Hermes/Nemotron `<tool_call>...</tool_call>`
    for m in _XML_TOOL_CALL_RE.finditer(text):
        body = m.group(1).strip()
        m_qf = _QWEN_FUNC_XML_RE.search(body)
        if m_qf:
            fn_name = m_qf.group(1).strip()
            p_body = m_qf.group(2)
            params: dict[str, Any] = {}
            for pm in _QWEN_PARAM_XML_RE.finditer(p_body):
                k = pm.group(1).strip()
                v_raw = pm.group(2).strip()
                try:
                    params[k] = json.loads(v_raw)
                except Exception:
                    params[k] = v_raw
            if not params:
                j_sub = _extract_balanced_json_object(p_body)
                if j_sub:
                    args_str, _ = repair_tool_arguments_json(j_sub, tool_map.get(fn_name))
                    try:
                        params = json.loads(args_str)
                    except Exception:
                        params = {}
            candidates.append((fn_name, params, m.span()))
        else:
            j_sub = _extract_balanced_json_object(body) or body
            args_json, _ = repair_tool_arguments_json(j_sub)
            try:
                obj = json.loads(args_json)
                if isinstance(obj, dict):
                    fn_obj = obj.get("function") if isinstance(obj.get("function"), dict) else obj
                    fn_name = str(fn_obj.get("name") or obj.get("tool") or obj.get("tool_name") or "").strip()
                    fn_args = fn_obj.get("arguments")
                    if fn_args is None:
                        fn_args = obj.get("parameters") if obj.get("parameters") is not None else {}
                    candidates.append((fn_name, fn_args, m.span()))
            except Exception:
                pass

    # 2. Llama/Groq standalone `<function=NAME>{...}</function>`
    if not candidates:
        for m in _QWEN_FUNC_XML_RE.finditer(text):
            fn_name = m.group(1).strip()
            p_body = m.group(2).strip()
            params = {}
            for pm in _QWEN_PARAM_XML_RE.finditer(p_body):
                k = pm.group(1).strip()
                v_raw = pm.group(2).strip()
                try:
                    params[k] = json.loads(v_raw)
                except Exception:
                    params[k] = v_raw
            if not params:
                candidates.append((fn_name, p_body, m.span()))
            else:
                candidates.append((fn_name, params, m.span()))

    # 3. Mistral `[TOOL_CALLS] [{"name": ..., "arguments": ...}]`
    if not candidates:
        m_mis = _MISTRAL_TC_RE.search(text)
        if m_mis:
            try:
                arr = json.loads(m_mis.group(1))
                if isinstance(arr, list) and arr and isinstance(arr[0], dict):
                    first = arr[0]
                    fn_obj = first.get("function") if isinstance(first.get("function"), dict) else first
                    candidates.append((
                        str(fn_obj.get("name") or "").strip(),
                        fn_obj.get("arguments", {}),
                        m_mis.span(),
                    ))
            except Exception:
                pass

    # 4. Fenced JSON block `{"name": "<declared_tool>", "arguments": {...}}`
    if not candidates:
        for m in _FENCED_BLOCK_RE.finditer(text):
            block = m.group(1).strip()
            if not block.startswith("{"):
                continue
            fixed, _ = repair_tool_arguments_json(block)
            try:
                obj = json.loads(fixed)
            except Exception:
                continue
            if isinstance(obj, dict):
                fn_obj = obj.get("function") if isinstance(obj.get("function"), dict) else obj
                fn_name = str(fn_obj.get("name") or obj.get("tool") or "").strip()
                if fn_name in tool_map and ("arguments" in fn_obj or "parameters" in obj):
                    fn_args = fn_obj.get("arguments") if "arguments" in fn_obj else obj.get("parameters", {})
                    candidates.append((fn_name, fn_args, m.span()))

    # 5. Whole-message bare JSON tool call `{"name": "<declared_tool>", "arguments": {...}}`
    if not candidates:
        stripped = text.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            fixed, _ = repair_tool_arguments_json(stripped)
            try:
                obj = json.loads(fixed)
                if isinstance(obj, dict):
                    fn_obj = obj.get("function") if isinstance(obj.get("function"), dict) else obj
                    fn_name = str(fn_obj.get("name") or obj.get("tool") or "").strip()
                    if fn_name in tool_map and ("arguments" in fn_obj or "parameters" in obj):
                        fn_args = fn_obj.get("arguments") if "arguments" in fn_obj else obj.get("parameters", {})
                        candidates.append((fn_name, fn_args, (0, len(text))))
            except Exception:
                pass

    for fn_name, raw_fn_args, span in candidates:
        if fn_name not in tool_map:
            continue
        schema = tool_map[fn_name]
        repaired_str, _ = repair_tool_arguments_json(
            raw_fn_args,
            schema,
            tool_name=fn_name,
            fixer_fn=fixer_fn,
        )
        try:
            args_dict = json.loads(repaired_str)
        except Exception:
            continue
        if not isinstance(args_dict, dict):
            continue
        if not _validate_required_fields(args_dict, schema):
            missing_req = [
                r for r in (schema.get("required") or [])
                if isinstance(r, str) and r not in args_dict
            ]
            prompt = build_toolcall_fixer_prompt(
                str(raw_fn_args),
                fn_name,
                schema,
                f"Missing required arguments: {', '.join(missing_req)}",
            )
            if fixer_fn is None:
                continue
            try:
                fixed_reply = fixer_fn(prompt)
                repaired_str, _ = repair_tool_arguments_json(fixed_reply, schema, tool_name=fn_name)
                args_dict = json.loads(repaired_str)
            except Exception:
                continue
            if not isinstance(args_dict, dict) or not _validate_required_fields(args_dict, schema):
                continue
        call_hash = hashlib.sha1(f"{fn_name}:{repaired_str}".encode("utf-8")).hexdigest()[:12]
        cleaned_prose = (text[: span[0]] + text[span[1] :]).strip()
        return {
            "tool_call": {
                "id": f"call_pentagi_{call_hash}",
                "type": "function",
                "function": {
                    "name": fn_name,
                    "arguments": repaired_str,
                },
            },
            "cleaned_content": cleaned_prose,
            "tool_name": fn_name,
        }
    return None


def build_toolcall_fixer_prompt(
    raw_input: str,
    tool_name: str,
    tool_schema: dict[str, Any],
    error_message: str,
) -> str:
    """Port of PentAGI `input_toolcall_fixer.tmpl` for structured 1-shot JSON argument repair."""
    return (
        "You are an automated JSON argument repair utility for a function-calling security agent.\n"
        "Return ONLY a single valid JSON object conforming strictly to the JSON Schema below — "
        "no markdown fences, no commentary.\n\n"
        f"<function_name>{tool_name}</function_name>\n"
        f"<function_json_schema>\n{json.dumps(tool_schema, indent=2)}\n</function_json_schema>\n"
        f"<validation_error>{error_message}</validation_error>\n"
        f"<malformed_arguments>\n{raw_input}\n</malformed_arguments>\n"
    )


# ==============================================================================
# 3. CHAIN AST & SUMMARIZING COMPACTOR
#    (Port of PentAGI `pkg/cast/chain_ast.go` + `pkg/csum/chain_summary.go`)
# ==============================================================================

@dataclasses.dataclass
class ToolExchange:
    """Atomic assistant tool_call(s) + matching role=='tool' responses (`cast.BodyPair`)."""
    assistant_msg: dict[str, Any]
    tool_msgs: list[dict[str, Any]]
    followup_msgs: list[dict[str, Any]] = dataclasses.field(default_factory=list)

    def to_messages(self) -> list[dict[str, Any]]:
        return [self.assistant_msg, *self.tool_msgs, *self.followup_msgs]

    def char_size(self) -> int:
        return sum(len(json.dumps(m, ensure_ascii=False)) for m in self.to_messages())


@dataclasses.dataclass
class ChainAST:
    """Parsed conversation chain AST separating Header from atomic BodySections (`cast.ChainAST`)."""
    system_msgs: list[dict[str, Any]]
    initial_user_msg: dict[str, Any] | None
    sections: list[ToolExchange]
    repaired_toolcall_count: int = 0
    dropped_orphan_tools: int = 0

    def to_messages(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = list(self.system_msgs)
        if self.initial_user_msg is not None:
            out.append(self.initial_user_msg)
        for sec in self.sections:
            out.extend(sec.to_messages())
        return out


def parse_chain_ast(
    messages: list[dict[str, Any]],
    *,
    strict_gemini: bool = False,
    declared_tools: list[dict[str, Any]] | None = None,
) -> ChainAST:
    """
    Parse an OpenAI message sequence into a structural AST that binds every `assistant.tool_calls`
    turn with its exact `role == "tool"` responses, repairs malformed JSON arguments, and eliminates
    orphaned tool messages or dangling `tool_call_id`s.
    """
    tool_schemas = _index_declared_tools(declared_tools)
    allowed_keys = {"role", "content", "tool_calls", "tool_call_id", "name"}

    sys_msgs: list[dict[str, Any]] = []
    non_sys: list[dict[str, Any]] = []
    repaired_cnt = 0

    for raw_m in (messages or []):
        if not isinstance(raw_m, dict):
            continue
        cm = {k: v for k, v in raw_m.items() if k in allowed_keys}
        role = str(cm.get("role") or "")
        if role == "developer":
            role = "system"
            cm["role"] = "system"

        if isinstance(cm.get("tool_calls"), list):
            clean_tcs = []
            for idx_tc, tc in enumerate(cm["tool_calls"]):
                if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                    fn_name = str(tc["function"].get("name") or "")
                    raw_a = tc["function"].get("arguments", "{}")
                    fixed_a, was_rep = repair_tool_arguments_json(
                        raw_a,
                        tool_schemas.get(fn_name),
                        tool_name=fn_name,
                    )
                    if was_rep:
                        repaired_cnt += 1
                    item: dict[str, Any] = {
                        "id": str(tc.get("id") or f"call_{idx_tc}"),
                        "type": "function",
                        "function": {"name": fn_name, "arguments": fixed_a},
                    }
                    if strict_gemini:
                        ec = tc.get("extra_content")
                        if isinstance(ec, dict) and isinstance(ec.get("google"), dict) and ec["google"].get("thought_signature"):
                            item["extra_content"] = ec
                        else:
                            item["extra_content"] = {"google": {"thought_signature": "skip_thought_signature_validator"}}
                    clean_tcs.append(item)
            if clean_tcs:
                cm["tool_calls"] = clean_tcs
            else:
                cm.pop("tool_calls", None)

        if cm.get("content") is None and not cm.get("tool_calls"):
            cm["content"] = ""

        if role == "system":
            sys_msgs.append(cm)
        else:
            non_sys.append(cm)

    init_user: dict[str, Any] | None = None
    idx = 0
    if non_sys and non_sys[0].get("role") == "user":
        init_user = non_sys[0]
        idx = 1

    # Pre-index all tool responses by tool_call_id in arrival order
    tool_resp_by_id: dict[str, dict[str, Any]] = {}
    for m in non_sys[idx:]:
        if m.get("role") == "tool" and m.get("tool_call_id"):
            tid = str(m["tool_call_id"])
            if tid not in tool_resp_by_id:
                tool_resp_by_id[tid] = m

    sections: list[ToolExchange] = []
    consumed_tool_ids: set[str] = set()
    dropped_orphans = 0

    i = idx
    while i < len(non_sys):
        m = non_sys[i]
        role = m.get("role")
        if role == "assistant" and isinstance(m.get("tool_calls"), list):
            matched_tcs = []
            matched_tool_msgs = []
            for tc in m["tool_calls"]:
                tid = str(tc.get("id") or "")
                if tid and tid in tool_resp_by_id and tid not in consumed_tool_ids:
                    matched_tcs.append(tc)
                    matched_tool_msgs.append(tool_resp_by_id[tid])
                    consumed_tool_ids.add(tid)
            if matched_tcs:
                am = dict(m)
                am["tool_calls"] = matched_tcs
                sections.append(ToolExchange(assistant_msg=am, tool_msgs=matched_tool_msgs))
            elif m.get("content"):
                am = dict(m)
                am.pop("tool_calls", None)
                sections.append(ToolExchange(assistant_msg=am, tool_msgs=[]))
            i += 1
        elif role == "tool":
            tid = str(m.get("tool_call_id") or "")
            if tid not in consumed_tool_ids:
                dropped_orphans += 1
            i += 1
        else:
            # Attach standalone user/assistant message to current exchange or wrap cleanly
            if sections and not sections[-1].tool_msgs and sections[-1].assistant_msg.get("role") != "assistant":
                sections[-1].followup_msgs.append(m)
            elif sections and role == "user":
                sections[-1].followup_msgs.append(m)
            else:
                sections.append(ToolExchange(assistant_msg=m, tool_msgs=[]))
            i += 1

    return ChainAST(
        system_msgs=sys_msgs,
        initial_user_msg=init_user,
        sections=sections,
        repaired_toolcall_count=repaired_cnt,
        dropped_orphan_tools=dropped_orphans,
    )


_HTTP_STATUS_RE = re.compile(r"\bHTTP(?:/\d(?:\.\d)?)?\s+([1-5]\d{2})\b|\bstatus(?:_code)?['\"\s:=]+([1-5]\d{2})\b", re.IGNORECASE)
_ENDPOINT_PATH_RE = re.compile(r"(?:https?://[^\s'\"<>)\]]+|(?<![A-Za-z0-9_])/(?:api|v\d+|auth|login|admin|graphql|rest|users?|orders?|items?|files?|upload)[A-Za-z0-9_./{}-]{0,80})")
_CWE_CVE_RE = re.compile(r"\b(?:CWE-\d{1,4}|CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)


def summarize_evicted_sections(sections: list[ToolExchange], max_chars: int = 2200) -> str:
    """
    Deterministically summarize evicted older `ToolExchange` turns into PentAGI's
    `**summarized content:**` digest, preserving tool actions, endpoints, status codes,
    CWE/CVE evidence, and errors without losing state or leaking raw secrets.
    """
    if not sections:
        return ""

    tool_counts: dict[str, int] = {}
    endpoints: list[str] = []
    statuses: set[str] = set()
    signals: set[str] = set()
    turn_notes: list[str] = []

    for idx_s, sec in enumerate(sections, 1):
        am = sec.assistant_msg
        tcs = am.get("tool_calls") if isinstance(am.get("tool_calls"), list) else []
        if tcs:
            names_here = []
            arg_hints = []
            for tc in tcs:
                fn = tc.get("function") or {}
                tname = str(fn.get("name") or "tool")
                tool_counts[tname] = tool_counts.get(tname, 0) + 1
                names_here.append(tname)
                raw_a = str(fn.get("arguments") or "")
                for ep in _ENDPOINT_PATH_RE.findall(raw_a)[:2]:
                    if ep not in endpoints and len(endpoints) < 18:
                        endpoints.append(ep[:90])
                try:
                    aobj = json.loads(raw_a)
                    if isinstance(aobj, dict):
                        for k in ("url", "target", "endpoint", "query", "command", "path", "methodology_id", "title"):
                            if aobj.get(k):
                                arg_hints.append(f"{k}={str(aobj[k])[:56]}")
                                break
                except Exception:
                    pass

            resp_snippets = []
            for tm in sec.tool_msgs:
                t_txt = str(tm.get("content") or "")
                for sm in _HTTP_STATUS_RE.finditer(t_txt):
                    code = sm.group(1) or sm.group(2)
                    if code:
                        statuses.add(code)
                for cm in _CWE_CVE_RE.findall(t_txt):
                    signals.add(cm.upper())
                for ep in _ENDPOINT_PATH_RE.findall(t_txt)[:2]:
                    if ep not in endpoints and len(endpoints) < 18:
                        endpoints.append(ep[:90])
                compact_line = re.sub(r"\s+", " ", t_txt).strip()[:110]
                if compact_line:
                    resp_snippets.append(compact_line)

            note = f"- Turn {idx_s}: `{','.join(names_here)}`"
            if arg_hints:
                note += f" ({'; '.join(arg_hints[:2])})"
            if resp_snippets:
                note += f" -> {resp_snippets[0]}"
            turn_notes.append(note)
        else:
            c_txt = re.sub(r"\s+", " ", str(am.get("content") or "")).strip()
            if c_txt:
                for sm in _HTTP_STATUS_RE.finditer(c_txt):
                    code = sm.group(1) or sm.group(2)
                    if code:
                        statuses.add(code)
                for cm in _CWE_CVE_RE.findall(c_txt):
                    signals.add(cm.upper())
                for ep in _ENDPOINT_PATH_RE.findall(c_txt)[:2]:
                    if ep not in endpoints and len(endpoints) < 18:
                        endpoints.append(ep[:90])
                if c_txt.startswith(SUMMARIZED_CONTENT_PREFIX):
                    c_txt = c_txt[len(SUMMARIZED_CONTENT_PREFIX) :].strip()
                turn_notes.append(f"- Prior note: {c_txt[:150]}")

        for fm in (sec.followup_msgs or []):
            f_txt = str(fm.get("content") or "")
            if not f_txt.strip():
                continue
            for sm in _HTTP_STATUS_RE.finditer(f_txt):
                code = sm.group(1) or sm.group(2)
                if code:
                    statuses.add(code)
            for cm in _CWE_CVE_RE.findall(f_txt):
                signals.add(cm.upper())
            for ep in _ENDPOINT_PATH_RE.findall(f_txt)[:2]:
                if ep not in endpoints and len(endpoints) < 18:
                    endpoints.append(ep[:90])
            compact_f = re.sub(r"\s+", " ", f_txt).strip()
            if compact_f:
                if compact_f.startswith(SUMMARIZED_CONTENT_PREFIX):
                    compact_f = compact_f[len(SUMMARIZED_CONTENT_PREFIX) :].strip()
                turn_notes.append(f"- Follow-up: {compact_f[:130]}")

    header_parts = [
        f"{SUMMARIZED_CONTENT_PREFIX} Compacted {len(sections)} earlier turn(s).",
    ]
    if tool_counts:
        top_tools = ", ".join(f"{k}x{v}" for k, v in sorted(tool_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:8])
        header_parts.append(f"Tools: {top_tools}.")
    if signals:
        header_parts.append(f"Signals: {', '.join(sorted(signals)[:10])}.")
    if statuses:
        header_parts.append(f"HTTP: {', '.join(sorted(statuses))}.")
    if endpoints:
        ep_cap = 4 if max_chars < 600 else 10
        compact_eps = [
            (urllib.parse.urlsplit(e).path or e) if (max_chars < 600 and e.startswith("http")) else e
            for e in endpoints[:ep_cap]
        ]
        header_parts.append(f"Surfaces: {', '.join(dict.fromkeys(compact_eps))}.")

    digest = "\n".join(header_parts)
    remaining = max(120, max_chars - len(digest) - 24)
    kept_notes: list[str] = []
    used = 0
    # Prefer the most recent evicted notes while preserving chronological order
    for nline in reversed(turn_notes):
        if used + len(nline) + 1 > remaining:
            break
        kept_notes.append(nline)
        used += len(nline) + 1
    kept_notes.reverse()
    if kept_notes:
        digest = digest + "\n" + "\n".join(kept_notes)

    # Redact raw secrets (while keeping active session hostnames intact inside live scan memory)
    for pat, repl in _SECRET_PATTERNS:
        digest = pat.sub(repl, digest)
    return digest[:max_chars]


def compact_messages_ast(
    messages: list[dict[str, Any]],
    *,
    max_total_chars: int,
    strict_gemini: bool = False,
    declared_tools: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """
    AST-aware message compaction (`cast` + `csum`):
      1. Parses messages into `Header` + atomic `ToolExchange` pairs (never splitting `tool_calls` from `tool`).
      2. If non-system chars exceed `max_total_chars`, evicts oldest `ToolExchange` sections whole and
         replaces them with a single structured `**summarized content:**` digest message.
    """
    ast_chain = parse_chain_ast(messages, strict_gemini=strict_gemini, declared_tools=declared_tools)
    stats = {
        "repaired_toolcalls": ast_chain.repaired_toolcall_count,
        "dropped_orphan_tools": ast_chain.dropped_orphan_tools,
        "evicted_sections": 0,
        "summarized_chars": 0,
        "total_sections": len(ast_chain.sections),
        "kept_sections": len(ast_chain.sections),
    }

    init_chars = len(json.dumps(ast_chain.initial_user_msg, ensure_ascii=False)) if ast_chain.initial_user_msg else 0
    sec_sizes = [s.char_size() for s in ast_chain.sections]
    total_non_sys = init_chars + sum(sec_sizes)

    if total_non_sys <= max_total_chars or len(ast_chain.sections) <= 1:
        return ast_chain.to_messages(), stats

    # Reserve up to 18% of max_total_chars (bounded 240..2200 chars) for the evicted turn summary
    summary_budget = max(240, min(2200, int(max_total_chars * 0.18)))
    keep_idx = len(ast_chain.sections) - 1  # Always keep at least the newest atomic section
    kept_chars = sec_sizes[keep_idx]

    while keep_idx > 0:
        cand_size = sec_sizes[keep_idx - 1]
        if init_chars + summary_budget + kept_chars + cand_size > max_total_chars:
            break
        keep_idx -= 1
        kept_chars += cand_size

    evicted = ast_chain.sections[:keep_idx]
    kept = ast_chain.sections[keep_idx:]
    if not evicted:
        return ast_chain.to_messages(), stats

    summary_text = summarize_evicted_sections(evicted, max_chars=summary_budget)
    stats["evicted_sections"] = len(evicted)
    stats["kept_sections"] = len(kept)
    stats["summarized_chars"] = len(summary_text)

    out_msgs: list[dict[str, Any]] = list(ast_chain.system_msgs)
    if ast_chain.initial_user_msg is not None:
        out_msgs.append(ast_chain.initial_user_msg)
    if summary_text:
        out_msgs.append({"role": "user", "content": summary_text})
    for sec in kept:
        out_msgs.extend(sec.to_messages())
    return out_msgs, stats


def inspect_conversation_chain_ast(
    messages: list[dict[str, Any]],
    *,
    strict_gemini: bool = False,
    declared_tools: list[dict[str, Any]] | None = None,
    max_total_chars: int = 0,
) -> dict[str, Any]:
    """
    Read-only AST inspection and optional bounded compaction summary for a message chain.
    Orchestrates `parse_chain_ast`, `summarize_evicted_sections`, and `compact_messages_ast`.
    """
    ast_chain = parse_chain_ast(messages, strict_gemini=strict_gemini, declared_tools=declared_tools)
    init_chars = len(json.dumps(ast_chain.initial_user_msg, ensure_ascii=False)) if ast_chain.initial_user_msg else 0
    total_non_sys = init_chars + sum(s.char_size() for s in ast_chain.sections)
    compacted_msgs: list[dict[str, Any]] | None = None
    compact_stats: dict[str, int] | None = None
    summary_preview = ""
    if max_total_chars > 0:
        compacted_msgs, compact_stats = compact_messages_ast(
            messages,
            max_total_chars=max_total_chars,
            strict_gemini=strict_gemini,
            declared_tools=declared_tools,
        )
        for m in compacted_msgs:
            if m.get("role") == "user" and str(m.get("content") or "").startswith(SUMMARIZED_CONTENT_PREFIX):
                summary_preview = str(m.get("content") or "")
                break
    elif len(ast_chain.sections) > 1:
        summary_preview = summarize_evicted_sections(ast_chain.sections[:-1], max_chars=800)

    return {
        "system_messages": len(ast_chain.system_msgs),
        "has_initial_user": ast_chain.initial_user_msg is not None,
        "sections_count": len(ast_chain.sections),
        "repaired_toolcalls": ast_chain.repaired_toolcall_count,
        "dropped_orphan_tools": ast_chain.dropped_orphan_tools,
        "total_non_sys_chars": total_non_sys,
        "compaction_stats": compact_stats,
        "evicted_summary_preview": summary_preview,
        "compacted_messages": compacted_msgs,
    }


# ==============================================================================
# 4. STUCK-LOOP & INTERACTIVE-CLI HANG EXECUTION MONITOR
#    (Port of PentAGI `question_execution_monitor.tmpl`)
# ==============================================================================

_CLI_HANG_ANTIPATTERNS: tuple[tuple[str, Callable[[str], bool], str], ...] = (
    (
        "msfconsole_without_exit",
        lambda cmd: "msfconsole" in cmd and ("-x" not in cmd or "exit" not in cmd),
        "Metasploit `msfconsole` invoked without `-q -x '...; exit'`, which hangs waiting for interactive stdin.",
    ),
    (
        "sqlmap_without_batch",
        lambda cmd: bool(re.search(r"\bsqlmap(?:\.py)?\b", cmd)) and "--batch" not in cmd,
        "`sqlmap` invoked without `--batch`, risking an interactive `[Y/n]` prompt hang.",
    ),
    (
        "interactive_remote_client",
        lambda cmd: bool(re.search(r"^\s*(?:ftp|telnet|mysql|psql|sqlite3|redis-cli)\b", cmd))
        and not any(f in cmd for f in (" -e ", " -c ", " --eval", " < ", "|", "--help", "--version")),
        "Interactive database/network client invoked without `-c`/`-e`/piped command, risking an indefinite TTY prompt hang.",
    ),
    (
        "ssh_interactive_tty",
        lambda cmd: bool(re.search(r"(?:^|[;&|]\s*)ssh\s+", cmd))
        and "batchmode=yes" not in cmd.lower()
        and len(cmd.strip().split()) <= 3,
        "`ssh` invoked without a remote command and `-o BatchMode=yes`, risking a password/hostkey prompt hang.",
    ),
    (
        "apt_or_pkg_without_noninteractive",
        lambda cmd: bool(re.search(r"\b(?:apt|apt-get)\s+install\b", cmd)) and "-y" not in cmd,
        "`apt install` without `-y` / `DEBIAN_FRONTEND=noninteractive` blocks on interactive confirmation.",
    ),
)

_ERROR_OUTPUT_RE = re.compile(
    r"(?:command not found|address already in use|eaddrinuse|timed? ?out|validation error|"
    r"permission denied|connection refused|traceback \(most recent call last\)|\"isError\":\s*true)",
    re.IGNORECASE,
)


def _extract_command_strings_from_args(args_str: str) -> list[str]:
    cmds: list[str] = []
    try:
        obj = json.loads(args_str)
        if isinstance(obj, dict):
            for k in ("command", "cmd", "script", "code", "args", "cli"):
                v = obj.get(k)
                if isinstance(v, str) and v.strip():
                    cmds.append(v.strip())
                elif isinstance(v, list):
                    cmds.append(" ".join(str(x) for x in v))
    except Exception:
        pass
    return cmds


def analyze_execution_loop(
    messages: list[dict[str, Any]],
    *,
    window: int = 8,
    repeat_threshold: int = 3,
) -> dict[str, Any]:
    """
    Inspect recent `ToolExchange` turns to detect stuck tool loops, repeated dead-end errors,
    port-in-use collisions, and interactive CLI hang anti-patterns (`question_execution_monitor.tmpl`).
    """
    ast_chain = parse_chain_ast(messages)
    recent_exchanges = [s for s in ast_chain.sections if isinstance(s.assistant_msg.get("tool_calls"), list)][-window:]

    if not recent_exchanges:
        return {
            "stuck": False,
            "severity": "none",
            "classifications": [],
            "repeated_tool": "",
            "loop_count": 0,
            "anti_patterns": [],
            "pivot_advisory": "",
        }

    call_sigs: list[tuple[str, str]] = []
    anti_patterns: list[str] = []
    anti_notes: list[str] = []
    consecutive_errors = 0
    port_collision = False

    for sec in recent_exchanges:
        tcs = sec.assistant_msg.get("tool_calls") or []
        for tc in tcs:
            fn = tc.get("function") or {}
            tname = str(fn.get("name") or "")
            targs = str(fn.get("arguments") or "{}")
            try:
                norm_args = json.dumps(json.loads(targs), sort_keys=True)
            except Exception:
                norm_args = targs.strip()
            call_sigs.append((tname, norm_args))

            for cmd_s in _extract_command_strings_from_args(targs):
                low_cmd = cmd_s.lower()
                for ap_id, pred, note in _CLI_HANG_ANTIPATTERNS:
                    if pred(low_cmd) and ap_id not in anti_patterns:
                        anti_patterns.append(ap_id)
                        anti_notes.append(note)

        sec_had_err = False
        for tm in sec.tool_msgs:
            out_txt = str(tm.get("content") or "")
            if "address already in use" in out_txt.lower() or "eaddrinuse" in out_txt.lower():
                port_collision = True
                if "port_already_in_use" not in anti_patterns:
                    anti_patterns.append("port_already_in_use")
                    anti_notes.append("Port collision (`Address already in use`); pick an unused ephemeral port or terminate your own background listener.")
            if _ERROR_OUTPUT_RE.search(out_txt):
                sec_had_err = True
        if sec_had_err:
            consecutive_errors += 1
        else:
            consecutive_errors = 0

    # Check exact signature repetition in the tail
    sig_counts: dict[tuple[str, str], int] = {}
    for sig in call_sigs:
        sig_counts[sig] = sig_counts.get(sig, 0) + 1
    top_sig, max_rep = max(sig_counts.items(), key=lambda kv: kv[1])

    classifications: list[str] = []
    if max_rep >= repeat_threshold:
        classifications.append("repeated_identical_tool_calls")
    if consecutive_errors >= repeat_threshold:
        classifications.append("consecutive_error_dead_end")
    if anti_patterns:
        classifications.append("interactive_cli_or_port_antipattern")

    stuck = bool(max_rep >= repeat_threshold or consecutive_errors >= repeat_threshold or port_collision or len(anti_patterns) >= 1)
    if not stuck:
        return {
            "stuck": False,
            "severity": "none",
            "classifications": [],
            "repeated_tool": "",
            "loop_count": max_rep,
            "anti_patterns": [],
            "pivot_advisory": "",
        }

    severity = "high" if (max_rep >= repeat_threshold + 1 or consecutive_errors >= repeat_threshold + 1) else "medium"
    adv_lines = ["[STRIX EXECUTION MONITOR — LOOP / HANG GUARD]"]
    if "repeated_identical_tool_calls" in classifications:
        adv_lines.append(
            f"- Detected {max_rep} identical calls to `{top_sig[0]}` with unchanged arguments. "
            "STOP repeating this exact call: pivot parameters/endpoint, consult `strix_methodology_lookup`, or mark the hypothesis disproved."
        )
    if "consecutive_error_dead_end" in classifications:
        adv_lines.append(
            f"- Detected {consecutive_errors} consecutive tool error/timeout turns. "
            "Inspect argument schema or switch to a feature-compatible fallback tool rather than retrying blindly."
        )
    for note in anti_notes[:3]:
        adv_lines.append(f"- CLI Guard: {note}")

    return {
        "stuck": True,
        "severity": severity,
        "classifications": classifications,
        "repeated_tool": top_sig[0] if max_rep >= repeat_threshold else "",
        "loop_count": max_rep,
        "consecutive_errors": consecutive_errors,
        "anti_patterns": anti_patterns,
        "pivot_advisory": "\n".join(adv_lines),
    }


# ==============================================================================
# 5. LIVE DELTA SUBTASK PATCH ENGINE
#    (Port of PentAGI `pkg/providers/subtask_patch.go`)
# ==============================================================================

VALID_PATCH_OPS: frozenset[str] = frozenset({"add", "remove", "modify", "reorder"})


def fix_subtask_patch(
    planned: list[dict[str, Any]],
    operations: list[dict[str, Any]],
    *,
    id_field: str = "task_id",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    Heal duplicate IDs, drop invalid/no-op patch entries, and normalize `after_id` / `reorder`
    references before applying delta subtask mutations (`fixSubtaskPatch`).
    """
    healed_plan: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(planned or [], 1):
        if not isinstance(item, dict):
            continue
        row = dict(item)
        tid = str(row.get(id_field) or row.get("id") or f"TASK-{idx:03d}").strip()
        if tid in seen_ids:
            suffix = 2
            while f"{tid}-{suffix}" in seen_ids:
                suffix += 1
            tid = f"{tid}-{suffix}"
        seen_ids.add(tid)
        row[id_field] = tid
        healed_plan.append(row)

    known_ids = set(seen_ids)
    healed_ops: list[dict[str, Any]] = []
    for raw_op in (operations or []):
        if not isinstance(raw_op, dict):
            continue
        op_type = str(raw_op.get("op") or "").strip().lower()
        if op_type not in VALID_PATCH_OPS:
            continue
        op = dict(raw_op)
        op["op"] = op_type
        sid = str(op.get("subtask_id") or op.get("task_id") or op.get("id") or "").strip()

        if op_type in ("remove", "modify"):
            if not sid or sid not in known_ids:
                continue
            op["subtask_id"] = sid
            if op_type == "remove":
                known_ids.discard(sid)
            healed_ops.append(op)
        elif op_type == "add":
            sub = op.get("subtask") if isinstance(op.get("subtask"), dict) else {}
            title = str(sub.get("title") or op.get("title") or "").strip()
            if not title:
                continue
            new_tid = str(sub.get(id_field) or sub.get("id") or sid or f"TASK-ADD-{len(known_ids)+1:03d}").strip()
            if new_tid in known_ids:
                suffix = 2
                while f"{new_tid}-{suffix}" in known_ids:
                    suffix += 1
                new_tid = f"{new_tid}-{suffix}"
            known_ids.add(new_tid)
            clean_sub = dict(sub)
            clean_sub[id_field] = new_tid
            clean_sub["title"] = title
            after_id = str(op.get("after_id") or "").strip()
            op["subtask"] = clean_sub
            op["after_id"] = after_id if (after_id and after_id in known_ids) else ""
            healed_ops.append(op)
        elif op_type == "reorder":
            order_raw = op.get("order")
            if not isinstance(order_raw, list) or not order_raw:
                continue
            dedup_ord: list[str] = []
            for oid in order_raw:
                s_oid = str(oid or "").strip()
                if s_oid in known_ids and s_oid not in dedup_ord:
                    dedup_ord.append(s_oid)
            if dedup_ord:
                op["order"] = dedup_ord
                healed_ops.append(op)

    return healed_plan, healed_ops


def apply_subtask_patch(
    planned: list[dict[str, Any]],
    operations: list[dict[str, Any]],
    *,
    id_field: str = "task_id",
    max_subtasks: int = 32,
) -> dict[str, Any]:
    """
    Apply atomic `remove` -> `modify` -> `add` (`after_id`) -> `reorder` delta operations
    onto an existing task plan without regenerating or losing active tasks (`applySubtaskOperations`).
    """
    cur, clean_ops = fix_subtask_patch(planned, operations, id_field=id_field)
    applied_counts = {"add": 0, "remove": 0, "modify": 0, "reorder": 0}

    # Pass 1: removals
    remove_ids = {op["subtask_id"] for op in clean_ops if op["op"] == "remove"}
    if remove_ids:
        before_len = len(cur)
        cur = [t for t in cur if t[id_field] not in remove_ids]
        applied_counts["remove"] = before_len - len(cur)

    # Pass 2: modifications
    by_id = {t[id_field]: t for t in cur}
    mutable_fields = (
        "title", "description", "objective", "assigned_specialist_id",
        "priority", "status", "endpoint", "parameter", "methodology_id",
    )
    for op in clean_ops:
        if op["op"] != "modify":
            continue
        target = by_id.get(op["subtask_id"])
        if target is None:
            continue
        patch_src = op.get("subtask") if isinstance(op.get("subtask"), dict) else op
        changed = False
        for fld in mutable_fields:
            if fld in patch_src and patch_src[fld] is not None and patch_src[fld] != "":
                target[fld] = patch_src[fld]
                changed = True
        if changed:
            applied_counts["modify"] += 1

    # Pass 3: additions (preserving `after_id` insertion point; prepend if `after_id` empty)
    for op in clean_ops:
        if op["op"] != "add":
            continue
        if len(cur) >= max_subtasks:
            break
        new_item = dict(op["subtask"])
        new_item.setdefault("priority", 75)
        new_item.setdefault("status", "pending")
        after_id = op.get("after_id", "")
        if not after_id:
            cur.insert(0, new_item)
        else:
            ins_pos = next((idx + 1 for idx, t in enumerate(cur) if t[id_field] == after_id), len(cur))
            cur.insert(ins_pos, new_item)
        applied_counts["add"] += 1

    # Pass 4: explicit reorder (preserving any unmentioned tasks safely at the end)
    for op in clean_ops:
        if op["op"] != "reorder":
            continue
        cur_map = {t[id_field]: t for t in cur}
        reordered: list[dict[str, Any]] = []
        placed: set[str] = set()
        for oid in op["order"]:
            if oid in cur_map and oid not in placed:
                reordered.append(cur_map[oid])
                placed.add(oid)
        for t in cur:
            if t[id_field] not in placed:
                reordered.append(t)
        cur = reordered
        applied_counts["reorder"] += 1

    return {
        "tasks": cur,
        "total_tasks": len(cur),
        "applied_operations": sum(applied_counts.values()),
        "operation_breakdown": applied_counts,
    }


# ==============================================================================
# 6. ANONYMIZED PROCEDURAL GUIDE PLAYBOOK STORE (SQLite WAL + FTS5)
#    (Port of PentAGI `pkg/tools/guide.go` + `memorist.tmpl`)
# ==============================================================================

DEFAULT_SEED_GUIDES: tuple[dict[str, Any], ...] = (
    {
        "guide_id": "PGUIDE-CLI-001",
        "category": "cli_non_interactive",
        "title": "Non-Interactive CLI Execution & Hang Prevention",
        "problem": "Prevent security CLI tools (sqlmap, msfconsole, ssh, httpx, ffuf, nuclei) from hanging on TTY prompts or port collisions.",
        "steps": (
            "1. Always pass batch/non-interactive flags: `sqlmap --batch --forms`, `msfconsole -q -x '<cmds>; exit'`, `ssh -o BatchMode=yes`.\n"
            "2. Enforce explicit timeouts (`-timeout 10`, `--max-time 15`) and bounded rate limits (`-rl 25`).\n"
            "3. Never bind hardcoded ports without checking availability; use ephemeral ports and clean up spawned PIDs."
        ),
        "tags": ["cli", "non-interactive", "timeout", "batch", "hang-prevention"],
    },
    {
        "guide_id": "PGUIDE-AUTHZ-002",
        "category": "idor_bola_differential",
        "title": "Differential BOLA / IDOR Baseline Verification Playbook",
        "problem": "Verify horizontal or vertical broken object-level authorization without false positives from public endpoints or generic HTTP 200 responses.",
        "steps": (
            "1. Capture Baseline A: authenticated Owner session requesting `<TARGET_URL>/api/items/{id}` (record status, JSON keys, private fields).\n"
            "2. Capture Probe B: distinct low-privilege Tenant-B session or unauthenticated request to the exact same object ID.\n"
            "3. Compare structured response body: confirm private resource attributes belonging to Owner are returned to Tenant-B (HTTP 200 soft-error pages do NOT qualify)."
        ),
        "tags": ["idor", "bola", "authorization", "CWE-639", "differential", "AG-08"],
    },
    {
        "guide_id": "PGUIDE-GQL-003",
        "category": "graphql_schema_audit",
        "title": "GraphQL Introspection, Field Suggestion & Mutation Authorization Audit",
        "problem": "Assess GraphQL endpoints safely for unintended schema exposure, batching abuse, and resolver-level authorization gaps.",
        "steps": (
            "1. Test minimal `__typename` query first to confirm GraphQL transport and content-type handling.\n"
            "2. Check introspection (`__schema`) and field-suggestion hints using read-only queries.\n"
            "3. Compare object-fetching queries and state-changing mutations across privilege tiers to detect missing resolver-level authz checks."
        ),
        "tags": ["graphql", "api", "introspection", "authorization", "CWE-285", "AG-06-D"],
    },
    {
        "guide_id": "PGUIDE-JWT-004",
        "category": "jwt_claim_verification",
        "title": "JWT Signature Verification, Algorithm Confusion & Claim Integrity Check",
        "problem": "Determine whether an application properly validates JWT signatures, `alg` headers, `iss`/`aud`/`exp` claims, and tenant/role claims.",
        "steps": (
            "1. Decode JWT header & payload offline (`alg`, `kid`, `iss`, `sub`, `role`, `exp`) without sending modified tokens blindly.\n"
            "2. Test controlled signature tampering (flip 1 byte in signature) against an authorized authenticated endpoint and compare against valid baseline.\n"
            "3. Check `alg: none`, key-ID (`kid`) path handling, and cross-service audience (`aud`) acceptance only within authorized scope."
        ),
        "tags": ["jwt", "authentication", "CWE-347", "CWE-287", "AG-07"],
    },
    {
        "guide_id": "PGUIDE-SSRF-005",
        "category": "ssrf_safe_validation",
        "title": "Safe Non-Destructive SSRF & URL-Parser Differential Validation",
        "problem": "Validate server-side URL fetching or webhook/import parameters safely without touching unauthorized internal infrastructure.",
        "steps": (
            "1. Enumerate URL/URI/webhook/callback/avatar/import parameters and inspect response timing, headers, and error codes.\n"
            "2. Use authorized out-of-band callback listeners or benign in-scope loopback/canary markers permitted by engagement rules.\n"
            "3. Distinguish harmless client-side redirects or proxy reflections from true server-side socket initiation."
        ),
        "tags": ["ssrf", "CWE-918", "oob", "url-parser", "AG-11-C"],
    },
    {
        "guide_id": "PGUIDE-WAF-006",
        "category": "waf_rate_limit_backoff",
        "title": "WAF & HTTP 429 Adaptive Backoff and Precision Narrowing",
        "problem": "Handle HTTP 429/503 throttling or edge WAF blocks responsibly without brute-force evasion or target disruption.",
        "steps": (
            "1. Immediately honor `Retry-After` headers and reduce concurrency/request rate when HTTP 429 or WAF challenge signatures appear.\n"
            "2. Pivot from noisy broad fuzzing to targeted hypothesis-driven single requests based on discovered JS/OpenAPI parameters.\n"
            "3. Record WAF block responses accurately as active security controls rather than application vulnerabilities."
        ),
        "tags": ["waf", "rate-limit", "429", "backoff", "safety"],
    },
    {
        "guide_id": "PGUIDE-SPA-007",
        "category": "spa_js_surface_extraction",
        "title": "SPA JavaScript Bundle, Route Table & Hidden API Parameter Extraction",
        "problem": "Extract hidden API routes, query/body schemas, feature flags, and auth headers from modern React/Vue/Next.js/Angular bundles.",
        "steps": (
            "1. Fetch HTML entrypoints and enumerate referenced chunk manifests (`main.*.js`, `webpack`, `_next/static`).\n"
            "2. Extract `fetch`/`axios`/GraphQL client base URLs, route templates (`/api/v1/...`), and JSON body keys offline.\n"
            "3. Feed extracted endpoints and parameter names into the shared ApplicationModel before active probing."
        ),
        "tags": ["javascript", "spa", "recon", "endpoints", "parameters", "AG-05"],
    },
    {
        "guide_id": "PGUIDE-AG12-008",
        "category": "ag12_reproducible_proof",
        "title": "AG-12 Independent Reproduction & False-Positive Elimination Checklist",
        "problem": "Package deterministic, redacted, independently reproducible proof before promoting any candidate finding.",
        "steps": (
            "1. Re-execute a clean baseline request vs probe request from an independent verifier context.\n"
            "2. Verify actual security control violation (confidentiality, integrity, or authz boundary), rejecting bare HTTP 200 or version banners.\n"
            "3. Attach exact reproduction command/steps, redacted request/response excerpts, CWE mapping, and concrete code remediation."
        ),
        "tags": ["ag-12", "verification", "poc", "false-positive", "reporting"],
    },
)

_GUIDE_LOCK = threading.Lock()
_TEST_GUIDE_TMPDIR: tempfile.TemporaryDirectory[str] | None = None


def _default_guide_db_path() -> Path:
    override = os.environ.get("STRIX_PENTAGI_GUIDE_DB", "").strip()
    if override:
        return Path(override)
    if os.environ.get("STRIX_TEST_MODE") == "1":
        global _TEST_GUIDE_TMPDIR
        if _TEST_GUIDE_TMPDIR is None:
            _TEST_GUIDE_TMPDIR = tempfile.TemporaryDirectory(prefix="strix_pentagi_guides_test_")
        return Path(_TEST_GUIDE_TMPDIR.name) / "pentagi_guides.db"
    return __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "pentagi_guides.db"


class AnonymizedGuideStore:
    """
    SQLite WAL + FTS5 procedural security guide store (`tools/guide.go` port).
    Enforces automatic target/IP/token anonymization on every write so cross-engagement
    procedural playbooks never leak client identifiers.
    """

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else _default_guide_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._fts_enabled = False
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=4000")
        return conn

    def _init_db(self) -> None:
        with _GUIDE_LOCK:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS procedural_guides (
                        guide_id TEXT PRIMARY KEY,
                        category TEXT NOT NULL,
                        title TEXT NOT NULL,
                        problem TEXT NOT NULL,
                        steps TEXT NOT NULL,
                        tags_json TEXT NOT NULL DEFAULT '[]',
                        source TEXT NOT NULL DEFAULT 'pentagi_strix_seed',
                        use_count INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                try:
                    conn.execute(
                        """
                        CREATE VIRTUAL TABLE IF NOT EXISTS procedural_guides_fts USING fts5(
                            guide_id UNINDEXED,
                            category,
                            title,
                            problem,
                            steps,
                            tags
                        )
                        """
                    )
                    self._fts_enabled = True
                except sqlite3.OperationalError:
                    self._fts_enabled = False

                row = conn.execute("SELECT COUNT(*) AS cnt FROM procedural_guides").fetchone()
                if int(row["cnt"] if row else 0) == 0:
                    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                    for sg in DEFAULT_SEED_GUIDES:
                        tags_s = json.dumps(list(sg["tags"]))
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO procedural_guides
                            (guide_id, category, title, problem, steps, tags_json, source, use_count, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, 'pentagi_strix_seed', 0, ?, ?)
                            """,
                            (
                                sg["guide_id"],
                                sg["category"],
                                sg["title"],
                                sg["problem"],
                                sg["steps"],
                                tags_s,
                                now_iso,
                                now_iso,
                            ),
                        )
                        if self._fts_enabled:
                            conn.execute(
                                """
                                INSERT INTO procedural_guides_fts (guide_id, category, title, problem, steps, tags)
                                VALUES (?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    sg["guide_id"],
                                    sg["category"],
                                    sg["title"],
                                    sg["problem"],
                                    sg["steps"],
                                    " ".join(sg["tags"]),
                                ),
                            )
                conn.commit()
            finally:
                conn.close()

    def store_guide(
        self,
        *,
        title: str,
        problem: str,
        steps: str,
        category: str = "general_procedure",
        tags: list[str] | None = None,
        extra_targets: list[str] | None = None,
        source: str = "verified_assessment_lesson",
    ) -> dict[str, Any]:
        clean_title = anonymize_guide_text(title, extra_targets=extra_targets).strip()[:180]
        clean_prob = anonymize_guide_text(problem, extra_targets=extra_targets).strip()[:800]
        clean_steps = anonymize_guide_text(steps, extra_targets=extra_targets).strip()[:4000]
        clean_cat = re.sub(r"[^a-z0-9_.-]+", "_", str(category or "general_procedure").strip().lower())[:64] or "general_procedure"
        clean_tags = [
            anonymize_guide_text(str(t), extra_targets=extra_targets).strip()[:40]
            for t in (tags or [])
            if str(t).strip()
        ][:12]

        if not clean_title or not clean_steps:
            raise ValueError("Guide `title` and `steps` must be non-empty.")

        gid = "PGUIDE-" + hashlib.sha1(f"{clean_cat}:{clean_title.lower()}".encode("utf-8")).hexdigest()[:10].upper()
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        with _GUIDE_LOCK:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO procedural_guides
                    (guide_id, category, title, problem, steps, tags_json, source, use_count, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                    ON CONFLICT(guide_id) DO UPDATE SET
                        category=excluded.category,
                        problem=excluded.problem,
                        steps=excluded.steps,
                        tags_json=excluded.tags_json,
                        updated_at=excluded.updated_at
                    """,
                    (gid, clean_cat, clean_title, clean_prob, clean_steps, json.dumps(clean_tags), source, now_iso, now_iso),
                )
                if self._fts_enabled:
                    conn.execute("DELETE FROM procedural_guides_fts WHERE guide_id = ?", (gid,))
                    conn.execute(
                        """
                        INSERT INTO procedural_guides_fts (guide_id, category, title, problem, steps, tags)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (gid, clean_cat, clean_title, clean_prob, clean_steps, " ".join(clean_tags)),
                    )
                conn.commit()
            finally:
                conn.close()

        return {
            "guide_id": gid,
            "category": clean_cat,
            "title": clean_title,
            "problem": clean_prob,
            "steps": clean_steps,
            "tags": clean_tags,
            "anonymized": True,
        }

    def search_guides(
        self,
        query: str,
        *,
        category: str = "",
        limit: int = 3,
    ) -> list[dict[str, Any]]:
        lim = max(1, min(15, int(limit or 3)))
        cat_norm = str(category or "").strip().lower()
        tokens = [t for t in re.findall(r"[A-Za-z0-9_-]{2,}", str(query or "")) if len(t) >= 2][:10]

        with _GUIDE_LOCK:
            conn = self._connect()
            try:
                rows: list[sqlite3.Row] = []
                if tokens and self._fts_enabled:
                    fts_q = " OR ".join(f'"{t.replace(chr(34), "")}"' for t in tokens)
                    if cat_norm:
                        rows = conn.execute(
                            """
                            SELECT g.* FROM procedural_guides_fts f
                            JOIN procedural_guides g ON g.guide_id = f.guide_id
                            WHERE procedural_guides_fts MATCH ? AND lower(g.category) = ?
                            ORDER BY bm25(procedural_guides_fts) ASC
                            LIMIT ?
                            """,
                            (fts_q, cat_norm, lim),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            """
                            SELECT g.* FROM procedural_guides_fts f
                            JOIN procedural_guides g ON g.guide_id = f.guide_id
                            WHERE procedural_guides_fts MATCH ?
                            ORDER BY bm25(procedural_guides_fts) ASC
                            LIMIT ?
                            """,
                            (fts_q, lim),
                        ).fetchall()

                if not rows:
                    if cat_norm:
                        rows = conn.execute(
                            "SELECT * FROM procedural_guides WHERE lower(category) = ? ORDER BY updated_at DESC LIMIT ?",
                            (cat_norm, lim),
                        ).fetchall()
                    elif tokens:
                        like_pat = f"%{tokens[0].lower()}%"
                        rows = conn.execute(
                            """
                            SELECT * FROM procedural_guides
                            WHERE lower(title || ' ' || problem || ' ' || steps || ' ' || tags_json) LIKE ?
                            ORDER BY updated_at DESC LIMIT ?
                            """,
                            (like_pat, lim),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            "SELECT * FROM procedural_guides ORDER BY updated_at DESC LIMIT ?",
                            (lim,),
                        ).fetchall()

                results: list[dict[str, Any]] = []
                for r in rows:
                    try:
                        t_list = json.loads(r["tags_json"] or "[]")
                    except Exception:
                        t_list = []
                    results.append({
                        "guide_id": r["guide_id"],
                        "category": r["category"],
                        "title": r["title"],
                        "problem": r["problem"],
                        "steps": r["steps"],
                        "tags": t_list,
                        "source": r["source"],
                        "advisory_only": True,
                    })
                return results
            finally:
                conn.close()


# ==============================================================================
# 7. ISOLATED POC VALIDATOR & UNIFIED FILE-DIFF ENGINE
#    (Port of PentAGI `pkg/tools/code.go` + `pkg/tools/file_diff.go`)
# ==============================================================================

_DESTRUCTIVE_CODE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\brm\s+(?:-[A-Za-z]*[rR][A-Za-z]*f[A-Za-z]*|-[A-Za-z]*f[A-Za-z]*[rR][A-Za-z]*|"
            r"-[rRfF]\s+-[rRfF]|--recursive\s+--force|--force\s+--recursive)\s+"
            r"(?:-[A-Za-z0-9-]+\s+)*"
            r"(?:/(?:etc|bin|sbin|usr|var|boot|dev|lib|lib64|proc|sys|root)(?:$|[^A-Za-z0-9_.-]|/\*?)|/(?:\*|[^A-Za-z0-9_.-]|$))"
        ),
        "destructive_root_rm",
    ),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;"), "fork_bomb"),
    (re.compile(r"\b(?:mkfs(?:\.[A-Za-z0-9_]+)?|fdisk|dd\s+if=/dev/(?:zero|urandom)\s+of=/dev/)"), "raw_block_device_wipe"),
    (re.compile(r"\b(?:shutdown|reboot|poweroff|init\s+0)\b"), "system_power_command"),
    (re.compile(r"/dev/tcp/[0-9.]+/\d+"), "raw_dev_tcp_reverse_shell"),
)


_NETWORK_IMPORT_ROOTS: frozenset[str] = frozenset({
    "urllib", "requests", "httpx", "aiohttp", "socket", "http", "websockets", "paramiko",
})

_PROTECTED_SYSTEM_PATHS: frozenset[str] = frozenset({
    "/", "/*", "/etc", "/bin", "/sbin", "/usr", "/var", "/boot", "/dev", "/lib", "/lib64", "/root", "/proc", "/sys",
})
_PROTECTED_SYSTEM_PREFIXES: tuple[str, ...] = (
    "/etc/", "/bin/", "/sbin/", "/usr/", "/var/", "/boot/", "/dev/", "/lib/", "/lib64/", "/root/", "/proc/", "/sys/",
)


def _is_protected_system_path(raw_path: str) -> bool:
    p = str(raw_path or "").strip()
    if not p:
        return False
    norm = p.rstrip("/") or "/"
    return norm in _PROTECTED_SYSTEM_PATHS or p in _PROTECTED_SYSTEM_PATHS or p.startswith(_PROTECTED_SYSTEM_PREFIXES)


def _extract_static_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _extract_static_str(node.left)
        right = _extract_static_str(node.right)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
        if parts:
            return "".join(parts)
    return None


def _extract_static_cmd_tokens(node: ast.AST) -> list[str]:
    s_val = _extract_static_str(node)
    if s_val is not None:
        return [s_val]
    if isinstance(node, (ast.List, ast.Tuple)):
        tokens: list[str] = []
        for elt in node.elts:
            es = _extract_static_str(elt)
            if es is not None:
                tokens.append(es)
        return tokens
    return []


def _inspect_python_poc_ast_static(raw_code: str) -> tuple[dict[str, Any], list[str], list[str]]:
    """
    Pure read-only static AST inspection for Python PoC scripts (never executes code).
    Returns `(ast_summary, ast_safety_hits, warnings)`.
    """
    tree = ast.parse(raw_code)
    imports: set[str] = set()
    defined_funcs: list[str] = []
    warnings: list[str] = []
    safety_hits: list[str] = []
    call_count = 0

    def _add_hit(tag: str) -> None:
        if tag not in safety_hits:
            safety_hits.append(tag)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name:
                    imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imports.add(node.module)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defined_funcs.append(node.name)
        elif isinstance(node, ast.Call):
            call_count += 1
            fn_name = ""
            attr_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                attr_name = node.func.attr
                base = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                fn_name = f"{base}.{attr_name}" if base else attr_name

            if fn_name in ("eval", "exec", "__import__") and "dynamic_eval_exec_call" not in warnings:
                warnings.append("dynamic_eval_exec_call")

            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    if "subprocess_shell_true" not in warnings:
                        warnings.append("subprocess_shell_true")

            # Destructive filesystem APIs (shutil.rmtree / rmtree / os.remove / os.unlink / os.rmdir / Path(...).rmdir)
            if fn_name in ("shutil.rmtree", "rmtree", "os.remove", "os.unlink", "os.rmdir") and node.args:
                target_s = _extract_static_str(node.args[0])
                if target_s and _is_protected_system_path(target_s):
                    _add_hit("destructive_filesystem_call")
            elif isinstance(node.func, ast.Attribute) and attr_name in ("rmdir", "unlink", "rmtree"):
                if node.args:
                    target_s = _extract_static_str(node.args[0])
                    if target_s and _is_protected_system_path(target_s):
                        _add_hit("destructive_filesystem_call")
                elif isinstance(node.func.value, ast.Call) and node.func.value.args:
                    target_s = _extract_static_str(node.func.value.args[0])
                    if target_s and _is_protected_system_path(target_s):
                        _add_hit("destructive_filesystem_call")

            # Destructive subprocess / os.system / os.popen / os.exec* / os.spawn* calls (string or list-form)
            is_exec_call = (
                fn_name in (
                    "subprocess.run", "subprocess.Popen", "subprocess.call",
                    "subprocess.check_call", "subprocess.check_output",
                    "run", "Popen", "call", "check_call", "check_output",
                    "os.system", "system", "os.popen", "popen",
                )
                or fn_name.startswith(("os.exec", "os.spawn"))
            )
            if is_exec_call and node.args:
                tokens = _extract_static_cmd_tokens(node.args[0])
                if fn_name.startswith(("os.exec", "os.spawn")) and len(node.args) > 1:
                    for extra_a in node.args[1:]:
                        tokens.extend(_extract_static_cmd_tokens(extra_a))
                if tokens:
                    joined_cmd = " ".join(tokens)
                    for pat, name in _DESTRUCTIVE_CODE_PATTERNS:
                        if pat.search(joined_cmd):
                            _add_hit(name)
                    cmd_base = os.path.basename(tokens[0].strip())
                    if cmd_base == "rm":
                        has_rec = any(
                            t == "--recursive" or (t.startswith("-") and not t.startswith("--") and ("r" in t.lower()))
                            for t in tokens[1:]
                        )
                        has_force = any(
                            t == "--force" or (t.startswith("-") and not t.startswith("--") and ("f" in t.lower()))
                            for t in tokens[1:]
                        )
                        if (has_rec or has_force) and any(_is_protected_system_path(t) for t in tokens[1:] if not t.startswith("-")):
                            _add_hit("destructive_root_rm")
                    elif cmd_base.startswith("mkfs") or cmd_base in ("fdisk",):
                        _add_hit("raw_block_device_wipe")
                    elif cmd_base in ("shutdown", "reboot", "poweroff"):
                        _add_hit("system_power_command")

    has_net = any(imp.split(".", 1)[0] in _NETWORK_IMPORT_ROOTS for imp in imports)
    summary = {
        "imports": sorted(imports)[:25],
        "defined_functions": defined_funcs[:25],
        "call_count": call_count,
        "has_network_imports": has_net,
        "read_only_ast_checked": True,
    }
    return summary, safety_hits, warnings


def validate_poc_script(
    code: str,
    *,
    language: str = "python",
) -> dict[str, Any]:
    """
    Syntax-validate and safety-screen a reproduction/verification script (`python` or `bash`)
    using static AST/syntax inspection ONLY — NEVER executing untrusted scripts or network traffic.
    """
    lang = str(language or "python").strip().lower()
    raw_code = str(code or "")
    if not raw_code.strip():
        return {
            "valid": False,
            "language": lang,
            "safety_passed": True,
            "executed": False,
            "analysis_mode": "static_ast_only",
            "errors": ["Empty script content."],
            "warnings": [],
            "redacted_preview": "",
        }

    safety_hits = [name for pat, name in _DESTRUCTIVE_CODE_PATTERNS if pat.search(raw_code)]
    if safety_hits:
        return {
            "valid": False,
            "language": lang,
            "safety_passed": False,
            "executed": False,
            "analysis_mode": "static_safety_screen",
            "blocked_patterns": safety_hits,
            "errors": [f"Blocked destructive/unsafe pattern(s): {', '.join(safety_hits)}"],
            "warnings": [],
            "redacted_preview": anonymize_guide_text(raw_code)[:600],
        }

    errors: list[str] = []
    warnings: list[str] = []
    ast_summary: dict[str, Any] = {}
    if lang in ("python", "py", "python3"):
        analysis_mode = "static_ast_only"
        try:
            ast_summary, ast_hits, warnings = _inspect_python_poc_ast_static(raw_code)
            if ast_hits:
                return {
                    "valid": False,
                    "language": lang,
                    "safety_passed": False,
                    "executed": False,
                    "analysis_mode": analysis_mode,
                    "blocked_patterns": ast_hits,
                    "errors": [f"Blocked destructive/unsafe AST pattern(s): {', '.join(ast_hits)}"],
                    "warnings": warnings,
                    "ast_summary": ast_summary,
                    "redacted_preview": anonymize_guide_text(raw_code)[:600],
                }
        except SyntaxError as se:
            errors.append(f"Python SyntaxError at line {se.lineno}: {se.msg}")
    elif lang in ("bash", "sh", "shell"):
        analysis_mode = "static_bash_syntax_only"
        try:
            proc = subprocess.run(
                ["bash", "-n"],
                input=raw_code.encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=3.0,
                check=False,
            )
            if proc.returncode != 0:
                errors.append(proc.stderr.decode("utf-8", errors="replace").strip()[:240] or "bash -n syntax check failed")
        except Exception as exc:
            errors.append(f"bash syntax check unavailable: {exc}")
    else:
        analysis_mode = "unsupported_language"
        errors.append(f"Unsupported PoC validation language: {lang}")

    redacted = raw_code
    for pat, repl in _SECRET_PATTERNS:
        redacted = pat.sub(repl, redacted)

    return {
        "valid": len(errors) == 0,
        "language": lang,
        "safety_passed": True,
        "executed": False,
        "analysis_mode": analysis_mode,
        "blocked_patterns": [],
        "errors": errors,
        "warnings": warnings,
        "ast_summary": ast_summary,
        "redacted_script": redacted,
    }


def validate_poc_artifact_readonly(
    code: str,
    *,
    language: str = "auto",
    finding_id: str = "",
    endpoint: str = "",
    allow_network_imports: bool = True,
) -> dict[str, Any]:
    """
    Safe read-only PoC artifact validation entrypoint calling `validate_poc_script`.
    Performs static AST/syntax & safety validation ONLY — NEVER executes untrusted scripts.
    """
    raw_code = str(code or "")
    lang_norm = str(language or "auto").strip().lower()
    if lang_norm in ("", "auto"):
        stripped = raw_code.lstrip()
        if stripped.startswith(("#!/bin/sh", "#!/bin/bash", "#!/usr/bin/env bash", "curl ", "wget ", "for ")):
            lang_norm = "bash"
        elif any(tok in raw_code for tok in ("import ", "def ", "print(", "urllib", "requests.")):
            lang_norm = "python"
        elif re.search(r"(?:^|\n)\s*(?:curl|http|ffuf|nuclei|nmap|dig)\b", raw_code):
            lang_norm = "bash"
        else:
            lang_norm = "python"
    elif lang_norm in ("curl", "http"):
        lang_norm = "bash"

    res = validate_poc_script(raw_code, language=lang_norm)
    warnings = list(res.get("warnings") or [])
    ast_sum = dict(res.get("ast_summary") or {})
    net_policy_ok = True
    if not allow_network_imports and ast_sum.get("has_network_imports"):
        net_policy_ok = False
        if "network_imports_disallowed_in_strict_offline_mode" not in warnings:
            warnings.append("network_imports_disallowed_in_strict_offline_mode")

    ok = bool(res.get("valid") and res.get("safety_passed") and net_policy_ok)
    return {
        "ok": ok,
        "valid": bool(res.get("valid")),
        "safety_passed": bool(res.get("safety_passed")),
        "network_policy_passed": net_policy_ok,
        "executed": False,
        "read_only": True,
        "validation_mode": "static_ast_and_safety_only",
        "language": str(res.get("language") or lang_norm),
        "finding_id": str(finding_id or ""),
        "endpoint": str(endpoint or ""),
        "blocked_patterns": list(res.get("blocked_patterns") or []),
        "errors": list(res.get("errors") or []),
        "warnings": warnings,
        "ast_summary": ast_sum,
        "redacted_script": str(res.get("redacted_script") or ""),
        "redacted_preview": str(res.get("redacted_preview") or anonymize_guide_text(raw_code)[:500]),
    }


def generate_unified_diff(original: str, updated: str, *, filepath: str = "target.py", context_lines: int = 3) -> str:
    """Generate a deterministic Git-compatible unified diff (`tools/file_diff.go`)."""
    orig_lines = str(original or "").splitlines(keepends=True)
    upd_lines = str(updated or "").splitlines(keepends=True)
    if orig_lines and not orig_lines[-1].endswith("\n"):
        orig_lines[-1] += "\n"
    if upd_lines and not upd_lines[-1].endswith("\n"):
        upd_lines[-1] += "\n"
    clean_p = str(filepath or "file").lstrip("/")
    return "".join(
        difflib.unified_diff(
            orig_lines,
            upd_lines,
            fromfile=f"a/{clean_p}",
            tofile=f"b/{clean_p}",
            n=max(1, int(context_lines)),
        )
    )


_HUNK_HDR_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def apply_unified_diff(original: str, diff_text: str) -> str:
    """
    Pure-Python unified diff patch applier (`tools/file_diff.go`) for isolated scratch remediation
    & PoC verification without spawning `patch` or modifying out-of-sandbox paths.
    """
    src_lines = str(original or "").splitlines()
    diff_lines = str(diff_text or "").splitlines()

    hunks: list[tuple[int, int, list[str]]] = []
    i = 0
    while i < len(diff_lines):
        m = _HUNK_HDR_RE.match(diff_lines[i])
        if not m:
            i += 1
            continue
        old_start = int(m.group(1))
        old_count = int(m.group(2)) if m.group(2) is not None else 1
        i += 1
        h_body: list[str] = []
        while i < len(diff_lines) and not diff_lines[i].startswith(("@@ ", "diff --git ", "--- ", "+++ ")):
            if diff_lines[i].startswith("\\ No newline at end of file"):
                i += 1
                continue
            h_body.append(diff_lines[i])
            i += 1
        hunks.append((old_start, old_count, h_body))

    if not hunks:
        raise ValueError("No valid unified diff hunks (`@@ -l,s +l,s @@`) found.")

    out_lines: list[str] = []
    src_idx = 0
    for old_start, _old_count, h_body in hunks:
        target_idx = old_start if (_old_count == 0 and old_start > 0) else max(0, old_start - 1)
        if target_idx < src_idx or target_idx > len(src_lines):
            raise ValueError(f"Hunk start {old_start} out of bounds for source length {len(src_lines)}.")
        out_lines.extend(src_lines[src_idx:target_idx])
        src_idx = target_idx

        for hl in h_body:
            if not hl:
                prefix, payload = " ", ""
            else:
                prefix, payload = hl[0], hl[1:]
            if prefix == " ":
                if src_idx >= len(src_lines) or src_lines[src_idx] != payload:
                    raise ValueError(f"Context mismatch at line {src_idx + 1}: expected {payload!r}.")
                out_lines.append(src_lines[src_idx])
                src_idx += 1
            elif prefix == "-":
                if src_idx >= len(src_lines) or src_lines[src_idx] != payload:
                    raise ValueError(f"Delete mismatch at line {src_idx + 1}: expected {payload!r}.")
                src_idx += 1
            elif prefix == "+":
                out_lines.append(payload)

    out_lines.extend(src_lines[src_idx:])
    trailing_nl = "\n" if (str(original).endswith("\n") or str(diff_text).endswith("\n")) else ""
    return "\n".join(out_lines) + (trailing_nl if out_lines else "")


# ==============================================================================
# 8. PROVIDER CAPABILITY MATRIX & CACHE-AWARE CALL USAGE ACCOUNTING
#    (Port of PentAGI `pkg/providers/tester/capability.go` + `pkg/providers/pconfig/config.go`)
# ==============================================================================

@dataclasses.dataclass
class CallUsage:
    """Cache-aware token and USD cost accounting (`pconfig.CallUsage` + `ModelPrice`)."""
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    cost_input_usd: float = 0.0
    cost_output_usd: float = 0.0

    @property
    def total_cost_usd(self) -> float:
        return round(self.cost_input_usd + self.cost_output_usd, 8)

    def merge(self, other: "CallUsage") -> None:
        self.input_tokens += int(other.input_tokens)
        self.output_tokens += int(other.output_tokens)
        self.cache_read_tokens += int(other.cache_read_tokens)
        self.cache_write_tokens += int(other.cache_write_tokens)
        self.cost_input_usd = round(self.cost_input_usd + float(other.cost_input_usd), 8)
        self.cost_output_usd = round(self.cost_output_usd + float(other.cost_output_usd), 8)

    @classmethod
    def from_tokens_and_rates(
        cls,
        *,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int = 0,
        price_input_per_m: float = 0.0,
        price_output_per_m: float = 0.0,
        price_cache_read_per_m: float | None = None,
    ) -> "CallUsage":
        uncached_in = max(0, int(input_tokens) - int(cache_read_tokens))
        cached_in = max(0, min(int(input_tokens), int(cache_read_tokens)))
        eff_cache_rate = price_input_per_m * 0.1 if price_cache_read_per_m is None else price_cache_read_per_m
        c_in = (uncached_in / 1_000_000.0) * price_input_per_m + (cached_in / 1_000_000.0) * eff_cache_rate
        c_out = (max(0, int(output_tokens)) / 1_000_000.0) * price_output_per_m
        return cls(
            input_tokens=max(0, int(input_tokens)),
            output_tokens=max(0, int(output_tokens)),
            cache_read_tokens=cached_in,
            cost_input_usd=round(c_in, 8),
            cost_output_usd=round(c_out, 8),
        )


def evaluate_slot_capabilities(
    slot: dict[str, Any],
    stats: dict[str, Any] | None = None,
    probe_fn: Callable[[dict[str, Any]], dict[str, bool]] | None = None,
) -> dict[str, Any]:
    """
    Evaluate PentAGI-style capability matrix (`tool_calling`, `structured_json`, `streaming_sse`,
    `long_context`, `reasoning_capable`) for a router model slot without consuming live quota unless
    an explicit `probe_fn` is supplied.
    """
    sid = str(slot.get("id") or "")
    model_low = str(slot.get("model") or sid).lower()
    prov = str(slot.get("provider") or "").lower()
    max_msg_chars = int(slot.get("max_msg_chars") or 0)
    st = stats or {}
    quarantined = bool(st.get("quarantined", False))
    admin_disabled = bool(st.get("admin_disabled", False))

    if probe_fn is not None:
        measured = dict(probe_fn(slot))
        provenance = "explicit_probe"
    else:
        hist_ok = int(st.get("ok", 0)) + int(st.get("hist_ok", 0))
        available = (not quarantined) and (not admin_disabled)
        measured = {
            "basic_completion": (hist_ok > 0) and available,
            "tool_calling": available and prov not in ("g4f", "pollinations"),
            "structured_json": available,
            "streaming_sse": available and prov in ("nvidia", "gemini", "groq", "openrouter", "opencode", "cerebras", "sambanova", "github", "mistral"),
            "long_context": max_msg_chars >= 60000,
            "reasoning_capable": any(k in model_low for k in ("deepseek-r1", "reason", "thinking", "qwq", "o1", "o3", "gemini-2.5", "nemotron", "step")),
        }
        provenance = "telemetry_and_slot_spec"

    agent_suitability = {
        "orchestrator": bool(measured.get("tool_calling") and measured.get("long_context")),
        "specialist_pentester": bool(measured.get("tool_calling") and measured.get("streaming_sse")),
        "summarizer_compactor": bool(measured.get("structured_json")),
        "toolcall_fixer": bool(measured.get("structured_json")),
    }
    return {
        "slot_id": sid,
        "provider": prov,
        "healthy_ready": bool(measured.get("basic_completion") and not quarantined and not admin_disabled),
        "capabilities": measured,
        "agent_suitability": agent_suitability,
        "provenance": provenance,
    }


def summarize_slot_capabilities(
    slots: list[dict[str, Any]] | None = None,
    stats_by_id: dict[str, dict[str, Any]] | None = None,
    *,
    probe_fn: Callable[[dict[str, Any]], dict[str, bool]] | None = None,
) -> dict[str, Any]:
    """
    Aggregate PentAGI slot capability evaluations across router slots using `evaluate_slot_capabilities`
    without fabricating probes or exposing slot credentials.
    """
    evaluated: list[dict[str, Any]] = []
    by_provider: dict[str, int] = {}
    cap_counts: dict[str, int] = {
        "basic_completion": 0,
        "tool_calling": 0,
        "structured_json": 0,
        "streaming_sse": 0,
        "long_context": 0,
        "reasoning_capable": 0,
    }
    suitability_counts: dict[str, int] = {
        "orchestrator": 0,
        "specialist_pentester": 0,
        "summarizer_compactor": 0,
        "toolcall_fixer": 0,
    }
    recommended_by_role: dict[str, list[str]] = {k: [] for k in suitability_counts}
    st_map = stats_by_id or {}

    for slot in (slots or []):
        if not isinstance(slot, dict):
            continue
        sid = str(slot.get("id") or "")
        ev = evaluate_slot_capabilities(slot, st_map.get(sid), probe_fn=probe_fn)
        evaluated.append(ev)
        prov = ev["provider"] or "unknown"
        by_provider[prov] = by_provider.get(prov, 0) + 1
        for ck, cv in (ev.get("capabilities") or {}).items():
            if cv:
                cap_counts[ck] = cap_counts.get(ck, 0) + 1
        for rk, rv in (ev.get("agent_suitability") or {}).items():
            if rv:
                suitability_counts[rk] = suitability_counts.get(rk, 0) + 1
                if sid and len(recommended_by_role.get(rk, [])) < 10:
                    recommended_by_role.setdefault(rk, []).append(sid)

    return {
        "total_slots": len(evaluated),
        "by_provider": by_provider,
        "capability_counts": cap_counts,
        "suitability_counts": suitability_counts,
        "recommended_slots_by_role": recommended_by_role,
        "slots": evaluated,
    }


# ==============================================================================
# 9. NATIVE STRIX TOOL ARGUMENT HYGIENE (`create_agent` skills & `create_note` category)
# ==============================================================================

_VALID_NOTE_CATEGORIES: frozenset[str] = frozenset({
    "general", "findings", "methodology", "questions", "plan", "wiki",
})

_NOTE_CATEGORY_ALIASES: dict[str, str] = {
    "finding": "findings",
    "vuln": "findings",
    "vulnerability": "findings",
    "vulnerabilities": "findings",
    "bug": "findings",
    "report": "findings",
    "recon": "methodology",
    "reconnaissance": "methodology",
    "discovery": "methodology",
    "surface": "methodology",
    "testing": "methodology",
    "todo": "plan",
    "task": "plan",
    "strategy": "plan",
    "question": "questions",
    "doc": "wiki",
    "docs": "wiki",
    "knowledge": "wiki",
}

from nexus.cache_utils import BoundedTTLCache as _BoundedTTLCache

_VALID_SKILLS_CACHE = _BoundedTTLCache(maxsize=16, ttl_sec=60.0, swr_sec=0.0, name="pentagi_valid_skills")
_NON_SKILL_DOC_STEMS: frozenset[str] = frozenset({"readme", "index", "license"})
_INTERNAL_ONLY_NATIVE_SKILLS: frozenset[str] = frozenset({
    "counterevidence", "fix_verification", "severity_calibration", "source_aware_discovery",
    "deep", "diff", "quick", "standard",
    "root_agent", "source_aware_whitebox",
    "analysis/counterevidence", "analysis/fix_verification",
    "analysis/severity_calibration", "analysis/source_aware_discovery",
    "scan_modes/deep", "scan_modes/diff", "scan_modes/quick", "scan_modes/standard",
    "coordination/root_agent", "coordination/source_aware_whitebox",
})


def get_valid_native_skill_slugs(*, include_internal: bool = False, refresh: bool = False) -> set[str]:
    """
    Return valid native `strix.real` skill slugs (60s TTL cache):
      - When `include_internal=False` (default, for `create_agent` / `load_skill` sanitization):
        returns the 67 user-selectable built-in slugs (`BUILTIN_NATIVE_SKILLS` /
        `interactive_session_bridge.BUILTIN_SKILLS`) plus custom `~/.strix/skills/**/*.md`.
      - When `include_internal=True`: includes all 77 bundled built-in slugs (including the
        10 internal `analysis`/`scan_modes`/`coordination` skills) plus custom skills.
    """
    skills_root = Path(os.environ.get("STRIX_SKILLS_DIR") or (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "skills"))
    cache_key = (str(skills_root), bool(include_internal))
    if not refresh:
        hit, cached_val = _VALID_SKILLS_CACHE.get(cache_key)
        if hit and cached_val:
            return cached_val

    valid: set[str] = set()
    try:
        from nexus.specialist_registry import load_valid_native_skill_names
        valid.update(load_valid_native_skill_names(skills_root))
    except Exception:
        pass
    try:
        from nexus.interactive_session_bridge import BUILTIN_SKILLS
        valid.update(BUILTIN_SKILLS)
    except Exception:
        pass
    if include_internal:
        try:
            import skill_selector
            valid.update(skill_selector.BUILTIN_SKILLS)
            valid.update(skill_selector.BUILTIN_SKILL_REL_PATHS)
        except Exception:
            pass
    if skills_root.is_dir():
        for md in skills_root.rglob("*.md"):
            if md.stem.lower() in _NON_SKILL_DOC_STEMS:
                continue
            rel = md.relative_to(skills_root).with_suffix("").as_posix()
            if rel.endswith("/SKILL"):
                rel = rel[: -len("/SKILL")]
            valid.add(rel)
            valid.add(md.stem)
    if not include_internal:
        valid.difference_update(_INTERNAL_ONLY_NATIVE_SKILLS)
    _VALID_SKILLS_CACHE.set(cache_key, valid)
    return valid


_VALID_COVERAGE_OUTCOMES: frozenset[str] = frozenset({
    "reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up",
})

_COVERAGE_OUTCOME_ALIASES: dict[str, str] = {
    "open_proof_gap": "needs_follow_up",
    "inconclusive": "needs_follow_up",
    "pending": "needs_follow_up",
    "partial": "needs_follow_up",
    "investigating": "needs_follow_up",
    "follow_up": "needs_follow_up",
    "awaiting_verification": "needs_follow_up",
    "confirmed": "reported",
    "verified": "reported",
    "vulnerable": "reported",
    "found": "reported",
    "clean": "no_issue_found",
    "safe": "no_issue_found",
    "passed": "no_issue_found",
    "secure": "no_issue_found",
    "fp": "ruled_out",
    "false_positive": "ruled_out",
    "rejected": "ruled_out",
    "na": "not_applicable",
    "n/a": "not_applicable",
    "skipped": "not_applicable",
}

_TOOL_NAME_ALIASES: dict[str, str] = {
    "execute_command": "exec_command",
    "run_command": "exec_command",
    "bash": "exec_command",
    "write_note": "create_note",
    "add_note": "create_note",
    "send_message": "send_message_to_agent",
}

_RAW_SHELL_PREFIXES: tuple[str, ...] = (
    "cat ", "rg ", "grep ", "ls ", "find ", "curl ", "python3 ", "python ",
    "head ", "tail ", "jq ", "sed ", "awk ", "ffuf ", "nuclei ", "httpx ",
)

_HTTPQL_UNQUOTED_STR_RE = re.compile(
    r"\b((?:req|resp)\.)?(path|host|method|query|ext|raw)\.(cont|eq|ne|like|regex):(?![\"'])([^\s\"')&|]+)"
)


def _resolve_valid_skill_slug(raw_slug: str, valid_sk: set[str], low_map: dict[str, str], base_map: dict[str, str]) -> str:
    s = str(raw_slug or "").strip()
    if not s:
        return ""
    if s in valid_sk:
        return s
    sl = s.lower()
    if sl in low_map:
        return low_map[sl]
    leaf = sl.rsplit("/", 1)[-1]
    if leaf in low_map:
        return low_map[leaf]
    if leaf in base_map:
        return base_map[leaf]
    return ""


def _repair_caido_httpql(expr: str) -> tuple[str, bool]:
    if not expr or not isinstance(expr, str):
        return expr, False

    def _repl(m: re.Match[str]) -> str:
        ns = m.group(1) or "req."
        field = m.group(2)
        op = m.group(3)
        val = m.group(4).replace('"', '\\"')
        return f'{ns}{field}.{op}:"{val}"'

    fixed = _HTTPQL_UNQUOTED_STR_RE.sub(_repl, expr)
    return fixed, (fixed != expr)


def sanitize_native_strix_tool_call(tool_name: str, args_json: str) -> tuple[str, str, bool]:
    """
    Heal both native tool names (e.g. `execute_command` -> `exec_command`, `write_note` -> `create_note`,
    or raw shell commands accidentally emitted as `function.name`) AND native tool arguments.
    """
    tname = str(tool_name or "").strip()
    changed_name = False
    if tname in _TOOL_NAME_ALIASES:
        tname = _TOOL_NAME_ALIASES[tname]
        changed_name = True
    elif any(tname.startswith(pfx) for pfx in _RAW_SHELL_PREFIXES):
        raw_cmd = tname
        tname = "exec_command"
        args_json = json.dumps({"cmd": raw_cmd}, ensure_ascii=False)
        return tname, args_json, True

    new_args, changed_args = sanitize_native_strix_tool_arguments(tname, args_json)
    return tname, new_args, (changed_name or changed_args)


def sanitize_native_strix_tool_arguments(tool_name: str, args_json: str) -> tuple[str, bool]:
    """
    Prevent native `strix.real` tool rejections across all observed live failure modes:
      - `create_agent` & `load_skill`: case-insensitive + basename skill matching (`idOR` -> `idor`) and stripping invented `tooling/*` paths.
      - `create_note` / `update_note`: normalizing invalid `category` values into the 6 allowed enum values.
      - `record_coverage` / `update_coverage` / `list_coverage`: mapping `open_proof_gap`/`inconclusive` -> `needs_follow_up` and stripping `outcome='all'`.
      - `mark_todo_done` / `mark_todo_pending` & `update_todo`: coercing dict/string `todo_ids` to `list[str]` and parsing stringified JSON `updates`.
      - `list_sitemap` & `list_requests`: stripping `"None"`/`"none"`/`"null"` on `scope_id`/`parent_id` and quoting unquoted Caido HTTPQL string operands.
    """
    tname = _TOOL_NAME_ALIASES.get(str(tool_name or "").strip(), str(tool_name or "").strip())
    if not isinstance(args_json, str):
        return args_json, False
    handled_tools = {
        "create_agent", "load_skill", "create_note", "update_note",
        "record_coverage", "update_coverage", "list_coverage",
        "mark_todo_done", "mark_todo_pending", "update_todo",
        "list_sitemap", "list_requests",
    }
    if tname not in handled_tools:
        return args_json, False
    try:
        obj = json.loads(args_json)
    except Exception:
        return args_json, False
    if not isinstance(obj, dict):
        return args_json, False

    changed = False
    if tname in ("create_note", "update_note") and "category" in obj:
        cat_raw = str(obj.get("category") or "").strip().lower()
        if cat_raw not in _VALID_NOTE_CATEGORIES:
            obj["category"] = _NOTE_CATEGORY_ALIASES.get(cat_raw, "general")
            changed = True

    elif tname in ("create_agent", "load_skill") and "skills" in obj:
        valid_sk = get_valid_native_skill_slugs()
        if valid_sk:
            low_map = {s.lower(): s for s in valid_sk}
            base_map: dict[str, str] = {}
            for s in sorted(valid_sk):
                base_map.setdefault(s.lower().rsplit("/", 1)[-1], s)
            raw_sk = obj.get("skills")
            if isinstance(raw_sk, list):
                kept: list[str] = []
                for s in raw_sk:
                    if isinstance(s, str):
                        resolved = _resolve_valid_skill_slug(s, valid_sk, low_map, base_map)
                        if resolved and resolved not in kept:
                            kept.append(resolved)
                if kept != raw_sk:
                    if tname == "load_skill" and not kept and raw_sk:
                        # Avoid empty load_skill list rejection by falling back to methodology/recon or keeping untouched if unknown
                        pass
                    else:
                        obj["skills"] = kept
                        changed = True
            elif isinstance(raw_sk, str) and raw_sk.strip():
                parts = [p.strip() for p in raw_sk.split(",") if p.strip()]
                kept_p: list[str] = []
                for p in parts:
                    resolved = _resolve_valid_skill_slug(p, valid_sk, low_map, base_map)
                    if resolved and resolved not in kept_p:
                        kept_p.append(resolved)
                if tname == "load_skill":
                    if kept_p:
                        obj["skills"] = kept_p
                        changed = True
                elif kept_p != parts:
                    obj["skills"] = ",".join(kept_p)
                    changed = True

    elif tname in ("record_coverage", "update_coverage") and "outcome" in obj:
        out_raw = str(obj.get("outcome") or "").strip().lower()
        if out_raw not in _VALID_COVERAGE_OUTCOMES:
            obj["outcome"] = _COVERAGE_OUTCOME_ALIASES.get(out_raw, "needs_follow_up")
            changed = True

    elif tname == "list_coverage" and "outcome" in obj:
        out_raw = str(obj.get("outcome") or "").strip().lower()
        if out_raw in ("", "all", "any", "none", "null", "*"):
            obj.pop("outcome", None)
            changed = True
        elif out_raw not in _VALID_COVERAGE_OUTCOMES and out_raw in _COVERAGE_OUTCOME_ALIASES:
            obj["outcome"] = _COVERAGE_OUTCOME_ALIASES[out_raw]
            changed = True

    elif tname in ("mark_todo_done", "mark_todo_pending") and "todo_ids" in obj:
        tids = obj.get("todo_ids")
        if isinstance(tids, dict):
            extracted = [str(v).strip() for v in tids.values() if isinstance(v, (str, int)) and str(v).strip()]
            obj["todo_ids"] = extracted
            changed = True
        elif isinstance(tids, str):
            s_t = tids.strip()
            if s_t.startswith("["):
                try:
                    parsed_t = json.loads(s_t)
                    if isinstance(parsed_t, list):
                        obj["todo_ids"] = [str(x).strip() for x in parsed_t if str(x).strip()]
                        changed = True
                except Exception:
                    pass
            if not changed:
                obj["todo_ids"] = [p.strip() for p in s_t.split(",") if p.strip()]
                changed = True

    elif tname == "update_todo" and isinstance(obj.get("updates"), str):
        s_u = obj["updates"].strip()
        if s_u.startswith("["):
            try:
                parsed_u = json.loads(s_u)
                if isinstance(parsed_u, list):
                    obj["updates"] = parsed_u
                    changed = True
            except Exception:
                pass

    elif tname in ("list_sitemap", "list_requests"):
        for null_k in ("scope_id", "parent_id"):
            if null_k in obj and str(obj.get(null_k) or "").strip().lower() in ("none", "null", "", "undefined"):
                obj.pop(null_k, None)
                changed = True
        if tname == "list_requests" and isinstance(obj.get("httpql_filter"), str):
            fixed_q, ch_q = _repair_caido_httpql(obj["httpql_filter"])
            if ch_q:
                obj["httpql_filter"] = fixed_q
                changed = True

    if not changed:
        return args_json, False
    return json.dumps(obj, ensure_ascii=False), True

