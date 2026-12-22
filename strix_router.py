#!/usr/bin/env python3
"""
STRIX CTF Unified Multi-Provider Auto-Router (Default Port 9192)
- Keeps all 14 STRIX CTF provider adapters (via intelligence.llm_providers) plus Phase 4.9.2 pool compatibility
- Zero reads of ~/.zshrc or ~/.bashrc; placeholders (YOUR_*_HERE) skipped automatically
- Logs stored under $STRIX_CTF_HOME/logs/strix_ctf_router.log (never /tmp/strix_router.log)
- POLLINATIONS_ENABLED and G4F_ENABLED default to "0" (zero unintended external calls)
- Exposes GET /status, GET /health, GET /providers, POST /routing/preview, POST /v1/chat/completions, POST /reprobe
"""

import gzip
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import tempfile

try:
    from strix_paths import (
        APP_NAME,
        APP_VERSION,
        DEFAULT_ROUTER_PORT,
        get_port,
        get_strix_home,
        is_placeholder_secret as _is_placeholder_secret,
    )
except Exception:
    APP_NAME = "STRIX CTF"
    APP_VERSION = "1.0.0"
    DEFAULT_ROUTER_PORT = 9192

    def get_strix_home():  # type: ignore
        from pathlib import Path
        return Path(os.environ.get("STRIX_CTF_HOME") or os.environ.get("STRIX_HOME") or os.path.dirname(os.path.abspath(__file__)))

    def get_port(service: str) -> int:  # type: ignore
        for ek in ("STRIX_CTF_ROUTER_PORT", "STRIX_ROUTER_PORT"):
            v = os.environ.get(ek, "").strip()
            if v.isdigit():
                return int(v)
        return DEFAULT_ROUTER_PORT

    def _is_placeholder_secret(v):  # type: ignore
        return not v or ("YOUR_" in str(v).upper() and "_HERE" in str(v).upper())


_STRIX_ROOT_DIR = str(get_strix_home())
DEFAULT_PROD_LOG_FILE = os.path.join(_STRIX_ROOT_DIR, "logs", "strix_ctf_router.log")
DEFAULT_PROD_STATE_FILE = os.path.join(_STRIX_ROOT_DIR, "logs", "router_slot_state.json")
LOG_FILE = DEFAULT_PROD_LOG_FILE
_ACTIVE_PORT = get_port("router")
STRIX_LAUNCHER = os.path.join(_STRIX_ROOT_DIR, "bin/strix")
_PRIV_CLI_CFG = os.environ.get("STRIX_PRIVATE_CONFIG", "").strip()
STRIX_CLI_CFG = (
    os.path.expanduser(_PRIV_CLI_CFG)
    if (_PRIV_CLI_CFG and os.path.exists(os.path.expanduser(_PRIV_CLI_CFG)))
    else (
        os.path.join(_STRIX_ROOT_DIR, "config/cli-config.private.json")
        if os.path.exists(os.path.join(_STRIX_ROOT_DIR, "config/cli-config.private.json"))
        else (
            os.path.join(_STRIX_ROOT_DIR, "config/cli-config.json")
            if os.path.exists(os.path.join(_STRIX_ROOT_DIR, "config/cli-config.json"))
            else os.path.join(_STRIX_ROOT_DIR, "cli-config.json")
        )
    )
)
LAST_CONFIG_ERRORS: list[str] = []

_SECRET_REDACT_RX = re.compile(
    r"\b(?:sk-ant-[A-Za-z0-9_-]{8,}|gsk_[A-Za-z0-9]{12,}|AIza[0-9A-Za-z_-]{16,}|nvapi-[A-Za-z0-9_-]{12,}|sk-or-v1-[A-Za-z0-9]{12,}|sk-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{12,}|fw_[A-Za-z0-9_-]{12,}|gh[po]_[A-Za-z0-9]{12,}|csk-[A-Za-z0-9_-]{12,})\b"
)


def _redact_secrets(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    s = str(text or "")
    s = _SECRET_REDACT_RX.sub("[REDACTED_API_KEY]", s)
    for sec in extra_secrets:
        if sec and len(sec) >= 8:
            s = s.replace(sec, "[REDACTED_API_KEY]")
    return s


def _is_test_mode() -> bool:
    return os.environ.get("STRIX_TEST_MODE", "").strip() == "1"


def _get_router_log_path() -> str:
    env_p = os.environ.get("STRIX_ROUTER_LOG_FILE", "").strip()
    if env_p:
        return env_p
    if _is_test_mode():
        return os.path.join(tempfile.gettempdir(), f"strix_router_test_{os.getpid()}.log")
    return LOG_FILE


def _get_router_state_path() -> str:
    env_p = os.environ.get("STRIX_ROUTER_STATE_FILE", "").strip()
    if env_p:
        return env_p
    if _is_test_mode():
        return os.path.join(tempfile.gettempdir(), f"strix_router_slot_state_test_{os.getpid()}.json")
    return DEFAULT_PROD_STATE_FILE


def log(msg: str) -> None:
    try:
        lp = _get_router_log_path()
        parent = os.path.dirname(lp)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(lp, "a", encoding="utf-8", errors="replace") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except Exception:
        pass


def validate_router_config_files(
    *,
    cli_cfg_path: str | None = None,
    launcher_path: str | None = None,
    rc_paths: tuple[str, ...] | None = (),
    raise_on_malformed: bool = False,
) -> dict:
    """
    Context-managed, zero-secret validation and parsing of router credential sources.
    Never prints, logs, or returns API key values. Never reads ~/.zshrc or ~/.bashrc.
    Raises ValueError on malformed JSON/schema when `raise_on_malformed=True`.
    """
    cfg_p = cli_cfg_path if cli_cfg_path is not None else STRIX_CLI_CFG
    launch_p = launcher_path if launcher_path is not None else STRIX_LAUNCHER
    rcs = rc_paths if rc_paths is not None else ()
    errors: list[str] = []
    env_keys_present: set[str] = set()

    if cfg_p and os.path.exists(cfg_p):
        try:
            with open(cfg_p, "r", encoding="utf-8") as fh:
                raw_cfg = json.load(fh)
            if not isinstance(raw_cfg, dict):
                errors.append(f"{cfg_p}: top-level JSON value must be an object, got {type(raw_cfg).__name__}")
            else:
                env_obj = raw_cfg.get("env", {})
                if env_obj is not None and not isinstance(env_obj, dict):
                    errors.append(f"{cfg_p}: 'env' field must be an object, got {type(env_obj).__name__}")
                elif isinstance(env_obj, dict):
                    for k, v in env_obj.items():
                        if isinstance(k, str) and str(v or "").strip():
                            env_keys_present.add(k)
        except json.JSONDecodeError as exc:
            errors.append(f"{cfg_p}: malformed JSON at line {exc.lineno} col {exc.colno}")
        except OSError as exc:
            errors.append(f"{cfg_p}: read error ({exc.__class__.__name__})")

    if launch_p and os.path.exists(launch_p):
        try:
            with open(launch_p, "r", encoding="utf-8", errors="replace") as fh:
                _ = fh.read(65536)
        except OSError as exc:
            errors.append(f"{launch_p}: read error ({exc.__class__.__name__})")

    for rc in rcs:
        if rc and os.path.exists(rc):
            try:
                with open(rc, "r", encoding="utf-8", errors="replace") as fh:
                    _ = fh.read(131072)
            except OSError as exc:
                errors.append(f"{rc}: read error ({exc.__class__.__name__})")

    LAST_CONFIG_ERRORS.clear()
    LAST_CONFIG_ERRORS.extend(errors)
    if errors and raise_on_malformed:
        raise ValueError("; ".join(errors))
    return {
        "ok": len(errors) == 0,
        "errors": list(errors),
        "configured_env_key_count": len(env_keys_present),
    }


def load_key(
    env_name: str,
    *,
    cli_cfg_path: str | None = None,
    launcher_path: str | None = None,
    rc_paths: tuple[str, ...] | None = (),
    raise_on_malformed: bool = False,
) -> str:
    """
    Context-managed, FD-leak-free credential loader.
    Preserves environment variable precedence while safely handling malformed JSON
    or unreadable files without leaking file descriptors or printing secrets.
    Never reads ~/.zshrc or ~/.bashrc.
    """
    if not env_name or not isinstance(env_name, str):
        return ""
    is_placeholder_secret = _is_placeholder_secret

    val = os.environ.get(env_name, "").strip()
    if val and not is_placeholder_secret(val):
        return val

    # Check $STRIX_CTF_HOME/config/api_keys.env (portable key file)
    strix_home = str(get_strix_home())
    for env_file in (
        os.path.join(strix_home, "config", "api_keys.env"),
        os.path.join(strix_home, "router_keys.env"),
    ):
        if os.path.exists(env_file):
            try:
                with open(env_file, "r", encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
                m = re.search(rf'^\s*(?:export\s+)?{re.escape(env_name)}=["\']?([^"\'\s#]+)', txt, re.M)
                if m:
                    cand = m.group(1).strip()
                    if cand and not cand.startswith("$") and not is_placeholder_secret(cand):
                        return cand
            except OSError:
                pass

    cfg_p = cli_cfg_path if cli_cfg_path is not None else STRIX_CLI_CFG
    launch_p = launcher_path if launcher_path is not None else STRIX_LAUNCHER
    rcs = rc_paths if rc_paths is not None else ()

    if cfg_p and os.path.exists(cfg_p):
        try:
            with open(cfg_p, "r", encoding="utf-8") as fh:
                raw_cfg = json.load(fh)
            if not isinstance(raw_cfg, dict):
                msg = f"{cfg_p}: expected JSON object at root"
                if msg not in LAST_CONFIG_ERRORS:
                    LAST_CONFIG_ERRORS.append(msg)
                if raise_on_malformed:
                    raise ValueError(msg)
            else:
                env_map = raw_cfg.get("env", {})
                if env_map is not None and not isinstance(env_map, dict):
                    msg = f"{cfg_p}: expected 'env' to be a JSON object"
                    if msg not in LAST_CONFIG_ERRORS:
                        LAST_CONFIG_ERRORS.append(msg)
                    if raise_on_malformed:
                        raise ValueError(msg)
                elif isinstance(env_map, dict):
                    v = str(env_map.get(env_name, "") or "").strip()
                    if v and not is_placeholder_secret(v):
                        return v
        except json.JSONDecodeError as exc:
            msg = f"{cfg_p}: malformed JSON (line {exc.lineno}, col {exc.colno})"
            if msg not in LAST_CONFIG_ERRORS:
                LAST_CONFIG_ERRORS.append(msg)
            if raise_on_malformed:
                raise ValueError(msg) from exc
        except ValueError:
            if raise_on_malformed:
                raise
        except OSError as exc:
            msg = f"{cfg_p}: OS read error ({exc.__class__.__name__})"
            if msg not in LAST_CONFIG_ERRORS:
                LAST_CONFIG_ERRORS.append(msg)
            if raise_on_malformed:
                raise ValueError(msg) from exc

    if launch_p and os.path.exists(launch_p):
        try:
            with open(launch_p, "r", encoding="utf-8", errors="replace") as fh:
                txt = fh.read()
            m = re.search(rf"{re.escape(env_name)}:-([^}}\"']+)", txt)
            if m:
                cand = m.group(1).strip()
                if cand and not cand.startswith("$") and not is_placeholder_secret(cand):
                    return cand
        except OSError:
            pass

    for rc in rcs:
        if not rc or not os.path.exists(rc):
            continue
        try:
            with open(rc, "r", encoding="utf-8", errors="replace") as fh:
                txt = fh.read()
            m = re.search(rf'^\s*export\s+{re.escape(env_name)}=["\']?([^"\'\s#]+)', txt, re.M)
            if m and not m.group(1).startswith("$"):
                cand = m.group(1).strip()
                if not is_placeholder_secret(cand):
                    return cand
        except OSError:
            pass
    return ""


# ---------- Schema & Payload Sanitization ----------

def compact_schema(obj, depth=0, strict_gemini=False, in_properties=False, keep_docs=False, full_docs=False):
    if isinstance(obj, dict):
        if not in_properties and strict_gemini and "anyOf" in obj and isinstance(obj["anyOf"], list):
            non_null = [x for x in obj["anyOf"] if isinstance(x, dict) and x.get("type") != "null"]
            if non_null:
                merged = dict(non_null[0])
                if "description" in obj and "description" not in merged:
                    merged["description"] = obj["description"]
                obj = merged

        out = {}
        drop_keys = set() if in_properties else {"title", "$schema", "examples", "strict", "additionalProperties"}
        if not in_properties and strict_gemini:
            drop_keys.update({
                "default", "minimum", "maximum", "minLength", "maxLength",
                "pattern", "exclusiveMinimum", "exclusiveMaximum", "uniqueItems",
            })
        for k, v in obj.items():
            if k in drop_keys:
                continue
            if not in_properties and k == "description" and isinstance(v, str):
                if full_docs:
                    out[k] = v
                elif keep_docs:
                    clean_desc = re.sub(r"\s+", " ", v).strip()
                    out[k] = clean_desc[:350] if depth == 0 else clean_desc[:140]
                elif depth == 0:
                    out[k] = v.strip().split("\n")[0].strip()[:75]
                else:
                    continue
            else:
                out[k] = compact_schema(
                    v, depth + 1, strict_gemini=strict_gemini,
                    in_properties=(k == "properties"), keep_docs=keep_docs, full_docs=full_docs,
                )

        if not in_properties:
            if "required" in out and isinstance(out["required"], list):
                props = out.get("properties") if isinstance(out.get("properties"), dict) else {}
                out["required"] = [r for r in out["required"] if r in props]
                if not out["required"]:
                    del out["required"]
            if out.get("type") == "object" and "properties" not in out:
                out["properties"] = {}
        return out
    elif isinstance(obj, list):
        return [
            compact_schema(x, depth + 1, strict_gemini=strict_gemini, in_properties=False, keep_docs=keep_docs, full_docs=full_docs)
            for x in obj
        ]
    return obj


def compact_system_text(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    preserved = []
    for tag in (
        "target", "targets", "user_instructions", "instruction", "scope",
        "task", "agent_identity", "multi_agent", "agents", "subagents",
        "reporting", "workflow", "methodology",
    ):
        for m in re.finditer(rf"<{tag}[^>]*>.*?</{tag}>", text, re.S | re.I):
            block = m.group(0).strip()
            if block and block not in preserved:
                preserved.append(block[:900])
    auto_rule = "\n\n[AUTONOMOUS TOOL RULE: Every turn MUST invoke at least one tool. NEVER reply with plain text only, NEVER output '####', and NEVER ask the user whether to proceed.]"
    budget = max(400, max_chars - len(auto_rule))
    head_lim = budget // 2
    tail_lim = budget // 3
    mid_lim = max(400, budget - head_lim - tail_lim - 64)
    head = text[:head_lim]
    tail = text[-tail_lim:]
    middle = "\n".join(preserved)
    combined = head + "\n\n[... compacted for provider cap ...]\n\n"
    if middle:
        combined += middle[:mid_lim] + "\n\n"
    combined += tail
    return (combined[:budget] + auto_rule)[:max_chars]


def compact_content(content, limit: int):
    if isinstance(content, str):
        if len(content) <= limit:
            return content
        half = limit // 2
        return content[:half] + "\n...[truncated]...\n" + content[-half:]
    if isinstance(content, list):
        out = []
        for part in content:
            if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                p = dict(part)
                p["text"] = compact_content(p["text"], limit)
                out.append(p)
            else:
                out.append(part)
        return out
    return content


def sanitize_messages(msgs: list, strict_gemini: bool = False) -> list:
    clean = []
    allowed = {"role", "content", "tool_calls", "tool_call_id", "name"}
    for m in msgs:
        if not isinstance(m, dict):
            continue
        cm = {k: v for k, v in m.items() if k in allowed}
        if cm.get("role") == "developer":
            cm["role"] = "system"
        if isinstance(cm.get("tool_calls"), list):
            clean_tcs = []
            for tc in cm["tool_calls"]:
                if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                    args_val = tc["function"].get("arguments", "{}")
                    if not isinstance(args_val, str):
                        try:
                            args_val = json.dumps(args_val)
                        except Exception:
                            args_val = "{}"
                    item = {
                        "id": str(tc.get("id") or "call_0"),
                        "type": "function",
                        "function": {
                            "name": str(tc["function"].get("name") or ""),
                            "arguments": args_val,
                        },
                    }
                    if strict_gemini:
                        # Official Google Gemini 3.x cross-provider thought_signature bypass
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
        # Ensure content is never None on non-tool-call messages (strict OpenAI/vLLM/HF/Groq compatibility)
        if cm.get("content") is None and not cm.get("tool_calls"):
            cm["content"] = ""
        clean.append(cm)

    # Pass 1: Keep only tool responses whose tool_call_id appeared in an earlier assistant.tool_calls
    declared_ids = set()
    answered_ids = set()
    pass1 = []
    for m in clean:
        role = m.get("role")
        if role == "assistant" and isinstance(m.get("tool_calls"), list):
            for tc in m["tool_calls"]:
                if tc.get("id"):
                    declared_ids.add(tc["id"])
            pass1.append(m)
        elif role == "tool":
            tid = m.get("tool_call_id")
            if tid and tid in declared_ids:
                answered_ids.add(tid)
                pass1.append(m)
        else:
            pass1.append(m)

    # Pass 2: Prune any dangling assistant.tool_calls that lost their tool response during context trimming
    final = []
    for m in pass1:
        if m.get("role") == "assistant" and isinstance(m.get("tool_calls"), list):
            matched = [tc for tc in m["tool_calls"] if tc.get("id") in answered_ids]
            if matched:
                m2 = dict(m)
                m2["tool_calls"] = matched
                final.append(m2)
            elif m.get("content"):
                m2 = dict(m)
                m2.pop("tool_calls", None)
                final.append(m2)
        else:
            final.append(m)
    return final


STREAM_USAGE_PROVIDERS = {
    "openrouter",
    "groq",
    "opencode",
    "gemini",
    "cerebras",
    "sambanova",
    "github",
    "nvidia",
}


def estimate_tokens_from_chars(n_chars: int) -> int:
    if n_chars <= 0:
        return 0
    return max(1, (n_chars + 3) // 4)


def extract_usage(obj: dict) -> tuple[int, int, int] | None:
    """Return (prompt_tokens, completion_tokens, cached_tokens) if present in an OpenAI/Groq/Gemini chunk."""
    if not isinstance(obj, dict):
        return None
    u = obj.get("usage")
    if not isinstance(u, dict):
        xg = obj.get("x_groq")
        if isinstance(xg, dict) and isinstance(xg.get("usage"), dict):
            u = xg["usage"]
    if not isinstance(u, dict):
        return None
    pt = int(u.get("prompt_tokens") or u.get("input_tokens") or 0)
    ct = int(u.get("completion_tokens") or u.get("output_tokens") or 0)
    tot = int(u.get("total_tokens") or 0)
    if pt == 0 and ct == 0 and tot == 0:
        return None
    if pt == 0 and ct == 0 and tot > 0:
        pt = tot
    cached = 0
    pd = u.get("prompt_tokens_details") or u.get("input_tokens_details")
    if isinstance(pd, dict):
        cached = int(pd.get("cached_tokens") or 0)
    if not cached:
        cached = int(u.get("cached_tokens") or u.get("cache_read_input_tokens") or 0)
    return pt, ct, cached


def build_provider_payload(raw_payload: dict, slot: dict) -> bytes:
    max_sys = slot["max_sys_chars"]
    max_total = slot["max_msg_chars"]
    max_out = slot["max_out_tokens"]
    max_wire_chars = slot.get("max_wire_chars", 120000)
    strict_gemini = slot.get("strict_gemini", False)

    fp = {}
    for k in ("messages", "tools", "tool_choice", "stream", "temperature", "top_p"):
        if k in raw_payload and raw_payload[k] is not None:
            fp[k] = raw_payload[k]

    if fp.get("stream") and slot.get("provider") in STREAM_USAGE_PROVIDERS:
        so = raw_payload.get("stream_options")
        if isinstance(so, dict):
            fp["stream_options"] = dict(so)
            fp["stream_options"]["include_usage"] = True
        else:
            fp["stream_options"] = {"include_usage": True}

    fp["model"] = slot["model"]
    req_mt = raw_payload.get("max_completion_tokens") or raw_payload.get("max_tokens") or max_out
    try:
        fp["max_tokens"] = min(int(req_mt), max_out)
    except Exception:
        fp["max_tokens"] = max_out

    VERBATIM_REPORT_TOOLS = {
        "create_vulnerability_report",
        "save_threat_model",
        "amend_threat_model",
        "update_todo",
        "create_todo",
        "list_vulnerability_reports",
        "finish_scan",
        "create_agent",
        "send_message_to_agent",
        "wait_for_agents",
        "agent_finish",
        "view_agent_graph",
        "stop_agent",
        "list_agents",
    }
    tools = fp.get("tools")
    if isinstance(tools, list):
        keep_docs = (max_wire_chars >= 40000)
        new_tools = []
        for t in tools:
            if isinstance(t, dict) and isinstance(t.get("function"), dict):
                fn = t["function"]
                fn_name = fn.get("name", "")
                if fn_name in VERBATIM_REPORT_TOOLS and max_wire_chars >= 40000:
                    if not strict_gemini:
                        # Preserve 100% verbatim schema (all required fields, cvss_breakdown metrics, threat-model sections)
                        new_tools.append({"type": "function", "function": fn})
                    else:
                        # Gemini-safe schema cleanup while preserving 100% UNTRUNCATED tool & parameter descriptions!
                        new_tools.append({
                            "type": "function",
                            "function": compact_schema(fn, depth=0, strict_gemini=True, keep_docs=True, full_docs=True),
                        })
                else:
                    new_tools.append({
                        "type": "function",
                        "function": compact_schema(
                            fn, depth=0, strict_gemini=strict_gemini,
                            keep_docs=keep_docs, full_docs=False,
                        ),
                    })
        fp["tools"] = new_tools

    msgs = fp.get("messages")
    if isinstance(msgs, list):
        msgs = [dict(m) if isinstance(m, dict) else m for m in msgs]
        n = len(msgs)
        if max_total >= 100000:
            # 1M-context models (Gemini/OpenCode/OpenRouter/Vercel): preserve full skills & command outputs!
            recent_limit = 16000
            old_limit = 4000
        elif max_total >= 12000:
            recent_limit = 3200
            old_limit = 800
        else:
            # Groq 8k TPM tight budget
            recent_limit = 450
            old_limit = 180
        for i, m in enumerate(msgs):
            if not isinstance(m, dict):
                continue
            role = m.get("role")
            if role in ("system", "developer"):
                if isinstance(m.get("content"), str):
                    m["content"] = compact_system_text(m["content"], max_sys)
                else:
                    m["content"] = compact_content(m["content"], max_sys)
            else:
                m["content"] = compact_content(m.get("content"), recent_limit if i >= n - 4 else old_limit)

        def non_sys_chars(mlist):
            return sum(
                len(json.dumps(x)) for x in mlist
                if isinstance(x, dict) and x.get("role") not in ("system", "developer")
            )

        if non_sys_chars(msgs) > max_total:
            sys_msgs = [x for x in msgs if isinstance(x, dict) and x.get("role") in ("system", "developer")]
            other = [x for x in msgs if not (isinstance(x, dict) and x.get("role") in ("system", "developer"))]
            if len(other) > 4:
                first = other[:1]
                recent = other[1:]
                while len(recent) > 2 and non_sys_chars(first + recent) > max_total:
                    recent.pop(0)
                    while recent and isinstance(recent[0], dict) and recent[0].get("role") == "tool":
                        recent.pop(0)
                msgs = sys_msgs + first + recent

        fp["messages"] = sanitize_messages(msgs, strict_gemini=strict_gemini)

    encoded = json.dumps(fp).encode("utf-8")
    if len(encoded) > max_wire_chars and isinstance(fp.get("messages"), list):
        sys_msgs = [x for x in fp["messages"] if isinstance(x, dict) and x.get("role") in ("system", "developer")]
        other = [x for x in fp["messages"] if not (isinstance(x, dict) and x.get("role") in ("system", "developer"))]
        first = other[:1]
        recent = other[1:]
        while len(recent) > 2 and len(encoded) > max_wire_chars:
            recent.pop(0)
            while recent and isinstance(recent[0], dict) and recent[0].get("role") == "tool":
                recent.pop(0)
            fp["messages"] = sanitize_messages(sys_msgs + first + recent, strict_gemini=strict_gemini)
            encoded = json.dumps(fp).encode("utf-8")
        if len(encoded) > max_wire_chars:
            emerg_sys = min(max_sys, max(1600, max_wire_chars // 3))
            emerg_msg = 2000 if max_wire_chars >= 40000 else 260
            for m in fp["messages"]:
                if isinstance(m, dict) and m.get("role") in ("system", "developer") and isinstance(m.get("content"), str):
                    m["content"] = compact_system_text(m["content"], emerg_sys)
                elif isinstance(m, dict):
                    m["content"] = compact_content(m.get("content"), emerg_msg)
            encoded = json.dumps(fp).encode("utf-8")

    return encoded


# ---------- Intelligence x Speed x Task-Aware Routing Engine ----------

PROVIDER_RELIABILITY = {
    "nvidia": 10.0,       # High-quota direct NIM endpoints (proven 99.8% ok)
    "gemini": 9.5,        # Google AI Studio direct 1M-ctx native tool calling
    "cerebras": 9.2,      # Ultra-fast LPU cloud
    "mistral": 9.0,       # Direct Mistral API
    "github": 8.8,        # GitHub Models direct
    "sambanova": 8.6,     # Fast SambaNova cloud
    "cohere": 8.4,        # Direct Cohere API
    "groq": 8.2,          # Blazing 1.1s LPU (tight 15.5KB free wire cap)
    "openrouter": 5.5,    # Free daily-capped aggregator
    "opencode": 5.2,      # Free daily-capped aggregator
    "orcarouter": 5.0,    # Free 82KB-capped aggregator
    "huggingface": 4.8,   # Router credits-gated
    "pollinations": 2.5,  # Keyless small-cap fallback
    "g4f": 1.5,           # Keyless local last-resort fallback
}


def _score_model_profile(slot: dict) -> tuple[int, int, int, int, float]:
    """Return (priority, iq, speed, code_bonus, reliability) for any slot (preserves all 113 slots)."""
    prov = str(slot.get("provider") or "").lower()
    mod = str(slot.get("model") or "").lower()
    sid = str(slot.get("id") or "").lower()
    rel = PROVIDER_RELIABILITY.get(prov, 4.0)

    # Default baseline
    prio, iq, spd, code_b = int(slot.get("priority", 2)), 80, 75, 0

    # --- Tier S: Frontier Intelligence Titans (Priority 1) ---
    if "nemotron-3-ultra-550b" in mod or "kilo-nemotron-ultra" in sid:
        prio, iq, spd, code_b = (3 if prov == "g4f" else 1), 98, 88, 9
    elif "mistral-large-4-1t" in mod:
        prio, iq, spd, code_b = 1, 97, 62, 9
    elif "nemotron-3.5-super-vl" in mod or "kilo-nemotron-super" in sid:
        prio, iq, spd, code_b = (3 if prov == "g4f" else 1), 96, 87, 8
    elif "gemini-3.8-flash" in mod:
        prio, iq, spd, code_b = 1, 95, 93, 8
    elif "kimi-k3.1-pro" in mod:
        prio, iq, spd, code_b = 1, 95, 68, 8
    elif "qwen3-coder-480b" in mod:
        prio, iq, spd, code_b = 1, 95, 76, 10
    elif "gemini-3.7-flash" in mod:
        prio, iq, spd, code_b = 1, 94, 93, 8
    elif "step-5-preview" in mod:
        prio, iq, spd, code_b = 1, 94, 66, 8
    elif "deepseek-v4.1-flash" in mod:
        prio, iq, spd, code_b = 1, 94, 84, 9
    elif "gemini-3.6-flash" in mod:
        prio, iq, spd, code_b = 1, 93, 94, 7
    elif "laguna-xs-2.1" in mod:
        prio, iq, spd, code_b = 1, 93, 79, 10
    elif "gpt-oss-120b" in mod:
        # Blazing 1.16s LPU on Groq (P2 globally due to 15.5KB wire cap, but promoted on COMPACT_TURBO / FAST_EXECUTION!)
        prio, iq, spd, code_b = (2 if prov == "groq" else 1), 93, 99, 8
    elif "gemini-3.5-flash" in mod and "lite" not in mod:
        prio, iq, spd, code_b = 1, 92, 94, 7
    elif "qwen-3-235b" in mod or "gpt-4.1" == mod or "mistral-large-latest" in mod or "deepseek-v3" in mod:
        prio, iq, spd, code_b = 1, 93, 85, 9
    elif "codestral" in mod:
        prio, iq, spd, code_b = 1, 90, 88, 10
    elif "minimax-m3.1-flash" in mod:
        prio, iq, spd, code_b = 1, 91, 82, 7
    elif "glm-5.3-flash" in mod:
        prio, iq, spd, code_b = 1, 91, 78, 7
    elif "deepseek-v4-flash" in mod:
        prio, iq, spd, code_b = 1, 91, 83, 8
    elif "mimo-v2.6-flash" in mod:
        prio, iq, spd, code_b = 1, 90, 86, 6
    elif "gemini-3-flash-preview" in mod or ("gemini-2.5-flash" in mod and "lite" not in mod):
        prio, iq, spd, code_b = 1, 90, 94, 7
    elif "command-a" in mod or "command-r-plus" in mod:
        prio, iq, spd, code_b = 1, 89, 82, 6
    elif "llama-3.3-70b" in mod:
        prio, iq, spd, code_b = 1, 88, 88, 6

    # --- Tier A: High-Speed Workhorses & Compact Specialists (Priority 2) ---
    elif "gemini-3.5-flash-lite" in mod or "gemini-3.1-flash-lite" in mod or "gemini-2.5-flash-lite" in mod:
        prio, iq, spd, code_b = 2, 85, 97, 5
    elif "ernie-5.5-flash" in mod or "kilo-ernie" in sid:
        prio, iq, spd, code_b = (3 if prov == "g4f" else 2), 85, 84, 5
    elif "particle-1" in mod or "kilo-particle" in sid:
        prio, iq, spd, code_b = (3 if prov == "g4f" else 2), 84, 83, 5
    elif "flint-40b" in mod or "flint-v1.0" in mod or "kilo-flint" in sid:
        prio, iq, spd, code_b = (3 if prov == "g4f" else 2), 84, 82, 5
    elif "qwen3.8-27b" in mod or "qwen3-32b" in mod:
        prio, iq, spd, code_b = 2, 84, 97, 6
    elif "hy4" in mod:
        prio, iq, spd, code_b = 2, 84, 83, 5
    elif "nemotron-3-nano-omni-30b" in mod or "kilo-nemotron-nano" in sid:
        prio, iq, spd, code_b = (3 if prov == "g4f" else 2), 83, 91, 5
    elif "nemotron-3.5-lightning" in mod or "kilo-nemotron-lightning" in sid:
        prio, iq, spd, code_b = (3 if prov == "g4f" else 2), 82, 94, 4
    elif "gpt-oss-20b" in mod:
        prio, iq, spd, code_b = 2, 82, 99, 5
    elif "hy3" in mod or "jev-1.13" in mod or "iceman" in mod or "seaglass" in mod:
        prio, iq, spd, code_b = 2, 81, 84, 4
    elif "beam-free" in mod or "kilo-beam" in sid:
        prio, iq, spd, code_b = (3 if prov == "g4f" else 2), 80, 84, 4
    elif "inkling-2-small" in mod:
        prio, iq, spd, code_b = 2, 79, 93, 4
    elif "big-pickle" in mod or "orcarouter/free" in mod or "openrouter/free" in mod:
        prio, iq, spd, code_b = 2, 78, 82, 3
    elif "nemotron-3.5-bolt-e4b" in mod:
        prio, iq, spd, code_b = 2, 74, 97, 3

    # --- Tier B: Resilience Fallbacks (Priority 3) ---
    elif "gemma-4-31b" in mod:
        prio, iq, spd, code_b = (2 if prov == "openrouter" else 3), 82, 89, 5
    elif "gemma-4-26b" in mod:
        prio, iq, spd, code_b = (2 if prov == "openrouter" else 3), 80, 91, 4
    elif prov == "pollinations":
        prio, iq, spd, code_b = 3, 73, 86, 2
    elif prov == "g4f":
        prio = 3
        if "kilo-free" in sid:
            iq, spd, code_b = 79, 80, 3
        elif "llm7" in sid:
            iq, spd, code_b = 77, 82, 3
        elif "kilo-openrouter" in sid:
            iq, spd, code_b = 76, 78, 2
        else:
            iq, spd, code_b = 70, 75, 1

    return prio, iq, spd, code_b, rel


_TRUSTED_ROUTE_TAG_RE = re.compile(
    r"\[STRIX-ROUTE:\s*tier=([a-zA-Z0-9_\-]+)(?:\s+agent=([a-zA-Z0-9_\-]+))?\s*\]"
)
_ROUTE_TIER_MAP = {
    "deep": "DEEP_ORCHESTRATION",
    "deep_orchestration": "DEEP_ORCHESTRATION",
    "strong": "DEEP_ORCHESTRATION",
    "code": "CODE_SECURITY",
    "code_security": "CODE_SECURITY",
    "verification": "DEEP_ORCHESTRATION",
    "fast": "FAST_EXECUTION",
    "fast_execution": "FAST_EXECUTION",
    "turbo": "COMPACT_TURBO",
    "compact_turbo": "COMPACT_TURBO",
}


def classify_request_profile(payload: dict, raw_bytes_len: int) -> str:
    """Classify an incoming LLM request into the optimal IQ-vs-Speed routing profile (<0.5ms)."""
    msgs = payload.get("messages") or []
    tools = payload.get("tools") or []
    tool_names = {
        str(t.get("function", {}).get("name") or "")
        for t in tools
        if isinstance(t, dict) and isinstance(t.get("function"), dict)
    }

    # 0. Trusted system-only routing tag (NEVER read from user/assistant/tool messages to prevent target prompt injection)
    trusted_tier = ""
    trusted_agent = ""
    for m in msgs:
        if not isinstance(m, dict) or str(m.get("role") or "").lower() != "system":
            continue
        c = m.get("content")
        sys_txt = ""
        if isinstance(c, str):
            sys_txt = c[:2400]
        elif isinstance(c, list):
            sys_txt = " ".join(str(p.get("text") or "")[:600] for p in c if isinstance(p, dict))
        mt = _TRUSTED_ROUTE_TAG_RE.search(sys_txt)
        if mt:
            trusted_tier = _ROUTE_TIER_MAP.get(mt.group(1).lower(), "")
            trusted_agent = (mt.group(2) or "").upper()
            break

    # Inspect tail context cheaply
    tail_blob = ""
    recent_err_signals = 0
    for m in msgs[-4:]:
        if isinstance(m, dict):
            role_m = str(m.get("role") or "").lower()
            c = m.get("content")
            txt_part = ""
            if isinstance(c, str):
                txt_part = c[-800:]
            elif isinstance(c, list):
                txt_part = " ".join(
                    str(part.get("text") or "")[-400:]
                    for part in c
                    if isinstance(part, dict) and isinstance(part.get("text"), str)
                )
            tail_blob += " " + txt_part
            if role_m in ("tool", "assistant"):
                t_low = txt_part.lower()
                if any(ek in t_low for ek in ("validation error", "iserror", "conflict detected", "traceback", "failed to parse", "contradictory")):
                    recent_err_signals += 1
    low = tail_blob.lower()

    # Auto-escalate to DEEP_ORCHESTRATION when consecutive tool errors or conflicting verification signals occur
    if recent_err_signals >= 2:
        return "DEEP_ORCHESTRATION"

    # Honor trusted system-only route tag (with AG-12 / verification always protected at DEEP_ORCHESTRATION)
    if trusted_agent == "AG-12":
        return "DEEP_ORCHESTRATION"
    if trusted_tier:
        return trusted_tier

    # 1. Deep Orchestration: Root Agent waves, threat modeling, final reporting, vulnerability filing, or large context
    is_root_or_heavy = (
        "create_agent" in tool_names
        or "save_threat_model" in tool_names
        or "finish_scan" in tool_names
        or raw_bytes_len >= 52000
        or any(k in low for k in (
            "save_threat_model", "amend_threat_model", "create_vulnerability_report",
            "finish_scan", "threat model", "compound blast", "cvss_breakdown", "tier 1",
        ))
    )
    if is_root_or_heavy:
        return "DEEP_ORCHESTRATION"

    # 2. Code / Security Verification Analysis: JS bundles, sourcemaps, SAST, PoC scripting, SQL/XSS/JWT/auth
    if any(k in low for k in (
        "sourcemap", ".js.map", "opengrep", "poc_script_code", "strix-js-intel",
        "strix-api-audit", "dangerouslysetinnerhtml", "jwt", "sql", "idor", "bola", "bfla",
        "counterevidence", "remediation", "python3", "curl ",
    )):
        return "CODE_SECURITY"

    # 3. Compact Turbo: small fast utility/status turns that fit cleanly even on ultra-fast 1.1s Groq LPU
    if raw_bytes_len <= 13500:
        return "COMPACT_TURBO"

    # 4. Fast Iterative Subagent Execution
    return "FAST_EXECUTION"


# ---------- Queue, Round-Robin & Circuit Breaker ----------

class ProviderQueue:
    def __init__(
        self,
        *,
        slots_override: list[dict] | None = None,
        log_file_override: str | None = None,
        state_file_override: str | None = None,
        bootstrap_history: bool | None = None,
    ):
        self.lock = threading.Lock()
        self.started_at = time.time()
        self.session_started_at = self.started_at
        self._log_file_override = log_file_override
        self._state_file_override = state_file_override
        self.config_health = validate_router_config_files(raise_on_malformed=False)
        self.slots = list(slots_override) if slots_override is not None else self._build_slots()
        self.slot_cd: dict[str, tuple[float, str]] = {}
        self.tier_cd: dict[str, tuple[float, str]] = {}
        self.last_profile: str = "DEEP_ORCHESTRATION"
        self.stats: dict[str, dict] = {
            s["id"]: {
                "ok": 0,
                "fail": 0,
                "consec_fail": 0,
                "last_ms": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "cached_tokens": 0,
                "total_tokens": 0,
                "hist_ok": 0,
                "hist_fail": 0,
                "hist_404": 0,
                "hist_402": 0,
                "hist_401_403": 0,
                "hist_410": 0,
                "hist_429": 0,
                "hist_5xx": 0,
                "probe_ready_seen": False,
                "last_error_code": 0,
                "last_error_reason": "",
                "last_ok_ts": "",
                "last_err_ts": "",
                "admin_disabled": False,
                "quarantined": False,
                "quarantine_class": "",
                "quarantine_cause": "",
            }
            for s in self.slots
        }
        self.historical_log_summary: dict[str, object] = {
            "log_inspected": False,
            "total_logged_ok": 0,
            "production_ok": 0,
            "mock_ok": 0,
            "first_attempt_ok": 0,
            "failover_or_retry_ok": 0,
            "multi_round_ok": 0,
            "provider_cooldown_failures": 0,
            "zero_tool_rejections": 0,
            "final_failed_429_deliveries": 0,
            "midstream_eofs": 0,
            "client_disconnects": 0,
            "probe_lines": 0,
            "distinct_ok_log_identifiers": [],
            "current_slots_with_ok": [],
            "retired_production_ok_aliases": [],
            "mock_ok_identifiers": [],
        }
        self.session_slot_tokens: dict[str, dict] = {}
        self.in_flight: dict[str, int] = {s["id"]: 0 for s in self.slots}
        self.streaming_tokens: dict[str, dict] = {}
        self.tokens_total: dict[str, int] = {
            "prompt": 0,
            "completion": 0,
            "cached": 0,
            "total": 0,
            "calls": 0,
            "exact_calls": 0,
            "est_calls": 0,
        }
        self.tokens_session: dict[str, int] = dict(self.tokens_total)
        self.recent_calls: deque = deque(maxlen=40)
        self.rate_events: deque = deque(maxlen=600)
        self._req_seq = 0
        self.rr_cursor = 0
        self.active_slot_id: str | None = None
        self.total_requests = 0
        self.total_failovers = 0
        self.total_retry_attempts = 0
        self.session_prod_requests = 0
        self.session_mock_requests = 0
        self.session_final_success_prod = 0
        self.session_final_success_mock = 0
        self.session_final_failed_prod = 0
        self.session_final_failed_mock = 0
        self.session_client_disconnects = 0
        do_boot = (slots_override is None) if bootstrap_history is None else bool(bootstrap_history)
        if do_boot:
            self._bootstrap_historical_and_persistent_state()

    def _effective_state_file(self) -> str:
        if self._state_file_override:
            return self._state_file_override
        return _get_router_state_path()

    def _effective_history_log_file(self) -> str:
        if self._log_file_override:
            return self._log_file_override
        return DEFAULT_PROD_LOG_FILE

    @staticmethod
    def _is_mock_identifier(slot_id: str) -> bool:
        sl = str(slot_id or "").strip().lower()
        return sl.startswith("mock/") or sl.startswith("mock-")

    def _apply_persistent_quarantine_rules(self, slot: dict, st: dict) -> None:
        """
        Classify and quarantine ONLY confirmed non-operational configurations (0 total OK + 0 Probe READY):
          - HTTP 404 -> invalid_model_identifier (e.g. removed upstream slug or key-project-disabled model)
          - HTTP 410 -> deprecated_configuration (retired upstream endpoint)
          - HTTP 402 -> credit_exhausted (NEVER deprecated_configuration!)
          - HTTP 401 / 403 -> authentication_failure
        Old transient 429 / 5xx failures are NEVER treated as permanent quarantine.
        """
        tot_ok = int(st.get("ok", 0)) + int(st.get("hist_ok", 0))
        if tot_ok > 0 or st.get("probe_ready_seen"):
            st["quarantined"] = False
            st["quarantine_class"] = ""
            st["quarantine_cause"] = ""
            return
        sid = str(slot.get("id") or "")
        if int(st.get("hist_404", 0)) > 0 or int(st.get("last_error_code", 0)) == 404:
            st["quarantined"] = True
            st["quarantine_class"] = "invalid_model_identifier"
            if sid.startswith("gemini-k2/gemini-2.5-flash"):
                st["quarantine_cause"] = "provider_account_scoped_model_unavailability_http_404"
            else:
                st["quarantine_cause"] = "removed_or_invalid_upstream_model_identifier_http_404"
        elif int(st.get("hist_410", 0)) > 0 or int(st.get("last_error_code", 0)) == 410:
            st["quarantined"] = True
            st["quarantine_class"] = "deprecated_configuration"
            st["quarantine_cause"] = "retired_upstream_endpoint_http_410"
        elif int(st.get("hist_402", 0)) > 0 or int(st.get("last_error_code", 0)) == 402:
            st["quarantined"] = True
            st["quarantine_class"] = "credit_exhausted"
            st["quarantine_cause"] = "exhausted_account_credits_http_402"
        elif int(st.get("hist_401_403", 0)) > 0 or int(st.get("last_error_code", 0)) in (401, 403):
            st["quarantined"] = True
            st["quarantine_class"] = "authentication_failure"
            st["quarantine_cause"] = "provider_authentication_or_permission_rejected"

    def _bootstrap_historical_and_persistent_state(self) -> None:
        slot_map = {s["id"]: s for s in self.slots}
        log_p = self._effective_history_log_file()
        if log_p and os.path.isfile(log_p):
            ok_ids: set[str] = set()
            prod_ok = mock_ok = first_ok = retry_ok = mround_ok = 0
            cd_fails = ztool_rej = final_429 = mid_eof = cli_disc = probes = 0
            ok_re = re.compile(r"^\[([^\]]+)\]\s+OK\s+(\S+)\s+\((\d+)ms(?:,\s*round=(\d+),\s*attempt=(\d+))?\)")
            cd_re = re.compile(r"^\[([^\]]+)\]\s+Cooldown\s+(\S+)\s+\(([^)]+)\)\s+for\s+\S+:\s*(.*)$")
            pr_re = re.compile(r"^\[([^\]]+)\]\s+Probe\s+READY:\s+(\S+)\s+\((\d+)ms\)")
            try:
                with open(log_p, "r", encoding="utf-8", errors="replace") as fh:
                    for raw in fh:
                        line = raw.strip()
                        if not line:
                            continue
                        if "] OK " in line:
                            m = ok_re.match(line)
                            if m:
                                ts, sid, ms_s, rnd_s, att_s = m.groups()
                                ok_ids.add(sid)
                                if self._is_mock_identifier(sid):
                                    mock_ok += 1
                                else:
                                    prod_ok += 1
                                rnd_i = int(rnd_s) if rnd_s else 1
                                att_i = int(att_s) if att_s else 1
                                if rnd_i == 1 and att_i == 1:
                                    first_ok += 1
                                else:
                                    retry_ok += 1
                                if rnd_i > 1:
                                    mround_ok += 1
                                st = self.stats.get(sid)
                                if st is not None:
                                    st["hist_ok"] += 1
                                    st["last_ms"] = int(ms_s)
                                    st["last_ok_ts"] = ts
                            continue
                        if "] Cooldown " in line:
                            cd_fails += 1
                            m = cd_re.match(line)
                            if m:
                                ts, sid, _meta, rsn = m.groups()
                                st = self.stats.get(sid)
                                if st is not None:
                                    st["hist_fail"] += 1
                                    st["last_err_ts"] = ts
                                    st["last_error_reason"] = rsn[:160]
                                    mh = re.search(r"HTTP\s+(\d{3})", rsn)
                                    code = int(mh.group(1)) if mh else 0
                                    if code:
                                        st["last_error_code"] = code
                                    if code in (401, 402, 403, 404, 410):
                                        st["probe_ready_seen"] = False
                                    if code == 404:
                                        st["hist_404"] += 1
                                    elif code == 402:
                                        st["hist_402"] += 1
                                    elif code in (401, 403):
                                        st["hist_401_403"] += 1
                                    elif code == 410:
                                        st["hist_410"] += 1
                                    elif code == 429:
                                        st["hist_429"] += 1
                                    elif code >= 500:
                                        st["hist_5xx"] += 1
                            continue
                        if "] Probe READY: " in line:
                            probes += 1
                            m = pr_re.match(line)
                            if m:
                                ts, sid, ms_s = m.groups()
                                st = self.stats.get(sid)
                                if st is not None:
                                    st["probe_ready_seen"] = True
                                    if not st["last_ms"]:
                                        st["last_ms"] = int(ms_s)
                            continue
                        if "] Probe " in line:
                            probes += 1
                        elif "] Returning retryable HTTP 429" in line:
                            final_429 += 1
                        elif "] Mid-stream" in line:
                            mid_eof += 1
                        elif "] Client disconnected" in line:
                            cli_disc += 1
                        elif "] Rejected zero-tool-call" in line:
                            ztool_rej += 1

                cur_ok = sorted(sid for sid in ok_ids if sid in slot_map)
                mock_ids = sorted(sid for sid in ok_ids if self._is_mock_identifier(sid))
                retired_prod = sorted(sid for sid in ok_ids if sid not in slot_map and not self._is_mock_identifier(sid))
                self.historical_log_summary = {
                    "log_inspected": True,
                    "total_logged_ok": prod_ok + mock_ok,
                    "production_ok": prod_ok,
                    "mock_ok": mock_ok,
                    "first_attempt_ok": first_ok,
                    "failover_or_retry_ok": retry_ok,
                    "multi_round_ok": mround_ok,
                    "provider_cooldown_failures": cd_fails,
                    "zero_tool_rejections": ztool_rej,
                    "final_failed_429_deliveries": final_429,
                    "midstream_eofs": mid_eof,
                    "client_disconnects": cli_disc,
                    "probe_lines": probes,
                    "distinct_ok_log_identifiers": sorted(ok_ids),
                    "current_slots_with_ok": cur_ok,
                    "retired_production_ok_aliases": retired_prod,
                    "mock_ok_identifiers": mock_ids,
                }
            except OSError:
                pass

        # Overlay persisted operator overrides (e.g. admin_disabled or post-log runtime updates)
        st_file = self._effective_state_file()
        if st_file and os.path.isfile(st_file):
            try:
                with open(st_file, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
                saved_slots = (saved.get("slots") or {}) if isinstance(saved, dict) else {}
                for sid, sdata in saved_slots.items():
                    if sid in self.stats and isinstance(sdata, dict):
                        st = self.stats[sid]
                        st["admin_disabled"] = bool(sdata.get("admin_disabled", False))
                        st["hist_ok"] = max(int(st["hist_ok"]), int(sdata.get("hist_ok", 0)))
                        st["hist_404"] = max(int(st["hist_404"]), int(sdata.get("hist_404", 0)))
                        st["hist_402"] = max(int(st["hist_402"]), int(sdata.get("hist_402", 0)))
                        st["hist_401_403"] = max(int(st["hist_401_403"]), int(sdata.get("hist_401_403", 0)))
                        st["hist_410"] = max(int(st["hist_410"]), int(sdata.get("hist_410", 0)))
                        if sdata.get("probe_ready_seen") and int(st.get("last_error_code", 0)) not in (401, 402, 403, 404, 410):
                            st["probe_ready_seen"] = True
            except Exception:
                pass

        for s in self.slots:
            self._apply_persistent_quarantine_rules(s, self.stats[s["id"]])
        self._persist_slot_state()

    def _persist_slot_state(self) -> None:
        """Persist credential-free slot telemetry & quarantine/disabled flags atomically."""
        st_file = self._effective_state_file()
        if not st_file:
            return
        try:
            parent = os.path.dirname(st_file)
            if parent:
                os.makedirs(parent, exist_ok=True)
            payload = {
                "schema_version": "4.8.2",
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "credentials_stored": False,
                "slots": {
                    s["id"]: {
                        "provider": s["provider"],
                        "hist_ok": int(self.stats[s["id"]]["hist_ok"]) + int(self.stats[s["id"]]["ok"]),
                        "hist_fail": int(self.stats[s["id"]]["hist_fail"]) + int(self.stats[s["id"]]["fail"]),
                        "hist_404": int(self.stats[s["id"]]["hist_404"]),
                        "hist_402": int(self.stats[s["id"]]["hist_402"]),
                        "hist_401_403": int(self.stats[s["id"]]["hist_401_403"]),
                        "hist_410": int(self.stats[s["id"]]["hist_410"]),
                        "hist_429": int(self.stats[s["id"]]["hist_429"]),
                        "hist_5xx": int(self.stats[s["id"]]["hist_5xx"]),
                        "probe_ready_seen": bool(self.stats[s["id"]]["probe_ready_seen"]),
                        "last_error_code": int(self.stats[s["id"]]["last_error_code"]),
                        "last_error_reason": str(self.stats[s["id"]]["last_error_reason"])[:160],
                        "admin_disabled": bool(self.stats[s["id"]]["admin_disabled"]),
                        "quarantined": bool(self.stats[s["id"]]["quarantined"]),
                        "quarantine_class": str(self.stats[s["id"]]["quarantine_class"]),
                        "quarantine_cause": str(self.stats[s["id"]]["quarantine_cause"]),
                    }
                    for s in self.slots
                },
            }
            fd, tmp_p = tempfile.mkstemp(prefix=".router_state_", dir=parent or tempfile.gettempdir())
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh, indent=2)
                    fh.write("\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_p, st_file)
            except Exception:
                try:
                    os.unlink(tmp_p)
                except OSError:
                    pass
        except Exception:
            pass

    def set_slot_enabled(self, slot_id: str, enabled: bool, *, clear_quarantine: bool = False) -> dict:
        with self.lock:
            st = self.stats.get(slot_id)
            if st is None:
                return {"ok": False, "error": "unknown_slot_id", "slot_id": slot_id}
            st["admin_disabled"] = not bool(enabled)
            if enabled and clear_quarantine:
                st["quarantined"] = False
                st["quarantine_class"] = ""
                st["quarantine_cause"] = ""
                self.slot_cd.pop(slot_id, None)
        self._persist_slot_state()
        return {"ok": True, "slot_id": slot_id, "enabled": bool(enabled), "quarantine_cleared": bool(enabled and clear_quarantine)}

    def _build_slots(self) -> list[dict]:
        oc_key = load_key("OPENCODE_API_KEY")
        or_key = load_key("OPENROUTER_API_KEY")
        groq_key = load_key("GROQ_API_KEY")
        gem_key = load_key("GEMINI_API_KEY")
        cerebras_key = load_key("CEREBRAS_API_KEY")
        mistral_key = load_key("MISTRAL_API_KEY")
        sambanova_key = load_key("SAMBANOVA_API_KEY")
        github_key = load_key("GITHUB_TOKEN")
        nvidia_key = load_key("NVIDIA_API_KEY")
        hf_key = load_key("HF_TOKEN")
        cohere_key = load_key("COHERE_API_KEY")
        orca_key = load_key("ORCAROUTER_API_KEY")

        slots = []

        # 1. OpenCode Zen Free Queue (Priority 1 — supports multiple keys: OPENCODE_API_KEY, OPENCODE_API_KEY_2..5, OPENCODE_API_KEYS)
        oc_keys = []
        for env_k in ("OPENCODE_API_KEY", "OPENCODE_API_KEY_2", "OPENCODE_API_KEY_3", "OPENCODE_API_KEY_4", "OPENCODE_API_KEY_5"):
            v = load_key(env_k)
            if v and v not in oc_keys:
                oc_keys.append(v)
        extra_oc_csv = load_key("OPENCODE_API_KEYS")
        if extra_oc_csv:
            for part in extra_oc_csv.split(","):
                v = part.strip()
                if v and v not in oc_keys:
                    oc_keys.append(v)

        for k_idx, ock in enumerate(oc_keys, 1):
            id_prefix = "opencode" if k_idx == 1 else f"opencode-k{k_idx}"
            tier_name = "opencode-free" if k_idx == 1 else f"k{k_idx}-opencode-free"
            for model in (
                "deepseek-v4.1-flash-free",
                "mimo-v2.6-flash-free",
                "nemotron-3.5-super-vl-free",
                "flint-40b-free",
                "hy4-flash-free",
                "jev-1.13-free",
                "iceman-free",
                "beam-free",
                "seaglass-alpha-free",
                "big-pickle",
                "nemotron-3.5-lightning-free",
            ):
                slots.append({
                    "id": f"{id_prefix}/{model}",
                    "provider": "opencode",
                    "tier": tier_name,
                    "priority": 1,
                    "url": "https://opencode.ai/zen/v1/chat/completions",
                    "model": model,
                    "api_key": ock,
                    "strict_gemini": False,
                    "max_sys_chars": 250000,
                    "max_msg_chars": 350000,
                    "max_wire_chars": 700000,
                    "max_out_tokens": 8192,
                    "timeout": 20,
                })

        # 2. OpenRouter Free Tool-Capable Queue (Priority 1 — supports multiple keys: OPENROUTER_API_KEY, OPENROUTER_API_KEY_2..5, OPENROUTER_API_KEYS)
        or_keys = []
        for env_k in ("OPENROUTER_API_KEY", "OPENROUTER_API_KEY_2", "OPENROUTER_API_KEY_3", "OPENROUTER_API_KEY_4", "OPENROUTER_API_KEY_5"):
            v = load_key(env_k)
            if v and v not in or_keys:
                or_keys.append(v)
        extra_or_csv = load_key("OPENROUTER_API_KEYS")
        if extra_or_csv:
            for part in extra_or_csv.split(","):
                v = part.strip()
                if v and v not in or_keys:
                    or_keys.append(v)

        for k_idx, ork in enumerate(or_keys, 1):
            id_prefix = "openrouter" if k_idx == 1 else f"openrouter-k{k_idx}"
            tier_name = "openrouter-free" if k_idx == 1 else f"k{k_idx}-openrouter-free"
            for model in (
                "nvidia/nemotron-3.5-super-vl:free",
                "nvidia/nemotron-3-ultra-550b-a55b:free",
                "particle-ai/particle-1:free",
                "baidu/ernie-5.5-flash-preview:free",
                "google/gemma-4-31b-it:free",
                "google/gemma-4-26b-a4b-it:free",
                "recursive/flint-v1.0:free",
                "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
                "nvidia/nemotron-3.5-lightning:free",
                "openrouter/free",
            ):
                slots.append({
                    "id": f"{id_prefix}/{model}",
                    "provider": "openrouter",
                    "tier": tier_name,
                    "priority": 1,
                    "url": "https://openrouter.ai/api/v1/chat/completions",
                    "model": model,
                    "api_key": ork,
                    "strict_gemini": False,
                    "max_sys_chars": 250000,
                    "max_msg_chars": 350000,
                    "max_wire_chars": 700000,
                    "max_out_tokens": 8192,
                    "timeout": 45,
                })

        # 3. Groq Free Pool (Priority 2 — supports multiple keys: GROQ_API_KEY, GROQ_API_KEY_2..5, GROQ_API_KEYS)
        groq_keys = []
        for env_k in ("GROQ_API_KEY", "GROQ_API_KEY_2", "GROQ_API_KEY_3", "GROQ_API_KEY_4", "GROQ_API_KEY_5"):
            v = load_key(env_k)
            if v and v not in groq_keys:
                groq_keys.append(v)
        extra_groq_csv = load_key("GROQ_API_KEYS")
        if extra_groq_csv:
            for part in extra_groq_csv.split(","):
                v = part.strip()
                if v and v not in groq_keys:
                    groq_keys.append(v)

        groq_pool = []
        for k_idx, g_key in enumerate(groq_keys, 1):
            id_prefix = "groq" if k_idx == 1 else f"groq-k{k_idx}"
            tier_prefix = "" if k_idx == 1 else f"k{k_idx}-"
            for model, tier, prio, wire_c in (
                ("openai/gpt-oss-120b", "groq-120b", 2, 15500),
                ("openai/gpt-oss-20b", "groq-20b", 2, 15500),
                ("qwen/qwen3.8-27b", "groq-qwen", 2, 11500),
            ):
                groq_pool.append({
                    "id": f"{id_prefix}/{model}",
                    "provider": "groq",
                    "tier": f"{tier_prefix}{tier}",
                    "priority": prio,
                    "url": "https://api.groq.com/openai/v1/chat/completions",
                    "model": model,
                    "api_key": g_key,
                    "strict_gemini": False,
                    "max_sys_chars": 1800,
                    "max_msg_chars": 2800,
                    "max_wire_chars": wire_c,
                    "max_out_tokens": 1280,
                    "timeout": 20,
                })

        # 4. Google Gemini / Gemma (Priority 2 backup pool — supports multiple keys: GEMINI_API_KEY, GEMINI_API_KEY_2..5, GEMINI_API_KEYS)
        gem_keys = []
        for env_k in ("GEMINI_API_KEY", "GEMINI_API_KEY_2", "GEMINI_API_KEY_3", "GEMINI_API_KEY_4", "GEMINI_API_KEY_5"):
            v = load_key(env_k)
            if v and v not in gem_keys:
                gem_keys.append(v)
        extra_gem_csv = load_key("GEMINI_API_KEYS")
        if extra_gem_csv:
            for part in extra_gem_csv.split(","):
                v = part.strip()
                if v and v not in gem_keys:
                    gem_keys.append(v)

        gem_pool = []
        for k_idx, g_key in enumerate(gem_keys, 1):
            id_prefix = "gemini" if k_idx == 1 else f"gemini-k{k_idx}"
            tier_prefix = "" if k_idx == 1 else f"k{k_idx}-"
            for model, tier, prio in (
                ("gemini-3.5-flash", "gemini-35-flash", 2),
                ("gemini-3.6-flash", "gemini-36-flash", 2),
                ("gemini-3.8-flash", "gemini-38-flash", 2),
                ("gemini-3.5-flash-lite", "gemini-35-lite", 2),
                ("gemini-3.1-flash-lite", "gemini-31-lite", 2),
                ("gemini-3-flash-preview", "gemini-3-flash", 2),
                ("gemini-2.5-flash", "gemini-25-flash", 2),
                ("gemini-2.5-flash-lite", "gemini-25-lite", 2),
                ("gemini-3.7-flash", "gemini-37-flash", 2),
                ("gemma-4-31b-it", "gemma-4-31b", 3),
                ("gemma-4-26b-a4b-it", "gemma-4-26b", 3),
            ):
                gem_pool.append({
                    "id": f"{id_prefix}/{model}",
                    "provider": "gemini",
                    "tier": f"{tier_prefix}{tier}",
                    "priority": prio,
                    "url": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
                    "model": model,
                    "api_key": g_key,
                    "strict_gemini": True,
                    "max_sys_chars": 250000,
                    "max_msg_chars": 350000,
                    "max_wire_chars": 700000,
                    "max_out_tokens": 8192,
                    "timeout": 15,
                })

        extra_pool = []
        # OrcaRouter Free Queue (Priority 1 — supports multiple keys: ORCAROUTER_API_KEY, ORCAROUTER_API_KEY_2..5, ORCAROUTER_API_KEYS)
        orca_keys = []
        for env_k in ("ORCAROUTER_API_KEY", "ORCAROUTER_API_KEY_2", "ORCAROUTER_API_KEY_3", "ORCAROUTER_API_KEY_4", "ORCAROUTER_API_KEY_5"):
            v = load_key(env_k)
            if v and v not in orca_keys:
                orca_keys.append(v)
        extra_orca_csv = load_key("ORCAROUTER_API_KEYS")
        if extra_orca_csv:
            for part in extra_orca_csv.split(","):
                v = part.strip()
                if v and v not in orca_keys:
                    orca_keys.append(v)

        for k_idx, o_key in enumerate(orca_keys, 1):
            id_prefix = "orcarouter" if k_idx == 1 else f"orcarouter-k{k_idx}"
            tier_prefix = "" if k_idx == 1 else f"k{k_idx}-"
            for model, tier, prio in (
                ("deepseek/deepseek-v4.1-flash-free", "orcarouter-ds41", 1),
                ("deepseek/deepseek-v4-flash-free", "orcarouter-ds4", 1),
                ("z-ai/glm-5.3-flash-free", "orcarouter-glm53", 1),
                ("tencent/hy4-preview-free", "orcarouter-hy4", 1),
                ("tencent/hy3-free", "orcarouter-hy3", 1),
                ("orcarouter/free", "orcarouter-auto-free", 2),
            ):
                extra_pool.append({
                    "id": f"{id_prefix}/{model}",
                    "provider": "orcarouter",
                    "tier": f"{tier_prefix}{tier}",
                    "priority": prio,
                    "url": "https://api.orcarouter.ai/v1/chat/completions",
                    "model": model,
                    "api_key": o_key,
                    "strict_gemini": False,
                    "max_sys_chars": 28000,
                    "max_msg_chars": 36000,
                    "max_wire_chars": 82000,
                    "max_out_tokens": 16384,
                    "timeout": 65,
                })
        # Plug-and-play global free cloud providers (Priority 1 — auto-join when API key is added to ~/.zshrc or cli-config.json)
        if cerebras_key:
            for model in ("qwen-3-235b-a22b-instruct-2507", "llama-3.3-70b", "gpt-oss-120b"):
                extra_pool.append({
                    "id": f"cerebras/{model}",
                    "provider": "cerebras",
                    "tier": f"cerebras-{model}",
                    "priority": 1,
                    "url": "https://api.cerebras.ai/v1/chat/completions",
                    "model": model,
                    "api_key": cerebras_key,
                    "strict_gemini": False,
                    "max_sys_chars": 10000,
                    "max_msg_chars": 20000,
                    "max_wire_chars": 90000,
                    "max_out_tokens": 4096,
                    "timeout": 20,
                })
        if mistral_key:
            for model in ("mistral-large-latest", "codestral-latest", "mistral-small-latest"):
                extra_pool.append({
                    "id": f"mistral/{model}",
                    "provider": "mistral",
                    "tier": f"mistral-{model}",
                    "priority": 1,
                    "url": "https://api.mistral.ai/v1/chat/completions",
                    "model": model,
                    "api_key": mistral_key,
                    "strict_gemini": False,
                    "max_sys_chars": 250000,
                    "max_msg_chars": 350000,
                    "max_wire_chars": 700000,
                    "max_out_tokens": 8192,
                    "timeout": 20,
                })
        if sambanova_key:
            for model in ("DeepSeek-V3-0324", "Meta-Llama-3.3-70B-Instruct", "Qwen3-32B"):
                extra_pool.append({
                    "id": f"sambanova/{model}",
                    "provider": "sambanova",
                    "tier": f"sambanova-{model}",
                    "priority": 1,
                    "url": "https://api.sambanova.ai/v1/chat/completions",
                    "model": model,
                    "api_key": sambanova_key,
                    "strict_gemini": False,
                    "max_sys_chars": 8000,
                    "max_msg_chars": 14000,
                    "max_wire_chars": 60000,
                    "max_out_tokens": 2048,
                    "timeout": 20,
                })
        if github_key:
            for model in ("gpt-4.1", "gpt-4.1-mini", "DeepSeek-V3-0324"):
                extra_pool.append({
                    "id": f"github/{model}",
                    "provider": "github",
                    "tier": f"github-{model}",
                    "priority": 1,
                    "url": "https://models.inference.ai.azure.com/chat/completions",
                    "model": model,
                    "api_key": github_key,
                    "strict_gemini": False,
                    "max_sys_chars": 8000,
                    "max_msg_chars": 16000,
                    "max_wire_chars": 60000,
                    "max_out_tokens": 4096,
                    "timeout": 25,
                })
        # NVIDIA NIM Free/Direct Pool (supports multiple keys: NVIDIA_API_KEY, NVIDIA_API_KEY_2..5, NVIDIA_API_KEYS)
        nvidia_keys = []
        for env_k in ("NVIDIA_API_KEY", "NVIDIA_API_KEY_2", "NVIDIA_API_KEY_3", "NVIDIA_API_KEY_4", "NVIDIA_API_KEY_5"):
            v = load_key(env_k)
            if v and v not in nvidia_keys:
                nvidia_keys.append(v)
        extra_nv_csv = load_key("NVIDIA_API_KEYS")
        if extra_nv_csv:
            for part in extra_nv_csv.split(","):
                v = part.strip()
                if v and v not in nvidia_keys:
                    nvidia_keys.append(v)

        for k_idx, nv_key in enumerate(nvidia_keys, 1):
            id_prefix = "nvidia" if k_idx == 1 else f"nvidia-k{k_idx}"
            tier_prefix = "" if k_idx == 1 else f"k{k_idx}-"
            for model, prio, to_sec in (
                # Priority 1: Frontier orchestrator-grade models (550B / 120B / 1T / coding frontier)
                ("nvidia/nemotron-3-ultra-550b-a55b", 1, 45),
                ("nvidia/nemotron-3.5-super-vl-120b-a12b", 1, 35),
                ("minimaxai/minimax-m3.1-flash", 1, 35),
                ("poolside/laguna-xs-2.1", 1, 35),
                ("stepfun-ai/step-5-preview", 1, 45),
                ("mistralai/mistral-large-4-1t-a52b", 1, 55),
                # Priority 2: Fast smaller models (kept intact as high-speed backup, never hijacking P1 orchestration)
                ("nvidia/nemotron-3-nano-omni-30b-a3b-reasoning", 2, 35),
                ("nvidia/nemotron-3.5-lightning-30b-a3b", 2, 30),
                ("thinkingmachines/inkling-2-small", 2, 30),
                ("nvidia/nemotron-3.5-bolt-e4b", 2, 25),
                ("moonshotai/kimi-k3.1-pro", 2, 55),
                ("z-ai/glm-5.3-flash", 2, 55),
            ):
                extra_pool.append({
                    "id": f"{id_prefix}/{model}",
                    "provider": "nvidia",
                    "tier": f"{tier_prefix}nvidia-{model}",
                    "priority": prio,
                    "url": "https://integrate.api.nvidia.com/v1/chat/completions",
                    "model": model,
                    "api_key": nv_key,
                    "strict_gemini": False,
                    "max_sys_chars": 250000,
                    "max_msg_chars": 350000,
                    "max_wire_chars": 700000,
                    "max_out_tokens": 8192,
                    "timeout": to_sec,
                })
        if hf_key:
            for model in (
                "deepseek-ai/DeepSeek-V4.1-Flash",
                "zai-org/GLM-5.3-Flash",
                "moonshotai/Kimi-K3.1-Pro",
                "Qwen/Qwen3-Coder-480B-A35B-Instruct",
                "nvidia/NVIDIA-Nemotron-3-Ultra-550B-A55B-BF16",
                "meta-llama/Llama-3.3-70B-Instruct",
            ):
                extra_pool.append({
                    "id": f"huggingface/{model}",
                    "provider": "huggingface",
                    "tier": "huggingface-router",
                    "priority": 1,
                    "url": "https://router.huggingface.co/v1/chat/completions",
                    "model": model,
                    "api_key": hf_key,
                    "strict_gemini": False,
                    "max_sys_chars": 80000,
                    "max_msg_chars": 120000,
                    "max_wire_chars": 250000,
                    "max_out_tokens": 8192,
                    "timeout": 35,
                })
        if cohere_key:
            for model in ("command-a-03-2025", "command-r-plus-08-2024", "command-r-08-2024"):
                extra_pool.append({
                    "id": f"cohere/{model}",
                    "provider": "cohere",
                    "tier": f"cohere-{model}",
                    "priority": 1,
                    "url": "https://api.cohere.ai/compatibility/v1/chat/completions",
                    "model": model,
                    "api_key": cohere_key,
                    "strict_gemini": False,
                    "max_sys_chars": 60000,
                    "max_msg_chars": 100000,
                    "max_wire_chars": 250000,
                    "max_out_tokens": 4096,
                    "timeout": 25,
                })

        # Public keyless Pollinations OpenAI-compatible gateway (disabled by default in STRIX CTF)
        _poll_enabled = (os.environ.get("POLLINATIONS_ENABLED") or load_key("POLLINATIONS_ENABLED") or "0").strip().lower()
        if _poll_enabled not in ("0", "false", "no", "off"):
            extra_pool.append({
                "id": "pollinations/openai-fast",
                "provider": "pollinations",
                "tier": "pollinations-fast",
                "priority": 2,
                "url": "https://text.pollinations.ai/openai",
                "model": "openai-fast",
                "api_key": "",
                "strict_gemini": False,
                "max_sys_chars": 3500,
                "max_msg_chars": 5000,
                "max_wire_chars": 15000,
                "max_out_tokens": 4096,
                "timeout": 25,
            })

        # Local GPT4Free (g4f) OpenAI-compatible gateway (Port 1337 — opt-in, disabled by default)
        g4f_base = (load_key("G4F_API_BASE") or "http://127.0.0.1:1337").rstrip("/")
        _g4f_enabled = (os.environ.get("G4F_ENABLED") or load_key("G4F_ENABLED") or "0").strip().lower()
        if _g4f_enabled not in ("0", "false", "no", "off"):
            for slot_id, sub_url, model, tier in (
                ("g4f/llm7", f"{g4f_base}/api/LLM7/chat/completions", "default", "g4f-llm7"),
                ("g4f/kilo-free", f"{g4f_base}/api/KiloCode/chat/completions", "kilo-auto/free", "g4f-kilo-auto"),
                ("g4f/kilo-ernie", f"{g4f_base}/api/KiloCode/chat/completions", "baidu/ernie-5.5-flash-preview:free", "g4f-kilo-ernie"),
                ("g4f/kilo-nemotron-super", f"{g4f_base}/api/KiloCode/chat/completions", "nvidia/nemotron-3.5-super-vl:free", "g4f-kilo-nemotron-super"),
                ("g4f/kilo-nemotron-ultra", f"{g4f_base}/api/KiloCode/chat/completions", "nvidia/nemotron-3-ultra-550b-a55b:free", "g4f-kilo-nemotron-ultra"),
                ("g4f/kilo-particle", f"{g4f_base}/api/KiloCode/chat/completions", "particle-ai/particle-1:free", "g4f-kilo-particle"),
                ("g4f/kilo-flint", f"{g4f_base}/api/KiloCode/chat/completions", "recursive/flint-v1.0:free", "g4f-kilo-flint"),
                ("g4f/kilo-beam", f"{g4f_base}/api/KiloCode/chat/completions", "reflection/beam-free", "g4f-kilo-beam"),
                ("g4f/kilo-nemotron-lightning", f"{g4f_base}/api/KiloCode/chat/completions", "nvidia/nemotron-3.5-lightning:free", "g4f-kilo-nemotron-lightning"),
                ("g4f/kilo-nemotron-nano", f"{g4f_base}/api/KiloCode/chat/completions", "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free", "g4f-kilo-nemotron-nano"),
                ("g4f/kilo-openrouter", f"{g4f_base}/api/KiloCode/chat/completions", "openrouter/free", "g4f-kilo-openrouter"),
                ("g4f/yqcloud", f"{g4f_base}/api/Yqcloud/chat/completions", "", "g4f-yqcloud"),
                # Disabled browser-spawning g4f/Cloudflare & g4f/auto slots (leaked 200+ headless g4f-cdp Chrome tabs / ~14GB RAM)
            ):
                extra_pool.append({
                    "id": slot_id,
                    "provider": "g4f",
                    "tier": tier,
                    "priority": 3,
                    "url": sub_url,
                    "model": model,
                    "api_key": "g4f",  # <=8 chars so g4f does not forward a dummy key upstream
                    "strict_gemini": False,
                    "max_sys_chars": 120000,
                    "max_msg_chars": 180000,
                    "max_wire_chars": 350000,
                    "max_out_tokens": 4096,
                    "timeout": 12,
                })

        # Combine ALL configured slots and deduplicate ONLY exact identical (provider, model, api_key, url)
        # credential-alias clones (never removing distinct keys, models, or providers).
        raw_slots = list(slots) + list(groq_pool) + list(extra_pool) + list(gem_pool)
        deduped_slots: list[dict] = []
        seen_exact: set[tuple[str, str, str, str]] = set()
        collapsed_dups = 0
        for s in raw_slots:
            exact_sig = (
                str(s.get("provider") or ""),
                str(s.get("model") or ""),
                str(s.get("api_key") or ""),
                str(s.get("url") or ""),
            )
            if exact_sig in seen_exact:
                collapsed_dups += 1
                continue
            seen_exact.add(exact_sig)
            deduped_slots.append(s)
        self.duplicate_key_aliases_collapsed = collapsed_dups
        slots = deduped_slots

        for s in slots:
            prio, iq, spd, code_b, rel = _score_model_profile(s)
            s["priority"] = prio
            s["iq"] = iq
            s["speed"] = spd
            s["code_bonus"] = code_b
            s["reliability"] = rel
            s["score_provenance"] = "static_heuristic_unmeasured"
            # Global baseline score: Intelligence first (65%), Speed (25%), Reliability (10%)
            # High-reliability direct providers (NVIDIA/Gemini) naturally sit ahead of daily-capped free aggregators at equal IQ
            s["base_score"] = round(iq * 0.65 + spd * 0.25 + rel * 2.2 + code_b * 0.3, 2)

        slots.sort(key=lambda s: (s["priority"], -s["base_score"], -s["iq"], -s["speed"], s["id"]))
        # Deterministic test harness hook (strictly restricted to STRIX_TEST_MODE=1)
        if _is_test_mode():
            mock_map_raw = os.environ.get("STRIX_MOCK_PROVIDER_URLS", "").strip()
            if mock_map_raw:
                try:
                    mock_map = json.loads(mock_map_raw)
                    if isinstance(mock_map, dict):
                        for s in slots:
                            prov = str(s.get("provider") or "")
                            if prov in mock_map and str(mock_map[prov]).startswith("http://127.0.0.1:"):
                                s["url"] = str(mock_map[prov])
                except Exception:
                    pass
        return slots

    def _cooldown_info(self, slot: dict, now: float) -> tuple[float, str] | None:
        t_cd = self.tier_cd.get(slot["tier"])
        if t_cd and t_cd[0] > now:
            return t_cd
        s_cd = self.slot_cd.get(slot["id"])
        if s_cd and s_cd[0] > now:
            return s_cd
        return None

    def acquire_slot(self, slot_id: str) -> None:
        with self.lock:
            self.in_flight[slot_id] = self.in_flight.get(slot_id, 0) + 1

    def release_slot(self, slot_id: str) -> None:
        with self.lock:
            cur = self.in_flight.get(slot_id, 0)
            self.in_flight[slot_id] = max(0, cur - 1)

    def _effective_speed(self, slot: dict) -> float:
        """Blend static speed score with real live measured latency."""
        base = float(slot.get("speed", 75))
        ms = self.stats[slot["id"]]["last_ms"]
        if ms <= 0:
            return base
        # Map latency cleanly: <=1500ms -> 98, 4500ms -> 86, 10000ms -> 72, 25000ms -> 52
        live_spd = max(40.0, min(100.0, 102.0 - (ms / 480.0)))
        return (base * 0.45) + (live_spd * 0.55)

    def _profile_score(self, slot: dict, profile: str, raw_len: int) -> float:
        iq = float(slot.get("iq", 80))
        spd = self._effective_speed(slot)
        rel = float(slot.get("reliability", 5.0))
        code_b = float(slot.get("code_bonus", 0))
        st = self.stats[slot["id"]]

        if profile == "DEEP_ORCHESTRATION":
            score = iq * 1.65 + spd * 0.35 + rel * 1.8 + code_b * 0.4
        elif profile == "CODE_SECURITY":
            score = iq * 1.45 + spd * 0.55 + rel * 1.6 + code_b * 1.2
        elif profile == "COMPACT_TURBO":
            score = iq * 0.65 + spd * 1.35 + rel * 1.2 + code_b * 0.3
        else:  # FAST_EXECUTION
            score = iq * 0.95 + spd * 1.05 + rel * 1.5 + code_b * 0.5

        # Proven live reliability boost vs consecutive failures penalty
        if st["ok"] > 0 and st["consec_fail"] == 0:
            score += 4.0
        score -= st["consec_fail"] * 12.0

        # Mild KV-cache stickiness bonus ONLY when this slot already fits the request cleanly
        if slot["id"] == self.active_slot_id and raw_len <= slot.get("max_wire_chars", 120000) * 0.85:
            score += 6.0

        return score

    def _order_for_profile(self, ready: list[dict], profile: str, raw_len: int) -> list[dict]:
        """Task-aware, context-safe, concurrency-aware IQ x Speed scheduling:
        - Never truncates large prompts onto tight-cap slots while large-context models are ready.
        - Spreads concurrent parallel subagents across idle slots (in_flight=0) in IQ x Speed order.
        - Preserves warm KV-cache stickiness on sequential turns for matching high-IQ slots."""
        if not ready:
            return []
        return sorted(
            ready,
            key=lambda s: (
                0 if raw_len <= s.get("max_wire_chars", 120000) * 0.92 else 1,
                self.in_flight.get(s["id"], 0),
                -self._profile_score(s, profile, raw_len),
                s["id"],
            ),
        )

    def _is_slot_selectable(self, slot: dict) -> bool:
        st = self.stats[slot["id"]]
        return (not st.get("admin_disabled")) and (not st.get("quarantined"))

    def _is_chronic_dead(self, slot: dict) -> bool:
        st = self.stats[slot["id"]]
        if not self._is_slot_selectable(slot):
            return True
        tot_ok = int(st.get("ok", 0)) + int(st.get("hist_ok", 0))
        return tot_ok == 0 and st["consec_fail"] >= 4

    def get_candidates_or_wait(self, profile: str = "FAST_EXECUTION", raw_len: int = 0) -> tuple[list[dict], float]:
        """Task-aware Intelligence x Speed routing with zero-error soonest-reset waiting:
        - Strictly excludes disabled and quarantined slots (known-invalid 404, retired 410, 402 credit-exhausted, 401/403 auth).
        - Retains healthy standby slots as active failover capacity.
        - Never thrashes on chronic-dead slots; dynamically waits for soonest healthy reset if all cooling."""
        now = time.time()
        with self.lock:
            self.last_profile = profile
            selectable_slots = [s for s in self.slots if self._is_slot_selectable(s)]
            if not selectable_slots:
                return [], 5.0
            p1_slots = [s for s in selectable_slots if s.get("priority", 1) == 1]
            p1_ready = [s for s in p1_slots if self._cooldown_info(s, now) is None]
            p2_ready = [s for s in selectable_slots if s.get("priority", 1) == 2 and self._cooldown_info(s, now) is None]
            p3_ready = [s for s in selectable_slots if s.get("priority", 1) == 3 and self._cooldown_info(s, now) is None]

            p1_viable_ready = [s for s in p1_ready if not self._is_chronic_dead(s)]
            p2_viable_ready = [s for s in p2_ready if not self._is_chronic_dead(s)]
            p3_viable_ready = [s for s in p3_ready if not self._is_chronic_dead(s)]

            # On COMPACT_TURBO (small payloads <= 13.5KB), let ultra-fast high-IQ P2 models (e.g. Groq gpt-oss-120b)
            # compete directly alongside P1 so small turns finish in ~1s!
            if profile == "COMPACT_TURBO" and (p1_viable_ready or p2_viable_ready):
                turbo_pool = p1_viable_ready + [
                    s for s in p2_viable_ready
                    if s.get("iq", 0) >= 85 and raw_len <= s.get("max_wire_chars", 0) * 0.90
                ]
                rem_p2 = [s for s in p2_viable_ready if s not in turbo_pool]
                return (
                    self._order_for_profile(turbo_pool, profile, raw_len)
                    + self._order_for_profile(rem_p2, profile, raw_len)
                    + self._order_for_profile(p3_viable_ready, profile, raw_len)
                ), 0.0

            if p1_viable_ready:
                return (
                    self._order_for_profile(p1_viable_ready, profile, raw_len)
                    + self._order_for_profile(p2_viable_ready, profile, raw_len)
                    + self._order_for_profile(p3_viable_ready, profile, raw_len)
                ), 0.0

            # If a Priority 1 Frontier slot will reset within <= 12s and no viable P2 is ready, wait briefly for P1
            p1_non_dead = [s for s in p1_slots if not self._is_chronic_dead(s)]
            p1_ranked = sorted(
                p1_non_dead,
                key=lambda s: (self._cooldown_info(s, now) or (now, ""))[0],
            )
            if p1_ranked and not p2_viable_ready:
                earliest_p1_cd = self._cooldown_info(p1_ranked[0], now)
                p1_wait = max(0.0, (earliest_p1_cd[0] - now) if earliest_p1_cd else 0.0)
                if p1_wait <= 12.0:
                    return p1_ranked, p1_wait

            # Seamlessly fail over across viable P2 -> P3 ordered by profile IQ x Speed
            if p2_viable_ready or p3_viable_ready:
                return (
                    self._order_for_profile(p2_viable_ready, profile, raw_len)
                    + self._order_for_profile(p3_viable_ready, profile, raw_len)
                ), 0.0

            # Before touching chronic-dead slots, check if ANY proven healthy slot (ok + hist_ok > 0) resets within <= 25s
            healthy_cooling = [
                s for s in selectable_slots
                if (self.stats[s["id"]]["ok"] + self.stats[s["id"]].get("hist_ok", 0)) > 0
                and self._cooldown_info(s, now) is not None
            ]
            if healthy_cooling:
                healthy_cooling.sort(key=lambda s: (self._cooldown_info(s, now) or (now, ""))[0])
                h_cd = self._cooldown_info(healthy_cooling[0], now)
                h_wait = max(0.0, (h_cd[0] - now) if h_cd else 0.0)
                if h_wait <= 25.0:
                    return healthy_cooling, h_wait

            # Fallback to any remaining selectable ready slots before sleeping long
            all_ready = (
                self._order_for_profile(p1_ready, profile, raw_len)
                + self._order_for_profile(p2_ready, profile, raw_len)
                + self._order_for_profile(p3_ready, profile, raw_len)
            )
            if all_ready:
                return all_ready, 0.0

            # Everything cooling down: dynamically wait for whichever selectable viable model resets soonest!
            def _wait_key(s: dict) -> tuple[int, float]:
                cd = self._cooldown_info(s, now)
                rem = max(0.0, (cd[0] - now) if cd else 0.0)
                has_ok = (self.stats[s["id"]]["ok"] + self.stats[s["id"]].get("hist_ok", 0)) > 0
                adj = rem - (8.0 if has_ok else 0.0)
                quarantined = 1 if rem > 3600 else 0
                return (quarantined, adj)

            ranked = sorted(selectable_slots, key=_wait_key)
            earliest_cd = self._cooldown_info(ranked[0], now)
            wait_sec = max(0.0, (earliest_cd[0] - now) if earliest_cd else 0.0)
            return ranked, wait_sec

    def mark_success(self, slot: dict, elapsed_ms: int) -> None:
        with self.lock:
            self.active_slot_id = slot["id"]
            self.slot_cd.pop(slot["id"], None)
            self.tier_cd.pop(slot["tier"], None)
            st = self.stats[slot["id"]]
            st["ok"] += 1
            st["consec_fail"] = 0
            st["last_ms"] = elapsed_ms
            st["last_ok_ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
            if st.get("quarantined"):
                st["quarantined"] = False
                st["quarantine_class"] = ""
                st["quarantine_cause"] = ""
        self._persist_slot_state()

    def mark_failure(self, slot: dict, status_code: int, err_text: str, retry_after: str = "") -> None:
        now = time.time()
        low = err_text.lower()
        tier = slot["tier"]

        shared_tier = False
        if (
            status_code == 402
            or "free_quota_exhausted" in low
            or "err_free_used" in low
            or "insufficient_quota" in low
            or "insufficient balance" in low
            or "top up your balance" in low
            or "more credits" in low
            or "available credits" in low
        ):
            cd_secs = 14400  # 4h quarantine for exhausted billing/credit tiers
            shared_tier = True
            reason = f"HTTP {status_code} (quota/credits exhausted - quarantined 4h)"
        elif status_code in (401, 403):
            cd_secs = 14400
            shared_tier = False
            reason = f"HTTP {status_code} (authentication/permission failure - quarantined 4h)"
        elif status_code == 410 or "deprecated" in low or "endpoint retired" in low:
            cd_secs = 14400
            shared_tier = False
            reason = f"HTTP {status_code} (deprecated/retired configuration - quarantined)"
        elif status_code == 429 and ("err_free_access_denied" in low or "link a github account" in low):
            cd_secs = 14400
            shared_tier = True
            reason = "HTTP 429 (OrcaRouter: link GitHub in profile - quarantined 4h)"
        elif status_code == 429 and ("per-day" in low or "freeusagelimit" in low or "daily" in low or "tokens per day" in low or "requests per day" in low or "tpd" in low):
            cd_secs = 1800
            shared_tier = True
            reason = "HTTP 429 (daily/free quota exhausted)"
        elif status_code == 429:
            ra_int = int(retry_after) if retry_after.isdigit() else 0
            if ra_int >= 300:
                cd_secs = min(ra_int, 14400)
                reason = f"HTTP 429 (long quota reset: Retry-After {ra_int}s -> cooldown {cd_secs}s)"
            else:
                cd_secs = 18 if slot["provider"] == "groq" else 35
                m_sec = re.search(r"(?:try again in|retry (?:after|in))\s+([0-9.]+)\s*s", low)
                if m_sec:
                    cd_secs = max(6, min(int(float(m_sec.group(1)) + 1.5), 45))
                elif ra_int > 0:
                    cd_secs = max(6, min(ra_int, 45))
                reason = f"HTTP 429 (burst cooldown {cd_secs}s)"
        elif status_code == 404 or "model_not_found" in low or "unavailable for free" in low:
            cd_secs = 14400
            reason = f"HTTP {status_code} (invalid or unavailable model identifier)"
        elif status_code in (400, 413):
            cd_secs = 45
            clean_err = re.sub(r"\s+", " ", err_text).strip()[:70]
            reason = f"HTTP {status_code} ({clean_err or 'payload/schema rejected'})"
        elif "zero-tool-call" in low or "empty/junk" in low:
            if slot["provider"] in ("g4f", "pollinations"):
                cd_secs = 180
            elif slot["provider"] == "gemini":
                cd_secs = 90
            else:
                cd_secs = 30
            clean_err = re.sub(r"\s+", " ", err_text).strip()[:60]
            reason = f"Rejected ({clean_err})"
        else:
            cd_secs = 60
            clean_err = re.sub(r"\s+", " ", err_text).strip()[:50]
            reason = f"HTTP {status_code} ({clean_err})"

        persist_needed = False
        with self.lock:
            st = self.stats[slot["id"]]
            st["fail"] += 1
            st["consec_fail"] += 1
            st["last_error_code"] = int(status_code)
            st["last_error_reason"] = reason[:160]
            st["last_err_ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
            if status_code in (401, 402, 403, 404, 410) or "model_not_found" in low or "deprecated" in low:
                st["probe_ready_seen"] = False
            if status_code == 404 or "model_not_found" in low:
                st["hist_404"] = int(st.get("hist_404", 0)) + 1
                persist_needed = True
            elif status_code == 402:
                st["hist_402"] = int(st.get("hist_402", 0)) + 1
                persist_needed = True
            elif status_code in (401, 403):
                st["hist_401_403"] = int(st.get("hist_401_403", 0)) + 1
                persist_needed = True
            elif status_code == 410 or "deprecated" in low:
                st["hist_410"] = int(st.get("hist_410", 0)) + 1
                persist_needed = True
            elif status_code == 429:
                st["hist_429"] = int(st.get("hist_429", 0)) + 1
            elif status_code >= 500:
                st["hist_5xx"] = int(st.get("hist_5xx", 0)) + 1

            self._apply_persistent_quarantine_rules(slot, st)

            tot_ok = int(st["ok"]) + int(st.get("hist_ok", 0))
            if not shared_tier and status_code != 429 and tot_ok == 0 and st["consec_fail"] >= 3 and cd_secs < 900:
                cd_secs = 900
                reason = f"{reason} [auto-backoff 15m]"
            elif not shared_tier and status_code == 429 and tot_ok == 0 and st["consec_fail"] >= 4 and cd_secs < 600:
                mult = 2 ** min(4, st["consec_fail"] - 3)
                cd_secs = min(600, max(cd_secs, 35 * mult))
                reason = f"{reason} [chronic-429 backoff {cd_secs}s]"
            if shared_tier:
                self.tier_cd[tier] = (now + cd_secs, reason)
            else:
                self.slot_cd[slot["id"]] = (now + cd_secs, reason)
        if persist_needed:
            self._persist_slot_state()
        log(f"Cooldown {slot['id']} (tier={tier}, shared={shared_tier}) for {cd_secs}s: {reason}")

    def probe_all_tiers(self, *, include_quarantined: bool = False) -> None:
        """
        Probe tier representatives on startup or manual `/reprobe`.
        Never repeatedly probes disabled or quarantined slots (known-invalid 404, retired 410,
        402 credit-exhausted, or 401/403 auth-failing configurations) unless `include_quarantined=True`.
        """
        seen_tiers = set()
        reps = []
        skipped_quarantined = 0
        with self.lock:
            for s in self.slots:
                st = self.stats[s["id"]]
                if st.get("admin_disabled"):
                    continue
                if st.get("quarantined") and not include_quarantined:
                    skipped_quarantined += 1
                    continue
                if s["tier"] not in seen_tiers:
                    seen_tiers.add(s["tier"])
                    reps.append(s)

        def _probe(slot):
            body = json.dumps({
                "model": slot["model"],
                "messages": [{"role": "user", "content": "OK"}],
                "max_tokens": 8,
            }).encode("utf-8")
            probe_headers = {
                "Content-Type": "application/json",
                "User-Agent": "strix-router/2.0",
            }
            if slot.get("api_key"):
                probe_headers["Authorization"] = f"Bearer {slot['api_key']}"
            req = urllib.request.Request(
                slot["url"],
                data=body,
                headers=probe_headers,
                method="POST",
            )
            t0 = time.time()
            try:
                with urllib.request.urlopen(req, timeout=8) as r:
                    _ = r.read(256)
                    ms = int((time.time() - t0) * 1000)
                    with self.lock:
                        self.slot_cd.pop(slot["id"], None)
                        self.tier_cd.pop(slot["tier"], None)
                        st = self.stats[slot["id"]]
                        st["probe_ready_seen"] = True
                        if st.get("quarantined"):
                            st["quarantined"] = False
                            st["quarantine_class"] = ""
                            st["quarantine_cause"] = ""
                        if self.active_slot_id is None:
                            self.active_slot_id = slot["id"]
                    log(f"Probe READY: {slot['id']} ({ms}ms)")
            except urllib.error.HTTPError as e:
                err = e.read().decode("utf-8", errors="replace")
                ra = e.headers.get("Retry-After", "") if e.headers else ""
                self.mark_failure(slot, e.code, err, retry_after=ra)
            except Exception as e:
                self.mark_failure(slot, 504, str(e))

        threads = [threading.Thread(target=_probe, args=(s,), daemon=True) for s in reps]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self._persist_slot_state()
        log(f"Startup probe finished; active={self.active_slot_id}, probed_tiers={len(reps)}, skipped_quarantined={skipped_quarantined}")

    def reset_cooldowns(self, *, include_quarantined: bool = False) -> int:
        with self.lock:
            cleared = len(self.slot_cd) + len(self.tier_cd)
            self.slot_cd.clear()
            self.tier_cd.clear()
            self.active_slot_id = None
            for st in self.stats.values():
                st["fail"] = 0
                st["consec_fail"] = 0
                if include_quarantined and st.get("quarantined"):
                    st["quarantined"] = False
                    st["quarantine_class"] = ""
                    st["quarantine_cause"] = ""
            selectable_cnt = sum(1 for s in self.slots if self._is_slot_selectable(s))
        if include_quarantined:
            self._persist_slot_state()
        log(f"Manual cooldown reset: cleared {cleared} cooldown entries (include_quarantined={include_quarantined}); selectable={selectable_cnt}/{len(self.slots)}")
        return selectable_cnt

    def reset_and_reprobe(self, *, include_quarantined: bool = False) -> None:
        self.reset_cooldowns(include_quarantined=include_quarantined)
        threading.Thread(target=self.probe_all_tiers, kwargs={"include_quarantined": include_quarantined}, daemon=True).start()

    def next_req_id(self) -> str:
        with self.lock:
            self._req_seq += 1
            return f"req-{self._req_seq}"

    def start_stream_tokens(self, req_id: str, slot: dict, prompt_est: int) -> None:
        with self.lock:
            self.streaming_tokens[req_id] = {
                "slot_id": slot["id"],
                "provider": slot["provider"],
                "started_at": time.time(),
                "prompt_est": max(0, int(prompt_est)),
                "completion_est": 0,
            }

    def update_stream_tokens(self, req_id: str, completion_est: int) -> None:
        with self.lock:
            item = self.streaming_tokens.get(req_id)
            if item is not None:
                item["completion_est"] = max(item["completion_est"], int(completion_est))

    def finish_stream_tokens(self, req_id: str) -> None:
        with self.lock:
            self.streaming_tokens.pop(req_id, None)

    def record_token_usage(
        self,
        slot: dict,
        prompt_tok: int,
        completion_tok: int,
        cached_tok: int,
        elapsed_ms: int,
        exact: bool,
    ) -> None:
        now = time.time()
        pt = max(0, int(prompt_tok))
        ct = max(0, int(completion_tok))
        cached = max(0, min(int(cached_tok), pt))
        tot = pt + ct
        tps = round((ct / max(elapsed_ms / 1000.0, 0.05)), 1) if ct > 0 else 0.0

        with self.lock:
            for bucket in (self.tokens_total, self.tokens_session):
                bucket["prompt"] += pt
                bucket["completion"] += ct
                bucket["cached"] += cached
                bucket["total"] += tot
                bucket["calls"] += 1
                if exact:
                    bucket["exact_calls"] += 1
                else:
                    bucket["est_calls"] += 1

            st = self.stats.get(slot["id"])
            if st is not None:
                st["prompt_tokens"] += pt
                st["completion_tokens"] += ct
                st["cached_tokens"] += cached
                st["total_tokens"] += tot

            sst = self.session_slot_tokens.setdefault(
                slot["id"],
                {
                    "id": slot["id"],
                    "provider": slot["provider"],
                    "calls": 0,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "cached_tokens": 0,
                    "total_tokens": 0,
                    "last_ms": 0,
                },
            )
            sst["calls"] += 1
            sst["prompt_tokens"] += pt
            sst["completion_tokens"] += ct
            sst["cached_tokens"] += cached
            sst["total_tokens"] += tot
            sst["last_ms"] = elapsed_ms

            self.recent_calls.append({
                "ts": now,
                "time": time.strftime("%H:%M:%S", time.localtime(now)),
                "model": slot["id"],
                "provider": slot["provider"],
                "prompt": pt,
                "completion": ct,
                "cached": cached,
                "total": tot,
                "ms": elapsed_ms,
                "tok_per_sec": tps,
                "exact": exact,
            })
            self.rate_events.append((now, pt, ct, tot))

    def reset_session_tokens(self) -> dict:
        with self.lock:
            self.session_started_at = time.time()
            self.tokens_session = {
                "prompt": 0,
                "completion": 0,
                "cached": 0,
                "total": 0,
                "calls": 0,
                "exact_calls": 0,
                "est_calls": 0,
            }
            self.session_slot_tokens.clear()
            self.recent_calls.clear()
            self.rate_events.clear()
        log("Session token counters reset")
        return {"status": "ok", "session_started_at": self.session_started_at}

    def tokens_snapshot(self) -> dict:
        now = time.time()
        with self.lock:
            # Prune rolling rate events older than 120s
            cutoff_60 = now - 60.0
            cutoff_10 = now - 10.0
            ev_60 = [e for e in self.rate_events if e[0] >= cutoff_60]
            ev_10 = [e for e in ev_60 if e[0] >= cutoff_10]

            tok_1m = sum(e[3] for e in ev_60)
            out_1m = sum(e[2] for e in ev_60)
            req_1m = len(ev_60)
            tok_10s = sum(e[3] for e in ev_10)
            out_10s = sum(e[2] for e in ev_10)

            # 30 buckets of 2 seconds each for sparkline (last 60s)
            spark = [0] * 30
            for ts, _pt, _ct, tot in ev_60:
                idx = int((ts - cutoff_60) / 2.0)
                if 0 <= idx < 30:
                    spark[idx] += tot

            # Live in-flight streaming tokens
            in_flight_list = []
            live_prompt_est = 0
            live_comp_est = 0
            for req_id, item in self.streaming_tokens.items():
                live_prompt_est += item["prompt_est"]
                live_comp_est += item["completion_est"]
                in_flight_list.append({
                    "id": req_id,
                    "model": item["slot_id"],
                    "provider": item["provider"],
                    "elapsed_sec": round(max(0.0, now - item["started_at"]), 1),
                    "prompt_est": item["prompt_est"],
                    "completion_est": item["completion_est"],
                })

            # Per-provider aggregation (session + lifetime)
            by_provider: dict[str, dict] = {}
            for s in self.slots:
                prov = s["provider"]
                st = self.stats[s["id"]]
                sst = self.session_slot_tokens.get(s["id"])
                p_entry = by_provider.setdefault(
                    prov,
                    {
                        "provider": prov,
                        "ready_models": 0,
                        "total_models": 0,
                        "session_calls": 0,
                        "session_prompt": 0,
                        "session_completion": 0,
                        "session_cached": 0,
                        "session_total": 0,
                        "total_calls": 0,
                        "total_tokens": 0,
                    },
                )
                p_entry["total_models"] += 1
                if self._cooldown_info(s, now) is None:
                    p_entry["ready_models"] += 1
                p_entry["total_calls"] += st["ok"]
                p_entry["total_tokens"] += st["total_tokens"]
                if sst:
                    p_entry["session_calls"] += sst["calls"]
                    p_entry["session_prompt"] += sst["prompt_tokens"]
                    p_entry["session_completion"] += sst["completion_tokens"]
                    p_entry["session_cached"] += sst["cached_tokens"]
                    p_entry["session_total"] += sst["total_tokens"]

            providers_sorted = sorted(
                [p for p in by_provider.values() if p["session_total"] > 0 or p["total_tokens"] > 0],
                key=lambda x: (-x["session_total"], -x["total_tokens"], x["provider"]),
            )

            # Per-model table (models with any token activity)
            models_active = []
            for s in self.slots:
                st = self.stats[s["id"]]
                sst = self.session_slot_tokens.get(s["id"])
                if not sst and st["total_tokens"] == 0 and self.in_flight.get(s["id"], 0) == 0:
                    continue
                cd = self._cooldown_info(s, now)
                models_active.append({
                    "id": s["id"],
                    "provider": s["provider"],
                    "state": "COOLDOWN" if cd else "READY",
                    "cooldown_sec": int(max(0, cd[0] - now)) if cd else 0,
                    "in_flight": self.in_flight.get(s["id"], 0),
                    "active": (s["id"] == self.active_slot_id),
                    "calls": sst["calls"] if sst else st["ok"],
                    "prompt": sst["prompt_tokens"] if sst else st["prompt_tokens"],
                    "completion": sst["completion_tokens"] if sst else st["completion_tokens"],
                    "cached": sst["cached_tokens"] if sst else st["cached_tokens"],
                    "total": sst["total_tokens"] if sst else st["total_tokens"],
                    "last_ms": st["last_ms"],
                })
            models_active.sort(key=lambda x: (-x["in_flight"], -x["total"], x["id"]))

            ready_count = sum(
                1 for s in self.slots
                if self._is_slot_selectable(s) and self._cooldown_info(s, now) is None
            )
            return {
                "ts": now,
                "active_model": self.active_slot_id,
                "ready_models": ready_count,
                "total_models": len(self.slots),
                "uptime_sec": int(now - self.started_at),
                "session_sec": int(now - self.session_started_at),
                "total_requests": self.total_requests,
                "total_failovers": self.total_failovers,
                "session": dict(self.tokens_session),
                "lifetime": dict(self.tokens_total),
                "live": {
                    "in_flight_count": len(in_flight_list),
                    "streaming_prompt_est": live_prompt_est,
                    "streaming_completion_est": live_comp_est,
                    "in_flight": in_flight_list,
                    "tok_per_sec_10s": round((tok_10s + live_comp_est) / 10.0, 1),
                    "out_tok_per_sec_10s": round((out_10s + live_comp_est) / 10.0, 1),
                    "tok_per_min": tok_1m,
                    "out_tok_per_min": out_1m,
                    "req_per_min": req_1m,
                    "sparkline_2s": spark,
                },
                "providers": providers_sorted,
                "models": models_active[:20],
                "recent": list(self.recent_calls)[-15:][::-1],
            }

    def _classify_slot_13(self, s: dict, now: float) -> tuple[str, str, dict[str, bool]]:
        cd = self._cooldown_info(s, now)
        st = self.stats[s["id"]]
        tot_ok = int(st.get("ok", 0)) + int(st.get("hist_ok", 0))
        probe_ok = bool(st.get("probe_ready_seen", False))
        admin_dis = bool(st.get("admin_disabled", False))
        quar = bool(st.get("quarantined", False))
        q_cls = str(st.get("quarantine_class") or "")
        rsn = str(cd[1] if cd else st.get("last_error_reason") or "").lower()
        cooling = cd is not None

        enabled = (not admin_dis) and (not quar)
        ready_sel = enabled and (not cooling)
        hist_succ = tot_ok > 0

        is_invalid_id = (q_cls == "invalid_model_identifier") or (
            tot_ok == 0 and not probe_ok and ("http 404" in rsn or "invalid or unavailable model" in rsn or "model_not_found" in rsn)
        )
        is_deprecated = (q_cls == "deprecated_configuration") or (
            tot_ok == 0 and not probe_ok and ("http 410" in rsn or "deprecated/retired" in rsn)
        )
        is_credit_exh = (q_cls == "credit_exhausted") or (
            tot_ok == 0 and not probe_ok and ("http 402" in rsn or "credits exhausted" in rsn)
        )
        is_auth_fail = (q_cls == "authentication_failure") or (
            tot_ok == 0 and not probe_ok and ("http 401" in rsn or "http 403" in rsn or "authentication/permission" in rsn)
        )
        is_rate_lim = (not quar) and (not admin_dis) and (
            (cooling and ("429" in rsn or "rate" in rsn or "quota" in rsn))
            or (not cooling and tot_ok == 0 and int(st.get("hist_429", 0)) > 0 and int(st.get("last_error_code", 0)) == 429)
        )
        is_standby = enabled and (int(s.get("priority", 2)) >= 2 or "-k2/" in str(s["id"]))
        is_unknown = (
            tot_ok == 0
            and not probe_ok
            and not admin_dis
            and not quar
            and not is_invalid_id
            and not is_deprecated
            and not is_credit_exh
            and not is_auth_fail
            and not (cooling and is_rate_lim)
        )

        flags_13 = {
            "configured": True,
            "enabled": enabled,
            "ready_for_selection": ready_sel,
            "historically_successful": hist_succ,
            "availability_unknown": is_unknown,
            "temporarily_rate_limited": is_rate_lim,
            "cooling_down": cooling,
            "authentication_failure": is_auth_fail,
            "invalid_model_identifier": is_invalid_id,
            "deprecated_configuration": is_deprecated,
            "credit_exhausted": is_credit_exh,
            "disabled": admin_dis,
            "standby": is_standby,
        }

        if admin_dis:
            primary = "disabled"
            state_lbl = "DISABLED"
        elif is_invalid_id:
            primary = "invalid_model_identifier"
            state_lbl = "QUARANTINED"
        elif is_deprecated:
            primary = "deprecated_configuration"
            state_lbl = "QUARANTINED"
        elif is_credit_exh:
            primary = "credit_exhausted"
            state_lbl = "QUARANTINED"
        elif is_auth_fail:
            primary = "authentication_failure"
            state_lbl = "QUARANTINED"
        elif cooling and is_rate_lim:
            primary = "temporarily_rate_limited"
            state_lbl = "COOLDOWN"
        elif cooling:
            primary = "cooling_down"
            state_lbl = "COOLDOWN"
        elif hist_succ:
            primary = "historically_successful"
            state_lbl = "READY"
        elif probe_ok:
            primary = "standby" if is_standby else "ready_for_selection"
            state_lbl = "READY"
        elif is_rate_lim:
            primary = "temporarily_rate_limited"
            state_lbl = "STANDBY" if is_standby else "UNVERIFIED"
        elif is_standby:
            primary = "standby"
            state_lbl = "STANDBY"
        else:
            primary = "availability_unknown"
            state_lbl = "UNVERIFIED"

        return primary, state_lbl, flags_13

    def status_snapshot(self) -> dict:
        now = time.time()
        with self.lock:
            queue = []
            availability_counts: dict[str, int] = {}
            counts_13: dict[str, int] = {
                "configured": 0,
                "enabled": 0,
                "ready_for_selection": 0,
                "historically_successful": 0,
                "availability_unknown": 0,
                "temporarily_rate_limited": 0,
                "cooling_down": 0,
                "authentication_failure": 0,
                "invalid_model_identifier": 0,
                "deprecated_configuration": 0,
                "credit_exhausted": 0,
                "disabled": 0,
                "standby": 0,
            }
            state_counts: dict[str, int] = {}
            quarantined_details: list[dict] = []

            for idx, s in enumerate(self.slots, 1):
                cd = self._cooldown_info(s, now)
                st = self.stats[s["id"]]
                sess_ok = int(st["ok"])
                sess_fail = int(st["fail"])
                tot_ok = sess_ok + int(st.get("hist_ok", 0))
                tot_fail = sess_fail + int(st.get("hist_fail", 0))
                avail_cls, state_lbl, flags_13 = self._classify_slot_13(s, now)

                availability_counts[avail_cls] = availability_counts.get(avail_cls, 0) + 1
                state_counts[state_lbl] = state_counts.get(state_lbl, 0) + 1
                for k13, bval in flags_13.items():
                    if bval:
                        counts_13[k13] += 1

                if st.get("quarantined") or st.get("admin_disabled"):
                    quarantined_details.append({
                        "id": s["id"],
                        "provider": s["provider"],
                        "model": s["model"],
                        "classification": avail_cls,
                        "cause": st.get("quarantine_cause") or ("operator_disabled" if st.get("admin_disabled") else ""),
                        "historical_ok": tot_ok,
                        "historical_404": int(st.get("hist_404", 0)),
                        "historical_402": int(st.get("hist_402", 0)),
                        "historical_410": int(st.get("hist_410", 0)),
                        "historical_401_403": int(st.get("hist_401_403", 0)),
                        "last_error_reason": st.get("last_error_reason", ""),
                    })

                tot_attempts = tot_ok + tot_fail
                sess_attempts = sess_ok + sess_fail
                rsn_out = cd[1] if cd else (st.get("quarantine_cause") if st.get("quarantined") else "")
                queue.append({
                    "rank": idx,
                    "priority": s.get("priority", 2),
                    "heuristic_priority_weight": s.get("iq", 80),
                    "iq": s.get("iq", 80),
                    "iq_disclaimer": "static_heuristic_tier_weight_not_measured_iq",
                    "speed": s.get("speed", 75),
                    "score": s.get("base_score", 0),
                    "score_provenance": s.get("score_provenance", "static_heuristic_unmeasured"),
                    "availability_classification": avail_cls,
                    "classifications_13": flags_13,
                    "enabled": flags_13["enabled"],
                    "ready_for_selection": flags_13["ready_for_selection"],
                    "quarantined": bool(st.get("quarantined", False)),
                    "quarantine_cause": st.get("quarantine_cause", ""),
                    "probe_ready_seen": bool(st.get("probe_ready_seen", False)),
                    "id": s["id"],
                    "provider": s["provider"],
                    "tier": s["tier"],
                    "state": state_lbl,
                    "cooldown_sec": int(max(0, cd[0] - now)) if cd else 0,
                    "reason": rsn_out,
                    "ok": sess_ok,
                    "fail": sess_fail,
                    "historical_ok": tot_ok,
                    "historical_fail": tot_fail,
                    "measured_success_rate": round(tot_ok / tot_attempts, 4) if tot_attempts > 0 else None,
                    "session_measured_success_rate": round(sess_ok / sess_attempts, 4) if sess_attempts > 0 else None,
                    "last_ms": st["last_ms"],
                    "prompt_tokens": st["prompt_tokens"],
                    "completion_tokens": st["completion_tokens"],
                    "cached_tokens": st["cached_tokens"],
                    "total_tokens": st["total_tokens"],
                    "active": (s["id"] == self.active_slot_id),
                })

            # Exact Model Inventory Reconciliation (125 slots -> 9 providers -> 71 vs 69 normalized models)
            providers_set = sorted({s["provider"] for s in self.slots})
            norm_71 = sorted({re.sub(r"^[a-z0-9-]+/", "", s["id"].lower()) for s in self.slots})
            norm_69 = sorted({re.sub(r":free$", "", m) for m in norm_71})
            colon_free_dups = sorted([m for m in norm_71 if m.endswith(":free") and m[:-5] in norm_71])

            hs = self.historical_log_summary
            h_prod_ok = int(hs.get("production_ok", 0)) + self.session_final_success_prod
            h_mock_ok = int(hs.get("mock_ok", 0)) + self.session_final_success_mock
            h_tot_ok = h_prod_ok + h_mock_ok
            h_cd_fail = int(hs.get("provider_cooldown_failures", 0)) + sum(int(self.stats[s["id"]]["fail"]) for s in self.slots)
            h_ztool = int(hs.get("zero_tool_rejections", 0))
            h_mid_eof = int(hs.get("midstream_eofs", 0))
            h_final_429 = int(hs.get("final_failed_429_deliveries", 0)) + self.session_final_failed_prod + self.session_final_failed_mock
            h_cli_disc = int(hs.get("client_disconnects", 0)) + self.session_client_disconnects
            h_first_ok = int(hs.get("first_attempt_ok", 0)) + max(0, (self.session_final_success_prod + self.session_final_success_mock) - self.total_failovers)
            h_failover_ok = int(hs.get("failover_or_retry_ok", 0)) + self.total_failovers

            total_provider_attempts = h_tot_ok + h_cd_fail + h_mid_eof
            final_failed_deliveries = h_final_429 + h_mid_eof
            completed_user_requests = h_tot_ok + final_failed_deliveries
            observed_user_requests_incl_disconnect = completed_user_requests + h_cli_disc

            model_inventory = {
                "configured_slots": len(self.slots),
                "providers_count": len(providers_set),
                "providers": providers_set,
                "normalized_models_strip_provider_ci": len(norm_71),
                "normalized_models_strip_provider_and_colon_free_ci": len(norm_69),
                "colon_free_cross_provider_duplicates": colon_free_dups,
                "normalization_methodology": (
                    "71 = distinct case-insensitive <vendor>/<model> after stripping <provider>/ bucket prefix; "
                    "69 = additionally stripping OpenRouter ':free' suffix, collapsing 2 OpenRouter ':free' slugs onto direct NVIDIA equivalents."
                ),
                "current_slots_historically_successful": counts_13["historically_successful"],
                "retired_historical_production_aliases": list(hs.get("retired_production_ok_aliases", [])),
                "historical_mock_identifiers": list(hs.get("mock_ok_identifiers", [])),
                "distinct_logged_ok_identifiers_total": len(hs.get("distinct_ok_log_identifiers", [])),
            }

            reliability_accounting = {
                "production_successful_completions": h_prod_ok,
                "mock_successful_completions": h_mock_ok,
                "total_logged_successful_completions": h_tot_ok,
                "provider_attempts_total": total_provider_attempts,
                "provider_failed_attempts_cooldown": h_cd_fail,
                "zero_tool_call_internal_rejections": h_ztool,
                "user_level_requests_completed": completed_user_requests,
                "user_level_requests_including_client_disconnects": observed_user_requests_incl_disconnect,
                "first_attempt_deliveries": h_first_ok,
                "failover_chains_succeeded": h_failover_ok,
                "multi_round_failover_deliveries": int(hs.get("multi_round_ok", 0)),
                "retries_total": h_cd_fail,
                "final_successful_deliveries": h_tot_ok,
                "final_failed_deliveries": final_failed_deliveries,
                "final_failed_429_after_max_rounds": h_final_429,
                "final_failed_midstream_eof": h_mid_eof,
                "client_disconnected_streams": h_cli_disc,
                "startup_and_health_probes_excluded": int(hs.get("probe_lines", 0)),
                "provider_attempt_success_rate": round(h_tot_ok / total_provider_attempts, 4) if total_provider_attempts > 0 else None,
                "first_attempt_delivery_rate": round(h_first_ok / completed_user_requests, 4) if completed_user_requests > 0 else None,
                "log_reconstructed_delivery_rate_excl_disconnect": round(h_tot_ok / completed_user_requests, 4) if completed_user_requests > 0 else None,
                "log_reconstructed_delivery_rate_incl_disconnect": round(h_tot_ok / observed_user_requests_incl_disconnect, 4) if observed_user_requests_incl_disconnect > 0 else None,
                "denominator_note": (
                    "provider_attempt_success_rate divides successful completions by total upstream provider attempts (including cooldown retries). "
                    "Returning HTTP 429 after 8 router rounds triggers transparent client retry in LiteLLM; session_* fields track exact in-process user requests since last restart."
                ),
                "session_since_restart": {
                    "user_level_requests": self.total_requests,
                    "production_requests": self.session_prod_requests,
                    "mock_requests": self.session_mock_requests,
                    "retries": self.total_retry_attempts,
                    "failover_chains": self.total_failovers,
                    "final_successful_deliveries": self.session_final_success_prod + self.session_final_success_mock,
                    "final_failed_deliveries": self.session_final_failed_prod + self.session_final_failed_mock,
                    "client_disconnects": self.session_client_disconnects,
                },
            }

            return {
                "active_model": self.active_slot_id,
                "last_profile": self.last_profile,
                "total_requests": self.total_requests,
                "total_failovers": self.total_failovers,
                "total_retry_attempts": getattr(self, "total_retry_attempts", 0),
                "duplicate_key_aliases_collapsed": getattr(self, "duplicate_key_aliases_collapsed", 0),
                "score_provenance": "static_heuristic_unmeasured",
                "score_methodology_note": "Slot ordering uses static heuristic priority weights plus dynamic cooldown circuit-breaking; see measured_success_rate and last_ms for empirical runtime metrics.",
                "config_file_health": self.config_health,
                "state_summary": state_counts,
                "availability_13_counts": counts_13,
                "availability_summary": availability_counts,
                "quarantined_slots_count": len(quarantined_details),
                "quarantined_slots_detail": quarantined_details,
                "model_inventory": model_inventory,
                "reliability_accounting": reliability_accounting,
                "tokens": {
                    "session": dict(self.tokens_session),
                    "lifetime": dict(self.tokens_total),
                },
                "queue": queue,
            }


QUEUE = ProviderQueue()

TOKENS_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Strix Live Token Usage</title>
<style>
  :root { color-scheme: dark; --bg:#0b0f17; --card:#131a26; --border:#243045; --text:#e6edf7; --muted:#8fa1b9; --cyan:#38bdf8; --green:#34d399; --amber:#fbbf24; --purple:#a78bfa; --red:#f87171; }
  * { box-sizing:border-box; }
  body { margin:0; padding:18px; background:var(--bg); color:var(--text); font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px; }
  .top { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; margin-bottom:14px; }
  h1 { margin:0; font-size:18px; color:var(--cyan); letter-spacing:.3px; }
  .pill { display:inline-block; padding:3px 9px; border-radius:999px; background:#192334; border:1px solid var(--border); color:var(--muted); font-size:12px; }
  .pill.live { color:var(--green); border-color:#1f5140; background:#0d2922; }
  button { background:#1b2638; color:var(--text); border:1px solid var(--border); padding:6px 12px; border-radius:6px; cursor:pointer; font-family:inherit; font-size:12px; }
  button:hover { border-color:var(--cyan); color:var(--cyan); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:10px; margin-bottom:14px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:12px; }
  .label { color:var(--muted); font-size:11px; text-transform:uppercase; margin-bottom:6px; }
  .val { font-size:22px; font-weight:700; }
  .sub { color:var(--muted); font-size:11px; margin-top:4px; }
  .cyan { color:var(--cyan); } .green { color:var(--green); } .amber { color:var(--amber); } .purple { color:var(--purple); } .red { color:var(--red); }
  .split { display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-bottom:14px; }
  @media (max-width:960px) { .split { grid-template-columns:1fr; } }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { padding:6px 8px; border-bottom:1px solid #1d2738; text-align:left; }
  th { color:var(--muted); font-weight:600; font-size:11px; text-transform:uppercase; }
  .num { text-align:right; font-variant-numeric:tabular-nums; }
  .bars { display:flex; align-items:flex-end; gap:3px; height:42px; margin-top:6px; }
  .bar { flex:1; background:linear-gradient(180deg,var(--cyan),#1d4ed8); border-radius:2px 2px 0 0; min-height:2px; opacity:.85; }
</style>
</head>
<body>
<div class="top">
  <div>
    <h1>STRIX LIVE TOKEN USAGE</h1>
    <div style="margin-top:6px;display:flex;gap:8px;flex-wrap:wrap">
      <span id="statusPill" class="pill live">LIVE • 1s</span>
      <span id="activeModel" class="pill">Active: —</span>
      <span id="readyPill" class="pill">Models: —</span>
      <span id="inflightPill" class="pill">In-Flight: 0</span>
    </div>
  </div>
  <div style="display:flex;gap:8px">
    <button onclick="resetSession()">Reset Session Tokens</button>
    <button onclick="resetCooldowns()">Reset Cooldowns</button>
  </div>
</div>
<div class="grid">
  <div class="card"><div class="label">Session Total Tokens</div><div id="sTotal" class="val cyan">0</div><div id="sCalls" class="sub">0 calls</div></div>
  <div class="card"><div class="label">Input / Prompt</div><div id="sIn" class="val green">0</div><div id="sCached" class="sub">0 cached (0%)</div></div>
  <div class="card"><div class="label">Output / Completion</div><div id="sOut" class="val purple">0</div><div id="sStream" class="sub">+0 streaming now</div></div>
  <div class="card"><div class="label">Live Speed</div><div id="sRate" class="val amber">0 tok/s</div><div id="sTpm" class="sub">0 tok/min • 0 req/min</div></div>
  <div class="card"><div class="label">Lifetime Total</div><div id="lTotal" class="val">0</div><div id="lSub" class="sub">uptime 0s</div></div>
</div>
<div class="card" style="margin-bottom:14px">
  <div class="label">Throughput Sparkline (Last 60s, 2s buckets)</div>
  <div id="spark" class="bars"></div>
</div>
<div class="split">
  <div class="card"><div class="label">By Provider</div><table id="provTbl"><thead><tr><th>Provider</th><th class="num">Ready</th><th class="num">Calls</th><th class="num">In</th><th class="num">Out</th><th class="num">Total</th></tr></thead><tbody></tbody></table></div>
  <div class="card"><div class="label">Active Models</div><table id="modTbl"><thead><tr><th>Model</th><th>State</th><th class="num">Calls</th><th class="num">In</th><th class="num">Out</th><th class="num">ms</th></tr></thead><tbody></tbody></table></div>
</div>
<div class="card">
  <div class="label">Recent LLM Requests (Live Feed)</div>
  <table id="recTbl"><thead><tr><th>Time</th><th>Model</th><th class="num">In</th><th class="num">Out</th><th class="num">Cached</th><th class="num">Total</th><th class="num">ms</th><th class="num">out/s</th><th>Src</th></tr></thead><tbody></tbody></table>
</div>
<script>
const fmt = n => Number(n||0).toLocaleString();
async function resetSession(){ await fetch('/tokens/reset',{method:'POST'}); poll(); }
async function resetCooldowns(){ await fetch('/reset',{method:'POST'}); poll(); }
async function poll(){
  try{
    const d = await (await fetch('/tokens')).json();
    const s = d.session, l = d.lifetime, lv = d.live;
    const effTotal = s.total + lv.streaming_prompt_est + lv.streaming_completion_est;
    document.getElementById('activeModel').textContent = 'Active: ' + (d.active_model || 'idle');
    document.getElementById('readyPill').textContent = `Models: ${d.ready_models}/${d.total_models} READY`;
    document.getElementById('inflightPill').textContent = `In-Flight: ${lv.in_flight_count}`;
    document.getElementById('sTotal').textContent = fmt(effTotal);
    document.getElementById('sCalls').textContent = `${fmt(s.calls)} calls (${s.exact_calls} exact, ${s.est_calls} est)`;
    document.getElementById('sIn').textContent = fmt(s.prompt + lv.streaming_prompt_est);
    const cpct = s.prompt > 0 ? Math.round((s.cached * 100) / s.prompt) : 0;
    document.getElementById('sCached').textContent = `${fmt(s.cached)} cached (${cpct}%)`;
    document.getElementById('sOut').textContent = fmt(s.completion + lv.streaming_completion_est);
    document.getElementById('sStream').textContent = `+${fmt(lv.streaming_completion_est)} streaming now`;
    document.getElementById('sRate').textContent = `${lv.tok_per_sec_10s} tok/s`;
    document.getElementById('sTpm').textContent = `${fmt(lv.tok_per_min)} tok/min • ${lv.req_per_min} req/min`;
    document.getElementById('lTotal').textContent = fmt(l.total);
    document.getElementById('lSub').textContent = `${fmt(l.calls)} calls • uptime ${d.uptime_sec}s`;
    const sp = lv.sparkline_2s || [];
    const mx = Math.max(1, ...sp);
    document.getElementById('spark').innerHTML = sp.map(v => `<div class="bar" style="height:${Math.max(4, Math.round(v*100/mx))}%" title="${fmt(v)} tok"></div>`).join('');
    document.querySelector('#provTbl tbody').innerHTML = (d.providers||[]).map(p =>
      `<tr><td>${p.provider}</td><td class="num">${p.ready_models}/${p.total_models}</td><td class="num">${fmt(p.session_calls)}</td><td class="num">${fmt(p.session_prompt)}</td><td class="num">${fmt(p.session_completion)}</td><td class="num cyan">${fmt(p.session_total)}</td></tr>`
    ).join('') || '<tr><td colspan="6" style="color:var(--muted)">No token activity yet</td></tr>';
    document.querySelector('#modTbl tbody').innerHTML = (d.models||[]).slice(0,10).map(m =>
      `<tr><td>${m.active?'★ ':''}${m.id}</td><td class="${m.state==='READY'?'green':'red'}">${m.state}${m.cooldown_sec?` (${m.cooldown_sec}s)`:''}</td><td class="num">${fmt(m.calls)}</td><td class="num">${fmt(m.prompt)}</td><td class="num">${fmt(m.completion)}</td><td class="num">${fmt(m.last_ms)}</td></tr>`
    ).join('') || '<tr><td colspan="6" style="color:var(--muted)">Waiting for Strix traffic...</td></tr>';
    document.querySelector('#recTbl tbody').innerHTML = (d.recent||[]).map(r =>
      `<tr><td>${r.time}</td><td>${r.model}</td><td class="num">${fmt(r.prompt)}</td><td class="num purple">${fmt(r.completion)}</td><td class="num">${fmt(r.cached)}</td><td class="num cyan">${fmt(r.total)}</td><td class="num">${fmt(r.ms)}</td><td class="num amber">${r.tok_per_sec}</td><td>${r.exact?'exact':'est'}</td></tr>`
    ).join('') || '<tr><td colspan="9" style="color:var(--muted)">No completed LLM requests yet</td></tr>';
  }catch(e){ document.getElementById('statusPill').textContent = 'DISCONNECTED'; }
}
poll(); setInterval(poll, 1000);
</script>
</body>
</html>"""


# ---------- STRIX CTF 14-Provider Intelligence Stack ----------

_CTF_STACK_LOCK = threading.Lock()
_CTF_STACK: dict | None = None


def _get_ctf_stack() -> dict:
    """Lazily initialize the 14-provider STRIX CTF registry, quota, profiler & router."""
    global _CTF_STACK
    with _CTF_STACK_LOCK:
        if _CTF_STACK is not None:
            return _CTF_STACK
        from intelligence.llm_providers import ALL_PROVIDER_NAMES, LLMClient, ProviderRegistry
        from intelligence.model_profiler import ModelPerformanceProfiler
        from intelligence.model_router import ModelRouter
        from intelligence.quota_intelligence import QuotaIntelligence

        registry = ProviderRegistry()
        quota = QuotaIntelligence()
        quota.sync_registry(registry)
        profiler = ModelPerformanceProfiler()
        client = LLMClient(registry, quota=quota)
        router = ModelRouter(registry, quota=quota, profiler=profiler, client=client)
        _CTF_STACK = {
            "provider_names": ALL_PROVIDER_NAMES,
            "registry": registry,
            "quota": quota,
            "profiler": profiler,
            "client": client,
            "router": router,
        }
        return _CTF_STACK


def _reset_ctf_stack() -> None:
    """Reset cached CTF intelligence stack (useful after env/config changes or in tests)."""
    global _CTF_STACK
    with _CTF_STACK_LOCK:
        if _CTF_STACK is not None:
            try:
                _CTF_STACK["registry"].close()
            except Exception:
                pass
        _CTF_STACK = None


# ---------- HTTP Server ----------

class StrixRouterHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def _send_json(self, code: int, obj: dict):
        data = json.dumps(obj, indent=2).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_html(self, code: int, html: str):
        data = html.encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/health", "/status", "/v1/status"):
            snap = QUEUE.status_snapshot()
            snap["service"] = APP_NAME
            snap["version"] = APP_VERSION
            snap["port"] = _ACTIVE_PORT
            try:
                stack = _get_ctf_stack()
                reg_snap = stack["registry"].status_snapshot(quota=stack["quota"])
                snap["ctf_providers_total"] = reg_snap["total_providers"]
                snap["ctf_providers_configured"] = reg_snap["configured_providers"]
                snap["offline_mode"] = bool(reg_snap["offline_mode"] and len(QUEUE.slots) == 0)
                snap["quota_summary"] = stack["quota"].snapshot()["totals"]
            except Exception as exc:
                snap["ctf_providers_error"] = _redact_secrets(str(exc))[:160]
            return self._send_json(200, snap)
        if path in ("/providers", "/v1/providers"):
            try:
                stack = _get_ctf_stack()
                reg_snap = stack["registry"].status_snapshot(quota=stack["quota"])
                reg_snap["legacy_queue_providers"] = sorted(
                    {str(s.get("provider") or "") for s in QUEUE.slots if s.get("provider")}
                )
                return self._send_json(200, reg_snap)
            except Exception as exc:
                return self._send_json(500, {"error": _redact_secrets(str(exc))[:240]})
        if path in ("/ready", "/v1/ready"):
            snap = QUEUE.status_snapshot()
            qlist = snap.get("queue") or []
            verified_ready_cnt = sum(1 for q in qlist if q.get("state") == "READY")
            selectable_cnt = sum(1 for q in qlist if q.get("ready_for_selection"))
            return self._send_json(
                200 if selectable_cnt > 0 else 503,
                {
                    "ready": selectable_cnt > 0,
                    "ready_slots": verified_ready_cnt,
                    "selectable_slots": selectable_cnt,
                    "quarantined_slots": snap.get("quarantined_slots_count", 0),
                    "total_slots": len(qlist),
                },
            )
        if path in ("/metrics", "/v1/metrics"):
            try:
                from nexus.observability import get_observer
                prom = get_observer("strix-router").render_prometheus_metrics()
            except Exception:
                prom = f"# strix_router_requests_total {QUEUE.total_requests}\n"
            snap = QUEUE.status_snapshot()
            prom += (
                f"strix_router_total_requests {snap.get('total_requests', 0)}\n"
                f"strix_router_total_failovers {snap.get('total_failovers', 0)}\n"
                f"strix_router_total_retry_attempts {snap.get('total_retry_attempts', 0)}\n"
            )
            data = prom.encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if path in ("/tokens", "/v1/tokens"):
            return self._send_json(200, QUEUE.tokens_snapshot())
        if path in ("/tokens/reset", "/v1/tokens/reset"):
            return self._send_json(200, QUEUE.reset_session_tokens())
        if path in ("/", "/tokens/ui", "/dashboard", "/v1/tokens/ui"):
            return self._send_html(200, TOKENS_DASHBOARD_HTML)
        if path in ("/reset", "/reset-cooldowns", "/v1/reset"):
            total = QUEUE.reset_cooldowns()
            return self._send_json(200, {"status": "reset", "ready_models": total})
        if path in ("/v1/models", "/models"):
            models = [{"id": "strix-auto", "object": "model", "owned_by": "strix-router"}]
            for s in QUEUE.slots:
                models.append({"id": s["id"], "object": "model", "owned_by": s["provider"]})
            return self._send_json(200, {"object": "list", "data": models})
        return self._send_json(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        query_s = self.path.split("?", 1)[1] if "?" in self.path else ""
        inc_quar = "include_quarantined=1" in query_s or "include_quarantined=true" in query_s.lower()
        if path in ("/tokens/reset", "/v1/tokens/reset"):
            return self._send_json(200, QUEUE.reset_session_tokens())
        if path in ("/reset", "/reset-cooldowns", "/v1/reset"):
            total = QUEUE.reset_cooldowns(include_quarantined=inc_quar)
            return self._send_json(200, {"status": "reset", "ready_models": total, "include_quarantined": inc_quar})
        if path in ("/reprobe", "/v1/reprobe"):
            QUEUE.reset_and_reprobe(include_quarantined=inc_quar)
            return self._send_json(200, {"status": "reprobing", "include_quarantined": inc_quar})
        if path in ("/slot/toggle", "/v1/slot/toggle"):
            clen = int(self.headers.get("Content-Length", 0))
            raw_b = self.rfile.read(clen) if clen > 0 else b"{}"
            try:
                body_j = json.loads(raw_b.decode("utf-8"))
            except Exception as exc:
                return self._send_json(400, {"ok": False, "error": f"Invalid JSON: {exc}"})
            res = QUEUE.set_slot_enabled(
                str(body_j.get("slot_id") or ""),
                bool(body_j.get("enabled", True)),
                clear_quarantine=bool(body_j.get("clear_quarantine", False)),
            )
            return self._send_json(200 if res.get("ok") else 404, res)

        if path in ("/routing/preview", "/v1/routing/preview"):
            clen = int(self.headers.get("Content-Length", 0))
            raw_b = self.rfile.read(clen) if clen > 0 else b"{}"
            try:
                body_j = json.loads(raw_b.decode("utf-8"))
            except Exception as exc:
                return self._send_json(400, {"ok": False, "error": f"Invalid JSON: {exc}"})
            if not isinstance(body_j, dict):
                return self._send_json(400, {"ok": False, "error": "Request body must be a JSON object"})
            stack = _get_ctf_stack()
            decision = stack["router"].route_challenge(
                category=str(body_j.get("category") or "miscellaneous"),
                difficulty=str(body_j.get("difficulty") or "Intermediate"),
                artifact_complexity=float(body_j.get("artifact_complexity", 0.5)),
                reasoning_depth=(
                    float(body_j["reasoning_depth"])
                    if body_j.get("reasoning_depth") is not None
                    else None
                ),
                context_tokens_needed=int(body_j.get("context_tokens_needed") or 4096),
                profile=str(body_j.get("profile") or "BALANCED"),
                time_remaining_sec=(
                    float(body_j["time_remaining_sec"])
                    if body_j.get("time_remaining_sec") is not None
                    else None
                ),
                token_budget=(
                    int(body_j["token_budget"])
                    if body_j.get("token_budget") is not None
                    else None
                ),
                preferred_provider=body_j.get("preferred_provider"),
                preferred_model=body_j.get("preferred_model"),
            )
            return self._send_json(200, decision.to_dict())

        content_len = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(content_len) if content_len > 0 else b"{}"
        enc = self.headers.get("Content-Encoding", "").lower()
        if "gzip" in enc:
            raw = gzip.decompress(raw)
        elif "deflate" in enc:
            raw = zlib.decompress(raw)

        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception as e:
            return self._send_json(400, {"error": {"message": f"Invalid JSON: {e}"}})

        req_model = str(payload.get("model") or "").strip()
        req_provider = str(payload.get("provider") or "").strip().lower()
        is_mock_req = ProviderQueue._is_mock_identifier(req_model)

        # Route through the 14-adapter STRIX CTF stack when explicitly requested or when legacy QUEUE is empty.
        try:
            stack = _get_ctf_stack()
            ctf_names = set(stack["provider_names"])
            model_prefix = req_model.split("/", 1)[0].lower() if "/" in req_model else ""
            in_legacy_queue = any(s.get("id") == req_model for s in QUEUE.slots)
            explicit_ctf = (req_provider in ctf_names) or (model_prefix in ctf_names and not in_legacy_queue)
            should_use_ctf = (not is_mock_req) and (
                explicit_ctf or (len(QUEUE.slots) == 0)
            )
            if should_use_ctf and path in ("/v1/chat/completions", "/chat/completions"):
                messages = payload.get("messages") or []
                if not isinstance(messages, list):
                    return self._send_json(400, {"error": {"message": "'messages' must be a list"}})
                temp = float(payload.get("temperature", 0.2))
                mtok = int(payload.get("max_tokens") or payload.get("max_completion_tokens") or 1024)
                use_cache = bool(payload.get("use_cache", True))
                if explicit_ctf:
                    tgt_prov = req_provider if req_provider in ctf_names else model_prefix
                    tgt_mod = req_model.split("/", 1)[1] if model_prefix in ctf_names else req_model
                    if not tgt_mod:
                        adapter = stack["registry"].get_adapter(tgt_prov)
                        tgt_mod = adapter.models[0] if (adapter and adapter.models) else ""
                    res = stack["client"].chat(
                        messages,
                        targets=[(tgt_prov, tgt_mod)],
                        temperature=temp,
                        max_tokens=mtok,
                        use_cache=use_cache,
                    )
                else:
                    decision, res = stack["router"].execute_with_fallback(
                        messages,
                        category=str(payload.get("category") or "miscellaneous"),
                        difficulty=str(payload.get("difficulty") or "Intermediate"),
                        profile=str(payload.get("profile") or "BALANCED"),
                        temperature=temp,
                        max_tokens=mtok,
                        use_cache=use_cache,
                    )
                    res.setdefault("routing_decision", decision.to_dict())
                if res.get("ok") and isinstance(res.get("raw"), dict):
                    out_obj = dict(res["raw"])
                    out_obj.setdefault("provider", res.get("provider"))
                    out_obj.setdefault("cached", res.get("cached", False))
                    if "routing_decision" in res:
                        out_obj["routing_decision"] = res["routing_decision"]
                    return self._send_json(200, out_obj)
                if res.get("offline_fallback"):
                    return self._send_json(
                        503,
                        {
                            "error": {
                                "message": _redact_secrets(res.get("error") or "No LLM providers configured (offline mode active)."),
                                "type": "offline_mode",
                                "code": "no_providers_configured",
                            },
                            "offline_fallback": True,
                            "provider": "offline",
                        },
                    )
                return self._send_json(
                    502,
                    {
                        "error": {
                            "message": _redact_secrets(res.get("error") or "Upstream provider request failed."),
                            "type": "upstream_error",
                        },
                        "attempts": res.get("attempts", []),
                    },
                )
        except Exception as exc:
            if len(QUEUE.slots) == 0:
                return self._send_json(
                    503,
                    {
                        "error": {
                            "message": _redact_secrets(f"Offline fallback active: {exc}"),
                            "type": "offline_mode",
                        },
                        "offline_fallback": True,
                    },
                )

        with QUEUE.lock:
            QUEUE.total_requests += 1
            if is_mock_req:
                QUEUE.session_mock_requests += 1
            else:
                QUEUE.session_prod_requests += 1
        # Shared multi-tenant router daemon MUST NEVER fall back to process-wide STRIX_ACTIVE_* env vars.
        # Validate incoming HTTP attribution headers strictly and tag provenance honestly as unauthenticated client headers.
        _raw_pid = str(self.headers.get("X-Strix-Project-Id") or "").strip()
        _raw_rid = str(self.headers.get("X-Strix-Run-Id") or "").strip()
        try:
            from nexus.observability import sanitize_attribution_headers
            obs_project_id, obs_run_id, obs_attr_prov = sanitize_attribution_headers(
                _raw_pid, _raw_rid, source="unauthenticated_client_header"
            )
        except Exception:
            obs_project_id, obs_run_id, obs_attr_prov = "", "", "unattributed"
        obs_request_id = str(self.headers.get("X-Strix-Request-Id") or f"REQ-{int(time.time()*1000)%10000000}").strip()[:64]
        obs_traceparent = str(self.headers.get("traceparent") or "").strip()
        pinned_slots = [s for s in QUEUE.slots if req_model and req_model not in ("strix-auto", "openai/strix-auto") and s["id"] == req_model]
        req_profile = classify_request_profile(payload, len(raw))
        raw_len = len(raw)
        deadline = time.time() + 108.0  # Stay safely inside Strix's 120s stream_first_event_timeout
        tried_rounds = 0
        req_failed_attempts = 0

        while time.time() < deadline:
            tried_rounds += 1
            if pinned_slots:
                candidates, wait_sec = pinned_slots, 0.0
            else:
                candidates, wait_sec = QUEUE.get_candidates_or_wait(profile=req_profile, raw_len=raw_len)
            if wait_sec > 0:
                rem_budget = deadline - time.time() - 6.0
                if rem_budget <= 1.0:
                    break
                sleep_target = time.time() + min(wait_sec + 0.5, rem_budget)
                target_id = candidates[0]["id"] if candidates else "next-slot"
                log(f"All viable buckets cooling down ({req_profile}); waiting up to {sleep_target - time.time():.1f}s for {target_id} (soonest reset={wait_sec:.1f}s)...")
                while time.time() < sleep_target and time.time() < deadline - 6.0:
                    time.sleep(min(1.0, max(0.1, sleep_target - time.time())))
                    # Wake immediately if ANY ready model became available while waiting
                    cand_now, wait_now = QUEUE.get_candidates_or_wait(profile=req_profile, raw_len=raw_len)
                    if wait_now <= 0.0 and cand_now:
                        candidates = cand_now
                        break
                else:
                    candidates, wait_now = QUEUE.get_candidates_or_wait(profile=req_profile, raw_len=raw_len)
                    if wait_now > 1.0:
                        continue

            attempted_any = False
            for attempt_idx, slot in enumerate(candidates):
                # Never waste time hitting a long-cooldown/quarantined tier during a short burst wait
                now = time.time()
                with QUEUE.lock:
                    cd_info = QUEUE._cooldown_info(slot, now)
                if cd_info and (cd_info[0] - now) > 2.0:
                    continue
                if (deadline - now) < 6.0:
                    break
                attempted_any = True

                t0 = time.time()
                headers_sent = False
                req_id = QUEUE.next_req_id()
                QUEUE.acquire_slot(slot["id"])
                try:
                    send_bytes = build_provider_payload(payload, slot)
                    prompt_est = estimate_tokens_from_chars(len(send_bytes))
                    QUEUE.start_stream_tokens(req_id, slot, prompt_est)
                    headers = {
                        "Content-Type": "application/json",
                        "Content-Length": str(len(send_bytes)),
                        "User-Agent": "strix-router/2.0",
                    }
                    if slot.get("api_key"):
                        headers["Authorization"] = f"Bearer {slot['api_key']}"
                    req = urllib.request.Request(slot["url"], data=send_bytes, headers=headers, method="POST")
                    rem = deadline - time.time()
                    if rem < 8.0:
                        break
                    req_timeout = min(slot["timeout"], rem)
                    headers_sent = False
                    saw_done = False
                    expect_tool = bool(payload.get("tools"))

                    def _is_junk_text(txt: str) -> bool:
                        s = (txt or "").strip()
                        return (not s) or bool(re.fullmatch(r"[#\s\.\-\*`_~]+", s))

                    with urllib.request.urlopen(req, timeout=req_timeout) as resp:
                        ctype = (resp.headers.get("Content-Type") or "").lower()
                        is_sse = ("text/event-stream" in ctype) or bool(payload.get("stream"))

                        if is_sse:
                            # Extend mid-stream socket read timeout once connected so reasoning pauses never abort mid-JSON
                            try:
                                if getattr(resp, "fp", None) and getattr(resp.fp, "raw", None) and getattr(resp.fp.raw, "_sock", None):
                                    resp.fp.raw._sock.settimeout(90.0)
                            except Exception:
                                pass

                            buffered_frames: list[str] = []
                            saw_tool_call = False
                            saw_reasoning = False
                            acc_content = ""
                            out_chars = 0
                            exact_usage: tuple[int, int, int] | None = None
                            saw_usage_frame = False
                            usage_recorded = False
                            last_chunk_id = f"chatcmpl-{req_id}"

                            def _emit_usage_and_record(send_to_client: bool) -> None:
                                nonlocal usage_recorded, saw_usage_frame
                                if usage_recorded:
                                    return
                                usage_recorded = True
                                elapsed_total_ms = int((time.time() - t0) * 1000)
                                if exact_usage is not None:
                                    pt, ct, cached = exact_usage
                                    is_exact = True
                                else:
                                    pt = prompt_est
                                    ct = max(1, estimate_tokens_from_chars(out_chars))
                                    cached = 0
                                    is_exact = False
                                QUEUE.record_token_usage(slot, pt, ct, cached, elapsed_total_ms, exact=is_exact)
                                try:
                                    from nexus.observability import get_observer
                                    get_observer("strix-router").record_llm_request(
                                        provider=str(slot.get("provider") or ""),
                                        slot_id=str(slot.get("id") or ""),
                                        model=str(slot.get("model") or ""),
                                        latency_ms=float(elapsed_total_ms),
                                        prompt_tokens=int(pt),
                                        completion_tokens=int(ct),
                                        cached_tokens=int(cached),
                                        retry_hops=req_failed_attempts,
                                        status="ok",
                                        project_id=obs_project_id,
                                        run_id=obs_run_id,
                                        request_id=obs_request_id,
                                        traceparent=obs_traceparent,
                                        attribution_provenance=obs_attr_prov,
                                    )
                                except Exception:
                                    pass
                                if send_to_client and headers_sent and not saw_usage_frame:
                                    syn_chunk = {
                                        "id": last_chunk_id,
                                        "object": "chat.completion.chunk",
                                        "created": int(time.time()),
                                        "model": slot["model"],
                                        "choices": [],
                                        "usage": {
                                            "prompt_tokens": pt,
                                            "completion_tokens": ct,
                                            "total_tokens": pt + ct,
                                        },
                                    }
                                    try:
                                        self.wfile.write(f"data: {json.dumps(syn_chunk)}\n\n".encode("utf-8"))
                                        self.wfile.flush()
                                        saw_usage_frame = True
                                    except Exception:
                                        pass

                            def _flush_sse_start():
                                nonlocal headers_sent
                                elapsed_ms = int((time.time() - t0) * 1000)
                                QUEUE.mark_success(slot, elapsed_ms)
                                with QUEUE.lock:
                                    if req_failed_attempts > 0:
                                        QUEUE.total_failovers += 1
                                    if ProviderQueue._is_mock_identifier(slot["id"]):
                                        QUEUE.session_final_success_mock += 1
                                    else:
                                        QUEUE.session_final_success_prod += 1
                                log(f"OK {slot['id']} ({elapsed_ms}ms, round={tried_rounds}, attempt={attempt_idx + 1})")
                                self.send_response(resp.status)
                                for k, v in resp.getheaders():
                                    if k.lower() not in ("content-length", "transfer-encoding", "connection", "content-type"):
                                        self.send_header(k, v)
                                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                                self.send_header("Cache-Control", "no-cache")
                                self.send_header("X-Strix-Router-Model", slot["id"])
                                self.send_header("Connection", "close")
                                self.end_headers()
                                headers_sent = True
                                strip_junk_prefix = saw_tool_call and _is_junk_text(acc_content)
                                for bf in buffered_frames:
                                    if strip_junk_prefix:
                                        try:
                                            bobj = json.loads(bf)
                                            changed = False
                                            for bch in (bobj.get("choices") or []):
                                                bdelta = bch.get("delta") if isinstance(bch, dict) else None
                                                if isinstance(bdelta, dict) and isinstance(bdelta.get("content"), str) and _is_junk_text(bdelta["content"]):
                                                    bdelta["content"] = ""
                                                    changed = True
                                            if changed:
                                                bf = json.dumps(bobj)
                                        except Exception:
                                            pass
                                    self.wfile.write(f"data: {bf}\n\n".encode("utf-8"))
                                buffered_frames.clear()
                                self.wfile.flush()

                            try:
                                while True:
                                    raw_line = resp.readline()
                                    if not raw_line:
                                        break
                                    line = raw_line.decode("utf-8", errors="replace").strip()
                                    if not line or line.startswith(":"):
                                        continue
                                    if not line.startswith("data:"):
                                        continue
                                    val = line[5:].strip()
                                    if not val:
                                        continue
                                    if val == "[DONE]":
                                        if headers_sent:
                                            _emit_usage_and_record(send_to_client=True)
                                            self.wfile.write(b"data: [DONE]\n\n")
                                            self.wfile.flush()
                                            saw_done = True
                                        break
                                    # Validate every SSE JSON frame before forwarding so Strix never hits JSONDecodeError
                                    try:
                                        obj = json.loads(val)
                                    except Exception:
                                        log(f"Dropped malformed SSE JSON frame from {slot['id']} ({len(val)}B)")
                                        continue

                                    if isinstance(obj, dict) and obj.get("id"):
                                        last_chunk_id = str(obj["id"])

                                    u = extract_usage(obj)
                                    if u is not None:
                                        exact_usage = u
                                        if isinstance(obj.get("usage"), dict):
                                            saw_usage_frame = True

                                    delta_chars = 0
                                    for ch in (obj.get("choices") or []):
                                        delta = ch.get("delta") if isinstance(ch, dict) else None
                                        if isinstance(delta, dict):
                                            tcs = delta.get("tool_calls")
                                            if tcs or delta.get("function_call"):
                                                saw_tool_call = True
                                                if isinstance(tcs, list):
                                                    for tc in tcs:
                                                        fn = tc.get("function") if isinstance(tc, dict) else None
                                                        if isinstance(fn, dict):
                                                            delta_chars += len(str(fn.get("name") or "")) + len(str(fn.get("arguments") or ""))
                                                elif isinstance(delta.get("function_call"), dict):
                                                    fc = delta["function_call"]
                                                    delta_chars += len(str(fc.get("name") or "")) + len(str(fc.get("arguments") or ""))
                                            rc = delta.get("reasoning") or delta.get("reasoning_content")
                                            if rc:
                                                saw_reasoning = True
                                                if isinstance(rc, str):
                                                    delta_chars += len(rc)
                                            cpart = delta.get("content")
                                            if isinstance(cpart, str) and cpart:
                                                acc_content += cpart
                                                delta_chars += len(cpart)
                                    if delta_chars > 0:
                                        out_chars += delta_chars
                                        QUEUE.update_stream_tokens(req_id, estimate_tokens_from_chars(out_chars))

                                    if headers_sent:
                                        self.wfile.write(f"data: {val}\n\n".encode("utf-8"))
                                        self.wfile.flush()
                                    else:
                                        buffered_frames.append(val)
                                        should_flush = False
                                        if expect_tool:
                                            if saw_tool_call:
                                                should_flush = True
                                            elif saw_reasoning and (time.time() - t0) > 45.0 and slot["provider"] not in ("g4f", "pollinations"):
                                                should_flush = True
                                        else:
                                            if (not _is_junk_text(acc_content) and len(acc_content.strip()) >= 8) or saw_reasoning:
                                                should_flush = True
                                        if should_flush:
                                            _flush_sse_start()
                            except (BrokenPipeError, ConnectionResetError):
                                with QUEUE.lock:
                                    QUEUE.session_client_disconnects += 1
                                log(f"Client disconnected while streaming {slot['id']} (upstream healthy)")
                                if headers_sent:
                                    _emit_usage_and_record(send_to_client=False)
                                return
                            except Exception as stream_err:
                                if headers_sent:
                                    log(f"Mid-stream EOF/timeout on {slot['id']} after headers sent ({stream_err}); closing SSE cleanly")
                                    _emit_usage_and_record(send_to_client=True)
                                    try:
                                        if not saw_done:
                                            self.wfile.write(b"data: [DONE]\n\n")
                                            self.wfile.flush()
                                    except Exception:
                                        pass
                                    return
                                raise

                            if not headers_sent:
                                if not buffered_frames:
                                    raise RuntimeError("Empty/junk SSE stream from upstream")
                                if expect_tool and not saw_tool_call:
                                    snippet = re.sub(r"\s+", " ", acc_content).strip()[:60]
                                    log(f"Rejected zero-tool-call stream from {slot['id']}: {snippet!r}")
                                    raise RuntimeError(f"Zero-tool-call reply from {slot['id']}: {snippet!r}")
                                if not saw_tool_call and _is_junk_text(acc_content):
                                    raise RuntimeError(f"Empty/junk reply from {slot['id']}: {acc_content[:30]!r}")
                                _flush_sse_start()
                            _emit_usage_and_record(send_to_client=True)
                            if not saw_done:
                                try:
                                    self.wfile.write(b"data: [DONE]\n\n")
                                    self.wfile.flush()
                                except Exception:
                                    pass
                            return
                        else:
                            body = resp.read()
                            if not body:
                                raise RuntimeError("Empty/junk upstream response")
                            try:
                                parsed = json.loads(body.decode("utf-8"))
                            except Exception as je:
                                raise RuntimeError(f"Truncated/invalid upstream JSON: {je}")

                            choices = parsed.get("choices") if isinstance(parsed, dict) else None
                            out_text_len = 0
                            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                                msg = choices[0].get("message") or {}
                                has_tc = bool(msg.get("tool_calls") or msg.get("function_call"))
                                txt = str(msg.get("content") or "")
                                out_text_len = len(txt) + len(json.dumps(msg.get("tool_calls") or []))
                                if expect_tool and not has_tc:
                                    snippet = re.sub(r"\s+", " ", txt).strip()[:60]
                                    log(f"Rejected zero-tool-call JSON from {slot['id']}: {snippet!r}")
                                    raise RuntimeError(f"Zero-tool-call reply from {slot['id']}: {snippet!r}")
                                if not has_tc and _is_junk_text(txt):
                                    raise RuntimeError(f"Empty/junk reply from {slot['id']}: {txt[:30]!r}")

                            elapsed_ms = int((time.time() - t0) * 1000)
                            QUEUE.mark_success(slot, elapsed_ms)
                            with QUEUE.lock:
                                if req_failed_attempts > 0:
                                    QUEUE.total_failovers += 1
                                if ProviderQueue._is_mock_identifier(slot["id"]):
                                    QUEUE.session_final_success_mock += 1
                                else:
                                    QUEUE.session_final_success_prod += 1
                            log(f"OK {slot['id']} ({elapsed_ms}ms, round={tried_rounds}, attempt={attempt_idx + 1})")

                            u = extract_usage(parsed)
                            if u is not None:
                                pt, ct, cached = u
                                QUEUE.record_token_usage(slot, pt, ct, cached, elapsed_ms, exact=True)
                            else:
                                pt = prompt_est
                                ct = max(1, estimate_tokens_from_chars(out_text_len or len(body)))
                                QUEUE.record_token_usage(slot, pt, ct, 0, elapsed_ms, exact=False)
                                if isinstance(parsed, dict):
                                    parsed["usage"] = {
                                        "prompt_tokens": pt,
                                        "completion_tokens": ct,
                                        "total_tokens": pt + ct,
                                    }
                                    body = json.dumps(parsed).encode("utf-8")

                            try:
                                from nexus.observability import get_observer
                                get_observer("strix-router").record_llm_request(
                                    provider=str(slot.get("provider") or ""),
                                    slot_id=str(slot.get("id") or ""),
                                    model=str(slot.get("model") or ""),
                                    latency_ms=float(elapsed_ms),
                                    prompt_tokens=int(pt),
                                    completion_tokens=int(ct),
                                    cached_tokens=int(cached if u is not None else 0),
                                    retry_hops=req_failed_attempts,
                                    status="ok",
                                    project_id=obs_project_id,
                                    run_id=obs_run_id,
                                    request_id=obs_request_id,
                                    traceparent=obs_traceparent,
                                    attribution_provenance=obs_attr_prov,
                                )
                            except Exception:
                                pass

                            self.send_response(resp.status)
                            for k, v in resp.getheaders():
                                if k.lower() not in ("content-length", "transfer-encoding", "connection"):
                                    self.send_header(k, v)
                            self.send_header("Content-Length", str(len(body)))
                            self.send_header("X-Strix-Router-Model", slot["id"])
                            self.send_header("Connection", "close")
                            self.end_headers()
                            headers_sent = True
                            self.wfile.write(body)
                            self.wfile.flush()
                            return

                except (BrokenPipeError, ConnectionResetError):
                    with QUEUE.lock:
                        QUEUE.session_client_disconnects += 1
                    log(f"Client disconnected while streaming {slot['id']} (upstream healthy)")
                    return
                except urllib.error.HTTPError as e:
                    if headers_sent:
                        return
                    err_body = e.read()
                    err_text = _redact_secrets(err_body.decode("utf-8", errors="replace"), (str(slot.get("api_key") or ""),))
                    ra = e.headers.get("Retry-After", "") if e.headers else ""
                    req_failed_attempts += 1
                    with QUEUE.lock:
                        QUEUE.total_retry_attempts += 1
                    QUEUE.mark_failure(slot, e.code, err_text, retry_after=ra)
                    try:
                        from nexus.observability import get_observer
                        ecls = f"http_{int(e.code)}" if int(e.code) < 500 else "http_5xx"
                        get_observer("strix-router").record_llm_request(
                            provider=str(slot.get("provider") or ""),
                            slot_id=str(slot.get("id") or ""),
                            model=str(slot.get("model") or ""),
                            latency_ms=float(int((time.time() - t0) * 1000)),
                            retry_hops=req_failed_attempts,
                            status="error",
                            error_class=ecls,
                            error=f"HTTP {e.code}: {err_text[:160]}",
                            project_id=obs_project_id,
                            run_id=obs_run_id,
                            request_id=obs_request_id,
                            traceparent=obs_traceparent,
                            attribution_provenance=obs_attr_prov,
                        )
                    except Exception:
                        pass
                    continue
                except Exception as e:
                    if headers_sent:
                        return
                    req_failed_attempts += 1
                    with QUEUE.lock:
                        QUEUE.total_retry_attempts += 1
                    safe_err = _redact_secrets(str(e), (str(slot.get("api_key") or ""),))
                    QUEUE.mark_failure(slot, 502, safe_err)
                    try:
                        from nexus.observability import get_observer
                        es = safe_err
                        el = es.lower()
                        ecls = "timeout" if ("timed out" in el or "timeout" in el) else ("invalid_response" if ("empty/junk" in el or "zero-tool-call" in el or "json" in el) else "transport_error")
                        get_observer("strix-router").record_llm_request(
                            provider=str(slot.get("provider") or ""),
                            slot_id=str(slot.get("id") or ""),
                            model=str(slot.get("model") or ""),
                            latency_ms=float(int((time.time() - t0) * 1000)),
                            retry_hops=req_failed_attempts,
                            status="error",
                            error_class=ecls,
                            error=es[:160],
                            project_id=obs_project_id,
                            run_id=obs_run_id,
                            request_id=obs_request_id,
                            traceparent=obs_traceparent,
                            attribution_provenance=obs_attr_prov,
                        )
                    except Exception:
                        pass
                    continue
                finally:
                    QUEUE.finish_stream_tokens(req_id)
                    QUEUE.release_slot(slot["id"])

            if not attempted_any:
                time.sleep(min(1.0, max(0.2, deadline - time.time())))

        # NEVER leak non-retryable upstream 400/401/402/403/404 errors to Strix!
        # Always emit retryable HTTP 429 with Retry-After pointing to the soonest-resetting model
        # so Strix's client retries transparently instead of aborting agents.
        soonest_cands, soonest_wait = QUEUE.get_candidates_or_wait()
        retry_after_sec = max(2, min(int(soonest_wait) + 1, 30))
        next_model = soonest_cands[0]["id"] if soonest_cands else "next-available"
        try:
            from nexus.observability import get_observer
            get_observer("strix-router").record_llm_request(
                provider="router",
                slot_id=req_model or "strix-auto",
                model=req_model or "strix-auto",
                latency_ms=float(int((108.0 - max(0.0, deadline - time.time())) * 1000)),
                retry_hops=req_failed_attempts,
                status="error",
                error_class="all_slots_exhausted",
                error=f"All slots cooling down after {tried_rounds} rounds ({req_failed_attempts} failed attempts)",
                project_id=obs_project_id,
                run_id=obs_run_id,
                request_id=obs_request_id,
                traceparent=obs_traceparent,
                attribution_provenance=obs_attr_prov,
            )
        except Exception:
            pass
        retry_payload = json.dumps({
            "error": {
                "message": f"All providers briefly cooling down; waiting for soonest reset ({next_model} in ~{int(soonest_wait)}s). Retrying automatically.",
                "type": "rate_limit_error",
                "code": "rate_limit_exceeded",
            }
        }).encode("utf-8")
        with QUEUE.lock:
            if is_mock_req:
                QUEUE.session_final_failed_mock += 1
            else:
                QUEUE.session_final_failed_prod += 1
        log(f"Returning retryable HTTP 429 (Retry-After={retry_after_sec}s, next={next_model}) after {tried_rounds} rounds")
        try:
            self.send_response(429)
            self.send_header("Content-Type", "application/json")
            self.send_header("Retry-After", str(retry_after_sec))
            self.send_header("Content-Length", str(len(retry_payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(retry_payload)
        except (BrokenPipeError, ConnectionResetError):
            pass


def run_server(port: int | None = None) -> None:
    global _ACTIVE_PORT
    eff_port = int(port) if port is not None else int(get_port("router") or DEFAULT_ROUTER_PORT)
    _ACTIVE_PORT = eff_port
    stack = _get_ctf_stack()
    ctf_cnt = len(stack["registry"].configured_providers())
    log(
        f"Starting {APP_NAME} ({APP_VERSION}) Auto-Router on 127.0.0.1:{eff_port} "
        f"({len(QUEUE.slots)} legacy pool slots, {ctf_cnt}/14 CTF adapters configured)"
    )
    if QUEUE.slots:
        threading.Thread(target=QUEUE.probe_all_tiers, daemon=True).start()
    ThreadingHTTPServer.allow_reuse_address = True
    ThreadingHTTPServer.daemon_threads = True
    server = ThreadingHTTPServer(("127.0.0.1", eff_port), StrixRouterHandler)
    server.serve_forever()


if __name__ == "__main__":
    _default_port = int(get_port("router") or DEFAULT_ROUTER_PORT)
    run_server(int(sys.argv[1]) if len(sys.argv) > 1 else _default_port)
