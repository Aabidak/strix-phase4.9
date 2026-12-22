#!/usr/bin/env python3
"""
Strix OpenRouter Hardened Zero-402 Proxy (Port 9091)
- Compacts Strix requests down to ~22-30KB (~6k-7.5k tokens) + max_tokens=1536.
- Enforces 1 in-flight request + 3.0s pacing so OpenRouter's 60s in-flight
  ledger settles continuously instead of saturating during bursts.
- Retries transient 402/429 up to 6 times (~52s total) with max_tokens=1024.
- If OpenRouter still returns 402/429 after 52s (or once the $1 weekly cap
  is spent), seamlessly fails over that turn across 3 verified $0.00 backups:
    1) OpenRouter nvidia/nemotron-3-ultra-550b-a55b:free (550B, $0.00)
    2) Google gemini-2.5-flash-lite (1M ctx, $0.00)
    3) Groq openai/gpt-oss-120b (120B, $0.00, 1000 RPD)
"""

import json
import os
import sys
import re

MODULE_LIFECYCLE_STATUS = "redundant"  # Phase 4.8.1: Superseded directly by strix_router.py (:9092); retained for rollback safety.
import gzip
import zlib
import time
import threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import urllib.request
import urllib.error

OPENROUTER_BASE = "https://openrouter.ai/api/v1"
GEMINI_OAI_URL = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
GROQ_OAI_URL = "https://api.groq.com/openai/v1/chat/completions"
LOG_FILE = "/tmp/openrouter_proxy.log"

MAX_OUT_TOKENS = 1536
MAX_SYSTEM_CHARS = 5000
MAX_TOTAL_MSG_CHARS = 8500
MIN_CALL_INTERVAL = 3.0

IN_FLIGHT_LOCK = threading.Semaphore(1)
LAST_OR_FINISH = 0.0


def load_env_key(var_name: str) -> str:
    k = os.environ.get(var_name, "").strip()
    if k:
        return k
    for rc in ("~/.zshrc", "~/.bashrc"):
        p = os.path.expanduser(rc)
        if os.path.isfile(p):
            try:
                with open(p) as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith(f"export {var_name}="):
                            return line.split("=", 1)[1].strip().strip('"').strip("'")
            except Exception:
                pass
    return ""


GEMINI_KEY = load_env_key("GEMINI_API_KEY")
GROQ_KEY = load_env_key("GROQ_API_KEY")
OPENROUTER_KEY = load_env_key("OPENROUTER_API_KEY")


def log(msg: str):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
    except Exception:
        pass


def compact_schema(obj, depth=0, strict_gemini=False, in_properties=False):
    """Clean & compact JSON tool schema compatible with OpenRouter, Gemini 2.5, and Groq."""
    if isinstance(obj, dict):
        # Flatten simple anyOf: [T, null] for strict Gemini compatibility
        if not in_properties and strict_gemini and "anyOf" in obj and isinstance(obj["anyOf"], list):
            non_null = [x for x in obj["anyOf"] if isinstance(x, dict) and x.get("type") != "null"]
            if non_null:
                merged = dict(non_null[0])
                if "description" in obj and "description" not in merged:
                    merged["description"] = obj["description"]
                obj = merged

        out = {}
        # Never strip actual parameter names when iterating over a 'properties' map!
        drop_keys = set() if in_properties else {"title", "$schema", "examples", "strict", "additionalProperties"}
        if not in_properties and strict_gemini:
            drop_keys.update({"default", "minimum", "maximum", "minLength", "maxLength", "pattern", "exclusiveMinimum", "exclusiveMaximum", "uniqueItems"})
        for k, v in obj.items():
            if k in drop_keys:
                continue
            if not in_properties and k == "description" and isinstance(v, str):
                if depth == 0:
                    out[k] = v.strip().split("\n")[0].strip()[:75]
                else:
                    continue
            else:
                out[k] = compact_schema(v, depth + 1, strict_gemini=strict_gemini, in_properties=(k == "properties"))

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
        return [compact_schema(x, depth + 1, strict_gemini=strict_gemini, in_properties=False) for x in obj]
    return obj


def compact_system_text(text: str) -> str:
    if len(text) <= MAX_SYSTEM_CHARS:
        return text

    preserved = []
    for tag in ("target", "targets", "user_instructions", "instruction", "scope", "task", "agent_identity"):
        for m in re.finditer(rf"<{tag}[^>]*>.*?</{tag}>", text, re.S | re.I):
            block = m.group(0).strip()
            if block and block not in preserved:
                preserved.append(block[:1000])

    head = text[:2000]
    tail = text[-1400:]
    middle = "\n".join(preserved)
    combined = head + "\n\n[... compacted ...]\n\n"
    if middle:
        combined += middle[:1400] + "\n\n"
    combined += tail
    return combined[:MAX_SYSTEM_CHARS]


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


def sanitize_messages(msgs: list) -> list:
    """Keep strictly valid OpenAI message keys and guarantee no orphaned tool messages."""
    clean = []
    allowed = {"role", "content", "tool_calls", "tool_call_id", "name"}
    for m in msgs:
        if not isinstance(m, dict):
            continue
        cm = {k: v for k, v in m.items() if k in allowed}
        if cm.get("role") == "developer":
            cm["role"] = "system"
        # Clean tool_calls entries
        if isinstance(cm.get("tool_calls"), list):
            clean_tcs = []
            for tc in cm["tool_calls"]:
                if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                    clean_tcs.append({
                        "id": tc.get("id", "call_0"),
                        "type": "function",
                        "function": {
                            "name": tc["function"].get("name", ""),
                            "arguments": tc["function"].get("arguments", "{}"),
                        },
                    })
            if clean_tcs:
                cm["tool_calls"] = clean_tcs
            else:
                cm.pop("tool_calls", None)
        clean.append(cm)

    # Remove any leading orphan 'tool' messages whose assistant tool_call was trimmed
    valid_ids = set()
    final = []
    for m in clean:
        role = m.get("role")
        if role == "assistant" and isinstance(m.get("tool_calls"), list):
            for tc in m["tool_calls"]:
                if tc.get("id"):
                    valid_ids.add(tc["id"])
            final.append(m)
        elif role == "tool":
            tid = m.get("tool_call_id")
            if tid and tid in valid_ids:
                final.append(m)
        else:
            final.append(m)
    return final


def compact_payload(payload: dict, max_out: int = MAX_OUT_TOKENS) -> dict:
    payload = dict(payload)
    payload.pop("usage", None)
    mt = payload.get("max_tokens")
    mct = payload.get("max_completion_tokens")
    if mct is not None:
        payload["max_completion_tokens"] = min(int(mct), max_out)
    elif mt is not None:
        payload["max_tokens"] = min(int(mt), max_out)
    else:
        payload["max_tokens"] = max_out

    tools = payload.get("tools")
    if isinstance(tools, list):
        new_tools = []
        for t in tools:
            if isinstance(t, dict) and isinstance(t.get("function"), dict):
                new_tools.append({
                    "type": "function",
                    "function": compact_schema(t["function"], depth=0, strict_gemini=False),
                })
            else:
                new_tools.append(t)
        payload["tools"] = new_tools

    msgs = payload.get("messages")
    if isinstance(msgs, list):
        msgs = [dict(m) if isinstance(m, dict) else m for m in msgs]
        n = len(msgs)
        for i, m in enumerate(msgs):
            if not isinstance(m, dict):
                continue
            role = m.get("role")
            if role in ("system", "developer"):
                if isinstance(m.get("content"), str):
                    m["content"] = compact_system_text(m["content"])
                else:
                    m["content"] = compact_content(m.get("content"), MAX_SYSTEM_CHARS)
            else:
                per_msg_limit = 1600 if i >= n - 6 else 350
                m["content"] = compact_content(m.get("content"), per_msg_limit)

        def non_sys_chars(mlist):
            return sum(len(json.dumps(m)) for m in mlist if isinstance(m, dict) and m.get("role") not in ("system", "developer"))

        if non_sys_chars(msgs) > MAX_TOTAL_MSG_CHARS:
            sys_msgs = [m for m in msgs if isinstance(m, dict) and m.get("role") in ("system", "developer")]
            other_msgs = [m for m in msgs if not (isinstance(m, dict) and m.get("role") in ("system", "developer"))]
            if len(other_msgs) > 4:
                first = other_msgs[:1]
                recent = other_msgs[1:]
                while len(recent) > 2 and non_sys_chars(first + recent) > MAX_TOTAL_MSG_CHARS:
                    recent.pop(0)
                    while recent and isinstance(recent[0], dict) and recent[0].get("role") == "tool":
                        recent.pop(0)
                msgs = sys_msgs + first + recent
        payload["messages"] = sanitize_messages(msgs)

    return payload


def build_failover_payload(payload: dict, target_model: str, strict_gemini: bool = False) -> bytes:
    fp = {}
    for k in ("messages", "tools", "tool_choice", "stream", "temperature", "top_p", "max_tokens"):
        if k in payload and payload[k] is not None:
            fp[k] = payload[k]
    fp["model"] = target_model
    fp["max_tokens"] = min(int(fp.get("max_tokens", 1536)), 2048)
    if isinstance(fp.get("messages"), list):
        fp["messages"] = sanitize_messages(fp["messages"])
    if isinstance(fp.get("tools"), list):
        fp["tools"] = [
            {"type": "function", "function": compact_schema(t["function"], depth=0, strict_gemini=strict_gemini)}
            for t in fp["tools"]
            if isinstance(t, dict) and isinstance(t.get("function"), dict)
        ]
    return json.dumps(fp).encode("utf-8")


class OpenRouterProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def _target(self):
        p = self.path
        if p.startswith("/v1"):
            p = p[3:]
        return OPENROUTER_BASE + p

    def _stream_upstream_response(self, resp):
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() not in ("content-length", "transfer-encoding", "connection"):
                self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        while True:
            chunk = resp.read(2048)
            if not chunk:
                break
            self.wfile.write(chunk)
            self.wfile.flush()

    def do_GET(self):
        headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in ("host", "content-length", "transfer-encoding", "connection")
        }
        req = urllib.request.Request(self._target(), headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read()
                self.send_response(resp.status)
                for k, v in resp.getheaders():
                    if k.lower() not in ("content-length", "transfer-encoding", "connection"):
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        except urllib.error.HTTPError as e:
            try:
                err = e.read()
            finally:
                e.close()
            self.send_response(e.code)
            self.send_header("Content-Length", str(len(err)))
            self.end_headers()
            self.wfile.write(err)
        except Exception as e:
            err = str(e).encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Length", str(len(err)))
            self.end_headers()
            self.wfile.write(err)

    def do_POST(self):
        global LAST_OR_FINISH
        MAX_REQ_BYTES = 16 * 1024 * 1024
        content_len = int(self.headers.get("Content-Length", 0))
        if content_len < 0 or content_len > MAX_REQ_BYTES:
            self.send_response(413)
            self.end_headers()
            return
        raw = self.rfile.read(content_len)
        enc = self.headers.get("Content-Encoding", "").lower()
        if "gzip" in enc:
            dobj = zlib.decompressobj(16 + zlib.MAX_WBITS)
            raw = dobj.decompress(raw, MAX_REQ_BYTES + 1)
            if dobj.unconsumed_tail or len(raw) > MAX_REQ_BYTES:
                self.send_response(413)
                self.end_headers()
                return
        elif "deflate" in enc:
            dobj = zlib.decompressobj()
            raw = dobj.decompress(raw, MAX_REQ_BYTES + 1)
            if dobj.unconsumed_tail or len(raw) > MAX_REQ_BYTES:
                self.send_response(413)
                self.end_headers()
                return

        orig_len = len(raw)
        payload = None
        try:
            payload = compact_payload(json.loads(raw.decode("utf-8")), max_out=MAX_OUT_TOKENS)
            raw = json.dumps(payload).encode("utf-8")
            log(f"POST {self.path} model={payload.get('model')} {orig_len}B -> {len(raw)}B (~{len(raw)//4} tok) max_tokens={payload.get('max_tokens')}")
        except Exception as e:
            log(f"Compaction skipped: {e}")

        headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in ("host", "content-length", "content-encoding", "transfer-encoding", "connection")
        }
        headers["Content-Type"] = "application/json"
        headers.setdefault("HTTP-Referer", "https://strix.ai")
        headers.setdefault("X-Title", "Strix")

        last_err_code = 502
        last_err_body = b'{"error": "upstream unavailable"}'
        req_model = (payload.get("model") or "") if isinstance(payload, dict) else ""
        is_free_req = req_model.endswith(":free") or req_model == "openrouter/free"
        retry_waits = [2, 4] if is_free_req else [3, 5, 7, 10, 12, 15]

        with IN_FLIGHT_LOCK:
            # Smooth pacing so OpenRouter's 60s in-flight ledger settles continuously
            gap = time.time() - LAST_OR_FINISH
            if LAST_OR_FINISH > 0 and gap < MIN_CALL_INTERVAL:
                time.sleep(MIN_CALL_INTERVAL - gap)

            for attempt in range(len(retry_waits) + 1):
                send_bytes = raw
                if attempt > 0 and payload is not None:
                    p_retry = dict(payload)
                    p_retry["max_tokens"] = 1024
                    send_bytes = json.dumps(p_retry).encode("utf-8")

                req_headers = dict(headers)
                req_headers["Content-Length"] = str(len(send_bytes))
                req = urllib.request.Request(self._target(), data=send_bytes, headers=req_headers, method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=180) as resp:
                        self._stream_upstream_response(resp)
                        LAST_OR_FINISH = time.time()
                        return
                except urllib.error.HTTPError as e:
                    try:
                        err = e.read()
                        err_text = err.decode("utf-8", errors="replace")
                        last_err_code, last_err_body = e.code, err
                        err_code = e.code
                    finally:
                        e.close()
                    log(f"OpenRouter HTTP {err_code} (attempt {attempt+1}/{len(retry_waits)+1}): {err_text[:200]}")
                    if err_code in (402, 429, 502, 503) and attempt < len(retry_waits):
                        # If out of total credits or daily free quota, failover immediately without waiting
                        if (err_code == 402 and "in_flight" not in err_text) or (err_code == 429 and "per-day" in err_text):
                            break
                        time.sleep(retry_waits[attempt])
                        continue
                    break
                except Exception as e:
                    last_err_code = 502
                    last_err_body = json.dumps({"error": str(e)}).encode("utf-8")
                    log(f"OpenRouter exception: {e}")
                    break

            # Seamless $0.00 failover chain (skip other OpenRouter :free models if daily free cap hit)
            if last_err_code in (402, 429, 502, 503) and payload is not None and "chat/completions" in self.path:
                failovers = []
                daily_free_exhausted = (last_err_code == 429 and b"per-day" in last_err_body)
                if OPENROUTER_KEY and not daily_free_exhausted:
                    for fm in (
                        "nvidia/nemotron-3.5-super-vl:free",
                        "nvidia/nemotron-3-ultra-550b-a55b:free",
                        "openrouter/free",
                    ):
                        if fm != req_model:
                            failovers.append((f"openrouter/{fm}", OPENROUTER_BASE + "/chat/completions", OPENROUTER_KEY, fm, False))
                if GROQ_KEY:
                    failovers.append(("groq/gpt-oss-120b", GROQ_OAI_URL, GROQ_KEY, "openai/gpt-oss-120b", False))
                    failovers.append(("groq/qwen3.8-27b", GROQ_OAI_URL, GROQ_KEY, "qwen/qwen3.8-27b", False))
                    failovers.append(("groq/gpt-oss-20b", GROQ_OAI_URL, GROQ_KEY, "openai/gpt-oss-20b", False))
                if GEMINI_KEY:
                    failovers.append(("google/gemini-2.5-flash", GEMINI_OAI_URL, GEMINI_KEY, "gemini-2.5-flash", True))
                    failovers.append(("google/gemini-2.5-flash-lite", GEMINI_OAI_URL, GEMINI_KEY, "gemini-2.5-flash-lite", True))

                for label, furl, fkey, fmodel, is_gem in failovers:
                    try:
                        fbytes = build_failover_payload(payload, fmodel, strict_gemini=is_gem)
                        fheaders = {
                            "Authorization": f"Bearer {fkey}",
                            "Content-Type": "application/json",
                            "Content-Length": str(len(fbytes)),
                            "User-Agent": "curl/8.0",
                        }
                        freq = urllib.request.Request(furl, data=fbytes, headers=fheaders, method="POST")
                        with urllib.request.urlopen(freq, timeout=120) as fresp:
                            log(f"Seamless failover SUCCESS -> {label} (avoided OpenRouter HTTP {last_err_code})")
                            self._stream_upstream_response(fresp)
                            LAST_OR_FINISH = time.time()
                            return
                    except urllib.error.HTTPError as fe:
                        try:
                            ferr = fe.read().decode("utf-8", errors="replace")[:250]
                            fcode = fe.code
                        finally:
                            fe.close()
                        log(f"Failover {label} HTTP {fcode}: {ferr}")
                    except Exception as fe:
                        log(f"Failover {label} ERR: {fe}")

            self.send_response(last_err_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(last_err_body)))
            self.end_headers()
            self.wfile.write(last_err_body)


def run_server(port=9091):
    log(f"Starting OpenRouter Zero-402 Proxy v3 on 127.0.0.1:{port} (failovers: nemotron-free={'ON' if OPENROUTER_KEY else 'OFF'}, gemini-2.5={'ON' if GEMINI_KEY else 'OFF'}, groq-120b={'ON' if GROQ_KEY else 'OFF'})")
    ThreadingHTTPServer.allow_reuse_address = True
    server = ThreadingHTTPServer(("127.0.0.1", port), OpenRouterProxyHandler)
    server.serve_forever()


if __name__ == "__main__":
    run_server(int(sys.argv[1]) if len(sys.argv) > 1 else 9091)
