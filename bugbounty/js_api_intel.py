#!/usr/bin/env python3
"""
PROJECT STRIX — Dedicated JavaScript & Hidden API Intelligence Engine
(~/.strix/bugbounty/js_api_intel.py | Sandbox CLI: /usr/local/bin/strix-bb-js-intel)

Identifies from authorized JS bundles, sourcemaps, and web assets:
  1. Endpoints & hidden API routes (REST, GraphQL, WebSocket, internal/admin)
  2. Parameter names & JSON DTO keys
  3. Source-map references (//# sourceMappingURL=...)
  4. Authentication / session / RBAC touchpoints
  5. Potential secret indicators (STRICTLY REDACTED — never used without explicit authorization)

Integrates jsluice, xnLinkFinder, sourcemapper, and getJS when available,
with a built-in deterministic Python analyzer as an always-available baseline.
"""

from __future__ import annotations
import os

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent))
if str(STRIX_DIR) not in sys.path:
    sys.path.insert(0, str(STRIX_DIR))

try:
    from bugbounty.program_profile import ProgramProfile
except Exception:
    ProgramProfile = None  # type: ignore


ENDPOINT_RX = re.compile(
    r"""['"`]((?:https?://[a-zA-Z0-9._:-]+(?:/[a-zA-Z0-9_./:?&=+%{}-]*)?|wss?://[a-zA-Z0-9._:-]+(?:/[a-zA-Z0-9_./:?&=+%{}-]*)?|/(?:api|rest|v[0-9]+|graphql|auth|oauth|admin|internal|billing|account|user|users|school|family|org|tenant|webhook|upload|export|download|chat|ai|mcp)[a-zA-Z0-9_./:?&=+%{}-]*|/[a-zA-Z0-9_-]+/[a-zA-Z0-9_./:?&=+%{}-]{2,}))['"`]""",
    re.IGNORECASE,
)
SOURCEMAP_RX = re.compile(r"sourceMappingURL\s*=\s*([^\s'\"`]+)", re.IGNORECASE)
PARAM_QUERY_RX = re.compile(r"[?&]([a-zA-Z_][a-zA-Z0-9_.-]{1,40})=")
PARAM_JSON_RX = re.compile(
    r"""(?:body|params|query|data|payload|headers)\s*[:=]\s*\{([^}]{1,600})\}""",
    re.IGNORECASE | re.DOTALL,
)
JSON_KEY_RX = re.compile(r"""['"`]?([a-zA-Z_][a-zA-Z0-9_]{1,35})['"`]?\s*:""")
AUTH_TOUCHPOINT_RX = re.compile(
    r"\b(login|logout|signin|signup|register|oauth|oidc|saml|jwt|bearer|refresh[_-]?token|access[_-]?token|id[_-]?token|sso[_-]?token|mfa|2fa|totp|otp|password[_-]?reset|forgot[_-]?password|isAdmin|hasRole|roleGuard|requireAuth|permissions?|csrf|xsrf|sessionId|x-api-key)\b",
    re.IGNORECASE,
)

# Secret indicator patterns — matched values are ALWAYS redacted before storage or display!
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_secret_key", re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b")),
    ("stripe_publishable_key", re.compile(r"\bpk_(?:live|test)_[0-9a-zA-Z]{16,}\b")),
    ("razorpay_key", re.compile(r"\brzp_(?:live|test)_[0-9a-zA-Z]{12,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}\b")),
    ("jwt_literal", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("generic_secret_assignment", re.compile(r"""(?:api[_-]?key|client[_-]?secret|auth[_-]?token|secret[_-]?key|private[_-]?key)\s*[:=]\s*['"`]([A-Za-z0-9_./+=-]{16,})['"`]""", re.IGNORECASE)),
]


def redact_secret(raw: str, kind: str) -> str:
    """Strictly redact any potential credential/secret indicator before storing or returning."""
    digest = hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:10]
    return f"<REDACTED_SECRET:kind={kind},len={len(raw)},sha256={digest}>"


def _run_tool_if_present(cmd: list[str], stdin_text: str | None = None, timeout: int = 25) -> tuple[bool, str]:
    if not shutil.which(cmd[0]):
        return False, ""
    try:
        r = subprocess.run(
            cmd,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return r.returncode == 0, (r.stdout or "")
    except Exception:
        return False, ""


def analyze_js_text(content: str, source_name: str, use_jsluice: bool = True) -> dict[str, Any]:
    """Extract endpoints, API routes, parameters, sourcemaps, auth touchpoints, and redacted secret indicators."""
    endpoints: set[str] = set()
    api_routes: set[str] = set()
    params: set[str] = set()
    sourcemaps: set[str] = set()
    auth_hits: dict[str, int] = {}
    secret_indicators: list[dict[str, Any]] = []
    tools_used = ["strix_builtin_js_parser"]

    # 1. Built-in regex/structural analysis
    for m in ENDPOINT_RX.finditer(content):
        ep = m.group(1).strip()
        if len(ep) < 3 or len(ep) > 220:
            continue
        if ep.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".css", ".ico")):
            continue
        endpoints.add(ep)
        if any(k in ep.lower() for k in ("/api", "/rest", "/graphql", "/v1/", "/v2/", "/v3/", "/auth", "/admin", "wss://", "ws://")):
            api_routes.add(ep)

    for m in SOURCEMAP_RX.finditer(content):
        sourcemaps.add(m.group(1).strip())

    for m in PARAM_QUERY_RX.finditer(content):
        params.add(m.group(1))

    for m in PARAM_JSON_RX.finditer(content):
        for km in JSON_KEY_RX.finditer(m.group(1)):
            k = km.group(1)
            if len(k) >= 2 and k not in ("true", "false", "null", "undefined", "function", "return"):
                params.add(k)

    for m in AUTH_TOUCHPOINT_RX.finditer(content):
        tok = m.group(1).lower()
        auth_hits[tok] = auth_hits.get(tok, 0) + 1

    # Redacted secret indicators (NEVER store raw values!)
    seen_hashes: set[str] = set()
    for kind, rx in SECRET_PATTERNS:
        for m in rx.finditer(content):
            raw = m.group(1) if m.lastindex else m.group(0)
            if raw.lower() in ("placeholder", "changeme", "your_api_key_here", "example_token"):
                continue
            redacted = redact_secret(raw, kind)
            if redacted not in seen_hashes:
                seen_hashes.add(redacted)
                secret_indicators.append({
                    "kind": kind,
                    "source": source_name,
                    "redacted_indicator": redacted,
                    "handling_policy": "SENSITIVE_CREDENTIAL_INDICATOR — Treat as sensitive; NEVER use without explicit written authorization.",
                })

    # 2. Optional jsluice AST enrichment (when BishopFox/jsluice is installed; jsluice expects a .js file path)
    if use_jsluice and shutil.which("jsluice"):
        import tempfile as _tempfile
        tf = _tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False)
        tf.write(content)
        tf.close()
        tf_path = Path(tf.name)
        try:
            ok_u, out_u = _run_tool_if_present(["jsluice", "urls", str(tf_path)], timeout=20)
            if ok_u:
                tools_used.append("jsluice:urls")
                for line in out_u.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                        u = str(obj.get("url") or "").strip()
                        if u:
                            endpoints.add(u)
                            if any(k in u.lower() for k in ("/api", "/rest", "/graphql", "/v1", "/v2", "/auth", "/admin")):
                                api_routes.add(u)
                        for qk in (obj.get("queryParams") or []):
                            if isinstance(qk, str) and qk:
                                params.add(qk)
                        for bk in (obj.get("bodyParams") or []):
                            if isinstance(bk, str) and bk:
                                params.add(bk)
                    except Exception:
                        continue

            ok_s, out_s = _run_tool_if_present(["jsluice", "secrets", str(tf_path)], timeout=20)
            if ok_s:
                tools_used.append("jsluice:secrets")
                for line in out_s.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                        kind = str(obj.get("kind") or "jsluice_secret")
                        data_blob = json.dumps(obj.get("data") or "", sort_keys=True)
                        redacted = redact_secret(data_blob, kind)
                        if redacted not in seen_hashes:
                            seen_hashes.add(redacted)
                            secret_indicators.append({
                                "kind": kind,
                                "source": source_name,
                                "redacted_indicator": redacted,
                                "handling_policy": "SENSITIVE_CREDENTIAL_INDICATOR — Treat as sensitive; NEVER use without explicit written authorization.",
                            })
                    except Exception:
                        continue
        finally:
            try:
                tf_path.unlink(missing_ok=True)
            except Exception:
                pass

    return {
        "source": source_name,
        "tools_used": sorted(set(tools_used)),
        "endpoints": sorted(endpoints),
        "api_routes": sorted(api_routes),
        "parameters": sorted(params),
        "sourcemap_refs": sorted(sourcemaps),
        "auth_touchpoints": dict(sorted(auth_hits.items(), key=lambda kv: (-kv[1], kv[0]))),
        "secret_indicators": secret_indicators,
    }


def analyze_path(target_path: Path, program: Any = None) -> dict[str, Any]:
    files: list[Path] = []
    if target_path.is_file():
        files = [target_path]
    elif target_path.is_dir():
        for ext in ("*.js", "*.mjs", "*.cjs", "*.ts", "*.tsx", "*.jsx", "*.json", "*.map", "*.html"):
            files.extend(sorted(target_path.rglob(ext)))

    all_endpoints: set[str] = set()
    all_api_routes: set[str] = set()
    all_params: set[str] = set()
    all_sourcemaps: set[str] = set()
    all_auth: dict[str, int] = {}
    all_secrets: list[dict[str, Any]] = []
    tools_used: set[str] = set()

    for f in files[:200]:
        try:
            txt = f.read_text(encoding="utf-8", errors="ignore")[:2_000_000]
        except OSError:
            continue
        res = analyze_js_text(txt, str(f))
        all_endpoints.update(res["endpoints"])
        all_api_routes.update(res["api_routes"])
        all_params.update(res["parameters"])
        all_sourcemaps.update(res["sourcemap_refs"])
        for k, v in res["auth_touchpoints"].items():
            all_auth[k] = all_auth.get(k, 0) + v
        all_secrets.extend(res["secret_indicators"])
        tools_used.update(res["tools_used"])

    # Partition discovered absolute URLs against program scope if provided
    in_scope_urls: list[str] = []
    out_of_scope_urls: list[dict[str, Any]] = []
    relative_routes: list[str] = []
    for ep in sorted(all_endpoints):
        if ep.startswith(("http://", "https://", "ws://", "wss://")):
            if program is not None:
                verdict = program.validate_asset(ep)
                if verdict["in_scope"]:
                    in_scope_urls.append(ep)
                else:
                    out_of_scope_urls.append({"url": ep, "decision": verdict["decision"], "reason": verdict["reason"]})
            else:
                in_scope_urls.append(ep)
        else:
            relative_routes.append(ep)

    return {
        "analyzed_path": str(target_path),
        "files_scanned": len(files[:200]),
        "tools_used": sorted(tools_used),
        "available_ecosystem_tools": {
            t: bool(shutil.which(t))
            for t in ("jsluice", "xnLinkFinder", "sourcemapper", "getJS", "arjun", "x8", "gf", "gitleaks", "trufflehog")
        },
        "summary": {
            "total_endpoints": len(all_endpoints),
            "api_routes": len(all_api_routes),
            "relative_routes": len(relative_routes),
            "in_scope_absolute_urls": len(in_scope_urls),
            "out_of_scope_absolute_urls": len(out_of_scope_urls),
            "parameters": len(all_params),
            "sourcemap_refs": len(all_sourcemaps),
            "auth_touchpoint_types": len(all_auth),
            "redacted_secret_indicators": len(all_secrets),
        },
        "api_routes": sorted(all_api_routes),
        "relative_routes": relative_routes,
        "in_scope_absolute_urls": in_scope_urls,
        "out_of_scope_absolute_urls": out_of_scope_urls,
        "parameters": sorted(all_params),
        "sourcemap_refs": sorted(all_sourcemaps),
        "auth_touchpoints": dict(sorted(all_auth.items(), key=lambda kv: (-kv[1], kv[0]))),
        "secret_indicators": all_secrets,
        "credential_safety_notice": "All potential secret indicators are SHA-256 redacted. Never test or reuse exposed credentials without explicit authorization.",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="STRIX Dedicated JavaScript & Hidden API Intelligence Engine")
    ap.add_argument("path", help="Local JS file or directory containing downloaded JS bundles / sourcemaps")
    ap.add_argument("--program", default="", help="Optional bug bounty program profile slug for strict scope filtering")
    ap.add_argument("--out", default="", help="Optional output JSON file path")
    args = ap.parse_args()

    prog = None
    if args.program and ProgramProfile is not None:
        prog = ProgramProfile.load(args.program)

    result = analyze_path(Path(args.path).expanduser(), program=prog)
    text = json.dumps(result, indent=2)
    if args.out:
        out_p = Path(args.out).expanduser()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
