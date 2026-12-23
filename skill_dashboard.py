#!/usr/bin/env python3
"""
PROJECT STRIX — Local Skill Management & Knowledge Base Dashboard
(~/.strix/skill_dashboard.py | Port 9095, localhost-only)

Allows authorized local administrators to:
  - Inspect all installed skills, source repos, versions, categories, specialist agents
  - View skill markdown source & security audit status
  - Enable / disable skills safely (without ever touching enterprise/safety.py)
  - Check upstream update availability (read-only)
  - Revalidate all integrations via the QA test suite
  - Simulate contextual skill routing & search the 5,500+ doc Security Knowledge Base
  - View skill lifecycle & verification history
"""

from __future__ import annotations

import gzip
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

STRIX_DIR = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent)))
_SELF_DIR = Path(__file__).resolve().parent
# Ensure cache/telemetry discovery resolves skill_dashboard even when launched as __main__ under systemd
sys.modules.setdefault("skill_dashboard", sys.modules[__name__])
sys.path.insert(0, str(STRIX_DIR))
if _SELF_DIR != STRIX_DIR and (not sys.path or sys.path[0] != str(_SELF_DIR)):
    sys.path.insert(0, str(_SELF_DIR))

import knowledge_base as kb  # noqa: E402
import skill_manager as sm  # noqa: E402
import skill_selector as ss  # noqa: E402
if _SELF_DIR != STRIX_DIR and (not sys.path or sys.path[0] != str(_SELF_DIR)):
    sys.path.insert(0, str(_SELF_DIR))
from nexus.cache_utils import BoundedTTLCache  # noqa: E402
from nexus.observability import LoginGuard, collect_service_health, get_observer, verify_admin_token  # noqa: E402

_COMPRESSIBLE_CT_PREFIXES = (
    "application/json",
    "application/javascript",
    "application/x-javascript",
    "text/javascript",
    "text/css",
    "text/html",
    "text/plain",
    "text/csv",
    "image/svg+xml",
    "application/sarif",
)
_DEFAULT_HTML_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-src 'self' blob:; "
    "worker-src 'self' blob:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'self'"
)


class _SSESafeGZipMiddleware:
    """ASGI Brotli/GZip middleware with bounded static pre-compression cache; strictly bypasses SSE."""

    def __init__(self, asgi_app, minimum_size: int = 512, compresslevel: int = 5) -> None:
        self.app = asgi_app
        self.minimum_size = minimum_size
        self.compresslevel = compresslevel
        self._has_brotli = False
        try:
            import brotli as _br  # type: ignore
            self._brotli = _br
            self._has_brotli = True
        except Exception:
            self._brotli = None
        from collections import OrderedDict
        self._static_cache: OrderedDict[tuple[str, str, int, str], bytes] = OrderedDict()
        self._static_cache_max = 48

    def _compress_cached(self, path: str, etag: str, raw: bytes, enc: str) -> bytes:
        is_static = path.startswith(("/enterprise-ui/", "/api/docs/vendor/", "/visual-brain/"))
        if is_static and len(raw) <= 2_500_000:
            ck = (path, etag, len(raw), enc)
            hit = self._static_cache.get(ck)
            if hit is not None:
                self._static_cache.move_to_end(ck)
                return hit
            comp = self._brotli.compress(raw, quality=5) if (enc == "br" and self._brotli) else gzip.compress(raw, compresslevel=self.compresslevel)
            self._static_cache[ck] = comp
            while len(self._static_cache) > self._static_cache_max:
                self._static_cache.popitem(last=False)
            return comp
        if enc == "br" and self._brotli:
            return self._brotli.compress(raw, quality=5)
        return gzip.compress(raw, compresslevel=self.compresslevel)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path") or "")
        method = str(scope.get("method") or "GET").upper()
        headers = {k.lower(): v for k, v in (scope.get("headers") or [])}
        accept_enc = headers.get(b"accept-encoding", b"").decode("latin-1").lower()
        accept_hdr = headers.get(b"accept", b"").decode("latin-1").lower()
        enc = ""
        if self._has_brotli and "br" in accept_enc:
            enc = "br"
        elif "gzip" in accept_enc:
            enc = "gzip"
        if (
            method == "HEAD"
            or not enc
            or "text/event-stream" in accept_hdr
            or path == "/api/brain/events"
        ):
            await self.app(scope, receive, send)
            return

        started = False
        should_compress = False
        start_message = None
        body_chunks: list[bytes] = []

        async def _send_wrapper(message):
            nonlocal started, should_compress, start_message
            mtype = message.get("type")
            if mtype == "http.response.start":
                status = int(message.get("status", 200))
                raw_hdrs = list(message.get("headers") or [])
                hdr_map = {k.lower(): v for k, v in raw_hdrs}
                ct = hdr_map.get(b"content-type", b"").decode("latin-1").lower().split(";")[0].strip()
                has_enc = b"content-encoding" in hdr_map
                if (
                    not has_enc
                    and status >= 200
                    and status not in (204, 304)
                    and ct != "text/event-stream"
                    and any(ct.startswith(p) for p in _COMPRESSIBLE_CT_PREFIXES)
                ):
                    should_compress = True
                    start_message = message
                    return
                started = True
                await send(message)
                return

            if mtype == "http.response.body" and should_compress:
                chunk = message.get("body", b"") or b""
                if chunk:
                    body_chunks.append(chunk)
                if message.get("more_body", False):
                    return
                full_body = b"".join(body_chunks)
                raw_hdrs = [
                    (k, v)
                    for k, v in (start_message.get("headers") or [])
                    if k.lower() != b"content-length"
                ]
                hdr_map = {k.lower(): v for k, v in raw_hdrs}
                etag_str = hdr_map.get(b"etag", hdr_map.get(b"last-modified", b"")).decode("latin-1")
                out_body = full_body
                if len(full_body) >= self.minimum_size:
                    comp = self._compress_cached(path, etag_str, full_body, enc)
                    if len(comp) < len(full_body):
                        out_body = comp
                        raw_hdrs.append((b"content-encoding", enc.encode("ascii")))
                        if not any(k.lower() == b"vary" for k, _ in raw_hdrs):
                            raw_hdrs.append((b"vary", b"Accept-Encoding"))
                raw_hdrs.append((b"content-length", str(len(out_body)).encode("ascii")))
                start_message["headers"] = raw_hdrs
                started = True
                await send(start_message)
                await send({"type": "http.response.body", "body": out_body, "more_body": False})
                return

            await send(message)

        await self.app(scope, receive, _send_wrapper)


app = FastAPI(title="PROJECT STRIX — Skill Management Dashboard", version="1.0.0")
app.add_middleware(_SSESafeGZipMiddleware, minimum_size=512, compresslevel=5)
_ADMIN_LOGIN_GUARD = LoginGuard(limit=10, window_sec=60.0, lockout_sec=300.0)


@app.middleware("http")
async def _strix_security_headers_middleware(request: Request, call_next):
    """Apply baseline defensive HTTP security headers without weakening stricter route-specific CSP."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    ct = (response.headers.get("content-type") or "").lower()
    if "text/html" in ct:
        response.headers.setdefault("Content-Security-Policy", _DEFAULT_HTML_CSP)
    return response


@app.middleware("http")
async def _strix_admin_auth_middleware(request: Request, call_next):
    """
    Administrative & loopback-CSRF guard middleware:
    - Always rejects cross-origin mutating requests (`POST`/`PUT`/`DELETE`/`PATCH`) whose `Origin`
      header is non-loopback (`CWE-352`), preventing drive-by browser CSRF against localhost `:9095`/`:9096`.
    - When `STRIX_ADMIN_TOKEN` is set: enforces constant-time token check + brute-force `LoginGuard`
      on mutating requests and `/api/admin/*` routes, while keeping `/api/observability/health` open.
    """
    import os as _os
    import urllib.parse as _up_csrf

    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin_hdr = (request.headers.get("origin") or "").strip()
        if origin_hdr:
            if origin_hdr.lower() == "null":
                return JSONResponse(status_code=403, content={"detail": "Cross-origin mutating request blocked (null Origin)"})
            parsed_o = _up_csrf.urlparse(origin_hdr)
            o_host = (parsed_o.hostname or "").strip().lower()
            if o_host not in ("127.0.0.1", "localhost", "::1", "testserver"):
                return JSONResponse(status_code=403, content={"detail": "Cross-origin mutating request blocked (loopback Origin required)"})

    admin_tok = _os.environ.get("STRIX_ADMIN_TOKEN", "").strip()
    if not admin_tok:
        return await call_next(request)
    path = request.url.path
    if request.method in ("GET", "HEAD", "OPTIONS") and not path.startswith("/api/admin"):
        return await call_next(request)
    client_key = (request.client.host if request.client else "unknown") or "unknown"
    provided = request.headers.get("authorization") or request.headers.get("x-strix-admin-token") or ""
    if verify_admin_token(provided, admin_tok):
        _ADMIN_LOGIN_GUARD.reset(client_key)
        return await call_next(request)
    retry_after, allowed = _ADMIN_LOGIN_GUARD.take(client_key)
    if not allowed:
        return JSONResponse(
            status_code=429,
            content={"detail": "Too many failed admin authentication attempts", "retry_after_sec": retry_after},
            headers={"Retry-After": str(max(1, int(retry_after)))},
        )
    return JSONResponse(status_code=401, content={"detail": "Admin authentication required"})


_BOUND_DASHBOARD_PORTS: list[int] = [9195, 9196]


@app.get("/health")
def api_fast_health() -> dict[str, Any]:
    """Lightweight (<5 ms) loopback health check for launcher, dashboard, and Visual Brain."""
    from strix_paths import APP_NAME, APP_PHASE, APP_VERSION, get_active_port

    return {
        "ok": True,
        "status": "healthy",
        "service": "strix-ctf-dashboard-and-brain",
        "edition": f"{APP_NAME} ({APP_VERSION})",
        "phase": APP_PHASE,
        "ports": {
            "router": get_active_port("router"),
            "dashboard": get_active_port("dashboard"),
            "brain": get_active_port("brain"),
            "bound": list(_BOUND_DASHBOARD_PORTS),
        },
    }


@app.get("/api/ctf/overview")
def api_ctf_overview() -> dict[str, Any]:
    """Truthful read-only CTF Operations overview (zero fabricated telemetry)."""
    import sqlite3 as _sq_ctf
    import urllib.request
    from ctf.session_documentation import CTFSessionDocumentationManager
    from ctf.verification_7state import VERIFICATION_STATES_7
    from strix_paths import (
        APP_NAME, APP_PHASE, APP_VERSION, DASHBOARD_NAME, DEFAULT_DESKTOP_ROOT_NAME,
        TECHNICAL_ID, VISUAL_BRAIN_NAME, get_active_port, get_strix_home,
    )

    mgr = CTFSessionDocumentationManager()
    sessions = mgr.list_sessions()
    status_totals = {s: 0 for s in VERIFICATION_STATES_7}
    total_challenges = 0
    for s in sessions:
        total_challenges += int(s.get("challenge_count") or 0)
        for k, v in (s.get("status_counts") or {}).items():
            if k in status_totals:
                status_totals[k] += int(v or 0)

    rp = get_active_port("router")
    router_ok = False
    router_tokens: dict[str, Any] = {}
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{rp}/health", timeout=1.5) as r:
            router_ok = r.status == 200
    except Exception:
        router_ok = False
    if router_ok:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{rp}/tokens", timeout=1.5) as r:
                router_tokens = json.loads(r.read().decode("utf-8", errors="ignore"))
        except Exception:
            router_tokens = {}

    kb_counts = {}
    root = get_strix_home()
    for label, rel in (
        ("strix_kb", "knowledge-base/strix_kb.db"),
        ("strix_ctf_expanded_kb", "knowledge-base/strix_ctf_expanded_kb.db"),
    ):
        dbp = root / rel
        if dbp.is_file():
            try:
                con = _sq_ctf.connect(f"file:{dbp}?mode=ro", uri=True, timeout=2.0)
                try:
                    con.execute("PRAGMA cache_size = -1024")
                    con.execute("PRAGMA temp_store = MEMORY")
                    kb_counts[label] = int(con.execute("SELECT COUNT(*) FROM docs").fetchone()[0])
                finally:
                    con.close()
            except Exception:
                kb_counts[label] = 0
        else:
            kb_counts[label] = 0

    return {
        "ok": True,
        "product_name": APP_NAME,
        "technical_id": TECHNICAL_ID,
        "version": APP_VERSION,
        "desktop_root_name": DEFAULT_DESKTOP_ROOT_NAME,
        "dashboard_name": DASHBOARD_NAME,
        "visual_brain_name": VISUAL_BRAIN_NAME,
        "edition": f"{APP_NAME} ({APP_VERSION})",
        "phase": APP_PHASE,
        "sessions_count": len(sessions),
        "total_challenges": total_challenges,
        "verification_totals": status_totals,
        "verified_flags": status_totals["SOLVED_VERIFIED"] + status_totals["FLAG_FOUND_UNSUBMITTED"],
        "unverified_flags": status_totals["FLAG_UNVERIFIED"],
        "sessions": sessions[:25],
        "knowledge_base_docs": kb_counts,
        "knowledge_base_total": sum(kb_counts.values()),
        "services": {
            "router_port": rp,
            "router_online": router_ok,
            "dashboard_port": get_active_port("dashboard"),
            "brain_port": get_active_port("brain"),
        },
        "token_accounting": router_tokens,
        "active_daemons": 0,
    }


@app.get("/api/ctf/sessions")
def api_ctf_sessions(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    """List recorded operator CTF sessions under Desktop/Strix_Hybrid-CTF_V1/."""
    from nexus.enterprise_p65.auth_guard import enforce_rbac
    from ctf.session_documentation import CTFSessionDocumentationManager

    enforce_rbac(authorization, "reports:read")
    mgr = CTFSessionDocumentationManager()
    sessions = _ctf_mask_payload_deep(mgr.list_sessions())
    return {
        "ok": True,
        "phase_root": str(mgr.phase_root),
        "count": len(sessions) if isinstance(sessions, list) else 0,
        "sessions": sessions if isinstance(sessions, list) else [],
    }


@app.get("/api/ctf/sessions/{session_name}")
def api_ctf_session_detail(session_name: str, authorization: str | None = Header(default=None)) -> dict[str, Any]:
    """Inspect one recorded CTF session with masked flags and hash-chain ledger check."""
    from nexus.enterprise_p65.auth_guard import enforce_rbac
    from ctf.session_documentation import CTFSessionDocumentationManager, resolve_evidence_dir
    from ctf.verification_7state import AppendOnlyVerificationLedger

    enforce_rbac(authorization, "reports:read")
    mgr = CTFSessionDocumentationManager()
    try:
        manifest = mgr.get_session(session_name)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    sdir = mgr.phase_root / str(manifest.get("session_name") or session_name)
    ledger_p = resolve_evidence_dir(sdir) / "verification_ledger.jsonl"
    ledger_status = (
        AppendOnlyVerificationLedger(ledger_p).verify_chain()
        if ledger_p.is_file()
        else {"valid": True, "entries": 0, "head_hash": AppendOnlyVerificationLedger.GENESIS_HASH, "errors": []}
    )
    return {
        "ok": True,
        "session": _ctf_mask_payload_deep(manifest),
        "verification_ledger": _ctf_mask_payload_deep(ledger_status),
    }


@app.get("/api/ctf/sessions/{session_name}/download/{artifact}")
def api_ctf_session_download(session_name: str, artifact: str, authorization: str | None = Header(default=None)):
    """Strictly contained read-only download of a session documentation artifact."""
    from fastapi.responses import FileResponse, Response
    from nexus.enterprise_p65.auth_guard import enforce_rbac
    from nexus.enterprise_p65.rbac_and_audit import redact_text_with_hash_tag
    from ctf.session_documentation import CTFSessionDocumentationManager, _mask_ctf_tokens_in_text, sanitize_identifier

    enforce_rbac(authorization, "reports:read")
    mgr = CTFSessionDocumentationManager()
    try:
        safe_session = sanitize_identifier(session_name, kind="session")
        safe_art = sanitize_identifier(artifact, kind="artifact")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    session_dir = (mgr.phase_root / safe_session).resolve()
    if not session_dir.is_dir() or (mgr.phase_root / safe_session).is_symlink():
        raise HTTPException(status_code=404, detail="Session not found")

    disclosure_mode = "masked"
    try:
        smf = json.loads((session_dir / "session_manifest.json").read_text(encoding="utf-8", errors="ignore"))
        if isinstance(smf, dict) and smf.get("disclosure_mode"):
            disclosure_mode = str(smf["disclosure_mode"]).strip().lower()
    except Exception:
        pass

    search_dirs = [
        session_dir,
        session_dir / "01_Summary_Reports",
        session_dir / "evidence",
        session_dir / "Evidence",
        session_dir / "02_Challenge_Writeups" / "Solved_Verified",
        session_dir / "02_Challenge_Writeups" / "Candidate_Flags",
        session_dir / "02_Challenge_Writeups" / "Unsolved_Or_In_Progress",
    ]
    target = None
    for sd in search_dirs:
        cand = sd / safe_art
        if cand.is_symlink():
            continue
        if not cand.is_file():
            continue
        resolved = cand.resolve()
        if session_dir in resolved.parents and resolved.parent == sd.resolve():
            target = resolved
            break
    if target is None:
        raise HTTPException(status_code=404, detail="Artifact not found")

    media_map = {
        ".pdf": "application/pdf",
        ".html": "text/html; charset=utf-8",
        ".md": "text/markdown; charset=utf-8",
        ".json": "application/json",
        ".txt": "text/plain; charset=utf-8",
    }
    sec_headers = {
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
        "Content-Disposition": f'attachment; filename="{target.name}"',
    }
    suf = target.suffix.lower()
    if disclosure_mode != "authorized_plaintext" and suf in (".md", ".html", ".json", ".txt"):
        raw_txt = target.read_text(encoding="utf-8", errors="replace")
        red_res = redact_text_with_hash_tag(raw_txt)
        red_txt = red_res[0] if isinstance(red_res, tuple) else str(red_res)
        red_txt = _mask_ctf_tokens_in_text(red_txt)
        return Response(
            content=red_txt.encode("utf-8"),
            media_type=media_map.get(suf, "application/octet-stream"),
            headers=sec_headers,
        )
    return FileResponse(
        path=str(target),
        media_type=media_map.get(suf, "application/octet-stream"),
        filename=target.name,
        headers=sec_headers,
    )


@app.get("/api/ctf/inventory-reconciliation")
def api_ctf_inventory_reconciliation() -> dict[str, Any]:
    """Return honest CTF inventory with unique stems alongside total catalog entries and MCP split."""
    from ctf.inventory_reconciler import reconcile_intelligence_inventory
    from nexus.interactive_session_bridge import PERMITTED_CTF_NODE_TOOLS

    recon = reconcile_intelligence_inventory()
    return {
        "ok": True,
        "active_daemons": 0,
        "mcp_policy": {
            "mounted_servers": [
                {"name": "strix-knowledge-base", "registered": 7, "permitted": 7, "restricted": 0},
                {"name": "strix-tool-intelligence", "registered": 4, "permitted": 4, "restricted": 0},
                {"name": "strix-live-intelligence", "registered": 11, "permitted": 11, "restricted": 0},
                {"name": "strix-ctf-intelligence-node", "registered": 56, "permitted": len(PERMITTED_CTF_NODE_TOOLS), "restricted": 56 - len(PERMITTED_CTF_NODE_TOOLS)},
                {"name": "strix-ctf-top100", "registered": 4, "permitted": 4, "restricted": 0},
            ],
            "excluded_enterprise_servers": ["strix-mobile-security", "strix-security-ecosystem-20"],
        },
        "reconciliation": recon,
    }


@app.get("/api/ctf/verification-ledger")
def api_ctf_verification_ledger() -> dict[str, Any]:
    """Verify hash-chained append-only verification ledgers across all recorded CTF sessions."""
    from ctf.session_documentation import CTFSessionDocumentationManager, resolve_evidence_dir
    from ctf.verification_7state import AppendOnlyVerificationLedger

    mgr = CTFSessionDocumentationManager()
    results = []
    all_valid = True
    for s in mgr.list_sessions():
        sname = str(s.get("session_name") or "")
        lp = resolve_evidence_dir(mgr.phase_root / sname) / "verification_ledger.jsonl"
        chk = (
            AppendOnlyVerificationLedger(lp).verify_chain()
            if lp.is_file()
            else {"valid": True, "entries": 0, "head_hash": AppendOnlyVerificationLedger.GENESIS_HASH, "errors": []}
        )
        if not chk["valid"]:
            all_valid = False
        results.append({"session_name": sname, **chk})
    return {"ok": True, "all_chains_valid": all_valid, "sessions": results}




def _ctf_mask_free_text(text: str) -> str:
    if not text:
        return ""
    import re as _re_ctf
    from ctf.verification_7state import mask_flag as _mf
    return _re_ctf.sub(
        r"\b(?:CTF|FLAG|flag|HTB|THM|picoCTF|STRIX)\{[^}\s]{3,160}\}",
        lambda m: _mf(m.group(0)),
        str(text),
    )


def _ctf_mask_payload_deep(obj: Any, _depth: int = 0) -> Any:
    if _depth > 14:
        return obj
    if isinstance(obj, str):
        return _ctf_mask_free_text(obj)
    if isinstance(obj, list):
        return [_ctf_mask_payload_deep(x, _depth + 1) for x in obj]
    if isinstance(obj, dict):
        return {k: _ctf_mask_payload_deep(v, _depth + 1) for k, v in obj.items()}
    return obj


def _ctf_sanitize_workspace_obj(ws: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(ws, dict):
        return ws
    return _ctf_mask_payload_deep(ws)


@app.get("/api/strix/system-status")
def api_strix_system_status() -> dict[str, Any]:
    from ctf import CTFWorkspaceEngine, collect_resource_snapshot
    snap = collect_resource_snapshot()
    eng = CTFWorkspaceEngine()
    snap["workspaces"] = eng.list_workspaces(limit=15)
    active = eng.get_active_workspace()
    snap["active_workspace_id"] = active["workspace_id"] if active else ""
    return snap


@app.post("/api/ctf/workspaces/start")
def api_ctf_workspace_start(payload: dict[str, Any]) -> dict[str, Any]:
    from ctf import CTFWorkspaceEngine
    eng = CTFWorkspaceEngine()
    arts_raw = (payload or {}).get("artifact_paths") or []
    if isinstance(arts_raw, str):
        arts_raw = [x.strip() for x in arts_raw.split(",") if x.strip()]
    ws = eng.start_workspace(
        title=str((payload or {}).get("title") or "Student CTF Challenge"),
        description=str((payload or {}).get("description") or ""),
        category_hint=str((payload or {}).get("category_hint") or (payload or {}).get("category") or ""),
        artifact_paths=[str(a) for a in arts_raw],
        inline_text=str((payload or {}).get("inline_text") or ""),
        inline_filename=str((payload or {}).get("inline_filename") or "challenge_input.txt"),
        target_url=str((payload or {}).get("target_url") or ""),
        flag_prefix=str((payload or {}).get("flag_prefix") or ""),
        expected_flag_sha256=str((payload or {}).get("expected_flag_sha256") or ""),
        authorized=bool((payload or {}).get("authorized", True)),
    )
    return _ctf_sanitize_workspace_obj(ws) or {}


@app.get("/api/ctf/workspaces/{workspace_id}/writeup", response_class=HTMLResponse)
def api_ctf_workspace_writeup(
    workspace_id: str,
    mask_flags: bool = False,
    authorization: str | None = Header(default=None),
) -> HTMLResponse:
    from nexus.enterprise_p65.auth_guard import enforce_rbac
    from nexus.enterprise_p65.rbac_and_audit import redact_text_with_hash_tag
    from ctf import CTFWorkspaceEngine
    from ctf.session_documentation import _mask_ctf_tokens_in_text

    enforce_rbac(authorization, "reports:read")
    eng = CTFWorkspaceEngine()
    ws = eng.load_workspace(workspace_id)
    if not ws:
        raise HTTPException(status_code=404, detail=f"Workspace '{workspace_id}' not found")
    html_raw = str((ws.get("writeup_files") or {}).get("html", "")).strip()
    if not html_raw:
        raise HTTPException(status_code=404, detail="Writeup HTML not found")
    html_p = Path(html_raw)
    if html_p.is_symlink() or not html_p.is_file():
        raise HTTPException(status_code=404, detail="Writeup HTML not found")
    ws_root = Path(str(ws.get("workspace_dir") or eng.base_root)).resolve()
    try:
        html_res = html_p.resolve()
        html_res.relative_to(ws_root)
    except Exception:
        raise HTTPException(status_code=403, detail="Writeup path outside workspace boundary")
    raw_txt = html_res.read_text(encoding="utf-8", errors="replace")
    red_res = redact_text_with_hash_tag(raw_txt)
    red_txt = red_res[0] if isinstance(red_res, tuple) else str(red_res)
    if mask_flags:
        red_txt = _mask_ctf_tokens_in_text(red_txt)
    return HTMLResponse(
        content=red_txt,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
        },
    )


@app.get("/api/brain/ctf")
def api_brain_ctf_state() -> dict[str, Any]:
    from ctf import CTFWorkspaceEngine
    eng = CTFWorkspaceEngine()
    active = _ctf_sanitize_workspace_obj(eng.get_active_workspace())
    ws_list = [_ctf_sanitize_workspace_obj(w) for w in eng.list_workspaces(limit=20)]
    return {
        "ok": True,
        "active_workspace": active,
        "workspaces": ws_list,
    }


@app.get("/api/ctf/evidence-summary")
def api_ctf_evidence_summary() -> dict[str, Any]:
    """Public-safe redacted evidence & telemetry summary (ZERO plaintext flags returned)."""
    from intelligence.enterprise_integration import (
        EnterpriseEvidencePackVault,
        UnifiedCTFTelemetryLedger,
    )
    from intelligence.report_generator import assert_zero_live_secrets
    from strix_paths import get_strix_home

    home_dir = get_strix_home()
    vault = EnterpriseEvidencePackVault(vault_root=home_dir / "logs" / "evidence_runs")
    runs = vault.list_runs()
    tel_summary: dict[str, Any] = {}
    try:
        ledger = UnifiedCTFTelemetryLedger(log_path=home_dir / "logs" / "unified_ctf_telemetry.jsonl")
        tel_summary = ledger.summarize(current_run_id=runs[0]["run_id"] if runs else "")
    except Exception:
        tel_summary = {}

    resp = {
        "redacted_default": True,
        "plaintext_flags_exposed": False,
        "immutable_runs": runs,
        "telemetry": tel_summary,
        "operator_review_endpoint": "/api/admin/ctf/private-evidence",
    }
    assert_zero_live_secrets(json.dumps(resp), context="api_ctf_evidence_summary")
    return resp


@app.get("/api/admin/ctf/private-evidence")
def api_admin_ctf_private_evidence(
    request: Request,
    run_id: str = "",
    reveal: int = 0,
) -> Any:
    """Admin-token-gated operator private evidence review (masked unless ?reveal=1)."""
    from intelligence.enterprise_integration import (
        EnterpriseEvidencePackVault,
        assert_zero_credentials_allow_flags,
        mask_flag_preview,
    )
    from strix_paths import get_strix_home

    import hmac as _hmac_ctf
    admin_tok = _os_dash.environ.get("STRIX_ADMIN_TOKEN", "").strip()
    if not admin_tok:
        return JSONResponse(
            status_code=401,
            content={"detail": "STRIX_ADMIN_TOKEN is not configured; private evidence endpoint is fail-closed."},
        )
    supplied = (request.headers.get("X-STRIX-ADMIN-TOKEN") or "").strip()
    if not supplied or not _hmac_ctf.compare_digest(supplied, admin_tok):
        return JSONResponse(status_code=401, content={"detail": "Admin authentication required"})

    home_dir = get_strix_home()
    vault = EnterpriseEvidencePackVault(vault_root=home_dir / "logs" / "evidence_runs")
    runs = vault.list_runs()
    if not run_id:
        return {"runs": runs, "reveal_active": False}
    try:
        priv = vault.read_private_run(run_id)
    except FileNotFoundError:
        return JSONResponse(status_code=404, content={"detail": f"Evidence run not found: {run_id}"})
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    reveal_on = int(reveal) == 1
    out_records = []
    for rec in (priv.get("records") or []):
        fv = str(rec.get("plaintext_flag") or "")
        item = dict(rec)
        if not reveal_on:
            item["plaintext_flag"] = mask_flag_preview(fv)
            item["masked"] = True
        else:
            item["masked"] = False
        out_records.append(item)
    payload = {
        "run_id": priv.get("run_id", run_id),
        "reveal_active": reveal_on,
        "record_count": len(out_records),
        "records": out_records,
    }
    assert_zero_credentials_allow_flags(json.dumps(payload), context="api_admin_ctf_private_evidence")
    return payload


@app.get("/api/observability/health")
def api_observability_health() -> dict[str, Any]:
    h = collect_service_health()
    try:
        from nexus.visual_brain_telemetry import _LIVE_PROJECTS_CACHE, get_active_sse_connection_count
        h["active_sse_connections"] = get_active_sse_connection_count()
        lp_entries = len(_LIVE_PROJECTS_CACHE)
    except Exception:
        h["active_sse_connections"] = 0
        lp_entries = 0
    try:
        from nexus.knowledge_brain_graph import _GRAPH_CACHE
        gr_entries = len(_GRAPH_CACHE)
    except Exception:
        gr_entries = 0
    try:
        ut_entries = len(_UTIL_ACC_CACHE)
    except Exception:
        ut_entries = 0
    h["runtime_caches"] = {
        "live_projects_cache": {"entries": lp_entries},
        "knowledge_graph_cache": {"entries": gr_entries},
        "utilization_accounting_cache": {"entries": ut_entries},
        "total_cache_entries": lp_entries + gr_entries + ut_entries,
    }
    h["bound_ports"] = list(_BOUND_DASHBOARD_PORTS)
    h["consolidated_single_process"] = len(_BOUND_DASHBOARD_PORTS) >= 2
    return h


@app.get("/api/observability/status")
def api_observability_status() -> dict[str, Any]:
    st = get_observer("strix-dashboard").status_snapshot()
    try:
        from nexus.visual_brain_telemetry import get_active_sse_connection_count
        st["active_sse_connections"] = get_active_sse_connection_count()
    except Exception:
        st["active_sse_connections"] = 0
    st["bound_ports"] = list(_BOUND_DASHBOARD_PORTS)
    st["consolidated_single_process"] = len(_BOUND_DASHBOARD_PORTS) >= 2
    return st


@app.get("/api/observability/metrics", response_class=PlainTextResponse)
def api_observability_metrics() -> str:
    return get_observer("strix-dashboard").render_prometheus_metrics()


@app.get("/api/phase6/component-observability")
def api_phase6_component_observability(force: bool = False) -> dict[str, Any]:
    from nexus.observability import compute_phase6_component_observability
    return compute_phase6_component_observability(STRIX_DIR, force=force)


class ToggleReq(BaseModel):
    enabled: bool


class RouteReq(BaseModel):
    target: str = "https://app.example.local"
    instruction: str


@app.get("/api/overview")
def api_overview() -> dict[str, Any]:
    reg = sm.load_registry()
    skills = reg.get("skills", [])
    updates = {}
    if sm.UPDATES_PATH.is_file():
        updates = json.loads(sm.UPDATES_PATH.read_text(encoding="utf-8"))
    skill_parity: dict[str, Any] = {}
    try:
        from nexus.observability import _probe_skill_parity_status

        skill_parity = _probe_skill_parity_status(STRIX_DIR, True)
    except Exception:
        skill_parity = {}
    return {
        "generated_at": reg.get("generated_at", ""),
        "total_skills": len(skills),
        "external_curated": sum(1 for s in skills if s.get("source_type") == "external_curated"),
        "strix_existing": sum(1 for s in skills if s.get("source_type") == "strix_existing"),
        "enabled_count": sum(1 for s in skills if s.get("enabled", True)),
        "tested_count": sum(1 for s in skills if s.get("test_status") == "Tested"),
        "builtin_skill_inventory": skill_parity,
        "skill_parity": skill_parity,
        "kb_stats": kb.get_stats(),
        "snapshots": sm.list_snapshots(),
        "updates": updates,
        "source_repositories": reg.get("source_repositories", []),
        "skills": skills,
        "history": sm.get_history(30),
    }


@app.get("/api/skills/{skill_id:path}/source")
def api_skill_source(skill_id: str) -> dict[str, Any]:
    reg = sm.load_registry()
    for s in reg.get("skills", []):
        if s.get("skill_id") == skill_id:
            p = Path(s["installation_path"])
            if not p.is_file():
                raise HTTPException(status_code=404, detail="Skill file missing on disk")
            return {"skill": s, "content": p.read_text(encoding="utf-8", errors="ignore")[:25000]}
    raise HTTPException(status_code=404, detail="Skill not found")


@app.post("/api/skills/{skill_id:path}/toggle")
def api_toggle_skill(skill_id: str, body: ToggleReq) -> dict[str, Any]:
    try:
        updated = sm.set_skill_enabled(skill_id, body.enabled)
        return {"status": "ok", "skill": updated}
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/check-updates")
def api_check_updates() -> dict[str, Any]:
    return sm.check_updates()


@app.post("/api/revalidate")
def api_revalidate() -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, str(STRIX_DIR / "test_skills_integration.py")],
        capture_output=True,
        text=True,
        timeout=90,
    )
    sm._log_event("revalidate", {"returncode": proc.returncode})
    return {"returncode": proc.returncode, "output": (proc.stdout + "\n" + proc.stderr)[-4000:]}


@app.post("/api/route")
def api_route(body: RouteReq) -> dict[str, Any]:
    cat = ss.discover_custom_skills(STRIX_DIR / "skills")
    sigs = ss.analyze_targets([body.target])
    ints = ss.analyze_instruction(body.instruction)
    mode, root_sk, sub_sk, _ = ss.select_skills(cat, sigs, ints, body.instruction)
    amap = ss.build_specialist_agent_map(cat, sigs | ints)
    ext_sk = ss.route_extended_anthropic_skills(body.instruction, limit=6)
    return {
        "mode": mode,
        "root_skills": root_sk,
        "subagent_skills": sub_sk,
        "specialist_agent_map": amap,
        "anthropic_818_matched_skills": ext_sk,
    }


@app.get("/api/kb/search")
def api_kb_search(
    q: str = "",
    domain: str = "",
    limit: int = 8,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    from nexus.enterprise_p65.auth_guard import enforce_rbac
    auth_hdr = authorization if isinstance(authorization, str) else None
    enforce_rbac(auth_hdr, "reports:read")
    q_clean = (q or "").strip()
    lim = max(1, min(limit, 25))
    if not q_clean:
        return {"query": "", "total": 0, "results": []}
    merged: list[dict[str, Any]] = list(kb.search_kb(q_clean, domain=domain, limit=lim))
    if len(merged) < lim:
        try:
            from nexus.anthropic_skills_mapper import search_anthropic_cybersec_skills
            for xr in search_anthropic_cybersec_skills(q_clean, domain=domain, limit=max(2, lim - len(merged))):
                if len(merged) >= lim:
                    break
                merged.append({
                    "doc_key": xr["record_id"],
                    "title": xr["title"],
                    "external_id": (xr.get("attck_techniques") or xr.get("cwe_ids") or [xr["slug"]])[0],
                    "domain": xr["domain"],
                    "kind": "burp_ai_agent" if xr["record_id"].startswith("BURPAI:") else "anthropic_cybersec_skill",
                    "source_repo": xr["source_repo"],
                    "source_license": xr["source_license"],
                    "primary_specialist_id": xr["primary_specialist_id"],
                    "methodology_ids": xr["methodology_ids"],
                    "snippet": xr["summary"][:320],
                })
        except Exception:
            pass
    if len(merged) < lim:
        try:
            from nexus.dual_knowledge_brain import DUAL_KB_DB, query_dual_knowledge
            if DUAL_KB_DB.exists():
                dkb = query_dual_knowledge(q_clean, source="all", domain=domain, limit=lim - len(merged), max_context_chars=2400)
                for r in (dkb.get("results") or []):
                    if len(merged) >= lim:
                        break
                    merged.append({
                        "doc_key": r["knowledge_id"],
                        "title": r["normalized_title"],
                        "external_id": (r.get("related_CWE") or r.get("related_ATTCK") or [""])[0],
                        "domain": r.get("security_domain", ""),
                        "source_repo": r["source_id"],
                        "source_license": r.get("source_license", ""),
                        "snippet": r.get("technical_explanation", "")[:320],
                    })
        except Exception:
            pass
    return {"query": q_clean, "total": len(merged), "results": merged[:lim]}


@app.get("/api/tool-health")
def api_tool_health() -> dict[str, Any]:
    from nexus.tool_registry import load_cached_tool_health
    return load_cached_tool_health()


@app.post("/api/tool-health/refresh")
def api_tool_health_refresh() -> dict[str, Any]:
    from nexus.tool_registry import run_toolchain_health_audit
    return run_toolchain_health_audit(persist=True)


class SettingsSaveReq(BaseModel):
    mode: str = "full"
    preset: str = "custom"
    profile_name: str = "Custom"
    selected_ids: list[str]
    project_id: str = ""


class CustomProfileReq(BaseModel):
    name: str
    mode: str = "full"
    selected_ids: list[str]
    description: str = ""


class RenameProfileReq(BaseModel):
    old_name: str
    new_name: str


class DuplicateProfileReq(BaseModel):
    source_name: str
    new_name: str = ""


class SchedulerConfigReq(BaseModel):
    agents_per_methodology: int = 5
    max_concurrency: int = 4
    per_agent_limit: int = 1
    sequential_only: bool = False


class ApprovalPolicyReq(BaseModel):
    routine_non_destructive: bool | None = None
    intrusive_verification: bool | None = None
    state_changing_disruptive: bool | None = None
    non_destructive_authorized_active: bool | None = None
    destructive_or_state_changing: bool | None = None
    methodology_id: str | None = None
    approved: bool | None = None
    profile_name: str | None = None


class ApprovalProfileSaveReq(BaseModel):
    name: str
    routine_non_destructive: bool = False
    intrusive_verification: bool = False
    state_changing_disruptive: bool = False
    description: str = ""


class ApprovalProfileLoadReq(BaseModel):
    name: str


class ApproveEligibleReq(BaseModel):
    include_intrusive: bool = False


class BulkWorkflowReq(BaseModel):
    select_all: bool = True
    approve_eligible: bool = True
    include_intrusive: bool = False
    fix_config: bool = True
    run_local_tests: bool = False


class AuthProfilePathReq(BaseModel):
    profile_path: str


class AuthProfileRegisterReq(BaseModel):
    name: str
    profile_path: str
    activate: bool = True


class AuthProfileActivateReq(BaseModel):
    name: str


class ConfigProfileReq(BaseModel):
    profile_name: str = "standard_web_api"
    authorized_target: str | None = None
    auth_profile_path: str | None = None
    local_source_dir: str | None = None
    container_image: str | None = None
    infra_source_dir: str | None = None


class SubdomainScopeReq(BaseModel):
    allow_all_subdomains: bool | None = None
    included_subdomains: list[str] | str | None = None
    excluded_subdomains: list[str] | str | None = None
    include_host: str | None = None
    exclude_host: str | None = None
    remove_host: str | None = None
    project_id: str = ""


def _resolve_active_store(project_id: str = "", *, read_only: bool = False) -> Any | None:
    from enterprise.state import AssessmentStateStore, list_all_projects
    from nexus.visual_brain_telemetry import _eff_projects_root, _list_projects_with_live_status

    eff_root = _eff_projects_root()
    pid_clean = str(project_id or "").strip()
    if pid_clean and ("/" in pid_clean or "\\" in pid_clean or ".." in pid_clean):
        return None
    if pid_clean:
        fast_cand = eff_root / pid_clean
        if (fast_cand / "state.db").is_file():
            return AssessmentStateStore(fast_cand, read_only=read_only)
        for p in list_all_projects():
            if p.get("project_id") == project_id and p.get("project_dir"):
                return AssessmentStateStore(Path(p["project_dir"]), read_only=read_only)
        return None

    # Default (no explicit project_id): align 100% with Visual Brain live/authoritative project ranking
    # BEFORE falling back to full list_all_projects() directory scan.
    try:
        meta = _list_projects_with_live_status(limit=25)
        for item in meta:
            if item.get("is_live") or not item.get("is_local_test"):
                cand = eff_root / str(item["project_id"])
                if (cand / "state.db").is_file():
                    return AssessmentStateStore(cand, read_only=read_only)
        for item in meta:
            cand = eff_root / str(item["project_id"])
            if (cand / "state.db").is_file():
                return AssessmentStateStore(cand, read_only=read_only)
    except Exception:
        pass

    projs = list_all_projects()
    if projs and projs[0].get("project_dir"):
        return AssessmentStateStore(Path(projs[0]["project_dir"]), read_only=read_only)
    return None


def _call_resolve_active_store(project_id: str = "", *, read_only: bool = False) -> Any | None:
    """Invoke _resolve_active_store while staying compatible with 1-arg monkeypatched resolvers."""
    try:
        return _resolve_active_store(project_id, read_only=read_only)
    except TypeError:
        return _resolve_active_store(project_id)


def _build_target_authority_snapshot(store: Any | None) -> dict[str, Any]:
    """
    Build an authoritative separation between:
      1. Current Run Target (Authoritative — CLI `-t` + immutable runs/<run_id>/scope_manifest.json)
      2. Saved Project Target (Historical / Default Metadata Only — from project.json)
      3. Previously Assessed Targets (History Only — from assessment_runs)
      4. Target Scope Mismatches (Fail-Closed TARGET_SCOPE_MISMATCH audit events)
    """
    if store is None:
        return {
            "available": False,
            "project_id": "",
            "current_run_id": "",
            "current_run_target": "",
            "current_run_origin": "",
            "current_run_status": "",
            "run_manifest_locked": False,
            "run_scope_file": "",
            "manifest_sha256": "",
            "saved_project_target": "",
            "saved_project_domain": "",
            "saved_project_metadata_only": True,
            "saved_project_differs_from_run": False,
            "previously_assessed_targets": [],
            "target_mismatches": [],
            "authority_rule": "CLI `-t` target is the sole authoritative target for each run; saved/historical targets never authorize or receive traffic.",
        }

    from enterprise.safety import canonicalize_target_origin, load_run_scoped_manifest

    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or "")
    saved_target = str(proj.get("seed_url") or proj.get("primary_domain") or "")
    saved_domain = str(proj.get("primary_domain") or "")

    # Read assessment_runs history (newest first)
    runs: list[dict[str, Any]] = []
    try:
        with store._conn() as c:
            rows = c.execute(
                "SELECT run_id, target, mode, run_kind, status, started_at, ended_at "
                "FROM assessment_runs ORDER BY started_at DESC LIMIT 25"
            ).fetchall()
            runs = [dict(r) for r in rows]
    except Exception:
        runs = []

    active_rid = ""
    if hasattr(store, "get_active_run_id"):
        try:
            active_rid = str(store.get_active_run_id() or "")
        except Exception:
            active_rid = ""
    if not active_rid and runs:
        active_rid = str(runs[0].get("run_id") or "")

    current_run_row = next((r for r in runs if str(r.get("run_id") or "") == active_rid), runs[0] if runs else None)
    run_manifest = load_run_scoped_manifest(store.project_dir, active_rid) if active_rid else None
    run_scope_file = str(store.project_dir / "runs" / active_rid / "scope_manifest.json") if active_rid else ""
    run_scope_exists = bool(run_scope_file and Path(run_scope_file).is_file())

    # Authoritative current run target: immutable run manifest FIRST, then assessment_runs.target (NEVER project.json!)
    current_run_target = ""
    if run_manifest is not None:
        current_run_target = str(run_manifest.cli_target or run_manifest.seed_url or "")
    elif current_run_row is not None:
        current_run_target = str(current_run_row.get("target") or "")

    cur_origin = canonicalize_target_origin(current_run_target)["origin"] if current_run_target else ""
    sav_origin = canonicalize_target_origin(saved_target)["origin"] if saved_target else ""
    differs = bool(cur_origin and sav_origin and cur_origin != sav_origin)

    # Historical targets (explicitly tagged history_only=True)
    history_items: list[dict[str, Any]] = []
    seen_hist: set[tuple[str, str]] = set()
    for r in runs:
        rid_i = str(r.get("run_id") or "")
        tgt_i = str(r.get("target") or "")
        if not tgt_i:
            continue
        key = (rid_i, tgt_i)
        if key in seen_hist:
            continue
        seen_hist.add(key)
        history_items.append({
            "run_id": rid_i,
            "target": tgt_i,
            "status": str(r.get("status") or ""),
            "started_at": str(r.get("started_at") or ""),
            "is_current_run": rid_i == active_rid,
            "history_only": rid_i != active_rid,
        })

    # Recent TARGET_SCOPE_MISMATCH events
    mismatches: list[dict[str, Any]] = []
    mm_log = store.project_dir / "logs" / "target_scope_mismatches.jsonl"
    if mm_log.is_file():
        try:
            lines = [ln.strip() for ln in mm_log.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
            for ln in lines[-20:]:
                try:
                    mismatches.append(json.loads(ln))
                except Exception:
                    pass
        except Exception:
            pass

    return {
        "available": True,
        "project_id": pid,
        "current_run_id": active_rid,
        "current_run_target": current_run_target,
        "current_run_origin": cur_origin,
        "current_run_status": str((current_run_row or {}).get("status") or ""),
        "run_manifest_locked": bool(run_manifest is not None and run_scope_exists),
        "run_scope_file": run_scope_file if run_scope_exists else "",
        "manifest_sha256": str(getattr(run_manifest, "manifest_sha256", "") or "") if run_manifest else "",
        "saved_project_target": saved_target,
        "saved_project_domain": saved_domain,
        "saved_project_metadata_only": True,
        "saved_project_differs_from_run": differs,
        "previously_assessed_targets": history_items,
        "target_mismatches": mismatches,
        "authority_rule": "CLI `-t` target is the sole authoritative target for each run; saved/historical targets never authorize or receive traffic.",
    }


@app.get("/api/target-authority")
def api_get_target_authority(project_id: str = "") -> dict[str, Any]:
    """Return authoritative current-run target vs historical saved-project metadata & mismatch audit log."""
    store = _resolve_active_store(project_id)
    return _build_target_authority_snapshot(store)


_SETTINGS_RESP_CACHE = BoundedTTLCache(maxsize=24, ttl_sec=15.0, swr_sec=15.0, name="settings_resp")
_SETTINGS_CACHE_TTL_SEC = 15.0


def _invalidate_settings_cache() -> None:
    _SETTINGS_RESP_CACHE.clear()


@app.get("/api/settings")
def api_get_settings(
    project_id: str = "",
    compact: bool = False,
    offset: int = 0,
    limit: int | None = None,
    include_extended: bool | None = None,
) -> dict[str, Any]:
    from nexus.config_manager import (
        inspect_external_requirements,
        list_approval_profiles,
        list_synthetic_account_profiles,
        load_config,
    )
    from nexus.methodology_selector import (
        ASSESSMENT_MODES,
        CATEGORIES,
        get_live_control_snapshot,
        list_profiles,
        load_scheduler_config,
        resolve_methodology_catalog,
    )
    eff_off = max(0, int(offset or 0))
    eff_lim = None if limit is None else max(0, int(limit))
    base_key = f"{project_id or ''}:{include_extended}"

    def _build_settings_doc() -> dict[str, Any]:
        store = _resolve_active_store(project_id)
        cfg = load_config()
        resolved_cat = resolve_methodology_catalog(store, include_extended=include_extended)
        cat_counts: dict[str, Any] = {}
        try:
            from nexus.methodology_catalog import get_methodology_catalog_counts

            cat_counts = dict(get_methodology_catalog_counts(include_extended=True))
        except Exception:
            cat_counts = {"core": 180, "extended": 48, "mobile_masvs": 36, "cloud_and_sast": 12, "full_runtime": 228}
        cat_counts["active_for_target"] = len(resolved_cat)
        return {
            "modes": ASSESSMENT_MODES,
            "categories": CATEGORIES,
            "catalog": resolved_cat,
            "catalog_counts": cat_counts,
            "profiles": list_profiles(),
            "scheduler": load_scheduler_config(),
            "live": get_live_control_snapshot(store),
            "target_authority": _build_target_authority_snapshot(store),
            "approval_policy": cfg.get("approval_policy") or {},
            "approval_profiles": list_approval_profiles(),
            "auth_profiles": list_synthetic_account_profiles(),
            "subdomain_scope_policy": cfg.get("subdomain_scope_policy") or {},
            "external_requirements": inspect_external_requirements(cfg),
        }

    full_doc = _SETTINGS_RESP_CACHE.get_or_compute(base_key, _build_settings_doc)

    full_cat = list(full_doc.get("catalog") or [])
    if compact and eff_lim is None:
        eff_lim = 0
    sliced_cat = full_cat[eff_off:] if eff_lim is None else full_cat[eff_off : eff_off + eff_lim]
    if compact and sliced_cat:
        sliced_cat = [
            {
                "id": c.get("id"),
                "label": c.get("label"),
                "category": c.get("category"),
                "status": c.get("status"),
                "approval_tier": c.get("approval_tier"),
                "applicable": c.get("applicable", True),
            }
            for c in sliced_cat
        ]
    return {
        **full_doc,
        "catalog": sliced_cat,
        "catalog_total": len(full_cat),
        "catalog_offset": eff_off,
        "catalog_limit": len(sliced_cat),
    }


def _sync_active_store_plan_field(store: Any | None, key: str, value: Any) -> None:
    """Propagate safe web policy/scheduler updates into the active run's methodology_plan & workspace inject."""
    if store is None:
        return
    try:
        plan = store.load_dataset("methodology_plan", {}) or {}
        if isinstance(plan, dict) and plan:
            plan[key] = value
            store.save_dataset("methodology_plan", plan)
        rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
        if rid and hasattr(store, "load_run_dataset") and hasattr(store, "save_run_dataset"):
            rplan = store.load_run_dataset(rid, "methodology_plan", {}) or {}
            if isinstance(rplan, dict) and rplan:
                rplan[key] = value
                store.save_run_dataset(rid, "methodology_plan", rplan)
        if key == "scheduler_config":
            pkg_key = "scheduler_guidance"
        elif key == "approval_policy":
            pkg_key = "approval_policy"
        else:
            pkg_key = ""
        if pkg_key:
            cands = [store.project_dir / "workspace_inject" / "methodology_plan.json"]
            if rid:
                cands.append(store.project_dir / "runs" / rid / "methodology_plan.json")
            for pf in cands:
                if pf.is_file():
                    try:
                        doc = json.loads(pf.read_text(encoding="utf-8"))
                        if isinstance(doc, dict):
                            doc[pkg_key] = value
                            pf.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
                    except Exception:
                        pass
    except Exception:
        pass


@app.post("/api/settings/scheduler")
def api_save_scheduler(body: SchedulerConfigReq, project_id: str = "") -> dict[str, Any]:
    _invalidate_settings_cache()
    from nexus.methodology_selector import save_scheduler_config
    cfg = save_scheduler_config(
        agents_per_methodology=body.agents_per_methodology,
        max_concurrency=body.max_concurrency,
        per_agent_limit=body.per_agent_limit,
        sequential_only=body.sequential_only,
    )
    store = _resolve_active_store(project_id)
    _sync_active_store_plan_field(store, "scheduler_config", cfg)
    return {"ok": True, "scheduler": cfg}


@app.post("/api/settings/save")
def api_save_settings(body: SettingsSaveReq) -> dict[str, Any]:
    _invalidate_settings_cache()
    from nexus.methodology_selector import save_user_defaults
    saved = save_user_defaults(body.selected_ids, preset=body.preset, mode=body.mode, profile_name=body.profile_name)
    return {"ok": True, "saved": saved}


@app.post("/api/settings/apply")
def api_apply_settings(body: SettingsSaveReq) -> dict[str, Any]:
    _invalidate_settings_cache()
    from nexus.methodology_selector import apply_settings_to_active_session, save_user_defaults
    store = _resolve_active_store(body.project_id)
    if store is not None:
        proj = store.load_project() or {}
        allow_intr = bool((proj.get("manifest") or {}).get("allow_intrusive_testing", False))
        plan = apply_settings_to_active_session(
            store, body.selected_ids, mode=body.mode, preset=body.preset,
            profile_name=body.profile_name, allow_intrusive_approved=allow_intr,
        )
        return {"ok": True, "applied_to_project": proj.get("project_id", ""), "plan": plan}
    saved = save_user_defaults(body.selected_ids, preset=body.preset, mode=body.mode, profile_name=body.profile_name)
    return {"ok": True, "applied_to_project": "", "saved": saved}


@app.post("/api/settings/reset")
def api_reset_settings() -> dict[str, Any]:
    _invalidate_settings_cache()
    from nexus.methodology_selector import reset_user_defaults
    return {"ok": True, "defaults": reset_user_defaults()}


@app.post("/api/settings/profiles")
def api_save_profile(body: CustomProfileReq) -> dict[str, Any]:
    _invalidate_settings_cache()
    from nexus.methodology_selector import save_custom_profile
    try:
        entry = save_custom_profile(body.name, body.selected_ids, mode=body.mode, description=body.description)
        return {"ok": True, "name": body.name, "profile": entry}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/api/settings/profiles/{name}")
def api_delete_profile(name: str) -> dict[str, Any]:
    _invalidate_settings_cache()
    from nexus.methodology_selector import delete_custom_profile
    ok = delete_custom_profile(name)
    if not ok:
        raise HTTPException(status_code=404, detail="profile not found")
    return {"ok": True, "deleted": name}


@app.post("/api/settings/profiles/rename")
def api_rename_profile(body: RenameProfileReq) -> dict[str, Any]:
    _invalidate_settings_cache()
    from nexus.methodology_selector import rename_custom_profile
    try:
        entry = rename_custom_profile(body.old_name, body.new_name)
        return {"ok": True, "old_name": body.old_name, "new_name": body.new_name, "profile": entry}
    except (ValueError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/settings/profiles/duplicate")
def api_duplicate_profile(body: DuplicateProfileReq) -> dict[str, Any]:
    _invalidate_settings_cache()
    from nexus.methodology_selector import duplicate_custom_profile
    try:
        new_name, entry = duplicate_custom_profile(body.source_name, body.new_name)
        return {"ok": True, "source_name": body.source_name, "new_name": new_name, "profile": entry}
    except (ValueError, KeyError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/settings/control/{action}")
def api_live_control(action: str, project_id: str = "") -> dict[str, Any]:
    _invalidate_settings_cache()
    from nexus.methodology_selector import trigger_live_control_action
    store = _resolve_active_store(project_id)
    return trigger_live_control_action(action, store=store)


@app.get("/api/readiness")
def api_get_readiness(project_id: str = "") -> dict[str, Any]:
    from nexus.readiness_engine import compute_readiness_snapshot
    store = _resolve_active_store(project_id)
    return compute_readiness_snapshot(store=store, run_local_tests=False, force_toolchain_refresh=False)


@app.post("/api/readiness/check-all")
def api_check_all_readiness(project_id: str = "") -> dict[str, Any]:
    from nexus.readiness_engine import run_full_readiness_audit
    store = _resolve_active_store(project_id)
    return run_full_readiness_audit(store=store)


@app.post("/api/readiness/fix-config")
def api_fix_configuration(project_id: str = "") -> dict[str, Any]:
    from nexus.readiness_engine import run_fix_configuration_and_audit
    store = _resolve_active_store(project_id)
    return run_fix_configuration_and_audit(store=store)


@app.post("/api/readiness/approval-policy")
def api_update_approval_policy(body: ApprovalPolicyReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import list_approval_profiles, update_approval_policy
    from nexus.readiness_engine import compute_readiness_snapshot
    cfg = update_approval_policy(
        routine_non_destructive=body.routine_non_destructive,
        intrusive_verification=body.intrusive_verification,
        state_changing_disruptive=body.state_changing_disruptive,
        non_destructive_authorized_active=body.non_destructive_authorized_active,
        destructive_or_state_changing=body.destructive_or_state_changing,
        methodology_id=body.methodology_id,
        approved=body.approved,
        profile_name=body.profile_name,
    )
    store = _resolve_active_store(project_id)
    _sync_active_store_plan_field(store, "approval_policy", cfg["approval_policy"])
    return {
        "ok": True,
        "approval_policy": cfg["approval_policy"],
        "approval_profiles": list_approval_profiles(),
        "readiness": compute_readiness_snapshot(store=store, persist_report=True),
    }


@app.post("/api/readiness/approve-eligible")
def api_approve_all_eligible(body: ApproveEligibleReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import approve_all_eligible, list_approval_profiles, load_config
    from nexus.readiness_engine import compute_readiness_snapshot
    res = approve_all_eligible(include_intrusive=body.include_intrusive)
    store = _resolve_active_store(project_id)
    _sync_active_store_plan_field(store, "approval_policy", (load_config().get("approval_policy") or {}))
    return {
        "ok": True,
        "approval_result": res,
        "approval_profiles": list_approval_profiles(),
        "readiness": compute_readiness_snapshot(store=store, persist_report=True),
    }


@app.post("/api/readiness/bulk-workflow")
def api_bulk_readiness_workflow(body: BulkWorkflowReq, project_id: str = "") -> dict[str, Any]:
    from nexus.readiness_engine import run_bulk_readiness_workflow
    store = _resolve_active_store(project_id)
    res = run_bulk_readiness_workflow(
        store=store,
        select_all=body.select_all,
        approve_eligible=body.approve_eligible,
        include_intrusive=body.include_intrusive,
        fix_config=body.fix_config,
        run_local_tests=body.run_local_tests,
    )
    return {"ok": True, **res}


@app.get("/api/approval-profiles")
def api_list_approval_profiles() -> dict[str, Any]:
    from nexus.config_manager import list_approval_profiles
    return list_approval_profiles()


@app.post("/api/approval-profiles")
def api_save_approval_profile(body: ApprovalProfileSaveReq) -> dict[str, Any]:
    from nexus.config_manager import list_approval_profiles, save_approval_profile
    try:
        entry = save_approval_profile(
            body.name,
            routine_non_destructive=body.routine_non_destructive,
            intrusive_verification=body.intrusive_verification,
            state_changing_disruptive=body.state_changing_disruptive,
            description=body.description,
        )
        return {"ok": True, "profile": entry, "approval_profiles": list_approval_profiles()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/approval-profiles/load")
def api_load_approval_profile(body: ApprovalProfileLoadReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import list_approval_profiles, load_approval_profile
    from nexus.readiness_engine import compute_readiness_snapshot
    try:
        cfg = load_approval_profile(body.name)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    store = _resolve_active_store(project_id)
    _sync_active_store_plan_field(store, "approval_policy", cfg["approval_policy"])
    return {
        "ok": True,
        "approval_policy": cfg["approval_policy"],
        "approval_profiles": list_approval_profiles(),
        "readiness": compute_readiness_snapshot(store=store, persist_report=True),
    }


@app.delete("/api/approval-profiles/{name}")
def api_delete_approval_profile(name: str) -> dict[str, Any]:
    from nexus.config_manager import delete_approval_profile, list_approval_profiles
    ok = delete_approval_profile(name)
    if not ok:
        raise HTTPException(status_code=404, detail="approval profile not found")
    return {"ok": True, "deleted": name, "approval_profiles": list_approval_profiles()}


@app.get("/api/auth-profiles")
def api_list_auth_profiles() -> dict[str, Any]:
    from nexus.config_manager import (
        inspect_external_requirements,
        list_synthetic_account_profiles,
        load_config,
    )
    cfg = load_config()
    return {
        **list_synthetic_account_profiles(),
        "external_requirements": inspect_external_requirements(cfg),
    }


@app.post("/api/auth-profiles/validate")
def api_validate_auth_profile(body: AuthProfilePathReq) -> dict[str, Any]:
    from nexus.config_manager import validate_auth_profile_with_manager
    return validate_auth_profile_with_manager(body.profile_path)


@app.post("/api/auth-profiles/register")
def api_register_auth_profile(body: AuthProfileRegisterReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import (
        list_synthetic_account_profiles,
        register_synthetic_account_profile,
    )
    from nexus.readiness_engine import compute_readiness_snapshot
    try:
        entry = register_synthetic_account_profile(body.name, body.profile_path, activate=body.activate)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    store = _resolve_active_store(project_id)
    return {
        "ok": True,
        "profile": entry,
        "auth_profiles": list_synthetic_account_profiles(),
        "readiness": compute_readiness_snapshot(store=store, persist_report=True),
    }


@app.post("/api/auth-profiles/activate")
def api_activate_auth_profile(body: AuthProfileActivateReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import (
        activate_synthetic_account_profile,
        list_synthetic_account_profiles,
    )
    from nexus.readiness_engine import compute_readiness_snapshot
    try:
        res = activate_synthetic_account_profile(body.name)
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    store = _resolve_active_store(project_id)
    return {
        "ok": True,
        "activated": res,
        "auth_profiles": list_synthetic_account_profiles(),
        "readiness": compute_readiness_snapshot(store=store, persist_report=True),
    }


@app.post("/api/readiness/config-profile")
def api_apply_config_profile(body: ConfigProfileReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import apply_config_profile
    from nexus.readiness_engine import compute_readiness_snapshot
    cfg = apply_config_profile(
        body.profile_name,
        authorized_target=body.authorized_target,
        auth_profile_path=body.auth_profile_path,
        local_source_dir=body.local_source_dir,
        container_image=body.container_image,
        infra_source_dir=body.infra_source_dir,
    )
    store = _resolve_active_store(project_id)
    _sync_active_store_plan_field(store, "approval_policy", cfg["approval_policy"])
    _sync_active_store_plan_field(store, "scheduler_config", cfg["execution"])
    return {"ok": True, "config": cfg, "readiness": compute_readiness_snapshot(store=store, persist_report=True)}


@app.get("/api/scope/active")
def api_get_active_scope(project_id: str = "", run_id: str = "") -> dict[str, Any]:
    from enterprise.safety import load_run_scoped_manifest
    try:
        store = _resolve_active_store(project_id)
    except Exception:
        store = None
    if store is None:
        return {"available": False, "error": "no_active_project"}
    rid = str(run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "") or "").strip()
    m = load_run_scoped_manifest(store.project_dir, rid) if rid else None
    if m is None:
        proj = store.load_project() or {}
        md = proj.get("manifest") or {}
        return {"available": bool(md), "project_id": store.project_dir.name, "run_id": rid, "manifest": md}
    return {
        "available": True,
        "project_id": m.project_id,
        "run_id": rid,
        "scope_version": int(getattr(m, "scope_version", 1)),
        "passive_discovery_allowed": bool(getattr(m, "passive_discovery_allowed", True)),
        "authorized_subdomains": list(m.authorized_subdomains or []),
        "excluded_assets": list(m.excluded_assets or []),
        "scope_update_history": list(getattr(m, "scope_update_history", []) or []),
        "manifest_sha256": m.manifest_sha256,
    }


@app.post("/api/scope/update")
def api_update_active_scope(request: Request, payload: dict[str, Any], project_id: str = "") -> dict[str, Any]:
    from enterprise.safety import apply_authenticated_scope_update
    from nexus.config_manager import get_local_operator_identity
    pid = str(payload.get("project_id") or project_id or "").strip()
    store = _resolve_active_store(pid)
    if store is None:
        raise HTTPException(status_code=404, detail="No active project found for scope update.")
    rid = str(payload.get("run_id") or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "") or "").strip()
    if not rid:
        raise HTTPException(status_code=400, detail="run_id is required for mid-run scope update.")
    # Distinguish verified admin-token auth (enforced by _strix_admin_auth_middleware when STRIX_ADMIN_TOKEN is set)
    # from unauthenticated local-workstation pass-through and client-supplied actor identity claims.
    import os as _os
    admin_tok_configured = bool(_os.environ.get("STRIX_ADMIN_TOKEN", "").strip())
    claimed_actor = str(payload.get("actor") or "").strip()
    eff_actor = claimed_actor or get_local_operator_identity()
    identity_provenance = (
        "admin_token_authenticated_with_client_actor_claim"
        if (admin_tok_configured and claimed_actor)
        else ("admin_token_authenticated_host_operator" if admin_tok_configured else "local_unauthenticated_workstation_claim")
    )
    eff_channel = "authenticated_dashboard" if admin_tok_configured else "local_dashboard_unauthenticated"
    res = apply_authenticated_scope_update(
        store.project_dir,
        rid,
        actor=eff_actor,
        reason=str(payload.get("reason") or "").strip(),
        add_subdomains=[str(x) for x in (payload.get("add_subdomains") or []) if str(x).strip()],
        remove_subdomains=[str(x) for x in (payload.get("remove_subdomains") or []) if str(x).strip()],
        add_excluded_assets=[str(x) for x in (payload.get("add_excluded_assets") or []) if str(x).strip()],
        set_passive_discovery_allowed=payload.get("passive_discovery_allowed"),
        authenticated_host_channel=True,
        source_channel=eff_channel,
        override_exclusion=bool(payload.get("override_exclusion", False)),
        explicit_override_reason=str(payload.get("explicit_override_reason") or "").strip(),
        allow_third_party_explicit=bool(payload.get("allow_third_party_explicit", False)),
    )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res)
    res["admin_token_authenticated"] = admin_tok_configured
    res["claimed_actor"] = claimed_actor
    res["actor_identity_provenance"] = identity_provenance
    res["source_channel"] = eff_channel
    return res


@app.get("/api/subdomain-scope")
def api_get_subdomain_scope(project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import load_config
    cfg = load_config()
    sp = dict(cfg.get("subdomain_scope_policy") or {})
    store = _resolve_active_store(project_id)
    manifest_meta: dict[str, Any] = {}
    if store is not None:
        proj = store.load_project() or {}
        m = proj.get("manifest") or {}
        manifest_meta = {
            "project_id": proj.get("project_id", ""),
            "primary_domain": m.get("primary_domain") or proj.get("primary_domain", ""),
            "authorized_subdomains": list(m.get("authorized_subdomains") or []),
            "excluded_assets": list(m.get("excluded_assets") or []),
        }
    return {"subdomain_scope_policy": sp, "project_scope": manifest_meta}


@app.post("/api/subdomain-scope")
def api_save_subdomain_scope(body: SubdomainScopeReq, project_id: str = "") -> dict[str, Any]:
    from nexus.config_manager import (
        apply_subdomain_scope_policy_to_store,
        update_subdomain_scope_policy,
    )
    cfg = update_subdomain_scope_policy(
        allow_all_subdomains=body.allow_all_subdomains,
        included_subdomains=body.included_subdomains,
        excluded_subdomains=body.excluded_subdomains,
        include_host=body.include_host,
        exclude_host=body.exclude_host,
        remove_host=body.remove_host,
    )
    eff_pid = body.project_id or project_id
    store = _resolve_active_store(eff_pid)
    applied = apply_subdomain_scope_policy_to_store(store, policy=cfg.get("subdomain_scope_policy"))
    return {
        "ok": True,
        "subdomain_scope_policy": cfg.get("subdomain_scope_policy") or {},
        "applied": applied,
        "active_run_manifest_immutable": True,
        "note": "Updated project/default metadata only; active run immutable runs/<run_id>/scope_manifest.json is never modified.",
    }


@app.get("/api/subdomains")
def api_list_subdomains(
    project_id: str = "",
    scope_status: str = "",
    live_status: str = "",
    q: str = "",
) -> dict[str, Any]:
    from enterprise.state import list_all_projects
    from nexus.subdomain_assessment import summarize_subdomain_inventory

    all_projs = [
        {
            "project_id": p.get("project_id", ""),
            "primary_domain": p.get("primary_domain", ""),
            "seed_url": p.get("seed_url", ""),
        }
        for p in list_all_projects()
    ]
    try:
        store = _resolve_active_store(project_id)
    except Exception:
        store = None
    if store is None:
        return {
            "project_id": "",
            "root_domain": "",
            "projects": all_projs,
            "summary": summarize_subdomain_inventory([]),
            "subdomains": [],
        }

    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or "")
    root_domain = str(proj.get("primary_domain") or "")
    assets = store.get_subdomain_assets(project_id=pid) if hasattr(store, "get_subdomain_assets") else []
    if not assets:
        sub_ds = store.load_dataset("subdomain_assessment", {}) or {}
        assets = list(sub_ds.get("subdomains") or sub_ds.get("assets") or [])
    if not assets:
        p02 = store.load_dataset("p02_recon", {}) or {}
        assets = [dict(s) for s in (p02.get("subdomain_inventory") or []) if isinstance(s, dict)]

    summary = summarize_subdomain_inventory(assets)
    sc_f = scope_status.strip().lower()
    lv_f = live_status.strip().lower()
    q_f = q.strip().lower()

    filtered: list[dict[str, Any]] = []
    for a in assets:
        if sc_f and str(a.get("scope_status") or "").lower() != sc_f:
            continue
        if lv_f and str(a.get("live_status") or "").lower() != lv_f:
            continue
        if q_f:
            hay = " ".join([
                str(a.get("hostname") or ""),
                str(a.get("scope_status") or ""),
                str(a.get("scope_reason") or ""),
                str(a.get("live_status") or ""),
                str(a.get("assessment_status") or ""),
                " ".join(a.get("technologies") or []),
                " ".join(a.get("ip_addresses") or []),
                " ".join(a.get("methodologies_executed") or []),
                " ".join(a.get("recommended_methodologies") or []),
            ]).lower()
            if q_f not in hay:
                continue
        filtered.append(a)

    from nexus.config_manager import load_config as _load_cfg_sub
    _sp = dict((_load_cfg_sub().get("subdomain_scope_policy") or {}))
    return {
        "project_id": pid,
        "root_domain": root_domain,
        "projects": all_projs,
        "subdomain_scope_policy": _sp,
        "authorized_subdomains": list((proj.get("manifest") or {}).get("authorized_subdomains") or []),
        "excluded_assets": list((proj.get("manifest") or {}).get("excluded_assets") or []),
        "summary": summary,
        "subdomains": filtered,
    }


@app.get("/api/findings")
def api_list_findings(
    project_id: str = "",
    root_domain: str = "",
    subdomain: str = "",
    severity: str = "",
    validation_state: str = "",
    methodology: str = "",
    q: str = "",
    include_false_positives: bool = False,
    limit: int = 0,
    offset: int = 0,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    from enterprise.safety import normalize_host
    from nexus.enterprise_p65.auth_guard import check_project_scope, enforce_rbac

    auth_hdr = authorization if isinstance(authorization, str) else None
    sess = enforce_rbac(auth_hdr, "reports:read", target_project=project_id)

    try:
        store = _resolve_active_store(project_id)
    except Exception:
        store = None
    if store is None:
        if str(project_id or "").strip().startswith("CTF:"):
            from nexus.visual_brain_telemetry import build_findings_view
            fv_ctf = build_findings_view(str(project_id).strip(), limit=1000)
            ctf_rows = []
            for f in (fv_ctf.get("findings") or []):
                is_v = bool(f.get("independent_verified"))
                lbl = "Confirmed" if is_v else ("False Positive" if str(f.get("verification_state_8")) == "false_positive" else "Not_Verified")
                ctf_rows.append({
                    "id": str(f.get("finding_id") or ""),
                    "finding_id": str(f.get("finding_id") or ""),
                    "title": str(f.get("title") or ""),
                    "severity": str(f.get("severity") or "info").lower(),
                    "cwe": str(f.get("cwe") or "CTF-FLAG"),
                    "endpoint": str(f.get("endpoint") or ""),
                    "affected_url": str(f.get("endpoint") or ""),
                    "validation_status": lbl,
                    "classification": lbl,
                    "verification_state_8": str(f.get("verification_state_8") or ("verified" if is_v else "not_verified")),
                    "independent_verified": is_v,
                    "verified_by": str(f.get("verified_by") or ""),
                    "description": str(f.get("description") or ""),
                    "poc_description": str(f.get("reproduction") or ""),
                    "evidence": str(f.get("evidence_full") or f.get("evidence_preview") or ""),
                    "agent_name": str(f.get("original_agent") or ""),
                })
            conf_cnt = sum(1 for r in ctf_rows if r["independent_verified"])
            fp_cnt = sum(1 for r in ctf_rows if r["validation_status"] == "False Positive")
            return {
                "project_id": str(fv_ctf.get("project_id") or project_id),
                "root_domain": str(project_id).strip(),
                "summary": {
                    "total": len(ctf_rows),
                    "confirmed": conf_cnt,
                    "likely": 0,
                    "unverified": max(0, len(ctf_rows) - conf_cnt - fp_cnt),
                    "not_confirmed": max(0, len(ctf_rows) - conf_cnt - fp_cnt),
                    "inconclusive": 0,
                    "false_positive": fp_cnt,
                    "verification_states_8_counts": dict(fv_ctf.get("verification_states_8_counts") or {}),
                },
                "facets": {"root_domains": [], "subdomains": [], "severities": ["high", "info"], "validation_states": ["Confirmed", "Not_Verified"], "methodologies": []},
                "findings": ctf_rows if include_false_positives else [r for r in ctf_rows if r["validation_status"] != "False Positive"],
                "false_positives": [r for r in ctf_rows if r["validation_status"] == "False Positive"],
            }
        return {
            "project_id": "",
            "root_domain": "",
            "summary": {"total": 0, "confirmed": 0, "likely": 0, "unverified": 0, "not_confirmed": 0, "inconclusive": 0, "false_positive": 0},
            "facets": {"root_domains": [], "subdomains": [], "severities": [], "validation_states": [], "methodologies": []},
            "findings": [],
            "false_positives": [],
        }

    try:
        proj = store.load_project() or {}
        pid = str(proj.get("project_id") or "")
        check_project_scope(sess, pid)
        proj_root = str(proj.get("primary_domain") or "").lower()
        rid_active = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
        p08 = store.load_dataset("p08_validated_findings", {}) or {}
    except HTTPException:
        raise
    except Exception:
        return {
            "project_id": project_id,
            "root_domain": "",
            "summary": {"total": 0, "confirmed": 0, "likely": 0, "unverified": 0, "not_confirmed": 0, "inconclusive": 0, "false_positive": 0},
            "facets": {"root_domains": [], "subdomains": [], "severities": [], "validation_states": [], "methodologies": []},
            "findings": [],
            "false_positives": [],
        }
    raw_all = list(p08.get("all_findings") or [])
    if not raw_all:
        raw_all = (
            list(p08.get("confirmed") or [])
            + list(p08.get("awaiting_verification") or [])
            + list(p08.get("likely") or [])
            + list(p08.get("unverified") or [])
            + list(p08.get("not_confirmed") or [])
            + list(p08.get("inconclusive") or [])
            + list(p08.get("false_positives") or [])
        )

    # Live merge: include newly discovered findings from any actively running native agent
    # and apply live verification decisions (real findings stay; false positives are removed
    # from active findings and archived with a FALSE POSITIVE comment document).
    live_decisions: dict[str, dict[str, Any]] = {}
    try:
        import importlib as _sd_imlib
        import nexus.finding_accuracy as _sd_fa_mod
        import nexus.live_finding_lifecycle as _sd_lfl_mod
        # Mtime-aware hot-reload so long-running dashboard servers automatically pick up updated AG-12 gate logic without restart
        for _mod_ref in (_sd_fa_mod, _sd_lfl_mod):
            _mfile = getattr(_mod_ref, "__file__", "") or ""
            if _mfile and Path(_mfile).is_file():
                _disk_mt = Path(_mfile).stat().st_mtime
                if getattr(_mod_ref, "_STRIX_LOADED_MTIME", _disk_mt) < _disk_mt:
                    _sd_imlib.reload(_mod_ref)
                setattr(_mod_ref, "_STRIX_LOADED_MTIME", _disk_mt)
        from nexus.live_finding_lifecycle import (
            _match_decision,
            _safe_filename,
            find_active_native_run_dir_for_project,
            load_verification_decisions,
        )
        live_decisions = load_verification_decisions(Path(store.project_dir), rid_active)
        live_queue_by_id: dict[str, dict[str, Any]] = {}
        _lq_p = Path(store.project_dir) / "phases" / "live_verification_queue.json"
        if _lq_p.is_file():
            try:
                _lq_doc = json.loads(_lq_p.read_text(encoding="utf-8", errors="ignore"))
                if not rid_active or not _lq_doc.get("run_id") or str(_lq_doc.get("run_id")) == str(rid_active):
                    for _qi in (_lq_doc.get("items") or []):
                        if isinstance(_qi, dict) and _qi.get("finding_id"):
                            live_queue_by_id[str(_qi["finding_id"])] = _qi
            except Exception:
                pass
        if not raw_all and rid_active and hasattr(store, "get_run_findings"):
            for _rf_d in (store.get_run_findings(rid_active) or []):
                if isinstance(_rf_d, dict):
                    _raw_sub = _rf_d.get("raw") if isinstance(_rf_d.get("raw"), dict) else {}
                    _m_rf = {**_raw_sub, **_rf_d}
                    _m_rf["id"] = str(_rf_d.get("finding_id") or _raw_sub.get("id") or "")
                    raw_all.append(_m_rf)
        seen_live_ids = {str(x.get("id") or x.get("finding_id") or "").strip() for x in raw_all if isinstance(x, dict)}
        active_rd = find_active_native_run_dir_for_project(Path(store.project_dir), rid_active)
        if active_rd and (active_rd / "vulnerabilities.json").is_file():
            try:
                live_raw = json.loads((active_rd / "vulnerabilities.json").read_text(encoding="utf-8", errors="ignore"))
                if isinstance(live_raw, dict):
                    live_raw = live_raw.get("vulnerabilities") or live_raw.get("findings") or []
                for lv in (live_raw or []):
                    if not isinstance(lv, dict):
                        continue
                    lid = str(lv.get("id") or lv.get("finding_id") or "").strip()
                    if lid and lid not in seen_live_ids:
                        seen_live_ids.add(lid)
                        lv_copy = dict(lv)
                        lv_copy.setdefault("classification", "Unverified")
                        lv_copy["live_from_running_agent"] = True
                        raw_all.append(lv_copy)
            except Exception:
                pass
    except Exception:
        _match_decision = None  # type: ignore
        _safe_filename = None  # type: ignore

    _prefetched_ev_by_key: dict[str, list[dict[str, Any]]] | None = None
    _can_prefetch_ev = False
    if raw_all and store is not None and hasattr(store, "_conn"):
        try:
            from enterprise.state import AssessmentStateStore as _RealSS_pf
            _can_prefetch_ev = type(store).get_evidence is _RealSS_pf.get_evidence
        except Exception:
            _can_prefetch_ev = False
    if _can_prefetch_ev:
        try:
            with store._conn() as _pf_c:
                _pf_tabs = {str(r[0]) for r in _pf_c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "evidence_records" in _pf_tabs:
                    _ev_idx: dict[str, list[dict[str, Any]]] = {}
                    _ev_q = (
                        "SELECT evidence_id, project_id, finding_id, file_path, sha256, run_id, timestamp FROM evidence_records WHERE run_id=?"
                        if rid_active else
                        "SELECT evidence_id, project_id, finding_id, file_path, sha256, run_id, timestamp FROM evidence_records"
                    )
                    for _er in _pf_c.execute(_ev_q, (rid_active,) if rid_active else ()).fetchall():
                        _ed = dict(_er)
                        for _k in (_ed.get("finding_id"), _ed.get("evidence_id"), _ed.get("file_path")):
                            _ks = str(_k or "").strip()
                            if _ks:
                                _ev_idx.setdefault(_ks, []).append(_ed)
                    _prefetched_ev_by_key = _ev_idx
        except Exception:
            _prefetched_ev_by_key = None

    normalized: list[dict[str, Any]] = []
    for item in raw_all:
        if not isinstance(item, dict):
            continue
        f = dict(item)
        tgt = str(f.get("affected_url") or f.get("target") or f.get("affected_asset") or "")
        h_n, r_n, _ = normalize_host(tgt) if tgt else ("", proj_root, "")
        f.setdefault("root_domain", r_n or proj_root)
        f.setdefault("subdomain", f.get("affected_host") or h_n or proj_root)
        f.setdefault("affected_host", f["subdomain"])
        f.setdefault("affected_url", tgt or proj.get("seed_url") or "")
        f.setdefault("validation_status", f.get("classification") or "Unverified")
        # Overlay live AG-12 / validation verdict immediately (NEVER show unsealed rows as Confirmed!)
        if live_decisions and _match_decision is not None:
            dec = _match_decision(f, live_decisions)
            if dec:
                if dec.get("status") == "FALSE_POSITIVE":
                    f["validation_status"] = "False Positive"
                    f["classification"] = "False Positive"
                    f["false_positive_comment"] = dec.get("comment") or ""
                    f["verified_by"] = dec.get("verified_by") or ""
                    if _safe_filename is not None:
                        _fid_s = _safe_filename(str(f.get("id") or f.get("finding_id") or "finding"))
                        _fp_p = Path(store.project_dir) / "false_positives" / f"{_fid_s}.md"
                        if _fp_p.is_file():
                            f["false_positive_doc_path"] = str(_fp_p)
                elif dec.get("status") == "CONFIRMED":
                    f["validation_status"] = "Confirmed"
                    f["classification"] = "Confirmed"
                    if dec.get("verified_by"):
                        f["verified_by"] = dec["verified_by"]
                elif dec.get("status") in ("HISTORICAL_UNSEALED", "AWAITING_VERIFICATION", "PENDING"):
                    f["validation_status"] = "Awaiting_Verification"
                    f["classification"] = str(dec.get("raw_state") or "Awaiting_Verification")
                    f["ag12_gate_note"] = str(dec.get("comment") or "Requires AG-12 independent verification seal before Confirmed.")
        _fid_q = str(f.get("id") or f.get("finding_id") or "").strip()
        _qi_m = live_queue_by_id.get(_fid_q) if "live_queue_by_id" in locals() else None
        _cur_vs_low = str(f.get("validation_status") or "").strip().lower()
        if _qi_m and _cur_vs_low not in ("confirmed", "false positive"):
            _qst = str(_qi_m.get("live_state") or "").upper()
            if _qst == "POLICY_BLOCKED_OUT_OF_SCOPE":
                f["validation_status"] = "Blocked"
                f["classification"] = "Blocked"
                f["verification_state"] = "blocked"
                f["verified_by"] = str(_qi_m.get("verified_by") or "STRIX Scope & Policy Guard")
                f["ag12_gate_note"] = str(_qi_m.get("reason") or "")
            elif _qst == "INCONCLUSIVE":
                f["validation_status"] = "Inconclusive"
                f["classification"] = "Inconclusive"
                f["verification_state"] = "inconclusive"
                if _qi_m.get("verified_by"):
                    f["verified_by"] = str(_qi_m["verified_by"])
                f["ag12_gate_note"] = str(_qi_m.get("reason") or "")
            elif _qst == "AWAITING_INDEPENDENT_AG12" and _cur_vs_low not in ("inconclusive", "not confirmed", "blocked"):
                if _cur_vs_low != "awaiting_verification":
                    f["_overlaid_awaiting_ag12"] = True
                f["validation_status"] = "Awaiting_Verification"
                f["classification"] = "Awaiting_Verification"
                f["verification_state"] = "awaiting_verification"
                f["ag12_gate_note"] = str(_qi_m.get("reason") or "")
        elif str(f.get("classification") or "").strip().upper() == "BLOCKED":
            f["validation_status"] = "Blocked"
            f["classification"] = "Blocked"
            f["verification_state"] = "blocked"
        elif str(f.get("classification") or "").strip().upper() == "INCONCLUSIVE":
            f["validation_status"] = "Inconclusive"
            f["classification"] = "Inconclusive"
            f["verification_state"] = "inconclusive"
        if str(f.get("validation_status") or "").strip().lower() == "confirmed":
            try:
                from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _dash_gate
                _pf_rows = None
                if _prefetched_ev_by_key is not None:
                    _fid_pf = str(f.get("finding_id") or f.get("id") or "").strip()
                    _keys_pf = [_fid_pf] + [str(x).strip() for x in (list(f.get("evidence_refs") or []) + list(f.get("evidence_references") or []) + list(f.get("evidence_ids") or []) + ([f["evidence_id"]] if f.get("evidence_id") else []) + ([f["evidence_ref"]] if f.get("evidence_ref") else [])) if str(x).strip()]
                    _seen_ev_pf: set[str] = set()
                    _pf_rows = []
                    for _kp in _keys_pf:
                        for _er_pf in _prefetched_ev_by_key.get(_kp, ()):
                            _ekey = f"{_er_pf.get('evidence_id')}|{_er_pf.get('file_path')}|{_er_pf.get('finding_id')}"
                            if _ekey not in _seen_ev_pf:
                                _seen_ev_pf.add(_ekey)
                                _pf_rows.append(_er_pf)
                _dg = _dash_gate(f, store=store, project_id=pid, run_id=rid_active, historical_record=True, prefetched_evidence_rows=_pf_rows)
                if not _dg["allowed_confirmed"]:
                    f["validation_status"] = "Awaiting_Verification"
                    f["classification"] = _dg["authoritative_state"]
                    f["ag12_gate_note"] = _dg["verification_provenance"].get("limitations", "")
            except Exception:
                f["validation_status"] = "Awaiting_Verification"
        f.setdefault("discovery_methodology", f.get("methodology_id") or "unmapped")
        f.setdefault("verification_methodology", f.get("methodology_id") or "unmapped")
        f.setdefault("vulnerability_category", f.get("finding_class") or "Security Control Weakness")
        f.setdefault("parameter", "")
        f.setdefault("cve", "")
        normalized.append(f)

    # Phase 6.1 AG-12 Alignment: reconcile closed-run states, canonical deduplication, and 8-state metadata with :9096
    raw_findings_total = len(normalized)
    dup_suppressed_cnt = 0
    canon_8_counts_sd: dict[str, int] = {}
    data_freshness_sd: dict[str, Any] = {}
    try:
        from nexus.finding_accuracy import (
            CANONICAL_VERIFICATION_STATES_8,
            IndependentVerificationGuard,
            map_to_canonical_verification_state_8,
        )
        canon_8_counts_sd = {s: 0 for s in CANONICAL_VERIFICATION_STATES_8}
        _run_ctx_sd = store.get_run_lifecycle_context(rid_active) if (rid_active and hasattr(store, "get_run_lifecycle_context")) else {"is_live": True, "terminal_kind": "active"}
        _is_closed_sd = bool(rid_active) and (not bool(_run_ctx_sd.get("is_live", True)))
        _snap_sd = IndependentVerificationGuard(store, run_id=rid_active).get_accuracy_snapshot(findings_limit=None) if rid_active else {}
        data_freshness_sd = dict(_snap_sd.get("data_freshness") or {})
        _snap_by_id: dict[str, dict[str, Any]] = {}
        _suppressed_aliases: set[str] = set()
        if _snap_sd and int(_snap_sd.get("total_unique_findings") or 0) > 0 and not any(bool(x.get("live_from_running_agent")) for x in normalized):
            for _sf in (_snap_sd.get("findings") or []):
                _sfid = str(_sf.get("finding_id") or "").strip()
                if _sfid:
                    _snap_by_id[_sfid] = _sf
                    for _mid in (_sf.get("merged_finding_ids") or []):
                        _mids = str(_mid).strip()
                        if _mids and _mids != _sfid:
                            _suppressed_aliases.add(_mids)
            if _suppressed_aliases:
                _dedup_norm = [x for x in normalized if str(x.get("id") or x.get("finding_id") or "").strip() not in _suppressed_aliases]
                dup_suppressed_cnt = len(normalized) - len(_dedup_norm)
                normalized = _dedup_norm
        for _nf in normalized:
            _nfid = str(_nf.get("id") or _nf.get("finding_id") or "").strip()
            _sm = _snap_by_id.get(_nfid)
            if _sm:
                if _sm.get("severity"):
                    _nf["severity"] = str(_sm["severity"]).lower()
                _vlife_s = str(_sm.get("verification_lifecycle_status") or "")
                _c8_sm = str(_sm.get("verification_state_8") or "")
                if _c8_sm == "review_error":
                    _nf["validation_status"] = "Review_Error"
                    _nf["classification"] = "Review_Error"
                    _nf["verification_state"] = "review_error"
                elif _sm.get("independent_verified"):
                    _nf["validation_status"] = "Confirmed"
                    _nf["classification"] = "Confirmed"
                    _nf["verified_by"] = str(_sm.get("verified_by") or _nf.get("verified_by") or "AG-12")
                elif _vlife_s == "independently_rejected":
                    _nf["validation_status"] = "False Positive"
                    _nf["classification"] = "False Positive"
                elif _vlife_s == "inconclusive":
                    _nf["validation_status"] = "Inconclusive"
                    _nf["classification"] = "Inconclusive"
                elif _vlife_s == "interrupted":
                    _nf["validation_status"] = "Interrupted"
                    _nf["classification"] = "Interrupted"
                elif _vlife_s == "blocked":
                    _nf["validation_status"] = "Blocked"
                    _nf["classification"] = "Blocked"
                elif _is_closed_sd and (
                    bool(_nf.pop("_overlaid_awaiting_ag12", False))
                    or int(_snap_sd.get("verification_records_total") or 0) > 0
                    or str(_nf.get("validation_status") or "").strip().lower() == "unverified"
                ) and str(_nf.get("validation_status") or "").strip().lower() in ("awaiting_verification", "awaiting verification", "unverified"):
                    _term_k = str(_run_ctx_sd.get("terminal_kind") or "completed").lower()
                    if _term_k == "interrupted":
                        _nf["validation_status"] = "Interrupted"
                        _nf["classification"] = "Interrupted"
                    elif _term_k == "blocked":
                        _nf["validation_status"] = "Blocked"
                        _nf["classification"] = "Blocked"
                    else:
                        _nf["validation_status"] = "Not_Verified"
                        _nf["classification"] = "Not_Verified"
                _nf["verification_state_8"] = _sm.get("verification_state_8")
                _nf["verification_state_label"] = _sm.get("verification_state_label")
                _nf["review_timestamp"] = _sm.get("review_timestamp") or ""
                _nf["reviewer_attribution"] = _sm.get("reviewer_attribution") or ""
                _nf["evidence_availability"] = _sm.get("evidence_availability") or "none"
                _nf["review_error"] = _sm.get("review_error") or ""
                _nf["unverified_reason_code"] = _sm.get("unverified_reason_code") or ""
                _nf["unverified_reason_detail"] = _sm.get("unverified_reason_detail") or ""
                _nf["duplicate_indicator"] = _sm.get("duplicate_indicator") or {}
                _nf["review_history"] = _sm.get("review_history") or []
                _nf["data_freshness"] = _sm.get("data_freshness") or data_freshness_sd
            else:
                _vs_cur = str(_nf.get("validation_status") or _nf.get("classification") or "").strip().lower().replace(" ", "_")
                _c8_loc = map_to_canonical_verification_state_8(
                    "independently_accepted" if _vs_cur == "confirmed" else (
                        "independently_rejected" if _vs_cur == "false_positive" else (
                            "inconclusive" if _vs_cur == "inconclusive" else (
                                "interrupted" if _vs_cur == "interrupted" else (
                                    "blocked" if _vs_cur == "blocked" else (
                                        "not_verified" if _vs_cur in ("not_verified", "not_confirmed") else "awaiting_verification"
                                    )
                                )
                            )
                        )
                    )
                )
                _nf["verification_state_8"] = _c8_loc
            _c8_k = str(_nf.get("verification_state_8") or "not_verified")
            canon_8_counts_sd[_c8_k] = canon_8_counts_sd.get(_c8_k, 0) + 1
    except Exception:
        pass

    # Phase 6.9.2: Reconcile /api/findings against canonical AG-12 state.db snapshot when present
    # so Findings page agrees 100% with Overview, Governance, Docs Studio, Evidence Assurance, and P6.9.
    canonical_counts_sd: dict[str, Any] | None = None
    try:
        from nexus.canonical_counts import get_canonical_project_findings
        _pdir_sd = Path(getattr(store, "project_dir", "") or "")
        if _pdir_sd.is_dir() and (_pdir_sd / "state.db").is_file():
            _canon_sd = get_canonical_project_findings(_pdir_sd, pid)
            if _canon_sd.get("available") and _canon_sd.get("source") == "IndependentVerificationGuard.get_accuracy_snapshot" and int(_canon_sd.get("canonical_unique_total") or 0) > 0:
                canonical_counts_sd = {
                    "canonical_unique_total": _canon_sd["canonical_unique_total"],
                    "raw_db_rows": _canon_sd["raw_db_rows"],
                    "duplicates_suppressed": _canon_sd["duplicates_suppressed"],
                    "buckets": _canon_sd["buckets"],
                    "source": _canon_sd["source"],
                }
                _canon_keep_ids = {
                    str(cf.get("finding_id") or "").strip()
                    for cf in (_canon_sd.get("canonical_findings") or [])
                    if str(cf.get("finding_id") or "").strip()
                }
                _canon_verdicts = dict(_canon_sd.get("verdict_by_finding_id") or {})
                _reconciled: list[dict[str, Any]] = []
                _seen_rec: set[str] = set()
                for _nf in normalized:
                    _fid_n = str(_nf.get("id") or _nf.get("finding_id") or "").strip()
                    if _canon_keep_ids and _fid_n not in _canon_keep_ids:
                        continue
                    if _fid_n in _seen_rec:
                        continue
                    _seen_rec.add(_fid_n)
                    _bkt = _canon_verdicts.get(_fid_n)
                    if _bkt == "confirmed":
                        _nf["validation_status"] = "Confirmed"
                        _nf["classification"] = "Confirmed"
                        _nf["verification_state_8"] = "verified"
                    elif _bkt == "false_positive":
                        _nf["validation_status"] = "False Positive"
                        _nf["classification"] = "False Positive"
                        _nf["verification_state_8"] = "false_positive"
                    elif _bkt == "inconclusive":
                        _nf["validation_status"] = "Inconclusive"
                        _nf["classification"] = "Inconclusive"
                        _nf["verification_state_8"] = "inconclusive"
                    elif _bkt == "interrupted_review":
                        _nf["validation_status"] = "Blocked" if str(_nf.get("validation_status") or "").lower() == "blocked" else "Interrupted"
                        _nf["classification"] = _nf["validation_status"]
                        _nf["verification_state_8"] = "review_interrupted"
                    elif _bkt == "unverified":
                        _cur_vs_low = str(_nf.get("validation_status") or "").strip().lower()
                        if _cur_vs_low not in ("awaiting_verification", "awaiting verification", "not confirmed", "not_confirmed", "likely", "unverified", "not_verified", "not verified"):
                            _nf["validation_status"] = "Not_Verified"
                            _nf["classification"] = "Not_Verified"
                        _nf["verification_state_8"] = "not_verified"
                    _reconciled.append(_nf)
                # Ensure any canonical DB finding absent from stale p08 JSON is still represented
                for _cf in (_canon_sd.get("canonical_findings") or []):
                    _cfid = str(_cf.get("finding_id") or "").strip()
                    if not _cfid or _cfid in _seen_rec:
                        continue
                    _seen_rec.add(_cfid)
                    _bkt = str(_cf.get("verification_status") or "unverified")
                    _lbl = {"confirmed": "Confirmed", "false_positive": "False Positive", "inconclusive": "Inconclusive", "interrupted_review": "Interrupted"}.get(_bkt, "Not_Verified")
                    _reconciled.append({
                        "id": _cfid,
                        "finding_id": _cfid,
                        "title": str(_cf.get("title") or _cfid),
                        "severity": str(_cf.get("severity") or "info").lower(),
                        "endpoint": str(_cf.get("endpoint") or "/"),
                        "root_domain": proj_root,
                        "subdomain": proj_root,
                        "validation_status": _lbl,
                        "classification": _lbl,
                        "verification_state_8": str(_cf.get("verification_state_8") or ("verified" if _bkt == "confirmed" else _bkt)),
                        "independent_verified": bool(_cf.get("independent_verified")),
                    })
                if _reconciled:
                    normalized = _reconciled
                    raw_findings_total = int(_canon_sd["raw_db_rows"])
                    dup_suppressed_cnt = int(_canon_sd["duplicates_suppressed"])
                    canon_8_counts_sd = {k: 0 for k in canon_8_counts_sd}
                    for _nf in normalized:
                        _k8 = str(_nf.get("verification_state_8") or "not_verified")
                        canon_8_counts_sd[_k8] = canon_8_counts_sd.get(_k8, 0) + 1
    except Exception:
        pass

    summary = {
        "total": len(normalized),
        "raw_findings_count": raw_findings_total,
        "duplicate_findings_suppressed": dup_suppressed_cnt,
        "active_total": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() != "false positive"),
        "confirmed": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "confirmed"),
        "awaiting_verification": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() in ("awaiting_verification", "awaiting verification")),
        "likely": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "likely"),
        "unverified": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "unverified"),
        "not_verified": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() in ("not_verified", "not verified")),
        "not_confirmed": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "not confirmed"),
        "inconclusive": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "inconclusive"),
        "blocked": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "blocked"),
        "interrupted": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "interrupted"),
        "review_interrupted": canon_8_counts_sd.get("review_interrupted", 0),
        "review_error": canon_8_counts_sd.get("review_error", 0),
        "false_positive": sum(1 for f in normalized if str(f.get("validation_status") or "").lower() == "false positive"),
        "verification_states_8_counts": canon_8_counts_sd,
        "canonical_counts": canonical_counts_sd,
    }

    facets = {
        "root_domains": sorted({str(f.get("root_domain") or "") for f in normalized if f.get("root_domain")}),
        "subdomains": sorted({str(f.get("subdomain") or "") for f in normalized if f.get("subdomain")}),
        "severities": ["critical", "high", "medium", "low", "info"],
        "validation_states": ["Confirmed", "Awaiting_Verification", "Likely", "Unverified", "Not Confirmed", "Inconclusive", "Blocked", "False Positive", "Not Applicable"],
        "methodologies": sorted({
            m for f in normalized
            for m in (str(f.get("discovery_methodology") or ""), str(f.get("verification_methodology") or ""), str(f.get("methodology_id") or ""))
            if m and m != "unmapped"
        }),
    }

    rd_f = root_domain.strip().lower()
    sub_f = subdomain.strip().lower()
    sev_f = severity.strip().lower()
    vs_f = validation_state.strip().lower()
    meth_f = methodology.strip().lower()
    q_f = q.strip().lower()

    filtered: list[dict[str, Any]] = []
    archived_fps: list[dict[str, Any]] = []
    for f in normalized:
        if rd_f and str(f.get("root_domain") or "").lower() != rd_f:
            continue
        if sub_f and str(f.get("subdomain") or "").lower() != sub_f:
            continue
        if sev_f and str(f.get("severity") or "").lower() != sev_f:
            continue
        _is_fp = str(f.get("validation_status") or f.get("classification") or "").lower() == "false positive"
        if vs_f and str(f.get("validation_status") or f.get("classification") or "").lower() != vs_f:
            continue
        if meth_f:
            mset = {
                str(f.get("methodology_id") or "").lower(),
                str(f.get("discovery_methodology") or "").lower(),
                str(f.get("verification_methodology") or "").lower(),
            }
            if meth_f not in mset:
                continue
        if q_f:
            hay = " ".join([
                str(f.get("id") or ""),
                str(f.get("title") or ""),
                str(f.get("subdomain") or ""),
                str(f.get("root_domain") or ""),
                str(f.get("endpoint") or ""),
                str(f.get("parameter") or ""),
                str(f.get("cwe") or ""),
                str(f.get("cve") or ""),
                str(f.get("vulnerability_category") or ""),
                str(f.get("validation_status") or ""),
                str(f.get("discovery_methodology") or ""),
                str(f.get("verification_methodology") or ""),
            ]).lower()
            if q_f not in hay:
                continue
        if _is_fp:
            archived_fps.append(f)
            if vs_f == "false positive" or include_false_positives:
                filtered.append(f)
        else:
            filtered.append(f)

    total_filtered = len(filtered)
    total_archived_fps = len(archived_fps)
    eff_off = max(0, int(offset or 0))
    eff_lim = max(0, int(limit or 0))
    out_findings = filtered[eff_off : eff_off + eff_lim] if eff_lim > 0 else (filtered[eff_off:] if eff_off > 0 else filtered)
    out_fps = archived_fps[eff_off : eff_off + eff_lim] if eff_lim > 0 else (archived_fps[eff_off:] if eff_off > 0 else archived_fps)

    resp_payload: dict[str, Any] = {
        "project_id": pid,
        "root_domain": proj_root,
        "summary": summary,
        "verification_states_8_counts": canon_8_counts_sd,
        "data_freshness": data_freshness_sd,
        "facets": facets,
        "findings": out_findings,
        "false_positives": out_fps,
    }
    if eff_lim > 0 or eff_off > 0:
        resp_payload["pagination"] = {
            "total": total_filtered,
            "offset": eff_off,
            "limit": eff_lim,
            "returned": len(out_findings),
            "has_more": (eff_off + len(out_findings)) < total_filtered,
        }
        resp_payload["false_positives_pagination"] = {
            "total": total_archived_fps,
            "offset": eff_off,
            "limit": eff_lim,
            "returned": len(out_fps),
            "has_more": (eff_off + len(out_fps)) < total_archived_fps,
        }
    return resp_payload


class DeepInvestigationConfigReq(BaseModel):
    enabled: bool | None = None
    max_depth: int | None = None
    max_followups_per_finding: int | None = None
    max_total_requests: int | None = None
    concurrency: int | None = None
    rate_limit: int | None = None
    per_endpoint_timeout: int | None = None
    duplicate_test_suppression: bool | None = None
    finding_deduplication: bool | None = None
    time_budget_sec: int | None = None


@app.get("/api/investigation")
def api_get_investigation(project_id: str = "") -> dict[str, Any]:
    from nexus.deep_investigation import get_deep_investigation_snapshot
    store = _resolve_active_store(project_id)
    return get_deep_investigation_snapshot(store)


@app.get("/api/investigation/finding/{finding_id}")
def api_get_finding_investigation_history(finding_id: str, project_id: str = "") -> dict[str, Any]:
    from nexus.deep_investigation import get_finding_investigation_history
    store = _resolve_active_store(project_id)
    hist = get_finding_investigation_history(store, finding_id)
    if not hist:
        raise HTTPException(status_code=404, detail=f"Finding history not found: {finding_id}")
    return hist


@app.post("/api/investigation/config")
def api_update_investigation_config(body: DeepInvestigationConfigReq) -> dict[str, Any]:
    from nexus.config_manager import update_deep_investigation_config
    di = update_deep_investigation_config(**body.model_dump(exclude_none=True))
    return {"ok": True, "deep_investigation": di}


@app.get("/api/intelligence")
def api_get_intelligence(project_id: str = "") -> dict[str, Any]:
    from nexus.intelligence_engine import build_intelligence_dashboard_snapshot
    store = _resolve_active_store(project_id)
    return build_intelligence_dashboard_snapshot(store)


@app.get("/api/discovery-intelligence")
def api_get_discovery_intelligence(project_id: str = "") -> dict[str, Any]:
    from nexus.discovery_intelligence import get_discovery_intelligence_snapshot
    store = _resolve_active_store(project_id)
    return get_discovery_intelligence_snapshot(store)


import threading as _exec_threading

_EXEC_STATE_TTL_CACHE_LOCK = _exec_threading.Lock()
_EXEC_STATE_TTL_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_EXEC_STATE_TTL_CACHE_MAX = 64


@app.get("/api/execution-state")
def api_get_execution_state(project_id: str = "") -> dict[str, Any]:
    """Single authoritative run-scoped 17-state execution & 14-counter snapshot synchronized across HUD, TUI, Dashboard & Reports."""
    from nexus.execution_state import COUNTER_14_DEFINITIONS, EXECUTION_STATES_17, compute_counters_14, infer_state_17_from_record
    from nexus.methodology_selector import get_live_control_snapshot

    import os as _os_sd
    import time as _time_sd

    _req_cache_key = str(project_id or "__ACTIVE__").strip()
    _use_ttl = _os_sd.environ.get("STRIX_TEST_MODE", "").strip() != "1"
    if _use_ttl:
        now_exec = _time_sd.monotonic()
        with _EXEC_STATE_TTL_CACHE_LOCK:
            _hit = _EXEC_STATE_TTL_CACHE.get(_req_cache_key)
            if _hit is not None and (now_exec - _hit[0]) < 2.5:
                return _hit[1]

    store = _call_resolve_active_store(project_id, read_only=_use_ttl)
    if store is None:
        return {
            "available": False,
            "run_id": "",
            "overall_assessment_status": "READY",
            "counters_14": {k: 0 for k in COUNTER_14_DEFINITIONS},
            "counter_definitions": COUNTER_14_DEFINITIONS,
            "state_17_counts": {s: 0 for s in EXECUTION_STATES_17},
            "completion_gate": {},
            "native_agents": [],
            "methodologies": [],
        }
    live = get_live_control_snapshot(store)
    rid = live.get("current_run_id", "")
    prog = (
        store.get_run_methodology_states(rid)
        if (rid and hasattr(store, "get_run_methodology_states"))
        else (store.load_dataset("methodology_progress", {}) or {})
    ) or {}
    c_pack = compute_counters_14(prog)
    c14 = live.get("counters_14") or c_pack["counters_14"]
    s17_counts = live.get("state_17_counts") or c_pack["state_17_counts"]
    meth_rows = [
        {
            "methodology_id": mid,
            "state_17": infer_state_17_from_record(rec),
            "status": rec.get("status", ""),
            "truth_state": rec.get("truth_state", ""),
            "native_agents": rec.get("native_agents") or [],
            "evidence_ref": rec.get("evidence_ref", ""),
            "note": rec.get("note", ""),
        }
        for mid, rec in sorted(prog.items())
    ]
    ta = _build_target_authority_snapshot(store)
    _out_exec = {
        "available": True,
        "project_id": live.get("project_id", ""),
        "domain": live.get("domain", ""),
        "run_id": rid,
        "current_run_target": ta.get("current_run_target", ""),
        "saved_project_target": ta.get("saved_project_target", ""),
        "target_authority": ta,
        "native_run_status": live.get("native_run_status", ""),
        "overall_assessment_status": live.get("overall_assessment_status", "READY"),
        "counters_14": c14,
        "counter_definitions": COUNTER_14_DEFINITIONS,
        "state_17_counts": s17_counts,
        "completion_gate": live.get("completion_gate") or {},
        "native_agents": live.get("native_agents") or [],
        "findings_confirmed": (live.get("current_assessment") or {}).get("findings_confirmed", 0),
        "methodologies": meth_rows,
    }
    if _use_ttl:
        now_store = _time_sd.monotonic()
        with _EXEC_STATE_TTL_CACHE_LOCK:
            if len(_EXEC_STATE_TTL_CACHE) >= _EXEC_STATE_TTL_CACHE_MAX and _req_cache_key not in _EXEC_STATE_TTL_CACHE:
                expired_keys = [k for k, (ts, _) in _EXEC_STATE_TTL_CACHE.items() if (now_store - ts) >= 2.5]
                for k in expired_keys:
                    _EXEC_STATE_TTL_CACHE.pop(k, None)
                while len(_EXEC_STATE_TTL_CACHE) >= _EXEC_STATE_TTL_CACHE_MAX:
                    oldest_k = min(_EXEC_STATE_TTL_CACHE, key=lambda k: _EXEC_STATE_TTL_CACHE[k][0])
                    _EXEC_STATE_TTL_CACHE.pop(oldest_k, None)
            _EXEC_STATE_TTL_CACHE[_req_cache_key] = (now_store, _out_exec)
    return _out_exec


@app.get("/api/utilization-audit")
def api_get_utilization_audit(project_id: str = "") -> dict[str, Any]:
    """Complete 180-row methodology utilization audit & 7-gate final completion verdict + 228 extended summary."""
    from enterprise.safety import ScopeManifest
    from nexus.methodology_utilization_audit import audit_all_180_methodologies

    ext_summary: dict[str, Any] = {}
    try:
        from nexus.coverage_assurance import get_runtime_methodology_coverage_summary

        ext_summary = get_runtime_methodology_coverage_summary(include_extended=True)
    except Exception:
        try:
            from nexus.methodology_catalog import get_methodology_catalog_counts

            ext_summary = get_methodology_catalog_counts(include_extended=True)
        except Exception:
            ext_summary = {}

    try:
        store = _resolve_active_store(project_id)
    except Exception:
        store = None
    if store is None:
        return {
            "available": False,
            "total_methodologies": 180,
            "methodologies": [],
            "extended_catalog_summary": ext_summary,
        }
    proj = store.load_project() or {}
    manifest = ScopeManifest.from_dict(proj.get("manifest") or {}) if proj.get("manifest") else ScopeManifest(
        project_id=proj.get("project_id", "PRJ"), target_id="TGT",
        primary_domain=proj.get("primary_domain", ""), seed_url=proj.get("seed_url", ""),
    )
    doc = audit_all_180_methodologies(store, manifest)
    doc["available"] = True
    doc["extended_catalog_summary"] = ext_summary
    return doc


class ToolSelectReq(BaseModel):
    task: str = ""
    methodology_id: str = ""
    technologies: list[str] = []
    endpoint: str = ""
    allow_intrusive: bool = False
    is_local_target: bool = False


@app.get("/api/tool-intelligence")
def api_get_tool_intelligence(
    project_id: str = "",
    category: str = "",
    status: str = "",
    q: str = "",
) -> dict[str, Any]:
    from nexus.kali_tool_intelligence import get_tool_intelligence_dashboard_snapshot
    store = _resolve_active_store(project_id)
    return get_tool_intelligence_dashboard_snapshot(store, category=category, status=status, q=q)


@app.get("/api/cli-tool-engine")
def api_get_cli_tool_engine(project_id: str = "", refresh: int = 0) -> dict[str, Any]:
    from nexus.cli_tool_engine import get_phase49_cli_tool_dashboard_snapshot
    store = _resolve_active_store(project_id)
    return get_phase49_cli_tool_dashboard_snapshot(store, force_refresh_registry=bool(refresh))


@app.get("/api/dynamic-reasoning")
def api_get_dynamic_reasoning(project_id: str = "") -> dict[str, Any]:
    from nexus.dynamic_reasoning_engine import get_phase49_1_reasoning_dashboard_snapshot
    store = _resolve_active_store(project_id)
    return get_phase49_1_reasoning_dashboard_snapshot(store)


@app.post("/api/tool-intelligence/discover")
def api_refresh_tool_intelligence(project_id: str = "") -> dict[str, Any]:
    from nexus.kali_tool_intelligence import discover_kali_tools, get_tool_intelligence_dashboard_snapshot
    discover_kali_tools(force_refresh=True)
    store = _resolve_active_store(project_id)
    return get_tool_intelligence_dashboard_snapshot(store)


@app.post("/api/tool-intelligence/select")
def api_select_dynamic_tools(body: ToolSelectReq) -> dict[str, Any]:
    from nexus.kali_tool_intelligence import select_tools_for_task
    return select_tools_for_task(
        task=body.task,
        methodology_id=body.methodology_id,
        technologies=body.technologies,
        endpoint=body.endpoint,
        allow_intrusive=body.allow_intrusive,
        is_local_target=body.is_local_target,
    )


@app.get("/api/tool-intelligence/history")
def api_get_tool_intelligence_history(
    project_id: str = "",
    tool: str = "",
    status: str = "",
    finding_id: str = "",
) -> dict[str, Any]:
    try:
        store = _resolve_active_store(project_id)
    except Exception:
        store = None
    if store is None:
        return {"project_id": "", "executions": [], "investigation_tasks": []}
    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or "")
    execs = store.get_dynamic_tool_executions(project_id=pid, limit=250) if hasattr(store, "get_dynamic_tool_executions") else []
    tasks = store.get_tool_investigation_tasks(project_id=pid, limit=250) if hasattr(store, "get_tool_investigation_tasks") else []
    if tool:
        execs = [e for e in execs if str(e.get("tool_name") or "").lower() == tool.lower()]
    if status:
        execs = [e for e in execs if str(e.get("execution_status") or "").lower() == status.lower()]
    if finding_id:
        execs = [e for e in execs if str(e.get("parent_finding_id") or "") == finding_id]
        tasks = [t for t in tasks if str(t.get("parent_finding_id") or "") == finding_id]
    return {"project_id": pid, "executions": execs, "investigation_tasks": tasks}


class AgentHierarchyConfigReq(BaseModel):
    max_hierarchy_depth: int | None = None
    max_concurrent_agents: int | None = None
    max_concurrent_subagents_per_parent: int | None = None
    max_total_agent_budget: int | None = None
    max_total_task_budget: int | None = None
    max_investigation_rounds: int | None = None
    per_target_request_budget: int | None = None
    per_target_time_budget_sec: int | None = None
    agent_wait_timeout_sec: int | None = None


@app.get("/api/agent-hierarchy")
def api_get_agent_hierarchy(project_id: str = "") -> dict[str, Any]:
    from nexus.hierarchical_agents import get_agent_hierarchy_dashboard_snapshot
    store = _resolve_active_store(project_id)
    return get_agent_hierarchy_dashboard_snapshot(store)


@app.get("/api/agent-hierarchy/{agent_id}")
def api_get_agent_hierarchy_detail(agent_id: str, project_id: str = "") -> dict[str, Any]:
    from nexus.hierarchical_agents import get_agent_detail_snapshot
    store = _resolve_active_store(project_id)
    detail = get_agent_detail_snapshot(store, agent_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found")
    return detail


@app.post("/api/agent-hierarchy/config")
def api_update_agent_hierarchy_config(body: AgentHierarchyConfigReq) -> dict[str, Any]:
    from nexus.config_manager import update_agent_hierarchy_config
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    limits = update_agent_hierarchy_config(**updates)
    return {"ok": True, "limits": limits}


@app.get("/api/specialist-dispatch")
def api_get_specialist_dispatch(project_id: str = "") -> dict[str, Any]:
    """Return authoritative unified specialist registry, live task ownership, assignment reasoning, handoffs & finding events."""
    from nexus.specialist_registry import get_authoritative_registry_summary
    from nexus.hierarchical_agents import get_agent_hierarchy_dashboard_snapshot
    store = _resolve_active_store(project_id)
    snap = get_agent_hierarchy_dashboard_snapshot(store)
    dp: dict[str, Any] = {}
    if store is not None:
        rid = snap.get("run_id") or ""
        if rid and hasattr(store, "load_run_dataset"):
            dp = store.load_run_dataset(rid, "specialist_dispatch_plan", {}) or {}
    return {
        "project_id": snap.get("project_id", ""),
        "run_id": snap.get("run_id", ""),
        "registry": get_authoritative_registry_summary(),
        "agent_truth_breakdown": snap.get("agent_truth_breakdown") or {},
        "task_status_counts": snap.get("task_status_counts") or {},
        "tasks": snap.get("tasks") or [],
        "shared_discoveries": snap.get("shared_discoveries") or [],
        "finding_events": snap.get("finding_events") or [],
        "dispatch_plan_summary": {
            "applicable_specialist_count": dp.get("applicable_specialist_count", 0),
            "wave1_primary_specialists": [
                {k: w.get(k) for k in ("specialist_id", "agent_name", "specialty", "priority", "task_ids", "endpoints", "skills")}
                for w in (dp.get("wave1_primary_specialists") or [])
            ],
            "wave2_verification_and_closure": [
                {k: w.get(k) for k in ("specialist_id", "agent_name", "specialty", "priority", "task_ids", "skills")}
                for w in (dp.get("wave2_verification_and_closure") or [])
            ],
            "not_applicable_domains": dp.get("not_applicable_domains") or [],
        },
        "budgets_remaining": snap.get("budgets_remaining") or {},
    }


@app.get("/api/attack-chains")
def api_get_attack_chains(project_id: str = "") -> dict[str, Any]:
    """Phase 3 Attack-Chain Intelligence dashboard endpoint (evidence-backed chain states & AG-12 verification)."""
    from enterprise.safety import ScopeManifest
    from nexus.attack_chain_engine import AttackChainEngine
    try:
        store = _resolve_active_store(project_id)
    except Exception:
        store = None
    if store is None:
        return {"available": False, "total_chains": 0, "state_counts": {}, "chains": []}
    proj = store.load_project() or {}
    rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
    if not proj.get("manifest"):
        return {"available": False, "project_id": proj.get("project_id", ""), "run_id": rid, "total_chains": 0, "state_counts": {}, "chains": []}
    manifest = ScopeManifest.from_dict(proj["manifest"])
    snap = AttackChainEngine(store, manifest, run_id=rid).get_snapshot()
    snap["available"] = True
    return snap


@app.get("/api/finding-accuracy")
def api_get_finding_accuracy(project_id: str = "", findings_limit: int = 200) -> dict[str, Any]:
    """Phase 3 Finding Accuracy & Independent Verification dashboard endpoint."""
    from nexus.finding_accuracy import IndependentVerificationGuard
    eff_lim = max(0, min(2000, int(findings_limit)))
    try:
        store = _resolve_active_store(project_id)
    except Exception:
        store = None
    if store is None:
        if str(project_id or "").strip().startswith("CTF:"):
            from nexus.visual_brain_telemetry import build_findings_view
            fv_ctf = build_findings_view(str(project_id).strip(), limit=1000)
            tot_c = int(fv_ctf.get("total") or 0)
            ver_c = int(fv_ctf.get("independently_verified") or 0)
            rej_c = int(fv_ctf.get("independently_rejected") or 0)
            return {
                "available": True,
                "project_id": str(fv_ctf.get("project_id") or project_id),
                "run_id": str(fv_ctf.get("run_id") or ""),
                "total_unique_findings": tot_c,
                "total_findings": tot_c,
                "confirmed_findings": ver_c,
                "rejected_findings": rej_c,
                "findings_independently_verified": ver_c,
                "false_positive_rate": round(rej_c / max(1, ver_c + rej_c), 4) if (ver_c + rej_c) else 0.0,
                "verification_states_8_counts": dict(fv_ctf.get("verification_states_8_counts") or {}),
                "review_completeness_summary": dict(fv_ctf.get("review_completeness_summary") or {}),
                "session_review_status": dict(fv_ctf.get("session_review_status") or {}),
                "findings": list(fv_ctf.get("findings") or [])[:eff_lim],
            }
        return {"available": False, "total_unique_findings": 0, "confirmed_findings": 0, "rejected_findings": 0, "false_positive_rate": 0.0}
    rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
    snap = IndependentVerificationGuard(store, run_id=rid).get_accuracy_snapshot(findings_limit=eff_lim)
    snap["available"] = True
    return snap


@app.get("/api/cost-performance")
def api_get_cost_performance(project_id: str = "") -> dict[str, Any]:
    """Phase 3 Cost, Token, Tool Overhead & Budget Intelligence dashboard endpoint."""
    from nexus.execution_trace import CostPerformanceTracker
    try:
        store = _resolve_active_store(project_id)
    except Exception:
        store = None
    if store is None:
        return {"available": False, "total_tokens": 0, "estimated_api_cost_usd": 0.0, "cost_per_agent": {}}
    rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
    snap = CostPerformanceTracker(store, run_id=rid).get_snapshot()
    snap["available"] = True
    return snap


@app.get("/api/endpoint-inventory")
def api_get_endpoint_inventory(project_id: str = "") -> dict[str, Any]:
    """Phase 3 Structured 15-Field Endpoint Inventory & Workflow Relationships endpoint."""
    from enterprise.safety import ScopeManifest
    from nexus.endpoint_intelligence import EndpointIntelligenceManager
    try:
        store = _resolve_active_store(project_id)
    except Exception:
        store = None
    if store is None:
        return {"available": False, "total_endpoints": 0, "endpoints": []}
    proj = store.load_project() or {}
    rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
    if not proj.get("manifest"):
        return {"available": False, "project_id": proj.get("project_id", ""), "run_id": rid, "total_endpoints": 0, "endpoints": []}
    manifest = ScopeManifest.from_dict(proj["manifest"])
    snap = EndpointIntelligenceManager(store, manifest, run_id=rid).get_snapshot()
    snap["available"] = True
    return snap


@app.get("/api/phase3-summary")
def api_get_phase3_summary(project_id: str = "") -> dict[str, Any]:
    """
    Phase 3.1 Unified Truthful Observability Endpoint distinguishing:
      - Chains discovered / under_investigation / partially_validated / confirmed / rejected / inconclusive
      - Findings awaiting verification / independently verified / verification failures
      - Verification budget remaining & phase allocations
      - Actual native executed tasks with evidence vs planned tasks (never conflated)
      - Actual agent execution/completion counts, tool invocations, HTTP requests, runtime, and methodology truth
    """
    ac = api_get_attack_chains(project_id)
    fa = api_get_finding_accuracy(project_id)
    cp = api_get_cost_performance(project_id)
    ei = api_get_endpoint_inventory(project_id)
    store = _resolve_active_store(project_id)
    tasks_completed_with_ev = 0
    tasks_executed = 0
    tasks_planned = 0
    tasks_interrupted = 0
    tasks_unexecuted = 0
    tasks_total = 0
    actual_agents_spawned = 0
    actual_agents_executed = 0
    actual_agents_completed = 0
    actual_tool_invocations = 0
    actual_http_requests = int(cp.get("http_request_count") or 0)
    actual_runtime_sec = float(cp.get("tool_execution_time_sec") or 0.0)
    methodologies_dispatched = 0
    methodologies_executed = 0
    lifecycle_acc: dict[str, Any] = {}
    if store is not None:
        proj = store.load_project() or {}
        pid = str(proj.get("project_id") or "")
        rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
        try:
            from nexus.observability import compute_lifecycle_accounting_snapshot
            lifecycle_acc = compute_lifecycle_accounting_snapshot(store, run_id=rid)
        except Exception:
            lifecycle_acc = {}
        t9 = lifecycle_acc.get("tasks_9") if isinstance(lifecycle_acc.get("tasks_9"), dict) else {}
        if hasattr(store, "get_tool_investigation_tasks"):
            trows = store.get_tool_investigation_tasks(project_id=pid, run_id=rid, limit=5000) if rid else store.get_tool_investigation_tasks(project_id=pid, limit=5000)
            tasks_total = len(trows)
            for t in trows:
                st = str(t.get("status") or "").lower()
                if st in ("planned", "queued", "assigned", "not_executed", "queued_for_native", "planned_by_native"):
                    tasks_planned += 1
                elif st in ("completed", "verified", "failed", "timed_out", "interrupted"):
                    if st in ("completed", "verified"):
                        tasks_executed += 1
                        if t.get("evidence_references") or t.get("parent_exec_id") or "evidence:" in str(t.get("outcome") or "").lower():
                            tasks_completed_with_ev += 1
        if t9:
            tasks_interrupted = int(t9.get("interrupted") or 0)
            tasks_unexecuted = int(t9.get("not_executed") or 0)
        # Pull genuine native runtime telemetry (never counting planned/spawned as completed!)
        nt = (
            (store.load_run_dataset(rid, "native_run_telemetry", None) if (rid and hasattr(store, "load_run_dataset")) else None)
            or store.load_dataset("native_run_telemetry", {})
            or {}
        )
        if isinstance(nt, dict):
            native_agents = list(nt.get("native_agents") or nt.get("agents") or [])
            actual_agents_spawned = len(native_agents)
            actual_agents_executed = sum(
                1 for a in native_agents
                if isinstance(a, dict) and (bool(a.get("actually_executed")) or int(a.get("tool_calls_count") or 0) > 0)
            )
            actual_agents_completed = sum(
                1 for a in native_agents
                if isinstance(a, dict) and str(a.get("status") or "").lower() == "completed"
            )
            if nt.get("elapsed_sec") is not None:
                try:
                    actual_runtime_sec = max(actual_runtime_sec, float(nt.get("elapsed_sec") or 0.0))
                except Exception:
                    pass
            # Methodologies: dispatched vs actually executed (never conflated!)
            c14 = nt.get("counters_14") or {}
            if isinstance(c14, dict) and c14:
                methodologies_dispatched = int(c14.get("selected") or c14.get("dispatched") or 0)
                methodologies_executed = int(c14.get("executed") or 0)
        if hasattr(store, "get_dynamic_tool_executions"):
            dte = store.get_dynamic_tool_executions(project_id=pid, run_id=rid, limit=500) if rid else store.get_dynamic_tool_executions(project_id=pid, limit=500)
            actual_tool_invocations = len(dte)
            if actual_http_requests == 0 and dte:
                actual_http_requests = len(dte)
        if methodologies_executed == 0 and hasattr(store, "get_methodology_states"):
            try:
                m_states = store.get_methodology_states(rid) if rid else store.get_methodology_states()
                for ms in (m_states or []):
                    st_m = str(ms.get("state") or ms.get("status") or "").upper()
                    if st_m not in ("", "NOT_SELECTED", "EXCLUDED"):
                        methodologies_dispatched += 1
                    if st_m in ("EXECUTED", "COMPLETED", "VERIFIED", "COMPLETED_WITH_EVIDENCE"):
                        methodologies_executed += 1
            except Exception:
                pass
    return {
        "available": bool(ac.get("available") or fa.get("available") or cp.get("available")),
        "project_id": ac.get("project_id") or fa.get("project_id") or cp.get("project_id") or "",
        "run_id": ac.get("run_id") or fa.get("run_id") or cp.get("run_id") or "",
        "attack_chains": {
            "total": ac.get("total_chains", 0),
            "discovered": ac.get("discovered", 0),
            "under_investigation": ac.get("under_investigation", 0),
            "partially_validated": ac.get("partially_validated", 0),
            "confirmed": ac.get("confirmed", 0),
            "rejected": ac.get("rejected", 0),
            "inconclusive": ac.get("inconclusive", 0),
            "candidate_relationships": ac.get("candidate_relationships", 0),
            "unprobed_candidate_chains": ac.get("unprobed_candidate_chains", 0),
            "independently_established_relationships": ac.get("independently_established_relationships", 0),
            "active_investigations": ac.get("active_investigations", 0),
            "closed_inconclusive_investigations": ac.get("closed_inconclusive_investigations", 0),
        },
        "verification": {
            "findings_total": fa.get("total_unique_findings", 0),
            "findings_confirmed": fa.get("confirmed_findings", 0),
            "findings_rejected": fa.get("rejected_findings", 0),
            "findings_inconclusive": fa.get("inconclusive_findings", 0),
            "findings_awaiting_verification": fa.get("findings_awaiting_verification", 0),
            "findings_independently_verified": fa.get("findings_independently_verified", 0),
            "verification_failures": fa.get("verification_failures", 0),
            "integrity_rejected_records": fa.get("integrity_rejected_records", 0),
            "independent_verification_rate": fa.get("independent_verification_rate", 0.0),
        },
        "budget": {
            "input_tokens": cp.get("input_tokens", 0),
            "output_tokens": cp.get("output_tokens", 0),
            "total_tokens": cp.get("total_tokens", 0),
            "cached_tokens": cp.get("cached_tokens", 0),
            "cache_hit_ratio": cp.get("cache_hit_ratio", 0.0),
            "estimated_api_cost_usd": cp.get("estimated_api_cost_usd", 0.0),
            "runtime_sec": round(actual_runtime_sec, 3),
            "http_requests": actual_http_requests,
            "duplicate_investigations": cp.get("duplicate_investigations_count", 0),
            "verification_budget_remaining": cp.get("verification_budget_remaining") or {},
            "phase_allocations": cp.get("phase_allocations") or {},
        },
        "execution_truth": {
            "tasks_total": tasks_total,
            "tasks_planned_not_executed": tasks_planned,
            "tasks_interrupted": tasks_interrupted,
            "tasks_unexecuted_closed": tasks_unexecuted,
            "tasks_executed": tasks_executed,
            "tasks_completed_with_evidence": tasks_completed_with_ev,
            "actual_agents_spawned": actual_agents_spawned,
            "actual_agents_executed": actual_agents_executed,
            "actual_agents_completed": actual_agents_completed,
            "actual_tool_invocations": actual_tool_invocations,
            "actual_http_requests": actual_http_requests,
            "actual_runtime_sec": round(actual_runtime_sec, 3),
            "methodologies_dispatched": methodologies_dispatched,
            "methodologies_executed": methodologies_executed,
            "endpoints_discovered": ei.get("total_endpoints", 0),
            "endpoints_with_relationships": ei.get("endpoints_with_relationships", 0),
        },
        "lifecycle_accounting": lifecycle_acc,
    }


@app.get("/api/phase4-observability")
def api_get_phase4_observability(project_id: str = "") -> dict[str, Any]:
    """
    Phase 4 Unified Real-Data Observability Endpoint (Section 14):
      - Live Agent Activity (11-state contribution lifecycle, tasks, tools, handoffs)
      - Investigation Intelligence (7-class endpoints, chains, root-cause groups, verification)
      - Performance Intelligence (tokens, cache hits/misses/ratio, cost, tool duration, failed/dup tasks)
      - Security & Scope (active persistent engagement, authorized/excluded targets, egress blocks, emergency stop, DB migration status)
      - CTF Isolation boundary status (strictly separated from VAPT)
    Zero simulated metrics — every field is computed strictly from persisted/live runtime state.
    """
    from strix_paths import load_optional_module
    _bb_mod = load_optional_module('bugbounty.program_profile')
    find_matching_engagement = getattr(_bb_mod, 'find_matching_engagement', lambda _t: {'status': 'excluded_in_ctf_edition', 'program': None})
    list_persistent_engagements = getattr(_bb_mod, 'list_persistent_engagements', lambda: [])
    from enterprise.safety import check_emergency_stop
    from nexus.finding_accuracy import FindingAccuracyEngine
    from nexus.hierarchical_agents import get_agent_hierarchy_dashboard_snapshot

    store = _resolve_active_store(project_id)
    ah = get_agent_hierarchy_dashboard_snapshot(store)
    ac = api_get_attack_chains(project_id)
    fa = api_get_finding_accuracy(project_id)
    cp = api_get_cost_performance(project_id)
    ei = api_get_endpoint_inventory(project_id)
    ctf_st = api_ctf_status()

    eng_info: dict[str, Any] = {
        "saved_engagements_count": len(list_persistent_engagements()),
        "active_engagement_slug": "",
        "active_engagement_name": "",
        "authorized_targets": [],
        "excluded_assets": [],
        "out_of_scope_blocked_attempts": 0,
        "recent_blocked_targets": [],
        "emergency_stop_active": False,
    }
    schema_status: dict[str, Any] = {}
    if store is not None:
        proj = store.load_project() or {}
        man = proj.get("manifest") or {}
        seed = str(man.get("seed_url") or proj.get("seed_url") or "")
        eng_info["emergency_stop_active"] = bool(check_emergency_stop(store.project_dir))
        eng_info["authorized_targets"] = list(dict.fromkeys(
            ([seed] if seed else [])
            + list(man.get("authorized_subdomains") or [])
        ))
        eng_info["excluded_assets"] = list(man.get("excluded_assets") or [])
        if seed:
            m = find_matching_engagement(seed)
            mp = m.get("program")
            if mp is not None:
                eng_info["active_engagement_slug"] = mp.slug
                eng_info["active_engagement_name"] = mp.program_name
                eng_info["authorized_targets"] = list(mp.authorized_applications or mp.authorized_domains or eng_info["authorized_targets"])
                eng_info["excluded_assets"] = list(mp.excluded_assets or eng_info["excluded_assets"])
        eg_log = store.project_dir / "logs" / "egress_guard.jsonl"
        if eg_log.is_file():
            blocked_tgts: list[str] = []
            blocked_cnt = 0
            try:
                for ln in eg_log.read_text(encoding="utf-8", errors="ignore").splitlines()[-500:]:
                    if not ln.strip():
                        continue
                    row = json.loads(ln)
                    if str(row.get("decision") or "").upper() == "BLOCK":
                        blocked_cnt += 1
                        t_s = str(row.get("target") or "")
                        if t_s and t_s not in blocked_tgts:
                            blocked_tgts.append(t_s)
            except Exception:
                pass
            eng_info["out_of_scope_blocked_attempts"] = blocked_cnt
            eng_info["recent_blocked_targets"] = blocked_tgts[:15]
        if hasattr(store, "get_schema_migration_status"):
            schema_status = store.get_schema_migration_status()

    rc_groups = FindingAccuracyEngine().group_by_root_cause(fa.get("findings") or [])
    lifecycle_acc_p4: dict[str, Any] = {}
    if store is not None:
        try:
            from nexus.observability import compute_lifecycle_accounting_snapshot
            lifecycle_acc_p4 = compute_lifecycle_accounting_snapshot(store, run_id=str(ah.get("run_id") or ""))
        except Exception:
            lifecycle_acc_p4 = {}
    return {
        "schema": "strix-phase4-observability-v1",
        "project_id": ah.get("project_id", ""),
        "run_id": ah.get("run_id", ""),
        "lifecycle_accounting": lifecycle_acc_p4,
        "live_agent_activity": {
            "contribution_lifecycle_11": ah.get("contribution_lifecycle_11") or {},
            "agent_truth_breakdown": ah.get("agent_truth_breakdown") or {},
            "task_status_counts": ah.get("task_status_counts") or {},
            "tool_executions_total": (ah.get("metrics") or {}).get("tool_executions_total", 0),
            "shared_discoveries_total": (ah.get("metrics") or {}).get("shared_discoveries_total", 0),
            "handoffs_consumed_total": (ah.get("metrics") or {}).get("handoffs_consumed_total", 0),
        },
        "investigation_intelligence": {
            "endpoints_total": ei.get("total_endpoints", 0),
            "endpoints_tested": ei.get("tested_endpoints", 0),
            "endpoint_access_classes": ei.get("access_class_counts") or {},
            "attack_chains_total": ac.get("total_chains", 0),
            "attack_chain_states": ac.get("state_counts") or {},
            "findings_confirmed": fa.get("confirmed_findings", 0),
            "findings_awaiting_verification": fa.get("findings_awaiting_verification", 0),
            "findings_independently_verified": fa.get("findings_independently_verified", 0),
            "root_cause_groups": rc_groups[:15],
        },
        "performance_intelligence": {
            "total_tokens": cp.get("total_tokens", 0),
            "input_tokens": cp.get("input_tokens", 0),
            "output_tokens": cp.get("output_tokens", 0),
            "cached_tokens": cp.get("cached_tokens", 0),
            "cache_hits": cp.get("cache_hits", 0),
            "cache_misses": cp.get("cache_misses", 0),
            "cache_hit_ratio": cp.get("cache_hit_ratio", 0.0),
            "estimated_api_cost_usd": cp.get("estimated_api_cost_usd", 0.0),
            "tool_execution_time_sec": cp.get("tool_execution_time_sec", 0.0),
            "http_request_count": cp.get("http_request_count", 0),
            "failed_tasks_count": cp.get("failed_tasks_count", 0),
            "duplicate_investigations_count": cp.get("duplicate_investigations_count", 0),
            "verification_budget_remaining": cp.get("verification_budget_remaining") or {},
        },
        "security_and_scope": eng_info,
        "database_migration_status": schema_status,
        "ctf_isolation": {
            "ctf_mode_enabled": bool(ctf_st.get("ctf_mode_enabled", False)),
            "isolated_storage_root": str(ctf_st.get("isolated_storage_root", "")),
            "vapt_contamination": False,
        },
    }


# ==============================================================================
# STRIX CTF INTELLIGENCE NODE — STRICTLY ISOLATED API ENDPOINTS
# Reads/writes ONLY `$STRIX_CTF_HOME/ctf_projects/`. Never modifies VAPT state.
# ==============================================================================

def _mask_ctf_flag_text(val: str) -> str:
    s = str(val or "")
    if not s:
        return s
    if "{" in s and s.endswith("}"):
        prefix, body = s.split("{", 1)
        inner = body[:-1]
        if len(inner) <= 4:
            return f"{prefix}{{***REDACTED***}}"
        return f"{prefix}{{{inner[:2]}***REDACTED***{inner[-2:]}}}"
    if len(s) > 6:
        return f"{s[:2]}***REDACTED***{s[-2:]}"
    return "***REDACTED***"


def _sanitize_ctf_flag_records(items: list[dict[str, Any]] | Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    for raw in items:
        if not isinstance(raw, dict):
            continue
        rec = dict(raw)
        for k in ("flag", "value", "candidate", "raw_flag", "flag_value"):
            if k in rec and isinstance(rec[k], str) and rec[k]:
                rec[k] = _mask_ctf_flag_text(rec[k])
        out.append(rec)
    return out


@app.get("/api/ctf/status")
def api_ctf_status() -> dict[str, Any]:
    from ctf import get_ctf_dashboard_snapshot
    snap = dict(get_ctf_dashboard_snapshot())
    if "recent_flags" in snap:
        snap["recent_flags"] = _sanitize_ctf_flag_records(snap.get("recent_flags"))
    return snap


@app.get("/api/ctf/challenges")
def api_ctf_challenges(project_id: str = "") -> dict[str, Any]:
    from ctf import CTF_PROJECTS_ROOT, CTFMemoryStore, get_ctf_dashboard_snapshot
    if project_id:
        if "/" in project_id or ".." in project_id:
            raise HTTPException(status_code=400, detail="Invalid project_id")
        st = CTFMemoryStore(project_id)
        return {
            "project_id": project_id,
            "isolated_storage_root": str(CTF_PROJECTS_ROOT),
            "challenges": st.list_challenges(limit=100),
            "flags": _sanitize_ctf_flag_records(st.list_flag_candidates()),
            "hypotheses": st.list_hypotheses(),
            "tool_executions": st.list_tool_executions(),
        }
    snap = get_ctf_dashboard_snapshot()
    return {
        "isolated_storage_root": snap["isolated_storage_root"],
        "projects": snap["projects"],
        "challenges": snap["challenges"],
        "recent_flags": _sanitize_ctf_flag_records(snap.get("recent_flags")),
    }


@app.get("/api/ctf/challenges/{challenge_id}")
def api_ctf_challenge_detail(challenge_id: str, project_id: str = "") -> dict[str, Any]:
    from ctf import CTF_PROJECTS_ROOT, CTFMemoryStore
    if project_id and ("/" in project_id or ".." in project_id):
        raise HTTPException(status_code=400, detail="Invalid project_id")
    candidate_projects: list[str] = [project_id] if project_id else []
    if not candidate_projects and CTF_PROJECTS_ROOT.is_dir():
        candidate_projects = [
            p.name for p in sorted(CTF_PROJECTS_ROOT.iterdir())
            if p.is_dir() and (p / "ctf_state.db").is_file()
        ]
    for pid in candidate_projects:
        st = CTFMemoryStore(pid)
        ch = st.get_challenge(challenge_id)
        if ch:
            from ctf.memory_store import sanitize_for_shared_knowledge
            kg_fn = getattr(st, "kg_export", None) or getattr(st, "get_knowledge_graph", None)
            ev_list = []
            for ev in (st.list_evidence(challenge_id) if hasattr(st, "list_evidence") else []):
                ev_c = dict(ev)
                if "content_preview" in ev_c:
                    ev_c["content_preview"] = sanitize_for_shared_knowledge(str(ev_c.get("content_preview") or ""))
                ev_list.append(ev_c)
            return {
                "found": True,
                "project_id": pid,
                "challenge": ch,
                "tasks": st.list_tasks(challenge_id),
                "tool_executions": st.list_tool_executions(challenge_id),
                "hypotheses": st.list_hypotheses(challenge_id),
                "flags": _sanitize_ctf_flag_records(st.list_flag_candidates(challenge_id)),
                "evidence": ev_list,
                "knowledge_graph": kg_fn(challenge_id) if callable(kg_fn) else {"nodes": [], "edges": []},
            }
    return {"found": False, "challenge_id": challenge_id}


@app.get("/api/ctf/tools")
def api_ctf_tools() -> dict[str, Any]:
    from ctf import CTFToolSelector
    return CTFToolSelector().discover_tools()


@app.get("/api/ctf/knowledge")
def api_ctf_knowledge(category: str = "", query: str = "", limit: int = 20) -> dict[str, Any]:
    from ctf import CTFKnowledgeEngine
    ke = CTFKnowledgeEngine()
    lim = max(1, min(limit, 50))
    lessons = ke.retrieve_relevant_knowledge(
        category=category,
        indicators=[query] if query else [],
        limit=lim,
    )
    edu_concepts: list[dict[str, Any]] = []
    total_curated_ctf_kb_docs = 0
    _ctf_root = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent)))
    edu_db = _ctf_root / "external_knowledge/ctf_edu_library/strix_ctf_edu_kb.db"
    expanded_db = _ctf_root / "knowledge-base/strix_ctf_expanded_kb.db"
    if edu_db.exists():
        try:
            import contextlib as _cl
            import sqlite3 as _sq3
            with _cl.closing(_sq3.connect(f"file:{edu_db}?mode=ro", uri=True)) as con:
                con.row_factory = _sq3.Row
                con.execute("PRAGMA cache_size = -2048")
                con.execute("PRAGMA temp_store = MEMORY")
                kw = (category or query).strip().lower()
                if kw:
                    rows = con.execute(
                        "SELECT record_id, source_repository, knowledge_category, concept_name, educational_objective, difficulty "
                        "FROM ctf_edu_records WHERE isolation_namespace='educational_ctf_concepts' AND production_execution_allowed=0 "
                        "AND (lower(knowledge_category) LIKE ? OR lower(concept_name) LIKE ?) LIMIT ?",
                        (f"%{kw}%", f"%{kw}%", min(lim, 12)),
                    ).fetchall()
                else:
                    rows = con.execute(
                        "SELECT record_id, source_repository, knowledge_category, concept_name, educational_objective, difficulty "
                        "FROM ctf_edu_records WHERE isolation_namespace='educational_ctf_concepts' AND production_execution_allowed=0 LIMIT ?",
                        (min(lim, 12),),
                    ).fetchall()
                edu_concepts = [dict(r) for r in rows]
                total_curated_ctf_kb_docs = int(con.execute(
                    "SELECT COUNT(*) FROM ctf_edu_records WHERE isolation_namespace='educational_ctf_concepts' AND production_execution_allowed=0"
                ).fetchone()[0])
        except Exception:
            edu_concepts = []
    elif expanded_db.exists():
        try:
            import contextlib as _cl
            import re as _re_kb
            import sqlite3 as _sq3
            with _cl.closing(_sq3.connect(f"file:{expanded_db}?mode=ro", uri=True)) as con:
                con.row_factory = _sq3.Row
                con.execute("PRAGMA cache_size = -2048")
                con.execute("PRAGMA temp_store = MEMORY")
                total_curated_ctf_kb_docs = int(con.execute("SELECT COUNT(*) FROM docs").fetchone()[0])
                raw_kw = f"{category} {query}".strip()
                toks = [t for t in _re_kb.findall(r"[A-Za-z0-9]{2,}", raw_kw)][:6]
                if toks:
                    match_q = " OR ".join(toks)
                    rows = con.execute(
                        "SELECT d.doc_key, d.source_repo, d.domain, d.title, substr(d.body, 1, 220) AS obj, d.kind "
                        "FROM docs_fts f JOIN docs d ON d.id = f.rowid "
                        "WHERE docs_fts MATCH ? ORDER BY bm25(docs_fts) LIMIT ?",
                        (match_q, min(lim, 24)),
                    ).fetchall()
                else:
                    rows = con.execute(
                        "SELECT doc_key, source_repo, domain, title, substr(body, 1, 220) AS obj, kind "
                        "FROM docs WHERE id % 973 = 1 LIMIT ?",
                        (min(lim, 24),),
                    ).fetchall()
                edu_concepts = [
                    {
                        "record_id": str(r["doc_key"]),
                        "source_repository": str(r["source_repo"] or "strix-ctf-kb"),
                        "knowledge_category": str(r["domain"] or "ctf"),
                        "concept_name": str(r["title"] or r["doc_key"]),
                        "educational_objective": str(r["obj"] or ""),
                        "difficulty": str(r["kind"] or "reference"),
                    }
                    for r in rows
                ]
        except Exception:
            edu_concepts = []
    return {
        "count": len(lessons),
        "sanitized_only": True,
        "lessons": lessons,
        "total_curated_ctf_kb_docs": total_curated_ctf_kb_docs,
        "educational_concepts_count": len(edu_concepts),
        "educational_concepts": edu_concepts,
    }


@app.get("/api/phase5/accountability")
def api_phase5_accountability() -> dict[str, Any]:
    """Read-only live Phase 5.0 accountability & router/CTF readiness snapshot."""
    root = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent)))
    out: dict[str, Any] = {"ok": True}
    # 1. Phase 5.0 master results summary
    p5_res = next(
        (cand for cand in (root / "STRIX_PHASE5_0_RESULTS.json", root / "docs" / "reports" / "STRIX_PHASE5_0_RESULTS.json") if cand.exists()),
        root / "STRIX_PHASE5_0_RESULTS.json",
    )
    if p5_res.exists():
        try:
            d = json.loads(p5_res.read_text(encoding="utf-8"))
            out["phase5_0_summary"] = {
                "generated_at": d.get("generated_at", ""),
                "baseline_audit": d.get("baseline_audit", {}).get("summary", d.get("baseline_audit", {})),
                "agent_accountability_count": len((d.get("agent_accountability") or {}).get("agents", [])),
                "tool_accountability_count": len((d.get("tool_accountability") or {}).get("tools", [])),
                "ttp_coverage": d.get("ttp_coverage", {}).get("summary", {}),
            }
        except Exception as exc:
            out["phase5_0_error"] = str(exc)[:120]
    # 2. Live router slot health summary (aligned with observability._read_router_slot_summary)
    rs_p = (root / "logs" / "router_slot_state.json") if (root / "logs" / "router_slot_state.json").is_file() else (root / "router_slot_state.json")
    if rs_p.exists():
        try:
            from nexus.observability import _read_router_slot_summary

            rtr_sum = _read_router_slot_summary(rs_p)
            out["router_slots"] = {
                "total": rtr_sum["configured_slots"],
                "active": rtr_sum["ready_or_cooldown"] + rtr_sum["standby"],
                "ready_or_cooldown": rtr_sum["ready_or_cooldown"],
                "standby": rtr_sum["standby"],
                "admin_disabled": rtr_sum["admin_disabled"],
                "quarantined": rtr_sum["quarantined"],
                "hist_ok": rtr_sum["hist_ok"],
                "hist_fail": rtr_sum["hist_fail"],
                "updated_at": rtr_sum["updated_at"],
            }
        except Exception:
            pass
    # 3. Live CTF tool & 73-repo eval summary
    from ctf import CTFToolSelector
    ctf_inv = CTFToolSelector().discover_tools()
    out["ctf_tools"] = ctf_inv.get("summary", {})
    out["ctf_python_libraries"] = ctf_inv.get("python_libraries", {})
    eval_p = next(
        (cand for cand in (root / "CTF_EVALUATION_RESULTS.json", root / "docs" / "reports" / "CTF_EVALUATION_RESULTS.json") if cand.exists()),
        root / "CTF_EVALUATION_RESULTS.json",
    )
    if eval_p.exists():
        try:
            ev = json.loads(eval_p.read_text(encoding="utf-8"))
            out["ctf_73_repo_audit"] = ev.get("repository_audit_summary", {})
        except Exception:
            pass
    try:
        from nexus.mobile_security_intelligence import MOBILE_CVE_ADVISORIES, MOBILE_MASVS_METHODOLOGIES, discover_mobile_tools
        out["mobile_security"] = {
            "tools": discover_mobile_tools().get("summary", {}),
            "masvs_methodologies": len(MOBILE_MASVS_METHODOLOGIES),
            "mobile_cves": len(MOBILE_CVE_ADVISORIES),
        }
    except Exception:
        pass
    try:
        from nexus.semgrep_rules_intelligence import CLOUD_AND_SAST_METHODOLOGIES, get_semgrep_rules_stats
        out["semgrep_rules"] = get_semgrep_rules_stats()
    except Exception:
        pass
    try:
        from nexus.observability import compute_phase6_component_observability

        p6_snap = compute_phase6_component_observability(root)
        mc_info = dict(p6_snap.get("methodology_counts") or {})
        out["methodologies_summary"] = {
            "core_catalog": int(mc_info.get("core_catalog") or 180),
            "mobile_masvs_extended": int(mc_info.get("mobile_masvs_extended") or out.get("mobile_security", {}).get("masvs_methodologies", 36)),
            "cloud_and_sast_extended": int(mc_info.get("cloud_and_sast_extended") or 12),
            "extended_total": int(mc_info.get("extended_total") or 48),
            "combined_total": int(mc_info.get("full_runtime_total") or 228),
            "reference_only": int(mc_info.get("reference_only") or 24),
            "extended_runtime_integrated": bool(mc_info.get("extended_runtime_integrated", False)),
            "wired_stages": mc_info.get("wired_stages") or {},
            "wired_stages_count": int(mc_info.get("wired_stages_count") or 0),
            "total_stages": int(mc_info.get("total_stages") or 6),
        }
        out["skill_parity"] = dict(p6_snap.get("skill_parity") or {})
        out["adapter_summary"] = dict(p6_snap.get("adapter_wiring") or {})
        out["phase5_6_wiring"] = {
            "summary": dict(p6_snap.get("summary") or {}),
            "phase5_wiring": dict(p6_snap.get("phase5_wiring") or {}),
            "schema_version": p6_snap.get("schema_version"),
        }
    except Exception:
        pass
    try:
        from nexus.dynamic_tool_knowledge import audit_tool_intelligence_and_adapters

        dtk_audit = audit_tool_intelligence_and_adapters(include_full_audit=False)
        out["adapter_audit"] = dtk_audit
    except Exception:
        pass
    return out


@app.get("/api/sast/semgrep-rules")
def api_sast_semgrep_rules(query: str = "", language: str = "", cwe: str = "", category: str = "", limit: int = 15) -> dict[str, Any]:
    from nexus.semgrep_rules_intelligence import get_semgrep_rules_stats, search_semgrep_rules
    stats = get_semgrep_rules_stats()
    hits = search_semgrep_rules(query, language=language, cwe=cwe, category=category, limit=max(1, min(limit, 40))) if (query or language or cwe or category) else []
    return {"stats": stats, "count": len(hits), "results": hits}


@app.get("/api/sast/methodologies")
def api_sast_methodologies(domain: str = "") -> dict[str, Any]:
    from nexus.semgrep_rules_intelligence import CLOUD_AND_SAST_METHODOLOGIES
    items = CLOUD_AND_SAST_METHODOLOGIES
    if domain:
        items = [m for m in items if domain.lower() in m["domain"].lower()]
    return {"total": len(items), "methodologies": items}


@app.get("/api/intelligence/correlate")
def api_intelligence_correlate_get(signal: str = "", evidence: str = "", platform: str = "", limit: int = 5) -> dict[str, Any]:
    from nexus.unified_intelligence_correlator import correlate_intelligence
    return correlate_intelligence(signal, evidence_snippet=evidence, platform=platform, limit=limit)


@app.post("/api/intelligence/correlate")
def api_intelligence_correlate_post(payload: dict[str, Any]) -> dict[str, Any]:
    from nexus.unified_intelligence_correlator import correlate_intelligence, reconcile_llm_claim_with_tool_evidence
    res = correlate_intelligence(
        str(payload.get("signal") or ""),
        technologies=payload.get("technologies") if isinstance(payload.get("technologies"), list) else None,
        evidence_snippet=str(payload.get("evidence_snippet") or ""),
        platform=str(payload.get("platform") or ""),
        limit=int(payload.get("limit") or 5),
    )
    if payload.get("llm_claim") is not None:
        res["llm_tool_reconciliation"] = reconcile_llm_claim_with_tool_evidence(
            str(payload.get("llm_claim") or ""),
            payload.get("tool_outputs") if isinstance(payload.get("tool_outputs"), list) else [],
        )
    return res


@app.get("/api/mobile/tools")
def api_mobile_tools() -> dict[str, Any]:
    from nexus.mobile_security_intelligence import discover_mobile_tools
    return discover_mobile_tools()


@app.get("/api/mobile/methodologies")
def api_mobile_methodologies(platform: str = "", domain: str = "") -> dict[str, Any]:
    from nexus.mobile_security_intelligence import MOBILE_MASVS_METHODOLOGIES
    items = MOBILE_MASVS_METHODOLOGIES
    if platform:
        items = [m for m in items if m["platform"] in (platform.lower(), "cross_platform")]
    if domain:
        items = [m for m in items if domain.lower() in m["domain"].lower()]
    return {"total": len(items), "standard": "OWASP MASVS v2.1 / MASTG", "methodologies": items}


@app.get("/api/mobile/knowledge")
def api_mobile_knowledge(query: str = "", platform: str = "", domain: str = "", limit: int = 15) -> dict[str, Any]:
    from nexus.mobile_security_intelligence import MOBILE_CVE_ADVISORIES, search_mobile_kb
    from nexus.mobile_300_ecosystem import get_mobile_300_stats, search_mobile_300_all
    lim = max(1, min(limit, 30))
    hits = search_mobile_kb(query, platform=platform, domain=domain, limit=lim)
    m300 = search_mobile_300_all(query, platform=platform if platform.lower() in ("android", "ios") else "", limit=min(lim, 12))
    return {
        "count": len(hits),
        "query": query,
        "mobile_cves_total": len(MOBILE_CVE_ADVISORIES),
        "results": hits,
        "mobile_300_stats": get_mobile_300_stats(),
        "mobile_300_results": m300,
    }


@app.get("/api/mobile-300-ecosystem")
def api_mobile_300_ecosystem(query: str = "", platform: str = "", specialist_id: str = "", limit: int = 10) -> dict[str, Any]:
    from nexus.mobile_300_ecosystem import get_mobile_300_stats, search_mobile_300_all
    from nexus.mobile_security_intelligence import discover_mobile_tools
    lim = max(1, min(limit, 25))
    plat = platform.lower() if platform.lower() in ("android", "ios") else ""
    out: dict[str, Any] = {
        "ok": True,
        "stats": get_mobile_300_stats(),
        "tools": discover_mobile_tools(),
    }
    if query or plat or specialist_id:
        out["matches"] = search_mobile_300_all(query, platform=plat, specialist_id=specialist_id, limit=lim)
    return out


@app.post("/api/ctf/mode")
def api_ctf_set_mode(payload: dict[str, Any]) -> dict[str, Any]:
    from ctf import set_ctf_mode_enabled
    enabled = bool(payload.get("enabled", False))
    cfg = set_ctf_mode_enabled(enabled)
    return {"ok": True, "ctf_mode_enabled": bool(cfg.get("enabled", False)), "config": cfg}


@app.get("/api/web-tools-100")
def api_web_tools_100(refresh: int = 0, domain: str = "", specialist_id: str = "", q: str = "") -> dict[str, Any]:
    from nexus.kali_tool_intelligence import get_kali_web_100_snapshot

    snap = get_kali_web_100_snapshot(force_refresh=bool(refresh))
    tools = list(snap.get("tools") or [])
    dom_l = str(domain or "").strip().lower()
    sp_u = str(specialist_id or "").strip().upper()
    q_l = str(q or "").strip().lower()
    if dom_l or sp_u or q_l:
        filtered = []
        for t in tools:
            if dom_l and str(t.get("domain") or "").lower() != dom_l:
                continue
            if sp_u and sp_u != str(t.get("primary_agent") or "").upper() and sp_u not in [str(x).upper() for x in (t.get("supporting_agents") or [])]:
                continue
            if q_l:
                blob = " ".join([
                    str(t.get("tool_id") or ""),
                    str(t.get("display_name") or ""),
                    " ".join(t.get("capabilities") or []),
                    " ".join(t.get("mapped_methodologies") or []),
                ]).lower()
                if q_l not in blob:
                    continue
            filtered.append(t)
        snap["filtered_count"] = len(filtered)
        snap["tools"] = filtered
    return snap




import asyncio as _asyncio
import os as _os_dash
import socket as _socket
import threading as _threading
import time as _time_dash

_UTIL_ACC_CACHE_LOCK = _threading.Lock()
_UTIL_ACC_CACHE: dict[tuple[str, bool], tuple[float, dict[str, Any]]] = {}


@app.get("/api/utilization-accounting")
def api_get_utilization_accounting(project_id: str = "", include_historical: int = 1) -> dict[str, Any]:
    """Phase 4.8.2 truthful 12-state component utilization accounting endpoint (5s TTL cached)."""
    from nexus.observability import compute_utilization_accounting_snapshot

    inc_hist = bool(include_historical)
    cache_key = (str(project_id or ""), inc_hist)
    now_m = _time_dash.monotonic()
    with _UTIL_ACC_CACHE_LOCK:
        hit = _UTIL_ACC_CACHE.get(cache_key)
        if hit is not None and (now_m - hit[0]) < 5.0:
            return hit[1]

    store = _call_resolve_active_store(project_id, read_only=True)
    db_p = str(store.db_path) if store is not None and hasattr(store, "db_path") else ""
    native_dir = ""
    eff_pid = ""
    rid = ""
    if store is not None:
        eff_pid = Path(store.project_dir).name if getattr(store, "project_dir", None) else ""
        rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
        nt = (
            (store.load_run_dataset(rid, "native_run_telemetry", None) if (rid and hasattr(store, "load_run_dataset")) else None)
            or store.load_dataset("native_run_telemetry", {})
            or {}
        )
        if isinstance(nt, dict):
            native_dir = str(nt.get("native_run_dir") or nt.get("run_dir") or "")
        if not native_dir and rid and hasattr(store, "get_assessment_run"):
            try:
                rrec = store.get_assessment_run(rid) or {}
                native_dir = str(rrec.get("native_run_dir") or "")
            except Exception:
                native_dir = ""
        if not native_dir and getattr(store, "project_dir", None):
            try:
                from nexus.live_finding_lifecycle import find_active_native_run_dir_for_project
                found_nrd = find_active_native_run_dir_for_project(Path(store.project_dir), run_id=rid)
                if found_nrd:
                    native_dir = str(found_nrd)
            except Exception:
                pass
    snap = compute_utilization_accounting_snapshot(
        native_run_dir=native_dir or None,
        project_db_path=db_p or None,
        include_historical_summary=inc_hist,
    )
    snap["project_id"] = eff_pid or (project_id or "UNKNOWN")
    snap["run_id"] = rid or "UNKNOWN"
    now_store_u = _time_dash.monotonic()
    with _UTIL_ACC_CACHE_LOCK:
        if len(_UTIL_ACC_CACHE) >= 64 and cache_key not in _UTIL_ACC_CACHE:
            expired_u = [k for k, (ts, _) in _UTIL_ACC_CACHE.items() if (now_store_u - ts) >= 5.0]
            for k in expired_u:
                _UTIL_ACC_CACHE.pop(k, None)
            while len(_UTIL_ACC_CACHE) >= 64:
                oldest_u = min(_UTIL_ACC_CACHE, key=lambda k: _UTIL_ACC_CACHE[k][0])
                _UTIL_ACC_CACHE.pop(oldest_u, None)
        _UTIL_ACC_CACHE[cache_key] = (now_store_u, snap)
    return snap


@app.get("/api/lifecycle-accounting")
def api_get_lifecycle_accounting(project_id: str = "", run_id: str = "") -> dict[str, Any]:
    """
    Phase 4.8.3 Truthful Lifecycle Accounting Endpoint (`:9095/api/lifecycle-accounting` and `:9096/api/lifecycle-accounting`).
    Exposes the 11 separate dashboard lifecycle counters, 8-state verification counts, deduplicated chain states,
    7-state hypothesis counts, and 9-state investigation task counts.
    """
    from enterprise.state import AssessmentStateStore
    from nexus.observability import compute_lifecycle_accounting_snapshot

    store = _resolve_active_store(project_id)
    if store is None or not hasattr(store, "project_dir") or not (Path(store.project_dir) / "state.db").is_file():
        empty_11 = {
            "total_findings": 0,
            "independently_verified_findings": 0,
            "rejected_findings": 0,
            "awaiting_verification": 0,
            "verification_currently_active": 0,
            "unverified_closed_findings": 0,
            "inconclusive_findings": 0,
            "active_investigations": 0,
            "closed_inconclusive_investigations": 0,
            "interrupted_tasks": 0,
            "unexecuted_tasks": 0,
        }
        return {
            "available": False,
            "schema_version": "4.8.4",
            "project_id": project_id or "UNKNOWN",
            "run_id": run_id or "UNKNOWN",
            "counters_11": empty_11,
        }
    ro_store = AssessmentStateStore(Path(store.project_dir), read_only=True)
    snap = compute_lifecycle_accounting_snapshot(ro_store, run_id=run_id)
    snap["available"] = True
    return snap


@app.get("/api/verification-diagnostics")
def api_get_verification_diagnostics(project_id: str = "", run_id: str = "") -> dict[str, Any]:
    """
    Phase 4.8.4 Read-Only Verification Accounting Diagnostics Endpoint
    (`:9095/api/verification-diagnostics` and `:9096/api/verification-diagnostics`).
    Exposes the 11 verification accounting diagnostic counters, 10 review/waiting states,
    aggregated unverified reason counts, and per-finding unverified reason codes & explanations.
    """
    from enterprise.state import AssessmentStateStore
    from nexus.finding_accuracy import IndependentVerificationGuard
    from nexus.visual_brain_telemetry import redact_deep

    empty_diag_11 = {
        "total_unique_findings": 0,
        "findings_with_independent_review_records": 0,
        "findings_without_independent_review_records": 0,
        "accepted_independent_verdicts": 0,
        "rejected_independent_verdicts": 0,
        "inconclusive_verdicts": 0,
        "invalid_verification_records": 0,
        "missing_evidence_references": 0,
        "orphaned_verdicts": 0,
        "recorded_active_reviews": 0,
        "closed_unverified_findings": 0,
    }
    empty_states_10 = {
        "not_independently_reviewed": 0,
        "awaiting_review": 0,
        "review_currently_active": 0,
        "independently_verified": 0,
        "independently_rejected": 0,
        "inconclusive": 0,
        "not_verified": 0,
        "interrupted": 0,
        "blocked": 0,
        "unknown_or_missing_review_info": 0,
    }
    store = _resolve_active_store(project_id)
    if (store is None or not hasattr(store, "project_dir") or not (Path(store.project_dir) / "state.db").is_file()) and str(project_id or "").strip().startswith("CTF:"):
        from nexus.visual_brain_telemetry import build_findings_view
        fv_ctf = build_findings_view(str(project_id).strip(), limit=1000)
        tot_c = int(fv_ctf.get("total") or 0)
        ver_c = int(fv_ctf.get("independently_verified") or 0)
        rej_c = int(fv_ctf.get("independently_rejected") or 0)
        return {
            "available": True,
            "schema_version": "4.8.5",
            "project_id": str(fv_ctf.get("project_id") or project_id),
            "run_id": str(fv_ctf.get("run_id") or ""),
            "run_status": "completed",
            "is_live_running": bool(fv_ctf.get("is_live_running")),
            "raw_findings_count": int(fv_ctf.get("raw_findings_count") or tot_c),
            "duplicate_findings_suppressed": int(fv_ctf.get("duplicate_findings_suppressed") or 0),
            "verification_diagnostics_11": dict(fv_ctf.get("verification_diagnostics_11") or {
                **empty_diag_11,
                "total_unique_findings": tot_c,
                "findings_with_independent_review_records": ver_c + rej_c,
                "findings_without_independent_review_records": max(0, tot_c - ver_c - rej_c),
                "accepted_independent_verdicts": ver_c,
                "rejected_independent_verdicts": rej_c,
            }),
            "review_states_10": dict(fv_ctf.get("review_states_10") or empty_states_10),
            "verification_states_8_counts": dict(fv_ctf.get("verification_states_8_counts") or {}),
            "review_completeness_summary": dict(fv_ctf.get("review_completeness_summary") or {}),
            "session_review_status": dict(fv_ctf.get("session_review_status") or {}),
            "unverified_reasons_summary": dict(fv_ctf.get("unverified_reasons_summary") or {}),
            "findings": list(fv_ctf.get("findings") or []),
        }
    if store is None or not hasattr(store, "project_dir") or not (Path(store.project_dir) / "state.db").is_file():
        from nexus.finding_accuracy import (
            build_review_completeness_summary,
            get_manual_reviewer_checklist,
            get_verification_provenance_audit,
        )
        empty_rcs, empty_srs = build_review_completeness_summary(
            unique_findings=0,
            findings_with_independent_review=0,
            accepted_verdicts=0,
            rejected_verdicts=0,
            inconclusive_verdicts=0,
            invalid_records=0,
            missing_evidence=0,
            is_run_live=False,
            native_execution_status="UNKNOWN",
        )
        return {
            "available": False,
            "schema_version": "4.8.5",
            "project_id": project_id or "UNKNOWN",
            "run_id": run_id or "UNKNOWN",
            "run_status": "UNKNOWN",
            "is_live_running": False,
            "verification_diagnostics_11": empty_diag_11,
            "review_completeness_summary": empty_rcs,
            "session_review_status": empty_srs,
            "orphaned_records_audit": [],
            "verification_provenance_audit": get_verification_provenance_audit(),
            "manual_reviewer_checklist": get_manual_reviewer_checklist(),
            "review_states_10": empty_states_10,
            "unverified_reasons_summary": {},
            "findings": [],
        }

    ro_store = AssessmentStateStore(Path(store.project_dir), read_only=True)
    fa_snap = IndependentVerificationGuard(ro_store, run_id=run_id).get_accuracy_snapshot()
    findings_reasons = [
        {
            "finding_id": str(f.get("finding_id") or ""),
            "merged_finding_ids": list(f.get("merged_finding_ids") or [str(f.get("finding_id") or "")]),
            "title": str(f.get("title") or ""),
            "endpoint": str(f.get("endpoint") or "/"),
            "severity": str(f.get("severity") or "MEDIUM").upper(),
            "review_state_10": str(f.get("review_state_10") or "not_verified"),
            "verification_lifecycle_status": str(f.get("verification_lifecycle_status") or "not_verified"),
            "independent_verified": bool(f.get("independent_verified")),
            "verified_by": str(f.get("verified_by") or ""),
            "seal_sha256": str(f.get("seal_sha256") or ""),
            "seal_valid": f.get("seal_valid"),
            "unverified_reason_code": str(f.get("unverified_reason_code") or ""),
            "unverified_reason_detail": str(f.get("unverified_reason_detail") or ""),
        }
        for f in (fa_snap.get("findings") or [])
    ]
    return redact_deep({
        "available": True,
        "schema_version": "4.8.5",
        "project_id": str(fa_snap.get("project_id") or project_id or "UNKNOWN"),
        "run_id": str(fa_snap.get("run_id") or run_id or "UNKNOWN"),
        "run_status": str(fa_snap.get("run_status") or "unknown"),
        "is_live_running": bool(fa_snap.get("is_run_live")),
        "raw_findings_count": int(fa_snap.get("raw_findings_count") or 0),
        "duplicate_findings_suppressed": int(fa_snap.get("duplicate_findings") or 0),
        "verification_diagnostics_11": dict(fa_snap.get("verification_diagnostics_11") or empty_diag_11),
        "review_completeness_summary": dict(fa_snap.get("review_completeness_summary") or {}),
        "session_review_status": dict(fa_snap.get("session_review_status") or {}),
        "orphaned_records_audit": list(fa_snap.get("orphaned_records_audit") or []),
        "verification_provenance_audit": dict(fa_snap.get("verification_provenance_audit") or {}),
        "manual_reviewer_checklist": list(fa_snap.get("manual_reviewer_checklist") or []),
        "review_states_10": dict(fa_snap.get("review_states_10") or empty_states_10),
        "unverified_reasons_summary": dict(fa_snap.get("unverified_reasons_summary") or {}),
        "findings": findings_reasons,
    })


@app.get("/api/review-completeness")
def api_get_review_completeness(project_id: str = "", run_id: str = "") -> dict[str, Any]:
    """
    Phase 4.8.5 Read-Only Review Completeness & Provenance Assurance Endpoint
    (`:9095/api/review-completeness` and `:9096/api/review-completeness`).
    Separates completed discovery/execution from completed independent review without
    altering native execution status, and exposes the 9-field review completeness summary,
    orphaned record audit, unkeyed SHA-256 provenance limitations, and offline manual reviewer checklist.
    """
    diag = api_get_verification_diagnostics(project_id=project_id, run_id=run_id)
    return {
        "available": bool(diag.get("available")),
        "schema_version": "4.8.5",
        "project_id": diag.get("project_id", "UNKNOWN"),
        "run_id": diag.get("run_id", "UNKNOWN"),
        "native_execution_status": diag.get("run_status", "UNKNOWN"),
        "is_live_running": bool(diag.get("is_live_running")),
        "session_review_status": diag.get("session_review_status") or {},
        "review_completeness_summary": diag.get("review_completeness_summary") or {},
        "orphaned_records_audit": diag.get("orphaned_records_audit") or [],
        "verification_provenance_audit": diag.get("verification_provenance_audit") or {},
        "manual_reviewer_checklist": diag.get("manual_reviewer_checklist") or [],
    }


@app.get("/api/phase49-research")
def api_get_phase49_research(project_id: str = "", run_id: str = "", include_repos: bool = False) -> dict[str, Any]:
    """
    Phase 4.9 Read-Only Research, Knowledge Quality, Reasoning Evaluation & 17-State Utilization Endpoint
    (served with 100% parity on `:9095/api/phase49-research` and `:9096/api/phase49-research`).
    Preserves Phase 4.8.5 discovery-vs-independent-review completeness accounting.
    """
    from nexus.phase49_utilization_tracker import compute_phase49_utilization_and_observability

    snap = compute_phase49_utilization_and_observability()
    rev_comp = api_get_review_completeness(project_id=project_id, run_id=run_id)
    out = dict(snap)
    if not include_repos:
        out["repositories_count"] = len(snap.get("repositories") or [])
        out["selected_repositories"] = [
            r for r in (snap.get("repositories") or []) if (r.get("states") or {}).get("selected")
        ]
        out.pop("repositories", None)
    out["review_completeness"] = {
        "project_id": rev_comp.get("project_id", "UNKNOWN"),
        "run_id": rev_comp.get("run_id", "UNKNOWN"),
        "native_execution_status": rev_comp.get("native_execution_status", "UNKNOWN"),
        "session_review_status": rev_comp.get("session_review_status") or {},
        "review_completeness_summary": rev_comp.get("review_completeness_summary") or {},
        "orphaned_records_count": len(rev_comp.get("orphaned_records_audit") or []),
    }
    try:
        from nexus.visual_brain_telemetry import redact_deep as _rd

        return _rd(out)
    except Exception:
        return out


@app.get("/api/external-integrations")
def api_get_external_integrations(query: str = "", limit: int = 5, project_id: str = "") -> dict[str, Any]:
    """
    Read-only status & search endpoint for `six2dez/burp-ai-agent` defensive passive HTTP
    intelligence (`nexus/burp_ai_passive_intel.py`) and `mukul975/Anthropic-Cybersecurity-Skills`
    818-skill zero-gap mapping (`nexus/anthropic_skills_mapper.py`).
    Served with 100% parity on `:9095/api/external-integrations` and `:9096/api/brain/external-integrations`.
    """
    from nexus.anthropic_skills_mapper import MAP_MANIFEST_JSON, search_anthropic_cybersec_skills
    from nexus.burp_ai_passive_intel import (
        BURP_AI_COMMIT_SHA,
        BURP_AI_LICENSE,
        BURP_AI_SOURCE_REPO,
        GLOBAL_SCAN_KB,
        LOCAL_FINDING_SKIP_CONFIDENCE,
        SECRET_SHAPES,
        McpToolSecTierGate,
        hydrate_scan_kb_from_project_store,
    )

    ro_store = _call_resolve_active_store(project_id, read_only=True)
    hydrate_scan_kb_from_project_store(ro_store, scan_kb=GLOBAL_SCAN_KB)

    manifest_summary: dict[str, Any] = {}
    if MAP_MANIFEST_JSON.is_file():
        raw_m = json.loads(MAP_MANIFEST_JSON.read_text(encoding="utf-8"))
        manifest_summary = {
            "schema_version": raw_m.get("schema_version"),
            "generated_at_utc": raw_m.get("generated_at_utc"),
            "repositories": raw_m.get("repositories"),
            "database_integrity": raw_m.get("database_integrity"),
        }

    q_clean = (query or "").strip()
    lim_clamped = max(1, min(20, int(limit or 5)))
    sample_matches = search_anthropic_cybersec_skills(q_clean, limit=lim_clamped) if q_clean else []
    aoss_stats: dict[str, Any] = {}
    aoss_matches: list[dict[str, Any]] = []
    try:
        from nexus.offensive_security_skills_mapper import get_offensive_skills_stats, search_offensive_skills
        aoss_stats = get_offensive_skills_stats()
        if q_clean:
            aoss_matches = search_offensive_skills(q_clean, limit=lim_clamped)
    except Exception:
        pass

    curated_500_stats: dict[str, Any] = {}
    curated_500_matches: list[dict[str, Any]] = []
    try:
        from nexus.curated_500_skills_mapper import get_curated_500_skills_stats, search_curated_500_skills
        curated_500_stats = get_curated_500_skills_stats()
        if q_clean:
            curated_500_matches = search_curated_500_skills(q_clean, limit=lim_clamped)
    except Exception:
        pass

    out = {
        "ok": True,
        "manifest": manifest_summary,
        "awesome_offensive_security_skills": aoss_stats,
        "curated_500_security_skills": curated_500_stats,
        "burp_ai_passive_intel": {
            "source_repo": BURP_AI_SOURCE_REPO,
            "commit_sha": BURP_AI_COMMIT_SHA,
            "license": BURP_AI_LICENSE,
            "secret_shapes_count": len(SECRET_SHAPES),
            "local_finding_skip_confidence": LOCAL_FINDING_SKIP_CONFIDENCE,
            "active_offensive_scanners_excluded": True,
            "mcp_sec_tier_samples": {
                "strix_kb_search": McpToolSecTierGate.classify_tool("strix_kb_search").value,
                "strix_route_skills": McpToolSecTierGate.classify_tool("strix_route_skills").value,
                "unknown_external_tool": McpToolSecTierGate.classify_tool("unknown_external_tool").value,
            },
            "shared_scan_kb": GLOBAL_SCAN_KB.snapshot(),
        },
        "query": q_clean,
        "query_matches": sample_matches,
        "awesome_offensive_matches": aoss_matches,
        "curated_500_matches": curated_500_matches,
    }
    try:
        from nexus.visual_brain_telemetry import redact_deep as _rd

        return _rd(out)
    except Exception:
        return out


@app.get("/api/modules-activity")
def api_get_modules_activity(project_id: str = "") -> dict[str, Any]:
    """
    Unified Brain Activity, Module Utilization & 12-Engine Intelligence status endpoint.
    Served with 100% parity on `:9095/api/modules-activity` and `:9096/api/brain/modules-activity`.
    """
    from nexus.visual_brain_telemetry import build_modules_and_intelligence_activity

    return build_modules_and_intelligence_activity(project_id)


@app.get("/api/extended-ecosystem")
def api_get_extended_ecosystem(query: str = "", limit: int = 8) -> dict[str, Any]:
    """Read-only status & live search across 200 Methods, 200 TTPs, 20 MCP tools, 500 Enriched Skills, and Best 200 GitHub Repos."""
    from nexus.visual_brain_telemetry import get_extended_ecosystem_snapshot

    return get_extended_ecosystem_snapshot(query=query, limit=limit)


@app.get("/api/findings/combined-pdf")
def api_get_combined_findings_pdf(project_id: str = "", refresh: int = 0, authorization: str | None = Header(default=None)):
    """
    Compile (or serve up-to-date) `ALL_FINDINGS_COMBINED.pdf` combining all individual
    finding report files in the exact STRIX finding format.
    Served on `:9195/api/findings/combined-pdf` and `:9196/api/brain/findings/combined-pdf`.
    """
    import re as _re_pdf
    from fastapi.responses import FileResponse
    from nexus.enterprise_p65.auth_guard import enforce_rbac
    from enterprise.combined_findings_pdf import generate_combined_findings_pdf
    from nexus.live_finding_lifecycle import find_active_native_run_dir_for_project
    from nexus.visual_brain_telemetry import (
        _match_local_native_run_dir,
        _resolve_standalone_native_run_dir,
    )

    req_pid_pdf = (project_id or "").strip()
    enforce_rbac(authorization, "reports:read", target_project=req_pid_pdf or None)
    _pdf_sec_headers = {
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
    }
    if req_pid_pdf.startswith("CTF:"):
        cid_name = req_pid_pdf.split("CTF:", 1)[1].strip()
        if not cid_name or "/" in cid_name or "\\" in cid_name or ".." in cid_name:
            raise HTTPException(status_code=400, detail="Invalid CTF project identifier")
        ctf_dir = STRIX_DIR / "ctf_projects" / cid_name
        if not ctf_dir.is_dir():
            raise HTTPException(status_code=404, detail=f"CTF project not found: {req_pid_pdf}")
        from nexus.doc_platform.lifecycle_engine import DocumentationLifecycleEngine, _default_doc_state_root
        doc_root = _default_doc_state_root()
        eng = DocumentationLifecycleEngine(state_root=doc_root)
        slug_c = _re_pdf.sub(r"[^A-Za-z0-9._-]+", "_", req_pid_pdf).strip("_")[:80] or "ctf_project"
        rep_out = doc_root / "native_reports" / slug_c / "reports"
        rep_out.mkdir(parents=True, exist_ok=True)
        res_c = eng.generate_project_document(
            project_id=req_pid_pdf,
            project_dir=ctf_dir,
            profile_id="complete_technical",
            appearance_id="enterprise_navy",
            include_docx=False,
            force=bool(refresh),
            reports_dir_override=rep_out,
        )
        pdf_path_s = str(res_c.get("pdf_path") or "")
        if not res_c.get("ok") or not pdf_path_s or not Path(pdf_path_s).is_file():
            raise HTTPException(status_code=500, detail=f"Failed to render PDF for {req_pid_pdf}")
        return FileResponse(
            path=pdf_path_s,
            media_type="application/pdf",
            filename=f"{cid_name}_FINDINGS.pdf",
            headers=_pdf_sec_headers,
        )

    standalone_nrd = _resolve_standalone_native_run_dir(req_pid_pdf)
    if standalone_nrd is not None:
        eff_pid = f"NATIVE:{standalone_nrd.name}"
        rid = standalone_nrd.name
        domain = standalone_nrd.name
        try:
            rj_path = standalone_nrd / "run.json"
            if rj_path.is_file():
                rj = json.loads(rj_path.read_text(encoding="utf-8", errors="ignore"))
                for ti in (rj.get("targets_info") or []):
                    if isinstance(ti, dict):
                        raw_t = str((ti.get("details") or {}).get("target_url") or ti.get("original") or "").strip()
                        if raw_t:
                            domain = Path(raw_t).name if raw_t.startswith("/") else raw_t
                            break
        except Exception:
            pass
        import desktop_sync as _ds_nat
        _, _nat_rtype = _ds_nat.classify_report_type([domain], domain=domain, run_dir=standalone_nrd)
        _nat_pdf_name = _ds_nat.format_combined_pdf_filename(domain, _nat_rtype, ext="pdf")
        _nat_html_name = _ds_nat.format_combined_pdf_filename(domain, _nat_rtype, ext="html")
        _nat_md_name = _ds_nat.format_combined_pdf_filename(domain, _nat_rtype, ext="md")
        _nat_desk_dir = _ds_nat.resolve_report_dir(_ds_nat.extract_domain_folder([domain]), [domain], run_dir=standalone_nrd)
        _nat_desk_dir.mkdir(parents=True, exist_ok=True)
        out_pdf = standalone_nrd / _nat_pdf_name
        mirrors = [_nat_desk_dir / _nat_pdf_name]
        if (standalone_nrd / "vulnerabilities").is_dir():
            mirrors.append(standalone_nrd / "vulnerabilities" / _nat_pdf_name)
        fallback_f: list[dict[str, Any]] = []
        vp = standalone_nrd / "vulnerabilities.json"
        if vp.is_file():
            try:
                raw_vf = json.loads(vp.read_text(encoding="utf-8", errors="ignore"))
                fallback_f = raw_vf if isinstance(raw_vf, list) else list(raw_vf.get("vulnerabilities") or [])
            except Exception:
                fallback_f = []
        res = generate_combined_findings_pdf(
            standalone_nrd,
            output_pdf_path=out_pdf,
            output_html_path=standalone_nrd / _nat_html_name,
            output_md_path=standalone_nrd / _nat_md_name,
            mirror_pdf_paths=mirrors,
            domain=domain,
            project_id=eff_pid,
            run_id=rid,
            fallback_findings=fallback_f,
            skip_if_unchanged=not bool(refresh),
        )
        if not res.get("ok") or not out_pdf.is_file():
            raise HTTPException(status_code=500, detail=f"Failed to render {_nat_pdf_name}")
        return FileResponse(
            path=str(out_pdf),
            media_type="application/pdf",
            filename=_nat_pdf_name,
            headers=_pdf_sec_headers,
        )

    ro_store = _call_resolve_active_store(project_id, read_only=True)
    if ro_store is None or not getattr(ro_store, "project_dir", None):
        raise HTTPException(status_code=404, detail="No active STRIX project found")

    pdir = Path(ro_store.project_dir)
    proj = ro_store.load_project() or {}
    eff_pid = str(proj.get("project_id") or pdir.name)
    rid = str(ro_store.get_active_run_id() if hasattr(ro_store, "get_active_run_id") else "")
    domain = str((proj.get("manifest") or {}).get("primary_domain") or proj.get("primary_domain") or eff_pid)

    # Prefer the directory with the freshest/most complete vulnerabilities/*.md set (supports web + local/mobile runs!)
    source_base = pdir
    matched_nrd: Path | None = None
    prj_md_cnt = len(list((pdir / "vulnerabilities").glob("*.md"))) if (pdir / "vulnerabilities").is_dir() else 0
    try:
        nrd = find_active_native_run_dir_for_project(pdir, run_id=rid) or _match_local_native_run_dir(pdir, proj)
        if nrd and nrd.is_dir():
            matched_nrd = nrd
            if (nrd / "vulnerabilities").is_dir():
                nrd_md_cnt = len(list((nrd / "vulnerabilities").glob("*.md")))
                if nrd_md_cnt > prj_md_cnt:
                    source_base = nrd
            elif (nrd / "vulnerabilities.json").is_file() and prj_md_cnt == 0:
                source_base = nrd
    except Exception:
        pass

    fallback_f = []
    try:
        p08 = (
            (ro_store.load_run_dataset(rid, "p08_validated_findings", None) if (rid and hasattr(ro_store, "load_run_dataset")) else None)
            or ro_store.load_dataset("p08_validated_findings", {})
            or {}
        )
        if isinstance(p08, dict):
            fallback_f = list(p08.get("all_findings") or [])
        if not fallback_f and rid and hasattr(ro_store, "get_run_findings"):
            fallback_f = list(ro_store.get_run_findings(rid) or [])
        if not fallback_f and matched_nrd and (matched_nrd / "vulnerabilities.json").is_file():
            raw_vf = json.loads((matched_nrd / "vulnerabilities.json").read_text(encoding="utf-8", errors="ignore"))
            fallback_f = raw_vf if isinstance(raw_vf, list) else list(raw_vf.get("vulnerabilities") or [])
    except Exception:
        fallback_f = []

    _desk_cat_dir: Path | None = None
    _pdf_fname = "ALL_FINDINGS_COMBINED.pdf"
    _html_fname = "ALL_FINDINGS_COMBINED.html"
    _md_fname = "ALL_FINDINGS_COMBINED.md"
    try:
        import desktop_sync as _ds_pdf
        _manifest_pdf = proj.get("manifest") if isinstance(proj.get("manifest"), dict) else {}
        _pdf_targets = [
            str(_manifest_pdf.get("cli_target") or ""),
            str(_manifest_pdf.get("seed_url") or proj.get("seed_url") or ""),
            domain,
        ]
        _pdf_folder = _ds_pdf.extract_domain_folder([t for t in _pdf_targets if t])
        _, _pdf_rtype = _ds_pdf.classify_report_type(_pdf_targets, domain=domain, run_dir=matched_nrd)
        _desk_cat_dir = _ds_pdf.resolve_report_dir(
            _pdf_folder,
            _pdf_targets,
            run_dir=matched_nrd,
        )
        _desk_cat_dir.mkdir(parents=True, exist_ok=True)
        _pdf_fname = _ds_pdf.format_combined_pdf_filename(_pdf_folder, _pdf_rtype, ext="pdf")
        _html_fname = _ds_pdf.format_combined_pdf_filename(_pdf_folder, _pdf_rtype, ext="html")
        _md_fname = _ds_pdf.format_combined_pdf_filename(_pdf_folder, _pdf_rtype, ext="md")
    except Exception:
        pass

    out_pdf = pdir / "reports" / _pdf_fname
    mirrors = [pdir / _pdf_fname, pdir / "ALL_FINDINGS_COMBINED.pdf", pdir / "reports" / "ALL_FINDINGS_COMBINED.pdf"]
    if (pdir / "vulnerabilities").is_dir():
        mirrors.append(pdir / "vulnerabilities" / _pdf_fname)
        mirrors.append(pdir / "vulnerabilities" / "ALL_FINDINGS_COMBINED.pdf")
    if matched_nrd and matched_nrd.is_dir():
        mirrors.append(matched_nrd / _pdf_fname)
        mirrors.append(matched_nrd / "ALL_FINDINGS_COMBINED.pdf")
    if _desk_cat_dir is not None:
        _desk_export_dir = (
            _desk_cat_dir / "04_Enterprise_Audit_Exports"
            if (_desk_cat_dir / "04_Enterprise_Audit_Exports").is_dir()
            else _desk_cat_dir
        )
        mirrors.append(_desk_export_dir / _pdf_fname)
        mirrors.append(_desk_export_dir / "ALL_FINDINGS_COMBINED.pdf")
    mirrors = list(dict.fromkeys([mp for mp in mirrors if mp != out_pdf]))

    res = generate_combined_findings_pdf(
        source_base,
        output_pdf_path=out_pdf,
        output_html_path=pdir / "reports" / _html_fname,
        output_md_path=pdir / "reports" / _md_fname,
        mirror_pdf_paths=mirrors,
        false_positives_dir=pdir / "false_positives",
        fallback_false_positives=list((p08.get("false_positives") or [])) if isinstance(p08, dict) else [],
        domain=domain,
        project_id=eff_pid,
        run_id=rid,
        fallback_findings=fallback_f,
        skip_if_unchanged=not bool(refresh),
    )
    if res.get("ok"):
        import shutil as _shutil_pdf

        for _src_nm, _all_nm in ((_html_fname, "ALL_FINDINGS_COMBINED.html"), (_md_fname, "ALL_FINDINGS_COMBINED.md")):
            _src_rep = pdir / "reports" / _src_nm
            _dst_rep = pdir / "reports" / _all_nm
            if _src_rep.is_file() and _src_rep != _dst_rep:
                try:
                    _shutil_pdf.copy2(_src_rep, _dst_rep)
                except OSError:
                    pass
        # Also mirror Enterprise Batch Export (.pdf/.md) cleanly to project root & Desktop folder
        for _ent_fn in ("Enterprise_Vulnerability_Findings_Report.pdf", "Enterprise_Vulnerability_Findings_Report.md"):
            _ent_src = pdir / "reports" / _ent_fn
            if _ent_src.is_file():
                for _ent_dst_dir in [pdir] + ([_desk_cat_dir] if _desk_cat_dir is not None else []):
                    _ent_dst = _ent_dst_dir / _ent_fn
                    if _ent_dst != _ent_src:
                        try:
                            _shutil_pdf.copy2(_ent_src, _ent_dst)
                        except OSError:
                            pass
    if not res.get("ok") or not out_pdf.is_file():
        raise HTTPException(status_code=500, detail=f"Failed to render {_pdf_fname}")

    return FileResponse(
        path=str(out_pdf),
        media_type="application/pdf",
        filename=_pdf_fname,
        headers=_pdf_sec_headers,
    )


# Phase 3.2 — Read-Only STRIX Visual Brain Telemetry & Observatory (`/brain`, `/api/brain/*`)
try:
    from nexus.visual_brain_telemetry import (
        create_visual_brain_router,
        reset_visual_brain_shutdown,
        set_store_resolver,
        signal_visual_brain_shutdown,
    )
    set_store_resolver(_resolve_active_store)
    app.include_router(create_visual_brain_router(include_enterprise_ui_assets=False))
except Exception:
    def signal_visual_brain_shutdown() -> int:  # type: ignore[misc]
        return 0

    def reset_visual_brain_shutdown() -> None:  # type: ignore[misc]
        pass

# STRIX Enterprise Unified UI Shell & 10-Theme Platform Router (`/`, `/ui/*`, `/api/ui/*`)
try:
    from nexus.enterprise_ui_api import create_enterprise_ui_router
    app.include_router(create_enterprise_ui_router(resolve_store_fn=_call_resolve_active_store))
except Exception as _eui_exc:
    @app.get("/", response_class=HTMLResponse)
    def fallback_index() -> HTMLResponse:
        raise HTTPException(status_code=500, detail=f"Enterprise UI failed to initialize: {_eui_exc}")

# Phase 6.5 — Selective Zen Enterprise Governance Router (`/api/enterprise/p65/*`, lazy-loaded)
try:
    from nexus.enterprise_p65.api_router import create_p65_enterprise_router
    app.include_router(create_p65_enterprise_router(resolve_store_fn=_call_resolve_active_store))
except Exception as _p65_exc:
    print(f"[STRIX][WARN] Phase 6.5 enterprise router failed to mount: {_p65_exc}", flush=True)

# Phase 6.6 — Unified Automatic Documentation & Visual Reporting Router (`/api/docs/*`, lazy-loaded)
try:
    from nexus.doc_platform.api_router import create_p66_documentation_router
    app.include_router(create_p66_documentation_router(resolve_store_fn=_call_resolve_active_store))
except Exception as _p66_exc:
    print(f"[STRIX][WARN] Phase 6.6 documentation router failed to mount: {_p66_exc}", flush=True)

# Phase 6.9 — Strictly Read-Only Backend Observability & 5-Mode Visual Brain Router (`/api/observability/p69/*`)
try:
    from nexus.observability_p69.api_router import create_p69_observability_router
    app.include_router(create_p69_observability_router())
except Exception as _p69_exc:
    print(f"[STRIX][WARN] Phase 6.9 observability router failed to mount: {_p69_exc}", flush=True)

# Phase 6.7 — Unified Evidence Assurance & Advisory Review Intelligence Router (`/api/evidence-assurance/p67/*`)
try:
    from nexus.evidence_assurance_p67.api_router import create_p67_evidence_assurance_router
    app.include_router(create_p67_evidence_assurance_router())
except Exception as _p67_exc:
    print(f"[STRIX][WARN] Phase 6.7 evidence assurance router failed to mount: {_p67_exc}", flush=True)

# Phase 6.10 — Clean-Room ARTEX-Inspired Visual Intelligence, Traffic, Lineage & Resource APIs (`/api/p610/*`)
try:
    from nexus.artex_p610.visual_intelligence_api import register_artex_p610_routes
    register_artex_p610_routes(app)
except Exception as _p610_exc:
    print(f"[STRIX][WARN] Phase 6.10 visual intelligence router failed to mount: {_p610_exc}", flush=True)

# Phase 8.0 — Strictly Read-Only Application, Knowledge, Evidence & Reasoning Intelligence (`/api/v8/intelligence/*`)
try:
    from nexus.v8_intelligence.api_router import create_v8_intelligence_router
    app.include_router(create_v8_intelligence_router())
except Exception as _v8_exc:
    print(f"[STRIX][WARN] Phase 8.0 intelligence router failed to mount: {_v8_exc}", flush=True)

# Phase 8.2 — Strictly Read-Only Cognitive Intelligence, Reasoning & Quality Assurance (`/api/v82/cognitive/*`)
try:
    import nexus as _nexus_pkg
    _cand_nexus = str(_SELF_DIR / "nexus")
    if _SELF_DIR != STRIX_DIR and _cand_nexus not in getattr(_nexus_pkg, "__path__", []):
        _nexus_pkg.__path__.insert(0, _cand_nexus)
    from nexus.v82_cognitive.api_router import create_v82_cognitive_router
    app.include_router(create_v82_cognitive_router())
except Exception as _v82_exc:
    print(f"[STRIX][WARN] Phase 8.2 cognitive router failed to mount: {_v82_exc}", flush=True)


class StrixMultiSocketServer(uvicorn.Server):
    """
    Unified multi-socket Uvicorn server with immediate SSE wakeup on SIGINT/SIGTERM
    and bounded `timeout_graceful_shutdown=2` so systemd restarts complete in <250ms
    with clean exit code 0, zero forced SIGKILL, and zero stale sockets.
    """

    def handle_exit(self, sig: int, frame: Any) -> None:
        try:
            signal_visual_brain_shutdown()
        except Exception:
            pass
        super().handle_exit(sig, frame)
        # Prevent post-drain SIGTERM self-raise (-15) after clean graceful shutdown
        import signal as _sig_mod
        if hasattr(self, "_captured_signals") and sig == _sig_mod.SIGTERM:
            try:
                self._captured_signals = [s for s in self._captured_signals if s != _sig_mod.SIGTERM]
            except Exception:
                pass


def purge_all_dashboard_expired_caches() -> dict[str, Any]:
    """Thread-safely purge expired entries across dashboard, UI, graph, and telemetry caches."""
    now_m = _time_dash.monotonic()
    stats: dict[str, Any] = {}
    try:
        from nexus.cache_utils import purge_all_expired_caches
        stats["bounded_ttl"] = purge_all_expired_caches()
    except Exception:
        stats["bounded_ttl"] = {"error": True}
    try:
        from nexus.enterprise_ui_api import purge_expired_ui_caches
        stats["ui_caches"] = purge_expired_ui_caches(max_age_sec=120.0)
    except Exception:
        stats["ui_caches"] = {"error": True}

    exec_purged = 0
    with _EXEC_STATE_TTL_CACHE_LOCK:
        for k in [k for k, (ts, _) in list(_EXEC_STATE_TTL_CACHE.items()) if (now_m - ts) >= 5.0]:
            _EXEC_STATE_TTL_CACHE.pop(k, None)
            exec_purged += 1
    util_purged = 0
    with _UTIL_ACC_CACHE_LOCK:
        for k in [k for k, (ts, _) in list(_UTIL_ACC_CACHE.items()) if (now_m - ts) >= 15.0]:
            _UTIL_ACC_CACHE.pop(k, None)
            util_purged += 1
    stats["exec_state_purged"] = exec_purged
    stats["util_acc_purged"] = util_purged

    kb_graph_purged = 0
    try:
        from nexus import knowledge_brain_graph as _kbg
        with _kbg._GRAPH_CACHE_LOCK:
            for k in [k for k, tup in list(_kbg._GRAPH_CACHE.items()) if (now_m - tup[0]) >= 30.0]:
                _kbg._GRAPH_CACHE.pop(k, None)
                kb_graph_purged += 1
    except Exception:
        pass
    stats["kb_graph_purged"] = kb_graph_purged

    vb_purged = 0
    try:
        from nexus import visual_brain_telemetry as _vbt
        with _vbt._VB_CACHE_LOCK:
            for k in [k for k, tup in list(_vbt._LIVE_PROJECTS_CACHE.items()) if (now_m - tup[0]) >= 60.0]:
                _vbt._LIVE_PROJECTS_CACHE.pop(k, None)
                vb_purged += 1
            for _m in (_vbt._VB_PROJECT_ROW_CACHE, _vbt._CTX_CACHE, _vbt._LITE_TELEM_CACHE):
                while len(_m) > 64:
                    _m.pop(next(iter(_m)), None)
                    vb_purged += 1
    except Exception:
        pass
    stats["vb_purged"] = vb_purged

    ctf_graph_purged = 0
    try:
        from nexus import ctf_brain_graph as _cbg
        for k, tup in list(_cbg._CTF_GRAPH_CACHE.items()):
            if (now_m - tup[0]) >= 60.0:
                _cbg._CTF_GRAPH_CACHE.pop(k, None)
                ctf_graph_purged += 1
    except Exception:
        pass
    stats["ctf_graph_purged"] = ctf_graph_purged
    return stats


def serve_dashboard(
    *,
    ports: list[int] | None = None,
    host: str = "127.0.0.1",
    graceful_timeout: int = 2,
    log_level: str = "warning",
) -> None:
    global _BOUND_DASHBOARD_PORTS
    from strix_paths import RESERVED_ENTERPRISE_PORTS, get_active_port
    if not ports:
        raw_p = _os_dash.environ.get(
            "STRIX_DASHBOARD_PORTS",
            f"{get_active_port('dashboard')},{get_active_port('brain')}",
        ).strip()
        ports = [int(x.strip()) for x in raw_p.split(",") if x.strip().isdigit()]
    if not ports:
        ports = [get_active_port("dashboard"), get_active_port("brain")]
    for _p in ports:
        if int(_p) in RESERVED_ENTERPRISE_PORTS:
            raise SystemExit(f"[ERROR] Refusing reserved Enterprise port {_p} in STRIX CTF Dashboard.")
    # Deduplicate preserving order
    ports = list(dict.fromkeys(ports))
    _BOUND_DASHBOARD_PORTS = list(ports)

    reset_visual_brain_shutdown()

    def _bg_prewarm_caches() -> None:
        try:
            import time as _t_w
            _t_w.sleep(2.5 if _os_dash.environ.get("STRIX_TEST_MODE", "").strip() == "1" else 0.5)
            from nexus.visual_brain_telemetry import _list_projects_with_live_status, build_overview
            from nexus.enterprise_ui_api import _scan_historical_runs, _collect_enterprise_projects_summary, _collect_global_verified_by_day, _count_kb_inventory
            if _os_dash.environ.get("STRIX_TEST_MODE", "").strip() == "1":
                _list_projects_with_live_status(limit=25)
                build_overview("")
                return
            _list_projects_with_live_status(limit=80)
            _scan_historical_runs()
            _collect_enterprise_projects_summary()
            _collect_global_verified_by_day()
            _count_kb_inventory()
            build_overview("")
            from nexus.knowledge_brain_graph import build_knowledge_graph_view
            build_knowledge_graph_view("", mode="global")
            # Phase 6.8: Compute Phase 6 component observability lazily on request (~45.5 MiB idle RSS saved)
            try:
                from nexus.artex_p610.defensive_guards import trim_process_heap_bounded
                trim_process_heap_bounded(min_interval_sec=0.0)
            except Exception:
                pass
        except Exception:
            pass

    import threading as _th_w
    _th_w.Thread(target=_bg_prewarm_caches, daemon=True, name="strix-ui-warmup").start()

    def _bg_periodic_heap_hygiene() -> None:
        import gc as _gc_h
        import time as _t_h
        while True:
            _t_h.sleep(90.0)
            try:
                purge_all_dashboard_expired_caches()
                _gc_h.collect()
                from nexus.artex_p610.defensive_guards import trim_process_heap_bounded
                trim_process_heap_bounded(min_interval_sec=60.0)
            except Exception:
                pass

    _th_w.Thread(target=_bg_periodic_heap_hygiene, daemon=True, name="strix-heap-hygiene").start()

    bound_sockets: list[_socket.socket] = []
    try:
        for p in ports:
            sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
            sock.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
            sock.bind((host, int(p)))
            sock.setblocking(False)
            bound_sockets.append(sock)

        cfg = uvicorn.Config(
            app,
            host=host,
            port=int(ports[0]),
            log_level=log_level,
            timeout_graceful_shutdown=max(1, int(graceful_timeout)),
        )
        server = StrixMultiSocketServer(cfg)
        _asyncio.run(server.serve(sockets=bound_sockets))
    finally:
        try:
            signal_visual_brain_shutdown()
        except Exception:
            pass
        for s in bound_sockets:
            try:
                s.close()
            except OSError:
                pass


if __name__ == "__main__":
    import argparse as _ap

    _parser = _ap.ArgumentParser(description="STRIX Unified Skill & Visual Brain Dashboard")
    _parser.add_argument("--host", default="127.0.0.1")
    _parser.add_argument("--port", type=int, default=0, help="Single port override")
    _parser.add_argument("--ports", default="", help="Comma-separated ports (default: STRIX_DASHBOARD_PORTS or 9095,9096)")
    _parser.add_argument("--timeout-graceful-shutdown", type=int, default=2)
    _parser.add_argument("--log-level", default="warning")
    _args = _parser.parse_args()
    if _args.port > 0:
        _ports_list = [_args.port]
    elif _args.ports.strip():
        _ports_list = [int(x.strip()) for x in _args.ports.split(",") if x.strip().isdigit()]
    else:
        _ports_list = None
    serve_dashboard(
        ports=_ports_list,
        host=_args.host,
        graceful_timeout=_args.timeout_graceful_shutdown,
        log_level=_args.log_level,
    )
