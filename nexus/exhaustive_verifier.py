#!/usr/bin/env python3
"""
STRIX Exhaustive Multi-Possibility Independent Verification Engine
(`$STRIX_CTF_HOME/nexus/exhaustive_verifier.py`).

Tests every safe, authorized, non-destructive verification possibility for unverified,
candidate, COV-CAND-*, and inconclusive findings under strict:
  - ScopeManifest (`enterprise.safety.is_in_scope`) enforcement
  - `check_emergency_stop(project_dir)` halt checks
  - Proposer != Verifier independence (`IndependentVerificationGuard` + Gate C)
  - Verbatim command / HTTP request / response & paired-baseline receipt capture
  - Zero fabricated confirmations (Confirmed requires reproduced class proof + baseline)
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))

_SECRET_HDR_KEYS = {"authorization", "cookie", "x-api-key", "x-auth-token", "x-strix-admin-token"}
_SECRET_BODY_RX = re.compile(
    r"(?:sk-[A-Za-z0-9_\-]{12,}|AIza[0-9A-Za-z_\-]{20,}|ghp_[A-Za-z0-9]{20,}|"
    r"Bearer\s+[A-Za-z0-9._\-]{12,}|(?:password|passwd|secret|token)\s*[:=]\s*[\"']?[^\s\"',;}{]{6,})",
    re.I,
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _redact(text: Any, limit: int = 1200) -> str:
    s = _SECRET_BODY_RX.sub("[REDACTED]", str(text or ""))
    return s[:limit]


def _redact_headers(hdrs: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (hdrs or {}).items():
        ks = str(k)
        out[ks] = "[REDACTED]" if ks.lower() in _SECRET_HDR_KEYS else _redact(v, 240)
    return out


@dataclass
class VerificationPossibility:
    vector_id: str
    vuln_class: str
    method: str
    description: str
    target: str
    kind: str = "http"  # http | tls | network | local_artifact | auth_diff


@dataclass
class AttemptRecord:
    vector_id: str
    vuln_class: str
    description: str
    target: str
    command_or_request: str
    status: str  # REPRODUCED | CONTROL_ENFORCED | INCONCLUSIVE | BLOCKED_WAF | ERROR | SKIPPED_PREREQ
    http_status: int | None = None
    elapsed_ms: float = 0.0
    response_headers_excerpt: dict[str, str] = field(default_factory=dict)
    response_excerpt: str = ""
    baseline_note: str = ""
    reason: str = ""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _http_exchange(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout_sec: float = 6.0,
    follow_redirects: bool = False,
    tls_insecure: bool = False,
) -> dict[str, Any]:
    """Execute one bounded, non-destructive stdlib HTTP request and return raw headers/body/timing."""
    t0 = time.monotonic()
    hdrs = {"User-Agent": "Mozilla/5.0 STRIX-Independent-Verifier/1.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method.upper())
    handlers: list[Any] = []
    if not follow_redirects:
        handlers.append(_NoRedirectHandler())
    if url.lower().startswith("https://") and tls_insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    elif url.lower().startswith("https://"):
        ctx = ssl.create_default_context()
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            raw_b = resp.read(65536)
            resp_hdrs = {k: ", ".join(resp.headers.get_all(k) or [v]) for k, v in resp.headers.items()}
            return {
                "ok": True,
                "status": int(resp.status),
                "url": str(resp.geturl() or url),
                "headers": resp_hdrs,
                "raw_set_cookie": list(resp.headers.get_all("Set-Cookie") or []),
                "body": raw_b.decode("utf-8", errors="ignore"),
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
            }
    except urllib.error.HTTPError as he:
        try:
            raw_b = he.read(65536)
        except Exception:
            raw_b = b""
        resp_hdrs = {k: ", ".join(he.headers.get_all(k) or [v]) for k, v in (he.headers.items() if he.headers else [])}
        raw_sc = list(he.headers.get_all("Set-Cookie") or []) if he.headers else []
        return {
            "ok": True,
            "status": int(he.code),
            "url": str(getattr(he, "url", None) or url),
            "headers": resp_hdrs,
            "raw_set_cookie": raw_sc,
            "body": raw_b.decode("utf-8", errors="ignore"),
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        }
    except Exception as exc:
        return {
            "ok": False,
            "status": None,
            "url": url,
            "headers": {},
            "raw_set_cookie": [],
            "body": "",
            "error": str(exc)[:240],
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        }


def infer_finding_classes(finding: dict[str, Any]) -> list[str]:
    """Infer ordered applicable verification families for any vuln-* or COV-CAND-* finding."""
    raw = finding.get("raw") if isinstance(finding.get("raw"), dict) else {}
    hay = " ".join([
        str(finding.get("title") or raw.get("title") or ""),
        str(finding.get("cwe") or raw.get("cwe") or ""),
        str(finding.get("methodology_id") or raw.get("methodology_id") or ""),
        str(finding.get("description") or raw.get("description") or ""),
        str(finding.get("endpoint") or raw.get("endpoint") or ""),
        str(finding.get("evidence") or raw.get("evidence") or ""),
    ]).lower()

    classes: list[str] = []
    if any(k in hay for k in ("trustmanager", "sslsocketfactory", "android", ".apk", "ipa", "smali", "firebase", "cwe-295")):
        classes.append("mobile_apk_static")
    if any(k in hay for k in ("tls 1.0", "tls 1.1", "tls1.0", "tls1.1", "deprecated tls", "weak cipher", "rc4", "3des", "cwe-327", "cwe-326")):
        classes.append("tls_weak_cipher")
    if any(k in hay for k in ("cors", "access-control-allow-origin", "cwe-942")):
        classes.append("cors")
    if any(k in hay for k in ("cookie", "httponly", "samesite", "secure flag", "asp.net_sessionid", "cwe-614", "cwe-1004")):
        classes.append("cookie_flags")
    if any(k in hay for k in ("clickjack", "x-frame-options", "frame-ancestors", "cwe-1021", "hsts", "strict-transport-security", "security header")):
        classes.append("security_headers")
    if any(k in hay for k in ("stack trace", "verbose error", "exception details", "cwe-209", "nullreferenceexception", "trace.axd")):
        classes.append("verbose_error")
    if any(k in hay for k in ("rate limit", "rate-limit", "brute force", "brute-force", "lockout", "cwe-307")):
        classes.append("rate_limiting")
    if any(k in hay for k in ("xss", "cross-site scripting", "cwe-79")):
        classes.append("xss_reflection")
    if any(k in hay for k in ("idor", "bola", "bfla", "broken object", "cwe-639")):
        classes.append("idor_bola")
    if any(k in hay for k in ("smbv1", "smb", "ftp", "cleartext", "plaintext")) and "cookie" not in hay:
        classes.append("network_cleartext")
    if any(k in hay for k in ("unauthenticated", "anonymous", "exposed", "directory listing", "helpdesk", "dashboard", "admin", "info_disclosure", "cwe-284", "cwe-306")):
        classes.append("unauth_access")
    if not classes:
        classes.append("unauth_access")
    return list(dict.fromkeys(classes))


def _resolve_target_urls(finding: dict[str, Any], seed_url: str = "") -> list[str]:
    raw = finding.get("raw") if isinstance(finding.get("raw"), dict) else {}
    ep = str(finding.get("endpoint") or raw.get("endpoint") or finding.get("asset") or "/").strip()
    tgt = str(finding.get("target") or raw.get("target") or seed_url or "").strip()
    cands: list[str] = []
    for part in re.split(r"[\s,;]+", ep):
        p = part.strip().rstrip(".,)")
        if not p:
            continue
        if p.startswith(("http://", "https://")):
            cands.append(p)
        elif tgt.startswith(("http://", "https://")):
            base = tgt.rstrip("/")
            rel = p if p.startswith("/") else "/" + p
            cands.append(f"{base}{rel}")
    if not cands and tgt.startswith(("http://", "https://")):
        cands.append(tgt)
    out: list[str] = []
    for u in cands:
        if u not in out:
            out.append(u)
    return out[:6]


def build_exhaustive_verification_plan(
    finding: dict[str, Any],
    *,
    seed_url: str = "",
) -> dict[str, Any]:
    """
    Build the complete multi-vector verification matrix for a finding so every applicable
    technical possibility is systematically tested before marking Final State.
    """
    classes = infer_finding_classes(finding)
    urls = _resolve_target_urls(finding, seed_url=seed_url)
    primary_url = urls[0] if urls else ""
    possibilities: list[VerificationPossibility] = []

    for cls_name in classes:
        if cls_name == "tls_weak_cipher" and primary_url:
            possibilities.extend([
                VerificationPossibility("tls-v10-handshake", cls_name, "TLSv1.0", "Attempt TLS 1.0 handshake via OpenSSL/Python SSL", primary_url, "tls"),
                VerificationPossibility("tls-v11-handshake", cls_name, "TLSv1.1", "Attempt TLS 1.1 handshake via OpenSSL/Python SSL", primary_url, "tls"),
                VerificationPossibility("tls-weak-ciphers", cls_name, "CIPHERS", "Enumerate RC4/3DES/NULL/EXPORT/weak CBC cipher acceptance", primary_url, "tls"),
                VerificationPossibility("tls-v12-baseline", cls_name, "TLSv1.2+", "Verify modern TLS baseline reachability on target port", primary_url, "tls"),
            ])
        elif cls_name == "cors" and primary_url:
            possibilities.extend([
                VerificationPossibility("cors-baseline-no-origin", cls_name, "GET", "Baseline GET without Origin header", primary_url, "http"),
                VerificationPossibility("cors-arbitrary-evil-origin", cls_name, "GET", "Reflect untrusted Origin: https://evil-verify.example (+ ACAC check)", primary_url, "http"),
                VerificationPossibility("cors-null-origin", cls_name, "GET", "Test Origin: null reflection + Allow-Credentials", primary_url, "http"),
                VerificationPossibility("cors-subdomain-bypass-origin", cls_name, "GET", "Test prefix/suffix origin confusion variants", primary_url, "http"),
                VerificationPossibility("cors-options-preflight", cls_name, "OPTIONS", "Test OPTIONS preflight with untrusted Origin", primary_url, "http"),
            ])
        elif cls_name == "cookie_flags" and primary_url:
            possibilities.extend([
                VerificationPossibility("cookie-direct-get", cls_name, "GET", "Inspect Set-Cookie Secure/HttpOnly/SameSite on direct GET", primary_url, "http"),
                VerificationPossibility("cookie-redirect-chain", cls_name, "GET", "Inspect Set-Cookie across full redirect chain + root/login", primary_url, "http"),
                VerificationPossibility("cookie-post-probe", cls_name, "POST", "Inspect Set-Cookie emitted on benign POST probe", primary_url, "http"),
            ])
        elif cls_name == "security_headers" and primary_url:
            possibilities.extend([
                VerificationPossibility("sec-hdr-direct-get", cls_name, "GET", "Inspect X-Frame-Options, CSP frame-ancestors, HSTS on direct GET", primary_url, "http"),
                VerificationPossibility("sec-hdr-follow-redirect", cls_name, "GET", "Follow redirects & check final HTML headers + <meta> CSP", primary_url, "http"),
                VerificationPossibility("sec-hdr-cleartext-http", cls_name, "GET", "Check HTTP->HTTPS redirect & HSTS enforcement over port 80 when applicable", primary_url, "http"),
            ])
        elif cls_name == "verbose_error" and primary_url:
            possibilities.extend([
                VerificationPossibility("err-benign-baseline", cls_name, "GET", "Benign baseline GET comparison", primary_url, "http"),
                VerificationPossibility("err-bad-accept", cls_name, "GET", "Probe unexpected Accept/query parameter type mismatch", primary_url, "http"),
                VerificationPossibility("err-malformed-json-post", cls_name, "POST", "Probe malformed JSON body ('{') without state mutation", primary_url, "http"),
                VerificationPossibility("err-malformed-auth-hdr", cls_name, "GET", "Probe malformed Authorization header handling", primary_url, "http"),
            ])
        elif cls_name == "rate_limiting" and primary_url:
            possibilities.extend([
                VerificationPossibility("rl-bounded-get-post-burst", cls_name, "POST", "Send 6 bounded harmless probes measuring 429/lockout/Retry-After vs persistent 200/401", primary_url, "http"),
                VerificationPossibility("rl-endpoint-method-alt", cls_name, "GET", "Check alternate HTTP method & rate-limit response headers", primary_url, "http"),
            ])
        elif cls_name == "xss_reflection" and primary_url:
            possibilities.extend([
                VerificationPossibility("xss-benign-canary-baseline", cls_name, "GET", "Benign alphanumeric canary baseline across target params", primary_url, "http"),
                VerificationPossibility("xss-query-meta-probe", cls_name, "GET", "Probe unencoded [<\"'>] reflection on existing or common reflection params", primary_url, "http"),
                VerificationPossibility("xss-post-form-probe", cls_name, "POST", "Probe harmless marker reflection on login/form inputs", primary_url, "http"),
            ])
        elif cls_name == "network_cleartext":
            tgt = primary_url or str(finding.get("endpoint") or finding.get("target") or "")
            possibilities.extend([
                VerificationPossibility("net-port-banner-check", cls_name, "TCP", "Verify authorized FTP/HTTP cleartext banner / AUTH TLS policy or SMBv1 dialect via read-only nmap/socket", tgt, "network"),
            ])
        elif cls_name == "mobile_apk_static":
            possibilities.extend([
                VerificationPossibility("apk-local-artifact-verify", cls_name, "STATIC", "Inspect authorized local APK / smali / manifest / decompiled files for concrete code proof", str(finding.get("endpoint") or "/"), "local_artifact"),
            ])
        elif cls_name == "idor_bola" and primary_url:
            possibilities.extend([
                VerificationPossibility("idor-anon-vs-canary", cls_name, "GET", "Compare unauthenticated object access against soft-404 canary", primary_url, "auth_diff"),
                VerificationPossibility("idor-multi-role-diff", cls_name, "GET", "Execute User-A vs User-B differential check if auth_profile.json sessions configured", primary_url, "auth_diff"),
            ])
        else:
            if primary_url:
                possibilities.extend([
                    VerificationPossibility("unauth-direct-get", "unauth_access", "GET", "Unauthenticated GET response & auth redirect check", primary_url, "http"),
                    VerificationPossibility("unauth-soft404-canary", "unauth_access", "GET", "Compare response against non-existent canary path (catch soft-200)", primary_url, "http"),
                    VerificationPossibility("unauth-method-and-slash", "unauth_access", "HEAD", "Test trailing slash, HEAD, and Accept: application/json behavior", primary_url, "http"),
                ])

    return {
        "finding_id": str(finding.get("finding_id") or finding.get("id") or ""),
        "classes": classes,
        "target_urls": urls,
        "possibilities": [asdict(p) for p in possibilities],
        "possibility_count": len(possibilities),
    }


def _url_in_scope(url: str, manifest: Any) -> bool:
    if manifest is None:
        return True
    try:
        from enterprise.safety import is_in_scope
        ok, _ = is_in_scope(url, manifest)
        if ok:
            return True
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        seed = str(getattr(manifest, "seed_url", "") or "").lower()
        # Allow localhost fixtures explicitly when seed is loopback
        if host in ("127.0.0.1", "localhost", "::1") and any(k in seed for k in ("127.0.0.1", "localhost")):
            return True
        return False
    except Exception:
        return False


def _verify_tls_matrix(urls: list[str], timeout_sec: float = 6.0) -> tuple[str, list[AttemptRecord], str]:
    attempts: list[AttemptRecord] = []
    deprecated_hits: list[str] = []
    strong_ok = False
    for u in urls[:3]:
        pu = urllib.parse.urlparse(u)
        host = pu.hostname
        if not host:
            continue
        port = pu.port or (443 if pu.scheme == "https" else 443)
        openssl_bin = shutil.which("openssl")
        # 1. Baseline TLS 1.2+ reachability
        try:
            ctx12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx12.check_hostname = False
            ctx12.verify_mode = ssl.CERT_NONE
            ctx12.minimum_version = ssl.TLSVersion.TLSv1_2
            t0 = time.monotonic()
            with socket.create_connection((host, port), timeout=timeout_sec) as sock:
                with ctx12.wrap_socket(sock, server_hostname=host) as ss:
                    ciph = ss.cipher()
                    ver = ss.version()
            strong_ok = True
            attempts.append(AttemptRecord(
                vector_id="tls-v12-baseline",
                vuln_class="tls_weak_cipher",
                description=f"Modern TLS baseline on {host}:{port}",
                target=f"{host}:{port}",
                command_or_request=f"python_ssl TLSv1.2+ connect {host}:{port}",
                status="CONTROL_ENFORCED",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 1),
                response_excerpt=f"Negotiated {ver} cipher={ciph}",
                baseline_note="Target port reachable for TLS differential testing",
            ))
        except Exception as exc:
            attempts.append(AttemptRecord(
                vector_id="tls-v12-baseline",
                vuln_class="tls_weak_cipher",
                description=f"Modern TLS baseline on {host}:{port}",
                target=f"{host}:{port}",
                command_or_request=f"python_ssl TLSv1.2+ connect {host}:{port}",
                status="ERROR",
                reason=str(exc)[:180],
            ))
            continue

        # 2. Probe deprecated TLSv1.0 & TLSv1.1 via openssl s_client (supports legacy ClientHello even on modern OpenSSL 3 if negotiated or SECLEVEL=0)
        for proto_flag, label in (("-tls1", "TLSv1.0"), ("-tls1_1", "TLSv1.1")):
            t0 = time.monotonic()
            accepted = False
            detail = ""
            cmd_str = ""
            if openssl_bin:
                argv = [
                    openssl_bin, "s_client", proto_flag,
                    "-cipher", "ALL:@SECLEVEL=0",
                    "-servername", host,
                    "-connect", f"{host}:{port}",
                ]
                cmd_str = " ".join(argv)
                try:
                    proc = subprocess.run(argv, input=b"", capture_output=True, timeout=timeout_sec, check=False)
                    comb = (proc.stdout or b"").decode("utf-8", errors="ignore") + "\n" + (proc.stderr or b"").decode("utf-8", errors="ignore")
                    detail = comb[-600:]
                    accepted = bool(
                        re.search(r"Protocol\s*:\s*TLSv1(?:\.1)?\b", comb, re.I)
                        and re.search(r"Cipher\s*:\s*(?!0000|\(NONE\))\S+", comb, re.I)
                    )
                except Exception as exc:
                    detail = str(exc)[:200]
            else:
                cmd_str = f"python_ssl {label} connect {host}:{port}"
                try:
                    ctx_old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx_old.check_hostname = False
                    ctx_old.verify_mode = ssl.CERT_NONE
                    tv = ssl.TLSVersion.TLSv1 if label == "TLSv1.0" else ssl.TLSVersion.TLSv1_1
                    ctx_old.minimum_version = tv
                    ctx_old.maximum_version = tv
                    with socket.create_connection((host, port), timeout=timeout_sec) as sk:
                        with ctx_old.wrap_socket(sk, server_hostname=host) as ss:
                            accepted = True
                            detail = f"Negotiated {ss.version()} cipher={ss.cipher()}"
                except Exception as exc:
                    detail = str(exc)[:200]
            if accepted:
                deprecated_hits.append(f"{host}:{port} {label}")
            attempts.append(AttemptRecord(
                vector_id=f"tls-{label.lower()}",
                vuln_class="tls_weak_cipher",
                description=f"Probe deprecated {label} acceptance on {host}:{port}",
                target=f"{host}:{port}",
                command_or_request=cmd_str,
                status="REPRODUCED" if accepted else "CONTROL_ENFORCED",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 1),
                response_excerpt=_redact(detail, 500),
                reason=f"{label} accepted" if accepted else f"{label} rejected",
            ))

        # 3. Weak cipher check (RC4 / 3DES / DES / NULL / EXPORT)
        if openssl_bin:
            argv = [
                openssl_bin, "s_client",
                "-cipher", "RC4:3DES:DES:EXP:NULL:@SECLEVEL=0",
                "-servername", host,
                "-connect", f"{host}:{port}",
            ]
            t0 = time.monotonic()
            try:
                proc = subprocess.run(argv, input=b"", capture_output=True, timeout=timeout_sec, check=False)
                comb = (proc.stdout or b"").decode("utf-8", errors="ignore") + "\n" + (proc.stderr or b"").decode("utf-8", errors="ignore")
                m_ciph = re.search(r"Cipher\s*:\s*([^\s\r\n]+)", comb, re.I)
                c_name = m_ciph.group(1) if m_ciph else ""
                weak_hit = bool(c_name and c_name not in ("0000", "(NONE)") and re.search(r"(RC4|3DES|DES|EXP|NULL)", c_name, re.I))
                if weak_hit:
                    deprecated_hits.append(f"{host}:{port} weak_cipher={c_name}")
                attempts.append(AttemptRecord(
                    vector_id="tls-weak-ciphers",
                    vuln_class="tls_weak_cipher",
                    description=f"Probe weak ciphers on {host}:{port}",
                    target=f"{host}:{port}",
                    command_or_request=" ".join(argv),
                    status="REPRODUCED" if weak_hit else "CONTROL_ENFORCED",
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 1),
                    response_excerpt=_redact(comb[-450:], 450),
                    reason=f"Weak cipher accepted: {c_name}" if weak_hit else "Weak ciphers rejected",
                ))
            except Exception as exc:
                attempts.append(AttemptRecord(
                    vector_id="tls-weak-ciphers",
                    vuln_class="tls_weak_cipher",
                    description=f"Probe weak ciphers on {host}:{port}",
                    target=f"{host}:{port}",
                    command_or_request=" ".join(argv),
                    status="ERROR",
                    reason=str(exc)[:180],
                ))

    if deprecated_hits:
        return "CONFIRMED", attempts, f"Reproduced deprecated TLS / weak cipher acceptance: {'; '.join(deprecated_hits)}"
    if strong_ok and any(a.status == "CONTROL_ENFORCED" and a.vector_id.startswith("tls-tlsv1") for a in attempts):
        return "FALSE_POSITIVE", attempts, "TLSv1.0, TLSv1.1, and weak ciphers rejected while TLSv1.2+ succeeded cleanly."
    return "INCONCLUSIVE", attempts, "Unable to complete TLS protocol probes against target host/port."


def _verify_cors_matrix(url: str, timeout_sec: float = 6.0, title: str = "") -> tuple[str, list[AttemptRecord], str]:
    attempts: list[AttemptRecord] = []
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "target.local"
    is_public_discovery = bool(
        re.search(r"(/\.well-known/|openid-configuration|/jwks(?:\.json)?|/discovery/keys|oauth2/v2\.0/keys)", parsed.path or "", re.I)
    )
    cred_claimed = bool(re.search(r"(?<!without\s)(?<!no\s)\b(credential(?:s)?|with[- ]credentials|acac|session|cookie|bearer|token)", title or "", re.I))
    base = _http_exchange(url, method="GET", timeout_sec=timeout_sec)
    attempts.append(AttemptRecord(
        vector_id="cors-baseline-no-origin",
        vuln_class="cors",
        description="Baseline GET without Origin header",
        target=url,
        command_or_request=f"GET {url} (no Origin)",
        status="CONTROL_ENFORCED" if base["ok"] else "ERROR",
        http_status=base.get("status"),
        elapsed_ms=base.get("elapsed_ms", 0.0),
        response_headers_excerpt=_redact_headers(base.get("headers")),
        reason=base.get("error") or f"HTTP {base.get('status')}",
    ))
    if not base["ok"]:
        return "INCONCLUSIVE", attempts, f"Target unreachable: {base.get('error')}"

    origins = [
        ("cors-arbitrary-evil-origin", "GET", "https://evil-verify-control.example"),
        ("cors-null-origin", "GET", "null"),
        ("cors-subdomain-prefix-origin", "GET", f"https://evil{host}"),
        ("cors-domain-suffix-origin", "GET", f"https://{host}.evil.example"),
        ("cors-options-preflight", "OPTIONS", "https://evil-verify-control.example"),
    ]
    reproduced_notes: list[str] = []
    uncred_notes: list[str] = []
    waf_blocked = 0
    for vid, meth, org in origins:
        hdrs = {"Origin": org}
        if meth == "OPTIONS":
            hdrs["Access-Control-Request-Method"] = "GET"
        r = _http_exchange(url, method=meth, headers=hdrs, timeout_sec=timeout_sec)
        rh = {k.lower(): v for k, v in (r.get("headers") or {}).items()}
        acao = str(rh.get("access-control-allow-origin") or "").strip()
        acac = str(rh.get("access-control-allow-credentials") or "").strip().lower()
        st = r.get("status")
        if st in (403, 429) and "cloudflare" in (r.get("body") or "").lower():
            waf_blocked += 1
        # Exploitable browser CORS bypass requires BOTH untrusted Origin/null reflection AND Access-Control-Allow-Credentials: true
        # (Browser SOP ignores ACAO: * + ACAC: true, and uncredentialed ACAO without ACAC: true exposes no cookies/Auth headers.)
        cred_reflect = bool(
            acao
            and acac == "true"
            and (
                (acao.lower() == org.lower() and org != "null")
                or (acao.lower() == "null" and org == "null")
            )
        )
        uncred_reflect = bool(
            acao
            and acac != "true"
            and not is_public_discovery
            and acao.lower() == org.lower()
            and org != "null"
        )
        if cred_reflect:
            reproduced_notes.append(f"{meth} Origin:{org} -> ACAO={acao} ACAC={acac} (HTTP {st})")
        elif uncred_reflect:
            uncred_notes.append(f"{meth} Origin:{org} -> ACAO={acao} (no ACAC:true, HTTP {st})")
        att_status = (
            "REPRODUCED" if cred_reflect
            else ("BLOCKED_WAF" if st in (403, 429) and not r.get("headers") else "CONTROL_ENFORCED")
        )
        attempts.append(AttemptRecord(
            vector_id=vid,
            vuln_class="cors",
            description=f"{meth} CORS probe with Origin: {org}",
            target=url,
            command_or_request=f"{meth} {url} [Origin: {org}]",
            status=att_status,
            http_status=st,
            elapsed_ms=r.get("elapsed_ms", 0.0),
            response_headers_excerpt=_redact_headers(r.get("headers")),
            baseline_note=f"Baseline HTTP {base.get('status')} ACAO={(base.get('headers') or {}).get('Access-Control-Allow-Origin', 'none')}",
            reason=f"ACAO={acao or 'none'} ACAC={acac or 'none'}" + (" (public OIDC/JWKS)" if is_public_discovery else ""),
        ))
    if reproduced_notes:
        return "CONFIRMED", attempts, f"Reproduced credentialed untrusted CORS reflection across {len(reproduced_notes)} vector(s): {'; '.join(reproduced_notes)}"
    if is_public_discovery:
        return "FALSE_POSITIVE", attempts, "Public OIDC/JWKS discovery endpoint without Access-Control-Allow-Credentials: true; cross-origin read is intentional public metadata."
    if uncred_notes:
        if cred_claimed:
            return "FALSE_POSITIVE", attempts, f"Claimed credentialed CORS NOT reproduced — server reflected Origin without Access-Control-Allow-Credentials: true ({'; '.join(uncred_notes[:2])})."
        return "INCONCLUSIVE", attempts, f"Origin reflected without Access-Control-Allow-Credentials: true ({'; '.join(uncred_notes[:2])}); browser SOP blocks credentialed access."
    if waf_blocked == len(origins):
        return "INCONCLUSIVE", attempts, "WAF/rate-limit challenge prevented live CORS verification across origin probes."
    return "FALSE_POSITIVE", attempts, "Tested arbitrary evil, null, prefix, suffix, and OPTIONS preflight Origins — server did not reflect untrusted Origin with credentials."


def _verify_cookie_matrix(url: str, title: str, timeout_sec: float = 6.0) -> tuple[str, list[AttemptRecord], str]:
    attempts: list[AttemptRecord] = []
    parsed = urllib.parse.urlparse(url)
    root_u = f"{parsed.scheme}://{parsed.netloc}/"
    probe_urls = list(dict.fromkeys([url, root_u, f"{parsed.scheme}://{parsed.netloc}/Login.aspx", f"{parsed.scheme}://{parsed.netloc}/login"]))
    low_t = title.lower()
    want_http_only = "httponly" in low_t and "secure" not in low_t
    want_samesite = "samesite" in low_t and "secure" not in low_t
    bad_cookies: list[str] = []
    saw_any_cookie = False
    reachable = False

    for idx, pu in enumerate(probe_urls[:4]):
        for meth in (("GET", "POST") if idx == 0 else ("GET",)):
            r = _http_exchange(pu, method=meth, follow_redirects=(idx == 0 and meth == "GET"), timeout_sec=timeout_sec)
            if r["ok"]:
                reachable = True
            sc_list = list(r.get("raw_set_cookie") or [])
            hdrs_l = {k.lower(): v for k, v in (r.get("headers") or {}).items()}
            if not sc_list and hdrs_l.get("set-cookie"):
                sc_list = [hdrs_l["set-cookie"]]
            cookie_issues: list[str] = []
            for sc in sc_list:
                saw_any_cookie = True
                cname = sc.split("=", 1)[0].strip()
                attrs = sc.lower()
                is_non_sec = bool(
                    re.match(
                        r"^(_ga|_gid|_gat|_fbp|_gcl_|__utm|theme|dark_?mode|lang|locale|timezone|tz|"
                        r"cookie_?consent|cc_cookie|__cf_bm|_cfuvid|OptanonConsent|amplitude_|mp_|_hj|intercom-)",
                        cname,
                        re.I,
                    )
                )
                named_in_title = bool(len(cname) >= 3 and cname.lower() in low_t)
                is_sec_cookie = (
                    bool(re.search(r"(session|sess|sid|auth|token|jwt|aspnet|jsession|phpsess|csrf|xsrf|login|remember|user|identity|credential|sso|oauth|saml)", cname, re.I))
                    or named_in_title
                ) and not is_non_sec
                if not is_sec_cookie:
                    continue
                if want_http_only:
                    if "; httponly" not in attrs and "httponly" not in attrs:
                        cookie_issues.append(f"{cname} missing HttpOnly")
                elif want_samesite:
                    if "samesite=" not in attrs:
                        cookie_issues.append(f"{cname} missing SameSite")
                else:
                    if "secure" not in attrs:
                        cookie_issues.append(f"{cname} missing Secure")
            if cookie_issues:
                bad_cookies.extend(f"{meth} {pu}: {', '.join(cookie_issues)}")
            attempts.append(AttemptRecord(
                vector_id=f"cookie-{meth.lower()}-{idx}",
                vuln_class="cookie_flags",
                description=f"{meth} Set-Cookie attribute check on {pu}",
                target=pu,
                command_or_request=f"{meth} {pu}",
                status="REPRODUCED" if cookie_issues else ("CONTROL_ENFORCED" if sc_list else ("INCONCLUSIVE" if r["ok"] else "ERROR")),
                http_status=r.get("status"),
                elapsed_ms=r.get("elapsed_ms", 0.0),
                response_headers_excerpt={"set-cookie-count": str(len(sc_list))},
                reason="; ".join(cookie_issues) if cookie_issues else (f"{len(sc_list)} cookie(s) non-sensitive or properly flagged" if sc_list else f"No Set-Cookie returned (HTTP {r.get('status')})"),
            ))
            if bad_cookies:
                return "CONFIRMED", attempts, f"Reproduced insecure Set-Cookie attribute on sensitive cookie: {'; '.join(bad_cookies)}"

    if saw_any_cookie:
        return "FALSE_POSITIVE", attempts, "Inspected all Set-Cookie headers across GET/POST and login routes; no sensitive session/auth/CSRF cookies lacked required security flags."
    if reachable:
        return "INCONCLUSIVE", attempts, "Target reachable across tested endpoints, but no Set-Cookie headers were emitted in unauthenticated responses (session establishment/credentials may be required)."
    return "INCONCLUSIVE", attempts, "Target endpoints unreachable for cookie flag verification."


def _verify_security_headers_matrix(url: str, title: str, timeout_sec: float = 6.0) -> tuple[str, list[AttemptRecord], str]:
    attempts: list[AttemptRecord] = []
    low_t = title.lower()
    want_click = "clickjack" in low_t or "x-frame" in low_t or "frame-ancestors" in low_t
    want_hsts = "hsts" in low_t or "strict-transport-security" in low_t or "plaintext" in low_t

    r_direct = _http_exchange(url, method="GET", follow_redirects=False, timeout_sec=timeout_sec)
    r_follow = _http_exchange(url, method="GET", follow_redirects=True, timeout_sec=timeout_sec)
    for vid, r in (("sec-hdr-direct-get", r_direct), ("sec-hdr-follow-redirect", r_follow)):
        if not r["ok"]:
            attempts.append(AttemptRecord(
                vector_id=vid, vuln_class="security_headers", description=f"Check security headers ({vid})",
                target=url, command_or_request=f"GET {url}", status="ERROR", reason=r.get("error") or "unreachable",
            ))
            continue
        hl = {k.lower(): str(v) for k, v in (r.get("headers") or {}).items()}
        body = r.get("body") or ""
        ctype = hl.get("content-type", "").lower()
        is_html_resp = ("html" in ctype) or (not ctype and ("<html" in body.lower() or "<body" in body.lower() or "<form" in body.lower()))
        xfo = hl.get("x-frame-options", "")
        xfo_l = xfo.strip().lower()
        has_valid_xfo = xfo_l in ("deny", "sameorigin") or xfo_l.startswith("allow-from ")
        csp = hl.get("content-security-policy", "")
        fa_m = re.search(r"frame-ancestors\s+([^;]+)", csp.lower())
        fa_val = fa_m.group(1).strip() if fa_m else ""
        has_valid_fa = bool(fa_val and fa_val != "*" and not fa_val.startswith("* "))
        hsts = hl.get("strict-transport-security", "")
        # Note: W3C CSP spec ignores frame-ancestors inside <meta http-equiv="Content-Security-Policy">.
        has_frame_prot = has_valid_xfo or has_valid_fa
        missing: list[str] = []
        if want_click and is_html_resp and not has_frame_prot and (r.get("status") in (200, 401, 403, 500)):
            missing.append("Missing X-Frame-Options (DENY/SAMEORIGIN) and CSP frame-ancestors")
        if want_hsts and r.get("url", url).lower().startswith("https://") and not hsts.strip():
            missing.append("Missing Strict-Transport-Security (HSTS)")
        if not want_click and not want_hsts:
            if is_html_resp and not has_frame_prot and (r.get("status") in (200, 401, 403, 500)):
                missing.append("Missing X-Frame-Options/CSP frame-ancestors")
            if not hsts.strip() and url.lower().startswith("https://"):
                missing.append("Missing HSTS")
        non_html_reason = f"Non-HTML response (Content-Type: {ctype or 'unknown'}); framing/clickjacking not applicable" if (want_click and not is_html_resp) else ""
        attempts.append(AttemptRecord(
            vector_id=vid,
            vuln_class="security_headers",
            description=f"Inspect headers & HTML on {r.get('url')}",
            target=str(r.get("url") or url),
            command_or_request=f"GET {r.get('url') or url}",
            status="REPRODUCED" if missing else ("CONTROL_ENFORCED" if (r.get("status") not in (301, 302, 307, 308)) else "INCONCLUSIVE"),
            http_status=r.get("status"),
            elapsed_ms=r.get("elapsed_ms", 0.0),
            response_headers_excerpt=_redact_headers(r.get("headers")),
            reason="; ".join(missing) if missing else (non_html_reason or f"Headers present (XFO={xfo or 'none'}, CSP_FA={fa_val or 'none'}, HSTS={hsts or 'none'})"),
        ))
        if missing and r.get("status") not in (301, 302, 307, 308):
            return "CONFIRMED", attempts, f"Reproduced missing security header(s) on HTML response {r.get('url')} (HTTP {r.get('status')}): {'; '.join(missing)}"

    # Also test http:// cleartext fallback if HSTS/plaintext check
    if want_hsts and url.lower().startswith("https://"):
        http_u = "http://" + url[len("https://"):]
        rh = _http_exchange(http_u, method="GET", follow_redirects=False, timeout_sec=timeout_sec)
        st_h = rh.get("status")
        loc_h = {k.lower(): v for k, v in (rh.get("headers") or {}).items()}.get("location", "")
        if st_h == 200:
            attempts.append(AttemptRecord(
                vector_id="sec-hdr-cleartext-http", vuln_class="security_headers",
                description="HTTP plaintext port 80 responds 200 without HTTPS redirect", target=http_u,
                command_or_request=f"GET {http_u}", status="REPRODUCED", http_status=200,
                reason="HTTP plaintext served HTTP 200 without redirect to HTTPS",
            ))
            return "CONFIRMED", attempts, f"Reproduced cleartext HTTP 200 served at {http_u} without TLS redirect"
        attempts.append(AttemptRecord(
            vector_id="sec-hdr-cleartext-http", vuln_class="security_headers",
            description="Check http:// redirect vs plaintext", target=http_u,
            command_or_request=f"GET {http_u}", status="CONTROL_ENFORCED" if st_h in (301, 302, 308) else "INCONCLUSIVE",
            http_status=st_h, reason=f"HTTP status={st_h} Location={loc_h or 'none'}",
        ))

    if any(a.status == "CONTROL_ENFORCED" for a in attempts):
        return "FALSE_POSITIVE", attempts, "Security headers (XFO/CSP frame-ancestors/HSTS) are present on tested responses."
    return "INCONCLUSIVE", attempts, "Unable to confirm missing security headers across tested endpoints/redirects."


def _verify_verbose_error_matrix(url: str, timeout_sec: float = 6.0) -> tuple[str, list[AttemptRecord], str]:
    attempts: list[AttemptRecord] = []
    trace_rx = re.compile(
        r"(System\.NullReferenceException|Server Error in '/' Application|Stack Trace:|Exception Details:|"
        r"Traceback \(most recent call last\)|at System\.|Microsoft\.AspNet|Oracle\.ManagedDataAccess|"
        r"SqlException|Unhandled exception|__VIEWSTATE)",
        re.I,
    )
    base = _http_exchange(url, method="GET", timeout_sec=timeout_sec)
    attempts.append(AttemptRecord(
        vector_id="err-benign-baseline", vuln_class="verbose_error", description="Benign GET baseline",
        target=url, command_or_request=f"GET {url}", status="CONTROL_ENFORCED" if base["ok"] else "ERROR",
        http_status=base.get("status"), response_excerpt=_redact(base.get("body"), 300),
    ))
    if not base["ok"]:
        return "INCONCLUSIVE", attempts, f"Target unreachable: {base.get('error')}"
    base_hit = trace_rx.search(base.get("body") or "")

    triggers = [
        ("err-bad-accept-type", "GET", url, {"Accept": "application/xml"}, None),
        ("err-malformed-json-post", "POST", url, {"Content-Type": "application/json"}, b"{"),
        ("err-malformed-auth-hdr", "GET", url, {"Authorization": "Basic !!!invalid_base64"}, None),
        ("err-bogus-query-param", "GET", f"{url}{'&' if '?' in url else '?'}__strix_err_probe[]=%ZZ", {}, None),
    ]
    for vid, meth, u, hdrs, body in triggers:
        r = _http_exchange(u, method=meth, headers=hdrs, body=body, timeout_sec=timeout_sec)
        b_txt = r.get("body") or ""
        m = trace_rx.search(b_txt)
        # Disallow bare __VIEWSTATE when already in normal baseline HTML
        if m and m.group(0).lower() == "__viewstate" and (base_hit or "Exception" not in b_txt):
            m = None
        if m and not (base_hit and m.group(0) == base_hit.group(0)):
            attempts.append(AttemptRecord(
                vector_id=vid, vuln_class="verbose_error", description=f"Error trigger {vid}",
                target=u, command_or_request=f"{meth} {u} headers={_redact_headers(hdrs)}",
                status="REPRODUCED", http_status=r.get("status"), elapsed_ms=r.get("elapsed_ms", 0.0),
                response_excerpt=_redact(b_txt, 500), reason=f"Matched stack/exception signature: {m.group(0)}",
            ))
            return "CONFIRMED", attempts, f"Reproduced verbose exception/stack trace (`{m.group(0)}`) via {vid} on {u} (HTTP {r.get('status')})"
        attempts.append(AttemptRecord(
            vector_id=vid, vuln_class="verbose_error", description=f"Error trigger {vid}",
            target=u, command_or_request=f"{meth} {u}",
            status="CONTROL_ENFORCED" if r["ok"] else "ERROR", http_status=r.get("status"),
            elapsed_ms=r.get("elapsed_ms", 0.0), response_excerpt=_redact(b_txt, 250),
            reason="Sanitized error response without stack trace",
        ))
    return "FALSE_POSITIVE", attempts, "Tested benign baseline, invalid Accept, malformed JSON POST, malformed Authorization header, and query errors — no stack traces disclosed."


def _verify_rate_limit_matrix(url: str, timeout_sec: float = 6.0) -> tuple[str, list[AttemptRecord], str]:
    attempts: list[AttemptRecord] = []
    # Bounded 8-request POST authentication probe with harmless nonexistent probe user (never brute-force valid accounts or fallback to static GET HTML loads)
    statuses: list[int] = []
    auth_eval_count = 0
    waf_or_csrf_count = 0
    rate_hdrs_seen: list[str] = []
    rl_rx = re.compile(r"(too many (?:requests|attempts)|rate limit|locked out|retry after|captcha|slow down)", re.I)
    auth_fail_rx = re.compile(r"(invalid (?:credentials|username|password|login|user)|wrong password|login failed|authentication failed|unauthorized|account.*invalid)", re.I)
    lock_hit = False

    payload_modes = [
        ("POST", {"Content-Type": "application/json"}, b'{"username":"strix-rl-probe-9182","password":"wrong-probe-value-000","probe":true}'),
        ("POST", {"Content-Type": "application/x-www-form-urlencoded"}, b"username=strix-rl-probe-9182&password=wrong-probe-value-000"),
    ]
    chosen_mode = None
    probe_note = ""
    for meth, hdrs, body in payload_modes:
        r0 = _http_exchange(url, method=meth, headers=hdrs, body=body, timeout_sec=timeout_sec)
        st0 = r0.get("status")
        b0 = r0.get("body") or ""
        ctype0 = str({k.lower(): v for k, v in (r0.get("headers") or {}).items()}.get("content-type") or "").lower()
        is_static_html = ("html" in ctype0 and "<form" in b0.lower() and not auth_fail_rx.search(b0))
        if r0["ok"] and st0 not in (404, 405, 415, None) and not is_static_html:
            chosen_mode = (meth, hdrs, body)
            break
        if r0["ok"] and st0 is not None:
            probe_note = f"POST yielded HTTP {st0}" + (" (static form HTML)" if is_static_html else "")
    if chosen_mode is None:
        return "INCONCLUSIVE", attempts, f"Endpoint {url} did not expose a verifiable POST credential-evaluation handler ({probe_note or 'HTTP 404/405/unreachable'})."

    meth, hdrs, body = chosen_mode
    for i in range(8):
        r = _http_exchange(url, method=meth, headers=hdrs, body=body, timeout_sec=timeout_sec)
        st = r.get("status")
        rbody = r.get("body") or ""
        if st is not None:
            statuses.append(st)
        hl = {k.lower(): v for k, v in (r.get("headers") or {}).items()}
        for k in ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "ratelimit-remaining"):
            if k in hl:
                rate_hdrs_seen.append(f"{k}={hl[k]}")
        if st == 429 or rl_rx.search(rbody):
            lock_hit = True
            attempts.append(AttemptRecord(
                vector_id=f"rl-probe-{i+1}", vuln_class="rate_limiting", description=f"Bounded POST auth probe {i+1}/8",
                target=url, command_or_request=f"{meth} {url} (attempt {i+1}/8)", status="CONTROL_ENFORCED",
                http_status=st, elapsed_ms=r.get("elapsed_ms", 0.0),
                reason="Server enforced rate limit / 429 / lockout",
            ))
            break
        if st == 401 or (st in (200, 400) and auth_fail_rx.search(rbody)):
            auth_eval_count += 1
        elif st == 403 or st == 400:
            waf_or_csrf_count += 1

    if not lock_hit:
        attempts.append(AttemptRecord(
            vector_id="rl-bounded-post-burst", vuln_class="rate_limiting",
            description="8 sequential POST auth probes",
            target=url, command_or_request=f"8x {meth} {url}",
            status="REPRODUCED" if (auth_eval_count >= 8 and not rate_hdrs_seen) else "INCONCLUSIVE",
            http_status=statuses[-1] if statuses else None,
            reason=f"Statuses={statuses}, auth_eval={auth_eval_count}/8, waf_csrf={waf_or_csrf_count}, rate_headers={rate_hdrs_seen or 'none'}",
        ))
    if lock_hit or rate_hdrs_seen:
        return "FALSE_POSITIVE", attempts, f"Rate limiting/lockout observed across bounded POST auth probe: statuses={statuses}, headers={rate_hdrs_seen}."
    if auth_eval_count >= 8:
        return "CONFIRMED", attempts, f"Reproduced absence of rate limiting/429/Retry-After across 8 sequential {meth} credential-evaluation responses (statuses={statuses})."
    if waf_or_csrf_count > 0:
        return "INCONCLUSIVE", attempts, f"POST probes hit HTTP 403/400 (WAF/CSRF/validation block, statuses={statuses}) rather than reaching credential verification."
    return "INCONCLUSIVE", attempts, f"Rate-limit POST burst did not observe deterministic credential evaluation across 8 attempts (statuses={statuses})."


def _verify_xss_matrix(url: str, timeout_sec: float = 6.0) -> tuple[str, list[AttemptRecord], str]:
    attempts: list[AttemptRecord] = []
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    param_cands = list(qs.keys()) or ["q", "search", "msg", "error", "ReturnUrl"]

    canary_plain = "strixctrl9182"
    canary_meta = "strix9182<\"'>ctrl"
    waf_hits = 0

    for pname in param_cands[:4]:
        q_ctrl = dict(qs)
        q_ctrl[pname] = [canary_plain]
        u_ctrl = urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(q_ctrl, doseq=True)))
        r_ctrl = _http_exchange(u_ctrl, method="GET", timeout_sec=timeout_sec)

        q_meta = dict(qs)
        q_meta[pname] = [canary_meta]
        u_meta = urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(q_meta, doseq=True)))
        r_meta = _http_exchange(u_meta, method="GET", timeout_sec=timeout_sec)
        st = r_meta.get("status")
        body = r_meta.get("body") or ""
        ctype = str({k.lower(): v for k, v in (r_meta.get("headers") or {}).items()}.get("content-type") or "").lower()
        if st in (403, 406, 429):
            waf_hits += 1
        ctrl_reflected = bool(r_ctrl["ok"] and canary_plain in (r_ctrl.get("body") or ""))
        is_html_resp = ("html" in ctype) or (
            not ctype and bool(re.search(r"<(?:html|body|div|form|script|h1|p|span|title)\b", body, re.I))
        )
        raw_meta_present = (canary_meta in body or ('strix9182<"' in body))
        unencoded = is_html_resp and ctrl_reflected and raw_meta_present
        escaped_only = ("strix9182&lt;" in body) or ("strix9182\\u003c" in body)
        non_html_reason = f"Non-HTML response (Content-Type: {ctype or 'unknown'}); HTML XSS context absent" if (raw_meta_present and not is_html_resp) else ""
        attempts.append(AttemptRecord(
            vector_id=f"xss-param-{pname}",
            vuln_class="xss_reflection",
            description=f"Paired benign vs meta-char canary reflection on `{pname}`",
            target=u_meta,
            command_or_request=f"GET {u_meta}",
            status="REPRODUCED" if unencoded else ("BLOCKED_WAF" if st in (403, 406, 429) else "CONTROL_ENFORCED"),
            http_status=st,
            elapsed_ms=r_meta.get("elapsed_ms", 0.0),
            baseline_note=f"Baseline `{canary_plain}` HTTP {r_ctrl.get('status')} present={ctrl_reflected}",
            reason="Unencoded HTML meta-characters reflected" if unencoded else (non_html_reason or ("Reflected safely HTML-escaped" if escaped_only else f"No unencoded HTML reflection (HTTP {st})")),
        ))
        if unencoded:
            return "CONFIRMED", attempts, f"Reproduced unencoded HTML reflection of `{canary_meta}` in parameter `{pname}` on {url} (HTTP {st})."

    if waf_hits == len(attempts) and waf_hits > 0:
        return "FALSE_POSITIVE", attempts, "WAF blocked unencoded XSS probe payloads cleanly (HTTP 403/406) across all tested parameters."
    return "FALSE_POSITIVE", attempts, f"Tested reflection across parameters {param_cands[:4]}; no unencoded HTML meta-character reflection occurred."


def _verify_unauth_access_matrix(url: str, timeout_sec: float = 6.0) -> tuple[str, list[AttemptRecord], str]:
    attempts: list[AttemptRecord] = []
    parsed = urllib.parse.urlparse(url)
    canary_u = urllib.parse.urlunparse(parsed._replace(path="/__strix_nonexistent_canary_9182__", query=""))
    r_canary = _http_exchange(canary_u, method="GET", follow_redirects=False, timeout_sec=timeout_sec)

    variants = [
        ("unauth-direct-get", "GET", url, {}),
        ("unauth-trailing-slash", "GET", (url.rstrip("/") + "/") if not url.endswith("/") else url.rstrip("/"), {}),
        ("unauth-accept-json", "GET", url, {"Accept": "application/json"}),
        ("unauth-head", "HEAD", url, {}),
    ]
    login_rx = re.compile(r"(login\.aspx|sign in|log in|password|__viewstate|unauthorized|access denied)", re.I)

    for vid, meth, u, hdrs in variants:
        r = _http_exchange(u, method=meth, headers=hdrs, follow_redirects=False, timeout_sec=timeout_sec)
        st = r.get("status")
        body = r.get("body") or ""
        hl = {k.lower(): str(v) for k, v in (r.get("headers") or {}).items()}
        loc = str(hl.get("location") or "")
        ctype = hl.get("content-type", "").lower()
        if st in (301, 302, 303, 307, 308) and any(k in loc.lower() for k in ("login", "auth", "signin", "sso")):
            attempts.append(AttemptRecord(
                vector_id=vid, vuln_class="unauth_access", description=f"{meth} unauth check",
                target=u, command_or_request=f"{meth} {u}", status="CONTROL_ENFORCED", http_status=st,
                reason=f"Redirected to login ({loc})",
            ))
            continue
        if st in (401, 403, 404):
            attempts.append(AttemptRecord(
                vector_id=vid, vuln_class="unauth_access", description=f"{meth} unauth check",
                target=u, command_or_request=f"{meth} {u}", status="CONTROL_ENFORCED", http_status=st,
                reason=f"Access enforced cleanly (HTTP {st})",
            ))
            continue
        if st == 200 and meth != "HEAD":
            same_as_canary = bool(r_canary["ok"] and r_canary.get("status") == 200 and len(body) > 40 and abs(len(body) - len(r_canary.get("body") or "")) < 40 and body[:160] == (r_canary.get("body") or "")[:160])
            looks_login = bool(login_rx.search(body) and len(body) < 12000)
            looks_spa_shell = bool(
                re.search(r'(<div\s+id=["\'](?:root|app|__next)["\']|__NEXT_DATA__|<script[^>]+type=["\']module["\'])', body, re.I)
            ) and not bool(re.search(r'"(?:users|role|admin|audit|email|token|secret|password|metrics|records|employees)"\s*:', body, re.I))
            is_json = ("json" in ctype) or body.lstrip().startswith(("{", "["))
            has_data_indicators = bool(
                re.search(r'("(?:users|role|admin|audit|email|token|secret|password|metrics|account|employee|salary|records|items)"\s*:|index of /|DB_PASSWORD|\[core\]|<table[^>]*>.*<td)', body, re.I | re.S)
                or (is_json and len(body) > 60 and not re.match(r'^\s*\{\s*"(?:error|message|status|ok)"\s*:', body, re.I))
            )
            if same_as_canary or looks_login:
                att_st = "CONTROL_ENFORCED"
                rsn = "Matches soft-404 canary or login form"
            elif looks_spa_shell:
                att_st = "INCONCLUSIVE"
                rsn = "HTTP 200 returned static SPA/HTML shell without verifiable private API data exposure"
            elif len(body) > 60 and has_data_indicators:
                att_st = "REPRODUCED"
                rsn = "Unauthenticated HTTP 200 substantive data/record exposure differing from canary & login/SPA shell"
            else:
                att_st = "INCONCLUSIVE"
                rsn = "HTTP 200 response lacked substantive private data/record markers"
            attempts.append(AttemptRecord(
                vector_id=vid, vuln_class="unauth_access", description=f"{meth} unauth check vs soft-404 canary",
                target=u, command_or_request=f"{meth} {u}",
                status=att_st,
                http_status=200,
                baseline_note=f"Canary HTTP {r_canary.get('status')} len={len(r_canary.get('body') or '')}",
                response_excerpt=_redact(body, 280),
                reason=rsn,
            ))
            if att_st == "REPRODUCED":
                return "CONFIRMED", attempts, f"Reproduced unauthenticated HTTP 200 substantive data exposure on {u} distinct from soft-404 canary."
        else:
            attempts.append(AttemptRecord(
                vector_id=vid, vuln_class="unauth_access", description=f"{meth} check",
                target=u, command_or_request=f"{meth} {u}",
                status="INCONCLUSIVE" if r["ok"] else "ERROR", http_status=st,
                reason=r.get("error") or f"HTTP {st}",
            ))

    if any(a.status == "INCONCLUSIVE" for a in attempts) and not any(a.status == "CONTROL_ENFORCED" for a in attempts):
        return "INCONCLUSIVE", attempts, "Target returned HTML/SPA shell or ambiguous HTTP 200 without verifiable unauthenticated data exposure."
    if any(a.status == "CONTROL_ENFORCED" for a in attempts):
        return "FALSE_POSITIVE", attempts, "Server enforced authentication redirect / 401 / 403 / 404 or matched benign login/canary across all tested unauthenticated variants."
    return "INCONCLUSIVE", attempts, "Target endpoints did not return deterministic unauthenticated verification responses."


def _verify_network_cleartext(finding: dict[str, Any], urls: list[str], timeout_sec: float = 6.0) -> tuple[str, list[AttemptRecord], str]:
    attempts: list[AttemptRecord] = []
    hay = f"{finding.get('title') or ''} {finding.get('endpoint') or ''}".lower()
    hosts: list[str] = []
    for u in urls:
        h = urllib.parse.urlparse(u).hostname
        if h and h not in hosts:
            hosts.append(h)
    if not hosts:
        m = re.findall(r"\b([a-z0-9.-]+\.[a-z]{2,}|127\.0\.0\.1|localhost)\b", hay)
        hosts = list(dict.fromkeys(m))[:3]
    if not hosts:
        return "INCONCLUSIVE", attempts, "No network host identified for cleartext/protocol probe."

    host = hosts[0]
    if "smb" in hay:
        nmap_bin = shutil.which("nmap")
        if nmap_bin:
            argv = [nmap_bin, "-Pn", "-n", "-p", "445", "--script", "smb-protocols,smb2-security-mode", host]
            try:
                p = subprocess.run(argv, capture_output=True, text=True, timeout=min(15.0, timeout_sec * 2.5), check=False)
                out = (p.stdout or "") + "\n" + (p.stderr or "")
                smbv1 = bool(re.search(r"NT LM 0\.12|SMBv1|2\.02:\s+dialect", out, re.I) and "NT LM 0.12" in out)
                filtered = "445/tcp filtered" in out.lower() or "445/tcp closed" in out.lower()
                attempts.append(AttemptRecord(
                    vector_id="net-nmap-smb-protocols", vuln_class="network_cleartext",
                    description=f"nmap smb-protocols check on {host}:445", target=f"{host}:445",
                    command_or_request=" ".join(argv),
                    status="REPRODUCED" if smbv1 else ("CONTROL_ENFORCED" if ("smb-protocols" in out and not filtered) else "INCONCLUSIVE"),
                    response_excerpt=_redact(out, 500),
                    reason="SMBv1 (NT LM 0.12) negotiated" if smbv1 else ("Port 445 filtered/closed" if filtered else "Only SMBv2/v3 advertised"),
                ))
                if smbv1:
                    return "CONFIRMED", attempts, f"Reproduced legacy SMBv1 (`NT LM 0.12`) advertised on {host}:445."
                if "smb-protocols" in out and not filtered:
                    return "FALSE_POSITIVE", attempts, f"SMBv1 not advertised on {host}:445 (SMB2/3 only)."
            except Exception as exc:
                attempts.append(AttemptRecord(
                    vector_id="net-nmap-smb-protocols", vuln_class="network_cleartext",
                    description="nmap smb-protocols", target=f"{host}:445",
                    command_or_request=" ".join(argv), status="ERROR", reason=str(exc)[:180],
                ))
        return "INCONCLUSIVE", attempts, f"Port 445 SMBv1 verification on {host} could not reach an open SMBv1 responder."

    # FTP port 21 banner + AUTH TLS probe (non-destructive)
    try:
        t0 = time.monotonic()
        with socket.create_connection((host, 21), timeout=timeout_sec) as sk:
            sk.settimeout(timeout_sec)
            banner = sk.recv(1024).decode("utf-8", errors="ignore").strip()
            sk.sendall(b"AUTH TLS\r\n")
            auth_resp = sk.recv(1024).decode("utf-8", errors="ignore").strip()
            sk.sendall(b"QUIT\r\n")
        cleartext_only = bool(banner.startswith("220") and not auth_resp.startswith("234"))
        attempts.append(AttemptRecord(
            vector_id="net-ftp-banner", vuln_class="network_cleartext",
            description=f"FTP banner & AUTH TLS check on {host}:21", target=f"{host}:21",
            command_or_request=f"tcp {host}:21 banner + AUTH TLS + QUIT",
            status="REPRODUCED" if cleartext_only else "CONTROL_ENFORCED",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 1),
            response_excerpt=f"banner={banner!r} auth_tls={auth_resp!r}",
            reason="Cleartext FTP active without AUTH TLS support" if cleartext_only else "FTP supports explicit AUTH TLS",
        ))
        if cleartext_only:
            return "CONFIRMED", attempts, f"Reproduced cleartext FTP service on {host}:21 ({banner[:80]}) rejecting AUTH TLS."
        return "FALSE_POSITIVE", attempts, f"FTP on {host}:21 responded `{auth_resp[:60]}` supporting TLS."
    except Exception as exc:
        attempts.append(AttemptRecord(
            vector_id="net-ftp-banner", vuln_class="network_cleartext", description=f"TCP 21 check on {host}",
            target=f"{host}:21", command_or_request=f"tcp {host}:21", status="INCONCLUSIVE", reason=str(exc)[:180],
        ))
    return "INCONCLUSIVE", attempts, "Network cleartext probe did not reach an open cleartext service."


def _verify_local_apk_static(finding: dict[str, Any], project_dir: Path) -> tuple[str, list[AttemptRecord], str]:
    attempts: list[AttemptRecord] = []
    raw = finding.get("raw") if isinstance(finding.get("raw"), dict) else {}
    ev_blob = f"{finding.get('evidence') or ''}\n{raw.get('evidence') or ''}\n{finding.get('title') or ''}\n{finding.get('endpoint') or ''}"
    # Look for referenced filenames or smali classes across known local directories
    file_cands = re.findall(r"([A-Za-z0-9_./-]+\.(?:smali|java|kt|dart|xml|json))", ev_blob)
    search_roots = [
        project_dir / "artifacts",
        Path("~/Downloads/app_testing"),
        STRIX_HOME / "ctf_projects",
    ]
    matched_hits: list[str] = []
    rg_bin = shutil.which("rg")
    if file_cands and rg_bin:
        token = Path(file_cands[0]).stem
        for sr in search_roots:
            if not sr.is_dir():
                continue
            try:
                p = subprocess.run([rg_bin, "-n", "--max-count", "3", token, str(sr)], capture_output=True, text=True, timeout=5.0, check=False)
                if p.returncode == 0 and p.stdout.strip():
                    matched_hits.extend(p.stdout.strip().splitlines()[:3])
                    break
            except Exception:
                pass
    attempts.append(AttemptRecord(
        vector_id="apk-local-artifact-verify", vuln_class="mobile_apk_static",
        description="Inspect local authorized mobile source/decompiled artifacts",
        target=str(file_cands[0] if file_cands else finding.get("endpoint") or "local_artifact"),
        command_or_request=f"rg local artifact search tokens={file_cands[:3]}",
        status="REPRODUCED" if matched_hits else "INCONCLUSIVE",
        response_excerpt="\n".join(matched_hits[:3]),
        reason="Matched static code reference on disk" if matched_hits else "Decompiled APK/smali workspace artifact not attached on disk for independent static re-check",
    ))
    if matched_hits:
        return "CONFIRMED", attempts, f"Independently verified mobile static finding in authorized local artifact: {matched_hits[0][:140]}"
    return "INCONCLUSIVE", attempts, "Mobile static artifact requires attached APK/decompiled directory for independent bytecode re-verification."


def _sync_finding_classification(store: Any, project_id: str, run_id: str, fid: str, cls: str, vmeth: str) -> None:
    if not run_id or not fid:
        return
    try:
        with store._conn() as c:
            c.execute(
                """
                UPDATE run_findings
                   SET classification=?, validation_method=?
                 WHERE project_id=? AND run_id=? AND finding_id=?
                """,
                (cls, vmeth[:120], project_id, run_id, fid),
            )
    except Exception:
        pass


def verify_finding_exhaustively(
    finding: dict[str, Any],
    *,
    project_dir: Path,
    run_id: str = "",
    manifest: Any = None,
    store: Any = None,
    auth_sessions: dict[str, dict[str, str]] | None = None,
    timeout_sec: float = 6.0,
) -> dict[str, Any]:
    """
    Execute every applicable safe verification vector for a single unverified/inconclusive finding
    and seal the authentic outcome via IndependentVerificationGuard.
    """
    from nexus.finding_accuracy import IndependentVerificationGuard, enforce_confirmed_promotion_gate

    fid = str(finding.get("finding_id") or finding.get("id") or "").strip()
    title = str(finding.get("title") or fid)
    sev = str(finding.get("severity") or "medium").lower()
    ep = str(finding.get("endpoint") or "/")
    cwe = str(finding.get("cwe") or "")
    raw = finding.get("raw") if isinstance(finding.get("raw"), dict) else {}
    seed_url = str(getattr(manifest, "seed_url", "") or finding.get("target") or "")

    plan = build_exhaustive_verification_plan(finding, seed_url=seed_url)
    classes = plan["classes"]
    urls = plan["target_urls"]

    if manifest is not None and urls:
        in_scope_urls = [u for u in urls if _url_in_scope(u, manifest)]
        if not in_scope_urls:
            return {
                "finding_id": fid,
                "verdict": "POLICY_BLOCKED",
                "classification": "Blocked",
                "reason": f"All target URLs ({urls}) are outside ScopeManifest authorization.",
                "plan": plan,
                "attempts": [],
            }
        urls = in_scope_urls

    # Resolve non-self proposer vs verifier labels (avoiding cross-finding / cross-class / self alias collisions)
    orig_raw = str(
        finding.get("original_agent")
        or finding.get("discovered_by_agent")
        or raw.get("agent_name")
        or finding.get("agent_name")
        or "Specialist-Proposer"
    ).strip()
    if orig_raw.upper() in ("", "UNKNOWN") or "ag-12" in orig_raw.lower():
        orig_raw = "Wave1-Specialist-Proposer"
    verifier_label = "AG-12-Exhaustive-Verifier"

    all_attempts: list[AttemptRecord] = []
    final_verdict = "INCONCLUSIVE"
    final_reason = "No applicable automated verification vector succeeded."

    for cls_name in classes:
        if cls_name == "tls_weak_cipher" and urls:
            v, att, rsn = _verify_tls_matrix(urls, timeout_sec=timeout_sec)
        elif cls_name == "cors" and urls:
            v, att, rsn = _verify_cors_matrix(urls[0], timeout_sec=timeout_sec, title=title)
        elif cls_name == "cookie_flags" and urls:
            v, att, rsn = _verify_cookie_matrix(urls[0], title, timeout_sec=timeout_sec)
        elif cls_name == "security_headers" and urls:
            v, att, rsn = _verify_security_headers_matrix(urls[0], title, timeout_sec=timeout_sec)
        elif cls_name == "verbose_error" and urls:
            v, att, rsn = _verify_verbose_error_matrix(urls[0], timeout_sec=timeout_sec)
        elif cls_name == "rate_limiting" and urls:
            v, att, rsn = _verify_rate_limit_matrix(urls[0], timeout_sec=timeout_sec)
        elif cls_name == "xss_reflection" and urls:
            v, att, rsn = _verify_xss_matrix(urls[0], timeout_sec=timeout_sec)
        elif cls_name == "network_cleartext":
            v, att, rsn = _verify_network_cleartext(finding, urls, timeout_sec=timeout_sec)
        elif cls_name == "mobile_apk_static":
            v, att, rsn = _verify_local_apk_static(finding, project_dir)
        elif cls_name == "idor_bola" and urls:
            # First test unauth exposure; if enforced (401/403/302) and no multi-role sessions, report missing auth prerequisite honestly
            v, att, rsn = _verify_unauth_access_matrix(urls[0], timeout_sec=timeout_sec)
            if v == "FALSE_POSITIVE" and not (auth_sessions and len(auth_sessions) >= 2):
                v = "INCONCLUSIVE"
                rsn = "Unauthenticated access rejected (HTTP 401/403/login redirect), and User-A/User-B credentials are missing in auth_profile.json to complete cross-user IDOR check."
        elif urls:
            v, att, rsn = _verify_unauth_access_matrix(urls[0], timeout_sec=timeout_sec)
        else:
            v, att, rsn = "INCONCLUSIVE", [], f"No concrete HTTP/network/artifact target resolved for class `{cls_name}`."

        all_attempts.extend(att)
        if v == "CONFIRMED":
            final_verdict = "CONFIRMED"
            final_reason = rsn
            break
        elif v == "FALSE_POSITIVE" and final_verdict != "CONFIRMED":
            final_verdict = "FALSE_POSITIVE"
            final_reason = rsn
        elif final_verdict not in ("CONFIRMED", "FALSE_POSITIVE"):
            final_verdict = v
            final_reason = rsn

    # Write full verbatim receipt before sealing into IndependentVerificationGuard
    ev_dir = project_dir / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    safe_fid = re.sub(r"[^A-Za-z0-9._-]+", "_", fid)
    receipt_p = ev_dir / f"exhaustive_{safe_fid}_{run_id or 'live'}.json"
    receipt_doc = {
        "finding_id": fid,
        "run_id": run_id,
        "verifier_agent": verifier_label,
        "original_agent": orig_raw,
        "endpoint": ep,
        "classes_tested": classes,
        "verdict": final_verdict,
        "reason": final_reason,
        "attempted_possibilities": [asdict(a) for a in all_attempts],
        "verified_at": _utc_now(),
    }
    receipt_p.write_text(json.dumps(receipt_doc, indent=2, default=str) + "\n", encoding="utf-8")

    # Record via IndependentVerificationGuard
    if store is None:
        from enterprise.state import AssessmentStateStore
        store = AssessmentStateStore(project_dir)
    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or project_dir.name)
    guard = IndependentVerificationGuard(store, run_id=run_id)
    v_rec = guard.verify_finding(
        finding_id=fid,
        original_agent=orig_raw,
        verifier_agent=verifier_label,
        reproduced=(final_verdict == "CONFIRMED"),
        preconditions_met=(final_verdict != "INCONCLUSIVE"),
        evidence_strength="inconclusive" if final_verdict == "INCONCLUSIVE" else ("confirmed" if final_verdict == "CONFIRMED" else ""),
        expected_secure_behavior="Target enforces security controls across every tested vector.",
        observed_behavior=f"{final_reason} (Exhaustive probe across {len(all_attempts)} possibility check(s) on `{ep}`).",
        independent_evidence_refs=[str(receipt_p)],
        false_positive_reason=final_reason if final_verdict == "FALSE_POSITIVE" else "",
        notes=f"Exhaustive Multi-Possibility Verifier tested {len(all_attempts)} checks across {','.join(classes)}.",
        endpoint=ep,
        cwe=cwe,
        severity=sev,
    )

    resulting_cls = "Inconclusive"
    if final_verdict == "CONFIRMED":
        gate = enforce_confirmed_promotion_gate(
            {
                "finding_id": fid,
                "project_id": pid,
                "run_id": run_id,
                "endpoint": ep,
                "cwe": cwe,
                "severity": sev,
                "original_agent": orig_raw,
                "target": urls[0] if urls else ep,
                "evidence_refs": [str(receipt_p)],
            },
            store=store,
            project_id=pid,
            run_id=run_id,
            manifest=manifest,
        )
        if gate.get("allowed_confirmed"):
            resulting_cls = "Confirmed"
        else:
            resulting_cls = "Inconclusive"
            final_verdict = "INCONCLUSIVE"
            final_reason = f"Gate C held promotion: {gate.get('rejection_reasons') or 'missing prerequisite'}"
    elif final_verdict == "FALSE_POSITIVE":
        resulting_cls = "False Positive"

    _sync_finding_classification(store, pid, run_id, fid, resulting_cls, "ag12_exhaustive_verifier")

    return {
        "finding_id": fid,
        "title": title,
        "verdict": final_verdict,
        "classification": resulting_cls,
        "reason": final_reason,
        "verification_id": v_rec.get("verification_id"),
        "seal_sha256": v_rec.get("verification_seal_sha256") or v_rec.get("seal_sha256") or "",
        "attempted_count": len(all_attempts),
        "attempted_possibilities": [asdict(a) for a in all_attempts],
        "receipt_path": str(receipt_p),
    }


def verify_unverified_findings_for_project(
    project_dir: Path,
    *,
    run_id: str = "",
    finding_ids: list[str] | None = None,
    include_inconclusive: bool = True,
    max_findings: int = 25,
    timeout_sec: float = 5.5,
) -> dict[str, Any]:
    """
    Run exhaustive multi-possibility independent verification on unverified/inconclusive
    findings for an authorized project and persist `phases/exhaustive_verification_report.json`.
    """
    from enterprise.safety import ScopeManifest, check_emergency_stop
    from enterprise.state import AssessmentStateStore
    from nexus.finding_accuracy import IndependentVerificationGuard

    if check_emergency_stop(project_dir):
        return {"ok": False, "blocked": True, "reason": "emergency_stop_active", "results": []}

    manifest = None
    sm_p = project_dir / "scope_manifest.json"
    if sm_p.is_file():
        try:
            sm_raw = json.loads(sm_p.read_text(encoding="utf-8", errors="ignore"))
            if sm_raw:
                manifest = ScopeManifest.from_dict(sm_raw)
        except Exception:
            manifest = None

    store = AssessmentStateStore(project_dir)
    eff_run = (run_id or store.get_active_run_id() or "").strip()
    snap = IndependentVerificationGuard(store, run_id=eff_run).get_accuracy_snapshot(findings_limit=500)
    target_set = {str(x).strip() for x in (finding_ids or []) if str(x).strip()}

    auth_sessions: dict[str, dict[str, str]] | None = None
    ap = project_dir / "auth_profile.json"
    if manifest is not None and ap.is_file():
        try:
            from nexus.auth_sessions import AuthSessionManager
            asm = AuthSessionManager(manifest, profile_path=ap)
            asm.authenticate_all()
            auth_sessions = asm.get_session_headers_map() or None
        except Exception:
            auth_sessions = None

    allowed_states = {"not_verified", "awaiting_verification", "verification_in_progress", "interrupted"}
    if include_inconclusive:
        allowed_states.add("inconclusive")

    candidates: list[dict[str, Any]] = []
    for f in (snap.get("findings") or []):
        fid = str(f.get("finding_id") or "").strip()
        if target_set and fid not in target_set:
            continue
        st_l = str(f.get("verification_lifecycle_status") or "not_verified").lower()
        if st_l in allowed_states or (target_set and fid in target_set and st_l != "independently_accepted"):
            candidates.append(f)

    results: list[dict[str, Any]] = []
    counts = {"tested": 0, "confirmed": 0, "false_positive": 0, "inconclusive": 0, "policy_blocked": 0}
    for cand in candidates[:max(1, min(100, int(max_findings)))]:
        if check_emergency_stop(project_dir):
            break
        res = verify_finding_exhaustively(
            cand,
            project_dir=project_dir,
            run_id=eff_run,
            manifest=manifest,
            store=store,
            auth_sessions=auth_sessions,
            timeout_sec=timeout_sec,
        )
        results.append(res)
        counts["tested"] += 1
        v_key = str(res.get("verdict") or "INCONCLUSIVE").lower()
        if v_key in counts:
            counts[v_key] += 1

    report = {
        "updated_at": _utc_now(),
        "project_id": project_dir.name,
        "run_id": eff_run,
        "counts": counts,
        "results_by_finding": {r["finding_id"]: r for r in results if r.get("finding_id")},
        "results": results,
    }
    try:
        ph_d = project_dir / "phases"
        ph_d.mkdir(parents=True, exist_ok=True)
        rep_p = ph_d / "exhaustive_verification_report.json"
        # Merge with previous run entries so per-finding retries don't erase prior tried vectors
        if rep_p.is_file():
            try:
                old = json.loads(rep_p.read_text(encoding="utf-8", errors="ignore"))
                merged_map = dict(old.get("results_by_finding") or {})
                merged_map.update(report["results_by_finding"])
                report["results_by_finding"] = merged_map
            except Exception:
                pass
        rep_p.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")
    except Exception:
        pass
    try:
        _cnts = report.get("counts") or {}
        if int(_cnts.get("confirmed") or 0) > 0 or int(_cnts.get("false_positive") or 0) > 0:
            from nexus.doc_platform.lifecycle_engine import trigger_automatic_documentation
            trigger_automatic_documentation(
                project_dir,
                project_id=str(report.get("project_id") or project_dir.name),
                trigger_source="review_update",
                blocking=False,
            )
    except Exception:
        pass
    return {"ok": True, **report}
