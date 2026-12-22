"""
Clean-room defensive assurance & sanitization helpers for Hybrid STRIX Phase 6.9.4 + 6.10.

Covers:
  - Fail-closed credential/token/URL/DSN/cookie/header redaction (Sections 12, 17, 22)
  - CSV spreadsheet formula injection neutralization (= + - @ \\t \\r) (Section 18, 22)
  - Dynamic backtick-run Markdown fence sizing (Section 18, 22)
  - BiDi / control-char / zip-slip export filename sanitization (Section 18, 22)
  - Same-origin Markdown image policy enforcement (Section 22)
  - Bounded read-only archive / manifest integrity verifier (zero extraction) (Sections 18, 22)
  - Throttled libc malloc_trim(0) allocator page release helper (Sections 23, 24)
"""
from __future__ import annotations

import ctypes
import gc
import hashlib
import json
import os
import re
import threading
import time
import unicodedata
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any

# Sensitive header names redacted unconditionally in historical HTTP traffic views
SENSITIVE_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-access-token",
    "x-secret-key",
    "x-session-token",
    "api-key",
    "apikey",
    "private-token",
    "x-amz-security-token",
})

SENSITIVE_QUERY_KEYS = frozenset({
    "token", "access_token", "id_token", "refresh_token", "auth", "apikey", "api_key",
    "key", "secret", "password", "passwd", "pwd", "sig", "signature", "session",
    "sessionid", "jwt", "bearer", "client_secret", "x-amz-signature", "x-amz-credential",
})

_RE_BEARER = re.compile(r"(?i)\b(Bearer|Basic|Digest|Token)\s+[A-Za-z0-9._~+/=-]{8,}")
_RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_RE_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b")
_RE_GH_TOKEN = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b")
_RE_GENERIC_API_KEY = re.compile(r"\b(?:sk|pk|rk|nvapi|xox[baprs])-[A-Za-z0-9_-]{16,}\b")
_RE_DSN_CREDS = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]{1,20}://)([^/\s@]+)@")
_RE_LIBPQ_PWD = re.compile(r"(?i)\b(password|passwd|pwd)\s*=\s*(?:'[^']*'|\"[^\"]*\"|\S+)")
_RE_COOKIE_HDR = re.compile(r"(?im)^((?:Set-)?Cookie\s*:\s*)(.+)$")
_RE_AUTH_HDR = re.compile(r"(?im)^((?:Proxy-)?Authorization|X-API-Key|X-Auth-Token|X-Session-Token|X-Access-Token)\s*:\s*(.+)$")
_RE_JSON_SECRET = re.compile(
    r'(?i)("(?:password|passwd|secret|token|access_token|refresh_token|api_key|apikey|authorization|cookie|private_key|client_secret)"\s*:\s*)"([^"]{4,})"'
)
_RE_URL_TOKEN = re.compile(r"https?://[^\s<>\"'`)\]]+")
_RE_MD_EXT_IMG = re.compile(r"!\[([^\]]*)\]\(((?:https?:)?//[^)\s]+)\)", re.I)
_RE_HTML_EXT_IMG = re.compile(r"<img\b[^>]*\bsrc\s*=\s*['\"]?(?:https?:)?//[^'\"\s>]+['\"]?[^>]*>", re.I)
_RE_BIDI_CTRL = re.compile(r"[\x00-\x1f\x7f\u200e\u200f\u202a-\u202e\u2066-\u2069]")

_TRIM_LOCK = threading.Lock()
_LAST_TRIM_TS = 0.0
_TRIM_LIBC: Any = None


def _redact_url_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    try:
        parsed = urllib.parse.urlsplit(raw)
        netloc = parsed.netloc
        if "@" in netloc:
            hostpart = netloc.rsplit("@", 1)[-1]
            netloc = f"[REDACTED]@{hostpart}"
        q_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        red_pairs = []
        changed = "@" in parsed.netloc
        for k, v in q_pairs:
            if k.lower() in SENSITIVE_QUERY_KEYS or _RE_JWT.search(v) or _RE_GENERIC_API_KEY.search(v):
                red_pairs.append((k, "[REDACTED]"))
                changed = True
            else:
                red_pairs.append((k, v))
        frag = parsed.fragment
        if frag and any(sk in frag.lower() for sk in ("token=", "access_token=", "secret=", "key=", "jwt=")):
            frag = "[REDACTED]"
            changed = True
        if not changed:
            return raw
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, urllib.parse.urlencode(red_pairs), frag))
    except Exception:
        # Fail-closed on malformed URL containing credentials
        if "@" in raw or "token=" in raw.lower() or "password=" in raw.lower():
            return "[REDACTED_MALFORMED_URL]"
        return raw


def redact_sensitive_payload(text: Any) -> str:
    """Fail-closed credential, token, cookie, URL-userinfo, and DSN redaction."""
    if text is None:
        return ""
    s = str(text)
    if not s:
        return ""
    s = _RE_URL_TOKEN.sub(_redact_url_match, s)
    s = _RE_DSN_CREDS.sub(r"\1[REDACTED]@", s)
    s = _RE_AUTH_HDR.sub(r"\1: [REDACTED]", s)
    s = _RE_COOKIE_HDR.sub(r"\1[REDACTED_COOKIE]", s)
    s = _RE_BEARER.sub(r"\1 [REDACTED]", s)
    s = _RE_JWT.sub("[REDACTED_JWT]", s)
    s = _RE_AWS_KEY.sub("[REDACTED_AWS_KEY]", s)
    s = _RE_GH_TOKEN.sub("[REDACTED_GH_TOKEN]", s)
    s = _RE_GENERIC_API_KEY.sub("[REDACTED_API_KEY]", s)
    s = _RE_LIBPQ_PWD.sub(r"\1=[REDACTED]", s)
    s = _RE_JSON_SECRET.sub(r'\1"[REDACTED]"', s)
    return s


def redact_headers_dict(headers: dict[str, Any] | None) -> dict[str, str]:
    """Redact sensitive HTTP header values while preserving structural header keys."""
    if not isinstance(headers, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        ks = str(k)
        if ks.lower() in SENSITIVE_HEADERS:
            out[ks] = "[REDACTED]"
        else:
            out[ks] = redact_sensitive_payload(v)
    return out


def neutralize_csv_cell(value: Any) -> str:
    """Prevent Excel/LibreOffice spreadsheet formula injection on exported CSV cells."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def safe_markdown_fence(content: str, lang: str = "") -> str:
    """Wrap untrusted evidence in a dynamically sized backtick fence that cannot be broken out of."""
    s = "" if content is None else str(content)
    runs = re.findall(r"`+", s)
    fence_len = max(3, max((len(r) for r in runs), default=0) + 1)
    fence = "`" * fence_len
    clean_lang = re.sub(r"[^A-Za-z0-9_+-]", "", lang or "")
    body = s if s.endswith("\n") else (s + "\n")
    return f"{fence}{clean_lang}\n{body}{fence}"


def sanitize_export_filename(name: str, max_bytes: int = 120) -> str:
    """NFC-normalize, strip BiDi/control characters, neutralize traversal, and cap filename length."""
    s = unicodedata.normalize("NFC", str(name or "artifact"))
    s = _RE_BIDI_CTRL.sub("", s)
    s = s.replace("\\", "/").split("/")[-1]
    s = re.sub(r"[^A-Za-z0-9._-]", "_", s).strip("._")
    if not s or s in (".", ".."):
        s = "artifact"
    enc = s.encode("utf-8")
    if len(enc) > max_bytes:
        s = enc[:max_bytes].decode("utf-8", errors="ignore").rstrip("._") or "artifact"
    return s


def strip_external_markdown_images(md: str) -> str:
    """Same-origin Markdown image policy: block external http(s) and protocol-relative image beacons."""
    if not md:
        return ""
    out = _RE_MD_EXT_IMG.sub(lambda m: f"[External image blocked: {m.group(1) or 'image'}]", str(md))
    out = _RE_HTML_EXT_IMG.sub("[External image blocked: html-img]", out)
    return out


def verify_bundle_manifest_ro(
    bundle_path: str | Path,
    *,
    max_archive_bytes: int = 1024 * 1024 * 1024,
    max_entries: int = 20000,
    max_expanded_bytes: int = 4 * 1024 * 1024 * 1024,
) -> dict[str, Any]:
    """
    Bounded read-only structural & SHA-256 verifier for STRIX ZIP export bundles or manifest dirs.
    Never extracts files to disk; defends against zip-slip, zip bombs, and tampered hashes.
    """
    p = Path(bundle_path)
    if not p.exists():
        return {"valid": False, "error": "bundle_not_found", "path": str(p)}

    if p.is_file() and p.suffix.lower() == ".zip":
        sz = p.stat().st_size
        if sz > max_archive_bytes:
            return {"valid": False, "error": "archive_exceeds_size_limit", "bytes": sz}
        try:
            with zipfile.ZipFile(p, "r") as zf:
                infos = zf.infolist()
                if len(infos) > max_entries:
                    return {"valid": False, "error": "archive_exceeds_entry_limit", "entries": len(infos)}
                total_uncomp = 0
                entries_checked = 0
                manifest_data = None
                member_hashes: dict[str, str] = {}
                for info in infos:
                    nm = info.filename
                    if nm.startswith("/") or ".." in Path(nm).parts or "\\" in nm:
                        return {"valid": False, "error": "zip_slip_path_rejected", "entry": nm}
                    if not info.is_dir():
                        hasher = hashlib.sha256()
                        is_mf = nm.endswith("manifest.json")
                        mf_chunks: list[bytes] = []
                        mf_len = 0
                        with zf.open(info, "r") as zfh:
                            while True:
                                chunk = zfh.read(65536)
                                if not chunk:
                                    break
                                total_uncomp += len(chunk)
                                if total_uncomp > max_expanded_bytes:
                                    return {"valid": False, "error": "expanded_size_exceeds_limit", "expanded_bytes": total_uncomp}
                                hasher.update(chunk)
                                if is_mf:
                                    mf_len += len(chunk)
                                    if mf_len <= 4 * 1024 * 1024:
                                        mf_chunks.append(chunk)
                        member_hashes[nm] = hasher.hexdigest()
                        entries_checked += 1
                        if is_mf:
                            if mf_len > 4 * 1024 * 1024:
                                return {"valid": False, "error": "manifest_exceeds_size_limit", "entry": nm, "bytes": mf_len}
                            if manifest_data is not None:
                                return {"valid": False, "error": "duplicate_manifest_entries_rejected", "entry": nm}
                            try:
                                manifest_data = json.loads(b"".join(mf_chunks).decode("utf-8"))
                            except Exception:
                                return {"valid": False, "error": "malformed_manifest_json", "entry": nm}
                mismatches = []
                missing_files = []
                if isinstance(manifest_data, dict):
                    files_map = manifest_data.get("files") or manifest_data.get("artifacts") or {}
                    if isinstance(files_map, dict):
                        for k, expected in files_map.items():
                            exp_sha = expected.get("sha256") if isinstance(expected, dict) else str(expected)
                            if k not in member_hashes:
                                missing_files.append(k)
                            elif exp_sha and member_hashes[k] != exp_sha:
                                mismatches.append({"file": k, "expected": exp_sha, "actual": member_hashes[k]})
                manifest_found = isinstance(manifest_data, dict)
                return {
                    "valid": manifest_found and len(mismatches) == 0 and len(missing_files) == 0,
                    "mode": "zip_read_only",
                    "archive_bytes": sz,
                    "entries_checked": entries_checked,
                    "expanded_bytes": total_uncomp,
                    "manifest_found": manifest_found,
                    "error": None if manifest_found else "manifest_not_found",
                    "hash_mismatches": mismatches,
                    "missing_manifest_files": missing_files,
                }
        except zipfile.BadZipFile:
            return {"valid": False, "error": "bad_zip_file"}
        except Exception as exc:
            return {"valid": False, "error": f"verify_exception:{type(exc).__name__}"}

    if p.is_file() and p.suffix.lower() == ".json":
        try:
            raw = p.read_bytes()
            if len(raw) > 4 * 1024 * 1024:
                return {"valid": False, "error": "manifest_too_large"}
            data = json.loads(raw.decode("utf-8"))
            return {
                "valid": isinstance(data, dict),
                "mode": "manifest_json_ro",
                "sha256": hashlib.sha256(raw).hexdigest(),
                "has_signature": bool(isinstance(data, dict) and (data.get("signature_b64") or data.get("signature"))),
            }
        except Exception as exc:
            return {"valid": False, "error": f"manifest_parse_error:{type(exc).__name__}"}

    return {"valid": False, "error": "unsupported_bundle_type"}


def trim_process_heap_bounded(min_interval_sec: float = 25.0) -> bool:
    """
    Throttled GC + glibc malloc_trim(0) so freed temporary SQLite/JSON buffers return to OS
    instead of accumulating inside glibc heap arenas over multi-hour runs.
    """
    global _LAST_TRIM_TS, _TRIM_LIBC
    now = time.monotonic()
    with _TRIM_LOCK:
        if (now - _LAST_TRIM_TS) < min_interval_sec:
            return False
        _LAST_TRIM_TS = now
    try:
        gc.collect()
        if _TRIM_LIBC is None and os.name == "posix":
            try:
                _TRIM_LIBC = ctypes.CDLL("libc.so.6")
            except Exception:
                _TRIM_LIBC = False
        if _TRIM_LIBC and hasattr(_TRIM_LIBC, "malloc_trim"):
            _TRIM_LIBC.malloc_trim(0)
            return True
    except Exception:
        pass
    return False
