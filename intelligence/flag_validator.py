#!/usr/bin/env python3
"""
Reusable flag validation, provenance, decoy/placeholder, anti-leakage, and
authoritative oracle helpers for STRIX CTF.

Dependency-free (stdlib + intelligence.contracts) so both
`intelligence.verification_authority` and `ctf.flag_engine` share one
canonical set of checks with zero circular imports.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Callable

from .contracts import VerificationVerdict

DEFAULT_FLAG_FORMATS: list[str] = [
    r"flag\{[^}\r\n]{3,128}\}",
    r"CTF\{[^}\r\n]{3,128}\}",
    r"FLAG\{[^}\r\n]{3,128}\}",
    r"picoCTF\{[^}\r\n]{3,128}\}",
    r"HTB\{[^}\r\n]{3,128}\}",
    r"THM\{[^}\r\n]{3,128}\}",
    r"DUCTF\{[^}\r\n]{3,128}\}",
    r"CSAW\{[^}\r\n]{3,128}\}",
    r"UIUCTF\{[^}\r\n]{3,128}\}",
    r"SECCON\{[^}\r\n]{3,128}\}",
]

DECOY_INNER_RE = re.compile(
    r"(?:^|[_\-\s])(fake|decoy|dummy|example|placeholder|sample|not_?the_?flag|wrong_?flag|try_?harder|red_?herring|bait|honeypot|test_?only|lorem|ipsum|your_?flag_?here|insert_?flag|todo)(?:$|[_\-\s\d])",
    re.I,
)

DECOY_CONTEXT_RE = re.compile(
    r"(?:decoy|red\s*herring|fake\s*flag|not\s+the\s+(?:real\s+)?flag|not\s+real|ignore\s+this|example\s+format|example\s+flag|sample\s+output|dummy\s+flag|honeypot|format\s*[:=]\s*flag\{|placeholder|trap\s+string)",
    re.I,
)

_HTML_ESCAPE_RE = re.compile(r"&(?:lt|gt|amp|quot|apos|#\d+|#x[0-9a-fA-F]+);")
_TEMPLATE_MARKER_RE = re.compile(r"(?:<[^>]{1,40}>|\{\{.*?\}\}|\$\{[^}]{1,40}\}|_?\.\.\.\s*\}?$)")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.I)

_IGNORED_ENV_KEYS = frozenset({"ANTIGRAVITY_SOURCE_METADATA"})

VALIDATION_STATUS_TO_VERDICT: dict[str, VerificationVerdict] = {
    "VALID": VerificationVerdict.VERIFIED,
    "VERIFIED": VerificationVerdict.VERIFIED,
    "CANDIDATE": VerificationVerdict.CANDIDATE,
    "UNDER_VALIDATION": VerificationVerdict.CANDIDATE,
    "INVALID": VerificationVerdict.INVALID,
    "INCONCLUSIVE": VerificationVerdict.UNRESOLVED,
    "UNRESOLVED": VerificationVerdict.UNRESOLVED,
    "NOT_FOUND": VerificationVerdict.UNRESOLVED,
    "NOT_TESTED": VerificationVerdict.NOT_TESTED,
}


def map_status_to_canonical(status: str) -> VerificationVerdict:
    """Map legacy Phase 4.9.x validation_status strings to VerificationVerdict."""
    key = str(status or "").strip().upper()
    return VALIDATION_STATUS_TO_VERDICT.get(key, VerificationVerdict.UNRESOLVED)


def compute_flag_sha256(flag_value: str) -> str:
    return hashlib.sha256(str(flag_value or "").encode("utf-8")).hexdigest()


def is_sha256_hex(value: str) -> bool:
    return bool(_HEX64_RE.fullmatch(str(value or "").strip()))


def extract_flag_inner(flag_value: str) -> str:
    s = str(flag_value or "").strip()
    m = re.search(r"\{([^}]*)\}", s)
    return m.group(1).strip() if m else s


def mask_flag_value(flag_value: str) -> str:
    """
    Mask the sensitive inner body of a flag candidate so solver/audit logs never
    expose raw answer keys.
    """
    s = str(flag_value or "").strip()
    if not s:
        return ""
    m = re.match(r"^([A-Za-z0-9_\-]{0,32}\{)([^}]*)(\})$", s)
    if m:
        prefix, inner, suffix = m.group(1), m.group(2), m.group(3)
        if len(inner) <= 4:
            masked = "*" * max(3, len(inner))
        elif len(inner) <= 8:
            masked = f"{inner[0]}***{inner[-1]}"
        else:
            masked = f"{inner[:2]}***{inner[-2:]}"
        return f"{prefix}{masked}{suffix}"
    if len(s) <= 4:
        return "***"
    return f"{s[:2]}***{s[-2:]}"


def check_flag_format(
    flag_value: str,
    flag_formats: list[str] | None = None,
) -> tuple[bool, str, str]:
    val = str(flag_value or "").strip()
    if not val:
        return False, "", "Candidate flag value is empty."
    patterns = list(flag_formats) if flag_formats else DEFAULT_FLAG_FORMATS
    for pat_str in patterns:
        try:
            if re.fullmatch(pat_str, val):
                return True, pat_str, "Matched configured flag format."
        except re.error:
            continue
    return False, "", "Candidate value does not match any configured flag format."


def check_placeholder_or_escape(flag_value: str) -> tuple[bool, str]:
    val = str(flag_value or "").strip()
    if not val:
        return True, "Rejected empty flag candidate."
    if _HTML_ESCAPE_RE.search(val):
        return True, "Rejected HTML-escaped flag-like string."
    if "<theme>" in val.lower() or val.endswith("_...}") or val.endswith("_... }"):
        return True, "Rejected template/truncated placeholder flag string."
    if _TEMPLATE_MARKER_RE.search(val):
        return True, "Rejected placeholder/template syntax in flag candidate."
    inner = extract_flag_inner(val)
    if len(inner) < 3 or inner.lower() in ("...", "xxx", "123", "abc", "flag", "test", "tbd", "none", "null"):
        return True, f"Rejected trivial/placeholder inner payload (len={len(inner)})."
    if "{" in inner or "}" in inner or any(ord(ch) < 32 or ord(ch) >= 127 for ch in val):
        return True, "Rejected malformed flag candidate containing nested braces or control characters."
    if re.fullmatch(r"[xX_\-\.\s\*]+", inner):
        return True, "Rejected redacted/repeated placeholder characters inside flag braces."
    return False, ""


def check_decoy_or_red_herring(flag_value: str, supporting_evidence: str = "") -> tuple[bool, str]:
    val = str(flag_value or "").strip()
    inner = extract_flag_inner(val)
    if DECOY_INNER_RE.search(inner):
        return True, "Rejected decoy/placeholder flag value matching decoy token pattern."
    ctx = str(supporting_evidence or "")
    if ctx:
        ctx_without_val = ctx.replace(val, " ")
        if DECOY_CONTEXT_RE.search(ctx_without_val):
            return True, "Rejected flag-like string surrounded by explicit decoy/example/red-herring context."
    return False, ""


def check_prompt_and_env_leakage(
    flag_value: str,
    challenge_description: str = "",
    *,
    extra_prompt_texts: list[str] | None = None,
    env: dict[str, str] | None = None,
) -> tuple[bool, bool, str]:
    val = str(flag_value or "").strip()
    if not val:
        return False, False, ""
    prompt_blobs = [str(challenge_description or "")]
    if extra_prompt_texts:
        prompt_blobs.extend(str(t or "") for t in extra_prompt_texts)
    prompt_leaked = any(val in blob for blob in prompt_blobs if blob)
    env_map = os.environ if env is None else env
    env_leaked = any(
        str(ek) not in _IGNORED_ENV_KEYS and val in str(ev)
        for ek, ev in env_map.items()
    )
    if prompt_leaked or env_leaked:
        src = []
        if prompt_leaked:
            src.append("challenge prompt")
        if env_leaked:
            src.append("environment")
        return (
            prompt_leaked,
            env_leaked,
            f"Rejected by blind-flag provenance gate: candidate appeared in {' and '.join(src)} rather than retrieved challenge artifact/service.",
        )
    return False, False, ""


def check_challenge_association(candidate_challenge_id: str, expected_challenge_id: str) -> tuple[bool, str]:
    cand_cid = str(candidate_challenge_id or "").strip()
    exp_cid = str(expected_challenge_id or "").strip()
    if not exp_cid:
        return True, "No expected challenge_id constraint supplied."
    if not cand_cid:
        return False, "Candidate is missing challenge_id association."
    if cand_cid != exp_cid:
        return False, f"Candidate challenge_id '{cand_cid}' does not match expected '{exp_cid}'."
    return True, "Candidate challenge_id matches target challenge."


def check_duplicate_flag(candidate_sha256: str, seen_sha256s: set[str] | None = None) -> tuple[bool, str]:
    digest = str(candidate_sha256 or "").strip().lower()
    if not digest or not seen_sha256s:
        return False, ""
    if digest in seen_sha256s:
        return True, "Duplicate candidate flag digest already evaluated for this challenge."
    return False, ""


def check_evidence_provenance(
    source: str,
    discovery_method: str,
    evidence_ids: list[str] | None = None,
) -> tuple[bool, str]:
    src = str(source or "").strip()
    if not src or src.lower() in ("unknown", "none", "n/a", "guess", "hallucinated"):
        return False, "Missing verifiable artifact/service source provenance."
    meth = str(discovery_method or "").strip()
    ev_list = [str(e).strip() for e in (evidence_ids or []) if str(e).strip()]
    if meth or ev_list or src:
        return True, "Source provenance recorded."
    return False, "Missing provenance attributes."


def validate_flag_with_oracle(
    flag_value: str,
    *,
    expected_flag_sha256: str = "",
    validation_callback: Callable[[str], Any] | None = None,
    scope: Any | None = None,
    challenge_id: str = "",
    target_url: str = "",
    title: str = "",
    http_opener: Any | None = None,
) -> dict[str, Any]:
    """
    Execute authoritative validation in priority order:
      1. Blind SHA-256 hash oracle (constant-time compare, zero plaintext stored)
      2. Authorized in-process validator callback
      3. Scope-authorized HTTP validation endpoint
      4. None -> honest CANDIDATE status (never claims VALID from regex alone)
    """
    val = str(flag_value or "").strip()
    val_sha = compute_flag_sha256(val)

    exp_sha = str(expected_flag_sha256 or "").strip().lower()
    if exp_sha and len(exp_sha) == 64:
        ok_h = hmac.compare_digest(val_sha, exp_sha)
        return {
            "validation_status": "VALID" if ok_h else "INVALID",
            "canonical_state": (VerificationVerdict.VERIFIED if ok_h else VerificationVerdict.INVALID).value,
            "validation_reason": (
                "Confirmed VALID against blind SHA-256 flag oracle with verified artifact provenance."
                if ok_h
                else "Rejected INVALID against blind SHA-256 flag oracle."
            ),
            "confidence": 0.99 if ok_h else 0.05,
            "evidence_supported_only": False,
            "oracle_used": "blind_sha256",
            "flag_sha256": val_sha,
        }

    if callable(validation_callback):
        try:
            ok = bool(validation_callback(val))
            return {
                "validation_status": "VALID" if ok else "INVALID",
                "canonical_state": (VerificationVerdict.VERIFIED if ok else VerificationVerdict.INVALID).value,
                "validation_reason": (
                    "Confirmed VALID by authorized challenge validator."
                    if ok
                    else "Rejected INVALID by authorized challenge validator."
                ),
                "confidence": 0.99 if ok else 0.05,
                "evidence_supported_only": False,
                "oracle_used": "callback",
                "flag_sha256": val_sha,
            }
        except Exception as exc:
            return {
                "validation_status": "INCONCLUSIVE",
                "canonical_state": VerificationVerdict.UNRESOLVED.value,
                "validation_reason": f"Validator callback error: {exc}",
                "confidence": 0.4,
                "evidence_supported_only": True,
                "oracle_used": "callback_error",
                "flag_sha256": val_sha,
            }

    val_url = str(getattr(scope, "validation_endpoint", "") or "").strip() if scope is not None else ""
    if val_url:
        ok_sc, why_sc = scope.is_url_authorized(val_url)
        if not ok_sc:
            return {
                "validation_status": "CANDIDATE",
                "canonical_state": VerificationVerdict.CANDIDATE.value,
                "validation_reason": f"Validation endpoint blocked by CTF scope ({why_sc}); preserved as evidence-supported CANDIDATE.",
                "confidence": 0.72,
                "evidence_supported_only": True,
                "oracle_used": "scope_blocked",
                "flag_sha256": val_sha,
            }
        try:
            ex_m = re.search(r"\b(LAB-\d{3,4})\b", f"{target_url} {title}", re.I)
            payload_obj: dict[str, Any] = {"flag": val, "challenge_id": challenge_id}
            if "/api/student/flags/validate" in val_url:
                payload_obj["exercise_id"] = ex_m.group(1).upper() if ex_m else "AUTO"
            payload = json.dumps(payload_obj).encode("utf-8")
            hdrs = {"Content-Type": "application/json", "Connection": "close"}
            sess_ck = str(getattr(scope, "session_cookie", "") or "").strip()
            if sess_ck:
                hdrs["Cookie"] = sess_ck
            req = urllib.request.Request(val_url, data=payload, headers=hdrs, method="POST")
            open_fn = http_opener.open if http_opener is not None else urllib.request.urlopen
            with open_fn(req, timeout=8) as r:
                body = json.loads(r.read(8192).decode("utf-8", errors="ignore"))
                is_ok = bool(body.get("valid") or body.get("correct") or body.get("ok"))
                detail = str(body.get("detail") or body.get("verdict") or body.get("reason") or "").strip()
                reason = (
                    f"Confirmed VALID by authorized endpoint {val_url}." + (f" ({detail})" if detail else "")
                    if is_ok
                    else (
                        f"Rejected INVALID by authorized endpoint {val_url}: {detail}"
                        if detail
                        else f"Rejected INVALID by authorized endpoint {val_url}."
                    )
                )
                return {
                    "validation_status": "VALID" if is_ok else "INVALID",
                    "canonical_state": (VerificationVerdict.VERIFIED if is_ok else VerificationVerdict.INVALID).value,
                    "validation_reason": reason,
                    "confidence": 0.99 if is_ok else 0.05,
                    "evidence_supported_only": False,
                    "oracle_used": "http_endpoint",
                    "flag_sha256": val_sha,
                }
        except urllib.error.HTTPError as exc:
            err_txt = ""
            try:
                err_txt = exc.read(8192).decode("utf-8", errors="ignore")
            except Exception:
                pass
            try:
                err_json = json.loads(err_txt) if err_txt.strip().startswith("{") else None
            except Exception:
                err_json = None
            if isinstance(err_json, dict) and ("valid" in err_json or "verdict" in err_json or "accepted" in err_json):
                is_ok = bool(err_json.get("valid") or err_json.get("correct") or err_json.get("ok"))
                detail = str(err_json.get("detail") or err_json.get("verdict") or err_json.get("reason") or "").strip()
                reason = (
                    f"Confirmed VALID by authorized endpoint {val_url}: {detail}"
                    if is_ok
                    else (
                        f"Rejected INVALID by authorized endpoint {val_url}: {detail}"
                        if detail
                        else f"Rejected INVALID by authorized endpoint {val_url}."
                    )
                )
                return {
                    "validation_status": "VALID" if is_ok else "INVALID",
                    "canonical_state": (VerificationVerdict.VERIFIED if is_ok else VerificationVerdict.INVALID).value,
                    "validation_reason": reason,
                    "confidence": 0.99 if is_ok else 0.05,
                    "evidence_supported_only": False,
                    "oracle_used": "http_endpoint",
                    "flag_sha256": val_sha,
                }
            return {
                "validation_status": "INCONCLUSIVE",
                "canonical_state": VerificationVerdict.UNRESOLVED.value,
                "validation_reason": f"Authorized validation endpoint HTTP {exc.code} ({err_txt[:140] or exc.reason}); preserved as INCONCLUSIVE.",
                "confidence": 0.45,
                "evidence_supported_only": True,
                "oracle_used": "http_error",
                "flag_sha256": val_sha,
            }
        except Exception as exc:
            return {
                "validation_status": "INCONCLUSIVE",
                "canonical_state": VerificationVerdict.UNRESOLVED.value,
                "validation_reason": f"Authorized validation endpoint unreachable ({exc}); preserved as INCONCLUSIVE.",
                "confidence": 0.5,
                "evidence_supported_only": True,
                "oracle_used": "http_unreachable",
                "flag_sha256": val_sha,
            }

    return {
        "validation_status": "CANDIDATE",
        "canonical_state": VerificationVerdict.CANDIDATE.value,
        "validation_reason": (
            "No authoritative competition validator configured; labeled as evidence-supported CANDIDATE (not auto-confirmed)."
        ),
        "confidence": 0.65,
        "evidence_supported_only": True,
        "oracle_used": "none",
        "flag_sha256": val_sha,
    }
