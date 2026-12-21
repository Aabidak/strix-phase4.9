#!/usr/bin/env python3
"""
STRIX CTF Intelligence Node — Flag Detector & Result Validator
(`$STRIX_HOME/ctf/flag_engine.py`).

Implements Section 7:
  - Configurable flag formats (`flag{...}`, `CTF{...}`, `FLAG{...}`, custom regexes)
  - Explicit states: CANDIDATE, UNDER_VALIDATION, VALID, INVALID, INCONCLUSIVE
  - Decoy / misleading / placeholder flag-like string detection & rejection
  - Authoritative validation via authorized checker callback or authorized local endpoint
  - Honest labeling: NEVER claims VALID from regex match alone when no authoritative checker exists.
"""
from __future__ import annotations

import os

import json
import re
import urllib.error
import urllib.request
from typing import Any

from .models import CTFChallengeSpec

_DECOY_INNER_RE = re.compile(
    r"(?:^|[_\-\s])(fake|decoy|dummy|example|placeholder|sample|not_?the_?flag|wrong_?flag|try_?harder|red_?herring|bait|honeypot|test_?only|lorem|ipsum|your_?flag_?here|insert_?flag|todo)(?:$|[_\-\s\d])",
    re.I,
)
_DECOY_CONTEXT_RE = re.compile(
    r"(?:decoy|red\s*herring|fake\s*flag|not\s+the\s+(?:real\s+)?flag|ignore\s+this|example\s+format|format\s*[:=]\s*flag\{|placeholder|trap\s+string)",
    re.I,
)


class CTFFlagDetector:
    """Extracts structured flag candidates with source attribution and surrounding evidence context."""

    def extract_candidates(
        self,
        *,
        challenge_id: str,
        text: str,
        flag_formats: list[str],
        source_location: str,
        discovery_method: str,
    ) -> list[dict[str, Any]]:
        if not text:
            return []
        found: list[dict[str, Any]] = []
        seen: set[str] = set()
        for pat_str in (flag_formats or [r"flag\{[^}\r\n]{3,128}\}", r"CTF\{[^}\r\n]{3,128}\}", r"FLAG\{[^}\r\n]{3,128}\}"]):
            try:
                rx = re.compile(pat_str)
            except re.error:
                continue
            for m in rx.finditer(text):
                val = m.group(0).strip()
                if not val or val in seen:
                    continue
                if "&lt;" in val or "&gt;" in val or "<theme>" in val.lower() or val.endswith("_...}") or val.endswith("_... }"):
                    continue
                seen.add(val)
                start = max(0, m.start() - 100)
                end = min(len(text), m.end() + 100)
                snippet = text[start:end].replace("\r", " ").replace("\n", " ").strip()
                found.append({
                    "challenge_id": challenge_id,
                    "value": val,
                    "format_matched": pat_str,
                    "source_location": source_location[:220],
                    "discovery_method": discovery_method[:160],
                    "supporting_evidence": snippet[:450],
                    "validation_status": "CANDIDATE",
                    "validation_reason": "Extracted via pattern match; pending Flag-Verification-Specialist review.",
                    "confidence": 0.65,
                    "evidence_supported_only": True,
                })
        return found


class CTFResultValidator:
    """
    Validates candidate flags using decoy/context heuristics and optional authoritative
    competition validation (strictly within CTFScopePolicy).
    """

    def _extract_inner(self, flag_val: str) -> str:
        m = re.search(r"\{([^}]*)\}", flag_val)
        return m.group(1).strip() if m else flag_val.strip()

    def _is_misleading_or_decoy(self, candidate: dict[str, Any]) -> tuple[bool, str]:
        val = str(candidate.get("value") or "")
        inner = self._extract_inner(val)
        ctx = str(candidate.get("supporting_evidence") or "")
        if len(inner) < 3 or inner in ("...", "xxx", "123", "abc", "flag"):
            return True, f"Rejected trivial/placeholder inner payload '{inner}'."
        if "{" in inner or any(ord(ch) < 32 or ord(ch) >= 127 for ch in val):
            return True, "Rejected malformed flag candidate containing nested braces or control characters."
        if _DECOY_INNER_RE.search(inner):
            return True, f"Rejected decoy/placeholder flag value matching decoy token pattern ('{inner}')."
        # Check if the immediate surrounding context explicitly labels it as a decoy/example/format hint
        ctx_without_val = ctx.replace(val, " ")
        if _DECOY_CONTEXT_RE.search(ctx_without_val):
            return True, "Rejected flag-like string surrounded by explicit decoy/example/red-herring context."
        return False, ""

    def validate_candidate(
        self,
        candidate: dict[str, Any],
        spec: CTFChallengeSpec,
        *,
        http_opener: Any | None = None,
    ) -> dict[str, Any]:
        out = dict(candidate)
        out["validation_status"] = "UNDER_VALIDATION"
        val = str(out.get("value") or "").strip()

        # Step 1: Reject obvious decoy/placeholder/misleading flag-like strings
        is_decoy, decoy_why = self._is_misleading_or_decoy(out)
        if is_decoy:
            out["validation_status"] = "INVALID"
            out["validation_reason"] = decoy_why
            out["confidence"] = 0.05
            out["evidence_supported_only"] = False
            return out

        # Step 1b (Phase 4.7 GAP-05): Blind-Flag Provenance & Anti-Leakage Gate
        import hashlib as _fe_hl
        import os as _fe_os
        val_sha = _fe_hl.sha256(val.encode("utf-8")).hexdigest()
        out["flag_sha256"] = val_sha
        src_str = str(out.get("source") or out.get("source_location") or out.get("evidence_source") or "").strip()
        desc_txt = str(getattr(spec, "description", "") or "")
        prompt_leaked = bool(val and val in desc_txt)
        _ignored_env = {"ANTIGRAVITY_SOURCE_METADATA"}
        env_leaked = any(
            ek not in _ignored_env and val and val in str(ev)
            for ek, ev in _fe_os.environ.items()
        )
        out["provenance_verified"] = bool(src_str and not prompt_leaked and not env_leaked)
        out["flag_provenance"] = {
            "source": src_str or "unknown",
            "discovery_method": str(out.get("discovery_method") or ""),
            "flag_sha256": val_sha,
            "prompt_leak_detected": prompt_leaked,
            "env_leak_detected": env_leaked,
        }
        if prompt_leaked or env_leaked:
            out["validation_status"] = "INVALID"
            out["validation_reason"] = (
                "Rejected by blind-flag provenance gate: candidate appeared in challenge prompt/environment rather than retrieved challenge artifact/service."
            )
            out["confidence"] = 0.01
            out["evidence_supported_only"] = False
            return out

        # Step 1c: Optional blind SHA-256 Hash Oracle (zero plaintext flag in memory!)
        exp_sha = str(getattr(spec, "expected_flag_sha256", "") or "").strip().lower()
        if exp_sha and len(exp_sha) == 64:
            ok_h = val_sha == exp_sha
            out["validation_status"] = "VALID" if ok_h else "INVALID"
            out["validation_reason"] = (
                "Confirmed VALID against blind SHA-256 flag oracle with verified artifact provenance."
                if ok_h else "Rejected INVALID against blind SHA-256 flag oracle."
            )
            out["confidence"] = 0.99 if ok_h else 0.05
            out["evidence_supported_only"] = False
            return out

        # Step 2: Authoritative in-process checker callback (if provided by authorized harness)
        if callable(spec.validation_callback):
            try:
                ok = bool(spec.validation_callback(val))
                out["validation_status"] = "VALID" if ok else "INVALID"
                out["validation_reason"] = (
                    "Confirmed VALID by authorized challenge validator."
                    if ok else "Rejected INVALID by authorized challenge validator."
                )
                out["confidence"] = 0.99 if ok else 0.05
                out["evidence_supported_only"] = False
                return out
            except Exception as exc:
                out["validation_status"] = "INCONCLUSIVE"
                out["validation_reason"] = f"Validator callback error: {exc}"
                out["confidence"] = 0.4
                return out

        # Step 3: Authoritative HTTP submission/checker endpoint (STRICTLY within CTFScopePolicy!)
        val_url = str(spec.scope.validation_endpoint or "").strip()
        if val_url:
            ok_sc, why_sc = spec.scope.is_url_authorized(val_url)
            if not ok_sc:
                out["validation_status"] = "CANDIDATE"
                out["validation_reason"] = f"Validation endpoint blocked by CTF scope ({why_sc}); preserved as evidence-supported CANDIDATE."
                out["confidence"] = 0.72
                out["evidence_supported_only"] = True
                return out
            try:
                ex_m = re.search(r"\b(LAB-\d{3,4})\b", f"{spec.target_url} {spec.title}", re.I)
                payload_obj: dict[str, Any] = {"flag": val, "challenge_id": spec.challenge_id}
                if "/api/student/flags/validate" in val_url:
                    payload_obj["exercise_id"] = ex_m.group(1).upper() if ex_m else "AUTO"
                payload = json.dumps(payload_obj).encode("utf-8")
                hdrs = {"Content-Type": "application/json", "Connection": "close"}
                sess_ck = str(getattr(spec.scope, "session_cookie", "") or "").strip()
                if sess_ck:
                    hdrs["Cookie"] = sess_ck
                req = urllib.request.Request(
                    val_url,
                    data=payload,
                    headers=hdrs,
                    method="POST",
                )
                open_fn = http_opener.open if http_opener is not None else urllib.request.urlopen
                with open_fn(req, timeout=8) as r:
                    body = json.loads(r.read(8192).decode("utf-8", errors="ignore"))
                    is_ok = bool(body.get("valid") or body.get("correct") or body.get("ok"))
                    detail = str(body.get("detail") or body.get("verdict") or body.get("reason") or "").strip()
                    out["validation_status"] = "VALID" if is_ok else "INVALID"
                    if is_ok:
                        out["validation_reason"] = f"Confirmed VALID by authorized endpoint {val_url}." + (f" ({detail})" if detail else "")
                    else:
                        # Clearly preserve anonymous-workspace / expired / wrong-session rejection detail!
                        out["validation_reason"] = (
                            f"Rejected INVALID by authorized endpoint {val_url}: {detail}"
                            if detail else f"Rejected INVALID by authorized endpoint {val_url}."
                        )
                    out["confidence"] = 0.99 if is_ok else 0.05
                    out["evidence_supported_only"] = False
                    return out
            except urllib.error.HTTPError as exc:
                err_txt = ""
                try:
                    err_txt = exc.read(8192).decode("utf-8", errors="ignore")
                except Exception:
                    pass
                # FastAPI/validator endpoints (e.g. Render /api/student/flags/validate) may return HTTP 400/422 with JSON {"valid": false, "detail": "..."}
                try:
                    err_json = json.loads(err_txt) if err_txt.strip().startswith("{") else None
                except Exception:
                    err_json = None
                if isinstance(err_json, dict) and ("valid" in err_json or "verdict" in err_json or "accepted" in err_json):
                    is_ok = bool(err_json.get("valid") or err_json.get("correct") or err_json.get("ok"))
                    detail = str(err_json.get("detail") or err_json.get("verdict") or err_json.get("reason") or "").strip()
                    out["validation_status"] = "VALID" if is_ok else "INVALID"
                    out["validation_reason"] = (
                        f"Confirmed VALID by authorized endpoint {val_url}: {detail}" if is_ok
                        else (f"Rejected INVALID by authorized endpoint {val_url}: {detail}" if detail else f"Rejected INVALID by authorized endpoint {val_url}.")
                    )
                    out["confidence"] = 0.99 if is_ok else 0.05
                    out["evidence_supported_only"] = False
                    return out
                out["validation_status"] = "INCONCLUSIVE"
                out["validation_reason"] = f"Authorized validation endpoint HTTP {exc.code} ({err_txt[:140] or exc.reason}); preserved as INCONCLUSIVE."
                out["confidence"] = 0.45
                return out
            except Exception as exc:
                out["validation_status"] = "INCONCLUSIVE"
                out["validation_reason"] = f"Authorized validation endpoint unreachable ({exc}); preserved as INCONCLUSIVE."
                out["confidence"] = 0.5
                return out

        # Step 4: Honest calibration — NO authoritative validator configured!
        # NEVER claim VALID solely from regex match; keep as evidence-supported CANDIDATE.
        method = str(out.get("discovery_method") or "").lower()
        strong_decode = any(k in method for k in ("decode", "xor", "caesar", "lsb", "eof", "carve", "tshark", "http_", "rodata", "exif", "chunk"))
        out["validation_status"] = "CANDIDATE"
        out["validation_reason"] = (
            "No authoritative competition validator configured; labeled as evidence-supported CANDIDATE (not auto-confirmed)."
        )
        out["confidence"] = 0.85 if strong_decode else 0.65
        out["evidence_supported_only"] = True
        return out


def build_challenge_evidence_record(
    *,
    challenge_id: str,
    category: str,
    challenge_files: list[str] | None = None,
    analysis_steps: list[str] | None = None,
    tool_invocations: list[dict[str, Any]] | None = None,
    observations: list[str] | None = None,
    candidate_flag: dict[str, Any] | None = None,
    validation_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Phase 4.7 GAP-05 Section 8.3 — Structured CTF Challenge Evidence Record."""
    import datetime as _fe_dt
    import hashlib as _fe_hl
    from pathlib import Path as _fe_Path

    artifact_hashes: dict[str, str] = {}
    for fp in (challenge_files or []):
        p = _fe_Path(str(fp))
        if p.is_file():
            try:
                artifact_hashes[p.name] = _fe_hl.sha256(p.read_bytes()).hexdigest()
            except OSError:
                pass
    cand = dict(candidate_flag or {})
    val_res = dict(validation_result or cand)
    return {
        "challenge_id": str(challenge_id),
        "category": str(category),
        "artifact_hashes": artifact_hashes,
        "challenge_files": [str(f) for f in (challenge_files or [])],
        "analysis_steps": list(analysis_steps or []),
        "tool_invocations": list(tool_invocations or []),
        "observations": list(observations or []),
        "candidate_flag": str(cand.get("value") or ""),
        "flag_provenance": dict(val_res.get("flag_provenance") or cand.get("flag_provenance") or {}),
        "validation_result": {
            "status": str(val_res.get("validation_status") or "NOT_FOUND"),
            "reason": str(val_res.get("validation_reason") or ""),
            "provenance_verified": bool(val_res.get("provenance_verified", False)),
            "flag_sha256": str(val_res.get("flag_sha256") or ""),
        },
        "timestamp": _fe_dt.datetime.now(_fe_dt.timezone.utc).isoformat(),
    }
