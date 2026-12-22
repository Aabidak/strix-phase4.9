#!/usr/bin/env python3
"""
STRIX CTF Intelligence Node — Flag Detector & Result Validator
(`$STRIX_HOME/ctf/flag_engine.py`).

Implements Section 7 with full Phase 4.9.2 backward compatibility:
  - Configurable flag formats (`flag{...}`, `CTF{...}`, `FLAG{...}`, custom regexes)
  - Explicit legacy states: CANDIDATE, UNDER_VALIDATION, VALID, INVALID, INCONCLUSIVE
  - Canonical states (`canonical_state`): VERIFIED, CANDIDATE, UNRESOLVED, INVALID, NOT_TESTED
  - Delegates decoy/placeholder/provenance/anti-leakage/oracle checks to `intelligence.flag_validator`
  - Honest labeling: NEVER claims VALID/VERIFIED from regex match alone when no authoritative checker exists.
"""
from __future__ import annotations

import datetime
import hashlib
import re
from pathlib import Path
from typing import Any

from intelligence.flag_validator import (
    DECOY_CONTEXT_RE as _DECOY_CONTEXT_RE,
    DECOY_INNER_RE as _DECOY_INNER_RE,
    check_decoy_or_red_herring,
    check_placeholder_or_escape,
    check_prompt_and_env_leakage,
    compute_flag_sha256,
    map_status_to_canonical,
    validate_flag_with_oracle,
)

from .models import CTFChallengeSpec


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
                    "canonical_state": "CANDIDATE",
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
        bad_ph, ph_why = check_placeholder_or_escape(val)
        if bad_ph:
            return True, ph_why
        is_decoy, decoy_why = check_decoy_or_red_herring(val, ctx)
        if is_decoy:
            if _DECOY_INNER_RE.search(inner):
                return True, f"Rejected decoy/placeholder flag value matching decoy token pattern ('{inner}')."
            return True, decoy_why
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
        out["canonical_state"] = "CANDIDATE"
        val = str(out.get("value") or "").strip()

        # Step 1: Reject obvious decoy/placeholder/misleading flag-like strings
        is_decoy, decoy_why = self._is_misleading_or_decoy(out)
        if is_decoy:
            out["validation_status"] = "INVALID"
            out["canonical_state"] = "INVALID"
            out["validation_reason"] = decoy_why
            out["confidence"] = 0.05
            out["evidence_supported_only"] = False
            return out

        # Step 1b (Phase 4.7 GAP-05): Blind-Flag Provenance & Anti-Leakage Gate
        val_sha = compute_flag_sha256(val)
        out["flag_sha256"] = val_sha
        src_str = str(out.get("source") or out.get("source_location") or out.get("evidence_source") or "").strip()
        desc_txt = str(getattr(spec, "description", "") or "")
        prompt_leaked, env_leaked, _leak_why = check_prompt_and_env_leakage(val, desc_txt)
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
            out["canonical_state"] = "INVALID"
            out["validation_reason"] = (
                "Rejected by blind-flag provenance gate: candidate appeared in challenge prompt/environment rather than retrieved challenge artifact/service."
            )
            out["confidence"] = 0.01
            out["evidence_supported_only"] = False
            return out

        # Steps 1c..4: Blind SHA-256 oracle -> callback -> scoped HTTP endpoint -> honest CANDIDATE
        oracle_res = validate_flag_with_oracle(
            val,
            expected_flag_sha256=str(getattr(spec, "expected_flag_sha256", "") or ""),
            validation_callback=spec.validation_callback,
            scope=spec.scope,
            challenge_id=spec.challenge_id,
            target_url=spec.target_url,
            title=spec.title,
            http_opener=http_opener,
        )
        status = str(oracle_res["validation_status"])
        out["validation_status"] = status
        out["canonical_state"] = str(oracle_res.get("canonical_state") or map_status_to_canonical(status).value)
        out["validation_reason"] = str(oracle_res["validation_reason"])
        out["evidence_supported_only"] = bool(oracle_res["evidence_supported_only"])

        if oracle_res.get("oracle_used") == "none":
            method = str(out.get("discovery_method") or "").lower()
            strong_decode = any(
                k in method
                for k in ("decode", "xor", "caesar", "lsb", "eof", "carve", "tshark", "http_", "rodata", "exif", "chunk")
            )
            out["confidence"] = 0.85 if strong_decode else 0.65
        else:
            out["confidence"] = float(oracle_res["confidence"])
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
    artifact_hashes: dict[str, str] = {}
    for fp in (challenge_files or []):
        p = Path(str(fp))
        if p.is_file():
            try:
                artifact_hashes[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
            except OSError:
                pass
    cand = dict(candidate_flag or {})
    val_res = dict(validation_result or cand)
    legacy_status = str(val_res.get("validation_status") or "NOT_FOUND")
    canonical = str(val_res.get("canonical_state") or map_status_to_canonical(legacy_status).value)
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
            "status": legacy_status,
            "canonical_state": canonical,
            "reason": str(val_res.get("validation_reason") or ""),
            "provenance_verified": bool(val_res.get("provenance_verified", False)),
            "flag_sha256": str(val_res.get("flag_sha256") or ""),
        },
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
