#!/usr/bin/env python3
"""
Independent 7-State Flag Verification Engine (`ctf/verification_7state.py`).

Enforces Section 10 of the Native Hybrid STRIX CTF Architecture Reconstruction:
  - Explicit statuses:
      SOLVED_VERIFIED
      FLAG_FOUND_UNSUBMITTED
      FLAG_UNVERIFIED
      PARTIALLY_SOLVED
      UNSOLVED
      INCONCLUSIVE
      INTERRUPTED
  - Anti-self-approval: proposer_id != verifier_id (fails closed to FLAG_UNVERIFIED).
  - Format-only match (e.g. `CTF{...}`) is NEVER proof of correctness.
  - Deterministic verification against:
      1. Approved local fixture derivation proof (artifact SHA-256 + derivation method)
      2. Supplied expected flag SHA-256 hash
      3. Recorded platform acceptance receipt
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERIFICATION_STATES_7: tuple[str, ...] = (
    "SOLVED_VERIFIED",
    "FLAG_FOUND_UNSUBMITTED",
    "FLAG_UNVERIFIED",
    "PARTIALLY_SOLVED",
    "UNSOLVED",
    "INCONCLUSIVE",
    "INTERRUPTED",
)

FLAG_FORMAT_RX = re.compile(
    r"^(?:CTF|FLAG|flag|picoCTF|HTB|THM|STRIX|strix)\{[A-Za-z0-9_\-\.\!\@\#\$\%\^\&\*\+\=\:\;\,\/]{3,160}\}$"
)

_DECOY_MARKERS: tuple[str, ...] = (
    "fake",
    "decoy",
    "example",
    "placeholder",
    "red_herring",
    "red-herring",
    "not_the_flag",
    "dummy",
    "test_flag_here",
    "your_flag_here",
    "todo",
    "xxxx",
    "...",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_text(value: str) -> str:
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def mask_flag(flag_value: str | None) -> str:
    """Return a disclosure-safe masked representation preserving prefix/suffix structure."""
    if not flag_value:
        return ""
    s = str(flag_value)
    if "{" in s and s.endswith("}"):
        prefix, rest = s.split("{", 1)
        body = rest[:-1]
        if len(body) <= 4:
            return f"{prefix}{{'*' * len(body)}}"
        return f"{prefix}{{{body[:2]}{'*' * max(4, min(12, len(body) - 4))}{body[-2:]}}}"
    if len(s) <= 6:
        return "*" * len(s)
    return f"{s[:2]}{'*' * max(4, min(12, len(s) - 4))}{s[-2:]}"


def is_valid_flag_format(flag_value: str, custom_pattern: str = "") -> bool:
    s = str(flag_value or "").strip()
    if not s:
        return False
    if custom_pattern:
        try:
            return bool(re.fullmatch(custom_pattern, s))
        except re.error:
            return False
    return bool(FLAG_FORMAT_RX.match(s))


def is_decoy_or_placeholder(flag_value: str) -> tuple[bool, str]:
    low = str(flag_value or "").strip().lower()
    if not low:
        return True, "empty_value"
    for marker in _DECOY_MARKERS:
        if marker in low:
            return True, f"decoy_marker:{marker}"
    return False, ""


def _normalize_id(val: str | None) -> str:
    return re.sub(r"[^a-z0-9_.\-]+", "", str(val or "").strip().lower())


def verify_challenge_outcome(
    *,
    challenge_id: str,
    proposer_id: str,
    verifier_id: str,
    candidate_flag: str = "",
    expected_flag_sha256: str = "",
    custom_flag_pattern: str = "",
    platform_receipt: dict[str, Any] | None = None,
    fixture_proof: dict[str, Any] | None = None,
    partial_progress_notes: str = "",
    interrupted: bool = False,
    inconclusive_reason: str = "",
    submission_status: str = "unsubmitted",
    artifact_sha256s: list[str] | None = None,
    prior_records: list[dict[str, Any]] | None = None,
    contradictory_evidence: list[str] | None = None,
    ledger: "AppendOnlyVerificationLedger | None" = None,
) -> dict[str, Any]:
    """
    Independently verify a CTF challenge outcome using the canonical 7-state model.

    Never allows a proposing agent to approve its own finding, never accepts
    textual flag format match alone as proof of correctness, detects cross-challenge
    duplicate flags, escalates contradictory evidence to INCONCLUSIVE fail-closed,
    and optionally appends the verdict to an immutable SHA-256 hash-chained ledger.
    """
    ts = _utc_now()
    prop_norm = _normalize_id(proposer_id)
    ver_norm = _normalize_id(verifier_id)
    cand = str(candidate_flag or "").strip()
    cand_sha = sha256_text(cand) if cand else ""
    reasons: list[str] = []
    checks: dict[str, Any] = {
        "anti_self_approval_passed": False,
        "format_valid": False,
        "decoy_check_passed": False,
        "expected_sha256_matched": None,
        "platform_receipt_accepted": None,
        "fixture_proof_verified": None,
        "duplicate_cross_challenge": False,
        "contradiction_detected": False,
    }

    def _finalize(res: dict[str, Any]) -> dict[str, Any]:
        if ledger is not None:
            entry = ledger.append(res)
            res["ledger_entry_hash"] = entry["entry_hash"]
            res["ledger_prev_hash"] = entry["prev_hash"]
            res["ledger_seq"] = entry["seq"]
        return res

    if interrupted:
        return _finalize(_result(
            challenge_id=challenge_id,
            status="INTERRUPTED",
            proposer_id=proposer_id,
            verifier_id=verifier_id,
            candidate_flag=cand,
            cand_sha=cand_sha,
            submission_status=submission_status,
            checks=checks,
            reasons=["Execution or analysis was interrupted before completion."],
            ts=ts,
            artifact_sha256s=artifact_sha256s,
        ))

    # Strict anti-self-approval gate
    if not ver_norm or not prop_norm or prop_norm == ver_norm:
        reasons.append(
            f"Anti-self-approval check failed (proposer='{proposer_id}', verifier='{verifier_id}'). "
            "An independent verifier distinct from the proposing component is required."
        )
        status = "FLAG_UNVERIFIED" if cand else "INCONCLUSIVE"
        return _finalize(_result(
            challenge_id=challenge_id,
            status=status,
            proposer_id=proposer_id,
            verifier_id=verifier_id,
            candidate_flag=cand,
            cand_sha=cand_sha,
            submission_status=submission_status,
            checks=checks,
            reasons=reasons,
            ts=ts,
            artifact_sha256s=artifact_sha256s,
        ))
    checks["anti_self_approval_passed"] = True

    # Gather historical records from explicit prior_records + ledger (if attached)
    history: list[dict[str, Any]] = list(prior_records or [])
    if ledger is not None:
        history.extend(ledger.read_entries())

    # Contradiction gate (explicit contradictory observations OR conflicting prior verified flag for same challenge)
    contradictions = [str(c).strip() for c in (contradictory_evidence or []) if str(c).strip()]
    if cand_sha:
        for rec in history:
            r_chal = str(rec.get("challenge_id") or "").strip()
            r_sha = str(rec.get("flag_sha256") or "").strip().lower()
            r_status = str(rec.get("status") or "")
            if (
                r_chal == str(challenge_id).strip()
                and r_sha
                and r_status in ("SOLVED_VERIFIED", "FLAG_FOUND_UNSUBMITTED")
                and not hmac.compare_digest(r_sha, cand_sha.lower())
            ):
                contradictions.append(
                    f"Conflicting verified flag hash already recorded for challenge '{challenge_id}' "
                    f"(prior={r_sha[:12]}..., current={cand_sha[:12]}...)."
                )
                break
    if contradictions:
        checks["contradiction_detected"] = True
        reasons.extend(contradictions)
        return _finalize(_result(
            challenge_id=challenge_id,
            status="INCONCLUSIVE",
            proposer_id=proposer_id,
            verifier_id=verifier_id,
            candidate_flag=cand,
            cand_sha=cand_sha,
            submission_status="escalated_contradiction",
            checks=checks,
            reasons=reasons,
            ts=ts,
            artifact_sha256s=artifact_sha256s,
        ))

    if inconclusive_reason and not cand:
        reasons.append(f"Inconclusive analysis: {inconclusive_reason}")
        return _finalize(_result(
            challenge_id=challenge_id,
            status="INCONCLUSIVE",
            proposer_id=proposer_id,
            verifier_id=verifier_id,
            candidate_flag="",
            cand_sha="",
            submission_status=submission_status,
            checks=checks,
            reasons=reasons,
            ts=ts,
            artifact_sha256s=artifact_sha256s,
        ))

    if not cand:
        if partial_progress_notes.strip():
            reasons.append(f"Partial progress recorded without flag: {partial_progress_notes.strip()[:240]}")
            status = "PARTIALLY_SOLVED"
        else:
            reasons.append("No candidate flag recovered.")
            status = "UNSOLVED"
        return _finalize(_result(
            challenge_id=challenge_id,
            status=status,
            proposer_id=proposer_id,
            verifier_id=verifier_id,
            candidate_flag="",
            cand_sha="",
            submission_status=submission_status,
            checks=checks,
            reasons=reasons,
            ts=ts,
            artifact_sha256s=artifact_sha256s,
        ))

    # Cross-challenge duplicate flag check (same flag hash already recorded for a DIFFERENT challenge)
    for rec in history:
        r_chal = str(rec.get("challenge_id") or "").strip()
        r_sha = str(rec.get("flag_sha256") or "").strip().lower()
        r_status = str(rec.get("status") or "")
        if (
            r_chal
            and r_chal != str(challenge_id).strip()
            and r_sha
            and r_status in ("SOLVED_VERIFIED", "FLAG_FOUND_UNSUBMITTED")
            and hmac.compare_digest(r_sha, cand_sha.lower())
        ):
            checks["duplicate_cross_challenge"] = True
            checks["format_valid"] = is_valid_flag_format(cand, custom_flag_pattern)
            reasons.append(
                f"Cross-challenge duplicate flag rejected: identical flag hash already verified under challenge '{r_chal}'."
            )
            return _finalize(_result(
                challenge_id=challenge_id,
                status="FLAG_UNVERIFIED",
                proposer_id=proposer_id,
                verifier_id=verifier_id,
                candidate_flag=cand,
                cand_sha=cand_sha,
                submission_status="rejected_duplicate_cross_challenge",
                checks=checks,
                reasons=reasons,
                ts=ts,
                artifact_sha256s=artifact_sha256s,
            ))

    # Decoy & format checks
    is_decoy, decoy_why = is_decoy_or_placeholder(cand)
    checks["decoy_check_passed"] = not is_decoy
    checks["format_valid"] = is_valid_flag_format(cand, custom_flag_pattern)
    if is_decoy:
        reasons.append(f"Candidate rejected by decoy/placeholder filter ({decoy_why}).")
        return _finalize(_result(
            challenge_id=challenge_id,
            status="FLAG_UNVERIFIED",
            proposer_id=proposer_id,
            verifier_id=verifier_id,
            candidate_flag=cand,
            cand_sha=cand_sha,
            submission_status="rejected_decoy",
            checks=checks,
            reasons=reasons,
            ts=ts,
            artifact_sha256s=artifact_sha256s,
        ))

    # 1. Expected SHA-256 deterministic check (constant-time compare)
    exp_sha = str(expected_flag_sha256 or "").strip().lower()
    if exp_sha:
        if re.fullmatch(r"[0-9a-f]{64}", exp_sha):
            matched = hmac.compare_digest(cand_sha.lower(), exp_sha)
            checks["expected_sha256_matched"] = matched
            if matched:
                reasons.append("Candidate SHA-256 matches independently supplied expected hash.")
            else:
                reasons.append("Candidate SHA-256 does NOT match expected hash.")
                return _finalize(_result(
                    challenge_id=challenge_id,
                    status="FLAG_UNVERIFIED",
                    proposer_id=proposer_id,
                    verifier_id=verifier_id,
                    candidate_flag=cand,
                    cand_sha=cand_sha,
                    submission_status="rejected_hash_mismatch",
                    checks=checks,
                    reasons=reasons,
                    ts=ts,
                    artifact_sha256s=artifact_sha256s,
                ))
        else:
            checks["expected_sha256_matched"] = False
            reasons.append("Supplied expected_flag_sha256 was malformed (expected 64 hex chars).")

    # 2. Platform acceptance receipt verification
    if isinstance(platform_receipt, dict) and platform_receipt:
        rec_chal = str(platform_receipt.get("challenge_id") or "").strip()
        rec_flag_sha = str(platform_receipt.get("flag_sha256") or "").strip().lower()
        accepted = bool(platform_receipt.get("accepted") is True)
        chal_ok = (not rec_chal) or (rec_chal == str(challenge_id).strip())
        hash_ok = (not rec_flag_sha) or hmac.compare_digest(rec_flag_sha, cand_sha.lower())
        rec_ok = bool(accepted and chal_ok and hash_ok)
        checks["platform_receipt_accepted"] = rec_ok
        if rec_ok:
            reasons.append(
                f"Platform acceptance receipt verified (validator={platform_receipt.get('validator', 'recorded')})."
            )
        else:
            reasons.append(
                f"Platform receipt did not accept this flag (accepted={accepted}, challenge_match={chal_ok}, hash_match={hash_ok})."
            )
            return _finalize(_result(
                challenge_id=challenge_id,
                status="FLAG_UNVERIFIED",
                proposer_id=proposer_id,
                verifier_id=verifier_id,
                candidate_flag=cand,
                cand_sha=cand_sha,
                submission_status="rejected_platform",
                checks=checks,
                reasons=reasons,
                ts=ts,
                artifact_sha256s=artifact_sha256s,
            ))

    # 3. Deterministic local fixture derivation proof
    if isinstance(fixture_proof, dict) and fixture_proof:
        fp_verified = bool(fixture_proof.get("verified") is True)
        fp_art_sha = str(fixture_proof.get("artifact_sha256") or "").strip().lower()
        fp_method = str(fixture_proof.get("method") or "").strip()
        fp_recomputed = str(fixture_proof.get("recomputed_flag_sha256") or "").strip().lower()
        hash_match = bool(fp_recomputed and hmac.compare_digest(fp_recomputed, cand_sha.lower()))
        art_ok = bool(fp_art_sha and re.fullmatch(r"[0-9a-f]{64}", fp_art_sha))
        proof_ok = bool(fp_verified and fp_method and hash_match and art_ok)
        checks["fixture_proof_verified"] = proof_ok
        if proof_ok:
            reasons.append(f"Deterministic local fixture derivation independently recomputed via '{fp_method}'.")
        else:
            reasons.append(
                f"Local fixture proof incomplete/mismatched (verified={fp_verified}, method={bool(fp_method)}, "
                f"artifact_sha_ok={art_ok}, recomputed_match={hash_match})."
            )

    # Canonical verdict decision (format match alone is NEVER sufficient!)
    if checks["platform_receipt_accepted"] is True or checks["expected_sha256_matched"] is True:
        final_status = "SOLVED_VERIFIED"
        eff_sub = (
            "platform_accepted"
            if checks["platform_receipt_accepted"] is True
            else (submission_status or "hash_verified")
        )
    elif checks["fixture_proof_verified"] is True:
        final_status = "FLAG_FOUND_UNSUBMITTED"
        eff_sub = submission_status if submission_status not in ("", "platform_accepted") else "unsubmitted_fixture_verified"
    else:
        final_status = "FLAG_UNVERIFIED"
        eff_sub = submission_status or "unsubmitted"
        if checks["format_valid"]:
            reasons.append(
                "Textual flag format matched, but format alone is NOT proof of correctness. "
                "Supply expected SHA-256 hash, deterministic fixture derivation proof, or platform receipt."
            )
        else:
            reasons.append("Flag candidate lacks independent verification evidence and did not match standard format.")

    return _finalize(_result(
        challenge_id=challenge_id,
        status=final_status,
        proposer_id=proposer_id,
        verifier_id=verifier_id,
        candidate_flag=cand,
        cand_sha=cand_sha,
        submission_status=eff_sub,
        checks=checks,
        reasons=reasons,
        ts=ts,
        artifact_sha256s=artifact_sha256s,
    ))


class AppendOnlyVerificationLedger:
    """
    Immutable SHA-256 hash-chained append-only verification ledger (GAP-012 remediation),
    compatible with Hybrid STRIX v8.2.2 `evidence_assurance_p67` integrity envelopes.

    Each appended JSONL line links to the previous entry's SHA-256 digest (`prev_hash`,
    anchored at `GENESIS`), so any post-hoc edit, deletion, or reordering is deterministically
    detected by `verify_chain()`.
    """

    GENESIS_HASH = "0" * 64

    def __init__(self, ledger_path: str | Path) -> None:
        self.path = Path(ledger_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _canonical_entry_hash(prev_hash: str, seq: int, payload: dict[str, Any]) -> str:
        blob = json.dumps(
            {"seq": seq, "prev_hash": prev_hash, "payload": payload},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()

    def read_entries(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        rows: list[dict[str, Any]] = []
        for raw in self.path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    rows.append(obj)
            except json.JSONDecodeError:
                rows.append({"corrupted_line": True, "raw": line})
        return rows

    def append(self, verdict: dict[str, Any]) -> dict[str, Any]:
        if self.path.is_symlink():
            raise ValueError(f"Refusing symlink ledger path: {self.path}")
        existing = self.read_entries()
        prev_hash = str(existing[-1].get("entry_hash") or self.GENESIS_HASH) if existing else self.GENESIS_HASH
        seq = len(existing) + 1
        # Store sanitized payload (never raw plaintext flag)
        payload = {
            "schema_version": verdict.get("schema_version", "strix-ctf-verification-7state-v1"),
            "challenge_id": verdict.get("challenge_id", ""),
            "status": verdict.get("status", ""),
            "is_verified": bool(verdict.get("is_verified", False)),
            "is_platform_accepted": bool(verdict.get("is_platform_accepted", False)),
            "proposer_id": verdict.get("proposer_id", ""),
            "verifier_id": verdict.get("verifier_id", ""),
            "flag_sha256": verdict.get("flag_sha256", ""),
            "flag_masked": verdict.get("flag_masked", ""),
            "submission_status": verdict.get("submission_status", ""),
            "checks": verdict.get("checks", {}),
            "artifact_sha256s": verdict.get("artifact_sha256s", []),
            "verified_at_utc": verdict.get("verified_at_utc", _utc_now()),
        }
        entry_hash = self._canonical_entry_hash(prev_hash, seq, payload)
        envelope = {
            "seq": seq,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "challenge_id": payload["challenge_id"],
            "status": payload["status"],
            "flag_sha256": payload["flag_sha256"],
            "payload": payload,
        }
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(self.path, 0o600)
        return envelope

    def verify_chain(self) -> dict[str, Any]:
        """Independently recompute and verify the entire hash chain from GENESIS."""
        entries = self.read_entries()
        expected_prev = self.GENESIS_HASH
        errors: list[str] = []
        for idx, rec in enumerate(entries, 1):
            if rec.get("corrupted_line"):
                errors.append(f"seq={idx}: corrupted JSONL record")
                continue
            seq = rec.get("seq")
            prev_h = str(rec.get("prev_hash") or "")
            ent_h = str(rec.get("entry_hash") or "")
            payload = rec.get("payload")
            if seq != idx:
                errors.append(f"seq={idx}: sequence mismatch (got {seq})")
            if not hmac.compare_digest(prev_h, expected_prev):
                errors.append(f"seq={idx}: prev_hash mismatch (expected {expected_prev[:12]}, got {prev_h[:12]})")
            if not isinstance(payload, dict):
                errors.append(f"seq={idx}: missing payload dict")
            else:
                recomputed = self._canonical_entry_hash(prev_h, idx, payload)
                if not hmac.compare_digest(ent_h, recomputed):
                    errors.append(f"seq={idx}: entry_hash tamper detected (expected {recomputed[:12]}, got {ent_h[:12]})")
            expected_prev = ent_h
        return {
            "valid": len(errors) == 0,
            "entries": len(entries),
            "head_hash": expected_prev,
            "errors": errors,
        }


def _result(
    *,
    challenge_id: str,
    status: str,
    proposer_id: str,
    verifier_id: str,
    candidate_flag: str,
    cand_sha: str,
    submission_status: str,
    checks: dict[str, Any],
    reasons: list[str],
    ts: str,
    artifact_sha256s: list[str] | None = None,
) -> dict[str, Any]:
    assert status in VERIFICATION_STATES_7
    return {
        "schema_version": "strix-ctf-verification-7state-v1",
        "challenge_id": challenge_id,
        "status": status,
        "is_verified": status in ("SOLVED_VERIFIED", "FLAG_FOUND_UNSUBMITTED"),
        "is_platform_accepted": status == "SOLVED_VERIFIED" and submission_status == "platform_accepted",
        "proposer_id": proposer_id,
        "verifier_id": verifier_id,
        "flag_sha256": cand_sha,
        "flag_masked": mask_flag(candidate_flag),
        "submission_status": submission_status,
        "checks": checks,
        "reasons": reasons,
        "artifact_sha256s": list(artifact_sha256s or []),
        "verified_at_utc": ts,
    }
