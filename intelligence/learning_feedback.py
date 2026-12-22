#!/usr/bin/env python3
"""
Learning Feedback Engine (`intelligence/learning_feedback.py`).

Implements:
  - Structured `Analyze -> Verify -> Diagnose -> Correct -> Regress -> Retest` tracking
  - Progressive non-spoiler hints (`LEARNING` profile) with automatic flag/token scrubbing
  - Root-cause failure classification distinguishing:
      model_failure | tool_failure | fixture_defect | implementation_defect
"""
from __future__ import annotations

import datetime
import re
import threading
from typing import Any

from .contracts import OperatingProfile
from .persistent_memory import CTFIntelligenceMemoryDB

LIFECYCLE_STAGES: tuple[str, ...] = (
    "Analyze",
    "Verify",
    "Diagnose",
    "Correct",
    "Regress",
    "Retest",
)

FAILURE_CLASSES: tuple[str, ...] = (
    "model_failure",
    "tool_failure",
    "fixture_defect",
    "implementation_defect",
    "unknown",
)

_FLAG_SCRUB_RE = re.compile(
    r"\b(?:flag|CTF|FLAG|picoCTF|HTB|THM|DUCTF|CSAW|UIUCTF|SECCON)\{[^}\r\n]{2,128}\}"
)

_PROGRESSIVE_HINTS: dict[str, tuple[str, str, str, str]] = {
    "web": (
        "Start by mapping entry points, HTTP headers, cookies, and linked client-side assets.",
        "Inspect HTML comments, robots/sitemap routes, API responses, and authentication/session boundaries.",
        "Test input handling, authorization checks, and multi-step state transitions systematically.",
        "Confirm any recovered string came from an authorized target response and check against decoy hints.",
    ),
    "crypto": (
        "Identify the representation first: character alphabet, padding, entropy, and block structure.",
        "Check whether the transformation is a reversible encoding chain before assuming strong cryptography.",
        "Inspect key reuse, small exponents, close primes, or crib-draggable repeating-key patterns.",
        "Re-encrypt your candidate with the recovered parameters to verify round-trip consistency.",
    ),
    "forensics": (
        "Verify actual file magic bytes instead of trusting the filename extension.",
        "Check container metadata, embedded streams, and trailing bytes after the nominal EOF trailer.",
        "Inspect nested archives, database tables, or logs chronologically for anomalous entries.",
        "Record exact byte offsets and artifact SHA-256 digests to document your chain of custody.",
    ),
    "stego": (
        "Separate container metadata/chunks from pixel or audio sample data.",
        "Inspect text/compressed chunks, trailing overlays, and invisible Unicode or trailing whitespace.",
        "Check least-significant-bit planes across channels and ordering permutations.",
        "Re-extract from the unmodified artifact hash to verify the bitstream reproduces deterministically.",
    ),
    "re": (
        "Perform static triage first: architecture, format, symbols, imports, and readable strings.",
        "Locate comparison/validation routines and distinguish real branches from anti-debug decoys.",
        "Trace constant pools, bytecode instructions, or simple arithmetic/XOR transforms statically.",
        "Independently verify candidate outputs against the recovered constraint logic.",
    ),
    "pwn": (
        "Profile binary mitigations (NX, PIE, Canary, RELRO) and memory layout before reasoning about bugs.",
        "Identify unsafe input boundaries, format-string sinks, or integer/length confusion.",
        "Measure exact control-flow offsets deterministically using cyclic patterns in an isolated harness.",
        "Validate outputs strictly against an authorized challenge oracle rather than hardcoded test buffers.",
    ),
    "network": (
        "Start with protocol statistics and conversation summaries across the capture.",
        "Reassemble TCP streams and inspect HTTP/DNS/FTP/ICMP payloads in frame order.",
        "Look for repeated subdomain labels, unusual header fields, or covert payload encoding.",
        "Cite frame indices and filter out synthetic decoy beacons before concluding.",
    ),
    "default": (
        "Inspect challenge materials thoroughly and catalog every verifiable clue before forming hypotheses.",
        "Distinguish raw observations from assumptions and test one hypothesis at a time.",
        "Cross-correlate artifacts, formats, and error messages across layers.",
        "Verify candidate results independently and check provenance against decoy or prompt leakage.",
    ),
}

_CATEGORY_ALIASES: dict[str, str] = {
    "web_exploitation": "web",
    "cryptography": "crypto",
    "digital_forensics": "forensics",
    "steganography": "stego",
    "reverse_engineering": "re",
    "binary_exploitation": "pwn",
    "network_analysis": "network",
}


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _scrub_spoilers(text: str, forbidden_tokens: list[str] | None = None) -> str:
    out = _FLAG_SCRUB_RE.sub("[FLAG_REDACTED]", str(text or ""))
    for tok in (forbidden_tokens or []):
        t = str(tok or "").strip()
        if t and len(t) >= 3:
            out = re.sub(re.escape(t), "[REDACTED]", out, flags=re.I)
    return out


def classify_failure(
    error_message: str = "",
    *,
    tool_exit_code: int | None = None,
    tool_missing: bool = False,
    fixture_invalid: bool = False,
    model_output_malformed: bool = False,
    traceback_text: str = "",
) -> str:
    """Distinguish model_failure vs tool_failure vs fixture_defect vs implementation_defect."""
    if fixture_invalid:
        return "fixture_defect"
    if tool_missing:
        return "tool_failure"
    if model_output_malformed:
        return "model_failure"

    blob = f"{error_message}\n{traceback_text}".lower()

    if any(k in blob for k in (
        "corrupt fixture", "missing fixture", "bad test data", "fixture", "expected_flag_sha256 mismatch in test",
        "invalid challenge spec", "malformed benchmark", "missing test artifact", "seed data",
    )):
        return "fixture_defect"

    if any(k in blob for k in (
        "hallucinat", "invalid json from model", "malformed llm", "model timeout", "token limit",
        "context length", "rate limit", "refusal", "provider error", "no tool call returned",
        "reasoning loop", "model_failure", "llm",
    )):
        return "model_failure"

    if (tool_exit_code is not None and tool_exit_code != 0) or any(k in blob for k in (
        "command not found", "filenotfounderror: [errno 2] no such file", "tshark", "objdump",
        "radare2", "gdb", "exiftool", "binwalk", "stegsolve", "subprocess", "nonzero exit",
        "tool timeout", "tool_failure", "permission denied executing",
    )):
        return "tool_failure"

    if any(k in blob for k in (
        "traceback", "typeerror", "keyerror", "attributeerror", "indexerror", "zerodivisionerror",
        "assertionerror", "nameerror", "importerror", "syntaxerror", "unboundlocalerror",
        "valueerror", "regression", "implementation_defect",
    )):
        return "implementation_defect"

    return "unknown"


class LearningFeedbackEngine:
    """Tracks engineering/learning feedback cycles and produces progressive non-spoiler hints."""

    def __init__(self, *, memory_db: CTFIntelligenceMemoryDB | None = None) -> None:
        self.memory_db = memory_db
        self._lock = threading.Lock()
        self._cycles: list[dict[str, Any]] = []
        self._failure_counts: dict[str, int] = {k: 0 for k in FAILURE_CLASSES}

    def record_cycle_step(
        self,
        *,
        challenge_id: str,
        stage: str,
        outcome: str,
        details: dict[str, Any] | None = None,
        failure_class: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        stage_norm = str(stage or "").strip().capitalize()
        if stage_norm not in LIFECYCLE_STAGES:
            raise ValueError(f"stage must be one of {LIFECYCLE_STAGES}, got '{stage}'.")
        eff_class = str(failure_class or "").strip().lower()
        if not eff_class and outcome.strip().lower() in ("fail", "failed", "error"):
            eff_class = classify_failure(notes)
        if eff_class and eff_class not in FAILURE_CLASSES:
            eff_class = "unknown"

        rec = {
            "challenge_id": str(challenge_id),
            "stage": stage_norm,
            "outcome": str(outcome),
            "failure_class": eff_class,
            "notes": _scrub_spoilers(notes),
            "details": dict(details or {}),
            "timestamp": _utc_now(),
        }
        with self._lock:
            self._cycles.append(rec)
            if eff_class:
                self._failure_counts[eff_class] = self._failure_counts.get(eff_class, 0) + 1

        if self.memory_db is not None and stage_norm == "Diagnose" and eff_class:
            self.memory_db.record_failed_hypothesis(
                challenge_id=challenge_id,
                hypothesis_id=f"DIAG-{len(self._cycles)}",
                strategy="learning_feedback",
                statement=notes or outcome,
                failure_reason=f"Diagnosed as {eff_class}",
                failure_class=eff_class,
            )
        return rec

    def record_full_cycle(
        self,
        *,
        challenge_id: str,
        analyze: str,
        verify: str,
        diagnose: str,
        correct: str,
        regress: str,
        retest: str,
        failure_class: str = "",
    ) -> dict[str, Any]:
        eff_class = failure_class or classify_failure(diagnose)
        entries = [
            self.record_cycle_step(challenge_id=challenge_id, stage="Analyze", outcome="recorded", notes=analyze),
            self.record_cycle_step(challenge_id=challenge_id, stage="Verify", outcome="recorded", notes=verify),
            self.record_cycle_step(challenge_id=challenge_id, stage="Diagnose", outcome="diagnosed", notes=diagnose, failure_class=eff_class),
            self.record_cycle_step(challenge_id=challenge_id, stage="Correct", outcome="applied", notes=correct),
            self.record_cycle_step(challenge_id=challenge_id, stage="Regress", outcome="checked", notes=regress),
            self.record_cycle_step(challenge_id=challenge_id, stage="Retest", outcome="verified", notes=retest),
        ]
        return {
            "challenge_id": challenge_id,
            "stages": [e["stage"] for e in entries],
            "failure_class": eff_class,
            "entries": entries,
        }

    def get_cycle_history(self, challenge_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if not challenge_id:
                return list(self._cycles)
            return [c for c in self._cycles if c["challenge_id"] == challenge_id]

    def summarize_failures(self) -> dict[str, int]:
        with self._lock:
            return dict(self._failure_counts)

    def generate_progressive_hint(
        self,
        category: str,
        stage_level: int = 1,
        *,
        observed_clues: list[str] | None = None,
        profile: OperatingProfile = OperatingProfile.LEARNING,
        forbidden_tokens: list[str] | None = None,
    ) -> dict[str, Any]:
        """Generate progressive non-spoiler educational hints strictly scrubbed of flags/secrets."""
        cat = str(category or "").strip().lower()
        cat = _CATEGORY_ALIASES.get(cat, cat)
        tiers = _PROGRESSIVE_HINTS.get(cat, _PROGRESSIVE_HINTS["default"])
        lvl = max(1, min(len(tiers), int(stage_level)))
        hint_text = _scrub_spoilers(tiers[lvl - 1], forbidden_tokens)
        clues_clean = [_scrub_spoilers(c, forbidden_tokens)[:120] for c in (observed_clues or [])[:5]]
        if clues_clean and lvl >= 2:
            hint_text = f"{hint_text} Focus first on observed clue(s): {', '.join(clues_clean)}."
        return {
            "category": cat or "general",
            "profile": profile.value if isinstance(profile, OperatingProfile) else str(profile),
            "hint_level": lvl,
            "max_hint_level": len(tiers),
            "spoiler_free": True,
            "hint": hint_text,
            "next_step_available": lvl < len(tiers),
        }
