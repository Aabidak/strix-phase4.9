#!/usr/bin/env python3
"""
Competition Workspace (`intelligence/competition_workspace.py`).

Manages isolated per-challenge workspace records inside a competition session,
supporting multi-challenge import, path-traversal-safe isolated directories,
secret/cookie redaction, pending hypotheses, evidence timelines, and JSON persistence.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import threading
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from strix_paths import get_strix_home

from .contracts import VerificationVerdict

_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._\-]+")


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _sanitize_id(raw: str, fallback: str = "item") -> str:
    cleaned = _SAFE_ID_RE.sub("_", str(raw or "").strip()).strip("._-")
    return cleaned[:96] if cleaned else fallback


def compute_challenge_content_hash(
    *,
    title: str,
    description: str = "",
    artifact_paths: list[str] | None = None,
    authorized_urls: list[str] | None = None,
    flag_formats: list[str] | None = None,
) -> str:
    """Compute canonical SHA-256 fingerprint for duplicate challenge detection."""
    art_sig: list[str] = []
    for ap in sorted(str(p).strip() for p in (artifact_paths or []) if str(p).strip()):
        p = Path(ap)
        if p.is_file():
            try:
                art_sig.append(f"{p.name}:{hashlib.sha256(p.read_bytes()).hexdigest()}")
                continue
            except OSError:
                pass
        art_sig.append(ap)
    payload = {
        "title": " ".join(str(title or "").lower().split()),
        "description": " ".join(str(description or "").lower().split()),
        "artifacts": art_sig,
        "urls": sorted(str(u).strip().lower() for u in (authorized_urls or []) if str(u).strip()),
        "flag_formats": sorted(str(f).strip() for f in (flag_formats or []) if str(f).strip()),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


@dataclass
class ChallengeWorkspaceRecord:
    """Isolated per-challenge workspace state inside a competition session."""

    challenge_id: str
    competition_id: str
    title: str
    description: str = ""
    artifact_paths: list[str] = field(default_factory=list)
    authorized_urls: list[str] = field(default_factory=list)
    flag_formats: list[str] = field(default_factory=list)
    difficulty_estimate: str = "unknown"
    deadline_ts: float | None = None
    priority: int = 50
    points: int = 0
    expected_effort: float = 0.5
    evidence_count: int = 0
    reasoning_depth: str = "BALANCED"
    difficulty_weight: float = 1.0
    tool_ready: bool = True
    model_ready: bool = True
    category_hint: str = ""
    content_hash: str = ""
    status: str = "QUEUED"  # QUEUED | RUNNING | PAUSED | COMPLETED | FAILED | CANCELLED | DUPLICATE
    duplicate_of: str = ""
    verification_state: str = VerificationVerdict.NOT_TESTED.value
    pending_hypotheses: list[dict[str, Any]] = field(default_factory=list)
    evidence_timeline: list[dict[str, Any]] = field(default_factory=list)
    assigned_specialist: str = ""
    result_summary: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=_utc_now)
    updated_at: str = field(default_factory=_utc_now)

    def add_hypothesis(self, statement: str, *, hypothesis_id: str = "", priority: int = 50, status: str = "PENDING") -> dict[str, Any]:
        entry = {
            "hypothesis_id": hypothesis_id or f"HYP-{uuid.uuid4().hex[:8].upper()}",
            "statement": str(statement),
            "priority": int(priority),
            "status": str(status).upper(),
            "created_at": _utc_now(),
        }
        self.pending_hypotheses.append(entry)
        self.updated_at = _utc_now()
        return entry

    def add_evidence_event(self, kind: str, summary: str, *, source: str = "", content_hash: str = "") -> dict[str, Any]:
        entry = {
            "event_id": f"EV-{uuid.uuid4().hex[:8].upper()}",
            "kind": str(kind),
            "summary": str(summary)[:500],
            "source": str(source)[:200],
            "content_hash": str(content_hash),
            "timestamp": _utc_now(),
        }
        self.evidence_timeline.append(entry)
        self.updated_at = _utc_now()
        return entry

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # Never persist session cookies or raw secret tokens in metadata
        meta = dict(d.get("metadata") or {})
        for k in list(meta.keys()):
            if "cookie" in k.lower() or "api_key" in k.lower() or "secret" in k.lower():
                meta[k] = "[REDACTED]"
        d["metadata"] = meta
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ChallengeWorkspaceRecord":
        valid_fields = set(cls.__dataclass_fields__.keys())
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        return cls(**filtered)


class CompetitionWorkspace:
    """Isolated multi-challenge workspace manager for a competition session."""

    def __init__(self, competition_id: str = "COMP-DEFAULT", *, base_dir: str | Path | None = None) -> None:
        self.competition_id = _sanitize_id(competition_id, "COMP-DEFAULT")
        root = Path(base_dir).expanduser().resolve() if base_dir else (get_strix_home() / "ctf_projects" / "competitions")
        self.root_dir = (root / self.competition_id).resolve()
        self.challenges_dir = (self.root_dir / "challenges").resolve()
        self.challenges_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._records: dict[str, ChallengeWorkspaceRecord] = {}
        self._hash_index: dict[str, str] = {}

    def get_challenge_dir(self, challenge_id: str) -> Path:
        safe = _sanitize_id(challenge_id, "challenge")
        target = (self.challenges_dir / safe).resolve()
        # Strict path-traversal guard
        if self.challenges_dir not in target.parents and target != self.challenges_dir:
            raise ValueError(f"Unsafe challenge_id path traversal rejected: {challenge_id}")
        target.mkdir(parents=True, exist_ok=True)
        return target

    def import_challenge(self, data: dict[str, Any]) -> ChallengeWorkspaceRecord:
        if not isinstance(data, dict):
            raise ValueError("Challenge import record must be a dict.")
        title = str(data.get("title") or "").strip()
        if not title:
            raise ValueError("Challenge import record requires a non-empty 'title'.")
        raw_cid = str(data.get("challenge_id") or "").strip()
        cid = _sanitize_id(raw_cid, f"CHAL-{uuid.uuid4().hex[:8].upper()}") if raw_cid else f"CHAL-{uuid.uuid4().hex[:8].upper()}"
        desc = str(data.get("description") or "")
        arts = [str(a) for a in (data.get("artifact_paths") or data.get("artifacts") or [])]
        urls = [str(u) for u in (data.get("authorized_urls") or [])]
        if data.get("target_url") and str(data["target_url"]) not in urls:
            urls.append(str(data["target_url"]))
        fmts = [str(f) for f in (data.get("flag_formats") or [])]
        c_hash = str(data.get("content_hash") or "").strip() or compute_challenge_content_hash(
            title=title,
            description=desc,
            artifact_paths=arts,
            authorized_urls=urls,
            flag_formats=fmts,
        )
        deadline_raw = data.get("deadline_ts", data.get("deadline"))
        deadline_ts: float | None = None
        if isinstance(deadline_raw, (int, float)):
            deadline_ts = float(deadline_raw)
        elif isinstance(deadline_raw, str) and deadline_raw.strip():
            try:
                deadline_ts = datetime.datetime.fromisoformat(deadline_raw.replace("Z", "+00:00")).timestamp()
            except ValueError:
                deadline_ts = None

        raw_meta = dict(data.get("metadata") or {})
        for k in list(raw_meta.keys()):
            if "cookie" in k.lower() or "api_key" in k.lower() or "secret" in k.lower():
                raw_meta[k] = "[REDACTED]"

        with self._lock:
            existing_id = self._hash_index.get(c_hash, "")
            status = str(data.get("status") or "QUEUED").upper()
            dup_of = ""
            if existing_id and existing_id != cid:
                status = "DUPLICATE"
                dup_of = existing_id
            else:
                self._hash_index[c_hash] = cid
            rec = ChallengeWorkspaceRecord(
                challenge_id=cid,
                competition_id=self.competition_id,
                title=title,
                description=desc,
                artifact_paths=arts,
                authorized_urls=urls,
                flag_formats=fmts,
                difficulty_estimate=str(data.get("difficulty_estimate") or data.get("difficulty") or "unknown"),
                deadline_ts=deadline_ts,
                priority=int(data.get("priority", 50)),
                points=int(data.get("points", 0) or 0),
                expected_effort=max(0.1, float(data.get("expected_effort", 0.5) if data.get("expected_effort") is not None else 0.5)),
                evidence_count=max(0, int(data.get("evidence_count", len(data.get("evidence_timeline") or [])) or 0)),
                reasoning_depth=str(data.get("reasoning_depth") or "BALANCED").upper().strip(),
                difficulty_weight=max(0.1, float(data.get("difficulty_weight", 1.0) if data.get("difficulty_weight") is not None else 1.0)),
                tool_ready=bool(data.get("tool_ready", True)),
                model_ready=bool(data.get("model_ready", True)),
                category_hint=str(data.get("category_hint") or data.get("category") or ""),
                content_hash=c_hash,
                status=status,
                duplicate_of=dup_of,
                verification_state=str(data.get("verification_state") or VerificationVerdict.NOT_TESTED.value),
                pending_hypotheses=list(data.get("pending_hypotheses") or []),
                evidence_timeline=list(data.get("evidence_timeline") or []),
                assigned_specialist=str(data.get("assigned_specialist") or ""),
                result_summary=dict(data.get("result_summary") or {}),
                error=str(data.get("error") or ""),
                metadata=raw_meta,
            )
            self._records[cid] = rec
            self.get_challenge_dir(cid)
            return rec

    def import_challenges(self, items: list[dict[str, Any]]) -> list[ChallengeWorkspaceRecord]:
        return [self.import_challenge(item) for item in items]

    def get_workspace(self, challenge_id: str) -> ChallengeWorkspaceRecord | None:
        with self._lock:
            return self._records.get(challenge_id)

    def list_workspaces(self, *, status: str = "") -> list[ChallengeWorkspaceRecord]:
        with self._lock:
            recs = list(self._records.values())
        if status:
            st_u = status.strip().upper()
            recs = [r for r in recs if r.status.upper() == st_u]
        return recs

    def find_by_content_hash(self, content_hash: str) -> ChallengeWorkspaceRecord | None:
        with self._lock:
            cid = self._hash_index.get(str(content_hash or "").strip())
            return self._records.get(cid) if cid else None

    def save_state(self) -> Path:
        manifest_path = self.root_dir / "workspace_manifest.json"
        with self._lock:
            snapshot = {
                "competition_id": self.competition_id,
                "saved_at": _utc_now(),
                "challenge_count": len(self._records),
                "challenges": {cid: rec.to_dict() for cid, rec in self._records.items()},
            }
            for cid, rec in self._records.items():
                cdir = self.get_challenge_dir(cid)
                (cdir / "workspace.json").write_text(json.dumps(rec.to_dict(), indent=2) + "\n", encoding="utf-8")
        manifest_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
        return manifest_path

    def load_state(self) -> int:
        manifest_path = self.root_dir / "workspace_manifest.json"
        if not manifest_path.is_file():
            return 0
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        challenges = raw.get("challenges") or {}
        loaded = 0
        with self._lock:
            self._records.clear()
            self._hash_index.clear()
            for cid, payload in challenges.items():
                rec = ChallengeWorkspaceRecord.from_dict(payload)
                self._records[cid] = rec
                if rec.content_hash and rec.status != "DUPLICATE":
                    self._hash_index[rec.content_hash] = cid
                loaded += 1
        return loaded
