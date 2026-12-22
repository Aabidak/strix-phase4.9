#!/usr/bin/env python3
"""
Evidence deduplication, cross-artifact correlation, and UTC timeline engine.
"""
from __future__ import annotations

import hashlib
import re
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from intelligence.contracts import EvidenceRecord

_COMPANION_PAIRS: tuple[tuple[set[str], set[str], str], ...] = (
    ({"pem", "der", "key", "pub", "jwk", "jwks"}, {"enc", "ct", "cipher", "bin", "txt", "jwt"}, "companion_key_to_cipher"),
    ({"wordlist", "dict", "rockyou", "passwords"}, {"zip", "7z", "rar", "hash", "jwt", "shadow"}, "companion_wordlist_to_target"),
    ({"keylog", "sslkeylog"}, {"pcap", "pcapng", "tls"}, "tls_keylog_to_capture"),
    ({"env", "config", "conf", "yaml", "yml", "tfstate"}, {"http", "api", "jwt", "sql", "docker", "k8s"}, "config_to_service"),
    ({"map", "sourcemap"}, {"js", "mjs", "html"}, "sourcemap_to_bundle"),
    ({"wal", "shm", "journal"}, {"sqlite", "db"}, "wal_to_sqlite_db"),
    ({"core", "dmp", "mem", "raw"}, {"elf", "pe", "exe", "bin"}, "dump_to_binary"),
)

_TOKEN_RE = re.compile(r"\b(?:0x[0-9a-fA-F]{4,}|[0-9a-fA-F]{12,}|[A-Za-z0-9_.-]{5,}\.[A-Za-z0-9]{2,5})\b")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ext_or_kind(rec: EvidenceRecord) -> set[str]:
    tags: set[str] = set()
    art = (rec.artifact_or_url or "").lower()
    base = art.rsplit("/", 1)[-1]
    if "." in base:
        tags.add(base.rsplit(".", 1)[-1])
    for tok in re.split(r"[^a-z0-9]+", f"{base} {rec.kind} {rec.source} {rec.summary[:120]}".lower()):
        if tok:
            tags.add(tok)
    return tags


@dataclass
class CorrelationLink:
    """Directed or symmetric relationship discovered between two observations."""

    link_id: str
    challenge_id: str
    source_evidence_id: str
    target_evidence_id: str
    link_type: str
    shared_clue: str
    confidence: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class EvidenceCorrelator:
    """Deduplicates observations by SHA-256 and builds cross-artifact graphs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_id: dict[str, EvidenceRecord] = {}
        self._by_hash: dict[tuple[str, str], str] = {}
        self._order: dict[str, list[str]] = {}
        self._links: dict[str, list[CorrelationLink]] = {}
        self._duplicates: dict[str, int] = {}
        self._link_counter = 0

    @staticmethod
    def compute_content_hash(
        artifact_or_url: str,
        kind: str,
        summary: str,
        reproducible_cmd: str = "",
    ) -> str:
        payload = f"{artifact_or_url.strip()}|{kind.strip().lower()}|{summary.strip()}|{reproducible_cmd.strip()}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def add_evidence(self, record: EvidenceRecord) -> tuple[EvidenceRecord, bool]:
        """
        Register an ``EvidenceRecord``.

        Returns ``(canonical_record, is_new)``. Duplicate SHA-256 content hashes
        within the same challenge are merged rather than duplicated.
        """
        if not record.content_hash:
            record.content_hash = self.compute_content_hash(
                record.artifact_or_url,
                record.kind,
                record.summary,
                record.reproducible_cmd,
            )
        if not record.created_at:
            record.created_at = _utc_now_iso()

        dedup_key = (record.challenge_id, record.content_hash)
        with self._lock:
            existing_id = self._by_hash.get(dedup_key)
            if existing_id is not None:
                self._duplicates[record.challenge_id] = self._duplicates.get(record.challenge_id, 0) + 1
                existing = self._by_id[existing_id]
                if record.confidence > existing.confidence:
                    existing.confidence = record.confidence
                return existing, False

            self._by_id[record.evidence_id] = record
            self._by_hash[dedup_key] = record.evidence_id
            ch_ids = self._order.setdefault(record.challenge_id, [])
            ch_ids.append(record.evidence_id)
            self._correlate_unlocked(record, [self._by_id[eid] for eid in ch_ids[:-1]])
            return record, True

    def _add_link_unlocked(
        self,
        challenge_id: str,
        src_id: str,
        dst_id: str,
        link_type: str,
        shared_clue: str,
        confidence: float,
    ) -> None:
        links = self._links.setdefault(challenge_id, [])
        for existing in links:
            if (
                {existing.source_evidence_id, existing.target_evidence_id} == {src_id, dst_id}
                and existing.link_type == link_type
                and existing.shared_clue == shared_clue
            ):
                return
        self._link_counter += 1
        links.append(
            CorrelationLink(
                link_id=f"{challenge_id}-L{self._link_counter:03d}",
                challenge_id=challenge_id,
                source_evidence_id=src_id,
                target_evidence_id=dst_id,
                link_type=link_type,
                shared_clue=shared_clue,
                confidence=round(max(0.0, min(1.0, confidence)), 4),
            )
        )

    def _correlate_unlocked(self, new_rec: EvidenceRecord, prior_recs: list[EvidenceRecord]) -> None:
        new_tags = _ext_or_kind(new_rec)
        new_tokens = {m.lower() for m in _TOKEN_RE.findall(new_rec.summary)}
        new_meta_hash = str(new_rec.metadata.get("artifact_sha256", "")).strip().lower()

        for other in prior_recs:
            # 1. Exact artifact SHA-256 link across separate observations.
            other_meta_hash = str(other.metadata.get("artifact_sha256", "")).strip().lower()
            if new_meta_hash and new_meta_hash == other_meta_hash:
                self._add_link_unlocked(
                    new_rec.challenge_id, other.evidence_id, new_rec.evidence_id,
                    "shared_artifact_sha256", new_meta_hash[:16], 0.95,
                )

            # 2. Companion file heuristics (e.g., PEM <-> cipher, keylog <-> PCAP).
            other_tags = _ext_or_kind(other)
            for set_a, set_b, link_name in _COMPANION_PAIRS:
                if (new_tags & set_a and other_tags & set_b) or (new_tags & set_b and other_tags & set_a):
                    clue = sorted((new_tags & (set_a | set_b)) | (other_tags & (set_a | set_b)))
                    self._add_link_unlocked(
                        new_rec.challenge_id, other.evidence_id, new_rec.evidence_id,
                        link_name, ",".join(clue[:4]), 0.80,
                    )

            # 3. Shared technical tokens (hex offsets, filenames, digests, hostnames).
            other_tokens = {m.lower() for m in _TOKEN_RE.findall(other.summary)}
            shared = sorted(new_tokens & other_tokens)
            if shared:
                self._add_link_unlocked(
                    new_rec.challenge_id, other.evidence_id, new_rec.evidence_id,
                    "shared_indicator_token", shared[0], 0.70,
                )

    def get_by_ids(self, evidence_ids: list[str]) -> list[EvidenceRecord]:
        with self._lock:
            return [self._by_id[eid] for eid in evidence_ids if eid in self._by_id]

    def list_for_challenge(self, challenge_id: str) -> list[EvidenceRecord]:
        with self._lock:
            ids = self._order.get(challenge_id, [])
            return [self._by_id[eid] for eid in ids]

    def get_timeline(self, challenge_id: str) -> list[EvidenceRecord]:
        items = self.list_for_challenge(challenge_id)
        indexed = list(enumerate(items))
        indexed.sort(key=lambda pair: (pair[1].created_at or "", pair[0]))
        return [pair[1] for pair in indexed]

    def get_links(self, challenge_id: str) -> list[CorrelationLink]:
        with self._lock:
            return list(self._links.get(challenge_id, []))

    def duplicate_count(self, challenge_id: str) -> int:
        with self._lock:
            return self._duplicates.get(challenge_id, 0)

    def summary(self, challenge_id: str) -> dict[str, Any]:
        items = self.list_for_challenge(challenge_id)
        links = self.get_links(challenge_id)
        return {
            "challenge_id": challenge_id,
            "unique_evidence_count": len(items),
            "duplicates_dropped": self.duplicate_count(challenge_id),
            "correlation_links": len(links),
            "link_types": sorted({lnk.link_type for lnk in links}),
        }


__all__ = ["CorrelationLink", "EvidenceCorrelator"]
