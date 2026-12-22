#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.5 — Enterprise Evidence Management & Cryptographic Assurance.

Selective clean-room / adapted enterprise layer inspired by architectural concepts from:
  - SHAdd0WTAka/Zen-Ai-Pentest (MIT License, pinned commit a32344d8e4c094113c630beeaff131fe06171e12):
    evidence/chain_of_custody.py custody transition model (COLLECTED -> AG12_VERIFIED -> EXPORTED -> ARCHIVED).
  - Re-engineered cleanly on Hybrid STRIX SQLite WAL + cryptography.hazmat Ed25519 to resolve all upstream
    Zen defects (fail-open null-hash verify, ephemeral RAM keys, dead signature columns, ignored legal holds,
    unredacted captures, and missing AG-12 independence separation).

Strict Invariants:
  1. Cryptographic signature verification proves manifest/evidence integrity ONLY — NEVER that a security
     vulnerability actually exists (`cryptographic_signature_proves_vulnerability = False`).
  2. Signing keys (`0o600` PEM) remain strictly separate from exported evidence manifests/bundles.
  3. Refuses to sign missing historical evidence (`refused_missing_historical_evidence`).
  4. Preserves AG-12 independent review authority & all 8 separate review fields across all 5 validation
     infrastructure tools (OWASP ZAP, mitmproxy, DefectDojo, OWASP Benchmark, Dradis CE).
"""
from __future__ import annotations

import base64
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import secrets
import sqlite3
from pathlib import Path
from typing import Any, Iterator

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from nexus.evidence_contract import (
    build_unified_evidence_record,
    compute_canonical_evidence_hash,
    validate_evidence_contract,
)

MANIFEST_SCHEMA_VERSION = "6.5.0"
VALID_CUSTODY_ACTIONS = frozenset({
    "COLLECTED",
    "INDEXED",
    "AG12_REVIEW_STARTED",
    "AG12_VERIFIED",
    "AG12_REJECTED",
    "AG12_INCONCLUSIVE",
    "REDACTED",
    "MANIFEST_SIGNED",
    "EXPORTED",
    "LEGAL_HOLD_APPLIED",
    "LEGAL_HOLD_RELEASED",
    "ARCHIVED",
    "RETENTION_CHECK",
})
MISSING_EVIDENCE_CLASSES = frozenset({
    "PRESENT_INTACT",
    "TAMPERED_HASH_MISMATCH",
    "MISSING_HISTORICAL",
    "MISSING_SINCE_CAPTURE",
    "UNRECORDED_PATH",
})


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Ed25519KeyManager:
    """Persisted Ed25519 signing key lifecycle manager (`0o600` private keys separate from exports)."""

    def __init__(self, key_store_dir: Path) -> None:
        self.key_store_dir = Path(key_store_dir)
        self.key_store_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.key_store_dir, 0o700)
        except OSError:
            pass
        self.registry_path = self.key_store_dir / "key_registry.json"
        self._lock_path = self.key_store_dir / ".key_registry.lock"
        self._registry_stat_sig: tuple[int, int, int] | None = None
        self._load_or_init()

    @contextlib.contextmanager
    def _registry_lock(self, *, exclusive: bool = True) -> Iterator[None]:
        """Cross-process advisory flock guarding key_registry.json read-modify-write."""
        fd = os.open(str(self._lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _reload_unlocked(self) -> None:
        if self.registry_path.is_file():
            st = self.registry_path.stat()
            sig = (st.st_mtime_ns, st.st_ino, st.st_size)
            if sig != self._registry_stat_sig or not getattr(self, "_registry", None):
                self._registry = json.loads(self.registry_path.read_text(encoding="utf-8"))
                self._registry_stat_sig = sig
        else:
            self._registry = {"schema_version": MANIFEST_SCHEMA_VERSION, "active_key_id": "", "keys": {}}
            self._save_registry_unlocked()

    def _reload_if_changed(self) -> None:
        if not self.registry_path.is_file():
            return
        try:
            st = self.registry_path.stat()
            if (st.st_mtime_ns, st.st_ino, st.st_size) != self._registry_stat_sig:
                with self._registry_lock(exclusive=False):
                    self._reload_unlocked()
        except OSError:
            pass

    def _load_or_init(self) -> None:
        with self._registry_lock(exclusive=True):
            self._reload_unlocked()

    def _save_registry_unlocked(self) -> None:
        tmp = self.registry_path.with_name(f".key_registry.{os.getpid()}.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (json.dumps(self._registry, indent=2) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.registry_path)
        try:
            st = self.registry_path.stat()
            self._registry_stat_sig = (st.st_mtime_ns, st.st_ino, st.st_size)
        except OSError:
            self._registry_stat_sig = None

    def _save_registry(self) -> None:
        with self._registry_lock(exclusive=True):
            self._save_registry_unlocked()

    def ensure_active_key(self, operator: str = "system") -> dict[str, Any]:
        with self._registry_lock(exclusive=True):
            self._reload_unlocked()
            active = self._registry.get("active_key_id", "")
            if active and active in self._registry.get("keys", {}):
                meta = self._registry["keys"][active]
                if meta.get("status") == "active" and (self.key_store_dir / f"{active}.priv.pem").is_file():
                    return dict(meta)
            return self._generate_key_unlocked(operator=operator, reason="initial_key_generation")

    def _generate_key_unlocked(self, *, operator: str = "system", reason: str = "rotation") -> dict[str, Any]:
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        pub_pem = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        key_id = "ed25519-" + _sha256_bytes(pub_pem)[:16]
        priv_path = self.key_store_dir / f"{key_id}.priv.pem"
        pub_path = self.key_store_dir / f"{key_id}.pub.pem"

        fd = os.open(str(priv_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, priv_pem)
            os.fsync(fd)
        finally:
            os.close(fd)
        pub_path.write_bytes(pub_pem)

        old_id = self._registry.get("active_key_id", "")
        if old_id and old_id in self._registry["keys"]:
            self._registry["keys"][old_id]["status"] = "retired_verify_only"
            self._registry["keys"][old_id]["retired_at_utc"] = _utc_now()

        meta = {
            "key_id": key_id,
            "algorithm": "Ed25519",
            "status": "active",
            "created_at_utc": _utc_now(),
            "created_by": operator,
            "reason": reason,
            "public_key_sha256": _sha256_bytes(pub_pem),
            "public_key_pem": pub_pem.decode("ascii"),
            "private_key_stored_separately": True,
        }
        self._registry["keys"][key_id] = meta
        self._registry["active_key_id"] = key_id
        self._save_registry_unlocked()
        return dict(meta)

    def generate_key(self, *, operator: str = "system", reason: str = "rotation") -> dict[str, Any]:
        with self._registry_lock(exclusive=True):
            self._reload_unlocked()
            return self._generate_key_unlocked(operator=operator, reason=reason)

    def rotate_key(self, *, operator: str, reason: str = "scheduled_rotation") -> dict[str, Any]:
        return self.generate_key(operator=operator, reason=reason)

    def revoke_key(self, key_id: str, *, operator: str, reason: str = "compromise_or_retirement") -> dict[str, Any]:
        with self._registry_lock(exclusive=True):
            self._reload_unlocked()
            if key_id not in self._registry["keys"]:
                raise KeyError(f"Unknown key_id: {key_id}")
            self._registry["keys"][key_id]["status"] = "revoked"
            self._registry["keys"][key_id]["revoked_at_utc"] = _utc_now()
            self._registry["keys"][key_id]["revoked_by"] = operator
            self._registry["keys"][key_id]["revocation_reason"] = reason
            if self._registry.get("active_key_id") == key_id:
                self._registry["active_key_id"] = ""
            self._save_registry_unlocked()
            return dict(self._registry["keys"][key_id])

    def sign_bytes(self, payload: bytes, *, operator: str = "system") -> dict[str, str]:
        meta = self.ensure_active_key(operator=operator)
        key_id = meta["key_id"]
        priv_path = self.key_store_dir / f"{key_id}.priv.pem"
        priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        assert isinstance(priv, Ed25519PrivateKey)
        sig = priv.sign(payload)
        return {
            "algorithm": "Ed25519",
            "key_id": key_id,
            "signature_b64": base64.b64encode(sig).decode("ascii"),
            "payload_sha256": _sha256_bytes(payload),
            "signed_at_utc": _utc_now(),
        }

    def verify_bytes(self, payload: bytes, signature_meta: dict[str, Any]) -> dict[str, Any]:
        self._reload_if_changed()
        key_id = str(signature_meta.get("key_id") or "")
        sig_b64 = str(signature_meta.get("signature_b64") or "")
        algo = str(signature_meta.get("algorithm") or "")
        expected_sha = str(signature_meta.get("payload_sha256") or "")
        actual_sha = _sha256_bytes(payload)

        reasons: list[str] = []
        if algo != "Ed25519":
            reasons.append(f"unsupported_algorithm:{algo}")
        if key_id and key_id not in self._registry.get("keys", {}):
            # Force one fresh locked reload in case another process generated/rotated a key
            with self._registry_lock(exclusive=False):
                self._registry_stat_sig = None
                self._reload_unlocked()
        if not key_id or key_id not in self._registry.get("keys", {}):
            reasons.append("unknown_signing_key_id")
            return {
                "signature_valid": False,
                "key_id": key_id,
                "key_status": "unknown",
                "payload_sha256_match": expected_sha == actual_sha,
                "failure_reasons": reasons,
                "cryptographic_signature_proves_vulnerability": False,
            }
        kmeta = self._registry["keys"][key_id]
        kstatus = str(kmeta.get("status") or "")
        if kstatus == "revoked":
            reasons.append("signing_key_revoked")
        if expected_sha and expected_sha != actual_sha:
            reasons.append("payload_sha256_mismatch")

        pub_pem = str(kmeta.get("public_key_pem") or "").encode("ascii")
        pub = serialization.load_pem_public_key(pub_pem)
        assert isinstance(pub, Ed25519PublicKey)
        try:
            sig_raw = base64.b64decode(sig_b64.encode("ascii"), validate=True)
            pub.verify(sig_raw, payload)
        except (ValueError, InvalidSignature):
            reasons.append("ed25519_signature_verification_failed")

        return {
            "signature_valid": len(reasons) == 0,
            "key_id": key_id,
            "key_status": kstatus,
            "payload_sha256_match": expected_sha == actual_sha,
            "failure_reasons": reasons,
            "cryptographic_signature_proves_vulnerability": False,
            "integrity_disclaimer": "Valid Ed25519 signature proves artifact integrity and key attribution only — NOT vulnerability exploitability or truth of the underlying security claim.",
        }

    def list_public_keys(self) -> list[dict[str, Any]]:
        self._reload_if_changed()
        out = []
        for kid, meta in sorted(self._registry.get("keys", {}).items()):
            out.append({
                "key_id": kid,
                "algorithm": meta.get("algorithm"),
                "status": meta.get("status"),
                "created_at_utc": meta.get("created_at_utc"),
                "retired_at_utc": meta.get("retired_at_utc"),
                "revoked_at_utc": meta.get("revoked_at_utc"),
                "public_key_sha256": meta.get("public_key_sha256"),
                "private_key_exported": False,
            })
        return out


class EnterpriseEvidenceStore:
    """
    SQLite WAL enterprise evidence store with immutable observations, chain-of-custody hash chaining,
    legal-hold enforcement, duplicate deduplication, missing-evidence classification, AG-12 8-field
    review preservation, and Ed25519 manifest signing.
    """

    def __init__(self, db_path: Path, key_manager: Ed25519KeyManager) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.key_manager = key_manager
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=15.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA busy_timeout=15000")
        return con

    def _init_schema(self) -> None:
        con = self._connect()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS enterprise_evidence (
                    evidence_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    source_tool TEXT NOT NULL,
                    source_tool_version TEXT NOT NULL DEFAULT '',
                    schema_version TEXT NOT NULL DEFAULT '6.5.0',
                    content_sha256 TEXT NOT NULL,
                    file_path TEXT NOT NULL DEFAULT '',
                    file_sha256 TEXT NOT NULL DEFAULT '',
                    missing_classification TEXT NOT NULL DEFAULT 'PRESENT_INTACT',
                    immutable_observation_json TEXT NOT NULL,
                    review_fields_json TEXT NOT NULL,
                    redaction_status TEXT NOT NULL DEFAULT 'verified_redacted',
                    retention_days INTEGER NOT NULL DEFAULT 365,
                    legal_hold INTEGER NOT NULL DEFAULT 0,
                    legal_hold_reason TEXT NOT NULL DEFAULT '',
                    duplicate_of TEXT NOT NULL DEFAULT '',
                    archived INTEGER NOT NULL DEFAULT 0,
                    created_at_utc TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ent_ev_proj ON enterprise_evidence(project_id, finding_id);
                CREATE INDEX IF NOT EXISTS idx_ent_ev_hash ON enterprise_evidence(project_id, content_sha256);

                CREATE TABLE IF NOT EXISTS evidence_custody_chain (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    evidence_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    prev_link_sha256 TEXT NOT NULL,
                    link_sha256 TEXT NOT NULL,
                    FOREIGN KEY(evidence_id) REFERENCES enterprise_evidence(evidence_id)
                );
                CREATE INDEX IF NOT EXISTS idx_custody_ev ON evidence_custody_chain(evidence_id, seq);

                CREATE TABLE IF NOT EXISTS signed_evidence_manifests (
                    manifest_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    manifest_json TEXT NOT NULL,
                    signature_json TEXT NOT NULL,
                    evidence_count INTEGER NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );
                """
            )
            con.commit()
        finally:
            con.close()

    def _append_custody_locked(
        self,
        con: sqlite3.Connection,
        *,
        evidence_id: str,
        project_id: str,
        action: str,
        actor: str,
        actor_role: str,
        detail: dict[str, Any],
    ) -> dict[str, Any]:
        if action not in VALID_CUSTODY_ACTIONS:
            raise ValueError(f"Unsupported custody action: {action}")
        row = con.execute(
            "SELECT link_sha256 FROM evidence_custody_chain WHERE evidence_id=? ORDER BY seq DESC LIMIT 1",
            (evidence_id,),
        ).fetchone()
        prev_hash = str(row["link_sha256"]) if row else ("0" * 64)
        ts = _utc_now()
        detail_json = _canonical_json_bytes(detail).decode("utf-8")
        link_payload = {
            "evidence_id": evidence_id,
            "project_id": project_id,
            "action": action,
            "actor": actor,
            "actor_role": actor_role,
            "detail_json": detail_json,
            "created_at_utc": ts,
            "prev_link_sha256": prev_hash,
        }
        link_sha = _sha256_bytes(_canonical_json_bytes(link_payload))
        con.execute(
            """INSERT INTO evidence_custody_chain
               (evidence_id, project_id, action, actor, actor_role, detail_json, created_at_utc, prev_link_sha256, link_sha256)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (evidence_id, project_id, action, actor, actor_role, detail_json, ts, prev_hash, link_sha),
        )
        return {**link_payload, "link_sha256": link_sha}

    def ingest_evidence(
        self,
        record: dict[str, Any],
        *,
        actor: str = "system",
        actor_role: str = "security_analyst",
        file_path: str = "",
        retention_days: int = 365,
        historical_missing: bool = False,
    ) -> dict[str, Any]:
        """
        Ingests a UnifiedEvidenceRecord (compatible with all 5 validation adapters & native STRIX),
        preserving immutable original observations, deduplicating by (project_id, content_sha256),
        classifying file integrity, and preserving all 8 separate AG-12 review fields.
        """
        # Validate via canonical EvidenceContract first (supports both UnifiedEvidenceRecord dataclass & dict)
        vchk = validate_evidence_contract(record)
        if not vchk["valid"]:
            return {"ok": False, "rejected": True, "reasons": vchk["errors"]}
        if hasattr(record, "to_dict"):
            record = record.to_dict()
        elif not isinstance(record, dict):
            import dataclasses as _dc
            record = _dc.asdict(record) if _dc.is_dataclass(record) else dict(record)

        ev_id = str(record.get("evidence_id") or f"EV65-{secrets.token_hex(6).upper()}")
        proj_id = str(record["project_id"])
        sess_id = str(record["session_id"])
        find_id = str(record["finding_id"])
        src_tool = str(record["source_tool"])
        src_ver = str(record.get("source_tool_version") or "")
        red_status = str(record.get("redaction_status") or "verified_redacted")

        # File integrity classification (normalize Path | str cleanly)
        file_path = str(file_path) if file_path else ""
        f_sha = ""
        missing_cls = "UNRECORDED_PATH"
        if historical_missing:
            missing_cls = "MISSING_HISTORICAL"
        elif file_path:
            fp = Path(file_path)
            if fp.is_file():
                f_sha = _sha256_file(fp)
                missing_cls = "PRESENT_INTACT"
            else:
                missing_cls = "MISSING_SINCE_CAPTURE"
        else:
            missing_cls = "PRESENT_INTACT"

        # Separate 8 AG-12 review authority fields explicitly (Section 11)
        # Phase 6.7 fix: honor both canonical UnifiedEvidenceRecord keys (`evidence_hash`,
        # `collected_at`, `metadata.ag12_verification_seal`, `reproducibility_status`) and legacy keys.
        meta_dict = record.get("metadata") if isinstance(record.get("metadata"), dict) else {}
        canonical_ev_hash = str(
            record.get("evidence_hash_sha256")
            or record.get("evidence_hash")
            or compute_canonical_evidence_hash(record)
        )
        ag12_seal_val = str(
            record.get("ag12_seal")
            or record.get("ag12_verification_seal")
            or meta_dict.get("ag12_verification_seal")
            or meta_dict.get("ag12_seal")
            or ""
        ).strip()
        repro_raw = str(record.get("reproducibility_status") or "").strip().lower()
        is_reproduced = (record.get("reproduced") is True) or (
            repro_raw in ("reproduced", "reproduced_by_ag12", "independently_reproduced", "reproduced_independently", "reproduced_with_preconditions")
        )
        captured_ts = str(record.get("timestamp_utc") or record.get("collected_at") or _utc_now())

        review_fields = {
            "original_finding": {
                "finding_id": find_id,
                "source_tool": src_tool,
                "cwe": record.get("cwe"),
                "severity": record.get("severity"),
                "title": record.get("title") or meta_dict.get("title") or "",
            },
            "supporting_evidence": {
                "evidence_id": ev_id,
                "original_evidence_ref": record.get("original_evidence_ref"),
                "evidence_hash_sha256": canonical_ev_hash,
                "file_path": file_path,
                "file_sha256": f_sha,
            },
            "reviewer_attribution": str(record.get("independent_reviewer_ref") or ""),
            "recorded_observation": str(record.get("actual_observation") or ""),
            "review_decision": str(record.get("verification_status") or "pending_review"),
            "evidence_integrity": {
                "missing_classification": missing_cls,
                "redaction_status": red_status,
                "ag12_seal_present": bool(ag12_seal_val),
            },
            "reproducibility_status": "reproduced_by_ag12" if (record.get("verification_status") == "verified" and is_reproduced) else "unreproduced_or_pending",
            "reporting_status": "eligible_confirmed" if (record.get("verification_status") == "verified" and bool(ag12_seal_val)) else "unverified_or_advisory_only",
            "conflicting_evidence_visible": True,
            "conflicting_verdicts": list(meta_dict.get("conflicting_verdicts") or []),
        }

        immutable_obs = {
            "captured_at_utc": captured_ts,
            "expected_observation": str(record.get("expected_observation") or ""),
            "actual_observation": str(record.get("actual_observation") or ""),
            "authorized_env_ref": str(record.get("authorized_env_ref") or ""),
            "source_tool": src_tool,
            "source_tool_version": src_ver,
            "original_evidence_ref": str(record.get("original_evidence_ref") or ""),
            "review_limitations": str(record.get("review_limitations") or ""),
        }
        content_sha = canonical_ev_hash

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            dup = con.execute(
                "SELECT evidence_id FROM enterprise_evidence WHERE project_id=? AND content_sha256=? LIMIT 1",
                (proj_id, content_sha),
            ).fetchone()
            if dup:
                con.rollback()
                return {
                    "ok": True,
                    "duplicate_suppressed": True,
                    "existing_evidence_id": str(dup["evidence_id"]),
                    "content_sha256": content_sha,
                }

            ts = _utc_now()
            con.execute(
                """INSERT INTO enterprise_evidence
                   (evidence_id, project_id, session_id, finding_id, source_tool, source_tool_version,
                    schema_version, content_sha256, file_path, file_sha256, missing_classification,
                    immutable_observation_json, review_fields_json, redaction_status, retention_days,
                    legal_hold, legal_hold_reason, duplicate_of, archived, created_at_utc)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', '', 0, ?)""",
                (
                    ev_id, proj_id, sess_id, find_id, src_tool, src_ver,
                    MANIFEST_SCHEMA_VERSION, content_sha, file_path, f_sha, missing_cls,
                    _canonical_json_bytes(immutable_obs).decode("utf-8"),
                    _canonical_json_bytes(review_fields).decode("utf-8"),
                    red_status, max(1, int(retention_days)), ts,
                ),
            )
            cust = self._append_custody_locked(
                con,
                evidence_id=ev_id,
                project_id=proj_id,
                action="COLLECTED",
                actor=actor,
                actor_role=actor_role,
                detail={"source_tool": src_tool, "content_sha256": content_sha, "missing_classification": missing_cls},
            )
            con.commit()
            return {
                "ok": True,
                "duplicate_suppressed": False,
                "evidence_id": ev_id,
                "content_sha256": content_sha,
                "missing_classification": missing_cls,
                "custody_link_sha256": cust["link_sha256"],
                "review_fields": review_fields,
            }
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def set_legal_hold(self, evidence_id: str, hold: bool, *, actor: str, actor_role: str, reason: str) -> dict[str, Any]:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT project_id FROM enterprise_evidence WHERE evidence_id=?", (evidence_id,)).fetchone()
            if not row:
                con.rollback()
                return {"ok": False, "error": "evidence_not_found"}
            con.execute(
                "UPDATE enterprise_evidence SET legal_hold=?, legal_hold_reason=? WHERE evidence_id=?",
                (1 if hold else 0, reason if hold else "", evidence_id),
            )
            self._append_custody_locked(
                con,
                evidence_id=evidence_id,
                project_id=str(row["project_id"]),
                action="LEGAL_HOLD_APPLIED" if hold else "LEGAL_HOLD_RELEASED",
                actor=actor,
                actor_role=actor_role,
                detail={"reason": reason},
            )
            con.commit()
            return {"ok": True, "evidence_id": evidence_id, "legal_hold": hold}
        finally:
            con.close()

    def delete_or_archive_evidence(self, evidence_id: str, *, actor: str, actor_role: str) -> dict[str, Any]:
        """Enforces legal hold strictly (fixing Zen's ignored LegalHoldManager bug)."""
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT project_id, legal_hold, legal_hold_reason FROM enterprise_evidence WHERE evidence_id=?",
                (evidence_id,),
            ).fetchone()
            if not row:
                con.rollback()
                return {"ok": False, "error": "evidence_not_found"}
            if int(row["legal_hold"]) == 1:
                con.rollback()
                return {
                    "ok": False,
                    "blocked_by_legal_hold": True,
                    "reason": str(row["legal_hold_reason"] or "active_legal_hold"),
                }
            con.execute("UPDATE enterprise_evidence SET archived=1 WHERE evidence_id=?", (evidence_id,))
            self._append_custody_locked(
                con,
                evidence_id=evidence_id,
                project_id=str(row["project_id"]),
                action="ARCHIVED",
                actor=actor,
                actor_role=actor_role,
                detail={"archived": True},
            )
            con.commit()
            return {"ok": True, "evidence_id": evidence_id, "archived": True}
        finally:
            con.close()

    def verify_custody_chain(self, evidence_id: str) -> dict[str, Any]:
        con = self._connect()
        try:
            rows = con.execute(
                "SELECT * FROM evidence_custody_chain WHERE evidence_id=? ORDER BY seq ASC",
                (evidence_id,),
            ).fetchall()
            if not rows:
                return {"valid": False, "links_checked": 0, "errors": ["no_custody_chain_found"]}
            expected_prev = "0" * 64
            errors: list[str] = []
            for r in rows:
                if str(r["prev_link_sha256"]) != expected_prev:
                    errors.append(f"seq_{r['seq']}_prev_hash_mismatch")
                recomputed = _sha256_bytes(_canonical_json_bytes({
                    "evidence_id": r["evidence_id"],
                    "project_id": r["project_id"],
                    "action": r["action"],
                    "actor": r["actor"],
                    "actor_role": r["actor_role"],
                    "detail_json": r["detail_json"],
                    "created_at_utc": r["created_at_utc"],
                    "prev_link_sha256": r["prev_link_sha256"],
                }))
                if recomputed != str(r["link_sha256"]):
                    errors.append(f"seq_{r['seq']}_link_hash_tampered")
                expected_prev = str(r["link_sha256"])
            return {"valid": len(errors) == 0, "links_checked": len(rows), "head_sha256": expected_prev, "errors": errors}
        finally:
            con.close()

    def verify_evidence_file_integrity(self, evidence_id: str) -> dict[str, Any]:
        con = self._connect()
        try:
            row = con.execute("SELECT * FROM enterprise_evidence WHERE evidence_id=?", (evidence_id,)).fetchone()
            if not row:
                return {"ok": False, "classification": "UNRECORDED_PATH", "intact": False}
            cls = str(row["missing_classification"])
            fp_s = str(row["file_path"] or "")
            expected_sha = str(row["file_sha256"] or "")
            if cls in ("MISSING_HISTORICAL", "MISSING_SINCE_CAPTURE"):
                return {"ok": False, "classification": cls, "intact": False, "signable": False}
            if fp_s:
                fp = Path(fp_s)
                if not fp.is_file():
                    return {"ok": False, "classification": "MISSING_SINCE_CAPTURE", "intact": False, "signable": False}
                if not expected_sha:
                    return {"ok": False, "classification": "UNRECORDED_CAPTURE_HASH", "intact": False, "signable": False}
                actual = _sha256_file(fp)
                if actual != expected_sha:
                    return {"ok": False, "classification": "TAMPERED_HASH_MISMATCH", "intact": False, "signable": False, "expected_sha256": expected_sha, "actual_sha256": actual}
                return {"ok": True, "classification": "PRESENT_INTACT", "intact": True, "signable": True, "sha256": actual}
            return {"ok": True, "classification": "PRESENT_INTACT", "intact": True, "signable": True, "sha256": str(row["content_sha256"])}
        finally:
            con.close()

    def build_and_sign_manifest(
        self,
        project_id: str,
        *,
        actor: str = "system",
        actor_role: str = "independent_reviewer",
    ) -> dict[str, Any]:
        """
        Builds a versioned evidence manifest and signs it with Ed25519.
        Refuses to sign any evidence item classified as MISSING_HISTORICAL or TAMPERED_HASH_MISMATCH,
        recording refused items transparently without fabricating signatures.
        """
        con = self._connect()
        try:
            rows = con.execute(
                "SELECT * FROM enterprise_evidence WHERE project_id=? AND archived=0 ORDER BY created_at_utc ASC, evidence_id ASC",
                (project_id,),
            ).fetchall()
        finally:
            con.close()

        signable_entries = []
        refused_entries = []
        for r in rows:
            ev_id = str(r["evidence_id"])
            chk = self.verify_evidence_file_integrity(ev_id)
            chain = self.verify_custody_chain(ev_id)
            if not chk.get("signable") or not chain.get("valid"):
                refused_entries.append({
                    "evidence_id": ev_id,
                    "finding_id": r["finding_id"],
                    "reason": "refused_missing_historical_evidence" if chk.get("classification") == "MISSING_HISTORICAL" else f"integrity_or_custody_failed:{chk.get('classification')}",
                    "custody_valid": chain.get("valid"),
                })
                continue
            signable_entries.append({
                "evidence_id": ev_id,
                "finding_id": r["finding_id"],
                "source_tool": r["source_tool"],
                "source_tool_version": r["source_tool_version"],
                "content_sha256": r["content_sha256"],
                "file_sha256": r["file_sha256"],
                "redaction_status": r["redaction_status"],
                "legal_hold": bool(r["legal_hold"]),
                "custody_head_sha256": chain["head_sha256"],
                "review_fields": json.loads(r["review_fields_json"]),
                "created_at_utc": r["created_at_utc"],
            })

        if not signable_entries and refused_entries:
            return {
                "ok": False,
                "signed": False,
                "error": "refused_missing_historical_evidence",
                "refused_entries": refused_entries,
            }

        manifest_id = f"MAN65-{secrets.token_hex(6).upper()}"
        manifest = {
            "manifest_id": manifest_id,
            "schema_version": MANIFEST_SCHEMA_VERSION,
            "project_id": project_id,
            "generated_at_utc": _utc_now(),
            "generated_by": actor,
            "entries_count": len(signable_entries),
            "refused_missing_or_tampered_count": len(refused_entries),
            "entries": signable_entries,
            "refused_entries": refused_entries,
            "private_key_excluded_from_export": True,
            "cryptographic_signature_proves_vulnerability": False,
            "integrity_note": "Signature attests to manifest integrity and key attribution only, never vulnerability exploitability.",
        }
        manifest_bytes = _canonical_json_bytes(manifest)
        sig_meta = self.key_manager.sign_bytes(manifest_bytes, operator=actor)

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute(
                """INSERT INTO signed_evidence_manifests
                   (manifest_id, project_id, schema_version, manifest_json, signature_json, evidence_count, created_by, created_at_utc)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    manifest_id,
                    project_id,
                    MANIFEST_SCHEMA_VERSION,
                    manifest_bytes.decode("utf-8"),
                    _canonical_json_bytes(sig_meta).decode("utf-8"),
                    len(signable_entries),
                    actor,
                    manifest["generated_at_utc"],
                ),
            )
            for ent in signable_entries:
                self._append_custody_locked(
                    con,
                    evidence_id=ent["evidence_id"],
                    project_id=project_id,
                    action="MANIFEST_SIGNED",
                    actor=actor,
                    actor_role=actor_role,
                    detail={"manifest_id": manifest_id, "key_id": sig_meta["key_id"]},
                )
            con.commit()
        finally:
            con.close()

        return {
            "ok": True,
            "signed": True,
            "manifest_id": manifest_id,
            "manifest": manifest,
            "signature": sig_meta,
            "refused_entries": refused_entries,
        }

    def verify_exported_manifest(self, export_bundle: dict[str, Any]) -> dict[str, Any]:
        manifest = export_bundle.get("manifest")
        sig = export_bundle.get("signature")
        if not isinstance(manifest, dict) or not isinstance(sig, dict):
            return {"signature_valid": False, "failure_reasons": ["malformed_export_bundle"], "cryptographic_signature_proves_vulnerability": False}
        # Verify no private key material leaked into bundle
        raw_str = _canonical_json_bytes(export_bundle).decode("utf-8", errors="ignore")
        if "BEGIN PRIVATE KEY" in raw_str or "BEGIN EC PRIVATE KEY" in raw_str or "BEGIN RSA PRIVATE KEY" in raw_str:
            return {"signature_valid": False, "failure_reasons": ["private_key_material_detected_in_export"], "cryptographic_signature_proves_vulnerability": False}
        res = self.key_manager.verify_bytes(_canonical_json_bytes(manifest), sig)
        res["manifest_id"] = manifest.get("manifest_id", "")
        res["schema_version"] = manifest.get("schema_version", "")
        return res
