#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.5 — Enterprise RBAC, Session Security, Secrets Hygiene & Tamper-Evident Audit Ledger.

Selective clean-room / adapted enterprise layer inspired by verified patterns from:
  - SHAdd0WTAka/Zen-Ai-Pentest (MIT License, pinned commit a32344d8e4c094113c630beeaff131fe06171e12):
    * auth/mfa.py:MFAHandler (pure-stdlib RFC 6238 TOTP pattern)
    * utils/security.py:sanitize_log_value (CRLF/ANSI log-injection sanitization)
    * core/secure_config.py (PBKDF2HMAC 480k + Fernet 0o600 local secret store concept, fixing silent key-loss bug)
    * zen_shield/filters/secrets.py (DB URI / Docker / Azure / GCP regex shapes, WITHOUT 20-char plaintext leak or _is_test_value bypass)
  - Rejects all 8 broken Zen auth stacks, passlib (broken on Python 3.14), hardcoded default secrets,
    and all 5 mathematically broken Zen audit loggers.

Implements:
  - 6 least-privilege roles: owner, administrator, security_analyst, independent_reviewer, report_viewer, read_only_auditor
  - Project-level tenant separation, scrypt password hashing (Python 3.14 native), SHA-256 hashed revocable sessions with TTL
  - Atomic hash-chained + Ed25519-signed SQLite audit log with verified tamper detection and bounded retention
  - Encrypted 0o600 local secret store (fail-closed if master key absent) + comprehensive secrets hygiene scanner
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import struct
import time
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from nexus.enterprise_p65.evidence_assurance import Ed25519KeyManager, _canonical_json_bytes, _sha256_bytes, _utc_now

# 6 Exact Phase 6.5 Enterprise Roles & Strict Least-Privilege Permission Matrix (Section 13)
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "owner": frozenset({
        "users:manage", "roles:assign", "sessions:revoke_any", "keys:rotate", "keys:revoke",
        "projects:read", "projects:manage", "evidence:read", "evidence:write", "evidence:sign",
        "evidence:legal_hold", "evidence:archive", "review:ag12_decide", "reports:read",
        "reports:export", "compliance:read", "risk:adjust", "audit:read", "monitoring:read",
        "secrets:audit",
    }),
    "administrator": frozenset({
        "users:manage", "sessions:revoke_any", "projects:read", "projects:manage",
        "evidence:read", "evidence:archive", "reports:read", "reports:export",
        "compliance:read", "audit:read", "monitoring:read", "secrets:audit",
    }),
    "security_analyst": frozenset({
        "projects:read", "evidence:read", "evidence:write", "reports:read",
        "compliance:read", "risk:adjust", "monitoring:read",
    }),
    "independent_reviewer": frozenset({
        "projects:read", "evidence:read", "evidence:sign", "evidence:legal_hold",
        "review:ag12_decide", "reports:read", "reports:export", "compliance:read", "audit:read",
    }),
    "report_viewer": frozenset({
        "projects:read", "reports:read", "compliance:read",
    }),
    "read_only_auditor": frozenset({
        "projects:read", "evidence:read", "reports:read", "compliance:read",
        "audit:read", "monitoring:read", "secrets:audit",
    }),
}

VALID_ROLES = frozenset(ROLE_PERMISSIONS.keys())

# Hardened Secret Detection Patterns (combining STRIX + clean non-leaking DB/Docker/Cloud patterns; NO _is_test_value bypass)
SECRET_HYGIENE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("OPENAI_OR_NVAPI_KEY", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9_-]{12,}|sk_test_[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{16,}|gsk_[A-Za-z0-9_-]{16,})\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("DB_CREDENTIAL_URI", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@[^\s\"']+")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("AZURE_CONN_STR", re.compile(r"AccountKey=[A-Za-z0-9+/=]{24,}")),
    ("BEARER_SECRET", re.compile(r"(?i)\bAuthorization\s*[:=]\s*Bearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("GENERIC_SECRET_KV", re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|signing[_-]?key|session[_-]?secret|db[_-]?password)\s*[:=]\s*[\"']?[A-Za-z0-9._~+/=-]{16,}[\"']?")),
]

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def sanitize_log_value(val: Any, max_len: int = 512) -> str:
    """Prevents CRLF/ANSI/null-byte log-injection attacks (adapted cleanly from Zen utils/security.py, MIT)."""
    s = str(val if val is not None else "")
    s = _ANSI_RE.sub("", s)
    s = s.replace("\r", "\\r").replace("\n", "\\n").replace("\x00", "")
    return s[:max_len]


def redact_text_with_hash_tag(text: str) -> tuple[str, list[dict[str, str]]]:
    """
    Redacts secrets using deterministic 8-hex correlation tags WITHOUT leaking any plaintext prefix
    (fixing Zen zen_shield/filters/secrets.py:145 20-char leak & _is_test_value bypass).
    """
    out = str(text or "")
    findings: list[dict[str, str]] = []
    for label, pat in SECRET_HYGIENE_PATTERNS:
        def _repl(m: re.Match[str], lbl: str = label) -> str:
            raw = m.group(0)
            tag = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
            findings.append({"pattern": lbl, "correlation_tag": tag})
            return f"[REDACTED_{tag}_{lbl}]"
        out = pat.sub(_repl, out)
    return out, findings


def audit_secrets_hygiene(artifacts: dict[str, str]) -> dict[str, Any]:
    """
    Audits named outputs (dashboard_response, evidence_export, error_message, debug_log, html_report,
    backup_manifest) to verify zero raw credentials/keys leak. Returns pattern counts & tags ONLY (zero raw secrets).
    """
    per_surface: dict[str, Any] = {}
    total_hits = 0
    for name, content in artifacts.items():
        _, hits = redact_text_with_hash_tag(str(content or ""))
        total_hits += len(hits)
        per_surface[name] = {"clean": len(hits) == 0, "leaks_detected": len(hits), "patterns": sorted({h["pattern"] for h in hits})}
    return {
        "all_clean": total_hits == 0,
        "total_leaks_detected": total_hits,
        "surfaces_checked": len(artifacts),
        "per_surface": per_surface,
        "checked_at_utc": _utc_now(),
    }


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def compute_totp_code(secret_b32: str, *, for_time: int | None = None, step: int = 30, digits: int = 6) -> str:
    """Pure-stdlib RFC 6238 TOTP (adapted cleanly from Zen auth/mfa.py:MFAHandler concept, MIT)."""
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode((secret_b32 + pad).upper(), casefold=True)
    counter = int((time.time() if for_time is None else for_time) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)


def verify_totp_code(secret_b32: str, code: str, *, for_time: int | None = None, window: int = 1) -> bool:
    t = int(time.time() if for_time is None else for_time)
    c = str(code or "").strip()
    if not c.isdigit():
        return False
    for delta in range(-window, window + 1):
        expected = compute_totp_code(secret_b32, for_time=t + delta * 30)
        if hmac.compare_digest(expected, c):
            return True
    return False


class LocalEncryptedSecretStore:
    """
    PBKDF2HMAC(480k, SHA-256) + Fernet `0o600` encrypted local secret store.
    Adapted concept from Zen core/secure_config.py (MIT), FIXING Zen's silent key-loss bug
    by failing closed whenever master_passphrase is empty or missing.
    """

    def __init__(self, store_path: Path, master_passphrase: str) -> None:
        if not master_passphrase or len(master_passphrase) < 12:
            raise ValueError("Master passphrase >= 12 chars required (fail-closed; no silent ephemeral key generation)")
        self.store_path = Path(store_path)
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        self._passphrase_bytes = master_passphrase.encode("utf-8")

    @staticmethod
    def _derive_fernet(passphrase_bytes: bytes, salt: bytes) -> Fernet:
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480_000)
        key = base64.urlsafe_b64encode(kdf.derive(passphrase_bytes))
        return Fernet(key)

    def save_secrets(self, secrets_map: dict[str, str]) -> dict[str, Any]:
        salt = secrets.token_bytes(16)
        f = self._derive_fernet(self._passphrase_bytes, salt)
        ciphertext = f.encrypt(_canonical_json_bytes(secrets_map)).decode("ascii")
        envelope = {
            "schema_version": "6.5.0",
            "kdf": "PBKDF2HMAC-SHA256-480000",
            "cipher": "Fernet-AES128-CBC-HMAC-SHA256",
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "ciphertext": ciphertext,
            "updated_at_utc": _utc_now(),
        }
        tmp = self.store_path.with_suffix(".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (json.dumps(envelope, indent=2) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, self.store_path)
        return {"ok": True, "keys_stored": len(secrets_map), "mode_octal": oct(self.store_path.stat().st_mode & 0o777)}

    def load_secrets(self) -> dict[str, str]:
        if not self.store_path.is_file():
            return {}
        env = json.loads(self.store_path.read_text(encoding="utf-8"))
        salt = base64.b64decode(env["salt_b64"].encode("ascii"))
        f = self._derive_fernet(self._passphrase_bytes, salt)
        try:
            plain = f.decrypt(env["ciphertext"].encode("ascii"))
        except InvalidToken as exc:
            raise PermissionError("Secret store decryption failed (invalid passphrase or tampered envelope)") from exc
        return json.loads(plain.decode("utf-8"))


class EnterpriseAuditLedger:
    """
    Append-only, hash-chained, Ed25519-signed SQLite WAL audit ledger with mathematically exact
    chain verification (fixing all 5 broken Zen audit loggers) and archive-threshold signaling
    (append-only events are never silently deleted; verify_chain() surfaces archive_recommended
    when events_checked >= max_events).
    """

    def __init__(self, db_path: Path, key_manager: Ed25519KeyManager, *, max_events: int = 50_000) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.key_manager = key_manager
        self.max_events = max(100, int(max_events))
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=15.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA busy_timeout=15000")
        return con

    def _init_schema(self) -> None:
        con = self._connect()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS enterprise_audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    project_id TEXT NOT NULL DEFAULT '',
                    resource TEXT NOT NULL DEFAULT '',
                    outcome TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    prev_event_sha256 TEXT NOT NULL,
                    event_sha256 TEXT NOT NULL,
                    signature_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_proj ON enterprise_audit_events(project_id, seq);
                CREATE INDEX IF NOT EXISTS idx_audit_type ON enterprise_audit_events(event_type, seq);
                """
            )
            con.commit()
        finally:
            con.close()

    def record_event(
        self,
        *,
        event_type: str,
        actor_id: str,
        actor_role: str,
        outcome: str,
        project_id: str = "",
        resource: str = "",
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        # Sanitize CRLF/ANSI & redact any accidental secret values before persistence
        raw_detail = json.dumps(detail or {}, sort_keys=True, default=str)
        red_detail, _ = redact_text_with_hash_tag(raw_detail)
        safe_type = sanitize_log_value(event_type, 128)
        safe_actor = sanitize_log_value(actor_id, 128)
        safe_role = sanitize_log_value(actor_role, 64)
        safe_proj = sanitize_log_value(project_id, 64)
        safe_res = sanitize_log_value(resource, 256)
        safe_out = sanitize_log_value(outcome, 64)

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT event_sha256 FROM enterprise_audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_sha = str(row["event_sha256"]) if row else ("0" * 64)
            event_id = f"AUD-{secrets.token_hex(6).upper()}"
            ts = _utc_now()
            canonical_obj = {
                "event_id": event_id,
                "event_type": safe_type,
                "actor_id": safe_actor,
                "actor_role": safe_role,
                "project_id": safe_proj,
                "resource": safe_res,
                "outcome": safe_out,
                "detail_json": red_detail,
                "created_at_utc": ts,
                "prev_event_sha256": prev_sha,
            }
            payload_bytes = _canonical_json_bytes(canonical_obj)
            ev_sha = _sha256_bytes(payload_bytes)
            sig = self.key_manager.sign_bytes(payload_bytes, operator=safe_actor)
            con.execute(
                """INSERT INTO enterprise_audit_events
                   (event_id, event_type, actor_id, actor_role, project_id, resource, outcome,
                    detail_json, created_at_utc, prev_event_sha256, event_sha256, signature_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    event_id, safe_type, safe_actor, safe_role, safe_proj, safe_res, safe_out,
                    red_detail, ts, prev_sha, ev_sha, _canonical_json_bytes(sig).decode("utf-8"),
                ),
            )
            con.commit()
            return {**canonical_obj, "event_sha256": ev_sha, "signature": sig}
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def verify_chain(self, *, verify_signatures: bool = True) -> dict[str, Any]:
        con = self._connect()
        try:
            rows = con.execute("SELECT * FROM enterprise_audit_events ORDER BY seq ASC").fetchall()
        finally:
            con.close()
        if not rows:
            return {
                "valid": True,
                "events_checked": 0,
                "errors": [],
                "retention_policy": "append_only_archive_threshold",
                "max_events_threshold": self.max_events,
                "archive_recommended": False,
            }
        expected_prev = "0" * 64
        errors: list[str] = []
        for r in rows:
            if str(r["prev_event_sha256"]) != expected_prev:
                errors.append(f"seq_{r['seq']}_prev_hash_mismatch")
            canonical_obj = {
                "event_id": r["event_id"],
                "event_type": r["event_type"],
                "actor_id": r["actor_id"],
                "actor_role": r["actor_role"],
                "project_id": r["project_id"],
                "resource": r["resource"],
                "outcome": r["outcome"],
                "detail_json": r["detail_json"],
                "created_at_utc": r["created_at_utc"],
                "prev_event_sha256": r["prev_event_sha256"],
            }
            payload_bytes = _canonical_json_bytes(canonical_obj)
            if _sha256_bytes(payload_bytes) != str(r["event_sha256"]):
                errors.append(f"seq_{r['seq']}_event_hash_tampered")
            if verify_signatures:
                sig = json.loads(r["signature_json"])
                v = self.key_manager.verify_bytes(payload_bytes, sig)
                if not v["signature_valid"]:
                    errors.append(f"seq_{r['seq']}_sig_invalid:{','.join(v['failure_reasons'])}")
            expected_prev = str(r["event_sha256"])
        return {
            "valid": len(errors) == 0,
            "events_checked": len(rows),
            "head_sha256": expected_prev,
            "errors": errors,
            "retention_policy": "append_only_archive_threshold",
            "max_events_threshold": self.max_events,
            "archive_recommended": len(rows) >= self.max_events,
        }

    def list_events(self, *, project_id: str = "", limit: int = 50, offset: int = 0) -> dict[str, Any]:
        lim = max(1, min(200, int(limit)))
        off = max(0, int(offset))
        con = self._connect()
        try:
            if project_id:
                total = con.execute("SELECT COUNT(*) FROM enterprise_audit_events WHERE project_id=?", (project_id,)).fetchone()[0]
                rows = con.execute(
                    "SELECT * FROM enterprise_audit_events WHERE project_id=? ORDER BY seq DESC LIMIT ? OFFSET ?",
                    (project_id, lim, off),
                ).fetchall()
            else:
                total = con.execute("SELECT COUNT(*) FROM enterprise_audit_events").fetchone()[0]
                rows = con.execute(
                    "SELECT * FROM enterprise_audit_events ORDER BY seq DESC LIMIT ? OFFSET ?",
                    (lim, off),
                ).fetchall()
        finally:
            con.close()
        return {
            "total": int(total),
            "limit": lim,
            "offset": off,
            "items": [dict(r) for r in rows],
        }


class EnterpriseRBACManager:
    """
    Python 3.14-native SQLite RBAC & session manager:
      - scrypt password hashing (zero passlib dependency)
      - 6 least-privilege roles with project-level isolation
      - SHA-256 hashed revocable session tokens with TTL expiration
      - Full audit logging of authentication, authorization denials, and admin actions
    """

    def __init__(self, db_path: Path, audit_ledger: EnterpriseAuditLedger) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.audit = audit_ledger
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=15.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA busy_timeout=15000")
        return con

    def _init_schema(self) -> None:
        con = self._connect()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS rbac_users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL,
                    password_salt_hex TEXT NOT NULL,
                    password_hash_hex TEXT NOT NULL,
                    allowed_projects_json TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at_utc TEXT NOT NULL,
                    created_by TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS rbac_sessions (
                    session_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    token_sha256 TEXT NOT NULL UNIQUE,
                    issued_at_epoch REAL NOT NULL,
                    expires_at_epoch REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at_utc TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY(user_id) REFERENCES rbac_users(user_id)
                );
                CREATE INDEX IF NOT EXISTS idx_rbac_tok ON rbac_sessions(token_sha256);
                """
            )
            con.commit()
        finally:
            con.close()

    @staticmethod
    def _hash_password(password: str, salt: bytes) -> str:
        return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32).hex()

    def create_user(
        self,
        *,
        username: str,
        password: str,
        role: str,
        allowed_projects: list[str] | None = None,
        created_by: str = "bootstrap",
    ) -> dict[str, Any]:
        if role not in VALID_ROLES:
            raise ValueError(f"Invalid role: {role}. Must be one of {sorted(VALID_ROLES)}")
        if len(password) < 10:
            raise ValueError("Password must be at least 10 characters")
        uid = f"USR-{secrets.token_hex(5).upper()}"
        salt = secrets.token_bytes(16)
        pw_hash = self._hash_password(password, salt)
        raw_projs = allowed_projects if allowed_projects is not None else ["*"]
        projs = sorted({str(p) for p in raw_projs if str(p).strip()})
        ts = _utc_now()
        con = self._connect()
        try:
            con.execute(
                """INSERT INTO rbac_users
                   (user_id, username, role, password_salt_hex, password_hash_hex, allowed_projects_json, active, created_at_utc, created_by)
                   VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)""",
                (uid, username, role, salt.hex(), pw_hash, json.dumps(projs), ts, created_by),
            )
            con.commit()
        finally:
            con.close()
        self.audit.record_event(
            event_type="rbac.user.created",
            actor_id=created_by,
            actor_role="owner" if created_by == "bootstrap" else "administrator",
            outcome="ALLOWED",
            resource=f"user:{username}",
            detail={"user_id": uid, "role": role, "allowed_projects": projs},
        )
        return {"user_id": uid, "username": username, "role": role, "allowed_projects": projs}

    def authenticate(self, username: str, password: str, *, ttl_seconds: int = 3600) -> dict[str, Any]:
        con = self._connect()
        try:
            row = con.execute("SELECT * FROM rbac_users WHERE username=?", (username,)).fetchone()
        finally:
            con.close()
        if not row or int(row["active"]) != 1:
            self.audit.record_event(
                event_type="auth.login", actor_id=username, actor_role="unknown", outcome="DENIED", detail={"reason": "invalid_or_inactive_user"}
            )
            return {"ok": False, "status_code": 401, "error": "invalid_credentials"}
        calc = self._hash_password(password, bytes.fromhex(row["password_salt_hex"]))
        if not hmac.compare_digest(calc, str(row["password_hash_hex"])):
            self.audit.record_event(
                event_type="auth.login", actor_id=str(row["user_id"]), actor_role=str(row["role"]), outcome="DENIED", detail={"reason": "password_mismatch"}
            )
            return {"ok": False, "status_code": 401, "error": "invalid_credentials"}

        raw_token = "strix_ses_" + secrets.token_urlsafe(32)
        tok_sha = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        sid = f"SES-{secrets.token_hex(6).upper()}"
        now_ep = time.time()
        exp_ep = now_ep + max(1, int(ttl_seconds))
        con = self._connect()
        try:
            con.execute(
                "INSERT INTO rbac_sessions (session_id, user_id, token_sha256, issued_at_epoch, expires_at_epoch, revoked) VALUES (?, ?, ?, ?, ?, 0)",
                (sid, row["user_id"], tok_sha, now_ep, exp_ep),
            )
            con.commit()
        finally:
            con.close()
        self.audit.record_event(
            event_type="auth.login", actor_id=str(row["user_id"]), actor_role=str(row["role"]), outcome="ALLOWED", detail={"session_id": sid, "ttl_seconds": ttl_seconds}
        )
        return {
            "ok": True,
            "status_code": 200,
            "session_id": sid,
            "user_id": row["user_id"],
            "username": row["username"],
            "role": row["role"],
            "token": raw_token,
            "expires_at_epoch": exp_ep,
        }

    def revoke_session(self, session_id: str, *, actor_id: str, actor_role: str) -> dict[str, Any]:
        con = self._connect()
        try:
            cur = con.execute(
                "UPDATE rbac_sessions SET revoked=1, revoked_at_utc=? WHERE session_id=?",
                (_utc_now(), session_id),
            )
            con.commit()
            updated = cur.rowcount
        finally:
            con.close()
        self.audit.record_event(
            event_type="auth.session.revoked", actor_id=actor_id, actor_role=actor_role, outcome="ALLOWED" if updated else "NOT_FOUND", resource=f"session:{session_id}"
        )
        return {"ok": updated > 0, "session_id": session_id, "revoked": updated > 0}

    def authorize(
        self,
        token: str,
        permission: str,
        *,
        project_id: str = "",
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        """Fail-closed RBAC + session expiration + revocation + project-level isolation check."""
        if not token:
            return {"allowed": False, "status_code": 401, "reason": "missing_session_token"}
        tok_sha = hashlib.sha256(token.encode("utf-8")).hexdigest()
        con = self._connect()
        try:
            row = con.execute(
                """SELECT s.session_id, s.expires_at_epoch, s.revoked, u.user_id, u.username, u.role, u.allowed_projects_json, u.active
                   FROM rbac_sessions s JOIN rbac_users u ON s.user_id = u.user_id
                   WHERE s.token_sha256=?""",
                (tok_sha,),
            ).fetchone()
        finally:
            con.close()
        if not row:
            return {"allowed": False, "status_code": 401, "reason": "unknown_session_token"}
        if int(row["active"]) != 1:
            return {"allowed": False, "status_code": 401, "reason": "user_inactive"}
        if int(row["revoked"]) == 1:
            self.audit.record_event(
                event_type="rbac.authorize", actor_id=str(row["user_id"]), actor_role=str(row["role"]),
                project_id=project_id, resource=permission, outcome="DENIED", detail={"reason": "session_revoked"}
            )
            return {"allowed": False, "status_code": 401, "reason": "session_revoked"}
        cur_t = time.time() if now_epoch is None else now_epoch
        if cur_t >= float(row["expires_at_epoch"]):
            self.audit.record_event(
                event_type="rbac.authorize", actor_id=str(row["user_id"]), actor_role=str(row["role"]),
                project_id=project_id, resource=permission, outcome="DENIED", detail={"reason": "session_expired"}
            )
            return {"allowed": False, "status_code": 401, "reason": "session_expired"}

        role = str(row["role"])
        perms = ROLE_PERMISSIONS.get(role, frozenset())
        if permission not in perms:
            self.audit.record_event(
                event_type="rbac.authorize", actor_id=str(row["user_id"]), actor_role=role,
                project_id=project_id, resource=permission, outcome="DENIED", detail={"reason": "insufficient_role_permission"}
            )
            return {"allowed": False, "status_code": 403, "reason": "insufficient_role_permission", "role": role}

        allowed_projs = set(json.loads(row["allowed_projects_json"] or "[]"))
        if project_id and "*" not in allowed_projs and project_id not in allowed_projs:
            self.audit.record_event(
                event_type="rbac.authorize", actor_id=str(row["user_id"]), actor_role=role,
                project_id=project_id, resource=permission, outcome="DENIED", detail={"reason": "project_scope_denied"}
            )
            return {"allowed": False, "status_code": 403, "reason": "project_scope_denied", "role": role}

        return {
            "allowed": True,
            "status_code": 200,
            "user_id": row["user_id"],
            "username": row["username"],
            "role": role,
            "session_id": row["session_id"],
        }
