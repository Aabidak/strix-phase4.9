#!/usr/bin/env python3
"""
Persistent 10-Store SQLite WAL Intelligence Memory (`intelligence/persistent_memory.py`).

Implements 10 distinct intelligence tables plus crash-resumable `execution_checkpoints`:
  1. challenge_metadata
  2. technical_observations
  3. artifact_hashes
  4. verified_results          (stores `flag_sha256` ONLY — zero plaintext flag replay!)
  5. failed_hypotheses
  6. specialist_performance
  7. model_performance
  8. tool_availability
  9. educational_knowledge
 10. benchmark_history
  + execution_checkpoints
"""
from __future__ import annotations

import datetime
import json
import re
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from strix_paths import get_strix_home

from .flag_validator import is_sha256_hex

INTELLIGENCE_STORE_TABLES: tuple[str, ...] = (
    "challenge_metadata",
    "technical_observations",
    "artifact_hashes",
    "verified_results",
    "failed_hypotheses",
    "specialist_performance",
    "model_performance",
    "tool_availability",
    "educational_knowledge",
    "benchmark_history",
)

ALL_MEMORY_TABLES: tuple[str, ...] = INTELLIGENCE_STORE_TABLES + ("execution_checkpoints",)

_FLAG_LIKE_RE = re.compile(
    r"\b(?:flag|CTF|FLAG|picoCTF|HTB|THM|DUCTF|CSAW|UIUCTF|SECCON)\{[^}\r\n]{2,128}\}"
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _scrub_flags(text: str) -> str:
    if not text:
        return ""
    return _FLAG_LIKE_RE.sub("[FLAG_REDACTED]", str(text))


def _sanitize_json_payload(obj: Any) -> str:
    raw = json.dumps(obj if obj is not None else {}, sort_keys=True, default=str)
    return _scrub_flags(raw)


def _default_db_path() -> Path:
    return get_strix_home() / "data" / "ctf_intelligence.db"


class CTFIntelligenceMemoryDB:
    """Thread-safe SQLite WAL persistent intelligence database with 10 separate stores."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path).expanduser().resolve() if db_path else _default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._closed = False
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self._closed:
            raise RuntimeError("CTFIntelligenceMemoryDB is closed.")
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            yield conn
        finally:
            conn.close()

    def close(self) -> None:
        with self._lock:
            self._closed = True

    def __enter__(self) -> "CTFIntelligenceMemoryDB":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _init_schema(self) -> None:
        stmts = (
            """
            CREATE TABLE IF NOT EXISTS challenge_metadata (
                challenge_id TEXT PRIMARY KEY,
                competition_id TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT '',
                difficulty_estimate TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'NOT_TESTED',
                content_hash TEXT NOT NULL DEFAULT '',
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS technical_observations (
                obs_id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id TEXT NOT NULL,
                source TEXT NOT NULL,
                kind TEXT NOT NULL,
                summary TEXT NOT NULL,
                content_hash TEXT NOT NULL DEFAULT '',
                confidence REAL NOT NULL DEFAULT 0.5,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS artifact_hashes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id TEXT NOT NULL,
                artifact_name TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL DEFAULT 0,
                media_type TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                UNIQUE(challenge_id, sha256)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS verified_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id TEXT NOT NULL,
                flag_sha256 TEXT NOT NULL,
                verdict TEXT NOT NULL,
                proposer_specialist_id TEXT NOT NULL,
                verifier_specialist_id TEXT NOT NULL,
                verification_strategy TEXT NOT NULL DEFAULT '',
                confidence REAL NOT NULL DEFAULT 0.0,
                notes TEXT NOT NULL DEFAULT '',
                verified_at TEXT NOT NULL,
                UNIQUE(challenge_id, flag_sha256)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS failed_hypotheses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id TEXT NOT NULL,
                hypothesis_id TEXT NOT NULL,
                strategy TEXT NOT NULL DEFAULT '',
                statement TEXT NOT NULL,
                failure_reason TEXT NOT NULL,
                failure_class TEXT NOT NULL DEFAULT 'unknown',
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS specialist_performance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                specialist_id TEXT NOT NULL,
                challenge_id TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL DEFAULT '',
                outcome TEXT NOT NULL,
                latency_ms REAL NOT NULL DEFAULT 0.0,
                confidence REAL NOT NULL DEFAULT 0.0,
                recorded_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS model_performance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                profile TEXT NOT NULL DEFAULT '',
                challenge_id TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL DEFAULT '',
                outcome TEXT NOT NULL,
                latency_ms REAL NOT NULL DEFAULT 0.0,
                cost_usd REAL NOT NULL DEFAULT 0.0,
                recorded_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS tool_availability (
                tool_name TEXT PRIMARY KEY,
                available INTEGER NOT NULL DEFAULT 0,
                version TEXT NOT NULL DEFAULT '',
                path TEXT NOT NULL DEFAULT '',
                category TEXT NOT NULL DEFAULT '',
                checked_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS educational_knowledge (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                topic TEXT NOT NULL,
                summary TEXT NOT NULL,
                indicators_json TEXT NOT NULL DEFAULT '[]',
                techniques_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL,
                UNIQUE(category, topic)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS benchmark_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                suite_name TEXT NOT NULL,
                run_id TEXT NOT NULL,
                total_challenges INTEGER NOT NULL DEFAULT 0,
                verified_count INTEGER NOT NULL DEFAULT 0,
                candidate_count INTEGER NOT NULL DEFAULT 0,
                invalid_count INTEGER NOT NULL DEFAULT 0,
                unresolved_count INTEGER NOT NULL DEFAULT 0,
                elapsed_ms REAL NOT NULL DEFAULT 0.0,
                metrics_json TEXT NOT NULL DEFAULT '{}',
                recorded_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS execution_checkpoints (
                scope_id TEXT NOT NULL,
                challenge_id TEXT NOT NULL,
                stage TEXT NOT NULL,
                status TEXT NOT NULL,
                state_json TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT NOT NULL,
                PRIMARY KEY (scope_id, challenge_id)
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_obs_chal ON technical_observations(challenge_id)",
            "CREATE INDEX IF NOT EXISTS idx_art_sha ON artifact_hashes(sha256)",
            "CREATE INDEX IF NOT EXISTS idx_ver_sha ON verified_results(flag_sha256)",
            "CREATE INDEX IF NOT EXISTS idx_hyp_chal ON failed_hypotheses(challenge_id)",
            "CREATE INDEX IF NOT EXISTS idx_ckpt_scope ON execution_checkpoints(scope_id, status)",
        )
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN")
            try:
                for sql in stmts:
                    conn.execute(sql)
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_tables(self) -> list[str]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            return [str(r["name"]) for r in rows]

    def integrity_check(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            chk = conn.execute("PRAGMA integrity_check").fetchall()
            mode = conn.execute("PRAGMA journal_mode").fetchone()
            busy = conn.execute("PRAGMA busy_timeout").fetchone()
            tables = self.list_tables()
            results = [str(r[0]) for r in chk]
            ok = results == ["ok"] and all(t in tables for t in ALL_MEMORY_TABLES)
            return {
                "ok": ok,
                "result": results[0] if results else "unknown",
                "details": results,
                "wal_mode": str(mode[0]).lower() if mode else "",
                "busy_timeout_ms": int(busy[0]) if busy else 0,
                "tables": tables,
                "missing_tables": [t for t in ALL_MEMORY_TABLES if t not in tables],
            }

    def get_store_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        with self._lock, self._connect() as conn:
            for tbl in ALL_MEMORY_TABLES:
                row = conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()
                counts[tbl] = int(row["cnt"]) if row else 0
        return counts

    # --- 1. challenge_metadata ---
    def upsert_challenge_metadata(
        self,
        *,
        challenge_id: str,
        title: str,
        competition_id: str = "",
        category: str = "",
        difficulty_estimate: str = "",
        status: str = "NOT_TESTED",
        content_hash: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        now = _utc_now()
        meta_json = _sanitize_json_payload(metadata)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO challenge_metadata
                  (challenge_id, competition_id, title, category, difficulty_estimate, status, content_hash, metadata_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(challenge_id) DO UPDATE SET
                  competition_id=excluded.competition_id,
                  title=excluded.title,
                  category=excluded.category,
                  difficulty_estimate=excluded.difficulty_estimate,
                  status=excluded.status,
                  content_hash=excluded.content_hash,
                  metadata_json=excluded.metadata_json,
                  updated_at=excluded.updated_at
                """,
                (challenge_id, competition_id, _scrub_flags(title), category, difficulty_estimate, status, content_hash, meta_json, now, now),
            )

    def get_challenge_metadata(self, challenge_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM challenge_metadata WHERE challenge_id = ?", (challenge_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
            return d

    def list_challenges(self, *, competition_id: str = "", limit: int = 500) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if competition_id:
                rows = conn.execute(
                    "SELECT * FROM challenge_metadata WHERE competition_id = ? ORDER BY updated_at DESC LIMIT ?",
                    (competition_id, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM challenge_metadata ORDER BY updated_at DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
                out.append(d)
            return out

    # --- 2. technical_observations ---
    def record_observation(
        self,
        *,
        challenge_id: str,
        source: str,
        kind: str,
        summary: str,
        content_hash: str = "",
        confidence: float = 0.5,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO technical_observations
                  (challenge_id, source, kind, summary, content_hash, confidence, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (challenge_id, source, kind, _scrub_flags(summary), content_hash, float(confidence), _sanitize_json_payload(metadata), _utc_now()),
            )
            return int(cur.lastrowid or 0)

    def get_observations(self, challenge_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM technical_observations WHERE challenge_id = ? ORDER BY obs_id ASC LIMIT ?",
                (challenge_id, int(limit)),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
                out.append(d)
            return out

    # --- 3. artifact_hashes ---
    def record_artifact_hash(
        self,
        *,
        challenge_id: str,
        artifact_name: str,
        sha256: str,
        size_bytes: int = 0,
        media_type: str = "",
    ) -> None:
        digest = str(sha256 or "").strip().lower()
        if not is_sha256_hex(digest):
            raise ValueError("artifact sha256 must be a 64-character hex digest.")
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO artifact_hashes
                  (challenge_id, artifact_name, sha256, size_bytes, media_type, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (challenge_id, artifact_name, digest, int(size_bytes), media_type, _utc_now()),
            )

    def get_artifact_hashes(self, challenge_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM artifact_hashes WHERE challenge_id = ? ORDER BY id ASC",
                (challenge_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def find_challenge_by_artifact_hash(self, sha256: str) -> list[str]:
        digest = str(sha256 or "").strip().lower()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT challenge_id FROM artifact_hashes WHERE sha256 = ?",
                (digest,),
            ).fetchall()
            return [str(r["challenge_id"]) for r in rows]

    # --- 4. verified_results (SHA-256 only, zero plaintext flags!) ---
    def record_verified_result(
        self,
        *,
        challenge_id: str,
        flag_sha256: str,
        verdict: str,
        proposer_specialist_id: str,
        verifier_specialist_id: str,
        verification_strategy: str = "",
        confidence: float = 0.0,
        notes: str = "",
    ) -> None:
        digest = str(flag_sha256 or "").strip().lower()
        if not is_sha256_hex(digest):
            raise ValueError("verified_results stores flag_sha256 digests only; plaintext flags are strictly rejected.")
        v_up = str(verdict or "").strip().upper()
        if v_up == "VERIFIED" and str(proposer_specialist_id).strip().upper() == str(verifier_specialist_id).strip().upper():
            raise ValueError("Cannot persist self-approved VERIFIED result (proposer_specialist_id == verifier_specialist_id).")
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO verified_results
                  (challenge_id, flag_sha256, verdict, proposer_specialist_id, verifier_specialist_id,
                   verification_strategy, confidence, notes, verified_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(challenge_id, flag_sha256) DO UPDATE SET
                  verdict=excluded.verdict,
                  verifier_specialist_id=excluded.verifier_specialist_id,
                  verification_strategy=excluded.verification_strategy,
                  confidence=excluded.confidence,
                  notes=excluded.notes,
                  verified_at=excluded.verified_at
                """,
                (
                    challenge_id,
                    digest,
                    v_up,
                    proposer_specialist_id,
                    verifier_specialist_id,
                    verification_strategy,
                    float(confidence),
                    _scrub_flags(notes),
                    _utc_now(),
                ),
            )

    def get_verified_results(self, challenge_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if challenge_id:
                rows = conn.execute(
                    "SELECT * FROM verified_results WHERE challenge_id = ? ORDER BY id ASC",
                    (challenge_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM verified_results ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def check_flag_replay_blocked(self, flag_sha256: str, challenge_id: str) -> tuple[bool, str]:
        """
        Block cross-challenge replay of a previously verified flag digest.
        Never exposes or returns any stored flag for reuse.
        """
        digest = str(flag_sha256 or "").strip().lower()
        if not is_sha256_hex(digest):
            return False, ""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT challenge_id FROM verified_results WHERE flag_sha256 = ? AND verdict = 'VERIFIED' AND challenge_id != ? LIMIT 1",
                (digest, challenge_id),
            ).fetchone()
            if row:
                return True, f"Rejected cross-challenge flag replay: digest already verified on challenge '{row['challenge_id']}'."
            return False, ""

    # --- 5. failed_hypotheses ---
    def record_failed_hypothesis(
        self,
        *,
        challenge_id: str,
        hypothesis_id: str,
        statement: str,
        failure_reason: str,
        strategy: str = "",
        failure_class: str = "unknown",
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO failed_hypotheses
                  (challenge_id, hypothesis_id, strategy, statement, failure_reason, failure_class, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (challenge_id, hypothesis_id, strategy, _scrub_flags(statement), _scrub_flags(failure_reason), failure_class, _utc_now()),
            )
            return int(cur.lastrowid or 0)

    def get_failed_hypotheses(self, challenge_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM failed_hypotheses WHERE challenge_id = ? ORDER BY id ASC",
                (challenge_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- 6. specialist_performance ---
    def record_specialist_performance(
        self,
        *,
        specialist_id: str,
        outcome: str,
        challenge_id: str = "",
        category: str = "",
        latency_ms: float = 0.0,
        confidence: float = 0.0,
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO specialist_performance
                  (specialist_id, challenge_id, category, outcome, latency_ms, confidence, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (specialist_id, challenge_id, category, outcome, float(latency_ms), float(confidence), _utc_now()),
            )
            return int(cur.lastrowid or 0)

    def get_specialist_stats(self, specialist_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if specialist_id:
                rows = conn.execute(
                    """
                    SELECT specialist_id, COUNT(*) AS total_runs,
                           SUM(CASE WHEN UPPER(outcome) IN ('VERIFIED','SUCCESS','COMPLETED') THEN 1 ELSE 0 END) AS successes,
                           AVG(latency_ms) AS avg_latency_ms,
                           AVG(confidence) AS avg_confidence
                    FROM specialist_performance WHERE specialist_id = ? GROUP BY specialist_id
                    """,
                    (specialist_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT specialist_id, COUNT(*) AS total_runs,
                           SUM(CASE WHEN UPPER(outcome) IN ('VERIFIED','SUCCESS','COMPLETED') THEN 1 ELSE 0 END) AS successes,
                           AVG(latency_ms) AS avg_latency_ms,
                           AVG(confidence) AS avg_confidence
                    FROM specialist_performance GROUP BY specialist_id ORDER BY specialist_id
                    """
                ).fetchall()
            return [dict(r) for r in rows]

    # --- 7. model_performance ---
    def record_model_performance(
        self,
        *,
        provider: str,
        model: str,
        outcome: str,
        profile: str = "",
        challenge_id: str = "",
        category: str = "",
        latency_ms: float = 0.0,
        cost_usd: float = 0.0,
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO model_performance
                  (provider, model, profile, challenge_id, category, outcome, latency_ms, cost_usd, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (provider, model, profile, challenge_id, category, outcome, float(latency_ms), float(cost_usd), _utc_now()),
            )
            return int(cur.lastrowid or 0)

    def get_model_stats(self, model: str | None = None) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if model:
                rows = conn.execute(
                    """
                    SELECT provider, model, COUNT(*) AS total_runs,
                           SUM(CASE WHEN UPPER(outcome) IN ('VERIFIED','SUCCESS','OK') THEN 1 ELSE 0 END) AS successes,
                           AVG(latency_ms) AS avg_latency_ms,
                           SUM(cost_usd) AS total_cost_usd
                    FROM model_performance WHERE model = ? GROUP BY provider, model
                    """,
                    (model,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT provider, model, COUNT(*) AS total_runs,
                           SUM(CASE WHEN UPPER(outcome) IN ('VERIFIED','SUCCESS','OK') THEN 1 ELSE 0 END) AS successes,
                           AVG(latency_ms) AS avg_latency_ms,
                           SUM(cost_usd) AS total_cost_usd
                    FROM model_performance GROUP BY provider, model ORDER BY provider, model
                    """
                ).fetchall()
            return [dict(r) for r in rows]

    # --- 8. tool_availability ---
    def record_tool_availability(
        self,
        *,
        tool_name: str,
        available: bool,
        version: str = "",
        path: str = "",
        category: str = "",
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tool_availability (tool_name, available, version, path, category, checked_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(tool_name) DO UPDATE SET
                  available=excluded.available,
                  version=excluded.version,
                  path=excluded.path,
                  category=excluded.category,
                  checked_at=excluded.checked_at
                """,
                (tool_name, 1 if available else 0, version, path, category, _utc_now()),
            )

    def get_tool_availability(self, tool_name: str | None = None) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if tool_name:
                rows = conn.execute("SELECT * FROM tool_availability WHERE tool_name = ?", (tool_name,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM tool_availability ORDER BY tool_name").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["available"] = bool(d["available"])
                out.append(d)
            return out

    # --- 9. educational_knowledge (sanitized, zero flags!) ---
    def record_educational_knowledge(
        self,
        *,
        category: str,
        topic: str,
        summary: str,
        indicators: list[str] | None = None,
        techniques: list[str] | None = None,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO educational_knowledge
                  (category, topic, summary, indicators_json, techniques_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(category, topic) DO UPDATE SET
                  summary=excluded.summary,
                  indicators_json=excluded.indicators_json,
                  techniques_json=excluded.techniques_json,
                  updated_at=excluded.updated_at
                """,
                (
                    category.strip().lower(),
                    _scrub_flags(topic),
                    _scrub_flags(summary),
                    _sanitize_json_payload(indicators or []),
                    _sanitize_json_payload(techniques or []),
                    _utc_now(),
                ),
            )

    def query_educational_knowledge(
        self,
        *,
        category: str = "",
        query: str = "",
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            clauses: list[str] = []
            params: list[Any] = []
            if category:
                clauses.append("category = ?")
                params.append(category.strip().lower())
            if query:
                q_like = f"%{query.strip()}%"
                clauses.append("(topic LIKE ? OR summary LIKE ? OR indicators_json LIKE ? OR techniques_json LIKE ?)")
                params.extend([q_like, q_like, q_like, q_like])
            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(max(1, min(100, int(limit))))
            rows = conn.execute(
                f"SELECT * FROM educational_knowledge {where_sql} ORDER BY updated_at DESC LIMIT ?",
                params,
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["indicators"] = json.loads(d.pop("indicators_json") or "[]")
                d["techniques"] = json.loads(d.pop("techniques_json") or "[]")
                out.append(d)
            return out

    # --- 10. benchmark_history ---
    def record_benchmark_history(
        self,
        *,
        suite_name: str,
        run_id: str,
        total_challenges: int,
        verified_count: int = 0,
        candidate_count: int = 0,
        invalid_count: int = 0,
        unresolved_count: int = 0,
        elapsed_ms: float = 0.0,
        metrics: dict[str, Any] | None = None,
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO benchmark_history
                  (suite_name, run_id, total_challenges, verified_count, candidate_count,
                   invalid_count, unresolved_count, elapsed_ms, metrics_json, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    suite_name,
                    run_id,
                    int(total_challenges),
                    int(verified_count),
                    int(candidate_count),
                    int(invalid_count),
                    int(unresolved_count),
                    float(elapsed_ms),
                    _sanitize_json_payload(metrics),
                    _utc_now(),
                ),
            )
            return int(cur.lastrowid or 0)

    def get_benchmark_history(self, *, suite_name: str = "", limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if suite_name:
                rows = conn.execute(
                    "SELECT * FROM benchmark_history WHERE suite_name = ? ORDER BY id DESC LIMIT ?",
                    (suite_name, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM benchmark_history ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["metrics"] = json.loads(d.pop("metrics_json") or "{}")
                out.append(d)
            return out

    # --- Crash-resumable execution checkpoints ---
    def save_checkpoint(
        self,
        *,
        scope_id: str,
        challenge_id: str,
        stage: str,
        status: str,
        state: dict[str, Any] | None = None,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO execution_checkpoints (scope_id, challenge_id, stage, status, state_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(scope_id, challenge_id) DO UPDATE SET
                  stage=excluded.stage,
                  status=excluded.status,
                  state_json=excluded.state_json,
                  updated_at=excluded.updated_at
                """,
                (scope_id, challenge_id, stage, status.upper(), _sanitize_json_payload(state), _utc_now()),
            )

    def load_checkpoint(self, scope_id: str, challenge_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM execution_checkpoints WHERE scope_id = ? AND challenge_id = ?",
                (scope_id, challenge_id),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["state"] = json.loads(d.pop("state_json") or "{}")
            return d

    def list_checkpoints(self, *, scope_id: str = "", statuses: list[str] | None = None) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            clauses: list[str] = []
            params: list[Any] = []
            if scope_id:
                clauses.append("scope_id = ?")
                params.append(scope_id)
            if statuses:
                placeholders = ",".join("?" for _ in statuses)
                clauses.append(f"UPPER(status) IN ({placeholders})")
                params.extend(s.upper() for s in statuses)
            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM execution_checkpoints {where_sql} ORDER BY updated_at ASC",
                params,
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["state"] = json.loads(d.pop("state_json") or "{}")
                out.append(d)
            return out

    def delete_checkpoint(self, scope_id: str, challenge_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "DELETE FROM execution_checkpoints WHERE scope_id = ? AND challenge_id = ?",
                (scope_id, challenge_id),
            )
