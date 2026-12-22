#!/usr/bin/env python3
"""
STRIX CTF Intelligence Node — Isolated Persistent Memory Store & CTF Knowledge Engine
(`$STRIX_CTF_HOME/ctf/memory_store.py`).

Enforces strict isolation:
  1. Completely separate root `$STRIX_CTF_HOME/ctf_projects/` — NEVER touches `enterprise_projects/`.
  2. Per-project isolated SQLite DB (`ctf_projects/<project_id>/ctf_state.db`) holding challenge-specific
     artifacts, hypotheses, tasks, tool executions, evidence, flag candidates, and per-project CTF KG.
  3. Sanitized shared knowledge DB (`ctf_projects/_shared_ctf_knowledge.db`) storing ONLY redacted,
     reusable category/technique/tool/lesson records — NEVER storing flags, credentials, private keys,
     or competition-private challenge material.
"""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import Any, Iterator

from .models import CTF_CATEGORIES, CTF_PROJECTS_ROOT, new_ctf_id, utc_now

_DB_LOCKS_GUARD = threading.Lock()
_DB_LOCKS: dict[str, threading.RLock] = {}


def _get_db_lock(db_path: Path) -> threading.RLock:
    try:
        key = str(db_path.resolve())
    except Exception:
        key = str(db_path)
    with _DB_LOCKS_GUARD:
        lk = _DB_LOCKS.get(key)
        if lk is None:
            lk = threading.RLock()
            _DB_LOCKS[key] = lk
        return lk


_BENIGN_FILE_EXTENSIONS: frozenset[str] = frozenset({
    "txt", "log", "html", "htm", "js", "mjs", "cjs", "ts", "jsx", "tsx", "css",
    "json", "jsonl", "xml", "yaml", "yml", "toml", "ini", "cfg", "conf", "env",
    "py", "pyc", "rb", "pl", "php", "c", "cc", "cpp", "h", "hpp", "rs", "go",
    "java", "jar", "class", "kt", "cs", "swift", "sh", "bash", "zsh", "ps1",
    "elf", "exe", "dll", "so", "dylib", "bin", "out", "ko", "o", "a", "wasm",
    "dat", "db", "sqlite", "sqlite3", "sql", "csv", "tsv", "md", "rst", "pdf",
    "doc", "docx", "xls", "xlsx", "pcap", "pcapng", "cap", "png", "jpg", "jpeg",
    "gif", "bmp", "svg", "ico", "webp", "tiff", "wav", "mp3", "ogg", "flac",
    "mp4", "avi", "mkv", "zip", "gz", "tgz", "tar", "bz2", "xz", "7z", "rar",
    "bak", "old", "orig", "swp", "tmp", "key", "pem", "crt", "cer", "der", "pub",
})

_KNOWN_DOMAIN_TLDS: frozenset[str] = frozenset({
    "com", "net", "org", "io", "dev", "app", "ai", "co", "edu", "gov", "mil", "int",
    "xyz", "top", "club", "site", "online", "tech", "cloud", "info", "biz", "me",
    "tv", "cc", "gg", "sh", "us", "uk", "de", "fr", "jp", "tokyo", "cn", "ru",
    "au", "ca", "in", "br", "nl", "se", "no", "fi", "dk", "ch", "at", "be", "es",
    "it", "pl", "cz", "eu", "kr", "sg", "hk", "tw", "nz", "za", "mx", "ar", "cl",
    "ctf", "htb", "thm", "local", "localdomain", "internal", "corp", "lan", "home",
    "arpa", "onion", "bank", "intra", "intranet", "prv", "priv", "test", "example",
    "invalid", "chal", "challenge", "svc", "cluster", "box", "lab",
})

_PERCENT_HEX_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_GENERIC_CTF_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{2,24}\{(?:[^}{\r\n\"]|\{[^}{\r\n\"]{0,80}\}){1,180}\}"
)
_URLENC_CTF_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{2,24}%7[Bb][^%\r\n\"']{1,180}%7[Dd]"
)
_BRACKET_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})(?:%[A-Za-z0-9_.-]+)?\](?::\d{1,5})?")
_BARE_IPV6_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])((?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3}))(?:%[A-Za-z0-9_.-]+)?(?![A-Za-z0-9_:-])"
)
_HOSTNAME_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9_@./-])((?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+([A-Za-z]{2,24}))(?::(\d{2,5}))?(/[^\s,'\"()\[\]{}<>;]*)?"
)
_JSON_SENSITIVE_KV_RE = re.compile(
    r'"([A-Za-z0-9_.-]{0,32}(?:token|secret|api[_-]?key|priv[_-]?key|access[_-]?key|signing[_-]?key|client[_-]?key|'
    r'secret[_-]?key|auth[_-]?key|session[_-]?key|auth|sess(?:ion)?|passwd|password|pwd|jwt|cred|cookie|sid|nonce|signature)'
    r'(?:[_-][A-Za-z0-9_.-]{1,24})?)"\s*:\s*"([^"\r\n]{3,})"',
    re.I,
)

_SECRET_REDACT_PATTERNS_PRE: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----"), "[REDACTED_PRIVATE_KEY]"),
    (_GENERIC_CTF_FLAG_RE, "[REDACTED_FLAG]"),
    (_URLENC_CTF_FLAG_RE, "[REDACTED_FLAG]"),
    (
        re.compile(
            r"(?:https?|wss?|ftp|sftp|ssh|postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqp|amqps|ldap|ldaps|smb)"
            r"://(?:\[[^\]\s]+\]|[^\s,'\")>\[\]}]+)(?:[^\s,'\")>}]*)?",
            re.I,
        ),
        "[REDACTED_URL]",
    ),
    (re.compile(r"\b[A-Za-z0-9._-]+:[^\s@'\",;/]{3,80}@[A-Za-z0-9_.-]+\.[A-Za-z]{2,24}(?::\d{2,5})?"), "[REDACTED_CREDENTIAL]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), "[REDACTED_JWT]"),
    (re.compile(r"\bAuthorization\s*:\s*[A-Za-z0-9._-]+\s+[^\s,;'\"\r\n}]+", re.I), "[REDACTED_CREDENTIAL]"),
    (re.compile(r"\b(?:Set-Cookie|Cookie)\s*:\s*[^\r\n\"'}]+", re.I), "[REDACTED_CREDENTIAL]"),
    (re.compile(r"\b(?:X-API-Key|X-Auth-Token|X-Access-Token|X-Vault-Token|X-CSRF-Token|X-Session-Token|X-Secret-Key|Api-Key)\s*:\s*[^\s,;'\"\r\n}]+", re.I), "[REDACTED_CREDENTIAL]"),
    (re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9+/=._~-]{8,}", re.I), "[REDACTED_CREDENTIAL]"),
    (
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|"
            r"gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{16,}|"
            r"(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})"
        ),
        "[REDACTED_CREDENTIAL]",
    ),
    (_JSON_SENSITIVE_KV_RE, r'"\1": "[REDACTED_CREDENTIAL]"'),
    (
        re.compile(
            r'(?<!")\b[A-Za-z0-9_.-]{0,32}(?:token|secret|key|auth|sess(?:ion)?|passwd|password|pwd|jwt|cred|cookie|sid|apikey|pass|nonce|sig(?:nature)?)'
            r'[A-Za-z0-9_.-]{0,24}\s*=\s*(?:\'[^\'\r\n]{3,}\'|"[^"\r\n]{3,}"|[^\s,\'";&)}\]\r\n]{3,})',
            re.I,
        ),
        "[REDACTED_CREDENTIAL]",
    ),
    (
        re.compile(
            r'(?<!")\b[A-Za-z0-9_.-]{0,32}(?:token|secret|api[_-]?key|priv[_-]?key|secret[_-]?key|client[_-]?key|auth|sess(?:ion)?|passwd|password|pwd|jwt|cred)\b'
            r'[A-Za-z0-9_.-]{0,16}\s*:\s*(?!(?:true|false|null)\b)(?:\'[^\'\r\n]{4,}\'|"[^"\r\n]{4,}"|[A-Za-z0-9+/=._~@!$%-]{6,})',
            re.I,
        ),
        "[REDACTED_CREDENTIAL]",
    ),
    (re.compile(r"(?<=[?&])(?!\[REDACTED_)[A-Za-z0-9_.-]+=[^\s,'\"&)}\]\r\n]+"), "[REDACTED_QUERY]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9_.-]+\.[A-Za-z]{2,24}\b"), "[REDACTED_EMAIL]"),
)

_SECRET_REDACT_PATTERNS_POST: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b"), "[REDACTED_IP]"),
    (re.compile(r"\blocalhost:\d{2,5}\b", re.I), "[REDACTED_HOST]"),
    (re.compile(r"\b[A-Za-z]:\\[^\s,'\"()\[\]{}<>;]+"), "[REDACTED_PATH]"),
    (re.compile(r"(?<![A-Za-z0-9_])~/[^\s,'\"()\[\]{}<>;]+"), "[REDACTED_PATH]"),
    (re.compile(r"(?<![A-Za-z0-9_.])(?:\.\.?/)+[^\s,'\"()\[\]{}<>;]+"), "[REDACTED_PATH]"),
    (
        re.compile(
            r"(?<![A-Za-z0-9_:])/(?:workspace|work|challenges|challenge|chall|home|tmp|root|var|etc|"
            r"opt|srv|mnt|media|usr|proc|sys|run|app|ctf|sandbox|data|private|Users|volumes)"
            r"(?=/|[\s,'\"()\[\]{}<>;]|$)(?:/[^\s,'\"()\[\]{}<>;]*)?"
        ),
        "[REDACTED_PATH]",
    ),
    (re.compile(r"(?<![A-Za-z0-9_:/])(?:/[A-Za-z0-9._-]+){2,}(?:/[^\s,'\"()\[\]{}<>;]*)?"), "[REDACTED_PATH]"),
)


def _redact_ipv6_addresses(text: str) -> str:
    def _sub_bracket(m: re.Match[str]) -> str:
        try:
            if ipaddress.ip_address(m.group(1)).version == 6:
                return "[REDACTED_IP]"
        except ValueError:
            pass
        return m.group(0)

    def _sub_bare(m: re.Match[str]) -> str:
        cand = m.group(1)
        try:
            if ipaddress.ip_address(cand).version == 6:
                return "[REDACTED_IP]"
        except ValueError:
            pass
        return m.group(0)

    out = _BRACKET_IPV6_RE.sub(_sub_bracket, text)
    return _BARE_IPV6_CAND_RE.sub(_sub_bare, out)


def _redact_hostnames(text: str) -> str:
    def _sub_host(m: re.Match[str]) -> str:
        full_host = m.group(1)
        tld = m.group(2).lower()
        has_port = bool(m.group(3))
        labels = full_host.split(".")
        if has_port:
            return "[REDACTED_HOST]"
        if len(labels) == 2 and tld in _BENIGN_FILE_EXTENSIONS:
            return m.group(0)
        if tld in _KNOWN_DOMAIN_TLDS:
            return "[REDACTED_HOST]"
        if len(labels) >= 3 and tld not in _BENIGN_FILE_EXTENSIONS:
            return "[REDACTED_HOST]"
        return m.group(0)

    return _HOSTNAME_CAND_RE.sub(_sub_host, text)


def _safe_percent_decode_preserving_json(text: str) -> str:
    """
    Decode printable ASCII `%XX` sequences (up to 2 passes for double-encoding) so percent-encoded
    URLs, DSNs, credentials, paths, and flags cannot evade redaction, while keeping `%22` (`"`),
    `%5C` (`\\`), and control chars `%00..%1F` encoded so valid JSON strings never break.
    """
    def _decode_once(s: str) -> str:
        def _rep(m: re.Match[str]) -> str:
            b = int(m.group(1), 16)
            if 0x20 <= b <= 0x7E and b not in (0x22, 0x5C):
                return chr(b)
            return m.group(0)
        return _PERCENT_HEX_RE.sub(_rep, s)

    out = text
    for _ in range(2):
        if "%" not in out:
            break
        nxt = _decode_once(out)
        if nxt == out:
            break
        out = nxt
    return out


def sanitize_for_shared_knowledge(text: str, extra_secrets: list[str] | None = None) -> str:
    """Strip any flags, credentials, private keys, IPs, domains, emails, paths, or explicit secrets before shared storage."""
    out = str(text or "")
    cleaned_extras = sorted(
        {str(sec or "").strip() for sec in (extra_secrets or []) if len(str(sec or "").strip()) >= 4},
        key=len,
        reverse=True,
    )
    for s in cleaned_extras:
        out = out.replace(s, "[REDACTED_FLAG]")
        for q in (urllib.parse.quote(s, safe=""), urllib.parse.quote(s)):
            if len(q) >= 4 and q != s:
                out = out.replace(q, "[REDACTED_FLAG]")
    out = _safe_percent_decode_preserving_json(out)
    for s in cleaned_extras:
        out = out.replace(s, "[REDACTED_FLAG]")
    for pat, repl in _SECRET_REDACT_PATTERNS_PRE:
        out = pat.sub(repl, out)
    out = _redact_ipv6_addresses(out)
    out = _redact_hostnames(out)
    for pat, repl in _SECRET_REDACT_PATTERNS_POST:
        out = pat.sub(repl, out)
    return out[:600]


class CTFMemoryStore:
    """Per-project isolated SQLite store for CTF challenges, tasks, tools, hypotheses, evidence, flags & CTF KG."""

    def __init__(self, project_id: str, *, base_root: Path | None = None) -> None:
        safe_pid = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(project_id or "CTF-DEFAULT")).strip("_") or "CTF-DEFAULT"
        self.project_id = safe_pid
        self.root_dir = (base_root or CTF_PROJECTS_ROOT) / safe_pid
        self.evidence_dir = self.root_dir / "evidence"
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root_dir / "ctf_state.db"
        self._lock = _get_db_lock(self.db_path)
        self._init_db()

    @contextlib.contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            c = sqlite3.connect(str(self.db_path), timeout=30.0)
            c.row_factory = sqlite3.Row
            try:
                c.execute("PRAGMA busy_timeout=30000;")
                c.execute("PRAGMA journal_mode=WAL;")
                c.execute("PRAGMA synchronous=NORMAL;")
                with c:
                    yield c
            finally:
                c.close()

    def _init_db(self) -> None:
        with self._conn() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS ctf_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT DEFAULT '',
                    category TEXT DEFAULT 'miscellaneous',
                    category_confidence REAL DEFAULT 0.0,
                    category_signals_json TEXT DEFAULT '[]',
                    stage TEXT DEFAULT 'RECEIVED',
                    status TEXT DEFAULT 'active',
                    target_url TEXT DEFAULT '',
                    artifact_paths_json TEXT DEFAULT '[]',
                    scope_json TEXT DEFAULT '{}',
                    budget_json TEXT DEFAULT '{}',
                    started_at TEXT NOT NULL,
                    completed_at TEXT DEFAULT '',
                    elapsed_sec REAL DEFAULT 0.0,
                    token_usage INTEGER DEFAULT 0,
                    summary TEXT DEFAULT '',
                    report_json TEXT DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS ctf_tasks (
                    task_id TEXT PRIMARY KEY,
                    challenge_id TEXT NOT NULL,
                    specialist_id TEXT NOT NULL,
                    specialist_name TEXT NOT NULL,
                    objective TEXT NOT NULL,
                    hypothesis_id TEXT DEFAULT '',
                    status TEXT DEFAULT 'assigned',
                    genuinely_executed INTEGER DEFAULT 0,
                    tools_executed_json TEXT DEFAULT '[]',
                    evidence_refs_json TEXT DEFAULT '[]',
                    outcome TEXT DEFAULT '',
                    started_at TEXT DEFAULT '',
                    completed_at TEXT DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS ctf_tool_executions (
                    exec_id TEXT PRIMARY KEY,
                    challenge_id TEXT NOT NULL,
                    task_id TEXT DEFAULT '',
                    specialist_id TEXT DEFAULT '',
                    tool_name TEXT NOT NULL,
                    command_preview TEXT DEFAULT '',
                    sandboxed INTEGER DEFAULT 0,
                    exit_code INTEGER DEFAULT 0,
                    duration_ms REAL DEFAULT 0.0,
                    stdout_preview TEXT DEFAULT '',
                    stderr_preview TEXT DEFAULT '',
                    evidence_id TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ctf_hypotheses (
                    hypothesis_id TEXT PRIMARY KEY,
                    challenge_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    strategy TEXT NOT NULL,
                    specialist_id TEXT DEFAULT '',
                    priority INTEGER DEFAULT 70,
                    round_num INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'pending',
                    rationale TEXT DEFAULT '',
                    failure_reason TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ctf_flag_candidates (
                    candidate_id TEXT PRIMARY KEY,
                    challenge_id TEXT NOT NULL,
                    value TEXT NOT NULL,
                    format_matched TEXT DEFAULT '',
                    source_location TEXT DEFAULT '',
                    discovery_method TEXT DEFAULT '',
                    supporting_evidence TEXT DEFAULT '',
                    validation_status TEXT DEFAULT 'CANDIDATE',
                    validation_reason TEXT DEFAULT '',
                    confidence REAL DEFAULT 0.5,
                    evidence_supported_only INTEGER DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ctf_evidence (
                    evidence_id TEXT PRIMARY KEY,
                    challenge_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    source TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    content_preview TEXT DEFAULT '',
                    file_path TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ctf_kg_nodes (
                    node_id TEXT PRIMARY KEY,
                    challenge_id TEXT NOT NULL,
                    node_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    properties_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ctf_kg_edges (
                    source_id TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    challenge_id TEXT NOT NULL,
                    properties_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (source_id, relation, target_id, challenge_id)
                );
                """
            )

    # -- Challenge CRUD --
    def upsert_challenge(self, rec: dict[str, Any]) -> None:
        now = utc_now()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO ctf_challenges (
                    challenge_id, project_id, title, description, category, category_confidence,
                    category_signals_json, stage, status, target_url, artifact_paths_json,
                    scope_json, budget_json, started_at, completed_at, elapsed_sec, token_usage,
                    summary, report_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(challenge_id) DO UPDATE SET
                    category=excluded.category,
                    category_confidence=excluded.category_confidence,
                    category_signals_json=excluded.category_signals_json,
                    stage=excluded.stage,
                    status=excluded.status,
                    completed_at=excluded.completed_at,
                    elapsed_sec=excluded.elapsed_sec,
                    token_usage=excluded.token_usage,
                    summary=excluded.summary,
                    report_json=excluded.report_json
                """,
                (
                    rec["challenge_id"],
                    self.project_id,
                    str(rec.get("title") or ""),
                    str(rec.get("description") or "")[:2000],
                    str(rec.get("category") or "miscellaneous"),
                    float(rec.get("category_confidence") or 0.0),
                    json.dumps(rec.get("category_signals") or []),
                    str(rec.get("stage") or "RECEIVED"),
                    str(rec.get("status") or "active"),
                    str(rec.get("target_url") or ""),
                    json.dumps(rec.get("artifact_paths") or []),
                    json.dumps(rec.get("scope") or {}),
                    json.dumps(rec.get("budget") or {}),
                    str(rec.get("started_at") or now),
                    str(rec.get("completed_at") or ""),
                    float(rec.get("elapsed_sec") or 0.0),
                    int(rec.get("token_usage") or 0),
                    str(rec.get("summary") or "")[:600],
                    json.dumps(rec.get("report") or {}),
                ),
            )

    def get_challenge(self, challenge_id: str) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM ctf_challenges WHERE challenge_id=?", (challenge_id,)).fetchone()
            return self._decode_challenge(row) if row else None

    def list_challenges(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM ctf_challenges ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self._decode_challenge(r) for r in rows]

    @staticmethod
    def _decode_challenge(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for k, out_k in (
            ("category_signals_json", "category_signals"),
            ("artifact_paths_json", "artifact_paths"),
            ("scope_json", "scope"),
            ("budget_json", "budget"),
            ("report_json", "report"),
        ):
            try:
                d[out_k] = json.loads(d.pop(k) or "{}")
            except Exception:
                d[out_k] = [] if out_k.endswith("s") else {}
        return d

    # -- Evidence --
    def store_evidence(self, challenge_id: str, kind: str, source: str, content: str) -> dict[str, Any]:
        ev_id = new_ctf_id("CTFEV")
        data = str(content or "").encode("utf-8", errors="ignore")
        digest = hashlib.sha256(data).hexdigest()
        fpath = self.evidence_dir / f"{ev_id}_{re.sub(r'[^A-Za-z0-9_.-]+', '_', kind)[:32]}.txt"
        fpath.write_bytes(data[:131072])
        rec = {
            "evidence_id": ev_id,
            "challenge_id": challenge_id,
            "kind": kind,
            "source": source[:240],
            "sha256": digest,
            "content_preview": str(content or "")[:400],
            "file_path": str(fpath),
            "created_at": utc_now(),
        }
        with self._conn() as c:
            c.execute(
                "INSERT INTO ctf_evidence VALUES (?,?,?,?,?,?,?,?)",
                (
                    rec["evidence_id"], rec["challenge_id"], rec["kind"], rec["source"],
                    rec["sha256"], rec["content_preview"], rec["file_path"], rec["created_at"],
                ),
            )
        return rec

    def list_evidence(self, challenge_id: str = "") -> list[dict[str, Any]]:
        with self._conn() as c:
            if challenge_id:
                rows = c.execute(
                    "SELECT * FROM ctf_evidence WHERE challenge_id=? ORDER BY created_at ASC",
                    (challenge_id,),
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM ctf_evidence ORDER BY created_at DESC LIMIT 100"
                ).fetchall()
        return [dict(r) for r in rows]

    def get_knowledge_graph(self, challenge_id: str = "") -> dict[str, Any]:
        return self.kg_export(challenge_id)

    # -- Tasks --
    def upsert_task(self, task: dict[str, Any]) -> dict[str, Any]:
        tid = str(task.get("task_id") or new_ctf_id("CTFTK"))
        now = utc_now()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO ctf_tasks (
                    task_id, challenge_id, specialist_id, specialist_name, objective,
                    hypothesis_id, status, genuinely_executed, tools_executed_json,
                    evidence_refs_json, outcome, started_at, completed_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(task_id) DO UPDATE SET
                    status=excluded.status,
                    genuinely_executed=excluded.genuinely_executed,
                    tools_executed_json=excluded.tools_executed_json,
                    evidence_refs_json=excluded.evidence_refs_json,
                    outcome=excluded.outcome,
                    completed_at=excluded.completed_at
                """,
                (
                    tid,
                    task["challenge_id"],
                    task["specialist_id"],
                    task["specialist_name"],
                    str(task.get("objective") or "")[:400],
                    str(task.get("hypothesis_id") or ""),
                    str(task.get("status") or "assigned"),
                    1 if task.get("genuinely_executed") else 0,
                    json.dumps(list(task.get("tools_executed") or [])),
                    json.dumps(list(task.get("evidence_refs") or [])),
                    str(task.get("outcome") or "")[:500],
                    str(task.get("started_at") or now),
                    str(task.get("completed_at") or ""),
                ),
            )
        out = dict(task)
        out["task_id"] = tid
        return out

    def list_tasks(self, challenge_id: str = "") -> list[dict[str, Any]]:
        with self._conn() as c:
            if challenge_id:
                rows = c.execute("SELECT * FROM ctf_tasks WHERE challenge_id=? ORDER BY started_at ASC", (challenge_id,)).fetchall()
            else:
                rows = c.execute("SELECT * FROM ctf_tasks ORDER BY started_at DESC LIMIT 100").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["genuinely_executed"] = bool(d["genuinely_executed"])
            d["tools_executed"] = json.loads(d.pop("tools_executed_json") or "[]")
            d["evidence_refs"] = json.loads(d.pop("evidence_refs_json") or "[]")
            out.append(d)
        return out

    # -- Tool Executions --
    def record_tool_execution(self, rec: dict[str, Any]) -> dict[str, Any]:
        eid = str(rec.get("exec_id") or new_ctf_id("CTFEX"))
        now = utc_now()
        with self._conn() as c:
            c.execute(
                "INSERT INTO ctf_tool_executions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    eid,
                    rec["challenge_id"],
                    str(rec.get("task_id") or ""),
                    str(rec.get("specialist_id") or ""),
                    str(rec.get("tool_name") or ""),
                    str(rec.get("command_preview") or "")[:300],
                    1 if rec.get("sandboxed") else 0,
                    int(rec.get("exit_code") or 0),
                    float(rec.get("duration_ms") or 0.0),
                    str(rec.get("stdout_preview") or "")[:600],
                    str(rec.get("stderr_preview") or "")[:300],
                    str(rec.get("evidence_id") or ""),
                    now,
                ),
            )
        out = dict(rec)
        out["exec_id"] = eid
        out["created_at"] = now
        return out

    def list_tool_executions(self, challenge_id: str = "") -> list[dict[str, Any]]:
        with self._conn() as c:
            if challenge_id:
                rows = c.execute("SELECT * FROM ctf_tool_executions WHERE challenge_id=? ORDER BY created_at ASC", (challenge_id,)).fetchall()
            else:
                rows = c.execute("SELECT * FROM ctf_tool_executions ORDER BY created_at DESC LIMIT 100").fetchall()
        return [{**dict(r), "sandboxed": bool(r["sandboxed"])} for r in rows]

    # -- Hypotheses --
    def upsert_hypothesis(self, hyp: dict[str, Any]) -> dict[str, Any]:
        hid = str(hyp.get("hypothesis_id") or new_ctf_id("CTFHYP"))
        now = utc_now()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO ctf_hypotheses (
                    hypothesis_id, challenge_id, category, title, strategy, specialist_id,
                    priority, round_num, status, rationale, failure_reason, created_at, updated_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(hypothesis_id) DO UPDATE SET
                    status=excluded.status,
                    failure_reason=excluded.failure_reason,
                    updated_at=excluded.updated_at
                """,
                (
                    hid,
                    hyp["challenge_id"],
                    str(hyp.get("category") or "miscellaneous"),
                    str(hyp.get("title") or "")[:200],
                    str(hyp.get("strategy") or "")[:120],
                    str(hyp.get("specialist_id") or ""),
                    int(hyp.get("priority") or 70),
                    int(hyp.get("round_num") or 1),
                    str(hyp.get("status") or "pending"),
                    str(hyp.get("rationale") or "")[:400],
                    str(hyp.get("failure_reason") or "")[:300],
                    str(hyp.get("created_at") or now),
                    now,
                ),
            )
        out = dict(hyp)
        out["hypothesis_id"] = hid
        return out

    def list_hypotheses(self, challenge_id: str = "") -> list[dict[str, Any]]:
        with self._conn() as c:
            if challenge_id:
                rows = c.execute("SELECT * FROM ctf_hypotheses WHERE challenge_id=? ORDER BY round_num ASC, priority DESC", (challenge_id,)).fetchall()
            else:
                rows = c.execute("SELECT * FROM ctf_hypotheses ORDER BY updated_at DESC LIMIT 100").fetchall()
        return [dict(r) for r in rows]

    # -- Flag Candidates --
    def upsert_flag_candidate(self, cand: dict[str, Any]) -> dict[str, Any]:
        cid = str(cand.get("candidate_id") or new_ctf_id("FLAG"))
        now = utc_now()
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO ctf_flag_candidates (
                    candidate_id, challenge_id, value, format_matched, source_location,
                    discovery_method, supporting_evidence, validation_status, validation_reason,
                    confidence, evidence_supported_only, created_at, updated_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(candidate_id) DO UPDATE SET
                    validation_status=excluded.validation_status,
                    validation_reason=excluded.validation_reason,
                    confidence=excluded.confidence,
                    evidence_supported_only=excluded.evidence_supported_only,
                    updated_at=excluded.updated_at
                """,
                (
                    cid,
                    cand["challenge_id"],
                    str(cand.get("value") or ""),
                    str(cand.get("format_matched") or ""),
                    str(cand.get("source_location") or "")[:240],
                    str(cand.get("discovery_method") or "")[:160],
                    str(cand.get("supporting_evidence") or "")[:600],
                    str(cand.get("validation_status") or "CANDIDATE"),
                    str(cand.get("validation_reason") or "")[:300],
                    float(cand.get("confidence") or 0.5),
                    1 if cand.get("evidence_supported_only", True) else 0,
                    str(cand.get("created_at") or now),
                    now,
                ),
            )
        out = dict(cand)
        out["candidate_id"] = cid
        return out

    def list_flag_candidates(self, challenge_id: str = "") -> list[dict[str, Any]]:
        with self._conn() as c:
            if challenge_id:
                rows = c.execute("SELECT * FROM ctf_flag_candidates WHERE challenge_id=? ORDER BY confidence DESC, created_at ASC", (challenge_id,)).fetchall()
            else:
                rows = c.execute("SELECT * FROM ctf_flag_candidates ORDER BY updated_at DESC LIMIT 100").fetchall()
        return [{**dict(r), "evidence_supported_only": bool(r["evidence_supported_only"])} for r in rows]

    # -- Independent CTF Knowledge Graph (Per-Project Isolated) --
    def kg_upsert_node(self, challenge_id: str, node_id: str, node_type: str, label: str, properties: dict[str, Any] | None = None) -> None:
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO ctf_kg_nodes (node_id, challenge_id, node_type, label, properties_json, updated_at)
                VALUES (?,?,?,?,?,?)
                ON CONFLICT(node_id) DO UPDATE SET
                    label=excluded.label,
                    properties_json=excluded.properties_json,
                    updated_at=excluded.updated_at
                """,
                (node_id, challenge_id, node_type, label[:240], json.dumps(properties or {}), utc_now()),
            )

    def kg_add_edge(self, challenge_id: str, source_id: str, relation: str, target_id: str, properties: dict[str, Any] | None = None) -> None:
        with self._conn() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO ctf_kg_edges (source_id, relation, target_id, challenge_id, properties_json, updated_at)
                VALUES (?,?,?,?,?,?)
                """,
                (source_id, relation, target_id, challenge_id, json.dumps(properties or {}), utc_now()),
            )

    def kg_export(self, challenge_id: str = "") -> dict[str, Any]:
        with self._conn() as c:
            if challenge_id:
                nodes = [
                    {**dict(r), "properties": json.loads(r["properties_json"] or "{}")}
                    for r in c.execute("SELECT * FROM ctf_kg_nodes WHERE challenge_id=? ORDER BY node_type, node_id", (challenge_id,)).fetchall()
                ]
                edges = [
                    {**dict(r), "properties": json.loads(r["properties_json"] or "{}")}
                    for r in c.execute("SELECT * FROM ctf_kg_edges WHERE challenge_id=? ORDER BY relation, source_id", (challenge_id,)).fetchall()
                ]
            else:
                nodes = [
                    {**dict(r), "properties": json.loads(r["properties_json"] or "{}")}
                    for r in c.execute("SELECT * FROM ctf_kg_nodes ORDER BY node_type, node_id").fetchall()
                ]
                edges = [
                    {**dict(r), "properties": json.loads(r["properties_json"] or "{}")}
                    for r in c.execute("SELECT * FROM ctf_kg_edges ORDER BY relation, source_id").fetchall()
                ]
        return {"node_count": len(nodes), "edge_count": len(edges), "nodes": nodes, "edges": edges}


_CATEGORY_HINT_ALIASES: dict[str, str] = {
    "web": "web_exploitation",
    "web_exploitation": "web_exploitation",
    "crypto": "cryptography",
    "cryptography": "cryptography",
    "forensics": "digital_forensics",
    "digital_forensics": "digital_forensics",
    "dfir": "digital_forensics",
    "re": "reverse_engineering",
    "rev": "reverse_engineering",
    "reversing": "reverse_engineering",
    "reverse_engineering": "reverse_engineering",
    "pwn": "binary_exploitation",
    "binexp": "binary_exploitation",
    "binary_exploitation": "binary_exploitation",
    "linux": "linux_system",
    "linux_system": "linux_system",
    "net": "network_analysis",
    "network": "network_analysis",
    "pcap": "network_analysis",
    "network_analysis": "network_analysis",
    "stego": "steganography",
    "steg": "steganography",
    "steganography": "steganography",
    "osint": "osint",
    "algo": "programming_algorithmic",
    "programming": "programming_algorithmic",
    "programming_algorithmic": "programming_algorithmic",
    "misc": "miscellaneous",
    "miscellaneous": "miscellaneous",
}

_BRIDGEABLE_WEB_CWES: frozenset[str] = frozenset({
    "CWE-22", "CWE-23", "CWE-73", "CWE-77", "CWE-78", "CWE-79", "CWE-80",
    "CWE-89", "CWE-94", "CWE-98", "CWE-269", "CWE-284", "CWE-285", "CWE-287",
    "CWE-306", "CWE-347", "CWE-362", "CWE-384", "CWE-434", "CWE-564", "CWE-601",
    "CWE-611", "CWE-639", "CWE-776", "CWE-840", "CWE-841", "CWE-862", "CWE-863",
    "CWE-918", "CWE-942", "CWE-943", "CWE-1336",
})

_BRIDGEABLE_LAYER_C_VULN_CLASSES: frozenset[str] = frozenset({
    "bola_idor", "bfla", "sql_injection", "ssrf", "xss",
    "authentication_jwt", "oauth_oidc", "path_traversal_lfi",
    "file_upload", "cors_misconfiguration", "business_logic",
    "ssti", "xxe", "graphql", "command_injection",
})

_NON_LAYER_C_CTF_TRICK_RE = re.compile(
    r"(?:\b|[_-])(?:stego|steganography|lsb|steghide|zsteg|forensic|forensics|binwalk|foremost|"
    r"exiftool|eof_trailer|carve|pcap|pcapng|tshark|wireshark|caesar|rot13|rot47|atbash|"
    r"vigenere|morse|single_byte_xor|small_e_rsa|flag[_ -]?grep|grep[_ -]?flag|"
    r"strings_extract|crackme|rodata|objdump|ghidra|radare2|ret2libc|shellcode)(?:\b|[_-])",
    re.I,
)

_DISQUALIFIED_FINDING_STATUSES: frozenset[str] = frozenset({
    "candidate", "candidate_found", "unverified", "unvalidated", "awaiting_verification",
    "pending", "under_validation", "rejected", "invalid", "inconclusive",
    "false_positive", "false positive", "not_confirmed",
})


def _normalize_ctf_category(raw_cat: str) -> str:
    low = str(raw_cat or "").strip().lower()
    if not low:
        return ""
    if low in _CATEGORY_HINT_ALIASES:
        return _CATEGORY_HINT_ALIASES[low]
    return low if low in CTF_CATEGORIES else ""


def _sanitize_tool_identifier(raw_tool: Any, private_values: list[str] | None = None) -> str:
    s = str(raw_tool or "").strip()
    if not s:
        return ""
    # Redact any embedded flags/URLs/credentials/paths first
    red = sanitize_for_shared_knowledge(s, extra_secrets=private_values)
    if "[REDACTED_" in red:
        # If it was a filesystem path to a standard binary (e.g. /usr/bin/tshark), keep only clean basename if safe
        if "/" in s and "://" not in s and "{" not in s:
            base = Path(s).name.strip()
            base_red = sanitize_for_shared_knowledge(base, extra_secrets=private_values)
            if base and "[REDACTED_" not in base_red:
                red = base_red
            else:
                return ""
        else:
            return ""
    cleaned = re.sub(r"[^A-Za-z0-9_.:-]+", "", red)[:40]
    return cleaned


class CTFKnowledgeEngine:
    """
    Sanitized, cross-challenge reusable CTF Knowledge Engine (`_shared_ctf_knowledge.db`).
    Stores reusable solving strategies, indicators, tools, and failed-approach warnings while
    strictly stripping all flags, secrets, credentials, and competition-private artifacts.
    """

    def __init__(self, *, base_root: Path | None = None, global_memory_path: Path | str | None = None) -> None:
        self._default_global_memory_path = global_memory_path
        env_shared = os.environ.get("STRIX_CTF_SHARED_DB", "").strip()
        argv0 = Path(sys.argv[0]).name.lower() if sys.argv else ""
        is_test_runner = (
            os.environ.get("STRIX_TEST_MODE", "").strip() == "1"
            or argv0.startswith("test_")
            or "pytest" in argv0
            or "unittest" in argv0
            or "pytest" in sys.modules
        )
        is_custom_base = False
        if base_root is not None:
            try:
                is_custom_base = Path(base_root).resolve() != CTF_PROJECTS_ROOT.resolve()
            except Exception:
                is_custom_base = True
        if is_custom_base and base_root is not None:
            self.db_path = Path(base_root) / "_shared_ctf_knowledge.db"
        elif env_shared:
            self.db_path = Path(env_shared)
        elif is_test_runner and CTF_PROJECTS_ROOT.resolve() == ((__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "ctf_projects")).resolve():
            self.db_path = CTF_PROJECTS_ROOT / "_test_ctf_knowledge.db"
        else:
            self.db_path = CTF_PROJECTS_ROOT / "_shared_ctf_knowledge.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._is_isolated_custom_root = (
                self.db_path.parent.resolve() != CTF_PROJECTS_ROOT.resolve()
                or self.db_path.name != "_shared_ctf_knowledge.db"
            )
        except Exception:
            self._is_isolated_custom_root = (base_root is not None) or bool(env_shared)
        self._lock = _get_db_lock(self.db_path)
        self._init_db()
        self._seed_foundational_knowledge()

    @contextlib.contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            c = sqlite3.connect(str(self.db_path), timeout=30.0)
            c.row_factory = sqlite3.Row
            try:
                c.execute("PRAGMA busy_timeout=30000;")
                c.execute("PRAGMA journal_mode=WAL;")
                c.execute("PRAGMA synchronous=NORMAL;")
                with c:
                    yield c
            finally:
                c.close()

    def _init_db(self) -> None:
        with self._conn() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS ctf_lessons (
                    lesson_id TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    indicators_json TEXT DEFAULT '[]',
                    successful_techniques_json TEXT DEFAULT '[]',
                    tools_used_json TEXT DEFAULT '[]',
                    failed_approaches_json TEXT DEFAULT '[]',
                    reusable_lesson TEXT NOT NULL,
                    success_count INTEGER DEFAULT 1,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ctf_native_ingested_runs (
                    run_id TEXT PRIMARY KEY,
                    ingested_at TEXT NOT NULL,
                    lessons_recorded INTEGER DEFAULT 0,
                    lesson_ids_json TEXT DEFAULT '[]'
                );
                """
            )

    def _seed_foundational_knowledge(self) -> None:
        with self._conn() as c:
            cnt = int(c.execute("SELECT COUNT(*) FROM ctf_lessons").fetchone()[0])
            if cnt > 0:
                return
            seeds = [
                ("SEED-CRYPTO-ENC", "cryptography", ["base64", "hex", "caesar", "rot13", "xor", "ciphertext"], ["multi_layer_decode", "caesar_shift_sweep", "single_byte_xor_sweep"], ["python3", "hashid"], ["direct_plaintext_regex_only"], "Try layered Base64/Hex/Base32 decoding followed by ROT13/Caesar shift sweeps and single-byte XOR scoring before heavier attacks."),
                ("SEED-FORENSICS-EOF", "digital_forensics", ["png", "jpeg", "zip", "appended_data", "magic_bytes"], ["file_signature_check", "binwalk_carve", "eof_trailer_inspect", "strings_extract"], ["file", "strings", "binwalk", "xxd", "exiftool"], ["filename_extension_trust"], "Inspect magic bytes and trailing data after PNG IEND / JPEG FFD9 / ZIP EOCD markers; files often embed appended archives or plaintext."),
                ("SEED-STEGO-LSB", "steganography", ["png", "bmp", "image", "exif", "comment", "lsb"], ["exif_metadata_extract", "png_text_chunks", "rgb_lsb_extract", "eof_trailer_inspect"], ["exiftool", "strings", "binwalk", "python3"], ["visual_inspection_only"], "Check EXIF/PNG tEXt chunks and EOF trailers first, then extract RGB least-significant-bit bitstreams for hidden ASCII payloads."),
                ("SEED-RE-STATIC", "reverse_engineering", ["elf", "binary", "rodata", "xor_obfuscation", "symbols"], ["static_file_readelf", "strings_and_symbols", "objdump_disasm", "rodata_xor_decode"], ["file", "readelf", "strings", "objdump", "nm", "radare2"], ["host_binary_execution"], "Perform static ELF/symbol/section analysis and decode obfuscated .rodata byte arrays without executing untrusted binaries on the host."),
                ("SEED-WEB-INSPECT", "web_exploitation", ["http", "headers", "cookies", "robots", "html_comments", "api"], ["http_header_cookie_audit", "robots_and_js_discovery", "cookie_decode"], ["curl", "python3"], ["homepage_body_only"], "Inspect HTTP response headers, cookies (Base64/JWT), HTML comments, robots.txt, JS assets, and linked JSON APIs strictly within authorized origin."),
                ("SEED-NET-PCAP", "network_analysis", ["pcap", "pcapng", "http", "dns", "tcp_stream"], ["tshark_protocol_hierarchy", "tshark_http_dns_extract", "tcp_payload_reassembly"], ["tshark", "strings"], ["raw_pcap_grep_only"], "Use tshark protocol hierarchy and field extraction (HTTP URI/body, DNS queries, TCP payloads) to reconstruct hidden traffic."),
            ]
            now = utc_now()
            for lid, cat, ind, tech, tools, fail, lesson in seeds:
                c.execute(
                    "INSERT OR IGNORE INTO ctf_lessons VALUES (?,?,?,?,?,?,?,?,?)",
                    (lid, cat, json.dumps(ind), json.dumps(tech), json.dumps(tools), json.dumps(fail), lesson, 1, now),
                )

    def _upsert_sanitized_lesson_on_conn(
        self,
        c: sqlite3.Connection,
        *,
        category: str,
        indicators: list[str],
        successful_techniques: list[str],
        tools_used: list[str],
        failed_approaches: list[str],
        reusable_lesson: str,
        private_values_to_strip: list[str] | None = None,
    ) -> dict[str, Any]:
        norm_cat = _normalize_ctf_category(category) or sanitize_for_shared_knowledge(category, private_values_to_strip)[:40] or "miscellaneous"
        clean_lesson = sanitize_for_shared_knowledge(reusable_lesson, extra_secrets=private_values_to_strip)
        clean_ind = sorted({sanitize_for_shared_knowledge(x, private_values_to_strip)[:60] for x in (indicators or []) if x})[:15]
        clean_tech = sorted({sanitize_for_shared_knowledge(x, private_values_to_strip)[:80] for x in (successful_techniques or []) if x})[:12]
        clean_tools = sorted(
            {
                st
                for x in (tools_used or [])
                if x
                for st in (_sanitize_tool_identifier(x, private_values_to_strip),)
                if st
            }
        )[:10]
        clean_fail = sorted(
            set(
                {sanitize_for_shared_knowledge(x, private_values_to_strip)[:100] for x in (failed_approaches or []) if x}
                - set(clean_tech)
            )
        )[:10]

        tech_sig = "|".join(clean_tech) if clean_tech else f"FAIL:{'|'.join(clean_fail)}"
        sig = hashlib.sha256(f"{norm_cat}|{tech_sig}|{'|'.join(clean_ind[:5])}".encode()).hexdigest()[:12].upper()
        lid = f"LESSON-{sig}"
        now = utc_now()

        existing = c.execute(
            "SELECT indicators_json, tools_used_json, failed_approaches_json, success_count FROM ctf_lessons WHERE lesson_id=?",
            (lid,),
        ).fetchone()
        if existing is not None:
            merged_ind = sorted(set(json.loads(existing["indicators_json"] or "[]")) | set(clean_ind))[:15]
            merged_tools = sorted(set(json.loads(existing["tools_used_json"] or "[]")) | set(clean_tools))[:10]
            merged_fail = sorted((set(json.loads(existing["failed_approaches_json"] or "[]")) | set(clean_fail)) - set(clean_tech))[:10]
            cnt = int(existing["success_count"] or 0) + 1
            c.execute(
                """
                UPDATE ctf_lessons SET
                    indicators_json=?,
                    successful_techniques_json=?,
                    tools_used_json=?,
                    failed_approaches_json=?,
                    reusable_lesson=?,
                    success_count=?,
                    updated_at=?
                WHERE lesson_id=?
                """,
                (
                    json.dumps(merged_ind),
                    json.dumps(clean_tech),
                    json.dumps(merged_tools),
                    json.dumps(merged_fail),
                    clean_lesson,
                    cnt,
                    now,
                    lid,
                ),
            )
            clean_ind, clean_tools, clean_fail = merged_ind, merged_tools, merged_fail
        else:
            cnt = 1
            c.execute(
                "INSERT INTO ctf_lessons VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    lid, norm_cat, json.dumps(clean_ind), json.dumps(clean_tech),
                    json.dumps(clean_tools), json.dumps(clean_fail), clean_lesson, cnt, now,
                ),
            )
        return {
            "lesson_id": lid,
            "category": norm_cat,
            "indicators": clean_ind,
            "successful_techniques": clean_tech,
            "tools_used": clean_tools,
            "failed_approaches": clean_fail,
            "reusable_lesson": clean_lesson,
            "success_count": cnt,
        }

    def record_lesson(
        self,
        *,
        category: str,
        indicators: list[str],
        successful_techniques: list[str],
        tools_used: list[str],
        failed_approaches: list[str],
        reusable_lesson: str,
        private_values_to_strip: list[str] | None = None,
    ) -> dict[str, Any]:
        """Store a strictly sanitized, reusable lesson without leaking any private flags or secrets."""
        with self._conn() as c:
            return self._upsert_sanitized_lesson_on_conn(
                c,
                category=category,
                indicators=indicators,
                successful_techniques=successful_techniques,
                tools_used=tools_used,
                failed_approaches=failed_approaches,
                reusable_lesson=reusable_lesson,
                private_values_to_strip=private_values_to_strip,
            )

    def retrieve_relevant_knowledge(self, category: str, indicators: list[str], limit: int = 5) -> list[dict[str, Any]]:
        norm_cat = _normalize_ctf_category(category) or str(category or "").strip().lower()
        ind_set = {str(x).lower() for x in (indicators or []) if x}
        with self._conn() as c:
            rows = c.execute("SELECT * FROM ctf_lessons").fetchall()
        scored: list[tuple[float, dict[str, Any]]] = []
        for r in rows:
            d = dict(r)
            r_ind = json.loads(d.pop("indicators_json") or "[]")
            r_tech = json.loads(d.pop("successful_techniques_json") or "[]")
            r_tools = json.loads(d.pop("tools_used_json") or "[]")
            r_fail = json.loads(d.pop("failed_approaches_json") or "[]")
            d.update({
                "indicators": r_ind,
                "successful_techniques": r_tech,
                "tools_used": r_tools,
                "failed_approaches": r_fail,
            })
            cat_match = d["category"] == norm_cat
            overlap = len(ind_set & {str(x).lower() for x in r_ind})
            if not cat_match and overlap == 0:
                continue
            score = (5.0 if cat_match else 0.0) + overlap * 2.0 + min(3.0, float(d.get("success_count") or 1) * 0.5)
            if score > 0:
                d["relevance_score"] = round(score, 2)
                scored.append((score, d))
        scored.sort(key=lambda x: (-x[0], x[1]["lesson_id"]))
        return [item for _, item in scored[: max(1, int(limit or 5))]]

    def list_all_lessons(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM ctf_lessons ORDER BY success_count DESC, updated_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["indicators"] = json.loads(d.pop("indicators_json") or "[]")
            d["successful_techniques"] = json.loads(d.pop("successful_techniques_json") or "[]")
            d["tools_used"] = json.loads(d.pop("tools_used_json") or "[]")
            d["failed_approaches"] = json.loads(d.pop("failed_approaches_json") or "[]")
            out.append(d)
        return out

    def retrieve_cross_domain_web_crypto_hints(
        self,
        category: str,
        indicators: list[str],
        *,
        global_memory_path: Path | str | None = None,
        limit: int = 4,
    ) -> list[dict[str, Any]]:
        """
        Phase 5.4 Read-Only Tactical Primitive Bridge (VAPT Layer C -> CTF Web/Crypto).
        Surfaces anonymized, verified web/API/auth/crypto verification techniques learned in
        regular scans when solving `web_exploitation` or `cryptography` CTF challenges,
        without exposing any client targets or relaxing authorization boundaries.
        """
        norm_cat = _normalize_ctf_category(category) or str(category or "").strip().lower()
        if norm_cat not in ("web_exploitation", "cryptography"):
            return []
        eff_mem_path = global_memory_path if global_memory_path is not None else self._default_global_memory_path
        if eff_mem_path is None and self._is_isolated_custom_root and not os.environ.get("STRIX_GLOBAL_MEMORY_PATH", "").strip():
            return []
        try:
            from nexus.memory import ThreeLayerMemory
            want_vcs = (
                ["bola_idor", "bfla", "sql_injection", "ssrf", "xss", "authentication_jwt", "oauth_oidc", "path_traversal_lfi", "ssti", "xxe", "graphql", "command_injection"]
                if norm_cat == "web_exploitation"
                else ["authentication_jwt", "oauth_oidc"]
            )
            lessons_pack = ThreeLayerMemory.retrieve_reusable_lessons(
                technologies=indicators or ["http_web"],
                vuln_classes=want_vcs,
                engagement_id="",
                memory_path=eff_mem_path,
            )
            priors = ThreeLayerMemory.get_historical_priors(
                tech_stack=indicators or ["http_web"],
                memory_path=eff_mem_path,
            )
            hints: list[dict[str, Any]] = []
            for ls in (lessons_pack.get("lessons") or [])[:limit]:
                hints.append({
                    "source": "layer_c_verified_lesson",
                    "vuln_class": ls.get("vuln_class"),
                    "recommended_technique": ls.get("recommended_technique"),
                    "confidence": ls.get("confidence"),
                })
            if len(hints) < limit:
                for mid, mult in sorted(
                    (priors.get("methodology_multipliers") or {}).items(),
                    key=lambda kv: (-kv[1], kv[0]),
                ):
                    if mult < 1.05:
                        break
                    hints.append({
                        "source": "layer_c_high_yield_prior",
                        "methodology_id": mid,
                        "historical_multiplier": mult,
                    })
                    if len(hints) >= limit:
                        break
            return hints[:limit]
        except Exception:
            return []

    @staticmethod
    def _is_finding_disqualified(cf: dict[str, Any]) -> bool:
        if cf.get("independent_verified") is False or cf.get("ag12_verified") is False or cf.get("verified") is False:
            return True
        if bool(cf.get("evidence_supported_only")):
            return True
        for k in ("validation_status", "classification", "lifecycle_state", "status"):
            v = str(cf.get(k) or "").strip().lower()
            if v in _DISQUALIFIED_FINDING_STATUSES:
                return True
        return False

    @classmethod
    def _is_finding_confirmed_for_ctf(cls, cf: dict[str, Any]) -> bool:
        if cls._is_finding_disqualified(cf):
            return False
        if bool(cf.get("independent_verified") is True or cf.get("ag12_verified") is True):
            return True
        val_st = str(cf.get("validation_status") or "").strip().lower()
        if val_st in ("confirmed", "verified", "valid"):
            return True
        cls_st = str(cf.get("classification") or "").strip().lower()
        if cls_st in ("confirmed", "verified") and bool(cf.get("verified") is True or cf.get("verified_by")):
            return True
        return False

    @classmethod
    def _is_eligible_for_layer_c_web_bridge(cls, cf: dict[str, Any], cat: str, blob: str) -> tuple[bool, str]:
        """
        Strict one-way hygiene gate (CTF -> Layer C):
        ONLY independently verified/confirmed real CWE web primitives may bridge to Layer C.
        Unverified candidates, stego, forensics, Caesar/ROT tricks, and flag-grep outputs MUST NEVER bridge.
        """
        if cat != "web_exploitation":
            return False, ""
        if cls._is_finding_disqualified(cf):
            return False, ""
        if not bool(cf.get("independent_verified") is True or cf.get("ag12_verified") is True):
            return False, ""
        m_cwe = re.search(r"\bCWE-\d+\b", str(cf.get("cwe") or "").upper())
        if not m_cwe or m_cwe.group(0) not in _BRIDGEABLE_WEB_CWES:
            return False, ""
        f_cat = _normalize_ctf_category(str(cf.get("category") or ""))
        if f_cat and f_cat != "web_exploitation":
            return False, ""
        if _NON_LAYER_C_CTF_TRICK_RE.search(blob):
            return False, ""
        return True, m_cwe.group(0)

    def ingest_native_ctf_run(
        self,
        *,
        run_id: str,
        category_hint: str = "",
        methodologies_executed: dict[str, Any] | None = None,
        tools_invoked: list[Any] | dict[str, Any] | None = None,
        confirmed_findings: list[dict[str, Any]] | None = None,
        rejected_findings: list[dict[str, Any]] | None = None,
        extra_private_values: list[str] | None = None,
        bridge_web_primitives_to_layer_c: bool = True,
        global_memory_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """
        Phase 5.4 Native Sandbox -> CTF Knowledge Extractor.
        Captures strictly sanitized reusable CTF lessons even when native `strix.real` agents
        solved or probed a CTF via bash/CLI tools without calling `ctf_solve_challenge` MCP.
        Atomically idempotent per `run_id`; strips all flags, URLs, domains, IPs, tokens, and paths.
        """
        rid = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(run_id or "").strip())
        if not rid:
            return {"recorded": False, "reason": "missing_run_id"}

        eff_mem_path = global_memory_path if global_memory_path is not None else self._default_global_memory_path

        # Fast read check before parsing (final atomic check+claim is performed inside self._lock transaction below)
        with self._conn() as c:
            prev = c.execute("SELECT lesson_ids_json FROM ctf_native_ingested_runs WHERE run_id=?", (rid,)).fetchone()
            if prev is not None:
                return {
                    "recorded": False,
                    "reason": "already_ingested_for_run_id",
                    "run_id": rid,
                    "lesson_ids": json.loads(prev["lesson_ids_json"] or "[]"),
                }

        _META_TOOLS = frozenset({
            "exec_command", "call_mcp", "agent_finish", "record_coverage",
            "wait_for_agents", "create_agent", "think", "todo_write",
        })
        tool_names: list[str] = []
        if isinstance(tools_invoked, dict):
            for k, v in tools_invoked.items():
                if isinstance(v, dict) and int(v.get("attempts", 1) or 0) <= 0:
                    continue
                if isinstance(v, (int, float)) and v <= 0:
                    continue
                tk = _sanitize_tool_identifier(k, extra_private_values).lower()
                if tk:
                    tool_names.append(tk)
        elif isinstance(tools_invoked, list):
            for t in tools_invoked:
                raw_t = (t.get("tool") or t.get("name") or "") if isinstance(t, dict) else (t or "")
                tk = _sanitize_tool_identifier(raw_t, extra_private_values).lower()
                if tk:
                    tool_names.append(tk)
        explicit_tools = [t[:32] for t in dict.fromkeys(tool_names) if t and t not in _META_TOOLS][:10]
        clean_tools = explicit_tools or ["curl", "python3"]

        # Map methodologies, findings & tools to canonical CTF category + strategy primitives
        # Ordered from specific vulnerability/CTF primitives to broader catch-alls so generic words
        # like "cookie", "session", "endpoint", or "token" do not hijack specific primitives.
        _METH_TO_CTF_STRATEGY: tuple[tuple[tuple[str, ...], str, str, str], ...] = (
            (("sql", "sqli", "nosql", "cwe-89", "cwe-943", "cwe-564"), "web_sql_boolean_error_differential", "sqli", "web_exploitation"),
            (("ssti", "template", "jinja", "twig", "cwe-1336", "cwe-94"), "web_template_expression_probe", "ssti", "web_exploitation"),
            (("traversal", "lfi", "rfi", "file_include", "upload", "cwe-22", "cwe-23", "cwe-73", "cwe-98", "cwe-434"), "web_path_and_upload_boundary_audit", "lfi", "web_exploitation"),
            (("ssrf", "redirect", "webhook", "cwe-918", "cwe-601"), "web_ssrf_and_redirect_probe", "ssrf", "web_exploitation"),
            (("graphql",), "web_graphql_introspection_and_resolver_audit", "graphql", "web_exploitation"),
            (("bola", "idor", "bfla", "authz", "privilege", "cwe-639", "cwe-284", "cwe-285", "cwe-862", "cwe-863", "cwe-269"), "web_object_and_role_differential_audit", "idor", "web_exploitation"),
            (("xss", "dom_xss", "cross-site scripting", "cwe-79", "cwe-80"), "web_sink_and_reflection_audit", "xss", "web_exploitation"),
            (("lsb", "steghide", "zsteg", "stegsolve", "pixel_lsb"), "stego_lsb_extract", "lsb", "steganography"),
            (("png_text", "text_chunk", "itxt", "ztxt", "stego", "steganography"), "stego_metadata_chunks_eof", "exif", "steganography"),
            (("tshark", "pcap", "pcapng", "wireshark", "tcpdump", "dns_exfil", "tcp_stream"), "net_tshark_extract", "pcap", "network_analysis"),
            (("rodata", "deobfuscat", "crackme"), "re_static_deobfuscate", "rodata", "reverse_engineering"),
            (("readelf", "objdump", "ghidra", "radare2", "disasm", "checksec", "reverse_engineering"), "re_static_binary_inspect", "elf", "reverse_engineering"),
            (("binwalk", "foremost", "carve", "embedded_zip", "embedded_archive"), "forensics_carve_and_decompress", "zip", "digital_forensics"),
            (("eof_trailer", "appended_data", "magic_bytes", "file_signature", "strings_extract", "forensic"), "forensics_strings_meta_eof", "appended_data", "digital_forensics"),
            (("caesar", "rot13", "rot47", "atbash", "vigenere"), "crypto_caesar_rot_sweep", "caesar", "cryptography"),
            (("xor", "rsa", "modulus", "small_e"), "crypto_xor_and_rsa_analysis", "xor", "cryptography"),
            (("header", "cookie", "cors", "csp", "session", "cwe-942", "cwe-384"), "web_http_header_cookie_audit", "headers", "web_exploitation"),
            (("robot", "js_", "javascript", "sourcemap", "directory", "endpoint", "openapi", "swagger", "cwe-540"), "web_robots_js_endpoint_audit", "api", "web_exploitation"),
            (("jwt", "token", "base64", "oauth", "encoding", "cwe-347", "cwe-287"), "crypto_multi_layer_decode", "jwt", "web_exploitation"),
        )

        def _map_signal(text_blob: str) -> tuple[str, str, str]:
            low = text_blob.lower()
            for keys, strat, ind, cat_sig in _METH_TO_CTF_STRATEGY:
                if any(k in low for k in keys):
                    return strat, ind, cat_sig
            return "", "", ""

        succ_techs: list[str] = []
        fail_techs: list[str] = []
        indicators: list[str] = []
        inferred_cat_votes: dict[str, float] = {}
        eligible_bridge_findings: list[tuple[dict[str, Any], str]] = []

        for mid, mrec in (methodologies_executed or {}).items():
            if not isinstance(mrec, dict):
                continue
            st = str(mrec.get("state_17") or mrec.get("outcome") or mrec.get("status") or "").upper()
            strat, ind, cat_sig = _map_signal(str(mid))
            if not strat:
                continue
            if st == "CONFIRMED":
                succ_techs.append(strat)
                indicators.append(ind)
                inferred_cat_votes[cat_sig] = inferred_cat_votes.get(cat_sig, 0.0) + 2.0
            elif st in ("REJECTED", "FALSE_POSITIVE", "FAILED"):
                fail_techs.append(strat)
                inferred_cat_votes[cat_sig] = inferred_cat_votes.get(cat_sig, 0.0) + 0.5

        for cf in (confirmed_findings or []):
            if not isinstance(cf, dict):
                continue
            if not self._is_finding_confirmed_for_ctf(cf):
                continue
            blob = f"{cf.get('cwe','')} {cf.get('category','')} {cf.get('methodology_id','')} {cf.get('title','')}"
            f_cat_norm = _normalize_ctf_category(str(cf.get("category") or ""))
            if f_cat_norm:
                inferred_cat_votes[f_cat_norm] = inferred_cat_votes.get(f_cat_norm, 0.0) + 3.0
            strat, ind, cat_sig = _map_signal(blob)
            if strat:
                succ_techs.append(strat)
                inferred_cat_votes[cat_sig] = inferred_cat_votes.get(cat_sig, 0.0) + 2.0
            if ind:
                indicators.append(ind)
            eligible_bridge_findings.append((cf, blob))

        for rf in (rejected_findings or []):
            if not isinstance(rf, dict):
                continue
            blob = f"{rf.get('cwe','')} {rf.get('category','')} {rf.get('methodology_id','')} {rf.get('title','')}"
            strat, _, cat_sig = _map_signal(blob)
            if strat and strat not in succ_techs:
                fail_techs.append(strat)
                inferred_cat_votes[cat_sig] = inferred_cat_votes.get(cat_sig, 0.0) + 0.5

        # Determine authoritative category from explicit hint -> specialist tools -> observed methodology/finding votes
        cat = _normalize_ctf_category(category_hint)
        tool_set = set(explicit_tools)
        if not cat:
            if tool_set & {"tshark", "tcpdump", "wireshark"}:
                cat = "network_analysis"
            elif tool_set & {"steghide", "zsteg", "stegsolve", "outguess"}:
                cat = "steganography"
            elif tool_set & {"pwntools", "ropper", "ropgadget", "one_gadget"}:
                cat = "binary_exploitation"
            elif tool_set & {"radare2", "r2", "ghidra", "objdump", "readelf", "gdb", "checksec", "nm"}:
                cat = "reverse_engineering"
            elif tool_set & {"binwalk", "foremost", "volatility", "autopsy"}:
                cat = "digital_forensics"
            elif tool_set & {"hashcat", "john", "hashid", "rsactftool"}:
                cat = "cryptography"
            elif inferred_cat_votes:
                cat = sorted(inferred_cat_votes.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            elif tool_set & {"exiftool"}:
                cat = "steganography"
            else:
                cat = "web_exploitation"

        succ_unique = sorted(set(succ_techs))
        fail_unique = sorted(set(fail_techs) - set(succ_unique))
        if not succ_unique and not fail_unique:
            return {"recorded": False, "reason": "no_actionable_ctf_strategies_observed", "run_id": rid}

        base_inds = [cat] + (["http"] if cat == "web_exploitation" else []) + indicators
        ind_unique = sorted(set(base_inds))[:10]
        lesson_txt = (
            f"Category {cat}: succeeded with {', '.join(succ_unique) or 'none'}; "
            f"unsuccessful approaches: {', '.join(fail_unique) or 'none'}."
        )

        # Atomic check + claim + lesson upsert inside a single locked SQLite transaction so concurrent
        # threads/processes racing on the same `run_id` can NEVER double-count or double-bridge.
        with self._conn() as c:
            claim = c.execute(
                "INSERT OR IGNORE INTO ctf_native_ingested_runs VALUES (?,?,?,?)",
                (rid, utc_now(), 0, "[]"),
            )
            if claim.rowcount == 0:
                prev_row = c.execute(
                    "SELECT lesson_ids_json FROM ctf_native_ingested_runs WHERE run_id=?",
                    (rid,),
                ).fetchone()
                return {
                    "recorded": False,
                    "reason": "already_ingested_for_run_id",
                    "run_id": rid,
                    "lesson_ids": json.loads((prev_row["lesson_ids_json"] if prev_row else "[]") or "[]"),
                }
            rec = self._upsert_sanitized_lesson_on_conn(
                c,
                category=cat,
                indicators=ind_unique,
                successful_techniques=succ_unique,
                tools_used=clean_tools,
                failed_approaches=fail_unique,
                reusable_lesson=lesson_txt,
                private_values_to_strip=extra_private_values,
            )
            c.execute(
                "UPDATE ctf_native_ingested_runs SET lessons_recorded=?, lesson_ids_json=? WHERE run_id=?",
                (1, json.dumps([rec["lesson_id"]]), rid),
            )

        # Safe, strictly gated one-way Web Primitive Bridge -> Layer C (`methodology_specific`)
        bridged_layer_c = 0
        if bridge_web_primitives_to_layer_c and cat == "web_exploitation":
            for cf, blob in eligible_bridge_findings:
                ok_bridge, norm_cwe = self._is_eligible_for_layer_c_web_bridge(cf, cat, blob)
                if not ok_bridge:
                    continue
                try:
                    from nexus.memory import ThreeLayerMemory, _canonicalize_vuln_class_and_technique
                    vc, rec_tech, generic_rat = _canonicalize_vuln_class_and_technique(
                        cwe=norm_cwe,
                        category=str(cf.get("category") or ""),
                        methodology_id=str(cf.get("methodology_id") or ""),
                        title=str(cf.get("title") or ""),
                    )
                    if vc in _BRIDGEABLE_LAYER_C_VULN_CLASSES:
                        bres = ThreeLayerMemory.record_reusable_lesson(
                            namespace="methodology_specific",
                            lesson_key=f"ctf_web_prim_{vc}",
                            vuln_class=vc,
                            recommended_technique=rec_tech,
                            rationale=generic_rat,
                            technologies=["http_web"],
                            confidence=0.68,
                            provenance="verified_ctf_web_primitive",
                            verified=True,
                            ttl_days=60,
                            memory_path=eff_mem_path,
                        )
                        if bres.get("recorded"):
                            bridged_layer_c += 1
                except Exception:
                    pass

        return {
            "recorded": True,
            "run_id": rid,
            "lesson": rec,
            "bridged_web_primitives_to_layer_c": bridged_layer_c,
        }
