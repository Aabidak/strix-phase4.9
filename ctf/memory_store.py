#!/usr/bin/env python3
"""
STRIX CTF Intelligence Node — Isolated Persistent Memory Store & CTF Knowledge Engine
(`$STRIX_HOME/ctf/memory_store.py`).

Enforces strict isolation:
  1. Completely separate root `$STRIX_HOME/ctf_projects/` — NEVER touches `enterprise_projects/`.
  2. Per-project isolated SQLite DB (`ctf_projects/<project_id>/ctf_state.db`) holding challenge-specific
     artifacts, hypotheses, tasks, tool executions, evidence, flag candidates, and per-project CTF KG.
  3. Sanitized shared knowledge DB (`ctf_projects/_shared_ctf_knowledge.db`) storing ONLY redacted,
     reusable category/technique/tool/lesson records — NEVER storing flags, credentials, private keys,
     or competition-private challenge material.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterator

from .models import CTF_PROJECTS_ROOT, new_ctf_id, utc_now

_SECRET_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:flag|ctf|picoctf|htb|strix)\{[^}\r\n]{1,180}\}", re.I), "[REDACTED_FLAG]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED_CREDENTIAL]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"/(?:home|tmp|root|var|etc)/[^\s,'\"]+"), "[REDACTED_PATH]"),
)


def sanitize_for_shared_knowledge(text: str, extra_secrets: list[str] | None = None) -> str:
    """Strip any flags, credentials, private keys, emails, paths, or explicit secrets before shared storage."""
    out = str(text or "")
    for sec in (extra_secrets or []):
        s = str(sec or "").strip()
        if len(s) >= 4:
            out = out.replace(s, "[REDACTED_FLAG]")
    for pat, repl in _SECRET_REDACT_PATTERNS:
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
        self._init_db()

    @contextlib.contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        c = sqlite3.connect(str(self.db_path), timeout=15.0)
        c.row_factory = sqlite3.Row
        try:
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


class CTFKnowledgeEngine:
    """
    Sanitized, cross-challenge reusable CTF Knowledge Engine (`_shared_ctf_knowledge.db`).
    Stores reusable solving strategies, indicators, tools, and failed-approach warnings while
    strictly stripping all flags, secrets, credentials, and competition-private artifacts.
    """

    def __init__(self, *, base_root: Path | None = None) -> None:
        root = base_root or CTF_PROJECTS_ROOT
        root.mkdir(parents=True, exist_ok=True)
        env_shared = os.environ.get("STRIX_CTF_SHARED_DB", "").strip()
        if env_shared:
            self.db_path = Path(env_shared)
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        elif os.environ.get("STRIX_TEST_MODE", "").strip() == "1" and root.resolve() == (Path(str(Path(os.environ.get("STRIX_HOME") or Path.home() / ".strix-phase49") / "ctf_projects"))).resolve():
            self.db_path = root / "_test_ctf_knowledge.db"
        else:
            self.db_path = root / "_shared_ctf_knowledge.db"
        self._init_db()
        self._seed_foundational_knowledge()

    @contextlib.contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        c = sqlite3.connect(str(self.db_path), timeout=15.0)
        c.row_factory = sqlite3.Row
        try:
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
        with self._conn() as c:
            for lid, cat, ind, tech, tools, fail, lesson in seeds:
                c.execute(
                    "INSERT OR IGNORE INTO ctf_lessons VALUES (?,?,?,?,?,?,?,?,?)",
                    (lid, cat, json.dumps(ind), json.dumps(tech), json.dumps(tools), json.dumps(fail), lesson, 1, now),
                )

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
        clean_lesson = sanitize_for_shared_knowledge(reusable_lesson, extra_secrets=private_values_to_strip)
        clean_ind = sorted({sanitize_for_shared_knowledge(x, private_values_to_strip)[:60] for x in indicators if x})[:15]
        clean_tech = sorted({sanitize_for_shared_knowledge(x, private_values_to_strip)[:80] for x in successful_techniques if x})[:12]
        clean_tools = sorted({str(x)[:40] for x in tools_used if x})[:10]
        clean_fail = sorted({sanitize_for_shared_knowledge(x, private_values_to_strip)[:100] for x in failed_approaches if x})[:10]

        sig = hashlib.sha256(f"{category}|{'|'.join(clean_tech)}|{'|'.join(clean_ind[:5])}".encode()).hexdigest()[:12].upper()
        lid = f"LESSON-{sig}"
        now = utc_now()
        with self._conn() as c:
            existing = c.execute("SELECT success_count FROM ctf_lessons WHERE lesson_id=?", (lid,)).fetchone()
            cnt = (int(existing["success_count"]) + 1) if existing else 1
            c.execute(
                """
                INSERT INTO ctf_lessons VALUES (?,?,?,?,?,?,?,?,?)
                ON CONFLICT(lesson_id) DO UPDATE SET
                    indicators_json=excluded.indicators_json,
                    successful_techniques_json=excluded.successful_techniques_json,
                    tools_used_json=excluded.tools_used_json,
                    failed_approaches_json=excluded.failed_approaches_json,
                    reusable_lesson=excluded.reusable_lesson,
                    success_count=excluded.success_count,
                    updated_at=excluded.updated_at
                """,
                (
                    lid, category, json.dumps(clean_ind), json.dumps(clean_tech),
                    json.dumps(clean_tools), json.dumps(clean_fail), clean_lesson, cnt, now,
                ),
            )
        return {
            "lesson_id": lid,
            "category": category,
            "indicators": clean_ind,
            "successful_techniques": clean_tech,
            "tools_used": clean_tools,
            "failed_approaches": clean_fail,
            "reusable_lesson": clean_lesson,
            "success_count": cnt,
        }

    def retrieve_relevant_knowledge(self, category: str, indicators: list[str], limit: int = 5) -> list[dict[str, Any]]:
        ind_set = {str(x).lower() for x in indicators if x}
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
            score = 0.0
            if d["category"] == category:
                score += 5.0
            overlap = len(ind_set & {str(x).lower() for x in r_ind})
            score += overlap * 2.0 + min(3.0, float(d.get("success_count") or 1) * 0.5)
            if score > 0:
                d["relevance_score"] = round(score, 2)
                scored.append((score, d))
        scored.sort(key=lambda x: (-x[0], x[1]["lesson_id"]))
        return [item for _, item in scored[:limit]]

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
