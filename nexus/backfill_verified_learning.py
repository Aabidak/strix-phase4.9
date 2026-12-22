#!/usr/bin/env python3
"""
STRIX Phase 5.4 Gap Closure — Safe, Honest Historical Verified-Finding Backfill
(`$STRIX_CTF_HOME/nexus/backfill_verified_learning.py`).

Backfills the Phase 5.4 closed-loop learning stores from historical engagements that completed
BEFORE Phase 5.4 was installed, strictly from genuinely AG-12 verified evidence:

  1. Layer C (`nexus_knowledge_memory.json`): anonymized `lessons_by_namespace`,
     `technique_effectiveness`, `negative_knowledge` via
     `ThreeLayerMemory.synthesize_lessons_from_verified_findings(...)`.
  2. Dual-KB outcome weights (`knowledge_outcomes.json`) via
     `record_knowledge_outcome(..., ag12_verified=True)`.
  3. Engagement-isolated `bounty_memory.program_findings`.

Safety & honesty invariants:
  - STRICTLY READ-ONLY on `enterprise_projects/PRJ-*/state.db` (`file:...?mode=ro`, `uri=True`).
  - Skips projects of currently running scans (live `strix` processes, interactive session files,
    and recent `state.db`/`-wal` activity) and any run whose status is not `completed`.
  - Skips ALL synthetic / test / lab / benchmark / public-training-lab projects.
  - A finding is backfilled as CONFIRMED only if it carries `independent_verified == True` AND the
    authoritative AG-12 promotion gate (`enforce_confirmed_promotion_gate`, historical mode,
    read-only store adapter) accepts its sealed verification record. Rejected false positives
    require a valid, sealed, independent (non-self) AG-12 `REJECTED` verification record.
    Unverified / candidate / awaiting findings are NEVER promoted — they are only counted in
    the honest audit breakdown.
  - `--dry-run` never writes any target store: it simulates the apply inside a throw-away
    sandbox copy and reports the simulated `audit_memory_hygiene()` result.
  - `--apply` is idempotent (ledger + Layer C synthesized-id tracking + Dual-KB event-id
    dedup + bounty UNIQUE(program_id, finding_key) upsert), snapshots the target stores first,
    and refuses to run when the sandbox simulation reports any hygiene failure / client leak.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

STRIX_HOME = Path(__file__).resolve().parent.parent
if str(STRIX_HOME) not in sys.path:
    sys.path.insert(0, str(STRIX_HOME))

DEFAULT_PROJECTS_ROOT = STRIX_HOME / "ctf_projects"
DEFAULT_BACKUP_ROOT = STRIX_HOME / "logs" / "backfill_pre_apply"
LEDGER_NAME = "backfill_verified_learning_ledger.json"

SYNTH_PROJECT_PREFIXES: tuple[str, ...] = (
    "PRJ-TEST", "PRJ-P4", "PRJ-P3", "PRJ-P1", "PRJ-SYNTH", "PRJ-REPRO", "PRJ-UPG", "PRJ-READY",
    "PRJ-MASTER", "PRJ-MULTIAGENT", "PRJ-BENCH", "PRJ-REC", "PRJ-DBG", "PRJ-EXEC", "STRIX-LOCAL-LAB",
    "TEST-", "QA-",
)
SYNTH_RUN_PREFIXES: tuple[str, ...] = ("RUN-TEST", "RUN-P4", "RUN-P17", "RUN-E2E", "RUN-NG", "RUN-SYNTH")
SYNTH_HOST_TOKENS: tuple[str, ...] = (
    "localhost", "127.0.0.1", "0.0.0.0", "[::1]", "172.17.", "example.com", "example.local",
    "example.org", "example.net", "juiceshop",
)
SYNTH_HOST_SUFFIXES: tuple[str, ...] = (".test", ".invalid", ".local", ".localhost", ".example", ".lab", ".internal")
SYNTH_ENVIRONMENTS: frozenset[str] = frozenset({
    "local-lab", "test", "fixture", "local", "lab", "qa", "benchmark", "ci", "dev-test",
})
SYNTH_AUTH_TOKENS: tuple[str, ...] = (
    "TEST", "FIXTURE", "SYNTH", "BENCH", "LOCAL", "PHASE3", "NEXTGEN", "MASTER-", "LAB-", "-LAB", "DEMO",
)
# Publicly hosted, intentionally vulnerable training / CTF / benchmark targets (never "real engagements")
PUBLIC_TRAINING_LAB_TOKENS: tuple[str, ...] = (
    "pentest-ground.com", "vulnbank.org", "hackycorp.com", "overthewire.org", "hackdemy.com",
    "cylabacademy", "vulnweb.com", "web-security-academy.net", "hackthebox", "tryhackme",
    "dvwa", "bwapp", "webgoat", "juice-shop", "root-me.org", "pentesterlab", "hack.me",
    "testfire.net", "zero.webappsecurity.com", "ctfd", "picoctf", "portswigger",
)
ACTIVE_RUN_STATUSES: frozenset[str] = frozenset({"running", "in_progress", "pending", "starting", "active"})


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _sha(s: str, n: int = 16) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:n]


# ---------------------------------------------------------------------------------------------
# Read-only access helpers
# ---------------------------------------------------------------------------------------------
def _ro_connect(db_path: Path) -> sqlite3.Connection:
    """
    Strictly non-mutating read-only open of a historical `state.db`.
    When there is no pending WAL content (`-wal` missing or 0 bytes) the database is opened with
    `immutable=1`, so SQLite never creates/touches `-wal`/`-shm` side files or takes locks. When a
    non-empty `-wal` exists, plain `mode=ro` is used so committed-but-uncheckpointed rows are still read
    (the side files already exist, so nothing new is created).
    """
    wal = Path(f"{db_path}-wal")
    try:
        has_wal_content = wal.exists() and wal.stat().st_size > 0
    except OSError:
        has_wal_content = True
    qp = "mode=ro" if has_wal_content else "mode=ro&immutable=1"
    conn = sqlite3.connect(f"file:{urllib.parse.quote(str(db_path))}?{qp}", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA query_only=1")
    return conn


class ReadOnlyStoreAdapter:
    """
    Minimal read-only stand-in for `AssessmentStateStore` used by the authoritative AG-12 gate
    (`enforce_confirmed_promotion_gate`). Every query uses `mode=ro` + `query_only` — it can never
    create, migrate, lock-for-write, or mutate a historical `state.db`.
    """

    def __init__(self, db_path: Path, project_dir: Path) -> None:
        # NOTE: intentionally NOT exposed as `db_path` so the gate never opens its own (side-file creating)
        # connection; historical evidence ids are passed explicitly instead.
        self._db_path = Path(db_path)
        self.project_dir = Path(project_dir)

    def get_verification_records(
        self, *, project_id: str = "", run_id: str = "", target_id: str = "", limit: int = 200
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if project_id:
            clauses.append("project_id=?")
            params.append(project_id)
        if run_id:
            clauses.append("run_id=?")
            params.append(run_id)
        if target_id:
            clauses.append("target_id=?")
            params.append(target_id)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        conn = _ro_connect(self._db_path)
        try:
            rows = conn.execute(
                f"SELECT * FROM verification_records {where} ORDER BY created_at DESC LIMIT ?", tuple(params)
            ).fetchall()
        except sqlite3.OperationalError:
            rows = []
        finally:
            conn.close()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["independent_verified"] = bool(d.get("independent_verified"))
            d["reproduced"] = bool(d.get("reproduced"))
            d["preconditions_met"] = bool(d.get("preconditions_met"))
            try:
                d["independent_evidence_refs"] = json.loads(d.pop("independent_evidence_refs_json") or "[]")
            except Exception:
                d["independent_evidence_refs"] = []
            out.append(d)
        return out

    def get_evidence(self, run_id: str = "") -> list[dict[str, Any]]:
        conn = _ro_connect(self._db_path)
        try:
            if run_id:
                rows = conn.execute(
                    "SELECT * FROM evidence_records WHERE run_id=? ORDER BY timestamp ASC", (run_id,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM evidence_records ORDER BY timestamp ASC").fetchall()
        except sqlite3.OperationalError:
            rows = []
        finally:
            conn.close()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["metadata"] = json.loads(d["metadata_json"]) if d.get("metadata_json") else {}
            except Exception:
                d["metadata"] = {}
            out.append(d)
        return out


# ---------------------------------------------------------------------------------------------
# Active scan detection (read-only /proc + /tmp session inspection + state.db recency)
# ---------------------------------------------------------------------------------------------
_PRJ_RE = re.compile(r"\bPRJ-[A-Z0-9][A-Z0-9-]{3,40}\b")


def _read_proc_text(path: Path, limit: int = 262144) -> str:
    try:
        return path.read_bytes()[:limit].decode("utf-8", errors="ignore")
    except Exception:
        return ""


def detect_active_project_ids(tmp_dir: Path = Path("/tmp")) -> dict[str, Any]:
    """Collect project IDs referenced by live STRIX processes / live interactive session files."""
    active: set[str] = set()
    evidence: list[str] = []
    live_pids: set[int] = set()
    proc = Path("/proc")
    for pdir in proc.iterdir() if proc.is_dir() else []:
        if not pdir.name.isdigit():
            continue
        live_pids.add(int(pdir.name))
        cmd = _read_proc_text(pdir / "cmdline").replace("\x00", " ")
        if "strix" not in cmd.lower() or "backfill_verified_learning" in cmd:
            continue
        found = set(_PRJ_RE.findall(cmd))
        m = re.search(r"--project-id[ =](\S+)", cmd)
        if m:
            found.add(m.group(1).strip())
        env = _read_proc_text(pdir / "environ")
        for kv in env.split("\x00"):
            if kv.startswith("STRIX_ACTIVE_PROJECT_ID=") and kv.split("=", 1)[1].strip():
                found.add(kv.split("=", 1)[1].strip())
            elif kv.startswith("STRIX_ACTIVE_PROJECT_DIR=") and kv.split("=", 1)[1].strip():
                found.add(Path(kv.split("=", 1)[1].strip()).name)
        for mb in re.finditer(r"strix-interactive-brief-(\d+)\.md", cmd):
            sess = tmp_dir / f"strix-interactive-{mb.group(1)}.json"
            try:
                sd = json.loads(sess.read_text(encoding="utf-8"))
                if sd.get("project_id"):
                    found.add(str(sd["project_id"]))
            except Exception:
                pass
        for pid in found:
            if pid and pid not in active:
                active.add(pid)
                evidence.append(f"live_process:{pdir.name}:{pid}")
    # Interactive session files whose owning wrapper PID is still alive
    for sess in sorted(tmp_dir.glob("strix-interactive-*.json")) if tmp_dir.is_dir() else []:
        m = re.fullmatch(r"strix-interactive-(\d+)\.json", sess.name)
        if not m or int(m.group(1)) not in live_pids:
            continue
        try:
            sd = json.loads(sess.read_text(encoding="utf-8"))
        except Exception:
            continue
        pid = str(sd.get("project_id") or "").strip()
        if pid and pid not in active:
            active.add(pid)
            evidence.append(f"live_session_file:{sess.name}:{pid}")
    return {"active_project_ids": sorted(active), "evidence": evidence}


def _recent_db_activity(project_dir: Path, window_sec: int) -> bool:
    if window_sec <= 0:
        return False
    now = time.time()
    for name in ("state.db", "state.db-wal"):
        p = project_dir / name
        try:
            if p.exists() and (now - p.stat().st_mtime) < window_sec:
                return True
        except OSError:
            continue
    return False


# ---------------------------------------------------------------------------------------------
# Synthetic / lab classification
# ---------------------------------------------------------------------------------------------
def _host_of(url_or_host: str) -> str:
    s = str(url_or_host or "").strip().lower()
    if not s:
        return ""
    if "://" not in s:
        s = "http://" + s
    try:
        return (urllib.parse.urlsplit(s).hostname or "").strip(".")
    except Exception:
        return ""


def classify_project(project_id: str, project_row: dict[str, Any], manifest: dict[str, Any]) -> tuple[str, str]:
    """Return `(category, reason)` where category is `eligible`, `synthetic`, or `public_training_lab`."""
    pid_up = str(project_id or "").upper()
    if pid_up.startswith(SYNTH_PROJECT_PREFIXES):
        return "synthetic", f"synthetic_project_prefix:{pid_up[:12]}"
    seed = str(project_row.get("seed_url") or manifest.get("seed_url") or "")
    dom = str(project_row.get("primary_domain") or manifest.get("primary_domain") or "")
    hosts = {h for h in (_host_of(seed), _host_of(dom)) if h}
    if not hosts:
        return "synthetic", "missing_target_host"
    blob = f"{seed} {dom}".lower()
    norm_blob = blob.replace("-", "").replace("_", "")
    for tok in SYNTH_HOST_TOKENS:
        if tok in blob or tok.replace("-", "") in norm_blob:
            return "synthetic", f"synthetic_target_token:{tok}"
    for h in hosts:
        if h.endswith(SYNTH_HOST_SUFFIXES):
            return "synthetic", "synthetic_target_suffix"
        try:
            ip = ipaddress.ip_address(h)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
                return "synthetic", "private_or_loopback_ip_target"
        except ValueError:
            pass
    env = str(manifest.get("environment") or "").strip().lower()
    if env in SYNTH_ENVIRONMENTS:
        return "synthetic", f"synthetic_environment:{env}"
    auth = str(manifest.get("authorization_reference") or "").strip()
    auth_head = auth.split(":", 1)[0].upper()
    if auth.upper().startswith("QA-") or any(t in auth_head for t in SYNTH_AUTH_TOKENS):
        return "synthetic", "synthetic_authorization_reference"
    for tok in PUBLIC_TRAINING_LAB_TOKENS:
        if tok in blob:
            return "public_training_lab", f"public_training_lab:{tok}"
    return "eligible", ""


# ---------------------------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------------------------
def _load_tech_stack(project_dir: Path, run_id: str) -> list[str]:
    for cand in (project_dir / "runs" / run_id / "nexus_domain_intelligence.json", project_dir / "phases" / "nexus_domain_intelligence.json"):
        if not cand.is_file():
            continue
        try:
            d = json.loads(cand.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if isinstance(d, dict) and isinstance(d.get("domain_intelligence"), dict):
            d = d["domain_intelligence"]
        if not isinstance(d, dict):
            continue
        techs = [str(t) for t in (d.get("technologies") or []) if str(t).strip()]
        if d.get("web_server"):
            techs.append(str(d["web_server"]))
        if techs:
            return techs[:12]
    return []


def _finding_from_row(row: dict[str, Any], project_id: str) -> dict[str, Any]:
    try:
        raw = json.loads(row.get("raw_json") or "{}")
    except Exception:
        raw = {}
    f = dict(raw) if isinstance(raw, dict) else {}
    fid = str(row.get("finding_id") or f.get("id") or f.get("finding_id") or "")
    f["id"] = fid
    f["finding_id"] = fid
    f["run_id"] = str(row.get("run_id") or "")
    f["project_id"] = project_id
    f.setdefault("title", str(row.get("title") or ""))
    f.setdefault("severity", str(row.get("severity") or ""))
    if not f.get("endpoint"):
        f["endpoint"] = str(row.get("endpoint") or "/")
    if row.get("evidence_ref") and not f.get("evidence_ref"):
        f["evidence_ref"] = str(row.get("evidence_ref"))
    return f


def discover_eligible_records(
    projects_root: Path,
    *,
    active_window_sec: int = 1800,
    active_project_ids: set[str] | None = None,
) -> dict[str, Any]:
    from nexus.finding_accuracy import (
        _agents_conflict_or_unauthorized_verifier,
        enforce_confirmed_promotion_gate,
        select_authoritative_verification_record,
    )
    from nexus.memory import _canonicalize_vuln_class_and_technique
    from nexus.native_bridge import infer_methodology_id_for_finding

    import bounty_memory as _bm

    if active_project_ids is None:
        act = detect_active_project_ids()
        active_ids = set(act["active_project_ids"])
        active_evidence = act["evidence"]
    else:
        active_ids = set(active_project_ids)
        active_evidence = ["explicit_active_project_ids"]

    audit: dict[str, Any] = {
        "projects_root": str(projects_root),
        "active_project_ids": sorted(active_ids),
        "active_detection_evidence": active_evidence[:40],
        "projects_total": 0,
        "projects_eligible": [],
        "projects_skipped": collections.Counter(),
        "projects_skipped_detail": {},
        "runs_completed_considered": 0,
        "runs_skipped_by_status": collections.Counter(),
        "runs_skipped_synthetic": 0,
        "findings_considered": 0,
        "findings_raw_independent_verified_true": 0,
        "verified_confirmed_eligible": 0,
        "verified_rejected_eligible": 0,
        "confirmed_blocked_by_ag12_gate": 0,
        "confirmed_blocked_missing_raw_independent_verified_flag": 0,
        "ag12_gate_block_reasons": collections.Counter(),
        "rejected_blocked_invalid_record": 0,
        "rejected_block_reasons": collections.Counter(),
        "unverified_no_ag12_record": 0,
        "non_finding_verification_records_skipped": 0,
        "verification_records_without_run_finding": 0,
        "inconclusive_or_other_verdicts": 0,
    }
    records: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []

    for pdir in sorted(p for p in projects_root.iterdir() if p.is_dir()) if projects_root.is_dir() else []:
        if not pdir.name.startswith("PRJ-"):
            continue
        audit["projects_total"] += 1
        pid = pdir.name

        def _skip(cat: str, why: str) -> None:
            audit["projects_skipped"][cat] += 1
            audit["projects_skipped_detail"][pid] = why

        if pid in active_ids:
            _skip("active_running_scan", "live_strix_process_or_session")
            continue
        if _recent_db_activity(pdir, active_window_sec):
            _skip("active_running_scan", f"state_db_modified_within_{active_window_sec}s")
            continue
        sdb = pdir / "state.db"
        if not sdb.is_file():
            _skip("no_state_db", "missing_state_db")
            continue
        try:
            conn = _ro_connect(sdb)
        except sqlite3.Error as exc:
            _skip("db_error", f"open_failed:{type(exc).__name__}")
            continue
        try:
            prow = conn.execute("SELECT * FROM projects LIMIT 1").fetchone()
            prow_d = dict(prow) if prow else {}
            try:
                manifest = json.loads(prow_d.get("manifest_json") or "{}")
            except Exception:
                manifest = {}
            if not isinstance(manifest, dict):
                manifest = {}
            db_pid = str(prow_d.get("project_id") or pid)
            if db_pid in active_ids:
                _skip("active_running_scan", "live_strix_process_or_session")
                continue
            cat, why = classify_project(db_pid, prow_d, manifest)
            if cat != "eligible":
                _skip(cat, why)
                continue
            runs = [dict(r) for r in conn.execute("SELECT run_id, status FROM assessment_runs").fetchall()]
            completed_runs: list[str] = []
            for r in runs:
                st = str(r.get("status") or "").strip().lower()
                rid = str(r.get("run_id") or "")
                if rid.upper().startswith(SYNTH_RUN_PREFIXES):
                    audit["runs_skipped_synthetic"] += 1
                    continue
                if st != "completed":
                    audit["runs_skipped_by_status"][st or "unknown"] += 1
                    continue
                completed_runs.append(rid)
            if not completed_runs:
                _skip("no_completed_runs", "no_completed_runs")
                continue
            audit["projects_eligible"].append(db_pid)
            program_id = str(manifest.get("program_slug") or "").strip() or db_pid
            adapter = ReadOnlyStoreAdapter(sdb, pdir)
            for rid in completed_runs:
                audit["runs_completed_considered"] += 1
                rows = [dict(r) for r in conn.execute(
                    "SELECT * FROM run_findings WHERE run_id=? ORDER BY id ASC", (rid,)
                ).fetchall()]
                findings: dict[str, dict[str, Any]] = {}
                for row in rows:
                    f = _finding_from_row(row, db_pid)
                    if f["id"]:
                        findings[f["id"]] = f
                vrecs = adapter.get_verification_records(project_id=db_pid, run_id=rid, limit=2000)
                if not vrecs:
                    vrecs = [v for v in adapter.get_verification_records(run_id=rid, limit=2000)]
                by_target: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
                for v in vrecs:
                    if str(v.get("target_type") or "finding") != "finding":
                        audit["non_finding_verification_records_skipped"] += 1
                        continue
                    by_target[str(v.get("target_id") or "").strip()].append(v)
                for tid in by_target:
                    if tid and tid not in findings:
                        audit["verification_records_without_run_finding"] += 1
                ev_rows = adapter.get_evidence(run_id=rid)
                techs = _load_tech_stack(pdir, rid)
                for fid, f in findings.items():
                    audit["findings_considered"] += 1
                    raw_indep = f.get("independent_verified") is True
                    if raw_indep:
                        audit["findings_raw_independent_verified_true"] += 1
                    cands = by_target.get(fid) or []
                    if not cands:
                        audit["unverified_no_ag12_record"] += 1
                        continue
                    hist_ev = [str(e.get("evidence_id")) for e in ev_rows if str(e.get("finding_id") or "") == fid and e.get("evidence_id")]
                    vrec, chk = select_authoritative_verification_record(
                        cands, finding=f, historical_evidence_ids=hist_ev or None
                    )
                    if vrec is None:
                        audit["unverified_no_ag12_record"] += 1
                        continue
                    verdict = str(vrec.get("verdict") or "").upper()
                    res_state = str(vrec.get("resulting_state") or "").upper()
                    cwe = str(f.get("cwe") or "").strip()
                    mid = str(f.get("methodology_id") or "").strip()
                    if not mid:
                        try:
                            mid = infer_methodology_id_for_finding(f) or ""
                        except Exception:
                            mid = ""
                    vc, _, _ = _canonicalize_vuln_class_and_technique(
                        cwe=cwe, category=str(f.get("category") or ""), methodology_id=mid, title=str(f.get("title") or "")
                    )
                    base = {
                        "project_id": db_pid,
                        "program_id": program_id,
                        "run_id": rid,
                        "finding_id": fid,
                        "cwe": cwe,
                        "methodology_id": mid,
                        "vuln_class": vc,
                        "verification_id": str(vrec.get("verification_id") or ""),
                        "verifier_agent": str(vrec.get("verifier_agent") or ""),
                        "original_agent": str(vrec.get("original_agent") or ""),
                        "title_redacted": _bm.redact_program_text(str(f.get("title") or ""), max_len=110),
                        "tech_stack": techs,
                        "_private_values": sorted({
                            v for v in (
                                db_pid,
                                _host_of(str(prow_d.get("seed_url") or "")),
                                _host_of(str(prow_d.get("primary_domain") or "")),
                                _host_of(str(f.get("endpoint") or "")) if "://" in str(f.get("endpoint") or "") else "",
                                _host_of(str(f.get("target") or "")),
                                str(f.get("subdomain") or "").strip().lower(),
                                str(f.get("title") or "").strip(),
                            ) if len(str(v or "")) >= 6
                        }),
                    }
                    if verdict == "ACCEPTED":
                        gate = enforce_confirmed_promotion_gate(
                            f, store=adapter, project_id=db_pid, run_id=rid, manifest=None, historical_record=True,
                            historical_evidence_ids=hist_ev or None,
                        )
                        if not gate.get("allowed_confirmed"):
                            audit["confirmed_blocked_by_ag12_gate"] += 1
                            for rsn in (gate.get("rejection_reasons") or [])[:6]:
                                audit["ag12_gate_block_reasons"][str(rsn).split(":", 1)[0]] += 1
                            blocked.append({**base, "kind": "confirmed_blocked", "reasons": list(gate.get("rejection_reasons") or [])[:6]})
                            continue
                        if not raw_indep:
                            audit["confirmed_blocked_missing_raw_independent_verified_flag"] += 1
                            blocked.append({**base, "kind": "confirmed_blocked", "reasons": ["finding_independent_verified_flag_not_true"]})
                            continue
                        audit["verified_confirmed_eligible"] += 1
                        records.append({
                            **base,
                            "kind": "confirmed",
                            "backfill_id": "BF-" + _sha(f"{db_pid}|{rid}|{fid}|confirmed"),
                            "seal_sha256": str((gate.get("verification_provenance") or {}).get("seal_sha256") or vrec.get("seal_sha256") or ""),
                            "_finding": f,
                        })
                    elif verdict == "REJECTED":
                        reasons: list[str] = []
                        if not (chk or {}).get("valid"):
                            reasons.extend([str(x) for x in ((chk or {}).get("reasons") or ["invalid_verification_record"])])
                        same, v_auth, ag_reasons = _agents_conflict_or_unauthorized_verifier(
                            str(vrec.get("original_agent") or ""), str(vrec.get("verifier_agent") or "")
                        )
                        if same or not v_auth:
                            reasons.extend(ag_reasons or ["verifier_not_independent"])
                        if not bool(vrec.get("independent_verified")):
                            reasons.append("independent_verified_flag_false")
                        if res_state not in ("REJECTED", "FALSE_POSITIVE", ""):
                            reasons.append(f"unexpected_resulting_state:{res_state}")
                        seal = str(vrec.get("seal_sha256") or "").strip().lower()
                        if not re.fullmatch(r"[0-9a-f]{64}", seal):
                            reasons.append("missing_or_malformed_sha256_seal")
                        if reasons:
                            audit["rejected_blocked_invalid_record"] += 1
                            for rsn in reasons[:6]:
                                audit["rejected_block_reasons"][str(rsn).split(":", 1)[0]] += 1
                            blocked.append({**base, "kind": "rejected_blocked", "reasons": list(dict.fromkeys(reasons))[:6]})
                            continue
                        audit["verified_rejected_eligible"] += 1
                        records.append({
                            **base,
                            "kind": "rejected",
                            "backfill_id": "BF-" + _sha(f"{db_pid}|{rid}|{fid}|rejected"),
                            "rejection_reason": str(vrec.get("false_positive_reason") or vrec.get("notes") or "ag12_rejected_fp")[:300],
                            "seal_sha256": seal,
                            "_finding": f,
                        })
                    else:
                        audit["inconclusive_or_other_verdicts"] += 1
        except sqlite3.Error as exc:
            _skip("db_error", f"query_failed:{type(exc).__name__}")
            continue
        finally:
            conn.close()

    for k in ("projects_skipped", "runs_skipped_by_status", "ag12_gate_block_reasons", "rejected_block_reasons"):
        audit[k] = dict(audit[k])
    return {"audit": audit, "records": records, "blocked": blocked}


# ---------------------------------------------------------------------------------------------
# Apply (idempotent)
# ---------------------------------------------------------------------------------------------
def _load_ledger(path: Path) -> dict[str, Any]:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(d, dict):
            d.setdefault("applied", {})
            d.setdefault("synthesized_ids", [])
            return d
    except Exception:
        pass
    return {"schema_version": 1, "applied": {}, "synthesized_ids": []}


def _write_json_atomic(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _layer_c_finding(rec: dict[str, Any]) -> dict[str, Any]:
    """Minimal anonymizable payload for Layer C synthesis (no client titles/hosts/evidence)."""
    from nexus.memory import _sanitize_free_text_anonymized

    f = rec.get("_finding") or {}
    out = {
        "id": rec["backfill_id"],
        "cwe": rec.get("cwe") or "",
        "methodology_id": rec.get("methodology_id") or "",
        "category": str(f.get("category") or ""),
        "title": _sanitize_free_text_anonymized(str(f.get("title") or ""), max_len=120),
        "endpoint": str(f.get("endpoint") or "/"),
    }
    if rec["kind"] == "confirmed":
        out.update({
            "independent_verified": True,
            "validation_status": "Confirmed",
            "classification": "Confirmed",
            "lifecycle_state": "CONFIRMED",
        })
    else:
        out["rejection_reason"] = rec.get("rejection_reason") or "ag12_rejected_fp"
    return out


def apply_records(
    records: list[dict[str, Any]],
    *,
    memory_path: Path,
    outcomes_path: Path,
    bounty_db: Path,
    ledger_path: Path,
    enable_dual_kb: bool = True,
) -> dict[str, Any]:
    import bounty_memory as _bm
    from nexus.memory import ThreeLayerMemory
    from nexus.native_bridge import _bounty_program_finding_key

    ledger = _load_ledger(ledger_path)
    applied: dict[str, Any] = ledger["applied"]
    synth_ids: set[str] = {str(x) for x in ledger.get("synthesized_ids") or []}
    res: dict[str, Any] = {
        "records_input": len(records),
        "records_already_applied": 0,
        "layer_c_lessons_recorded": 0,
        "layer_c_negative_patterns_recorded": 0,
        "layer_c_technique_outcomes_recorded": 0,
        "dual_kb_outcomes_recorded": 0,
        "dual_kb_duplicates_suppressed": 0,
        "dual_kb_no_matching_knowledge": 0,
        "dual_kb_skipped_reason": "",
        "bounty_program_findings_inserted": 0,
        "bounty_program_findings_updated": 0,
        "outcomes_path_effective": "",
    }
    pending = [r for r in records if r["backfill_id"] not in applied]
    res["records_already_applied"] = len(records) - len(pending)

    # 1) Layer C — grouped per engagement run so tech_stack/engagement isolation are preserved
    groups: dict[tuple[str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for r in pending:
        groups[(r["project_id"], r["run_id"])].append(r)
    for (pid, _rid), grp in sorted(groups.items()):
        conf = [_layer_c_finding(r) for r in grp if r["kind"] == "confirmed"]
        rej = [_layer_c_finding(r) for r in grp if r["kind"] == "rejected"]
        sres = ThreeLayerMemory.synthesize_lessons_from_verified_findings(
            confirmed_findings=conf,
            rejected_findings=rej,
            tech_stack=list(grp[0].get("tech_stack") or []),
            engagement_id=pid,
            prior_synthesized_ids=sorted(synth_ids),
            memory_path=memory_path,
        )
        if sres.get("skipped_test_isolation"):
            raise RuntimeError("layer_c_write_refused_by_test_isolation_guard")
        res["layer_c_lessons_recorded"] += int(sres.get("lessons_recorded") or 0)
        res["layer_c_negative_patterns_recorded"] += int(sres.get("negative_patterns_recorded") or 0)
        res["layer_c_technique_outcomes_recorded"] += int(sres.get("technique_outcomes_recorded") or 0)
        synth_ids.update(str(x) for x in (sres.get("synthesized_ids") or []))

    # 2) Dual-KB AG-12 verified outcome weights
    if enable_dual_kb:
        try:
            from nexus.dual_knowledge_brain import DUAL_KB_DB, record_knowledge_outcome, retrieve_for_specialist
            if not DUAL_KB_DB.exists():
                res["dual_kb_skipped_reason"] = "dual_kb_index_missing"
            else:
                for r in pending:
                    signals = " ".join(x for x in (r.get("cwe"), r.get("methodology_id"), str(r.get("vuln_class") or "").replace("_", " ")) if x)
                    items = retrieve_for_specialist(
                        "AG-12", signals=signals, technologies=list(r.get("tech_stack") or [])[:4], limit=1, max_context_chars=800,
                    ).get("items") or []
                    kid_item = next((it for it in items if isinstance(it, dict) and it.get("knowledge_id")), None)
                    if not kid_item:
                        res["dual_kb_no_matching_knowledge"] += 1
                        continue
                    kres = record_knowledge_outcome(
                        knowledge_id=str(kid_item["knowledge_id"]),
                        outcome_type="verified_success" if r["kind"] == "confirmed" else "failed_verification",
                        ag12_verified=True,
                        source_id=str(kid_item.get("source_id") or ""),
                        vuln_class=str(r.get("vuln_class") or r.get("cwe") or ""),
                        methodology_id=str(r.get("methodology_id") or ""),
                        evidence_ref=r["backfill_id"],
                        notes=f"Historical AG-12 backfill ({r.get('cwe') or r.get('vuln_class') or 'verified'}; {r['kind']})",
                        outcomes_path=outcomes_path,
                    )
                    res["outcomes_path_effective"] = str(kres.get("outcomes_path") or res["outcomes_path_effective"] or "")
                    if kres.get("recorded"):
                        res["dual_kb_outcomes_recorded"] += 1
                    elif kres.get("reason") == "duplicate_outcome_suppressed":
                        res["dual_kb_duplicates_suppressed"] += 1
        except Exception as exc:  # pragma: no cover - defensive
            res["dual_kb_skipped_reason"] = f"error:{type(exc).__name__}"
    else:
        res["dual_kb_skipped_reason"] = "disabled"

    # 3) Engagement-isolated bounty program memory (rejected first so confirmed wins on shared keys)
    for r in sorted(pending, key=lambda x: 0 if x["kind"] == "rejected" else 1):
        f = r.get("_finding") or {}
        verdict = "confirmed" if r["kind"] == "confirmed" else "rejected_false_positive"
        bres = _bm.record_program_finding(
            program_id=r["program_id"],
            finding_key=_bounty_program_finding_key(f),
            title=str(f.get("title") or ("Confirmed finding" if verdict == "confirmed" else "Rejected false positive")),
            endpoint=str(f.get("endpoint") or "/"),
            category=str(f.get("category") or r.get("methodology_id") or r.get("vuln_class") or "general"),
            vrt_id=str(((f.get("bugcrowd_vrt") or {}) if isinstance(f.get("bugcrowd_vrt"), dict) else {}).get("vrt_id") or f.get("vrt_id") or ""),
            severity=str(f.get("severity") or "info"),
            cwe=str(r.get("cwe") or ""),
            verdict=verdict,
            evidence_summary=(
                f"Historical AG-12 backfill: {verdict} by {r.get('verifier_agent') or 'AG-12'} "
                f"(run {r['run_id']}, verification {r.get('verification_id') or 'n/a'}, seal {str(r.get('seal_sha256') or '')[:16]})"
            ),
            db_path=bounty_db,
        )
        if bres.get("inserted"):
            res["bounty_program_findings_inserted"] += 1
        else:
            res["bounty_program_findings_updated"] += 1
        applied[r["backfill_id"]] = {
            "kind": r["kind"],
            "project_id": r["project_id"],
            "run_id": r["run_id"],
            "finding_id": r["finding_id"],
            "applied_at": utc_now(),
        }

    ledger["synthesized_ids"] = sorted(synth_ids)
    ledger["updated_at"] = utc_now()
    _write_json_atomic(ledger_path, ledger)
    return res


# ---------------------------------------------------------------------------------------------
# Sandbox simulation, snapshots & guards
# ---------------------------------------------------------------------------------------------
def _copy_sqlite_ro(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if not src.is_file():
        return
    s = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=15.0)
    d = sqlite3.connect(str(dst))
    try:
        s.backup(d)
    finally:
        d.close()
        s.close()


def _sha256_file(p: Path) -> str:
    if not p.is_file():
        return ""
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot_targets(memory_path: Path, outcomes_path: Path, bounty_db: Path, ledger_path: Path, dest: Path) -> dict[str, Any]:
    dest.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {"created_at": utc_now(), "files": {}}
    for label, src in (("memory", memory_path), ("outcomes", outcomes_path), ("ledger", ledger_path)):
        if src.is_file():
            tgt = dest / f"{label}__{src.name}"
            shutil.copy2(src, tgt)
            manifest["files"][label] = {"source": str(src), "backup": str(tgt), "sha256": _sha256_file(tgt)}
    if bounty_db.is_file():
        tgt = dest / f"bounty__{bounty_db.name}"
        _copy_sqlite_ro(bounty_db, tgt)
        manifest["files"]["bounty_db"] = {"source": str(bounty_db), "backup": str(tgt), "sha256": _sha256_file(tgt)}
    _write_json_atomic(dest / "SNAPSHOT_MANIFEST.json", manifest)
    return manifest


def simulate_in_sandbox(
    records: list[dict[str, Any]],
    *,
    memory_path: Path,
    outcomes_path: Path,
    bounty_db: Path,
    ledger_path: Path,
    enable_dual_kb: bool,
) -> dict[str, Any]:
    from nexus.memory import ThreeLayerMemory

    with tempfile.TemporaryDirectory(prefix="strix-backfill-sim-") as td:
        tdp = Path(td)
        sm, so, sb, sl = tdp / "memory.json", tdp / "knowledge_outcomes.json", tdp / "bounty.db", tdp / LEDGER_NAME
        if memory_path.is_file():
            shutil.copy2(memory_path, sm)
        if outcomes_path.is_file():
            shutil.copy2(outcomes_path, so)
        if ledger_path.is_file():
            shutil.copy2(ledger_path, sl)
        _copy_sqlite_ro(bounty_db, sb)
        res = apply_records(records, memory_path=sm, outcomes_path=so, bounty_db=sb, ledger_path=sl, enable_dual_kb=enable_dual_kb)
        hyg = ThreeLayerMemory.audit_memory_hygiene(memory_path=sm)
        km = ThreeLayerMemory.load_global_knowledge_from(sm)
        res["simulated_hygiene"] = {
            "hygiene_ok": bool(hyg.get("hygiene_ok")),
            "client_data_leaks": list(hyg.get("client_data_leaks") or []),
            "duplicate_lessons": list(hyg.get("duplicate_lessons") or [])[:10],
            "unverified_lessons": list(hyg.get("unverified_lessons") or [])[:10],
        }
        res["simulated_lessons_by_namespace"] = {k: len(v) for k, v in (km.get("lessons_by_namespace") or {}).items() if isinstance(v, dict)}
        # Private-value leak scan over GLOBAL Layer C + Dual-KB outcomes: no client host / finding title of any
        # backfilled record may appear anywhere, and its project id may appear ONLY as the partition key of its
        # own engagement-isolated recall entries (non-global namespaces) — exactly like live post-run synthesis.
        res["simulated_private_value_leaks"] = _scan_private_value_leaks(records, km, so)
        return res


def _scan_private_value_leaks(records: list[dict[str, Any]], km: dict[str, Any], outcomes_file: Path) -> list[str]:
    from nexus.memory import ThreeLayerMemory

    global_ns = set(getattr(ThreeLayerMemory, "_GLOBAL_REUSABLE_NAMESPACES", ()) or ())
    km_global = json.loads(json.dumps(km, default=str))
    ns_map = km_global.get("lessons_by_namespace") or {}
    scoped_rows: dict[str, list[str]] = collections.defaultdict(list)
    for ns, bucket in list(ns_map.items()):
        if ns in global_ns or not isinstance(bucket, dict):
            continue
        for lid, row in list(bucket.items()):
            if isinstance(row, dict):
                scoped_rows[str(row.get("engagement_id") or "")].append(json.dumps(row, default=str))
        ns_map[ns] = {}
    blob = json.dumps(km_global, default=str)
    if outcomes_file.is_file():
        blob += outcomes_file.read_text(encoding="utf-8", errors="ignore")
    leaks: set[str] = set()
    for r in records:
        pid = str(r.get("project_id") or "")
        for v in r.get("_private_values") or []:
            v = str(v or "").strip()
            if len(v) < 6:
                continue
            if v in blob:
                leaks.add(f"{r['backfill_id']}:global:{v[:40]}")
            # Engagement-scoped rows may only reference their own engagement id, never hosts/titles or foreign ids
            for eng_id, rows in scoped_rows.items():
                for row_txt in rows:
                    if v in row_txt and not (v == pid and eng_id == pid):
                        leaks.add(f"{r['backfill_id']}:scoped:{v[:40]}")
    return sorted(leaks)


def _test_runtime() -> bool:
    argv0 = Path(sys.argv[0]).name.lower() if sys.argv and sys.argv[0] else ""
    return (
        os.environ.get("STRIX_TEST_MODE", "").strip() == "1"
        or "pytest" in sys.modules
        or argv0.startswith("test_")
        or "unittest" in argv0
    )


def _public_record(r: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in r.items() if not k.startswith("_")}


def run_backfill(
    *,
    mode: str,
    projects_root: Path,
    memory_path: Path,
    outcomes_path: Path,
    bounty_db: Path,
    ledger_path: Path | None = None,
    backup_dir: Path | None = None,
    active_window_sec: int = 1800,
    active_project_ids: set[str] | None = None,
    enable_dual_kb: bool = True,
    force: bool = False,
) -> dict[str, Any]:
    from nexus.dual_knowledge_brain import OUTCOMES_PATH
    from nexus.memory import GLOBAL_KNOWLEDGE_PATH, ThreeLayerMemory

    import bounty_memory as _bm

    if mode not in ("dry-run", "apply"):
        raise ValueError("mode must be 'dry-run' or 'apply'")
    ledger_path = ledger_path or (memory_path.parent / LEDGER_NAME)
    prod_targets = {GLOBAL_KNOWLEDGE_PATH.resolve(), OUTCOMES_PATH.resolve(), _bm.MEM_DB.resolve()}
    if mode == "apply" and _test_runtime() and any(p.resolve() in prod_targets for p in (memory_path, outcomes_path, bounty_db)):
        raise RuntimeError("refusing_to_apply_to_production_stores_from_test_runtime")

    disc = discover_eligible_records(projects_root, active_window_sec=active_window_sec, active_project_ids=active_project_ids)
    records = disc["records"]
    pre_hyg = ThreeLayerMemory.audit_memory_hygiene(memory_path=memory_path)
    report: dict[str, Any] = {
        "mode": mode,
        "generated_at": utc_now(),
        "targets": {
            "memory_path": str(memory_path),
            "outcomes_path": str(outcomes_path),
            "bounty_db": str(bounty_db),
            "ledger_path": str(ledger_path),
        },
        "audit": disc["audit"],
        "eligible_records": [_public_record(r) for r in records],
        "blocked_records": [_public_record(b) for b in disc["blocked"][:200]],
        "pre_apply_hygiene": {
            "hygiene_ok": bool(pre_hyg.get("hygiene_ok")),
            "client_data_leaks": list(pre_hyg.get("client_data_leaks") or []),
        },
        "honesty_statement": (
            "Only findings with independent_verified == True that pass the authoritative AG-12 promotion gate "
            "(confirmed) or carry a valid sealed independent AG-12 REJECTED verification record (rejected FPs) "
            "are backfilled. All other historical findings remain excluded and are counted in `audit`."
        ),
    }
    sim = simulate_in_sandbox(
        records, memory_path=memory_path, outcomes_path=outcomes_path, bounty_db=bounty_db,
        ledger_path=ledger_path, enable_dual_kb=enable_dual_kb,
    ) if records else {"records_input": 0, "simulated_hygiene": {"hygiene_ok": bool(pre_hyg.get("hygiene_ok")), "client_data_leaks": []}, "simulated_private_value_leaks": []}
    report["simulation"] = sim
    sim_clean = bool(sim["simulated_hygiene"]["hygiene_ok"]) and not sim["simulated_hygiene"]["client_data_leaks"] and not sim.get("simulated_private_value_leaks")
    report["simulation_clean"] = sim_clean

    if mode == "dry-run":
        report["applied"] = False
        return report

    if not records:
        report["applied"] = False
        report["apply_skipped_reason"] = "no_eligible_verified_records"
        return report
    if not force and (not sim_clean or not pre_hyg.get("hygiene_ok")):
        report["applied"] = False
        report["apply_skipped_reason"] = "sandbox_simulation_or_pre_apply_hygiene_not_clean"
        return report
    snap_dir = (backup_dir or DEFAULT_BACKUP_ROOT) / datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report["pre_apply_snapshot"] = snapshot_targets(memory_path, outcomes_path, bounty_db, ledger_path, snap_dir)
    report["apply_result"] = apply_records(
        records, memory_path=memory_path, outcomes_path=outcomes_path, bounty_db=bounty_db,
        ledger_path=ledger_path, enable_dual_kb=enable_dual_kb,
    )
    post = ThreeLayerMemory.audit_memory_hygiene(memory_path=memory_path)
    report["post_apply_hygiene"] = {
        "hygiene_ok": bool(post.get("hygiene_ok")),
        "client_data_leaks": list(post.get("client_data_leaks") or []),
        "duplicate_lessons": list(post.get("duplicate_lessons") or [])[:10],
        "unverified_lessons": list(post.get("unverified_lessons") or [])[:10],
    }
    report["post_apply_bounty_stats"] = _bm.get_memory_stats(db_path=bounty_db)
    report["applied"] = True
    return report


def main(argv: list[str] | None = None) -> int:
    from nexus.dual_knowledge_brain import OUTCOMES_PATH
    from nexus.memory import GLOBAL_KNOWLEDGE_PATH

    import bounty_memory as _bm

    ap = argparse.ArgumentParser(description="STRIX Phase 5.4 safe historical AG-12-verified learning backfill")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--dry-run", action="store_true", help="Discover + sandbox-simulate; never writes target stores")
    g.add_argument("--apply", action="store_true", help="Idempotently apply eligible verified records")
    ap.add_argument("--projects-root", default=str(DEFAULT_PROJECTS_ROOT))
    ap.add_argument("--memory-path", default=str(GLOBAL_KNOWLEDGE_PATH))
    ap.add_argument("--outcomes-path", default=str(OUTCOMES_PATH))
    ap.add_argument("--bounty-db", default=str(_bm.MEM_DB))
    ap.add_argument("--ledger-path", default="")
    ap.add_argument("--backup-dir", default=str(DEFAULT_BACKUP_ROOT))
    ap.add_argument("--active-window-sec", type=int, default=1800)
    ap.add_argument("--no-dual-kb", action="store_true")
    ap.add_argument("--force", action="store_true", help="Apply even if sandbox hygiene is not clean (NOT recommended)")
    ap.add_argument("--json-out", default="")
    args = ap.parse_args(argv)

    report = run_backfill(
        mode="apply" if args.apply else "dry-run",
        projects_root=Path(args.projects_root),
        memory_path=Path(args.memory_path),
        outcomes_path=Path(args.outcomes_path),
        bounty_db=Path(args.bounty_db),
        ledger_path=Path(args.ledger_path) if args.ledger_path else None,
        backup_dir=Path(args.backup_dir),
        active_window_sec=int(args.active_window_sec),
        enable_dual_kb=not args.no_dual_kb,
        force=bool(args.force),
    )
    txt = json.dumps(report, indent=2, default=str)
    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(txt + "\n", encoding="utf-8")
    print(txt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
