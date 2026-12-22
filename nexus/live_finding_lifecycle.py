#!/usr/bin/env python3
"""
STRIX — Live Agent Finding Reconciliation & False-Positive Archival Lifecycle.

Ensures that while any agent is running:
  1. Every newly discovered finding immediately updates in active Findings
     (Desktop `vulnerabilities/`, `vulnerabilities.json`, and Control Center `/api/findings`).
  2. Verified REAL findings STAY in active Findings (`vulnerabilities/`).
  3. Findings determined to be FALSE POSITIVES (by AG-12 independent verification,
     8/9-step validation, or FP rules) are REMOVED from active Findings
     (`vulnerabilities/<id>.md` & active `vulnerabilities.json`) and SAVED as a full
     formatted document matching regular finding reports inside `false_positives/<id>.md`
     with a clear FALSE POSITIVE comment banner and rejection rationale.

Safety invariants:
  - Strictly read-only on native `strix_runs/<run>/` source files (never interferes with `strix.real`).
  - Purely additive and idempotent on synced Desktop/project outputs and API views.
"""
from __future__ import annotations

import datetime
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
ENTERPRISE_PROJECTS_DIR = STRIX_HOME / "ctf_projects"
DEFAULT_RUNS_DIR = Path("~/strix_runs")

_FP_STATES = {"false_positive", "false positive", "rejected", "fp", "not_real"}
_CONFIRMED_STATES = {"confirmed", "verified", "confirmed_true_positive", "real"}


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _safe_json(path: Path, default: Any = None) -> Any:
    try:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        pass
    return default


def _safe_filename(fid: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", str(fid or "").strip()).strip("._")
    return clean or "finding_unknown"


def _norm_key(title: str, endpoint: str) -> str:
    t = re.sub(r"\s+", " ", str(title or "").strip().lower())
    e = str(endpoint or "/").strip().lower().split("?")[0].rstrip("/") or "/"
    return f"{t}||{e}"


def find_project_and_run_for_native_dir(run_dir: Path) -> tuple[Path | None, str]:
    """Locate the enterprise_projects/<PRJ-*> directory and run_id linked to a native strix_runs directory."""
    if not run_dir or not run_dir.is_dir():
        return None, ""
    import os as _os_fp
    _env_root_s = (_os_fp.environ.get("STRIX_PROJECTS_ROOT") or _os_fp.environ.get("STRIX_PROJECTS_DIR") or "").strip()
    _eff_ep_dir = Path(_env_root_s) if _env_root_s and Path(_env_root_s).is_dir() else ENTERPRISE_PROJECTS_DIR
    rj = _safe_json(run_dir / "run.json", {}) or {}
    ws_files = rj.get("workspace_files") or []
    blob = json.dumps(ws_files) if not isinstance(ws_files, str) else ws_files
    m = re.search(r"/(PRJ-[A-Za-z0-9_-]+)/runs/(RUN-[A-Za-z0-9_-]+)", blob)
    if m:
        for _root_c in (_eff_ep_dir, ENTERPRISE_PROJECTS_DIR):
            pdir = _root_c / m.group(1)
            if pdir.is_dir():
                return pdir, m.group(2)
    m2 = re.search(r"enterprise_projects/(PRJ-[A-Za-z0-9_-]+)", blob)
    if m2:
        for _root_c in (_eff_ep_dir, ENTERPRISE_PROJECTS_DIR):
            pdir = _root_c / m2.group(1)
            if pdir.is_dir():
                return pdir, ""
    # Fallback: check state.db assessment_runs for matching native_run_dir (column or summary_json)
    run_str = str(run_dir)
    try:
        run_res = str(run_dir.resolve())
    except Exception:
        run_res = run_str
    if _eff_ep_dir.is_dir():
        for pdir in sorted(_eff_ep_dir.glob("PRJ-*"), key=lambda p: p.stat().st_mtime, reverse=True)[:12]:
            db = pdir / "state.db"
            if not db.is_file():
                continue
            con = None
            try:
                con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=1.5)
                cols = {str(r[1]) for r in con.execute("PRAGMA table_info(assessment_runs)").fetchall()}
                if "native_run_dir" in cols:
                    rows = con.execute(
                        "SELECT run_id, native_run_dir, summary_json FROM assessment_runs ORDER BY rowid DESC LIMIT 8"
                    ).fetchall()
                    for rid, ndir, sj in rows:
                        nd_s = str(ndir or "").strip()
                        if nd_s and (nd_s == run_str or nd_s == run_res):
                            return pdir, str(rid or "")
                        if sj and (run_str in str(sj) or run_res in str(sj)):
                            return pdir, str(rid or "")
                else:
                    rows = con.execute(
                        "SELECT run_id, summary_json FROM assessment_runs ORDER BY rowid DESC LIMIT 8"
                    ).fetchall()
                    for rid, sj in rows:
                        if sj and (run_str in str(sj) or run_res in str(sj)):
                            return pdir, str(rid or "")
            except Exception:
                continue
            finally:
                if con is not None:
                    try:
                        con.close()
                    except Exception:
                        pass
    return None, ""


def find_active_native_run_dir_for_project(
    project_dir: Path,
    run_id: str = "",
    runs_dir: Path = DEFAULT_RUNS_DIR,
) -> Path | None:
    """Locate the active native strix_runs directory for a given enterprise project & run_id."""
    if not project_dir or not project_dir.is_dir():
        return None
    pid = project_dir.name
    pj_file = project_dir / "project.json"
    if pj_file.is_file():
        pj_data = _safe_json(pj_file, {}) or {}
        if isinstance(pj_data, dict) and pj_data.get("project_id"):
            pid = str(pj_data["project_id"]).strip()

    # 1. Check authoritative assessment_runs.native_run_dir (and summary_json) in SQLite first
    db_target = ""
    db_started_epoch = 0.0
    db = project_dir / "state.db"
    if db.is_file():
        con = None
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=1.5)
            cols = {str(r[1]) for r in con.execute("PRAGMA table_info(assessment_runs)").fetchall()}
            sel_cols = [
                "native_run_dir" if "native_run_dir" in cols else "'' AS native_run_dir",
                "summary_json" if "summary_json" in cols else "'' AS summary_json",
                "target" if "target" in cols else "'' AS target",
                "started_at" if "started_at" in cols else "'' AS started_at",
            ]
            q = (
                f"SELECT {', '.join(sel_cols)} FROM assessment_runs WHERE run_id=? ORDER BY rowid DESC LIMIT 1"
                if run_id
                else f"SELECT {', '.join(sel_cols)} FROM assessment_runs ORDER BY rowid DESC LIMIT 1"
            )
            row = con.execute(q, (run_id,) if run_id else ()).fetchone()
            con.close()
            con = None
            if row:
                nd_col = str(row[0] or "").strip()
                if nd_col and Path(nd_col).is_dir():
                    return Path(nd_col)
                if row[1]:
                    try:
                        sj = json.loads(row[1])
                        rd = str(sj.get("native_run_dir") or "").strip()
                        if rd and Path(rd).is_dir():
                            return Path(rd)
                    except Exception:
                        pass
                db_target = str(row[2] or "").strip()
                raw_sa = str(row[3] or "").strip()
                if raw_sa:
                    try:
                        sa_norm = raw_sa.replace("Z", "+00:00")
                        db_started_epoch = datetime.datetime.fromisoformat(sa_norm).timestamp()
                    except Exception:
                        db_started_epoch = 0.0
        except Exception:
            pass
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass

    # 2. Check run-scoped native_run_telemetry (only fall back to project-wide telemetry if unscoped or matching run_id)
    for idx_c, cand_p in enumerate((
        (project_dir / "runs" / run_id / "datasets" / "native_run_telemetry.json") if run_id else None,
        project_dir / "datasets" / "native_run_telemetry.json",
    )):
        if cand_p and cand_p.is_file():
            nt = _safe_json(cand_p, {}) or {}
            if idx_c == 1 and run_id and nt.get("run_id") and str(nt.get("run_id")).strip() != run_id:
                continue
            rd = str(nt.get("strix_run_dir") or nt.get("native_run_dir") or "").strip()
            if rd and Path(rd).is_dir():
                return Path(rd)

    # 3. Scan recent native run folders across candidate strix_runs roots
    import os
    from urllib.parse import urlparse
    env_rdir = os.environ.get("STRIX_RUN_DIR", "").strip()
    if env_rdir and Path(env_rdir).is_dir():
        return Path(env_rdir)
    cand_roots: list[Path] = []
    for rr in (runs_dir, Path.cwd() / "strix_runs", STRIX_HOME / "strix_runs"):
        if rr and rr.is_dir() and rr not in cand_roots:
            cand_roots.append(rr)

    def _norm_host(u: str) -> str:
        s = str(u or "").strip().lower()
        if not s:
            return ""
        if s.startswith("file://") or s.startswith("/"):
            return ""
        if "://" not in s:
            s = f"https://{s}"
        try:
            return (urlparse(s).netloc or "").split("@")[-1].strip().lower()
        except Exception:
            return ""

    want_local_paths: set[str] = set()
    for _cand_t in (db_target,):
        _s = str(_cand_t or "").strip()
        if _s.startswith("file://"):
            _s = _s[7:]
        if _s.startswith("/") and len(_s) > 2:
            want_local_paths.add(_s.rstrip("/"))
    if not want_local_paths and db.is_file():
        try:
            _c2 = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=1.0)
            _r2 = _c2.execute("SELECT seed_url, manifest_json FROM projects ORDER BY rowid DESC LIMIT 1").fetchone()
            _c2.close()
            if _r2:
                for _raw_p in (_r2[0],):
                    _s = str(_raw_p or "").strip()
                    if _s.startswith("file://"):
                        _s = _s[7:]
                    if _s.startswith("/") and len(_s) > 2:
                        want_local_paths.add(_s.rstrip("/"))
                if isinstance(_r2[1], str):
                    try:
                        _mj = json.loads(_r2[1])
                        for _raw_p in (_mj.get("cli_target"), _mj.get("seed_url")):
                            _s = str(_raw_p or "").strip()
                            if _s.startswith("file://"):
                                _s = _s[7:]
                            if _s.startswith("/") and len(_s) > 2:
                                want_local_paths.add(_s.rstrip("/"))
                    except Exception:
                        pass
        except Exception:
            pass

    want_host = _norm_host(db_target)
    pid_only_match: Path | None = None
    target_time_match: Path | None = None
    _local_path_re = re.compile(r'"(?:original|target_path)"\s*:\s*"(/[^"\\]{2,260})"')

    for r_root in cand_roots:
        candidates = sorted(
            (d for d in r_root.iterdir() if d.is_dir()),
            key=lambda d: d.stat().st_mtime,
            reverse=True,
        )[:25]
        for d in candidates:
            rj_p = d / "run.json"
            if not rj_p.is_file():
                continue
            try:
                with rj_p.open("r", encoding="utf-8", errors="ignore") as _fh:
                    head_txt = _fh.read(8192)
            except Exception:
                continue
            if want_local_paths and target_time_match is None:
                for _lm in _local_path_re.finditer(head_txt):
                    if _lm.group(1).strip().rstrip("/") in want_local_paths:
                        target_time_match = d
                        break
            if pid and len(pid) >= 6:
                pid_matched = (f'"{pid}"' in head_txt) or (f"/{pid}/" in head_txt)
                if pid_matched:
                    if not run_id or f'"{run_id}"' in head_txt or f"/{run_id}/" in head_txt:
                        return d
                    if pid_only_match is None:
                        pid_only_match = d
            if want_host and target_time_match is None:
                for _um in re.finditer(r'"(?:target_url|original)"\s*:\s*"([^"\\]{4,260})"', head_txt):
                    tu = _um.group(1)
                    if _norm_host(tu) == want_host:
                        if db_started_epoch > 0:
                            rj_mt = rj_p.stat().st_mtime
                            if rj_mt >= (db_started_epoch - 180.0):
                                target_time_match = d
                        else:
                            target_time_match = d
                        break
    return pid_only_match or target_time_match


_SEAL_META_STRIP_RE = re.compile(r"\s*\[seal_meta:[^\]]*\]", re.I)

_REASON_CODE_LABELS: dict[str, str] = {
    "not_reproducible_by_independent_verifier": "Not independently reproduced as exploitable",
    "static_only_no_runtime_repro": "Static code observation only (not reproduced dynamically)",
    "duplicate_finding": "Duplicate of an already recorded finding",
    "out_of_scope": "Out of authorized assessment scope",
    "mitigated_or_unreachable": "Mitigated or unreachable in target build",
    "false_positive": "Eliminated during independent verification",
}


def _strip_seal_meta_text(text: str) -> str:
    return _SEAL_META_STRIP_RE.sub("", str(text or "")).strip()


def _format_human_verification_comment(
    status: str,
    fp_reason: str = "",
    notes: str = "",
    observed: str = "",
    raw_state: str = "",
) -> str:
    """
    Build a clean, client-readable verification/rejection rationale from AG-12 fields.
    Always strips internal `[seal_meta:...]` blobs and pairs machine reason codes
    (e.g. `not_reproducible_by_independent_verifier`) with the verifier's actual
    `observed_behavior` analysis when present.
    """
    fpr_c = _strip_seal_meta_text(fp_reason)
    notes_c = _strip_seal_meta_text(notes)
    obs_c = _strip_seal_meta_text(observed)
    is_slug = bool(fpr_c and " " not in fpr_c and re.fullmatch(r"[A-Za-z0-9_:-]+", fpr_c))

    if status == "FALSE_POSITIVE":
        if is_slug:
            human_lbl = _REASON_CODE_LABELS.get(fpr_c.lower(), fpr_c.replace("_", " ").capitalize())
            detail = obs_c if (obs_c and obs_c.lower() != fpr_c.lower()) else (
                notes_c if (notes_c and notes_c.lower() != fpr_c.lower()) else ""
            )
            return f"{human_lbl} — {detail}" if detail else human_lbl
        if fpr_c:
            if obs_c and obs_c.lower() not in fpr_c.lower() and fpr_c.lower() not in obs_c.lower():
                return f"{fpr_c} — {obs_c}"
            return fpr_c
        if obs_c:
            return obs_c
        if notes_c:
            return notes_c
        return f"Eliminated during independent verification ({raw_state or status})."

    # CONFIRMED / INCONCLUSIVE / other active states: prefer concrete observed_behavior over bare notes
    if obs_c:
        return obs_c
    if notes_c:
        return notes_c
    if fpr_c and not is_slug:
        return fpr_c
    if status == "CONFIRMED":
        return "Independently reproduced and cryptographically sealed by independent verifier."
    return f"Independent verification verdict: {raw_state or status}"


def load_verification_decisions(project_dir: Path | None, run_id: str = "") -> dict[str, dict[str, Any]]:
    """
    Aggregate authoritative live and post-run verification verdicts for a project/run.
    Returns a lookup dict keyed by finding_id (and fallback title||endpoint) with:
      {status: 'CONFIRMED'|'FALSE_POSITIVE'|'PENDING', comment, verified_by, verified_at, source, raw_state}
    """
    decisions: dict[str, dict[str, Any]] = {}
    if not project_dir or not project_dir.is_dir():
        return decisions

    def _put(fid: str, title: str, endpoint: str, rec: dict[str, Any], priority: int = 1) -> None:
        for key in (str(fid or "").strip(), _norm_key(title, endpoint) if title else ""):
            if not key:
                continue
            existing = decisions.get(key)
            if existing is None or priority >= int(existing.get("_prio", 0)):
                r = dict(rec)
                r["_prio"] = priority
                decisions[key] = r

    # Source 1 (priority 1): p08_validated_findings dataset (8/9-step validation)
    p08_paths = [project_dir / "datasets" / "p08_validated_findings.json"]
    if run_id:
        p08_paths.insert(0, project_dir / "runs" / run_id / "datasets" / "p08_validated_findings.json")
    p08: dict[str, Any] = {}
    for pp in p08_paths:
        if pp.is_file():
            p08 = _safe_json(pp, {}) or {}
            if p08:
                break
    # Also check SQLite datasets table if p08_validated_findings is stored there
    db = project_dir / "state.db"
    if not p08 and db.is_file():
        con_p08 = None
        try:
            con_p08 = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=1.5)
            row = con_p08.execute(
                "SELECT payload_json FROM phase_executions WHERE phase='p08_validated_findings' ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            if row and row[0]:
                p08 = json.loads(row[0])
        except Exception:
            pass
        finally:
            if con_p08 is not None:
                try:
                    con_p08.close()
                except Exception:
                    pass

    # Phase 4.7.1 / 4.8.4 GAP-03: Pre-load AG-12 verification_records lists keyed by (run_id, target_id)
    # plus historical evidence_records IDs so valid seals are preserved and invalid guard-failure rows cannot clobber valid verdicts.
    _ver_lists_by_run_tid: dict[tuple[str, str], list[dict[str, Any]]] = {}
    _ver_lists_by_empty_run_tid: dict[str, list[dict[str, Any]]] = {}
    _hist_ev_by_run_fid: dict[tuple[str, str], list[str]] = {}
    _known_ev_ids: set[str] = set()
    _meta_by_fid: dict[str, tuple[str, str]] = {}
    _finding_row_by_run_fid: dict[tuple[str, str], dict[str, Any]] = {}
    if db.is_file():
        _vcon = None
        try:
            _vcon = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=1.5)
            _vcon.row_factory = sqlite3.Row
            _vtbl = {r[0] for r in _vcon.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "evidence_records" in _vtbl:
                for _er in _vcon.execute("SELECT run_id, finding_id, evidence_id FROM evidence_records").fetchall():
                    _eid = str(_er["evidence_id"] or "").strip()
                    _erid = str(_er["run_id"] or "").strip()
                    _efid = str(_er["finding_id"] or "").strip()
                    if _eid:
                        _known_ev_ids.add(_eid)
                        if _efid:
                            _hist_ev_by_run_fid.setdefault((_erid, _efid), []).append(_eid)
            for _vt_name in ("verification_records", "independent_verifications"):
                if _vt_name in _vtbl:
                    for _vr in _vcon.execute(f"SELECT * FROM {_vt_name} ORDER BY rowid ASC").fetchall():
                        _vd = dict(_vr)
                        if str(_vd.get("target_type") or "finding") != "finding":
                            continue
                        if "independent_evidence_refs" not in _vd and _vd.get("independent_evidence_refs_json") is not None:
                            try:
                                _vd["independent_evidence_refs"] = json.loads(_vd["independent_evidence_refs_json"])
                            except Exception:
                                _vd["independent_evidence_refs"] = []
                        _tid = str(_vd.get("target_id") or "").strip()
                        _v_rid = str(_vd.get("run_id") or "").strip()
                        if _tid:
                            if _v_rid:
                                _ver_lists_by_run_tid.setdefault((_v_rid, _tid), []).append(_vd)
                            else:
                                _ver_lists_by_empty_run_tid.setdefault(_tid, []).append(_vd)
        except Exception:
            pass
        finally:
            if _vcon is not None:
                try:
                    _vcon.close()
                except Exception:
                    pass

    def _gate_confirmed_status(item_dict: dict[str, Any], raw_st: str) -> tuple[str, str, dict[str, Any]]:
        if raw_st != "CONFIRMED":
            return raw_st, str(item_dict.get("classification") or raw_st), {}
        try:
            from nexus.finding_accuracy import (
                enforce_confirmed_promotion_gate as _gate_fn,
                select_authoritative_verification_record as _sel_auth_fn,
            )
            fid_k = str(item_dict.get("id") or item_dict.get("finding_id") or "").strip()
            eff_r = str(item_dict.get("run_id") or run_id or "").strip()
            cand_vlist = list(_ver_lists_by_run_tid.get((eff_r, fid_k)) or []) if eff_r else []
            if not cand_vlist and not eff_r:
                for (_kr, _kt), _kvlist in _ver_lists_by_run_tid.items():
                    if _kt == fid_k:
                        cand_vlist = list(_kvlist)
                        eff_r = _kr
                        break
            if not cand_vlist:
                cand_vlist = list(_ver_lists_by_empty_run_tid.get(fid_k) or [])
            hist_eids = list(_hist_ev_by_run_fid.get((eff_r, fid_k)) or []) + list(_hist_ev_by_run_fid.get(("", fid_k)) or [])
            matched_v, _ = _sel_auth_fn(
                cand_vlist,
                finding=item_dict,
                historical_evidence_ids=hist_eids or None,
                known_evidence_ids=_known_ev_ids if _known_ev_ids else None,
            )
            g = _gate_fn(
                item_dict,
                verification_record=matched_v,
                project_id=str(item_dict.get("project_id") or project_dir.name),
                run_id=eff_r,
                historical_record=True,
                historical_evidence_ids=hist_eids or None,
            )
            if g["allowed_confirmed"]:
                return "CONFIRMED", "Confirmed", g["verification_provenance"]
            if g["authoritative_state"] == "Rejected":
                return "FALSE_POSITIVE", "Rejected", g["verification_provenance"]
            return "HISTORICAL_UNSEALED", g["authoritative_state"], g["verification_provenance"]
        except Exception:
            return "HISTORICAL_UNSEALED", "Historical_Unsealed_Awaiting_AG12", {}

    for bucket_name, bucket_status in (
        ("false_positives", "FALSE_POSITIVE"),
        ("rejected", "FALSE_POSITIVE"),
        ("confirmed", "CONFIRMED"),
        ("all_findings", ""),
    ):
        for item in (p08.get(bucket_name) or []):
            if not isinstance(item, dict):
                continue
            cls_low = str(item.get("classification") or item.get("validation_status") or "").strip().lower()
            st = bucket_status
            if not st:
                if cls_low in _FP_STATES or item.get("is_false_positive"):
                    st = "FALSE_POSITIVE"
                elif cls_low in _CONFIRMED_STATES:
                    st = "CONFIRMED"
                else:
                    st = "PENDING"
            if st == "PENDING":
                continue
            st, raw_state_eff, prov_eff = _gate_confirmed_status(item, st)
            reasons = item.get("false_positive_reasons") or item.get("rejection_reasons") or []
            reason_txt = (
                str(item.get("false_positive_reason") or item.get("rejection_reason") or item.get("validation_note") or "").strip()
                or ("; ".join(str(x) for x in reasons) if isinstance(reasons, list) else str(reasons))
            )
            if not reason_txt and st == "FALSE_POSITIVE":
                reason_txt = f"Classified as {item.get('classification') or 'False Positive'} during validation."
            elif not reason_txt and st == "HISTORICAL_UNSEALED":
                reason_txt = str(prov_eff.get("limitations") or "Historical unsealed finding awaiting AG-12 independent verification.")
            _fid_s1 = str(item.get("id") or item.get("finding_id") or "")
            _tit_s1 = str(item.get("title") or "")
            _ep_s1 = str(item.get("endpoint") or "/")
            if _fid_s1 and (_tit_s1 or _ep_s1):
                _meta_by_fid[_fid_s1] = (_tit_s1, _ep_s1)
            _put(
                _fid_s1,
                _tit_s1,
                _ep_s1,
                {
                    "status": st,
                    "raw_state": raw_state_eff,
                    "comment": reason_txt,
                    "verified_by": str(prov_eff.get("verified_by") or item.get("verified_by_agent") or "STRIX Validation Engine"),
                    "verified_at": str(prov_eff.get("verified_at") or item.get("verified_at") or item.get("updated_at") or _utc_now()),
                    "evidence_refs": list(prov_eff.get("independent_evidence_refs") or item.get("independent_evidence_refs") or []),
                    "independent_verified": bool(st == "CONFIRMED"),
                    "verification_seal_sha256": str(prov_eff.get("seal_sha256") or ""),
                    "source": "p08_validated_findings",
                },
                priority=2 if st == "FALSE_POSITIVE" else (3 if st == "CONFIRMED" else 1),
            )

    # Source 2 (priority 2): SQLite run_findings table
    if db.is_file():
        con = None
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=1.5)
            con.row_factory = sqlite3.Row
            q = "SELECT * FROM run_findings WHERE run_id=?" if run_id else "SELECT * FROM run_findings"
            for r in con.execute(q, (run_id,) if run_id else ()).fetchall():
                d = dict(r)
                if isinstance(d.get("raw_json"), str) and d.get("raw_json"):
                    try:
                        _rj = json.loads(d["raw_json"])
                        if isinstance(_rj, dict):
                            d["raw"] = _rj
                            if "evidence_refs" in _rj and "evidence_refs" not in d:
                                d["evidence_refs"] = _rj["evidence_refs"]
                    except Exception:
                        pass
                _fid_s2 = str(d.get("finding_id") or "")
                _rid_s2 = str(d.get("run_id") or run_id or "")
                _tit_s2 = str(d.get("title") or "")
                _ep_s2 = str(d.get("endpoint") or "/")
                if _fid_s2 and (_tit_s2 or _ep_s2):
                    _meta_by_fid[_fid_s2] = (_tit_s2, _ep_s2)
                if _fid_s2:
                    _finding_row_by_run_fid[(_rid_s2, _fid_s2)] = d
                cls_low = str(d.get("classification") or "").strip().lower()
                if cls_low in _FP_STATES:
                    st = "FALSE_POSITIVE"
                elif cls_low in _CONFIRMED_STATES:
                    st = "CONFIRMED"
                else:
                    continue
                st, raw_state_eff, prov_eff = _gate_confirmed_status(d, st)
                _put(
                    _fid_s2,
                    _tit_s2,
                    _ep_s2,
                    {
                        "status": st,
                        "raw_state": raw_state_eff,
                        "comment": str(prov_eff.get("limitations") or d.get("validation_method") or ""),
                        "verified_by": str(prov_eff.get("verified_by") or ""),
                        "verified_at": str(prov_eff.get("verified_at") or ""),
                        "independent_verified": bool(st == "CONFIRMED"),
                        "verification_seal_sha256": str(prov_eff.get("seal_sha256") or ""),
                        "source": "run_findings",
                    },
                    priority=2 if st == "FALSE_POSITIVE" else (3 if st == "CONFIRMED" else 1),
                )

            # Source 3 (priority 3 — HIGHEST): Authoritative AG-12 independent verification_records
            tbls = {x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "verification_records" in tbls:
                from nexus.finding_accuracy import select_authoritative_verification_record as _s3_sel_auth
                vq = (
                    "SELECT * FROM verification_records WHERE run_id=? ORDER BY rowid ASC"
                    if run_id
                    else "SELECT * FROM verification_records ORDER BY rowid ASC"
                )
                s3_finding_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
                s3_chain_rows: list[dict[str, Any]] = []
                for r in con.execute(vq, (run_id,) if run_id else ()).fetchall():
                    d = dict(r)
                    _ttype = str(d.get("target_type") or "finding").strip().lower()
                    _tid_s3 = str(d.get("target_id") or d.get("finding_id") or "").strip()
                    if not _tid_s3:
                        continue
                    if _ttype == "attack_chain":
                        s3_chain_rows.append(d)
                    else:
                        s3_finding_groups.setdefault((str(d.get("run_id") or run_id or ""), _tid_s3), []).append(d)

                for (_grp_rid, _tid_s3), _grp_recs in s3_finding_groups.items():
                    _known_tit, _known_ep = _meta_by_fid.get(_tid_s3, ("", ""))
                    _f_obj = dict(_finding_row_by_run_fid.get((_grp_rid, _tid_s3)) or {
                        "finding_id": _tid_s3,
                        "project_id": project_dir.name,
                        "run_id": _grp_rid,
                        "title": _known_tit,
                        "endpoint": _known_ep or "/",
                    })
                    _hist_eids = list(_hist_ev_by_run_fid.get((_grp_rid, _tid_s3)) or []) + list(_hist_ev_by_run_fid.get(("", _tid_s3)) or [])
                    d, chk = _s3_sel_auth(
                        _grp_recs,
                        finding=_f_obj,
                        historical_evidence_ids=_hist_eids or None,
                        known_evidence_ids=_known_ev_ids if _known_ev_ids else None,
                    )
                    if d is None or chk is None or not chk["valid"]:
                        continue
                    res_st = str(d.get("resulting_state") or d.get("verdict") or "").strip().lower()
                    verd_st = str(d.get("verdict") or "").strip().lower()
                    fp_reason = str(d.get("false_positive_reason") or "").strip()
                    notes = str(d.get("notes") or "").strip()
                    if res_st in _FP_STATES or verd_st in _FP_STATES:
                        st = "FALSE_POSITIVE"
                    elif bool(d.get("independent_verified")) and verd_st == "accepted" and res_st == "confirmed":
                        st = "CONFIRMED"
                    else:
                        continue
                    obs_beh = _strip_seal_meta_text(str(d.get("observed_behavior") or ""))
                    comment = _format_human_verification_comment(
                        st, fp_reason=fp_reason, notes=notes, observed=obs_beh, raw_state=res_st
                    )
                    ev_refs = list(d.get("independent_evidence_refs") or [])
                    _put(
                        _tid_s3,
                        _known_tit,
                        _known_ep,
                        {
                            "status": st,
                            "raw_state": str(d.get("resulting_state") or d.get("verdict") or st),
                            "comment": comment,
                            "reason_code": _strip_seal_meta_text(fp_reason),
                            "observed_behavior": obs_beh,
                            "verified_by": str(d.get("verifier_agent") or "AG-12 Verification-Team-Lead"),
                            "verified_at": str(d.get("verified_at") or d.get("created_at") or _utc_now()),
                            "evidence_refs": ev_refs,
                            "independent_verified": bool(st == "CONFIRMED"),
                            "verification_seal_sha256": str(d.get("seal_sha256") or ""),
                            "source": "verification_records",
                        },
                        priority=3,
                    )

                for d in s3_chain_rows:
                    res_st = str(d.get("resulting_state") or d.get("verdict") or "").strip().lower()
                    verd_st = str(d.get("verdict") or "").strip().lower()
                    fp_reason = str(d.get("false_positive_reason") or "").strip()
                    notes = str(d.get("notes") or "").strip()
                    _tid_s3 = str(d.get("target_id") or "")
                    ev_refs: list[str] = []
                    try:
                        ev_refs = json.loads(d.get("independent_evidence_refs_json") or "[]")
                    except Exception:
                        pass
                    if not ev_refs:
                        continue
                    if res_st in _FP_STATES or verd_st in _FP_STATES:
                        st = "FALSE_POSITIVE"
                    elif bool(d.get("independent_verified")) and verd_st == "accepted" and res_st == "confirmed":
                        _cseal = str(d.get("seal_sha256") or "").strip()
                        st = "CONFIRMED" if len(_cseal) == 64 else "HISTORICAL_UNSEALED"
                    else:
                        continue
                    obs_beh = _strip_seal_meta_text(str(d.get("observed_behavior") or ""))
                    comment = _format_human_verification_comment(
                        st, fp_reason=fp_reason, notes=notes, observed=obs_beh, raw_state=res_st
                    )
                    _put(
                        _tid_s3,
                        "",
                        "",
                        {
                            "status": st,
                            "raw_state": str(d.get("resulting_state") or d.get("verdict") or st),
                            "comment": comment,
                            "reason_code": _strip_seal_meta_text(fp_reason),
                            "observed_behavior": obs_beh,
                            "verified_by": str(d.get("verifier_agent") or "AG-12 Verification-Team-Lead"),
                            "verified_at": str(d.get("verified_at") or d.get("created_at") or _utc_now()),
                            "evidence_refs": ev_refs,
                            "source": "verification_records",
                        },
                        priority=3,
                    )
        except Exception:
            pass
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass

    return decisions


def render_finding_markdown(vuln: dict[str, Any]) -> str:
    """Render a finding dict in the exact standard vulnerabilities/<id>.md format."""
    fid = str(vuln.get("id") or vuln.get("finding_id") or "vuln-unknown")
    title = str(vuln.get("title") or fid)
    sev = str(vuln.get("severity") or "medium").upper()
    found = str(vuln.get("found_at") or vuln.get("timestamp") or vuln.get("created_at") or _utc_now())
    target = str(vuln.get("target") or vuln.get("affected_url") or "")
    endpoint = str(vuln.get("endpoint") or "/")
    method = str(vuln.get("method") or "GET").upper()
    cvss = vuln.get("cvss") or vuln.get("cvss_score") or ""
    cwe = str(vuln.get("cwe") or "")
    conf = str(vuln.get("confidence") or "Medium")
    desc = str(vuln.get("description") or "").strip()
    evidence = str(vuln.get("evidence") or "").strip()
    poc_steps = str(vuln.get("poc_description") or vuln.get("reproduction_steps") or "").strip()
    poc_code = str(vuln.get("poc_script_code") or vuln.get("poc") or "").strip()
    tech_analysis = str(vuln.get("technical_analysis") or "").strip()
    sev_change = str(vuln.get("severity_change_conditions") or "").strip()
    impact = str(vuln.get("impact") or "").strip()
    counter = str(vuln.get("counterevidence") or "").strip()
    remed = str(vuln.get("remediation") or vuln.get("remediation_steps") or "").strip()
    assumptions = str(vuln.get("assumptions") or "").strip()
    fix_effort = str(vuln.get("fix_effort") or "").strip()

    lines = [
        f"# {title}",
        "",
        f"**ID:** {fid}",
        f"**Severity:** {sev}",
        f"**Found:** {found}",
    ]
    if target:
        lines.append(f"**Target:** {target}")
    lines.append(f"**Endpoint:** {endpoint}")
    lines.append(f"**Method:** {method}")
    if cwe:
        lines.append(f"**CWE:** {cwe}")
    if cvss != "":
        lines.append(f"**CVSS:** {cvss}")
    lines.append(f"**Confidence:** {conf}")
    if fix_effort:
        lines.append(f"**Fix Effort:** {fix_effort}")
    lines.append("")

    if desc:
        lines.extend(["## Description", "", desc, ""])
    if evidence:
        lines.extend(["## Evidence", "", evidence, ""])
    if impact:
        lines.extend(["## Impact", "", impact, ""])
    if counter:
        lines.extend(["## Counterevidence", "", counter, ""])
    if sev_change:
        lines.extend(["## What Would Change This Severity", "", sev_change, ""])
    if tech_analysis:
        lines.extend(["## Technical Analysis", "", tech_analysis, ""])
    if poc_steps or poc_code:
        lines.extend(["## Proof of Concept", ""])
        if poc_steps:
            lines.extend([poc_steps, ""])
        if poc_code:
            if poc_code.startswith("```"):
                lines.extend([poc_code, ""])
            else:
                lang = "python" if ("import " in poc_code or "requests." in poc_code or "urllib." in poc_code) else "bash"
                lines.extend([f"```{lang}", poc_code, "```", ""])
    if remed:
        lines.extend(["## Remediation", "", remed, ""])
    if assumptions:
        lines.extend(["## Assumptions", "", assumptions, ""])
    return "\n".join(lines).rstrip() + "\n"


def render_false_positive_document(
    vuln: dict[str, Any],
    original_md: str,
    decision: dict[str, Any],
) -> str:
    """
    Save a false-positive finding as a full formatted Markdown document (matching regular
    finding reports) with a prominent FALSE POSITIVE comment banner and human-readable
    independent verification rationale.
    """
    fid = str(vuln.get("id") or vuln.get("finding_id") or "vuln-unknown")
    sev = str(vuln.get("severity") or "info").upper()
    method = str(vuln.get("method") or "").strip().upper()
    endpoint = str(vuln.get("endpoint") or "").strip()
    target = str(vuln.get("target") or "").strip()
    verified_by = str(decision.get("verified_by") or "Independent Verification Engine")
    verified_at = str(decision.get("verified_at") or _utc_now())
    reason_code = _strip_seal_meta_text(str(decision.get("reason_code") or ""))
    comment = _format_human_verification_comment(
        "FALSE_POSITIVE",
        fp_reason=reason_code or str(decision.get("comment") or ""),
        observed=str(decision.get("observed_behavior") or ""),
        notes=str(decision.get("comment") or ""),
    )
    ev_refs = decision.get("evidence_refs") or []

    # Format affected location cleanly (avoid printing bogus `GET /` for non-HTTP mobile/APK findings)
    is_non_http_target = bool(target) and not re.search(r"https?://", target, re.I)
    if endpoint and endpoint not in ("/", "—"):
        loc_label = "Component" if is_non_http_target else "Endpoint"
        loc_val = endpoint if (is_non_http_target or not method or method in endpoint.upper()) else f"{method} {endpoint}"
    elif is_non_http_target:
        loc_label = "Target Component"
        loc_val = target
    else:
        loc_label = "Endpoint"
        loc_val = f"{method or 'GET'} {endpoint or '/'}"

    body = (original_md or "").strip()
    if not body:
        body = render_finding_markdown(vuln).strip()
    # Avoid double-wrapping if already prefixed
    if body.startswith("<!-- FALSE POSITIVE:"):
        return body + "\n"

    clean_refs = [
        re.sub(r"^/(?:[A-Za-z0-9_.-]+/)*\.strix/ctf_projects/[A-Za-z0-9_-]+/", "", str(x))
        for x in ev_refs[:8]
    ]

    header_lines = [
        f"<!-- FALSE POSITIVE: {fid} removed from active findings after verification. Comment: {comment} -->",
        "",
        "> **[FALSE POSITIVE — REJECTED & ARCHIVED AFTER INDEPENDENT VERIFICATION]**",
        ">",
        "> - **Disposition:** `FALSE POSITIVE` (Archived out of active `vulnerabilities/` findings)",
        f"> - **Original Finding ID:** `{fid}` | **Original Severity:** `{sev}` | **{loc_label}:** `{loc_val}`",
        f"> - **Reviewed By:** `{verified_by}` | **Reviewed At:** `{verified_at}`",
    ]
    if reason_code and reason_code.lower() != comment.lower():
        header_lines.append(f"> - **Rejection Code:** `{reason_code}`")
    header_lines.append(f"> - **False Positive Comment:** {comment}")
    if clean_refs:
        header_lines.append(f"> - **Verification Evidence Refs:** `{', '.join(clean_refs)}`")
    header_lines.extend([
        "",
        "## False Positive Comment",
        "",
        comment,
        "",
        "---",
        "",
        body,
        "",
    ])
    return "\n".join(header_lines)


def _load_native_vulns(run_dir: Path | None) -> list[dict[str, Any]]:
    if not run_dir or not run_dir.is_dir():
        return []
    raw = _safe_json(run_dir / "vulnerabilities.json", [])
    if isinstance(raw, dict):
        raw = raw.get("vulnerabilities") or raw.get("findings") or []
    return [x for x in (raw or []) if isinstance(x, dict)]


def _match_decision(vuln: dict[str, Any], decisions: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    fid = str(vuln.get("id") or vuln.get("finding_id") or "").strip()
    if fid and fid in decisions:
        return decisions[fid]
    nk = _norm_key(str(vuln.get("title") or ""), str(vuln.get("endpoint") or "/"))
    if nk in decisions:
        return decisions[nk]
    return None


_SECRET_REDACT_RE = re.compile(
    r"((?:sess_id|kf_session|public_token|enctoken|access_token|refresh_token|api_secret|client_secret|authorization|bearer)[\s:=\"']+)([A-Za-z0-9._~+/-]{10,})",
    re.IGNORECASE,
)
_GOOGLE_KEY_REDACT_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{25,}\b")
_GENERIC_TOKEN_REDACT_RE = re.compile(
    r"\b(?:sk_live|sk_test|rk_live|ghp|gho|ghu|ghs|ghr|xoxb|xoxp|AKIA|nvapi-|hf_|gsk_|sk-or-v1-|sk-orca-|oc_sk_)[A-Za-z0-9_-]{12,}\b"
)
_JWT_REDACT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b")
_COOKIE_HDR_REDACT_RE = re.compile(r"(?im)(^(?:cookie|set-cookie)\s*:\s*)([^\r\n]+)")
_PRIVKEY_REDACT_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")


def _redact_live_evidence(text: str) -> str:
    if not text:
        return ""
    s = str(text)
    s = _PRIVKEY_REDACT_RE.sub("<REDACTED_PRIVATE_KEY>", s)
    s = _JWT_REDACT_RE.sub("<REDACTED_JWT_TOKEN>", s)
    s = _GOOGLE_KEY_REDACT_RE.sub(lambda m: f"{m.group(0)[:8]}...<REDACTED_GOOGLE_API_KEY>", s)
    s = _GENERIC_TOKEN_REDACT_RE.sub("<REDACTED_API_KEY>", s)
    s = _SECRET_REDACT_RE.sub(lambda m: f"{m.group(1)}[REDACTED]", s)
    s = _COOKIE_HDR_REDACT_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2).split('=', 1)[0]}=[REDACTED]" if "=" in m.group(2) else f"{m.group(1)}[REDACTED]",
        s,
    )
    try:
        from enterprise.safety import redact_sensitive as _ent_redact
        s = _ent_redact(s)
    except Exception:
        pass
    return s


def _extract_target_urls(vuln: dict[str, Any]) -> list[str]:
    urls: list[str] = []
    for k in ("target", "affected_url", "url"):
        raw = str(vuln.get(k) or "").strip()
        if not raw:
            continue
        for m in re.findall(r"https?://[^\s,;'\"<>]+", raw):
            u = m.rstrip(").,;/")
            if u and u not in urls:
                urls.append(u)
        if not urls and re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?$", raw):
            urls.append(f"https://{raw}")
    return urls


_GENERIC_LEAF_TOKENS = {
    "index", "login", "logout", "status", "health", "search", "admin", "users",
    "config", "profile", "account", "public", "static", "assets", "version", "index.html",
}


def _endpoint_tokens_for_match(raw_ep: str) -> list[str]:
    toks: list[str] = []
    for part in str(raw_ep or "").split(","):
        s = part.strip().split("?", 1)[0].lower()
        if not s or s == "/":
            continue
        s_clean = re.sub(r"\{[^}]+\}.*$", "", s).rstrip("/")
        if len(s_clean) >= 4 and s_clean not in toks:
            toks.append(s_clean)
        # Also include distinctive API leaf path (e.g. `/bringtripplan` from `/api/aramco/bringtripplan`)
        # so Python verification scripts using `base + "/BringTripPlan"` match cleanly.
        segs = [seg for seg in s_clean.split("/") if seg]
        if len(segs) >= 2:
            leaf = segs[-1]
            if len(leaf) >= 6 and leaf not in _GENERIC_LEAF_TOKENS:
                leaf_tok = f"/{leaf}"
                if leaf_tok not in toks:
                    toks.append(leaf_tok)
    return toks


def _command_targets_ep_token(cmd_low: str, tok: str) -> bool:
    if tok not in cmd_low:
        return False
    idx = cmd_low.find(tok)
    while idx != -1:
        end_i = idx + len(tok)
        if end_i >= len(cmd_low) or cmd_low[end_i] in ("/", "?", " ", "'", '"', "&", "\n", "\r", ";", ")", "}"):
            return True
        if tok.endswith("/"):
            return True
        idx = cmd_low.find(tok, idx + 1)
    return False


def _detect_live_technical_false_positive(
    vuln: dict[str, Any],
    discoverer_outputs: list[str],
) -> tuple[bool, str]:
    """
    Fail-closed technical counterevidence & false-positive detector for common scanner/LLM hallucinations:
      1. WAF/HTTP 403/401/429 block responses claimed as Reflected XSS without unencoded DOM/HTML reflection proof.
      2. Standard HTTP OPTIONS `Allow:` preflight responses claimed as CORS misconfiguration without
         `Access-Control-Allow-Origin` reflection + `Access-Control-Allow-Credentials: true`.
      3. SSRF / Cloud IMDS metadata retrieval claimed purely from response-length differential
         (e.g. Cloudflare 3.2 KB challenge HTML vs 1.9 KB 404) without actual metadata/internal body markers.
    """
    title_low = str(vuln.get("title") or "").lower()
    cwe_up = str(vuln.get("cwe") or "").upper()
    ev_raw = str(vuln.get("evidence") or "")
    ev_low = ev_raw.lower()
    tech_low = str(vuln.get("technical_analysis") or "").lower()
    counter_low = str(vuln.get("counterevidence") or "").lower()
    combined_low = f"{ev_low}\n{tech_low}\n{counter_low}"
    disc_blob_low = "\n".join(discoverer_outputs).lower()

    # 1. Reflected XSS claimed on HTTP 403/429 WAF block without HTTP 200 unencoded reflection proof
    if "xss" in title_low or "CWE-79" in cwe_up:
        has_403_only = (
            bool(re.search(r"response:\s*403\b|\b403\s+forbidden\b", ev_low))
            and not bool(re.search(r"http/[12](?:\.\d)?\s+200\b|response:\s*200\b", ev_low))
        )
        admits_unvalidated = (
            "not fully validated for successful script execution" in counter_low
            or "prevented direct validation of xss" in counter_low
        )
        if has_403_only or (admits_unvalidated and "403" in ev_low):
            return (
                True,
                "Live Verification Rejected (CWE-79 False Positive): Claimed XSS probe returned HTTP 403 Forbidden (WAF block) with no unencoded HTML/DOM payload reflection in an HTTP 200 response.",
            )

    # 2. CORS preflight `Allow:` header claimed as CORS vulnerability without ACAO origin reflection
    if "cors" in title_low or "CWE-942" in cwe_up:
        has_acao_reflection = (
            "access-control-allow-origin:" in ev_low
            and any(m in ev_low for m in ("evil", "attacker", "null", "*"))
        )
        admits_no_acao = "without evidence of access-control-allow-origin reflection" in counter_low
        if admits_no_acao or ("allow: options" in ev_low and not has_acao_reflection):
            return (
                True,
                "Live Verification Rejected (CWE-942 False Positive): Standard HTTP OPTIONS `Allow:` header observed without arbitrary `Access-Control-Allow-Origin` reflection or `Access-Control-Allow-Credentials: true`.",
            )

    # 3. SSRF / Cloud IMDS claimed purely from response-size difference or Cloudflare challenge HTML
    if "ssrf" in title_low or "CWE-918" in cwe_up or "metadata" in title_low:
        imds_markers = (
            "accesskeyid",
            "secretaccesskey",
            "instanceprofilearn",
            "ami-id",
            "instance-id",
            "security-credentials",
            "iam/info",
            "root:x:0:0",
        )
        # Note: payload URLs themselves mention `security-credentials` or `iam/info`; require actual response JSON/body markers!
        real_imds_body = any(
            m in ev_low
            for m in ("\"accesskeyid\"", "\"secretaccesskey\"", "\"instanceprofilearn\"", "\"code\" : \"success\"", "ami-0", "i-0", "root:x:0:0")
        )
        relies_on_size_diff = any(
            p in combined_low
            for p in ("response size difference", "larger response confirms", "bytes vs ", "size differential")
        )
        cf_challenge_in_raw = any(
            p in disc_blob_low
            for p in ("performing security verification", "widget containing a cloudflare security challenge", "just a moment...")
        )
        if (relies_on_size_diff and not real_imds_body) or (cf_challenge_in_raw and not real_imds_body):
            return (
                True,
                "Live Verification Rejected (CWE-918 False Positive): Claimed SSRF/IMDS retrieval relied on response-size difference (Cloudflare challenge HTML vs 404 baseline) with zero AWS IMDS metadata fields in response body.",
            )

    return False, ""


def _detect_claim_counterevidence_contradiction(vuln: dict[str, Any]) -> str:
    """
    Detect when a finding's own Counterevidence/Description refutes an escalation claim
    (e.g., claiming 'Enables JWT Token Forgery' when Counterevidence proves the handler uses
    Basic base64(user:password), rejects JWTs with 500 FormatException, and never calls a JWT library).
    Prevents hallucinated or non-working PoC steps from being presented without explicit calibration.
    """
    title_low = str(vuln.get("title") or "").lower()
    impact_low = str(vuln.get("impact") or "").lower()
    poc_low = f"{vuln.get('poc_description') or ''}\n{vuln.get('poc_script_code') or ''}".lower()
    desc_low = str(vuln.get("description") or "").lower()
    counter_low = str(vuln.get("counterevidence") or "").lower()
    claims_blob = f"{title_low}\n{impact_low}\n{poc_low}"
    refute_blob = f"{desc_low}\n{counter_low}"

    if any(k in claims_blob for k in ("jwt token forgery", "forge valid jwt", "rs256→hs256", "rs256->hs256", "algorithm confusion")):
        jwt_refuted = any(
            m in refute_blob
            for m in (
                "no jwt signature validation code path",
                "never reaches a jwt library",
                "not jwt validation",
                "attacks against these endpoints fail with 500",
                "produce 500 formatexception",
                "system.convert.frombase64string failure",
                "expects bearer tokens in base64(user:password)",
            )
        )
        if jwt_refuted:
            return (
                "Self-Counterevidence Contradiction Detected: Although the finding title/PoC proposes RS256->HS256 JWT token forgery, "
                "recorded Counterevidence demonstrates the endpoint handler expects `base64(user:password)` (`BasicAuthenticationAttribute`), "
                "never reaches a JWT validation library, and fails all forged JWT tokens with HTTP 500 `FormatException`. "
                "Proven scope is limited to permissive CORS reflection (`Access-Control-Allow-Origin` + `Access-Control-Allow-Credentials: true`); "
                "JWT forgery was NOT achieved and MUST NOT be treated as a confirmed auth bypass."
            )

    if any(
        m in counter_low
        for m in (
            "unable to reproduce the finding",
            "unable to reproduce this finding",
            "could not reproduce the finding",
            "could not confirm the vulnerability",
            "not vulnerable to this",
            "false positive",
        )
    ) or (
        ("sqli" in claims_blob and "sqli" in counter_low and "did not succeed" in counter_low)
        or ("bypass" in title_low and "bypass" in counter_low and "did not succeed" in counter_low)
        or ("waf" in counter_low and "blocked by waf in all probes" in counter_low)
    ):
        return (
            "Verification Calibration Notice: Recorded counterevidence indicates that the proposed exploitation attempt did not succeed end-to-end "
            "and must be scoped strictly to the verified low-level behavior observed in raw tool responses."
        )
    return ""


_VULN_CLASS_PATTERNS: dict[str, re.Pattern[str]] = {
    "cors": re.compile(r"\bcors\b|cross[-_ ]origin|cwe-942|access-control-allow-origin", re.ASCII),
    "tls_cipher": re.compile(r"\bcipher|\brc4\b|\b3des\b|cwe-327|deprecated[-_ ]?tls|tls[-_ ]?1\.[01]|tls[-_ ]?protocol|sweet32", re.ASCII),
    "trust_all_tls": re.compile(r"trust[-_ ]?all[-_ ]?tls|trustmanager|pinning|ssl[^\n]{0,120}bypass|cwe-295", re.ASCII),
    "cookie_flag": re.compile(r"httponly|samesite|secure[-_ ]?flag|missing[-_ ]?(?:secure|httponly)|cookie[-_ ]?(?:flag|flags|attribute|attributes|security|missing)|cwe-614|cwe-1004", re.ASCII),
    "clickjacking": re.compile(r"clickjack|x-frame|frame-ancestors|cwe-1021", re.ASCII),
    "brute_force": re.compile(r"brute[-_ ]?force|rate[-_ ]?limit|lockout|cwe-307", re.ASCII),
    "jwt": re.compile(r"\bjwt\b|json[-_ ]web[-_ ]token|jwks|alg=none|cwe-347", re.ASCII),
    "idor": re.compile(r"\bidor\b|\bbola\b|broken[-_ ]object|cwe-639", re.ASCII),
    "sqli": re.compile(r"\bsqli\b|sql[-_ ]?injection|cwe-89", re.ASCII),
    "xss": re.compile(r"\bxss\b|cross[-_ ]site[-_ ]scripting|cwe-79", re.ASCII),
    "ssrf": re.compile(r"\bssrf\b|server[-_ ]side[-_ ]request|cwe-918", re.ASCII),
    "smb": re.compile(r"\bsmb|smbv1", re.ASCII),
    "stack_trace": re.compile(r"stack[-_ ]?trace|verbose[-_ ]?error|cwe-209|nullreferenceexception", re.ASCII),
    "hardcoded_secret": re.compile(r"\bhardcoded\b|google_api_key|api[-_ ]?key[-_ ]?(?:leak|disclos|exposed|hardcoded)|cwe-798", re.ASCII),
    "info_disclosure": re.compile(r"info[-_ ]?disclos|information[-_ ]?disclos|directory[-_ ]?listing|backup[-_ ]?file|sensitive[-_ ]?file", re.ASCII),
    "security_header": re.compile(r"security[-_ ]?header|cwe-693|hsts|strict-transport-security|referrer-policy|permissions-policy", re.ASCII),
}

_EMBEDDED_VULN_ID_RE = re.compile(
    r"(?:verify[_-]?|ag12[-_]verify[-_]?|\.ag12[-_]verify[-_]?|_)v(?:uln)?[_-]?(\d{2,5})\b",
    re.ASCII,
)


def _vuln_class_tags(text: str) -> set[str]:
    low = str(text or "").lower()
    if not low:
        return set()
    return {k for k, rx in _VULN_CLASS_PATTERNS.items() if rx.search(low)}


def _embedded_vuln_ids(text: str) -> set[str]:
    low = str(text or "").lower()
    if "v" not in low:
        return set()
    return {f"vuln-{int(m.group(1)):04d}" for m in _EMBEDDED_VULN_ID_RE.finditer(low)}


def _is_tags_and_ids_compatible(c_cls: set[str], emb_ids: set[str], tok: dict[str, Any]) -> bool:
    """O(1) set-based compatibility check for pre-extracted class tags and embedded finding IDs."""
    merged = tok.get("merged_fids") or set()
    fid_low = str(tok.get("finding_id") or "")
    f_cls = tok.get("class_tags") or set()
    if emb_ids:
        if fid_low.startswith("vuln-") and not (emb_ids & merged):
            return False
        if not fid_low.startswith("vuln-"):
            if not f_cls or not c_cls or not (f_cls & c_cls):
                return False
    if f_cls and c_cls and not (f_cls & c_cls):
        return False
    return True


def _get_cmd_compat_cache(cmd_rec: dict[str, Any]) -> tuple[str, set[str], set[str]]:
    """Lazily compute and cache `(cmd_low, class_tags, embedded_vuln_ids)` once per command record."""
    cmd_l = cmd_rec.get("_cmd_low")
    if cmd_l is None:
        cmd_l = str(cmd_rec.get("cmd") or "").lower()
        cmd_rec["_cmd_low"] = cmd_l
    c_tags = cmd_rec.get("_cmd_tags")
    if c_tags is None:
        c_tags = _vuln_class_tags(cmd_l)
        cmd_rec["_cmd_tags"] = c_tags
    c_emb = cmd_rec.get("_cmd_emb_ids")
    if c_emb is None:
        c_emb = _embedded_vuln_ids(cmd_l)
        cmd_rec["_cmd_emb_ids"] = c_emb
    return cmd_l, c_tags, c_emb


def _is_class_and_id_compatible(candidate_text: str, tok: dict[str, Any]) -> bool:
    """Return False when a verifier/command explicitly names a different finding ID or disjoint vulnerability class."""
    emb_ids = _embedded_vuln_ids(candidate_text)
    c_cls = _vuln_class_tags(candidate_text)
    return _is_tags_and_ids_compatible(c_cls, emb_ids, tok)


def _build_finding_match_tokens(vuln: dict[str, Any]) -> dict[str, Any]:
    """Build targeted path, URL, hostname, file, and proxy request_id tokens for forensic trace extraction."""
    ep_raw = str(vuln.get("endpoint") or "").strip()
    ep_toks = _endpoint_tokens_for_match(ep_raw)
    urls = _extract_target_urls(vuln)
    hosts: list[str] = []
    for u in urls:
        m = re.match(r"^https?://([^/:?#]+)", u, flags=re.I)
        if m:
            h = m.group(1).lower()
            if h not in hosts and "." in h:
                hosts.append(h)

    raw_blobs = [
        str(vuln.get("target") or ""),
        str(vuln.get("endpoint") or ""),
        str(vuln.get("evidence") or ""),
        str(vuln.get("counterevidence") or ""),
        str(vuln.get("technical_analysis") or ""),
        str(vuln.get("poc_description") or ""),
        str(vuln.get("poc_script_code") or ""),
    ]
    for cl in (vuln.get("code_locations") or []):
        if isinstance(cl, dict):
            raw_blobs.append(str(cl.get("file") or cl.get("path") or ""))
        elif isinstance(cl, str):
            raw_blobs.append(cl)
    joined = "\n".join(raw_blobs)

    file_tokens: list[str] = []
    for fm in re.findall(
        r"[A-Za-z0-9_./-]{2,140}\.(?:xml|smali|apk|ipa|aab|dex|so|kt|java|dart|py|sh|cs|aspx|php|js|ts|json|yaml|yml|config|plist|swift)",
        joined,
        flags=re.I,
    ):
        fm_l = fm.strip("./").lower()
        if len(fm_l) >= 5 and fm_l not in file_tokens:
            file_tokens.append(fm_l)
        base_nm = Path(fm).name.lower()
        if len(base_nm) >= 5 and base_nm not in ("index.html", "index.php", "index.js") and base_nm not in file_tokens:
            file_tokens.append(base_nm)

    # Extract explicit proxy Request/Response IDs referenced by agents (e.g. "Request 1921", "request_id: 7770")
    req_ids: list[str] = []
    for rm in re.findall(r"\b(?:request_id|req(?:uest)?(?:\s+id)?|response(?:\s+id)?)\s*[:=#]?\s*(\d{1,9})\b", joined, flags=re.I):
        if rm not in req_ids:
            req_ids.append(rm)

    # Distinctive hostnames/ports (e.g. api.naqelksa.com:21/ftp)
    host_ports: list[str] = []
    for hm in re.findall(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,12}(?::\d{1,5})?)", joined.lower()):
        if hm.endswith((".xml", ".smali", ".apk", ".ipa", ".py", ".sh", ".cs", ".aspx", ".js", ".json", ".java", ".dart")):
            continue
        if hm not in hosts and ":" not in hm:
            hosts.append(hm)
        elif ":" in hm and hm not in host_ports:
            host_ports.append(hm)
            h_only = hm.split(":", 1)[0]
            if h_only not in hosts:
                hosts.append(h_only)

    fid_norm = str(vuln.get("id") or vuln.get("finding_id") or "").strip().lower()
    merged_fids = {str(x).strip().lower() for x in (vuln.get("merged_finding_ids") or []) if str(x).strip()}
    if fid_norm:
        merged_fids.add(fid_norm)
    cls_hay = f"{vuln.get('title') or ''} {vuln.get('cwe') or ''} {vuln.get('endpoint') or ''}"

    return {
        "finding_id": fid_norm,
        "merged_fids": merged_fids,
        "class_tags": _vuln_class_tags(cls_hay),
        "ep_toks": ep_toks,
        "urls": [u.lower() for u in urls],
        "hosts": hosts,
        "host_ports": host_ports,
        "file_tokens": file_tokens,
        "req_ids": req_ids,
        "title_words": [
            w for w in re.findall(r"[a-z0-9_-]{4,}", str(vuln.get("title") or "").lower())
            if w not in ("endpoint", "application", "server", "missing", "mobile", "flutter", "security", "access", "vulnerability", "allows")
        ],
    }


_ADB_LEDGER_CACHE: dict[tuple[str, float, int], dict[str, Any]] = {}


def _collect_adb_tool_ledger(run_dir: Path | None, agent_names: dict[str, str] | None = None) -> dict[str, Any]:
    """
    Extract complete, untruncated CLI commands, PoC/scanner scripts (`apply_patch`/`write`),
    raw HTTP request/response dumps (`view_request`), file reads, and final handoffs from `.state/agents.db`.
    """
    out: dict[str, Any] = {
        "calls_by_session": {},
        "patches_by_session": {},
        "patches_by_path": {},
        "view_requests_by_id": {},
        "view_requests_by_session": {},
        "report_author_by_title": {},
        "report_msg_id_by_title": {},
        "finish_by_session": {},
    }
    if not run_dir or not run_dir.is_dir():
        return out
    adb_path = run_dir / ".state" / "agents.db"
    if not adb_path.is_file():
        return out
    try:
        _st = adb_path.stat()
        _ckey = (str(adb_path.resolve()), float(_st.st_mtime), int(_st.st_size))
        if _ckey in _ADB_LEDGER_CACHE and not agent_names:
            return _ADB_LEDGER_CACHE[_ckey]
    except Exception:
        _ckey = None
    names_map = dict(agent_names or {})
    aj = _safe_json(run_dir / ".state" / "agents.json", {})
    if isinstance(aj, dict) and isinstance(aj.get("names"), dict):
        for k, val in aj["names"].items():
            names_map.setdefault(str(k), str(val))

    _CAP = 200_000  # Safety ceiling only (~200KB per command/response; eliminates 4KB/600B clipping)
    con = None
    try:
        con = sqlite3.connect(f"file:{adb_path}?mode=ro", uri=True, timeout=2.5)
        pending: dict[str, dict[str, Any]] = {}
        for mid, sid, raw in con.execute(
            "SELECT id, session_id, message_data FROM agent_messages ORDER BY id ASC"
        ).fetchall():
            sid_s = str(sid or "")
            try:
                m = json.loads(raw)
            except Exception:
                continue
            mtype = m.get("type")
            mname_raw = str(m.get("name") or "")
            mname = mname_raw.strip()
            if mtype == "function_call":
                raw_args = m.get("arguments") or "{}"
                try:
                    args_d = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args if isinstance(raw_args, dict) else {})
                except Exception:
                    args_d = {}
                cid = str(m.get("call_id") or f"msg-{mid}")

                # Handle malformed command-in-tool-name alias (e.g. "cat /workspace/...")
                is_cmd_alias = " " in mname and "/" in mname
                if mname in ("exec_command", "execute_command", "exec", "terminal_execute", "python_action", "shell") or is_cmd_alias:
                    cmd_txt = str(args_d.get("cmd") or args_d.get("command") or args_d.get("code") or (mname_raw if is_cmd_alias else raw_args) or "")
                    rec = {
                        "msg_id": int(mid),
                        "session_id": sid_s,
                        "agent_name": names_map.get(sid_s, sid_s),
                        "tool": "exec_command" if is_cmd_alias else mname,
                        "workdir": str(args_d.get("workdir") or ""),
                        "cmd": cmd_txt[:_CAP],
                        "output": "",
                    }
                    pending[cid] = ("cmd", rec)
                    out["calls_by_session"].setdefault(sid_s, []).append(rec)
                elif mname == "view_request":
                    rid_q = str(args_d.get("request_id") or "").strip()
                    part_q = str(args_d.get("part") or "request").strip().lower()
                    rec_vr = {
                        "msg_id": int(mid),
                        "session_id": sid_s,
                        "agent_name": names_map.get(sid_s, sid_s),
                        "tool": "view_request",
                        "request_id": rid_q,
                        "part": part_q,
                        "page": args_d.get("page", 1),
                        "search_pattern": str(args_d.get("search_pattern") or ""),
                        "output": "",
                        "content": "",
                        "hits": [],
                    }
                    pending[cid] = ("vr", rec_vr)
                    out["view_requests_by_session"].setdefault(sid_s, []).append(rec_vr)
                    if rid_q:
                        out["view_requests_by_id"].setdefault(rid_q, []).append(rec_vr)
                elif mname in ("apply_patch", "write"):
                    patch_txt = str(args_d.get("patch") or args_d.get("content") or raw_args or "")[:_CAP]
                    fpath_m = re.findall(r"\*\*\* (?:Add|Update) File:\s*([^\n\r]+)", patch_txt)
                    fpath = str(args_d.get("path") or args_d.get("file_path") or (fpath_m[-1].strip() if fpath_m else ""))
                    # Extract clean reconstructed script lines from unified add/update patch when helpful
                    script_lines: list[str] = []
                    for ln in patch_txt.splitlines():
                        if ln.startswith(("*** ", "@@", "diff ", "index ")):
                            continue
                        if ln.startswith("+"):
                            script_lines.append(ln[1:])
                        elif not ln.startswith("-"):
                            script_lines.append(ln)
                    code_clean = "\n".join(script_lines).strip() if script_lines else patch_txt
                    rec_ap = {
                        "msg_id": int(mid),
                        "session_id": sid_s,
                        "agent_name": names_map.get(sid_s, sid_s),
                        "tool": mname,
                        "file_path": fpath,
                        "code": code_clean[:_CAP],
                        "raw_patch": patch_txt[:_CAP],
                        "output": "",
                    }
                    pending[cid] = ("ap", rec_ap)
                    out["patches_by_session"].setdefault(sid_s, []).append(rec_ap)
                    if fpath:
                        out["patches_by_path"][fpath] = rec_ap
                elif mname in ("create_vulnerability_report", "update_vulnerability_report"):
                    t_rep = str(args_d.get("title") or "").strip().lower()
                    if t_rep:
                        out["report_author_by_title"][t_rep] = sid_s
                        out["report_msg_id_by_title"][t_rep] = int(mid)
                elif mname in ("agent_finish", "finish_scan"):
                    out["finish_by_session"][sid_s] = json.dumps(args_d)[:_CAP]

            elif mtype == "function_call_output":
                cid = str(m.get("call_id") or "")
                item = pending.pop(cid, None)
                if not item:
                    continue
                kind, rec = item
                raw_out = str(m.get("output") or "")
                if kind == "cmd":
                    # Drop non-existent tool alias errors (e.g. "Tool 'shell' not found.")
                    if raw_out.strip().startswith("Tool '") and "not found" in raw_out[:120]:
                        sess_list = out["calls_by_session"].get(rec["session_id"], [])
                        if rec in sess_list:
                            sess_list.remove(rec)
                        continue
                    rec["output"] = raw_out[:_CAP]
                elif kind == "ap":
                    rec["output"] = raw_out[:8000]
                elif kind == "vr":
                    rec["output"] = raw_out[:_CAP]
                    try:
                        parsed_vr = json.loads(raw_out)
                        if isinstance(parsed_vr, dict):
                            if parsed_vr.get("content"):
                                rec["content"] = str(parsed_vr["content"])[:_CAP]
                            if isinstance(parsed_vr.get("hits"), list):
                                rec["hits"] = parsed_vr["hits"][:25]
                    except Exception:
                        rec["content"] = raw_out[:_CAP]
    except Exception:
        pass
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass
    if _ckey is not None and not agent_names:
        if len(_ADB_LEDGER_CACHE) > 8:
            _ADB_LEDGER_CACHE.clear()
        _ADB_LEDGER_CACHE[_ckey] = out
    return out


_BULK_RECON_NOISE_RE = re.compile(
    r"(?:live_hosts\.jsonl|subdomains\.txt|recon_summary\.md|ffuf_[a-z0-9_]+\.log|"
    r"\bfind\s+[^\n]*-maxdepth\b|\btargetsdkversion\b|\bintent-filter\b|"
    r"cat\s+[^\n]*(?:extracted_apk|subdomains\.txt|live_hosts\.jsonl)|"
    r"httpx\s+-silent\b[^\n]*-json\b|from caido_api import)",
    re.IGNORECASE,
)

_WRAPPER_META_RE = re.compile(
    r"^(?:Chunk ID:\s*[A-Za-z0-9_-]+|Wall time:\s*([0-9.]+)\s*seconds?|Process exited with code\s+(-?\d+)|Output:)\s*$"
)


def _clean_tool_output_text(raw_output: str, tok: dict[str, Any]) -> tuple[str, int | None, str]:
    """
    Strip noisy sandbox runner headers (`Chunk ID:`, `Wall time:`, `Process exited...`, `Output:`),
    strip bulk progress bars / bloated `<style>` CSS noise, and return `(clean_text, exit_code, wall_time)`.
    """
    if not raw_output:
        return "", None, ""
    lines = str(raw_output).splitlines()
    exit_code: int | None = None
    wall_time = ""
    start_idx = 0
    for idx, ln in enumerate(lines[:8]):
        s = ln.strip()
        m_wt = re.match(r"^Wall time:\s*([0-9.]+\s*seconds?)", s, re.I)
        if m_wt:
            wall_time = m_wt.group(1)
            start_idx = idx + 1
            continue
        m_ec = re.match(r"^Process exited with code\s+(-?\d+)", s, re.I)
        if m_ec:
            exit_code = int(m_ec.group(1))
            start_idx = idx + 1
            continue
        if s.startswith("Chunk ID:") or s == "Output:":
            start_idx = idx + 1
            continue
        if s:
            break
    body_lines = [
        ln for ln in lines[start_idx:]
        if not re.search(r"(?:^|\r)\s*Progress:\s*\[\d+/\d+\]", ln)
    ]
    cleaned = "\n".join(body_lines).strip()
    # Collapse verbose inline HTML <style>...</style> CSS blocks so error/HTML responses stay readable
    if "<style" in cleaned.lower() and len(cleaned) > 4000:
        cleaned = re.sub(r"<style\b[^>]*>[\s\S]*?</style>", "<!-- CSS omitted for readability -->", cleaned, flags=re.I)
    if len(cleaned) > 25_000:
        needles = [
            t for t in (tok["ep_toks"] + tok["file_tokens"] + tok["urls"] + tok["req_ids"])
            if len(t) >= 4
        ] + [w for w in tok["title_words"] if len(w) >= 6]
        if needles:
            c_lines = cleaned.splitlines()
            keep_idx: set[int] = set()
            for idx, ln in enumerate(c_lines):
                ln_l = ln.lower()
                if any(nd in ln_l for nd in needles):
                    for k in range(max(0, idx - 4), min(len(c_lines), idx + 8)):
                        keep_idx.add(k)
            if keep_idx and len(keep_idx) <= int(len(c_lines) * 0.7):
                kept: list[str] = []
                prev_i = -2
                for idx in sorted(keep_idx):
                    if idx > prev_i + 1 and kept:
                        kept.append(f"... [{idx - prev_i - 1} unrelated lines omitted] ...")
                    kept.append(c_lines[idx])
                    prev_i = idx
                cleaned = "\n".join(kept)
    return cleaned, exit_code, wall_time


def _is_failed_or_unproductive_cmd(cmd_txt: str, clean_out: str, exit_code: int | None) -> bool:
    """Detect failed scripts, CLI --help/usage dumps, non-TTY background waits, or probes returning no useful response."""
    out_low = clean_out.lower()
    if exit_code is not None and exit_code != 0:
        return True
    if any(m in out_low for m in (
        "traceback (most recent call last)",
        "cannot be polled and its later output",
        "syntaxerror:",
        "modulenotfounderror:",
        "command not found",
        "no such file or directory",
        "unrecognized option",
        "unrecognized arguments:",
        "unknown option",
        "invalid option",
        "flag provided but not defined",
    )):
        return True
    # Reject raw CLI --help / usage banners mistakenly printed (e.g. `testssl.sh ... | tail -60` with wrong flags)
    has_help_screen = any(
        hm in out_low
        for hm in (
            "options requiring a value",
            "tuning / connect options",
            "<uri> always needs to be the last parameter",
            "where <option> is mostly standalone",
            "--show-each",
            "for more information, try '--help'",
            "optional arguments:",
            "positional arguments:",
        )
    ) or (
        "usage:" in out_low
        and sum(1 for ln in out_low.splitlines()[:50] if ln.lstrip().startswith("-")) >= 3
    )
    if has_help_screen and not any(
        real_m in out_low
        for real_m in ("http/1.1 ", "http/2 ", "offered (not ok)", "access-control-allow-origin:", "confirmed:")
    ):
        return True
    # Exploratory loop returning only empty/000 connections
    if len(clean_out) < 120 and "000 0" in clean_out and "200" not in clean_out:
        return True
    return False


def _score_cmd_relevance(cmd_rec: dict[str, Any], tok: dict[str, Any], is_disc_or_ver: bool) -> int:
    cmd_l, c_tags, c_emb = _get_cmd_compat_cache(cmd_rec)
    raw_out = str(cmd_rec.get("output") or "")
    if len(raw_out) <= 25_000:
        cached_clean = cmd_rec.get("_clean_small_out")
        if cached_clean is None:
            cached_clean = _clean_tool_output_text(raw_out, tok)
            cmd_rec["_clean_small_out"] = cached_clean
        clean_out, exit_code, _ = cached_clean
    else:
        clean_out, exit_code, _ = _clean_tool_output_text(raw_out, tok)
    out_l = cmd_rec.get("_clean_small_out_low") if len(raw_out) <= 25_000 else None
    if out_l is None:
        out_l = clean_out.lower()
        if len(raw_out) <= 25_000:
            cmd_rec["_clean_small_out_low"] = out_l
    blob = f"{cmd_l}\n{out_l[:12000]}"
    c_strip = cmd_l.strip()
    if not c_strip:
        return -100
    # Never treat setup checks, cleanup commands, or simple ls/cd/which/mkdir commands as PoC scripts
    if re.match(r"^(?:ls|pwd|cd|mkdir|which|command\s+-v|echo\s+['\"]?ok|sleep|rm\s+-f)\b", c_strip) and (len(out_l) < 800 or "which " in c_strip[:12]):
        return -100
    if "agent-browser" in cmd_l and (" close" in cmd_l or "wait --load" in cmd_l):
        return -50

    target_affinity = 0
    specific_affinity = 0
    for u in tok["urls"]:
        u_clean = u.rstrip("/")
        # Only count URL as specific endpoint affinity if it has a real non-root path
        has_subpath = bool(re.match(r"^https?://[^/]+/.+", u_clean, flags=re.I))
        if u in cmd_l:
            target_affinity += 12 if has_subpath else 4
            if has_subpath:
                specific_affinity += 12
        elif u in out_l:
            target_affinity += 5 if has_subpath else 2
            if has_subpath:
                specific_affinity += 5
    for ep_t in tok["ep_toks"]:
        ep_clean = ep_t.lstrip("/")
        if _command_targets_ep_token(cmd_l, ep_t) or (len(ep_clean) >= 6 and ep_clean in cmd_l):
            target_affinity += 12
            specific_affinity += 12
        elif ep_t in out_l or (len(ep_clean) >= 6 and ep_clean in out_l):
            target_affinity += 5
            specific_affinity += 5
    for fp_t in tok["file_tokens"]:
        if fp_t in cmd_l:
            target_affinity += 18
            specific_affinity += 18
        elif fp_t in out_l:
            target_affinity += 5
            specific_affinity += 5
    for rid in tok["req_ids"]:
        if rid in blob:
            target_affinity += 8
            specific_affinity += 8
    for hp in tok["host_ports"]:
        if hp in blob:
            target_affinity += 10
            specific_affinity += 10
    if any(h in cmd_l for h in tok["hosts"]):
        target_affinity += 4
    elif any(h in out_l for h in tok["hosts"]):
        target_affinity += 2

    # Never attach a command belonging to a different finding ID or disjoint vulnerability class
    ag_tags = cmd_rec.get("_ag_tags")
    ag_emb = cmd_rec.get("_ag_emb_ids")
    if ag_tags is None or ag_emb is None:
        ag_nm = str(cmd_rec.get("agent_name") or "")
        ag_tags = _vuln_class_tags(ag_nm)
        ag_emb = _embedded_vuln_ids(ag_nm)
        cmd_rec["_ag_tags"] = ag_tags
        cmd_rec["_ag_emb_ids"] = ag_emb
    if not _is_tags_and_ids_compatible(c_tags | ag_tags, c_emb | ag_emb, tok):
        return -80

    # If the finding targets a concrete non-root endpoint, file, request_id, or host:port,
    # never attach a command that only mentions the bare hostname (cross-endpoint contamination!).
    has_specific_targets = bool(tok["ep_toks"] or tok["file_tokens"] or tok["req_ids"] or tok["host_ports"])
    if has_specific_targets and specific_affinity == 0:
        return 0

    # Require actual target/endpoint/file/host affinity before granting PoC/verification bonuses
    if target_affinity == 0:
        return 0

    score = target_affinity
    if tok["file_tokens"] and not any(fp_t in cmd_l for fp_t in tok["file_tokens"]):
        if "libapp.so" in cmd_l or "strings -a" in cmd_l:
            score -= 10
    for tw in tok["title_words"]:
        if len(tw) >= 5 and tw in cmd_l:
            score += 4
        elif len(tw) >= 6 and tw in out_l[:8000]:
            score += 2
    if any(w in cmd_l for w in ("poc_", "verify_", "final_verify", "ag12", "repro", "rl14_verify", "cors_verify")):
        score += 12
    if any(m in out_l for m in (
        "http/1.1 200", "http/2 200", "status: 200", "http status: 200", "http/1.1 500", "status: 500",
        "access-control-allow-origin", "nullreferenceexception", "x-frame-options",
        "google_api_key", "trustmanager", "strict-transport-security", "tlsv1", "cipher",
        "vulnerable", "confirmed", "server error",
    )):
        score += 10
    if clean_out and 80 <= len(clean_out) <= 12_000:
        score += 5
    if _is_failed_or_unproductive_cmd(cmd_l, clean_out, exit_code):
        # Never soften CLI --help / unknown-option error screens
        if any(hm in out_l for hm in ("options requiring a value", "tuning / connect options", "unrecognized option", "where <option> is mostly standalone")):
            return -90
        # Soft penalty if shell exited 0 and output already captured target proof before a trailing helper snippet failed
        if exit_code == 0 and score >= 28 and len(clean_out) >= 600:
            score -= 6
        else:
            score -= 45
    if _BULK_RECON_NOISE_RE.search(cmd_l):
        score -= 18
    if len(clean_out) > 25_000 and not any(_command_targets_ep_token(cmd_l, ep_t) for ep_t in tok["ep_toks"]) and not any(u in cmd_l for u in tok["urls"]):
        score -= 10
    return score


def extract_forensic_execution_traces(
    run_dir: Path | None,
    vulns: list[dict[str, Any]],
    *,
    project_dir: Path | None = None,
    run_id: str = "",
    agent_names: dict[str, str] | None = None,
    validator_sids: list[str] | None = None,
    queue_by_id: dict[str, dict[str, Any]] | None = None,
    ledger: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """
    Build complete, untruncated (secret-redacted) forensic evidence bundles for every finding `v`:
      - Actual executed discovery CLI commands & full outputs
      - Scripts/code created via `apply_patch`/`write` and referenced in PoC/session
      - Full raw HTTP requests & responses retrieved via `view_request`
      - Independent verification commands, responses, baseline checks & seal metadata
      - Self-counterevidence contradiction calibration notices
    """
    traces: dict[str, dict[str, Any]] = {}
    if not vulns:
        return traces
    if ledger is None:
        ledger = _collect_adb_tool_ledger(run_dir, agent_names=agent_names)

    names_map = dict(agent_names or {})
    if run_dir and run_dir.is_dir():
        aj = _safe_json(run_dir / ".state" / "agents.json", {})
        if isinstance(aj, dict) and isinstance(aj.get("names"), dict):
            for k, val in aj["names"].items():
                names_map.setdefault(str(k), str(val))

    ev_dir = (project_dir / "evidence") if (project_dir and project_dir.is_dir()) else None
    val_set = set(validator_sids or [])
    if not val_set:
        for sid, nm in names_map.items():
            nl = str(nm or "").lower()
            if any(k in nl for k in ("validator", "verifier", "verification", "ag-12", "ag12")):
                val_set.add(sid)

    for v in vulns:
        if not isinstance(v, dict):
            continue
        fid = str(v.get("id") or v.get("finding_id") or "").strip()
        title = str(v.get("title") or fid).strip()
        if not fid:
            continue
        tok = _build_finding_match_tokens(v)
        disc_sid = str(
            v.get("agent_id")
            or ledger["report_author_by_title"].get(title.lower())
            or ""
        ).strip()
        disc_name = str(v.get("agent_name") or names_map.get(disc_sid, disc_sid) or "Discovery Agent").strip()
        report_mid = int(ledger["report_msg_id_by_title"].get(title.lower()) or 10**12)
        q_info = (queue_by_id or {}).get(fid) or {}
        contradiction_note = _detect_claim_counterevidence_contradiction(v)

        # Load any live verification confirmation/inconclusive receipt files
        confirm_receipts: list[dict[str, Any]] = []
        if ev_dir and ev_dir.is_dir():
            sf = _safe_filename(fid)
            for rp in sorted(list(ev_dir.glob(f"live_confirm_{sf}*.json")) + list(ev_dir.glob(f"live_inc_{sf}*.json"))):
                rc = _safe_json(rp)
                if isinstance(rc, dict):
                    confirm_receipts.append(rc)

        verifier_sids: set[str] = set()
        for rc in confirm_receipts:
            vs = str(rc.get("verifier_session_id") or "").strip()
            if vs:
                verifier_sids.add(vs)
        vb_m = re.search(r":([A-Za-z0-9_-]{6,16})\)", str(q_info.get("verified_by") or ""))
        if vb_m:
            verifier_sids.add(vb_m.group(1))

        # 1. Discoverer & Verifier commands (untruncated, deduplicated by normalized cmd preserving richest output)
        disc_cmds: list[dict[str, Any]] = []
        ver_cmds: list[dict[str, Any]] = []
        seen_disc_cmds: set[str] = set()
        seen_ver_cmds: set[str] = set()

        def _append_dedup(target_list: list[dict[str, Any]], seen_set: set[str], rec: dict[str, Any]) -> None:
            key = f"{rec.get('session_id')}|{re.sub(r'\\s+', ' ', str(rec.get('cmd') or '').strip())[:300]}"
            if key in seen_set:
                return
            seen_set.add(key)
            cleaned_out, exit_code, wall_time = _clean_tool_output_text(str(rec.get("output") or ""), tok)
            target_list.append({
                "msg_id": rec.get("msg_id"),
                "session_id": rec.get("session_id"),
                "agent_name": rec.get("agent_name"),
                "tool": rec.get("tool"),
                "workdir": rec.get("workdir", ""),
                "exit_code": exit_code,
                "wall_time": wall_time,
                "cmd": _redact_live_evidence(rec.get("cmd") or ""),
                "output": _redact_live_evidence(cleaned_out),
            })

        if disc_sid and disc_sid in ledger["calls_by_session"]:
            sess_calls = [c for c in ledger["calls_by_session"][disc_sid] if int(c.get("msg_id") or 0) <= report_mid]
            scored = [(c, _score_cmd_relevance(c, tok, True)) for c in sess_calls]
            # Pick ONLY commands that actually targeted this finding & succeeded (never unrelated random commands)
            working = [(c, sc) for c, sc in scored if sc >= 10]
            if not working:
                working = [(c, sc) for c, sc in scored if sc >= 6]
            working.sort(key=lambda x: (-x[1], -int(x[0].get("msg_id") or 0)))
            if working:
                _append_dedup(disc_cmds, seen_disc_cmds, working[0][0])

        # Pull ONLY the single best independent verification command that worked from the actual verifier/validator session
        cand_ver_scored: list[tuple[int, int, dict[str, Any]]] = []
        for sid_s, calls in ledger["calls_by_session"].items():
            if sid_s == disc_sid:
                continue
            is_explicit_v = sid_s in verifier_sids
            is_known_v = is_explicit_v or (sid_s in val_set)
            if not verifier_sids and not is_known_v:
                continue
            aname_raw = str(names_map.get(sid_s, sid_s) or "")
            aname_low = aname_raw.lower()
            aname_tags = _vuln_class_tags(aname_raw)
            aname_emb = _embedded_vuln_ids(aname_raw)
            if not _is_tags_and_ids_compatible(aname_tags, aname_emb, tok):
                continue
            is_bulk_recon_agent = any(
                rk in aname_low for rk in ("root agent", "recon hunter", "passive subdomain", "content/path", "port/service", "recon:")
            )
            if is_bulk_recon_agent and not is_explicit_v:
                continue
            for c in calls:
                if not (c.get("output") or "").strip() and not is_known_v:
                    continue
                cmd_low_c, c_tags, c_emb = _get_cmd_compat_cache(c)
                if _BULK_RECON_NOISE_RE.search(cmd_low_c) and not is_explicit_v:
                    continue
                if not _is_tags_and_ids_compatible(aname_tags | c_tags, aname_emb | c_emb, tok):
                    continue
                sc = _score_cmd_relevance(c, tok, is_known_v)
                threshold = 6 if is_explicit_v else 14
                if sc >= threshold:
                    cand_ver_scored.append((1 if is_explicit_v else 0, sc, c))
        cand_ver_scored.sort(key=lambda x: (-x[0], -x[1], -int(x[2].get("msg_id") or 0)))
        if cand_ver_scored:
            _append_dedup(ver_cmds, seen_ver_cmds, cand_ver_scored[0][2])

        # 2. Match scripts / patches referenced in matched commands or sessions
        scripts: list[dict[str, Any]] = []
        seen_script_keys: set[str] = set()
        cmd_blob_all = "\n".join(c["cmd"] for c in (disc_cmds + ver_cmds))
        for sid_s in [s for s in ([disc_sid] + sorted(verifier_sids)) if s]:
            for ap in ledger["patches_by_session"].get(sid_s, []):
                fp = str(ap.get("file_path") or "").strip()
                base_fp = Path(fp).name if fp else ""
                code_raw = str(ap.get("code") or "")
                code_l = code_raw.lower()
                if not _is_class_and_id_compatible(f"{fp}\n{code_raw[:1500]}", tok):
                    continue
                referenced = bool(fp and (fp in cmd_blob_all or (base_fp and base_fp in cmd_blob_all)))
                tok_hit = any(t in code_l for t in (tok["ep_toks"] + tok["file_tokens"] + tok["hosts"]))
                if referenced or tok_hit:
                    s_key = f"{fp or ap['msg_id']}:{len(code_l)}"
                    if s_key not in seen_script_keys:
                        seen_script_keys.add(s_key)
                        scripts.append({
                            "msg_id": ap["msg_id"],
                            "session_id": ap["session_id"],
                            "agent_name": ap["agent_name"],
                            "file_path": fp,
                            "code": _redact_live_evidence(code_raw),
                        })

        # 3. Match HTTP Requests & Responses (`view_request`) by explicit request_id OR session + endpoint/host tokens
        http_exchanges: list[dict[str, Any]] = []
        seen_vr_keys: set[str] = set()

        def _add_vr(vr: dict[str, Any]) -> None:
            vk = f"{vr.get('request_id')}|{vr.get('part')}"
            if vk in seen_vr_keys:
                return
            content_s = str(vr.get("content") or "").strip()
            hits_l = vr.get("hits") or []
            if not content_s and not hits_l:
                return
            seen_vr_keys.add(vk)
            if not content_s and hits_l:
                content_s = "\n".join(
                    f"[Match `{h.get('match','')}` @ offset {h.get('position',0)}]: {h.get('before','')}{h.get('match','')}{h.get('after','')}"
                    for h in hits_l[:10]
                )
            elif "<style" in content_s.lower() and len(content_s) > 4000:
                content_s = re.sub(r"<style\b[^>]*>[\s\S]*?</style>", "<!-- CSS omitted for readability -->", content_s, flags=re.I)
            http_exchanges.append({
                "request_id": vr.get("request_id", ""),
                "part": vr.get("part", "request"),
                "session_id": vr.get("session_id", ""),
                "agent_name": vr.get("agent_name", ""),
                "content": _redact_live_evidence(content_s),
            })

        # Prioritize full request/response content records over search-hit snippets
        for rid_tok in tok["req_ids"]:
            for vr in sorted(ledger["view_requests_by_id"].get(rid_tok, []), key=lambda x: (0 if x.get("content") else 1, int(x.get("page") or 1))):
                _add_vr(vr)
        if not http_exchanges:
            for sid_s in [s for s in ([disc_sid] + sorted(verifier_sids)) if s]:
                for vr in sorted(ledger["view_requests_by_session"].get(sid_s, []), key=lambda x: (0 if x.get("content") else 1, int(x.get("page") or 1))):
                    vr_blob = f"{vr.get('content','')}\n{vr.get('output','')}".lower()
                    if any(t in vr_blob for t in (tok["ep_toks"] + tok["urls"] + tok["hosts"])):
                        _add_vr(vr)
        http_exchanges = http_exchanges[:4]

        trace_obj: dict[str, Any] = {
            "schema_version": "forensic-trace-v7-strict",
            "finding_id": fid,
            "run_id": run_id,
            "title": title,
            "target": str(v.get("target") or ""),
            "endpoint": str(v.get("endpoint") or ""),
            "discoverer_session_id": disc_sid,
            "discoverer_agent": disc_name,
            "live_state": str(q_info.get("live_state") or v.get("live_verification_status") or v.get("validation_status") or ""),
            "verified_by": str(q_info.get("verified_by") or v.get("verified_by") or ""),
            "verification_seal_sha256": str(q_info.get("verification_seal_sha256") or v.get("verification_seal_sha256") or ""),
            "verification_reason": str(q_info.get("reason") or ""),
            "claim_contradiction_note": contradiction_note,
            "discoverer_commands": disc_cmds,
            "verifier_commands": ver_cmds,
            "scripts": scripts[:8],
            "http_exchanges": http_exchanges,
            "confirmation_receipts": confirm_receipts,
        }
        traces[fid] = trace_obj
        if ev_dir is not None:
            try:
                ev_dir.mkdir(parents=True, exist_ok=True)
                (ev_dir / f"finding_trace_{_safe_filename(fid)}.json").write_text(
                    json.dumps(trace_obj, indent=2) + "\n",
                    encoding="utf-8",
                )
            except Exception:
                pass

    return traces


def _sanitize_code_fence_blocks(md_text: str) -> str:
    """Fix hallucinated/wrong LLM fence languages (e.g. gdscript/tsql around grep/openssl/curl)."""
    def _repl(m: re.Match[str]) -> str:
        lang = (m.group(1) or "").strip().lower()
        body = m.group(2)
        if lang in ("gdscript", "tsql", "powershell", "") and any(
            c in body.lower() for c in ("curl ", "openssl ", "grep ", "apktool ", "jadx ", "nmap ", "python3 ", "opengrep ")
        ):
            return f"```bash\n{body}```"
        return m.group(0)
    return re.sub(r"```([A-Za-z0-9_+-]*)\n([\s\S]*?)```", _repl, md_text)


_KOTLIN_METADATA_RE = re.compile(r"@Metadata\s*\([\s\S]*?\n\)", re.M)


def _extract_focus_keywords_from_vuln(vuln: dict[str, Any] | None) -> list[str]:
    """Extract distinctive symbol/method/field identifiers mentioned in finding evidence & analysis."""
    v = vuln or {}
    blob = "\n".join(
        str(v.get(k) or "")
        for k in ("title", "evidence", "technical_analysis", "description", "endpoint")
    )
    tokens: list[str] = []
    seen: set[str] = set()
    # Grab backticked code identifiers and camelCase / snake_case / method() patterns
    for rx in (
        r"`([A-Za-z_][A-Za-z0-9_.()]{2,50})`",
        r"\b([A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*)\s*\(",
        r"\b([a-z][A-Za-z0-9]{4,30}[A-Z][A-Za-z0-9]{1,20})\b",
        r"\b(FLAG_SECURE|KeyStore|deleteEntry|clearPrimaryClip|onNewIntent|onReceive|dispatchDraw|BiometricPrompt|AndroidKeyStore|KeyPermanentlyInvalidatedException|setUserAuthenticationParameters|setInvalidatedByBiometricEnrollment|setAllowedAuthenticators|unlock_guard|fail_count|CLIPBOARD_TOKEN|FALLBACK_CLEAR|eval)\b",
    ):
        for m in re.finditer(rx, blob):
            tok = m.group(1).strip().rstrip("()")
            tl = tok.lower()
            if len(tok) >= 3 and tl not in seen and tl not in ("true", "false", "null", "void", "string", "class", "public", "static", "final"):
                seen.add(tl)
                tokens.append(tok)
    return tokens[:24]


def _condense_source_dump_output(
    output_text: str,
    cmd_text: str = "",
    vuln: dict[str, Any] | None = None,
    *,
    max_lines: int = 58,
) -> str:
    """
    Condense oversized multi-line decompiled source / bytecode / bulk CLI dumps so PDF reports
    highlight the exact relevant code sections instead of repeating 450+ lines of boilerplate.
    Never truncates short/few-line HTTP or JSON outputs (e.g. <= max_lines lines).
    """
    raw = str(output_text or "").rstrip()
    if not raw:
        return ""

    # Strip unreadable Kotlin @Metadata(d1 = {"\u0000..."}) unicode escape blobs first
    cleaned = _KOTLIN_METADATA_RE.sub("/* @Metadata(...) omitted for readability */", raw)
    lines = cleaned.splitlines()
    total_lines = len(lines)
    if total_lines <= max_lines:
        return cleaned

    cmd_l = str(cmd_text or "").lower()
    head_blob = "\n".join(lines[:25]).lower()
    is_source_dump = any(
        sig in head_blob
        for sig in (
            "package ", "import android.", "import java.", "import kotlin.", "/* jadx",
            "public final class ", "public class ", ".class public ", "<?xml", "<manifest",
            "@metadata(", "defpackage", "function ", "var ",
        )
    ) or any(
        sig in cmd_l
        for sig in (".java", ".kt", ".smali", ".xml", "jadx_output", "apktool_out", "index.android.bundle", "cat ", "head ", "tail ")
    )

    if not is_source_dump:
        if total_lines > max(90, max_lines * 2):
            head_n = max(30, int(max_lines * 0.65))
            tail_n = max(12, max_lines - head_n - 1)
            omitted = total_lines - head_n - tail_n
            return "\n".join(
                lines[:head_n]
                + [f"... [{omitted} middle output lines omitted for readability; full raw output archived in trace JSON] ..."]
                + lines[-tail_n:]
            )
        return cleaned

    # 1. Collapse boilerplate contiguous import blocks (> 6 import lines)
    collapsed: list[tuple[int, str]] = []
    idx_i = 0
    while idx_i < total_lines:
        if re.match(r"^\s*import\s+[A-Za-z0-9_.*]+;\s*$", lines[idx_i]):
            start_imp = idx_i
            while idx_i < total_lines and (
                re.match(r"^\s*import\s+[A-Za-z0-9_.*]+;\s*$", lines[idx_i]) or not lines[idx_i].strip()
            ):
                idx_i += 1
            imp_block = [j for j in range(start_imp, idx_i) if lines[j].strip()]
            if len(imp_block) > 6:
                for j in imp_block[:2]:
                    collapsed.append((j + 1, lines[j]))
                collapsed.append((-1, f"// ... [{len(imp_block) - 3} standard imports omitted] ..."))
                collapsed.append((imp_block[-1] + 1, lines[imp_block[-1]]))
            else:
                for j in range(start_imp, idx_i):
                    collapsed.append((j + 1, lines[j]))
            continue
        collapsed.append((idx_i + 1, lines[idx_i]))
        idx_i += 1

    if len(collapsed) <= max_lines:
        return "\n".join(txt for _, txt in collapsed)

    # 2. Score lines against finding-specific symbol keywords to keep high-signal windows
    kws = [k.lower() for k in _extract_focus_keywords_from_vuln(vuln)]
    keep_mask = [False] * len(collapsed)

    # Always keep the first 10 header/class signature lines
    for i in range(min(10, len(collapsed))):
        keep_mask[i] = True

    scored_hits: list[tuple[int, int]] = []
    for pos, (_, ln) in enumerate(collapsed):
        if pos < 10:
            continue
        ll = ln.lower()
        sc = 0
        for kw in kws:
            if kw in ll:
                sc += 3 if len(kw) >= 6 else 2
        if re.search(r"\b(public|private|protected)\s+(static\s+)?(final\s+)?[A-Za-z0-9_<>\[\]]+\s+[A-Za-z0-9_]+\s*\(", ln):
            sc += 1
        if sc >= 2:
            scored_hits.append((sc, pos))

    scored_hits.sort(key=lambda x: (-x[0], x[1]))
    budget = max(14, max_lines - 14)
    kept_extra = 0
    for _, pos in scored_hits:
        if kept_extra >= budget:
            break
        lo = max(10, pos - 4)
        hi = min(len(collapsed), pos + 6)
        for j in range(lo, hi):
            if not keep_mask[j]:
                keep_mask[j] = True
                kept_extra += 1

    # If few keyword matches, fill sequentially up to max_lines - 6 and keep last 4 lines
    if kept_extra < max(10, budget // 2):
        for j in range(10, min(len(collapsed), max_lines - 6)):
            keep_mask[j] = True
    for j in range(max(0, len(collapsed) - 4), len(collapsed)):
        keep_mask[j] = True

    out_excerpt: list[str] = []
    in_gap = False
    gap_start_ln = 0
    gap_end_ln = 0
    kept_real_lines = 0
    for pos, (orig_ln, txt) in enumerate(collapsed):
        if keep_mask[pos]:
            if in_gap:
                if gap_start_ln and gap_end_ln and gap_end_ln >= gap_start_ln:
                    out_excerpt.append(f"// ... [lines {gap_start_ln}-{gap_end_ln} omitted for readability] ...")
                else:
                    out_excerpt.append("// ... [boilerplate lines omitted for readability] ...")
                in_gap = False
                gap_start_ln = 0
                gap_end_ln = 0
            out_excerpt.append(txt)
            if orig_ln > 0:
                kept_real_lines += 1
        else:
            if not in_gap:
                in_gap = True
                gap_start_ln = orig_ln if orig_ln > 0 else gap_start_ln
            if orig_ln > 0:
                gap_end_ln = orig_ln
    if in_gap:
        if gap_start_ln and gap_end_ln and gap_end_ln >= gap_start_ln:
            out_excerpt.append(f"// ... [lines {gap_start_ln}-{gap_end_ln} omitted for readability] ...")
        else:
            out_excerpt.append("// ... [remaining lines omitted for readability] ...")

    out_excerpt.append(
        f"// [Focused excerpt: {kept_real_lines} relevant lines shown from {total_lines}-line recorded output; full raw output preserved in forensic trace JSON]"
    )
    return "\n".join(out_excerpt)


def _outputs_substantially_overlap(cmd_a: str, out_a: str, cmd_b: str, out_b: str) -> bool:
    """Return True when discovery and verification commands read the same large source file/output."""
    if not out_a or not out_b:
        return False
    lines_b = [ln.strip() for ln in out_b.splitlines() if ln.strip()]
    if len(lines_b) < 40:
        return False
    # Check if both commands target the same filename (e.g., ef.java, df.java, fk2.java)
    files_a = set(re.findall(r"[A-Za-z0-9_.-]+\.(?:java|kt|smali|xml|json|js|bundle|py)", cmd_a or "", re.I))
    files_b = set(re.findall(r"[A-Za-z0-9_.-]+\.(?:java|kt|smali|xml|json|js|bundle|py)", cmd_b or "", re.I))
    if files_a and files_b and (files_a & files_b):
        return True
    set_a = {ln.strip() for ln in out_a.splitlines() if len(ln.strip()) >= 12}
    set_b = {ln for ln in lines_b if len(ln) >= 12}
    if not set_a or not set_b:
        return False
    overlap = len(set_a & set_b) / max(1, min(len(set_a), len(set_b)))
    return overlap >= 0.65


def _build_beginner_steps_for_trace(
    trace: dict[str, Any],
    vuln: dict[str, Any] | None,
    primary_cmd: dict[str, Any] | None,
) -> list[str]:
    """
    Generate beginner-friendly numbered step-by-step instructions grounded strictly in the
    actual recorded CLI command, executed script, HTTP exchange, and response observed.
    Never invent flags, origins, or commands that were not executed.
    """
    v = vuln or {}
    title = str(trace.get("title") or v.get("title") or "Security Finding").strip()
    title_low = title.lower()
    target = str(trace.get("target") or v.get("target") or "").strip()
    endpoint = str(trace.get("endpoint") or v.get("endpoint") or "").strip()
    method = str(v.get("method") or "GET").strip()
    cwe = str(v.get("cwe") or "").strip()
    scripts = trace.get("scripts") or []
    http_exs = trace.get("http_exchanges") or []
    cmd_txt = str((primary_cmd or {}).get("cmd") or "").strip()
    out_txt = str((primary_cmd or {}).get("output") or "").strip()

    if not cmd_txt and not scripts and not http_exs:
        return []

    _low_all = f"{target}\n{endpoint}\n{cmd_txt}\n{title}".lower()
    _has_http_target = bool(re.search(r"https?://", target, re.I)) or bool(http_exs)
    is_mobile_file = (not _has_http_target) and (
        any(
            x in _low_all
            for x in (
                ".xml", ".smali", ".apk", ".ipa", ".aab", ".xapk", ".java", ".kt", ".dex", ".plist",
                "apktool_out", "jadx_output", "smali/", "androidmanifest", "index.android.bundle",
                "hermes", "react native", "android app", "ios app", "androidkeystore",
                "biometricprompt", "nativesecurity", "defpackage", "com.safevault",
            )
        )
        or (
            bool(re.search(r"\b(?:cat|head|tail|grep|rg|strings|jadx|apktool|sed|awk)\b", cmd_txt.lower()))
            and not re.search(r"\b(?:curl|httpx|wget|sqlmap|nuclei|ffuf|openssl)\b", cmd_txt.lower())
            and any(p in cmd_txt.lower() for p in ("/workspace/", ".java", ".xml", ".smali", "bundle", "decompiled"))
        )
    )
    is_tls = (not is_mobile_file) and any(k in title_low for k in ("tls", "ssl", "cipher", "certificate", "smtp"))
    is_cors = (not is_mobile_file) and ("cors" in title_low or "cwe-942" in cwe.lower() or "access-control-allow-origin" in out_txt.lower())
    is_ftp = ":21" in target.lower() or "ftp" in title_low
    needs_auth = bool(re.search(r"authorization:\s*bearer|cookie:|session", cmd_txt, re.I)) and not any(
        w in title_low for w in ("unauthenticated", "missing authentication", "no auth")
    )

    if primary_cmd is not None:
        run_section_ref = "**Working Script / Command That Proved It**"
        resp_section_ref = "**Clear Response Received (Proof Output)**"
    elif scripts:
        run_section_ref = "**Executed Script Source Code**"
        resp_section_ref = "**Exact HTTP Request & Response Recorded**" if http_exs else "**Verification / Evidence Output**"
    else:
        run_section_ref = "**Exact HTTP Request & Response Recorded**"
        resp_section_ref = "**Exact HTTP Request & Response Recorded**"

    # Mention actual tools used rather than inventing generic prerequisites
    used_tools: list[str] = []
    for tname in (
        "curl", "python3", "openssl", "testssl.sh", "nmap", "apktool", "jadx", "adb", "frida",
        "grep", "rg", "strings", "cat", "head", "tail", "sed", "awk", "sqlite3", "nc", "sqlmap", "ffuf", "nuclei",
    ):
        if re.search(rf"\b{re.escape(tname)}\b", cmd_txt.lower()):
            used_tools.append(f"`{tname}`")
    if used_tools:
        tool_hint = ", ".join(used_tools[:4])
    elif is_mobile_file:
        tool_hint = "`jadx`, `apktool`, or `grep`"
    else:
        tool_hint = "`curl` or `python3`"

    if is_mobile_file:
        prereq = f"Terminal access to the decompiled mobile/source workspace for `{target or endpoint}` ({tool_hint})."
        step1 = f"Open the unpacked application/source workspace containing `{target or endpoint}`."
        step2 = f"Run the exact static inspection command/script shown in {run_section_ref} below inside that workspace."
        step3 = f"Inspect the output in {resp_section_ref} below and verify the exact vulnerable code path, manifest declaration, or symbol."
        step4 = "Confirm remediation after rebuilding/re-decompiling the fixed binary and re-running the exact same check to verify the unsafe code path is eliminated."
    elif is_ftp:
        prereq = f"Authorized network terminal with {tool_hint} to connect to `{target}`."
        step1 = f"Confirm scope authorization and network reachability for `{target}`."
        step2 = f"Run the exact command shown in {run_section_ref} below against `{target}`."
        step3 = f"Compare your terminal output against {resp_section_ref} below for the service banner/TLS response."
        step4 = "Confirm remediation when plaintext service access is disabled or encrypted transport is enforced on retest."
    elif is_tls:
        prereq = f"Authorized terminal with {tool_hint}."
        step1 = f"Confirm scope authorization for `{target or endpoint}` and open a terminal."
        step2 = f"Run the exact TLS/cipher inspection command shown in {run_section_ref} below."
        step3 = f"Review {resp_section_ref} below for the exact protocol version, cipher suite, or certificate details negotiated."
        step4 = "Confirm remediation when deprecated protocols/weak ciphers are rejected and only modern TLS/AEAD ciphers negotiate cleanly."
    elif is_cors:
        origin_m = re.search(r"origin:\s*([^\s'\"\\]+)", cmd_txt, re.I)
        origin_hint = f" (which tested `{origin_m.group(0)}`)" if origin_m else ""
        prereq = f"Authorized terminal with {tool_hint}."
        step1 = f"Confirm authorization for `{target or endpoint}`."
        step2 = f"Run the exact request shown in {run_section_ref} below{origin_hint}."
        step3 = f"Inspect the returned headers in {resp_section_ref} below for `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`."
        step4 = "Confirm remediation when untrusted `Origin` headers are no longer reflected or allowed with credentials."
    else:
        auth_note = " (using authorized test credentials matching the recorded trace)" if needs_auth else ""
        prereq = f"Authorized terminal with {tool_hint}{auth_note}."
        step1 = f"Confirm scope authorization for `{target or endpoint}` (`{method} {endpoint or '/'}`)."
        step2 = f"Execute the exact snippet in {run_section_ref} below without inventing extra flags."
        step3 = f"Compare the status code, headers, and response body you observe against {resp_section_ref} below."
        step4 = "Confirm remediation when re-running the same exact check demonstrates the expected security control is enforced."

    out_lines = [
        "### Step-by-Step Guide for Beginners",
        "",
        f"- **What This Check Verifies:** `{title}`" + (f" (`{cwe}`)" if cwe else ""),
        f"- **Prerequisites Observed in Trace:** {prereq}",
        f"1. **Step 1 — Prepare Target:** {step1}",
        f"2. **Step 2 — Run Recorded Command / Script:** {step2}",
        f"3. **Step 3 — Compare Actual Response:** {step3}",
        f"4. **Step 4 — Retest Confirmation Criteria:** {step4}",
    ]
    if trace.get("claim_contradiction_note"):
        out_lines.append(f"5. **Evidence Calibration Warning:** {trace['claim_contradiction_note']}")
    out_lines.append("")
    return out_lines


def render_forensic_trace_markdown(
    trace: dict[str, Any] | None,
    vuln: dict[str, Any] | None = None,
    *,
    is_false_positive: bool | None = None,
) -> str:
    """
    Render clear beginner step-by-step instructions (for active findings) or audit-accurate
    rejection trace evidence (for rejected False Positives), paired strictly with the executed
    script/command(s), focused non-bloated response output, raw HTTP traffic (if applicable),
    and independent verification audit details.
    """
    if not trace or not isinstance(trace, dict):
        return ""

    v_obj = vuln or {}
    v_state_raw = str(trace.get("live_state") or "").strip()
    if is_false_positive is None:
        v_cls_l = str(v_obj.get("classification") or v_obj.get("validation_status") or "").strip().lower()
        is_fp = v_state_raw.upper() == "FALSE_POSITIVE" or v_cls_l in ("false positive", "false_positive", "rejected")
    else:
        is_fp = bool(is_false_positive)

    lines: list[str] = ["", "## Executed Commands, Code, HTTP Traffic & Verification Trace", ""]

    if trace.get("claim_contradiction_note"):
        lines.extend([
            "> **[EVIDENCE CALIBRATION & COUNTEREVIDENCE NOTICE]**",
            f"> {trace['claim_contradiction_note']}",
            "",
        ])

    disc_cmds = trace.get("discoverer_commands") or []
    ver_cmds = trace.get("verifier_commands") or []
    scripts = trace.get("scripts") or []
    http_exs = trace.get("http_exchanges") or []
    receipts = trace.get("confirmation_receipts") or []
    primary_cmd = disc_cmds[0] if disc_cmds else (ver_cmds[0] if ver_cmds else None)

    if not is_fp:
        beginner_steps = _build_beginner_steps_for_trace(trace, vuln, primary_cmd)
        if beginner_steps:
            lines.extend(beginner_steps)

    has_any = False
    disc_cmd_txt = ""
    disc_out_raw = ""
    if disc_cmds:
        has_any = True
        c = disc_cmds[0]
        disc_cmd_txt = str(c.get("cmd") or "").rstrip()
        disc_out_raw = str(c.get("output") or "").rstrip()
        meta_bits = [f"`{c.get('tool') or 'exec_command'}`", f"`msg-{c.get('msg_id')}`", f"session `{c.get('session_id')}`"]
        if c.get("exit_code") is not None:
            meta_bits.append(f"exit `{c['exit_code']}`")
        if c.get("wall_time"):
            meta_bits.append(f"time `{c['wall_time']}`")
        cmd_heading = (
            f"### Recorded Candidate Check / Command ({trace.get('discoverer_agent') or 'Discovery Session'})"
            if is_fp
            else f"### Working Script / Command That Proved It ({trace.get('discoverer_agent') or 'Discovery Session'})"
        )
        lines.extend([
            cmd_heading,
            "",
            f"**Executed Command** ({' · '.join(meta_bits)}):",
        ])
        if c.get("workdir"):
            lines.append(f"- **Working Directory:** `{c['workdir']}`")
        lines.extend(["", "```bash", disc_cmd_txt, "```", ""])
        if disc_out_raw.strip():
            condensed_disc = _condense_source_dump_output(
                disc_out_raw, disc_cmd_txt, vuln, max_lines=45 if is_fp else 60
            )
            out_heading = (
                "### Recorded Candidate Output (Excerpt)"
                if is_fp
                else "### Clear Response Received (Proof Output)"
            )
            lines.extend([out_heading, "", "```text", condensed_disc, "```", ""])
    elif not scripts and not http_exs and not ver_cmds and not any((rc.get("redacted_probe_command") or "").strip() for rc in receipts):
        lines.extend([
            "### Execution Trace Status",
            "",
            "_No executed CLI command, PoC script, or raw HTTP traffic was recorded for this finding in the session trace._",
            "",
        ])

    if scripts:
        has_any = True
        lines.extend(["### Executed Script Source Code", ""])
        for idx, sc in enumerate(scripts[:2], 1):
            fpath = sc.get("file_path") or f"script_{idx}"
            ext = "python" if str(fpath).endswith(".py") else ("bash" if str(fpath).endswith(".sh") else "text")
            lines.append(f"#### Script {idx}: `{fpath}` (session `{sc.get('session_id')}` · `msg-{sc.get('msg_id')}`)")
            lines.extend(["", f"```{ext}", str(sc.get("code") or "").rstrip(), "```", ""])

    if http_exs:
        has_any = True
        lines.extend(["### Exact HTTP Request & Response Recorded", ""])
        for idx, ex in enumerate(http_exs[:4], 1):
            part = str(ex.get("part") or "request").upper()
            rid = ex.get("request_id") or "?"
            lines.append(f"#### HTTP {part} — `Request ID {rid}` (session `{ex.get('session_id')}`)")
            lines.extend(["", "```http", str(ex.get("content") or "").rstrip(), "```", ""])

    v_state = v_state_raw
    v_by = str(trace.get("verified_by") or "").strip()
    seal = str(trace.get("verification_seal_sha256") or "").strip()
    raw_reason = str(trace.get("verification_reason") or "").strip()
    reason = _format_human_verification_comment(
        "FALSE_POSITIVE" if is_fp else (v_state.upper() or "ACTIVE"),
        fp_reason=raw_reason if is_fp else "",
        notes="" if is_fp else raw_reason,
        observed=str(v_obj.get("observed_behavior") or ""),
        raw_state=v_state,
    ) if (raw_reason or v_obj.get("observed_behavior")) else ""

    if ver_cmds or receipts or v_by or seal or v_state:
        has_any = True
        ver_heading = (
            "### Independent AG-12 Rejection Review"
            if is_fp
            else "### Independent Verification (How Confirmation Worked)"
        )
        lines.extend([ver_heading, ""])
        if v_state:
            state_disp = "FALSE_POSITIVE (Rejected)" if is_fp else v_state
            lines.append(f"- **Verification Verdict / State:** `{state_disp}`")
        if v_by:
            lines.append(f"- **Independent Verifier Session:** `{v_by}`")
        if seal:
            lines.append(f"- **Cryptographic Evidence Seal (SHA-256):** `{seal}`")
        if reason:
            lbl_note = "AG-12 Rejection Rationale" if is_fp else "Verification Audit Note"
            lines.append(f"- **{lbl_note}:** {reason}")
        lines.append("")
        if ver_cmds:
            vc = ver_cmds[0]
            vc_cmd = str(vc.get("cmd") or "").rstrip()
            vc_out_raw = str(vc.get("output") or "").rstrip()
            vc_label = "Independent Verifier Inspection Command" if is_fp else "Working Verification Command"
            lines.append(f"**{vc_label}** (`{vc.get('agent_name') or vc.get('session_id')}` · `msg-{vc.get('msg_id')}`):")
            lines.extend(["", "```bash", vc_cmd, "```", ""])
            if vc_out_raw.strip():
                same_artifact = _outputs_substantially_overlap(disc_cmd_txt, disc_out_raw, vc_cmd, vc_out_raw)
                vc_resp_lbl = (
                    "**Verifier Inspection Output (Focused Excerpt):**"
                    if is_fp
                    else "**Clear Verification Response:**"
                )
                if same_artifact:
                    condensed_ver = _condense_source_dump_output(vc_out_raw, vc_cmd, vuln, max_lines=32)
                    lines.extend([
                        vc_resp_lbl,
                        "",
                        "_Independent verifier inspected the same source artifact shown above; focused relevant lines excerpted below (full raw output preserved in trace JSON)._",
                        "",
                        "```text",
                        condensed_ver,
                        "```",
                        "",
                    ])
                else:
                    condensed_ver = _condense_source_dump_output(
                        vc_out_raw, vc_cmd, vuln, max_lines=40 if is_fp else 55
                    )
                    lines.extend([vc_resp_lbl, "", "```text", condensed_ver, "```", ""])
        elif receipts:
            rc = receipts[0]
            rc_cmd = str(rc.get("redacted_probe_command") or "").strip()
            rc_out = str(rc.get("redacted_probe_output") or "").strip()
            if rc_cmd or rc_out:
                lines.append(f"**Confirmation Receipt** (`{rc.get('verdict') or ''}` · `{rc.get('verified_at') or ''}`):")
                if rc_cmd:
                    lines.extend(["", "```bash", rc_cmd, "```", ""])
                if rc_out:
                    lines.extend(["**Confirmation Probe Output:**", "", "```text", rc_out, "```", ""])

    if not has_any and not vuln:
        return ""
    return "\n".join(lines).rstrip() + "\n"


def _probe_proves_finding_class(
    vuln: dict[str, Any],
    probe: dict[str, Any],
    finish_blob: str = "",
) -> tuple[bool, str]:
    """
    Validate that an independent verifier probe actually demonstrates the claimed
    vulnerability class rather than a bare HTTP 200 status, CLI `--help` banner, or
    a negative/disproved check.
    """
    tok = _build_finding_match_tokens(vuln)
    cmd_s = str(probe.get("cmd") or "")
    out_raw = str(probe.get("output") or "")
    clean_out, exit_code, _ = _clean_tool_output_text(out_raw, tok)
    cmd_l = cmd_s.lower()
    out_l = clean_out.lower()
    fin_l = str(finish_blob or "").lower()
    comb = f"{out_l}\n{fin_l}"

    if _is_failed_or_unproductive_cmd(cmd_l, clean_out, exit_code):
        return False, "Verifier command failed, timed out, or produced CLI usage/help output instead of target proof."

    # Reject negative disproof verdicts unless explicitly negated (e.g. "not a false positive")
    neg_rx = re.compile(
        r"(?<!not\s)(?<!not a\s)\b(not reproducible|could not reproduce|unable to reproduce|cannot reproduce|"
        r"is a false positive|marked as false positive|false positive|not vulnerable|is not vulnerable|"
        r"cannot confirm|unable to confirm|remediated|properly enforced|0 vulnerable)\b",
        re.I,
    )
    neg_m = neg_rx.search(comb)
    if neg_m and not re.search(rf"not\s+(?:a\s+)?{re.escape(neg_m.group(1))}", comb, re.I):
        return False, f"Verifier session reported negative/unconfirmed result (`{neg_m.group(1)}`)."

    cls_tags = _vuln_class_tags(
        f"{vuln.get('title') or ''}\n{vuln.get('cwe') or ''}\n{vuln.get('finding_id') or vuln.get('id') or ''}"
    )

    if "cors" in cls_tags:
        acao_m = re.search(r"access-control-allow-origin:\s*([^\r\n]+)", out_l)
        acao_val = acao_m.group(1).strip() if acao_m else ""
        has_acac = bool(re.search(r"access-control-allow-credentials:\s*true\b", out_l))
        cred_claimed = bool(re.search(r"(credential|acac|session|cookie|bearer|with-?credentials)", str(vuln.get("title") or ""), re.I))
        has_reflect = bool(
            acao_val
            and (
                any(m in acao_val for m in ("evil", "attacker"))
                or (acao_val == "null" and has_acac)
                or (re.match(r"^https?://", acao_val) and has_acac)
            )
        )
        if cred_claimed and not has_acac:
            return False, "CORS credential claim requires observed `Access-Control-Allow-Credentials: true` alongside reflected Origin in probe output."
        if not (acao_m and has_reflect):
            return False, "CORS finding requires observed untrusted `Access-Control-Allow-Origin` reflection in response headers (bare `*`, HTTP 200, or prose is insufficient)."
        return True, "CORS response header untrusted origin reflection verified."

    if "tls_cipher" in cls_tags:
        has_tls = any(
            m in out_l
            for m in (
                "tlsv1.0", "tlsv1.1", "tls 1.0", "tls 1.1", "sslv3", "sslv2",
                "rc4", "3des", "des-cbc", "offered (not ok)", "weak cipher",
                "sweet32", "cipher is",
            )
        )
        failed_handshake = bool(
            re.search(r"(handshake failure|wrong version number|unsupported protocol|no protocols available|\bnot offered\b|offered \(ok\)|alert protocol version)", out_l)
        )
        if not has_tls or failed_handshake:
            return False, "TLS/Cipher weakness requires protocol/cipher negotiation evidence proving a deprecated protocol or weak cipher is actively offered."
        return True, "Deprecated TLS protocol or weak cipher suite negotiation observed."

    if "trust_all_tls" in cls_tags:
        has_bypass = any(
            m in out_l
            for m in (
                "trustmanager", "checkservertrusted", "hostnameverifier", "allow_all_hostname",
                "badcertificatecallback", "ssl_verify=false", "verify=false", "allowinvalidcertificates",
            )
        )
        if not has_bypass:
            return False, "Insecure TLS validation claim requires matching TrustManager/HostnameVerifier code or bypass reproduction."
        return True, "Insecure TLS verification bypass symbol/code verified."

    if "cookie_flag" in cls_tags:
        sc_lines = re.findall(r"set-cookie:\s*([^\r\n]+)", out_l)
        if not sc_lines:
            return False, "Cookie security finding requires observed `Set-Cookie:` response header output (request `Cookie:` or prose is insufficient)."
        title_l = str(vuln.get("title") or "").lower()
        missing_attr = False
        for line in sc_lines:
            attrs = [p.strip().lower() for p in line.split(";")[1:]]
            wants_ho = "httponly" in title_l
            wants_ss = "samesite" in title_l
            wants_sec = "secure" in title_l or (not wants_ho and not wants_ss)
            if (wants_sec and "secure" not in attrs) or (wants_ho and "httponly" not in attrs) or (wants_ss and not any(a.startswith("samesite=") for a in attrs)):
                missing_attr = True
                break
        if not missing_attr:
            return False, "Observed `Set-Cookie:` response header(s) already enforce the required security attributes."
        return True, "Cookie attribute observation verified missing requested flag(s) in `Set-Cookie:` output."

    if "clickjacking" in cls_tags:
        hdr_lines = re.findall(r"(?m)^[a-z][a-z0-9-]*:\s*[^\r\n]+", clean_out)
        has_full_hdrs = bool(len(hdr_lines) >= 2 and re.search(r"http/\d", out_l))
        has_explicit_absence = bool("missing x-frame-options" in out_l and ("frame-ancestors" in out_l or "csp" in out_l))
        is_json_only = bool(re.search(r"content-type:\s*application/json\b", out_l)) and "<html" not in out_l and "<body" not in out_l
        has_valid_xfo = bool(re.search(r"x-frame-options:\s*(?:deny|sameorigin)\b", out_l))
        has_valid_fa = bool(re.search(r"content-security-policy:[^\r\n]*frame-ancestors\s+(?!\*)[^\r\n;]*(?:'none'|'self'|https?://)", out_l))
        if is_json_only:
            return False, "Clickjacking is inapplicable to non-HTML `application/json` API responses."
        if has_valid_xfo or has_valid_fa:
            return False, "Inspected response headers actually enforce `X-Frame-Options: DENY/SAMEORIGIN` or CSP `frame-ancestors`."
        if not (has_full_hdrs or has_explicit_absence):
            return False, "Clickjacking claim requires complete inspected HTTP response headers showing absent `X-Frame-Options` / `CSP frame-ancestors`."
        return True, "Frame protection header inspection verified missing protections on HTML response."

    if "brute_force" in cls_tags:
        rate_enforced = bool(re.search(r"\bhttp(?:/[12](?:\.\d)?)?\s+429\b|\bretry-after:", out_l))
        if rate_enforced:
            return False, "Endpoint enforced HTTP 429 / Retry-After rate limiting during probe."
        auth_statuses = re.findall(r"(?:http/[12](?:\.\d)?\s+(?:200|401)|status[\s:=]+(?:200|401)\b)", out_l)
        has_multi = bool(
            len(auth_statuses) >= 3
            or re.search(r"\b(?:10/10|8/8|6/6|5/5|20/20|consecutive\s+attempts|sequential\s+\w+\s+probes|no rate[- ]limit(?:ing)?\s+(?:after|observed))\b", out_l)
        )
        only_403 = ("403" in out_l) and not auth_statuses
        if only_403 or not has_multi:
            return False, "Brute-force / missing rate-limit claim requires multi-attempt authentication sequence evidence without HTTP 429/403 block."
        return True, "Multi-attempt unthrottled authentication response sequence verified."

    if "stack_trace" in cls_tags:
        has_trace = any(
            m in out_l
            for m in (
                "exception", "stack trace", "traceback", "nullreferenceexception",
                "system.", "at line ", "fatal error", "unhandled",
            )
        )
        if not has_trace:
            return False, "Verbose error/stack trace claim requires observed exception or trace frame output."
        return True, "Verbose exception / stack trace output verified."

    if "sqli" in cls_tags:
        has_sqli = any(
            m in out_l
            for m in (
                "sql syntax", "sqlite", "mysql", "postgresql", "odbc", "sqlstate",
                "time elapsed", "sleep(", "boolean diff", "union select",
            )
        )
        if not has_sqli:
            return False, "SQL injection claim requires differential/error/timing proof (bare HTTP 200 is insufficient)."
        return True, "SQL injection behavioral or error proof verified."

    if "xss" in cls_tags:
        is_json_only = bool(re.search(r"content-type:\s*application/json\b", out_l)) and "<html" not in out_l
        has_xss = any(m in out_l for m in ("<script", "onerror=", "onload=", "alert(", "javascript:", "unencoded reflection", 'strix9182<"'))
        if is_json_only or not has_xss:
            return False, "XSS claim requires unencoded HTML payload reflection proof in an HTML response."
        return True, "Unencoded XSS payload reflection observed."

    if "jwt" in cls_tags:
        has_jwt = any(m in out_l for m in ("eyj", "alg", "jwt", "hmac", "jwks", "none", "signature"))
        if not has_jwt:
            return False, "JWT claim requires token/algorithm inspection proof."
        return True, "JWT structure or signature verification evidence observed."

    if "hardcoded_secret" in cls_tags:
        has_sec = any(m in out_l for m in ("key", "secret", "token", "password", "api_", "aiza", "akia", ".xml", ".smali", ".dart"))
        if not has_sec:
            return False, "Hardcoded secret claim requires matched secret marker/file line in output."
        return True, "Hardcoded credential/secret artifact verified."

    # Generic / IDOR / auth bypass: require concrete HTTP status/payload/code evidence rather than bare status=200 + EXIT_CODE trailer alone
    has_status_2xx = bool(re.search(r"(http(?:/[12](?:\.\d)?)?\s+20[0146]\b|status[\s:=]+20[0146]\b|\b200\s+ok\b)", out_l))
    substantive_lines = [
        ln for ln in clean_out.splitlines()
        if ln.strip() and not re.match(r"^\s*(?:EXIT_CODE=|HTTP/\d|status[\s:=]+)", ln, re.I)
    ]
    has_payload_or_header = bool(
        re.search(r'(\{[^{}]{4,}\}|"[a-z0-9_]{2,}"\s*:|<[a-z]+|set-cookie:|www-authenticate:|location:|content-type:\s*application/json)', out_l)
        or len(substantive_lines) >= 2
    )
    if not (has_status_2xx and has_payload_or_header):
        return False, "Independent probe did not include concrete status plus substantive response header/payload proof."
    return True, "Independent response status and payload/header evidence observed."


def evaluate_and_confirm_live_findings(
    project_dir: Path | None,
    run_dir: Path | None,
    *,
    run_id: str = "",
    run_exhaustive: bool = False,
    max_exhaustive: int = 25,
) -> dict[str, Any]:
    """
    Continuous Real-Time Vulnerability Verification & Confirmation Engine.

    Evaluates newly discovered native `vulnerabilities.json` findings mid-scan against 4 fail-closed gates:
      Gate A: Counterevidence & Technical False-Positive Elimination (WAF 403 XSS, OPTIONS Allow-only CORS,
              Cloudflare challenge response-size SSRF) -> sealed REJECTED record -> moved to `false_positives/`.
      Gate B: ScopeManifest Enforcement (`enterprise.safety.is_in_scope`) -> blocks out-of-scope third-party/sibling
              hosts from ever being promoted to Confirmed (`POLICY_BLOCKED_OUT_OF_SCOPE`).
      Gate C: Cross-Agent Independent Reproduction & Confirmation (`.state/agents.db`) -> when a completed,
              independent verifier/validator agent (`verifier_sid != discoverer_sid`) executed real CLI/HTTP
              probes reproducing the in-scope security violation with concrete PoC evidence (and no unresolved
              Critical/WAF caveats), records a SHA-256-sealed `ACCEPTED/CONFIRMED` verification record!
      Gate D: Honest Live Verification Queue (`phases/live_verification_queue.json`) -> tracks pending single-agent
              candidates and partial/inconclusive signals with exact AG-12 reproduction instructions.
    """
    if not project_dir or not project_dir.is_dir():
        return {"evaluated": 0}

    vulns = _load_native_vulns(run_dir) if (run_dir and run_dir.is_dir()) else []

    try:
        from enterprise.state import AssessmentStateStore
        from nexus.finding_accuracy import (
            IndependentVerificationGuard,
            enforce_confirmed_promotion_gate,
            reconcile_native_ag12_verifications,
        )
    except Exception as exc:
        return {"evaluated": 0, "error": str(exc)}

    store = AssessmentStateStore(project_dir)
    proj = store.load_project() or {}
    pid = str(proj.get("project_id") or project_dir.name)
    eff_run = str(
        run_id
        or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
        or ""
    ).strip()

    try:
        if vulns and hasattr(store, "record_run_findings"):
            store.record_run_findings(pid, eff_run, vulns, native_run_dir=str(run_dir) if run_dir else "")
    except Exception:
        pass

    # Merge any persisted run_findings for eff_run not present in run_dir/vulnerabilities.json (e.g. resumed/multi-run projects)
    seen_vids = {str(v.get("id") or v.get("finding_id") or "").strip() for v in vulns if isinstance(v, dict)}
    extra_nrds: set[str] = {str(run_dir)} if (run_dir and run_dir.is_dir()) else set()
    if eff_run and hasattr(store, "get_run_findings"):
        try:
            for rf_row in (store.get_run_findings(eff_run) or []):
                if not isinstance(rf_row, dict):
                    continue
                rf_nrd = str(rf_row.get("native_run_dir") or "").strip()
                if rf_nrd:
                    extra_nrds.add(rf_nrd)
                    if (run_dir is None or not run_dir.is_dir()) and Path(rf_nrd).is_dir():
                        run_dir = Path(rf_nrd)
                rf_fid = str(rf_row.get("finding_id") or rf_row.get("id") or "").strip()
                if rf_fid and rf_fid not in seen_vids:
                    seen_vids.add(rf_fid)
                    raw_sub = rf_row.get("raw") if isinstance(rf_row.get("raw"), dict) else {}
                    merged_rf = dict(raw_sub)
                    merged_rf["id"] = rf_fid
                    merged_rf.setdefault("title", rf_row.get("title") or rf_fid)
                    merged_rf.setdefault("severity", str(rf_row.get("severity") or "medium").lower())
                    merged_rf.setdefault("endpoint", rf_row.get("endpoint") or "/")
                    vulns.append(merged_rf)
        except Exception:
            pass

    if not vulns:
        return {"evaluated": 0}

    # First run standard AG-12 native session reconciliation
    if run_dir and run_dir.is_dir():
        try:
            reconcile_native_ag12_verifications(store, run_dir, run_id=eff_run, findings=vulns)
        except Exception:
            pass

    # Load ScopeManifest if present
    manifest = None
    is_in_scope_fn = None
    sm_path = project_dir / "scope_manifest.json"
    if sm_path.is_file():
        try:
            from enterprise.safety import ScopeManifest, is_in_scope as _is_in_scope
            sm_raw = _safe_json(sm_path, {}) or {}
            if sm_raw:
                manifest = ScopeManifest.from_dict(sm_raw)
                is_in_scope_fn = _is_in_scope
        except Exception:
            manifest = None

    # Inspect .state/agents.json and .state/agents.db for discoverer & independent validator probes
    aj = _safe_json(run_dir / ".state" / "agents.json", {}) or {}
    agent_names: dict[str, str] = {str(k): str(v) for k, v in (aj.get("names") or {}).items()}
    agent_statuses: dict[str, str] = {str(k): str(v).lower() for k, v in (aj.get("statuses") or {}).items()}

    exec_by_session: dict[str, list[dict[str, Any]]] = {}
    finish_by_session: dict[str, str] = {}
    report_author_by_title: dict[str, str] = {}
    adb_ledger = _collect_adb_tool_ledger(run_dir, agent_names=agent_names)
    for _sid_l, _recs_l in adb_ledger.get("calls_by_session", {}).items():
        if _recs_l:
            exec_by_session.setdefault(_sid_l, []).extend(_recs_l)
    for _t_l, _sid_l in adb_ledger.get("report_author_by_title", {}).items():
        if _t_l:
            report_author_by_title[_t_l] = _sid_l
    for _sid_l, _fin_l in adb_ledger.get("finish_by_session", {}).items():
        if _fin_l:
            finish_by_session[_sid_l] = _fin_l

    # Pre-build and persist complete untruncated (secret-redacted) forensic execution bundles
    # per finding so active findings and combined PDFs always include real CLI commands,
    # scripts, raw HTTP request/response captures, and confirmation proof.
    _forensic_traces = extract_forensic_execution_traces(
        run_dir,
        vulns,
        project_dir=project_dir,
        run_id=eff_run,
        agent_names=agent_names,
        validator_sids=None,
        ledger=adb_ledger,
    )

    # Existing authoritative decisions so we don't clobber already-sealed verdicts
    existing_decisions = load_verification_decisions(project_dir, eff_run)
    guard = IndependentVerificationGuard(store, run_id=eff_run)
    ev_dir = project_dir / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)

    # Load existing eff_run verification_records (including INCONCLUSIVE) & BLOCKED run_findings for strict idempotency,
    # plus any prior-run verification_records on the EXACT SAME native_run_dir (heals resumed/re-ingested runs).
    vulns_by_fid: dict[str, dict[str, Any]] = {
        str(v.get("id") or v.get("finding_id") or "").strip(): v
        for v in vulns
        if isinstance(v, dict) and str(v.get("id") or v.get("finding_id") or "").strip()
    }
    existing_inconc_by_fid: dict[str, dict[str, Any]] = {}
    existing_vr_sigs: set[tuple[str, str, str]] = set()
    existing_vr_by_fid_verdict: dict[tuple[str, str], dict[str, Any]] = {}
    existing_blocked_fids: set[str] = set()
    prior_same_nrd_verdicts: dict[str, dict[str, Any]] = {}
    try:
        from nexus.finding_accuracy import validate_verification_record_integrity as _val_vr_int
    except Exception:
        _val_vr_int = None  # type: ignore[assignment]
    try:
        with store._conn() as _ic:
            for _rf_b in _ic.execute(
                "SELECT finding_id, classification FROM run_findings WHERE run_id=?",
                (eff_run,),
            ).fetchall():
                if str(_rf_b["classification"] or "").strip().upper() == "BLOCKED":
                    existing_blocked_fids.add(str(_rf_b["finding_id"] or ""))
            for _vr_i in _ic.execute(
                "SELECT verification_id, target_id, verdict, verifier_agent, notes, created_at, seal_sha256, independent_evidence_refs_json FROM verification_records WHERE run_id=? AND target_type='finding' ORDER BY rowid ASC",
                (eff_run,),
            ).fetchall():
                _vd_i = dict(_vr_i)
                _tid_i = str(_vd_i.get("target_id") or "").strip()
                _verd_i = str(_vd_i.get("verdict") or "").strip().upper()
                _vag_i = str(_vd_i.get("verifier_agent") or "").strip()
                if _tid_i and _verd_i:
                    existing_vr_sigs.add((_tid_i, _verd_i, _vag_i))
                    existing_vr_by_fid_verdict[(_tid_i, _verd_i)] = _vd_i
                _nt_i = str(_vd_i.get("notes") or "").rstrip()
                if (
                    _verd_i == "INCONCLUSIVE"
                    and "[seal_meta:" in _nt_i
                    and _nt_i.endswith("]")
                ):
                    existing_inconc_by_fid[_tid_i] = _vd_i
            nrd_list = [n for n in sorted(extra_nrds) if n]
            same_nrd_runs_set: set[str] = set()
            if nrd_list:
                nrd_ph = ",".join("?" for _ in nrd_list)
                for r in _ic.execute(
                    f"SELECT run_id FROM assessment_runs WHERE native_run_dir IN ({nrd_ph}) AND run_id!=?",
                    (*nrd_list, eff_run),
                ).fetchall():
                    if r["run_id"]:
                        same_nrd_runs_set.add(str(r["run_id"]))
                for r2 in _ic.execute(
                    f"SELECT DISTINCT run_id FROM run_findings WHERE native_run_dir IN ({nrd_ph}) AND run_id!=?",
                    (*nrd_list, eff_run),
                ).fetchall():
                    if r2["run_id"]:
                        same_nrd_runs_set.add(str(r2["run_id"]))
            same_nrd_runs = sorted(same_nrd_runs_set)
            if same_nrd_runs:
                ph_q = ",".join("?" for _ in same_nrd_runs)
                for _pvr in _ic.execute(
                    f"SELECT * FROM verification_records WHERE run_id IN ({ph_q}) AND target_type='finding' ORDER BY rowid ASC",
                    tuple(same_nrd_runs),
                ).fetchall():
                    _pd = dict(_pvr)
                    if "independent_evidence_refs" not in _pd and _pd.get("independent_evidence_refs_json") is not None:
                        try:
                            _pd["independent_evidence_refs"] = json.loads(_pd["independent_evidence_refs_json"])
                        except Exception:
                            _pd["independent_evidence_refs"] = []
                    _ptid = str(_pd.get("target_id") or "")
                    _pv = str(_pd.get("verdict") or "").upper()
                    _curr_f = vulns_by_fid.get(_ptid)
                    if not _ptid or not _curr_f:
                        continue
                    if not (_pv in ("REJECTED", "INCONCLUSIVE") or (_pv == "ACCEPTED" and bool(_pd.get("independent_verified")))):
                        continue
                    _tok_p = _build_finding_match_tokens(_curr_f)
                    if not _is_class_and_id_compatible(str(_pd.get("verifier_agent") or ""), _tok_p):
                        continue
                    if _val_vr_int is not None:
                        _p_chk = _val_vr_int(_pd, finding={**_curr_f, "finding_id": _ptid, "run_id": str(_pd.get("run_id") or "")})
                        if not _p_chk.get("valid"):
                            continue
                    prior_same_nrd_verdicts[_ptid] = _pd
    except Exception:
        pass

    # Identify independent verifier/validator/repro/v2 sessions first (including active dedicated AG-12 validators
    # that have already completed concrete reproduction probes mid-scan), then completed peer specialist sessions
    validator_sids = [
        sid
        for sid, nm in agent_names.items()
        if agent_statuses.get(sid) in ("completed", "running", "executing")
        and any(
            k in nm.lower()
            for k in (
                "verif", "ag-12", "ag12", "validator", "validation",
                "-repro", "_repro", "-confirm", "_confirm", "-check", "-v2", "_v2", "reviewer",
            )
        )
        and not nm.lower().startswith("recon-")
    ]
    peer_specialist_sids = [
        sid
        for sid, nm in agent_names.items()
        if agent_statuses.get(sid) == "completed"
        and sid not in validator_sids
        and not nm.lower().startswith("recon-")
    ]
    candidate_verifier_sids = validator_sids + peer_specialist_sids

    queue_items: list[dict[str, Any]] = []
    counts = {
        "evaluated": len(vulns),
        "confirmed": 0,
        "false_positive": 0,
        "policy_blocked_out_of_scope": 0,
        "inconclusive": 0,
        "awaiting_independent_ag12": 0,
    }

    for v in vulns:
        fid = str(v.get("id") or v.get("finding_id") or "").strip()
        if not fid:
            continue
        title = str(v.get("title") or fid).strip()
        ep = str(v.get("endpoint") or v.get("affected_endpoint") or "/").strip()
        sev = str(v.get("severity") or "medium").strip().lower()
        cwe = str(v.get("cwe") or "").strip()
        disc_sid = str(
            v.get("agent_id")
            or report_author_by_title.get(title.lower(), "")
            or ""
        ).strip()
        disc_name = str(
            agent_names.get(disc_sid)
            or v.get("agent_name")
            or disc_sid
            or "Specialist-Proposer"
        ).strip()

        existing_dec = existing_decisions.get(fid)
        if existing_dec and existing_dec.get("status") in ("CONFIRMED", "FALSE_POSITIVE"):
            st_ex = existing_dec["status"]
            if st_ex == "CONFIRMED":
                counts["confirmed"] += 1
            else:
                counts["false_positive"] += 1
            queue_items.append({
                "finding_id": fid,
                "title": title,
                "severity": sev,
                "endpoint": ep,
                "target": str(v.get("target") or ""),
                "discoverer_agent": f"{disc_name} ({disc_sid})" if disc_sid else disc_name,
                "live_state": st_ex,
                "verified_by": existing_dec.get("verified_by", ""),
                "verified_at": existing_dec.get("verified_at", ""),
                "verification_seal_sha256": existing_dec.get("verification_seal_sha256", ""),
                "reason": existing_dec.get("comment", ""),
            })
            continue

        if fid in existing_inconc_by_fid:
            iv_row = existing_inconc_by_fid[fid]
            counts["inconclusive"] += 1
            queue_items.append({
                "finding_id": fid,
                "title": title,
                "severity": sev,
                "endpoint": ep,
                "target": str(v.get("target") or ""),
                "discoverer_agent": f"{disc_name} ({disc_sid})" if disc_sid else disc_name,
                "live_state": "INCONCLUSIVE",
                "verified_by": str(iv_row.get("verifier_agent") or ""),
                "verified_at": str(iv_row.get("created_at") or _utc_now()),
                "verification_seal_sha256": str(iv_row.get("seal_sha256") or ""),
                "reason": _strip_seal_meta_text(str(iv_row.get("notes") or "")) or "Independent review recorded INCONCLUSIVE verdict.",
            })
            continue

        ep_toks = _endpoint_tokens_for_match(ep)
        disc_outputs: list[str] = []
        for s_chk, recs in exec_by_session.items():
            # Include outputs from discoverer session or matching vulnerability-hunter sessions on that endpoint
            if s_chk == disc_sid or (ep_toks and any(t in agent_names.get(s_chk, "").lower() or "ssrf" in agent_names.get(s_chk, "").lower() for t in ("ssrf", "xss", "cors"))):
                for r_ex in recs:
                    if not ep_toks or any(_command_targets_ep_token(r_ex["cmd"].lower(), tok) for tok in ep_toks):
                        if r_ex.get("output"):
                            disc_outputs.append(r_ex["output"])

        # Gate A: Counterevidence, FindingAccuracyEngine Auth-Context Model & Technical False-Positive Elimination
        is_fp, fp_reason = _detect_live_technical_false_positive(v, disc_outputs)
        if not is_fp:
            _t_low = title.lower()
            if (
                _t_low.startswith("withdrawn:")
                or "not reproducible via ag-12" in _t_low
                or "(not reproducible" in _t_low
                or "[false positive]" in _t_low
            ):
                is_fp = True
                fp_reason = f"Explicitly withdrawn / marked not reproducible by independent AG-12 validation: {title}"
        if not is_fp:
            try:
                from nexus.finding_accuracy import FindingAccuracyEngine
                acc_res = FindingAccuracyEngine().evaluate_finding(v)
                if str(acc_res.get("verification_state") or "").upper() == "REJECTED":
                    acc_reasons = ", ".join(str(x) for x in (acc_res.get("false_positive_reasons") or [])[:3])
                    is_fp = True
                    fp_reason = f"Live Verification Rejected (Auth-Context / Triage Model): {acc_reasons or 'Public endpoint misclassified as access-control defect.'}"
            except Exception:
                pass
        if is_fp:
            if (fid, "REJECTED", "AG-12-Live-Verifier") not in existing_vr_sigs:
                receipt_p = ev_dir / f"live_fp_{_safe_filename(fid)}_{eff_run or 'live'}.json"
                receipt_payload = {
                    "finding_id": fid,
                    "run_id": eff_run,
                    "project_id": pid,
                    "verdict": "REJECTED",
                    "reason": fp_reason,
                    "evaluated_at": _utc_now(),
                    "discoverer_agent": disc_name,
                    "endpoint": ep,
                    "redacted_evidence_excerpt": _redact_live_evidence(str(v.get("evidence") or "")[:600]),
                }
                receipt_p.write_text(json.dumps(receipt_payload, indent=2) + "\n", encoding="utf-8")
                guard.verify_finding(
                    finding_id=fid,
                    original_agent=disc_name if not disc_name.lower().startswith("ag-12") else "Specialist-Proposer",
                    verifier_agent="AG-12-Live-Verifier",
                    reproduced=False,
                    preconditions_met=True,
                    expected_secure_behavior="Security control blocks unauthorized payload or cross-origin/internal access.",
                    observed_behavior=fp_reason,
                    independent_evidence_refs=[str(receipt_p)],
                    previous_state="UNDER_INVESTIGATION",
                    false_positive_reason=fp_reason,
                    notes=fp_reason,
                    endpoint=ep,
                    cwe=cwe,
                    severity=sev,
                )
                existing_vr_sigs.add((fid, "REJECTED", "AG-12-Live-Verifier"))
            _prev_rej = existing_vr_by_fid_verdict.get((fid, "REJECTED"), {})
            counts["false_positive"] += 1
            queue_items.append({
                "finding_id": fid,
                "title": title,
                "severity": sev,
                "endpoint": ep,
                "target": str(v.get("target") or ""),
                "discoverer_agent": f"{disc_name} ({disc_sid})" if disc_sid else disc_name,
                "live_state": "FALSE_POSITIVE",
                "verified_by": "AG-12-Live-Verifier",
                "verified_at": str(_prev_rej.get("created_at") or _utc_now()),
                "reason": fp_reason,
            })
            continue

        # Gate B: ScopeManifest Authorization Check (persists classification='BLOCKED' so UI exits Awaiting_Verification)
        # Note: For operator-authorized local/mobile APK/IPA audits (`file://` seed_url with synthetic `local-*` slug),
        # backend API URLs discovered inside the app package are part of the mobile assessment unless explicitly excluded.
        t_urls = _extract_target_urls(v)
        in_scope_urls: list[str] = []
        out_of_scope_urls: list[str] = []
        _is_local_mobile_op = bool(
            manifest is not None
            and str(getattr(manifest, "seed_url", "") or "").lower().startswith("file://")
            and str(getattr(manifest, "primary_domain", "") or "").lower().startswith("local-")
            and str(getattr(manifest, "authorization_mode", "") or "").lower() == "operator"
        )
        if manifest is not None and is_in_scope_fn is not None and t_urls:
            _excl_assets = [str(x or "").strip().lower() for x in (getattr(manifest, "excluded_assets", None) or []) if x]
            for u in t_urls:
                if _is_local_mobile_op:
                    u_low = str(u or "").lower()
                    if any(ex in u_low for ex in _excl_assets):
                        out_of_scope_urls.append(u)
                    else:
                        in_scope_urls.append(u)
                    continue
                try:
                    ok_u, _ = is_in_scope_fn(u, manifest)
                except Exception:
                    ok_u = False
                if ok_u:
                    in_scope_urls.append(u)
                else:
                    out_of_scope_urls.append(u)
        else:
            in_scope_urls = list(t_urls)

        if t_urls and not in_scope_urls and out_of_scope_urls:
            counts["policy_blocked_out_of_scope"] += 1
            reason_oos = (
                f"Target {', '.join(out_of_scope_urls)} is outside authorized ScopeManifest subdomains "
                f"({', '.join(getattr(manifest, 'authorized_subdomains', [])[:6])}). Confirmation gated by scope policy."
            )
            if eff_run and fid not in existing_blocked_fids:
                try:
                    with store._conn() as _bc:
                        _bc.execute(
                            "UPDATE run_findings SET classification='BLOCKED' WHERE run_id=? AND finding_id=?",
                            (eff_run, fid),
                        )
                    existing_blocked_fids.add(fid)
                except Exception:
                    pass
            queue_items.append({
                "finding_id": fid,
                "title": title,
                "severity": sev,
                "endpoint": ep,
                "target": str(v.get("target") or ""),
                "discoverer_agent": f"{disc_name} ({disc_sid})" if disc_sid else disc_name,
                "live_state": "POLICY_BLOCKED_OUT_OF_SCOPE",
                "verified_by": "Scope & Policy Guard",
                "verified_at": _utc_now(),
                "reason": reason_oos,
                "recommended_ag12_action": "Do not actively probe out-of-scope host unless operator explicitly adds host to ScopeManifest.",
            })
            continue

        # Gate C: Cross-Agent Independent Reproduction & Confirmation (dedicated validators first, then distinct peer specialists)
        ev_text = str(v.get("evidence") or "").strip()
        poc_text = str(v.get("poc_script_code") or v.get("poc") or v.get("poc_description") or "").strip()
        has_concrete_poc_and_ev = len(ev_text) >= 60 and (
            len(poc_text) >= 30
            or any(h in ev_text.lower() for h in ("http/1.", "http/2", "get /", "post /", "status=", "curl "))
        )

        matched_validator_probe: dict[str, Any] | None = None
        fallback_compatible_probe: dict[str, Any] | None = None
        validator_finish_blob = ""
        fallback_finish_blob = ""
        is_dedicated_validator = False
        fallback_is_dedicated = False
        _tok_gate = _build_finding_match_tokens(v)
        if ep_toks and candidate_verifier_sids:
            validator_set = set(validator_sids)
            title_words = {w for w in re.findall(r"[a-z0-9]{4,}", title.lower()) if w not in ("cashier", "zerodha", "endpoint", "endpoints", "flow", "allowing")}
            ordered_cands = sorted(
                candidate_verifier_sids,
                key=lambda s_id: (
                    0 if s_id in validator_set else 1,
                    -sum(1 for w in title_words if w in agent_names.get(s_id, "").lower()),
                ),
            )
            for vsid in ordered_cands:
                vname = agent_names.get(vsid, vsid)
                if vsid == disc_sid or vname.strip().lower() == disc_name.strip().lower():
                    continue
                vname_tags = _vuln_class_tags(vname)
                vname_emb = _embedded_vuln_ids(vname)
                if not _is_tags_and_ids_compatible(vname_tags, vname_emb, _tok_gate):
                    continue
                is_ded = vsid in validator_set
                v_fin = finish_by_session.get(vsid, "")
                for pr in exec_by_session.get(vsid, []):
                    out_s = (pr.get("output") or "").strip()
                    if not out_s:
                        continue
                    cmd_l, pr_tags, pr_emb = _get_cmd_compat_cache(pr)
                    if not _is_tags_and_ids_compatible(vname_tags | pr_tags, vname_emb | pr_emb, _tok_gate):
                        continue
                    if len(out_s) <= 25_000:
                        _cc = pr.get("_clean_small_out")
                        if _cc is None:
                            _cc = _clean_tool_output_text(out_s, _tok_gate)
                            pr["_clean_small_out"] = _cc
                        _clean_pr, _ec_pr, _ = _cc
                    else:
                        _clean_pr, _ec_pr, _ = _clean_tool_output_text(out_s, _tok_gate)
                    if _is_failed_or_unproductive_cmd(cmd_l, _clean_pr, _ec_pr):
                        continue
                    # Dedicated validator scripts may encapsulate the target path inside a script whose output prints the endpoint;
                    # peer specialist sessions must target the endpoint token directly in the executed command/code.
                    _is_report_only_write = bool(
                        re.match(r"^\s*(?:cd\s+[^\n]+\s*&&\s*)?cat\s*>", cmd_l)
                        and not any(net_t in cmd_l for net_t in ("curl ", "httpx ", "requests.", "urllib", "nmap ", "openssl ", "sqlmap "))
                    )
                    if (
                        not _is_report_only_write
                        and (
                            any(_command_targets_ep_token(cmd_l, tok) for tok in ep_toks)
                            or (is_ded and any(tok in out_s.lower() for tok in ep_toks))
                        )
                    ):
                        if is_ded or any(b in cmd_l for b in ("curl", "httpx", "requests", "urllib", "openssl", "testssl", "nmap", "sqlmap", "dalfox", "nuclei", "ffuf")):
                            if fallback_compatible_probe is None:
                                fallback_compatible_probe = pr
                                fallback_finish_blob = v_fin
                                fallback_is_dedicated = is_ded
                            ok_cls, _ = _probe_proves_finding_class(v, pr, v_fin)
                            if ok_cls:
                                matched_validator_probe = pr
                                validator_finish_blob = v_fin
                                is_dedicated_validator = is_ded
                                break
                if matched_validator_probe is not None:
                    break
        if matched_validator_probe is None and fallback_compatible_probe is not None:
            matched_validator_probe = fallback_compatible_probe
            validator_finish_blob = fallback_finish_blob
            is_dedicated_validator = fallback_is_dedicated

        if matched_validator_probe is not None and has_concrete_poc_and_ev:
            vsid = matched_validator_probe["session_id"]
            vname = matched_validator_probe["agent_name"]
            out_low = (matched_validator_probe.get("output") or "").lower()
            fin_low = (validator_finish_blob or "").lower()
            combined_val_low = f"{out_low}\n{fin_low}"
            verifier_label = f"AG-12-Verifier ({vname}:{vsid})"
            orig_label = disc_name if not disc_name.lower().startswith("ag-12") else f"Proposer-{disc_sid or 'Wave1'}"
            class_proved, class_reason = _probe_proves_finding_class(v, matched_validator_probe, validator_finish_blob)

            # Check for inconclusive / partial-only / WAF-blocked caveats on in-scope host
            in_scope_waf_blocked = (
                bool(out_of_scope_urls)
                and any(
                    w in fin_low
                    for w in (
                        "remains cloudflare-blocked (429)",
                        "cashier host is cloudflare-blocked",
                        "all live testing done via ",
                        "timed out at negative-control",
                    )
                )
            )
            cf_or_5xx = bool(
                any(p in out_low for p in ("performing security verification", "cloudflare security challenge"))
                or (
                    re.search(r"(http/[12](?:\.\d)?\s+50[234]|\b503\s+service\b|connection refused)", out_low)
                    and "200" not in out_low
                    and "302" not in out_low
                )
            )
            # Phase 4.9 §12: Never promote a Critical finding when cross-host / post-auth impact was not end-to-end reproduced on the in-scope origin
            critical_unproven_impact = (
                sev == "critical"
                and (
                    in_scope_waf_blocked
                    or "403 \"invalid user session\"" in fin_low
                    or "403 tokenexception" in fin_low
                    or not is_dedicated_validator
                )
            )
            strict_401_403_contradiction = bool(
                re.search(r"(http/[12](?:\.\d)?\s+40[13]\b|status[\s:=]+40[13]\b)", out_low)
                and "200" not in combined_val_low
            )

            if in_scope_waf_blocked or cf_or_5xx or critical_unproven_impact or strict_401_403_contradiction or not class_proved:
                counts["inconclusive"] += 1
                _is_oauth_finding = bool(
                    in_scope_waf_blocked
                    or any(k in f"{title} {ep} {cwe}".lower() for k in ("oauth", "oidc", "sso", "authorize", "nonce", "state parameter"))
                )
                if (critical_unproven_impact or in_scope_waf_blocked) and _is_oauth_finding:
                    inc_reason = (
                        f"Independent validator `{vname}` ({vsid}) reproduced pre-auth observations "
                        f"(missing OAuth `state`/`nonce` & unauthenticated session metadata read), "
                        f"but full Critical exploit impact on in-scope origin remains unproven due to SSO cross-host boundary / HTTP 429 / unauthenticated authorize 403."
                    )
                elif critical_unproven_impact:
                    inc_reason = (
                        f"Critical finding `{title[:80]}` on `{ep}` ({cwe or 'UNSPECIFIED'}) lacks dedicated AG-12 independent validator reproduction "
                        f"(peer session `{vname}` {vsid}: {class_reason})."
                    )
                elif strict_401_403_contradiction:
                    inc_reason = (
                        f"Independent session `{vname}` ({vsid}) observed HTTP 401/403 access control enforcement on `{ep}`, "
                        f"requiring authenticated differential verification before confirmation."
                    )
                elif not class_proved:
                    inc_reason = f"Independent session `{vname}` ({vsid}) did not prove this finding class: {class_reason}"
                else:
                    inc_reason = f"Independent validator `{vname}` ({vsid}) encountered upstream 5xx/WAF interference during reproduction."

                if (fid, "INCONCLUSIVE", verifier_label) in existing_vr_sigs:
                    v_inc = dict(existing_vr_by_fid_verdict.get((fid, "INCONCLUSIVE")) or {})
                else:
                    inc_receipt_p = ev_dir / f"live_inc_{_safe_filename(fid)}_{eff_run or 'live'}.json"
                    inc_receipt_p.write_text(
                        json.dumps({
                            "finding_id": fid,
                            "run_id": eff_run,
                            "project_id": pid,
                            "verdict": "INCONCLUSIVE",
                            "verified_at": _utc_now(),
                            "discoverer_agent": disc_name,
                            "verifier_agent": vname,
                            "verifier_session_id": vsid,
                            "endpoint": ep,
                            "reason": inc_reason,
                            "redacted_probe_command": _redact_live_evidence(matched_validator_probe.get("cmd") or ""),
                            "redacted_probe_output": _redact_live_evidence(matched_validator_probe.get("output") or ""),
                        }, indent=2) + "\n",
                        encoding="utf-8",
                    )
                    v_inc = guard.verify_finding(
                        finding_id=fid,
                        original_agent=orig_label,
                        verifier_agent=verifier_label,
                        reproduced=bool(class_proved),
                        preconditions_met=False,
                        evidence_strength="inconclusive",
                        expected_secure_behavior="End-to-end security control enforcement on authorized in-scope origin.",
                        observed_behavior=inc_reason,
                        independent_evidence_refs=[str(inc_receipt_p)],
                        previous_state="UNDER_INVESTIGATION",
                        notes=inc_reason[:140],
                        endpoint=ep,
                        cwe=cwe,
                        severity=sev,
                    )
                    existing_vr_sigs.add((fid, "INCONCLUSIVE", verifier_label))
                sub_recs: list[str] = []
                if validator_finish_blob:
                    try:
                        _vf_d = json.loads(validator_finish_blob)
                        for _rk in ("final_recommendations", "open_items"):
                            for _rv in (_vf_d.get(_rk) or [])[:4]:
                                if _rv:
                                    sub_recs.append(_redact_live_evidence(str(_rv)[:240]))
                    except Exception:
                        pass
                queue_items.append({
                    "finding_id": fid,
                    "title": title,
                    "severity": sev,
                    "endpoint": ep,
                    "target": str(v.get("target") or ""),
                    "discoverer_agent": f"{disc_name} ({disc_sid})" if disc_sid else disc_name,
                    "live_state": "INCONCLUSIVE",
                    "verified_by": verifier_label,
                    "verified_at": _utc_now(),
                    "verification_seal_sha256": str(v_inc.get("verification_seal_sha256") or v_inc.get("seal_sha256") or ""),
                    "reason": inc_reason,
                    "subagent_recommendations": sub_recs,
                    "recommended_ag12_action": "Execute a class-specific reproduction probe and obtain direct impact proof before promotion.",
                })
                continue

            has_positive_repro = bool(
                class_proved
                and not strict_401_403_contradiction
            )
            if has_positive_repro and not out_of_scope_urls:
                receipt_p = ev_dir / f"live_confirm_{_safe_filename(fid)}_{eff_run or 'live'}.json"
                if (fid, "ACCEPTED", verifier_label) in existing_vr_sigs:
                    v_rec = dict(existing_vr_by_fid_verdict.get((fid, "ACCEPTED")) or {})
                else:
                    receipt_payload = {
                        "finding_id": fid,
                        "run_id": eff_run,
                        "project_id": pid,
                        "verdict": "ACCEPTED",
                        "resulting_state": "CONFIRMED",
                        "verified_at": _utc_now(),
                        "discoverer_session_id": disc_sid,
                        "discoverer_agent": disc_name,
                        "verifier_session_id": vsid,
                        "verifier_agent": vname,
                        "probe_msg_id": matched_validator_probe["msg_id"],
                        "endpoint": ep,
                        "redacted_probe_command": _redact_live_evidence(matched_validator_probe["cmd"]),
                        "redacted_probe_output": _redact_live_evidence(matched_validator_probe["output"]),
                    }
                    receipt_p.write_text(json.dumps(receipt_payload, indent=2) + "\n", encoding="utf-8")
                    v_rec = guard.verify_finding(
                        finding_id=fid,
                        original_agent=orig_label,
                        verifier_agent=verifier_label,
                        reproduced=True,
                        preconditions_met=True,
                        expected_secure_behavior="Endpoint enforces authentication, authorization, and input/session security controls.",
                        observed_behavior=f"Independently reproduced live by `{vname}` ({vsid}, msg-{matched_validator_probe['msg_id']}) on in-scope endpoint `{ep}`.",
                        independent_evidence_refs=[str(receipt_p)],
                        previous_state="UNDER_INVESTIGATION",
                        notes=f"Live cross-agent independent confirmation sealed from {vsid}:msg-{matched_validator_probe['msg_id']}.",
                        endpoint=ep,
                        cwe=cwe,
                        severity=sev,
                    )
                    existing_vr_sigs.add((fid, "ACCEPTED", verifier_label))
                gate_chk = enforce_confirmed_promotion_gate(
                    {
                        "finding_id": fid,
                        "project_id": pid,
                        "run_id": eff_run,
                        "endpoint": ep,
                        "cwe": cwe,
                        "severity": sev,
                        "original_agent": orig_label,
                        "target": in_scope_urls[0] if in_scope_urls else str(v.get("target") or ""),
                        "evidence_refs": [str(receipt_p)],
                    },
                    store=store,
                    project_id=pid,
                    run_id=eff_run,
                    manifest=manifest,
                )
                if gate_chk.get("allowed_confirmed"):
                    seal_hex = str(
                        (gate_chk.get("verification_provenance") or {}).get("seal_sha256")
                        or v_rec.get("verification_seal_sha256")
                        or v_rec.get("seal_sha256")
                        or ""
                    )
                    counts["confirmed"] += 1
                    queue_items.append({
                        "finding_id": fid,
                        "title": title,
                        "severity": sev,
                        "endpoint": ep,
                        "target": str(v.get("target") or ""),
                        "discoverer_agent": f"{disc_name} ({disc_sid})" if disc_sid else disc_name,
                        "live_state": "CONFIRMED",
                        "verified_by": verifier_label,
                        "verified_at": _utc_now(),
                        "verification_seal_sha256": seal_hex,
                        "reason": f"Independently reproduced & cryptographically sealed by `{vname}` ({vsid}).",
                    })
                    continue

        # Gate C-bis: Recover valid verification verdict from an earlier run_id on the EXACT SAME native_run_dir
        if fid in prior_same_nrd_verdicts and not out_of_scope_urls:
            pvr = prior_same_nrd_verdicts[fid]
            p_verd = str(pvr.get("verdict") or "").upper()
            p_ver_ag = str(pvr.get("verifier_agent") or "AG-12-Verifier")
            if not any(k in p_ver_ag.lower() for k in ("ag-12", "verification", "verifier")):
                p_ver_ag = f"AG-12-Verifier ({p_ver_ag})"
            # Strict integrity guard: never copy poisoned cross-finding/cross-class/self-alias records
            _pvr_chk_ok = True
            try:
                from nexus.finding_accuracy import validate_verification_record_integrity as _val_pvr
                _pvr_chk_ok = bool(_val_pvr(pvr, finding=v).get("valid"))
            except Exception:
                _pvr_chk_ok = False
            if not _pvr_chk_ok:
                pvr = None
        else:
            pvr = None
        if pvr is not None:
            p_obs = str(pvr.get("observed_behavior") or pvr.get("notes") or f"Recovered same-run-dir verdict {p_verd}")
            if (fid, p_verd, p_ver_ag) not in existing_vr_sigs:
                rec_p = ev_dir / f"live_recovered_{_safe_filename(fid)}_{eff_run or 'live'}.json"
                rec_p.write_text(
                    json.dumps({
                        "finding_id": fid,
                        "run_id": eff_run,
                        "recovered_from_run_id": str(pvr.get("run_id") or ""),
                        "recovered_from_verification_id": str(pvr.get("verification_id") or ""),
                        "native_run_dir": str(run_dir),
                        "verdict": p_verd,
                        "observed_behavior": _redact_live_evidence(p_obs[:1000]),
                    }, indent=2) + "\n",
                    encoding="utf-8",
                )
                orig_l_rec = disc_name if not disc_name.lower().startswith("ag-12") else f"Proposer-{disc_sid or 'Wave1'}"
                guard.verify_finding(
                    finding_id=fid,
                    original_agent=orig_l_rec,
                    verifier_agent=p_ver_ag,
                    reproduced=(p_verd != "REJECTED"),
                    preconditions_met=(p_verd == "ACCEPTED"),
                    evidence_strength="inconclusive" if p_verd == "INCONCLUSIVE" else "",
                    expected_secure_behavior=str(pvr.get("expected_secure_behavior") or "Security control enforced."),
                    observed_behavior=p_obs,
                    independent_evidence_refs=[str(rec_p)],
                    false_positive_reason=str(pvr.get("false_positive_reason") or ""),
                    notes=f"Re-sealed for {eff_run} from same native_run_dir verification {pvr.get('verification_id')}.",
                    endpoint=ep,
                    cwe=cwe,
                    severity=sev,
                )
                existing_vr_sigs.add((fid, p_verd, p_ver_ag))
            if p_verd == "ACCEPTED":
                counts["confirmed"] += 1
                st_rec = "CONFIRMED"
            elif p_verd == "REJECTED":
                counts["false_positive"] += 1
                st_rec = "FALSE_POSITIVE"
            else:
                counts["inconclusive"] += 1
                st_rec = "INCONCLUSIVE"
            queue_items.append({
                "finding_id": fid,
                "title": title,
                "severity": sev,
                "endpoint": ep,
                "target": str(v.get("target") or ""),
                "discoverer_agent": f"{disc_name} ({disc_sid})" if disc_sid else disc_name,
                "live_state": st_rec,
                "verified_by": p_ver_ag,
                "verified_at": _utc_now(),
                "reason": p_obs,
            })
            continue

        # Gate D: Honest Pending Independent AG-12 Verification Queue (with Exhaustive Possibility Plan)
        counts["awaiting_independent_ag12"] += 1
        target_base = (in_scope_urls[0] if in_scope_urls else (t_urls[0] if t_urls else "")).rstrip("/")
        ep_first = (ep.split(",")[0].strip() or "/")
        if not ep_first.startswith("/"):
            ep_first = "/" + ep_first
        ex_plan: dict[str, Any] = {}
        try:
            from nexus.exhaustive_verifier import build_exhaustive_verification_plan
            ex_plan = build_exhaustive_verification_plan(v, seed_url=target_base)
        except Exception:
            ex_plan = {}
        queue_items.append({
            "finding_id": fid,
            "title": title,
            "severity": sev,
            "endpoint": ep,
            "target": str(v.get("target") or ""),
            "discoverer_agent": f"{disc_name} ({disc_sid})" if disc_sid else disc_name,
            "live_state": "AWAITING_INDEPENDENT_AG12",
            "verified_by": "",
            "verified_at": _utc_now(),
            "reason": "Single-agent candidate with concrete evidence awaiting independent second-session AG-12 reproduction.",
            "exhaustive_verification_plan": ex_plan,
            "recommended_ag12_action": (
                f"Spawn independent `Verification-Team-Lead` (AG-12) session (!= {disc_sid or 'proposer'}) "
                f"or run `run_exhaustive_verification` across {ex_plan.get('possibility_count', 1)} vector(s) against `{target_base}{ep_first}`."
            ),
        })

    if run_exhaustive and (counts["awaiting_independent_ag12"] + counts["inconclusive"]) > 0:
        try:
            from nexus.exhaustive_verifier import verify_unverified_findings_for_project
            ex_res = verify_unverified_findings_for_project(
                project_dir,
                run_id=eff_run,
                include_inconclusive=True,
                max_findings=max_exhaustive,
            )
            ex_map = dict(ex_res.get("results_by_finding") or {})
            for qi in queue_items:
                fid_q = str(qi.get("finding_id") or "")
                er = ex_map.get(fid_q)
                if not er:
                    continue
                ev_verd = str(er.get("verdict") or "").upper()
                old_st = str(qi.get("live_state") or "")
                qi["exhaustive_attempts"] = er.get("attempted_possibilities") or []
                if ev_verd in ("CONFIRMED", "FALSE_POSITIVE", "INCONCLUSIVE") and old_st in ("AWAITING_INDEPENDENT_AG12", "INCONCLUSIVE"):
                    if old_st == "AWAITING_INDEPENDENT_AG12":
                        counts["awaiting_independent_ag12"] = max(0, counts["awaiting_independent_ag12"] - 1)
                    elif old_st == "INCONCLUSIVE":
                        counts["inconclusive"] = max(0, counts["inconclusive"] - 1)
                    if ev_verd == "CONFIRMED":
                        counts["confirmed"] += 1
                    elif ev_verd == "FALSE_POSITIVE":
                        counts["false_positive"] += 1
                    else:
                        counts["inconclusive"] += 1
                    qi["live_state"] = ev_verd
                    qi["verified_by"] = "AG-12-Exhaustive-Verifier"
                    qi["reason"] = str(er.get("reason") or qi.get("reason") or "")
                    qi["verification_seal_sha256"] = str(er.get("seal_sha256") or "")
        except Exception:
            pass

    queue_doc = {
        "updated_at": _utc_now(),
        "project_id": pid,
        "run_id": eff_run,
        "native_run_dir": str(run_dir),
        "counts": counts,
        "items": queue_items,
    }
    try:
        ph_dir = project_dir / "phases"
        ph_dir.mkdir(parents=True, exist_ok=True)
        (ph_dir / "live_verification_queue.json").write_text(
            json.dumps(queue_doc, indent=2) + "\n", encoding="utf-8"
        )
    except Exception:
        pass
    return queue_doc


def reconcile_live_findings_to_dest(
    run_dir: Path | None,
    dest_dir: Path,
    *,
    project_dir: Path | None = None,
    run_id: str = "",
    extra_findings: list[dict[str, Any]] | None = None,
    extra_decisions: dict[str, dict[str, Any]] | None = None,
    skip_live_eval: bool = False,
) -> dict[str, Any]:
    """
    Reconcile live agent findings into `dest_dir/vulnerabilities/` (active real/pending findings)
    and `dest_dir/false_positives/` (removed false-positive findings saved as full documents
    with FALSE POSITIVE comments).

    Never modifies or deletes files inside `run_dir`.
    """
    import os as _os_lfl
    import time as _time_lfl

    dest_dir = Path(dest_dir)
    vuln_dest = dest_dir / "vulnerabilities"
    fp_dest = dest_dir / "false_positives"
    vuln_dest.mkdir(parents=True, exist_ok=True)

    eff_proj = project_dir
    eff_run = run_id
    if eff_proj is None and run_dir is not None:
        eff_proj, detected_rid = find_project_and_run_for_native_dir(run_dir)
        if not eff_run:
            eff_run = detected_rid

    live_queue_by_id: dict[str, dict[str, Any]] = {}
    if eff_proj is not None and eff_proj.is_dir() and run_dir is not None and run_dir.is_dir():
        try:
            q_doc: dict[str, Any] = {}
            _skip_ev = bool(skip_live_eval or _os_lfl.environ.get("STRIX_SKIP_LIVE_EVAL_IN_SYNC", "").strip() == "1")
            if _skip_ev:
                _cached_qp = eff_proj / "phases" / "live_verification_queue.json"
                if _cached_qp.is_file() and (_time_lfl.time() - _cached_qp.stat().st_mtime) < 45.0:
                    _cand_q = _safe_json(_cached_qp, {}) or {}
                    if isinstance(_cand_q, dict) and str(_cand_q.get("native_run_dir") or "") == str(run_dir):
                        q_doc = _cand_q
            if not q_doc:
                q_doc = evaluate_and_confirm_live_findings(eff_proj, run_dir, run_id=eff_run)
            for qi in (q_doc.get("items") or []):
                if isinstance(qi, dict) and qi.get("finding_id"):
                    live_queue_by_id[str(qi["finding_id"])] = qi
            if q_doc.get("items") is not None:
                try:
                    (dest_dir / "LIVE_VERIFICATION_QUEUE.json").write_text(
                        json.dumps(q_doc, indent=2) + "\n", encoding="utf-8"
                    )
                except Exception:
                    pass
        except Exception:
            pass

    decisions = load_verification_decisions(eff_proj, eff_run)
    if extra_decisions:
        for k, v in extra_decisions.items():
            if isinstance(v, dict):
                decisions[k] = dict(v)

    # Merge native vulnerabilities.json + any extra_findings (preserving order, deduping by id)
    merged: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for src_list in (_load_native_vulns(run_dir), extra_findings or []):
        for item in src_list:
            if not isinstance(item, dict):
                continue
            fid = str(item.get("id") or item.get("finding_id") or "").strip()
            if not fid:
                fid = f"finding-{len(merged) + 1:04d}"
                item = dict(item, id=fid)
            if fid in seen_ids:
                continue
            seen_ids.add(fid)
            merged.append(dict(item))

    # Also discover any standalone .md files in run_dir/vulnerabilities not yet in vulnerabilities.json
    if run_dir and (run_dir / "vulnerabilities").is_dir():
        for md_p in sorted((run_dir / "vulnerabilities").glob("*.md")):
            fid = md_p.stem
            if fid not in seen_ids:
                seen_ids.add(fid)
                merged.append({"id": fid, "title": fid, "severity": "info", "endpoint": "/"})

    active_vulns: list[dict[str, Any]] = []
    fp_records: list[dict[str, Any]] = []
    confirmed_count = 0
    pending_count = 0

    proj_fp_dir = (eff_proj / "false_positives") if (eff_proj and eff_proj.is_dir()) else None

    for v in merged:
        fid = str(v.get("id") or v.get("finding_id") or "vuln-unknown").strip()
        fname = f"{_safe_filename(fid)}.md"
        src_md_p = (run_dir / "vulnerabilities" / fname) if run_dir else None
        original_md = ""
        if src_md_p and src_md_p.is_file():
            try:
                original_md = src_md_p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                original_md = ""

        dec = _match_decision(v, decisions)
        cls_low = str(v.get("classification") or v.get("validation_status") or "").strip().lower()
        if dec is None and (cls_low in _FP_STATES or v.get("is_false_positive")):
            dec = {
                "status": "FALSE_POSITIVE",
                "comment": str(v.get("false_positive_reason") or v.get("rejection_reason") or "Marked as false positive during validation."),
                "verified_by": str(v.get("verified_by_agent") or "Finding Validation Engine"),
                "verified_at": _utc_now(),
                "evidence_refs": [],
                "source": "finding_metadata",
            }

        active_md_path = vuln_dest / fname
        fp_md_path = fp_dest / fname

        if dec and dec.get("status") == "FALSE_POSITIVE":
            # 1. Remove from active findings folder
            if active_md_path.exists():
                try:
                    active_md_path.unlink()
                except OSError:
                    pass
            # 2. Save as formatted document with FALSE POSITIVE comment
            fp_dest.mkdir(parents=True, exist_ok=True)
            fp_doc = render_false_positive_document(v, original_md, dec)
            fp_md_path.write_text(fp_doc, encoding="utf-8")
            if proj_fp_dir is not None:
                proj_fp_dir.mkdir(parents=True, exist_ok=True)
                (proj_fp_dir / fname).write_text(fp_doc, encoding="utf-8")

            fp_entry = dict(v)
            fp_entry["validation_status"] = "False Positive"
            fp_entry["classification"] = "False Positive"
            fp_entry["false_positive_comment"] = dec.get("comment", "")
            if dec.get("reason_code"):
                fp_entry["false_positive_reason_code"] = dec.get("reason_code", "")
            if dec.get("observed_behavior"):
                fp_entry["observed_behavior"] = dec.get("observed_behavior", "")
            fp_entry["verified_by"] = dec.get("verified_by", "")
            fp_entry["verified_at"] = dec.get("verified_at", "")
            fp_entry["false_positive_doc_path"] = str(fp_md_path)
            fp_records.append(fp_entry)
        else:
            # Real (Confirmed) or active Pending/Inconclusive/Policy-Blocked -> update/stay in active findings folder!
            q_info = live_queue_by_id.get(fid) or {}
            q_state = str(q_info.get("live_state") or "").upper()
            v_state_norm = "awaiting_verification"
            if dec and dec.get("status") == "CONFIRMED":
                status_label = "Confirmed"
                v_state_norm = "confirmed"
                confirmed_count += 1
            elif q_state == "POLICY_BLOCKED_OUT_OF_SCOPE":
                status_label = "Policy Blocked — Out-of-Scope Host"
                v_state_norm = "policy_blocked_out_of_scope"
                pending_count += 1
            elif q_state == "INCONCLUSIVE":
                status_label = "Inconclusive — Partial Signal (Awaiting Full Impact Proof)"
                v_state_norm = "inconclusive"
                pending_count += 1
            elif q_state == "AWAITING_INDEPENDENT_AG12":
                status_label = "Awaiting Independent Verification"
                v_state_norm = "awaiting_verification"
                pending_count += 1
            else:
                raw_st = str(v.get("validation_status") or v.get("classification") or "").strip()
                status_label = "Pending Independent AG-12 Verification" if raw_st.lower() in ("", "out_of_scope") else raw_st
                v_state_norm = "awaiting_verification"
                pending_count += 1
            base_doc = original_md if original_md.strip() else render_finding_markdown(v)
            base_doc = _sanitize_code_fence_blocks(base_doc)
            # Strip any prior auto-prepended banner or auto-appended trace block so repeated reconciliations remain clean and idempotent
            base_doc = re.sub(
                r"^\s*>\s*\*\*\[LIVE VERIFICATION[^\n]*\*\*(?:\n>[^\n]*)*\n*",
                "",
                base_doc,
            ).lstrip()
            base_doc = re.sub(
                r"\n## Executed Commands, Code, HTTP Traffic & Verification Trace[\s\S]*$",
                "",
                base_doc,
            ).rstrip()
            if dec and dec.get("status") == "CONFIRMED":
                seal_short = str(dec.get("verification_seal_sha256") or "")[:16]
                clean_vnote = _strip_seal_meta_text(str(dec.get("comment") or "")) or "Independently reproduced by second verifier session."
                banner = "\n".join([
                    "> **[LIVE VERIFICATION: CONFIRMED — INDEPENDENTLY REPRODUCED & SEALED]**",
                    f"> - **Status:** `CONFIRMED` | **Verified By:** `{dec.get('verified_by') or 'AG-12'}` | **Seal:** `{seal_short}...`",
                    f"> - **Verification Note:** {clean_vnote}",
                    "",
                ])
                doc_txt = banner + "\n" + base_doc
            elif q_info:
                clean_qnote = _strip_seal_meta_text(str(q_info.get("reason") or "")) or "Awaiting independent second-session AG-12 reproduction."
                banner = "\n".join([
                    f"> **[LIVE VERIFICATION STATUS: {status_label.upper()}]**",
                    f"> - **State:** `{q_state or 'AWAITING_INDEPENDENT_AG12'}`"
                    + (f" | **Reviewed By:** `{q_info.get('verified_by')}`" if q_info.get("verified_by") else ""),
                    f"> - **Assessment:** {clean_qnote}",
                    "",
                ])
                doc_txt = banner + "\n" + base_doc
            else:
                doc_txt = base_doc

            # Load or build untruncated forensic trace (commands, scripts, HTTP req/resp, verification proof)
            trace_obj: dict[str, Any] | None = None
            _ev_base_dir = (proj_fp_dir.parent / "evidence") if proj_fp_dir is not None else None
            _tr_path = (_ev_base_dir / f"finding_trace_{_safe_filename(fid)}.json") if _ev_base_dir is not None else None
            if _tr_path is not None and _tr_path.is_file():
                _cand_tr = _safe_json(_tr_path)
                if isinstance(_cand_tr, dict) and _cand_tr.get("schema_version") == "forensic-trace-v7-strict":
                    trace_obj = _cand_tr
            if not isinstance(trace_obj, dict):
                _q_meta = _safe_json(vuln_dest.parent / "LIVE_VERIFICATION_QUEUE.json", {}) or {}
                _nrd_s = str(_q_meta.get("native_run_dir") or "").strip()
                _nrd_p = Path(_nrd_s) if _nrd_s and Path(_nrd_s).is_dir() else None
                if _nrd_p is not None:
                    _tr_map = extract_forensic_execution_traces(
                        _nrd_p,
                        [v],
                        project_dir=proj_fp_dir.parent if proj_fp_dir is not None else None,
                        run_id=str(_q_meta.get("run_id") or ""),
                        queue_by_id=live_queue_by_id,
                    )
                    trace_obj = _tr_map.get(fid)
            if isinstance(trace_obj, dict):
                if dec and dec.get("status") == "CONFIRMED":
                    trace_obj["live_state"] = "CONFIRMED"
                    if dec.get("verified_by"):
                        trace_obj["verified_by"] = dec["verified_by"]
                    if dec.get("verification_seal_sha256"):
                        trace_obj["verification_seal_sha256"] = dec["verification_seal_sha256"]
                    if dec.get("comment"):
                        trace_obj["verification_reason"] = dec["comment"]
                elif q_info:
                    trace_obj["live_state"] = q_state or trace_obj.get("live_state") or ""
                    if q_info.get("verified_by"):
                        trace_obj["verified_by"] = q_info["verified_by"]
                    if q_info.get("reason"):
                        trace_obj["verification_reason"] = q_info["reason"]
                if not trace_obj.get("claim_contradiction_note"):
                    trace_obj["claim_contradiction_note"] = _detect_claim_counterevidence_contradiction(v)
                if _ev_base_dir is not None and _tr_path is not None:
                    try:
                        # Refresh confirmation receipts if written during evaluate_and_confirm_live_findings
                        sf_id = _safe_filename(fid)
                        rcpts = []
                        for rp in sorted(list(_ev_base_dir.glob(f"live_confirm_{sf_id}*.json")) + list(_ev_base_dir.glob(f"live_inc_{sf_id}*.json"))):
                            rc = _safe_json(rp)
                            if isinstance(rc, dict):
                                rcpts.append(rc)
                        if rcpts:
                            trace_obj["confirmation_receipts"] = rcpts
                        _tr_path.write_text(json.dumps(trace_obj, indent=2) + "\n", encoding="utf-8")
                    except Exception:
                        pass
                trace_md = render_forensic_trace_markdown(trace_obj, v)
                if trace_md:
                    doc_txt = doc_txt.rstrip() + "\n" + trace_md + "\n"
            if not active_md_path.is_file() or active_md_path.read_text(encoding="utf-8", errors="ignore") != doc_txt:
                active_md_path.write_text(doc_txt, encoding="utf-8")
            # If previously archived as FP but re-verified as real, clean stale FP copy
            if fp_md_path.exists():
                try:
                    fp_md_path.unlink()
                except OSError:
                    pass
            v_out = dict(v)
            v_out["live_verification_status"] = status_label
            v_out["verification_status"] = v_state_norm
            if dec and dec.get("verified_by"):
                v_out["verified_by"] = dec["verified_by"]
            if dec and dec.get("verification_seal_sha256"):
                v_out["verification_seal_sha256"] = dec["verification_seal_sha256"]
            elif q_info.get("reason"):
                v_out["live_verification_note"] = q_info["reason"]
            active_vulns.append(v_out)

    # Write reconciled active vulnerabilities.json (only if we had source findings or FPs)
    if merged:
        try:
            (dest_dir / "vulnerabilities.json").write_text(
                json.dumps(active_vulns, indent=2) + "\n", encoding="utf-8"
            )
        except Exception:
            pass

    if fp_records:
        fp_dest.mkdir(parents=True, exist_ok=True)
        (fp_dest / "false_positives.json").write_text(
            json.dumps(fp_records, indent=2) + "\n", encoding="utf-8"
        )
        idx_lines = [
            "# Archived False Positive Findings",
            "",
            "Findings listed below were discovered during assessment, independently reviewed, determined to be **False Positives**, removed from active `vulnerabilities/`, and preserved here with full original details and AG-12 verification comments.",
            "",
            "| Finding ID | Original Severity | Affected Component | Verified By | AG-12 Rejection Rationale | Document |",
            "|---|---|---|---|---|---|",
        ]
        for fp in fp_records:
            fid = str(fp.get("id") or fp.get("finding_id") or "")
            fname = f"{_safe_filename(fid)}.md"
            ep_fp = str(fp.get("endpoint") or "").strip()
            loc_fp = ep_fp if ep_fp not in ("", "/", "—") else str(fp.get("target") or "/")
            cmt = str(fp.get("false_positive_comment") or "").replace("|", "/").replace("\n", " ")[:190]
            idx_lines.append(
                f"| `{fid}` | `{str(fp.get('severity') or 'info').upper()}` | `{loc_fp}` | `{fp.get('verified_by') or 'Verifier'}` | {cmt} | [{fname}](./{fname}) |"
            )
        (fp_dest / "README.md").write_text("\n".join(idx_lines) + "\n", encoding="utf-8")
        if proj_fp_dir is not None:
            proj_fp_dir.mkdir(parents=True, exist_ok=True)
            (proj_fp_dir / "false_positives.json").write_text(
                json.dumps(fp_records, indent=2) + "\n", encoding="utf-8"
            )
            (proj_fp_dir / "README.md").write_text("\n".join(idx_lines) + "\n", encoding="utf-8")

    summary = {
        "updated_at": _utc_now(),
        "project_id": eff_proj.name if eff_proj else "",
        "run_id": eff_run,
        "dest_dir": str(dest_dir),
        "total_seen": len(merged),
        "active_findings_count": len(active_vulns),
        "confirmed_count": confirmed_count,
        "pending_verification_count": pending_count,
        "false_positives_removed_and_archived": len(fp_records),
        "false_positive_docs": [fp.get("false_positive_doc_path") for fp in fp_records],
    }
    if eff_proj and eff_proj.is_dir():
        try:
            ph_dir = eff_proj / "phases"
            ph_dir.mkdir(parents=True, exist_ok=True)
            (ph_dir / "live_findings_reconciliation.json").write_text(
                json.dumps(summary, indent=2) + "\n", encoding="utf-8"
            )
        except Exception:
            pass
    return summary
