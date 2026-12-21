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
import os

import datetime
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

STRIX_HOME = Path(os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent.parent if (Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox")) else (os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent))
ENTERPRISE_PROJECTS_DIR = STRIX_HOME / "enterprise_projects"
DEFAULT_RUNS_DIR = Path("$HOME/strix_runs")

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
    rj = _safe_json(run_dir / "run.json", {}) or {}
    ws_files = rj.get("workspace_files") or []
    blob = json.dumps(ws_files) if not isinstance(ws_files, str) else ws_files
    m = re.search(r"enterprise_projects/(PRJ-[A-Za-z0-9_-]+)/runs/(RUN-[A-Za-z0-9_-]+)", blob)
    if m:
        pdir = ENTERPRISE_PROJECTS_DIR / m.group(1)
        if pdir.is_dir():
            return pdir, m.group(2)
    m2 = re.search(r"enterprise_projects/(PRJ-[A-Za-z0-9_-]+)", blob)
    if m2:
        pdir = ENTERPRISE_PROJECTS_DIR / m2.group(1)
        if pdir.is_dir():
            return pdir, ""
    # Fallback: check state.db assessment_runs for matching native_run_dir (column or summary_json)
    run_str = str(run_dir)
    try:
        run_res = str(run_dir.resolve())
    except Exception:
        run_res = run_str
    if ENTERPRISE_PROJECTS_DIR.is_dir():
        for pdir in sorted(ENTERPRISE_PROJECTS_DIR.glob("PRJ-*"), key=lambda p: p.stat().st_mtime, reverse=True)[:12]:
            db = pdir / "state.db"
            if not db.is_file():
                continue
            try:
                con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=1.5)
                cols = {str(r[1]) for r in con.execute("PRAGMA table_info(assessment_runs)").fetchall()}
                if "native_run_dir" in cols:
                    rows = con.execute(
                        "SELECT run_id, native_run_dir, summary_json FROM assessment_runs ORDER BY rowid DESC LIMIT 8"
                    ).fetchall()
                    con.close()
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
                    con.close()
                    for rid, sj in rows:
                        if sj and (run_str in str(sj) or run_res in str(sj)):
                            return pdir, str(rid or "")
            except Exception:
                continue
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
        if "://" not in s:
            s = f"https://{s}"
        try:
            return (urlparse(s).netloc or "").split("@")[-1].strip().lower()
        except Exception:
            return ""

    want_host = _norm_host(db_target)
    pid_only_match: Path | None = None
    target_time_match: Path | None = None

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
                rj_obj = json.loads(rj_p.read_text(encoding="utf-8", errors="ignore"))
                txt = json.dumps(rj_obj)
            except Exception:
                continue
            if pid and len(pid) >= 6:
                pid_matched = (
                    (isinstance(rj_obj, dict) and str(rj_obj.get("project_id") or "") == pid)
                    or f'"{pid}"' in txt
                    or f"/{pid}/" in txt
                )
                if pid_matched:
                    if not run_id or f'"{run_id}"' in txt or f"/{run_id}/" in txt:
                        return d
                    if pid_only_match is None:
                        pid_only_match = d
            if want_host and target_time_match is None and isinstance(rj_obj, dict):
                for ti in rj_obj.get("targets_info") or []:
                    if not isinstance(ti, dict):
                        continue
                    det = ti.get("details") if isinstance(ti.get("details"), dict) else {}
                    tu = str(det.get("target_url") or ti.get("original") or "")
                    if _norm_host(tu) == want_host:
                        if db_started_epoch > 0:
                            rj_mt = rj_p.stat().st_mtime
                            if rj_mt >= (db_started_epoch - 120.0):
                                target_time_match = d
                        else:
                            target_time_match = d
                        break
    return pid_only_match or target_time_match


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
                    comment = fp_reason or notes or str(d.get("observed_behavior") or f"Independent verification verdict: {res_st or st}")
                    ev_refs = list(d.get("independent_evidence_refs") or [])
                    _put(
                        _tid_s3,
                        _known_tit,
                        _known_ep,
                        {
                            "status": st,
                            "raw_state": str(d.get("resulting_state") or d.get("verdict") or st),
                            "comment": comment,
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
                    comment = fp_reason or notes or str(d.get("observed_behavior") or f"Independent verification verdict: {res_st or st}")
                    _put(
                        _tid_s3,
                        "",
                        "",
                        {
                            "status": st,
                            "raw_state": str(d.get("resulting_state") or d.get("verdict") or st),
                            "comment": comment,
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
    evidence = str(vuln.get("evidence") or vuln.get("poc_description") or "").strip()
    poc_code = str(vuln.get("poc_script_code") or "").strip()
    impact = str(vuln.get("impact") or "").strip()
    counter = str(vuln.get("counterevidence") or "").strip()
    remed = str(vuln.get("remediation") or vuln.get("remediation_steps") or "").strip()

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
    lines.append("")

    if desc:
        lines.extend(["## Description", "", desc, ""])
    if evidence:
        lines.extend(["## Evidence", "", evidence, ""])
    if poc_code:
        lines.extend(["## Proof of Concept", "", "```bash", poc_code, "```", ""])
    if impact:
        lines.extend(["## Impact", "", impact, ""])
    if counter:
        lines.extend(["## Counterevidence", "", counter, ""])
    if remed:
        lines.extend(["## Remediation", "", remed, ""])
    return "\n".join(lines).rstrip() + "\n"


def render_false_positive_document(
    vuln: dict[str, Any],
    original_md: str,
    decision: dict[str, Any],
) -> str:
    """
    Save a false-positive finding as a full formatted Markdown document (matching regular
    finding reports) with a prominent FALSE POSITIVE comment banner and verification rationale.
    """
    fid = str(vuln.get("id") or vuln.get("finding_id") or "vuln-unknown")
    sev = str(vuln.get("severity") or "info").upper()
    method = str(vuln.get("method") or "GET").upper()
    endpoint = str(vuln.get("endpoint") or "/")
    verified_by = str(decision.get("verified_by") or "STRIX Verification Engine")
    verified_at = str(decision.get("verified_at") or _utc_now())
    comment = str(decision.get("comment") or "Marked as false positive during verification.").strip()
    ev_refs = decision.get("evidence_refs") or []

    body = (original_md or "").strip()
    if not body:
        body = render_finding_markdown(vuln).strip()
    # Avoid double-wrapping if already prefixed
    if body.startswith("<!-- FALSE POSITIVE:"):
        return body + "\n"

    header_lines = [
        f"<!-- FALSE POSITIVE: {fid} removed from active findings after verification. Comment: {comment} -->",
        "",
        "> **[FALSE POSITIVE — REMOVED FROM ACTIVE FINDINGS]**",
        ">",
        "> - **Status:** `FALSE POSITIVE` (Archived out of active `vulnerabilities/` findings)",
        f"> - **Original Finding ID:** `{fid}` | **Original Severity:** `{sev}` | **Endpoint:** `{method} {endpoint}`",
        f"> - **Verified By:** `{verified_by}`",
        f"> - **Verified At:** `{verified_at}`",
        f"> - **False Positive Comment:** {comment}",
    ]
    if ev_refs:
        header_lines.append(f"> - **Verification Evidence Refs:** {', '.join(str(x) for x in ev_refs[:8])}")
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


def reconcile_live_findings_to_dest(
    run_dir: Path | None,
    dest_dir: Path,
    *,
    project_dir: Path | None = None,
    run_id: str = "",
    extra_findings: list[dict[str, Any]] | None = None,
    extra_decisions: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Reconcile live agent findings into `dest_dir/vulnerabilities/` (active real/pending findings)
    and `dest_dir/false_positives/` (removed false-positive findings saved as full documents
    with FALSE POSITIVE comments).

    Never modifies or deletes files inside `run_dir`.
    """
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
                "verified_by": str(v.get("verified_by_agent") or "STRIX Validation Engine"),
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
            fp_entry["verified_by"] = dec.get("verified_by", "")
            fp_entry["verified_at"] = dec.get("verified_at", "")
            fp_entry["false_positive_doc_path"] = str(fp_md_path)
            fp_records.append(fp_entry)
        else:
            # Real (Confirmed) or active Pending verification -> update/stay in active findings folder!
            status_label = "Confirmed" if (dec and dec.get("status") == "CONFIRMED") else str(v.get("validation_status") or v.get("classification") or "Pending Verification")
            if dec and dec.get("status") == "CONFIRMED":
                confirmed_count += 1
            else:
                pending_count += 1
            doc_txt = original_md if original_md.strip() else render_finding_markdown(v)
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
            if dec and dec.get("verified_by"):
                v_out["verified_by"] = dec["verified_by"]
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
            "Findings listed below were discovered during assessment, independently reviewed, determined to be **False Positives**, removed from active `vulnerabilities/`, and preserved here with full original details and verification comments.",
            "",
            "| Finding ID | Original Severity | Endpoint | Verified By | False Positive Comment | Document |",
            "|---|---|---|---|---|---|",
        ]
        for fp in fp_records:
            fid = str(fp.get("id") or fp.get("finding_id") or "")
            fname = f"{_safe_filename(fid)}.md"
            cmt = str(fp.get("false_positive_comment") or "").replace("|", "/").replace("\n", " ")[:180]
            idx_lines.append(
                f"| `{fid}` | `{str(fp.get('severity') or 'info').upper()}` | `{fp.get('endpoint') or '/'}` | `{fp.get('verified_by') or 'Verifier'}` | {cmt} | [{fname}](./{fname}) |"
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
