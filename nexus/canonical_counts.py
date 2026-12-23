#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.9.2 — Canonical Project Resolution, Finding Counts & KB Definitions.

Provides ONE read-only canonical truth shared by Overview, Findings, Governance (P6.5),
Documentation Studio (P6.6), Evidence Assurance (P6.7), and Observability (P6.9),
eliminating split-brain project selection, 4-way finding drift, and 6.7x KB drift.
"""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

from nexus.cache_utils import BoundedTTLCache

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))

_FINDINGS_CACHE = BoundedTTLCache(maxsize=32, ttl_sec=15.0, swr_sec=20.0, name="canonical_findings")
_KB_CANONICAL_CACHE = BoundedTTLCache(maxsize=4, ttl_sec=30.0, swr_sec=30.0, name="canonical_kb")

# Curated primary tables matching enterprise_ui_api._count_kb_inventory (15 core KBs + shared CTF store)
CURATED_KB_TABLE_SPECS: list[tuple[str, str, str, str]] = [
    ("strix_kb", "STRIX Core Knowledge Base", "knowledge-base/strix_kb.db", "docs"),
    ("ctf_expanded_kb", "STRIX CTF Expanded Knowledge Base", "knowledge-base/strix_ctf_expanded_kb.db", "docs"),
    ("anthropic_burpai", "Anthropic & BurpAI Passive Index", "external_knowledge/anthropic_and_burpai_index.db", "ext_knowledge_records"),
    ("awesome_offensive", "Awesome Offensive Skills Index", "external_knowledge/awesome_offensive_skills_index.db", "off_skill_records"),
    ("ctf_100_skills", "CTF Top-100 Skills KB", "external_knowledge/ctf_100_skills_kb.db", "ctf_skills_100"),
    ("ctf_edu_kb", "Educational CTF Library KB", "external_knowledge/ctf_edu_library/strix_ctf_edu_kb.db", "ctf_edu_records"),
    ("curated_500_skills", "Curated 500 Skills Index", "external_knowledge/curated_500_skills_index.db", "curated_500_records"),
    ("extended_200_methods", "Extended 200 Methods & TTPs", "external_knowledge/extended_200_methods_ttps.db", "extended_methods"),
    ("github_repos_200", "Cataloged 200 GitHub Repos Index", "external_knowledge/github_repos_200.db", "github_repos_200"),
    ("mobile_300_eco", "Mobile 300 Ecosystem Index", "external_knowledge/mobile_300_ecosystem.db", "mobile_skills"),
    ("mobile_security_kb", "Mobile Security KB", "external_knowledge/mobile_security_kb.db", "mobile_records"),
    ("semgrep_rules", "Semgrep Rules Index", "external_knowledge/semgrep_rules_index.db", "semgrep_rules"),
    ("cve_cache", "Local CVE Intelligence Cache", "knowledge/cve_cache.db", "cve_advisory_cache"),
    ("bounty_memory", "Bug Bounty Memory Store", "bounty-memory/strix_bounty_memory.db", "vrt_entries"),
    ("pentagi_guides", "Pentagi Guides KB", "pentagi_guides.db", "procedural_guides"),
    ("shared_ctf_kb", "Shared CTF Knowledge Store", "ctf_projects/_shared_ctf_knowledge.db", ""),
]


def _default_projects_root() -> Path:
    env_p = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
    return Path(env_p) if env_p else (STRIX_HOME / "ctf_projects")


def resolve_canonical_default_project(
    *,
    projects_root: Path | None = None,
    allowed_projects: list[str] | None = None,
) -> str:
    """
    Resolve ONE deterministic canonical default project across all dashboard routers:
    - When querying the standard production `enterprise_projects` root, reuse
      `_list_projects_with_live_status()` (live running > most recent non-local real engagement)
      filtered strictly by `allowed_projects`.
    - When querying an isolated custom `STRIX_PROJECTS_ROOT` (tests/fixtures), prefer
      authorized projects with `state.db` / `reports/report_data.json` deterministically.
    """
    root = projects_root or _default_projects_root()
    allow_set = None if (allowed_projects is None or "*" in allowed_projects) else set(allowed_projects)
    prod_root = (STRIX_HOME / "ctf_projects").resolve()

    if root.is_dir() and root.resolve() == prod_root:
        try:
            from nexus.visual_brain_telemetry import _list_projects_with_live_status
            plist = _list_projects_with_live_status(limit=40)
            for item in plist:
                pid = str(item.get("project_id") or "")
                if not pid:
                    continue
                if allow_set is not None and pid not in allow_set:
                    continue
                if (root / pid).is_dir():
                    return pid
        except Exception:
            pass

    if not root.is_dir():
        return ""
    cands = sorted(p.name for p in root.iterdir() if p.is_dir() and p.name.startswith("PRJ-"))
    if allow_set is not None:
        cands = [p for p in cands if p in allow_set]
    if not cands:
        return ""
    for c in cands:
        if (root / c / "reports" / "report_data.json").is_file():
            return c
    for c in cands:
        if (root / c / "state.db").is_file():
            return c
    return cands[0]


def _normalize_verdict_bucket(raw: str) -> str:
    s = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    if s in ("confirmed", "verified", "independently_accepted", "independently_verified", "accepted", "true_positive"):
        return "confirmed"
    if s in ("false_positive", "independently_rejected", "rejected", "fp", "dismissed"):
        return "false_positive"
    if s in ("inconclusive", "conflicting_evidence", "disputed"):
        return "inconclusive"
    if s in ("interrupted_review", "review_interrupted", "interrupted", "blocked", "review_error"):
        return "interrupted_review"
    return "unverified"


def _compute_canonical_project_findings(project_dir: Path, project_id: str) -> dict[str, Any]:
    dbp = project_dir / "state.db"
    ctf_dbp = project_dir / "ctf_state.db"
    pid = project_id or project_dir.name
    if not dbp.is_file() and ctf_dbp.is_file():
        import re as _re_ctf_cc
        _flag_rx = _re_ctf_cc.compile(r"CTF\{[^}\r\n]{1,160}\}")
        b_cnt_ctf = {"confirmed": 0, "unverified": 0, "inconclusive": 0, "false_positive": 0, "interrupted_review": 0}
        sev_conf_ctf = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        verdict_ctf: dict[str, str] = {}
        canon_ctf: list[dict[str, Any]] = []
        con_c: sqlite3.Connection | None = None
        try:
            con_c = sqlite3.connect(f"file:{ctf_dbp.resolve()}?mode=ro", uri=True, timeout=2.0)
            con_c.row_factory = sqlite3.Row
            tbls_c = {str(r[0]) for r in con_c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            cands_by_cid: dict[str, list[dict[str, Any]]] = {}
            if "ctf_flag_candidates" in tbls_c:
                for row in con_c.execute("SELECT * FROM ctf_flag_candidates ORDER BY rowid ASC"):
                    rd = dict(row)
                    cands_by_cid.setdefault(str(rd.get("challenge_id") or ""), []).append(rd)
            if "ctf_challenges" in tbls_c:
                for row in con_c.execute("SELECT * FROM ctf_challenges ORDER BY rowid ASC"):
                    ch = dict(row)
                    cid = str(ch.get("challenge_id") or "").strip()
                    if not cid:
                        continue
                    cands = cands_by_cid.get(cid) or []
                    statuses = [str(c.get("validation_status") or "").strip().upper() for c in cands]
                    if any(s in ("VALID", "SOLVED_VERIFIED", "CONFIRMED") for s in statuses):
                        bkt = "confirmed"
                    elif cands and all(s in ("INVALID", "REJECTED") for s in statuses):
                        bkt = "false_positive"
                    else:
                        bkt = "unverified"
                    sev = "high" if bkt == "confirmed" else "info"
                    b_cnt_ctf[bkt] += 1
                    verdict_ctf[cid] = bkt
                    if bkt == "confirmed":
                        sev_conf_ctf[sev] += 1
                    raw_title = _flag_rx.sub("[REDACTED_FLAG]", str(ch.get("title") or cid))
                    canon_ctf.append({
                        "finding_id": cid,
                        "id": cid,
                        "title": raw_title,
                        "severity": sev,
                        "cwe": "CTF-FLAG",
                        "endpoint": str(ch.get("target_url") or f"ctf://{project_dir.name}/{cid}"),
                        "verification_status": bkt,
                        "verification_state_8": "verified" if bkt == "confirmed" else ("false_positive" if bkt == "false_positive" else "not_verified"),
                        "independent_verified": bkt == "confirmed",
                        "merged_finding_ids": [cid],
                    })
        except Exception:
            pass
        finally:
            if con_c is not None:
                try:
                    con_c.close()
                except Exception:
                    pass
        return {
            "available": True,
            "project_id": pid,
            "canonical_unique_total": len(canon_ctf),
            "raw_db_rows": len(canon_ctf),
            "duplicates_suppressed": 0,
            "merged_finding_ids": [],
            "buckets": b_cnt_ctf,
            "unverified_including_interrupted": b_cnt_ctf["unverified"] + b_cnt_ctf["interrupted_review"],
            "severity_confirmed": sev_conf_ctf,
            "verdict_by_finding_id": verdict_ctf,
            "canonical_findings": canon_ctf,
            "source": "ctf_state_db",
        }
    if not dbp.is_file():
        return {
            "available": False,
            "project_id": pid,
            "canonical_unique_total": 0,
            "raw_db_rows": 0,
            "duplicates_suppressed": 0,
            "merged_finding_ids": [],
            "buckets": {
                "confirmed": 0,
                "unverified": 0,
                "inconclusive": 0,
                "false_positive": 0,
                "interrupted_review": 0,
            },
            "unverified_including_interrupted": 0,
            "severity_confirmed": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "verdict_by_finding_id": {},
            "canonical_findings": [],
            "source": "missing_state_db",
        }

    # Inspect schema read-only first to distinguish full production state.db vs minimal synthetic test DB
    tables: set[str] = set()
    rf_cols: set[str] = set()
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(f"file:{dbp.resolve()}?mode=ro", uri=True, timeout=2.0)
        con.row_factory = sqlite3.Row
        tables = {str(r[0]) for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "run_findings" in tables:
            rf_cols = {str(r[1]) for r in con.execute("PRAGMA table_info(run_findings)").fetchall()}
    except Exception:
        tables = set()
        rf_cols = set()
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass

    # Path A: Full Hybrid STRIX state.db (has verification_records + assessment_runs/projects) -> IndependentVerificationGuard
    if "run_findings" in tables and "verification_records" in tables and ("assessment_runs" in tables or "projects" in tables):
        try:
            from enterprise.state import AssessmentStateStore
            from nexus.finding_accuracy import IndependentVerificationGuard

            ro_store = AssessmentStateStore(project_dir, read_only=True)
            snap = IndependentVerificationGuard(ro_store).get_accuracy_snapshot(
                findings_offset=0,
                findings_limit=2000,
            )
            c8 = snap.get("verification_states_8_counts") or {}
            confirmed = int(c8.get("verified") or 0)
            false_pos = int(c8.get("false_positive") or 0)
            inconclusive = int(c8.get("inconclusive") or 0)
            interrupted = int(c8.get("review_interrupted") or 0) + int(c8.get("review_error") or 0)
            unverified = int(c8.get("not_verified") or 0) + int(c8.get("pending_review") or 0) + int(c8.get("review_in_progress") or 0)
            total_unique = int(snap.get("total_unique_findings") or 0)
            raw_rows = int(snap.get("raw_findings_count") or total_unique)
            dup_sup = int(snap.get("duplicate_findings") or max(0, raw_rows - total_unique))

            # Build per-finding canonical verdict map & merged alias list
            verdict_by_fid: dict[str, str] = {}
            merged_aliases: set[str] = set()
            sev_conf = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
            canon_items: list[dict[str, Any]] = []

            for f in (snap.get("findings") or []):
                raw_f = dict(f.get("raw") or {}) if isinstance(f.get("raw"), dict) else {}
                fid = str(f.get("finding_id") or raw_f.get("finding_id") or raw_f.get("id") or "").strip()
                c8_state = str(f.get("verification_state_8") or "")
                v_life = str(f.get("verification_lifecycle_status") or "")
                bucket = _normalize_verdict_bucket(c8_state or v_life)
                if fid:
                    verdict_by_fid[fid] = bucket
                mids = [str(m).strip() for m in (f.get("merged_finding_ids") or []) if str(m).strip()]
                for mid in mids:
                    verdict_by_fid.setdefault(mid, bucket)
                    if mid != fid:
                        merged_aliases.add(mid)
                sev = str(f.get("severity") or raw_f.get("severity") or "info").strip().lower()
                if sev not in sev_conf:
                    sev = "info"
                if bucket == "confirmed":
                    sev_conf[sev] += 1
                item = dict(raw_f)
                item["finding_id"] = fid or item.get("finding_id") or ""
                item["title"] = str(f.get("title") or item.get("title") or fid)
                item["severity"] = sev
                item["endpoint"] = str(item.get("endpoint") or f.get("endpoint") or "/")
                item["verification_status"] = bucket
                item["verification_state_8"] = c8_state
                item["independent_verified"] = bool(f.get("independent_verified"))
                item["merged_finding_ids"] = mids or ([fid] if fid else [])
                canon_items.append(item)

            # Reconcile canonical findings against bound Desktop CTF session Evidence_Manifest.json when present
            if os.environ.get("STRIX_TEST_MODE") != "1" or os.environ.get("STRIX_CTF_DESKTOP_DIR"):
                try:
                    import json as _json_cc
                    import re as _re_cc
                    from ctf.session_documentation import CTFSessionDocumentationManager

                    _bpath_cc = STRIX_HOME / "run" / "ctf_session_bindings.json"
                    _bound_sn_cc = ""
                    if _bpath_cc.is_file() and not _bpath_cc.is_symlink():
                        _bdata_cc = _json_cc.loads(_bpath_cc.read_text(encoding="utf-8", errors="ignore"))
                        if isinstance(_bdata_cc, dict) and _bdata_cc:
                            _con_cc = sqlite3.connect(f"file:{dbp.resolve()}?mode=ro", uri=True, timeout=2.0)
                            try:
                                if "assessment_runs" in tables:
                                    for (_nrn, _nrd) in _con_cc.execute(
                                        "SELECT native_run_name, native_run_dir FROM assessment_runs ORDER BY rowid DESC"
                                    ):
                                        _cand_rn = str(_nrn or "").strip() or (Path(str(_nrd)).name if _nrd else "")
                                        if _cand_rn and _cand_rn in _bdata_cc:
                                            _bound_sn_cc = str(_bdata_cc[_cand_rn]).strip()
                                            break
                            finally:
                                _con_cc.close()
                    if _bound_sn_cc:
                        _ctf_m_cc = CTFSessionDocumentationManager().get_session(_bound_sn_cc)
                        _lab_rx_cc = _re_cc.compile(r"\b(LAB-\d{3,4})\b", _re_cc.IGNORECASE)
                        _idx_cc: dict[str, list[dict[str, Any]]] = {}
                        for _it in canon_items:
                            _blob_it = f"{_it.get('finding_id','')} {_it.get('title','')} {_it.get('endpoint','')}"
                            _lm_it = _lab_rx_cc.search(_blob_it)
                            if _lm_it:
                                _idx_cc.setdefault(_lm_it.group(1).upper(), []).append(_it)
                        _reconciled_ctf = False
                        for _ch in _ctf_m_cc.get("challenges") or []:
                            if not isinstance(_ch, dict):
                                continue
                            _cid = str(_ch.get("challenge_id") or "").upper()
                            _vst = str(_ch.get("verification_status") or "").upper()
                            if not _cid.startswith("LAB-"):
                                continue
                            _matches = _idx_cc.get(_cid) or []
                            if _matches:
                                if _vst == "SOLVED_VERIFIED":
                                    for _mf in _matches:
                                        _mf["verification_status"] = "confirmed"
                                        _mf["verification_state_8"] = "verified"
                                        _mf["independent_verified"] = True
                                        if _ch.get("contributor_id"):
                                            _mf["agent_name"] = str(_ch["contributor_id"])
                                        for _mid in (_mf.get("merged_finding_ids") or [_mf.get("finding_id")]):
                                            if _mid:
                                                verdict_by_fid[str(_mid)] = "confirmed"
                                        _reconciled_ctf = True
                                elif _vst == "FLAG_UNVERIFIED":
                                    for _mf in _matches:
                                        if _mf.get("verification_status") in ("inconclusive", "interrupted_review"):
                                            _mf["verification_status"] = "unverified"
                                            _mf["verification_state_8"] = "not_verified"
                                            for _mid in (_mf.get("merged_finding_ids") or [_mf.get("finding_id")]):
                                                if _mid:
                                                    verdict_by_fid[str(_mid)] = "unverified"
                                            _reconciled_ctf = True
                            elif _vst in ("SOLVED_VERIFIED", "FLAG_UNVERIFIED"):
                                _is_ver = (_vst == "SOLVED_VERIFIED")
                                _new_st = "confirmed" if _is_ver else "unverified"
                                _new_it = {
                                    "finding_id": _cid,
                                    "id": _cid,
                                    "title": str(_ch.get("title") or _cid),
                                    "severity": "high" if _is_ver else "medium",
                                    "endpoint": f"/c/{_cid}/",
                                    "verification_status": _new_st,
                                    "verification_state_8": "verified" if _is_ver else "not_verified",
                                    "independent_verified": _is_ver,
                                    "merged_finding_ids": [_cid],
                                    "agent_name": str(_ch.get("contributor_id") or ""),
                                }
                                canon_items.append(_new_it)
                                _idx_cc.setdefault(_cid, []).append(_new_it)
                                verdict_by_fid[_cid] = _new_st
                                _reconciled_ctf = True
                        if _reconciled_ctf:
                            b_cnt_cc = {"confirmed": 0, "unverified": 0, "inconclusive": 0, "false_positive": 0, "interrupted_review": 0}
                            sev_conf = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
                            for _it in canon_items:
                                _bk = str(_it.get("verification_status") or "unverified")
                                if _bk not in b_cnt_cc:
                                    _bk = "unverified"
                                b_cnt_cc[_bk] += 1
                                if _bk == "confirmed":
                                    _sv = str(_it.get("severity") or "info").lower()
                                    sev_conf[_sv if _sv in sev_conf else "info"] += 1
                            confirmed = b_cnt_cc["confirmed"]
                            unverified = b_cnt_cc["unverified"]
                            inconclusive = b_cnt_cc["inconclusive"]
                            false_pos = b_cnt_cc["false_positive"]
                            interrupted = b_cnt_cc["interrupted_review"]
                            total_unique = len(canon_items)
                            raw_rows = max(raw_rows, total_unique)
                except Exception:
                    pass

            # Guarantee bucket sum matches canonical_unique_total
            bucket_sum = confirmed + unverified + inconclusive + false_pos + interrupted
            if total_unique == 0 and bucket_sum > 0:
                total_unique = bucket_sum
            elif bucket_sum != total_unique and canon_items:
                # Recompute strictly from canon_items so sum is exact
                b_cnt = {"confirmed": 0, "unverified": 0, "inconclusive": 0, "false_positive": 0, "interrupted_review": 0}
                for it in canon_items:
                    b_cnt[it["verification_status"]] += 1
                confirmed = b_cnt["confirmed"]
                unverified = b_cnt["unverified"]
                inconclusive = b_cnt["inconclusive"]
                false_pos = b_cnt["false_positive"]
                interrupted = b_cnt["interrupted_review"]
                total_unique = len(canon_items)

            return {
                "available": True,
                "project_id": pid,
                "canonical_unique_total": total_unique,
                "raw_db_rows": raw_rows,
                "duplicates_suppressed": dup_sup,
                "merged_finding_ids": sorted(merged_aliases),
                "buckets": {
                    "confirmed": confirmed,
                    "unverified": unverified,
                    "inconclusive": inconclusive,
                    "false_positive": false_pos,
                    "interrupted_review": interrupted,
                },
                "unverified_including_interrupted": unverified + interrupted,
                "severity_confirmed": sev_conf,
                "verdict_by_finding_id": verdict_by_fid,
                "canonical_findings": canon_items,
                "source": "IndependentVerificationGuard.get_accuracy_snapshot",
            }
        except Exception:
            pass

    # Path B: Minimal synthetic or legacy state.db (e.g., isolated test fixtures)
    b_cnt = {"confirmed": 0, "unverified": 0, "inconclusive": 0, "false_positive": 0, "interrupted_review": 0}
    sev_conf = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    verdict_by_fid = {}
    canon_items = []
    raw_rows = 0
    if "run_findings" in tables:
        con2: sqlite3.Connection | None = None
        try:
            con2 = sqlite3.connect(f"file:{dbp.resolve()}?mode=ro", uri=True, timeout=2.0)
            con2.row_factory = sqlite3.Row
            rows = [dict(r) for r in con2.execute("SELECT * FROM run_findings").fetchall()]
            raw_rows = len(rows)
            seen_fids: set[str] = set()
            for idx, r in enumerate(rows):
                fid = str(r.get("finding_id") or r.get("id") or f"F-{idx + 1}").strip()
                if fid in seen_fids:
                    continue
                seen_fids.add(fid)
                raw_st = str(r.get("verification_status") or r.get("classification") or "unverified")
                bucket = _normalize_verdict_bucket(raw_st)
                b_cnt[bucket] += 1
                verdict_by_fid[fid] = bucket
                sev = str(r.get("severity") or "info").strip().lower()
                if sev not in sev_conf:
                    sev = "info"
                if bucket == "confirmed":
                    sev_conf[sev] += 1
                item = dict(r)
                item["finding_id"] = fid
                item["verification_status"] = bucket
                item["severity"] = sev
                canon_items.append(item)
        except Exception:
            pass
        finally:
            if con2 is not None:
                try:
                    con2.close()
                except Exception:
                    pass

    return {
        "available": True,
        "project_id": pid,
        "canonical_unique_total": len(canon_items),
        "raw_db_rows": raw_rows,
        "duplicates_suppressed": max(0, raw_rows - len(canon_items)),
        "merged_finding_ids": [],
        "buckets": b_cnt,
        "unverified_including_interrupted": b_cnt["unverified"] + b_cnt["interrupted_review"],
        "severity_confirmed": sev_conf,
        "verdict_by_finding_id": verdict_by_fid,
        "canonical_findings": canon_items,
        "source": "state_db_run_findings_ro",
    }


def get_canonical_project_findings(project_dir: Path | str, project_id: str = "") -> dict[str, Any]:
    pdir = Path(project_dir)
    if not pdir.is_dir() and str(project_id or "").startswith("CTF:"):
        cid = str(project_id).split("CTF:", 1)[1].strip()
        if cid and "/" not in cid and "\\" not in cid and ".." not in cid:
            cand = _default_projects_root() / cid
            if cand.is_dir():
                pdir = cand
    dbp = pdir / "state.db"
    if not dbp.is_file() and (pdir / "ctf_state.db").is_file():
        dbp = pdir / "ctf_state.db"
    sig = (0, 0)
    if dbp.is_file():
        try:
            st = dbp.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            pass
    key = (str(pdir.resolve()), str(dbp.name), sig[0], sig[1])
    return _FINDINGS_CACHE.get_or_compute(key, lambda: _compute_canonical_project_findings(pdir, project_id))


def _compute_canonical_kb_counts() -> dict[str, Any]:
    """
    Canonical read-only KB count breakdown separating:
    - curated_documents: primary content rows across all curated KBs (matches Sidebar 53,971 / 54.0K)
    - graph_relationships: kb_relationships edge rows (193,820)
    - total_non_fts_rows: all non-FTS, non-shadow SQLite rows across all 16 KB DBs (zero FTS double-counting)
    """
    curated_total = 0
    advisory_cache_total = 0
    graph_edges = 0
    non_fts_total = 0
    present_cnt = 0
    per_db: dict[str, dict[str, Any]] = {}
    shadow_suffixes = ("_content", "_data", "_idx", "_docsize", "_config")

    for db_id, _name, rel_path, primary_table in CURATED_KB_TABLE_SPECS:
        fp = STRIX_HOME / rel_path
        info = {"curated_docs": 0, "cache_entries": 0, "non_fts_rows": 0, "graph_relationships": 0, "fts_virtual_tables_skipped": 0, "exists": fp.is_file()}
        if fp.is_file():
            present_cnt += 1
            con: sqlite3.Connection | None = None
            try:
                con = sqlite3.connect(f"file:{fp.resolve()}?mode=ro", uri=True, timeout=2.0)
                rows = con.execute(
                    "SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
                table_names: list[str] = []
                for tname, tsql in rows:
                    tn = str(tname)
                    low_sql = str(tsql).lower()
                    if tn.endswith(shadow_suffixes):
                        continue
                    if "using fts" in low_sql or tn.endswith("_fts"):
                        info["fts_virtual_tables_skipped"] += 1
                        continue
                    table_names.append(tn)

                # Count primary curated table (or fallback to largest non-edge content table)
                if primary_table and primary_table in table_names:
                    c = con.execute(f'SELECT COUNT(*) FROM "{primary_table}"').fetchone()
                    cnt_primary = int(c[0] or 0) if c else 0
                    if db_id == "cve_cache":
                        # Runtime CVE advisory cache entries are tracked separately from curated KB docs.
                        info["curated_docs"] = 0
                        info["cache_entries"] = cnt_primary
                    else:
                        info["curated_docs"] = cnt_primary
                else:
                    # Pick primary content table if present (exclude crosswalk/relationships/unresolved/audit)
                    best_c = 0
                    for tn in table_names:
                        tl = tn.lower()
                        if any(skip in tl for skip in ("relationship", "crosswalk", "unresolved", "quarantine", "audit", "meta", "migration", "schema")):
                            continue
                        try:
                            c = con.execute(f'SELECT COUNT(*) FROM "{tn.replace(chr(34), "")}"').fetchone()
                            cnt = int(c[0] or 0) if c else 0
                            if cnt > best_c:
                                best_c = cnt
                        except sqlite3.Error:
                            pass
                    info["curated_docs"] = best_c

                for tn in table_names:
                    try:
                        c = con.execute(f'SELECT COUNT(*) FROM "{tn.replace(chr(34), "")}"').fetchone()
                        cnt = int(c[0] or 0) if c else 0
                        info["non_fts_rows"] += cnt
                        if tn == "kb_relationships":
                            info["graph_relationships"] += cnt
                    except sqlite3.Error:
                        pass
            except Exception:
                pass
            finally:
                if con is not None:
                    try:
                        con.close()
                    except Exception:
                        pass
        curated_total += info["curated_docs"]
        advisory_cache_total += info["cache_entries"]
        graph_edges += info["graph_relationships"]
        non_fts_total += info["non_fts_rows"]
        per_db[db_id] = info

    return {
        "curated_documents": curated_total,
        "advisory_cache_rows": advisory_cache_total,
        "graph_relationships": graph_edges,
        "total_non_fts_rows": non_fts_total,
        "databases_count": len(CURATED_KB_TABLE_SPECS),
        "databases_present": present_cnt,
        "per_db": per_db,
        "definition": "curated_documents counts primary knowledge records (excluding FTS virtual tables, shadow tables, crosswalks, and graph edges); total_non_fts_rows counts all non-FTS SQLite rows across all 16 KB databases.",
    }


def get_canonical_kb_counts() -> dict[str, Any]:
    return _KB_CANONICAL_CACHE.get_or_compute("canonical_kb_v1", _compute_canonical_kb_counts)
