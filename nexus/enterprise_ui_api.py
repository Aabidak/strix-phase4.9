#!/usr/bin/env python3
"""
STRIX Enterprise Unified UI Backend Adapter (`$STRIX_CTF_HOME/nexus/enterprise_ui_api.py`)

Strictly read-only telemetry aggregation & local UI preference persistence for the
STRIX Enterprise Security Operations Platform frontend (`$STRIX_CTF_HOME/enterprise_ui/`).

Zero modification to assessment execution, scope enforcement, routing policies,
verification rules, or historical records.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, Response

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
UI_DIR = Path(os.environ.get("STRIX_UI_DIR", str(STRIX_HOME / "enterprise_ui")))
PREFS_FILE = STRIX_HOME / "ui_preferences.json"
from strix_paths import get_active_port as _ctf_port, get_router_url as _ctf_router_url
ROUTER_URL = os.environ.get("STRIX_ROUTER_URL", _ctf_router_url()).rstrip("/")

VALID_THEMES = {
    "imperial-burgundy",
    "black-diamond",
    "royal-sapphire",
    "emerald-titanium",
    "obsidian-gold",
    "imperial-amethyst",
    "dark-malachite",
    "petroleum-copper",
    "midnight-aurora",
    "royal-indigo",
}
OPTIONAL_LIGHT_THEMES = {"daylight-clarity"}
ALL_SUPPORTED_THEMES = VALID_THEMES | OPTIONAL_LIGHT_THEMES

DEFAULT_UI_PREFS: dict[str, Any] = {
    "theme": "black-diamond",
    "density": "comfortable",
    "sidebarCollapsed": False,
    "navCollapsedGroups": [],
    "reducedMotion": False,
    "graphAnimations": True,
    "presentationMode": False,
    "presentationRedaction": True,
    "presentationDemoData": False,
}

_CACHE_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, Any]] = {}
_CACHE_KEY_LOCKS: dict[str, threading.Lock] = {}
_HISTORICAL_RUN_ITEM_CACHE: dict[str, tuple[tuple[int, int, int, int, int], str, int, dict[str, Any]]] = {}
_PROJECT_SUMMARY_CACHE: dict[str, tuple[tuple[int, int, int, int, int], dict[str, Any]]] = {}
_PROJECT_DAY_CACHE: dict[str, tuple[tuple[int, int, int, int, int], dict[str, int]]] = {}
_OVERVIEW_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="strix-ov")
_SECRET_RE = re.compile(
    r"(?:sk-[A-Za-z0-9_\-]{12,}|AIza[0-9A-Za-z_\-]{20,}|ghp_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._\-]{12,}|api[_-]?key[\"']?\s*[:=]\s*[\"']?[^\s\"',;}]{8,})",
    re.IGNORECASE,
)


def _redact(text: Any) -> str:
    s = str(text or "")
    try:
        from nexus.observability_p69.sanitizer import redact_full_then_truncate
        return redact_full_then_truncate(s, max_len=0, single_line=False)
    except Exception:
        return _SECRET_RE.sub("[REDACTED]", s)


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


_CACHE_REFRESHING: set[str] = set()


def _cached(key: str, ttl_sec: float, builder: Callable[[], Any], *, bypass: bool = False, swr_sec: float = 20.0) -> Any:
    now = time.monotonic()
    if not bypass:
        with _CACHE_LOCK:
            hit = _CACHE.get(key)
            if hit is not None:
                age = now - hit[0]
                if age < ttl_sec:
                    return hit[1]
                if swr_sec > 0.0 and age < (ttl_sec + swr_sec):
                    if key not in _CACHE_REFRESHING:
                        _CACHE_REFRESHING.add(key)

                        def _bg_refresh(k: str = key) -> None:
                            try:
                                _cached(k, ttl_sec, builder, bypass=True, swr_sec=0.0)
                            except Exception:
                                pass
                            finally:
                                with _CACHE_LOCK:
                                    _CACHE_REFRESHING.discard(k)

                        _OVERVIEW_EXECUTOR.submit(_bg_refresh)
                    return hit[1]
    with _CACHE_LOCK:
        klock = _CACHE_KEY_LOCKS.get(key)
        if klock is None:
            if len(_CACHE_KEY_LOCKS) > 128:
                for dk in [k for k, lk in list(_CACHE_KEY_LOCKS.items()) if k != key and not lk.locked()][:64]:
                    _CACHE_KEY_LOCKS.pop(dk, None)
            klock = threading.Lock()
            _CACHE_KEY_LOCKS[key] = klock
    with klock:
        if not bypass:
            now2 = time.monotonic()
            with _CACHE_LOCK:
                hit2 = _CACHE.get(key)
                if hit2 is not None and (now2 - hit2[0]) < ttl_sec:
                    return hit2[1]
        val = builder()
        if key.startswith(("ov_", "overview_summary", "enterprise_projects_summary")):
            try:
                from nexus.artex_p610.defensive_guards import trim_process_heap_bounded
                trim_process_heap_bounded()
            except Exception:
                pass
        with _CACHE_LOCK:
            if len(_CACHE) >= 32 and key not in _CACHE:
                oldest_k = min(_CACHE, key=lambda k: _CACHE[k][0])
                _CACHE.pop(oldest_k, None)
            _CACHE[key] = (time.monotonic(), val)
        return val


def purge_expired_ui_caches(max_age_sec: float = 120.0) -> dict[str, int]:
    """Evict stale entries from enterprise_ui_api in-memory caches and bound secondary maps."""
    now = time.monotonic()
    purged_main = 0
    purged_locks = 0
    purged_sec = 0
    with _CACHE_LOCK:
        stale_keys = [k for k, (ts, _) in list(_CACHE.items()) if (now - ts) >= max(1.0, float(max_age_sec))]
        for k in stale_keys:
            _CACHE.pop(k, None)
            purged_main += 1
        stale_locks = [k for k, lk in list(_CACHE_KEY_LOCKS.items()) if k not in _CACHE and not lk.locked()]
        for k in stale_locks:
            _CACHE_KEY_LOCKS.pop(k, None)
            purged_locks += 1
        while len(_HISTORICAL_RUN_ITEM_CACHE) > 128:
            _HISTORICAL_RUN_ITEM_CACHE.pop(next(iter(_HISTORICAL_RUN_ITEM_CACHE)), None)
            purged_sec += 1
        while len(_PROJECT_SUMMARY_CACHE) > 64:
            _PROJECT_SUMMARY_CACHE.pop(next(iter(_PROJECT_SUMMARY_CACHE)), None)
            purged_sec += 1
        while len(_PROJECT_DAY_CACHE) > 64:
            _PROJECT_DAY_CACHE.pop(next(iter(_PROJECT_DAY_CACHE)), None)
            purged_sec += 1
    return {"main_purged": purged_main, "locks_purged": purged_locks, "secondary_trimmed": purged_sec}


def _fmt_compact_tokens(val: int) -> str:
    n = max(0, int(val or 0))
    if n >= 1_000_000_000:
        return f"{n / 1e9:.2f}B"
    if n >= 1_000_000:
        return f"{n / 1e6:.2f}M"
    if n >= 1_000:
        return f"{n / 1e3:.1f}K"
    return str(n)


def _fetch_router_json(path: str, timeout: float = 2.0) -> dict[str, Any] | None:
    try:
        req = urllib.request.Request(f"{ROUTER_URL}{path}", headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))
    except Exception:
        return None


def _active_prefs_file() -> Path:
    env_p = os.environ.get("STRIX_UI_PREFS_FILE", "").strip()
    return Path(env_p) if env_p else PREFS_FILE


def _load_ui_prefs() -> dict[str, Any]:
    out = dict(DEFAULT_UI_PREFS)
    pf = _active_prefs_file()
    if pf.is_file():
        try:
            raw = json.loads(pf.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(raw, dict):
                for k in DEFAULT_UI_PREFS:
                    if k in raw:
                        out[k] = raw[k]
        except Exception:
            pass
    if out.get("theme") not in ALL_SUPPORTED_THEMES:
        out["theme"] = "black-diamond"
    if out.get("density") not in ("comfortable", "compact"):
        out["density"] = "comfortable"
    if not isinstance(out.get("navCollapsedGroups"), list):
        out["navCollapsedGroups"] = []
    else:
        out["navCollapsedGroups"] = [str(x)[:48] for x in out["navCollapsedGroups"][:12]]
    return out


def _save_ui_prefs(payload: dict[str, Any]) -> dict[str, Any]:
    cur = _load_ui_prefs()
    for k, default_v in DEFAULT_UI_PREFS.items():
        if k in payload:
            v = payload[k]
            if k == "theme":
                if str(v) in ALL_SUPPORTED_THEMES:
                    cur[k] = str(v)
            elif k == "density":
                if str(v) in ("comfortable", "compact"):
                    cur[k] = str(v)
            elif k == "navCollapsedGroups":
                if isinstance(v, list):
                    cur[k] = [str(x)[:48] for x in v[:12]]
            elif isinstance(default_v, bool):
                cur[k] = bool(v)
    pf = _active_prefs_file()
    pf.parent.mkdir(parents=True, exist_ok=True)
    pf.write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
    return cur


def _count_kb_inventory() -> dict[str, Any]:
    def _build() -> dict[str, Any]:
        # DISC-03 unified definition: delegates to canonical 16-store count while explicitly separating
        # production VAPT stores (15 DBs) from Shared CTF Knowledge Store (1 DB, 16 records).
        try:
            from nexus.canonical_counts import get_canonical_kb_counts
            canon = get_canonical_kb_counts()
            per_db = canon.get("per_db") or {}
            breakdown: dict[str, int] = {k: int((v or {}).get("curated_docs") or 0) for k, v in per_db.items()}
            shared_ctf = int((per_db.get("ctf_expanded_kb") or {}).get("curated_docs") or 0) + int((per_db.get("shared_ctf_kb") or {}).get("curated_docs") or 0)
            total = int(canon.get("curated_documents") or sum(breakdown.values()))
            production_total = max(0, total - shared_ctf)
            return {
                "total_records": total,
                "production_kb_records": production_total,
                "shared_ctf_records": shared_ctf,
                "db_count": int(canon.get("databases_present") or len(per_db)),
                "breakdown": breakdown,
            }
        except Exception:
            pass
        dbs = [
            ("strix_kb", STRIX_HOME / "knowledge-base" / "strix_kb.db", "docs"),
            ("ctf_expanded_kb", STRIX_HOME / "knowledge-base" / "strix_ctf_expanded_kb.db", "docs"),
            ("ctf_edu", STRIX_HOME / "external_knowledge" / "ctf_edu_library" / "strix_ctf_edu_kb.db", "ctf_edu_records"),
            ("semgrep_rules", STRIX_HOME / "external_knowledge" / "semgrep_rules_index.db", "semgrep_rules"),
            ("mobile_300", STRIX_HOME / "external_knowledge" / "mobile_300_ecosystem.db", "mobile_skills"),
            ("mobile_security_kb", STRIX_HOME / "external_knowledge" / "mobile_security_kb.db", "mobile_records"),
            ("curated_500", STRIX_HOME / "external_knowledge" / "curated_500_skills_index.db", "curated_500_records"),
            ("anthropic_burp", STRIX_HOME / "external_knowledge" / "anthropic_and_burpai_index.db", "ext_knowledge_records"),
            ("awesome_offensive_skills", STRIX_HOME / "external_knowledge" / "awesome_offensive_skills_index.db", "off_skill_records"),
            ("ctf_100_skills", STRIX_HOME / "external_knowledge" / "ctf_100_skills_kb.db", "ctf_skills_100"),
            ("extended_200_methods", STRIX_HOME / "external_knowledge" / "extended_200_methods_ttps.db", "extended_methods"),
            ("github_repos_200", STRIX_HOME / "external_knowledge" / "github_repos_200.db", "github_repos_200"),
            ("vrt_entries", STRIX_HOME / "bounty-memory" / "strix_bounty_memory.db", "vrt_entries"),
            ("cve_cache", STRIX_HOME / "knowledge" / "cve_cache.db", "cve_advisory_cache"),
            ("pentagi_guides", STRIX_HOME / "pentagi_guides.db", "procedural_guides"),
        ]
        breakdown = {}
        total = 0
        advisory_cache = 0
        present_dbs = 0
        for label, dbp, tbl in dbs:
            cnt = 0
            if dbp.is_file():
                present_dbs += 1
                con = None
                try:
                    con = sqlite3.connect(f"file:{dbp}?mode=ro", uri=True)
                    cnt = int(con.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0])
                except Exception:
                    cnt = 0
                finally:
                    if con is not None:
                        try:
                            con.close()
                        except Exception:
                            pass
            if label == "cve_cache":
                advisory_cache += cnt
                breakdown[label] = 0
            else:
                breakdown[label] = cnt
                total += cnt
        return {"total_records": total, "production_kb_records": total, "shared_ctf_records": 0, "advisory_cache_records": advisory_cache, "db_count": present_dbs, "breakdown": breakdown}

    return _cached("kb_inventory", 120.0, _build)


def _scan_historical_runs(*, bypass_cache: bool = False) -> dict[str, Any]:
    """Read-only scan of native strix_runs strictly inside the active STRIX CTF home."""
    def _build() -> dict[str, Any]:
        run_dirs: list[Path] = []
        base = STRIX_HOME / "strix_runs"
        if base.is_dir():
            for d in base.iterdir():
                if d.is_dir():
                    run_dirs.append(d)

        runs: list[dict[str, Any]] = []
        daily: dict[str, dict[str, int]] = defaultdict(lambda: {"assessments": 0, "findings_all": 0, "verified": 0})
        tot_in = tot_out = tot_cached = tot_reason = tot_reqs = 0
        runs_with_reasoning = 0
        runs_with_usage = 0

        for rd in run_dirs:
            rj = rd / "run.json"
            if not rj.is_file():
                continue
            fs = rd / "findings.sarif"
            vf = rd / "vulnerabilities.json"
            try:
                rj_st = rj.stat()
                fs_st = fs.stat() if fs.is_file() else None
                vf_st = vf.stat() if vf.is_file() else None
                sig = (
                    rj_st.st_mtime_ns,
                    rj_st.st_size,
                    fs_st.st_mtime_ns if fs_st else 0,
                    vf_st.st_mtime_ns if vf_st else 0,
                    vf_st.st_size if vf_st else 0,
                )
            except Exception:
                continue
            rd_key = str(rd)
            with _CACHE_LOCK:
                cached_rd = _HISTORICAL_RUN_ITEM_CACHE.get(rd_key)
            if cached_rd is not None and cached_rd[0] == sig:
                _, day_key, sarif_cnt, run_rec = cached_rd
                inp = int(run_rec.get("input_tokens") or 0)
                out = int(run_rec.get("output_tokens") or 0)
                cac = int(run_rec.get("cached_tokens") or 0)
                reqs = int(run_rec.get("requests") or 0)
                rsn_val = run_rec.get("reasoning_tokens")
                rsn = int(rsn_val) if rsn_val is not None else 0
                has_rsn = rsn_val is not None
                if inp or out or reqs:
                    runs_with_usage += 1
                    tot_in += inp
                    tot_out += out
                    tot_cached += cac
                    tot_reqs += reqs
                    if has_rsn:
                        runs_with_reasoning += 1
                        tot_reason += rsn
                daily[day_key]["assessments"] += 1
                daily[day_key]["findings_all"] += sarif_cnt
                runs.append(run_rec)
                continue

            try:
                meta = json.loads(rj.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                continue
            st = str(meta.get("status") or "unknown").lower()
            start_s = str(meta.get("start_time") or "")
            end_s = str(meta.get("end_time") or "")
            day_key = start_s[:10] if len(start_s) >= 10 else datetime.datetime.fromtimestamp(rd.stat().st_mtime, datetime.timezone.utc).strftime("%Y-%m-%d")

            targets = meta.get("targets_info") or []
            target_label = rd.name
            if isinstance(targets, list) and targets:
                t0 = targets[0]
                if isinstance(t0, dict):
                    target_label = str(t0.get("target") or t0.get("url") or t0.get("original") or rd.name)
                elif isinstance(t0, str):
                    target_label = t0

            lu = meta.get("llm_usage") or {}
            inp = int(lu.get("input_tokens") or 0) if isinstance(lu, dict) else 0
            out = int(lu.get("output_tokens") or 0) if isinstance(lu, dict) else 0
            reqs = int(lu.get("requests") or 0) if isinstance(lu, dict) else 0
            cac = 0
            rsn = 0
            has_rsn = False
            if isinstance(lu, dict):
                for item in (lu.get("input_tokens_details") or []):
                    if isinstance(item, dict):
                        cac += int(item.get("cached_tokens") or 0)
                for item in (lu.get("output_tokens_details") or []):
                    if isinstance(item, dict) and "reasoning_tokens" in item:
                        has_rsn = True
                        rsn += int(item.get("reasoning_tokens") or 0)
            if inp or out or reqs:
                runs_with_usage += 1
                tot_in += inp
                tot_out += out
                tot_cached += cac
                tot_reqs += reqs
                if has_rsn:
                    runs_with_reasoning += 1
                    tot_reason += rsn

            sarif_cnt = 0
            if fs.is_file():
                try:
                    sd = json.loads(fs.read_text(encoding="utf-8", errors="ignore"))
                    for sr in (sd.get("runs") or []):
                        sarif_cnt += len(sr.get("results") or [])
                except Exception:
                    pass
            if sarif_cnt == 0 and vf.is_file():
                try:
                    rv = json.loads(vf.read_text(encoding="utf-8", errors="ignore"))
                    sarif_cnt = len(rv) if isinstance(rv, list) else len((rv.get("vulnerabilities") or []) if isinstance(rv, dict) else [])
                except Exception:
                    pass

            daily[day_key]["assessments"] += 1
            daily[day_key]["findings_all"] += sarif_cnt

            run_rec = {
                "run_id": str(meta.get("run_id") or rd.name),
                "run_name": str(meta.get("run_name") or rd.name),
                "target": _redact(target_label),
                "status": st,
                "scan_mode": str(meta.get("scan_mode") or "unknown"),
                "start_time": start_s or f"{day_key}T00:00:00Z",
                "end_time": end_s,
                "day": day_key,
                "sarif_findings": sarif_cnt,
                "requests": reqs,
                "input_tokens": inp,
                "cached_tokens": cac,
                "output_tokens": out,
                "reasoning_tokens": rsn if has_rsn else None,
                "source": "native_strix_runs",
            }
            with _CACHE_LOCK:
                while len(_HISTORICAL_RUN_ITEM_CACHE) >= 128 and rd_key not in _HISTORICAL_RUN_ITEM_CACHE:
                    _HISTORICAL_RUN_ITEM_CACHE.pop(next(iter(_HISTORICAL_RUN_ITEM_CACHE)), None)
                _HISTORICAL_RUN_ITEM_CACHE[rd_key] = (sig, day_key, sarif_cnt, run_rec)
            runs.append(run_rec)

        runs.sort(key=lambda r: r.get("start_time") or "", reverse=True)
        return {
            "total_runs": len(runs),
            "runs": runs,
            "daily": dict(sorted(daily.items())),
            "tokens_historical": {
                "runs_with_usage": runs_with_usage,
                "runs_with_reasoning_reported": runs_with_reasoning,
                "total_requests": tot_reqs,
                "input_tokens": tot_in,
                "cached_tokens": tot_cached,
                "output_tokens": tot_out,
                "reasoning_tokens": tot_reason if runs_with_reasoning > 0 else None,
            },
        }

    return _cached("historical_strix_runs", 45.0, _build, bypass=bypass_cache)


def _compute_percentile(vals: list[float], p: float) -> float | None:
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(float(s[idx]), 1)


def _aggregate_trends(daily_map: dict[str, dict[str, int]], verified_by_day: dict[str, int], mode: str = "weekly") -> list[dict[str, Any]]:
    days = sorted(set(daily_map.keys()) | set(verified_by_day.keys()))
    if not days:
        return []
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"assessments": 0, "findings_all": 0, "verified": 0})
    for d in days:
        row = daily_map.get(d, {"assessments": 0, "findings_all": 0, "verified": 0})
        ver = verified_by_day.get(d, 0)
        if mode == "daily":
            key = d[5:]  # MM-DD
        elif mode == "monthly":
            key = d[:7]  # YYYY-MM
        else:
            try:
                dt = datetime.date.fromisoformat(d)
                monday = dt - datetime.timedelta(days=dt.weekday())
                key = monday.strftime("%b %d")
            except Exception:
                key = d[:7]
        buckets[key]["assessments"] += int(row.get("assessments", 0))
        buckets[key]["findings_all"] += int(row.get("findings_all", 0))
        buckets[key]["verified"] += int(ver)

    items = [{"label": k, **v} for k, v in buckets.items()]
    return items[-12:]


def _project_disk_sig(pdir: Path) -> tuple[int, int, int, int, int]:
    """Cheap stat-only signature covering state.db, state.db-wal, and project.json."""
    dbp = pdir / "state.db"
    walp = pdir / "state.db-wal"
    metap = pdir / "project.json"
    db_mt = db_sz = wal_mt = wal_sz = meta_mt = 0
    try:
        if dbp.is_file():
            st = dbp.stat()
            db_mt, db_sz = st.st_mtime_ns, st.st_size
    except OSError:
        pass
    try:
        if walp.is_file():
            st = walp.stat()
            wal_mt, wal_sz = st.st_mtime_ns, st.st_size
    except OSError:
        pass
    try:
        if metap.is_file():
            meta_mt = metap.stat().st_mtime_ns
    except OSError:
        pass
    return (db_mt, db_sz, wal_mt, wal_sz, meta_mt)


def _count_all_enterprise_projects(*, bypass_cache: bool = False) -> int:
    def _build() -> int:
        ep_root = STRIX_HOME / "ctf_projects"
        if not ep_root.is_dir():
            return 0
        return sum(1 for p in ep_root.iterdir() if p.is_dir() and p.name.startswith("PRJ-") and (p / "state.db").is_file())

    return int(_cached("enterprise_projects_total_count", 15.0, _build, bypass=bypass_cache))


def _collect_enterprise_projects_summary(*, bypass_cache: bool = False) -> list[dict[str, Any]]:
    def _build() -> list[dict[str, Any]]:
        ep_root = STRIX_HOME / "ctf_projects"
        if not ep_root.is_dir():
            return []
        live_meta_by_pid: dict[str, dict[str, Any]] = {}
        try:
            from nexus.visual_brain_telemetry import _list_projects_with_live_status
            for lm in _list_projects_with_live_status(limit=80):
                if isinstance(lm, dict) and lm.get("project_id"):
                    live_meta_by_pid[str(lm["project_id"])] = lm
        except Exception:
            live_meta_by_pid = {}
        rows: list[dict[str, Any]] = []
        for pdir in sorted(ep_root.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)[:80]:
            if not pdir.is_dir():
                continue
            pkey = str(pdir)
            sig = _project_disk_sig(pdir)
            static_rec: dict[str, Any] | None = None
            if not bypass_cache:
                with _CACHE_LOCK:
                    hit_p = _PROJECT_SUMMARY_CACHE.get(pkey)
                    if hit_p is not None and hit_p[0] == sig:
                        static_rec = dict(hit_p[1])

            if static_rec is None:
                dbp = pdir / "state.db"
                meta_p = pdir / "project.json"
                target = pdir.name
                scope_mode = "strict"
                if meta_p.is_file():
                    try:
                        mj = json.loads(meta_p.read_text(encoding="utf-8", errors="ignore"))
                        target = str(mj.get("seed_url") or (mj.get("manifest") or {}).get("seed_url") or mj.get("name") or pdir.name)
                        scope_mode = str((mj.get("manifest") or {}).get("scope_mode") or "strict")
                    except Exception:
                        pass
                run_id = ""
                run_day = ""
                status = "idle"
                started_at = ""
                findings_tot = 0
                verified_cnt = 0
                evidence_cnt = 0
                local_days: dict[str, int] = defaultdict(int)
                if dbp.is_file():
                    con = None
                    try:
                        con = sqlite3.connect(f"file:{dbp}?mode=ro", uri=True)
                        con.row_factory = sqlite3.Row
                        tabs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                        if "assessment_runs" in tabs:
                            r = con.execute("SELECT run_id, status, started_at, target FROM assessment_runs ORDER BY started_at DESC LIMIT 1").fetchone()
                            if r:
                                run_id = str(r["run_id"] or "")
                                status = str(r["status"] or "idle").lower()
                                started_at = str(r["started_at"] or "")
                                run_day = started_at[:10]
                                if r["target"]:
                                    target = str(r["target"])
                        if "run_findings" in tabs:
                            if run_id:
                                findings_tot = int(con.execute(
                                    "SELECT COUNT(DISTINCT finding_id) FROM run_findings WHERE run_id=?",
                                    (run_id,),
                                ).fetchone()[0])
                            if findings_tot == 0:
                                findings_tot = int(con.execute("SELECT COUNT(DISTINCT finding_id) FROM run_findings").fetchone()[0])
                        elif "findings" in tabs:
                            findings_tot = int(con.execute("SELECT COUNT(*) FROM findings").fetchone()[0])
                        has_vr = False
                        if "verification_records" in tabs:
                            try:
                                has_vr = con.execute("SELECT 1 FROM verification_records LIMIT 1").fetchone() is not None
                            except Exception:
                                has_vr = False
                        if has_vr:
                            try:
                                from nexus.finding_accuracy import select_authoritative_verification_record
                                vq = "SELECT * FROM verification_records WHERE run_id=? AND lower(coalesce(target_type,'finding'))='finding' ORDER BY rowid ASC" if run_id else "SELECT * FROM verification_records WHERE lower(coalesce(target_type,'finding'))='finding' ORDER BY rowid ASC"
                                vr_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
                                for vrow in con.execute(vq, (run_id,) if run_id else ()).fetchall():
                                    vd = dict(vrow)
                                    tid = str(vd.get("target_id") or "").strip()
                                    if tid:
                                        vr_groups[tid].append(vd)
                                f_by_id: dict[str, dict[str, Any]] = {}
                                if vr_groups and "run_findings" in tabs:
                                    fq = "SELECT * FROM run_findings WHERE run_id=?" if run_id else "SELECT * FROM run_findings"
                                    for frow in con.execute(fq, (run_id,) if run_id else ()).fetchall():
                                        fd = dict(frow)
                                        if isinstance(fd.get("raw_json"), str):
                                            try:
                                                fd["raw"] = json.loads(fd["raw_json"])
                                            except Exception:
                                                fd["raw"] = {}
                                        fid_k = str(fd.get("finding_id") or "").strip()
                                        if fid_k:
                                            f_by_id[fid_k] = fd
                                for tid, vlist in vr_groups.items():
                                    if f_by_id and tid not in f_by_id:
                                        continue
                                    fobj = f_by_id.get(tid) or {"finding_id": tid, "run_id": run_id}
                                    sel_v, chk_v = select_authoritative_verification_record(vlist, finding=fobj)
                                    if (
                                        sel_v
                                        and chk_v.get("valid")
                                        and not chk_v.get("conflicting_verdicts")
                                        and bool(sel_v.get("independent_verified"))
                                        and bool(sel_v.get("reproduced", True))
                                        and bool(sel_v.get("preconditions_met", True))
                                        and str(sel_v.get("verdict") or "").upper() == "ACCEPTED"
                                        and str(sel_v.get("resulting_state") or "CONFIRMED").upper() == "CONFIRMED"
                                    ):
                                        verified_cnt += 1
                                        raw_sub = fobj.get("raw") if isinstance(fobj.get("raw"), dict) else {}
                                        ts_c = str(raw_sub.get("discovered_at") or raw_sub.get("created_at") or raw_sub.get("timestamp") or fobj.get("recorded_at") or sel_v.get("created_at") or run_day or "")
                                        dk = ts_c[:10]
                                        if len(dk) == 10 and dk[4:5] == "-":
                                            local_days[dk] += 1
                            except Exception:
                                verified_cnt = 0
                        elif "findings" in tabs:
                            try:
                                verified_cnt = int(con.execute(
                                    "SELECT COUNT(*) FROM findings WHERE LOWER(COALESCE(status,'')) IN ('confirmed','verified','independently_verified')"
                                ).fetchone()[0])
                            except Exception:
                                verified_cnt = 0
                        if "evidence_records" in tabs:
                            evidence_cnt = int(con.execute("SELECT COUNT(*) FROM evidence_records").fetchone()[0])
                        elif "evidence" in tabs:
                            evidence_cnt = int(con.execute("SELECT COUNT(*) FROM evidence").fetchone()[0])
                    except Exception:
                        pass
                    finally:
                        if con is not None:
                            try:
                                con.close()
                            except Exception:
                                pass
                static_rec = {
                    "project_id": pdir.name,
                    "run_id": run_id,
                    "target": _redact(target),
                    "scope": scope_mode,
                    "status": str(status).lower(),
                    "started_at": started_at or datetime.datetime.fromtimestamp(pdir.stat().st_mtime, datetime.timezone.utc).isoformat(),
                    "candidate_findings": findings_tot,
                    "verified_findings": verified_cnt,
                    "evidence_count": evidence_cnt,
                }
                with _CACHE_LOCK:
                    if len(_PROJECT_SUMMARY_CACHE) >= 64 and pkey not in _PROJECT_SUMMARY_CACHE:
                        for dk in list(_PROJECT_SUMMARY_CACHE.keys())[:16]:
                            _PROJECT_SUMMARY_CACHE.pop(dk, None)
                    _PROJECT_SUMMARY_CACHE[pkey] = (sig, dict(static_rec))
                    if len(_PROJECT_DAY_CACHE) >= 64 and pkey not in _PROJECT_DAY_CACHE:
                        for dk in list(_PROJECT_DAY_CACHE.keys())[:16]:
                            _PROJECT_DAY_CACHE.pop(dk, None)
                    _PROJECT_DAY_CACHE[pkey] = (sig, dict(local_days))

            lm = live_meta_by_pid.get(pdir.name)
            eff_status = "running" if (lm and lm.get("is_live")) else ((lm.get("run_status") if lm else None) or static_rec["status"])
            rows.append({
                "project_id": pdir.name,
                "run_id": static_rec["run_id"] or ((lm or {}).get("run_id") or ""),
                "target": static_rec["target"],
                "scope": static_rec["scope"],
                "status": str(eff_status).lower(),
                "is_live": bool(lm and lm.get("is_live")),
                "started_at": static_rec["started_at"],
                "candidate_findings": static_rec["candidate_findings"],
                "verified_findings": static_rec["verified_findings"],
                "evidence_count": static_rec["evidence_count"],
            })
        return rows

    return _cached("enterprise_projects_summary", 15.0, _build, bypass=bypass_cache)


def _collect_global_verified_by_day(*, bypass_cache: bool = False) -> dict[str, int]:
    """Count validated independently verified findings per discovery/run day across enterprise projects."""
    def _build() -> dict[str, int]:
        ep_root = STRIX_HOME / "ctf_projects"
        if not ep_root.is_dir():
            return {}
        by_day: dict[str, int] = defaultdict(int)
        select_authoritative_verification_record = None
        for pdir in sorted(ep_root.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)[:80]:
            if not pdir.is_dir():
                continue
            dbp = pdir / "state.db"
            if not dbp.is_file():
                continue
            pkey = str(pdir)
            sig = _project_disk_sig(pdir)
            p_days: dict[str, int] | None = None
            if not bypass_cache:
                with _CACHE_LOCK:
                    hit_d = _PROJECT_DAY_CACHE.get(pkey)
                    if hit_d is not None and hit_d[0] == sig:
                        p_days = hit_d[1]
            if p_days is not None:
                for dk, dv in p_days.items():
                    by_day[dk] += dv
                continue
            if select_authoritative_verification_record is None:
                try:
                    from nexus.finding_accuracy import select_authoritative_verification_record as _savr
                    select_authoritative_verification_record = _savr
                except Exception:
                    return dict(by_day)
            local_days: dict[str, int] = defaultdict(int)
            con = None
            try:
                con = sqlite3.connect(f"file:{dbp}?mode=ro", uri=True)
                con.row_factory = sqlite3.Row
                tabs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "verification_records" in tabs:
                    run_id = ""
                    run_day = ""
                    if "assessment_runs" in tabs:
                        ar = con.execute("SELECT run_id, started_at FROM assessment_runs ORDER BY rowid DESC LIMIT 1").fetchone()
                        if ar:
                            run_id = str(ar["run_id"] or "")
                            run_day = str(ar["started_at"] or "")[:10]
                    vq = "SELECT * FROM verification_records WHERE run_id=? AND lower(coalesce(target_type,'finding'))='finding' ORDER BY rowid ASC" if run_id else "SELECT * FROM verification_records WHERE lower(coalesce(target_type,'finding'))='finding' ORDER BY rowid ASC"
                    vr_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
                    for vrow in con.execute(vq, (run_id,) if run_id else ()).fetchall():
                        vd = dict(vrow)
                        tid = str(vd.get("target_id") or "").strip()
                        if tid:
                            vr_groups[tid].append(vd)
                    f_by_id: dict[str, dict[str, Any]] = {}
                    if "run_findings" in tabs:
                        fq = "SELECT * FROM run_findings WHERE run_id=?" if run_id else "SELECT * FROM run_findings"
                        for frow in con.execute(fq, (run_id,) if run_id else ()).fetchall():
                            fd = dict(frow)
                            if isinstance(fd.get("raw_json"), str):
                                try:
                                    fd["raw"] = json.loads(fd["raw_json"])
                                except Exception:
                                    fd["raw"] = {}
                            fid_k = str(fd.get("finding_id") or "").strip()
                            if fid_k:
                                f_by_id[fid_k] = fd
                    for tid, vlist in vr_groups.items():
                        if f_by_id and tid not in f_by_id:
                            continue
                        fobj = f_by_id.get(tid) or {"finding_id": tid, "run_id": run_id}
                        sel_v, chk_v = select_authoritative_verification_record(vlist, finding=fobj)
                        if (
                            sel_v
                            and chk_v.get("valid")
                            and not chk_v.get("conflicting_verdicts")
                            and bool(sel_v.get("independent_verified"))
                            and bool(sel_v.get("reproduced", True))
                            and bool(sel_v.get("preconditions_met", True))
                            and str(sel_v.get("verdict") or "").upper() == "ACCEPTED"
                            and str(sel_v.get("resulting_state") or "CONFIRMED").upper() == "CONFIRMED"
                        ):
                            raw_sub = fobj.get("raw") if isinstance(fobj.get("raw"), dict) else {}
                            ts_c = str(raw_sub.get("discovered_at") or raw_sub.get("created_at") or raw_sub.get("timestamp") or fobj.get("recorded_at") or sel_v.get("created_at") or run_day or "")
                            dk = ts_c[:10]
                            if len(dk) == 10 and dk[4:5] == "-":
                                local_days[dk] += 1
                with _CACHE_LOCK:
                    if len(_PROJECT_DAY_CACHE) >= 64 and pkey not in _PROJECT_DAY_CACHE:
                        for dk in list(_PROJECT_DAY_CACHE.keys())[:16]:
                            _PROJECT_DAY_CACHE.pop(dk, None)
                    _PROJECT_DAY_CACHE[pkey] = (sig, dict(local_days))
                for dk, dv in local_days.items():
                    by_day[dk] += dv
            except Exception:
                continue
            finally:
                if con is not None:
                    try:
                        con.close()
                    except Exception:
                        pass
        return dict(by_day)

    return _cached("global_verified_by_day", 30.0, _build, bypass=bypass_cache)


def _calc_verified_risk_score(sev_counts: dict[str, int]) -> dict[str, Any]:
    """Transparent, defensible 0-10 risk score ONLY when verified findings > 0."""
    total = sum(sev_counts.values())
    if total == 0:
        return {
            "score": None,
            "scale": 10,
            "formula": "N/A — no independently verified findings in active scope",
            "verified_count": 0,
        }
    weighted = (
        sev_counts.get("critical", 0) * 10.0
        + sev_counts.get("high", 0) * 7.5
        + sev_counts.get("medium", 0) * 4.5
        + sev_counts.get("low", 0) * 2.0
        + sev_counts.get("info", 0) * 0.5
    )
    # Bounded severity index: combines peak severity weight with volume damping
    avg_w = weighted / max(1, total)
    peak_w = 10.0 if sev_counts.get("critical", 0) else (7.5 if sev_counts.get("high", 0) else (4.5 if sev_counts.get("medium", 0) else (2.0 if sev_counts.get("low", 0) else 0.5)))
    score = round(min(10.0, 0.55 * peak_w + 0.45 * avg_w), 1)
    return {
        "score": score,
        "scale": 10,
        "formula": "0.55 * peak_verified_severity + 0.45 * weighted_mean_verified_severity",
        "verified_count": total,
    }


def create_enterprise_ui_router(resolve_store_fn: Callable[..., Any] | None = None) -> APIRouter:
    router = APIRouter()

    @router.get("/", response_class=HTMLResponse)
    def serve_enterprise_platform() -> HTMLResponse:
        idx = UI_DIR / "index.html"
        if not idx.is_file():
            raise HTTPException(status_code=500, detail="Enterprise UI index.html missing")
        return HTMLResponse(
            content=idx.read_text(encoding="utf-8"),
            headers={"Cache-Control": "no-store"},
        )

    @router.get("/enterprise-ui/{asset_name}")
    def serve_enterprise_ui_asset(asset_name: str) -> FileResponse:
        clean = Path(asset_name).name
        if clean != asset_name or ".." in asset_name:
            raise HTTPException(status_code=400, detail="Invalid asset name")
        target = (UI_DIR / clean).resolve()
        if not str(target).startswith(str(UI_DIR.resolve())) or not target.is_file():
            raise HTTPException(status_code=404, detail="UI asset not found")
        media = "application/octet-stream"
        if clean.endswith(".css"):
            media = "text/css; charset=utf-8"
        elif clean.endswith(".js"):
            media = "application/javascript; charset=utf-8"
        elif clean.endswith(".svg"):
            media = "image/svg+xml"
        elif clean.endswith(".png"):
            media = "image/png"
        elif clean.endswith(".jpg") or clean.endswith(".jpeg"):
            media = "image/jpeg"
        elif clean.endswith(".webp"):
            media = "image/webp"
        elif clean.endswith(".html"):
            media = "text/html; charset=utf-8"
        return FileResponse(path=str(target), media_type=media, headers={"Cache-Control": "no-cache"})

    @router.get("/api/ui/preferences")
    def api_get_ui_preferences() -> dict[str, Any]:
        return _load_ui_prefs()

    @router.post("/api/ui/preferences")
    def api_set_ui_preferences(payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Expected JSON object")
        return _save_ui_prefs(payload)

    @router.get("/api/ui/overview-summary")
    def api_overview_summary(project_id: str = "", trend_mode: str = "weekly", fresh: bool = False, compact: bool = False) -> dict[str, Any]:
        mode = trend_mode if trend_mode in ("daily", "weekly", "monthly") else "weekly"
        if compact:
            # Fast shell-metadata path for non-overview routes: avoids spawning 10 heavy page builders
            def _build_compact() -> dict[str, Any]:
                from nexus.visual_brain_telemetry import build_overview, build_tools_view

                def _clean_tgt(s: Any) -> str:
                    v = str(s or "").strip()
                    return "" if v.upper() in ("", "UNKNOWN", "N/A", "—") else v

                ov = build_overview(str(project_id or ""))
                eff_pid = str(ov.get("project_id") or project_id or "")
                projects = _cached("ov_proj_global", 20.0, _collect_enterprise_projects_summary, bypass=bool(fresh))
                kb_inv = _cached("ov_kb_global", 120.0, _count_kb_inventory, bypass=bool(fresh))
                tools = _cached("ov_tools_global", 120.0, lambda: build_tools_view(eff_pid), bypass=bool(fresh))
                raw_av = ov.get("available_projects_meta") or [
                    {"project_id": p["project_id"], "target": p["target"], "status": p["status"]}
                    for p in projects[:500]
                ]
                enriched_av: list[dict[str, Any]] = []
                try:
                    from strix_paths import get_ctf_projects_dir, get_strix_home
                    bp = get_strix_home() / "run" / "ctf_session_bindings.json"
                    bindings = json.loads(bp.read_text(encoding="utf-8")) if (bp.is_file() and not bp.is_symlink()) else {}
                    if not isinstance(bindings, dict):
                        bindings = {}
                    ctf_pdir = get_ctf_projects_dir()
                    for _ap in raw_av:
                        if not isinstance(_ap, dict):
                            continue
                        _cp = dict(_ap)
                        _sname = ""
                        _rid = str(_cp.get("run_id") or "").strip()
                        _pid = str(_cp.get("project_id") or "").strip()
                        if _rid and _rid in bindings:
                            _sname = str(bindings[_rid]).strip()
                        elif _pid and not _pid.startswith(("NATIVE:", "CTF:")):
                            _sdb = ctf_pdir / _pid / "state.db"
                            if _sdb.is_file():
                                try:
                                    _c = sqlite3.connect(f"file:{_sdb}?mode=ro", uri=True, timeout=1.0)
                                    try:
                                        _row = _c.execute(
                                            "SELECT native_run_name, native_run_dir FROM assessment_runs WHERE run_id=? LIMIT 1",
                                            (_rid,),
                                        ).fetchone()
                                        if _row:
                                            _nrn = str(_row[0] or "").strip() or (Path(str(_row[1])).name if _row[1] else "")
                                            if _nrn and _nrn in bindings:
                                                _sname = str(bindings[_nrn]).strip()
                                    finally:
                                        _c.close()
                                except Exception:
                                    pass
                        elif _pid.startswith("NATIVE:") and _rid in bindings:
                            _sname = str(bindings[_rid]).strip()
                        if _sname:
                            _cp["session_name"] = _sname
                            _tl = str(_cp.get("target_label") or _cp.get("target") or _pid)
                            if _sname not in _tl:
                                _cp["target_label"] = f"{_sname} ({_tl})"
                        enriched_av.append(_cp)
                except Exception:
                    enriched_av = list(raw_av)

                tgt_disp = _redact(_clean_tgt(ov.get("target_label")) or _clean_tgt(ov.get("target_url")) or eff_pid or "No Active Target")
                return {
                    "generated_at": _utc_now_iso(),
                    "compact": True,
                    "compact_projection": True,
                    "project_id": eff_pid,
                    "run_id": str(ov.get("run_id") or ""),
                    "target": tgt_disp,
                    "target_label": tgt_disp,
                    "run_status": str(ov.get("run_status") or "idle"),
                    "is_live_running": bool(ov.get("is_live_running")),
                    "available_projects": enriched_av,
                    "platform_inventory": {
                        "core_version": "STRIX Hybrid CTF V1 (V1.0.0)",
                        "registered_agents": 62,
                        "installed_tools": int(tools.get("catalog_installed_count", tools.get("installed_count") or 0)),
                        "cataloged_tools": int(tools.get("total_cataloged") or 0),
                        "kb_total_records": int(kb_inv.get("total_records") or 0),
                        "platform_methodologies_total": 228,
                    },
                }

            return _cached(f"overview_summary_compact:{project_id}", 8.0, _build_compact, bypass=bool(fresh))
        cache_key = f"overview_summary:{project_id}:{mode}"

        def _build() -> dict[str, Any]:
            from nexus.visual_brain_telemetry import (
                _load_project_context,
                build_agents_view,
                build_coverage_assurance_view,
                build_findings_view,
                build_health_view,
                build_mcp_view,
                build_methodologies_view,
                build_overview,
                build_performance_view,
                build_timeline_view,
                build_tools_view,
            )

            # Pre-warm single-flight context ONCE so parallel builders share 1 lightweight snapshot (zero 8x JSON duplication)
            if project_id:
                eff_pid = str(project_id)
                _load_project_context(eff_pid)
                ov = None
            else:
                ov = build_overview("")
                eff_pid = str(ov.get("project_id") or "")

            fut_ov = _OVERVIEW_EXECUTOR.submit(build_overview, eff_pid) if ov is None else None
            fut_fnd = _OVERVIEW_EXECUTOR.submit(build_findings_view, eff_pid, limit=1000)
            fut_ag = _OVERVIEW_EXECUTOR.submit(build_agents_view, eff_pid)
            fut_tl = _OVERVIEW_EXECUTOR.submit(build_timeline_view, eff_pid)
            fut_meth = _OVERVIEW_EXECUTOR.submit(_cached, f"ov_meth:{eff_pid}", 20.0, lambda: build_methodologies_view(eff_pid), bypass=bool(fresh))
            fut_mcp = _OVERVIEW_EXECUTOR.submit(_cached, "ov_mcp_global", 120.0, lambda: build_mcp_view(eff_pid), bypass=bool(fresh))
            fut_perf = _OVERVIEW_EXECUTOR.submit(_cached, f"ov_perf:{eff_pid}", 15.0, lambda: build_performance_view(eff_pid), bypass=bool(fresh))
            fut_tools = _OVERVIEW_EXECUTOR.submit(_cached, "ov_tools_global", 120.0, lambda: build_tools_view(eff_pid), bypass=bool(fresh))
            fut_cov = _OVERVIEW_EXECUTOR.submit(_cached, f"ov_cov:{eff_pid}", 15.0, lambda: build_coverage_assurance_view(eff_pid), bypass=bool(fresh))
            fut_hist = _OVERVIEW_EXECUTOR.submit(_cached, "ov_hist_global", 120.0, _scan_historical_runs, bypass=bool(fresh))
            fut_kb = _OVERVIEW_EXECUTOR.submit(_cached, "ov_kb_global", 120.0, _count_kb_inventory, bypass=bool(fresh))
            fut_rtok = _OVERVIEW_EXECUTOR.submit(_fetch_router_json, "/tokens", 1.5)
            fut_rst = _OVERVIEW_EXECUTOR.submit(_fetch_router_json, "/status", 1.5)
            fut_proj = _OVERVIEW_EXECUTOR.submit(_cached, "ov_proj_global", 20.0, _collect_enterprise_projects_summary, bypass=bool(fresh))

            if fut_ov is not None:
                ov = fut_ov.result()
                eff_pid = str(ov.get("project_id") or eff_pid)
            projects = fut_proj.result()
            global_ver_by_day = _cached("ov_gver_global", 30.0, _collect_global_verified_by_day, bypass=bool(fresh))
            fnd = fut_fnd.result()
            ag = fut_ag.result()
            tl = fut_tl.result()
            meth = fut_meth.result()
            mcp = fut_mcp.result()
            perf = fut_perf.result()
            tools = fut_tools.result()
            cov_a = fut_cov.result()
            hist = fut_hist.result()
            kb_inv = fut_kb.result()
            router_tok = fut_rtok.result()
            router_st = fut_rst.result()

            def _safe_int(val: Any) -> int:
                if isinstance(val, bool):
                    return int(val)
                if isinstance(val, (int, float)):
                    return int(val)
                try:
                    return int(str(val).strip())
                except Exception:
                    return 0

            # Findings classification (using authoritative AG-12 fields: independent_verified, verification_state, classification)
            all_findings = list(fnd.get("findings") or [])
            from nexus.finding_accuracy import CANONICAL_VERIFICATION_STATES_8, map_to_canonical_verification_state_8

            sev_verified = Counter({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
            sev_unverified = Counter({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
            sev_all = Counter({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
            ver_by_day: dict[str, int] = defaultdict(int)
            canon8_ov_counts = {s: 0 for s in CANONICAL_VERIFICATION_STATES_8}
            verified_count = 0
            candidate_count = 0
            rejected_count = 0
            inconclusive_count = 0
            review_error_ov_count = 0
            review_interrupted_ov_count = 0
            recent_findings: list[dict[str, Any]] = []

            for f in all_findings:
                sev = str(f.get("severity") or "info").lower()
                if sev == "informational":
                    sev = "info"
                if sev not in sev_all:
                    sev = "info"

                v_state = str(f.get("verification_state") or f.get("verification_status") or "").lower()
                cls_raw = str(f.get("classification") or f.get("status") or "candidate").strip()
                cls_low = cls_raw.lower().replace(" ", "_")

                c8 = str(f.get("verification_state_8") or map_to_canonical_verification_state_8(
                    str(f.get("verification_lifecycle_state") or f.get("verification_state") or cls_low),
                    reason_code=str(f.get("unverified_reason_code") or ""),
                    seal_valid=f.get("seal_valid"),
                    review_error=str(f.get("review_error") or ""),
                ))
                _seal_ok_flag = f.get("seal_valid") is not False
                is_ver = bool(f.get("independent_verified")) and _seal_ok_flag and c8 == "verified"
                is_rej = v_state in ("false_positive", "rejected", "independently_rejected") or cls_low in ("false_positive", "rejected", "dismissed") or c8 == "false_positive"
                is_inc = v_state == "inconclusive" or cls_low == "inconclusive" or c8 == "inconclusive"
                canon8_ov_counts[c8] = canon8_ov_counts.get(c8, 0) + 1

                if is_ver:
                    norm_status = "verified"
                elif is_rej:
                    norm_status = "rejected"
                elif is_inc:
                    norm_status = "inconclusive"
                elif c8 in ("review_error", "review_interrupted", "review_in_progress", "pending_review"):
                    norm_status = c8
                else:
                    norm_status = "not_verified" if cls_low == "not_verified" else (v_state or cls_low or "candidate")

                sev_all[sev] += 1
                ts_raw = str(f.get("discovered_at") or f.get("recorded_at") or f.get("created_at") or f.get("updated_at") or "—")
                if is_ver:
                    verified_count += 1
                    sev_verified[sev] += 1
                    ts_d = ts_raw[:10]
                    if len(ts_d) == 10 and ts_d[4:5] == "-":
                        ver_by_day[ts_d] += 1
                elif is_rej:
                    rejected_count += 1
                elif is_inc:
                    inconclusive_count += 1
                    sev_unverified[sev] += 1
                elif c8 == "review_error":
                    review_error_ov_count += 1
                    sev_unverified[sev] += 1
                elif c8 == "review_interrupted":
                    review_interrupted_ov_count += 1
                    sev_unverified[sev] += 1
                else:
                    candidate_count += 1
                    sev_unverified[sev] += 1

                owner_full = str(f.get("verified_by") or f.get("original_agent") or f.get("validation_method") or f.get("agent") or "—")
                if owner_full.upper() == "UNKNOWN":
                    owner_full = str(f.get("validation_method") or "native_strix")
                owner_short = owner_full
                if "AG-12" in owner_full:
                    owner_short = "AG-12 Verifier"
                elif "(" in owner_short:
                    owner_short = owner_short.split("(")[0].strip()
                elif ":" in owner_short and len(owner_short) > 22:
                    owner_short = owner_short.split(":")[0].strip()
                owner_short = owner_short.replace("_", " ").strip() or "—"

                recent_findings.append({
                    "id": str(f.get("finding_id") or f.get("id") or "—"),
                    "title": _redact(f.get("title") or f.get("name") or "Untitled Finding"),
                    "severity": sev,
                    "status": norm_status,
                    "classification": cls_raw,
                    "is_verified": is_ver,
                    "asset": _redact(f.get("endpoint") or f.get("asset") or f.get("url") or ov.get("target_label") or "—"),
                    "owner": owner_short,
                    "owner_full": owner_full,
                    "discovered": ts_raw,
                    "evidence_available": bool(f.get("seal_valid") or f.get("seal_sha256") or f.get("evidence_hash") or f.get("reproduction") or f.get("evidence")),
                    "seal_sha256": str(f.get("seal_sha256") or ""),
                    "seal_valid": bool(f.get("seal_valid")),
                    "cwe": str(f.get("cwe") or ""),
                    "remediation": _redact(f.get("remediation") or f.get("remediation_steps") or ""),
                    "summary": _redact(f.get("description") or f.get("impact") or f.get("reproduction") or ""),
                    "reproduction": _redact(f.get("reproduction") or f.get("poc_description") or ""),
                    "poc_code": _redact(f.get("poc_script_code") or ""),
                    "validation_method": str(f.get("validation_method") or ""),
                    "unverified_reason_code": str(f.get("unverified_reason_code") or ""),
                    "unverified_reason_detail": _redact(f.get("unverified_reason_detail") or ""),
                    "verification_state_8": c8,
                    "verification_state_label": str(f.get("verification_state_label") or ""),
                    "review_timestamp": str(f.get("review_timestamp") or ""),
                    "reviewer_attribution": str(f.get("reviewer_attribution") or f.get("verified_by") or ""),
                    "evidence_availability": str(f.get("evidence_availability") or ("sealed" if f.get("seal_valid") else "none")),
                    "review_error": _redact(f.get("review_error") or ""),
                    "duplicate_indicator": dict(f.get("duplicate_indicator") or {}),
                    "review_history": list(f.get("review_history") or [])[:8],
                    "data_freshness": dict(f.get("data_freshness") or fnd.get("data_freshness") or {}),
                    "attempted_possibilities": list(f.get("attempted_possibilities") or [])[:12],
                    "verification_plan": f.get("verification_plan") if isinstance(f.get("verification_plan"), dict) else {},
                })

            # Reconcile Overview KPIs & status counts with canonical project findings (including bound CTF session!)
            total_findings_ov = len(all_findings)
            if os.environ.get("STRIX_TEST_MODE") != "1" or os.environ.get("STRIX_CTF_DESKTOP_DIR"):
                try:
                    from nexus.canonical_counts import get_canonical_project_findings

                    _pdir_ov = STRIX_HOME / "ctf_projects" / str(eff_pid or "").strip()
                    if eff_pid and _pdir_ov.is_dir() and (_pdir_ov / "state.db").is_file():
                        _canon_ov = get_canonical_project_findings(_pdir_ov, eff_pid)
                        _cb = (_canon_ov or {}).get("buckets") or {}
                        if _canon_ov.get("available") and int(_canon_ov.get("canonical_unique_total") or 0) > 0:
                            verified_count = int(_cb.get("confirmed") or 0)
                            candidate_count = int(_cb.get("unverified") or 0)
                            inconclusive_count = int(_cb.get("inconclusive") or 0)
                            rejected_count = int(_cb.get("false_positive") or 0)
                            review_interrupted_ov_count = int(_cb.get("interrupted_review") or 0)
                            total_findings_ov = int(_canon_ov.get("canonical_unique_total") or len(all_findings))
                            canon8_ov_counts["verified"] = verified_count
                            canon8_ov_counts["not_verified"] = candidate_count
                            canon8_ov_counts["inconclusive"] = inconclusive_count
                            canon8_ov_counts["false_positive"] = rejected_count
                            canon8_ov_counts["review_interrupted"] = review_interrupted_ov_count
                            if _canon_ov.get("severity_confirmed"):
                                for _sk in ("critical", "high", "medium", "low", "info"):
                                    sev_verified[_sk] = int(_canon_ov["severity_confirmed"].get(_sk) or 0)
                except Exception:
                    pass

            # Prioritize verified findings first, then severity order (critical -> high -> medium -> low -> info)
            _sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            recent_findings.sort(key=lambda r: (0 if r["is_verified"] else (1 if r["status"] not in ("rejected",) else 2), _sev_rank.get(r["severity"], 5)))
            rejected_with_archived = max(rejected_count, _safe_int(fnd.get("false_positives_caught") or fnd.get("independently_rejected") or len(fnd.get("false_positives") or [])))
            rejected_total = rejected_count
            rejected_archived_extra = max(0, rejected_with_archived - rejected_count)

            # Coverage calculation from 9-state ledger (`counts_9` is authoritative) + methodology funnel fallback
            cl9 = cov_a.get("coverage_ledger_9") or {}
            ledger9 = cl9.get("counts_9") or cl9.get("counts") or {}
            funnel = meth.get("funnel") or {}
            total_meth = _safe_int(meth.get("total") or funnel.get("registered") or 228)
            completed_meth = _safe_int(ledger9.get("applicable_completed"))
            not_app_meth = _safe_int(ledger9.get("not_applicable"))
            applicable_denom = _safe_int(cl9.get("applicable_total")) or max(1, total_meth - not_app_meth)
            if completed_meth == 0 and _safe_int(funnel.get("executed")) > 0:
                completed_meth = _safe_int(funnel.get("executed"))
            evaluated_meth = completed_meth + not_app_meth
            coverage_pct = float(cl9.get("applicable_completion_pct")) if cl9.get("applicable_completion_pct") is not None else (round(100.0 * completed_meth / max(1, applicable_denom), 1) if total_meth else 0.0)

            # Active assessments count (strictly truthful across all enterprise PRJ-* DBs)
            active_live = 1 if ov.get("is_live_running") else 0
            total_assessments = max(len(projects), _count_all_enterprise_projects(bypass_cache=bool(fresh)))

            # Per-project token consumption when available (falls back to live router session only if project has 0 recorded tokens)
            proj_tok_obj = (perf or {}).get("llm_tokens") or {}
            proj_total_tok = _safe_int(proj_tok_obj.get("total_tokens"))
            proj_cache_ratio = proj_tok_obj.get("cache_hit_ratio")
            proj_api_calls = _safe_int(proj_tok_obj.get("api_calls"))
            sess_tok = _safe_int(((router_tok or {}).get("session") or {}).get("total"))
            sess_cached = _safe_int(((router_tok or {}).get("session") or {}).get("cached"))
            sess_prompt = _safe_int(((router_tok or {}).get("session") or {}).get("prompt"))
            sess_cache_pct = round(100.0 * sess_cached / max(1, sess_prompt), 1) if sess_prompt else 0.0
            is_live_ov = bool(ov.get("is_live_running"))

            if proj_total_tok > 0:
                disp_tok = proj_total_tok
                disp_cache_pct = round(float(proj_cache_ratio) * 100.0, 1) if proj_cache_ratio is not None else 0.0
                if is_live_ov and router_st is not None and sess_tok > 0:
                    tok_sub = f"{disp_cache_pct}% cache hit · {proj_api_calls:,} calls · Router live {_fmt_compact_tokens(sess_tok)}"
                else:
                    tok_sub = f"{disp_cache_pct}% cache hit · {proj_api_calls:,} calls (selected project)"
            elif is_live_ov and router_st is not None:
                disp_tok = sess_tok
                disp_cache_pct = sess_cache_pct
                tok_sub = f"{disp_cache_pct}% cache hit (live router session)"
            else:
                disp_tok = sess_tok
                disp_cache_pct = sess_cache_pct
                tok_sub = f"{disp_cache_pct}% cache hit (router session)" if (router_st is not None) else "Router offline"

            # Agent health (honestly distinguishing Registered vs Running vs Executed-in-Run vs Idle vs Failed)
            reg_agents = _safe_int(ag.get("total_roles") or 62)
            running_agents = _safe_int(ag.get("live_running_count")) if is_live_ov else 0
            spawned_agents = _safe_int(ag.get("spawned_in_run"))
            failed_agents = sum(1 for a in (ag.get("agents") or []) if str(a.get("status") or "").lower() in ("failed", "error"))
            idle_agents = max(0, reg_agents - (running_agents if is_live_ov else spawned_agents) - failed_agents)

            # System health items from real checks
            router_online = router_st is not None
            mcp_srv_cnt = int(mcp.get("total_custom_servers_count") or mcp.get("servers_count") or 0)
            mcp_tool_cnt = int(mcp.get("total_custom_tools_count") or mcp.get("tools_count") or 0)
            mcp_def_active = int(mcp.get("default_active_servers_count") or 3)
            mcp_cond_gated = int(mcp.get("conditional_gated_servers_count") or max(0, mcp_srv_cnt - mcp_def_active))
            _rev_comp = fnd.get("review_completeness_summary") or {}
            _sess_rev = fnd.get("session_review_status") or {}
            _rev_cov_pct = _rev_comp.get("review_coverage_pct")
            _rev_cov_cnt = _safe_int(_rev_comp.get("findings_with_independent_review"))
            _rev_tot_cnt = _safe_int(_rev_comp.get("unique_findings") or len(all_findings))
            _rev_err_cnt = _safe_int(fnd.get("review_error_count") or canon8_ov_counts.get("review_error"))
            _rev_inv_cnt = _safe_int(_rev_comp.get("invalid_records"))
            _is_rev_inc = bool(_sess_rev.get("is_review_incomplete"))
            if _rev_err_cnt > 0 or _rev_inv_cnt > 0:
                _ag12_health_st = "degraded"
                _ag12_health_det = f"{verified_count} verified · {rejected_total} FP · {_rev_err_cnt or _rev_inv_cnt} review error(s)"
            elif _is_rev_inc and _rev_tot_cnt > 0:
                _ag12_health_st = "partial"
                _ag12_health_det = f"{verified_count} verified · {rejected_total} FP · {_rev_cov_pct}% reviewed ({_rev_cov_cnt}/{_rev_tot_cnt})"
            elif bool(ov.get("is_live_running")):
                _ag12_health_st = "active"
                _ag12_health_det = f"{verified_count} verified · {rejected_total} FP · live review active"
            else:
                _ag12_health_st = "online" if _rev_tot_cnt == 0 or _rev_cov_cnt >= _rev_tot_cnt else "partial"
                _ag12_health_det = f"{verified_count} verified / {rejected_total} FP rejected"
            _run_id_disp = str(ov.get("run_id") or "").strip()
            if not _run_id_disp or _run_id_disp.upper() == "UNKNOWN":
                _cortex_detail = "Standby (no active run)"
            else:
                _cortex_detail = f"Run {_run_id_disp}"
            _router_model_disp = str((router_st or {}).get("active_model") or "").strip()
            if not _router_model_disp or _router_model_disp.lower() == "unavailable":
                _router_detail = "Standby (0 configured API keys)" if router_online else "Offline"
            else:
                _router_detail = _router_model_disp
            sys_health = [
                {
                    "name": "Brain Cortex (Reasoning)",
                    "status": "online" if ov.get("project_id") else "idle",
                    "detail": _cortex_detail,
                },
                {
                    "name": "UnifiedBrain (Orchestration)",
                    "status": "online",
                    "detail": f"{reg_agents} registered specialists",
                },
                {
                    "name": "AG-12 Verifier (Independent)",
                    "status": _ag12_health_st,
                    "detail": _ag12_health_det,
                },
                {
                    "name": f"Knowledge Retrieval ({kb_inv['total_records']:,})",
                    "status": "online" if kb_inv["total_records"] > 0 else "degraded",
                    "detail": f"{int(kb_inv.get('db_count') or len(kb_inv.get('breakdown') or {}))} SQLite FTS5 stores indexed",
                },
                {
                    "name": f"MCP Integration ({mcp_tool_cnt} Tools)",
                    "status": "online" if mcp_srv_cnt > 0 else "degraded",
                    "detail": f"{mcp_srv_cnt} custom servers ({mcp_def_active} active, {mcp_cond_gated} gated)",
                },
                {
                    "name": f"STRIX CTF Model Router (:{_ctf_port('router')})",
                    "status": "online" if router_online else "offline",
                    "detail": _router_detail,
                },
            ]

            # Live Activity (most recent 8 chronologically ordered real timeline events)
            events_raw = sorted(
                list(tl.get("events") or []),
                key=lambda e: (str(e.get("timestamp") or ""), int(e.get("seq") or 0)),
            )
            live_activity = []
            for ev in events_raw[-8:][::-1]:
                live_activity.append({
                    "title": _redact(ev.get("event_type") or ev.get("stage") or "Telemetry Event"),
                    "detail": _redact(ev.get("summary") or ev.get("message") or ev.get("detail") or ""),
                    "stage": str(ev.get("stage") or "info").lower(),
                    "timestamp": str(ev.get("timestamp") or ev.get("ts") or ""),
                    "status": str(ev.get("status") or "ok").lower(),
                })

            risk_info = _calc_verified_risk_score(dict(sev_verified))
            # Match Assessment Trend denominator across platform runs & verified findings (with project_verified_by_day preserved separately)
            eff_global_ver = dict(global_ver_by_day)
            for dk_p, cnt_p in ver_by_day.items():
                eff_global_ver[dk_p] = max(int(eff_global_ver.get(dk_p, 0)), int(cnt_p))
            trends_by_mode = {
                "daily": _aggregate_trends(hist["daily"], eff_global_ver, mode="daily"),
                "weekly": _aggregate_trends(hist["daily"], eff_global_ver, mode="weekly"),
                "monthly": _aggregate_trends(hist["daily"], eff_global_ver, mode="monthly"),
            }
            trends = trends_by_mode.get(mode) or trends_by_mode["weekly"]

            raw_av_projs = ov.get("available_projects_meta") or [{"project_id": p["project_id"], "target": p["target"], "status": p["status"]} for p in projects[:500]]
            enriched_av_projs: list[dict[str, Any]] = []
            try:
                from strix_paths import get_ctf_projects_dir, get_strix_home
                bp = get_strix_home() / "run" / "ctf_session_bindings.json"
                bindings = json.loads(bp.read_text(encoding="utf-8")) if (bp.is_file() and not bp.is_symlink()) else {}
                if not isinstance(bindings, dict):
                    bindings = {}
                ctf_pdir = get_ctf_projects_dir()
                for _ap in raw_av_projs:
                    if not isinstance(_ap, dict):
                        continue
                    _cp = dict(_ap)
                    _sname = ""
                    _rid = str(_cp.get("run_id") or "").strip()
                    _pid = str(_cp.get("project_id") or "").strip()
                    if _rid and _rid in bindings:
                        _sname = str(bindings[_rid]).strip()
                    elif _pid and not _pid.startswith(("NATIVE:", "CTF:")):
                        _sdb = ctf_pdir / _pid / "state.db"
                        if _sdb.is_file():
                            try:
                                _c = sqlite3.connect(f"file:{_sdb}?mode=ro", uri=True, timeout=1.0)
                                try:
                                    _row = _c.execute(
                                        "SELECT native_run_name, native_run_dir FROM assessment_runs WHERE run_id=? LIMIT 1",
                                        (_rid,),
                                    ).fetchone()
                                    if _row:
                                        _nrn = str(_row[0] or "").strip() or (Path(str(_row[1])).name if _row[1] else "")
                                        if _nrn and _nrn in bindings:
                                            _sname = str(bindings[_nrn]).strip()
                                finally:
                                    _c.close()
                            except Exception:
                                pass
                    elif _pid.startswith("NATIVE:") and _rid in bindings:
                        _sname = str(bindings[_rid]).strip()
                    if _sname:
                        _cp["session_name"] = _sname
                        _tl = str(_cp.get("target_label") or _cp.get("target") or _pid)
                        if _sname not in _tl:
                            _cp["target_label"] = f"{_sname} ({_tl})"
                    enriched_av_projs.append(_cp)
            except Exception:
                enriched_av_projs = list(raw_av_projs)

            return {
                "generated_at": _utc_now_iso(),
                "project_id": eff_pid,
                "run_id": str(ov.get("run_id") or ""),
                "target_label": _redact(ov.get("target_label") or ov.get("target_url") or "No Active Target"),
                "run_status": str(ov.get("run_status") or "idle"),
                "is_live_running": bool(ov.get("is_live_running")),
                "available_projects": enriched_av_projs,
                "kpis": {
                    "active_assessments": {
                        "value": active_live,
                        "total_projects": total_assessments,
                        "total_runs": hist["total_runs"],
                        "label": "Active Assessments",
                        "sub": f"{total_assessments} projects · {hist['total_runs']} historical runs",
                        "source": "/api/brain/overview + strix_runs",
                    },
                    "verified_findings": {
                        "value": verified_count,
                        "candidates": candidate_count,
                        "inconclusive": inconclusive_count,
                        "rejected": rejected_total,
                        "rejected_archived": rejected_archived_extra,
                        "rejected_with_archived": rejected_with_archived,
                        "total_raw": total_findings_ov,
                        "label": "Verified Findings",
                        "sub": (
                            f"{total_findings_ov} findings · {candidate_count} unverified"
                            + (f" · {inconclusive_count} inconclusive" if inconclusive_count else "")
                            + f" · {rejected_total} FP rejected"
                            + (f" (+{rejected_archived_extra} prior pruned)" if rejected_archived_extra else "")
                        ),
                        "source": "/api/brain/findings (AG-12)",
                    },
                    "risk_score": {
                        "value": risk_info["score"],
                        "scale": 10,
                        "formula": risk_info["formula"],
                        "label": "Risk Score",
                        "sub": "Computed from verified findings" if risk_info["score"] is not None else "N/A (0 verified findings)",
                        "source": "Verified AG-12 severity distribution",
                    },
                    "coverage": {
                        "value": coverage_pct,
                        "completed": completed_meth,
                        "evaluated": evaluated_meth,
                        "total": total_meth,
                        "label": "Assessment Coverage",
                        "sub": f"{completed_meth}/{applicable_denom} applicable completed",
                        "source": "/api/brain/coverage-assurance (9-state ledger)",
                    },
                    "token_consumption": {
                        "session_tokens": disp_tok,
                        "project_tokens": proj_total_tok,
                        "live_session_tokens": sess_tok,
                        "historical_tokens": hist["tokens_historical"]["input_tokens"] + hist["tokens_historical"]["output_tokens"],
                        "cache_hit_pct": disp_cache_pct,
                        "router_online": router_online,
                        "label": "Token Consumption",
                        "sub": tok_sub,
                        "source": "per-project llm_tokens / CTF router",
                    },
                },
                "trends": trends,
                "trends_by_mode": trends_by_mode,
                "trends_scope": "platform_all_runs",
                "trend_mode": mode,
                "risk_distribution_verified": dict(sev_verified),
                "risk_distribution_unverified": dict(sev_unverified),
                "risk_distribution_all": dict(sev_all),
                "findings_status_counts": {
                    "verified": verified_count,
                    "unverified": candidate_count,
                    "inconclusive": inconclusive_count,
                    "review_interrupted": review_interrupted_ov_count,
                    "review_error": review_error_ov_count,
                    "rejected": rejected_count,
                    "total": total_findings_ov,
                },
                "verification_states_8_counts": canon8_ov_counts,
                "review_completeness_summary": _rev_comp,
                "session_review_status": _sess_rev,
                "unverified_reasons_summary": dict(fnd.get("unverified_reasons_summary") or {}),
                "data_freshness": dict(fnd.get("data_freshness") or {"snapshot_generated_at": _utc_now_iso()}),
                "recent_findings": recent_findings[:60],
                "live_activity": live_activity,
                "agent_health": {
                    "registered": reg_agents,
                    "running": running_agents,
                    "spawned_in_run": spawned_agents,
                    "idle": idle_agents,
                    "failed": failed_agents,
                },
                "system_health": sys_health,
                "platform_inventory": {
                    "core_version": "STRIX Hybrid CTF V1 (V1.0.0)",
                    "registered_agents": reg_agents,
                    "installed_tools": int(tools.get("catalog_installed_count", tools.get("installed_count") or 0)),
                    "cataloged_tools": int(tools.get("total_cataloged") or 0),
                    "runtime_cli_observed_tools": int(tools.get("runtime_cli_observed_count") or 0),
                    "total_projects": total_assessments,
                    "kb_store_count": int(kb_inv.get("db_count") or len(kb_inv.get("breakdown") or {})),
                    "kb_total_records": kb_inv["total_records"],
                    "kb_breakdown": kb_inv["breakdown"],
                    "methodologies_total": total_meth,
                    "platform_methodologies_total": 228,
                    "mcp_servers": mcp_srv_cnt,
                    "mcp_tools": mcp_tool_cnt,
                    "mcp_core_servers": int(mcp.get("servers_count") or 4),
                    "mcp_core_tools": int(mcp.get("tools_count") or 26),
                    "mcp_default_active_servers": mcp_def_active,
                    "mcp_conditional_servers": mcp_cond_gated,
                },
            }

        res_full = _cached(cache_key, 15.0, _build, bypass=bool(fresh))
        if not compact:
            return res_full
        # Phase 6.8: Lightweight shell-hydration projection for #overview (trims ~19 KiB of unused finding bodies & trend arrays)
        return {
            "project_id": res_full.get("project_id"),
            "run_id": res_full.get("run_id"),
            "target": res_full.get("target"),
            "is_live_running": res_full.get("is_live_running"),
            "run_status": res_full.get("run_status"),
            "available_projects": res_full.get("available_projects"),
            "kpis": res_full.get("kpis"),
            "findings_status_counts": res_full.get("findings_status_counts"),
            "verification_states_8_counts": res_full.get("verification_states_8_counts"),
            "agent_health": res_full.get("agent_health"),
            "system_health": res_full.get("system_health"),
            "platform_inventory": res_full.get("platform_inventory"),
            "data_freshness": res_full.get("data_freshness"),
            "compact_projection": True,
        }

    @router.get("/api/ui/tokens-live")
    def api_tokens_live(time_range: str = "session", fresh: bool = False) -> dict[str, Any]:
        rng = time_range if time_range in ("session", "24h", "7d", "30d", "all") else "session"

        def _build() -> dict[str, Any]:
            tok = _fetch_router_json("/tokens", timeout=2.0)
            st = _fetch_router_json("/status", timeout=2.0)
            hist = _scan_historical_runs(bypass_cache=bool(fresh))
            router_online = tok is not None

            sess = (tok or {}).get("session") or {}
            life = (tok or {}).get("lifetime") or {}
            providers_raw = (tok or {}).get("providers") or {}
            models_raw = (tok or {}).get("models") or {}
            recent_raw = list((tok or {}).get("recent") or [])

            # Filter historical runs by range if requested
            now_dt = datetime.datetime.now(datetime.timezone.utc)
            cutoff_days = {"24h": 1, "7d": 7, "30d": 30}.get(rng)
            filt_runs = []
            for r in hist["runs"]:
                if cutoff_days is None:
                    filt_runs.append(r)
                else:
                    try:
                        s_iso = str(r.get("start_time") or "").replace("Z", "+00:00")
                        dt = datetime.datetime.fromisoformat(s_iso)
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=datetime.timezone.utc)
                        if (now_dt - dt).total_seconds() <= cutoff_days * 86400:
                            filt_runs.append(r)
                    except Exception:
                        pass

            # Build per-model metrics and latency percentiles from recent + queue
            latencies: list[float] = []
            recent_cleaned = []
            for item in recent_raw[-80:][::-1]:
                if not isinstance(item, dict):
                    continue
                ms = item.get("ms") or item.get("latency_ms") or item.get("duration_ms")
                if ms is not None:
                    try:
                        latencies.append(float(ms))
                    except Exception:
                        pass
                recent_cleaned.append({
                    "ts": item.get("ts") or item.get("timestamp") or "",
                    "model": _redact(item.get("model") or item.get("slot") or "—"),
                    "provider": str(item.get("provider") or "—"),
                    "prompt": int(item.get("prompt") or item.get("input_tokens") or 0),
                    "completion": int(item.get("completion") or item.get("output_tokens") or 0),
                    "cached": int(item.get("cached") or item.get("cached_tokens") or 0),
                    "ms": float(ms) if ms is not None else None,
                    "exact": bool(item.get("exact", True)),
                    "status": str(item.get("status") or "ok"),
                })

            queue_slots = list((st or {}).get("queue") or [])
            rate_limit_events = 0
            failed_calls = 0
            ok_calls_hist = 0
            for q in queue_slots:
                if not isinstance(q, dict):
                    continue
                h429 = q.get("historical_429")
                if h429 is None:
                    h429 = q.get("hist_429")
                if h429 is None:
                    h429 = 1 if (q.get("classifications_13") or {}).get("temporarily_rate_limited") else 0
                rate_limit_events += int(h429 or 0)
                hfail = q.get("historical_fail")
                if hfail is None:
                    hfail = q.get("hist_fail")
                failed_calls += int(hfail or 0)
                hok = q.get("historical_ok")
                if hok is None:
                    hok = q.get("hist_ok")
                ok_calls_hist += int(hok or 0)
                lms = q.get("last_ms")
                if lms and float(lms) > 0 and len(latencies) < 200:
                    latencies.append(float(lms))

            # Select active summary totals based on time_range
            hist_tot_tok = sum(int(r.get("input_tokens") or 0) + int(r.get("output_tokens") or 0) for r in hist["runs"])
            sess_calls = int(sess.get("calls") or 0)
            has_active_session_tokens = bool((int(sess.get("prompt") or 0) + int(sess.get("completion") or 0)) > 0 or sess_calls > 0)
            if rng == "session":
                in_t = int(sess.get("prompt") or 0)
                out_t = int(sess.get("completion") or 0)
                cac_t = int(sess.get("cached") or 0)
                req_t = sess_calls
                rsn_t = None  # Router /tokens does not expose reasoning_tokens separately
                rsn_note = "Not reported separately by router /tokens stream"
            else:
                in_t = sum(int(r.get("input_tokens") or 0) for r in filt_runs)
                out_t = sum(int(r.get("output_tokens") or 0) for r in filt_runs)
                cac_t = sum(int(r.get("cached_tokens") or 0) for r in filt_runs)
                req_t = sum(int(r.get("requests") or 0) for r in filt_runs)
                rsn_vals = [r["reasoning_tokens"] for r in filt_runs if r.get("reasoning_tokens") is not None]
                rsn_t = sum(rsn_vals) if rsn_vals else None
                rsn_note = f"Reported in {len(rsn_vals)}/{len(filt_runs)} runs" if rsn_vals else "Not reported in selected runs"

            uncached_t = max(0, in_t - cac_t)
            cache_pct = round(100.0 * cac_t / max(1, in_t), 1) if in_t else 0.0

            # Clearly distinguish Actual Metered ($0.00 on free-tier slots) vs Estimated Commercial Equivalent
            est_deepseek_flash = round((uncached_t * 0.15 + cac_t * 0.003 + out_t * 0.60) / 1e6, 4)
            est_deepseek_pro = round((uncached_t * 0.66 + cac_t * 0.022 + out_t * 1.98) / 1e6, 4)

            # Provider distribution (handles both list and dict payloads from router /tokens)
            provider_rows = []
            if isinstance(providers_raw, list):
                for pv in providers_raw:
                    if isinstance(pv, dict):
                        pr = int(pv.get("session_prompt") or pv.get("prompt") or 0)
                        cp = int(pv.get("session_completion") or pv.get("completion") or 0)
                        ca = int(pv.get("session_cached") or pv.get("cached") or 0)
                        tot = int(pv.get("session_total") or pv.get("total_tokens") or pv.get("total") or (pr + cp))
                        calls = int(pv.get("session_calls") or pv.get("total_calls") or pv.get("calls") or 0)
                        if tot > 0 or calls > 0:
                            provider_rows.append({
                                "provider": str(pv.get("provider") or "unknown"),
                                "calls": calls,
                                "prompt": pr,
                                "completion": cp,
                                "cached": ca,
                                "total": tot,
                                "ready_models": int(pv.get("ready_models") or 0),
                                "total_models": int(pv.get("total_models") or 0),
                                "tier": "free",
                            })
            elif isinstance(providers_raw, dict):
                for pname, pv in providers_raw.items():
                    if isinstance(pv, dict):
                        provider_rows.append({
                            "provider": pname,
                            "calls": int(pv.get("calls") or 0),
                            "prompt": int(pv.get("prompt") or 0),
                            "completion": int(pv.get("completion") or 0),
                            "cached": int(pv.get("cached") or 0),
                            "total": int(pv.get("total") or (int(pv.get("prompt") or 0) + int(pv.get("completion") or 0))),
                            "tier": "free",
                        })
            provider_rows.sort(key=lambda x: x["total"], reverse=True)

            # Model distribution (handles both list and dict payloads from router /tokens)
            model_rows = []
            if isinstance(models_raw, list):
                for mv in models_raw:
                    if isinstance(mv, dict):
                        pr = int(mv.get("prompt") or 0)
                        cp = int(mv.get("completion") or 0)
                        ca = int(mv.get("cached") or 0)
                        tot = int(mv.get("total") or (pr + cp))
                        calls = int(mv.get("calls") or 0)
                        if tot > 0 or calls > 0:
                            model_rows.append({
                                "model": str(mv.get("id") or mv.get("model") or "unknown"),
                                "provider": str(mv.get("provider") or "—"),
                                "state": str(mv.get("state") or "READY"),
                                "calls": calls,
                                "prompt": pr,
                                "completion": cp,
                                "cached": ca,
                                "total": tot,
                                "cache_pct": round(100.0 * ca / max(1, pr), 1) if pr else 0.0,
                                "last_ms": mv.get("last_ms"),
                                "tier": "free",
                            })
            elif isinstance(models_raw, dict):
                for mname, mv in models_raw.items():
                    if isinstance(mv, dict):
                        pr = int(mv.get("prompt") or 0)
                        cp = int(mv.get("completion") or 0)
                        ca = int(mv.get("cached") or 0)
                        model_rows.append({
                            "model": mname,
                            "calls": int(mv.get("calls") or 0),
                            "prompt": pr,
                            "completion": cp,
                            "cached": ca,
                            "total": int(mv.get("total") or (pr + cp)),
                            "cache_pct": round(100.0 * ca / max(1, pr), 1) if pr else 0.0,
                            "tier": "free",
                        })
            model_rows.sort(key=lambda x: x["total"], reverse=True)

            # Timeline buckets from historical runs
            timeline = []
            by_day = defaultdict(lambda: {"input": 0, "output": 0, "cached": 0, "requests": 0})
            for r in filt_runs:
                dk = r["day"]
                by_day[dk]["input"] += int(r.get("input_tokens") or 0)
                by_day[dk]["output"] += int(r.get("output_tokens") or 0)
                by_day[dk]["cached"] += int(r.get("cached_tokens") or 0)
                by_day[dk]["requests"] += int(r.get("requests") or 0)
            for dk in sorted(by_day.keys())[-14:]:
                timeline.append({"label": dk[5:], **by_day[dk]})

            rel = (st or {}).get("reliability_accounting") or {}
            if rng == "session":
                disp_succ_req = sess_calls
                disp_fail_req = 0 if not has_active_session_tokens else int(rel.get("provider_failed_attempts_cooldown") or failed_calls)
                disp_failovers = int((tok or {}).get("session_failovers") or (0 if not has_active_session_tokens else (tok or {}).get("total_failovers") or 0))
            else:
                disp_succ_req = int(rel.get("production_successful_completions") or req_t) if rng == "all" else req_t
                disp_fail_req = int(rel.get("provider_failed_attempts_cooldown") or failed_calls)
                disp_failovers = int((tok or {}).get("total_failovers") or 0)
            return {
                "generated_at": _utc_now_iso(),
                "time_range": rng,
                "router_online": router_online,
                "has_active_session_tokens": has_active_session_tokens,
                "historical_total_tokens": hist_tot_tok,
                "active_model": str((tok or {}).get("active_model") or ("Standby (0 configured API keys)" if router_online else "Offline")),
                "ready_models": int((tok or {}).get("ready_models") or 0),
                "total_models": int((tok or {}).get("total_models") or 0),
                "uptime_sec": int((tok or {}).get("uptime_sec") or 0),
                "summary": {
                    "total_requests": req_t,
                    "successful_requests": disp_succ_req,
                    "failed_requests": disp_fail_req,
                    "failovers": disp_failovers,
                    "session_requests": sess_calls,
                    "session_failovers": int((tok or {}).get("session_failovers") or 0),
                    "lifetime_successful_requests": int(rel.get("production_successful_completions") or life.get("calls") or ok_calls_hist),
                    "all_time_slot_historical_ok": ok_calls_hist,
                    "lifetime_failed_requests": int(rel.get("provider_failed_attempts_cooldown") or failed_calls),
                    "lifetime_failovers": int(rel.get("failover_chains_succeeded") or 0),
                    "lifetime_rate_limit_events": rate_limit_events,
                    "input_tokens": in_t,
                    "output_tokens": out_t,
                    "cached_tokens": cac_t,
                    "uncached_input_tokens": uncached_t,
                    "reasoning_tokens": rsn_t,
                    "reasoning_note": rsn_note,
                    "total_tokens": in_t + out_t,
                    "cache_hit_pct": cache_pct,
                    "actual_metered_cost_usd": 0.0,
                    "actual_metered_note": "Free/community router pool ($0.00 metered)",
                    "estimated_cost_v4_flash_usd": est_deepseek_flash,
                    "estimated_cost_v4_pro_usd": est_deepseek_pro,
                    "free_calls_pct": 100.0 if req_t else None,
                    "paid_calls_pct": 0.0 if req_t else None,
                    "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
                    "median_latency_ms": _compute_percentile(latencies, 50),
                    "p95_latency_ms": _compute_percentile(latencies, 95),
                    "rate_limit_events": rate_limit_events,
                },
                "session": sess,
                "lifetime": life,
                "timeline": timeline,
                "providers": provider_rows,
                "models": model_rows,
                "sessions": filt_runs[:25],
                "recent_requests": recent_cleaned[:40],
                "sources": ["{ROUTER_URL}/tokens", "{ROUTER_URL}/status", "strix_runs/*/run.json"],
            }

        return _cached(f"tokens_live:{rng}", 2.0, _build, bypass=bool(fresh))

    @router.get("/api/ui/router-status")
    def api_router_status(fresh: bool = False) -> dict[str, Any]:
        st = _fetch_router_json("/status", timeout=2.0)
        if st is None:
            return {"online": False, "error": "Model Router is unreachable", "generated_at": _utc_now_iso()}
        # Return sanitized view (zero credentials)
        return {
            "online": True,
            "generated_at": _utc_now_iso(),
            "active_model": st.get("active_model"),
            "last_profile": st.get("last_profile"),
            "total_requests": st.get("total_requests"),
            "total_failovers": st.get("total_failovers"),
            "total_retry_attempts": st.get("total_retry_attempts"),
            "state_summary": st.get("state_summary") or {},
            "availability_13_counts": st.get("availability_13_counts") or {},
            "availability_summary": st.get("availability_summary") or {},
            "quarantined_slots_count": st.get("quarantined_slots_count", 0),
            "quarantined_slots_detail": (st.get("quarantined_slots_detail") or [])[:40],
            "model_inventory": st.get("model_inventory") or {},
            "reliability_accounting": st.get("reliability_accounting") or {},
            "pentagi_runtime": st.get("pentagi_runtime") or {},
            "queue": (st.get("queue") or [])[:140],
        }

    @router.get("/api/ui/assessments")
    def api_assessments(fresh: bool = False) -> dict[str, Any]:
        projects = _collect_enterprise_projects_summary(bypass_cache=bool(fresh))
        hist = _scan_historical_runs(bypass_cache=bool(fresh))
        return {
            "generated_at": _utc_now_iso(),
            "projects_count": len(projects),
            "projects": projects,
            "native_runs_count": hist["total_runs"],
            "native_runs": hist["runs"][:60],
        }

    @router.get("/api/ui/evidence")
    def api_evidence(project_id: str = "") -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        ep_root = STRIX_HOME / "ctf_projects"
        pdir: Path | None = None
        if project_id and (ep_root / Path(project_id).name).is_dir():
            pdir = ep_root / Path(project_id).name
        elif resolve_store_fn is not None:
            try:
                st = resolve_store_fn(project_id, read_only=True)
                if st and getattr(st, "project_dir", None):
                    pdir = Path(st.project_dir)
            except Exception:
                pass
        if pdir and (pdir / "state.db").is_file():
            con = None
            try:
                con = sqlite3.connect(f"file:{pdir / 'state.db'}?mode=ro", uri=True)
                con.row_factory = sqlite3.Row
                tabs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "evidence_records" in tabs:
                    for row in con.execute("SELECT * FROM evidence_records ORDER BY rowid DESC LIMIT 100").fetchall():
                        d = dict(row)
                        ep_txt = str(d.get("endpoint") or d.get("target") or "")
                        tool_txt = str(d.get("tool_used") or "native")
                        meth_txt = str(d.get("http_method") or "").strip()
                        title_str = f"{meth_txt} {ep_txt}".strip() if ep_txt else (d.get("file_path") or d.get("finding_id") or "Evidence Record")
                        items.append({
                            "id": str(d.get("evidence_id") or "—"),
                            "type": str(d.get("validation_result") or d.get("phase_id") or "sealed_record"),
                            "title": _redact(title_str),
                            "hash": str(d.get("sha256") or "—")[:16],
                            "created_at": str(d.get("timestamp") or "—"),
                            "source": tool_txt,
                            "preview": _redact(
                                f"Evidence ID: {d.get('evidence_id')}\n"
                                f"Finding ID: {d.get('finding_id') or 'N/A'}\n"
                                f"Target: {d.get('target') or '—'}\n"
                                f"Endpoint: {meth_txt} {ep_txt}\n"
                                f"Tool: {tool_txt}\n"
                                f"Validation Result: {d.get('validation_result') or '—'}\n"
                                f"SHA-256: {d.get('sha256') or '—'}\n"
                                f"Artifact Path: {d.get('file_path') or '—'}"
                            ),
                        })
                elif "evidence" in tabs:
                    for row in con.execute("SELECT * FROM evidence ORDER BY rowid DESC LIMIT 100").fetchall():
                        d = dict(row)
                        items.append({
                            "id": str(d.get("evidence_id") or d.get("id") or "—"),
                            "type": str(d.get("evidence_type") or d.get("artifact_type") or "artifact"),
                            "title": _redact(d.get("title") or d.get("summary") or d.get("file_path") or "Evidence Record"),
                            "hash": str(d.get("sha256") or d.get("evidence_hash") or "—")[:16],
                            "created_at": str(d.get("created_at") or d.get("collected_at") or "—"),
                            "source": str(d.get("source") or d.get("agent_id") or "state.db"),
                            "preview": _redact(str(d.get("content") or d.get("summary") or ""))[:400],
                        })
            except Exception:
                pass
            finally:
                if con is not None:
                    try:
                        con.close()
                    except Exception:
                        pass
        if pdir and (pdir / "evidence").is_dir():
            for fp in sorted((pdir / "evidence").rglob("*"), key=lambda x: x.stat().st_mtime, reverse=True)[:50]:
                if fp.is_file():
                    items.append({
                        "id": fp.name,
                        "type": fp.suffix.lstrip(".") or "file",
                        "title": str(fp.relative_to(pdir)),
                        "hash": f"{fp.stat().st_size:,} B",
                        "created_at": datetime.datetime.fromtimestamp(fp.stat().st_mtime, datetime.timezone.utc).isoformat(),
                        "source": "filesystem",
                        "preview": _redact(fp.read_text(encoding="utf-8", errors="ignore")[:400]) if fp.suffix.lower() in (".txt", ".json", ".md", ".log", ".sarif") else "(binary artifact)",
                    })
        return {
            "generated_at": _utc_now_iso(),
            "project_id": pdir.name if pdir else project_id,
            "total": len(items),
            "items": items[:120],
        }

    @router.get("/api/validation-infrastructure")
    def api_validation_infrastructure() -> dict[str, Any]:
        from nexus.validation_integrations import inspect_validation_infrastructure

        return {
            "generated_at": _utc_now_iso(),
            **inspect_validation_infrastructure(),
        }

    def _resolve_ctf_session_for_project(project_id: str) -> tuple[str, Path | None]:
        """Resolve a project ID strictly to its bound Desktop CTF session directory (zero cross-session fallback)."""
        import sqlite3 as _sq_rep
        from ctf.session_documentation import CTFSessionDocumentationManager, sanitize_identifier, resolve_bound_session_for_run

        if os.environ.get("STRIX_TEST_MODE") == "1" and not os.environ.get("STRIX_CTF_DESKTOP_DIR"):
            return "", None
        pid_clean = str(project_id or "").strip()
        if not pid_clean:
            return "", None
        try:
            mgr = CTFSessionDocumentationManager()
        except Exception:
            return "", None

        # Strip NATIVE: / CTF: prefixes when matching session names or run bindings
        pid_bare = pid_clean
        if pid_clean.startswith("NATIVE:"):
            pid_bare = pid_clean.split("NATIVE:", 1)[1].strip()
        elif pid_clean.startswith("CTF:"):
            pid_bare = pid_clean.split("CTF:", 1)[1].strip()

        # 1. Direct session name match
        for cand_name in (pid_clean, pid_bare):
            if not cand_name:
                continue
            try:
                safe_p = sanitize_identifier(cand_name, kind="session")
                cand_dir = mgr.phase_root / safe_p
                if cand_dir.is_dir() and not cand_dir.is_symlink():
                    return safe_p, cand_dir
            except Exception:
                pass

        # 2. Binding lookup via ctf_session_bindings.json, resolve_bound_session_for_run & state.db
        bindings_path = STRIX_HOME / "run" / "ctf_session_bindings.json"
        bindings: dict[str, str] = {}
        if bindings_path.is_file() and not bindings_path.is_symlink():
            try:
                loaded = json.loads(bindings_path.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(loaded, dict):
                    bindings = {str(k): str(v) for k, v in loaded.items() if k and v}
            except Exception:
                bindings = {}

        for key_cand in (pid_clean, pid_bare):
            if key_cand and key_cand in bindings:
                sn = bindings[key_cand]
                sd = mgr.phase_root / sn
                if sd.is_dir() and not sd.is_symlink():
                    return sn, sd

        if pid_bare:
            try:
                resolved_sn = resolve_bound_session_for_run(pid_bare, strix_home=STRIX_HOME)
                if resolved_sn:
                    sd = mgr.phase_root / resolved_sn
                    if sd.is_dir() and not sd.is_symlink():
                        return resolved_sn, sd
            except Exception:
                pass

        proj_root = Path(os.environ.get("STRIX_PROJECTS_ROOT") or (STRIX_HOME / "ctf_projects"))
        proj_db = proj_root / Path(pid_bare or pid_clean).name / "state.db"
        if proj_db.is_file() and not proj_db.is_symlink():
            conn = None
            try:
                conn = _sq_rep.connect(f"file:{proj_db}?mode=ro", uri=True, timeout=2.0)
                for (nrn, nrd) in conn.execute(
                    "SELECT native_run_name, native_run_dir FROM assessment_runs ORDER BY rowid DESC"
                ):
                    rn_cand = str(nrn or "").strip() or (Path(str(nrd)).name if nrd else "")
                    if rn_cand and rn_cand in bindings:
                        sn = bindings[rn_cand]
                        sd = mgr.phase_root / sn
                        if sd.is_dir() and not sd.is_symlink():
                            return sn, sd
                    if rn_cand:
                        try:
                            resolved_sn = resolve_bound_session_for_run(rn_cand, strix_home=STRIX_HOME)
                            if resolved_sn:
                                sd = mgr.phase_root / resolved_sn
                                if sd.is_dir() and not sd.is_symlink():
                                    return resolved_sn, sd
                        except Exception:
                            pass
            except Exception:
                pass
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        return "", None

    def _enforce_ui_reports_rbac(authorization: str | None, permission: str, target_project: str = "") -> list[str] | None:
        from nexus.enterprise_p65.auth_guard import enforce_rbac
        from nexus.enterprise_p65.rbac_and_audit import EnterpriseRBACManager
        from nexus.doc_platform.lifecycle_engine import DocumentationLifecycleEngine, _default_doc_state_root

        root = _default_doc_state_root()
        eng = DocumentationLifecycleEngine(state_root=root)
        rbac_db = root.parent / "enterprise_rbac.db" if root.name == "doc_platform" else root / "doc_rbac.db"
        rbac = EnterpriseRBACManager(rbac_db, eng.audit_ledger)
        sess = enforce_rbac(
            authorization,
            permission,
            target_project=target_project,
            rbac_manager=rbac,
            invalid_token_status=403,
        )
        return list(sess["allowed_projects"]) if sess is not None else None

    def _has_symlink_component(root: Path, target: Path) -> bool:
        try:
            rel = target.relative_to(root)
        except ValueError:
            return True
        cur = root
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                return True
        return False

    @router.get("/api/ui/reports")
    def api_reports(project_id: str = "", authorization: str | None = Header(default=None)) -> dict[str, Any]:
        allowed = _enforce_ui_reports_rbac(authorization, "reports:read", target_project=project_id)
        if project_id and allowed is not None and "*" not in allowed and project_id not in allowed:
            raise HTTPException(status_code=403, detail="Project access forbidden")
        found: list[dict[str, Any]] = []
        allowed_ext = {".pdf", ".html", ".md", ".xlsx", ".sarif", ".json", ".csv"}
        seen: set[str] = set()
        pid_clean = str(project_id or "").strip()

        def _safe_mtime(p: Path) -> float:
            try:
                return p.stat().st_mtime
            except OSError:
                return 0.0

        # Priority 1: Strictly bound Desktop CTF Session (both grouped & flat layouts!)
        ctf_sname, ctf_sdir = _resolve_ctf_session_for_project(pid_clean)
        if ctf_sname and ctf_sdir is not None and ctf_sdir.is_dir():
            sdir_res = ctf_sdir.resolve()
            ordered_files: list[Path] = []
            for base_rel in (
                "01_Summary_Reports/Session_Summary.md",
                "01_Summary_Reports/Session_Report.html",
                "01_Summary_Reports/Session_Report.pdf",
                "Session_Summary.md",
                "Session_Report.html",
                "Session_Report.pdf",
                "evidence/Evidence_Manifest.json",
                "Evidence_Manifest.json",
            ):
                cand = ctf_sdir / base_rel
                if cand.is_file() and not _has_symlink_component(ctf_sdir, cand):
                    ordered_files.append(cand)
            # Grouped writeups
            wr_root = ctf_sdir / "02_Challenge_Writeups"
            if wr_root.is_dir() and not wr_root.is_symlink():
                for bucket in ("Solved_Verified", "Candidate_Flags", "Unsolved_Or_In_Progress"):
                    bdir = wr_root / bucket
                    if bdir.is_dir() and not bdir.is_symlink():
                        for fp in sorted(bdir.glob("*.md")):
                            if fp.is_file() and not fp.is_symlink():
                                ordered_files.append(fp)
            # Flat-layout challenge writeups (Challenge*.md, LAB-*.md)
            for pattern in ("Challenge*.md", "LAB-*.md"):
                for fp in sorted(ctf_sdir.glob(pattern)):
                    if fp.is_file() and not fp.is_symlink():
                        ordered_files.append(fp)
            for fp in ordered_files:
                try:
                    fp_res = fp.resolve()
                    if sdir_res not in fp_res.parents:
                        continue
                    st_f = fp.stat()
                    rel_to_sdir = str(fp.relative_to(ctf_sdir)).replace("\\", "/")
                    rel = f"ctf_session/{ctf_sname}/{rel_to_sdir}"
                except (OSError, ValueError):
                    continue
                if rel in seen:
                    continue
                seen.add(rel)
                found.append({
                    "name": fp.name,
                    "rel_path": rel,
                    "format": fp.suffix.lstrip(".").upper(),
                    "size_bytes": st_f.st_size,
                    "modified_at": datetime.datetime.fromtimestamp(st_f.st_mtime, datetime.timezone.utc).isoformat(),
                    "previewable": fp.suffix.lower() in (".md", ".html", ".pdf", ".json", ".csv", ".sarif"),
                    "source_group": "ctf_session",
                })

        # Priority 2: Scoped project deliverables ONLY (never dump evidence/ or cross-project global roots when project_id is set)
        search_entries: list[tuple[Path, bool]] = []
        proj_root = Path(os.environ.get("STRIX_PROJECTS_ROOT") or (STRIX_HOME / "ctf_projects"))
        if pid_clean:
            pid_bare = pid_clean.split("NATIVE:", 1)[1].strip() if pid_clean.startswith("NATIVE:") else (
                pid_clean.split("CTF:", 1)[1].strip() if pid_clean.startswith("CTF:") else pid_clean
            )
            ep = (STRIX_HOME / "strix_runs" / Path(pid_bare).name) if pid_clean.startswith("NATIVE:") else (proj_root / Path(pid_bare).name)
            if ep.is_dir() and not ep.is_symlink():
                if (ep / "reports").is_dir() and not (ep / "reports").is_symlink():
                    search_entries.append((ep / "reports", True))
                if (ep / "documentation").is_dir() and not (ep / "documentation").is_symlink():
                    search_entries.append((ep / "documentation", True))
                search_entries.append((ep, False))  # top-level deliverable files only (no evidence/ rglob!)
        elif allowed is None or "*" in allowed:
            for gdir in (STRIX_HOME / "reports", STRIX_HOME / "docs" / "reports", STRIX_HOME / "phase47_2_reports"):
                if gdir.is_dir() and not gdir.is_symlink():
                    search_entries.append((gdir, True))

        for root, recursive in search_entries:
            try:
                it = root.rglob("*") if recursive else root.iterdir()
                cands = [fp for fp in it if fp.is_file() and fp.suffix.lower() in allowed_ext and not _has_symlink_component(root, fp)]
                cands.sort(key=_safe_mtime, reverse=True)
                cands = cands[:500]
            except OSError:
                continue
            for fp in cands:
                try:
                    rel_to_root = fp.relative_to(root)
                    if any(part.startswith(".") for part in rel_to_root.parts):
                        continue
                    if "versions" in rel_to_root.parts or "evidence" in rel_to_root.parts:
                        continue
                    st_f = fp.stat()
                    rel = str(fp.relative_to(STRIX_HOME))
                except (OSError, ValueError):
                    continue
                if rel in seen:
                    continue
                seen.add(rel)
                found.append({
                    "name": fp.name,
                    "rel_path": rel,
                    "format": fp.suffix.lstrip(".").upper(),
                    "size_bytes": st_f.st_size,
                    "modified_at": datetime.datetime.fromtimestamp(st_f.st_mtime, datetime.timezone.utc).isoformat(),
                    "previewable": fp.suffix.lower() in (".md", ".html", ".pdf", ".json", ".csv", ".sarif"),
                    "source_group": "project_deliverable",
                })
        return {"generated_at": _utc_now_iso(), "total": len(found), "reports": found[:2000]}

    def _resolve_ui_report_target(rel_path: str, *, authorization: str | None = None) -> Path:
        if not rel_path or ".." in rel_path or rel_path.startswith("/") or "\\" in rel_path:
            raise HTTPException(status_code=400, detail="Invalid report path")
        if rel_path.startswith("ctf_session/"):
            from ctf.session_documentation import CTFSessionDocumentationManager, sanitize_identifier

            parts = rel_path.split("/", 2)
            if len(parts) != 3 or not parts[1] or not parts[2]:
                raise HTTPException(status_code=400, detail="Invalid ctf_session report path")
            _, sname, sub_rel = parts
            if sub_rel.startswith("/"):
                raise HTTPException(status_code=400, detail="Invalid ctf_session report path")
            try:
                safe_sname = sanitize_identifier(sname, kind="session")
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            allowed = _enforce_ui_reports_rbac(authorization, "reports:read", target_project=safe_sname)
            if allowed is not None and "*" not in allowed and safe_sname not in allowed:
                raise HTTPException(status_code=403, detail="Project access forbidden")
            mgr = CTFSessionDocumentationManager()
            sdir_raw = mgr.phase_root / safe_sname
            if sdir_raw.is_symlink():
                raise HTTPException(status_code=403, detail="Refusing symlink session directory")
            sdir = sdir_raw.resolve()
            if not sdir.is_dir():
                raise HTTPException(status_code=404, detail="CTF session not found")
            cand = sdir / sub_rel
            if _has_symlink_component(sdir_raw, cand):
                raise HTTPException(status_code=403, detail="Refusing symlink report path")
            target = cand.resolve()
            if sdir not in target.parents or not target.is_file():
                raise HTTPException(status_code=404, detail="Report file not found")
            return target
        allowed_prefixes = ("reports/", "docs/reports/", "phase47_2_reports/", "enterprise_projects/", "ctf_projects/", "strix_runs/")
        if not rel_path.startswith(allowed_prefixes):
            raise HTTPException(status_code=403, detail="Path outside permitted report directories")
        target_proj = ""
        parts = rel_path.split("/")
        if parts[0] in ("ctf_projects", "enterprise_projects") and len(parts) >= 2:
            target_proj = parts[1]
        elif parts[0] == "strix_runs" and len(parts) >= 2:
            target_proj = f"NATIVE:{parts[1]}"
        allowed = _enforce_ui_reports_rbac(authorization, "reports:read", target_project=target_proj)
        if allowed is not None and "*" not in allowed:
            if not target_proj or target_proj not in allowed:
                raise HTTPException(status_code=403, detail="Project access forbidden")
        cand = STRIX_HOME / rel_path
        if _has_symlink_component(STRIX_HOME, cand):
            raise HTTPException(status_code=403, detail="Refusing symlink report path")
        target = cand.resolve()
        strix_root_res = STRIX_HOME.resolve()
        if strix_root_res not in target.parents or not target.is_file():
            raise HTTPException(status_code=404, detail="Report file not found")
        return target

    @router.get("/api/ui/reports/preview")
    def api_report_preview(rel_path: str, authorization: str | None = Header(default=None)) -> dict[str, Any]:
        target = _resolve_ui_report_target(rel_path, authorization=authorization)
        sz = target.stat().st_size
        suf = target.suffix.lower()
        if suf == ".pdf":
            return {
                "rel_path": rel_path,
                "name": target.name,
                "format": "PDF",
                "size_bytes": sz,
                "content": "",
                "truncated": False,
                "inline_url": f"/api/ui/reports/download?rel_path={urllib.parse.quote(rel_path, safe='')}&inline=1",
            }
        max_preview = 262144
        raw_text = target.read_text(encoding="utf-8", errors="ignore")[:2_097_152]
        redacted_full = _redact(raw_text)
        txt = redacted_full[:max_preview]
        return {
            "rel_path": rel_path,
            "name": target.name,
            "format": suf.lstrip(".").upper(),
            "size_bytes": sz,
            "content": txt,
            "truncated": len(redacted_full) > max_preview or sz > max_preview,
        }

    @router.get("/api/ui/reports/download")
    def api_report_download(rel_path: str, inline: bool = False, authorization: str | None = Header(default=None)) -> Response:
        target = _resolve_ui_report_target(rel_path, authorization=authorization)
        try:
            from nexus.artex_p610.defensive_guards import sanitize_export_filename
            safe_name = sanitize_export_filename(target.name)
        except Exception:
            safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", target.name).strip("_") or "report"
        suf = target.suffix.lower()
        media_map = {
            ".pdf": "application/pdf",
            ".html": "text/html; charset=utf-8",
            ".md": "text/markdown; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".csv": "text/csv; charset=utf-8",
            ".sarif": "application/sarif+json; charset=utf-8",
            ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        }
        mime = media_map.get(suf, "application/octet-stream")
        disp = "inline" if inline else "attachment"
        headers = {
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
            "Content-Disposition": f'{disp}; filename="{safe_name}"',
        }
        if suf in (".md", ".html", ".json", ".csv", ".sarif"):
            raw_text = target.read_text(encoding="utf-8", errors="ignore")
            redacted = _redact(raw_text)
            return Response(content=redacted.encode("utf-8"), media_type=mime, headers=headers)
        return FileResponse(path=str(target), media_type=mime, headers=headers)

    @router.get("/api/ui/audit-logs")
    def api_audit_logs(limit: int = 120) -> dict[str, Any]:
        lim = max(10, min(300, int(limit)))
        entries: list[dict[str, Any]] = []
        for src_name, logp in (
            ("mcp_telemetry", STRIX_HOME / "logs" / "mcp_telemetry.jsonl"),
            ("otel_spans", STRIX_HOME / "logs" / "otel_spans.jsonl"),
        ):
            if not logp.is_file():
                continue
            try:
                # Read tail bytes efficiently without loading multi-MB logs
                with open(logp, "rb") as fh:
                    fh.seek(0, os.SEEK_END)
                    sz = fh.tell()
                    fh.seek(max(0, sz - 131072))
                    lines = fh.read().decode("utf-8", errors="ignore").splitlines()[-lim:]
                for ln in reversed(lines):
                    try:
                        o = json.loads(ln)
                    except Exception:
                        continue
                    entries.append({
                        "source": src_name,
                        "timestamp": str(o.get("timestamp") or o.get("ts") or o.get("start_time") or "—"),
                        "action": _redact(o.get("tool_name") or o.get("name") or o.get("event") or "event"),
                        "status": str(o.get("status") or ("ok" if not o.get("error") else "error")).lower(),
                        "duration_ms": o.get("duration_ms"),
                        "detail": _redact(o.get("error") or o.get("result_preview") or o.get("server") or (o.get("attributes") or {}).get("llm.model") or ""),
                    })
            except Exception:
                pass
        entries.sort(key=lambda x: x.get("timestamp") or "", reverse=True)
        return {"generated_at": _utc_now_iso(), "total": len(entries[:lim]), "entries": entries[:lim]}

    @router.post("/api/ui/verify-unverified")
    def api_verify_unverified(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """
        Execute exhaustive multi-possibility verification for unverified / inconclusive findings
        inside an explicitly authorized project directory (strictly bounded & scope-enforced).
        """
        from nexus.exhaustive_verifier import verify_unverified_findings_for_project
        from nexus.visual_brain_telemetry import _CTX_CACHE, _LIVE_PROJECTS_CACHE, _VB_CACHE_LOCK, _resolve_project_dir

        body = payload if isinstance(payload, dict) else {}
        req_pid = str(body.get("project_id") or "").strip()
        if req_pid and ("/" in req_pid or "\\" in req_pid or ".." in req_pid):
            raise HTTPException(status_code=400, detail="Invalid project_id")
        pdir = _resolve_project_dir(req_pid)
        if pdir is None or not pdir.is_dir():
            raise HTTPException(status_code=404, detail="Authorized project not found")

        raw_fids = body.get("finding_ids")
        if raw_fids is None and body.get("finding_id"):
            raw_fids = [str(body.get("finding_id"))]
        fids_list = [str(x).strip() for x in raw_fids if str(x).strip()] if isinstance(raw_fids, list) else None
        inc_flag = bool(body.get("include_inconclusive", True))
        try:
            max_f = max(1, min(60, int(body.get("max_findings", 25))))
        except Exception:
            max_f = 25

        res = verify_unverified_findings_for_project(
            pdir,
            run_id=str(body.get("run_id") or "").strip(),
            finding_ids=fids_list,
            include_inconclusive=inc_flag,
            max_findings=max_f,
        )
        with _CACHE_LOCK:
            _CACHE.clear()
        with _VB_CACHE_LOCK:
            _CTX_CACHE.clear()
            _LIVE_PROJECTS_CACHE.clear()
        return res

    return router
