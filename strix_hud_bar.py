#!/usr/bin/env python3
"""
Strix Embedded Live AI Telemetry Meter ($STRIX_CTF_HOME/strix_hud_bar.py)
100% exact per-scan & live router telemetry docked inside the Strix terminal:
- Exact per-scan Tokens IN / OUT / TOTAL, Cache %, and REQ directly from THIS scan's run.json
  (matches Strix's own sidebar counter identically across resumes & concurrent scans!)
- Exact live active model + parallel streaming count from the isolated CTF Router (:9192/tokens)
- Exact output speed (tok/s) & latency from exact provider-reported recent turns
- Unambiguous Pool Used % bar (USED [███░░░░░░░] 27% · 83/113 UP)
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import signal
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

from nexus.session_timer import (
    SessionStatus,
    SessionTimer,
    format_elapsed,
    is_interactive_tty,
)
try:
    from strix_paths import (
        RESERVED_ENTERPRISE_PORTS as _RESERVED_ENT_PORTS,
        get_router_url as _get_ctf_router_url,
        get_strix_home as _get_ctf_home,
        get_strix_runs_dir as _get_ctf_runs_dir,
    )
except Exception:  # pragma: no cover
    _RESERVED_ENT_PORTS = frozenset({9092, 9095, 9096})
    _get_ctf_router_url = None
    _get_ctf_home = None
    _get_ctf_runs_dir = None


def resolve_router_base_url() -> str:
    """Resolve the isolated STRIX CTF router base URL dynamically (never Enterprise :9092/:9095/:9096)."""
    raw = os.environ.get("STRIX_ROUTER_URL", "").strip()
    if raw:
        try:
            parsed = urllib.parse.urlparse(raw)
            if parsed.port not in _RESERVED_ENT_PORTS:
                return raw.rstrip("/")
        except Exception:
            if not any(f":{p}" in raw for p in _RESERVED_ENT_PORTS):
                return raw.rstrip("/")
    if _get_ctf_router_url is not None:
        try:
            return _get_ctf_router_url().rstrip("/")
        except Exception:
            pass
    for env_k in ("STRIX_CTF_ROUTER_PORT", "STRIX_ROUTER_PORT"):
        v = os.environ.get(env_k, "").strip()
        if v.isdigit() and int(v) not in _RESERVED_ENT_PORTS:
            return f"http://127.0.0.1:{int(v)}"
    return "http://127.0.0.1:9192"


def resolve_router_tokens_url() -> str:
    return resolve_router_base_url() + "/tokens"


URL = resolve_router_tokens_url()
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
GREEN = "\x1b[38;5;46m"
CYAN = "\x1b[38;5;51m"
YELLOW = "\x1b[38;5;226m"
RED = "\x1b[38;5;196m"
MAGENTA = "\x1b[38;5;213m"
WHITE = "\x1b[97m"
GRAY = "\x1b[38;5;244m"
DARK = "\x1b[38;5;238m"

SPARK = " ▁▂▃▄▅▆▇█"


def vis_len(s: str) -> int:
    return len(ANSI_RE.sub("", s))


def fmt_k(n: float | int) -> str:
    v = float(n or 0)
    if v >= 1_000_000_000:
        return f"{v / 1_000_000_000:.2f}B"
    if v >= 1_000_000:
        return f"{v / 1_000_000:.1f}M" if v >= 10_000_000 else f"{v / 1_000_000:.2f}M"
    if v >= 1_000:
        return f"{v / 1_000:.1f}K"
    return str(int(v))


def clean_model_name(m: str) -> str:
    if not m:
        return "auto/standby"
    parts = m.split("/")
    if len(parts) >= 3 and parts[0] == parts[1]:
        return f"{parts[0]}/{'/'.join(parts[2:])}"
    return m


def trunc(s: str, max_len: int) -> str:
    if max_len <= 1:
        return s[:max_len]
    if len(s) <= max_len:
        return s
    return s[: max_len - 1] + "…"


def bar(pct: float, width: int = 10, invert_color: bool = False) -> str:
    pct = max(0.0, min(100.0, pct))
    filled = int(round((pct / 100.0) * width))
    empty = width - filled
    if invert_color:
        col = GREEN if pct >= 50 else (YELLOW if pct >= 20 else GRAY)
    else:
        col = RED if pct >= 80 else (YELLOW if pct >= 50 else GREEN)
    return f"{DARK}[{RESET}{col}{'█' * filled}{DARK}{'░' * empty}]{RESET}"


def sparkline(vals: list, width: int = 10) -> str:
    if not vals:
        return DARK + ("▁" * width) + RESET
    data = [max(0, int(v or 0)) for v in vals[-width:]]
    if len(data) < width:
        data = [0] * (width - len(data)) + data
    mx = max(data) or 1
    out = []
    for v in data:
        idx = min(len(SPARK) - 1, int(round((v / mx) * (len(SPARK) - 1)))) if v > 0 else 1
        out.append(SPARK[idx])
    return CYAN + "".join(out) + RESET


def fit_row(content: str, inner_w: int) -> str:
    vl = vis_len(content)
    if vl == inner_w:
        return content
    if vl < inner_w:
        return content + (" " * (inner_w - vl))
    out = []
    seen = 0
    i = 0
    n = len(content)
    while i < n and seen < inner_w:
        if content[i] == "\x1b":
            m = ANSI_RE.match(content, i)
            if m:
                out.append(m.group(0))
                i = m.end()
                continue
        out.append(content[i])
        seen += 1
        i += 1
    out.append(RESET)
    return "".join(out)


_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _candidate_runs_dirs(primary_runs_dir: str) -> list[str]:
    """Return deduplicated candidate strix_runs dirs (skipping /.strix & strix-portable)."""
    cands: list[str] = []
    raw_list: list[str] = []
    if primary_runs_dir:
        raw_list.append(primary_runs_dir)
    if _get_ctf_runs_dir is not None:
        try:
            raw_list.append(str(_get_ctf_runs_dir()))
        except Exception:
            pass
    else:
        raw_list.append(os.path.join(_THIS_DIR, "strix_runs"))
    raw_list.append(os.path.join(os.getcwd(), "strix_runs"))
    seen: set[str] = set()
    for d in raw_list:
        norm = str(d or "").replace("\\", "/")
        if not norm or "/.strix" in norm or norm.endswith(".strix") or "strix-portable" in norm:
            continue
        try:
            rp = os.path.realpath(d)
        except OSError:
            rp = os.path.abspath(d)
        if rp not in seen:
            seen.add(rp)
            cands.append(rp)
    return cands


def fetch_router() -> dict | None:
    try:
        req = urllib.request.Request(resolve_router_tokens_url(), headers={"User-Agent": "strix-hud/2.0"})
        with _DIRECT_OPENER.open(req, timeout=1.2) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


def find_run_json(
    runs_dir: str,
    resume_run: str,
    domain_hint: str,
    started_after: float,
    *,
    live_started_after: float | None = None,
) -> str | None:
    cands = _candidate_runs_dirs(runs_dir)
    if resume_run:
        for d in cands:
            cand = os.path.join(d, resume_run, "run.json")
            if os.path.isfile(cand):
                return cand
    home_runs_rp = os.path.realpath(str(Path.home() / "strix_runs"))
    home_cutoff = live_started_after if live_started_after is not None else started_after
    candidates = []
    slug_hint = re.sub(r"[^a-z0-9]+", "-", (domain_hint or "").lower()).strip("-")
    for d in cands:
        if not os.path.isdir(d):
            continue
        is_home_runs = os.path.realpath(d) == home_runs_rp
        for p in glob.glob(os.path.join(d, "*", "run.json")):
            try:
                mt = os.path.getmtime(p)
            except OSError:
                continue
            # Never pick stale historical Enterprise runs from ~/strix_runs unless started live after HUD launch
            if is_home_runs and mt < home_cutoff - 5:
                continue
            run_name = os.path.basename(os.path.dirname(p)).lower()
            # Prefer runs updated since HUD started (or matching domain_hint)
            if slug_hint and slug_hint in run_name:
                if mt >= started_after - 30 or not resume_run:
                    candidates.append((2, mt, p))
            elif mt >= started_after - 5:
                candidates.append((1, mt, p))
    if not candidates:
        return None
    candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return candidates[0][2]


def read_run_usage(run_json_path: str | None) -> dict | None:
    if not run_json_path or not os.path.isfile(run_json_path):
        return None
    try:
        with open(run_json_path, "r", encoding="utf-8") as f:
            d = json.load(f)
        u = d.get("llm_usage")
        inp = 0
        out = 0
        tot = 0
        reqs = 0
        cached = 0
        if isinstance(u, dict):
            inp = int(u.get("input_tokens") or 0)
            out = int(u.get("output_tokens") or 0)
            tot = int(u.get("total_tokens") or (inp + out))
            reqs = int(u.get("requests") or 0)
            det = u.get("input_tokens_details")
            if isinstance(det, list):
                for item in det:
                    if isinstance(item, dict):
                        cached += int(item.get("cached_tokens") or 0)
            elif isinstance(det, dict):
                cached = int(det.get("cached_tokens") or 0)
        elif isinstance(u, list):
            for entry in u:
                if not isinstance(entry, dict):
                    continue
                inp += int(entry.get("input_tokens") or 0)
                out += int(entry.get("output_tokens") or 0)
                tot += int(entry.get("total_tokens") or 0)
                reqs += int(entry.get("requests") or 0)
                det = entry.get("input_tokens_details")
                if isinstance(det, list):
                    for item in det:
                        if isinstance(item, dict):
                            cached += int(item.get("cached_tokens") or 0)
                elif isinstance(det, dict):
                    cached += int(det.get("cached_tokens") or 0)
            if tot == 0:
                tot = inp + out
        return {
            "input": inp,
            "output": out,
            "total": tot,
            "cached": cached,
            "requests": reqs,
            "run_name": d.get("run_name") or os.path.basename(os.path.dirname(run_json_path)),
        }
    except Exception:
        return None


def compute_exact_speed(recent: list[dict]) -> tuple[float, int, bool]:
    """Return (avg_out_tok_per_sec, last_ms, is_exact) using exact provider-reported turns."""
    if not recent:
        return 0.0, 0, False
    exact_recs = [r for r in recent[-10:] if isinstance(r, dict) and r.get("exact") and int(r.get("ms") or 0) > 0]
    pool = exact_recs[-5:] if exact_recs else [r for r in recent[-5:] if isinstance(r, dict) and int(r.get("ms") or 0) > 0]
    if not pool:
        return 0.0, 0, False
    tot_out = sum(int(r.get("completion") or 0) for r in pool)
    tot_sec = sum(int(r.get("ms") or 0) for r in pool) / 1000.0
    tps = (tot_out / tot_sec) if tot_sec > 0 else 0.0
    last_ms = int(pool[-1].get("ms") or 0)
    return tps, last_ms, bool(exact_recs)


def _pid_is_os_stopped(pid: int) -> bool:
    try:
        st = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
        rp = st.rfind(")")
        if rp == -1:
            return False
        code = st[rp + 2 :].split()[0]
        return code in ("T", "t")
    except Exception:
        return False


def is_scan_paused(
    pause_file: str,
    *,
    run_json_path: str | None = None,
    meth_info: dict | None = None,
) -> bool:
    """
    Truthfully verify whether native execution is ACTUALLY paused.
    Auto-clears stale pause files when:
      - The scan/assessment has already reached a terminal state (completed/failed/stopped).
      - Recorded PIDs are no longer in OS stopped ('T') state (or have exited).
      - Legacy pause file has no stopped PIDs AND run.json kept advancing after pause_ts with operator_paused=False.
    Never conflates pause with EMERGENCY_STOP.
    """
    if not pause_file or not os.path.isfile(pause_file):
        return False
    try:
        raw = Path(pause_file).read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return False
    if "PAUSED" not in raw:
        return False

    # 1. If PIDs were recorded ("PAUSED <ts> <pid1,pid2>"), check OS kernel stopped state FIRST:
    # never delete pause_file while an interactive worker PID is actually SIGSTOPped (even after run completion).
    parts = raw.split()
    pause_ts = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    has_live_pid_entry = False
    if len(parts) >= 3 and parts[2]:
        pids = [int(x) for x in parts[2].split(",") if x.isdigit()]
        if pids:
            has_live_pid_entry = True
            if any(_pid_is_os_stopped(p) for p in pids):
                return True

    # 2. Terminal assessment / run.json -> stale pause file (no live T-stopped PIDs) must be cleared immediately
    overall = str((meth_info or {}).get("overall_assessment_status") or "").upper()
    if overall in ("COMPLETED_FULL", "COMPLETED_PARTIAL_COVERAGE", "FAILED", "INTERRUPTED", "EMERGENCY_STOPPED"):
        try:
            os.remove(pause_file)
        except OSError:
            pass
        return False

    run_status = ""
    run_mtime = 0.0
    operator_paused_flag: bool | None = None
    if run_json_path and os.path.isfile(run_json_path):
        try:
            run_mtime = os.path.getmtime(run_json_path)
            rj = json.loads(Path(run_json_path).read_text(encoding="utf-8", errors="ignore"))
            run_status = str(rj.get("status") or "").lower()
        except Exception:
            pass
        if run_status in ("completed", "failed", "stopped", "cancelled", "error"):
            try:
                os.remove(pause_file)
            except OSError:
                pass
            return False
        ag_p = Path(run_json_path).parent / ".state" / "agents.json"
        if ag_p.is_file():
            try:
                ag = json.loads(ag_p.read_text(encoding="utf-8", errors="ignore"))
                if "operator_paused" in ag:
                    operator_paused_flag = bool(ag.get("operator_paused"))
            except Exception:
                pass

    # 3. Recorded PIDs were all alive/running (not T-stopped) or exited -> clear stale file unless operator_paused=True
    if has_live_pid_entry:
        if operator_paused_flag is True:
            return True
        try:
            os.remove(pause_file)
        except OSError:
            pass
        return False

    # 3. Legacy pause file without PIDs: if native run kept advancing after pause_ts and operator_paused is False, clear stale file!
    if operator_paused_flag is False and pause_ts > 0 and run_mtime > (pause_ts + 5):
        try:
            os.remove(pause_file)
        except OSError:
            pass
        return False
    return True


def read_methodology_live(project_dir: str) -> dict | None:
    if not project_dir:
        return None
    p = Path(project_dir) / "methodology_live.json"
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def maybe_sync_live_telemetry(project_dir: str, run_json_path: str | None) -> None:
    """
    Crash-proof, non-intrusive live telemetry refresh so `methodology_live.json` NEVER goes
    stale when native `strix.real` updates `run.json`, `.state/agents.json`, `coverage.json`,
    or `vulnerabilities.json`. Never raises or terminates any process.
    """
    if not project_dir or not run_json_path or not os.path.isfile(run_json_path):
        return
    try:
        rdir = Path(run_json_path).parent
        live_p = Path(project_dir) / "methodology_live.json"
        live_mt = live_p.stat().st_mtime if live_p.is_file() else 0.0
        newest_mt = 0.0
        for cand in (
            rdir / "run.json",
            rdir / ".state" / "agents.json",
            rdir / "coverage.json",
            rdir / "vulnerabilities.json",
        ):
            if cand.is_file():
                newest_mt = max(newest_mt, cand.stat().st_mtime)
        if newest_mt <= live_mt and live_mt > 0.0:
            return
        strix_home = str(_get_ctf_home()) if _get_ctf_home is not None else _THIS_DIR
        if strix_home not in sys.path:
            sys.path.insert(0, strix_home)
        from enterprise.state import AssessmentStateStore
        from nexus.native_bridge import sync_native_run_telemetry

        store = AssessmentStateStore(Path(project_dir))
        active_rid = store.get_active_run_id() if hasattr(store, "get_active_run_id") else ""
        tel = sync_native_run_telemetry(store, rdir, run_id=active_rid, is_resume=True) or {}
        # FIX 5: When native run reaches a terminal state while interactive TUI remains open,
        # trigger idempotent background post-run ingestion once so current-run SQLite findings,
        # SHA-256 evidence, and run-scoped reports update immediately (never showing prior-run reports!).
        rstat = str(tel.get("run_status") or "").lower()
        if rstat in ("completed", "failed", "stopped", "cancelled") and active_rid and not (Path(project_dir) / "EMERGENCY_STOP").is_file():
            r_ws = Path(project_dir) / "runs" / active_rid
            marker = r_ws / "post_ingestion_state.json"
            lock_f = r_ws / ".post_ingest.lock"
            if r_ws.is_dir() and not marker.is_file() and not lock_f.is_file():
                try:
                    lock_f.write_text(str(os.getpid()), encoding="utf-8")
                    import subprocess as _sp
                    pid_name = Path(project_dir).name
                    post_env = dict(os.environ)
                    post_env["STRIX_OFFLINE_POST"] = "1"
                    _sp.Popen(
                        [
                            sys.executable,
                            os.path.join(strix_home, "nexus/universal_hook.py"),
                            "post",
                            "--project-id", pid_name,
                            "--run-id", active_rid,
                            "--runs-dir", str(rdir.parent),
                            "--resume-run", rdir.name,
                        ],
                        env=post_env,
                        stdin=_sp.DEVNULL,
                        stdout=_sp.DEVNULL,
                        stderr=_sp.DEVNULL,
                        start_new_session=True,
                    )
                except Exception:
                    try:
                        lock_f.unlink(missing_ok=True)
                    except OSError:
                        pass
    except Exception:
        return


def render_hud(
    data: dict | None,
    run_usage: dict | None,
    cols: int,
    paused: bool = False,
    meth_info: dict | None = None,
    session_timer: SessionTimer | None = None,
    final: bool = False,
) -> list[str]:
    cols = max(60, cols)
    inner_w = cols - 2
    sep = f" {DARK}│{RESET} "
    bcol = YELLOW if paused else GREEN
    timer = session_timer if session_timer is not None else SessionTimer()
    if not timer.finished:
        timer.set_paused(paused)

    settings_btn = f"\x1b[48;5;197m\x1b[38;5;231m{BOLD} ⚙ F2 SETTINGS {RESET}"
    if not data:
        top_inner = f"─{RESET} {BOLD}{WHITE}STRIX AI METER{RESET} {RED}● ROUTER OFFLINE{RESET} "
        hint_off = f" {settings_btn} "
        max_top = max(1, inner_w - vis_len(hint_off))
        if vis_len(top_inner) > max_top:
            top_inner = fit_row(top_inner, max_top)
        rem = max(0, inner_w - vis_len(top_inner) - vis_len(hint_off))
        row0 = f"{bcol}╭{top_inner}{bcol}{'─' * rem}{RESET}{hint_off}{bcol}╮{RESET}"
        router_disp = resolve_router_base_url().replace("http://", "").replace("https://", "")
        row1 = f"{bcol}│{RESET}" + fit_row(f" {RED}Waiting for strix-ctf router on {router_disp} ...{RESET}", inner_w) + f"{bcol}│{RESET}"
        row2 = f"{bcol}│{RESET}" + fit_row(f" {GRAY}Check: sctf ui  (or ./start_strix_ctf.sh)  ·  Press F2 or click SETTINGS{RESET}", inner_w) + f"{bcol}│{RESET}"
        row3 = timer.format_hud_footer_row(inner_w, bcol, final=final)
        return [row0, row1, row2, row3]

    sess = data.get("session") or {}
    live = data.get("live") or {}
    recent = data.get("recent") or []
    last_rec = recent[-1] if recent else {}

    in_flight = live.get("in_flight") or []
    in_flight_n = int(live.get("in_flight_count") or len(in_flight) or 0)

    if in_flight:
        cur_model = clean_model_name(str(in_flight[-1].get("model") or data.get("active_model") or ""))
        extra_n = len(in_flight) - 1
    else:
        cur_model = clean_model_name(str(last_rec.get("model") or data.get("active_model") or "auto"))
        extra_n = 0

    # Use EXACT per-scan run.json totals when available (matches Strix's sidebar 1:1!)
    if run_usage and run_usage["total"] > 0:
        tok_in = run_usage["input"]
        tok_out = run_usage["output"]
        tok_tot = run_usage["total"]
        tok_cached = run_usage["cached"]
        reqs = run_usage["requests"]
        src_tag = f"{GREEN}EXACT{RESET}"
    else:
        tok_in = int(sess.get("prompt") or 0)
        tok_out = int(sess.get("completion") or 0)
        tok_tot = int(sess.get("total") or (tok_in + tok_out))
        tok_cached = int(sess.get("cached") or 0)
        reqs = int(sess.get("calls") or 0)
        ex_c = int(sess.get("exact_calls") or 0)
        est_c = int(sess.get("est_calls") or 0)
        src_tag = f"{GREEN}EXACT{RESET}" if (ex_c > 0 and est_c == 0) else f"{CYAN}LIVE{RESET}"

    cache_pct = (100.0 * tok_cached / tok_in) if tok_in > 0 else 0.0

    # Exact output tok/s & latency computed strictly from completed provider-reported turns,
    # falling back to live 10s streaming output throughput during long initial streams
    out_tps, last_ms, _ = compute_exact_speed(recent)
    if out_tps == 0.0:
        live_out_tps = float(live.get("out_tok_per_sec_10s") or 0.0)
        if live_out_tps > 0.0:
            out_tps = live_out_tps
    rpm = int(live.get("req_per_min") or 0)

    ready_m = int(data.get("ready_models") or 0)
    total_m = max(1, int(data.get("total_models") or 1))
    cool_m = max(0, total_m - ready_m)
    pool_used_pct = 100.0 * cool_m / total_m

    failovers = int(data.get("total_failovers") or 0)
    spark = sparkline(live.get("sparkline_2s") or [], width=12 if cols >= 115 else 8)

    # Row 0: Top border with permanent neon SETTINGS [F2] button + Pause/Resume [F9] hint
    if paused:
        badge = f"{BOLD}{YELLOW}⏸ PAUSED{RESET}"
        hint = f" {settings_btn} {BOLD}{YELLOW}[F9 RESUME]{RESET} "
    else:
        badge = f"{GREEN}● {in_flight_n} ACTIVE{RESET}" if in_flight_n > 0 else f"{CYAN}○ IDLE{RESET}"
        hint = f" {settings_btn} {DIM}[F9 PAUSE]{RESET} "
    meth_seg = ""
    if meth_info and int(meth_info.get("selected_count") or 0) > 0:
        c14 = meth_info.get("counters_14") or {}
        mc = meth_info.get("counts") or {}
        m_exec = int(c14.get("executed") if "executed" in c14 else (mc.get("completed") or 0))
        m_sel = int(c14.get("selected") or meth_info.get("selected_count") or 0)
        m_run_n = int(c14.get("running") if "running" in c14 else (mc.get("running") or 0))
        m_conf = int(c14.get("confirmed") or 0)
        m_blk = int(c14.get("blocked") or 0)
        m_fail = int(c14.get("failed") or 0)
        overall_st = str(meth_info.get("overall_assessment_status") or meth_info.get("run_status") or "").upper()
        st_tag = (
            f"{GREEN}DONE{RESET}" if overall_st == "COMPLETED_FULL"
            else (f"{YELLOW}PARTIAL{RESET}" if overall_st == "COMPLETED_PARTIAL_COVERAGE"
            else (f"{RED}STOP{RESET}" if overall_st == "INTERRUPTED"
            else (f"{RED}FAIL{RESET}" if overall_st in ("FAILED", "EMERGENCY_STOPPED")
            else (f"{CYAN}VAL{RESET}" if overall_st == "COMPLETING_VALIDATION" else f"{MAGENTA}RUN:{m_run_n}{RESET}"))))
        )
        m_run = meth_info.get("running_labels") or []
        run_tag = f" ▶{trunc(m_run[0], 12)}" if (m_run_n > 0 and m_run) else ""
        fail_tag = f" {RED}F:{m_fail}{RESET}" if m_fail > 0 else ""
        meth_seg = (
            f" {DARK}─{RESET} {st_tag}"
            f" {GREEN}EXEC:{m_exec}/{m_sel}{RESET}"
            f" {CYAN}CONF:{m_conf}{RESET}"
            f" {YELLOW}BLK:{m_blk}{RESET}{fail_tag}{CYAN}{run_tag}{RESET}"
        )
    title_block = f" {BOLD}{WHITE}STRIX AI METER{RESET} {DARK}─{RESET} {src_tag} {DARK}─{RESET} {badge}{meth_seg} {DARK}─{RESET} {spark} "
    avail_fill = inner_w - 1 - vis_len(title_block) - vis_len(hint) - 1
    if avail_fill >= 1:
        row0 = f"{bcol}╭─{RESET}{title_block}{bcol}{'─' * avail_fill}{RESET}{hint}{bcol}─╮{RESET}"
    else:
        compact_hint = f" {settings_btn} "
        max_title = max(1, inner_w - 1 - vis_len(compact_hint))
        tb_fit = title_block if vis_len(title_block) <= max_title else fit_row(title_block, max_title)
        fill_n = max(0, inner_w - 1 - vis_len(tb_fit) - vis_len(compact_hint))
        row0 = f"{bcol}╭─{RESET}{tb_fit}{bcol}{'─' * fill_n}{RESET}{compact_hint}{bcol}╮{RESET}"

    # Responsive 3-column exact alignment
    bar_w = 10 if cols >= 120 else 7
    pool_bar = bar(pool_used_pct, width=bar_w, invert_color=False)
    r1_right = f"{GRAY}USED{RESET} {pool_bar} {BOLD}{WHITE}{pool_used_pct:3.0f}%{RESET} {DIM}({ready_m}/{total_m} UP){RESET}"
    r2_right = f"{GRAY}REQ{RESET} {WHITE}{reqs}{RESET} {DARK}·{RESET} {CYAN}{rpm}/m{RESET} {DARK}·{RESET} {GRAY}FO{RESET} {YELLOW}{failovers}{RESET}"

    lat_str = f"{last_ms / 1000.0:.1f}s" if last_ms >= 1000 else f"{last_ms}ms"
    cache_bar = bar(cache_pct, width=bar_w, invert_color=True)
    r1_mid = f"{GRAY}SPD{RESET} {BOLD}{CYAN}{out_tps:5.1f} tok/s{RESET} {DARK}·{RESET} {WHITE}{lat_str:>5s}{RESET}"
    r2_mid = f"{GRAY}CACH{RESET} {cache_bar} {BOLD}{GREEN}{cache_pct:4.1f}%{RESET}"

    mid_w = max(vis_len(r1_mid), vis_len(r2_mid))
    right_w = max(vis_len(r1_right), vis_len(r2_right))
    left_w = max(20, inner_w - 2 - 6 - mid_w - right_w)

    extra_tag = f" {MAGENTA}(+{extra_n}){RESET}" if extra_n > 0 else ""
    model_budget = max(10, left_w - 6 - vis_len(extra_tag))
    r1_left = f"{GRAY}MODEL{RESET} {BOLD}{WHITE}{trunc(cur_model, model_budget)}{RESET}{extra_tag}"
    r2_left_full = (
        f"{GRAY}TOK{RESET} "
        f"{GREEN}IN{RESET} {BOLD}{WHITE}{fmt_k(tok_in)}{RESET} {DARK}·{RESET} "
        f"{CYAN}OUT{RESET} {BOLD}{WHITE}{fmt_k(tok_out)}{RESET} {DARK}·{RESET} "
        f"{GRAY}TOT{RESET} {WHITE}{fmt_k(tok_tot)}{RESET}"
    )
    r2_left_short = (
        f"{GRAY}TOK{RESET} "
        f"{GREEN}IN{RESET} {BOLD}{WHITE}{fmt_k(tok_in)}{RESET} {DARK}·{RESET} "
        f"{CYAN}OUT{RESET} {BOLD}{WHITE}{fmt_k(tok_out)}{RESET}"
    )
    r2_left = r2_left_full if vis_len(r2_left_full) <= left_w else r2_left_short

    line1 = f" {fit_row(r1_left, left_w)}{sep}{fit_row(r1_mid, mid_w)}{sep}{fit_row(r1_right, right_w)} "
    line2 = f" {fit_row(r2_left, left_w)}{sep}{fit_row(r2_mid, mid_w)}{sep}{fit_row(r2_right, right_w)} "

    row1 = f"{bcol}│{RESET}{fit_row(line1, inner_w)}{bcol}│{RESET}"
    row2 = f"{bcol}│{RESET}{fit_row(line2, inner_w)}{bcol}│{RESET}"
    row3 = timer.format_hud_footer_row(inner_w, bcol, final=final)
    return [row0, row1, row2, row3]


def _resolve_terminal_status(name: str | None) -> str:
    mapping = {
        "completed": SessionStatus.COMPLETED,
        "cancelled": SessionStatus.CANCELLED,
        "interrupted": SessionStatus.INTERRUPTED,
        "error": SessionStatus.ERROR,
    }
    return mapping.get((name or "").strip().lower(), SessionStatus.COMPLETED)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true", help="Render once and exit")
    ap.add_argument("--cols", type=int, default=0, help="Override column width")
    ap.add_argument("--interval", type=float, default=1.0, help="Refresh interval seconds (default 1.0s)")
    ap.add_argument("--runs-dir", default=os.environ.get("STRIX_HUD_RUNS_DIR", ""), help="Path to strix_runs dir")
    ap.add_argument("--resume-run", default=os.environ.get("STRIX_HUD_RESUME_RUN", ""), help="Exact run folder name")
    ap.add_argument("--domain", default=os.environ.get("STRIX_HUD_DOMAIN", ""), help="Target domain hint")
    ap.add_argument("--pause-file", default=os.environ.get("STRIX_HUD_PAUSE_FILE", ""), help="Pause state file path")
    ap.add_argument("--project-dir", default=os.environ.get("STRIX_HUD_PROJECT_DIR", ""), help="Active Nexus project dir for methodology progress")
    ap.add_argument("--session-file", default=os.environ.get("STRIX_INTERACTIVE_SESSION_FILE", ""), help="Interactive TUI session JSON pointer")
    ap.add_argument("--plain", action="store_true", help="Force ANSI-free plain-text output (auto-enabled on non-TTY)")
    ap.add_argument("--elapsed-seconds", type=float, default=0.0, help="Optional initial elapsed seconds offset (for testing/resume)")
    ap.add_argument("--final-status", default="", help="Optional terminal status for --once summary (completed|cancelled|interrupted|error)")
    ap.add_argument("--max-ticks", type=int, default=0, help="Optional bounded tick count (0 = run until signal)")
    ap.add_argument("--summary-on-exit", action="store_true", help="Emit clean final plain-text runtime line on termination")
    args = ap.parse_args()

    interval = max(0.1, float(args.interval))
    timer = SessionTimer(initial_offset_sec=max(0.0, float(args.elapsed_seconds)))
    interactive = is_interactive_tty(sys.stdout, os.environ, force_plain=args.plain)

    def _resolve_live_session() -> tuple[str, str, str]:
        pdir = args.project_dir
        dom = args.domain
        nrd = ""
        sf = args.session_file
        if sf and os.path.isfile(sf):
            try:
                with open(sf, "r", encoding="utf-8", errors="ignore") as fh:
                    sd = json.load(fh)
                if isinstance(sd, dict):
                    pdir = str(sd.get("project_dir") or pdir or "")
                    dom = str(sd.get("ctf_session_name") or sd.get("desktop_domain") or dom or "")
                    nrd = str(sd.get("native_run_dir") or "")
            except Exception:
                pass
        return pdir, dom, nrd

    started_at = time.time()
    runs_dir = args.runs_dir or os.path.join(os.getcwd(), "strix_runs")

    if args.once:
        eff_pdir, eff_dom, eff_nrd = _resolve_live_session()
        rp = (
            os.path.join(eff_nrd, "run.json")
            if (eff_nrd and os.path.isfile(os.path.join(eff_nrd, "run.json")))
            else find_run_json(runs_dir, args.resume_run, eff_dom, started_at - 86400, live_started_after=started_at)
        )
        maybe_sync_live_telemetry(eff_pdir, rp)
        mi = read_methodology_live(eff_pdir)
        paused_now = is_scan_paused(args.pause_file, run_json_path=rp, meth_info=mi)
        is_final = bool(args.final_status)
        if is_final:
            timer.finish(_resolve_terminal_status(args.final_status))
        else:
            timer.set_paused(paused_now)
        if args.plain or (not interactive and args.cols <= 0):
            print(timer.format_plain_line(final=is_final))
            return
        cols = args.cols or shutil.get_terminal_size((130, 4)).columns
        for line in render_hud(
            fetch_router(),
            read_run_usage(rp),
            cols,
            paused=paused_now,
            meth_info=mi,
            session_timer=timer,
            final=is_final,
        ):
            print(line)
        return

    running = True
    exit_status = SessionStatus.COMPLETED
    resized = False

    def _stop(signum, _frame):
        nonlocal running, exit_status
        running = False
        if signum in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGHUP", -1)):
            exit_status = SessionStatus.INTERRUPTED

    def _on_resize(_signum, _frame):
        nonlocal resized
        resized = True

    orig_int = signal.signal(signal.SIGINT, _stop)
    orig_term = signal.signal(signal.SIGTERM, _stop)
    orig_hup = signal.signal(signal.SIGHUP, _stop) if hasattr(signal, "SIGHUP") else None
    orig_winch = signal.signal(signal.SIGWINCH, _on_resize) if hasattr(signal, "SIGWINCH") else None

    if interactive:
        sys.stdout.write("\x1b[?25l\x1b[?7l")
        sys.stdout.flush()

    cached_run_path: str | None = None
    eff_pdir = args.project_dir
    last_scan_mono = -10.0
    last_sync_mono = -10.0
    last_router_mono = -10.0
    cached_router: dict | None = None
    cached_usage: dict | None = None
    cached_mi: dict | None = None
    last_frame = ""
    ticks = 0
    next_tick = time.monotonic()

    try:
        while running:
            now_mono = time.monotonic()
            if not cached_run_path or (now_mono - last_scan_mono) >= 2.5:
                eff_pdir, eff_dom, eff_nrd = _resolve_live_session()
                if eff_nrd and os.path.isfile(os.path.join(eff_nrd, "run.json")):
                    cached_run_path = os.path.join(eff_nrd, "run.json")
                else:
                    cached_run_path = find_run_json(runs_dir, args.resume_run, eff_dom, started_at)
                last_scan_mono = now_mono
            if cached_run_path and (now_mono - last_sync_mono) >= 4.0:
                maybe_sync_live_telemetry(eff_pdir, cached_run_path)
                last_sync_mono = now_mono
            if (now_mono - last_router_mono) >= 0.95 or cached_router is None:
                cached_router = fetch_router()
                cached_usage = read_run_usage(cached_run_path)
                cached_mi = read_methodology_live(eff_pdir)
                last_router_mono = now_mono

            paused_now = is_scan_paused(args.pause_file, run_json_path=cached_run_path, meth_info=cached_mi)
            timer.set_paused(paused_now)

            if interactive:
                cols = args.cols or shutil.get_terminal_size((130, 4)).columns
                rows = render_hud(
                    cached_router,
                    cached_usage,
                    cols,
                    paused=paused_now,
                    meth_info=cached_mi,
                    session_timer=timer,
                )
                frame = "\x1b[H" + "\r\n".join(rows)
                if frame != last_frame or resized:
                    sys.stdout.write(frame)
                    sys.stdout.flush()
                    last_frame = frame
                    resized = False
            else:
                plain_line = timer.format_plain_line(final=False)
                if plain_line != last_frame:
                    sys.stdout.write(plain_line + "\n")
                    sys.stdout.flush()
                    last_frame = plain_line

            ticks += 1
            if args.max_ticks > 0 and ticks >= args.max_ticks:
                break

            next_tick += interval
            sleep_sec = next_tick - time.monotonic()
            if sleep_sec > 0.0:
                # Sleep in short wakeable slices (<=0.2s) so SIGINT/SIGTERM/SIGWINCH respond immediately
                deadline = time.monotonic() + sleep_sec
                while running and not resized:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        break
                    time.sleep(min(0.2, rem))
            else:
                # Catch up cleanly without burst-looping if host suspended
                next_tick = time.monotonic()
    except KeyboardInterrupt:
        exit_status = SessionStatus.INTERRUPTED
    except Exception:
        exit_status = SessionStatus.ERROR
        raise
    finally:
        timer.finish(exit_status)
        try:
            if interactive:
                cols = args.cols or shutil.get_terminal_size((130, 4)).columns
                final_rows = render_hud(
                    cached_router,
                    cached_usage,
                    cols,
                    paused=False,
                    meth_info=cached_mi,
                    session_timer=timer,
                    final=True,
                )
                sys.stdout.write("\x1b[H" + "\r\n".join(final_rows) + "\x1b[?7h\x1b[?25h" + RESET)
                if args.summary_on_exit:
                    sys.stdout.write("\r\n" + timer.format_plain_line(final=True) + "\r\n")
                sys.stdout.flush()
            else:
                sys.stdout.write(timer.format_plain_line(final=True) + "\n")
                sys.stdout.flush()
        except Exception:
            pass
        signal.signal(signal.SIGINT, orig_int)
        signal.signal(signal.SIGTERM, orig_term)
        if orig_hup is not None and hasattr(signal, "SIGHUP"):
            signal.signal(signal.SIGHUP, orig_hup)
        if orig_winch is not None and hasattr(signal, "SIGWINCH"):
            signal.signal(signal.SIGWINCH, orig_winch)


if __name__ == "__main__":
    main()
