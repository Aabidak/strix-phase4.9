#!/usr/bin/env python3
"""
STRIX Interactive Grouped Resume Browser (`$STRIX_CTF_HOME/nexus/resume_picker.py`).

Discovers historical and live STRIX runs across workspace, home, `~/.strix`, and portable
directories, enriches them with checkpoint/finding/LLM/Nexus/Desktop metadata, groups them by
Target, Root Domain, or Category, and renders a Cyberpunk `curses` picker on `/dev/tty`
so operators can run `strix --resume` -> see last run -> browse groups -> choose -> press Enter to go.
"""

from __future__ import annotations

import argparse
import curses
import datetime
import json
import os
import re
import sqlite3
import sys
import urllib.parse
from collections import defaultdict
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_HOME) not in sys.path:
    sys.path.insert(0, str(STRIX_HOME))

GROUP_MODES: tuple[str, ...] = ("target", "domain", "category")
GROUP_MODE_LABELS: dict[str, str] = {
    "target": "Target",
    "domain": "Root Domain",
    "category": "Category",
}

CATEGORIES: tuple[dict[str, str], ...] = (
    {"key": "all", "label": "ALL", "hotkey": "1"},
    {"key": "resumable", "label": "RESUMABLE", "hotkey": "2"},
    {"key": "web", "label": "WEB/API", "hotkey": "3"},
    {"key": "mobile", "label": "MOBILE", "hotkey": "4"},
    {"key": "ctf", "label": "CTF", "hotkey": "5"},
    {"key": "misc", "label": "MISC", "hotkey": "6"},
)

_SECOND_LEVEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "co.in", "org.in", "net.in", "gov.in", "ac.in",
    "com.au", "net.au", "org.au",
    "com.br", "com.sg", "com.sa", "co.jp", "ne.jp", "co.za",
}

_MOBILE_HINT_RE = re.compile(
    r"(?:^|[/._-])(mobile|android|ios|apk|ipa|masvs|frida|naqelmobile|naqelhrms|efullfillment)(?:$|[/._-])",
    re.I,
)
_CTF_HINT_RE = re.compile(r"(?:^|[/._-])(ctf|playctf|pwn|flag|chal|challenge|hackthebox|picoctf)(?:$|[/._-])", re.I)


def discover_run_roots(
    extra_roots: list[str | Path] | None = None,
    *,
    include_defaults: bool = True,
) -> list[Path]:
    """Return ordered deduplicated `strix_runs` directories present on disk."""
    candidates: list[Path] = []
    for item in extra_roots or []:
        if item:
            candidates.append(Path(item).expanduser())
    if include_defaults:
        candidates.extend([
            Path.cwd() / "strix_runs",
            (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "strix_runs"),
            STRIX_HOME / "strix_runs",
            Path.home() / "strix-portable" / "strix_runs",
        ])
    seen: set[str] = set()
    roots: list[Path] = []
    for cand in candidates:
        try:
            res = str(cand.resolve())
        except Exception:
            res = str(cand)
        if res in seen or not cand.is_dir():
            continue
        seen.add(res)
        roots.append(cand)
    return roots


def detect_live_strix_processes() -> dict[str, Any]:
    """Read `/proc` safely to map active `strix.real` PIDs to run names, targets, and cwds."""
    by_run_name: dict[str, list[int]] = defaultdict(list)
    by_target: dict[str, list[int]] = defaultdict(list)
    by_cwd: dict[str, list[int]] = defaultdict(list)

    proc_dir = Path("/proc")
    if not proc_dir.is_dir():
        return {"by_run_name": {}, "by_target": {}, "by_cwd": {}}

    for entry in proc_dir.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            raw = (entry / "cmdline").read_bytes()
            if not raw:
                continue
            argv = [p.decode("utf-8", "ignore") for p in raw.split(b"\x00") if p]
            if not argv:
                continue
            exe_name = Path(argv[0]).name
            if exe_name != "strix.real" and not any("strix.real" in a for a in argv[:2]):
                continue
            try:
                cwd = str((entry / "cwd").resolve())
                by_cwd[cwd].append(pid)
            except Exception:
                pass
            for idx, tok in enumerate(argv):
                if tok in ("-r", "--resume") and idx + 1 < len(argv) and not argv[idx + 1].startswith("-"):
                    by_run_name[argv[idx + 1]].append(pid)
                elif tok.startswith("--resume="):
                    by_run_name[tok.split("=", 1)[1]].append(pid)
                elif tok.startswith("-r="):
                    by_run_name[tok.split("=", 1)[1]].append(pid)
                elif tok in ("-t", "--target") and idx + 1 < len(argv):
                    by_target[argv[idx + 1].strip()].append(pid)
                elif tok.startswith("--target="):
                    by_target[tok.split("=", 1)[1].strip()].append(pid)
        except Exception:
            continue

    return {
        "by_run_name": dict(by_run_name),
        "by_target": dict(by_target),
        "by_cwd": dict(by_cwd),
    }


def _index_nexus_projects(projects_root: Path | None = None) -> dict[str, dict[str, str]]:
    """Map `native_run_name` and resolved `native_run_dir` -> Nexus `{project_id, run_id, status}`."""
    root = projects_root or (STRIX_HOME / "ctf_projects")
    out: dict[str, dict[str, str]] = {}
    if not root.is_dir():
        return out
    for pdir in root.iterdir():
        if not pdir.is_dir() or not pdir.name.startswith("PRJ-"):
            continue
        dbp = pdir / "state.db"
        if not dbp.is_file():
            continue
        try:
            con = sqlite3.connect(f"file:{dbp}?mode=ro", uri=True, timeout=0.5)
            rows = con.execute(
                "SELECT run_id, native_run_name, native_run_dir, status FROM assessment_runs ORDER BY rowid DESC"
            ).fetchall()
            con.close()
            for rid, nname, ndir, rstat in rows:
                rec = {"project_id": pdir.name, "run_id": str(rid or ""), "nexus_status": str(rstat or "")}
                if nname:
                    out.setdefault(f"name:{nname}", rec)
                if ndir:
                    out.setdefault(f"dir:{ndir}", rec)
        except Exception:
            continue
    return out


def _extract_root_domain(host: str) -> str:
    h = (host or "").strip().lower().split(":")[0]
    if not h or re.match(r"^\d+\.\d+\.\d+\.\d+$", h) or "." not in h:
        return h
    parts = [p for p in h.split(".") if p]
    if len(parts) >= 3 and ".".join(parts[-2:]) in _SECOND_LEVEL_TLDS:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h


def _classify_run_category(target: str, target_type: str, run_name: str, run_dir: Path) -> str:
    if any((run_dir / m).exists() for m in ("ctf_state.json", "ctf_flags.json", ".state/ctf_state.json")):
        return "ctf"
    blob = f"{target} {run_name}"
    if _MOBILE_HINT_RE.search(blob):
        return "mobile"
    if _CTF_HINT_RE.search(blob):
        return "ctf"
    if target_type in ("local_code", "repository") and target:
        p = Path(target)
        if p.exists() and p.is_file() and p.suffix.lower() in (".apk", ".ipa", ".aab", ".xapk", ".apks"):
            return "mobile"
        if "app_testing" in target.lower() and not any(x in target.lower() for x in ("ctf", "web")):
            return "mobile"
    if target_type in ("web_application", "ip_address") or target.startswith(("http://", "https://")) or ("." in target and not target.startswith("/")):
        return "web"
    if target_type == "unknown" and (not target or target == run_name):
        return "misc"
    return "misc"


def _compute_group_identity(
    target: str,
    target_type: str,
    run_name: str,
    category: str,
    group_mode: str = "target",
) -> tuple[str, str]:
    """Return canonical `(group_key, group_label)` for `target`, `domain`, or `category` mode."""
    if group_mode == "category":
        labels = {"mobile": "Mobile Apps", "web": "Web & APIs", "ctf": "CTF Challenges", "misc": "Misc / Unbound"}
        return f"cat:{category}", labels.get(category, "Misc / Unbound")

    raw = (target or "").strip()
    if not raw or raw == run_name:
        if run_name.startswith("pentest_"):
            return "misc:pentest-unbound", "Interactive / Unbound Scans"
        return f"target:{run_name}", run_name

    if raw.startswith(("http://", "https://")) or (target_type == "web_application" and not raw.startswith("/")):
        url_s = raw if "://" in raw else f"https://{raw}"
        parsed = urllib.parse.urlsplit(url_s)
        host = (parsed.hostname or raw).lower()
        port = parsed.port
        if group_mode == "domain":
            rd = _extract_root_domain(host)
            return f"dom:{rd}", rd
        host_port = f"{host}:{port}" if port and port not in (80, 443) else host
        return f"tgt:{host_port}", host_port

    if raw.startswith("/"):
        p = Path(raw)
        if group_mode == "domain":
            label = p.parent.name if p.parent.name and p.parent.name != "Downloads" else p.name
            return f"dom:{raw}", p.name or raw
        return f"path:{raw}", p.name or raw

    return f"tgt:{raw}", raw


def _read_vuln_summary(run_dir: Path) -> tuple[int, dict[str, int]]:
    sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    vj = run_dir / "vulnerabilities.json"
    if vj.is_file():
        try:
            data = json.loads(vj.read_text(encoding="utf-8", errors="ignore"))
            vlist = data if isinstance(data, list) else (data.get("vulnerabilities") or data.get("findings") or [])
            if isinstance(vlist, list):
                for item in vlist:
                    if not isinstance(item, dict):
                        continue
                    s = str(item.get("severity") or "info").strip().lower()
                    sev_counts[s if s in sev_counts else "info"] += 1
                return len(vlist), sev_counts
        except Exception:
            pass
    vdir = run_dir / "vulnerabilities"
    if vdir.is_dir():
        try:
            md_files = [f for f in vdir.iterdir() if f.is_file() and f.suffix == ".md"]
            return len(md_files), sev_counts
        except Exception:
            pass
    return 0, sev_counts


def _read_checkpoint_summary(run_dir: Path) -> dict[str, Any]:
    sdir = run_dir / ".state"
    has_db = (sdir / "agents.db").is_file()
    has_json = (sdir / "agents.json").is_file()
    agent_count = 0
    paused_agents = 0
    running_agents = 0
    completed_agents = 0
    if has_json:
        try:
            aj = json.loads((sdir / "agents.json").read_text(encoding="utf-8", errors="ignore"))
            statuses = aj.get("statuses") if isinstance(aj, dict) else {}
            if isinstance(statuses, dict):
                agent_count = len(statuses)
                for st in statuses.values():
                    sl = str(st or "").lower()
                    if "pause" in sl:
                        paused_agents += 1
                    elif sl in ("running", "active"):
                        running_agents += 1
                    elif sl in ("completed", "finished", "done"):
                        completed_agents += 1
        except Exception:
            pass
    return {
        "has_checkpoint": bool(has_db or has_json),
        "has_agents_db": has_db,
        "has_agents_json": has_json,
        "agent_count": agent_count,
        "paused_agents": paused_agents,
        "running_agents": running_agents,
        "completed_agents": completed_agents,
    }


def _parse_iso_ts(ts_str: str, fallback_mtime: float) -> float:
    if ts_str:
        try:
            return datetime.datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()
        except Exception:
            pass
    return fallback_mtime


def _format_rel_time(epoch_ts: float) -> str:
    if epoch_ts <= 0:
        return "?"
    diff = max(0, int(datetime.datetime.now(datetime.timezone.utc).timestamp() - epoch_ts))
    if diff < 90:
        return f"{diff}s ago"
    if diff < 3600:
        return f"{diff // 60}m ago"
    if diff < 86400:
        return f"{diff // 3600}h ago"
    dt = datetime.datetime.fromtimestamp(epoch_ts)
    return dt.strftime("%b %d %H:%M")


def load_all_runs(
    roots: list[Path] | None = None,
    *,
    enterprise_projects_root: Path | None = None,
    live_procs: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Scan all `strix_runs` directories and return normalized run records sorted newest first."""
    scan_roots = roots if roots is not None else discover_run_roots()
    live = live_procs if live_procs is not None else detect_live_strix_processes()
    nexus_idx = _index_nexus_projects(enterprise_projects_root)

    runs: list[dict[str, Any]] = []
    seen_run_dirs: set[str] = set()
    now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()

    for rroot in scan_roots:
        if not rroot.is_dir():
            continue
        work_dir = rroot.parent
        for d in rroot.iterdir():
            if not d.is_dir():
                continue
            try:
                resolved_d = str(d.resolve())
            except Exception:
                resolved_d = str(d)
            if resolved_d in seen_run_dirs:
                continue
            seen_run_dirs.add(resolved_d)

            rj = d / "run.json"
            if not rj.is_file() and not (d / ".state").is_dir():
                continue

            meta: dict[str, Any] = {}
            if rj.is_file():
                try:
                    raw = json.loads(rj.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(raw, dict):
                        meta = raw
                except Exception:
                    meta = {}

            run_name = str(meta.get("run_name") or meta.get("run_id") or d.name)
            status = str(meta.get("status") or ("unknown" if rj.is_file() else "no_meta")).strip().lower()
            start_time = str(meta.get("start_time") or "")
            end_time = str(meta.get("end_time") or "")
            try:
                mtime = (rj if rj.is_file() else d).stat().st_mtime
            except Exception:
                mtime = 0.0
            sort_ts = _parse_iso_ts(start_time, mtime)

            targets_info = meta.get("targets_info") if isinstance(meta.get("targets_info"), list) else []
            extra_targets: list[str] = []
            primary_target = ""
            primary_type = "unknown"
            for idx_t, ti in enumerate(targets_info):
                if not isinstance(ti, dict):
                    continue
                det = ti.get("details") if isinstance(ti.get("details"), dict) else {}
                val = str(ti.get("original") or det.get("target_url") or det.get("target_path") or "").strip()
                if idx_t == 0:
                    primary_target = val
                    primary_type = str(ti.get("type") or "unknown")
                elif val:
                    extra_targets.append(val)

            if not primary_target and targets_info:
                primary_target = run_name

            ckpt = _read_checkpoint_summary(d)
            vulns_count, sev_counts = _read_vuln_summary(d)
            llm = meta.get("llm_usage") if isinstance(meta.get("llm_usage"), dict) else {}
            in_tok = int(llm.get("input_tokens") or 0)
            out_tok = int(llm.get("output_tokens") or 0)
            cached_tok = 0
            for it in (llm.get("input_tokens_details") or []):
                if isinstance(it, dict):
                    cached_tok += int(it.get("cached_tokens") or 0)
            reqs = int(llm.get("requests") or 0)

            pids: list[int] = list(live.get("by_run_name", {}).get(run_name, []))
            if not pids and status == "running":
                # Match active PID running in same work_dir + target or very fresh mtime (<30s)
                if primary_target and primary_target in live.get("by_target", {}):
                    cand_pids = [p for p in live["by_target"][primary_target] if p in live.get("by_cwd", {}).get(str(work_dir.resolve()), [])]
                    if cand_pids and (now_ts - mtime) < 120:
                        pids.extend(cand_pids)
                elif (now_ts - mtime) < 20 and str(work_dir.resolve()) in live.get("by_cwd", {}):
                    pids.extend(live["by_cwd"][str(work_dir.resolve())])
            pids = sorted(set(pids))
            is_live_now = bool(pids)

            if status == "running" and not is_live_now:
                display_status = "stale-running"
            elif is_live_now:
                display_status = "live"
            else:
                display_status = status

            resumable = bool(
                ckpt["has_checkpoint"]
                and (status in ("stopped", "interrupted", "failed") or (status == "running" and not is_live_now))
            )
            cat = _classify_run_category(primary_target, primary_type, run_name, d)
            nex = nexus_idx.get(f"dir:{d}") or nexus_idx.get(f"name:{run_name}") or {}

            runs.append({
                "run_name": run_name,
                "run_dir": str(d),
                "runs_dir": str(rroot),
                "work_dir": str(work_dir),
                "status": status,
                "display_status": display_status,
                "is_live_now": is_live_now,
                "live_pids": pids,
                "resumable": resumable,
                "has_checkpoint": ckpt["has_checkpoint"],
                "checkpoint": ckpt,
                "primary_target": primary_target,
                "extra_targets": extra_targets,
                "target_type": primary_type,
                "category": cat,
                "start_time": start_time,
                "end_time": end_time,
                "sort_ts": sort_ts,
                "rel_time": _format_rel_time(sort_ts),
                "vulns_count": vulns_count,
                "severity_counts": sev_counts,
                "llm_requests": reqs,
                "input_tokens": in_tok,
                "cached_tokens": cached_tok,
                "output_tokens": out_tok,
                "has_report": (d / "penetration_test_report.md").is_file(),
                "nexus_project_id": nex.get("project_id", ""),
                "nexus_run_id": nex.get("run_id", ""),
            })

    runs.sort(key=lambda r: (r["sort_ts"], r["run_name"]), reverse=True)
    return runs


def build_grouped_runs(
    runs: list[dict[str, Any]],
    *,
    category_filter: str = "all",
    group_mode: str = "target",
    search_query: str = "",
) -> list[dict[str, Any]]:
    """Filter `runs` cleanly by category & search query, then collapse into ordered groups."""
    q = (search_query or "").strip().lower()
    grouped: dict[str, dict[str, Any]] = {}

    for run in runs:
        if category_filter == "resumable":
            if not (run["resumable"] or run["is_live_now"]):
                continue
        elif category_filter != "all" and run["category"] != category_filter:
            continue

        if q:
            hay = " ".join([
                run["run_name"],
                run["primary_target"],
                run["status"],
                run["category"],
                run.get("nexus_project_id", ""),
            ]).lower()
            if q not in hay:
                continue

        gkey, glabel = _compute_group_identity(
            run["primary_target"],
            run["target_type"],
            run["run_name"],
            run["category"],
            group_mode=group_mode,
        )
        if gkey not in grouped:
            grouped[gkey] = {
                "group_key": gkey,
                "group_label": glabel,
                "category": run["category"],
                "primary_target": run["primary_target"],
                "runs": [],
                "latest_ts": 0.0,
                "latest_status": "",
                "total_vulns": 0,
                "max_vulns": 0,
                "resumable_count": 0,
                "live_count": 0,
            }
        g = grouped[gkey]
        g["runs"].append(run)
        if run["sort_ts"] > g["latest_ts"]:
            g["latest_ts"] = run["sort_ts"]
            g["latest_status"] = run["display_status"]
            g["latest_rel_time"] = run["rel_time"]
            if not g["primary_target"] and run["primary_target"]:
                g["primary_target"] = run["primary_target"]
        g["total_vulns"] += int(run["vulns_count"])
        g["max_vulns"] = max(g["max_vulns"], int(run["vulns_count"]))
        if run["resumable"]:
            g["resumable_count"] += 1
        if run["is_live_now"]:
            g["live_count"] += 1

    out = list(grouped.values())
    for g in out:
        g["runs"].sort(key=lambda r: (r["sort_ts"], r["run_name"]), reverse=True)
        g["run_count"] = len(g["runs"])
    out.sort(key=lambda g: (g["latest_ts"], g["group_label"]), reverse=True)
    return out


def resolve_run_by_name(run_name: str, extra_roots: list[str | Path] | None = None) -> dict[str, Any] | None:
    """Resolve an explicit run name across all known `strix_runs` directories."""
    target_name = str(run_name or "").strip()
    if not target_name:
        return None
    for run in load_all_runs(discover_run_roots(extra_roots)):
        if run["run_name"] == target_name or Path(run["run_dir"]).name == target_name:
            return run
    return None


def _fmt_tokens(n: int) -> str:
    if n >= 1_000_000_000:
        return f"{n / 1_000_000_000:.1f}B"
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return str(n)


def _safe_addnstr(win: Any, y: int, x: int, text: str, n: int, attr: int = 0) -> None:
    if n <= 0:
        return
    try:
        win.addnstr(y, x, text, n, attr)
    except curses.error:
        pass


def _status_badge(run: dict[str, Any]) -> tuple[str, int]:
    st = run["display_status"]
    if st == "live":
        return "● LIVE", 2  # green
    if st == "stopped":
        return "◐ STOPPED", 3  # yellow
    if st == "interrupted":
        return "⏸ PAUSED", 3  # yellow
    if st == "stale-running":
        return "◔ INCOMPLETE", 6  # cyan/magenta
    if st == "completed":
        return "✓ DONE", 1  # cyan
    if st == "failed":
        return "✕ FAILED", 4  # red
    return f"? {st.upper()[:10]}", 5


def _category_badge(cat: str) -> str:
    return {"web": "WEB", "mobile": "MOB", "ctf": "CTF", "misc": "MSC"}.get(cat, "MSC")


def _read_key(stdscr: Any) -> int:
    """Read a key from curses while normalizing CSI/SS3 arrow sequences cleanly."""
    ch = stdscr.getch()
    if ch != 27:
        return ch
    stdscr.nodelay(True)
    try:
        n1 = stdscr.getch()
        if n1 == -1:
            return 27
        if n1 in (ord("["), ord("O")):
            n2 = stdscr.getch()
            arrow_map = {
                ord("A"): curses.KEY_UP,
                ord("B"): curses.KEY_DOWN,
                ord("C"): curses.KEY_RIGHT,
                ord("D"): curses.KEY_LEFT,
                ord("H"): curses.KEY_HOME,
                ord("F"): curses.KEY_END,
            }
            if n2 in arrow_map:
                return arrow_map[n2]
            if n2 in (ord("5"), ord("6")):
                n3 = stdscr.getch()
                if n3 == ord("~"):
                    return curses.KEY_PPAGE if n2 == ord("5") else curses.KEY_NPAGE
        return 27
    finally:
        stdscr.nodelay(False)
        stdscr.timeout(250)


def run_curses_resume_picker(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Open interactive grouped Cyberpunk `curses` picker on `/dev/tty` cleanly."""
    if not runs:
        return {"action": "empty", "reason": "No prior Strix runs found on disk."}

    if hasattr(curses, "set_escdelay"):
        try:
            curses.set_escdelay(25)
        except Exception:
            pass

    def _draw(stdscr: Any) -> dict[str, Any]:
        curses.curs_set(0)
        curses.mousemask(curses.ALL_MOUSE_EVENTS | curses.REPORT_MOUSE_POSITION)
        stdscr.keypad(True)
        stdscr.timeout(250)

        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_CYAN, -1)      # cyan accent
        curses.init_pair(2, curses.COLOR_GREEN, -1)     # green / live / ok
        curses.init_pair(3, curses.COLOR_YELLOW, -1)    # amber / stopped
        curses.init_pair(4, curses.COLOR_RED, -1)       # red / failed / warn
        curses.init_pair(5, 246 if curses.COLORS >= 256 else curses.COLOR_WHITE, -1)  # dim gray
        curses.init_pair(6, curses.COLOR_MAGENTA, -1)   # magenta / purple
        curses.init_pair(7, curses.COLOR_BLACK, curses.COLOR_CYAN)    # selected bar
        curses.init_pair(8, curses.COLOR_BLACK, curses.COLOR_YELLOW)  # warning bar

        cat_idx = 0
        group_mode_idx = 0
        focus_pane = 0  # 0=groups, 1=runs
        group_cursor = 0
        run_cursor = 0
        group_scroll = 0
        run_scroll = 0
        search_mode = False
        search_query = ""
        confirm_live_run: dict[str, Any] | None = None
        status_msg = "Browse groups (↑↓) or Enter/→ into group, then Enter to resume."

        last_run = runs[0]

        def _filtered_groups() -> list[dict[str, Any]]:
            return build_grouped_runs(
                runs,
                category_filter=CATEGORIES[cat_idx]["key"],
                group_mode=GROUP_MODES[group_mode_idx],
                search_query=search_query,
            )

        while True:
            h, w = stdscr.getmaxyx()
            groups = _filtered_groups()
            if group_cursor >= len(groups):
                group_cursor = max(0, len(groups) - 1)
            cur_group = groups[group_cursor] if groups else None
            cur_runs = cur_group["runs"] if cur_group else []
            if run_cursor >= len(cur_runs):
                run_cursor = max(0, len(cur_runs) - 1)
            cur_run = cur_runs[run_cursor] if cur_runs else None

            stdscr.erase()

            # Top Banner
            hdr_title = f" ⚡ STRIX RESUME BROWSER   [Group: {GROUP_MODE_LABELS[GROUP_MODES[group_mode_idx]]}] "
            stats_s = f"Groups:{len(groups)}  Runs:{len(runs)}  Resumable:{sum(1 for r in runs if r['resumable'])} "
            _safe_addnstr(stdscr, 0, 0, hdr_title, max(1, w - 1), curses.color_pair(1) | curses.A_BOLD)
            if w > len(hdr_title) + len(stats_s) + 2:
                _safe_addnstr(stdscr, 0, w - len(stats_s) - 1, stats_s, len(stats_s), curses.color_pair(6) | curses.A_BOLD)

            # Row 1: Last Run Quick Strip
            lbadge, lcol = _status_badge(last_run)
            last_txt = (
                f" ★ LAST RUN: {last_run['run_name']}  [{lbadge}]  "
                f"target={last_run['primary_target'] or '-'}  vulns={last_run['vulns_count']}  ({last_run['rel_time']})  "
                f"│ Press [L] to jump/resume last"
            )
            _safe_addnstr(stdscr, 1, 0, last_txt, max(1, w - 1), curses.color_pair(lcol) | curses.A_BOLD)

            # Row 2: Category Tabs
            tx = 1
            for ci, cdef in enumerate(CATEGORIES):
                cnt = (
                    len(runs)
                    if cdef["key"] == "all"
                    else (
                        sum(1 for r in runs if r["resumable"] or r["is_live_now"])
                        if cdef["key"] == "resumable"
                        else sum(1 for r in runs if r["category"] == cdef["key"])
                    )
                )
                lbl = f" [{cdef['hotkey']}] {cdef['label']} ({cnt}) "
                attr = curses.color_pair(7) | curses.A_BOLD if ci == cat_idx else curses.color_pair(5)
                if tx + len(lbl) < w - 1:
                    _safe_addnstr(stdscr, 2, tx, lbl, len(lbl), attr)
                    tx += len(lbl) + 1

            # Row 3: Search / Status line
            if search_mode or search_query:
                s_lbl = f" Search (/): {search_query}{'_' if search_mode else ''}   ({len(groups)} matching groups)"
                _safe_addnstr(stdscr, 3, 0, s_lbl, max(1, w - 1), curses.color_pair(3) | curses.A_BOLD)
            else:
                _safe_addnstr(stdscr, 3, 1, status_msg, max(1, w - 2), curses.color_pair(5))

            body_top = 4
            body_bot = h - 2
            body_h = max(4, body_bot - body_top)

            split_x = max(32, min(int(w * 0.44), w - 42)) if w >= 84 else w
            right_x = split_x + 1
            right_w = max(10, w - right_x - 1)

            # Draw pane divider & headers
            if w >= 84:
                _safe_addnstr(
                    stdscr, body_top, 1,
                    f"┌─ TARGET GROUPS ({len(groups)}) {'[ACTIVE]' if focus_pane == 0 else ''}".ljust(split_x - 1, "─"),
                    split_x - 1,
                    curses.color_pair(1 if focus_pane == 0 else 5) | curses.A_BOLD,
                )
                _safe_addnstr(
                    stdscr, body_top, right_x,
                    f"┌─ RUNS IN GROUP ({len(cur_runs)}) {'[ACTIVE]' if focus_pane == 1 else ''}".ljust(right_w, "─"),
                    right_w,
                    curses.color_pair(1 if focus_pane == 1 else 5) | curses.A_BOLD,
                )
                for y in range(body_top + 1, body_bot):
                    _safe_addnstr(stdscr, y, split_x, "│", 1, curses.color_pair(5))
            else:
                _safe_addnstr(stdscr, body_top, 1, f"GROUPS ({len(groups)}) — Tab toggles Runs", w - 2, curses.color_pair(1) | curses.A_BOLD)

            list_top = body_top + 1
            left_rows = max(2, body_bot - list_top)

            if group_cursor < group_scroll:
                group_scroll = group_cursor
            elif group_cursor >= group_scroll + left_rows:
                group_scroll = group_cursor - left_rows + 1

            # Render Left Pane (Groups)
            if w >= 84 or focus_pane == 0:
                gw = (split_x - 2) if w >= 84 else (w - 2)
                for row_i in range(left_rows):
                    gi = group_scroll + row_i
                    if gi >= len(groups):
                        break
                    g = groups[gi]
                    y = list_top + row_i
                    is_sel = gi == group_cursor
                    st = g["latest_status"]
                    dot = "●" if st == "live" else ("◐" if st in ("stopped", "interrupted") else ("◔" if st == "stale-running" else "✓"))
                    c_badge = _category_badge(g["category"])
                    right_meta = f"[{g['run_count']}x] {g['max_vulns']}v {g.get('latest_rel_time', '')}"
                    max_name_w = max(8, gw - len(right_meta) - 9)
                    gname = g["group_label"][:max_name_w]
                    line = f"{'▸' if is_sel else ' '} {dot} [{c_badge}] {gname}".ljust(max(1, gw - len(right_meta))) + right_meta
                    if is_sel and focus_pane == 0:
                        attr = curses.color_pair(7) | curses.A_BOLD
                    elif is_sel:
                        attr = curses.color_pair(1) | curses.A_BOLD
                    elif st == "live":
                        attr = curses.color_pair(2)
                    elif st in ("stopped", "interrupted", "stale-running"):
                        attr = curses.color_pair(3)
                    else:
                        attr = curses.A_NORMAL
                    _safe_addnstr(stdscr, y, 1, line[:gw].ljust(gw), gw, attr)

            # Render Right Pane (Runs in Group + Details)
            if w >= 84 or focus_pane == 1:
                rx = right_x if w >= 84 else 1
                rw = right_w if w >= 84 else (w - 2)
                runs_h = max(3, int(left_rows * 0.52))
                det_top = list_top + runs_h

                if run_cursor < run_scroll:
                    run_scroll = run_cursor
                elif run_cursor >= run_scroll + runs_h:
                    run_scroll = run_cursor - runs_h + 1

                for row_i in range(runs_h):
                    ri = run_scroll + row_i
                    y = list_top + row_i
                    if ri >= len(cur_runs):
                        break
                    r = cur_runs[ri]
                    is_sel = ri == run_cursor
                    badge, bcol = _status_badge(r)
                    ck = "✓" if r["has_checkpoint"] else "·"
                    tail = f" {badge:12s} {ck} {r['vulns_count']:>2d}v  {r['rel_time']}"
                    nw = max(10, rw - len(tail) - 3)
                    rname = r["run_name"][:nw]
                    line = f"{'▸' if is_sel else ' '} {rname}".ljust(max(1, rw - len(tail))) + tail
                    if is_sel and focus_pane == 1:
                        attr = curses.color_pair(7) | curses.A_BOLD
                    elif is_sel:
                        attr = curses.color_pair(1) | curses.A_BOLD
                    else:
                        attr = curses.color_pair(bcol)
                    _safe_addnstr(stdscr, y, rx, line[:rw].ljust(rw), rw, attr)

                # Details sub-header + fields
                if det_top < body_bot:
                    _safe_addnstr(stdscr, det_top, rx, "├─ RUN DETAILS & CHECKPOINT ".ljust(rw, "─"), rw, curses.color_pair(1) | curses.A_BOLD)
                if cur_run and det_top + 1 < body_bot:
                    sevs = cur_run["severity_counts"]
                    ck = cur_run["checkpoint"]
                    det_lines = [
                        (f"Target   : {cur_run['primary_target'] or '(unbound interactive)'}", curses.A_BOLD),
                        (f"Run ID   : {cur_run['run_name']}  [{cur_run['display_status'].upper()}]" + (f"  PIDs={cur_run['live_pids']}" if cur_run["is_live_now"] else ""), curses.color_pair(4 if cur_run["is_live_now"] else 2)),
                        (f"Dir      : {cur_run['run_dir']}", curses.color_pair(5)),
                        (f"State    : {'READY (.state/agents.db)' if ck['has_checkpoint'] else 'No .state checkpoint'} | agents={ck['agent_count']} (run={ck['running_agents']} pause={ck['paused_agents']} done={ck['completed_agents']})", curses.color_pair(2 if ck["has_checkpoint"] else 3)),
                        (f"Findings : {cur_run['vulns_count']} total  (C:{sevs['critical']} H:{sevs['high']} M:{sevs['medium']} L:{sevs['low']} I:{sevs['info']})" + ("  [Report OK]" if cur_run["has_report"] else ""), curses.color_pair(3 if cur_run["vulns_count"] else 5)),
                        (f"LLM Usage: {cur_run['llm_requests']:,} reqs | in={_fmt_tokens(cur_run['input_tokens'])} (cached={_fmt_tokens(cur_run['cached_tokens'])}) | out={_fmt_tokens(cur_run['output_tokens'])}", curses.color_pair(1)),
                        (f"Nexus    : {cur_run['nexus_project_id'] or 'standalone'} {cur_run['nexus_run_id'] or ''}", curses.color_pair(6)),
                    ]
                    for idx_d, (dtxt, dattr) in enumerate(det_lines):
                        dy = det_top + 1 + idx_d
                        if dy >= body_bot:
                            break
                        _safe_addnstr(stdscr, dy, rx, dtxt, rw, dattr)

            # Bottom Prompt / Footer
            if confirm_live_run is not None:
                msg = (
                    f" ⚠ LIVE SCAN DETECTED ({confirm_live_run['run_name']} PIDs={confirm_live_run['live_pids']})! "
                    f"Press [y] to resume anyway or [n/Esc] to cancel "
                )
                _safe_addnstr(stdscr, h - 1, 0, msg.ljust(w - 1), w - 1, curses.color_pair(8) | curses.A_BOLD)
            else:
                foot = " [Enter] Choose/Go  [↑↓] Move  [Tab/←→] Pane  [1-6] Category  [g] GroupBy  [L] LastRun  [/] Filter  [q/Esc] Quit"
                _safe_addnstr(stdscr, h - 1, 0, foot.ljust(w - 1), w - 1, curses.color_pair(1) | curses.A_REVERSE)

            stdscr.refresh()
            ch = _read_key(stdscr)
            if ch == -1:
                continue

            # Handle Live-PID confirmation dialog first
            if confirm_live_run is not None:
                if ch in (ord("y"), ord("Y")):
                    return {"action": "resume", **confirm_live_run}
                confirm_live_run = None
                status_msg = "Live resume cancelled safely."
                continue

            # Search input handling
            if search_mode:
                if ch in (10, 13, curses.KEY_ENTER):
                    search_mode = False
                    continue
                if ch in (curses.KEY_UP, curses.KEY_DOWN, curses.KEY_RIGHT, curses.KEY_LEFT, 9):
                    search_mode = False
                elif ch == 27:
                    search_mode = False
                    search_query = ""
                    group_cursor = 0
                    run_cursor = 0
                    continue
                elif ch in (curses.KEY_BACKSPACE, 127, 8):
                    search_query = search_query[:-1]
                    group_cursor = 0
                    run_cursor = 0
                    continue
                elif 32 <= ch <= 126:
                    search_query += chr(ch)
                    group_cursor = 0
                    run_cursor = 0
                    continue
                else:
                    continue

            # Mouse click / wheel support
            if ch == curses.KEY_MOUSE:
                try:
                    _, mx, my, _, bstate = curses.getmouse()
                except Exception:
                    continue
                if bstate & curses.BUTTON4_PRESSED:
                    ch = curses.KEY_UP
                elif bstate & curses.BUTTON5_PRESSED:
                    ch = curses.KEY_DOWN
                elif bstate & (curses.BUTTON1_CLICKED | curses.BUTTON1_DOUBLE_CLICKED):
                    if my == 2:
                        tx_chk = 1
                        for ci, cdef in enumerate(CATEGORIES):
                            cnt = len(runs) if cdef["key"] == "all" else (
                                sum(1 for r in runs if r["resumable"] or r["is_live_now"]) if cdef["key"] == "resumable"
                                else sum(1 for r in runs if r["category"] == cdef["key"])
                            )
                            lw = len(f" [{cdef['hotkey']}] {cdef['label']} ({cnt}) ")
                            if tx_chk <= mx < tx_chk + lw:
                                cat_idx = ci
                                group_cursor = 0
                                run_cursor = 0
                                break
                            tx_chk += lw + 1
                        continue
                    elif my >= list_top and my < body_bot:
                        if w >= 84 and mx < split_x:
                            clicked_g = group_scroll + (my - list_top)
                            if 0 <= clicked_g < len(groups):
                                group_cursor = clicked_g
                                run_cursor = 0
                                focus_pane = 0
                                if (bstate & curses.BUTTON1_DOUBLE_CLICKED) and groups[group_cursor]["run_count"] == 1:
                                    sel = groups[group_cursor]["runs"][0]
                                    if sel["is_live_now"]:
                                        confirm_live_run = sel
                                    else:
                                        return {"action": "resume", **sel}
                        elif w >= 84 and mx > split_x:
                            runs_h = max(3, int(left_rows * 0.52))
                            if my < list_top + runs_h:
                                clicked_r = run_scroll + (my - list_top)
                                if 0 <= clicked_r < len(cur_runs):
                                    run_cursor = clicked_r
                                    focus_pane = 1
                                    if bstate & curses.BUTTON1_DOUBLE_CLICKED:
                                        sel = cur_runs[run_cursor]
                                        if sel["is_live_now"]:
                                            confirm_live_run = sel
                                        else:
                                            return {"action": "resume", **sel}
                        continue

            if ch in (ord("q"), ord("Q")):
                return {"action": "cancel"}
            if ch == 27:
                if search_query:
                    search_query = ""
                    group_cursor = 0
                    run_cursor = 0
                    status_msg = "Search cleared."
                elif focus_pane == 1:
                    focus_pane = 0
                    status_msg = "Back to Target Groups."
                else:
                    return {"action": "cancel"}
            elif ch == ord("/"):
                search_mode = True
            elif ch in (ord("1"), ord("2"), ord("3"), ord("4"), ord("5"), ord("6")):
                cat_idx = ch - ord("1")
                group_cursor = 0
                run_cursor = 0
                run_scroll = 0
            elif ch in (ord("g"), ord("G")):
                group_mode_idx = (group_mode_idx + 1) % len(GROUP_MODES)
                group_cursor = 0
                run_cursor = 0
                run_scroll = 0
                status_msg = f"Grouped by {GROUP_MODE_LABELS[GROUP_MODES[group_mode_idx]]}."
            elif ch in (9,):  # Tab
                focus_pane = 1 - focus_pane if cur_runs else 0
            elif ch == curses.KEY_RIGHT:
                if cur_runs:
                    focus_pane = 1
            elif ch == curses.KEY_LEFT:
                focus_pane = 0
            elif ch in (curses.KEY_DOWN, ord("j")):
                if focus_pane == 0 and groups:
                    group_cursor = min(len(groups) - 1, group_cursor + 1)
                    run_cursor = 0
                    run_scroll = 0
                elif focus_pane == 1 and cur_runs:
                    run_cursor = min(len(cur_runs) - 1, run_cursor + 1)
            elif ch in (curses.KEY_UP, ord("k")):
                if focus_pane == 0 and groups:
                    group_cursor = max(0, group_cursor - 1)
                    run_cursor = 0
                    run_scroll = 0
                elif focus_pane == 1 and cur_runs:
                    run_cursor = max(0, run_cursor - 1)
            elif ch == curses.KEY_NPAGE:
                if focus_pane == 0 and groups:
                    group_cursor = min(len(groups) - 1, group_cursor + max(1, left_rows // 2))
                    run_cursor = 0
                elif focus_pane == 1 and cur_runs:
                    run_cursor = min(len(cur_runs) - 1, run_cursor + 5)
            elif ch == curses.KEY_PPAGE:
                if focus_pane == 0 and groups:
                    group_cursor = max(0, group_cursor - max(1, left_rows // 2))
                    run_cursor = 0
                elif focus_pane == 1 and cur_runs:
                    run_cursor = max(0, run_cursor - 5)
            elif ch in (ord("l"), ord("L")):
                if last_run["is_live_now"]:
                    # Prefer newest non-live incomplete run if one exists, otherwise confirm live run
                    non_live = next((r for r in runs if not r["is_live_now"] and r["has_checkpoint"]), None)
                    if non_live is not None:
                        return {"action": "resume", **non_live}
                    confirm_live_run = last_run
                else:
                    return {"action": "resume", **last_run}
            elif ch in (ord("r"), ord("R")):
                if cur_run is not None:
                    if cur_run["is_live_now"]:
                        confirm_live_run = cur_run
                    else:
                        return {"action": "resume", **cur_run}
            elif ch in (10, 13, curses.KEY_ENTER):
                if cur_group is None or not cur_runs:
                    status_msg = "No matching runs in current filter."
                    continue
                if focus_pane == 0 and cur_group["run_count"] > 1:
                    focus_pane = 1
                    status_msg = f"Showing {cur_group['run_count']} runs in '{cur_group['group_label']}' — press Enter again to resume!"
                    continue
                sel = cur_runs[run_cursor] if cur_runs else None
                if sel is None:
                    continue
                if sel["is_live_now"]:
                    confirm_live_run = sel
                else:
                    return {"action": "resume", **sel}

    tty_fd = os.open("/dev/tty", os.O_RDWR)
    saved_in = os.dup(0)
    saved_out = os.dup(1)
    try:
        os.dup2(tty_fd, 0)
        os.dup2(tty_fd, 1)
        return curses.wrapper(_draw)
    finally:
        os.dup2(saved_in, 0)
        os.dup2(saved_out, 1)
        os.close(saved_in)
        os.close(saved_out)
        os.close(tty_fd)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="strix-resume-picker", description="Grouped interactive STRIX run browser & resume selector")
    ap.add_argument("--list-json", action="store_true", help="Print grouped runs summary as JSON without interactive UI")
    ap.add_argument("--resolve", default="", help="Resolve a specific run_name across all known strix_runs folders")
    ap.add_argument("--category", default="all", choices=[c["key"] for c in CATEGORIES])
    ap.add_argument("--group-by", default="target", choices=list(GROUP_MODES))
    ap.add_argument("--query", default="", help="Optional substring filter")
    ap.add_argument("--root", action="append", default=[], help="Additional strix_runs root directories")
    ap.add_argument("--isolated-roots", action="store_true", help="Scan ONLY explicit --root directories without default user run paths")
    args = ap.parse_args(argv)

    roots = discover_run_roots(args.root or None, include_defaults=not args.isolated_roots)

    if args.resolve:
        found = resolve_run_by_name(args.resolve, extra_roots=args.root or None)
        print(json.dumps({"found": bool(found), "run": found}, indent=2))
        return 0 if found else 1

    runs = load_all_runs(roots)
    if args.list_json:
        groups = build_grouped_runs(
            runs,
            category_filter=args.category,
            group_mode=args.group_by,
            search_query=args.query,
        )
        print(json.dumps({
            "roots": [str(r) for r in roots],
            "total_runs": len(runs),
            "resumable_runs": sum(1 for r in runs if r["resumable"]),
            "live_runs": sum(1 for r in runs if r["is_live_now"]),
            "group_count": len(groups),
            "last_run": runs[0] if runs else None,
            "groups": groups,
        }, indent=2))
        return 0

    try:
        fd = os.open("/dev/tty", os.O_RDWR)
        os.close(fd)
    except OSError:
        print(json.dumps({"action": "abort", "reason": "no_tty", "error": "Interactive resume browser requires a TTY."}))
        return 2

    res = run_curses_resume_picker(runs)
    print(json.dumps(res))
    if res.get("action") == "resume":
        return 0
    if res.get("action") == "cancel":
        return 10
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
