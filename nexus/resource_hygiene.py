#!/usr/bin/env python3
"""
STRIX Phase 4.8.2 — Bounded, Ownership-Aware Resource Hygiene (`nexus/resource_hygiene.py`).

Prevents accumulation of:
  1. Orphaned STRIX-spawned Caido processes (dead owner PID only).
  2. Abandoned STRIX-managed Docker containers (dead `strix.controller_pid` or exited zero-mount sandbox).
  3. Abandoned PyInstaller `/tmp/_MEI*` unpack directories (STRIX-fingerprinted & unreferenced in `/proc`).
  4. Stale session / ingestion lock files (unheld flock & dead PID / aged).
  5. Dead-PID `/tmp/strix-*` temporary metadata, HUD, test-log, and socket files.
  6. Orphaned `status='running'` rows in `assessment_runs`, `methodology_run_state`, and `nexus_hypotheses`
     when no live STRIX assessment owns the project (preserving 100% of findings, reports, and evidence).

Strict safety guarantees:
  - Never removes resources belonging to active assessments or unrelated applications.
  - Never deletes mounted volumes, project reports, findings, or evidence files.
  - Operates on demand (session exit / post-hook / CLI) with zero permanent background daemon.
"""
from __future__ import annotations

import datetime
import fcntl
import glob
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import time
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
DEFAULT_PROJECTS_ROOT = STRIX_HOME / "ctf_projects"
REAL_DOCKER_SOCK = "/var/run/docker.sock"

_PID_IN_NAME_RE = re.compile(r"(?:^|[_.-])(\d{2,8})(?:$|[_.-])")


def _pid_is_alive(pid: int) -> bool:
    if pid <= 1:
        return True
    return Path(f"/proc/{pid}").exists()


def _is_strix_assessment_argv(argv: list[str], scripts: tuple[str, ...]) -> bool:
    if not argv:
        return False
    exe_name = Path(argv[0]).name.lower()
    if exe_name in ("bash", "sh", "zsh", "dash") and "-c" in argv[:3]:
        return False
    if exe_name == "strix.real" or argv[0].endswith("/bin/strix.real"):
        return True
    if exe_name.startswith("python") and len(argv) >= 2 and argv[1] not in ("-c", "-"):
        return any(argv[1].endswith(sc) for sc in scripts)
    return False


def discover_live_strix_assessment_pids(*, exclude_pids: set[int] | None = None) -> set[int]:
    """Return host PIDs currently running a live STRIX assessment (`strix.real`, `universal_hook`, `docker_egress_controller`, `egress_guard`)."""
    excl = set(exclude_pids or set()) | {os.getpid(), os.getppid()}
    live: set[int] = set()
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        pid = int(p.name)
        if pid in excl:
            continue
        try:
            argv = [a.decode("utf-8", errors="ignore") for a in (p / "cmdline").read_bytes().split(b"\x00") if a]
        except OSError:
            continue
        if _is_strix_assessment_argv(
            argv,
            (
                "docker_egress_controller.py",
                "egress_guard.py",
                "interactive_session_bridge.py",
                "universal_hook.py",
            ),
        ):
            live.add(pid)
    return live


def _referenced_mei_dirs_in_proc() -> set[str]:
    """Collect every `/tmp/_MEI*` directory referenced by any live process on the host."""
    active_mei: set[str] = set()
    mei_re = re.compile(r"(/tmp/_MEI[A-Za-z0-9_]+)")
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            cmd = (p / "cmdline").read_bytes().decode("utf-8", errors="ignore")
            for m in mei_re.findall(cmd):
                active_mei.add(m)
        except OSError:
            pass
        for link_name in ("exe", "cwd"):
            try:
                target = os.readlink(p / link_name)
                for m in mei_re.findall(target):
                    active_mei.add(m)
            except OSError:
                pass
        try:
            for fd_entry in os.listdir(p / "fd"):
                try:
                    target = os.readlink(p / "fd" / fd_entry)
                    if "/tmp/_MEI" in target:
                        for m in mei_re.findall(target):
                            active_mei.add(m)
                except OSError:
                    pass
        except OSError:
            pass
    return active_mei


def _is_strix_mei_dir(mei_dir: Path) -> bool:
    """Verify `_MEI*` unpack belongs to `strix.real` rather than an unrelated PyInstaller binary."""
    markers = ("strix", "litellm", "textual", "caido")
    try:
        names = {e.name.lower() for e in os.scandir(mei_dir)}
    except OSError:
        return False
    hits = sum(1 for mk in markers if any(mk in n for n in names))
    return hits >= 2


def _docker_unix_request(sock_path: str, method: str, path: str, timeout: float = 4.0) -> tuple[int, bytes]:
    if not os.path.exists(sock_path):
        return 0, b""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock_path)
        req = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode("ascii")
        s.sendall(req)
        chunks: list[bytes] = []
        while True:
            data = s.recv(65536)
            if not data:
                break
            chunks.append(data)
        raw = b"".join(chunks)
        if b"\r\n\r\n" not in raw:
            return 0, b""
        hdr, body = raw.split(b"\r\n\r\n", 1)
        first = hdr.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
        parts = first.split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if b"transfer-encoding: chunked" in hdr.lower():
            out = bytearray()
            buf = body
            while b"\r\n" in buf:
                 line, buf = buf.split(b"\r\n", 1)
                 sz_s = line.split(b";", 1)[0].strip()
                 try:
                     sz = int(sz_s, 16)
                 except ValueError:
                     break
                 if sz == 0:
                     break
                 out.extend(buf[:sz])
                 buf = buf[sz + 2 :]
            body = bytes(out)
        return code, body
    except OSError:
        return 0, b""
    finally:
        try:
            s.close()
        except OSError:
            pass


def audit_process_fd_hygiene(pid: int | None = None) -> dict[str, Any]:
    target_pid = int(pid or os.getpid())
    fd_dir = Path(f"/proc/{target_pid}/fd")
    if not fd_dir.is_dir():
        return {"ok": False, "pid": target_pid, "total_fds": 0}
    total = 0
    db_fds = 0
    deleted_fds = 0
    socket_fds = 0
    for entry in os.listdir(fd_dir):
        total += 1
        try:
            tgt = os.readlink(fd_dir / entry)
            if "(deleted)" in tgt:
                deleted_fds += 1
            if ".db" in tgt:
                db_fds += 1
            if tgt.startswith("socket:"):
                socket_fds += 1
        except OSError:
            pass
    return {
        "ok": True,
        "pid": target_pid,
        "total_fds": total,
        "sqlite_db_fds": db_fds,
        "socket_fds": socket_fds,
        "deleted_unlinked_fds": deleted_fds,
    }


def cleanup_abandoned_strix_resources(
    *,
    tmp_root: str | Path = "/tmp",
    projects_root: str | Path = DEFAULT_PROJECTS_ROOT,
    docker_sock: str = REAL_DOCKER_SOCK,
    min_age_sec: float = 120.0,
    reconcile_stale_db_records: bool = True,
    clean_docker: bool = True,
    clean_caido: bool = True,
    active_pids_override: set[int] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """
    Execute bounded, ownership-aware cleanup of abandoned STRIX resources.
    Safe to run from `bin/strix` EXIT trap, `universal_hook.py post`, or isolated test fixtures.
    """
    now = time.time()
    tmp_p = Path(tmp_root)
    prj_root = Path(projects_root)
    live_strix_pids = (
        set(active_pids_override)
        if active_pids_override is not None
        else discover_live_strix_assessment_pids()
    )

    removed_tmp_files: list[str] = []
    preserved_tmp_files: list[str] = []
    removed_mei_dirs: list[str] = []
    preserved_mei_dirs: list[str] = []
    removed_locks: list[str] = []
    preserved_locks: list[str] = []
    removed_containers: list[str] = []
    preserved_containers: list[str] = []
    reaped_caido_pids: list[int] = []
    reconciled_runs: list[tuple[str, str]] = []
    reconciled_methodologies = 0
    reconciled_hypotheses = 0

    # 1. Dead-PID STRIX temp files & stale sockets in tmp_root
    strix_tmp_prefixes = (
        "strix-session-",
        "strix-hud-",
        "strix-egress-",
        "strix-caido-",
        "strix_router_test_",
        "strix_router_slot_state_test_",
    )
    if tmp_p.is_dir():
        active_mei_refs = _referenced_mei_dirs_in_proc()
        for entry in list(tmp_p.iterdir()):
            ename = entry.name
            # 1a. PyInstaller _MEI* directories
            if ename.startswith("_MEI") and entry.is_dir() and not entry.is_symlink():
                full_s = str(entry)
                try:
                    age = now - entry.stat().st_mtime
                except OSError:
                    continue
                if full_s in active_mei_refs or age < min_age_sec or not _is_strix_mei_dir(entry):
                    preserved_mei_dirs.append(ename)
                    continue
                if not dry_run:
                    shutil.rmtree(entry, ignore_errors=True)
                removed_mei_dirs.append(ename)
                continue

            # 1b. STRIX temp files / locks / dead-PID artifacts
            if not ename.startswith(strix_tmp_prefixes):
                continue
            try:
                st_info = entry.lstat()
                age = now - st_info.st_mtime
            except OSError:
                continue

            # Extract embedded PID if present
            tail = ename
            for pref in strix_tmp_prefixes:
                if tail.startswith(pref):
                    tail = tail[len(pref) :]
                    break
            m_pid = _PID_IN_NAME_RE.search(tail)
            owner_pid = int(m_pid.group(1)) if m_pid else 0
            if owner_pid > 1:
                if owner_pid == os.getpid() or owner_pid in live_strix_pids or _pid_is_alive(owner_pid):
                    preserved_tmp_files.append(ename)
                    continue
            elif age < max(min_age_sec, 600.0) or live_strix_pids:
                preserved_tmp_files.append(ename)
                continue

            if not dry_run:
                try:
                    if entry.is_dir() and not entry.is_symlink():
                        shutil.rmtree(entry, ignore_errors=True)
                    else:
                        entry.unlink(missing_ok=True)
                except OSError:
                    continue
            removed_tmp_files.append(ename)

    # 2. Stale project lock files (never remove locks held via flock or owned by live PIDs)
    if prj_root.is_dir():
        for lf_s in glob.glob(str(prj_root / "PRJ-*" / "*.lock")):
            lf = Path(lf_s)
            try:
                age = now - lf.stat().st_mtime
            except OSError:
                continue
            if age < min_age_sec:
                preserved_locks.append(str(lf))
                continue
            # Check non-blocking flock + optional PID inside lock file
            is_held = False
            try:
                with open(lf, "r+", encoding="utf-8", errors="ignore") as fh:
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        txt = fh.read(64).strip()
                        if txt.isdigit() and (int(txt) in live_strix_pids or _pid_is_alive(int(txt))):
                            is_held = True
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    except BlockingIOError:
                        is_held = True
            except OSError:
                is_held = True
            if is_held:
                preserved_locks.append(str(lf))
                continue
            if not dry_run:
                try:
                    lf.unlink(missing_ok=True)
                except OSError:
                    continue
            removed_locks.append(str(lf))

    # 3. Orphaned STRIX-spawned Caido processes (dead parent/controller only; never standalone user Caido)
    if clean_caido and not live_strix_pids:
        for p in Path("/proc").iterdir():
            if not p.name.isdigit():
                continue
            cpid = int(p.name)
            if cpid <= 1 or cpid == os.getpid():
                continue
            try:
                cmd = (p / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore")
            except OSError:
                continue
            if ("caido" in cmd.lower()) and any(k in cmd for k in ("strix-caido", "/.strix/", "strix_runs")):
                if not dry_run:
                    try:
                        os.kill(cpid, signal.SIGTERM)
                    except OSError:
                        pass
                reaped_caido_pids.append(cpid)

    # 4. Abandoned STRIX Docker containers (strictly label/image-verified & dead owner PID; preserves mounts!)
    if clean_docker and docker_sock and os.path.exists(docker_sock):
        code, body = _docker_unix_request(docker_sock, "GET", "/containers/json?all=1")
        if code == 200 and body:
            try:
                containers = json.loads(body.decode("utf-8", errors="ignore"))
            except Exception:
                containers = []
            for c in (containers if isinstance(containers, list) else []):
                cid = str((c or {}).get("Id") or "")
                if not cid:
                    continue
                lbls = dict((c or {}).get("Labels") or {})
                img = str((c or {}).get("Image") or "")
                state_s = str((c or {}).get("State") or "").lower()
                mounts = list((c or {}).get("Mounts") or [])
                is_strix_managed = lbls.get("strix.managed") == "true"
                is_strix_sandbox = "strix-sandbox" in img

                if not is_strix_managed and not is_strix_sandbox:
                    continue

                ctrl_pid_s = str(lbls.get("strix.controller_pid") or "").strip()
                if ctrl_pid_s.isdigit():
                    cpid = int(ctrl_pid_s)
                    if cpid == os.getpid() or cpid in live_strix_pids or _pid_is_alive(cpid):
                        preserved_containers.append(cid[:12])
                        continue
                else:
                    # Without explicit dead controller_pid, ONLY clean exited zero-mount strix-sandbox containers when idle
                    if state_s not in ("exited", "dead") or mounts or live_strix_pids:
                        preserved_containers.append(cid[:12])
                        continue

                if not dry_run:
                    _docker_unix_request(docker_sock, "POST", f"/containers/{cid}/stop?t=1")
                    # Notice: NO `?v=1` volume deletion when mounts exist — preserve all mounted data!
                    del_q = "?force=1" if mounts else "?force=1&v=1"
                    rc_d, _ = _docker_unix_request(docker_sock, "DELETE", f"/containers/{cid}{del_q}")
                    if rc_d in (200, 204, 404):
                        removed_containers.append(cid[:12])
                else:
                    removed_containers.append(cid[:12])

    # 5. Stale 'running' DB records in assessment_runs, methodology_run_state & nexus_hypotheses ( ONLY when idle! )
    if reconcile_stale_db_records and not live_strix_pids and prj_root.is_dir():
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        try:
            from nexus.knowledge_graph import KnowledgeGraph
        except Exception:
            KnowledgeGraph = None  # type: ignore[assignment]

        for db_s in sorted(glob.glob(str(prj_root / "PRJ-*" / "state.db"))):
            db_f = Path(db_s)
            pid_name = db_f.parent.name
            # Skip if an active lock exists in this project
            if any(Path(lk).exists() for lk in glob.glob(str(db_f.parent / "*.lock"))):
                continue
            try:
                con = sqlite3.connect(str(db_f), timeout=3.0)
                try:
                    tabs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    dirty = False
                    had_stale_run = False
                    if "assessment_runs" in tabs:
                        acols = [r[1] for r in con.execute("PRAGMA table_info(assessment_runs)")]
                        id_col = "run_id" if "run_id" in acols else acols[0]
                        stale_rows = con.execute(
                            f"SELECT {id_col} FROM assessment_runs WHERE status='running'"
                        ).fetchall()
                        if stale_rows:
                            had_stale_run = True
                            if not dry_run:
                                if "completed_at" in acols:
                                    con.execute(
                                        "UPDATE assessment_runs SET status='interrupted', completed_at=COALESCE(completed_at, ?) WHERE status='running'",
                                        (now_iso,),
                                    )
                                else:
                                    con.execute("UPDATE assessment_runs SET status='interrupted' WHERE status='running'")
                                dirty = True
                            for (rid_v,) in stale_rows:
                                reconciled_runs.append((pid_name, str(rid_v)))

                    if "methodology_run_state" in tabs:
                        # Reconcile orphaned 'running' methodology rows only when 0 runs in this project are 'running'
                        rem_running_runs = 0
                        if "assessment_runs" in tabs and not dry_run:
                            rem_running_runs = con.execute(
                                "SELECT COUNT(*) FROM assessment_runs WHERE status='running'"
                            ).fetchone()[0]
                        if rem_running_runs == 0:
                            m_cnt = con.execute(
                                "SELECT COUNT(*) FROM methodology_run_state WHERE status='running'"
                            ).fetchone()[0]
                            if m_cnt > 0:
                                if not dry_run:
                                    mcols = [r[1] for r in con.execute("PRAGMA table_info(methodology_run_state)")]
                                    if "updated_at" in mcols:
                                        con.execute(
                                            "UPDATE methodology_run_state SET status='interrupted', updated_at=? WHERE status='running'",
                                            (now_iso,),
                                        )
                                    else:
                                        con.execute(
                                            "UPDATE methodology_run_state SET status='interrupted' WHERE status='running'"
                                        )
                                    dirty = True
                                reconciled_methodologies += int(m_cnt)

                    if dirty:
                        con.commit()
                finally:
                    con.close()

                if had_stale_run and not dry_run and KnowledgeGraph is not None:
                    h_res = KnowledgeGraph(db_f).reconcile_hypotheses_lifecycle(
                        terminal_run_status="interrupted"
                    )
                    reconciled_hypotheses += sum(
                        int(h_res.get(k, 0))
                        for k in (
                            "unverified_confirmed_demoted",
                            "duplicates_marked",
                            "confirmed_verified",
                            "refuted_verified",
                            "interrupted_marked",
                            "timed_out_marked",
                            "inconclusive_marked",
                            "needs_followup_marked",
                        )
                    )
            except Exception:
                pass

    return {
        "ok": True,
        "dry_run": dry_run,
        "live_strix_pids_detected": sorted(live_strix_pids),
        "removed_tmp_files": removed_tmp_files,
        "preserved_tmp_files_count": len(preserved_tmp_files),
        "removed_mei_dirs": removed_mei_dirs,
        "preserved_mei_dirs_count": len(preserved_mei_dirs),
        "removed_stale_locks": removed_locks,
        "preserved_locks_count": len(preserved_locks),
        "removed_orphan_containers": removed_containers,
        "preserved_containers_count": len(preserved_containers),
        "reaped_orphan_caido_pids": reaped_caido_pids,
        "reconciled_stale_assessment_runs": reconciled_runs,
        "reconciled_stale_methodology_rows": reconciled_methodologies,
        "reconciled_stale_hypotheses": reconciled_hypotheses,
    }


def discover_active_running_project_and_run_ids(
    *,
    projects_root: str | Path = DEFAULT_PROJECTS_ROOT,
    tmp_root: str | Path = "/tmp",
) -> tuple[set[str], set[str]]:
    """
    Identify projects and specific run_ids that have a GENUINELY ACTIVE assessment in flight right now.
    An open interactive `strix-tui` prompt whose bound run has already finished (`status='completed'` in SQLite
    and `run.json` + all native agents completed/idle) does NOT mark finished historical runs as active.
    """
    prj_root = Path(projects_root)
    tmp_p = Path(tmp_root)
    active_projects: set[str] = set()
    active_runs: set[str] = set()
    prj_re = re.compile(r"\b(PRJ-[A-Za-z0-9_-]{4,})\b")
    run_re = re.compile(r"\b(RUN-[A-Za-z0-9_-]{4,})\b")

    # 1. Inspect /proc cmdlines for direct non-interactive CLI/controller processes referencing PRJ-* / RUN-*
    proc_root = Path("/proc")
    if proc_root.is_dir():
        for p in proc_root.iterdir():
            if not p.name.isdigit():
                continue
            pid = int(p.name)
            if pid in (os.getpid(), os.getppid()):
                continue
            try:
                argv = [a.decode("utf-8", errors="ignore") for a in (p / "cmdline").read_bytes().split(b"\x00") if a]
            except OSError:
                continue
            if not _is_strix_assessment_argv(
                argv,
                ("docker_egress_controller.py", "egress_guard.py", "universal_hook.py"),
            ):
                continue
            cmd = " ".join(argv)
            for mp in prj_re.finditer(cmd):
                active_projects.add(mp.group(1))
            for mr in run_re.finditer(cmd):
                active_runs.add(mr.group(1))

    # 2. Inspect interactive session files in tmp_root
    if tmp_p.is_dir():
        for sf in tmp_p.glob("strix-interactive-*.json"):
            try:
                st = json.loads(sf.read_text(encoding="utf-8", errors="ignore"))
                if not isinstance(st, dict):
                    continue
                spid = int(st.get("session_pid") or 0)
                if spid <= 1 or not _pid_is_alive(spid):
                    continue
                candidates = [
                    (
                        str(st.get("project_id") or "").strip(),
                        str(st.get("run_id") or "").strip(),
                        str(st.get("native_run_dir") or "").strip(),
                    )
                ]
                for br in (st.get("bound_runs") or []):
                    if isinstance(br, dict):
                        candidates.append((
                            str(br.get("project_id") or "").strip(),
                            str(br.get("run_id") or "").strip(),
                            str(br.get("native_run_dir") or "").strip(),
                        ))
                for pid_s, rid_s, nrd_s in dict.fromkeys(candidates):
                    is_actively_executing = False
                    if nrd_s and Path(nrd_s).is_dir():
                        aj_p = Path(nrd_s) / ".state" / "agents.json"
                        if aj_p.is_file():
                            aj = json.loads(aj_p.read_text(encoding="utf-8", errors="ignore"))
                            statuses = aj.get("statuses") or {}
                            wait_kinds = aj.get("wait_kinds") or {}
                            if any(str(v or "").lower() in ("running", "executing") for v in statuses.values()):
                                is_actively_executing = True
                            elif any(str(w or "").lower() == "agents" and str(statuses.get(k) or "").lower() == "waiting" for k, w in wait_kinds.items()):
                                adb_p = Path(nrd_s) / ".state" / "agents.db"
                                if adb_p.is_file() and (time.time() - adb_p.stat().st_mtime) <= 120.0:
                                    is_actively_executing = True
                    if pid_s and (prj_root / pid_s / "state.db").is_file() and rid_s:
                        con = sqlite3.connect(f"file:{prj_root / pid_s / 'state.db'}?mode=ro", uri=True, timeout=1.5)
                        try:
                            rrow = con.execute("SELECT status, ended_at FROM assessment_runs WHERE run_id=?", (rid_s,)).fetchone()
                            if rrow and str(rrow[0] or "").lower() in ("running", "executing", "active", "in_progress") and not rrow[1]:
                                is_actively_executing = True
                        except Exception:
                            pass
                        finally:
                            con.close()
                    if is_actively_executing:
                        if pid_s:
                            active_projects.add(pid_s)
                        if rid_s:
                            active_runs.add(rid_s)
            except Exception:
                continue

    return active_projects, active_runs


_ACTIVE_DISCOVERY_CACHE: tuple[str, str, float, set[str], set[str]] | None = None


def discover_active_running_project_and_run_ids_cached(
    *,
    projects_root: str | Path = DEFAULT_PROJECTS_ROOT,
    tmp_root: str | Path = "/tmp",
    ttl_sec: float = 2.0,
) -> tuple[set[str], set[str]]:
    """Cached wrapper around `discover_active_running_project_and_run_ids` for fast read-only checks."""
    global _ACTIVE_DISCOVERY_CACHE
    pr_s = str(projects_root)
    tr_s = str(tmp_root)
    now_m = time.monotonic()
    hit = _ACTIVE_DISCOVERY_CACHE
    if hit is not None and hit[0] == pr_s and hit[1] == tr_s and (now_m - hit[2]) < max(0.1, ttl_sec):
        return set(hit[3]), set(hit[4])
    prjs, runs = discover_active_running_project_and_run_ids(projects_root=projects_root, tmp_root=tmp_root)
    _ACTIVE_DISCOVERY_CACHE = (pr_s, tr_s, time.monotonic(), set(prjs), set(runs))
    return prjs, runs


def reconcile_historical_lifecycle_states(
    *,
    projects_root: str | Path = DEFAULT_PROJECTS_ROOT,
    tmp_root: str | Path = "/tmp",
    dry_run: bool = True,
    active_project_ids_override: set[str] | None = None,
    active_run_ids_override: set[str] | None = None,
    target_project_ids: set[str] | None = None,
    preview_closed_runs_in_active_projects: bool = False,
) -> dict[str, Any]:
    """
    Phase 4.8.3 Truthful Historical Lifecycle Reconciliation (`dry_run=True` preview by default).
      - Strictly preserves active assessment runs and held project locks.
      - Never deletes historical findings, verification records, chains, hypotheses, tasks, or evidence.
      - Never rewrites valid historical ACCEPTED/REJECTED independent verification verdicts or fabricates confirmations.
      - Wraps per-project mutations in a single atomic SQLite transaction (`BEGIN IMMEDIATE ... COMMIT` / `ROLLBACK`)
        and records an append-only audit log in `lifecycle_reconciliation_audit`.
      - 100% idempotent across repeated invocations.
    """
    from nexus.attack_chain_engine import classify_attack_chain_impact, compute_chain_seal
    from nexus.finding_accuracy import validate_verification_record_integrity
    from nexus.knowledge_graph import KnowledgeGraph, task_has_documented_supporting_records

    prj_root = Path(projects_root)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    det_prjs, det_runs = discover_active_running_project_and_run_ids(projects_root=prj_root, tmp_root=tmp_root)
    active_prjs = set(active_project_ids_override) if active_project_ids_override is not None else det_prjs
    active_runs = set(active_run_ids_override) if active_run_ids_override is not None else det_runs

    live_statuses = {"running", "executing", "active", "in_progress", "started"}
    interrupted_statuses = {
        "interrupted", "interrupted_stale_reconciled", "timed_out", "timeout",
        "failed", "error", "stopped", "cancelled", "stale", "aborted",
    }

    totals = {
        "projects_scanned": 0,
        "projects_modified": 0,
        "skipped_locked_or_active_projects": [],
        "skipped_active_runs": [],
        "stale_runs_closed_interrupted": 0,
        "findings_reconciled": {
            "unverified_to_not_verified": 0,
            "unverified_to_interrupted": 0,
            "unverified_to_blocked": 0,
            "rejected_synced_false_positive": 0,
            "accepted_preserved": 0,
            "accepted_synced_or_normalized": 0,
            "terminal_raw_state_normalized": 0,
            "already_terminal_unchanged": 0,
        },
        "chains_reconciled": {
            "to_rejected": 0,
            "to_not_evaluated": 0,
            "to_interrupted": 0,
            "to_inconclusive": 0,
            "already_terminal_unchanged": 0,
        },
        "tasks_reconciled": {
            "to_not_executed": 0,
            "to_interrupted": 0,
            "unbacked_completed_to_unknown": 0,
            "already_terminal_unchanged": 0,
        },
        "hypotheses_reconciled": {
            "confirmed_verified": 0,
            "refuted_verified": 0,
            "evidence_observed_marked": 0,
            "untested_marked": 0,
            "contradictory_marked": 0,
            "inconclusive_marked": 0,
            "interrupted_marked": 0,
            "timed_out_marked": 0,
            "duplicates_marked": 0,
            "dual_account_gated": 0,
            "unverified_confirmed_demoted": 0,
            "closed_awaiting_ver_resolved": 0,
        },
        "audit_entries_recorded": 0,
        "total_audited_mutations": 0,
    }
    per_project_preview: list[dict[str, Any]] = []

    if not prj_root.is_dir():
        return {"ok": True, "dry_run": dry_run, "reconciled_at": now_iso, "totals": totals, "projects": per_project_preview}

    for pdir in sorted(prj_root.glob("PRJ-*")):
        if target_project_ids is not None and pdir.name not in target_project_ids:
            continue
        db_f = pdir / "state.db"
        if not db_f.is_file():
            continue
        totals["projects_scanned"] += 1
        pid_name = pdir.name

        # Check active flock on any *.lock file in project directory
        lock_held = False
        for lf in pdir.glob("*.lock"):
            try:
                with open(lf, "r+", encoding="utf-8", errors="ignore") as fh:
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    except BlockingIOError:
                        lock_held = True
                        break
            except OSError:
                continue
        is_proj_active = lock_held or (pid_name in active_prjs)
        if is_proj_active and not (dry_run and preview_closed_runs_in_active_projects):
            totals["skipped_locked_or_active_projects"].append(pid_name)
            continue

        emergency_stop = (pdir / "EMERGENCY_STOP").is_file()
        p_changes: dict[str, Any] = {
            "project_id": pid_name,
            "project_currently_active": is_proj_active,
            "stale_runs": 0,
            "findings": 0,
            "chains": 0,
            "tasks": 0,
            "hypotheses": 0,
            "by_run": {},
        }
        audit_batch: list[tuple[str, str, str, str, str, str, str]] = []

        if dry_run:
            con = sqlite3.connect(f"file:{db_f}?mode=ro", uri=True, timeout=10.0)
        else:
            con = sqlite3.connect(str(db_f), timeout=10.0)
            con.isolation_level = None  # Explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK transaction control
        con.row_factory = sqlite3.Row
        try:
            con.execute("PRAGMA busy_timeout=5000")
            tabs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "assessment_runs" not in tabs:
                continue

            if not dry_run:
                con.execute("BEGIN IMMEDIATE")
                if "run_findings" in tabs:
                    con.execute("DROP TRIGGER IF EXISTS trg_guard_closed_run_findings_lifecycle")
                    con.execute(
                        """
                        CREATE TRIGGER trg_guard_closed_run_findings_lifecycle
                        AFTER UPDATE OF classification ON run_findings
                        WHEN UPPER(TRIM(NEW.classification)) IN ('AWAITING_VERIFICATION', 'CANDIDATE', 'UNVERIFIED', 'LIKELY')
                         AND UPPER(REPLACE(TRIM(OLD.classification), ' ', '_')) IN (
                             'NOT_VERIFIED', 'INTERRUPTED', 'BLOCKED', 'CONFIRMED',
                             'FALSE_POSITIVE', 'REJECTED', 'INCONCLUSIVE', 'INDEPENDENTLY_ACCEPTED', 'NOT_CONFIRMED'
                         )
                         AND COALESCE(
                             (SELECT LOWER(TRIM(status)) FROM assessment_runs WHERE run_id = NEW.run_id ORDER BY rowid DESC LIMIT 1),
                             'running'
                         ) NOT IN ('running', 'executing', 'active', 'in_progress', 'started')
                        BEGIN
                            UPDATE run_findings SET classification = OLD.classification WHERE id = NEW.id;
                        END
                        """
                    )
                con.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lifecycle_reconciliation_audit (
                        audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        reconciled_at TEXT NOT NULL,
                        run_id TEXT NOT NULL DEFAULT '',
                        entity_type TEXT NOT NULL,
                        entity_id TEXT NOT NULL,
                        previous_state TEXT NOT NULL,
                        new_state TEXT NOT NULL,
                        reason TEXT NOT NULL
                    )
                    """
                )
                con.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lifecycle_reconciliation_snapshots (
                        snap_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        reconciled_at TEXT NOT NULL,
                        table_name TEXT NOT NULL,
                        row_pk_col TEXT NOT NULL,
                        row_pk_val TEXT NOT NULL,
                        prev_row_json TEXT NOT NULL
                    )
                    """
                )

            run_rows = [dict(r) for r in con.execute("SELECT * FROM assessment_runs ORDER BY rowid ASC").fetchall()]
            acols = {r[1] for r in con.execute("PRAGMA table_info(assessment_runs)").fetchall()}
            run_status_by_id: dict[str, str] = {}
            proj_has_live_run = False

            from nexus.execution_state import ENDED_RUN_STATUSES, _safe_load_json_obj, _safe_read_run_json
            snap_batch: list[tuple[str, str, str, str, str]] = []

            for rr in run_rows:
                rid = str(rr.get("run_id") or "")
                rst = str(rr.get("status") or "").strip().lower()
                ended_at = str(rr.get("ended_at") or "").strip()
                if rid in active_runs:
                    totals["skipped_active_runs"].append(f"{pid_name}/{rid}")
                    run_status_by_id[rid] = rst
                    proj_has_live_run = True
                    continue
                nrd_s = str(rr.get("native_run_dir") or "").strip()
                sj_obj = _safe_load_json_obj(rr.get("summary_json") or "")
                rj_obj = _safe_read_run_json(nrd_s or str(sj_obj.get("native_run_dir") or ""))
                rj_st = str(rj_obj.get("status") or "").strip().lower()
                rj_end = str(rj_obj.get("end_time") or "").strip()
                sj_st = str(sj_obj.get("native_scan_status") or "").strip().lower()

                needs_close_stale = (rst in live_statuses and not ended_at)
                needs_normalize_ended = (rst in live_statuses and bool(ended_at))
                if needs_close_stale or needs_normalize_ended:
                    if rj_st in ENDED_RUN_STATUSES:
                        target_st = rj_st
                    elif sj_st in ENDED_RUN_STATUSES:
                        target_st = sj_st
                    elif needs_normalize_ended:
                        target_st = "interrupted" if rr.get("interrupted") else "completed"
                    else:
                        target_st = "interrupted"
                    target_intr = 1 if (target_st in interrupted_statuses or target_st == "stopped") else 0
                    # Use authentic run.json end_time if present; NEVER fabricate ended_at = now_iso!
                    auth_ended_at = ended_at or rj_end
                    totals["stale_runs_closed_interrupted"] += 1
                    p_changes["stale_runs"] += 1
                    reason_s = (
                        "ended_at_or_run_json_contradicted_running_status"
                        if (needs_normalize_ended or rj_end or rj_st in ENDED_RUN_STATUSES)
                        else "orphaned_running_run_without_live_process"
                    )
                    audit_batch.append((now_iso, rid, "assessment_run", rid, rst, target_st, reason_s))
                    if not dry_run:
                        snap_batch.append((now_iso, "assessment_runs", "run_id", rid, json.dumps({
                            "status": rr.get("status"),
                            "ended_at": rr.get("ended_at"),
                            "interrupted": rr.get("interrupted"),
                        }, default=str)))
                        if "ended_at" in acols and "interrupted" in acols:
                            con.execute(
                                "UPDATE assessment_runs SET status=?, ended_at=?, interrupted=? WHERE run_id=?",
                                (target_st, auth_ended_at, target_intr, rid),
                            )
                        else:
                            con.execute("UPDATE assessment_runs SET status=? WHERE run_id=?", (target_st, rid))
                    rst = target_st
                run_status_by_id[rid] = rst

            # Pre-index verification_records per (run_id, target_type, target_id) and historical evidence_records
            from nexus.finding_accuracy import select_authoritative_verification_record
            ver_lists_by_run_finding: dict[tuple[str, str], list[dict[str, Any]]] = {}
            rej_fids_by_run: dict[str, set[str]] = {}
            known_ev_ids: set[str] | None = None
            hist_ev_by_run_fid: dict[tuple[str, str], list[str]] = {}
            if "evidence_records" in tabs:
                er_all = con.execute("SELECT evidence_id, run_id, finding_id FROM evidence_records").fetchall()
                if er_all:
                    known_ev_ids = set()
                    for er_row in er_all:
                        eid_s = str(er_row[0] or "").strip()
                        erid_s = str(er_row[1] or "").strip()
                        efid_s = str(er_row[2] or "").strip()
                        if eid_s:
                            known_ev_ids.add(eid_s)
                        if eid_s and efid_s:
                            hist_ev_by_run_fid.setdefault((erid_s, efid_s), []).append(eid_s)
                            hist_ev_by_run_fid.setdefault(("", efid_s), []).append(eid_s)
            if "verification_records" in tabs:
                for vr in con.execute("SELECT * FROM verification_records ORDER BY rowid ASC").fetchall():
                    vd = dict(vr)
                    v_rid = str(vd.get("run_id") or "")
                    v_tt = str(vd.get("target_type") or "finding")
                    v_tid = str(vd.get("target_id") or "")
                    if v_tt == "finding" and v_tid:
                        ver_lists_by_run_finding.setdefault((v_rid, v_tid), []).append(vd)

            # 1. Reconcile run_findings on closed runs
            if "run_findings" in tabs:
                for fr in con.execute("SELECT * FROM run_findings ORDER BY id ASC").fetchall():
                    fd = dict(fr)
                    rid = str(fd.get("run_id") or "")
                    if rid in active_runs:
                        continue
                    rst = run_status_by_id.get(rid, "completed")
                    if rst in live_statuses:
                        continue
                    fid = str(fd.get("finding_id") or "")
                    cur_cls = str(fd.get("classification") or "").strip()
                    cur_cls_up = cur_cls.upper().replace(" ", "_")
                    try:
                        raw_obj = json.loads(fd.get("raw_json") or "{}") if fd.get("raw_json") else {}
                    except Exception:
                        raw_obj = {}
                    if not isinstance(raw_obj, dict):
                        raw_obj = {}

                    f_for_chk = {**raw_obj, **fd, "finding_id": fid, "project_id": pid_name, "run_id": rid, "raw": raw_obj}
                    cand_vlist = list(ver_lists_by_run_finding.get((rid, fid)) or [])
                    if not cand_vlist and rid:
                        cand_vlist = list(ver_lists_by_run_finding.get(("", fid)) or [])
                    hist_eids = list(dict.fromkeys(
                        list(hist_ev_by_run_fid.get((rid, fid)) or [])
                        + list(hist_ev_by_run_fid.get(("", fid)) or [])
                    ))
                    vrec, chk = select_authoritative_verification_record(
                        cand_vlist,
                        finding=f_for_chk,
                        historical_evidence_ids=hist_eids,
                        known_evidence_ids=known_ev_ids,
                    )
                    is_intr = rst in interrupted_statuses
                    is_blk = emergency_stop or rst == "blocked"

                    new_cls = cur_cls
                    new_vst = str(raw_obj.get("verification_state") or "")
                    reason = ""

                    if vrec is not None and chk is not None:
                        verd_up = str(vrec.get("verdict") or "").upper()
                        if chk["valid"] and verd_up == "ACCEPTED" and bool(vrec.get("independent_verified")):
                            totals["findings_reconciled"]["accepted_preserved"] += 1
                            if cur_cls != "Confirmed" or new_vst != "CONFIRMED":
                                new_cls = "Confirmed"
                                new_vst = "CONFIRMED"
                                reason = "synced_valid_independent_ag12_acceptance"
                                totals["findings_reconciled"]["accepted_synced_or_normalized"] += 1
                            else:
                                continue
                        elif chk["valid"] and verd_up == "REJECTED":
                            rej_fids_by_run.setdefault(rid, set()).add(fid)
                            if cur_cls not in ("False Positive", "Rejected") or new_vst != "REJECTED":
                                new_cls = "False Positive"
                                new_vst = "REJECTED"
                                reason = "synced_independent_ag12_rejection"
                                totals["findings_reconciled"]["rejected_synced_false_positive"] += 1
                            else:
                                totals["findings_reconciled"]["already_terminal_unchanged"] += 1
                                continue
                        elif chk["valid"] and verd_up == "INCONCLUSIVE":
                            if cur_cls != "Inconclusive" or new_vst != "INCONCLUSIVE":
                                new_cls = "Inconclusive"
                                new_vst = "INCONCLUSIVE"
                                reason = "synced_independent_ag12_inconclusive"
                                totals["findings_reconciled"]["terminal_raw_state_normalized"] += 1
                            else:
                                totals["findings_reconciled"]["already_terminal_unchanged"] += 1
                                continue
                        else:
                            # Invalid/tampered verification record on closed run -> fail closed to Not_Verified / Interrupted
                            target_cls = "Blocked" if is_blk else ("Interrupted" if is_intr else "Not_Verified")
                            target_vst = target_cls.upper()
                            if cur_cls == target_cls and new_vst.upper() == target_vst:
                                totals["findings_reconciled"]["already_terminal_unchanged"] += 1
                                continue
                            new_cls = target_cls
                            new_vst = target_vst
                            reason = f"invalid_verification_record_closed_run:{','.join(chk.get('reasons') or ['invalid'])}"
                            if new_cls == "Blocked":
                                totals["findings_reconciled"]["unverified_to_blocked"] += 1
                            elif new_cls == "Interrupted":
                                totals["findings_reconciled"]["unverified_to_interrupted"] += 1
                            else:
                                totals["findings_reconciled"]["unverified_to_not_verified"] += 1
                    else:
                        # Zero verification_records row exists for (rid, fid) on this closed run
                        if cur_cls_up in ("NOT_VERIFIED", "INTERRUPTED", "BLOCKED", "FALSE_POSITIVE", "REJECTED", "NOT_CONFIRMED"):
                            if new_vst.upper() in ("", "AWAITING_VERIFICATION", "CONFIRMED"):
                                new_vst = "REJECTED" if cur_cls_up in ("FALSE_POSITIVE", "REJECTED") else cur_cls_up
                                reason = "normalized_raw_verification_state_on_closed_run"
                                totals["findings_reconciled"]["terminal_raw_state_normalized"] += 1
                            else:
                                totals["findings_reconciled"]["already_terminal_unchanged"] += 1
                                continue
                        elif cur_cls_up == "INCONCLUSIVE":
                            if new_vst.upper() != "INCONCLUSIVE":
                                new_vst = "INCONCLUSIVE"
                                reason = "normalized_inconclusive_verification_state"
                                totals["findings_reconciled"]["terminal_raw_state_normalized"] += 1
                            else:
                                totals["findings_reconciled"]["already_terminal_unchanged"] += 1
                                continue
                        else:
                            # Unverified Confirmed / Likely / AWAITING_VERIFICATION / Unverified on closed run
                            if is_blk:
                                new_cls = "Blocked"
                                new_vst = "BLOCKED"
                                totals["findings_reconciled"]["unverified_to_blocked"] += 1
                            elif is_intr:
                                new_cls = "Interrupted"
                                new_vst = "INTERRUPTED"
                                totals["findings_reconciled"]["unverified_to_interrupted"] += 1
                            else:
                                new_cls = "Not_Verified"
                                new_vst = "NOT_VERIFIED"
                                totals["findings_reconciled"]["unverified_to_not_verified"] += 1
                            reason = f"closed_run_{rst}_without_independent_ag12_verification_record"

                    if new_cls != cur_cls or str(raw_obj.get("verification_state") or "") != new_vst:
                        p_changes["findings"] += 1
                        p_changes["by_run"].setdefault(rid, {"status": rst, "findings": 0, "chains": 0, "tasks": 0})["findings"] += 1
                        audit_batch.append((now_iso, rid, "run_finding", fid, cur_cls or "EMPTY", new_cls, reason))
                        if not dry_run:
                            raw_obj["independent_verified"] = (new_vst == "CONFIRMED")
                            raw_obj["verification_state"] = new_vst
                            raw_obj.setdefault("lifecycle_audit", []).append({
                                "at": now_iso,
                                "from_classification": cur_cls,
                                "to_classification": new_cls,
                                "verification_state": new_vst,
                                "reason": reason,
                            })
                            con.execute(
                                "UPDATE run_findings SET classification=?, raw_json=? WHERE id=?",
                                (new_cls, json.dumps(raw_obj, default=str), fd["id"]),
                            )

            # 2. Reconcile attack_chains on closed runs
            if "attack_chains" in tabs:
                for cr in con.execute("SELECT * FROM attack_chains ORDER BY rowid ASC").fetchall():
                    cd = dict(cr)
                    rid = str(cd.get("run_id") or "")
                    if rid in active_runs:
                        continue
                    rst = run_status_by_id.get(rid, "completed")
                    if rst in live_statuses:
                        continue
                    cid = str(cd.get("chain_id") or "")
                    cur_vs = str(cd.get("validation_state") or "DISCOVERED").upper()
                    cur_iv = str(cd.get("independent_verification_state") or "PENDING").upper()
                    notes_cur = str(cd.get("verification_notes") or "")

                    if cur_vs == "CONFIRMED" and cur_iv == "ACCEPTED" and bool(cd.get("verified_by")):
                        totals["chains_reconciled"]["already_terminal_unchanged"] += 1
                        continue
                    if cur_vs == "REJECTED":
                        totals["chains_reconciled"]["already_terminal_unchanged"] += 1
                        continue
                    if cur_vs == "INCONCLUSIVE" and "[PHASE48_3_CLOSED:" in notes_cur:
                        totals["chains_reconciled"]["already_terminal_unchanged"] += 1
                        continue

                    try:
                        rel_ids = {str(x) for x in json.loads(cd.get("related_finding_ids_json") or "[]") if x}
                    except Exception:
                        rel_ids = set()
                    try:
                        checks_list = json.loads(cd.get("validation_checks_json") or "[]")
                        if not isinstance(checks_list, list):
                            checks_list = []
                    except Exception:
                        checks_list = []

                    non_trans = [ck for ck in checks_list if isinstance(ck, dict) and ck.get("event") != "lifecycle_transition"]
                    only_passive = (not non_trans) or all(str(ck.get("check") or "") == "evidence_sufficiency_review" for ck in non_trans)
                    rej_set = rej_fids_by_run.get(rid, set())
                    is_intr = rst in interrupted_statuses

                    if rel_ids and (rel_ids & rej_set):
                        new_vs = "REJECTED"
                        closure_cls = "REJECTED"
                        hit_rej = sorted(rel_ids & rej_set)[0]
                        note_msg = f"[PHASE48_3_CLOSED:REJECTED] Constituent finding {hit_rej} independently rejected."
                        totals["chains_reconciled"]["to_rejected"] += 1
                    elif is_intr:
                        new_vs = "INCONCLUSIVE"
                        closure_cls = "INTERRUPTED"
                        note_msg = f"[PHASE48_3_CLOSED:INTERRUPTED] Run {rid} terminated ({rst}) before chain relationship evaluation."
                        totals["chains_reconciled"]["to_interrupted"] += 1
                    elif cur_vs == "DISCOVERED" or only_passive:
                        new_vs = "INCONCLUSIVE"
                        closure_cls = "NOT_EVALUATED"
                        note_msg = "[PHASE48_3_CLOSED:NOT_EVALUATED] Candidate relationship closed without chain-level evaluation or independent AG-12 verification."
                        totals["chains_reconciled"]["to_not_evaluated"] += 1
                    else:
                        new_vs = "INCONCLUSIVE"
                        closure_cls = "INCONCLUSIVE"
                        note_msg = "[PHASE48_3_CLOSED:INCONCLUSIVE] Partial chain evaluation lacked independent AG-12 relationship confirmation."
                        totals["chains_reconciled"]["to_inconclusive"] += 1

                    p_changes["chains"] += 1
                    p_changes["by_run"].setdefault(rid, {"status": rst, "findings": 0, "chains": 0, "tasks": 0})["chains"] += 1
                    audit_batch.append((now_iso, rid, "attack_chain", cid, f"{cur_vs}/{cur_iv}", f"{new_vs}/{closure_cls}", note_msg))
                    if not dry_run:
                        new_iv = cur_iv if (cur_iv not in ("PENDING", "AWAITING_VERIFICATION") or new_vs == "REJECTED") else "NOT_VERIFIED"
                        checks_list.append({
                            "event": "lifecycle_transition",
                            "from": cur_vs,
                            "to": new_vs,
                            "closure_classification": closure_cls,
                            "reason": note_msg,
                            "at": now_iso,
                        })
                        new_notes = (f"{notes_cur} | {note_msg}".strip(" |") if notes_cur else note_msg)[:600]
                        try:
                            eps_l = json.loads(cd.get("endpoints_json") or "[]")
                            ev_l = json.loads(cd.get("evidence_refs_json") or "[]")
                            rf_l = json.loads(cd.get("related_finding_ids_json") or "[]")
                        except Exception:
                            eps_l, ev_l, rf_l = [], [], []
                        ch_for_seal = {
                            "chain_id": cid,
                            "project_id": cd.get("project_id", pid_name),
                            "run_id": rid,
                            "title": cd.get("title", ""),
                            "related_finding_ids": rf_l,
                            "endpoints": eps_l,
                            "evidence_refs": ev_l,
                            "validation_state": new_vs,
                            "independent_verification_state": new_iv,
                            "verified_by": cd.get("verified_by", ""),
                            "business_impact": cd.get("business_impact", ""),
                            "potential_impact": cd.get("potential_impact", ""),
                        }
                        imp = classify_attack_chain_impact(ch_for_seal)
                        ch_for_seal.update(imp)
                        new_seal = compute_chain_seal(ch_for_seal)
                        con.execute(
                            """
                            UPDATE attack_chains
                            SET validation_state=?, independent_verification_state=?, verification_notes=?,
                                validation_checks_json=?, chain_classification=?, demonstrated_impact=?,
                                seal_sha256=?, updated_at=?
                            WHERE chain_id=?
                            """,
                            (
                                new_vs, new_iv, new_notes, json.dumps(checks_list, default=str),
                                imp["chain_classification"], imp["demonstrated_impact"][:600],
                                new_seal, now_iso, cid,
                            ),
                        )

            # 3. Reconcile tool_investigation_tasks on closed runs
            if "tool_investigation_tasks" in tabs:
                for tr in con.execute("SELECT * FROM tool_investigation_tasks ORDER BY rowid ASC").fetchall():
                    td = dict(tr)
                    rid = str(td.get("run_id") or "")
                    if rid in active_runs:
                        continue
                    rst = run_status_by_id.get(rid, "completed")
                    if rst in live_statuses:
                        continue
                    tid = str(td.get("task_id") or "")
                    cur_ts = str(td.get("status") or "").strip().lower()
                    is_intr = rst in interrupted_statuses
                    new_ts = ""
                    reason_t = ""

                    if cur_ts in ("running", "executing", "in_progress"):
                        new_ts = "interrupted"
                        reason_t = f"task_still_{cur_ts}_when_run_{rst}_closed"
                        totals["tasks_reconciled"]["to_interrupted"] += 1
                    elif cur_ts in ("assigned", "dispatched"):
                        if is_intr or bool(str(td.get("started_at") or "").strip()):
                            new_ts = "interrupted"
                            reason_t = f"assigned_task_interrupted_on_{rst}_run"
                            totals["tasks_reconciled"]["to_interrupted"] += 1
                        else:
                            new_ts = "not_executed"
                            reason_t = "assigned_task_never_started_before_run_completed"
                            totals["tasks_reconciled"]["to_not_executed"] += 1
                    elif cur_ts in ("planned", "queued", "queued_for_native", "planned_by_native"):
                        new_ts = "not_executed"
                        reason_t = f"{cur_ts}_task_not_executed_in_closed_run"
                        totals["tasks_reconciled"]["to_not_executed"] += 1
                    elif cur_ts in ("completed", "verified", "done") and not task_has_documented_supporting_records(td):
                        new_ts = "unknown"
                        reason_t = "completed_claim_without_supporting_outcome_or_evidence"
                        totals["tasks_reconciled"]["unbacked_completed_to_unknown"] += 1
                    else:
                        totals["tasks_reconciled"]["already_terminal_unchanged"] += 1
                        continue

                    p_changes["tasks"] += 1
                    p_changes["by_run"].setdefault(rid, {"status": rst, "findings": 0, "chains": 0, "tasks": 0})["tasks"] += 1
                    audit_batch.append((now_iso, rid, "tool_investigation_task", tid, cur_ts or "EMPTY", new_ts, reason_t))
                    if not dry_run:
                        prev_out = str(td.get("outcome") or "").strip()
                        tag = f"[PHASE48_3:{new_ts.upper()} from={cur_ts} at={now_iso}]"
                        upd_out = f"{prev_out} | {tag}".strip(" |") if prev_out else tag
                        # Preserve authentic completed_at only (never fabricate reconciler timestamp as task completion)
                        comp_at = str(td.get("completed_at") or "").strip()
                        con.execute(
                            "UPDATE tool_investigation_tasks SET status=?, outcome=?, completed_at=? WHERE task_id=?",
                            (new_ts, upd_out[:500], comp_at, tid),
                        )

            if not dry_run:
                if audit_batch:
                    con.executemany(
                        """
                        INSERT INTO lifecycle_reconciliation_audit
                        (reconciled_at, run_id, entity_type, entity_id, previous_state, new_state, reason)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        audit_batch,
                    )
                if snap_batch:
                    con.executemany(
                        """
                        INSERT INTO lifecycle_reconciliation_snapshots
                        (reconciled_at, table_name, row_pk_col, row_pk_val, prev_row_json)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        snap_batch,
                    )
                con.execute("COMMIT")
                totals["audit_entries_recorded"] += len(audit_batch)
        except Exception:
            if not dry_run:
                try:
                    con.execute("ROLLBACK")
                except Exception:
                    pass
            raise
        finally:
            con.close()

        # 4. Reconcile project hypotheses when no run in this project is live
        if not proj_has_live_run and "nexus_hypotheses" in tabs:
            if dry_run:
                # Read-only simulation on an in-memory/temp copy so dry_run=True never mutates disk!
                import tempfile
                with tempfile.TemporaryDirectory(prefix="strix_hyp_preview_") as tdir:
                    tmp_db = Path(tdir) / "state.db"
                    s_c = sqlite3.connect(f"file:{db_f}?mode=ro", uri=True, timeout=3.0)
                    d_c = sqlite3.connect(str(tmp_db))
                    try:
                        s_c.backup(d_c)
                    finally:
                        d_c.close()
                        s_c.close()
                    h_res = KnowledgeGraph(tmp_db).reconcile_hypotheses_lifecycle(upgrade_legacy_inconclusive=True)
            else:
                before_con = sqlite3.connect(f"file:{db_f}?mode=ro", uri=True, timeout=3.0)
                try:
                    before_hyps = {str(r[0]): str(r[1] or "") for r in before_con.execute("SELECT hypothesis_id, status FROM nexus_hypotheses").fetchall()}
                finally:
                    before_con.close()
                h_res = KnowledgeGraph(db_f).reconcile_hypotheses_lifecycle(upgrade_legacy_inconclusive=True)
                # Also resolve any remaining 'Awaiting Independent Verification' on closed projects lacking evidence
                after_con = sqlite3.connect(str(db_f), timeout=5.0)
                try:
                    for hid_a, st_a, sj_a in after_con.execute("SELECT hypothesis_id, status, supporting_json FROM nexus_hypotheses").fetchall():
                        if str(st_a or "") == "Awaiting Independent Verification":
                            try:
                                sl = json.loads(sj_a or "[]")
                            except Exception:
                                sl = []
                            real_sl = [x for x in (sl if isinstance(sl, list) else []) if x and not str(x).startswith("[phase48_")]
                            resolved_st = "Evidence Observed — Unverified" if real_sl else "Inconclusive — Insufficient Evidence"
                            sl.append(f"[phase48_3_reconciled: closed_awaiting_ver_resolved_to={resolved_st} at {now_iso}]")
                            after_con.execute(
                                "UPDATE nexus_hypotheses SET status=?, supporting_json=?, updated_at=? WHERE hypothesis_id=?",
                                (resolved_st, json.dumps(sl), now_iso, hid_a),
                            )
                            totals["hypotheses_reconciled"]["closed_awaiting_ver_resolved"] += 1
                    after_hyps = {str(r[0]): str(r[1] or "") for r in after_con.execute("SELECT hypothesis_id, status FROM nexus_hypotheses").fetchall()}
                    h_audits = [
                        (now_iso, "", "nexus_hypothesis", hid_k, before_hyps.get(hid_k, ""), new_st_v, "phase48_3_hypothesis_reconciliation")
                        for hid_k, new_st_v in after_hyps.items()
                        if before_hyps.get(hid_k, "") != new_st_v
                    ]
                    if h_audits:
                        after_con.executemany(
                            """
                            INSERT INTO lifecycle_reconciliation_audit
                            (reconciled_at, run_id, entity_type, entity_id, previous_state, new_state, reason)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            h_audits,
                        )
                        totals["audit_entries_recorded"] += len(h_audits)
                    after_con.commit()
                finally:
                    after_con.close()

            h_changed = 0
            for hk in (
                "confirmed_verified", "refuted_verified", "evidence_observed_marked",
                "untested_marked", "contradictory_marked", "inconclusive_marked",
                "interrupted_marked", "timed_out_marked", "duplicates_marked",
                "dual_account_gated", "unverified_confirmed_demoted",
            ):
                val_h = int(h_res.get(hk, 0))
                if hk != "contradictory_marked":
                    h_changed += val_h
                totals["hypotheses_reconciled"][hk] += val_h
            p_changes["hypotheses"] += h_changed

        totals["total_audited_mutations"] += len(audit_batch) + int(p_changes.get("hypotheses") or 0)
        if any(p_changes[k] > 0 for k in ("stale_runs", "findings", "chains", "tasks", "hypotheses")):
            totals["projects_modified"] += 1
            per_project_preview.append(p_changes)

    return {
        "ok": True,
        "dry_run": dry_run,
        "reconciled_at": now_iso,
        "totals": totals,
        "projects": per_project_preview,
    }


def rollback_lifecycle_reconciliation(db_path: str | Path, *, reconciled_at: str = "") -> dict[str, Any]:
    """
    Reversibly restore pre-reconciliation `assessment_runs` rows from
    `lifecycle_reconciliation_snapshots` (for a given `reconciled_at` batch or latest batch).
    """
    p = Path(db_path)
    if not p.is_file():
        return {"ok": False, "error": f"DB not found: {p}"}
    con = sqlite3.connect(str(p), timeout=10.0)
    con.isolation_level = None
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA busy_timeout=5000")
        tabs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "lifecycle_reconciliation_snapshots" not in tabs:
            return {"ok": True, "restored_rows": 0, "note": "no_snapshots_table"}
        batch_ts = str(reconciled_at or "").strip()
        if not batch_ts:
            r_latest = con.execute(
                "SELECT reconciled_at FROM lifecycle_reconciliation_snapshots ORDER BY snap_id DESC LIMIT 1"
            ).fetchone()
            if not r_latest:
                return {"ok": True, "restored_rows": 0, "note": "no_snapshots_recorded"}
            batch_ts = str(r_latest[0])
        rows = con.execute(
            "SELECT * FROM lifecycle_reconciliation_snapshots WHERE reconciled_at=? ORDER BY snap_id DESC",
            (batch_ts,),
        ).fetchall()
        restored = 0
        con.execute("BEGIN IMMEDIATE")
        for row in rows:
            if row["table_name"] == "assessment_runs" and row["row_pk_col"] == "run_id":
                prev = json.loads(row["prev_row_json"] or "{}")
                con.execute(
                    "UPDATE assessment_runs SET status=?, ended_at=?, interrupted=? WHERE run_id=?",
                    (prev.get("status"), prev.get("ended_at"), prev.get("interrupted"), row["row_pk_val"]),
                )
                restored += 1
        con.execute("DELETE FROM lifecycle_reconciliation_snapshots WHERE reconciled_at=?", (batch_ts,))
        con.execute("COMMIT")
        return {"ok": True, "reconciled_at": batch_ts, "restored_rows": restored}
    except Exception:
        try:
            con.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        con.close()


PERSISTENT_SERVICE_MARKERS: tuple[str, ...] = (
    "strix_router.py",
    "skill_dashboard.py",
    "strix_keepawake.py",
    "groq-proxy",
    "openrouter-proxy",
    "g4f",
)

SESSION_BACKEND_SCRIPTS: tuple[str, ...] = (
    "strix.real",
    "strix-tui",
    "strix_hud_bar.py",
    "egress_guard.py",
    "docker_egress_controller.py",
    "desktop_sync.py",
    "interactive_session_bridge.py",
    "mcp_kb_server.py",
    "mcp_tool_intel_server.py",
    "mcp_live_intel_server.py",
    "mcp_ctf_intel_server.py",
    "mcp_ctf_top100_server.py",
    "mcp_mobile_sec_server.py",
    "mcp_security_ecosystem_server.py",
)


def is_persistent_strix_service_cmdline(cmd: str) -> bool:
    """Return True if command line belongs to persistent Web UI, Token Usage, Visual Brain, Router, or Keepawake services."""
    low = str(cmd or "").lower()
    return any(m.lower() in low for m in PERSISTENT_SERVICE_MARKERS)


def list_strix_sandbox_container_ids(*, docker_sock: str = REAL_DOCKER_SOCK) -> set[str]:
    """Return IDs of running/existing STRIX sandbox containers (excludes persistent labs)."""
    out: set[str] = set()
    if not docker_sock or not os.path.exists(docker_sock):
        return out
    code, body = _docker_unix_request(docker_sock, "GET", "/containers/json?all=1")
    if code != 200 or not body:
        return out
    try:
        rows = json.loads(body.decode("utf-8", errors="ignore"))
    except Exception:
        return out
    for c in (rows if isinstance(rows, list) else []):
        cid = str((c or {}).get("Id") or "")
        img = str((c or {}).get("Image") or "")
        lbls = dict((c or {}).get("Labels") or {})
        names = [str(n) for n in ((c or {}).get("Names") or [])]
        if (
            lbls.get("strix.managed") == "true"
            or "strix-sandbox" in img
            or any(nm.startswith(("/strix-adp-", "/strix-sandbox")) for nm in names)
        ):
            if cid:
                out.add(cid)
                out.add(cid[:12])
    return out


def _read_proc_ppid_and_cmd() -> tuple[dict[int, int], dict[int, str], dict[int, list[int]]]:
    ppid_of: dict[int, int] = {}
    cmd_of: dict[int, str] = {}
    children_of: dict[int, list[int]] = {}
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return ppid_of, cmd_of, children_of
    for p in proc_root.iterdir():
        if not p.name.isdigit():
            continue
        pid = int(p.name)
        try:
            stat_txt = (p / "stat").read_text(encoding="utf-8", errors="ignore")
            rparen = stat_txt.rfind(")")
            if rparen != -1:
                after = stat_txt[rparen + 2 :].split()
                if len(after) >= 2 and after[1].isdigit():
                    ppid = int(after[1])
                    ppid_of[pid] = ppid
                    children_of.setdefault(ppid, []).append(pid)
            cmd = (p / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
            cmd_of[pid] = cmd
        except OSError:
            continue
    return ppid_of, cmd_of, children_of


def terminate_session_backends_immediately(
    *,
    session_pid: int = 0,
    baseline_containers: set[str] | list[str] | tuple[str, ...] | None = None,
    docker_sock: str = REAL_DOCKER_SOCK,
    tmp_root: str | Path = "/tmp",
    dry_run: bool = False,
    allow_in_test_mode: bool = False,
) -> dict[str, Any]:
    """
    Synchronously stop session-scoped STRIX backend processes (`strix.real`, `strix-tui`,
    `mcp_*_server.py`, `strix_hud_bar.py`, `egress_guard.py`, `docker_egress_controller.py`,
    session `caido-cli`, `tmux strix-hud-*`) and STRIX sandbox containers upon exiting STRIX,
    while unconditionally preserving persistent services (`strix_router.py` :9092,
    `skill_dashboard.py` :9095/:9096, `strix_keepawake.py`, g4f/proxies, and target lab containers).
    """
    if os.environ.get("STRIX_TEST_MODE", "").strip() == "1" and not allow_in_test_mode:
        return {"ok": True, "skipped": "STRIX_TEST_MODE"}

    ppid_of, cmd_of, children_of = _read_proc_ppid_and_cmd()

    # Protect self + all ancestors (e.g., exiting launcher shell executing `post` hook) up to init
    protected_pids: set[int] = {1}
    cur = os.getpid()
    for _ in range(64):
        if cur <= 1 or cur in protected_pids:
            break
        protected_pids.add(cur)
        cur = ppid_of.get(cur, 1)

    # Collect descendants of exiting `session_pid`
    session_desc: set[int] = set()
    if session_pid > 1:
        stack = list(children_of.get(session_pid, []))
        while stack:
            c = stack.pop()
            if c in session_desc:
                continue
            session_desc.add(c)
            stack.extend(children_of.get(c, []))

    # Detect whether any OTHER unrelated `strix` / `sctf` launcher or `strix.real` remains alive across ANY install path
    uid = os.getuid()
    tmux_dir = Path(tmp_root) / f"tmux-{uid}"
    other_live_sessions: set[int] = set()
    for pid, cmd in cmd_of.items():
        if pid in protected_pids or pid == session_pid or pid in session_desc:
            continue
        if is_persistent_strix_service_cmdline(cmd):
            continue
        low = cmd.lower()
        if "/bin/strix.real" in low and "--version" not in low and "--help" not in low:
            other_live_sessions.add(pid)
        elif ("/bin/strix" in low and "/bin/strix." not in low and "/bin/strix-" not in low) or "/bin/sctf" in low:
            other_live_sessions.add(pid)
    if tmux_dir.is_dir():
        for sock in tmux_dir.glob("strix-hud-*"):
            owner_s = sock.name.removeprefix("strix-hud-")
            if owner_s.isdigit():
                owner_pid = int(owner_s)
                if owner_pid != session_pid and _pid_is_alive(owner_pid):
                    other_live_sessions.add(owner_pid)

    own_home_str = str(STRIX_HOME).rstrip("/")
    own_is_dot_strix = own_home_str.endswith("/.strix") or "/.strix/" in own_home_str

    target_pids: set[int] = set()
    for pid, cmd in cmd_of.items():
        if pid in protected_pids or pid <= 1:
            continue
        if is_persistent_strix_service_cmdline(cmd):
            continue
        if not own_is_dot_strix and ("/.strix/" in cmd or cmd.rstrip().endswith("/.strix")):
            continue
        in_session_tree = pid in session_desc
        low = cmd.lower()
        is_session_backend = any(tok.lower() in low for tok in SESSION_BACKEND_SCRIPTS) or (
            "caido" in low and any(k in cmd for k in ("strix-caido", "/.strix/", "strix_runs", "--import-ca-cert /app/certs/ca.p12"))
        )
        if not is_session_backend and not in_session_tree:
            continue
        if session_pid > 0:
            refs_session = (
                f"-{session_pid}." in cmd
                or f"strix-hud-{session_pid}" in cmd
                or f"--parent-pid {session_pid}" in cmd
            )
            if in_session_tree or refs_session:
                target_pids.add(pid)
            elif ppid_of.get(pid, 1) == 1 and not other_live_sessions:
                target_pids.add(pid)
        else:
            if in_session_tree or not other_live_sessions or ppid_of.get(pid, 1) == 1:
                target_pids.add(pid)

    terminated_pids: list[int] = []
    if target_pids and not dry_run:
        for pid in sorted(target_pids, reverse=True):
            try:
                os.kill(pid, signal.SIGTERM)
                terminated_pids.append(pid)
            except OSError:
                pass
        deadline = time.monotonic() + 0.25
        while time.monotonic() < deadline:
            if not any(_pid_is_alive(pid) for pid in terminated_pids):
                break
            time.sleep(0.05)
        for pid in terminated_pids:
            if _pid_is_alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
    elif dry_run:
        terminated_pids = sorted(target_pids)

    # Terminate matching tmux HUD sockets (`strix-hud-<session_pid>` or stale dead-owner sockets only)
    killed_tmux_sockets: list[str] = []
    if tmux_dir.is_dir():
        for sock in sorted(tmux_dir.glob("strix-hud-*")):
            sname = sock.name
            owner_s = sname.removeprefix("strix-hud-")
            if session_pid > 0 and owner_s.isdigit() and int(owner_s) != session_pid and _pid_is_alive(int(owner_s)):
                continue
            if session_pid > 0 and sname != f"strix-hud-{session_pid}" and other_live_sessions:
                continue
            if not dry_run:
                try:
                    import subprocess as _sp
                    _sp.run(["tmux", "-u", "-L", sname, "kill-server"], capture_output=True, timeout=3, check=False)
                except Exception:
                    pass
                try:
                    sock.unlink(missing_ok=True)
                except OSError:
                    pass
            killed_tmux_sockets.append(sname)

    # Immediately stop & remove STRIX sandbox containers belonging to this session or orphaned (never lab targets)
    base_set = {str(x) for x in (baseline_containers or ())}
    removed_containers: list[str] = []
    preserved_containers: list[str] = []
    if docker_sock and os.path.exists(docker_sock):
        code, body = _docker_unix_request(docker_sock, "GET", "/containers/json?all=1")
        if code == 200 and body:
            try:
                containers = json.loads(body.decode("utf-8", errors="ignore"))
            except Exception:
                containers = []
            for c in (containers if isinstance(containers, list) else []):
                cid = str((c or {}).get("Id") or "")
                if not cid:
                    continue
                img = str((c or {}).get("Image") or "")
                lbls = dict((c or {}).get("Labels") or {})
                names = [str(n) for n in ((c or {}).get("Names") or [])]
                mounts = list((c or {}).get("Mounts") or [])
                is_sandbox = (
                    lbls.get("strix.managed") == "true"
                    or "strix-sandbox" in img
                    or any(nm.startswith(("/strix-adp-", "/strix-sandbox")) for nm in names)
                )
                if not is_sandbox:
                    preserved_containers.append(cid[:12])
                    continue

                ctrl_pid_s = str(lbls.get("strix.controller_pid") or "").strip()
                ctrl_pid = int(ctrl_pid_s) if ctrl_pid_s.isdigit() else 0
                owned_by_exiting = ctrl_pid > 0 and (ctrl_pid == session_pid or ctrl_pid in session_desc or not _pid_is_alive(ctrl_pid))
                created_during_session = bool(baseline_containers is not None) and (cid not in base_set and cid[:12] not in base_set)
                no_other_sessions = (session_pid == 0 and not other_live_sessions)

                should_stop = owned_by_exiting or no_other_sessions or (created_during_session and (ctrl_pid == 0 or ctrl_pid in session_desc))
                if not should_stop:
                    preserved_containers.append(cid[:12])
                    continue

                if not dry_run:
                    _docker_unix_request(docker_sock, "POST", f"/containers/{cid}/stop?t=1")
                    del_q = "?force=1" if mounts else "?force=1&v=1"
                    rc_d, _ = _docker_unix_request(docker_sock, "DELETE", f"/containers/{cid}{del_q}")
                    if rc_d in (200, 204, 404):
                        removed_containers.append(cid[:12])
                else:
                    removed_containers.append(cid[:12])

    # Remove session temp files if session_pid specified
    tmp_p = Path(tmp_root)
    if session_pid > 0 and tmp_p.is_dir() and not dry_run:
        for pat in (
            f"strix-hud-run-{session_pid}.sh",
            f"strix-hud-rc-{session_pid}",
            f"strix-pause-{session_pid}.state",
            f"strix-session-{session_pid}.meta",
            f"strix-mcp-interactive-{session_pid}.json",
            f"strix-interactive-brief-{session_pid}.md",
            f"strix-interactive-{session_pid}.json",
            f"strix-interactive-{session_pid}.json.lock",
        ):
            try:
                (tmp_p / pat).unlink(missing_ok=True)
            except OSError:
                pass

    return {
        "ok": True,
        "dry_run": dry_run,
        "session_pid": session_pid,
        "other_live_sessions": sorted(other_live_sessions),
        "terminated_pids": terminated_pids,
        "killed_tmux_sockets": killed_tmux_sockets,
        "removed_containers": removed_containers,
        "preserved_containers": preserved_containers,
    }


if __name__ == "__main__":
    print(json.dumps(cleanup_abandoned_strix_resources(), indent=2))
