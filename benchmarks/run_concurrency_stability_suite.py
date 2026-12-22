#!/usr/bin/env python3
"""
Concurrency Stability & Lifecycle Resilience Suite (`benchmarks/run_concurrency_stability_suite.py`).

Benchmarks controlled multi-category synthetic artifact + loopback HTTP workloads
at 1, 4, 8, and 16 concurrent workspaces via `CompetitionCoordinator` +
`CTFIntelligenceNode` (each level in a fresh isolated Python subprocess with
25 ms `/proc/self/status` + child `VmRSS` sampling), verifies per-workspace
evidence isolation and zero SQLite lock errors, and validates lifecycle
resilience (`crash_isolation`, `pause_resume`, `cancel`, `checkpoint_resume`,
`provider_timeout_recovery`, and `rate_limit_handling`).

Strict hygiene:
  - Uses blind SHA-256 flag oracles only (zero plaintext flags stored in JSON output)
  - Strictly loopback HTTP only (no external network access)
  - Redacts host paths and passes final JSON through `assert_zero_live_secrets()`
"""
from __future__ import annotations

import argparse
import base64
import codecs
import concurrent.futures
import datetime
import hashlib
import http.server
import json
import math
import os
import resource
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from strix_paths import get_strix_home

from ctf.models import CTFBudget, CTFChallengeSpec, CTFScopePolicy
from ctf.node import CTFIntelligenceNode
from intelligence.benchmark_assurance import (
    _read_proc_status_mem_mb,
    capture_resource_snapshot,
    compute_resource_delta,
)
from intelligence.competition_coordinator import CompetitionCoordinator
from intelligence.competition_workspace import ChallengeWorkspaceRecord, CompetitionWorkspace
from intelligence.contracts import OperatingProfile, VerificationVerdict
from intelligence.llm_providers import LLMClient, ProviderRegistry
from intelligence.persistent_memory import CTFIntelligenceMemoryDB
from intelligence.quota_intelligence import QuotaIntelligence
from intelligence.report_generator import assert_zero_live_secrets, redact_sensitive_text


def _sha256(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _redact_host_paths(text: str) -> str:
    out = text
    for raw, tok in (
        (str(REPO_ROOT), "$REPO_ROOT"),
        (str(get_strix_home()), "$STRIX_CTF_HOME"),
        (str(Path.home()), "$HOME"),
    ):
        if raw and raw != "/":
            out = out.replace(raw, tok)
    return out


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    xs = sorted(float(v) for v in values)
    if len(xs) == 1:
        return round(xs[0], 3)
    rank = (max(0.0, min(100.0, pct)) / 100.0) * (len(xs) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return round(xs[lo], 3)
    frac = rank - lo
    return round(xs[lo] + (xs[hi] - xs[lo]) * frac, 3)


def _caesar(s: str, shift: int) -> str:
    out: list[str] = []
    for ch in s:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _make_minimal_png_with_text(path: Path, keyword: str, value: str) -> None:
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    raw_scanlines = b"\x00" + b"\x10\x20\x30" * 2 + b"\x00" + b"\x10\x20\x30" * 2
    idat = zlib.compress(raw_scanlines)
    text_data = keyword.encode("latin-1") + b"\x00" + value.encode("latin-1")
    png = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"tEXt", text_data) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    path.write_bytes(png)


def _start_loopback_server(web_map: dict[str, tuple[str, str]]) -> tuple[http.server.ThreadingHTTPServer, str]:
    """Serve synthetic loopback CTF endpoints keyed by `/conc/<slug>/`."""

    class _LoopbackHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = self.path.rstrip("/")
            if path.startswith("/conc/"):
                parts = path.split("/")
                slug = parts[2] if len(parts) >= 3 else ""
                item = web_map.get(slug)
                if item is not None:
                    mode, flag_val = item
                    if mode == "header":
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html")
                        self.send_header("X-Flag", base64.b64encode(flag_val.encode("utf-8")).decode("ascii"))
                        self.end_headers()
                        self.wfile.write(b"<html><body>Check custom HTTP header.</body></html>")
                        return
                    if mode == "comment_hex":
                        hx = flag_val.encode("utf-8").hex()
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html")
                        self.end_headers()
                        self.wfile.write(f"<html><!-- hex={hx} --><body>Source comment lab.</body></html>".encode("utf-8"))
                        return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}"


def _build_workload_specs(
    *,
    workers: int,
    tasks_total: int,
    art_dir: Path,
    origin: str,
    web_map: dict[str, tuple[str, str]],
) -> tuple[list[dict[str, Any]], dict[str, CTFChallengeSpec], dict[str, str]]:
    """Build balanced multi-category synthetic workloads with blind SHA-256 oracles."""
    queue_items: list[dict[str, Any]] = []
    spec_map: dict[str, CTFChallengeSpec] = {}
    expected_hashes: dict[str, str] = {}
    categories = ("encoding", "crypto", "forensics", "stego", "web")

    for idx in range(tasks_total):
        cat = categories[idx % len(categories)]
        cid = f"W{workers:02d}-T{idx:03d}-{cat.upper()}"
        token = f"CTF{{conc_w{workers}_t{idx:03d}_{cat}}}"
        digest = _sha256(token)
        expected_hashes[cid] = digest
        art_paths: list[str] = []
        target_url = ""
        cat_hint = "miscellaneous"
        scope = CTFScopePolicy(authorized=True, allow_network=False)

        if cat == "encoding":
            ep = art_dir / f"{cid}.txt"
            ep.write_text(
                base64.b64encode(codecs.encode(token, "rot_13").encode("utf-8")).decode("ascii"),
                encoding="utf-8",
            )
            art_paths = [str(ep)]
            cat_hint = "cryptography"
        elif cat == "crypto":
            cp = art_dir / f"{cid}.txt"
            cp.write_text(_caesar(token, 7), encoding="utf-8")
            art_paths = [str(cp)]
            cat_hint = "cryptography"
        elif cat == "forensics":
            zp = art_dir / f"{cid}.zip"
            with zipfile.ZipFile(zp, "w") as zf:
                zf.writestr("secret.txt", token)
            art_paths = [str(zp)]
            cat_hint = "digital_forensics"
        elif cat == "stego":
            pp = art_dir / f"{cid}.png"
            _make_minimal_png_with_text(pp, "Comment", token)
            art_paths = [str(pp)]
            cat_hint = "steganography"
        else:
            slug = f"w{workers}t{idx:03d}"
            mode = "header" if (idx % 2 == 0) else "comment_hex"
            web_map[slug] = (mode, token)
            target_url = f"{origin}/conc/{slug}/"
            cat_hint = "web_exploitation"
            scope = CTFScopePolicy(authorized=True, allow_network=True, allowed_origins=[origin])

        spec = CTFChallengeSpec(
            challenge_id=cid,
            project_id=cid,
            title=f"Conc {workers}w {cat} #{idx}",
            description=f"Synthetic concurrency benchmark task ({cat}).",
            category_hint=cat_hint,
            artifact_paths=art_paths,
            target_url=target_url,
            expected_flag_sha256=digest,
            scope=scope,
            budget=CTFBudget(max_time_sec=20.0, max_tool_calls=15, max_http_requests=15, max_hypotheses=6, max_rounds=2),
            ai_assist=False,
        )
        spec_map[cid] = spec
        queue_items.append(
            {
                "challenge_id": cid,
                "title": spec.title,
                "description": spec.description,
                "category_hint": cat_hint,
                "artifact_paths": art_paths,
                "target_url": target_url,
                "priority": 50 + (idx % 10),
            }
        )

    return queue_items, spec_map, expected_hashes


def _is_sqlite_lock_error(text: str) -> bool:
    low = str(text or "").lower()
    return ("database is locked" in low) or ("sqlite3.operationalerror" in low and "lock" in low)


def _discover_descendant_pids(root_pid: int) -> list[int]:
    """Return live descendant PIDs of `root_pid`, safely ignoring disappearing processes."""
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    children_by_parent: dict[int, list[int]] | None = None
    descendants: list[int] = []
    seen: set[int] = {root_pid}
    queue: list[int] = [root_pid]

    while queue:
        pid = queue.pop()
        found: list[int] = []
        used_children_file = False
        task_dir = proc_root / str(pid) / "task"
        try:
            if task_dir.is_dir():
                for tid_dir in task_dir.iterdir():
                    cfile = tid_dir / "children"
                    try:
                        raw = cfile.read_text(encoding="utf-8", errors="ignore").strip()
                    except OSError:
                        continue
                    used_children_file = True
                    for tok in raw.split():
                        if tok.isdigit():
                            found.append(int(tok))
        except OSError:
            pass

        if not used_children_file:
            if children_by_parent is None:
                children_by_parent = {}
                try:
                    for entry in proc_root.iterdir():
                        if not entry.name.isdigit():
                            continue
                        cpid = int(entry.name)
                        try:
                            stat_txt = (entry / "stat").read_text(encoding="utf-8", errors="ignore")
                        except OSError:
                            continue
                        rparen = stat_txt.rfind(")")
                        if rparen < 0:
                            continue
                        fields = stat_txt[rparen + 1 :].split()
                        if len(fields) >= 2 and fields[1].isdigit():
                            ppid = int(fields[1])
                            children_by_parent.setdefault(ppid, []).append(cpid)
                except OSError:
                    pass
            found = children_by_parent.get(pid, [])

        for cpid in found:
            if cpid not in seen:
                seen.add(cpid)
                descendants.append(cpid)
                queue.append(cpid)

    return descendants


def _dir_disk_usage_mb(path: Path) -> float:
    """Measure total regular-file bytes under `path` in MiB."""
    total_bytes = 0
    if path.is_dir():
        for entry in path.rglob("*"):
            try:
                if entry.is_file() and not entry.is_symlink():
                    total_bytes += entry.stat().st_size
            except OSError:
                continue
    return round(total_bytes / (1024.0 * 1024.0), 4)


class _ProcessMemorySampler:
    """Lightweight 25 ms daemon sampler reading `/proc/self/status` and live child `VmRSS`."""

    def __init__(self, interval_sec: float = 0.025) -> None:
        self._pid = os.getpid()
        self._interval_sec = max(0.005, float(interval_sec))
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._vmhwm_peak_mb = 0.0
        self._vmpeak_mb = 0.0
        self._aggregate_peak_mb = 0.0
        self._last_vmrss_mb = 0.0
        self._samples = 0

    def _sample_once(self) -> None:
        self_mem = _read_proc_status_mem_mb()
        child_rss_mb = 0.0
        for cpid in _discover_descendant_pids(self._pid):
            child_mem = _read_proc_status_mem_mb(Path(f"/proc/{cpid}/status"))
            child_rss_mb += child_mem["vmrss_mb"]
        agg_mb = self_mem["vmrss_mb"] + child_rss_mb
        with self._lock:
            self._vmhwm_peak_mb = max(self._vmhwm_peak_mb, self_mem["vmhwm_mb"])
            self._vmpeak_mb = max(self._vmpeak_mb, self_mem["vmpeak_mb"])
            self._aggregate_peak_mb = max(self._aggregate_peak_mb, agg_mb)
            self._last_vmrss_mb = self_mem["vmrss_mb"]
            self._samples += 1

    def _run(self) -> None:
        while not self._stop.is_set():
            self._sample_once()
            self._stop.wait(self._interval_sec)

    def start(self) -> None:
        self._sample_once()
        self._thread = threading.Thread(target=self._run, name="proc-mem-sampler", daemon=True)
        self._thread.start()

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        self._sample_once()
        with self._lock:
            return {
                "vmhwm_peak_mb": round(self._vmhwm_peak_mb, 2),
                "vmpeak_mb": round(self._vmpeak_mb, 2),
                "aggregate_worker_memory_mb": round(self._aggregate_peak_mb, 2),
                "last_vmrss_mb": round(self._last_vmrss_mb, 2),
                "samples": self._samples,
            }


def _run_concurrency_level(
    *,
    workers: int,
    tasks_total: int,
    origin: str,
    web_map: dict[str, tuple[str, str]],
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix=f"strix_conc_{workers}w_") as tmp:
        root = Path(tmp)
        art_dir = root / "artifacts"
        art_dir.mkdir(parents=True, exist_ok=True)
        ws_root = root / "node_workspaces"
        comp_dir = root / "competitions"
        db_path = root / "intelligence.db"

        queue_items, spec_map, expected_hashes = _build_workload_specs(
            workers=workers,
            tasks_total=tasks_total,
            art_dir=art_dir,
            origin=origin,
            web_map=web_map,
        )

        mem_db = CTFIntelligenceMemoryDB(db_path=db_path)
        comp_ws = CompetitionWorkspace(f"CONC-{workers}W", base_dir=comp_dir)
        coord = CompetitionCoordinator(
            competition_id=f"CONC-{workers}W",
            workspace=comp_ws,
            memory_db=mem_db,
            max_workers=workers,
            profile=OperatingProfile.BALANCED,
        )

        start_snap = capture_resource_snapshot()
        sampler = _ProcessMemorySampler(interval_sec=0.025)
        sampler.start()
        t_level_start = time.monotonic()

        enqueue_ts: dict[str, float] = {}
        for item in queue_items:
            enqueue_ts[item["challenge_id"]] = time.monotonic()
            coord.enqueue_challenge(item)

        metrics_lock = threading.Lock()
        queue_waits_ms: list[float] = []
        latencies_ms: list[float] = []
        lock_errors = 0
        verified_hashes_seen: dict[str, str] = {}
        isolated_dirs_seen: set[str] = set()
        isolation_violations = 0

        def _worker_fn(rec: ChallengeWorkspaceRecord) -> dict[str, Any]:
            nonlocal lock_errors, isolation_violations
            cid = rec.challenge_id
            t_start = time.monotonic()
            wait_ms = max(0.0, (t_start - enqueue_ts.get(cid, t_start)) * 1000.0)
            spec = spec_map[cid]
            node_ws_dir = ws_root / cid
            node_ws_dir.mkdir(parents=True, exist_ok=True)
            node = CTFIntelligenceNode(base_root=node_ws_dir)
            try:
                res = node.solve_challenge(spec)
            except Exception as exc:
                if _is_sqlite_lock_error(f"{type(exc).__name__}: {exc}"):
                    with metrics_lock:
                        lock_errors += 1
                raise

            t_end = time.monotonic()
            lat_ms = max(0.0, (t_end - t_start) * 1000.0)

            err_blob = f"{res.get('budget_stop_reason') or ''} {res.get('note') or ''}"
            valid_flags = res.get("valid_flags") or []
            matched_sha = ""
            verdict = VerificationVerdict.UNRESOLVED.value
            if valid_flags:
                raw_v = str(valid_flags[0].get("value") or "")
                matched_sha = _sha256(raw_v) if raw_v else ""
                if matched_sha == expected_hashes[cid]:
                    verdict = VerificationVerdict.VERIFIED.value
                else:
                    # Wrong flag verified for this challenge would be an isolation violation
                    with metrics_lock:
                        isolation_violations += 1

            cdir = comp_ws.get_challenge_dir(cid)
            (cdir / "evidence_summary.json").write_text(
                json.dumps({"challenge_id": cid, "verified_sha256": matched_sha, "verdict": verdict}) + "\n",
                encoding="utf-8",
            )

            with metrics_lock:
                queue_waits_ms.append(wait_ms)
                latencies_ms.append(lat_ms)
                if _is_sqlite_lock_error(err_blob):
                    lock_errors += 1
                if str(cdir) in isolated_dirs_seen:
                    isolation_violations += 1
                isolated_dirs_seen.add(str(cdir))
                if matched_sha:
                    verified_hashes_seen[cid] = matched_sha

            return {
                "challenge_id": cid,
                "status": "COMPLETED",
                "verification_state": verdict,
            }

        try:
            run_summary = coord.run_queue(_worker_fn)
            # Verify strict per-workspace evidence isolation on disk
            all_expected_set = set(expected_hashes.values())
            for cid, exp_sha in expected_hashes.items():
                ev_file = comp_ws.get_challenge_dir(cid) / "evidence_summary.json"
                if not ev_file.is_file():
                    isolation_violations += 1
                    continue
                ev_data = json.loads(ev_file.read_text(encoding="utf-8"))
                if ev_data.get("challenge_id") != cid:
                    isolation_violations += 1
                got_sha = str(ev_data.get("verified_sha256") or "")
                if got_sha and got_sha != exp_sha:
                    isolation_violations += 1
                if got_sha and got_sha in (all_expected_set - {exp_sha}):
                    isolation_violations += 1
                node_dir = ws_root / cid
                if node_dir.is_dir():
                    child_names = {p.name for p in node_dir.iterdir() if p.is_dir()}
                    if any(other != cid and other in spec_map for other in child_names):
                        isolation_violations += 1
        finally:
            mem_db.close()

        sampled_mem = sampler.stop()
        elapsed_sec = round(time.monotonic() - t_level_start, 3)
        disk_usage_mb = _dir_disk_usage_mb(root)
        end_snap = capture_resource_snapshot()
        delta = compute_resource_delta(start_snap, end_snap, completed_cases=int(run_summary["completed_in_batch"]))
        inherited_ru_maxrss_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)

        vmrss_start_mb = round(float(start_snap.get("vmrss_mb", 0.0)), 2)
        vmrss_end_mb = round(float(end_snap.get("vmrss_mb", 0.0)), 2)
        vmhwm_peak_mb = round(max(float(sampled_mem["vmhwm_peak_mb"]), float(delta.peak_vmhwm_mb)), 2)
        vmpeak_mb = round(max(float(sampled_mem["vmpeak_mb"]), float(delta.vmpeak_mb)), 2)
        agg_mem_mb = round(float(sampled_mem["aggregate_worker_memory_mb"]), 2)
        cpu_util_pct = round(100.0 * (delta.cpu_user_sec + delta.cpu_sys_sec) / max(0.001, elapsed_sec), 2)

        completed = int(run_summary["completed_in_batch"])
        failed = int(run_summary["failed_in_batch"])
        verified_cnt = sum(1 for cid, sha in verified_hashes_seen.items() if sha == expected_hashes.get(cid))

        return {
            "workers": workers,
            "tasks_total": tasks_total,
            "completed": completed,
            "failed": failed,
            "completion_rate_pct": round(100.0 * completed / max(1, tasks_total), 2),
            "verified_count": verified_cnt,
            "verified_rate_pct": round(100.0 * verified_cnt / max(1, tasks_total), 2),
            "peak_active_workers": int(run_summary.get("peak_active_workers") or 0),
            "elapsed_sec": elapsed_sec,
            "throughput_per_min": delta.throughput_per_min,
            "queue_wait_ms_avg": round(sum(queue_waits_ms) / max(1, len(queue_waits_ms)), 3),
            "latency_ms_mean": round(sum(latencies_ms) / max(1, len(latencies_ms)), 3),
            "latency_ms_p50": _percentile(latencies_ms, 50.0),
            "latency_ms_p95": _percentile(latencies_ms, 95.0),
            "latency_ms_p99": _percentile(latencies_ms, 99.0),
            "vmrss_start_mb": vmrss_start_mb,
            "vmrss_end_mb": vmrss_end_mb,
            "vmhwm_peak_mb": vmhwm_peak_mb,
            "vmpeak_mb": vmpeak_mb,
            "peak_process_memory_mb": vmhwm_peak_mb,
            "peak_rss_mb": vmhwm_peak_mb,
            "aggregate_worker_memory_mb": agg_mem_mb,
            "inherited_ru_maxrss_mb": inherited_ru_maxrss_mb,
            "memory_measurement_method": "isolated_subprocess_proc_status_vmhwm",
            "cpu_user_sec": delta.cpu_user_sec,
            "cpu_sys_sec": delta.cpu_sys_sec,
            "cpu_utilization_pct": cpu_util_pct,
            "disk_usage_mb": disk_usage_mb,
            "api_tokens_consumed": 0,
            "provider_latency_ms_mean": 0.0,
            "sqlite_lock_errors": lock_errors,
            "evidence_isolation_verified": isolation_violations == 0,
            "isolation_violations": isolation_violations,
        }


def _run_provider_timeout_recovery_check() -> dict[str, Any]:
    """Verify HTTP timeout cleanly triggers failover / offline fallback without stalling siblings."""
    wake_event = threading.Event()
    slow_delay_sec = 1.2
    timeout_sec = 0.35

    class _TimeoutHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            clen = int(self.headers.get("Content-Length") or "0")
            if clen > 0:
                self.rfile.read(clen)
            if self.path.startswith("/slow"):
                wake_event.wait(slow_delay_sec)
                if wake_event.is_set():
                    return
                body = json.dumps(
                    {
                        "id": "chatcmpl-slow",
                        "object": "chat.completion",
                        "model": "slow-model",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "slow-ok"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
                    }
                ).encode("utf-8")
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                return
            if self.path.startswith("/fast"):
                time.sleep(0.01)
                body = json.dumps(
                    {
                        "id": "chatcmpl-fast",
                        "object": "chat.completion",
                        "model": "fast-model",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "fast-ok"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                    }
                ).encode("utf-8")
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TimeoutHandler)
    port = srv.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    reg = ProviderRegistry(
        env={"OLLAMA_ENABLED": "1"},
        base_url_overrides={
            "custom_openai": f"{origin}/slow",
            "ollama": f"{origin}/fast",
        },
        models_overrides={
            "custom_openai": ["slow-model"],
            "ollama": ["fast-model"],
        },
        load_env_files=False,
    )
    quota = QuotaIntelligence()
    quota.sync_registry(reg)
    client = LLMClient(reg, quota=quota, timeout=timeout_sec, max_retries=0, backoff_base_sec=0.0)
    msgs = [{"role": "user", "content": "timeout recovery probe"}]
    unhandled = 0

    try:
        def _run_failover() -> tuple[dict[str, Any], float]:
            t0 = time.monotonic()
            res = client.chat(
                msgs,
                targets=[("custom_openai", "slow-model"), ("ollama", "fast-model")],
                use_cache=False,
            )
            return res, round(time.monotonic() - t0, 3)

        def _run_sibling() -> tuple[dict[str, Any], float]:
            t0 = time.monotonic()
            res = client.chat(
                msgs,
                targets=[("ollama", "fast-model")],
                use_cache=False,
            )
            return res, round(time.monotonic() - t0, 3)

        def _run_offline_fallback() -> tuple[dict[str, Any], float]:
            t0 = time.monotonic()
            res = client.chat(
                msgs,
                targets=[("custom_openai", "slow-model")],
                use_cache=False,
            )
            return res, round(time.monotonic() - t0, 3)

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_failover = pool.submit(_run_failover)
            f_sibling = pool.submit(_run_sibling)
            f_fallback = pool.submit(_run_offline_fallback)
            r_failover, failover_elapsed = f_failover.result()
            r_sibling, sibling_elapsed = f_sibling.result()
            r_fallback, fallback_elapsed = f_fallback.result()
    except Exception:
        unhandled += 1
        r_failover, failover_elapsed = {}, 0.0
        r_sibling, sibling_elapsed = {}, 0.0
        r_fallback, fallback_elapsed = {}, 0.0
    finally:
        wake_event.set()
        reg.close()
        srv.shutdown()
        srv.server_close()

    first_attempt = (r_failover.get("attempts") or [{}])[0]
    timeout_code = int(first_attempt.get("status_code") or 0)
    failover_ok = (
        bool(r_failover.get("ok"))
        and not bool(r_failover.get("offline_fallback"))
        and r_failover.get("provider") == "ollama"
        and timeout_code == 408
        and failover_elapsed < 1.0
    )
    sibling_ok = bool(r_sibling.get("ok")) and sibling_elapsed < 0.5
    fallback_ok = (
        (not bool(r_fallback.get("ok")))
        and bool(r_fallback.get("offline_fallback"))
        and fallback_elapsed < 1.0
    )
    passed = unhandled == 0 and failover_ok and sibling_ok and fallback_ok
    return {
        "passed": passed,
        "timeout_sec": timeout_sec,
        "slow_endpoint_delay_sec": slow_delay_sec,
        "timeout_status_code": timeout_code,
        "failover_ok": failover_ok,
        "failover_provider": str(r_failover.get("provider") or ""),
        "failover_elapsed_sec": failover_elapsed,
        "offline_fallback_triggered": bool(r_fallback.get("offline_fallback")),
        "offline_fallback_elapsed_sec": fallback_elapsed,
        "sibling_ok": sibling_ok,
        "sibling_elapsed_sec": sibling_elapsed,
        "unhandled_exceptions": unhandled,
    }


def _run_rate_limit_handling_check() -> dict[str, Any]:
    """Verify HTTP 429 + Retry-After triggers quota cooldown and clean failover without crashing."""
    hit_lock = threading.Lock()
    rl_hits = 0

    class _RateLimitHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            nonlocal rl_hits
            clen = int(self.headers.get("Content-Length") or "0")
            if clen > 0:
                self.rfile.read(clen)
            if self.path.startswith("/rl_model"):
                with hit_lock:
                    rl_hits += 1
                body = json.dumps(
                    {
                        "error": {
                            "message": "Too many requests; retry later",
                            "type": "rate_limit_error",
                        }
                    }
                ).encode("utf-8")
                try:
                    self.send_response(429)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Retry-After", "1")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                return
            if self.path.startswith("/ok_model"):
                body = json.dumps(
                    {
                        "id": "chatcmpl-rl-ok",
                        "object": "chat.completion",
                        "model": "ok-model",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "failover-ok"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18},
                    }
                ).encode("utf-8")
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RateLimitHandler)
    port = srv.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    reg = ProviderRegistry(
        env={"OLLAMA_ENABLED": "1"},
        base_url_overrides={
            "custom_openai": f"{origin}/rl_model",
            "ollama": f"{origin}/ok_model",
        },
        models_overrides={
            "custom_openai": ["rl-model"],
            "ollama": ["ok-model"],
        },
        load_env_files=False,
    )
    quota = QuotaIntelligence()
    quota.sync_registry(reg)
    client = LLMClient(reg, quota=quota, timeout=2.0, max_retries=0, backoff_base_sec=0.0)
    msgs = [{"role": "user", "content": "rate limit probe"}]
    unhandled = 0

    try:
        r1 = client.chat(
            msgs,
            targets=[("custom_openai", "rl-model"), ("ollama", "ok-model")],
            use_cache=False,
        )
        snap = quota.provider_snapshot("custom_openai")
        r2 = client.chat(
            msgs,
            targets=[("custom_openai", "rl-model"), ("ollama", "ok-model")],
            use_cache=False,
        )
    except Exception:
        unhandled += 1
        r1, r2, snap = {}, {}, {}
    finally:
        reg.close()
        srv.shutdown()
        srv.server_close()

    att1 = (r1.get("attempts") or [{}])[0]
    att2 = (r2.get("attempts") or [{}])[0]
    cooldown_rem = float(snap.get("cooldown_remaining_sec") or 0.0)
    cooldown_active = cooldown_rem > 0.0 and snap.get("health") == "COOLDOWN"
    err_recorded = (
        int(snap.get("requests_err") or 0) >= 1
        and int(snap.get("last_status_code") or 0) == 429
        and snap.get("last_state") == "RATE_LIMITED"
    )
    failover_ok = bool(r1.get("ok")) and r1.get("provider") == "ollama" and int(att1.get("status_code") or 0) == 429
    skipped_on_second = bool(r2.get("ok")) and att2.get("status") == "skipped_quota" and rl_hits == 1
    passed = unhandled == 0 and failover_ok and err_recorded and cooldown_active and skipped_on_second
    return {
        "passed": passed,
        "throttled_status_code": int(att1.get("status_code") or 0),
        "retry_after_sec": 1.0,
        "error_state": str(snap.get("last_state") or ""),
        "requests_err_recorded": int(snap.get("requests_err") or 0),
        "cooldown_active": cooldown_active,
        "cooldown_remaining_sec": cooldown_rem,
        "provider_health_after_429": str(snap.get("health") or ""),
        "failover_ok": failover_ok,
        "failover_provider": str(r1.get("provider") or ""),
        "second_call_skipped_via_cooldown": skipped_on_second,
        "throttled_endpoint_hits": rl_hits,
        "unhandled_exceptions": unhandled,
    }


def _run_lifecycle_resilience_checks() -> dict[str, Any]:
    """Validate crash isolation, pause/resume, cancel, checkpoint recovery, timeout & 429 handling."""
    with tempfile.TemporaryDirectory(prefix="strix_conc_life_") as tmp:
        root = Path(tmp)
        results: dict[str, Any] = {}

        # 1. Single-task crash isolation
        ws1 = CompetitionWorkspace("LIFE-CRASH", base_dir=root / "c1")
        coord1 = CompetitionCoordinator(competition_id="LIFE-CRASH", workspace=ws1, max_workers=4, profile=OperatingProfile.BALANCED)
        coord1.enqueue_batch([{"challenge_id": f"CR-{i}", "title": f"Crash test {i}"} for i in range(6)])

        def _crash_worker(rec: ChallengeWorkspaceRecord) -> dict[str, Any]:
            if rec.challenge_id == "CR-2":
                raise RuntimeError("injected_single_task_crash")
            time.sleep(0.01)
            return {"status": "COMPLETED", "verification_state": VerificationVerdict.VERIFIED.value}

        r1 = coord1.run_queue(_crash_worker)
        crash_ok = r1["failed_in_batch"] == 1 and r1["completed_in_batch"] == 5
        results["crash_isolation"] = {
            "passed": crash_ok,
            "tasks_total": 6,
            "injected_failures": 1,
            "failed": r1["failed_in_batch"],
            "siblings_completed": r1["completed_in_batch"],
            "siblings_completion_rate_pct": round(100.0 * r1["completed_in_batch"] / 5, 2),
        }

        # 2. Pause & Resume
        ws2 = CompetitionWorkspace("LIFE-PAUSE", base_dir=root / "c2")
        coord2 = CompetitionCoordinator(competition_id="LIFE-PAUSE", workspace=ws2, max_workers=4, profile=OperatingProfile.BALANCED)
        coord2.enqueue_batch([{"challenge_id": f"PR-{i}", "title": f"Pause test {i}"} for i in range(4)])
        coord2.pause()
        r_paused = coord2.run_queue(lambda rec: {"status": "COMPLETED", "verification_state": VerificationVerdict.VERIFIED.value})
        resumed_n = coord2.resume()
        r_resumed = coord2.run_queue(lambda rec: {"status": "COMPLETED", "verification_state": VerificationVerdict.VERIFIED.value})
        pause_ok = (
            r_paused["dispatched"] == 0
            and r_paused["remaining_queued"] == 4
            and resumed_n == 4
            and r_resumed["completed_in_batch"] == 4
        )
        results["pause_resume"] = {
            "passed": pause_ok,
            "dispatched_while_paused": r_paused["dispatched"],
            "remaining_while_paused": r_paused["remaining_queued"],
            "resumed_count": resumed_n,
            "completed_after_resume": r_resumed["completed_in_batch"],
        }

        # 3. Cancel (single-item + cancel-all)
        ws3 = CompetitionWorkspace("LIFE-CANCEL", base_dir=root / "c3")
        coord3 = CompetitionCoordinator(competition_id="LIFE-CANCEL", workspace=ws3, max_workers=2, profile=OperatingProfile.BALANCED)
        coord3.enqueue_batch([{"challenge_id": f"CN-{i}", "title": f"Cancel test {i}", "priority": 100 - i} for i in range(5)])
        c_one = coord3.cancel("CN-0")
        r_part = coord3.run_queue(
            lambda rec: {"status": "COMPLETED", "verification_state": VerificationVerdict.VERIFIED.value},
            max_items=2,
        )
        c_rest = coord3.cancel()
        cn0 = ws3.get_workspace("CN-0")
        cancel_ok = (
            c_one == 1
            and cn0 is not None
            and cn0.status == "CANCELLED"
            and r_part["completed_in_batch"] == 2
            and c_rest == 2
            and coord3.get_status()["queued_in_heap"] == 0
        )
        results["cancel"] = {
            "passed": cancel_ok,
            "single_cancelled": c_one,
            "completed_before_cancel_all": r_part["completed_in_batch"],
            "remaining_cancelled_all": c_rest,
            "queued_after_cancel": coord3.get_status()["queued_in_heap"],
        }

        # 4. Persistent checkpoint resume across fresh coordinator restart
        ckpt_db_path = root / "checkpoints.db"
        mem1 = CTFIntelligenceMemoryDB(db_path=ckpt_db_path)
        try:
            ws4a = CompetitionWorkspace("LIFE-CKPT", base_dir=root / "c4a")
            coord4a = CompetitionCoordinator(
                competition_id="LIFE-CKPT",
                workspace=ws4a,
                memory_db=mem1,
                max_workers=2,
                profile=OperatingProfile.BALANCED,
            )
            coord4a.enqueue_batch([{"challenge_id": f"CK-{i}", "title": f"Checkpoint test {i}"} for i in range(4)])
            coord4a.pause()

            # Simulate restart with fresh workspace + coordinator pointing at the same SQLite DB
            ws4b = CompetitionWorkspace("LIFE-CKPT", base_dir=root / "c4b")
            coord4b = CompetitionCoordinator(
                competition_id="LIFE-CKPT",
                workspace=ws4b,
                memory_db=mem1,
                max_workers=2,
                profile=OperatingProfile.BALANCED,
            )
            restored = coord4b.resume_from_checkpoints()
            r_ckpt = coord4b.run_queue(lambda rec: {"status": "COMPLETED", "verification_state": VerificationVerdict.VERIFIED.value})
            ckpt_ok = restored == 4 and r_ckpt["completed_in_batch"] == 4
            results["checkpoint_resume"] = {
                "passed": ckpt_ok,
                "restored_from_sqlite": restored,
                "completed_after_restart": r_ckpt["completed_in_batch"],
            }
        finally:
            mem1.close()

        # 5. Provider timeout recovery & sibling isolation
        results["provider_timeout_recovery"] = _run_provider_timeout_recovery_check()

        # 6. Rate-limit (HTTP 429 + Retry-After) handling & cooldown activation
        results["rate_limit_handling"] = _run_rate_limit_handling_check()

        return results


def _compute_recommended_concurrency(level_rows: list[dict[str, Any]]) -> tuple[int | None, str, dict[str, Any]]:
    """Select the practical concurrency maximizing throughput/MB among healthy levels."""
    formula = "throughput_per_min / max(1.0, peak_process_memory_mb)"
    scored_rows: list[dict[str, Any]] = []
    for r in level_rows:
        eligible = (
            int(r.get("sqlite_lock_errors") or 0) == 0
            and float(r.get("completion_rate_pct") or 0.0) == 100.0
            and bool(r.get("evidence_isolation_verified"))
        )
        tp = float(r.get("throughput_per_min") or 0.0)
        peak_mem = float(r.get("peak_process_memory_mb") or 0.0)
        score = round(tp / max(1.0, peak_mem), 4)
        scored_rows.append(
            {
                "workers": int(r["workers"]),
                "eligible": eligible,
                "efficiency_score": score,
                "throughput_per_min": tp,
                "peak_process_memory_mb": round(peak_mem, 2),
                "latency_ms_p95": float(r.get("latency_ms_p95") or 0.0),
                "sqlite_lock_errors": int(r.get("sqlite_lock_errors") or 0),
                "completion_rate_pct": float(r.get("completion_rate_pct") or 0.0),
            }
        )
    eligible_rows = [s for s in scored_rows if s["eligible"]]
    if not eligible_rows:
        return (
            None,
            "No concurrency level met eligibility constraints (sqlite_lock_errors == 0, completion_rate_pct == 100.0%, evidence_isolation_verified == true).",
            {"formula": formula, "selected": None, "candidates": scored_rows},
        )
    best = max(eligible_rows, key=lambda s: (s["efficiency_score"], -s["latency_ms_p95"], -s["workers"]))
    rationale = (
        f"Selected {best['workers']} workers: highest {formula} = {best['efficiency_score']:.4f} "
        f"({best['throughput_per_min']:.2f} tasks/min / {best['peak_process_memory_mb']:.2f} MB peak VmHWM) "
        f"among eligible levels with sqlite_lock_errors == 0, completion_rate_pct == 100.0%, "
        f"and verified evidence isolation (p95 latency {best['latency_ms_p95']:.2f} ms)."
    )
    return (
        best["workers"],
        rationale,
        {"formula": formula, "selected": best, "candidates": scored_rows},
    )


def _sanitize_and_guard(payload: dict[str, Any], *, context: str) -> tuple[str, dict[str, Any]]:
    serialized = _redact_host_paths(redact_sensitive_text(json.dumps(payload, indent=2) + "\n", redact_flags=True))
    assert_zero_live_secrets(serialized, context=context)
    return serialized, json.loads(serialized)


def run_single_level(*, workers: int, tasks_per_level: int, out_path: Path | None) -> dict[str, Any]:
    """Run one concurrency level in the current isolated process and emit clean JSON."""
    _ = get_strix_home()
    eff_w = max(1, min(16, int(workers)))
    eff_tasks = max(eff_w, int(tasks_per_level))
    web_map: dict[str, tuple[str, str]] = {}
    srv, origin = _start_loopback_server(web_map)
    try:
        row = _run_concurrency_level(
            workers=eff_w,
            tasks_total=eff_tasks,
            origin=origin,
            web_map=web_map,
        )
    finally:
        srv.shutdown()
        srv.server_close()

    serialized, clean_row = _sanitize_and_guard(row, context="concurrency_single_level_json")
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized, encoding="utf-8")
    return clean_row


def run_suite(*, levels: list[int], tasks_per_level: int, out_path: Path | None) -> dict[str, Any]:
    _ = get_strix_home()
    t0 = time.monotonic()
    script_path = str(Path(__file__).resolve())
    level_rows: list[dict[str, Any]] = []
    for w in levels:
        eff_w = max(1, min(16, int(w)))
        eff_tasks = max(eff_w, int(tasks_per_level))
        proc = subprocess.run(
            [
                sys.executable,
                script_path,
                "--single-level",
                str(eff_w),
                "--tasks-per-level",
                str(eff_tasks),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        level_rows.append(json.loads(proc.stdout))

    lifecycle = _run_lifecycle_resilience_checks()
    all_levels_ok = all(
        r["completion_rate_pct"] == 100.0
        and r["sqlite_lock_errors"] == 0
        and bool(r["evidence_isolation_verified"])
        for r in level_rows
    )
    all_lifecycle_ok = all(bool(v.get("passed")) for v in lifecycle.values())
    all_passed = all_levels_ok and all_lifecycle_ok
    rec_workers, rec_rationale, rec_analysis = _compute_recommended_concurrency(level_rows)

    payload: dict[str, Any] = {
        "suite_name": "STRIX CTF Concurrency Stability & Lifecycle Resilience Suite",
        "generated_at": _utc_now(),
        "strix_ctf_home": "$STRIX_CTF_HOME",
        "blind_oracle_only": True,
        "plaintext_flags_stored": False,
        "memory_measurement_method": "isolated_subprocess_proc_status_vmhwm",
        "status": "PASSED" if all_passed else "FAILED",
        "all_passed": all_passed,
        "total_elapsed_sec": round(time.monotonic() - t0, 3),
        "levels_tested": [r["workers"] for r in level_rows],
        "tasks_per_level": int(tasks_per_level),
        "recommended_practical_concurrency": rec_workers,
        "recommended_practical_concurrency_rationale": rec_rationale,
        "recommended_practical_concurrency_analysis": rec_analysis,
        "concurrency_levels": level_rows,
        "lifecycle_resilience": lifecycle,
    }
    serialized, clean_payload = _sanitize_and_guard(payload, context="concurrency_stability_json")
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized, encoding="utf-8")
    return clean_payload


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run STRIX CTF 1/4/8/16 concurrency stability & lifecycle resilience suite."
    )
    parser.add_argument(
        "--single-level",
        type=int,
        default=None,
        help="Run a single concurrency level in this isolated process and emit JSON to stdout (or --out).",
    )
    parser.add_argument(
        "--levels",
        default="1,4,8,16",
        help="Comma-separated concurrency levels (default: 1,4,8,16).",
    )
    parser.add_argument(
        "--tasks-per-level",
        type=int,
        default=16,
        help="Number of synthetic tasks per concurrency level (default: 16).",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Output JSON path (default: logs/concurrency_stability.json for full suite; stdout for --single-level).",
    )
    args = parser.parse_args()
    tasks_n = max(1, int(args.tasks_per_level))

    if args.single_level is not None:
        out_p = Path(args.out).expanduser().resolve() if args.out else None
        row = run_single_level(workers=int(args.single_level), tasks_per_level=tasks_n, out_path=out_p)
        print(json.dumps(row, indent=2))
        ok = (
            row["completion_rate_pct"] == 100.0
            and row["sqlite_lock_errors"] == 0
            and bool(row["evidence_isolation_verified"])
        )
        return 0 if ok else 1

    levels = [int(tok.strip()) for tok in str(args.levels).split(",") if tok.strip()]
    out_p = Path(args.out or "logs/concurrency_stability.json").expanduser().resolve()
    rep = run_suite(levels=levels, tasks_per_level=tasks_n, out_path=out_p)
    print(
        json.dumps(
            {
                "status": rep["status"],
                "all_passed": rep["all_passed"],
                "levels_tested": rep["levels_tested"],
                "recommended_practical_concurrency": rep["recommended_practical_concurrency"],
                "total_elapsed_sec": rep["total_elapsed_sec"],
                "lifecycle_passed": {k: v["passed"] for k, v in rep["lifecycle_resilience"].items()},
                "out": str(out_p.name) if out_p else "",
            },
            indent=2,
        )
    )
    return 0 if rep["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
