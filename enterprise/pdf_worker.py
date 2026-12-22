#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.8 — Isolated Ephemeral WeasyPrint PDF Worker.

Eliminates +182–225 MiB of permanent GLib/Pango/Fontconfig/HarfBuzz/WeasyPrint
allocator retention inside the long-lived dashboard process by running WeasyPrint
inside a short-lived, single-flight subprocess (`threading.Semaphore(1)`).
When the ephemeral worker exits, the OS reclaims 100% of native font/layout RAM.

Transparency & Security Guarantees:
  - Ephemeral only: spawns on demand when a PDF genuinely needs rendering and exits
    immediately (zero background child processes at idle).
  - Enforces strict offline `data:`-only URL fetcher (SSRF / local-file exfil guard).
  - Enforces `MALLOC_ARENA_MAX=2` inside the worker process.
  - Writes PDFs atomically (temp file -> `os.replace`) and cleans temp HTML inputs.
  - Exposes honest telemetry (`get_pdf_worker_telemetry()`) reporting worker invocation
    count, last duration, and peak worker RSS (`ru_maxrss`) so transient child memory
    is transparently reported rather than concealed.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

_PDF_WORKER_SEMAPHORE = threading.Semaphore(1)
_TELEMETRY_LOCK = threading.Lock()
_TELEMETRY: dict[str, Any] = {
    "invocations": 0,
    "jobs_rendered": 0,
    "failures": 0,
    "last_duration_ms": 0.0,
    "last_worker_peak_rss_mib": 0.0,
    "max_worker_peak_rss_mib": 0.0,
    "last_parent_rss_before_mib": 0.0,
    "last_parent_rss_after_mib": 0.0,
    "last_combined_peak_rss_mib": 0.0,
    "max_combined_peak_rss_mib": 0.0,
    "last_child_pid": 0,
    "last_child_exit_code": None,
    "last_child_cleaned_up": True,
    "active_workers": 0,
}


def _read_self_rss_mib() -> float:
    try:
        for ln in Path("/proc/self/smaps_rollup").read_text(encoding="utf-8", errors="ignore").splitlines():
            if ln.startswith("Rss:"):
                return round(int(ln.split()[1]) / 1024.0, 2)
    except Exception:
        pass
    try:
        for ln in Path("/proc/self/status").read_text(encoding="utf-8", errors="ignore").splitlines():
            if ln.startswith("VmRSS:"):
                return round(int(ln.split()[1]) / 1024.0, 2)
    except Exception:
        pass
    return 0.0


def get_pdf_worker_telemetry() -> dict[str, Any]:
    with _TELEMETRY_LOCK:
        return dict(_TELEMETRY)


def _offline_weasy_url_fetcher(url: str, *args: Any, **kwargs: Any) -> Any:
    """Block all external/file URL fetching inside WeasyPrint (data: URIs only)."""
    if str(url or "").lower().startswith("data:"):
        from weasyprint import default_url_fetcher  # type: ignore

        return default_url_fetcher(url, *args, **kwargs)
    raise ValueError(f"Offline PDF renderer blocked non-data URL fetch: {str(url)[:96]}")


def _render_jobs_in_worker(jobs: list[dict[str, str]]) -> dict[str, Any]:
    """Executed strictly inside the ephemeral child Python process."""
    import resource
    from weasyprint import HTML  # type: ignore

    results: list[dict[str, Any]] = []
    for job in jobs:
        html_path = Path(job["html_path"])
        pdf_path = Path(job["pdf_path"])
        pdf_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_pdf = pdf_path.with_name(f".{pdf_path.name}.tmp.{os.getpid()}")
        try:
            html_str = html_path.read_text(encoding="utf-8", errors="ignore")
            HTML(string=html_str, url_fetcher=_offline_weasy_url_fetcher).write_pdf(str(tmp_pdf))
            if not tmp_pdf.is_file() or tmp_pdf.read_bytes()[:5] != b"%PDF-":
                raise RuntimeError("WeasyPrint produced non-PDF output")
            os.replace(tmp_pdf, pdf_path)
            results.append({"pdf_path": str(pdf_path), "ok": True, "size_bytes": pdf_path.stat().st_size})
        except Exception as exc:
            try:
                tmp_pdf.unlink(missing_ok=True)
            except OSError:
                pass
            results.append({"pdf_path": str(pdf_path), "ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]})

    # Linux ru_maxrss is in KiB
    peak_rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
    return {"ok": all(r["ok"] for r in results), "worker_peak_rss_mib": peak_rss_mib, "results": results}


def render_pdfs_batch_isolated(
    jobs: list[tuple[str, Path]],
    *,
    timeout_sec: int = 90,
) -> list[bool]:
    """
    Render one or more `(html_str, pdf_path)` pairs inside a single ephemeral
    WeasyPrint subprocess. Returns a boolean list matching `jobs`.
    """
    if not jobs:
        return []

    # Optional explicit in-process escape hatch for unit tests that monkeypatch weasyprint directly
    if os.environ.get("STRIX_PDF_INPROCESS", "").strip() == "1":
        out_flags: list[bool] = []
        for html_str, pdf_path in jobs:
            pdf_path = Path(pdf_path)
            pdf_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = pdf_path.with_name(f".{pdf_path.name}.tmp.{os.getpid()}")
            try:
                from weasyprint import HTML  # type: ignore

                HTML(string=html_str, url_fetcher=_offline_weasy_url_fetcher).write_pdf(str(tmp))
                os.replace(tmp, pdf_path)
                out_flags.append(True)
            except Exception:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                out_flags.append(False)
        return out_flags

    with _PDF_WORKER_SEMAPHORE:
        with _TELEMETRY_LOCK:
            _TELEMETRY["active_workers"] += 1
        t0 = time.perf_counter()
        tmp_dir = tempfile.mkdtemp(prefix="strix_pdfw_")
        try:
            manifest_jobs: list[dict[str, str]] = []
            for idx, (html_str, pdf_path) in enumerate(jobs):
                h_file = Path(tmp_dir) / f"job_{idx}.html"
                h_file.write_text(str(html_str or ""), encoding="utf-8")
                manifest_jobs.append({"html_path": str(h_file), "pdf_path": str(Path(pdf_path))})
            manifest_path = Path(tmp_dir) / "jobs.json"
            manifest_path.write_text(json.dumps(manifest_jobs), encoding="utf-8")

            env = os.environ.copy()
            env["MALLOC_ARENA_MAX"] = "2"
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            # Block outbound proxy vars inside offline PDF renderer
            for pk in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
                env[pk] = ""

            parent_rss_before = _read_self_rss_mib()
            child = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()), str(manifest_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            child_pid = int(child.pid)
            try:
                out_stdout, _ = child.communicate(timeout=max(15, int(timeout_sec)))
                exit_code = int(child.returncode if child.returncode is not None else -1)
            except subprocess.TimeoutExpired:
                child.kill()
                out_stdout, _ = child.communicate(timeout=5)
                exit_code = -9
            child_cleaned = not Path(f"/proc/{child_pid}").exists()
            parent_rss_after = _read_self_rss_mib()
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            payload: dict[str, Any] = {}
            for line in reversed((out_stdout or "").splitlines()):
                line = line.strip()
                if line.startswith("{") and line.endswith("}"):
                    try:
                        payload = json.loads(line)
                        break
                    except Exception:
                        pass

            res_list = payload.get("results") if isinstance(payload.get("results"), list) else []
            peak_rss = float(payload.get("worker_peak_rss_mib") or 0.0)
            combined_peak = round(max(parent_rss_before, parent_rss_after) + peak_rss, 2)
            flags = [bool(res_list[i].get("ok")) if i < len(res_list) else False for i in range(len(jobs))]
            with _TELEMETRY_LOCK:
                _TELEMETRY["invocations"] += 1
                _TELEMETRY["jobs_rendered"] += sum(1 for f in flags if f)
                _TELEMETRY["failures"] += sum(1 for f in flags if not f)
                _TELEMETRY["last_duration_ms"] = dt_ms
                _TELEMETRY["last_worker_peak_rss_mib"] = peak_rss
                if peak_rss > _TELEMETRY["max_worker_peak_rss_mib"]:
                    _TELEMETRY["max_worker_peak_rss_mib"] = peak_rss
                _TELEMETRY["last_parent_rss_before_mib"] = parent_rss_before
                _TELEMETRY["last_parent_rss_after_mib"] = parent_rss_after
                _TELEMETRY["last_combined_peak_rss_mib"] = combined_peak
                if combined_peak > _TELEMETRY["max_combined_peak_rss_mib"]:
                    _TELEMETRY["max_combined_peak_rss_mib"] = combined_peak
                _TELEMETRY["last_child_pid"] = child_pid
                _TELEMETRY["last_child_exit_code"] = exit_code
                _TELEMETRY["last_child_cleaned_up"] = child_cleaned
            return flags
        except Exception:
            with _TELEMETRY_LOCK:
                _TELEMETRY["invocations"] += 1
                _TELEMETRY["failures"] += len(jobs)
            return [False] * len(jobs)
        finally:
            with _TELEMETRY_LOCK:
                _TELEMETRY["active_workers"] = max(0, _TELEMETRY["active_workers"] - 1)
            try:
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)
            except Exception:
                pass


def render_pdf_isolated(html_str: str, pdf_path: Path, *, timeout_sec: int = 90) -> bool:
    """Render a single HTML string to `pdf_path` via ephemeral isolated WeasyPrint worker."""
    res = render_pdfs_batch_isolated([(html_str, Path(pdf_path))], timeout_sec=timeout_sec)
    return bool(res and res[0])


def main() -> int:
    if len(sys.argv) < 2:
        print(json.dumps({"ok": False, "error": "missing_manifest_path"}))
        return 2
    mf_path = Path(sys.argv[1])
    try:
        jobs = json.loads(mf_path.read_text(encoding="utf-8"))
        out = _render_jobs_in_worker(jobs)
        print(json.dumps(out))
        return 0 if out.get("ok") else 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300], "results": []}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
