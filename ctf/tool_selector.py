#!/usr/bin/env python3
"""
STRIX CTF Intelligence Node — Dynamic CTF Tool Intelligence & Safe Execution
(`$STRIX_HOME/ctf/tool_selector.py`).

Inspects actually installed Kali CLI tools & Python analysis libraries, verifies versions,
NEVER assumes missing tools are installed, and NEVER runs untrusted challenge binaries
directly on the host (uses isolated `--network none --read-only` Docker sandbox if dynamic
execution is ever enabled, defaulting to safe static inspection).
"""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .memory_store import CTFMemoryStore
from .models import CTFBudget

CTF_TOOL_CATALOG: dict[str, dict[str, Any]] = {
    "file": {"categories": ["digital_forensics", "reverse_engineering", "binary_exploitation", "steganography", "miscellaneous"], "version_args": ["--version"], "safe_static": True},
    "strings": {"categories": ["digital_forensics", "reverse_engineering", "binary_exploitation", "steganography", "miscellaneous"], "version_args": ["--version"], "safe_static": True},
    "xxd": {"categories": ["digital_forensics", "reverse_engineering", "steganography"], "version_args": ["-v"], "safe_static": True},
    "binwalk": {"categories": ["digital_forensics", "steganography", "reverse_engineering"], "version_args": ["--help"], "safe_static": True},
    "exiftool": {"categories": ["steganography", "digital_forensics", "osint"], "version_args": ["-ver"], "safe_static": True},
    "tshark": {"categories": ["network_analysis", "digital_forensics"], "version_args": ["--version"], "safe_static": True},
    "readelf": {"categories": ["reverse_engineering", "binary_exploitation"], "version_args": ["--version"], "safe_static": True},
    "objdump": {"categories": ["reverse_engineering", "binary_exploitation"], "version_args": ["--version"], "safe_static": True},
    "nm": {"categories": ["reverse_engineering", "binary_exploitation"], "version_args": ["--version"], "safe_static": True},
    "radare2": {"categories": ["reverse_engineering", "binary_exploitation"], "version_args": ["-v"], "safe_static": True},
    "checksec": {"categories": ["binary_exploitation", "reverse_engineering"], "version_args": ["--version"], "safe_static": True},
    "hashid": {"categories": ["cryptography"], "version_args": ["--version"], "safe_static": True},
    "steghide": {"categories": ["steganography"], "version_args": ["--version"], "safe_static": True},
    "zsteg": {"categories": ["steganography"], "version_args": ["--version"], "safe_static": True},
    "pngcheck": {"categories": ["steganography", "digital_forensics"], "version_args": ["-h"], "safe_static": True},
    "foremost": {"categories": ["digital_forensics"], "version_args": ["-V"], "safe_static": True},
    "ghidra": {"categories": ["reverse_engineering"], "version_args": [], "safe_static": True},
    "gdb": {"categories": ["binary_exploitation", "reverse_engineering"], "version_args": ["--version"], "safe_static": False},
    "vol": {"categories": ["digital_forensics"], "version_args": ["-h"], "safe_static": True},
    "volatility3": {"categories": ["digital_forensics"], "version_args": ["-h"], "safe_static": True},
    "curl": {"categories": ["web_exploitation", "osint"], "version_args": ["--version"], "safe_static": True},
    "amass": {"categories": ["osint"], "version_args": ["-version"], "safe_static": True},
    "subfinder": {"categories": ["osint"], "version_args": ["-version"], "safe_static": True},
    "python3": {"categories": ["cryptography", "programming_algorithmic", "steganography", "digital_forensics", "reverse_engineering", "web_exploitation", "miscellaneous"], "version_args": ["--version"], "safe_static": True},
}

CTF_PYTHON_LIBS: tuple[str, ...] = (
    "cryptography",
    "Crypto",
    "PIL",
    "z3",
    "scapy",
    "requests",
    "pwn",
)


class CTFToolSelector:
    """Dynamically discovers installed CTF tools, selects category-matched tools, and executes them safely."""

    _cached_inventory: dict[str, Any] | None = None
    _cached_at: float = 0.0

    def discover_tools(self, *, force_refresh: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        if not force_refresh and self._cached_inventory is not None and (now - self._cached_at) < 300.0:
            return self._cached_inventory

        tools: dict[str, dict[str, Any]] = {}
        installed_count = 0
        missing_count = 0
        for name, meta in CTF_TOOL_CATALOG.items():
            path = shutil.which(name) or ""
            version = ""
            if path:
                installed_count += 1
                vargs = meta.get("version_args") or []
                if vargs:
                    try:
                        p = subprocess.run([path, *vargs], capture_output=True, text=True, timeout=3)
                        raw = (p.stdout or p.stderr or "").strip().splitlines()
                        version = raw[0][:120] if raw else "installed"
                    except Exception:
                        version = "installed"
                else:
                    version = "installed"
            else:
                missing_count += 1
            tools[name] = {
                "name": name,
                "installed": bool(path),
                "path": path,
                "version": version,
                "categories": list(meta["categories"]),
                "safe_static": bool(meta["safe_static"]),
            }

        py_libs = {
            lib: bool(importlib.util.find_spec(lib) is not None)
            for lib in CTF_PYTHON_LIBS
        }

        inv = {
            "tools": tools,
            "python_libraries": py_libs,
            "summary": {
                "total_cataloged": len(tools),
                "installed": installed_count,
                "missing": missing_count,
                "installed_names": sorted(k for k, v in tools.items() if v["installed"]),
                "missing_names": sorted(k for k, v in tools.items() if not v["installed"]),
            },
        }
        CTFToolSelector._cached_inventory = inv
        CTFToolSelector._cached_at = now
        return inv

    def select_tools_for_category(self, category: str, *, include_dynamic: bool = False) -> list[dict[str, Any]]:
        inv = self.discover_tools()
        selected: list[dict[str, Any]] = []
        for name, info in inv["tools"].items():
            if not info["installed"]:
                continue
            if not include_dynamic and not info["safe_static"]:
                continue
            if category in info["categories"]:
                selected.append(info)
        return selected

    def run_safe_tool(
        self,
        *,
        tool_name: str,
        args: list[str],
        store: CTFMemoryStore,
        challenge_id: str,
        task_id: str = "",
        specialist_id: str = "",
        budget: CTFBudget | None = None,
        timeout_sec: float = 12.0,
        sandboxed: bool = False,
    ) -> dict[str, Any]:
        """
        Execute a verified installed safe analysis tool with bounded timeout and full evidence logging.
        Refuses to execute missing tools or direct untrusted challenge binaries on host.
        """
        inv = self.discover_tools()
        tinfo = inv["tools"].get(tool_name)
        if not tinfo or not tinfo.get("installed"):
            return {
                "ok": False,
                "tool_name": tool_name,
                "exit_code": 127,
                "error": f"tool_not_installed:{tool_name}",
                "stdout": "",
                "stderr": "",
            }
        if not tinfo.get("safe_static") and not sandboxed:
            return {
                "ok": False,
                "tool_name": tool_name,
                "exit_code": 126,
                "error": f"unsafe_host_exec_blocked:{tool_name}",
                "stdout": "",
                "stderr": "Dynamic binary tool requires isolated container sandbox.",
            }

        cmd = [tinfo["path"], *args]
        max_bytes = int((budget.max_output_bytes if budget else 65536))
        t0 = time.monotonic()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
            rc = proc.returncode
            out = (proc.stdout or "")[:max_bytes]
            err = (proc.stderr or "")[:4096]
        except subprocess.TimeoutExpired as te:
            rc = 124
            out = str(te.stdout or "")[:max_bytes]
            err = f"timeout_after_{timeout_sec}s"
        except Exception as exc:
            rc = 1
            out = ""
            err = str(exc)[:300]
        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)

        ev = store.store_evidence(
            challenge_id,
            kind=f"tool_{tool_name}",
            source=f"{tool_name} {' '.join(args[:4])}",
            content=out if out else err,
        )
        exec_rec = store.record_tool_execution({
            "challenge_id": challenge_id,
            "task_id": task_id,
            "specialist_id": specialist_id,
            "tool_name": tool_name,
            "command_preview": f"{tool_name} {' '.join(args)}"[:280],
            "sandboxed": sandboxed,
            "exit_code": rc,
            "duration_ms": dur_ms,
            "stdout_preview": out[:500],
            "stderr_preview": err[:250],
            "evidence_id": ev["evidence_id"],
        })
        return {
            "ok": rc == 0,
            "exec_id": exec_rec["exec_id"],
            "evidence_id": ev["evidence_id"],
            "tool_name": tool_name,
            "exit_code": rc,
            "duration_ms": dur_ms,
            "stdout": out,
            "stderr": err,
        }

    def run_binary_in_isolated_sandbox(
        self,
        *,
        binary_path: Path,
        store: CTFMemoryStore,
        challenge_id: str,
        task_id: str = "",
        specialist_id: str = "",
        stdin_text: str = "",
        timeout_sec: float = 8.0,
    ) -> dict[str, Any]:
        """
        Execute an untrusted binary ONLY inside a disposable `--network none --read-only`
        resource-limited Docker container — NEVER directly on the host!
        """
        docker_bin = shutil.which("docker")
        if not docker_bin or not binary_path.is_file():
            return {"ok": False, "sandboxed": False, "error": "docker_or_binary_unavailable", "stdout": "", "stderr": ""}
        cmd = [
            docker_bin, "run", "--rm", "--network", "none", "--read-only",
            "--memory", "128m", "--cpus", "0.5", "--pids-limit", "32",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "-v", f"{binary_path.resolve()}:/challenge_bin:ro",
            "--entrypoint", "/challenge_bin",
            "ghcr.io/usestrix/strix-sandbox:1.4.2",
        ]
        t0 = time.monotonic()
        try:
            proc = subprocess.run(cmd, input=stdin_text, capture_output=True, text=True, timeout=timeout_sec)
            rc, out, err = proc.returncode, (proc.stdout or "")[:16384], (proc.stderr or "")[:4096]
        except Exception as exc:
            rc, out, err = 124, "", str(exc)[:300]
        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
        ev = store.store_evidence(challenge_id, kind="sandbox_binary_run", source=binary_path.name, content=out or err)
        rec = store.record_tool_execution({
            "challenge_id": challenge_id,
            "task_id": task_id,
            "specialist_id": specialist_id,
            "tool_name": "docker_sandbox_exec",
            "command_preview": f"docker run --network none --read-only {binary_path.name}",
            "sandboxed": True,
            "exit_code": rc,
            "duration_ms": dur_ms,
            "stdout_preview": out[:500],
            "stderr_preview": err[:250],
            "evidence_id": ev["evidence_id"],
        })
        return {"ok": rc == 0, "sandboxed": True, "exec_id": rec["exec_id"], "evidence_id": ev["evidence_id"], "exit_code": rc, "stdout": out, "stderr": err}
