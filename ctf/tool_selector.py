#!/usr/bin/env python3
"""
STRIX CTF Intelligence Node — Dynamic CTF Tool Intelligence & Safe Execution
(`$STRIX_HOME/ctf/tool_selector.py`).

Inspects actually installed Kali CLI tools & Python analysis libraries strictly
via `strix_paths.get_sanitized_host_path()` and `strix_paths.is_safe_host_executable()`
(skipping any symlink or directory pointing into `/.strix` or `strix-portable`),
integrates with `intelligence.tool_intelligence` (168 documented tools, 5 packs,
13 structured output parsers), NEVER assumes missing tools are installed, and
NEVER runs untrusted challenge binaries directly on the host.
"""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from strix_paths import get_sanitized_host_path, is_safe_host_executable

from intelligence.tool_intelligence import (
    TOOL_INTELLIGENCE_CATALOG,
    TOOL_PACKS,
    get_tool_info,
    list_tools,
    parse_tool_output,
)

from .memory_store import CTFMemoryStore
from .models import CTFBudget

# Preserved original 24 core entries (100% backward compatible) + enriched CLI catalog
_BASE_CTF_TOOL_CATALOG: dict[str, dict[str, Any]] = {
    "file": {"categories": ["digital_forensics", "reverse_engineering", "binary_exploitation", "steganography", "miscellaneous"], "version_args": ["--version"], "safe_static": True, "binary": "file", "fast_version_probe": True},
    "strings": {"categories": ["digital_forensics", "reverse_engineering", "binary_exploitation", "steganography", "miscellaneous"], "version_args": ["--version"], "safe_static": True, "binary": "strings", "fast_version_probe": True},
    "xxd": {"categories": ["digital_forensics", "reverse_engineering", "steganography"], "version_args": ["-v"], "safe_static": True, "binary": "xxd", "fast_version_probe": True},
    "binwalk": {"categories": ["digital_forensics", "steganography", "reverse_engineering"], "version_args": ["--help"], "safe_static": True, "binary": "binwalk", "fast_version_probe": True},
    "exiftool": {"categories": ["steganography", "digital_forensics", "osint"], "version_args": ["-ver"], "safe_static": True, "binary": "exiftool", "fast_version_probe": True},
    "tshark": {"categories": ["network_analysis", "digital_forensics"], "version_args": ["--version"], "safe_static": True, "binary": "tshark", "fast_version_probe": True},
    "readelf": {"categories": ["reverse_engineering", "binary_exploitation"], "version_args": ["--version"], "safe_static": True, "binary": "readelf", "fast_version_probe": True},
    "objdump": {"categories": ["reverse_engineering", "binary_exploitation"], "version_args": ["--version"], "safe_static": True, "binary": "objdump", "fast_version_probe": True},
    "nm": {"categories": ["reverse_engineering", "binary_exploitation"], "version_args": ["--version"], "safe_static": True, "binary": "nm", "fast_version_probe": True},
    "radare2": {"categories": ["reverse_engineering", "binary_exploitation"], "version_args": ["-v"], "safe_static": True, "binary": "radare2", "fast_version_probe": True},
    "checksec": {"categories": ["binary_exploitation", "reverse_engineering"], "version_args": ["--version"], "safe_static": True, "binary": "checksec", "fast_version_probe": True},
    "hashid": {"categories": ["cryptography"], "version_args": ["--version"], "safe_static": True, "binary": "hashid", "fast_version_probe": True},
    "steghide": {"categories": ["steganography"], "version_args": ["--version"], "safe_static": True, "binary": "steghide", "fast_version_probe": True},
    "zsteg": {"categories": ["steganography"], "version_args": ["--version"], "safe_static": True, "binary": "zsteg", "fast_version_probe": True},
    "pngcheck": {"categories": ["steganography", "digital_forensics"], "version_args": ["-h"], "safe_static": True, "binary": "pngcheck", "fast_version_probe": True},
    "foremost": {"categories": ["digital_forensics"], "version_args": ["-V"], "safe_static": True, "binary": "foremost", "fast_version_probe": True},
    "ghidra": {"categories": ["reverse_engineering"], "version_args": [], "safe_static": True, "binary": "ghidra", "fast_version_probe": False},
    "gdb": {"categories": ["binary_exploitation", "reverse_engineering"], "version_args": ["--version"], "safe_static": False, "binary": "gdb", "fast_version_probe": True},
    "vol": {"categories": ["digital_forensics"], "version_args": ["-h"], "safe_static": True, "binary": "vol", "fast_version_probe": False, "tool_pack": "forensics-stego", "specializations": ["digital_forensics"]},
    "volatility3": {"categories": ["digital_forensics"], "version_args": ["-h"], "safe_static": True, "binary": "volatility3", "fast_version_probe": False},
    "curl": {"categories": ["web_exploitation", "osint"], "version_args": ["--version"], "safe_static": True, "binary": "curl", "fast_version_probe": True},
    "amass": {"categories": ["osint"], "version_args": ["-version"], "safe_static": True, "binary": "amass", "fast_version_probe": False},
    "subfinder": {"categories": ["osint"], "version_args": ["-version"], "safe_static": True, "binary": "subfinder", "fast_version_probe": False},
    "python3": {"categories": ["cryptography", "programming_algorithmic", "steganography", "digital_forensics", "reverse_engineering", "web_exploitation", "miscellaneous"], "version_args": ["--version"], "safe_static": True, "binary": "python3", "fast_version_probe": True},
}


def _build_unified_tool_catalog() -> dict[str, dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {k: dict(v) for k, v in _BASE_CTF_TOOL_CATALOG.items()}
    for meta in TOOL_INTELLIGENCE_CATALOG:
        if meta["tool_type"] not in ("cli", "gui"):
            continue
        nm = meta["name"]
        if nm in merged:
            merged[nm].setdefault("tool_pack", meta["tool_pack"])
            merged[nm].setdefault("specializations", list(meta["categories"]))
            merged[nm].setdefault("tool_id", meta["tool_id"])
            continue
        merged[nm] = {
            "categories": list(meta["ctf_categories"]),
            "specializations": list(meta["categories"]),
            "version_args": list(meta["version_args"]),
            "safe_static": bool(meta["safe_static"]),
            "binary": meta["binary_or_module"],
            "tool_pack": meta["tool_pack"],
            "tool_id": meta["tool_id"],
            "fast_version_probe": bool(meta["fast_version_probe"]),
        }
    return merged


CTF_TOOL_CATALOG: dict[str, dict[str, Any]] = _build_unified_tool_catalog()

CTF_PYTHON_LIBS: tuple[str, ...] = (
    "cryptography",
    "Crypto",
    "PIL",
    "z3",
    "scapy",
    "requests",
    "pwn",
    "sympy",
    "numpy",
    "jwt",
    "httpx",
    "playwright",
    "capstone",
    "angr",
    "lief",
    "elftools",
    "pefile",
)

_SPEC_ALIAS_TO_CTF: dict[str, str] = {
    "web_security": "web_exploitation",
    "api_security": "web_exploitation",
    "binary_analysis": "binary_exploitation",
    "network_forensics": "network_analysis",
    "programming": "programming_algorithmic",
    "mathematics": "cryptography",
    "cloud_security": "linux_system",
    "container_security": "linux_system",
    "ai_security": "miscellaneous",
}


def _safe_version_probe(path: str, vargs: list[str]) -> str:
    if not vargs or not is_safe_host_executable(path):
        return "installed"
    try:
        p = subprocess.run([path, *vargs], capture_output=True, text=True, timeout=1.5)
        raw = (p.stdout or p.stderr or "").strip().splitlines()
        return raw[0][:120] if raw else "installed"
    except Exception:
        return "installed"


class CTFToolSelector:
    """Dynamically discovers installed CTF tools safely, selects category-matched tools, and executes them safely."""

    _cached_inventory: dict[str, Any] | None = None
    _cached_at: float = 0.0

    def discover_tools(self, *, force_refresh: bool = False, probe_versions: bool = True) -> dict[str, Any]:
        now = time.monotonic()
        if not force_refresh and self._cached_inventory is not None and (now - self._cached_at) < 300.0:
            return self._cached_inventory

        safe_path = get_sanitized_host_path()
        tools: dict[str, dict[str, Any]] = {}
        to_probe: list[tuple[str, str, list[str]]] = []
        installed_count = 0
        missing_count = 0
        pack_counts: dict[str, int] = {pid: 0 for pid in TOOL_PACKS}

        for name, meta in CTF_TOOL_CATALOG.items():
            binary = str(meta.get("binary") or name)
            path = shutil.which(binary, path=safe_path) or ""
            # Explicitly reject symlinks or targets referencing /.strix or strix-portable
            if path and not is_safe_host_executable(path):
                path = ""
            if path:
                installed_count += 1
                pack = str(meta.get("tool_pack") or "")
                if pack in pack_counts:
                    pack_counts[pack] += 1
                if probe_versions and meta.get("fast_version_probe", False) and meta.get("version_args"):
                    to_probe.append((name, path, list(meta["version_args"])))
            else:
                missing_count += 1

            tools[name] = {
                "name": name,
                "installed": bool(path),
                "path": path,
                "version": "installed" if path else "",
                "categories": list(meta["categories"]),
                "specializations": list(meta.get("specializations") or []),
                "safe_static": bool(meta["safe_static"]),
                "tool_pack": str(meta.get("tool_pack") or "core"),
                "tool_id": str(meta.get("tool_id") or ""),
            }

        if probe_versions and to_probe:
            with ThreadPoolExecutor(max_workers=8) as pool:
                futs = {pool.submit(_safe_version_probe, p, va): nm for nm, p, va in to_probe}
                for fut in as_completed(futs):
                    nm = futs[fut]
                    try:
                        tools[nm]["version"] = fut.result()
                    except Exception:
                        tools[nm]["version"] = "installed"

        py_libs: dict[str, bool] = {}
        for lib in CTF_PYTHON_LIBS:
            try:
                py_libs[lib] = bool(importlib.util.find_spec(lib) is not None)
            except Exception:
                py_libs[lib] = False

        inv = {
            "tools": tools,
            "python_libraries": py_libs,
            "packs": TOOL_PACKS,
            "summary": {
                "total_cataloged": len(tools),
                "total_intelligence_catalog": len(TOOL_INTELLIGENCE_CATALOG),
                "installed": installed_count,
                "missing": missing_count,
                "installed_names": sorted(k for k, v in tools.items() if v["installed"]),
                "missing_names": sorted(k for k, v in tools.items() if not v["installed"]),
                "installed_by_pack": pack_counts,
            },
        }
        CTFToolSelector._cached_inventory = inv
        CTFToolSelector._cached_at = now
        return inv

    def select_tools_for_category(self, category: str, *, include_dynamic: bool = False) -> list[dict[str, Any]]:
        inv = self.discover_tools()
        cat_norm = str(category or "").strip().lower()
        ctf_cat = _SPEC_ALIAS_TO_CTF.get(cat_norm, cat_norm)
        selected: list[dict[str, Any]] = []
        for _name, info in inv["tools"].items():
            if not info["installed"]:
                continue
            if not include_dynamic and not info["safe_static"]:
                continue
            if ctf_cat in info["categories"] or cat_norm in info.get("specializations", []):
                selected.append(info)
        return selected

    def get_tool_metadata(self, tool_name: str) -> dict[str, Any] | None:
        """Return full documented capability record from `tool_intelligence`."""
        return get_tool_info(tool_name)

    def get_tool_pack(self, pack_id: str) -> dict[str, Any]:
        """Return pack metadata and documented tools for one of the 5 tool packs."""
        pid = str(pack_id or "").strip().lower()
        return {
            "pack": TOOL_PACKS.get(pid),
            "tools": list_tools(tool_pack=pid),
        }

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
        Refuses to execute missing tools, forbidden enterprise paths, or direct untrusted challenge binaries on host.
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
        exe_path = str(tinfo.get("path") or "")
        if not is_safe_host_executable(exe_path):
            return {
                "ok": False,
                "tool_name": tool_name,
                "exit_code": 126,
                "error": f"unsafe_executable_path_blocked:{tool_name}",
                "stdout": "",
                "stderr": "Executable path failed host isolation safety check.",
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

        cmd = [exe_path, *args]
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

        parsed = parse_tool_output(tool_name, out, err)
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
            "parsed_observations": parsed,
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
        safe_path = get_sanitized_host_path()
        docker_bin = shutil.which("docker", path=safe_path) or ""
        if docker_bin and not is_safe_host_executable(docker_bin):
            docker_bin = ""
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
