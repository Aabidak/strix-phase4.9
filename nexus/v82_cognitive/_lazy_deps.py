"""
Hybrid STRIX v8.2 — Lazy Isolated Dependency Loader, Redaction & Safety Guards.

Design guarantees:
- Zero heavy analytical libraries imported at module import time (lazy-loaded on demand).
- Never mutates system Python or production `tools-venv`.
- Strictly read-only path containment (CWE-22 immune) and secret/PII redaction.
- Zero network egress, zero subprocess execution, zero offensive execution authority.
"""
from __future__ import annotations

import importlib
import importlib.metadata
import os
import re
import sys
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable

V82_CANDIDATE_ROOT = Path(__file__).resolve().parent.parent.parent
V82_CORE_VENV = V82_CANDIDATE_ROOT / ".venv_v82_core"
V82_EVAL_SANDBOX = V82_CANDIDATE_ROOT / ".eval_sandbox"
STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))

_SITE_LOCK = threading.Lock()
_SITE_ADDED = False

# Conservative secret & PII patterns scrubbed from contextual memory and local traces
_REDACT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("api_key_sk", re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|sk-or-v1-[A-Za-z0-9]{16,}|gsk_[A-Za-z0-9]{16,}|hf_[A-Za-z0-9]{16,}|nvapi-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,})\b")),
    ("bearer_jwt", re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s\"']+")),
    ("generic_secret_kv", re.compile(r"(?i)((?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*[\"']?)([A-Za-z0-9_\-./+=]{8,})([\"']?)")),
    ("email_pii", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ssn_pii", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("privkey_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
)


def ensure_v82_core_site() -> bool:
    """Append isolated .venv_v82_core site-packages to sys.path (at end, never shadowing stdlib/system)."""
    global _SITE_ADDED
    if _SITE_ADDED:
        return True
    with _SITE_LOCK:
        if _SITE_ADDED:
            return True
        py_ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
        candidates = (
            V82_CORE_VENV / "lib" / py_ver / "site-packages",
            STRIX_HOME / "candidates" / "v82_cognitive_rc" / ".venv_v82_core" / "lib" / py_ver / "site-packages",
        )
        for sp in candidates:
            if sp.is_dir():
                sp_str = str(sp)
                if sp_str not in sys.path:
                    sys.path.append(sp_str)
                _SITE_ADDED = True
                return True
        return False


def lazy_import(module_name: str) -> Any | None:
    """Import an optional analytical package lazily using isolated .venv_v82_core if needed."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    ensure_v82_core_site()
    try:
        return importlib.import_module(module_name)
    except Exception:
        return None


def package_version(dist_name: str) -> str | None:
    ensure_v82_core_site()
    try:
        return importlib.metadata.version(dist_name)
    except Exception:
        return None


def contains_sensitive_material(text: str) -> tuple[bool, list[str]]:
    """Detect credentials or PII before writing to bounded contextual memory or local traces."""
    if not text:
        return False, []
    hits = [name for name, pat in _REDACT_PATTERNS if pat.search(text)]
    return bool(hits), hits


def redact_text(text: str) -> str:
    """Redact credentials, tokens, private keys, and PII deterministically."""
    if not text:
        return ""
    out = text
    out = _REDACT_PATTERNS[5][1].sub("[REDACTED_PRIVATE_KEY]", out)
    out = _REDACT_PATTERNS[0][1].sub("[REDACTED_API_KEY]", out)
    out = _REDACT_PATTERNS[1][1].sub(r"\1[REDACTED_AUTH]", out)
    out = _REDACT_PATTERNS[2][1].sub(r"\1[REDACTED_SECRET]\3", out)
    out = _REDACT_PATTERNS[3][1].sub("[REDACTED_EMAIL]", out)
    out = _REDACT_PATTERNS[4][1].sub("[REDACTED_SSN]", out)
    return out


def redact_recursive(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_recursive(x) for x in obj]
    if isinstance(obj, tuple):
        return [redact_recursive(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): redact_recursive(v) for k, v in obj.items()}
    return obj


def safe_contained_path(base_dir: Path, target_path: Path) -> Path:
    """Prevent CWE-22 path traversal outside an approved owned root."""
    base_res = base_dir.resolve()
    target_res = target_path.resolve()
    target_res.relative_to(base_res)
    return target_res


def proc_memory_mib() -> dict[str, float]:
    """Read current process RSS/PSS/USS from /proc/self/smaps_rollup (Linux read-only)."""
    rss = pss = uss = 0.0
    try:
        for line in Path("/proc/self/smaps_rollup").read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            if parts[0] == "Rss:":
                rss = int(parts[1]) / 1024.0
            elif parts[0] == "Pss:":
                pss = int(parts[1]) / 1024.0
            elif parts[0] in ("Private_Clean:", "Private_Dirty:"):
                uss += int(parts[1]) / 1024.0
    except Exception:
        pass
    return {"rss_mib": round(rss, 2), "pss_mib": round(pss, 2), "uss_mib": round(uss, 2)}


class BoundedAnalyticalCache:
    """Thread-safe bounded LRU + TTL cache for read-only v8.2 analytical outputs."""

    def __init__(self, *, name: str, maxsize: int = 32, ttl_sec: float = 180.0) -> None:
        self.name = name
        self.maxsize = max(1, int(maxsize))
        self.ttl_sec = max(1.0, float(ttl_sec))
        self._lock = threading.Lock()
        self._store: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def get(self, key: str) -> tuple[bool, Any]:
        now = time.monotonic()
        with self._lock:
            item = self._store.get(key)
            if item is None:
                self.misses += 1
                return False, None
            ts, val = item
            if now - ts > self.ttl_sec:
                self._store.pop(key, None)
                self.misses += 1
                return False, None
            self._store.move_to_end(key)
            self.hits += 1
            return True, val

    def set(self, key: str, value: Any) -> None:
        now = time.monotonic()
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (now, value)
            while len(self._store) > self.maxsize:
                self._store.popitem(last=False)
                self.evictions += 1

    def get_or_compute(self, key: str, fn: Callable[[], Any]) -> Any:
        ok, val = self.get(key)
        if ok:
            return val
        val = fn()
        self.set(key, val)
        return val

    def clear(self) -> None:
        with self._lock:
            self._store.clear()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            size = len(self._store)
        return {
            "name": self.name,
            "entries": size,
            "maxsize": self.maxsize,
            "ttl_sec": self.ttl_sec,
            "hits": self.hits,
            "misses": self.misses,
            "evictions": self.evictions,
        }
