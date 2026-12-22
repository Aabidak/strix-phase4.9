#!/usr/bin/env python3
"""
Resource Optimizer (`intelligence/resource_optimizer.py`).

Provides:
  - Bounded LRU immutable SHA-256 artifact cache (`bytes` only, zero mutation)
  - CPU / RSS / disk snapshots from `/proc/self/status`, `/proc/loadavg`, `shutil.disk_usage`
  - Per-challenge timing metrics (`time_to_first_observation_ms`, `time_to_verified_ms`)
  - Adaptive worker cap calculator (bounded 1..16)
"""
from __future__ import annotations

import hashlib
import os
import shutil
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

from strix_paths import get_strix_home


class ArtifactCache:
    """Thread-safe bounded LRU immutable cache keyed by artifact SHA-256 hex digest."""

    def __init__(self, *, max_entries: int = 128, max_bytes: int = 64 * 1024 * 1024) -> None:
        self.max_entries = max(1, int(max_entries))
        self.max_bytes = max(1024, int(max_bytes))
        self._lock = threading.Lock()
        self._items: OrderedDict[str, bytes] = OrderedDict()
        self._current_bytes = 0
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def get(self, sha256_hex: str) -> bytes | None:
        key = str(sha256_hex or "").strip().lower()
        with self._lock:
            val = self._items.get(key)
            if val is None:
                self.misses += 1
                return None
            self._items.move_to_end(key)
            self.hits += 1
            return val

    def put(self, sha256_hex: str, data: bytes) -> bool:
        key = str(sha256_hex or "").strip().lower()
        if not key:
            return False
        raw = bytes(data)  # Guarantee immutable bytes copy
        if len(raw) > self.max_bytes:
            return False
        with self._lock:
            if key in self._items:
                self._items.move_to_end(key)
                return True
            while self._items and (len(self._items) >= self.max_entries or self._current_bytes + len(raw) > self.max_bytes):
                _ev_k, ev_v = self._items.popitem(last=False)
                self._current_bytes -= len(ev_v)
                self.evictions += 1
            self._items[key] = raw
            self._current_bytes += len(raw)
            return True

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "entries": len(self._items),
                "max_entries": self.max_entries,
                "current_bytes": self._current_bytes,
                "max_bytes": self.max_bytes,
                "hits": self.hits,
                "misses": self.misses,
                "evictions": self.evictions,
            }

    def clear(self) -> None:
        with self._lock:
            self._items.clear()
            self._current_bytes = 0


def _read_proc_self_status() -> dict[str, Any]:
    out: dict[str, Any] = {"rss_kb": 0, "rss_mb": 0.0, "hwm_mb": 0.0, "threads": 1}
    p = Path("/proc/self/status")
    if not p.is_file():
        return out
    try:
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    kb = int(parts[1])
                    out["rss_kb"] = kb
                    out["rss_mb"] = round(kb / 1024.0, 2)
            elif line.startswith("VmHWM:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    out["hwm_mb"] = round(int(parts[1]) / 1024.0, 2)
            elif line.startswith("Threads:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    out["threads"] = int(parts[1])
    except OSError:
        pass
    return out


def _read_loadavg() -> dict[str, float]:
    p = Path("/proc/loadavg")
    if p.is_file():
        try:
            parts = p.read_text(encoding="utf-8", errors="ignore").split()
            if len(parts) >= 3:
                return {
                    "load_1m": float(parts[0]),
                    "load_5m": float(parts[1]),
                    "load_15m": float(parts[2]),
                }
        except (OSError, ValueError):
            pass
    if hasattr(os, "getloadavg"):
        try:
            l1, l5, l15 = os.getloadavg()
            return {"load_1m": round(l1, 3), "load_5m": round(l5, 3), "load_15m": round(l15, 3)}
        except OSError:
            pass
    return {"load_1m": 0.0, "load_5m": 0.0, "load_15m": 0.0}


class ResourceOptimizer:
    """Coordinates immutable artifact caching, host telemetry, timers, and adaptive worker caps."""

    def __init__(
        self,
        *,
        max_cache_entries: int = 128,
        max_cache_bytes: int = 64 * 1024 * 1024,
        disk_path: str | Path | None = None,
    ) -> None:
        self.artifact_cache = ArtifactCache(max_entries=max_cache_entries, max_bytes=max_cache_bytes)
        self.disk_path = Path(disk_path).expanduser().resolve() if disk_path else get_strix_home()
        self._lock = threading.Lock()
        self._timers: dict[str, dict[str, float]] = {}

    def get_or_load_artifact(self, path: str | Path) -> tuple[str, bytes, bool]:
        """
        Load artifact bytes through the immutable SHA-256 cache.
        Returns `(sha256_hex, raw_bytes, cache_hit)`.
        """
        p = Path(path)
        raw = p.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        cached = self.artifact_cache.get(digest)
        if cached is not None:
            return digest, cached, True
        self.artifact_cache.put(digest, raw)
        return digest, raw, False

    def snapshot_system_resources(self) -> dict[str, Any]:
        proc = _read_proc_self_status()
        load = _read_loadavg()
        cpus = max(1, os.cpu_count() or 1)
        disk_total_mb = 0.0
        disk_free_mb = 0.0
        try:
            target = self.disk_path if self.disk_path.exists() else get_strix_home()
            du = shutil.disk_usage(str(target))
            disk_total_mb = round(du.total / (1024 * 1024), 2)
            disk_free_mb = round(du.free / (1024 * 1024), 2)
        except OSError:
            pass
        return {
            "cpu_count": cpus,
            **load,
            "load_per_cpu": round(load["load_1m"] / cpus, 3),
            **proc,
            "disk_total_mb": disk_total_mb,
            "disk_free_mb": disk_free_mb,
            "cache": self.artifact_cache.stats(),
        }

    def calculate_adaptive_worker_cap(
        self,
        requested: int = 2,
        *,
        min_workers: int = 1,
        max_workers: int = 16,
        min_free_disk_mb: float = 256.0,
        max_rss_mb: float = 4096.0,
        snapshot: dict[str, Any] | None = None,
    ) -> int:
        """Compute bounded safe concurrency cap honoring host load, RSS, and free disk."""
        lo = max(1, min(16, int(min_workers)))
        hi = max(lo, min(16, int(max_workers)))
        cap = max(lo, min(hi, int(requested)))
        snap = snapshot if snapshot is not None else self.snapshot_system_resources()

        load_per_cpu = float(snap.get("load_per_cpu") or 0.0)
        rss_mb = float(snap.get("rss_mb") or 0.0)
        disk_free_mb = float(snap.get("disk_free_mb") or 0.0)

        if disk_free_mb > 0 and disk_free_mb < min_free_disk_mb:
            return lo
        if rss_mb > max_rss_mb:
            return lo
        if load_per_cpu >= 2.0:
            cap = min(cap, lo)
        elif load_per_cpu >= 1.25:
            cap = max(lo, cap // 2)
        elif rss_mb > max_rss_mb * 0.75:
            cap = max(lo, cap - 1)
        return max(lo, min(hi, cap))

    def start_timer(self, challenge_id: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._timers[challenge_id] = {"start": now}

    def mark_first_observation(self, challenge_id: str) -> float:
        now = time.monotonic()
        with self._lock:
            rec = self._timers.setdefault(challenge_id, {"start": now})
            if "first_obs" not in rec:
                rec["first_obs"] = now
            return round((rec["first_obs"] - rec["start"]) * 1000.0, 3)

    def mark_verified(self, challenge_id: str) -> float:
        now = time.monotonic()
        with self._lock:
            rec = self._timers.setdefault(challenge_id, {"start": now})
            if "verified" not in rec:
                rec["verified"] = now
            return round((rec["verified"] - rec["start"]) * 1000.0, 3)

    def get_timer_metrics(self, challenge_id: str) -> dict[str, float | None]:
        with self._lock:
            rec = self._timers.get(challenge_id)
            if not rec:
                return {"time_to_first_observation_ms": None, "time_to_verified_ms": None}
            start = rec["start"]
            ttfo = round((rec["first_obs"] - start) * 1000.0, 3) if "first_obs" in rec else None
            ttv = round((rec["verified"] - start) * 1000.0, 3) if "verified" in rec else None
            return {
                "time_to_first_observation_ms": ttfo,
                "time_to_verified_ms": ttv,
            }

    def cache_stats(self) -> dict[str, Any]:
        return self.artifact_cache.stats()
