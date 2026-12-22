#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.9.2 — Thread-Safe Bounded LRU+TTL Cache with Single-Flight & SWR.

Prevents unbounded dict growth, eliminates thundering-herd synchronous SQLite rebuilds,
and avoids full `.clear()` cache thrashing across dashboard and observability routers.
"""
from __future__ import annotations

import threading
import time
import weakref
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, TypeVar

T = TypeVar("T")

# Shared bounded daemon executor for SWR background refreshes (prevents unbounded OS thread spawning)
_SWR_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="strix-swr")
_ALL_BOUNDED_TTL_CACHES: weakref.WeakSet["BoundedTTLCache"] = weakref.WeakSet()
_REGISTRY_LOCK = threading.Lock()


class BoundedTTLCache:
    """Thread-safe bounded LRU + TTL cache with per-key single-flight locking and optional SWR."""

    def __init__(self, *, maxsize: int = 32, ttl_sec: float = 15.0, swr_sec: float = 0.0, name: str = "cache") -> None:
        self.maxsize = max(1, int(maxsize))
        self.ttl_sec = max(0.0, float(ttl_sec))
        self.swr_sec = max(0.0, float(swr_sec))
        self.name = name
        self._lock = threading.Lock()
        self._data: OrderedDict[Any, tuple[float, Any]] = OrderedDict()
        self._key_locks: dict[Any, threading.Lock] = {}
        self._refreshing: set[Any] = set()
        self._hits = 0
        self._stale_hits = 0
        self._misses = 0
        self._evictions = 0
        self._expirations = 0
        with _REGISTRY_LOCK:
            _ALL_BOUNDED_TTL_CACHES.add(self)

    def _get_key_lock(self, key: Any) -> threading.Lock:
        with self._lock:
            lk = self._key_locks.get(key)
            if lk is None:
                # Reclaim idle key locks when map grows beyond 4x maxsize
                if len(self._key_locks) > max(64, self.maxsize * 4):
                    stale_keys = [
                        k for k, v in list(self._key_locks.items())
                        if k not in self._data and not v.locked()
                    ]
                    for sk in stale_keys[: len(stale_keys) // 2 + 1]:
                        self._key_locks.pop(sk, None)
                lk = threading.Lock()
                self._key_locks[key] = lk
            return lk

    def get(self, key: Any, *, ttl_override: float | None = None) -> tuple[bool, Any]:
        ttl = self.ttl_sec if ttl_override is None else max(0.0, float(ttl_override))
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                self._misses += 1
                return False, None
            ts, val = entry
            if ttl > 0.0 and (now - ts) >= ttl:
                self._misses += 1
                self._expirations += 1
                if self.swr_sec <= 0.0:
                    self._data.pop(key, None)
                return False, None
            self._data.move_to_end(key)
            self._hits += 1
            return True, val

    def set(self, key: Any, value: Any) -> None:
        now = time.monotonic()
        max_age = self.ttl_sec + self.swr_sec
        with self._lock:
            if key in self._data:
                self._data.move_to_end(key)
            self._data[key] = (now, value)
            if len(self._data) > self.maxsize and self.ttl_sec > 0.0:
                expired_keys = [k for k, (ts, _) in list(self._data.items()) if k != key and (now - ts) >= max_age]
                for ek in expired_keys:
                    self._data.pop(ek, None)
                    self._expirations += 1
                    if len(self._data) <= self.maxsize:
                        break
            while len(self._data) > self.maxsize:
                self._data.popitem(last=False)
                self._evictions += 1

    def get_or_compute(
        self,
        key: Any,
        compute_fn: Callable[[], T],
        *,
        ttl_override: float | None = None,
        swr_override: float | None = None,
        force_refresh: bool = False,
    ) -> T:
        ttl = self.ttl_sec if ttl_override is None else max(0.0, float(ttl_override))
        swr = self.swr_sec if swr_override is None else max(0.0, float(swr_override))
        now = time.monotonic()

        if not force_refresh:
            with self._lock:
                entry = self._data.get(key)
                if entry is not None:
                    ts, val = entry
                    age = now - ts
                    if ttl == 0.0 or age < ttl:
                        self._data.move_to_end(key)
                        self._hits += 1
                        return val
                    if swr > 0.0 and age < (ttl + swr):
                        self._data.move_to_end(key)
                        self._stale_hits += 1
                        if key not in self._refreshing:
                            self._refreshing.add(key)
                            self._spawn_refresh(key, compute_fn)
                        return val
                    if ttl > 0.0 and age >= (ttl + swr):
                        self._expirations += 1

        klock = self._get_key_lock(key)
        with klock:
            if not force_refresh:
                now2 = time.monotonic()
                with self._lock:
                    entry = self._data.get(key)
                    if entry is not None:
                        ts, val = entry
                        if ttl == 0.0 or (now2 - ts) < ttl:
                            self._data.move_to_end(key)
                            self._hits += 1
                            return val
            with self._lock:
                self._misses += 1
            val = compute_fn()
            self.set(key, val)
            return val

    def _spawn_refresh(self, key: Any, compute_fn: Callable[[], Any]) -> None:
        def _bg() -> None:
            try:
                klock = self._get_key_lock(key)
                if klock.acquire(blocking=False):
                    try:
                        val = compute_fn()
                        self.set(key, val)
                    finally:
                        klock.release()
            except Exception:
                pass
            finally:
                with self._lock:
                    self._refreshing.discard(key)

        try:
            _SWR_EXECUTOR.submit(_bg)
        except Exception:
            with self._lock:
                self._refreshing.discard(key)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def purge_expired(self, *, max_age_override: float | None = None) -> int:
        """Evict expired entries and trim idle key locks to keep process RSS/PSS flat."""
        now = time.monotonic()
        removed = 0
        eff_max_age = (
            max(0.0, float(max_age_override))
            if max_age_override is not None
            else (self.ttl_sec + self.swr_sec)
        )
        with self._lock:
            if eff_max_age > 0.0:
                expired_keys = [
                    k for k, (ts, _) in list(self._data.items()) if (now - ts) >= eff_max_age
                ]
                for ek in expired_keys:
                    self._data.pop(ek, None)
                    self._expirations += 1
                    removed += 1
            stale_locks = [
                k for k, lk in list(self._key_locks.items())
                if k not in self._data and not lk.locked()
            ]
            for sk in stale_locks:
                self._key_locks.pop(sk, None)
        return removed

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "name": self.name,
                "entries": len(self._data),
                "maxsize": self.maxsize,
                "ttl_sec": self.ttl_sec,
                "swr_sec": self.swr_sec,
                "hits": self._hits,
                "stale_hits": self._stale_hits,
                "misses": self._misses,
                "evictions": self._evictions,
                "expirations": self._expirations,
            }


def purge_all_expired_caches() -> dict[str, Any]:
    """Sweep all live BoundedTTLCache instances and purge expired entries & idle locks."""
    with _REGISTRY_LOCK:
        caches = list(_ALL_BOUNDED_TTL_CACHES)
    total_removed = 0
    for c in caches:
        try:
            total_removed += c.purge_expired()
        except Exception:
            continue
    return {"caches_swept": len(caches), "entries_purged": total_removed}
