"""
Hybrid STRIX Phase 6.10 — Read-Only Authorized Visual Intelligence & Resource API.

Independently engineered for STRIX's Python / FastAPI / SQLite (?mode=ro) architecture.
All project-scoped endpoints enforce Phase 6.5 RBAC + project isolation via `enforce_rbac`,
apply fail-closed secret redaction (`redact_sensitive_payload`), enforce bounded pagination,
never mutate historical databases, and never initiate outbound network requests or replay.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import threading
import time
import urllib.parse
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query

from nexus.artex_p610.defensive_guards import (
    redact_headers_dict,
    redact_sensitive_payload,
    strip_external_markdown_images,
    trim_process_heap_bounded,
    verify_bundle_manifest_ro,
)
from nexus.enterprise_p65.auth_guard import check_project_scope, default_p65_root, enforce_rbac

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))
CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"]) if hasattr(os, "sysconf") else 100
_BOOT_TS_CACHE: float | None = None


class _BoundedLRU:
    """Thread-safe bounded LRU TTL cache with hit/miss/eviction/expiration telemetry."""

    def __init__(self, name: str, maxsize: int = 16, ttl_sec: float = 30.0) -> None:
        self.name = name
        self.maxsize = maxsize
        self.ttl_sec = ttl_sec
        self._lock = threading.Lock()
        self._store: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self.hits = 0
        self.stale_hits = 0
        self.misses = 0
        self.evictions = 0
        self.expirations = 0

    def get(self, key: str) -> tuple[bool, Any]:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self.misses += 1
                return False, None
            ts, val = entry
            if (now - ts) > self.ttl_sec:
                self._store.pop(key, None)
                self.misses += 1
                self.expirations += 1
                return False, None
            self._store.move_to_end(key)
            self.hits += 1
            return True, val

    def set(self, key: str, val: Any) -> None:
        now = time.monotonic()
        with self._lock:
            # Purge already-expired entries before evicting live LRU keys
            if self.ttl_sec > 0.0 and len(self._store) >= self.maxsize:
                expired = [k for k, (ts, _) in list(self._store.items()) if (now - ts) > self.ttl_sec]
                for ek in expired:
                    self._store.pop(ek, None)
                    self.expirations += 1
            self._store[key] = (now, val)
            self._store.move_to_end(key)
            while len(self._store) > self.maxsize:
                self._store.popitem(last=False)
                self.evictions += 1

    def clear(self, prefix: str = "") -> int:
        with self._lock:
            if not prefix:
                n = len(self._store)
                self._store.clear()
                return n
            keys = [k for k in self._store if k.startswith(prefix)]
            for k in keys:
                self._store.pop(k, None)
            return len(keys)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "name": self.name,
                "entries": len(self._store),
                "maxsize": self.maxsize,
                "ttl_sec": self.ttl_sec,
                "swr_sec": 0.0,
                "hits": self.hits,
                "stale_hits": self.stale_hits,
                "misses": self.misses,
                "evictions": self.evictions,
                "expirations": self.expirations,
            }


_ASSET_CACHE = _BoundedLRU("p610_assets", maxsize=12, ttl_sec=45.0)
_LINEAGE_CACHE = _BoundedLRU("p610_lineage", maxsize=12, ttl_sec=45.0)
_TRAFFIC_CACHE = _BoundedLRU("p610_traffic", maxsize=8, ttl_sec=45.0)
_ACTIVITY_CACHE = _BoundedLRU("p610_activity", maxsize=8, ttl_sec=30.0)
_ARCHIVE_CACHE = _BoundedLRU("p610_archive", maxsize=16, ttl_sec=45.0)
_RES_CACHE = _BoundedLRU("p610_resources", maxsize=2, ttl_sec=10.0)
_DB_FOOTPRINT_CACHE = _BoundedLRU("p610_db_footprint", maxsize=2, ttl_sec=120.0)

P610_CACHES = [
    _ASSET_CACHE, _LINEAGE_CACHE, _TRAFFIC_CACHE, _ACTIVITY_CACHE,
    _ARCHIVE_CACHE, _RES_CACHE, _DB_FOOTPRINT_CACHE,
]


def _projects_root() -> Path:
    env_p = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
    return Path(env_p) if env_p else (STRIX_HOME / "ctf_projects")


def _doc_root() -> Path:
    env_p = os.environ.get("STRIX_DOC_PLATFORM_ROOT", "").strip()
    if env_p:
        return Path(env_p)
    try:
        from nexus.doc_platform.lifecycle_engine import _default_doc_state_root
        return _default_doc_state_root()
    except Exception:
        return default_p65_root() / "doc_platform"


def _connect_ro(db_path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    con.row_factory = sqlite3.Row
    return con


def _resolve_project_dir(project_id: str) -> tuple[str, Path]:
    pid = (project_id or "").strip()
    if not pid or not re.fullmatch(r"[A-Za-z0-9._-]{2,80}", pid):
        raise HTTPException(status_code=400, detail="Invalid project_id format")
    pdir = (_projects_root() / pid).resolve()
    root_resolved = _projects_root().resolve()
    if not str(pdir).startswith(str(root_resolved) + os.sep) or not pdir.is_dir():
        raise HTTPException(status_code=404, detail=f"Project not found: {pid}")
    return pid, pdir


def _resolve_archive_project_dir(project_id: str) -> tuple[str, Path | None]:
    """Resolve PRJ-*, NATIVE:<run>, CTF:<slug>, or Desktop CTF session names safely."""
    pid = (project_id or "").strip()
    if not pid or ".." in pid or "/" in pid or "\\" in pid or not re.fullmatch(r"[A-Za-z0-9.:_-]{2,120}", pid):
        raise HTTPException(status_code=400, detail="Invalid project_id format")
    if pid.startswith("NATIVE:"):
        rn = pid.split("NATIVE:", 1)[1].strip()
        if not rn or ".." in rn or "/" in rn or "\\" in rn:
            raise HTTPException(status_code=400, detail="Invalid NATIVE run identifier")
        for base in (STRIX_HOME / "strix_runs", _projects_root()):
            cand = (base / rn).resolve()
            if _is_within_root(cand, base) and cand.is_dir():
                return pid, cand
        return pid, None
    if pid.startswith("CTF:"):
        cn = pid.split("CTF:", 1)[1].strip()
        if not cn or ".." in cn or "/" in cn or "\\" in cn:
            raise HTTPException(status_code=400, detail="Invalid CTF project identifier")
        cand = (_projects_root() / cn).resolve()
        if _is_within_root(cand, _projects_root()) and cand.is_dir():
            return pid, cand
        return pid, None
    cand = (_projects_root() / pid).resolve()
    if _is_within_root(cand, _projects_root()) and cand.is_dir():
        return pid, cand
    try:
        from ctf.session_documentation import CTFSessionDocumentationManager
        mgr = CTFSessionDocumentationManager()
        sc = (mgr.phase_root / pid).resolve()
        if _is_within_root(sc, mgr.phase_root) and sc.is_dir():
            return pid, sc
    except Exception:
        pass
    raise HTTPException(status_code=404, detail=f"Project not found: {pid}")


def _parse_iso_epoch(raw_ts: Any) -> float:
    s = str(raw_ts or "").strip()
    if not s:
        return 0.0
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def _safe_json(raw: Any, default: Any = None) -> Any:
    if raw is None or raw == "":
        return [] if default is None else default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(str(raw))
    except Exception:
        return [] if default is None else default


def _table_exists(con: sqlite3.Connection, table: str) -> bool:
    row = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _norm_host(val: str) -> str:
    s = (val or "").strip()
    if not s:
        return ""
    if "://" in s:
        try:
            u = urllib.parse.urlsplit(s)
            return (u.hostname or "").lower()
        except Exception:
            return s.lower()
    return s.split("/")[0].split(":")[0].lower()


def _norm_url_key(url: str) -> str:
    s = (url or "").strip()
    if not s:
        return ""
    try:
        u = urllib.parse.urlsplit(s)
        host = (u.hostname or "").lower()
        port = f":{u.port}" if u.port and not ((u.scheme == "http" and u.port == 80) or (u.scheme == "https" and u.port == 443)) else ""
        path = (u.path or "/").rstrip("/") or "/"
        return f"{u.scheme.lower()}://{host}{port}{path}" if u.scheme else f"{host}{port}{path}"
    except Exception:
        return s.lower().rstrip("/")


# ==============================================================================
# 1. ASSET INVENTORY VISUALIZATION (Section 10)
# ==============================================================================
def build_asset_inventory(project_id: str) -> dict[str, Any]:
    pid, pdir = _resolve_project_dir(project_id)
    db_p = pdir / "state.db"
    cached_ok, cached_val = _ASSET_CACHE.get(pid)
    if cached_ok:
        return cached_val

    measured_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    if not db_p.is_file():
        return {
            "project_id": pid, "measured_at_utc": measured_at, "data_available": False,
            "missing_data_indicators": ["state.db missing for project"],
            "summary": {"total_assets": 0, "duplicates_detected": 0, "by_type": {}},
            "hierarchy": None, "assets": [], "graph": {"nodes": [], "edges": []},
        }

    assets: list[dict[str, Any]] = []
    seen_keys: dict[str, str] = {}
    duplicates: list[dict[str, Any]] = []
    missing_indicators: list[str] = []
    primary_domain = pid
    seed_url = ""
    scope_status_default = "authorized"

    con = _connect_ro(db_p)
    try:
        if _table_exists(con, "projects"):
            prow = con.execute("SELECT primary_domain, seed_url, status, created_at, updated_at, manifest_json FROM projects LIMIT 1").fetchone()
            if prow:
                primary_domain = str(prow["primary_domain"] or pid)
                seed_url = redact_sensitive_payload(prow["seed_url"] or "")

        # Findings grouped by normalized endpoint/host for deduplicated severity rollups
        finding_by_host: dict[str, list[dict[str, str]]] = {}
        finding_by_ep: dict[str, list[dict[str, str]]] = {}
        if _table_exists(con, "run_findings"):
            for r in con.execute("SELECT finding_id, severity, title, endpoint, classification FROM run_findings").fetchall():
                fid = str(r["finding_id"] or "")
                sev = str(r["severity"] or "INFO").upper()
                ep = str(r["endpoint"] or "").strip()
                item = {"finding_id": fid, "severity": sev, "classification": str(r["classification"] or "")}
                h = _norm_host(ep) or primary_domain.lower()
                finding_by_host.setdefault(h, []).append(item)
                if ep:
                    finding_by_ep.setdefault(_norm_url_key(ep), []).append(item)

        # Evidence counts grouped by target/endpoint
        ev_by_target: Counter[str] = Counter()
        ev_by_ep: Counter[str] = Counter()
        if _table_exists(con, "evidence_records"):
            for r in con.execute("SELECT target, endpoint FROM evidence_records").fetchall():
                t_h = _norm_host(str(r["target"] or ""))
                if t_h:
                    ev_by_target[t_h] += 1
                ep_k = _norm_url_key(str(r["endpoint"] or ""))
                if ep_k:
                    ev_by_ep[ep_k] += 1

        # 1. Subdomain assets
        sub_count = 0
        if _table_exists(con, "subdomain_assets"):
            for r in con.execute(
                "SELECT hostname, root_domain, scope_status, scope_reason, sources_json, evidence_refs_json, "
                "resolved_ips_json, live_status, http_urls_json, http_status, web_server, technologies_json, "
                "frameworks_json, exposed_services_json, endpoints_json, api_routes_json, first_seen_at, last_seen_at, last_assessed_at "
                "FROM subdomain_assets ORDER BY hostname"
            ).fetchall():
                sub_count += 1
                host = str(r["hostname"] or "").strip().lower()
                if not host:
                    continue
                root_dom = str(r["root_domain"] or primary_domain).strip().lower()
                aid = f"sub:{host}"
                c_key = f"subdomain|{host}"
                is_dup = c_key in seen_keys
                if is_dup:
                    duplicates.append({"asset_id": aid, "canonical_key": c_key, "duplicate_of": seen_keys[c_key]})
                else:
                    seen_keys[c_key] = aid
                ips = _safe_json(r["resolved_ips_json"], [])
                techs = list(dict.fromkeys((_safe_json(r["technologies_json"], []) or []) + (_safe_json(r["frameworks_json"], []) or [])))
                ev_refs = _safe_json(r["evidence_refs_json"], []) or []
                f_list = finding_by_host.get(host, [])
                sev_counts = Counter(x["severity"] for x in f_list)
                assets.append({
                    "asset_id": aid,
                    "parent_id": f"root:{root_dom}",
                    "asset_type": "subdomain",
                    "name": host,
                    "root_domain": root_dom,
                    "scope_status": str(r["scope_status"] or scope_status_default),
                    "live_status": str(r["live_status"] or "recorded"),
                    "http_status": r["http_status"],
                    "web_server": str(r["web_server"] or ""),
                    "resolved_ips": ips[:12],
                    "technologies": [str(t) for t in techs[:16]],
                    "evidence_count": max(len(ev_refs), ev_by_target.get(host, 0)),
                    "evidence_refs": [str(e) for e in ev_refs[:12]],
                    "findings_count": len(f_list),
                    "severity_rollup": dict(sev_counts),
                    "first_seen_at": str(r["first_seen_at"] or ""),
                    "last_seen_at": str(r["last_seen_at"] or r["last_assessed_at"] or ""),
                    "provenance": "state.db:subdomain_assets",
                    "is_duplicate": is_dup,
                })
        if sub_count == 0:
            missing_indicators.append("subdomain_assets table has 0 recorded rows")

        # 2. Endpoint inventory
        ep_count = 0
        if _table_exists(con, "endpoint_inventory"):
            for r in con.execute(
                "SELECT endpoint_key, http_method, url_path, target_origin, response_content_type, auth_requirements, "
                "discovery_source, last_tested_at, testing_status, associated_finding_ids_json, workflow_group, updated_at, access_class "
                "FROM endpoint_inventory ORDER BY url_path LIMIT 600"
            ).fetchall():
                ep_count += 1
                origin = redact_sensitive_payload(str(r["target_origin"] or seed_url or f"https://{primary_domain}"))
                path = redact_sensitive_payload(str(r["url_path"] or "/"))
                method = str(r["http_method"] or "GET").upper()
                full_url = f"{origin.rstrip('/')}/{path.lstrip('/')}" if not path.startswith("http") else path
                host = _norm_host(full_url) or primary_domain.lower()
                c_key = f"endpoint|{method}|{_norm_url_key(full_url)}"
                aid = f"ep:{hashlib.sha256(c_key.encode()).hexdigest()[:12]}"
                is_dup = c_key in seen_keys
                if is_dup:
                    duplicates.append({"asset_id": aid, "canonical_key": c_key, "duplicate_of": seen_keys[c_key]})
                else:
                    seen_keys[c_key] = aid
                assoc_fids = _safe_json(r["associated_finding_ids_json"], []) or []
                f_list = finding_by_ep.get(_norm_url_key(full_url), [])
                sev_counts = Counter(x["severity"] for x in f_list)
                parent_id = f"sub:{host}" if f"subdomain|{host}" in seen_keys else f"root:{primary_domain.lower()}"
                assets.append({
                    "asset_id": aid,
                    "parent_id": parent_id,
                    "asset_type": "endpoint",
                    "name": f"{method} {path}",
                    "url": full_url,
                    "http_method": method,
                    "root_domain": primary_domain.lower(),
                    "scope_status": "in_scope",
                    "live_status": str(r["testing_status"] or "recorded"),
                    "content_type": str(r["response_content_type"] or ""),
                    "auth_requirements": str(r["auth_requirements"] or ""),
                    "workflow_group": str(r["workflow_group"] or r["access_class"] or ""),
                    "evidence_count": ev_by_ep.get(_norm_url_key(full_url), 0),
                    "findings_count": max(len(assoc_fids), len(f_list)),
                    "severity_rollup": dict(sev_counts),
                    "first_seen_at": str(r["last_tested_at"] or ""),
                    "last_seen_at": str(r["updated_at"] or r["last_tested_at"] or ""),
                    "provenance": f"state.db:endpoint_inventory ({r['discovery_source'] or 'recorded'})",
                    "is_duplicate": is_dup,
                })
        if ep_count == 0:
            missing_indicators.append("endpoint_inventory table has 0 rows (supplemented from recorded kg_nodes)")

        # 3. Supplement with recorded KG asset entities (Endpoint, Component, TrustBoundary, Subdomain, Parameter)
        if _table_exists(con, "kg_nodes"):
            for r in con.execute(
                "SELECT node_id, entity_type, label, properties_json, updated_at FROM kg_nodes "
                "WHERE entity_type IN ('Domain','Subdomain','Endpoint','Component','TrustBoundary','Application','Parameter') "
                "ORDER BY entity_type, label LIMIT 600"
            ).fetchall():
                et = str(r["entity_type"] or "Asset")
                lbl = redact_sensitive_payload(str(r["label"] or r["node_id"] or "")).strip()
                if not lbl:
                    continue
                atype = {
                    "Domain": "root_domain", "Subdomain": "subdomain", "Endpoint": "endpoint",
                    "Component": "component", "TrustBoundary": "trust_boundary",
                    "Application": "application", "Parameter": "parameter",
                }.get(et, et.lower())
                norm_k = _norm_url_key(lbl) if atype == "endpoint" else lbl.lower()
                c_key = f"{atype}|{norm_k}"
                # Check duplicate against existing subdomain_assets / endpoint_inventory
                if c_key in seen_keys or (atype == "endpoint" and f"endpoint|GET|{norm_k}" in seen_keys):
                    dup_of = seen_keys.get(c_key) or seen_keys.get(f"endpoint|GET|{norm_k}")
                    duplicates.append({"asset_id": f"kg:{r['node_id']}", "canonical_key": c_key, "duplicate_of": dup_of, "source": "state.db:kg_nodes"})
                    continue
                aid = f"kg:{hashlib.sha256(str(r['node_id']).encode()).hexdigest()[:12]}"
                seen_keys[c_key] = aid
                host = _norm_host(lbl) or primary_domain.lower()
                parent_id = f"sub:{host}" if (atype != "subdomain" and f"subdomain|{host}" in seen_keys) else f"root:{primary_domain.lower()}"
                f_list = finding_by_ep.get(norm_k, []) if atype == "endpoint" else []
                assets.append({
                    "asset_id": aid,
                    "parent_id": parent_id,
                    "asset_type": atype,
                    "name": lbl[:180],
                    "root_domain": primary_domain.lower(),
                    "scope_status": "recorded_in_kg",
                    "live_status": "recorded",
                    "evidence_count": ev_by_ep.get(norm_k, 0) if atype == "endpoint" else 0,
                    "findings_count": len(f_list),
                    "severity_rollup": dict(Counter(x["severity"] for x in f_list)),
                    "first_seen_at": str(r["updated_at"] or ""),
                    "last_seen_at": str(r["updated_at"] or ""),
                    "provenance": "state.db:kg_nodes",
                    "is_duplicate": False,
                })
    finally:
        con.close()

    # Ensure root domain node exists at top of hierarchy
    root_id = f"root:{primary_domain.lower()}"
    if not any(a["asset_id"] == root_id for a in assets):
        all_f = [f for fl in finding_by_host.values() for f in fl]
        uniq_f = {x["finding_id"]: x for x in all_f}
        assets.insert(0, {
            "asset_id": root_id,
            "parent_id": None,
            "asset_type": "root_domain",
            "name": primary_domain,
            "url": seed_url,
            "root_domain": primary_domain.lower(),
            "scope_status": "authorized_primary",
            "live_status": "recorded",
            "evidence_count": sum(ev_by_target.values()),
            "findings_count": len(uniq_f),
            "severity_rollup": dict(Counter(x["severity"] for x in uniq_f.values())),
            "first_seen_at": "",
            "last_seen_at": measured_at,
            "provenance": "state.db:projects",
            "is_duplicate": False,
        })

    # Build deterministic Cytoscape graph with cascading fold metadata (max 20 visible children per parent+type)
    by_type = Counter(a["asset_type"] for a in assets)
    g_nodes = []
    g_edges = []
    group_counts: Counter[tuple[str, str]] = Counter()
    folded_groups: dict[tuple[str, str], list[str]] = {}
    FOLD_LIMIT = 20

    valid_ids = {a["asset_id"] for a in assets}
    for a in assets:
        pid_node = a.get("parent_id")
        if pid_node and pid_node not in valid_ids:
            pid_node = root_id
            a["parent_id"] = root_id
        if pid_node:
            gk = (pid_node, a["asset_type"])
            group_counts[gk] += 1
            if group_counts[gk] > FOLD_LIMIT:
                folded_groups.setdefault(gk, []).append(a["asset_id"])
                continue
        g_nodes.append({
            "id": a["asset_id"],
            "label": a["name"][:46] + ("…" if len(a["name"]) > 46 else ""),
            "asset_type": a["asset_type"],
            "scope_status": a["scope_status"],
            "findings_count": a["findings_count"],
            "evidence_count": a["evidence_count"],
            "provenance": a["provenance"],
            "folded": False,
        })
        if pid_node:
            g_edges.append({
                "id": f"e:{pid_node}->{a['asset_id']}",
                "source": pid_node,
                "target": a["asset_id"],
                "relation": "CONTAINS",
                "provenance": a["provenance"],
            })

    for (pid_node, atype), hidden_ids in folded_groups.items():
        fold_id = f"fold:{pid_node}:{atype}"
        g_nodes.append({
            "id": fold_id,
            "label": f"+{len(hidden_ids)} more {atype}s",
            "asset_type": "fold_group",
            "folded_type": atype,
            "hidden_count": len(hidden_ids),
            "hidden_ids": hidden_ids,
            "folded": True,
        })
        g_edges.append({
            "id": f"e:{pid_node}->{fold_id}",
            "source": pid_node,
            "target": fold_id,
            "relation": "FOLDED_GROUP",
            "provenance": "client_fold_cap_20",
        })

    result = {
        "project_id": pid,
        "primary_domain": primary_domain,
        "measured_at_utc": measured_at,
        "data_available": True,
        "read_only_boundary": "Project-scoped authorized STRIX records only — zero new discovery or enumeration.",
        "missing_data_indicators": missing_indicators,
        "summary": {
            "total_assets": len(assets),
            "duplicates_detected": len(duplicates),
            "folded_groups": len(folded_groups),
            "by_type": dict(by_type),
        },
        "duplicates": duplicates[:100],
        "assets": assets,
        "graph": {
            "nodes": g_nodes,
            "edges": g_edges,
            "fold_limit_per_group": FOLD_LIMIT,
        },
    }
    _ASSET_CACHE.set(pid, result)
    return result


# ==============================================================================
# 2. EVIDENCE LINEAGE VISUALIZATION (Section 11)
# ==============================================================================
def build_evidence_lineage(project_id: str, finding_id: str = "") -> dict[str, Any]:
    pid, pdir = _resolve_project_dir(project_id)
    cache_key = f"{pid}|{finding_id.strip()}"
    cached_ok, cached_val = _LINEAGE_CACHE.get(cache_key)
    if cached_ok:
        return cached_val

    measured_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    db_p = pdir / "state.db"
    if not db_p.is_file():
        return {
            "project_id": pid, "measured_at_utc": measured_at, "data_available": False,
            "layers": [], "nodes": [], "edges": [], "summary": {},
        }

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    edge_keys: set[tuple[str, str, str]] = set()

    def _add_node(nid: str, layer: int, layer_name: str, label: str, meta: dict[str, Any]) -> None:
        if nid not in nodes:
            nodes[nid] = {
                "id": nid, "layer": layer, "layer_name": layer_name,
                "label": label[:64] + ("…" if len(label) > 64 else ""),
                "full_label": label, **meta,
            }

    def _add_edge(src: str, dst: str, rel: str, rel_type: str, source_table: str, source_id: str, note: str) -> None:
        k = (src, dst, rel)
        if src in nodes and dst in nodes and k not in edge_keys:
            edge_keys.add(k)
            edges.append({
                "id": f"lin:{len(edges)+1}",
                "source": src,
                "target": dst,
                "relation": rel,
                "relationship_type": rel_type,  # "recorded" | "documented_derived"
                "source_table": source_table,
                "source_id": source_id,
                "provenance_note": note,
            })

    con = _connect_ro(db_p)
    try:
        primary_domain = pid
        if _table_exists(con, "projects"):
            prow = con.execute("SELECT primary_domain, seed_url FROM projects LIMIT 1").fetchone()
            if prow and prow["primary_domain"]:
                primary_domain = str(prow["primary_domain"])

        # Layer 0: Authorized Assets
        root_asset_id = f"asset:{primary_domain.lower()}"
        _add_node(root_asset_id, 0, "Authorized Asset", primary_domain, {
            "source_table": "projects", "source_id": pid, "status": "authorized",
        })
        known_assets: dict[str, str] = {primary_domain.lower(): root_asset_id}
        if _table_exists(con, "subdomain_assets"):
            for r in con.execute("SELECT hostname, scope_status, last_seen_at FROM subdomain_assets LIMIT 30").fetchall():
                h = str(r["hostname"] or "").lower()
                if h:
                    nid = f"asset:{h}"
                    known_assets[h] = nid
                    _add_node(nid, 0, "Authorized Asset", h, {
                        "source_table": "subdomain_assets", "source_id": h,
                        "status": str(r["scope_status"] or "authorized"),
                        "timestamp": str(r["last_seen_at"] or ""),
                    })

        # Layer 3: Findings (select up to 24 or specific finding_id)
        f_sql = "SELECT finding_id, severity, title, endpoint, classification, evidence_ref, recorded_at FROM run_findings"
        f_params: tuple[Any, ...] = ()
        if finding_id.strip():
            f_sql += " WHERE finding_id = ?"
            f_params = (finding_id.strip(),)
        else:
            f_sql += " ORDER BY CASE UPPER(severity) WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END, finding_id LIMIT 24"

        selected_fids: list[str] = []
        if _table_exists(con, "run_findings"):
            for r in con.execute(f_sql, f_params).fetchall():
                fid = str(r["finding_id"] or "")
                if not fid:
                    continue
                selected_fids.append(fid)
                fnid = f"finding:{fid}"
                ep = redact_sensitive_payload(str(r["endpoint"] or ""))
                _add_node(fnid, 3, "Finding", f"{fid}: {r['title'] or ''}", {
                    "finding_id": fid,
                    "severity": str(r["severity"] or "INFO").upper(),
                    "classification": str(r["classification"] or "Recorded"),
                    "endpoint": ep,
                    "timestamp": str(r["recorded_at"] or ""),
                    "source_table": "run_findings",
                    "source_id": fid,
                })
                host = _norm_host(ep) or primary_domain.lower()
                asset_nid = known_assets.get(host, root_asset_id)
                _add_edge(
                    asset_nid, fnid, "AFFECTS_ASSET",
                    "recorded" if host in known_assets and ep else "documented_derived",
                    "run_findings", fid,
                    f"Endpoint '{ep or primary_domain}' recorded on run_findings.{fid}",
                )

        # Layer 2: Evidence Artifacts linked directly via evidence_records.finding_id
        ev_ids_linked: list[str] = []
        if selected_fids and _table_exists(con, "evidence_records"):
            placeholders = ",".join("?" for _ in selected_fids)
            ev_rows = con.execute(
                f"SELECT evidence_id, finding_id, target, endpoint, tool_used, validation_result, file_path, sha256, timestamp "
                f"FROM evidence_records WHERE finding_id IN ({placeholders}) ORDER BY timestamp DESC LIMIT 45",
                selected_fids,
            ).fetchall()
            # If sparse direct finding links, also pull top recent evidence artifacts linked to project
            if not ev_rows:
                ev_rows = con.execute(
                    "SELECT evidence_id, finding_id, target, endpoint, tool_used, validation_result, file_path, sha256, timestamp "
                    "FROM evidence_records ORDER BY timestamp DESC LIMIT 18"
                ).fetchall()
            for r in ev_rows:
                eid = str(r["evidence_id"] or "")
                if not eid:
                    continue
                ev_ids_linked.append(eid)
                enid = f"ev:{eid}"
                fp = str(r["file_path"] or "")
                fp_path = Path(fp) if fp else None
                file_exists = bool(fp_path is not None and _is_within_root(fp_path, pdir) and fp_path.is_file())
                _add_node(enid, 2, "Evidence Artifact", f"{eid} ({r['tool_used'] or 'evidence'})", {
                    "evidence_id": eid,
                    "tool_used": str(r["tool_used"] or ""),
                    "sha256_prefix": str(r["sha256"] or "")[:16],
                    "file_present": file_exists,
                    "validation_result": str(r["validation_result"] or ""),
                    "timestamp": str(r["timestamp"] or ""),
                    "source_table": "evidence_records",
                    "source_id": eid,
                })
                fid = str(r["finding_id"] or "")
                if fid and f"finding:{fid}" in nodes:
                    _add_edge(
                        enid, f"finding:{fid}", "SUPPORTS_FINDING", "recorded",
                        "evidence_records", eid, f"Direct foreign key evidence_records.finding_id={fid}",
                    )
                t_h = _norm_host(str(r["target"] or r["endpoint"] or ""))
                if t_h in known_assets:
                    _add_edge(
                        known_assets[t_h], enid, "OBSERVED_ON", "recorded",
                        "evidence_records", eid, f"evidence_records.target matched authorized asset {t_h}",
                    )

        # Layer 1: Recorded Observations (dynamic_tool_executions referencing linked evidence_ids)
        if _table_exists(con, "dynamic_tool_executions"):
            obs_rows = []
            if ev_ids_linked:
                ph = ",".join("?" for _ in ev_ids_linked[:40])
                obs_rows = con.execute(
                    f"SELECT exec_id, tool_name, agent, target, execution_status, duration_ms, evidence_id, started_at "
                    f"FROM dynamic_tool_executions WHERE evidence_id IN ({ph}) LIMIT 25",
                    ev_ids_linked[:40],
                ).fetchall()
            if not obs_rows:
                obs_rows = con.execute(
                    "SELECT exec_id, tool_name, agent, target, execution_status, duration_ms, evidence_id, started_at "
                    "FROM dynamic_tool_executions ORDER BY started_at DESC LIMIT 12"
                ).fetchall()
            for r in obs_rows:
                xid = str(r["exec_id"] or "")
                if not xid:
                    continue
                onid = f"obs:{xid}"
                _add_node(onid, 1, "Recorded Observation", f"{r['tool_name'] or 'tool'} ({r['execution_status'] or 'ok'})", {
                    "exec_id": xid,
                    "tool_name": str(r["tool_name"] or ""),
                    "agent": str(r["agent"] or ""),
                    "duration_ms": r["duration_ms"],
                    "timestamp": str(r["started_at"] or ""),
                    "source_table": "dynamic_tool_executions",
                    "source_id": xid,
                })
                t_h = _norm_host(str(r["target"] or ""))
                asset_nid = known_assets.get(t_h, root_asset_id)
                _add_edge(
                    asset_nid, onid, "OBSERVATION_TARGET", "recorded",
                    "dynamic_tool_executions", xid, f"Recorded tool execution {xid} against authorized target",
                )
                eid = str(r["evidence_id"] or "")
                if eid and f"ev:{eid}" in nodes:
                    _add_edge(
                        onid, f"ev:{eid}", "PRODUCED_ARTIFACT", "recorded",
                        "dynamic_tool_executions", xid, f"dynamic_tool_executions.evidence_id={eid}",
                    )

        # Layer 4: Independent AG-12 Review Records
        if selected_fids and _table_exists(con, "verification_records"):
            ph = ",".join("?" for _ in selected_fids)
            for r in con.execute(
                f"SELECT verification_id, target_id, verifier_agent, verdict, independent_verified, seal_sha256, created_at "
                f"FROM verification_records WHERE target_id IN ({ph}) ORDER BY created_at DESC LIMIT 40",
                selected_fids,
            ).fetchall():
                vid = str(r["verification_id"] or "")
                tid = str(r["target_id"] or "")
                if not vid:
                    continue
                vnid = f"ag12:{vid}"
                _add_node(vnid, 4, "Independent AG-12 Review", f"AG-12 {r['verdict'] or 'REVIEWED'} ({tid})", {
                    "verification_id": vid,
                    "verdict": str(r["verdict"] or ""),
                    "verifier_agent": str(r["verifier_agent"] or ""),
                    "independent_verified": bool(r["independent_verified"]),
                    "seal_sha256_prefix": str(r["seal_sha256"] or "")[:16],
                    "timestamp": str(r["created_at"] or ""),
                    "source_table": "verification_records",
                    "source_id": vid,
                })
                if f"finding:{tid}" in nodes:
                    _add_edge(
                        f"finding:{tid}", vnid, "INDEPENDENTLY_REVIEWED_BY", "recorded",
                        "verification_records", vid, f"verification_records.target_id={tid} (verdict={r['verdict']})",
                    )
    finally:
        con.close()

    # Layers 5 & 6: Reports & Signed Manifests from doc_index.db (strictly read-only)
    doc_db = _doc_root() / "doc_index.db"
    if doc_db.is_file():
        dcon = _connect_ro(doc_db)
        try:
            if _table_exists(dcon, "documents"):
                doc_rows = dcon.execute(
                    "SELECT document_id, title, report_type, version, created_at_utc, snapshot_sha256, integrity_status "
                    "FROM documents WHERE project_id = ? ORDER BY created_at_utc DESC LIMIT 8",
                    (pid,),
                ).fetchall()
                for dr in doc_rows:
                    did = str(dr["document_id"] or "")
                    rnid = f"doc:{did}"
                    _add_node(rnid, 5, "Report", f"{dr['report_type'] or 'Report'} v{dr['version'] or 1} ({did[:18]})", {
                        "document_id": did,
                        "report_type": str(dr["report_type"] or ""),
                        "version": dr["version"],
                        "timestamp": str(dr["created_at_utc"] or ""),
                        "source_table": "doc_index.db:documents",
                        "source_id": did,
                    })
                    for nid, nd in list(nodes.items()):
                        if nd["layer"] == 4:
                            _add_edge(
                                nid, rnid, "SUMMARIZED_IN_REPORT", "documented_derived",
                                "doc_index.db:documents", did,
                                f"Project report {did} captures project {pid} AG-12 review snapshot",
                            )
                    m_sha = str(dr["snapshot_sha256"] or "")
                    mnid = f"manifest:{did}"
                    _add_node(mnid, 6, "Signed Manifest", f"Ed25519 Manifest ({dr['integrity_status'] or 'signed'})", {
                        "document_id": did,
                        "manifest_sha256_prefix": m_sha[:16],
                        "signature_status": str(dr["integrity_status"] or "recorded"),
                        "source_table": "doc_index.db:documents",
                        "source_id": did,
                    })
                    _add_edge(
                        rnid, mnid, "SEALED_BY_MANIFEST", "recorded",
                        "doc_index.db:documents", did, f"Manifest SHA-256 {m_sha[:16]} seals document {did}",
                    )
        finally:
            dcon.close()

    layer_names = [
        "Authorized Asset", "Recorded Observation", "Evidence Artifact",
        "Finding", "Independent AG-12 Review", "Report", "Signed Manifest",
    ]
    layer_counts = Counter(n["layer_name"] for n in nodes.values())
    rel_type_counts = Counter(e["relationship_type"] for e in edges)

    out = {
        "project_id": pid,
        "finding_filter": finding_id.strip() or None,
        "measured_at_utc": measured_at,
        "data_available": True,
        "integrity_policy": "Every edge carries an explicit source_table + source_id; zero fabricated links; zero finding mutations.",
        "layers": [{"layer": i, "name": nm, "count": layer_counts.get(nm, 0)} for i, nm in enumerate(layer_names)],
        "summary": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "recorded_edges": rel_type_counts.get("recorded", 0),
            "documented_derived_edges": rel_type_counts.get("documented_derived", 0),
        },
        "nodes": list(nodes.values()),
        "edges": edges,
    }
    _LINEAGE_CACHE.set(cache_key, out)
    return out


# ==============================================================================
# 3. READ-ONLY SANITIZED HISTORICAL TRAFFIC INSPECTOR (Section 12)
# ==============================================================================
_HTTP_HEADER_RE = re.compile(r"^(?:[<>]\s*)?([A-Za-z][A-Za-z0-9-]{1,40})\s*:\s*(.+)$")
_HTTP_STATUS_RE = re.compile(r"HTTP/[12](?:\.\d)?\s+(\d{3})")
_MAX_BODY_PREVIEW_BYTES = 16384


_CURL_METHOD_RE = re.compile(r"(?:^|\s)(?:-X|--request)\s+['\"]?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"]?(?:\s|$)", re.IGNORECASE)
_CURL_HEADER_RE = re.compile(r"(?:-H|--header)\s+['\"]([^:'\"]+)\s*:\s*([^'\"]*)['\"]")


def _is_within_root(target: Path, *allowed_roots: Path) -> bool:
    """Defense-in-depth CWE-22 path containment check (read-only)."""
    try:
        resolved = target.resolve(strict=False)
    except Exception:
        return False
    for root in allowed_roots:
        try:
            r_res = root.resolve(strict=False)
            if resolved == r_res or str(resolved).startswith(str(r_res) + os.sep):
                return True
        except Exception:
            continue
    return False


def _parse_http_snippet(raw_text: str) -> dict[str, Any]:
    """Safely parse recorded curl/httpx/HTTP evidence text with fail-closed redaction & truncation."""
    orig_bytes = len(raw_text.encode("utf-8", errors="ignore"))
    truncated = orig_bytes > _MAX_BODY_PREVIEW_BYTES
    snippet = raw_text[:_MAX_BODY_PREVIEW_BYTES]
    req_headers: dict[str, str] = {}
    resp_headers: dict[str, str] = {}
    tool_metadata: dict[str, str] = {}
    detected_method: str | None = None
    status_code: int | None = None
    body_lines: list[str] = []

    # Separate STRIX tool wrapper preamble (`# STRIX Dynamic Tool Execution Evidence` ... `--- STDOUT ---`)
    # so YAML tool metadata is NEVER misclassified as HTTP response headers (DEF-694-05).
    http_section = snippet
    if "--- STDOUT ---" in snippet:
        preamble, _, after_stdout = snippet.partition("--- STDOUT ---")
        http_section = after_stdout.lstrip("\r\n")
        for pl in preamble.splitlines():
            pl_s = pl.strip()
            if not pl_s or pl_s.startswith("#"):
                continue
            mh = _HTTP_HEADER_RE.match(pl_s)
            if mh:
                k_low = mh.group(1).strip().lower()
                tool_metadata[mh.group(1).strip()] = redact_sensitive_payload(mh.group(2).strip())
                if k_low == "command":
                    mm = _CURL_METHOD_RE.search(mh.group(2))
                    if mm:
                        detected_method = mm.group(1).upper()
                    for hk, hv in _CURL_HEADER_RE.findall(mh.group(2)):
                        req_headers[hk.strip()] = hv.strip()

    lines = http_section.splitlines()
    has_verbose = any(ln.startswith("> ") or ln.startswith("< ") for ln in lines)
    if has_verbose:
        for line in lines:
            if line.startswith("> "):
                v = line[2:].strip()
                mh = _HTTP_HEADER_RE.match(v)
                if mh:
                    req_headers[mh.group(1)] = mh.group(2).strip()
                continue
            if line.startswith("< "):
                v = line[2:].strip()
                m_st = _HTTP_STATUS_RE.search(v)
                if m_st:
                    code = int(m_st.group(1))
                    if status_code is None or (code != 100 and "connection established" not in v.lower()):
                        status_code = code
                    continue
                mh = _HTTP_HEADER_RE.match(v)
                if mh:
                    resp_headers[mh.group(1)] = mh.group(2).strip()
                continue
            body_lines.append(line)
    else:
        # Handle chained HTTP response blocks (e.g., proxy HTTP/1.1 200 Connection established -> HTTP/1.1 401)
        idx = 0
        n_lines = len(lines)
        while idx < n_lines:
            ln = lines[idx]
            m_st = _HTTP_STATUS_RE.match(ln.strip())
            if m_st:
                code = int(m_st.group(1))
                is_proxy_or_1xx = (code == 100) or ("connection established" in ln.lower())
                blk_headers: dict[str, str] = {}
                idx += 1
                while idx < n_lines and lines[idx].strip() != "":
                    mh = _HTTP_HEADER_RE.match(lines[idx].strip())
                    if mh and not lines[idx].strip().startswith("{"):
                        blk_headers[mh.group(1)] = mh.group(2).strip()
                    idx += 1
                while idx < n_lines and lines[idx].strip() == "":
                    idx += 1
                if idx < n_lines and _HTTP_STATUS_RE.match(lines[idx].strip()):
                    if status_code is None and not is_proxy_or_1xx:
                        status_code = code
                    continue
                status_code = code
                resp_headers = blk_headers
                body_lines = lines[idx:]
                break
            else:
                body_lines.append(ln)
                idx += 1

    # Strip trailing empty `--- STDERR ---` separator markers left by STRIX tool capture
    raw_body = re.sub(r"\n?---\s*STDERR\s*---\s*$", "", "\n".join(body_lines).strip()).strip()
    red_body = strip_external_markdown_images(redact_sensitive_payload(raw_body))
    red_req_h = redact_headers_dict(req_headers)
    red_resp_h = redact_headers_dict(resp_headers)

    ct = ""
    for k, v in red_resp_h.items():
        if k.lower() == "content-type":
            ct = v.split(";")[0].strip()
            break

    is_json = False
    pretty_json = None
    if red_body and (red_body.startswith("{") or red_body.startswith("[") or "json" in ct.lower()):
        try:
            parsed_j = json.loads(red_body)
            pretty_json = json.dumps(parsed_j, indent=2, ensure_ascii=False)[:_MAX_BODY_PREVIEW_BYTES]
            is_json = True
            if not ct:
                ct = "application/json"
        except Exception:
            pass
    if not ct:
        if "<html" in red_body.lower() or "<!doctype html" in red_body.lower():
            ct = "text/html"
        elif red_body:
            ct = "text/plain"
        else:
            ct = "metadata/recorded"

    return {
        "status_code": status_code,
        "content_type": ct,
        "detected_method": detected_method,
        "tool_metadata": tool_metadata,
        "request_headers": red_req_h,
        "response_headers": red_resp_h,
        "body_preview": pretty_json if is_json and pretty_json is not None else red_body,
        "is_json": is_json,
        "truncated": truncated,
        "original_bytes": orig_bytes,
        "preview_cap_bytes": _MAX_BODY_PREVIEW_BYTES,
    }


def _load_project_traffic_records(project_id: str) -> list[dict[str, Any]]:
    pid, pdir = _resolve_project_dir(project_id)
    cached_ok, cached_val = _TRAFFIC_CACHE.get(pid)
    if cached_ok:
        return cached_val

    db_p = pdir / "state.db"
    records: list[dict[str, Any]] = []
    if not db_p.is_file():
        return records

    con = _connect_ro(db_p)
    try:
        # 1. Recorded HTTP/web tool executions & evidence records (bounded to most recent 400 HTTP-relevant records)
        if _table_exists(con, "evidence_records"):
            rows = con.execute(
                "SELECT evidence_id, finding_id, target, endpoint, http_method, tool_used, "
                "validation_result, file_path, sha256, timestamp, metadata_json "
                "FROM evidence_records "
                "WHERE UPPER(COALESCE(http_method,'')) IN ('GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS','TOOL_CLI','DEEP_INVESTIGATION') "
                "   OR LOWER(COALESCE(tool_used,'')) IN ('curl','httpx','ffuf','katana','nuclei','zap','mitmproxy') "
                "ORDER BY timestamp DESC LIMIT 350"
            ).fetchall()
            for r in rows:
                tool = str(r["tool_used"] or "").lower()
                hm = str(r["http_method"] or "GET").upper()
                ep = str(r["endpoint"] or r["target"] or "").strip()
                if hm == "TOOL_CLI" and tool not in ("curl", "httpx", "ffuf", "katana", "nuclei", "zap", "mitmproxy"):
                    continue
                eid = str(r["evidence_id"] or "")
                fp = str(r["file_path"] or "")
                sha = str(r["sha256"] or "")
                meta = _safe_json(r["metadata_json"], {})
                if not isinstance(meta, dict):
                    meta = {}
                # Determine HTTP method cleanly (overridden if curl -X <METHOD> is detected in recorded artifact)
                method = hm if hm in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS") else str(meta.get("method") or "GET").upper()
                # Check artifact integrity on disk with CWE-22 path containment inside authorized project dir
                integrity_status = "unhashed"
                file_bytes = 0
                raw_content = ""
                if fp:
                    fp_path = Path(fp)
                    if not _is_within_root(fp_path, pdir):
                        integrity_status = "path_outside_project_root_blocked"
                    elif fp_path.is_file():
                        file_bytes = fp_path.stat().st_size
                        if sha:
                            integrity_status = "recorded_sha256_present"
                        else:
                            integrity_status = "file_present_unhashed"
                        try:
                            with fp_path.open("rb") as fh:
                                raw_bytes = fh.read(_MAX_BODY_PREVIEW_BYTES + 1024)
                            raw_content = raw_bytes.decode("utf-8", errors="replace")
                        except Exception:
                            raw_content = ""
                    else:
                        integrity_status = "artifact_file_missing"

                parsed = _parse_http_snippet(raw_content) if raw_content else {
                    "status_code": meta.get("status_code") or meta.get("status"),
                    "content_type": str(meta.get("content_type") or "metadata/recorded"),
                    "detected_method": None,
                    "tool_metadata": {},
                    "request_headers": redact_headers_dict(meta.get("request_headers")),
                    "response_headers": redact_headers_dict(meta.get("response_headers") or meta.get("headers")),
                    "body_preview": strip_external_markdown_images(redact_sensitive_payload(meta.get("response_preview") or meta.get("summary") or "")),
                    "is_json": False,
                    "truncated": False,
                    "original_bytes": file_bytes,
                    "preview_cap_bytes": _MAX_BODY_PREVIEW_BYTES,
                }
                if hm == "TOOL_CLI" and parsed.get("detected_method"):
                    method = str(parsed["detected_method"]).upper()
                if file_bytes > _MAX_BODY_PREVIEW_BYTES:
                    parsed["truncated"] = True
                    parsed["original_bytes"] = file_bytes

                records.append({
                    "record_id": eid,
                    "evidence_id": eid,
                    "finding_id": str(r["finding_id"] or ""),
                    "timestamp": str(r["timestamp"] or ""),
                    "method": method,
                    "url": redact_sensitive_payload(ep),
                    "host": _norm_host(ep),
                    "tool_used": str(r["tool_used"] or ""),
                    "status_code": parsed["status_code"],
                    "content_type": parsed["content_type"],
                    "request_headers": parsed["request_headers"],
                    "response_headers": parsed["response_headers"],
                    "body_preview": parsed["body_preview"],
                    "is_json": parsed["is_json"],
                    "truncated": parsed["truncated"],
                    "original_bytes": parsed["original_bytes"],
                    "preview_cap_bytes": parsed["preview_cap_bytes"],
                    "sha256_prefix": sha[:16] if sha else "",
                    "artifact_integrity": integrity_status,
                    "validation_result": str(r["validation_result"] or ""),
                    "provenance": "state.db:evidence_records",
                    "untrusted_evidence": True,
                    "redacted": True,
                })
    finally:
        con.close()

    # 2. Supplement with recorded deep-investigation HTTP snapshots (evidence/EV-DEEP-*.json, up to 50)
    ev_dir = pdir / "evidence"
    if ev_dir.is_dir():
        existing_ids = {x["record_id"] for x in records}
        for jf in sorted(ev_dir.glob("EV-DEEP-*.json"))[:50]:
            rid = jf.stem
            if rid in existing_ids:
                continue
            try:
                raw_b = jf.read_bytes()
                sha = hashlib.sha256(raw_b).hexdigest()
                data = json.loads(raw_b.decode("utf-8", errors="replace"))
                if not isinstance(data, dict):
                    continue
                url = redact_sensitive_payload(str(data.get("url") or data.get("endpoint") or data.get("target") or ""))
                if not url:
                    continue
                resp_h = redact_headers_dict(data.get("headers") or data.get("response_headers"))
                req_h = redact_headers_dict(data.get("request_headers"))
                body_src = data.get("body") or data.get("response_body") or json.dumps({k: v for k, v in data.items() if k not in ("headers", "cookies", "request_headers")}, indent=2)
                red_body = redact_sensitive_payload(body_src)
                trunc = len(red_body.encode("utf-8", errors="ignore")) > _MAX_BODY_PREVIEW_BYTES
                records.append({
                    "record_id": rid,
                    "evidence_id": rid,
                    "finding_id": str(data.get("finding_id") or ""),
                    "timestamp": str(data.get("timestamp") or datetime.datetime.fromtimestamp(jf.stat().st_mtime, tz=datetime.timezone.utc).isoformat()),
                    "method": str(data.get("method") or "GET").upper(),
                    "url": url,
                    "host": _norm_host(url),
                    "tool_used": "deep_investigation",
                    "status_code": data.get("status") or data.get("status_code"),
                    "content_type": resp_h.get("Content-Type", resp_h.get("content-type", "application/json")).split(";")[0],
                    "request_headers": req_h,
                    "response_headers": resp_h,
                    "body_preview": red_body[:_MAX_BODY_PREVIEW_BYTES],
                    "is_json": red_body.lstrip().startswith(("{", "[")),
                    "truncated": trunc,
                    "original_bytes": len(raw_b),
                    "preview_cap_bytes": _MAX_BODY_PREVIEW_BYTES,
                    "sha256_prefix": sha[:16],
                    "artifact_integrity": "verified_sha256",
                    "validation_result": "recorded",
                    "provenance": f"evidence/{jf.name}",
                    "untrusted_evidence": True,
                    "redacted": True,
                })
            except Exception:
                continue

    _TRAFFIC_CACHE.set(pid, records)
    return records


def query_traffic_history(
    project_id: str,
    *,
    page: int = 1,
    limit: int = 25,
    q: str = "",
    method: str = "",
    content_type: str = "",
    status_class: str = "",
) -> dict[str, Any]:
    records = _load_project_traffic_records(project_id)
    q_low = (q or "").strip().lower()[:200]
    m_up = (method or "").strip().upper()
    ct_low = (content_type or "").strip().lower()
    sc_low = (status_class or "").strip().lower()

    filtered = []
    for r in records:
        if m_up and r["method"] != m_up:
            continue
        if ct_low and ct_low not in (r["content_type"] or "").lower():
            continue
        if sc_low:
            code = r.get("status_code")
            if sc_low == "2xx" and not (isinstance(code, int) and 200 <= code < 300):
                continue
            elif sc_low == "3xx" and not (isinstance(code, int) and 300 <= code < 400):
                continue
            elif sc_low == "4xx" and not (isinstance(code, int) and 400 <= code < 500):
                continue
            elif sc_low == "5xx" and not (isinstance(code, int) and 500 <= code < 600):
                continue
        if q_low:
            hay = f"{r['record_id']} {r['url']} {r['tool_used']} {r['finding_id']} {r['content_type']} {r['body_preview'][:500]}".lower()
            if q_low not in hay:
                continue
        filtered.append(r)

    safe_limit = max(1, min(100, int(limit)))
    safe_page = max(1, int(page))
    start = (safe_page - 1) * safe_limit
    page_items = filtered[start : start + safe_limit]

    methods_avail = sorted({r["method"] for r in records if r["method"]})
    cts_avail = sorted({r["content_type"] for r in records if r["content_type"]})[:20]

    return {
        "project_id": project_id,
        "measured_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "read_only_notice": "Sanitized read-only historical HTTP evidence inspector — zero request replay, capture proxy, or active retesting.",
        "redaction_enforced": True,
        "total_recorded": len(records),
        "total_filtered": len(filtered),
        "page": safe_page,
        "limit": safe_limit,
        "total_pages": max(1, (len(filtered) + safe_limit - 1) // safe_limit),
        "facets": {"methods": methods_avail, "content_types": cts_avail},
        "items": page_items,
    }


# ==============================================================================
# 4. HISTORICAL ACTIVITY TIMELINE (Section 17)
# ==============================================================================
def query_activity_timeline(
    project_id: str,
    *,
    page: int = 1,
    limit: int = 50,
    category: str = "",
    q: str = "",
) -> dict[str, Any]:
    pid, pdir = _resolve_project_dir(project_id)
    cached_ok, all_events = _ACTIVITY_CACHE.get(pid)
    if not cached_ok:
        all_events = []
        db_p = pdir / "state.db"
        if db_p.is_file():
            con = _connect_ro(db_p)
            try:
                if _table_exists(con, "dynamic_tool_executions"):
                    for r in con.execute(
                        "SELECT exec_id, tool_name, agent, target, execution_status, duration_ms, started_at, evidence_id "
                        "FROM dynamic_tool_executions ORDER BY started_at DESC LIMIT 250"
                    ).fetchall():
                        all_events.append({
                            "event_id": str(r["exec_id"] or ""),
                            "timestamp": str(r["started_at"] or ""),
                            "project_id": pid,
                            "component": str(r["tool_name"] or r["agent"] or "tool_runner"),
                            "category": "execution",
                            "status": str(r["execution_status"] or "completed"),
                            "duration_ms": r["duration_ms"],
                            "summary": redact_sensitive_payload(f"{r['tool_name']} on {r['target']} (agent={r['agent']})"),
                            "evidence_ref": str(r["evidence_id"] or ""),
                            "source": "state.db:dynamic_tool_executions",
                        })
                if _table_exists(con, "verification_records"):
                    for r in con.execute(
                        "SELECT verification_id, target_id, verifier_agent, verdict, created_at "
                        "FROM verification_records ORDER BY created_at DESC LIMIT 100"
                    ).fetchall():
                        all_events.append({
                            "event_id": str(r["verification_id"] or ""),
                            "timestamp": str(r["created_at"] or ""),
                            "project_id": pid,
                            "component": str(r["verifier_agent"] or "AG-12"),
                            "category": "verification",
                            "status": str(r["verdict"] or "REVIEWED"),
                            "duration_ms": None,
                            "summary": f"AG-12 independent review of {r['target_id']}: {r['verdict']}",
                            "evidence_ref": str(r["target_id"] or ""),
                            "source": "state.db:verification_records",
                        })
                if _table_exists(con, "run_findings"):
                    for r in con.execute(
                        "SELECT finding_id, severity, title, classification, recorded_at, evidence_ref "
                        "FROM run_findings ORDER BY recorded_at DESC LIMIT 100"
                    ).fetchall():
                        all_events.append({
                            "event_id": str(r["finding_id"] or ""),
                            "timestamp": str(r["recorded_at"] or ""),
                            "project_id": pid,
                            "component": "finding_ledger",
                            "category": "finding",
                            "status": f"{str(r['severity'] or 'INFO').upper()} · {r['classification'] or 'Recorded'}",
                            "duration_ms": None,
                            "summary": redact_sensitive_payload(f"{r['finding_id']}: {r['title']}"),
                            "evidence_ref": str(r["evidence_ref"] or ""),
                            "source": "state.db:run_findings",
                        })
                if _table_exists(con, "nexus_decisions"):
                    d_cols = {c[1] for c in con.execute("PRAGMA table_info(nexus_decisions)").fetchall()}
                    id_c = "id" if "id" in d_cols else ("decision_id" if "decision_id" in d_cols else "rowid")
                    st_c = "step_phase" if "step_phase" in d_cols else ("decision_type" if "decision_type" in d_cols else "'recorded'")
                    sm_c = "decision" if "decision" in d_cols else ("summary" if "summary" in d_cols else "''")
                    ts_c = "timestamp" if "timestamp" in d_cols else ("created_at" if "created_at" in d_cols else "''")
                    ag_c = "agent_name" if "agent_name" in d_cols else "'nexus'"
                    for r in con.execute(
                        f"SELECT {id_c} AS did, {ag_c} AS ag, {st_c} AS st, {sm_c} AS sm, {ts_c} AS ts "
                        f"FROM nexus_decisions ORDER BY {ts_c} DESC LIMIT 80"
                    ).fetchall():
                        all_events.append({
                            "event_id": f"DEC-{r['did']}",
                            "timestamp": str(r["ts"] or ""),
                            "project_id": pid,
                            "component": str(r["ag"] or "nexus"),
                            "category": "decision",
                            "status": str(r["st"] or "recorded"),
                            "duration_ms": None,
                            "summary": redact_sensitive_payload(str(r["sm"] or "")[:220]),
                            "evidence_ref": "",
                            "source": "state.db:nexus_decisions",
                        })
            except Exception as exc:
                all_events.append({
                    "event_id": "warn-sqlite-read",
                    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "project_id": pid,
                    "component": "activity_timeline_reader",
                    "category": "lifecycle",
                    "status": "degraded_read_warning",
                    "duration_ms": None,
                    "summary": f"Partial read warning on state.db ({type(exc).__name__})",
                    "evidence_ref": "",
                    "source": "state.db:degraded_warning",
                })
            finally:
                con.close()

        # Also read execution_trace.jsonl (bounded tail 200 lines; redact secrets & never expose hidden reasoning)
        runs_dir = pdir / "runs"
        if runs_dir.is_dir():
            for trace_f in sorted(runs_dir.glob("*/execution_trace.jsonl"))[:2]:
                try:
                    lines = trace_f.read_text(encoding="utf-8", errors="replace").splitlines()[-150:]
                    for i, ln in enumerate(lines):
                        obj = json.loads(ln)
                        if not isinstance(obj, dict):
                            continue
                        et = str(obj.get("event_type") or "trace")
                        det = obj.get("detail")
                        if isinstance(det, dict):
                            parts = []
                            for dk in ("methodology_id", "tool", "target", "status", "coverage_records", "verified_findings", "note", "reason"):
                                if dk in det and det[dk] not in (None, ""):
                                    parts.append(f"{dk}={det[dk]}")
                            det_str = " · ".join(parts) if parts else ", ".join(f"{k}={v}" for k, v in list(det.items())[:4])
                        else:
                            det_str = str(det or "")
                        all_events.append({
                            "event_id": str(obj.get("task_id") or f"trace-{i}"),
                            "timestamp": str(obj.get("timestamp") or ""),
                            "project_id": pid,
                            "component": str(obj.get("agent_id") or "orchestrator"),
                            "category": "lifecycle" if "phase" in et or "run" in et else "trace",
                            "status": str(obj.get("execution_status") or "recorded"),
                            "duration_ms": obj.get("duration_ms"),
                            "summary": redact_sensitive_payload(f"{et}: {det_str[:180]}"),
                            "evidence_ref": str(obj.get("evidence_ref") or ""),
                            "source": f"runs/{trace_f.parent.name}/execution_trace.jsonl",
                        })
                except Exception:
                    continue

        all_events.sort(key=lambda e: e.get("timestamp") or "", reverse=True)
        _ACTIVITY_CACHE.set(pid, all_events)

    cat_low = (category or "").strip().lower()
    q_low = (q or "").strip().lower()[:200]
    filtered = []
    for e in all_events:
        if cat_low and (e.get("category") or "").lower() != cat_low:
            continue
        if q_low:
            hay = f"{e['event_id']} {e['component']} {e['category']} {e['status']} {e['summary']} {e['source']}".lower()
            if q_low not in hay:
                continue
        filtered.append(e)

    safe_limit = max(1, min(200, int(limit)))
    safe_page = max(1, int(page))
    start = (safe_page - 1) * safe_limit
    cat_counts = Counter(e["category"] for e in all_events)

    return {
        "project_id": pid,
        "measured_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "privacy_notice": "Sensitive commands, credentials, and hidden model reasoning are redacted or omitted.",
        "total_events": len(all_events),
        "total_filtered": len(filtered),
        "page": safe_page,
        "limit": safe_limit,
        "total_pages": max(1, (len(filtered) + safe_limit - 1) // safe_limit),
        "categories": dict(cat_counts),
        "items": filtered[start : start + safe_limit],
    }


# ==============================================================================
# 5. DOCUMENTATION ARCHIVE, STALENESS & ATTACHMENT METADATA (Section 18)
# ==============================================================================
def invalidate_archive_cache(project_id: str = "") -> int:
    """Bounded invalidation for documentation archive cache after document/job mutations."""
    pid_s = str(project_id or "").strip()
    if not pid_s:
        return _ARCHIVE_CACHE.clear()
    return _ARCHIVE_CACHE.clear(f"{pid_s}|")


def _compute_archive_source_signature(pid: str, pdir: Path | None, doc_root: Path) -> str:
    """O(1) stat-based source signature so _ARCHIVE_CACHE stays fast yet immediately invalidates on mutations."""
    parts: list[str] = []

    def _stat_tag(tag: str, path: Path) -> None:
        try:
            st = os.stat(path, follow_symlinks=False)
            parts.append(f"{tag}:{st.st_mtime_ns}:{st.st_size}:{st.st_ino}")
        except OSError:
            parts.append(f"{tag}:-")

    for fn in ("doc_index.db", "doc_index.db-wal", "doc_index.db-shm"):
        _stat_tag(f"idx:{fn}", doc_root / fn)

    if pdir is not None:
        for fn in (
            "state.db", "state.db-wal", "ctf_state.db", "ctf_state.db-wal",
            "session_manifest.json", "Evidence_Manifest.json",
            "evidence/Evidence_Manifest.json", "vulnerabilities.json", "evidence",
        ):
            _stat_tag(f"p:{fn}", pdir / fn)

    bind_p = STRIX_HOME / "run" / "ctf_session_bindings.json"
    _stat_tag("bind", bind_p)
    if pid.startswith("NATIVE:") and bind_p.is_file() and not bind_p.is_symlink():
        try:
            bmap = json.loads(bind_p.read_text(encoding="utf-8", errors="ignore"))
            bsn = str((bmap or {}).get(pid.split("NATIVE:", 1)[1]) or "").strip()
            if bsn:
                from ctf.session_documentation import CTFSessionDocumentationManager
                pr = CTFSessionDocumentationManager().phase_root
                sd = (pr / bsn).resolve()
                if _is_within_root(sd, pr) and sd.is_dir():
                    for fn in ("session_manifest.json", "Evidence_Manifest.json", "evidence/Evidence_Manifest.json"):
                        _stat_tag(f"desk:{fn}", sd / fn)
        except Exception:
            pass

    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def build_docs_archive_summary(project_id: str, *, allowed_projects: list[str] | None = None) -> dict[str, Any]:
    measured_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    all_formats = ["pdf", "html", "sarif", "docx", "json", "evidence", "manifest"]
    raw_pid_s = str(project_id or "").strip()
    if raw_pid_s.upper() in ("", "UNKNOWN", "__ALL__", "NONE", "STANDBY"):
        return {
            "project_id": "Standby",
            "measured_at_utc": measured_at,
            "scope_counts": {
                "project_indexed_docs": 0,
                "platform_indexed_docs": 0,
                "scope_note": "No active project selected — isolated CTF workspace is in standby.",
            },
            "retention_policy": {
                "status": "standby",
                "legal_hold_count": 0,
                "supported_export_formats": all_formats,
            },
            "staleness": {
                "latest_evidence_ts": "",
                "latest_report_ts": "",
                "report_stale_vs_evidence": False,
                "status": "STANDBY",
            },
            "evidence_staleness": {"stale": False, "total_evidence_count": 0, "latest_evidence_utc": "", "latest_document_utc": ""},
            "project_documents": [],
            "documents": [],
            "version_comparison_pairs": [],
            "version_pairs": [],
            "evidence_attachments": {"total_recorded": 0, "showing": 0, "items": []},
            "attachments": [],
        }
    pid, pdir = _resolve_archive_project_dir(raw_pid_s)
    doc_root = _doc_root()
    scope_tag = "*" if (allowed_projects is None or "*" in allowed_projects) else hashlib.sha256(",".join(sorted(allowed_projects)).encode("utf-8")).hexdigest()[:12]
    src_sig = _compute_archive_source_signature(pid, pdir, doc_root)
    cache_key = f"{pid}|{scope_tag}|{src_sig}"
    cached_ok, cached_val = _ARCHIVE_CACHE.get(cache_key)
    if cached_ok:
        # Lightweight artifact-availability recheck so deleting/restoring a signed package never stays stale
        avail_ok = True
        for cd in cached_val.get("project_documents") or []:
            mp_s = str(cd.get("manifest_path") or "").strip()
            if mp_s:
                mp_p = Path(mp_s)
                if mp_p.is_symlink() or (not mp_p.is_file()):
                    if cd.get("artifact_available") is not False:
                        avail_ok = False
                        break
        if avail_ok:
            return cached_val
    doc_db = doc_root / "doc_index.db"
    proj_docs: list[dict[str, Any]] = []
    platform_total = 0

    allowed_mf_roots: list[Path] = [doc_root, _projects_root(), STRIX_HOME / "strix_runs"]
    if os.environ.get("STRIX_CTF_DESKTOP_DIR"):
        try:
            from ctf.session_documentation import CTFSessionDocumentationManager
            allowed_mf_roots.append(CTFSessionDocumentationManager().phase_root)
        except Exception:
            pass

    if doc_db.is_file():
        dcon = _connect_ro(doc_db)
        try:
            if _table_exists(dcon, "documents"):
                if allowed_projects is None or "*" in allowed_projects:
                    platform_total = int(dcon.execute("SELECT COUNT(*) FROM documents").fetchone()[0])
                elif allowed_projects:
                    ph = ",".join("?" for _ in allowed_projects)
                    platform_total = int(
                        dcon.execute(f"SELECT COUNT(*) FROM documents WHERE project_id IN ({ph})", tuple(allowed_projects)).fetchone()[0]
                    )
                else:
                    platform_total = 0
                cols = {c[1] for c in dcon.execute("PRAGMA table_info(documents)").fetchall()}
                sel_cols = [c for c in ("document_id", "project_id", "title", "report_type", "version", "created_at_utc", "snapshot_sha256", "integrity_status", "file_size", "manifest_path", "legal_hold", "is_latest") if c in cols]
                ord_col = "created_at_utc" if "created_at_utc" in cols else "rowid"
                q = f"SELECT {', '.join(sel_cols)} FROM documents WHERE project_id = ? ORDER BY {ord_col} DESC LIMIT 100"
                for r in dcon.execute(q, (pid,)).fetchall():
                    d = {c: r[c] for c in sel_cols}
                    mp = d.get("manifest_path")
                    avail = False
                    if mp:
                        mp_path = Path(str(mp))
                        in_allowed = _is_within_root(mp_path, *allowed_mf_roots)
                        if not in_allowed:
                            d["manifest_ro_check"] = {"valid": False, "error": "manifest_path_outside_allowed_roots_blocked"}
                        elif mp_path.is_symlink() or not mp_path.is_file():
                            d["manifest_ro_check"] = {"valid": False, "error": "manifest_missing_on_disk"}
                        else:
                            d["manifest_ro_check"] = verify_bundle_manifest_ro(mp_path)
                            try:
                                mf_obj = json.loads(mp_path.read_text(encoding="utf-8"))
                                primary_ref = str(mf_obj.get("pdf_path") or mf_obj.get("storage_ref") or mf_obj.get("html_path") or "").strip()
                                if primary_ref:
                                    pr_p = Path(primary_ref)
                                    avail = (not pr_p.is_symlink()) and _is_within_root(pr_p, *allowed_mf_roots) and pr_p.is_file()
                                else:
                                    avail = True
                            except Exception:
                                avail = False
                    d["artifact_available"] = avail
                    d["availability_status"] = "AVAILABLE" if avail else "MISSING_ON_DISK"
                    proj_docs.append(d)
        finally:
            dcon.close()

    # Evidence attachment index & UTC-epoch staleness across state.db, ctf_state.db, and Desktop manifests
    attachments: list[dict[str, Any]] = []
    latest_ev_ts = ""
    latest_ev_epoch = 0.0
    total_ev_count = 0

    def _bump_ev(raw_t: Any) -> None:
        nonlocal latest_ev_ts, latest_ev_epoch
        ep = _parse_iso_epoch(raw_t)
        if ep > latest_ev_epoch:
            latest_ev_epoch = ep
            latest_ev_ts = datetime.datetime.fromtimestamp(ep, tz=datetime.timezone.utc).isoformat()

    if pdir is not None and pdir.is_dir():
        db_p = pdir / "state.db"
        if db_p.is_file():
            con = _connect_ro(db_p)
            try:
                if _table_exists(con, "evidence_records"):
                    ecols = {c[1] for c in con.execute("PRAGMA table_info(evidence_records)").fetchall()}
                    total_ev_count = int(con.execute("SELECT COUNT(*) FROM evidence_records").fetchone()[0])
                    if "timestamp" in ecols:
                        mx = con.execute("SELECT MAX(timestamp) FROM evidence_records").fetchone()[0]
                        _bump_ev(mx)
                    tool_col = "source_tool" if "source_tool" in ecols else ("tool_used" if "tool_used" in ecols else "''")
                    fid_col = "finding_id" if "finding_id" in ecols else "''"
                    fp_col = "file_path" if "file_path" in ecols else "''"
                    sha_col = "sha256" if "sha256" in ecols else "''"
                    ts_col = "timestamp" if "timestamp" in ecols else "''"
                    eid_col = "evidence_id" if "evidence_id" in ecols else "rowid"
                    order_sql = "ORDER BY timestamp DESC " if "timestamp" in ecols else ""
                    for r in con.execute(
                        f"SELECT {eid_col} AS evidence_id, {fid_col} AS finding_id, "
                        f"{tool_col} AS tool_used, {fp_col} AS file_path, "
                        f"{sha_col} AS sha256, {ts_col} AS timestamp "
                        f"FROM evidence_records {order_sql}LIMIT 60"
                    ).fetchall():
                        fp = str(r["file_path"] or "")
                        fp_path = Path(fp) if fp else None
                        if fp_path is not None and not fp_path.is_absolute():
                            fp_path = pdir / fp_path
                        in_root = bool(fp_path is not None and _is_within_root(fp_path, pdir))
                        exists = bool(in_root and fp_path is not None and not fp_path.is_symlink() and fp_path.is_file())
                        attachments.append({
                            "evidence_id": str(r["evidence_id"] or ""),
                            "finding_id": str(r["finding_id"] or ""),
                            "tool_used": str(r["tool_used"] or ""),
                            "filename": fp_path.name if fp_path else "",
                            "sha256_prefix": str(r["sha256"] or "")[:16],
                            "present_on_disk": exists,
                            "bytes": fp_path.stat().st_size if (exists and fp_path is not None) else 0,
                            "timestamp": str(r["timestamp"] or ""),
                        })
                for tbl_cand, col_cands in (
                    ("run_findings", ("updated_at", "created_at", "timestamp")),
                    ("verification_records", ("verified_at", "updated_at", "created_at", "timestamp")),
                ):
                    if _table_exists(con, tbl_cand):
                        tcols = {c[1] for c in con.execute(f"PRAGMA table_info({tbl_cand})").fetchall()}
                        for cc in col_cands:
                            if cc in tcols:
                                _bump_ev(con.execute(f"SELECT MAX({cc}) FROM {tbl_cand}").fetchone()[0])
            finally:
                con.close()

        ctf_db = pdir / "ctf_state.db"
        if ctf_db.is_file():
            try:
                ccon = _connect_ro(ctf_db)
                try:
                    for tname in ("findings", "evidence", "verification_events"):
                        if _table_exists(ccon, tname):
                            tcols = {c[1] for c in ccon.execute(f"PRAGMA table_info({tname})").fetchall()}
                            for cc in ("updated_at", "created_at", "timestamp", "recorded_at"):
                                if cc in tcols:
                                    _bump_ev(ccon.execute(f"SELECT MAX({cc}) FROM {tname}").fetchone()[0])
                finally:
                    ccon.close()
            except Exception:
                pass

        for mf_name in ("session_manifest.json", "Evidence_Manifest.json", "evidence/Evidence_Manifest.json"):
            mfp = pdir / mf_name
            if mfp.is_file() and not mfp.is_symlink():
                mt = mfp.stat().st_mtime
                if mt > latest_ev_epoch:
                    latest_ev_epoch = mt
                    latest_ev_ts = datetime.datetime.fromtimestamp(mt, tz=datetime.timezone.utc).isoformat()

        # Check bound Desktop CTF session manifest if this is a NATIVE run
        if pid.startswith("NATIVE:"):
            try:
                from ctf.session_documentation import CTFSessionDocumentationManager
                bind_p = STRIX_HOME / "run" / "ctf_session_bindings.json"
                if bind_p.is_file() and not bind_p.is_symlink():
                    bmap = json.loads(bind_p.read_text(encoding="utf-8", errors="ignore"))
                    bsn = str((bmap or {}).get(pid.split("NATIVE:", 1)[1]) or "").strip()
                    if bsn:
                        sd = (CTFSessionDocumentationManager().phase_root / bsn).resolve()
                        if _is_within_root(sd, CTFSessionDocumentationManager().phase_root) and sd.is_dir():
                            for mf_name in ("session_manifest.json", "Evidence_Manifest.json", "evidence/Evidence_Manifest.json"):
                                mfp = sd / mf_name
                                if mfp.is_file() and not mfp.is_symlink():
                                    mt = mfp.stat().st_mtime
                                    if mt > latest_ev_epoch:
                                        latest_ev_epoch = mt
                                        latest_ev_ts = datetime.datetime.fromtimestamp(mt, tz=datetime.timezone.utc).isoformat()
            except Exception:
                pass

    latest_doc_ts = str(proj_docs[0].get("created_at_utc") or "") if proj_docs else ""
    latest_doc_epoch = _parse_iso_epoch(latest_doc_ts)
    evidence_stale = bool(latest_doc_epoch > 0 and latest_ev_epoch > (latest_doc_epoch + 1.0))

    # Build normalized consecutive version pairs grouped by report_type (profile_id)
    version_pairs: list[dict[str, Any]] = []
    by_profile: dict[str, list[dict[str, Any]]] = {}
    for d in proj_docs:
        rt = str(d.get("report_type") or "complete_technical")
        by_profile.setdefault(rt, []).append(d)
    for rt, grp in by_profile.items():
        if len(grp) < 2:
            continue
        grp_sorted = sorted(grp, key=lambda x: (int(x.get("version") or 0), _parse_iso_epoch(x.get("created_at_utc"))))
        for i in range(len(grp_sorted) - 1):
            older, newer = grp_sorted[i], grp_sorted[i + 1]
            version_pairs.append({
                "from_doc": older.get("document_id"),
                "to_doc": newer.get("document_id"),
                "older_id": older.get("document_id"),
                "newer_id": newer.get("document_id"),
                "report_type": rt,
                "older_version": older.get("version"),
                "newer_version": newer.get("version"),
            })

    out = {
        "project_id": pid,
        "measured_at_utc": measured_at,
        "scope_counts": {
            "project_indexed_docs": len(proj_docs),
            "platform_indexed_docs": platform_total,
            "scope_note": "DISC-04 explicit split: project_indexed_docs is scoped strictly to this project; platform_indexed_docs spans authorized projects only.",
        },
        "retention_policy": {
            "storage_mode": "local_first_immutable_versioned",
            "retention_days": "indefinite_manual_approval_required",
            "auto_purge_enabled": False,
            "signature_algorithm": "Ed25519 + SHA-256 manifest",
            "supported_export_formats": all_formats,
        },
        "staleness": {
            "latest_evidence_ts": latest_ev_ts,
            "latest_report_ts": latest_doc_ts,
            "report_stale_vs_evidence": evidence_stale,
            "status": "NO_PROJECT_REPORT" if not proj_docs else ("STALE_NEW_EVIDENCE" if evidence_stale else "CURRENT"),
        },
        "evidence_staleness": {
            "stale": evidence_stale,
            "total_evidence_count": total_ev_count,
            "latest_evidence_utc": latest_ev_ts,
            "latest_document_utc": latest_doc_ts,
        },
        "project_documents": proj_docs,
        "documents": proj_docs,
        "version_comparison_pairs": version_pairs,
        "version_pairs": version_pairs,
        "evidence_attachments": {
            "total_recorded": total_ev_count,
            "showing": len(attachments),
            "items": attachments,
        },
        "attachments": attachments,
    }
    _ARCHIVE_CACHE.set(cache_key, out)
    return out


# ==============================================================================
# 6. DETAILED SYSTEM RESOURCES — HOST VS PROCESS (ZERO SUBPROCESSES) (Section 16)
# ==============================================================================
def _boot_time() -> float:
    global _BOOT_TS_CACHE
    if _BOOT_TS_CACHE is None:
        try:
            for ln in Path("/proc/stat").read_text().splitlines():
                if ln.startswith("btime "):
                    _BOOT_TS_CACHE = float(ln.split()[1])
                    break
        except Exception:
            _BOOT_TS_CACHE = time.time()
    return _BOOT_TS_CACHE or time.time()


def _process_belongs_to_install_root(
    own_root: str,
    cmd: str,
    cwd_str: str = "",
    exe_str: str = "",
) -> bool:
    """Strict directory-boundary check so sibling roots (e.g. strix-ctf vs strix-ctf-rc3) never match."""
    root_clean = str(own_root or "").rstrip(os.sep)
    if not root_clean:
        return False
    for path_val in (cwd_str, exe_str):
        p = str(path_val or "").strip()
        if p == root_clean or p.startswith(root_clean + os.sep):
            return True
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = str(cmd or "").split()
    for tok in tokens:
        t = str(tok or "").strip().strip("\"'")
        if not t:
            continue
        candidates = [t]
        if "=" in t:
            candidates.append(t.split("=", 1)[1].strip().strip("\"'"))
        for cand in candidates:
            if cand == root_clean or cand.startswith(root_clean + os.sep):
                return True
    return False


def _scan_strix_processes_proc() -> list[dict[str, Any]]:
    """Pure Linux /proc scanner for THIS installation's STRIX CTF daemons only (strict installation isolation)."""
    now = time.time()
    btime = _boot_time()
    found: list[dict[str, Any]] = []
    try:
        own_root = str(STRIX_HOME.resolve())
    except Exception:
        own_root = str(STRIX_HOME)
    targets = {
        "skill_dashboard.py": "strix-skill-dashboard",
        "strix_router.py": "strix-router",
        "strix_keepawake.py": "strix-keepawake",
        "g4f.cli": "strix-g4f-api",
        "g4f_api": "strix-g4f-api",
        "strix_g4f": "strix-g4f-api",
        "manual_nosleep": "strix-manual-nosleep",
        "systemd-inhibit": "strix-manual-nosleep",
    }
    proc_root = Path("/proc")
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmd = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
            if not cmd:
                continue
            matched_svc = None
            for needle, svc_name in targets.items():
                if needle in cmd and "grep" not in cmd:
                    matched_svc = svc_name
                    break
            if not matched_svc:
                continue
            pid = int(entry.name)
            # Enforce strict installation isolation: never surface Enterprise (.strix) or sibling install processes.
            if pid != os.getpid():
                try:
                    cwd_str = str((entry / "cwd").resolve())
                except OSError:
                    cwd_str = ""
                try:
                    exe_str = str((entry / "exe").resolve())
                except OSError:
                    exe_str = ""
                if not _process_belongs_to_install_root(own_root, cmd, cwd_str=cwd_str, exe_str=exe_str):
                    continue
            rss_mib = pss_mib = anon_mib = file_mib = priv_dirty_mib = shared_mib = 0.0
            smaps = entry / "smaps_rollup"
            if smaps.is_file():
                for ln in smaps.read_text().splitlines():
                    parts = ln.split()
                    if len(parts) >= 2 and parts[0].endswith(":") and parts[1].isdigit():
                        v = round(int(parts[1]) / 1024.0, 2)
                        k = parts[0]
                        if k == "Rss:":
                            rss_mib = v
                        elif k == "Pss:":
                            pss_mib = v
                        elif k == "Pss_Anon:":
                            anon_mib = v
                        elif k == "Pss_File:":
                            file_mib = v
                        elif k == "Private_Dirty:":
                            priv_dirty_mib = v
                        elif k == "Shared_Clean:":
                            shared_mib = v
            st_raw = (entry / "stat").read_text()
            rp = st_raw.rfind(")")
            fields = st_raw[rp + 2 :].split()
            utime, stime = int(fields[11]), int(fields[12])
            threads = int(fields[17])
            starttime = int(fields[19])
            uptime_sec = max(0.0, now - (btime + starttime / CLK_TCK))
            cpu_sec = (utime + stime) / CLK_TCK
            avg_cpu_pct = round(100.0 * cpu_sec / max(1.0, uptime_sec), 2)
            fds = len(list((entry / "fd").iterdir())) if (entry / "fd").is_dir() else 0

            # Read cgroup v2 memory breakdown if readable
            cgroup_current_mib = cgroup_file_cache_mib = cgroup_anon_mib = None
            try:
                cg_txt = (entry / "cgroup").read_text()
                for cgl in cg_txt.splitlines():
                    if cgl.startswith("0::"):
                        cg_rel = cgl[3:].lstrip("/")
                        cg_dir = Path("/sys/fs/cgroup") / cg_rel
                        mc = cg_dir / "memory.current"
                        ms = cg_dir / "memory.stat"
                        if mc.is_file():
                            cgroup_current_mib = round(int(mc.read_text().strip()) / 1048576.0, 2)
                        if ms.is_file():
                            for sl in ms.read_text().splitlines():
                                sp = sl.split()
                                if len(sp) == 2 and sp[1].isdigit():
                                    if sp[0] == "file":
                                        cgroup_file_cache_mib = round(int(sp[1]) / 1048576.0, 2)
                                    elif sp[0] == "anon":
                                        cgroup_anon_mib = round(int(sp[1]) / 1048576.0, 2)
                        break
            except Exception:
                pass

            found.append({
                "service": matched_svc,
                "pid": pid,
                "is_current_process": pid == os.getpid(),
                "rss_mib": rss_mib,
                "pss_mib": pss_mib,
                "anon_mib": anon_mib,
                "file_backed_mib": file_mib,
                "private_dirty_mib": priv_dirty_mib,
                "shared_clean_mib": shared_mib,
                "cgroup_memory_mib": cgroup_current_mib,
                "cgroup_reclaimable_file_cache_mib": cgroup_file_cache_mib,
                "cgroup_anon_mib": cgroup_anon_mib,
                "fds": fds,
                "threads": threads,
                "cpu_avg_pct": avg_cpu_pct,
                "uptime_sec": round(uptime_sec, 1),
                "malloc_arena_max": os.environ.get("MALLOC_ARENA_MAX") if pid == os.getpid() else None,
            })
        except Exception:
            continue
    found.sort(key=lambda x: (0 if x["service"] == "strix-skill-dashboard" else 1, x["service"], x["pid"]))
    return found


def _compute_db_footprint() -> dict[str, Any]:
    ok, val = _DB_FOOTPRINT_CACHE.get("footprint")
    if ok:
        return val
    proj_bytes = proj_dbs = 0
    proot = _projects_root()
    if proot.is_dir():
        for dbp in proot.glob("*/state.db"):
            try:
                proj_bytes += dbp.stat().st_size
                proj_dbs += 1
            except Exception:
                pass
    # Delegate KB store count & exact MiB footprint to canonical unified 16-store inventory (DISC-03 / DEF-694-06)
    kb_bytes = 0
    kb_dbs = 0
    try:
        from nexus.observability_p69.architecture_graph import probe_knowledge_inventory
        kb_inv = probe_knowledge_inventory()
        kb_dbs = int(kb_inv.get("databases_total") or len(kb_inv.get("databases") or []))
        kb_mib_canon = float(kb_inv.get("total_size_mib") or 0.0)
        kb_bytes = int(kb_inv.get("total_size_bytes") or round(kb_mib_canon * 1048576.0))
    except Exception:
        for kroot in (STRIX_HOME / "external_knowledge", STRIX_HOME / "knowledge-base", STRIX_HOME / "knowledge", STRIX_HOME / "nexus/knowledge_bases"):
            if kroot.is_dir():
                for dbp in kroot.rglob("*.db"):
                    try:
                        kb_bytes += dbp.stat().st_size
                        kb_dbs += 1
                    except Exception:
                        pass
    plat_bytes = plat_dbs = 0
    p65 = default_p65_root()
    if p65.is_dir():
        for dbp in p65.rglob("*.db"):
            try:
                plat_bytes += dbp.stat().st_size
                plat_dbs += 1
            except Exception:
                pass
    out = {
        "project_dbs_count": proj_dbs,
        "project_dbs_mib": round(proj_bytes / 1048576.0, 2),
        "kb_dbs_count": kb_dbs,
        "kb_dbs_mib": round(kb_bytes / 1048576.0, 2),
        "platform_dbs_count": plat_dbs,
        "platform_dbs_mib": round(plat_bytes / 1048576.0, 2),
        "total_dbs_mib": round((proj_bytes + kb_bytes + plat_bytes) / 1048576.0, 2),
    }
    _DB_FOOTPRINT_CACHE.set("footprint", out)
    return out


def build_detailed_resources() -> dict[str, Any]:
    ok, val = _RES_CACHE.get("res")
    if ok:
        return val

    measured_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    # Host memory from /proc/meminfo
    mem: dict[str, float] = {}
    try:
        for ln in Path("/proc/meminfo").read_text().splitlines():
            parts = ln.split()
            if len(parts) >= 2 and parts[1].isdigit():
                mem[parts[0].rstrip(":")] = int(parts[1]) / 1024.0
    except Exception:
        pass
    host_total = round(mem.get("MemTotal", 0.0), 2)
    host_avail = round(mem.get("MemAvailable", 0.0), 2)
    host_used = round(max(0.0, host_total - host_avail), 2)
    host_cached = round(mem.get("Cached", 0.0) + mem.get("Buffers", 0.0), 2)
    load1, load5, load15 = os.getloadavg() if hasattr(os, "getloadavg") else (0.0, 0.0, 0.0)
    du = shutil.disk_usage(str(STRIX_HOME))

    procs = _scan_strix_processes_proc()
    strix_total_rss = round(sum(p["rss_mib"] for p in procs), 2)
    strix_total_pss = round(sum(p["pss_mib"] for p in procs), 2)

    # Collect bounded cache telemetry across modules
    cache_stats = [c.stats() for c in P610_CACHES]
    try:
        from nexus import canonical_counts as cc
        for nm in ("_FINDINGS_CACHE", "_KB_CANONICAL_CACHE"):
            cobj = getattr(cc, nm, None)
            if cobj is not None and hasattr(cobj, "stats"):
                st = cobj.stats()
                st["name"] = f"canonical_counts.{nm}"
                cache_stats.append(st)
    except Exception:
        pass
    try:
        from nexus.observability_p69 import architecture_graph as ag
        ag_caches = getattr(ag, "P69_ARCH_CACHES", None) or tuple(
            (nm, getattr(ag, nm, None))
            for nm in (
                "_RES_BOUNDED_CACHE", "_STATIC_JSON_CACHE", "_PROBE_CACHE",
                "_KB_PROBE_CACHE", "_SQLITE_MTIME_CACHE", "_VB_GRAPH_CACHE",
                "_SHA_TTL_CACHE", "_CACHE",
            )
        )
        for nm, cobj in ag_caches:
            if cobj is not None and hasattr(cobj, "stats"):
                st = dict(cobj.stats())
                st["name"] = f"p69.architecture_graph.{nm}"
                cache_stats.append(st)
    except Exception:
        pass

    tot_entries = sum(int(c.get("entries", c.get("size", 0)) or 0) for c in cache_stats)
    tot_cap = sum(int(c.get("maxsize", c.get("max_entries", 0)) or 0) for c in cache_stats)
    tot_hits = sum(int(c.get("hits", 0) or 0) for c in cache_stats)
    tot_stale_hits = sum(int(c.get("stale_hits", 0) or 0) for c in cache_stats)
    tot_misses = sum(int(c.get("misses", 0) or 0) for c in cache_stats)
    tot_evict = sum(int(c.get("evictions", 0) or 0) for c in cache_stats)
    tot_exp = sum(int(c.get("expirations", 0) or 0) for c in cache_stats)
    all_bounded = all(
        int(c.get("entries", c.get("size", 0)) or 0) <= max(1, int(c.get("maxsize", c.get("max_entries", 1)) or 1))
        for c in cache_stats
    )

    # Also transparently discover additional bounded caches outside the core 16 (never claim incomplete coverage is complete)
    additional_caches: list[dict[str, Any]] = []
    try:
        import sys as _sys
        sd = _sys.modules.get("skill_dashboard")
        if sd is None or not hasattr(sd, "_SETTINGS_RESP_CACHE"):
            _main_mod = _sys.modules.get("__main__")
            if _main_mod is not None and hasattr(_main_mod, "_SETTINGS_RESP_CACHE"):
                sd = _main_mod
        if sd is not None:
            sc_obj = getattr(sd, "_SETTINGS_RESP_CACHE", None)
            if sc_obj is not None and hasattr(sc_obj, "stats"):
                st = dict(sc_obj.stats())
                st["name"] = "skill_dashboard._SETTINGS_RESP_CACHE"
                additional_caches.append(st)
    except Exception:
        pass
    try:
        from nexus.v8_intelligence import api_router as v8_ar
        for nm, cobj in getattr(v8_ar, "V8_INTELLIGENCE_CACHES", ()):
            if cobj is not None and hasattr(cobj, "stats"):
                st = dict(cobj.stats())
                st["name"] = f"v8_intelligence.{nm}"
                additional_caches.append(st)
    except Exception:
        pass
    try:
        from nexus import pentagi_engine as _pe
        _vsc = getattr(_pe, "_VALID_SKILLS_CACHE", None)
        if _vsc is not None and hasattr(_vsc, "stats"):
            st = dict(_vsc.stats())
            st["name"] = "pentagi_engine._VALID_SKILLS_CACHE"
            additional_caches.append(st)
    except Exception:
        pass

    add_cap = sum(int(c.get("maxsize", 0) or 0) for c in additional_caches)
    add_entries = sum(int(c.get("entries", 0) or 0) for c in additional_caches)
    cache_summary = {
        "total_caches": len(cache_stats),
        "total_entries": tot_entries,
        "total_capacity": tot_cap,
        "total_hits": tot_hits,
        "total_stale_hits": tot_stale_hits,
        "total_misses": tot_misses,
        "total_evictions": tot_evict,
        "total_expirations": tot_exp,
        "all_within_bounds": all_bounded and all(
            int(c.get("entries", 0) or 0) <= max(1, int(c.get("maxsize", 1) or 1))
            for c in additional_caches
        ),
        "additional_process_caches_count": len(additional_caches),
        "additional_process_caches_capacity": add_cap,
        "additional_process_caches_entries": add_entries,
        "combined_total_caches": len(cache_stats) + len(additional_caches),
        "combined_total_capacity": tot_cap + add_cap,
        "combined_total_entries": tot_entries + add_entries,
        "telemetry_coverage_note": "Core 16 caches (7 P610 + 2 canonical_counts + 7 P69 architecture_graph = 236 cap) reported in cache_occupancy; additional process/router bounded caches reported separately in additional_process_caches and summed in combined_total_*.",
    }
    try:
        trim_process_heap_bounded()
    except Exception:
        pass

    pdf_worker_stats: dict[str, Any] = {}
    try:
        from enterprise.pdf_worker import get_pdf_worker_telemetry
        pdf_worker_stats = get_pdf_worker_telemetry()
    except Exception:
        pdf_worker_stats = {}

    out = {
        "schema_version": "6.10-resources-detailed",
        "measured_at_utc": measured_at,
        "subprocess_spawns": 0,
        "units": {"memory": "MiB", "disk": "GiB", "cpu": "%"},
        "host": {
            "cpu_cores": os.cpu_count() or 1,
            "load_avg_1m": round(load1, 2),
            "load_avg_5m": round(load5, 2),
            "load_avg_15m": round(load15, 2),
            "ram_total_mib": host_total,
            "ram_used_mib": host_used,
            "ram_available_mib": host_avail,
            "ram_used_pct": round(100.0 * host_used / max(1.0, host_total), 1),
            "page_cache_buffers_mib": host_cached,
            "disk_total_gib": round(du.total / (1024 ** 3), 2),
            "disk_used_gib": round(du.used / (1024 ** 3), 2),
            "disk_free_gib": round(du.free / (1024 ** 3), 2),
            "disk_used_pct": round(100.0 * du.used / max(1, du.total), 1),
        },
        "strix_processes": {
            "count": len(procs),
            "total_rss_mib": strix_total_rss,
            "total_pss_mib": strix_total_pss,
            "processes": procs,
            "cgroup_explanation": "Systemd cgroup memory.current includes kernel reclaimable SQLite filesystem page cache across local SQLite knowledge & session databases; actual process private footprint is shown by RSS/PSS/Anon.",
        },
        "ephemeral_pdf_worker": pdf_worker_stats,
        "database_footprint": _compute_db_footprint(),
        "cache_summary": cache_summary,
        "cache_occupancy": cache_stats,
        "additional_process_caches": additional_caches,
    }
    _RES_CACHE.set("res", out)
    return out


def _raise_503_on_sqlite(exc: sqlite3.Error, context: str) -> None:
    raise HTTPException(
        status_code=503,
        detail={"error": "database_temporarily_unavailable", "context": context, "reason": type(exc).__name__},
        headers={"Retry-After": "5"},
    )


# ==============================================================================
# FASTAPI ROUTE REGISTRATION (FAIL-CLOSED RBAC + PROJECT ISOLATION)
# ==============================================================================
def register_artex_p610_routes(app: FastAPI) -> None:
    """Register all read-only Phase 6.10 Visual Intelligence & Resource APIs on `app`."""
    if getattr(app.state, "_artex_p610_registered", False):
        return
    app.state._artex_p610_registered = True

    @app.get("/api/p610/assets/inventory")
    def api_p610_assets_inventory(
        project_id: str = Query(..., min_length=2, max_length=80),
        q: str = Query("", max_length=200),
        asset_type: str = Query("", max_length=40),
        scope: str = Query("", max_length=40),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        sess = enforce_rbac(authorization, "projects:read", target_project=project_id)
        check_project_scope(sess, project_id)
        try:
            data = build_asset_inventory(project_id)
        except sqlite3.Error as exc:
            _raise_503_on_sqlite(exc, "assets_inventory")
        ql = q.strip().lower()
        at = asset_type.strip().lower()
        sc = scope.strip().lower()
        if not (ql or at or sc):
            return data
        filtered = [
            a for a in data["assets"]
            if (not at or a["asset_type"].lower() == at)
            and (not sc or sc in (a.get("scope_status") or "").lower())
            and (not ql or ql in f"{a['name']} {a['asset_type']} {a.get('provenance','')} {' '.join(a.get('technologies') or [])}".lower())
        ]
        return {**data, "assets": filtered, "filtered_count": len(filtered)}

    @app.get("/api/p610/evidence/lineage")
    def api_p610_evidence_lineage(
        project_id: str = Query(..., min_length=2, max_length=80),
        finding_id: str = Query("", max_length=80),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        sess = enforce_rbac(authorization, "evidence:read", target_project=project_id)
        check_project_scope(sess, project_id)
        try:
            return build_evidence_lineage(project_id, finding_id=finding_id)
        except sqlite3.Error as exc:
            _raise_503_on_sqlite(exc, "evidence_lineage")

    @app.get("/api/p610/traffic/history")
    def api_p610_traffic_history(
        project_id: str = Query(..., min_length=2, max_length=80),
        page: int = Query(1, ge=1, le=500),
        limit: int = Query(25, ge=1, le=100),
        q: str = Query("", max_length=200),
        method: str = Query("", max_length=16),
        content_type: str = Query("", max_length=80),
        status_class: str = Query("", max_length=8),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        sess = enforce_rbac(authorization, "evidence:read", target_project=project_id)
        check_project_scope(sess, project_id)
        try:
            return query_traffic_history(
                project_id, page=page, limit=limit, q=q,
                method=method, content_type=content_type, status_class=status_class,
            )
        except sqlite3.Error as exc:
            _raise_503_on_sqlite(exc, "traffic_history")

    @app.get("/api/p610/activity/timeline")
    def api_p610_activity_timeline(
        project_id: str = Query(..., min_length=2, max_length=80),
        page: int = Query(1, ge=1, le=500),
        limit: int = Query(50, ge=1, le=200),
        category: str = Query("", max_length=32),
        q: str = Query("", max_length=200),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        sess = enforce_rbac(authorization, "projects:read", target_project=project_id)
        check_project_scope(sess, project_id)
        try:
            return query_activity_timeline(project_id, page=page, limit=limit, category=category, q=q)
        except sqlite3.Error as exc:
            _raise_503_on_sqlite(exc, "activity_timeline")

    @app.get("/api/p610/docs/archive")
    def api_p610_docs_archive(
        project_id: str = Query(default="", max_length=120),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        pid_clean = (project_id or "").strip()
        if pid_clean.upper() in ("", "UNKNOWN", "__ALL__", "NONE", "STANDBY"):
            sess = enforce_rbac(authorization, "reports:read")
            return build_docs_archive_summary("", allowed_projects=(sess or {}).get("allowed_projects"))
        sess = enforce_rbac(authorization, "reports:read", target_project=pid_clean)
        check_project_scope(sess, pid_clean)
        try:
            return build_docs_archive_summary(pid_clean, allowed_projects=(sess or {}).get("allowed_projects"))
        except sqlite3.Error as exc:
            _raise_503_on_sqlite(exc, "docs_archive")

    @app.get("/api/p610/resources/detailed")
    def api_p610_resources_detailed(
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        enforce_rbac(authorization, "monitoring:read")
        return build_detailed_resources()

    @app.get("/api/p610/provenance")
    def api_p610_provenance(
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        enforce_rbac(authorization, "projects:read")
        prov_p = STRIX_HOME / "reports/phase6_10/data/artex_provenance_and_license.json"
        rec_p = STRIX_HOME / "reports/phase6_11/data/artex_reconciliation_35.json"
        reg_p = STRIX_HOME / "reports/phase6_10/data/artex_feature_compatibility_registry.json"
        prov = json.loads(prov_p.read_text()) if prov_p.is_file() else {}
        rec = json.loads(rec_p.read_text()) if rec_p.is_file() else {}
        reg = json.loads(reg_p.read_text()) if reg_p.is_file() else {}
        reconciled_summary = (
            rec.get("primary_disposition_counts")
            or rec.get("reconciled_summary")
            or rec.get("disposition_counts")
            or {}
        )
        return {
            "provenance": prov,
            "feature_registry_summary": {
                "total_capabilities": rec.get("total_capabilities", reg.get("total_capabilities", 35)),
                "disposition_summary": reconciled_summary or reg.get("disposition_summary", {}),
                "raw_p610_disposition_summary": reg.get("disposition_summary", {}),
            },
        }
