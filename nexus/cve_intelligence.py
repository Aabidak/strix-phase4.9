#!/usr/bin/env python3
"""
STRIX — Read-Only External CVE & Advisory Intelligence Engine (`nexus/cve_intelligence.py`).

Provides optional, rate-limited, locally cached lookups against:
  - NVD CVE API v2.0 (`https://services.nvd.nist.gov/rest/json/cves/2.0`)
  - GitHub Security Advisories (`https://api.github.com/advisories`)

Non-negotiable integrity & safety rules:
  - Strictly read-only intelligence; NEVER authorizes intrusive probes.
  - NEVER fabricates CVEs when offline or when upstream returns empty results.
  - NEVER classifies a target as confirmed vulnerable merely from a version banner;
    always separates advisory correlation (`advisory_match_status`) from verified evidence
    and enforces explicit semantic version-range checks.
  - Stores cached entries in `~/.strix/knowledge/cve_cache.db` (SQLite, TTL-aware).
"""
from __future__ import annotations

import datetime
import json
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
DEFAULT_CACHE_DB = STRIX_HOME / "knowledge" / "cve_cache.db"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GHSA_API_URL = "https://api.github.com/advisories"

_RL_LOCK = threading.Lock()
_LAST_NVD_CALL = 0.0


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _parse_semver(v: str) -> tuple[int, ...]:
    raw = str(v or "").strip().lstrip("vV")
    if ":" in raw and raw.split(":", 1)[0].isdigit():
        raw = raw.split(":", 1)[1]
    raw = raw.split("+", 1)[0].split("-", 1)[0]
    nums = [int(x) for x in re.findall(r"\d+", raw)[:5]]
    return tuple(nums) if nums else (0,)


def _parse_ver_struct(v: str) -> tuple[int, tuple[int, ...], int, tuple[tuple[int, Any], ...]]:
    """Parse epoch, numeric core, release flag (1=final, 0=prerelease), and SemVer prerelease tokens."""
    raw = str(v or "").strip().lstrip("vV")
    epoch = 0
    if ":" in raw:
        ep_s, rest = raw.split(":", 1)
        if ep_s.isdigit():
            epoch = int(ep_s)
            raw = rest
    raw = raw.split("+", 1)[0]  # strip build metadata per SemVer 2.0
    pre_part = ""
    if "-" in raw:
        core_part, pre_part = raw.split("-", 1)
    else:
        core_part = raw
    nums = [int(x) for x in re.findall(r"\d+", core_part)[:5]]
    core = tuple(nums) if nums else (0,)
    if not pre_part.strip():
        return (epoch, core, 1, ())
    pre_tokens: list[tuple[int, Any]] = []
    for tok in re.split(r"[.\-_]+", pre_part.strip().lower()):
        if not tok:
            continue
        if tok.isdigit():
            pre_tokens.append((0, int(tok)))
        else:
            pre_tokens.append((1, tok))
    return (epoch, core, 0, tuple(pre_tokens))


def _cmp_ver(a: str, b: str) -> int:
    ea, ca, ra, pra = _parse_ver_struct(a)
    eb, cb, rb, prb = _parse_ver_struct(b)
    if ea != eb:
        return -1 if ea < eb else 1
    mlen = max(len(ca), len(cb))
    pa = ca + (0,) * (mlen - len(ca))
    pb = cb + (0,) * (mlen - len(cb))
    if pa != pb:
        return -1 if pa < pb else 1
    if ra != rb:
        return -1 if ra < rb else 1
    if pra != prb:
        return -1 if pra < prb else 1
    return 0


def version_in_range(
    detected_version: str,
    *,
    version_start_including: str = "",
    version_start_excluding: str = "",
    version_end_including: str = "",
    version_end_excluding: str = "",
) -> bool:
    """Strictly validate whether `detected_version` falls inside a declared advisory range."""
    if not detected_version or not re.search(r"\d", str(detected_version)):
        return False
    if version_start_including and _cmp_ver(detected_version, version_start_including) < 0:
        return False
    if version_start_excluding and _cmp_ver(detected_version, version_start_excluding) <= 0:
        return False
    if version_end_including and _cmp_ver(detected_version, version_end_including) > 0:
        return False
    if version_end_excluding and _cmp_ver(detected_version, version_end_excluding) >= 0:
        return False
    return bool(
        version_start_including or version_start_excluding or version_end_including or version_end_excluding
    )


class CVEIntelligenceClient:
    """SQLite-cached, offline-capable, rate-limit-aware NVD v2.0 + GHSA client."""

    def __init__(
        self,
        *,
        cache_db: Path = DEFAULT_CACHE_DB,
        ttl_sec: int = 86400,
        offline_mode: bool | None = None,
        timeout_sec: float = 8.0,
        nvd_api_key: str = "",
        github_token: str = "",
    ) -> None:
        self.cache_db = Path(cache_db)
        self.ttl_sec = max(60, int(ttl_sec))
        self.offline_mode = (
            bool(offline_mode)
            if offline_mode is not None
            else (os.environ.get("STRIX_CVE_OFFLINE", "0").strip() == "1")
        )
        self.timeout_sec = max(1.0, float(timeout_sec))
        self.nvd_api_key = (nvd_api_key or os.environ.get("NVD_API_KEY", "")).strip()
        self.github_token = (github_token or os.environ.get("GITHUB_TOKEN", "")).strip()
        self._init_db()

    def _init_db(self) -> None:
        self.cache_db.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(self.cache_db), timeout=5.0)
        try:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS cve_advisory_cache (
                    cache_key TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    product TEXT NOT NULL,
                    version TEXT DEFAULT '',
                    payload_json TEXT NOT NULL,
                    fetched_at REAL NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            # Phase 4.7 GAP-08: Idempotent offline OSV / GitHub Advisory Database table inside existing cve_cache.db
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS osv_advisories (
                    ghsa_id TEXT PRIMARY KEY,
                    cve_id TEXT DEFAULT '',
                    ecosystem TEXT DEFAULT '',
                    package_name TEXT NOT NULL,
                    affected_ranges_json TEXT NOT NULL,
                    fixed_versions_json TEXT NOT NULL,
                    cwe_ids_json TEXT NOT NULL,
                    cvss_score REAL,
                    cvss_vector TEXT DEFAULT '',
                    severity TEXT DEFAULT 'MEDIUM',
                    summary TEXT NOT NULL,
                    references_json TEXT NOT NULL,
                    source_repository TEXT NOT NULL,
                    source_license TEXT NOT NULL,
                    attribution TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    last_updated TEXT NOT NULL,
                    imported_at TEXT NOT NULL
                )
                """
            )
            con.execute("CREATE INDEX IF NOT EXISTS idx_osv_pkg ON osv_advisories(package_name, ecosystem)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_osv_cve ON osv_advisories(cve_id)")
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_meta (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                )
                """
            )
            con.execute("INSERT OR REPLACE INTO schema_meta (k, v) VALUES ('schema_version', '4.7-osv-v1')")
            con.commit()
        finally:
            con.close()

    def ingest_osv_advisories(self, records: list[dict[str, Any]]) -> dict[str, Any]:
        """Idempotently ingest OSV-format GitHub Advisory Database records into local cve_cache.db."""
        import hashlib as _hl

        inserted = 0
        updated = 0
        unchanged = 0
        now_iso = _utc_now()
        con = sqlite3.connect(str(self.cache_db), timeout=5.0)
        try:
            for rec in (records or []):
                if not isinstance(rec, dict):
                    continue
                ghsa_id = str(rec.get("ghsa_id") or rec.get("id") or "").strip()
                pkg = str(rec.get("package_name") or "").strip().lower()
                if not ghsa_id or not pkg:
                    continue
                cve_id = str(rec.get("cve_id") or "").strip()
                if not cve_id:
                    for al in (rec.get("aliases") or []):
                        if str(al).upper().startswith("CVE-"):
                            cve_id = str(al).upper()
                            break
                eco = str(rec.get("ecosystem") or "").strip()
                ranges = list(rec.get("affected_version_ranges") or [])
                fixed = list(rec.get("fixed_versions") or [])
                cwes = list(rec.get("cwe_ids") or [])
                refs = list(rec.get("references") or [])
                summary = str(rec.get("summary") or "").strip()[:1000]
                sev = str(rec.get("severity") or "MEDIUM").upper()
                cvss_v = str(rec.get("cvss_vector") or "")
                cvss_s = rec.get("cvss_score")
                src_repo = str(rec.get("source_repository") or "https://github.com/github/advisory-database")
                src_lic = str(rec.get("source_license") or "CC-BY-4.0")
                attr = str(rec.get("attribution") or "GitHub Advisory Database (CC-BY-4.0)")
                last_upd = str(rec.get("last_updated") or rec.get("modified") or now_iso)
                chash = _hl.sha256(json.dumps({
                    "ghsa_id": ghsa_id, "cve_id": cve_id, "pkg": pkg, "eco": eco,
                    "ranges": ranges, "fixed": fixed, "cwes": cwes, "summary": summary,
                }, sort_keys=True).encode("utf-8")).hexdigest()

                prev = con.execute("SELECT content_hash FROM osv_advisories WHERE ghsa_id=?", (ghsa_id,)).fetchone()
                if prev and prev[0] == chash:
                    unchanged += 1
                    continue
                con.execute(
                    """
                    INSERT OR REPLACE INTO osv_advisories (
                        ghsa_id, cve_id, ecosystem, package_name, affected_ranges_json,
                        fixed_versions_json, cwe_ids_json, cvss_score, cvss_vector, severity,
                        summary, references_json, source_repository, source_license, attribution,
                        content_hash, last_updated, imported_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ghsa_id, cve_id, eco, pkg, json.dumps(ranges), json.dumps(fixed),
                        json.dumps(cwes), cvss_s, cvss_v, sev, summary, json.dumps(refs),
                        src_repo, src_lic, attr, chash, last_upd, now_iso,
                    ),
                )
                if prev:
                    updated += 1
                else:
                    inserted += 1
            con.commit()
            total = con.execute("SELECT COUNT(*) FROM osv_advisories").fetchone()[0]
        finally:
            con.close()
        return {"inserted": inserted, "updated": updated, "unchanged": unchanged, "total_osv_advisories": total}

    def query_offline_osv(self, product: str, version: str = "", ecosystem: str = "", limit: int = 8) -> list[dict[str, Any]]:
        """Query local offline OSV advisories with strict provenance and version-range data."""
        prod_low = str(product or "").strip().lower()
        if not prod_low:
            return []
        con = sqlite3.connect(str(self.cache_db), timeout=5.0)
        con.row_factory = sqlite3.Row
        try:
            if ecosystem:
                rows = con.execute(
                    "SELECT * FROM osv_advisories WHERE lower(package_name)=? AND lower(ecosystem)=? LIMIT ?",
                    (prod_low, ecosystem.lower().strip(), max(1, limit * 2)),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT * FROM osv_advisories WHERE lower(package_name)=? OR lower(package_name) LIKE ? LIMIT ?",
                    (prod_low, f"%{prod_low}%", max(1, limit * 2)),
                ).fetchall()
        finally:
            con.close()
        out: list[dict[str, Any]] = []
        ver_str = str(version or "").strip()
        for r in rows:
            d = dict(r)
            ranges = json.loads(d["affected_ranges_json"] or "[]")
            if ver_str and ranges:
                matched_any = False
                for rg in ranges:
                    if isinstance(rg, dict) and version_in_range(
                        ver_str,
                        version_start_including=str(rg.get("versionStartIncluding") or ""),
                        version_start_excluding=str(rg.get("versionStartExcluding") or ""),
                        version_end_including=str(rg.get("versionEndIncluding") or ""),
                        version_end_excluding=str(rg.get("versionEndExcluding") or ""),
                    ):
                        matched_any = True
                        break
                if not matched_any:
                    continue
            out.append({
                "id": d["cve_id"] or d["ghsa_id"],
                "ghsa_id": d["ghsa_id"],
                "cve_id": d["cve_id"],
                "source": "github_advisory_osv_offline",
                "ecosystem": d["ecosystem"],
                "package_name": d["package_name"],
                "severity": d["severity"],
                "cvss_score": d["cvss_score"],
                "cvss_vector": d["cvss_vector"],
                "cwe_ids": json.loads(d["cwe_ids_json"] or "[]"),
                "affected_version_ranges": ranges,
                "fixed_versions": json.loads(d["fixed_versions_json"] or "[]"),
                "summary": d["summary"],
                "references": json.loads(d["references_json"] or "[]"),
                "source_repository": d["source_repository"],
                "source_license": d["source_license"],
                "attribution": d["attribution"],
                "content_hash": d["content_hash"],
                "last_updated": d["last_updated"],
            })
        return out[:limit]

    def _get_cached(self, cache_key: str) -> dict[str, Any] | None:
        con = sqlite3.connect(str(self.cache_db), timeout=5.0)
        try:
            row = con.execute(
                "SELECT payload_json, fetched_at FROM cve_advisory_cache WHERE cache_key=?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            payload_s, fetched_at = row
            if (time.time() - float(fetched_at or 0.0)) > self.ttl_sec and not self.offline_mode:
                return None
            return json.loads(payload_s)
        except Exception:
            return None
        finally:
            con.close()

    def seed_cache(self, *, source: str, product: str, version: str, items: list[dict[str, Any]]) -> None:
        """Store verified advisory records in local SQLite cache (for offline/deterministic use)."""
        ck = f"{source}:{product.lower().strip()}:{version.strip()}"
        payload = {"source": source, "product": product, "version": version, "items": items, "cached_at": _utc_now()}
        con = sqlite3.connect(str(self.cache_db), timeout=5.0)
        try:
            con.execute(
                """
                INSERT OR REPLACE INTO cve_advisory_cache
                    (cache_key, source, product, version, payload_json, fetched_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ck, source, product.lower().strip(), version.strip(), json.dumps(payload), time.time(), _utc_now()),
            )
            con.commit()
        finally:
            con.close()

    def _http_get_json(self, url: str, headers: dict[str, str] | None = None) -> tuple[int, Any, str]:
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "STRIX-CVE-Intel/2.0", **(headers or {})},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return int(resp.status), json.loads(resp.read(262144).decode("utf-8", errors="ignore")), ""
        except urllib.error.HTTPError as he:
            return int(he.code), None, f"http_error_{he.code}"
        except Exception as exc:
            return 0, None, str(exc)

    def _fetch_nvd(self, product: str, version: str = "", limit: int = 8) -> tuple[list[dict[str, Any]], str]:
        global _LAST_NVD_CALL
        with _RL_LOCK:
            min_gap = 0.7 if self.nvd_api_key else 6.0
            elapsed = time.monotonic() - _LAST_NVD_CALL
            if _LAST_NVD_CALL > 0 and elapsed < min_gap:
                time.sleep(min(min_gap - elapsed, 2.0))
            _LAST_NVD_CALL = time.monotonic()

        kw = f"{product} {version}".strip() if version else product.strip()
        qs = urllib.parse.urlencode({"keywordSearch": kw, "resultsPerPage": max(1, min(limit, 20))})
        hdrs = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
        st, data, err = self._http_get_json(f"{NVD_API_URL}?{qs}", headers=hdrs)
        if st != 200 or not isinstance(data, dict):
            return [], err or f"nvd_http_{st}"

        out: list[dict[str, Any]] = []
        for wrap in (data.get("vulnerabilities") or [])[:limit]:
            cve = (wrap or {}).get("cve") or {}
            cve_id = str(cve.get("id") or "")
            if not cve_id:
                continue
            metrics = cve.get("metrics") or {}
            cvss_score = None
            cvss_ver = ""
            for mk, mver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
                arr = metrics.get(mk) or []
                if arr and isinstance(arr[0], dict):
                    cd = arr[0].get("cvssData") or {}
                    cvss_score = cd.get("baseScore")
                    cvss_ver = str(cd.get("version") or mver)
                    break
            cwes: list[str] = []
            for w in (cve.get("weaknesses") or []):
                for d in (w.get("description") or []):
                    val = str(d.get("value") or "")
                    if val.startswith("CWE-"):
                        cwes.append(val)
            refs = [str(r.get("url") or "") for r in (cve.get("references") or [])[:6] if r.get("url")]
            descs = [str(d.get("value") or "") for d in (cve.get("descriptions") or []) if d.get("lang") == "en"]

            # Extract declared version range from configurations if present
            v_ranges: list[dict[str, str]] = []
            for cfg in (cve.get("configurations") or []):
                for node in (cfg.get("nodes") or []):
                    for cm in (node.get("cpeMatch") or []):
                        if cm.get("vulnerable") and product.lower() in str(cm.get("criteria") or "").lower():
                            v_ranges.append({
                                "criteria": str(cm.get("criteria") or ""),
                                "versionStartIncluding": str(cm.get("versionStartIncluding") or ""),
                                "versionStartExcluding": str(cm.get("versionStartExcluding") or ""),
                                "versionEndIncluding": str(cm.get("versionEndIncluding") or ""),
                                "versionEndExcluding": str(cm.get("versionEndExcluding") or ""),
                            })

            out.append({
                "cve_id": cve_id,
                "source": "NVD_CVE_API_V2",
                "product": product,
                "affected_version_ranges": v_ranges[:5],
                "cvss_score": cvss_score,
                "cvss_version": cvss_ver,
                "cwe": sorted(set(cwes)),
                "published_date": str(cve.get("published") or ""),
                "modified_date": str(cve.get("lastModified") or ""),
                "summary": (descs[0] if descs else "")[:400],
                "references": refs,
            })
        return out, ""

    def _fetch_ghsa(self, product: str, limit: int = 6) -> tuple[list[dict[str, Any]], str]:
        qs = urllib.parse.urlencode({"affects": product.strip(), "per_page": max(1, min(limit, 15))})
        hdrs = {"Authorization": f"Bearer {self.github_token}"} if self.github_token else {}
        st, data, err = self._http_get_json(f"{GHSA_API_URL}?{qs}", headers=hdrs)
        if st != 200 or not isinstance(data, list):
            return [], err or f"ghsa_http_{st}"
        out: list[dict[str, Any]] = []
        for adv in data[:limit]:
            if not isinstance(adv, dict):
                continue
            v_ranges = []
            for v in (adv.get("vulnerabilities") or []):
                vr = str(v.get("vulnerable_version_range") or "")
                if vr:
                    v_ranges.append({"vulnerable_version_range": vr, "patched": str(v.get("first_patched_version") or "")})
            out.append({
                "cve_id": str(adv.get("cve_id") or adv.get("ghsa_id") or ""),
                "ghsa_id": str(adv.get("ghsa_id") or ""),
                "source": "GITHUB_SECURITY_ADVISORIES",
                "product": product,
                "affected_version_ranges": v_ranges[:5],
                "cvss_score": (adv.get("cvss") or {}).get("score"),
                "cvss_version": "3.1",
                "cwe": [str(c.get("cwe_id") or "") for c in (adv.get("cwes") or []) if c.get("cwe_id")],
                "published_date": str(adv.get("published_at") or ""),
                "modified_date": str(adv.get("updated_at") or ""),
                "summary": str(adv.get("summary") or "")[:400],
                "references": [str(adv.get("html_url") or "")] if adv.get("html_url") else [],
            })
        return out, ""

    def lookup_advisories(
        self,
        product: str,
        version: str = "",
        *,
        ecosystem: str = "",
        include_ghsa: bool = True,
        limit: int = 8,
    ) -> dict[str, Any]:
        """
        Look up read-only CVE/GHSA advisories for a detected product & version.
        Always validates version ranges and NEVER marks the target as confirmed vulnerable
        purely from version banner correlation.
        """
        prod = str(product or "").strip()
        ver = str(version or "").strip()
        eco = str(ecosystem or "").strip()
        if not prod:
            return {"error": "product_required", "advisories": [], "confirmed_vulnerability": False}

        all_items: list[dict[str, Any]] = []
        errors: list[str] = []
        cache_hits: list[str] = []

        # Phase 4.7 GAP-08: Query local offline OSV advisory database FIRST (deterministic, 0 HTTP calls!)
        offline_osv = self.query_offline_osv(prod, ver, ecosystem=eco, limit=limit)
        if offline_osv:
            cache_hits.append("osv_offline_db")
            all_items.extend(offline_osv)

        for src_name in (("nvd", "ghsa") if include_ghsa else ("nvd",)):
            ck = f"{src_name}:{prod.lower()}:{ver}"
            cached = self._get_cached(ck)
            if cached is not None:
                cache_hits.append(src_name)
                all_items.extend(cached.get("items") or [])
                continue
            if self.offline_mode:
                if not offline_osv:
                    errors.append(f"{src_name}:offline_cache_miss")
                continue
            if src_name == "nvd":
                items, err = self._fetch_nvd(prod, ver, limit=limit)
            else:
                items, err = self._fetch_ghsa(prod, limit=limit)
            if err:
                errors.append(f"{src_name}:{err}")
            else:
                self.seed_cache(source=src_name, product=prod, version=ver, items=items)
                all_items.extend(items)

        # Correlate detected version strictly against declared version ranges
        correlated: list[dict[str, Any]] = []
        for item in all_items[: max(1, limit * 2)]:
            rec = dict(item)
            ranges = rec.get("affected_version_ranges") or []
            matched_range = False
            if ver and ranges:
                for rg in ranges:
                    if not isinstance(rg, dict):
                        continue
                    if version_in_range(
                        ver,
                        version_start_including=str(rg.get("versionStartIncluding") or ""),
                        version_start_excluding=str(rg.get("versionStartExcluding") or ""),
                        version_end_including=str(rg.get("versionEndIncluding") or ""),
                        version_end_excluding=str(rg.get("versionEndExcluding") or ""),
                    ):
                        matched_range = True
                        break
                    # Handle GHSA style "< 4.17.21" or ">= 1.0.0, < 2.0.0"
                    vr_str = str(rg.get("vulnerable_version_range") or "")
                    if vr_str:
                        ok_parts = True
                        saw_cond = False
                        for part in vr_str.split(","):
                            m = re.match(r"\s*(<=|>=|<|>|=)\s*([0-9][0-9A-Za-z._-]*)", part)
                            if not m:
                                continue
                            saw_cond = True
                            op, bound = m.group(1), m.group(2)
                            c = _cmp_ver(ver, bound)
                            if (op == "<" and not c < 0) or (op == "<=" and not c <= 0) or (op == ">" and not c > 0) or (op == ">=" and not c >= 0) or (op == "=" and c != 0):
                                ok_parts = False
                                break
                        if saw_cond and ok_parts:
                            matched_range = True
                            break
            rec["version_range_matched"] = matched_range
            rec["advisory_classification"] = (
                "ADVISORY_CORRELATED_REQUIRES_VERIFICATION" if matched_range else "ADVISORY_REFERENCE_ONLY"
            )
            rec["confirmed_vulnerability"] = False
            correlated.append(rec)

        return {
            "product": prod,
            "detected_version": ver,
            "offline_mode": self.offline_mode,
            "cache_hits": cache_hits,
            "errors": errors,
            "advisory_count": len(correlated),
            "version_matched_count": sum(1 for x in correlated if x.get("version_range_matched")),
            "confirmed_vulnerability": False,
            "evidence_policy": (
                "Advisory correlation is intelligence ONLY — NEVER a confirmed vulnerability. "
                "Require reachable code path / live behavioral verification before filing Confirmed."
            ),
            "advisories": correlated[:limit],
        }


# Authoritative research source registry (license/terms-reviewed, strictly read-only metadata)
AUTHORITATIVE_RESEARCH_SOURCES: dict[str, dict[str, str]] = {
    "NVD": {"url": "https://services.nvd.nist.gov/rest/json/cves/2.0", "license": "Public Domain (NIST/US Gov)", "mode": "read_only_api"},
    "CISA_KEV": {"url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "license": "Public Domain (CISA/US Gov)", "mode": "read_only_feed"},
    "GHSA": {"url": "https://api.github.com/advisories", "license": "CC-BY-4.0 (GitHub Advisory DB)", "mode": "read_only_api"},
    "OSV": {"url": "https://api.osv.dev/v1/query", "license": "CC-BY-4.0 (OSV.dev)", "mode": "read_only_api"},
    "MITRE_ATTACK": {"url": "https://attack.mitre.org/", "license": "Apache-2.0 / MITRE Terms", "mode": "structured_mapping"},
    "CWE": {"url": "https://cwe.mitre.org/", "license": "MITRE CWE Terms", "mode": "local_kb"},
    "OWASP_WSTG_ASVS_API_MASVS": {"url": "https://owasp.org/", "license": "CC-BY-SA-4.0 (OWASP)", "mode": "local_kb"},
}


def ingest_security_research_item(
    raw_item: dict[str, Any],
    *,
    source: str = "NVD",
    cache_db: Path = DEFAULT_CACHE_DB,
) -> dict[str, Any]:
    """
    Phase 4.4.4 Structured Security Research Ingestion Pipeline.
    Extracts provenance, affected technology/versions, root cause, CWE, MITRE tactics,
    and maps cleanly to STRIX vulnerability classes & methodologies.
    NEVER executes external code/payloads and NEVER marks a target as confirmed vulnerable.
    """
    from nexus.vulnerability_intelligence import query_vulnerability_knowledge

    src_key = str(source or raw_item.get("source") or "NVD").upper().strip()
    src_meta = AUTHORITATIVE_RESEARCH_SOURCES.get(
        src_key, {"url": str(raw_item.get("reference_url") or ""), "license": "External Advisory Reference", "mode": "read_only"}
    )
    vuln_id = str(raw_item.get("cve_id") or raw_item.get("id") or raw_item.get("ghsa_id") or "").strip()
    product = str(raw_item.get("product") or raw_item.get("affected_technology") or "").strip()
    summary = str(raw_item.get("summary") or raw_item.get("description") or "").strip()
    cwes = list(raw_item.get("cwe") or ([raw_item["cwe_id"]] if raw_item.get("cwe_id") else []))
    sig_blob = f"{vuln_id} {product} {summary} {' '.join(str(c) for c in cwes)}"
    vk = query_vulnerability_knowledge(signals=sig_blob, technologies=[product] if product else [], limit=3)

    mapped_classes = [m["vuln_class"] for m in vk.get("matches") or []]
    mapped_meths = sorted({mid for m in (vk.get("matches") or []) for mid in (m.get("recommended_methodologies") or [])})
    mapped_tactics = sorted({t for m in (vk.get("matches") or []) for t in (m.get("mitre_tactics") or [])})
    mapped_specialists = sorted({m["specialist_id"] for m in (vk.get("matches") or []) if m.get("specialist_id")})

    normalized = {
        "vuln_id": vuln_id,
        "source": src_key,
        "source_license": src_meta["license"],
        "publication_date": str(raw_item.get("published_date") or raw_item.get("dateAdded") or ""),
        "ingested_at": _utc_now(),
        "affected_technology": product,
        "affected_versions": list(raw_item.get("affected_version_ranges") or raw_item.get("affected_versions") or []),
        "root_cause": str(raw_item.get("root_cause") or (vk["matches"][0]["root_cause"] if vk.get("matches") else summary[:240])),
        "prerequisites": list(raw_item.get("prerequisites") or (vk["matches"][0]["preconditions"] if vk.get("matches") else [])),
        "related_cwe": cwes,
        "mitre_tactics": mapped_tactics,
        "mapped_vuln_classes": mapped_classes,
        "applicable_strix_methodologies": mapped_meths,
        "recommended_specialists": mapped_specialists,
        "mitigation_concepts": list(vk["matches"][0]["remediation_principles"] if vk.get("matches") else []),
        "references": list(raw_item.get("references") or ([src_meta["url"]] if src_meta.get("url") else [])),
        "non_executable_policy": True,
        "confirmed_vulnerability": False,
    }
    if product and vuln_id:
        cli = CVEIntelligenceClient(cache_db=cache_db, offline_mode=True)
        cli.seed_cache(
            source=f"research_{src_key.lower()}",
            product=product,
            version=str(raw_item.get("version") or ""),
            items=[normalized],
        )
    return normalized
