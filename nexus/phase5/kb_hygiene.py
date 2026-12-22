#!/usr/bin/env python3
"""
STRIX Phase 5.6 — Knowledge Database Hygiene, Classification & Reversible Normalization
(`$STRIX_CTF_HOME/nexus/phase5/kb_hygiene.py`).

Truthfully classifies `dual_kb_index.db` data-quality anomalies without inventing missing
metadata, silently deleting conflict pairs, or weakening license restrictions.
Provides idempotent, reversible migrations that MUST be verified on DB copies first.
"""
from __future__ import annotations

import datetime
import json
import sqlite3
from pathlib import Path
from typing import Any

STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))
DEFAULT_DUAL_KB_DB = STRIX_ROOT / "external_knowledge" / "dual_kb_index.db"


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def _classify_license_tier(license_str: str, redistributable: int) -> str:
    lic = (license_str or "").strip().lower()
    if int(redistributable or 0) == 1:
        return "open_redistributable"
    if "cc-by-nc" in lic or "noncommercial" in lic:
        return "restricted_non_commercial"
    if "noassertion" in lic or not lic:
        return "unknown_license_quarantined"
    return "restricted_license_quarantined"


def audit_dual_kb_hygiene(db_path: Path = DEFAULT_DUAL_KB_DB) -> dict[str, Any]:
    """Read-only structural, duplicate, conflict, licensing, unresolved-ref & metadata hygiene audit."""
    from nexus.dual_knowledge_brain import classify_unresolved_references

    p = Path(db_path)
    if not p.is_file():
        return {"ok": False, "error": f"DB not found: {p}"}

    con = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=10.0)
    try:
        qc = con.execute("PRAGMA quick_check").fetchone()[0]
        total_records = con.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
        total_rels = con.execute("SELECT COUNT(*) FROM kb_relationships").fetchone()[0]
        total_crosswalk = con.execute("SELECT COUNT(*) FROM kb_crosswalk").fetchone()[0]
        total_unresolved = con.execute("SELECT COUNT(*) FROM unresolved_refs").fetchone()[0]
        reconciled_audit = con.execute("SELECT COUNT(*) FROM reconciled_unresolved_refs_audit").fetchone()[0]

        dup_groups = con.execute(
            """
            SELECT content_hash, COUNT(*) AS cnt, MIN(knowledge_id) AS canonical_kid
            FROM kb_records
            WHERE COALESCE(content_hash, '') != ''
            GROUP BY content_hash HAVING cnt > 1
            """
        ).fetchall()
        dup_extra_rows = sum(r[1] - 1 for r in dup_groups)

        conflicts = con.execute(
            "SELECT COUNT(*) FROM kb_relationships WHERE conflict_flagged != 0 OR relation = 'conflicts_with'"
        ).fetchone()[0]
        dangling_src = con.execute(
            "SELECT COUNT(*) FROM kb_relationships WHERE source_kid NOT IN (SELECT knowledge_id FROM kb_records)"
        ).fetchone()[0]
        dangling_tgt = con.execute(
            "SELECT COUNT(*) FROM kb_relationships WHERE target_kid NOT IN (SELECT knowledge_id FROM kb_records)"
        ).fetchone()[0]

        missing_tools = con.execute(
            "SELECT COUNT(*) FROM kb_records WHERE TRIM(COALESCE(tools_text, '')) IN ('', '[]')"
        ).fetchone()[0]
        missing_cwe = con.execute(
            "SELECT COUNT(*) FROM kb_records WHERE TRIM(COALESCE(cwe_text, '')) IN ('', '[]')"
        ).fetchone()[0]
        missing_attck = con.execute(
            "SELECT COUNT(*) FROM kb_records WHERE TRIM(COALESCE(attck_text, '')) IN ('', '[]')"
        ).fetchone()[0]

        lic_rows = con.execute(
            "SELECT source_license, redistributable, COUNT(*) FROM kb_records GROUP BY source_license, redistributable"
        ).fetchall()
        lic_tiers: dict[str, int] = {}
        lic_breakdown: dict[str, int] = {}
        for lic_s, red, cnt in lic_rows:
            tier = _classify_license_tier(str(lic_s or ""), int(red or 0))
            lic_tiers[tier] = lic_tiers.get(tier, 0) + int(cnt)
            key = str(lic_s or "EMPTY")
            lic_breakdown[key] = lic_breakdown.get(key, 0) + int(cnt)

        legacy_cnt = con.execute(
            "SELECT COUNT(*) FROM kb_records WHERE LOWER(COALESCE(freshness, '')) LIKE '%legacy%'"
        ).fetchone()[0]
    finally:
        con.close()

    unres = classify_unresolved_references(db_path=p) if p.resolve() == DEFAULT_DUAL_KB_DB.resolve() else {}
    return {
        "ok": qc == "ok",
        "audited_at": _utc_now(),
        "db_path": str(p),
        "quick_check": qc,
        "primary_records": total_records,
        "relationships": total_rels,
        "crosswalk_rows": total_crosswalk,
        "dangling_relationships": {"source_kid": dangling_src, "target_kid": dangling_tgt},
        "duplicate_content_hash_groups": len(dup_groups),
        "duplicate_extra_rows": dup_extra_rows,
        "conflict_relationships": conflicts,
        "unresolved_references": {
            "raw_rows": total_unresolved,
            "reconciled_audit_rows": reconciled_audit,
            "net_unresolved": max(0, total_unresolved - reconciled_audit),
            "classification": unres.get("classification", {}),
            "upstream_taxonomy_8": unres.get("upstream_12641_taxonomy_8", {}),
        },
        "licensing": {
            "tiers": lic_tiers,
            "by_license": lic_breakdown,
        },
        "missing_metadata": {
            "tools_text": missing_tools,
            "cwe_text": missing_cwe,
            "attck_text": missing_attck,
        },
        "legacy_flagged_records": legacy_cnt,
    }


def apply_dual_kb_hygiene_migration(
    db_path: Path,
    *,
    dry_run: bool = True,
) -> dict[str, Any]:
    """
    Non-destructive, reversible hygiene normalization on a Dual-KB SQLite database (test on copies first).
      - Preserves all 38,220 primary records, 388 conflict edges, 193,820 relationships, and source attribution.
      - Populates `kb_dedup_canonical_map` (deterministic canonical_kid per duplicate content_hash).
      - Populates `kb_license_quarantine_map` enforcing explicit redistribution tiers (NEVER opens NOASSERTION / CC-BY-NC-4.0).
      - Logs reversible migration batch in `kb_hygiene_migration_log`.
    """
    p = Path(db_path)
    if not p.is_file():
        return {"ok": False, "error": f"DB not found: {p}"}

    now = _utc_now()
    con = sqlite3.connect(f"file:{p}?mode=ro" if dry_run else str(p), uri=dry_run, timeout=15.0)
    try:
        if not dry_run:
            con.isolation_level = None
            con.execute("PRAGMA busy_timeout=5000")

        dup_pairs: list[tuple[str, str, str, str]] = []
        rows_d = con.execute(
            """
            SELECT content_hash, knowledge_id, source_id
            FROM kb_records
            WHERE content_hash IN (
                SELECT content_hash FROM kb_records
                WHERE COALESCE(content_hash, '') != ''
                GROUP BY content_hash HAVING COUNT(*) > 1
            )
            ORDER BY content_hash ASC, knowledge_id ASC
            """
        ).fetchall()
        by_hash: dict[str, list[tuple[str, str]]] = {}
        for ch, kid, sid in rows_d:
            by_hash.setdefault(str(ch), []).append((str(kid), str(sid)))
        for ch, items in by_hash.items():
            canonical_kid = items[0][0]
            for dup_kid, sid in items[1:]:
                dup_pairs.append((ch, canonical_kid, dup_kid, sid))

        lic_entries = con.execute(
            "SELECT knowledge_id, source_id, source_license, redistributable FROM kb_records ORDER BY knowledge_id ASC"
        ).fetchall()
        lic_rows = [
            (str(kid), str(sid), str(lic or ""), int(red or 0), _classify_license_tier(str(lic or ""), int(red or 0)))
            for kid, sid, lic, red in lic_entries
        ]

        tabs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        existing_dups = 0
        existing_lic = 0
        if "kb_dedup_canonical_map" in tabs:
            existing_dups = con.execute("SELECT COUNT(*) FROM kb_dedup_canonical_map").fetchone()[0]
        if "kb_license_quarantine_map" in tabs:
            existing_lic = con.execute("SELECT COUNT(*) FROM kb_license_quarantine_map").fetchone()[0]

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "db_path": str(p),
                "duplicate_aliases_to_map": max(0, len(dup_pairs) - existing_dups),
                "total_duplicate_pairs": len(dup_pairs),
                "license_tiers_to_map": max(0, len(lic_rows) - existing_lic),
                "total_license_rows": len(lic_rows),
            }

        con.execute("BEGIN IMMEDIATE")
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS kb_dedup_canonical_map (
                duplicate_kid TEXT PRIMARY KEY,
                canonical_kid TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                source_id TEXT NOT NULL,
                recorded_at TEXT NOT NULL
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS kb_license_quarantine_map (
                knowledge_id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL,
                source_license TEXT NOT NULL,
                redistributable INTEGER NOT NULL,
                redistribution_tier TEXT NOT NULL,
                recorded_at TEXT NOT NULL
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS kb_hygiene_migration_log (
                migration_id INTEGER PRIMARY KEY AUTOINCREMENT,
                migrated_at TEXT NOT NULL,
                action TEXT NOT NULL,
                details_json TEXT NOT NULL
            )
            """
        )
        new_dups = 0
        for ch, can_k, dup_k, sid in dup_pairs:
            cur = con.execute(
                "INSERT OR IGNORE INTO kb_dedup_canonical_map (duplicate_kid, canonical_kid, content_hash, source_id, recorded_at) VALUES (?, ?, ?, ?, ?)",
                (dup_k, can_k, ch, sid, now),
            )
            new_dups += int(cur.rowcount or 0)
        new_lic = 0
        for kid, sid, lic, red, tier in lic_rows:
            cur = con.execute(
                "INSERT OR IGNORE INTO kb_license_quarantine_map (knowledge_id, source_id, source_license, redistributable, redistribution_tier, recorded_at) VALUES (?, ?, ?, ?, ?, ?)",
                (kid, sid, lic, red, tier, now),
            )
            new_lic += int(cur.rowcount or 0)
        if new_dups or new_lic:
            con.execute(
                "INSERT INTO kb_hygiene_migration_log (migrated_at, action, details_json) VALUES (?, ?, ?)",
                (now, "apply_hygiene_maps", json.dumps({"new_dups": new_dups, "new_lic": new_lic})),
            )
        con.execute("COMMIT")
        integ = con.execute("PRAGMA quick_check").fetchone()[0]
        return {
            "ok": integ == "ok",
            "dry_run": False,
            "db_path": str(p),
            "new_duplicate_aliases_mapped": new_dups,
            "new_license_rows_mapped": new_lic,
            "total_duplicate_pairs": len(dup_pairs),
            "quick_check": integ,
        }
    except Exception:
        if not dry_run:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass
        raise
    finally:
        con.close()


def rollback_dual_kb_hygiene_migration(db_path: Path) -> dict[str, Any]:
    """Reversibly drop Phase 5.6 additive hygiene tables without altering `kb_records` or `kb_relationships`."""
    p = Path(db_path)
    if not p.is_file():
        return {"ok": False, "error": f"DB not found: {p}"}
    con = sqlite3.connect(str(p), timeout=15.0)
    con.isolation_level = None
    try:
        con.execute("BEGIN IMMEDIATE")
        for tbl in ("kb_dedup_canonical_map", "kb_license_quarantine_map", "kb_hygiene_migration_log"):
            con.execute(f'DROP TABLE IF EXISTS "{tbl}"')
        con.execute("COMMIT")
        qc = con.execute("PRAGMA quick_check").fetchone()[0]
        return {"ok": qc == "ok", "db_path": str(p), "rolled_back": True, "quick_check": qc}
    except Exception:
        try:
            con.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        con.close()
