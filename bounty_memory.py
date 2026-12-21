#!/usr/bin/env python3
"""
PROJECT STRIX — Persistent Bug Bounty Research Memory (~/.strix/bounty_memory.py)

Stores two strictly separated layers in ~/.strix/bounty-memory/strix_bounty_memory.db:
  1. PUBLIC RESEARCH LAYER (shared learning material — never contains client data):
     - Official Bugcrowd Vulnerability Rating Taxonomy (VRT P1-P5 + CWE/CVSS mappings)
     - Curated public vulnerability patterns & high-signal endpoint heuristics
     - Common false-positive patterns & elimination checklists
     - Reporting lessons & technology-specific weakness notes
  2. ISOLATED ENGAGEMENT LAYER (strictly partitioned by program_id):
     - Per-program investigated leads, validated findings, and lessons learned
     - Client assessment data is strictly isolated per program_id and never leaked
       across engagements or mixed into public research tables.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent))
VRT_DIR = STRIX_DIR / "skill-sources" / "bugcrowd-vrt"
MEM_DIR = STRIX_DIR / "bounty-memory"
MEM_DB = MEM_DIR / "strix_bounty_memory.db"
PROGRAMS_DIR = STRIX_DIR / "bounty-programs"

PUBLIC_PATTERNS: list[dict[str, Any]] = [
    {
        "pattern_id": "pub-bola-object-swap",
        "category": "bola_idor",
        "title": "Cross-Account Object ID / Tenant Substitution (BOLA / IDOR)",
        "cwe": "CWE-639",
        "vrt_id": "broken_access_control.idor",
        "endpoint_hints": "/api/v1/users/{id}, /orders/{id}, /invoices/{id}, /files/{uuid}, /export?account_id=",
        "validation": "Compare authorized User A response against User B object ID across GET/PUT/PATCH/DELETE; verify server enforces ownership beyond authentication.",
        "common_fp": "Public profile endpoints intentionally returning non-sensitive display names or avatars.",
    },
    {
        "pattern_id": "pub-bfla-admin-verbs",
        "category": "bfla",
        "title": "Missing Function-Level Role Check on Admin/Internal Routes (BFLA)",
        "cwe": "CWE-862",
        "vrt_id": "broken_access_control.privilege_escalation",
        "endpoint_hints": "/admin/*, /internal/*, /api/v1/roles, /api/v1/export, /graphql admin mutations",
        "validation": "Replay administrative endpoint with standard authenticated user token and confirm server returns 403 rather than executing state change or returning admin records.",
        "common_fp": "SPA catch-all returning HTTP 200 HTML shell (verify JSON/state change via canary diff).",
    },
    {
        "pattern_id": "pub-jwt-oauth-flaws",
        "category": "jwt_oauth",
        "title": "JWT Signature/Claim Verification & OAuth redirect_uri/state Weaknesses",
        "cwe": "CWE-347",
        "vrt_id": "broken_authentication_and_session_management.jwt",
        "endpoint_hints": "/auth/sso-token, /oauth/authorize, /oauth/callback, /.well-known/jwks.json",
        "validation": "Verify strict alg allowlist, iss/aud/exp enforcement, subdomain replay scoping, PKCE/state validation, and exact redirect_uri matching.",
        "common_fp": "Unverified client-side JWT decoding where server actually rejects tampered tokens.",
    },
    {
        "pattern_id": "pub-js-hidden-endpoints",
        "category": "information_disclosure",
        "title": "Hidden API Routes, Source Maps & Hardcoded Configs in JS Bundles",
        "cwe": "CWE-200",
        "vrt_id": "sensitive_data_exposure.hardcoded_secrets",
        "endpoint_hints": "/static/js/*.js, *.js.map, /_next/static/chunks/*.js, /assets/index-*.js",
        "validation": "Extract routes/parameters via jsluice/strix-js-intel; verify whether discovered endpoints lack auth or expose non-public secrets (never report public Firebase/publishable keys without impact).",
        "common_fp": "Public client-side API keys (Stripe pk_live, Google Maps, Firebase web config) with no unauthorized access.",
    },
    {
        "pattern_id": "pub-business-logic-race",
        "category": "business_logic",
        "title": "Workflow State-Skipping, Negative Quantities & TOCTOU Race Conditions",
        "cwe": "CWE-362",
        "vrt_id": "application_level_dos_and_business_logic",
        "endpoint_hints": "/checkout, /coupons/redeem, /wallet/transfer, /invite/accept, /credits/claim",
        "validation": "Verify server-side state transitions, atomic DB locks/idempotency keys, and positive-amount/server-side-price invariants using controlled low-concurrency test accounts.",
        "common_fp": "Client-side validation bypassed in browser while server properly rejects invalid price/state.",
    },
    {
        "pattern_id": "pub-ssrf-webhook-boundary",
        "category": "ssrf",
        "title": "Server-Side Request Forgery on Webhooks, Import & Preview Fetchers",
        "cwe": "CWE-918",
        "vrt_id": "server_security_misconfiguration.ssrf",
        "endpoint_hints": "/webhooks, /import-url, /avatar?url=, /pdf/render, /proxy?target=",
        "validation": "Test strictly within authorized scope whether server blocks RFC1918/loopback/link-local IPs after DNS resolution and redirect following.",
        "common_fp": "Client-side browser fetch or blind DNS resolution without internal network reachability.",
    },
    {
        "pattern_id": "pub-cache-cors-misconfig",
        "category": "cors_misconfiguration",
        "title": "Credentialed Reflected CORS Origin & Web Cache Deception/Poisoning",
        "cwe": "CWE-942",
        "vrt_id": "server_security_misconfiguration.misconfigured_cors",
        "endpoint_hints": "/api/me, /profile/account.css, X-Forwarded-Host, Origin reflection",
        "validation": "Verify Access-Control-Allow-Credentials: true paired with untrusted reflected Origin on sensitive authenticated data, or unkeyed header/path confusion stored in shared CDN cache.",
        "common_fp": "Access-Control-Allow-Origin: * without credentials on public read-only endpoints.",
    },
    {
        "pattern_id": "pub-file-upload-boundary",
        "category": "file_upload",
        "title": "Unrestricted File Upload, Path Traversal & Stored SVG/HTML Rendering",
        "cwe": "CWE-434",
        "vrt_id": "unrestricted_file_upload",
        "endpoint_hints": "/upload, /attachments, /avatar, /import, multipart/form-data",
        "validation": "Verify server validates magic bytes, enforces safe Content-Disposition: attachment + separate storage origin, and rejects path traversal filenames.",
        "common_fp": "Uploaded file stored on sandboxed object storage domain with Content-Disposition: attachment and no script execution.",
    },
]


def _init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS vrt_entries (
            vrt_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            priority TEXT NOT NULL,
            cwe TEXT DEFAULT '',
            cvss_hint TEXT DEFAULT '',
            source_version TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS public_patterns (
            pattern_id TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            cwe TEXT NOT NULL,
            vrt_id TEXT DEFAULT '',
            endpoint_hints TEXT NOT NULL,
            validation TEXT NOT NULL,
            common_fp TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS program_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            program_id TEXT NOT NULL,
            finding_key TEXT NOT NULL,
            title TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            category TEXT NOT NULL,
            vrt_id TEXT DEFAULT '',
            severity TEXT NOT NULL,
            cwe TEXT DEFAULT '',
            verdict TEXT NOT NULL,
            evidence_summary TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(program_id, finding_key)
        );
        CREATE INDEX IF NOT EXISTS idx_pf_program ON program_findings(program_id);
        """
    )


def _flatten_vrt(nodes: list[dict[str, Any]], parent_id: str = "", parent_cat: str = "") -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for n in nodes:
        nid = f"{parent_id}.{n['id']}" if parent_id else n["id"]
        cat = parent_cat or n.get("name", "")
        prio = f"P{n['priority']}" if n.get("priority") is not None else "Varies"
        out.append({"vrt_id": nid, "name": n.get("name", nid), "category": cat, "priority": prio})
        if isinstance(n.get("children"), list):
            out.extend(_flatten_vrt(n["children"], nid, cat))
    return out


def _load_vrt_cwe_map() -> dict[str, str]:
    cwe_file = VRT_DIR / "mappings" / "cwe" / "cwe.json"
    out: dict[str, str] = {}
    if not cwe_file.is_file():
        return out
    try:
        data = json.loads(cwe_file.read_text(encoding="utf-8"))
        def walk(nodes: list[dict[str, Any]], prefix: str = "") -> None:
            for n in nodes:
                nid = f"{prefix}.{n['id']}" if prefix else n["id"]
                cwes = n.get("cwe") or []
                if cwes:
                    out[nid] = ", ".join(str(x) for x in cwes[:3])
                if isinstance(n.get("children"), list):
                    walk(n["children"], nid)
        walk(data.get("content", []))
    except Exception:
        pass
    return out


def sync_public_memory() -> dict[str, Any]:
    """Populate/refresh public Bugcrowd VRT taxonomy & public bug bounty patterns."""
    MEM_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(MEM_DB))
    _init_db(conn)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    vrt_count = 0
    vrt_ver = "unknown"
    vrt_json = VRT_DIR / "vulnerability-rating-taxonomy.json"
    if vrt_json.is_file():
        data = json.loads(vrt_json.read_text(encoding="utf-8"))
        vrt_ver = str(data.get("metadata", {}).get("version") or "latest")
        cwe_map = _load_vrt_cwe_map()
        rows = _flatten_vrt(data.get("content", []))
        for r in rows:
            cwe = cwe_map.get(r["vrt_id"], "")
            conn.execute(
                """INSERT OR REPLACE INTO vrt_entries(vrt_id, name, category, priority, cwe, source_version)
                   VALUES (?,?,?,?,?,?)""",
                (r["vrt_id"], r["name"], r["category"], r["priority"], cwe, vrt_ver),
            )
            vrt_count += 1

    for p in PUBLIC_PATTERNS:
        conn.execute(
            """INSERT OR REPLACE INTO public_patterns(pattern_id, category, title, cwe, vrt_id, endpoint_hints, validation, common_fp, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (p["pattern_id"], p["category"], p["title"], p["cwe"], p["vrt_id"], p["endpoint_hints"], p["validation"], p["common_fp"], now_iso),
        )

    conn.commit()
    conn.close()
    return {"vrt_entries": vrt_count, "vrt_version": vrt_ver, "public_patterns": len(PUBLIC_PATTERNS), "db_path": str(MEM_DB)}


def lookup_vrt(query: str, limit: int = 8) -> list[dict[str, Any]]:
    if not MEM_DB.is_file():
        return []
    conn = sqlite3.connect(str(MEM_DB))
    conn.row_factory = sqlite3.Row
    tokens = [t.strip() for t in re.split(r"[\s_/-]+", query.strip()) if len(t.strip()) >= 3]
    if not tokens:
        tokens = [query.strip()]
    clauses = " OR ".join("(vrt_id LIKE ? OR name LIKE ? OR category LIKE ? OR cwe LIKE ?)" for _ in tokens[:4])
    params: list[Any] = []
    for tok in tokens[:4]:
        lk = f"%{tok}%"
        params.extend([lk, lk, lk, lk])
    params.append(limit)
    rows = [
        dict(r)
        for r in conn.execute(
            f"""SELECT vrt_id, name, category, priority, cwe, source_version
               FROM vrt_entries
               WHERE {clauses}
               ORDER BY CASE WHEN priority IN ('P1','P2','P3','P4','P5') THEN 0 ELSE 1 END, priority
               LIMIT ?""",
            params,
        ).fetchall()
    ]
    conn.close()
    return rows


_SYNTHETIC_TEST_PROGRAM_PREFIXES: tuple[str, ...] = (
    "PRJ-TEST", "PRJ-P4", "PRJ-P3", "PRJ-P1", "PRJ-READY", "PRJ-MASTER",
    "PRJ-MULTIAGENT", "PRJ-BENCH", "PRJ-REC", "PRJ-SYNTH", "PRJ-DBG",
    "PRJ-EXEC", "STRIX-LOCAL-LAB", "TEST-",
)


def _is_projects_root_overridden() -> bool:
    default_root = (STRIX_DIR / "enterprise_projects").resolve()
    env_root = os.environ.get("STRIX_PROJECTS_ROOT", "").strip()
    if env_root and Path(env_root).resolve() != default_root:
        return True
    try:
        import enterprise.state as _es
        if Path(getattr(_es, "PROJECTS_ROOT", default_root)).resolve() != default_root:
            return True
    except Exception:
        pass
    return False


def _resolve_bounty_db(program_id: str = "") -> Path:
    env_db = os.environ.get("STRIX_BOUNTY_MEMORY_DB", "").strip()
    if env_db:
        return Path(env_db)
    pid_up = str(program_id or "").strip().upper()
    if (
        MEM_DB == (Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent)) / "bounty-memory" / "strix_bounty_memory.db")
        and (
            os.environ.get("STRIX_TEST_MODE", "").strip() == "1"
            or pid_up.startswith(_SYNTHETIC_TEST_PROGRAM_PREFIXES)
            or _is_projects_root_overridden()
        )
    ):
        return MEM_DIR / "strix_bounty_test_memory.db"
    return MEM_DB


def record_program_finding(
    program_id: str,
    finding_key: str,
    title: str,
    endpoint: str,
    category: str,
    vrt_id: str,
    severity: str,
    cwe: str,
    verdict: str,
    evidence_summary: str,
) -> None:
    """Store an isolated finding strictly partitioned under program_id (diverting synthetic tests away from production DB)."""
    target_db = _resolve_bounty_db(program_id)
    target_db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_db))
    _init_db(conn)
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn.execute(
        """INSERT OR REPLACE INTO program_findings(program_id, finding_key, title, endpoint, category, vrt_id, severity, cwe, verdict, evidence_summary, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (program_id, finding_key, title, endpoint, category, vrt_id, severity, cwe, verdict, evidence_summary, now_iso),
    )
    conn.commit()
    conn.close()

    # Mirror strictly inside that program's isolated folder (test-isolated when diverted)
    base_prog_dir = (MEM_DIR / "test_programs") if target_db != MEM_DB else PROGRAMS_DIR
    pdir = base_prog_dir / program_id
    pdir.mkdir(parents=True, exist_ok=True)
    all_prog = list_program_findings(program_id)
    (pdir / "isolated_memory.json").write_text(json.dumps(all_prog, indent=2), encoding="utf-8")


def list_program_findings(program_id: str) -> list[dict[str, Any]]:
    """Retrieve ONLY findings belonging to this exact program_id (strict client isolation)."""
    target_db = _resolve_bounty_db(program_id)
    if not target_db.is_file():
        return []
    conn = sqlite3.connect(str(target_db))
    conn.row_factory = sqlite3.Row
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM program_findings WHERE program_id = ? ORDER BY id DESC",
            (program_id,),
        ).fetchall()
    ]
    conn.close()
    return rows


def get_memory_stats() -> dict[str, Any]:
    if not MEM_DB.is_file():
        return {"vrt_entries": 0, "public_patterns": 0, "isolated_programs": 0, "program_findings": 0}
    conn = sqlite3.connect(str(MEM_DB))
    vrt_n = conn.execute("SELECT COUNT(*) FROM vrt_entries").fetchone()[0]
    pat_n = conn.execute("SELECT COUNT(*) FROM public_patterns").fetchone()[0]
    prog_n = conn.execute("SELECT COUNT(DISTINCT program_id) FROM program_findings").fetchone()[0]
    find_n = conn.execute("SELECT COUNT(*) FROM program_findings").fetchone()[0]
    conn.close()
    return {"vrt_entries": vrt_n, "public_patterns": pat_n, "isolated_programs": prog_n, "program_findings": find_n}


def main() -> int:
    ap = argparse.ArgumentParser(description="PROJECT STRIX Bug Bounty Research Memory CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("sync", help="Sync official Bugcrowd VRT & public patterns into memory")
    sub.add_parser("stats", help="Show memory statistics")
    pv = sub.add_parser("vrt", help="Lookup Bugcrowd VRT severity & CWE mappings")
    pv.add_argument("query")
    pv.add_argument("--limit", type=int, default=10)
    pp = sub.add_parser("program", help="List isolated findings for a specific program_id")
    pp.add_argument("program_id")

    args = ap.parse_args()
    if args.cmd == "sync":
        print(json.dumps(sync_public_memory(), indent=2))
        return 0
    if args.cmd == "stats":
        print(json.dumps(get_memory_stats(), indent=2))
        return 0
    if args.cmd == "vrt":
        print(json.dumps(lookup_vrt(args.query, args.limit), indent=2))
        return 0
    if args.cmd == "program":
        print(json.dumps(list_program_findings(args.program_id), indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
