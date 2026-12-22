#!/usr/bin/env python3
"""
STRIX Phase 5.5 — Best 200 Cybersecurity GitHub Repositories Registry, Installer & FTS5 Engine.
Path: $STRIX_CTF_HOME/nexus/github_repos_200.py

Provides an audited, deduplicated catalog of 200 top-tier cybersecurity GitHub repositories
across 12 security engineering domains, complete with:
  - Live upstream HEAD commit SHA verification (`git ls-remote <url> HEAD`, non-interactive).
  - Automatic detection of existing local clones across `.strix/` (avoids duplicate disk waste).
  - Installed host CLI binary & Python package correlation.
  - Bidirectional mapping to STRIX 62 specialists, Extended 200 Methodologies (`EXTM-*`),
    Extended 200 TTPs (`TTP-EXT-*`), and 20 Ecosystem MCP tools (`strix_eco_*`).
  - Read-only SQLite FTS5 index at `$STRIX_CTF_HOME/external_knowledge/github_repos_200.db`
    and manifest JSON at `$STRIX_CTF_HOME/skill-registry/best_200_github_repos.json`.
"""
from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
REPO_DB_PATH = STRIX_HOME / "external_knowledge" / "github_repos_200.db"
REPO_MANIFEST_JSON = STRIX_HOME / "skill-registry" / "best_200_github_repos.json"
CLONE_BASE_DIR = STRIX_HOME / "github_security_repos"

_LOCAL_BIN = Path.home() / ".local" / "bin"
_VENV_BIN = STRIX_HOME / "tools-venv" / "bin"

DOMAIN_MAPPINGS: dict[str, dict[str, Any]] = {
    "appsec_dast_api": {
        "specialists": ["AG-04", "AG-06", "AG-08", "AG-11", "AG-12"],
        "ext_methods": ["EXTM-001", "EXTM-009", "EXTM-041", "EXTM-051"],
        "ext_ttps": ["TTP-EXT-001", "TTP-EXT-009", "TTP-EXT-041", "TTP-EXT-051"],
        "mcp_tools": ["strix_eco_nuclei_passive_check", "strix_eco_httpx_fingerprint", "strix_eco_katana_crawl", "strix_eco_jwt_security_audit"],
        "safety_classification": "authorized_scope_required",
    },
    "sast_code_rules": {
        "specialists": ["AG-11", "AG-15", "AG-16"],
        "ext_methods": ["EXTM-161", "EXTM-162", "EXTM-012", "EXTM-015"],
        "ext_ttps": ["TTP-EXT-161", "TTP-EXT-162", "TTP-EXT-012", "TTP-EXT-015"],
        "mcp_tools": ["strix_eco_semgrep_scan", "strix_eco_bandit_sast", "strix_eco_sarif_correlate"],
        "safety_classification": "offline_static",
    },
    "secrets_supply_chain": {
        "specialists": ["AG-10-B", "AG-10-C", "AG-14", "AG-16"],
        "ext_methods": ["EXTM-113", "EXTM-116", "EXTM-119", "EXTM-120"],
        "ext_ttps": ["TTP-EXT-113", "TTP-EXT-116", "TTP-EXT-119", "TTP-EXT-120"],
        "mcp_tools": ["strix_eco_gitleaks_audit", "strix_eco_trufflehog_audit", "strix_eco_osv_sca_scan", "strix_eco_trivy_vuln_scan"],
        "safety_classification": "offline_static",
    },
    "cloud_k8s_iac": {
        "specialists": ["AG-10", "AG-10-A", "AG-08-B", "AG-13"],
        "ext_methods": ["EXTM-077", "EXTM-095", "EXTM-097", "EXTM-101"],
        "ext_ttps": ["TTP-EXT-077", "TTP-EXT-095", "TTP-EXT-097", "TTP-EXT-101"],
        "mcp_tools": ["strix_eco_checkov_iac_scan", "strix_eco_hadolint_dockerfile", "strix_eco_kubesec_manifest", "strix_eco_trivy_vuln_scan"],
        "safety_classification": "offline_static",
    },
    "recon_osint": {
        "specialists": ["AG-02", "AG-02-A", "AG-02-B", "AG-02-D", "AG-03-A"],
        "ext_methods": ["EXTM-091", "EXTM-136", "EXTM-142", "EXTM-143"],
        "ext_ttps": ["TTP-EXT-091", "TTP-EXT-136", "TTP-EXT-142", "TTP-EXT-143"],
        "mcp_tools": ["strix_eco_subfinder_passive", "strix_eco_dnsx_resolve", "strix_eco_httpx_fingerprint", "strix_eco_nmap_service_check", "strix_eco_katana_crawl"],
        "safety_classification": "authorized_scope_required",
    },
    "ad_redteam_ref": {
        "specialists": ["AG-03", "AG-07", "AG-08-B", "AG-13"],
        "ext_methods": ["EXTM-129", "EXTM-130", "EXTM-131", "EXTM-135"],
        "ext_ttps": ["TTP-EXT-129", "TTP-EXT-130", "TTP-EXT-131", "TTP-EXT-135"],
        "mcp_tools": ["strix_eco_knowledge_navigator", "strix_eco_nmap_service_check"],
        "safety_classification": "advisory_or_lab_only",
    },
    "dfir_detection_blueteam": {
        "specialists": ["AG-14", "AG-15", "AG-16"],
        "ext_methods": ["EXTM-181", "EXTM-182", "EXTM-186", "EXTM-198"],
        "ext_ttps": ["TTP-EXT-181", "TTP-EXT-182", "TTP-EXT-186", "TTP-EXT-198"],
        "mcp_tools": ["strix_eco_sarif_correlate", "strix_eco_knowledge_navigator"],
        "safety_classification": "offline_static",
    },
    "binary_re_firmware": {
        "specialists": ["AG-10-C", "AG-11", "AG-14", "AG-15"],
        "ext_methods": ["EXTM-171", "EXTM-172", "EXTM-173", "EXTM-177"],
        "ext_ttps": ["TTP-EXT-171", "TTP-EXT-172", "TTP-EXT-173", "TTP-EXT-177"],
        "mcp_tools": ["strix_eco_knowledge_navigator", "strix_eco_gitleaks_audit"],
        "safety_classification": "offline_static",
    },
    "mobile_masvs": {
        "specialists": ["AG-04", "AG-05", "AG-05-C", "AG-10-C", "AG-12"],
        "ext_methods": ["EXTM-145", "EXTM-149", "EXTM-151", "EXTM-155"],
        "ext_ttps": ["TTP-EXT-145", "TTP-EXT-149", "TTP-EXT-151", "TTP-EXT-155"],
        "mcp_tools": ["strix_eco_mobile_masvs_inspect", "strix_eco_semgrep_scan", "strix_eco_gitleaks_audit"],
        "safety_classification": "offline_static",
    },
    "ai_llm_mcp_sec": {
        "specialists": ["AG-01", "AG-08-C", "AG-11", "AG-15"],
        "ext_methods": ["EXTM-059", "EXTM-064", "EXTM-069", "EXTM-070", "EXTM-128"],
        "ext_ttps": ["TTP-EXT-059", "TTP-EXT-064", "TTP-EXT-069", "TTP-EXT-070", "TTP-EXT-128"],
        "mcp_tools": ["strix_eco_mcp_security_audit", "strix_eco_semgrep_scan", "strix_eco_bandit_sast"],
        "safety_classification": "offline_static",
    },
    "bugbounty_skills_wordlists": {
        "specialists": ["AG-02", "AG-04", "AG-06", "AG-11", "AG-12"],
        "ext_methods": ["EXTM-001", "EXTM-004", "EXTM-191", "EXTM-200"],
        "ext_ttps": ["TTP-EXT-001", "TTP-EXT-004", "TTP-EXT-191", "TTP-EXT-200"],
        "mcp_tools": ["strix_eco_knowledge_navigator", "strix_eco_sarif_correlate"],
        "safety_classification": "reference_only",
    },
    "standards_labs_benchmarks": {
        "specialists": ["AG-12", "AG-14", "AG-15", "AG-16"],
        "ext_methods": ["EXTM-190", "EXTM-192", "EXTM-199", "EXTM-200"],
        "ext_ttps": ["TTP-EXT-190", "TTP-EXT-192", "TTP-EXT-199", "TTP-EXT-200"],
        "mcp_tools": ["strix_eco_knowledge_navigator", "strix_eco_sarif_correlate"],
        "safety_classification": "lab_or_reference_only",
    },
}


def _find_bin(name: str) -> str:
    for d in (_LOCAL_BIN, _VENV_BIN, Path("/usr/local/bin"), Path("/usr/bin")):
        p = d / name
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return shutil.which(name) or ""


def _discover_local_clones() -> dict[str, str]:
    by_slug: dict[str, str] = {}
    for root, dirs, _files in os.walk(STRIX_HOME):
        # Prune backup snapshots, virtualenvs, and .git internals
        dirs[:] = [
            d for d in sorted(dirs)
            if not d.startswith("backup-") and d not in ("tools-venv", "mobile-tools-venv", ".venv", "venv", "vendor", "__pycache__", "node_modules")
        ]
        if ".git" in dirs:
            rdir = Path(root)
            dirs.remove(".git")
            try:
                u = subprocess.check_output(
                    ["git", "-C", str(rdir), "config", "--get", "remote.origin.url"],
                    text=True,
                    timeout=2,
                ).strip()
                m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(?:\.git)?$", u, re.I)
                if m:
                    by_slug.setdefault(m.group(1).lower(), str(rdir))
            except Exception:
                pass
    return by_slug


def _probe_git_head(slug: str) -> tuple[bool, str]:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="echo")
    url = f"https://github.com/{slug}.git"
    try:
        r = subprocess.run(["git", "ls-remote", url, "HEAD"], capture_output=True, text=True, env=env, timeout=16, check=False)
        if r.returncode == 0 and r.stdout.strip():
            sha = r.stdout.strip().splitlines()[0].split()[0][:12]
            return True, sha
        r2 = subprocess.run(["git", "ls-remote", "--heads", url], capture_output=True, text=True, env=env, timeout=16, check=False)
        if r2.returncode == 0 and r2.stdout.strip():
            lines = r2.stdout.strip().splitlines()
            m_line = next((l for l in lines if l.endswith(("\trefs/heads/main", "\trefs/heads/master"))), lines[0])
            return True, m_line.split()[0][:12]
        return False, ""
    except Exception:
        return False, ""


def build_and_verify_200_repos(
    candidate_tuples: list[tuple[str, str, str, list[str]]],
    *,
    verify_live: bool = True,
) -> dict[str, Any]:
    local_clones = _discover_local_clones()
    # Deduplicate cleanly by canonical lowercase slug and cap at exact 200
    seen: set[str] = set()
    selected: list[tuple[str, str, str, list[str]]] = []
    for slug, dom, desc, clis in candidate_tuples:
        k = slug.strip().lower()
        if k in seen:
            continue
        seen.add(k)
        selected.append((slug.strip(), dom, desc, list(clis)))
        if len(selected) == 200:
            break

    if len(selected) != 200:
        raise ValueError(f"Expected 200 unique repos, got {len(selected)}")

    head_shas: dict[str, str] = {}
    if verify_live:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = {ex.submit(_probe_git_head, s): s for s, _, _, _ in selected}
            for fut, slug in futs.items():
                ok, sha = fut.result()
                if ok:
                    head_shas[slug] = sha
        # Retry any slower giant repos with higher timeout cleanly
        retry_slugs = [s for s, _, _, _ in selected if s not in head_shas]
        if retry_slugs:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex2:
                env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="echo")
                def _retry_head(sl: str) -> tuple[str, str]:
                    url = f"https://github.com/{sl}.git"
                    for cmd in (["git", "ls-remote", url, "HEAD"], ["git", "ls-remote", "--heads", url]):
                        try:
                            rr = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=35, check=False)
                            if rr.returncode == 0 and rr.stdout.strip():
                                return sl, rr.stdout.strip().splitlines()[0].split()[0][:12]
                        except Exception:
                            pass
                    return sl, ""
                for sl, sha in ex2.map(_retry_head, retry_slugs):
                    if sha:
                        head_shas[sl] = sha

    records: list[dict[str, Any]] = []
    for idx, (slug, dom, desc, clis) in enumerate(selected, 1):
        dmap = DOMAIN_MAPPINGS[dom]
        local_path = local_clones.get(slug.lower(), "")
        cli_paths = {c: _find_bin(c) for c in clis if _find_bin(c)}
        live_sha = head_shas.get(slug, "")
        records.append({
            "repo_id": f"REPO-{idx:03d}",
            "slug": slug,
            "url": f"https://github.com/{slug}",
            "domain": dom,
            "description": desc,
            "upstream_verified": bool(live_sha),
            "head_sha": live_sha,
            "local_clone_path": local_path,
            "installed_clis": cli_paths,
            "cli_tools": clis,
            "mcp_tools": dmap["mcp_tools"],
            "specialists": dmap["specialists"],
            "ext_methodologies": dmap["ext_methods"],
            "ext_ttps": dmap["ext_ttps"],
            "safety_classification": dmap["safety_classification"],
            "advisory_only": True,
        })

    # Write SQLite FTS5 DB cleanly
    REPO_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp_db = REPO_DB_PATH.with_suffix(".db.tmp")
    if tmp_db.exists():
        tmp_db.unlink()
    con = sqlite3.connect(str(tmp_db))
    try:
        con.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE github_repos_200 (
                repo_id TEXT PRIMARY KEY,
                slug TEXT UNIQUE NOT NULL,
                url TEXT NOT NULL,
                domain TEXT NOT NULL,
                description TEXT NOT NULL,
                upstream_verified INTEGER NOT NULL,
                head_sha TEXT NOT NULL,
                local_clone_path TEXT NOT NULL,
                installed_clis_json TEXT NOT NULL,
                cli_tools_json TEXT NOT NULL,
                mcp_tools_json TEXT NOT NULL,
                specialists_json TEXT NOT NULL,
                ext_methodologies_json TEXT NOT NULL,
                ext_ttps_json TEXT NOT NULL,
                safety_classification TEXT NOT NULL
            );
            CREATE VIRTUAL TABLE github_repos_200_fts USING fts5(
                repo_id UNINDEXED, slug, domain, description, cli_tools, mcp_tools, specialists
            );
            """
        )
        for rec in records:
            con.execute(
                "INSERT INTO github_repos_200 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    rec["repo_id"], rec["slug"], rec["url"], rec["domain"], rec["description"],
                    1 if rec["upstream_verified"] else 0, rec["head_sha"], rec["local_clone_path"],
                    json.dumps(rec["installed_clis"]), json.dumps(rec["cli_tools"]),
                    json.dumps(rec["mcp_tools"]), json.dumps(rec["specialists"]),
                    json.dumps(rec["ext_methodologies"]), json.dumps(rec["ext_ttps"]),
                    rec["safety_classification"],
                ),
            )
            con.execute(
                "INSERT INTO github_repos_200_fts VALUES (?,?,?,?,?,?,?)",
                (
                    rec["repo_id"], rec["slug"], rec["domain"], rec["description"],
                    " ".join(rec["cli_tools"]), " ".join(rec["mcp_tools"]), " ".join(rec["specialists"]),
                ),
            )
        con.commit()
    finally:
        con.close()
    tmp_db.replace(REPO_DB_PATH)

    summary = {
        "total_repos": len(records),
        "upstream_verified_count": sum(1 for r in records if r["upstream_verified"]),
        "local_clones_count": sum(1 for r in records if r["local_clone_path"]),
        "with_installed_cli_count": sum(1 for r in records if r["installed_clis"]),
        "domains": len({r["domain"] for r in records}),
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    REPO_MANIFEST_JSON.parent.mkdir(parents=True, exist_ok=True)
    REPO_MANIFEST_JSON.write_text(json.dumps({"summary": summary, "repositories": records}, indent=2) + "\n", encoding="utf-8")
    return summary


def search_github_repos_200(query: str = "", *, domain: str = "", limit: int = 10) -> list[dict[str, Any]]:
    if not REPO_DB_PATH.is_file():
        return []
    lim = max(1, min(50, int(limit or 10)))
    toks = [t for t in re.findall(r"[A-Za-z0-9_.-]{2,}", query or "") if len(t) >= 2]
    con = sqlite3.connect(f"file:{REPO_DB_PATH}?mode=ro", uri=True, timeout=1.5)
    con.row_factory = sqlite3.Row
    try:
        params: list[Any] = []
        if toks:
            fq = " OR ".join('"' + t.replace('"', "") + '"' for t in toks[:8])
            sql = "SELECT r.* FROM github_repos_200_fts f JOIN github_repos_200 r ON r.repo_id = f.repo_id WHERE github_repos_200_fts MATCH ?"
            params.append(fq)
        else:
            sql = "SELECT r.* FROM github_repos_200 r WHERE 1=1"
        if domain:
            sql += " AND LOWER(r.domain) = ?"
            params.append(domain.strip().lower())
        sql += " ORDER BY r.upstream_verified DESC, r.repo_id ASC LIMIT ?"
        params.append(lim)
        rows = con.execute(sql, tuple(params)).fetchall()
        return [
            {
                "repo_id": r["repo_id"],
                "slug": r["slug"],
                "url": r["url"],
                "domain": r["domain"],
                "description": r["description"],
                "upstream_verified": bool(r["upstream_verified"]),
                "head_sha": r["head_sha"],
                "local_clone_path": r["local_clone_path"],
                "installed_clis": json.loads(r["installed_clis_json"] or "{}"),
                "mcp_tools": json.loads(r["mcp_tools_json"] or "[]"),
                "specialists": json.loads(r["specialists_json"] or "[]"),
                "ext_methodologies": json.loads(r["ext_methodologies_json"] or "[]"),
                "ext_ttps": json.loads(r["ext_ttps_json"] or "[]"),
            }
            for r in rows
        ]
    except Exception:
        return []
    finally:
        con.close()


def get_github_repos_200_summary() -> dict[str, Any]:
    if not REPO_MANIFEST_JSON.is_file():
        return {"ok": False, "total_repos": 0}
    try:
        d = json.loads(REPO_MANIFEST_JSON.read_text(encoding="utf-8", errors="ignore"))
        return {"ok": True, **(d.get("summary") or {})}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
