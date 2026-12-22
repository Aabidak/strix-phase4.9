#!/usr/bin/env python3
"""
PROJECT STRIX — Offline Semgrep Community Security Rules Intelligence Engine
(`$STRIX_CTF_HOME/nexus/semgrep_rules_intelligence.py`).

Indexes the cloned `https://github.com/semgrep/semgrep-rules` repository
(`$STRIX_CTF_HOME/external_knowledge/semgrep-rules`) into an FTS5 SQLite catalog
(`$STRIX_CTF_HOME/external_knowledge/semgrep_rules_index.db`) and provides:
  - Fast FTS5 search by language, CWE, OWASP category, or keyword
  - Exact runnable local `--config` path resolution (100% offline, zero cloud uploads)
  - Bounded offline `semgrep scan --metrics=off --json` execution against authorized local code
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import sqlite3
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
SEMGREP_RULES_DIR = STRIX_HOME / "external_knowledge" / "semgrep-rules"
SEMGREP_INDEX_DB = STRIX_HOME / "external_knowledge" / "semgrep_rules_index.db"
SEMGREP_BIN = STRIX_HOME / "tools-venv" / "bin" / "semgrep"

_CWE_RE = re.compile(r"\bCWE-\d{1,4}\b", re.I)
_OWASP_RE = re.compile(r"\bA\d{2}:\d{4}\b")

# 12 Modern Cloud-Native, Container, Supply-Chain, Offline SAST & Crypto Posture Methodologies
CLOUD_AND_SAST_METHODOLOGIES: list[dict[str, Any]] = [
    {
        "id": "cloud_dockerfile_root_and_supply_chain",
        "domain": "Container & IaC Security",
        "label": "Dockerfile Privilege, Root User & Base-Image Pinning Audit",
        "cwe_ids": ["CWE-250", "CWE-829"],
        "tools": ["hadolint", "trivy", "checkov", "semgrep"],
        "rule_pack": "dockerfile/security",
        "evidence_requirements": "Dockerfile line running as root, unpinned :latest image, or curl|sh build step confirmed by hadolint/trivy/checkov.",
        "remediation": "Pin digest-locked minimal base images, drop root via non-root USER, and remove package manager caches.",
    },
    {
        "id": "cloud_k8s_privileged_pod_capabilities",
        "domain": "Kubernetes Security",
        "label": "Kubernetes Pod SecurityContext, Privileged Container & RBAC Audit",
        "cwe_ids": ["CWE-269", "CWE-250"],
        "tools": ["kubesec", "checkov", "trivy", "semgrep"],
        "rule_pack": "yaml/kubernetes/security",
        "evidence_requirements": "Manifest granting privileged:true, hostPID/hostNetwork, allowPrivilegeEscalation:true, or wildcard RBAC verbs.",
        "remediation": "Enforce runAsNonRoot:true, readOnlyRootFilesystem:true, capabilities.drop:[ALL], and least-privilege RBAC.",
    },
    {
        "id": "cloud_terraform_iam_and_public_exposure",
        "domain": "Cloud IaC Security",
        "label": "Terraform IAM Wildcards, Public Storage Buckets & Encryption Audit",
        "cwe_ids": ["CWE-284", "CWE-311"],
        "tools": ["checkov", "trivy", "semgrep"],
        "rule_pack": "terraform",
        "evidence_requirements": "Terraform HCL resource exposing public S3/GCS/SG 0.0.0.0/0 or unencrypted storage/IAM Action:*.",
        "remediation": "Enforce block_public_acls, KMS encryption at rest, narrow CIDR blocks, and least-privilege IAM policies.",
    },
    {
        "id": "supply_chain_sbom_cve_correlation",
        "domain": "Software Supply Chain",
        "label": "SPDX/CycloneDX SBOM Generation & Multi-Engine CVE Correlation",
        "cwe_ids": ["CWE-1104", "CWE-1395"],
        "tools": ["syft", "grype", "trivy", "osv-scanner"],
        "rule_pack": "generic",
        "evidence_requirements": "Syft SBOM package version correlated against Grype/Trivy/OSV-Scanner confirmed vulnerability range.",
        "remediation": "Upgrade vulnerable direct/transitive packages to fixed versions and enforce SBOM attestations in CI.",
    },
    {
        "id": "supply_chain_deep_secret_and_git_history",
        "domain": "Secret & Credential Hygiene",
        "label": "Multi-Engine Deep Secret, Private Key & Git-History Exposure Audit",
        "cwe_ids": ["CWE-798", "CWE-312"],
        "tools": ["gitleaks", "trufflehog", "detect-secrets"],
        "rule_pack": "generic/secrets/security",
        "evidence_requirements": "Redacted secret match with file path, line/commit SHA, and detector type (always run trufflehog --no-verification by default).",
        "remediation": "Revoke/rotate exposed credentials immediately, purge from git history, and enforce pre-commit secret scanning.",
    },
    {
        "id": "sast_offline_python_injection_and_deser",
        "domain": "Offline White-Box SAST",
        "label": "Python SQLi, Command Injection, SSTI & Unsafe Deserialization Audit",
        "cwe_ids": ["CWE-89", "CWE-78", "CWE-502"],
        "tools": ["semgrep", "bandit"],
        "rule_pack": "python/lang/security",
        "evidence_requirements": "Verified source-to-sink path into cursor.execute, subprocess(shell=True), pickle/yaml.load, or Jinja2 template.",
        "remediation": "Use parameterized SQL, subprocess argv lists with shell=False, yaml.safe_load, and strict autoescaping.",
    },
    {
        "id": "sast_offline_js_ts_xss_ssrf_proto",
        "domain": "Offline White-Box SAST",
        "label": "JavaScript/TypeScript DOM XSS, SSRF & Prototype Pollution Audit",
        "cwe_ids": ["CWE-79", "CWE-918", "CWE-1321"],
        "tools": ["semgrep", "jsluice"],
        "rule_pack": "javascript/lang/security",
        "evidence_requirements": "Verified untrusted input reaching dangerouslySetInnerHTML/innerHTML, fetch/axios URL, or unsafe recursive merge.",
        "remediation": "Use DOMPurify/framework escaping, strict egress URL allowlists, and Object.create(null) / schema-validated merges.",
    },
    {
        "id": "sast_offline_java_kotlin_android_sinks",
        "domain": "Offline White-Box SAST",
        "label": "Java/Kotlin XXE, Deserialization, SQLi & Android Sink Audit",
        "cwe_ids": ["CWE-611", "CWE-502", "CWE-89"],
        "tools": ["semgrep", "mobsfscan", "jadx"],
        "rule_pack": "java/lang/security",
        "evidence_requirements": "DocumentBuilderFactory without disallow-doctype-decl, ObjectInputStream on untrusted input, or raw SQL concatenation.",
        "remediation": "Disable XML external entities/DTDs, replace Java serialization with JSON/Protobuf, and use PreparedStatement.",
    },
    {
        "id": "sast_offline_ai_llm_prompt_and_agent_safety",
        "domain": "AI & LLM Security",
        "label": "AI/LLM Prompt Injection, Unsanitized Tool Execution & System-Prompt Leakage Audit",
        "cwe_ids": ["CWE-77", "CWE-20"],
        "tools": ["semgrep"],
        "rule_pack": "ai",
        "evidence_requirements": "User-controlled text concatenated directly into LLM system prompt or LLM output passed to eval/exec/SQL without validation.",
        "remediation": "Separate system instructions from untrusted user data, enforce strict tool schemas/allowlists, and treat model output as untrusted.",
    },
    {
        "id": "infra_tls_x509_cipher_and_hsts_posture",
        "domain": "Cryptographic & Transport Posture",
        "label": "TLS 1.0/1.1 Deprecation, Weak Cipher Suites, Certificate Chain & HSTS Audit",
        "cwe_ids": ["CWE-326", "CWE-295"],
        "tools": ["tlsx", "sslyze", "openssl"],
        "rule_pack": "generic",
        "evidence_requirements": "tlsx/sslyze JSON confirming legacy TLS protocols, weak/CBC ciphers, expired SANs, or missing HSTS header.",
        "remediation": "Enforce TLS 1.2/1.3 AEAD ciphers only, automate certificate renewal, and emit Strict-Transport-Security headers.",
    },
    {
        "id": "infra_ssh_kex_terrapin_crypto_audit",
        "domain": "Infrastructure Hardening",
        "label": "SSH Key Exchange, Host Key, MAC & Terrapin (CVE-2023-48795) Posture Audit",
        "cwe_ids": ["CWE-327", "CWE-326"],
        "tools": ["ssh-audit"],
        "rule_pack": "generic",
        "evidence_requirements": "Passive ssh-audit JSON report listing weak KEX (diffie-hellman-group1-sha1), CBC ciphers, or missing strict-kex.",
        "remediation": "Restrict sshd_config to curve25519/sntrup761 KEX, chacha20-poly1305/aes256-gcm ciphers, and patched OpenSSH with strict-kex.",
    },
    {
        "id": "api_schema_conformance_and_contract_fuzz",
        "domain": "API Security",
        "label": "OpenAPI & GraphQL Specification Conformance, Auth & Error-Handling Audit",
        "cwe_ids": ["CWE-20", "CWE-209"],
        "tools": ["schemathesis", "httpx-toolkit"],
        "rule_pack": "generic",
        "evidence_requirements": "Bounded approval-gated Schemathesis run confirming unhandled 5xx responses, schema violations, or missing auth enforcement.",
        "remediation": "Enforce strict request schema validation, consistent error sanitization, and centralized API auth middleware.",
    },
]


def _git_head(repo_dir: Path) -> str:
    try:
        r = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def _parse_rule_yaml(path: Path, rel_path: str, commit: str) -> list[tuple[Any, ...]]:
    """Parse individual rules from a Semgrep YAML file safely."""
    try:
        import yaml
        doc = yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        return []

    parts = rel_path.split("/")
    top_lang = parts[0] if parts else "generic"
    sub_cat = parts[1] if len(parts) > 2 else "general"
    out: list[tuple[Any, ...]] = []

    for rule in doc["rules"]:
        if not isinstance(rule, dict):
            continue
        rid = str(rule.get("id") or "").strip()
        if not rid:
            continue
        langs = rule.get("languages") or [top_lang]
        lang_str = ", ".join(str(x) for x in langs) if isinstance(langs, list) else str(langs)
        sev = str(rule.get("severity") or "WARNING").upper()
        msg = re.sub(r"\s+", " ", str(rule.get("message") or "")).strip()[:600]
        meta = rule.get("metadata") if isinstance(rule.get("metadata"), dict) else {}
        category = str(meta.get("category") or sub_cat).lower()
        confidence = str(meta.get("confidence") or "").upper()
        meta_blob = json.dumps(meta, default=str) + " " + msg
        cwes = ", ".join(sorted({m.group(0).upper() for m in _CWE_RE.finditer(meta_blob)})[:8])
        owasps = ", ".join(sorted({m.group(0).upper() for m in _OWASP_RE.finditer(meta_blob)})[:6])
        full_id = f"{top_lang}.{rid}" if not rid.startswith(top_lang) else rid
        out.append((
            f"{rel_path}::{rid}",
            full_id,
            top_lang,
            lang_str,
            category,
            sev,
            confidence,
            cwes,
            owasps,
            msg,
            rel_path,
            commit,
        ))
    return out


def build_semgrep_rules_index() -> dict[str, Any]:
    """Index all YAML rules in `external_knowledge/semgrep-rules` into SQLite FTS5."""
    if not SEMGREP_RULES_DIR.exists():
        return {"ok": False, "error": f"missing_repo:{SEMGREP_RULES_DIR}"}
    commit = _git_head(SEMGREP_RULES_DIR)
    tmp_db = SEMGREP_INDEX_DB.with_suffix(".db.tmp")
    if tmp_db.exists():
        tmp_db.unlink()

    con = sqlite3.connect(str(tmp_db))
    cur = con.cursor()
    cur.executescript("""
        CREATE TABLE semgrep_rules (
            record_key TEXT PRIMARY KEY,
            rule_id TEXT,
            top_lang TEXT,
            languages TEXT,
            category TEXT,
            severity TEXT,
            confidence TEXT,
            cwe_ids TEXT,
            owasp_ids TEXT,
            message TEXT,
            rel_path TEXT,
            source_commit TEXT
        );
        CREATE VIRTUAL TABLE semgrep_rules_fts USING fts5(
            record_key, rule_id, top_lang, languages, category, cwe_ids, owasp_ids, message
        );
        CREATE TABLE kb_meta (k TEXT PRIMARY KEY, v TEXT);
    """)

    rows: list[tuple[Any, ...]] = []
    seen: set[str] = set()
    lang_counts: Counter[str] = Counter()
    cat_counts: Counter[str] = Counter()
    yaml_files = 0

    for yfile in sorted(SEMGREP_RULES_DIR.rglob("*.yaml")) + sorted(SEMGREP_RULES_DIR.rglob("*.yml")):
        rel = str(yfile.relative_to(SEMGREP_RULES_DIR))
        if rel.startswith(".") or "/stats/" in rel or rel.startswith("stats/") or yfile.name.startswith("."):
            continue
        yaml_files += 1
        for rec in _parse_rule_yaml(yfile, rel, commit):
            if rec[0] in seen:
                continue
            seen.add(rec[0])
            rows.append(rec)
            lang_counts[rec[2]] += 1
            cat_counts[rec[4]] += 1

    cur.executemany("INSERT INTO semgrep_rules VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    cur.executemany(
        "INSERT INTO semgrep_rules_fts VALUES (?,?,?,?,?,?,?,?)",
        [(r[0], r[1], r[2], r[3], r[4], r[7], r[8], r[9]) for r in rows],
    )
    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    cur.executemany(
        "INSERT INTO kb_meta VALUES (?,?)",
        [
            ("built_at", now_iso),
            ("source_repository", "https://github.com/semgrep/semgrep-rules"),
            ("source_commit", commit),
            ("yaml_files", str(yaml_files)),
            ("total_rules", str(len(rows))),
            ("security_rules", str(cat_counts.get("security", 0))),
            ("languages_json", json.dumps(dict(lang_counts.most_common(30)))),
            ("categories_json", json.dumps(dict(cat_counts.most_common(15)))),
        ],
    )
    con.commit()
    con.close()
    tmp_db.replace(SEMGREP_INDEX_DB)

    return {
        "ok": True,
        "db_path": str(SEMGREP_INDEX_DB),
        "source_commit": commit,
        "yaml_files_parsed": yaml_files,
        "total_rules_indexed": len(rows),
        "security_rules": cat_counts.get("security", 0),
        "top_languages": dict(lang_counts.most_common(15)),
        "categories": dict(cat_counts.most_common(10)),
        "built_at": now_iso,
    }


def get_semgrep_rules_stats() -> dict[str, Any]:
    if not SEMGREP_INDEX_DB.exists():
        return {"indexed": False}
    con = sqlite3.connect(f"file:{SEMGREP_INDEX_DB}?mode=ro", uri=True)
    try:
        meta = dict(con.execute("SELECT k, v FROM kb_meta").fetchall())
        return {
            "indexed": True,
            "source_repository": meta.get("source_repository", "https://github.com/semgrep/semgrep-rules"),
            "source_commit": meta.get("source_commit", ""),
            "yaml_files": int(meta.get("yaml_files", 0)),
            "total_rules": int(meta.get("total_rules", 0)),
            "security_rules": int(meta.get("security_rules", 0)),
            "top_languages": json.loads(meta.get("languages_json", "{}")),
            "categories": json.loads(meta.get("categories_json", "{}")),
            "built_at": meta.get("built_at", ""),
        }
    finally:
        con.close()


def search_semgrep_rules(query: str, *, language: str = "", cwe: str = "", category: str = "", limit: int = 10) -> list[dict[str, Any]]:
    if not SEMGREP_INDEX_DB.exists():
        return []
    con = sqlite3.connect(f"file:{SEMGREP_INDEX_DB}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        tokens = [re.sub(r"[^a-zA-Z0-9_\-]", "", t) for t in query.split() if len(t) >= 2][:6]
        fts_q = " OR ".join(f'"{t}"' for t in tokens) if tokens else ""
        sql = (
            "SELECT r.rule_id, r.top_lang, r.languages, r.category, r.severity, "
            "r.confidence, r.cwe_ids, r.owasp_ids, r.message, r.rel_path, r.source_commit "
            "FROM semgrep_rules r "
        )
        where: list[str] = []
        params: list[Any] = []
        if fts_q:
            sql += "JOIN semgrep_rules_fts f ON f.record_key = r.record_key "
            where.append("semgrep_rules_fts MATCH ?")
            params.append(fts_q)
        if language:
            where.append("lower(r.top_lang) = ?")
            params.append(language.lower())
        if cwe:
            where.append("upper(r.cwe_ids) LIKE ?")
            params.append(f"%{cwe.upper()}%")
        if category:
            where.append("lower(r.category) = ?")
            params.append(category.lower())
        if where:
            sql += "WHERE " + " AND ".join(where) + " "
        sql += "LIMIT ?"
        params.append(max(1, min(limit, 40)))
        results = []
        for row in con.execute(sql, params).fetchall():
            d = dict(row)
            d["config_path"] = str(SEMGREP_RULES_DIR / d["rel_path"])
            results.append(d)
        return results
    except Exception:
        return []
    finally:
        con.close()


def run_offline_semgrep_pack(target_path: str, *, language: str = "python", subdir: str = "lang/security", timeout: float = 30.0) -> dict[str, Any]:
    """Run local `semgrep` 100% offline using a targeted language security rule pack."""
    tp = Path(target_path).expanduser().resolve()
    if not tp.exists():
        return {"ok": False, "error": f"target_not_found:{tp}"}
    cfg = SEMGREP_RULES_DIR / language / subdir
    if not cfg.exists():
        cfg = SEMGREP_RULES_DIR / language
    if not cfg.exists() or not SEMGREP_BIN.exists():
        return {"ok": False, "error": f"config_or_binary_missing:{cfg}"}
    env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY")}
    r = subprocess.run(
        [str(SEMGREP_BIN), "scan", "--config", str(cfg), "--json", "--metrics=off", str(tp)],
        capture_output=True, text=True, timeout=timeout, env=env,
    )
    findings = []
    try:
        data = json.loads(r.stdout) if r.stdout.strip() else {}
        for item in (data.get("results") or [])[:50]:
            extra = item.get("extra") or {}
            meta = extra.get("metadata") or {}
            findings.append({
                "check_id": item.get("check_id", ""),
                "path": item.get("path", ""),
                "line": (item.get("start") or {}).get("line"),
                "severity": extra.get("severity", ""),
                "message": str(extra.get("message") or "")[:240],
                "cwe": meta.get("cwe", []),
                "owasp": meta.get("owasp", []),
            })
    except Exception:
        pass
    return {
        "ok": r.returncode in (0, 1),
        "exit_code": r.returncode,
        "config_used": str(cfg),
        "findings_count": len(findings),
        "findings": findings,
    }


if __name__ == "__main__":
    print(json.dumps(build_semgrep_rules_index(), indent=2))
