#!/usr/bin/env python3
"""
PROJECT STRIX — Local MCP Security Knowledge & Skill-Routing Server
(~/.strix/mcp_kb_server.py)

Implements standard Model Context Protocol (MCP) JSON-RPC 2.0 over stdio for
direct integration with `strix.real --mcp-config ~/.strix/mcp-config.json`.

Exposed read-only tools (never modifies authorization or scope controls):
  - strix_kb_search    : Search 5,500+ OWASP/MITRE/Semgrep/Nuclei/Skill docs with source attribution
  - strix_kb_lookup_id : Exact lookup of CWE-xxx, CAPEC-xxx, ATT&CK Txxxx, or WSTG-ID
  - strix_route_skills : Contextual skill routing mapped to STRIX Specialist Agents
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

STRIX_DIR = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent)))
MCP_TELEMETRY_LOG = STRIX_DIR / "logs" / "mcp_telemetry.jsonl"
sys.path.insert(0, str(STRIX_DIR))

# Strictly local read-only MCP KB server: strip inherited egress/broken proxy vars
for _proxy_k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
    os.environ.pop(_proxy_k, None)

_BOUND_PROJECT_ID = ""
_BOUND_RUN_ID = ""

import knowledge_base as kb  # noqa: E402
import skill_selector  # noqa: E402

TOOLS = [
    {
        "name": "strix_kb_search",
        "description": (
            "Search the unified local STRIX Security Knowledge Base across ALL 16 mapped GitHub repositories & catalogs "
            "(OWASP WSTG/ASVS/API/CheatSheets/LLM-Top10-2025/ThreatModelLibrary/PyTM, MITRE ATT&CK/CWE/CAPEC/ATLAS, "
            "Bugcrowd VRT, Anthropic Cybersec Skills, Trail of Bits, RedHat ProdSec, Cloudflare Security Audit, "
            "Anthropic Security Review, Semgrep rules, Nuclei templates, STRIX skills, PLUS RedStack Vault "
            "and HackTricks when include_dual_kb=true) with full source attribution and SPDX license metadata."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query (e.g., 'GraphQL depth limit BOLA', 'SSRF IMDSv2', 'LLM01 prompt injection')"},
                "domain": {"type": "string", "description": "Optional domain filter (e.g., api_security, authentication, attack_path_analysis)"},
                "kind": {"type": "string", "description": "Optional kind filter (e.g., trailofbits_skill, anthropic_cybersec_skill, redhat_prodsec_skill, cloudflare_security_audit, owasp_llm_top10, mitre_atlas, owasp_threat_model, owasp_pytm_threat, semgrep_rule, nuclei_template, owasp_wstg)"},
                "source_repo": {"type": "string", "description": "Optional source repository filter substring (e.g., 'trailofbits', 'cloudflare', 'redhat', 'anthropic', 'owasp', 'atlas')"},
                "include_dual_kb": {"type": "boolean", "default": True, "description": "Blend RedStack Vault & HackTricks local-reference hits alongside strix_kb.db (default true)"},
                "source": {"type": "string", "default": "all", "description": "all | strix_kb | redstack_vault | hacktricks | both | scoped | objective_scoped | curated_500 | extended_200 | github_repos_200 | mobile_300"},
                "limit": {"type": "integer", "default": 5},
                "objective": {"type": "string", "default": "", "description": "Optional authorized assessment objective for precision ObjectiveScopedKBRetriever scoping"},
                "surface": {"type": "string", "default": "", "description": "Optional discovered target surface/technology context (e.g. 'REST API JWT', 'Android WebView') to scope retrieval"},
                "max_total_chars": {"type": "integer", "default": 3200, "description": "Hard character budget for scoped retrieval chunks (prevents noisy full-KB dilution)"},
                "commercial_safe_only": {"type": "boolean", "default": False, "description": "Restrict results strictly to redistributable/commercial-safe records (excludes NOASSERTION / CC-BY-NC-4.0)"},
                "scoped": {"type": "boolean", "default": False, "description": "Force ObjectiveScopedKBRetriever precision scoping even without objective/surface"},
                "include_hygiene_metadata": {"type": "boolean", "default": False, "description": "Attach read-only KB hygiene and license-tier summary metadata"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "strix_kb_lookup_id",
        "description": "Retrieve authoritative definition, mitigations, and source URL for a CWE-ID, CAPEC-ID, MITRE ATT&CK T-ID, MITRE ATLAS AML.T/AML.TA/AML.CS ID, OWASP LLM01..LLM10, PYTM-*, or WSTG-ID.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "external_id": {"type": "string", "description": "Identifier such as CWE-639, CAPEC-1, T1190, or WSTG-ATHZ-02"},
            },
            "required": ["external_id"],
        },
    },
    {
        "name": "strix_route_skills",
        "description": "Contextually route discovered target signals/findings to the exact STRIX skills without overloading context.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target URL, domain, API spec, or repo path"},
                "context": {"type": "string", "description": "Discovered surface or instruction (e.g., 'discovered login and GraphQL file upload')"},
                "technologies": {"type": "array", "items": {"type": "string"}, "description": "Optional detected technology stack for Layer C prior weighting"},
            },
            "required": ["context"],
        },
    },
    {
        "name": "strix_methodology_lookup",
        "description": "Query PROJECT STRIX's 180-methodology security assessment library by ID, category, execution mode, or keyword to retrieve objectives, required skills, tools, evidence requirements, and verification criteria.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Methodology ID, category, or keyword (e.g., 'oauth', 'graphql', 'bola_idor', 'Reconnaissance')"},
                "execution_mode": {"type": "string", "description": "Optional filter: passive | active | full"},
                "technologies": {"type": "array", "items": {"type": "string"}, "description": "Optional detected technology stack for Layer C prior & lesson enrichment"},
                "limit": {"type": "integer", "default": 8},
            },
            "required": ["query"],
        },
    },
    {
        "name": "strix_vrt_lookup",
        "description": "Query the local 581-entry Bugcrowd Vulnerability Rating Taxonomy (VRT) database to classify severity and priority consistently.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Vulnerability class or keyword (e.g., 'idor', 'ssrf', 'jwt', 'cors')"},
                "limit": {"type": "integer", "default": 5},
            },
            "required": ["query"],
        },
    },
    {
        "name": "strix_cve_lookup",
        "description": "Optional read-only CVE (NVD v2.0) and GitHub Security Advisory correlation with local SQLite caching and strict version-range validation. Never fabricates CVEs or auto-marks a target as confirmed vulnerable.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "product": {"type": "string", "description": "Detected software/library name (e.g., 'express', 'nginx', 'lodash')"},
                "version": {"type": "string", "default": "", "description": "Exact detected version string for range validation"},
                "ecosystem": {"type": "string", "default": "", "description": "Optional package ecosystem (e.g. npm, PyPI, Maven, Go)"},
                "offline_mode": {"type": "boolean", "default": False},
                "include_ghsa": {"type": "boolean", "default": True},
                "limit": {"type": "integer", "default": 6},
            },
            "required": ["product"],
        },
    },
    {
        "name": "strix_dual_kb_query",
        "description": (
            "Read-only unified query across STRIX's Dual-Source Cybersecurity Brain "
            "(Original STRIX KB + 75-class ontology + RedStack Vault + HackTricks: 40,800+ records, 189,000+ relationships). "
            "Supports actions: unified, search, compare, section, tools_by_capability, attack_chain, specialist_brief, stats. "
            "Strictly advisory/read-only; never executes imported commands or alters STRIX safety controls."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "default": "search",
                    "enum": ["unified", "search", "objective_scoped", "scoped", "hygiene_audit", "compare", "section", "tools_by_capability", "attack_chain", "specialist_brief", "stats"],
                    "description": "unified | search | objective_scoped | scoped | hygiene_audit | compare | section | tools_by_capability | attack_chain | specialist_brief | stats",
                },
                "query": {"type": "string", "default": "", "description": "Security question, topic, vulnerability class, or capability"},
                "q": {"type": "string", "default": "", "description": "Alias for query"},
                "topic": {"type": "string", "default": "", "description": "Alias for query/topic"},
                "objective": {"type": "string", "default": "", "description": "Optional authorized assessment objective to activate ObjectiveScopedKBRetriever precision scoping"},
                "surface": {"type": "string", "default": "", "description": "Optional discovered target surface context for objective-scoped retrieval"},
                "source": {"type": "string", "default": "both", "description": "both | all | commercial_safe | redstack_vault | hacktricks | owasp_wstg | owasp_api_security | specterops_bloodhound | owasp_mastg"},
                "domain": {"type": "string", "default": ""},
                "technology": {"type": "string", "default": ""},
                "vuln_class": {"type": "string", "default": ""},
                "platform": {"type": "string", "default": ""},
                "knowledge_type": {"type": "string", "default": ""},
                "tool": {"type": "string", "default": ""},
                "attck_id": {"type": "string", "default": ""},
                "specialist_id": {"type": "string", "default": ""},
                "knowledge_id": {"type": "string", "default": "", "description": "For action='section': knowledge_id to read from local Layer-A archive"},
                "source_file": {"type": "string", "default": "", "description": "For action='section': optional relative markdown path inside Layer-A source"},
                "section_query": {"type": "string", "default": "", "description": "For action='section': heading/topic focus"},
                "limit": {"type": "integer", "default": 6},
                "max_context_chars": {"type": "integer", "default": 4500},
                "commercial_safe_only": {"type": "boolean", "default": False, "description": "Restrict results strictly to redistributable/commercial-safe open-standard records"},
                "include_hygiene": {"type": "boolean", "default": False, "description": "Attach read-only KB hygiene summary from nexus/phase5/kb_hygiene.py"},
            },
        },
    },
]


from nexus.burp_ai_passive_intel import McpToolSecTierGate  # noqa: E402
from nexus.mcp_observability import record_mcp_invocation, safe_int, validate_tool_arguments  # noqa: E402

_EXTERNAL_ID_EXTRACT_RE = re.compile(
    r"\b(CWE-\d+|CAPEC-\d+|CVE-\d{4}-\d{4,}|WSTG-[A-Z]+-\d+|AML\.(?:T|TA|CS)\d+(?:\.\d+)?|T\d{4}(?:\.\d{3})?|LLM\d{2}|PYTM-[A-Za-z0-9_-]+)\b",
    re.IGNORECASE,
)
_PROD_VER_SPLIT_RE = re.compile(r"^([A-Za-z0-9._-]+?)[/@:\s]+(v?\d+(?:\.\d+)+(?:[-._A-Za-z0-9]*)?)$")

_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    str(t.get("name") or ""): dict(t.get("inputSchema") or {})
    for t in TOOLS
    if isinstance(t, dict) and t.get("name")
}

_RESTRICTED_LICENSE_SUBSTRINGS: tuple[str, ...] = (
    "noassertion",
    "cc-by-nc",
    "noncommercial",
    "custom_review",
    "detection-rule",
    "gpl",
    "agpl",
    "lgpl",
    "semgrep rules license",
    "mitre cwe terms",
    "mitre capec terms",
    "attribution reference only",
    "attribution only",
    "all rights reserved",
    "elastic-2",
)
_OPEN_PERMISSIVE_LICENSE_TOKENS: tuple[str, ...] = (
    "apache",
    "cc-by-4",
    "cc-by-sa",
    "cc0",
    "bsd",
    "public domain",
    "local",
    "strix_audited",
)
_HYGIENE_AUDIT_CACHE: dict[str, tuple[int, dict[str, Any]]] = {}


def _is_commercial_safe_mode(args: dict[str, Any]) -> bool:
    return bool(args.get("commercial_safe_only", False)) or (
        os.environ.get("STRIX_COMMERCIAL_SAFE_ONLY", "").strip().lower() in ("1", "true", "yes")
    )


def _classify_kb_license(license_str: str, redistributable: Any = None) -> tuple[bool, str, str]:
    """Classify license compliance strictly (NOASSERTION / CC-BY-NC-4.0 / GPL -> non-redistributable)."""
    from nexus.phase5.kb_hygiene import _classify_license_tier

    lic_clean = str(license_str or "").strip()
    lic_low = lic_clean.lower()
    has_restricted = (not lic_low) or any(bad in lic_low for bad in _RESTRICTED_LICENSE_SUBSTRINGS)
    if redistributable is False or redistributable == 0:
        is_redist = False
    elif has_restricted:
        is_redist = False
    elif redistributable is True or redistributable == 1:
        is_redist = True
    else:
        is_redist = any(tok in lic_low for tok in _OPEN_PERMISSIVE_LICENSE_TOKENS) or bool(re.search(r"\bmit\b", lic_low))
    eff_lic = lic_clean or "NOASSERTION"
    tier = _classify_license_tier(eff_lic, 1 if is_redist else 0)
    return is_redist, eff_lic, tier


def _get_objective_scoped_retriever() -> Any:
    from nexus.phase5.kb_optimizer import ObjectiveScopedKBRetriever

    return ObjectiveScopedKBRetriever()


def _get_dual_kb_hygiene_report(*, summary_only: bool = True) -> dict[str, Any]:
    """Read-only, DB-mtime-cached Dual-KB hygiene & licensing report via nexus/phase5/kb_hygiene.py."""
    from nexus.phase5.kb_hygiene import DEFAULT_DUAL_KB_DB, audit_dual_kb_hygiene

    db_p = DEFAULT_DUAL_KB_DB
    if not db_p.is_file():
        return {"ok": False, "error": f"DB not found: {db_p}"}
    try:
        mt = db_p.stat().st_mtime_ns
    except OSError:
        mt = 0
    key = str(db_p)
    cached = _HYGIENE_AUDIT_CACHE.get(key)
    if cached is not None and cached[0] == mt:
        full = cached[1]
    else:
        full = audit_dual_kb_hygiene(db_p)
        _HYGIENE_AUDIT_CACHE[key] = (mt, full)
    if not summary_only:
        return dict(full)
    unres = full.get("unresolved_references") or {}
    return {
        "ok": bool(full.get("ok")),
        "quick_check": full.get("quick_check", ""),
        "primary_records": full.get("primary_records", 0),
        "duplicate_content_hash_groups": full.get("duplicate_content_hash_groups", 0),
        "duplicate_extra_rows": full.get("duplicate_extra_rows", 0),
        "conflict_relationships": full.get("conflict_relationships", 0),
        "licensing": full.get("licensing", {}),
        "legacy_flagged_records": full.get("legacy_flagged_records", 0),
        "unresolved_references_summary": {
            "raw_rows": unres.get("raw_rows", 0),
            "reconciled_audit_rows": unres.get("reconciled_audit_rows", 0),
            "net_unresolved": unres.get("net_unresolved", 0),
        },
    }


def _enrich_and_filter_kb_items(
    items: list[dict[str, Any]],
    *,
    commercial_safe_only: bool = False,
    include_hygiene: bool = False,
) -> list[dict[str, Any]]:
    """Attach `license_tier` / `redistributable` attribution metadata and enforce `commercial_safe_only`."""
    out: list[dict[str, Any]] = []
    hyg_sum = _get_dual_kb_hygiene_report(summary_only=True) if include_hygiene else None
    for raw in items:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        att_obj = item.get("attribution") if isinstance(item.get("attribution"), dict) else {}
        raw_lic = (
            item.get("source_license")
            or item.get("license")
            or att_obj.get("license")
            or ""
        )
        kind_val = str(item.get("kind") or "")
        if not str(raw_lic).strip() and kind_val in ("extended_methodology_200", "extended_ttp_200"):
            raw_lic = "Local (STRIX Extended Standard Mapping)"
        is_redist, lic_str, lic_tier = _classify_kb_license(str(raw_lic), item.get("redistributable"))
        if commercial_safe_only and not is_redist:
            continue
        item.setdefault("source_license", lic_str)
        item["redistributable"] = is_redist
        item["license_tier"] = lic_tier
        if isinstance(item.get("attribution"), dict):
            item["attribution"] = {
                **item["attribution"],
                "license": item["attribution"].get("license") or lic_str,
                "license_tier": lic_tier,
                "redistributable": is_redist,
            }
        else:
            item.setdefault(
                "attribution_metadata",
                {
                    "source_id": item.get("source_repo") or item.get("source_id") or "",
                    "source_url": item.get("source_url") or "",
                    "license": lic_str,
                    "license_tier": lic_tier,
                    "redistributable": is_redist,
                    "attribution_text": str(item.get("attribution") or item.get("source_repo") or ""),
                },
            )
        if hyg_sum is not None:
            item["kb_hygiene_summary"] = hyg_sum
        out.append(item)
    return out


def _format_scoped_hit_for_kb_search(
    item: dict[str, Any],
    scoped_meta: dict[str, Any],
) -> tuple[dict[str, Any], bool]:
    att = item.get("attribution") if isinstance(item.get("attribution"), dict) else {}
    raw_lic = att.get("license") or item.get("source_license") or ""
    is_redist, lic_str, lic_tier = _classify_kb_license(str(raw_lic))
    src_id = str(att.get("source_id") or item.get("source_id") or "")
    src_url = str(att.get("source_url") or src_id)
    att_text = str(att.get("attribution_text") or src_id)
    ext_id = str(item.get("cwe") or item.get("attck") or item.get("knowledge_id") or "")
    entry = {
        "doc_key": str(item.get("knowledge_id") or ""),
        "knowledge_id": str(item.get("knowledge_id") or ""),
        "title": str(item.get("title") or item.get("normalized_title") or ""),
        "external_id": ext_id,
        "domain": str(item.get("security_domain") or ""),
        "kind": "objective_scoped_kb",
        "source_repo": src_id,
        "source_url": src_url,
        "source_license": lic_str,
        "license_tier": lic_tier,
        "redistributable": is_redist,
        "attribution": att_text,
        "attribution_metadata": {
            "source_id": src_id,
            "source_url": src_url,
            "license": lic_str,
            "license_tier": lic_tier,
            "redistributable": is_redist,
            "attribution_text": att_text,
        },
        "snippet": str(item.get("snippet") or item.get("summary_text") or "")[:400],
        "relevance_score": item.get("relevance_score", 0.0),
        "has_conflict_flag": bool(item.get("has_conflict_flag", False)),
        "validation_status": str(item.get("validation_status") or ""),
        "objective_scoped": True,
        "inferred_domains": list(scoped_meta.get("inferred_domains") or []),
        "deduplicated_count": int(scoped_meta.get("deduplicated_count") or 0),
        "budget_chars": int(scoped_meta.get("budget_chars") or 0),
        "full_kb_injected": False,
        "advisory_only": True,
        "non_executable_reference": True,
    }
    return entry, is_redist


def _format_scoped_hit_for_dual_kb(item: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    att = item.get("attribution") if isinstance(item.get("attribution"), dict) else {}
    raw_lic = att.get("license") or item.get("source_license") or ""
    is_redist, lic_str, lic_tier = _classify_kb_license(str(raw_lic))
    src_id = str(att.get("source_id") or item.get("source_id") or "")
    src_url = str(att.get("source_url") or src_id)
    snippet = str(item.get("snippet") or item.get("summary_text") or "")
    entry = dict(item)
    entry.update({
        "source_id": src_id,
        "source_url": src_url,
        "source_license": lic_str,
        "license_tier": lic_tier,
        "redistributable": is_redist,
        "technical_explanation": snippet,
        "attribution": {
            "source_id": src_id,
            "source_url": src_url,
            "license": lic_str,
            "license_tier": lic_tier,
            "redistributable": is_redist,
            "attribution_text": str(att.get("attribution_text") or src_id),
        },
        "advisory_only": True,
        "non_executable_reference": True,
    })
    return entry, is_redist


def _fetch_scoped_ttp_hits(
    query_text: str,
    objective: str,
    *,
    commercial_safe_only: bool = False,
    limit: int = 4,
) -> list[dict[str, Any]]:
    """Fetch bounded, attributed objective-scoped TTP/CWE knowledge hits with Dual-KB fallback."""
    hits: list[dict[str, Any]] = []
    try:
        scoped = _get_objective_scoped_retriever().retrieve_scoped(
            query_text,
            objective=objective,
            top_k=limit,
            max_total_chars=1400,
            commercial_safe_only=commercial_safe_only,
        )
        for s_it in (scoped.get("results") or [])[:limit]:
            att = s_it.get("attribution") if isinstance(s_it.get("attribution"), dict) else {}
            is_redist, lic_s, tier_s = _classify_kb_license(str(att.get("license") or ""))
            if commercial_safe_only and not is_redist:
                continue
            cwe_s = str(s_it.get("cwe") or "")
            attck_s = str(s_it.get("attck") or "")
            hits.append({
                "knowledge_id": str(s_it.get("knowledge_id") or ""),
                "title": str(s_it.get("title") or "")[:120],
                "attck_ids": [x.strip() for x in attck_s.split(",") if x.strip()][:4] if attck_s else [],
                "cwe_ids": [x.strip() for x in cwe_s.split(",") if x.strip()][:4] if cwe_s else [],
                "domain": str(s_it.get("security_domain") or ""),
                "source_license": lic_s,
                "license_tier": tier_s,
                "attribution": att,
            })
        if not hits:
            from nexus.dual_knowledge_brain import query_dual_knowledge

            dk = query_dual_knowledge(
                query_text,
                limit=limit,
                max_context_chars=1600,
                commercial_safe_only=commercial_safe_only,
            )
            for it_dk in (dk.get("results") or dk.get("items") or [])[:limit]:
                if isinstance(it_dk, dict):
                    hits.append({
                        "knowledge_id": str(it_dk.get("knowledge_id") or ""),
                        "title": str(it_dk.get("normalized_title") or it_dk.get("title") or "")[:120],
                        "attck_ids": list(it_dk.get("related_ATTCK") or it_dk.get("attck_ids") or [])[:4],
                        "cwe_ids": list(it_dk.get("related_CWE") or it_dk.get("cwe_ids") or [])[:4],
                        "domain": str(it_dk.get("security_domain") or it_dk.get("domain") or ""),
                    })
    except Exception:
        return []
    return hits


def _resolve_bound_ids(safe_a: dict[str, Any]) -> tuple[str, str]:
    pid = str(safe_a.get("project_id") or _BOUND_PROJECT_ID or os.environ.get("STRIX_ACTIVE_PROJECT_ID", "")).strip()
    rid = str(safe_a.get("run_id") or _BOUND_RUN_ID or os.environ.get("STRIX_ACTIVE_RUN_ID", "")).strip()
    if not pid and os.environ.get("STRIX_INTERACTIVE_SESSION_FILE"):
        try:
            from nexus.interactive_session_bridge import resolve_interactive_ids
            s_pid, s_rid, _ = resolve_interactive_ids()
            pid = pid or s_pid
            rid = rid or s_rid
        except Exception:
            pass
    return pid, rid


def _log_telemetry(
    tool_name: str,
    args: dict[str, Any],
    result_count: int,
    *,
    status: str = "ok",
    duration_ms: float = 0.0,
    error: str = "",
    validation_ok: bool = True,
) -> None:
    safe_a = args if isinstance(args, dict) else {}
    eff_pid, eff_rid = _resolve_bound_ids(safe_a)
    record_mcp_invocation(
        server="strix-knowledge-base",
        tool_name=tool_name,
        args=safe_a,
        duration_ms=duration_ms,
        status=status,
        result_count=result_count,
        error=str(error)[:160] if error else "",
        validation_ok=validation_ok,
        project_id=eff_pid,
        run_id=eff_rid,
        action=str(safe_a.get("action") or "")[:64],
        query=str(safe_a.get("query") or safe_a.get("external_id") or safe_a.get("context") or "")[:120],
        log_path=MCP_TELEMETRY_LOG,
    )


def _safe_int(val: Any, default: int, lo: int, hi: int) -> int:
    return safe_int(val, default, lo, hi)


def _as_kb_str_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        s = val.strip()
        if s.startswith("[") and s.endswith("]"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return [str(x).strip() for x in parsed if str(x).strip()]
            except Exception:
                pass
        return [x.strip() for x in s.split(",") if x.strip()]
    if isinstance(val, (list, tuple, set)):
        return [str(x).strip() for x in val if str(x).strip()]
    return [str(val).strip()] if str(val).strip() else []


def _resolve_kb_layer_c_memory() -> tuple[bool, str | None]:
    """
    Determine whether read-only Layer C enrichment is permitted and which memory path to use.
    Skips production memory under STRIX_TEST_MODE=1 or STRIX_TEST_ISOLATION=1 unless
    STRIX_GLOBAL_MEMORY_PATH is explicitly configured.
    """
    explicit_mem = os.environ.get("STRIX_GLOBAL_MEMORY_PATH", "").strip()
    if os.environ.get("STRIX_DISABLE_GLOBAL_LEARNING", "").strip().lower() in ("1", "true", "yes") and not explicit_mem:
        return False, None
    if not explicit_mem and (
        os.environ.get("STRIX_TEST_MODE", "").strip() == "1"
        or os.environ.get("STRIX_TEST_ISOLATION", "").strip() == "1"
    ):
        return False, None
    return True, (explicit_mem or None)


def _call_tool(name: str, args: Any) -> dict[str, Any]:
    t0 = time.monotonic()
    if isinstance(args, str):
        if not args.strip():
            args = {}
        else:
            try:
                parsed = json.loads(args)
                if not isinstance(parsed, dict):
                    _log_telemetry(name, {}, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="arguments_must_be_object", validation_ok=False)
                    return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "arguments_must_be_object", "server": "strix-knowledge-base", "tool": name}, indent=2)}]}
                args = parsed
            except Exception:
                _log_telemetry(name, {}, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="invalid_json_arguments", validation_ok=False)
                return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "invalid_json_arguments", "server": "strix-knowledge-base", "tool": name}, indent=2)}]}
    if not isinstance(args, dict):
        _log_telemetry(name, {}, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="arguments_must_be_object", validation_ok=False)
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "arguments_must_be_object", "server": "strix-knowledge-base", "tool": name}, indent=2)}]}
    _tschema = _TOOL_SCHEMAS.get(name)
    _val_ok, _val_errs = validate_tool_arguments(_tschema, args) if _tschema else (True, [])
    # Hard-reject non-coercible structural mismatches (e.g., list/dict passed for string/integer)
    _hard_errs = [
        e for e in _val_errs
        if e.startswith("invalid_type:") and any(
            isinstance(args.get(e.split(":")[1]), (list, dict))
            for _ in (0,)
            if len(e.split(":")) >= 2 and e.split(":")[1] in args
        )
    ]
    if _hard_errs:
        _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error=f"schema_validation_failed:{','.join(_hard_errs[:3])}", validation_ok=False)
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "schema_validation_failed", "validation_errors": _hard_errs, "tool": name}, indent=2)}]}
    if name in _TOOL_SCHEMAS:
        _sec_gate = McpToolSecTierGate.evaluate(name, operator_approved=bool(args.get("operator_approved", False)))
        if not _sec_gate["allowed"]:
            _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="sec_tier_denied", validation_ok=False)
            return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "sec_tier_denied", "sec_tier": _sec_gate, "tool": name}, indent=2)}]}
    try:
        if name == "strix_kb_search":
            q_raw = (
                args.get("query")
                or args.get("q")
                or args.get("search")
                or args.get("topic")
                or args.get("keyword")
                or args.get("term")
                or args.get("cwe")
                or args.get("category")
                or args.get("vulnerability")
                or args.get("finding")
                or args.get("surface")
                or ""
            )
            if not q_raw and isinstance(args.get("keywords"), list):
                q_raw = " ".join(str(x).strip() for x in args["keywords"] if str(x).strip())
            q = str(q_raw).strip()
            if not q:
                _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="missing_required_query")
                return {
                    "isError": True,
                    "content": [{
                        "type": "text",
                        "text": "Validation error (strix_kb_search): 'query' parameter is required and cannot be empty (supported aliases: topic, keyword, cwe, category, vulnerability, finding, surface). Example: {\"query\": \"IDOR authorization bypass\", \"limit\": 5}",
                    }],
                }
            lim = _safe_int(args.get("limit", 5), 5, 1, 15)
            src_filter = str(args.get("source") or "all").strip().lower()
            kind_filter = str(args.get("kind") or "").strip()
            repo_filter = str(args.get("source_repo") or "").strip()
            objective_arg = str(args.get("objective") or "").strip()
            surface_arg = str(args.get("surface") or "").strip()
            eff_objective = " ".join(p for p in (objective_arg, surface_arg) if p).strip()
            max_c = _safe_int(args.get("max_total_chars", 3200), 3200, 400, 12000)
            comm_safe = _is_commercial_safe_mode(args)
            include_hygiene = bool(args.get("include_hygiene_metadata", False))
            include_dual = bool(args.get("include_dual_kb", True)) and src_filter != "strix_kb" and not kind_filter and not repo_filter
            res: list[dict[str, Any]] = []
            want_ext_first = (
                src_filter in ("anthropic_skills", "burpai", "anthropic_burpai")
                or kind_filter in ("anthropic_cybersec_skill", "burp_ai_agent")
                or any(k in repo_filter.lower() for k in ("anthropic", "mukul975", "burp-ai-agent", "six2dez"))
                or any(k in q.lower() for k in ("burpai", "burp-ai-agent", "priv-05", "tripwire"))
            )
            scoped_mode = (
                (bool(eff_objective) or bool(args.get("scoped", False)) or src_filter in ("scoped", "objective_scoped"))
                and not want_ext_first
                and not kind_filter
                and not repo_filter
                and src_filter in (
                    "all", "strix_kb", "both", "dual_only", "redstack_vault",
                    "hacktricks", "scoped", "objective_scoped", "commercial_safe", "open_standard",
                )
            )
            if scoped_mode:
                try:
                    retriever = _get_objective_scoped_retriever()
                    fetch_k = min(20, max(lim * 3, 12) if src_filter in ("redstack_vault", "hacktricks", "strix_kb") else (lim + (4 if comm_safe else 0)))
                    scoped_out = retriever.retrieve_scoped(
                        q,
                        objective=eff_objective,
                        target_domain=str(args.get("domain") or "").strip() or None,
                        top_k=fetch_k,
                        max_total_chars=max_c,
                        exclude_legacy=True,
                        require_attribution=True,
                        commercial_safe_only=comm_safe,
                    )
                    used_chars = 0
                    for s_item in scoped_out.get("results") or []:
                        formatted, is_redist = _format_scoped_hit_for_kb_search(s_item, scoped_out)
                        if comm_safe and not is_redist:
                            continue
                        src_repo_l = formatted["source_repo"].lower()
                        if src_filter == "redstack_vault" and src_repo_l != "redstack_vault":
                            continue
                        if src_filter == "hacktricks" and src_repo_l != "hacktricks":
                            continue
                        if src_filter == "strix_kb" and src_repo_l in ("redstack_vault", "hacktricks"):
                            continue
                        item_c = len(formatted["title"]) + len(formatted["snippet"]) + 80
                        if res and used_chars + item_c > max_c:
                            break
                        used_chars += item_c
                        res.append(formatted)
                        if len(res) >= lim:
                            break
                except Exception:
                    pass
            scoped_populated = scoped_mode and len(res) > 0
            if want_ext_first:
                try:
                    from nexus.anthropic_skills_mapper import search_anthropic_cybersec_skills

                    for xr in search_anthropic_cybersec_skills(q, domain=str(args.get("domain", "")), limit=lim):
                        if repo_filter and repo_filter.lower() not in xr["source_repo"].lower():
                            continue
                        res.append({
                            "doc_key": xr["record_id"],
                            "title": xr["title"],
                            "external_id": (xr.get("attck_techniques") or xr.get("cwe_ids") or [xr["slug"]])[0],
                            "domain": xr["domain"],
                            "kind": "burp_ai_agent" if xr["record_id"].startswith("BURPAI:") else "anthropic_cybersec_skill",
                            "source_repo": xr["source_repo"],
                            "source_commit": xr["source_commit"],
                            "source_license": xr["source_license"],
                            "redistributable": xr["redistributable"],
                            "safety_posture": xr["safety_posture"],
                            "primary_specialist_id": xr["primary_specialist_id"],
                            "methodology_ids": xr["methodology_ids"],
                            "attck_techniques": xr["attck_techniques"],
                            "cwe_ids": xr["cwe_ids"],
                            "snippet": xr["summary"][:320],
                            "advisory_only": True,
                            "non_executable_reference": True,
                        })
                except Exception:
                    pass
            if not scoped_populated and len(res) < lim and src_filter in ("all", "strix_kb"):
                kb_lim = max(1, (lim + 1) // 2) if (include_dual and lim >= 2) else (lim - len(res))
                for kh in kb.search_kb(
                    q,
                    domain=str(args.get("domain", "")),
                    kind=kind_filter,
                    source_repo=repo_filter,
                    limit=max(1, kb_lim),
                ):
                    if len(res) >= lim:
                        break
                    res.append(kh)
            if not scoped_populated and len(res) < lim and include_dual:
                try:
                    from nexus.dual_knowledge_brain import DUAL_KB_DB, query_dual_knowledge
                    if DUAL_KB_DB.exists():
                        dkb_src = src_filter if src_filter in ("redstack_vault", "hacktricks", "both", "open_standard", "all") else "all"
                        dkb_lim = max(2, lim - len(res)) if src_filter == "all" else lim
                        dkb_res = query_dual_knowledge(
                            q,
                            source=dkb_src,
                            domain=str(args.get("domain", "")),
                            limit=dkb_lim,
                            max_context_chars=2400,
                            commercial_safe_only=comm_safe,
                        )
                        for r in (dkb_res.get("results") or []):
                            if len(res) >= lim:
                                break
                            res.append({
                                "doc_key": r["knowledge_id"],
                                "title": r["normalized_title"],
                                "external_id": (r.get("related_CWE") or r.get("related_ATTCK") or [""])[0],
                                "domain": r.get("security_domain", ""),
                                "source_repo": r["source_id"],
                                "source_url": r.get("source_url", ""),
                                "source_license": r.get("source_license", ""),
                                "license_classification": r.get("license_classification", ""),
                                "redistributable": bool(r.get("redistributable", False)),
                                "attribution": r.get("attribution", ""),
                                "snippet": r.get("technical_explanation", "")[:320],
                                "advisory_only": True,
                                "non_executable_reference": True,
                            })
                except Exception:
                    pass
            if not scoped_populated and len(res) < lim and not want_ext_first and src_filter == "all":
                try:
                    from nexus.anthropic_skills_mapper import search_anthropic_cybersec_skills

                    for xr in search_anthropic_cybersec_skills(q, domain=str(args.get("domain", "")), limit=lim - len(res)):
                        if len(res) >= lim:
                            break
                        res.append({
                            "doc_key": xr["record_id"],
                            "title": xr["title"],
                            "external_id": (xr.get("attck_techniques") or xr.get("cwe_ids") or [xr["slug"]])[0],
                            "domain": xr["domain"],
                            "kind": "burp_ai_agent" if xr["record_id"].startswith("BURPAI:") else "anthropic_cybersec_skill",
                            "source_repo": xr["source_repo"],
                            "source_commit": xr["source_commit"],
                            "source_license": xr["source_license"],
                            "redistributable": xr["redistributable"],
                            "safety_posture": xr["safety_posture"],
                            "primary_specialist_id": xr["primary_specialist_id"],
                            "methodology_ids": xr["methodology_ids"],
                            "snippet": xr["summary"][:320],
                            "advisory_only": True,
                            "non_executable_reference": True,
                        })
                except Exception:
                    pass
            # Blend OWASP MASVS/MASTG & Mobile CVE KB hits when query/domain/surface targets mobile security
            try:
                _mob_kws = ("mobile", "android", "ios", "apk", "ipa", "masvs", "mastg", "flutter", "webview", "keychain", "frida", "cordova", "react native", "apkleaks", "jadx", "apktool")
                _qlow = f"{q} {eff_objective} {args.get('domain', '')} {args.get('kind', '')}".lower()
                if (any(kw in _qlow for kw in _mob_kws) or src_filter in ("mobile", "mobile_300")) and not repo_filter and (not scoped_populated or len(res) < lim):
                    from nexus.mobile_security_intelligence import search_mobile_kb
                    from nexus.mobile_300_ecosystem import search_mobile_300_all
                    _mob_cap = lim if scoped_mode else (lim + 4)
                    for mr in search_mobile_kb(q, limit=min(lim, 6)):
                        if len(res) >= _mob_cap:
                            break
                        res.append({
                            "doc_key": mr["record_id"],
                            "title": mr["title"],
                            "external_id": mr["external_id"],
                            "domain": "mobile_security",
                            "kind": mr["kind"],
                            "source_repo": mr["source_repository"],
                            "source_license": mr["license"],
                            "platform": mr["platform"],
                            "masvs_domain": mr["masvs_domain"],
                            "cwe_ids": mr["cwe_ids"],
                            "snippet": mr["summary"][:320],
                            "advisory_only": True,
                        })
                    _m300 = search_mobile_300_all(q, limit=min(lim, 4))
                    for _mm in _m300.get("methodologies", [])[:3]:
                        if scoped_mode and len(res) >= lim:
                            break
                        res.append({
                            "doc_key": _mm["id"],
                            "title": _mm["name"],
                            "external_id": _mm["id"],
                            "domain": "mobile_300_methodology",
                            "source_repo": _mm.get("source_ref") or "OWASP/owasp-mastg",
                            "platform": _mm["platform"],
                            "masvs_domain": _mm["masvs_domain"],
                            "cwe_ids": _mm["cwe_ids"],
                            "specialists": _mm["specialists"],
                            "cli_tools": _mm["cli_tools"],
                            "snippet": _mm["description"][:300],
                            "advisory_only": True,
                        })
                    for _mt in _m300.get("ttps", [])[:3]:
                        if scoped_mode and len(res) >= lim:
                            break
                        res.append({
                            "doc_key": _mt["ttp_id"],
                            "title": _mt["name"],
                            "external_id": _mt["mitre_technique_id"],
                            "tactic_id": _mt["tactic_id"],
                            "domain": "mobile_300_ttp",
                            "source_repo": _mt.get("source_ref") or "mitre/cti-mobile-attack",
                            "platform": _mt["platform"],
                            "masvs_domain": _mt["masvs_domain"],
                            "specialists": _mt["specialists"],
                            "snippet": _mt["summary"][:300],
                            "advisory_only": True,
                        })
            except Exception:
                pass
            # Blend local offline semgrep/semgrep-rules catalog when query targets SAST/rules/CWE (skipped when scoped_populated prevents dilution)
            if not scoped_populated or len(res) < lim:
                try:
                    _sqlow = f"{q} {eff_objective} {args.get('domain', '')} {args.get('kind', '')}".lower()
                    if any(kw in _sqlow for kw in ("semgrep", "sast", "cwe-", "injection", "xss", "ssrf", "deserializ", "crypto", "dockerfile", "terraform", "kotlin", "swift")):
                        from nexus.semgrep_rules_intelligence import search_semgrep_rules
                        for sr in search_semgrep_rules(q, category="security", limit=min(lim, 4)):
                            if scoped_mode and len(res) >= lim:
                                break
                            res.append({
                                "doc_key": f"semgrep-rules:{sr['rel_path']}::{sr['rule_id']}",
                                "title": sr["rule_id"],
                                "external_id": (sr["cwe_ids"].split(",")[0].strip() if sr["cwe_ids"] else sr["rule_id"]),
                                "domain": "static_analysis",
                                "kind": "semgrep_rule",
                                "source_repo": "https://github.com/semgrep/semgrep-rules",
                                "source_commit": sr["source_commit"],
                                "language": sr["top_lang"],
                                "severity": sr["severity"],
                                "cwe_ids": sr["cwe_ids"],
                                "config_path": sr["config_path"],
                                "snippet": sr["message"][:320],
                                "offline_runnable": True,
                            })
                except Exception:
                    pass
            # Blend akashrpatil/awesome-offensive-security-skills (189 mapped skills across 10 subdomains)
            if not scoped_populated:
                try:
                    if src_filter in ("all", "offensive_skills", "awesome_offensive_skills") or "akashrpatil" in repo_filter.lower() or "awesome-offensive" in repo_filter.lower():
                        from nexus.offensive_security_skills_mapper import search_offensive_skills
                        _aoss_lim = lim if src_filter in ("offensive_skills", "awesome_offensive_skills") else min(lim, 4)
                        for ar in search_offensive_skills(q, limit=_aoss_lim):
                            if repo_filter and repo_filter.lower() not in ar["source_repo"].lower():
                                continue
                            if scoped_mode and len(res) >= lim:
                                break
                            res.append({
                                "doc_key": ar["record_id"],
                                "title": ar["title"],
                                "external_id": (ar["mitre_attack_ids"] or ar["mitre_atlas_ids"] or ar["cwe_ids"] or [ar["slug"]])[0],
                                "domain": ar["subdomain"],
                                "kind": "awesome_offensive_security_skill",
                                "source_repo": ar["source_repo"],
                                "source_commit": ar["source_commit"],
                                "source_license": ar["license"],
                                "specialists": ar["specialists"],
                                "methodology_ids": ar["methodology_ids"],
                                "cwe_ids": ar["cwe_ids"],
                                "mitre_attack_ids": ar["mitre_attack_ids"],
                                "mitre_atlas_ids": ar["mitre_atlas_ids"],
                                "report_category": ar["report_category"],
                                "snippet": ar["summary"][:320],
                                "advisory_only": True,
                                "non_executable_reference": True,
                            })
                except Exception:
                    pass
            # Blend curated 500 product-matched security skills
            if not scoped_populated or src_filter == "curated_500":
                try:
                    if src_filter in ("all", "curated_500", "offensive_skills") or not repo_filter:
                        from nexus.curated_500_skills_mapper import search_curated_500_skills
                        _c500_lim = lim if src_filter == "curated_500" else min(lim, 4)
                        for cr in search_curated_500_skills(q, limit=_c500_lim):
                            if repo_filter and repo_filter.lower() not in cr["source_repo"].lower():
                                continue
                            if scoped_mode and len(res) >= lim:
                                break
                            res.append({
                                "doc_key": cr["record_id"],
                                "title": cr["title"],
                                "external_id": (cr["cwe_ids"] or cr["mitre_attack_ids"] or cr["mitre_atlas_ids"] or [cr["slug"]])[0],
                                "domain": cr["domain"],
                                "kind": "curated_500_security_skill",
                                "source_repo": cr["source_repo"],
                                "source_commit": cr["source_commit"],
                                "specialists": cr["specialists"],
                                "methodology_ids": cr["methodology_ids"],
                                "cwe_ids": cr["cwe_ids"],
                                "cve_ids": cr["cve_ids"],
                                "mitre_attack_ids": cr["mitre_attack_ids"],
                                "mitre_atlas_ids": cr["mitre_atlas_ids"],
                                "report_category": cr["report_category"],
                                "snippet": cr["summary"][:320],
                                "advisory_only": True,
                                "non_executable_reference": True,
                            })
                except Exception:
                    pass
            # Blend Extended +200 Methodologies, +200 TTPs, and Best 200 GitHub Repos
            if not scoped_populated or src_filter in ("extended_200", "extended_methods", "methods", "extended_ttps", "ttps", "github_repos_200", "repos"):
                try:
                    if not repo_filter and src_filter in ("all", "extended_200", "extended_methods", "methods"):
                        from nexus.extended_methodologies_200 import search_extended_methodologies
                        for em in search_extended_methodologies(q, limit=min(lim, 4)):
                            if scoped_mode and len(res) >= lim:
                                break
                            res.append({
                                "doc_key": em["id"],
                                "title": em["name"],
                                "external_id": (em["cwe_ids"] or [em["id"]])[0],
                                "domain": em["domain"],
                                "kind": "extended_methodology_200",
                                "standard_ref": em["standard_ref"],
                                "specialists": em["specialists"],
                                "cwe_ids": em["cwe_ids"],
                                "ttp_ids": em["ttp_ids"],
                                "mcp_tools": em["mcp_tools"],
                                "safety_classification": em["safety_classification"],
                                "snippet": em["objective"][:320],
                                "advisory_only": True,
                            })
                    if not repo_filter and src_filter in ("all", "extended_200", "extended_ttps", "ttps"):
                        from nexus.extended_ttps_200 import search_extended_ttps
                        for et in search_extended_ttps(q, limit=min(lim, 4)):
                            if scoped_mode and len(res) >= lim:
                                break
                            res.append({
                                "doc_key": et["ttp_id"],
                                "title": et["name"],
                                "external_id": et["framework_id"],
                                "domain": et["tactic"],
                                "kind": "extended_ttp_200",
                                "framework": et["framework"],
                                "d3fend_id": et["d3fend_id"],
                                "d3fend_countermeasure": et["d3fend_countermeasure"],
                                "extended_methodology_id": et["extended_methodology_id"],
                                "specialists": et["specialists"],
                                "snippet": et["defensive_guidance"][:320],
                                "advisory_only": True,
                            })
                    if src_filter in ("all", "extended_200", "github_repos_200", "repos"):
                        from nexus.github_repos_200 import search_github_repos_200
                        for gr in search_github_repos_200(q, limit=min(lim, 4)):
                            if repo_filter and repo_filter.lower() not in str(gr.get("url") or "").lower() and repo_filter.lower() not in str(gr.get("slug") or "").lower():
                                continue
                            if scoped_mode and len(res) >= lim:
                                break
                            res.append({
                                "doc_key": gr["repo_id"],
                                "title": gr["slug"],
                                "external_id": gr["repo_id"],
                                "domain": gr["domain"],
                                "kind": "github_repo_200",
                                "source_repo": gr["url"],
                                "head_sha": gr["head_sha"],
                                "local_clone_path": gr["local_clone_path"],
                                "mcp_tools": gr["mcp_tools"],
                                "specialists": gr["specialists"],
                                "snippet": gr["description"][:320],
                                "advisory_only": True,
                            })
                except Exception:
                    pass
            res = _enrich_and_filter_kb_items(
                res,
                commercial_safe_only=comm_safe,
                include_hygiene=include_hygiene,
            )
            if scoped_mode and len(res) > lim:
                res = res[:lim]
            _log_telemetry(name, args, len(res), duration_ms=(time.monotonic() - t0) * 1000)
            return McpToolSecTierGate.scrub_mcp_response({"content": [{"type": "text", "text": json.dumps(res, indent=2)}]})

        if name == "strix_kb_lookup_id":
            raw_ext = str(
                args.get("external_id")
                or args.get("id")
                or args.get("cwe")
                or args.get("capec")
                or args.get("wstg")
                or args.get("attck")
                or args.get("attck_id")
                or args.get("cve")
                or args.get("query")
                or args.get("q")
                or ""
            ).strip()
            ext_id = raw_ext
            if raw_ext and (" " in raw_ext or ":" in raw_ext):
                m_id = _EXTERNAL_ID_EXTRACT_RE.search(raw_ext)
                if m_id:
                    ext_id = m_id.group(1).upper()
            if not ext_id:
                _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="missing_required_external_id")
                return {"isError": True, "content": [{"type": "text", "text": "Validation error (strix_kb_lookup_id): 'external_id' (e.g. CWE-639, T1190, WSTG-ATHZ-02) is required."}]}
            res = kb.lookup_external_id(ext_id)
            res_list: list[Any] = list(res) if isinstance(res, list) else ([res] if res else [])
            if ext_id.upper().startswith(("MASVS-", "MASTG-", "CVE-")):
                try:
                    from nexus.mobile_security_intelligence import lookup_mobile_id
                    mhit = lookup_mobile_id(ext_id)
                    if mhit:
                        res_list.append(mhit)
                except Exception:
                    pass
            if ext_id.upper().startswith(("MOBM-", "MOBTTP-", "MOBSKL-", "TA00")):
                try:
                    from nexus.mobile_300_ecosystem import lookup_mobile_300_id
                    m300_hit = lookup_mobile_300_id(ext_id)
                    if m300_hit.get("found"):
                        res_list.append(m300_hit)
                except Exception:
                    pass
            try:
                from nexus.anthropic_skills_mapper import lookup_extended_by_external_id

                for xr in lookup_extended_by_external_id(ext_id, limit=8):
                    res_list.append(xr)
            except Exception:
                pass
            cnt = len(res_list)
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000)
            return McpToolSecTierGate.scrub_mcp_response({"content": [{"type": "text", "text": json.dumps(res_list, indent=2)}]})

        if name == "strix_route_skills":
            target = str(args.get("target") or args.get("url") or args.get("domain") or "https://example.local")
            ctx = str(args.get("context") or args.get("instruction") or args.get("surface") or args.get("query") or "").strip()
            if not ctx:
                _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="missing_required_context")
                return {"isError": True, "content": [{"type": "text", "text": "Validation error (strix_route_skills): 'context' describing the discovered surface or task is required."}]}
            cat = skill_selector.discover_custom_skills(STRIX_DIR / "skills")
            sigs = skill_selector.analyze_targets([target])
            ints = skill_selector.analyze_instruction(ctx)
            extra_techs = _as_kb_str_list(args.get("technologies") or args.get("tech_stack"))
            lc_allowed, lc_mem_path = _resolve_kb_layer_c_memory()
            sk_mults = (
                skill_selector.load_skill_prior_multipliers(sorted(sigs | ints | set(extra_techs)), memory_path=lc_mem_path)
                if lc_allowed
                else {}
            )
            mode, root_sk, sub_sk, _ = skill_selector.select_skills(cat, sigs, ints, ctx, skill_multipliers=sk_mults)
            agent_map = skill_selector.build_specialist_agent_map(cat, sigs | ints, skill_multipliers=sk_mults)
            ext_sk = skill_selector.route_extended_anthropic_skills(ctx, limit=6)
            curated_500_sk = skill_selector.route_curated_500_skills(ctx, limit=6)
            mobile_300_sk = skill_selector.route_mobile_300_skills(ctx, limit=6)
            all_routed_sk = list(dict.fromkeys([*root_sk, *sub_sk, *(s for vals in agent_map.values() for s in vals)]))
            applied_mults = {
                s: skill_selector.lookup_skill_multiplier(s, sk_mults)
                for s in all_routed_sk
            }
            proc_guides: list[dict[str, Any]] = []
            try:
                from nexus.pentagi_engine import AnonymizedGuideStore

                proc_guides = AnonymizedGuideStore().search_guides(ctx, limit=3)
            except Exception:
                proc_guides = []
            ttp_hits_r = _fetch_scoped_ttp_hits(
                ctx,
                f"skill routing {target}",
                commercial_safe_only=_is_commercial_safe_mode(args),
                limit=4,
            )
            out = {
                "mode": mode,
                "root_skills": root_sk,
                "subagent_skills": sub_sk,
                "specialist_agent_map": agent_map,
                "builtin_skill_inventory": skill_selector.get_builtin_skill_inventory(),
                "historical_priors_applied": bool(sk_mults),
                "skill_prior_multipliers": applied_mults,
                "anthropic_818_matched_skills": ext_sk,
                "curated_500_matched_skills": curated_500_sk,
                "mobile_300_matched_skills": mobile_300_sk,
                "procedural_guides": proc_guides,
                "ttp_mappings": ttp_hits_r,
                "burp_ai_passive_capabilities": [
                    "PRIV-05 JSON-escaped CRLF HTTP header redaction + Host-first keyed HMAC-SHA256 hostname aliasing",
                    "SC3 no-leak 13-shape + Shannon bits/char SecretTripwire pre-send gate",
                    "Zero-traffic passive HTTP analyzer (CWE-444 smuggling, CWE-352 CSRF, CWE-502 serialized sinks, CWE-434 upload, CWE-1004 cookie, CWE-942 CORS, CWE-209 error leak, JS endpoint extractor)",
                    "SharedScanKnowledgeBase + McpToolSecTierGate + ProviderEgressGate",
                ],
                "policy_note": "External skills are advisory only and never override enterprise/safety.py.",
            }
            _log_telemetry(name, args, len(root_sk) + len(sub_sk) + len(ext_sk), duration_ms=(time.monotonic() - t0) * 1000)
            return McpToolSecTierGate.scrub_mcp_response({"content": [{"type": "text", "text": json.dumps(out, indent=2)}]})

        if name == "strix_methodology_lookup":
            from nexus.methodology_catalog import METHODOLOGY_CATALOG
            from nexus.native_bridge import _enrich_methodology_for_native, _load_tool_health_index
            q = str(
                args.get("query")
                or args.get("keyword")
                or args.get("topic")
                or args.get("q")
                or args.get("methodology_id")
                or args.get("id")
                or args.get("category")
                or ""
            ).strip().lower()
            mode_f = str(args.get("execution_mode") or "").strip().lower()
            techs_arg = _as_kb_str_list(args.get("technologies") or args.get("tech_stack"))
            lim = _safe_int(args.get("limit", 8), 8, 1, 25)
            th = _load_tool_health_index()

            lc_allowed, lc_mem_path = _resolve_kb_layer_c_memory()
            meth_mults: dict[str, float] = {}
            neg_patterns: dict[str, dict[str, Any]] = {}
            _canon_fn = None
            _tlm_cls = None
            if lc_allowed:
                try:
                    from nexus.memory import ThreeLayerMemory, _canonicalize_vuln_class_and_technique

                    _tlm_cls = ThreeLayerMemory
                    _canon_fn = _canonicalize_vuln_class_and_technique
                    priors = ThreeLayerMemory.get_historical_priors(
                        tech_stack=techs_arg or None,
                        memory_path=lc_mem_path,
                    )
                    meth_mults = dict(priors.get("methodology_multipliers") or {})
                    neg_pack = ThreeLayerMemory.get_negative_knowledge(
                        tech_stack=techs_arg or None,
                        memory_path=lc_mem_path,
                    )
                    neg_patterns = dict(neg_pack.get("patterns") or {})
                except Exception:
                    meth_mults = {}
                    neg_patterns = {}

            cand_meths: list[tuple[int, int, float, int, dict[str, Any]]] = []
            q_toks = [tok for tok in q.split() if len(tok) >= 3]
            for idx_m, m in enumerate(METHODOLOGY_CATALOG):
                if mode_f and mode_f != "full" and str(m.get("execution_mode", "")).lower() != mode_f:
                    continue
                mid_raw = str(m.get("id") or "")
                blob = f"{mid_raw} {m.get('label','')} {m.get('category','')} {m.get('description','')}".lower()
                tok_hits = sum(1 for tok in q_toks if tok in blob)
                if not q or q in blob or (q_toks and tok_hits >= max(1, min(2, len(q_toks)))):
                    exact_hit = 2 if (q and mid_raw.lower() == q) else (1 if (q and (q in blob or tok_hits == len(q_toks))) else 0)
                    m_mult = round(float(meth_mults.get(mid_raw, 1.0)), 3)
                    cand_meths.append((exact_hit, tok_hits, m_mult, idx_m, m))

            cand_meths.sort(key=lambda t: (-t[0], -t[1], -t[2], t[3]))

            matches: list[dict[str, Any]] = []
            agg_fp_warnings: dict[str, dict[str, Any]] = {}
            agg_lessons: dict[str, dict[str, Any]] = {}

            for _, _, m_mult, _, m in cand_meths[:lim]:
                em = _enrich_methodology_for_native(m, th)
                mid_s = str(em.get("id") or "")
                cat_s = str(em.get("category") or "")
                em["historical_prior_multiplier"] = m_mult

                canon_vc = ""
                if _canon_fn is not None:
                    try:
                        vc_cand, _, _ = _canon_fn(methodology_id=mid_s, category=cat_s, title=str(em.get("name") or ""))
                        if vc_cand and vc_cand != "general_web_security":
                            canon_vc = vc_cand
                    except Exception:
                        canon_vc = ""

                # Non-identifying Layer C active FP warnings (never exposes target_fingerprint)
                m_fps: list[dict[str, Any]] = []
                for pat_key, prow in neg_patterns.items():
                    if not isinstance(prow, dict):
                        continue
                    d_cnt = int(prow.get("disproved_count") or 0)
                    if d_cnt < 1:
                        continue
                    pat_match = pat_key == mid_s or (canon_vc and pat_key == canon_vc)
                    if not pat_match and canon_vc and _canon_fn is not None:
                        try:
                            pat_vc, _, _ = _canon_fn(methodology_id=str(pat_key), category=str(pat_key))
                            pat_match = pat_vc == canon_vc
                        except Exception:
                            pat_match = False
                    if pat_match:
                        cats_map = prow.get("categories") if isinstance(prow.get("categories"), dict) else {}
                        top_reason = max(
                            cats_map.items(),
                            key=lambda kv: (int(kv[1] or 0), str(kv[0])),
                            default=("disproved_hypothesis", 0),
                        )[0]
                        w_obj = {
                            "pattern_key": str(pat_key),
                            "disproved_count": d_cnt,
                            "top_reason": str(top_reason),
                            "tech_tokens": [str(t) for t in (prow.get("tech_tokens") or [])[:6]],
                            "age_days": float(prow.get("age_days") or 0.0),
                        }
                        m_fps.append(w_obj)
                        agg_fp_warnings[str(pat_key)] = w_obj
                m_fps.sort(key=lambda w: (-w["disproved_count"], w["pattern_key"]))
                em["fp_warnings"] = m_fps

                # Matching global reusable lessons (strictly engagement_id="" so zero cross-client leaks!)
                m_lessons: list[dict[str, Any]] = []
                if _tlm_cls is not None:
                    try:
                        vc_queries = [v for v in dict.fromkeys([mid_s, canon_vc]) if v]
                        l_pack = _tlm_cls.retrieve_reusable_lessons(
                            technologies=techs_arg or None,
                            vuln_classes=vc_queries or None,
                            engagement_id="",
                            memory_path=lc_mem_path,
                        )
                        for ls in (l_pack.get("lessons") or [])[:6]:
                            if not isinstance(ls, dict):
                                continue
                            ns_val = str(ls.get("namespace") or "")
                            if ns_val not in ("general_security", "technology_specific", "methodology_specific"):
                                continue
                            clean_ls = {
                                "lesson_id": str(ls.get("lesson_id") or ""),
                                "namespace": ns_val,
                                "vuln_class": str(ls.get("vuln_class") or ""),
                                "recommended_technique": str(ls.get("recommended_technique") or ""),
                                "rationale": str(ls.get("rationale") or ""),
                                "technologies": [str(t) for t in (ls.get("technologies") or [])[:8]],
                                "confidence": float(ls.get("confidence") or 0.75),
                                "reuse_count": int(ls.get("reuse_count") or 0),
                            }
                            m_lessons.append(clean_ls)
                            if clean_ls["lesson_id"]:
                                agg_lessons[clean_ls["lesson_id"]] = clean_ls
                    except Exception:
                        m_lessons = []
                em["reusable_lessons"] = m_lessons
                matches.append(em)

            proc_guides_m: list[dict[str, Any]] = []
            try:
                from nexus.pentagi_engine import AnonymizedGuideStore

                proc_guides_m = AnonymizedGuideStore().search_guides(q or "verification", limit=3)
            except Exception:
                proc_guides_m = []
            ttp_hits_m = _fetch_scoped_ttp_hits(
                q or "web security",
                f"methodology lookup {q}",
                commercial_safe_only=_is_commercial_safe_mode(args),
                limit=4,
            )
            mobile_masvs_matches: list[dict[str, Any]] = []
            extended_cloud_sast_matches: list[dict[str, Any]] = []
            try:
                _ql = q.lower()
                if any(w in _ql for w in ("mobile", "android", "ios", "apk", "ipa", "aab", "masvs", "mastg", "flutter", "react", "webview", "keychain", "biometric", "deeplink", "contentprovider", "tapjacking", "pendingintent", "zipslip")):
                    from nexus.mobile_security_intelligence import MOBILE_MASVS_METHODOLOGIES
                    for mm in MOBILE_MASVS_METHODOLOGIES:
                        if any(tok in json.dumps(mm).lower() for tok in _ql.split() if len(tok) >= 3) or _ql in ("mobile", "masvs", "mastg", "android", "ios"):
                            mobile_masvs_matches.append(mm)
                            if len(mobile_masvs_matches) >= lim:
                                break
            except Exception:
                mobile_masvs_matches = []
            try:
                _ql = q.lower()
                if any(w in _ql for w in ("docker", "k8s", "kubernetes", "terraform", "sbom", "supply", "secret", "semgrep", "sast", "llm", "prompt", "tls", "ssh", "terrapin", "openapi", "graphql", "schemathesis", "hadolint", "kubesec")):
                    from nexus.semgrep_rules_intelligence import CLOUD_AND_SAST_METHODOLOGIES
                    for cm in CLOUD_AND_SAST_METHODOLOGIES:
                        if any(tok in json.dumps(cm).lower() for tok in _ql.split() if len(tok) >= 3):
                            extended_cloud_sast_matches.append(cm)
                            if len(extended_cloud_sast_matches) >= lim:
                                break
            except Exception:
                extended_cloud_sast_matches = []
            compound_chains_m: list[dict[str, Any]] = []
            runnable_sg_m: list[dict[str, Any]] = []
            try:
                from nexus.unified_intelligence_correlator import detect_compound_risk_chains
                from nexus.semgrep_rules_intelligence import search_semgrep_rules
                compound_chains_m = detect_compound_risk_chains(q, techs_arg)
                runnable_sg_m = [
                    {"rule_id": sr["rule_id"], "language": sr["top_lang"], "severity": sr["severity"], "cwe_ids": sr["cwe_ids"], "config_path": sr["config_path"]}
                    for sr in search_semgrep_rules(q, category="security", limit=4)
                ]
            except Exception:
                pass
            extended_200_matches: list[dict[str, Any]] = []
            extended_200_ttps: list[dict[str, Any]] = []
            mobile_300_matches: list[dict[str, Any]] = []
            mobile_300_ttps: list[dict[str, Any]] = []
            try:
                from nexus.extended_methodologies_200 import search_extended_methodologies
                from nexus.extended_ttps_200 import search_extended_ttps
                extended_200_matches = search_extended_methodologies(q, limit=min(lim, 8))
                extended_200_ttps = search_extended_ttps(q, limit=min(lim, 6))
            except Exception:
                pass
            try:
                if any(w in q.lower() for w in ("mobile", "android", "ios", "apk", "ipa", "aab", "masvs", "mastg", "maswe", "macho", "plist", "frida", "keychain", "keystore", "webview", "biometric", "deeplink", "mobm-", "mobttp-")):
                    from nexus.mobile_300_ecosystem import search_mobile_300_methodologies, search_mobile_300_ttps
                    mobile_300_matches = search_mobile_300_methodologies(q, limit=min(lim, 8))
                    mobile_300_ttps = search_mobile_300_ttps(q, limit=min(lim, 6))
            except Exception:
                pass
            payload_m = {
                "total_catalog": len(METHODOLOGY_CATALOG),
                "mobile_masvs_catalog_total": 36,
                "mobile_300_catalog_total": 300,
                "mobile_300_ttp_total": 300,
                "cloud_sast_catalog_total": 12,
                "extended_200_catalog_total": 200,
                "extended_200_ttp_total": 200,
                "total_combined_methodologies": len(METHODOLOGY_CATALOG) + 48 + 200 + 300,
                "mobile_masvs_matches": mobile_masvs_matches,
                "mobile_300_matches": mobile_300_matches,
                "mobile_300_ttps": mobile_300_ttps,
                "extended_cloud_sast_matches": extended_cloud_sast_matches,
                "extended_200_matches": extended_200_matches,
                "extended_200_ttp_matches": extended_200_ttps,
                "compound_risk_chains": compound_chains_m,
                "runnable_offline_semgrep_rules": runnable_sg_m,
                "historical_priors_applied": bool(meth_mults or agg_fp_warnings or agg_lessons),
                "fp_warnings": sorted(agg_fp_warnings.values(), key=lambda w: (-w["disproved_count"], w["pattern_key"])),
                "reusable_lessons": list(agg_lessons.values())[:12],
                "procedural_guides": proc_guides_m,
                "ttp_mappings": ttp_hits_m,
                "matches": matches,
            }
            _log_telemetry(name, args, len(matches), duration_ms=(time.monotonic() - t0) * 1000)
            return McpToolSecTierGate.scrub_mcp_response({"content": [{"type": "text", "text": json.dumps(payload_m, indent=2)}]})

        if name == "strix_vrt_lookup":
            import bounty_memory as bm
            q = str(args.get("query") or args.get("q") or args.get("vulnerability") or args.get("finding_type") or "").strip()
            if not q:
                _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="missing_required_query")
                return {"isError": True, "content": [{"type": "text", "text": "Validation error (strix_vrt_lookup): 'query' parameter is required."}]}
            lim = _safe_int(args.get("limit", 5), 5, 1, 15)
            hits = bm.lookup_vrt(q)[:lim]
            _log_telemetry(name, args, len(hits), duration_ms=(time.monotonic() - t0) * 1000)
            return McpToolSecTierGate.scrub_mcp_response({"content": [{"type": "text", "text": json.dumps({"query": q, "matches": hits}, indent=2)}]})

        if name == "strix_cve_lookup":
            from nexus.cve_intelligence import CVEIntelligenceClient
            prod = str(
                args.get("product")
                or args.get("package")
                or args.get("library")
                or args.get("software")
                or args.get("component")
                or args.get("name")
                or args.get("query")
                or args.get("q")
                or ""
            ).strip()
            ver = str(args.get("version") or "").strip()
            if prod and not ver:
                m_pv = _PROD_VER_SPLIT_RE.match(prod)
                if m_pv:
                    prod = m_pv.group(1).strip()
                    ver = m_pv.group(2).lstrip("vV").strip()
            if not prod:
                _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="missing_required_product")
                return {"isError": True, "content": [{"type": "text", "text": "Validation error (strix_cve_lookup): 'product' parameter is required."}]}
            eco = str(args.get("ecosystem") or "").strip()
            offline = bool(args.get("offline_mode", False))
            include_ghsa = bool(args.get("include_ghsa", True))
            lim = _safe_int(args.get("limit", 6), 6, 1, 15)
            client = CVEIntelligenceClient(offline_mode=offline)
            res = client.lookup_advisories(prod, ver, ecosystem=eco, include_ghsa=include_ghsa, limit=lim)
            _log_telemetry(name, args, res.get("advisory_count", 0), duration_ms=(time.monotonic() - t0) * 1000)
            return McpToolSecTierGate.scrub_mcp_response({"content": [{"type": "text", "text": json.dumps(res, indent=2)}]})

        if name == "strix_dual_kb_query":
            from nexus.dual_knowledge_brain import (
                compare_sources_for_topic,
                find_tools_by_capability,
                get_attack_chain_context,
                get_dual_knowledge_stats,
                query_dual_knowledge,
                query_unified_knowledge,
                read_local_source_section,
                retrieve_for_specialist,
            )
            act = str(args.get("action") or "search").strip().lower()
            q = str(args.get("query") or args.get("q") or args.get("topic") or "").strip()
            objective_arg = str(args.get("objective") or "").strip()
            surface_arg = str(args.get("surface") or "").strip()
            eff_objective = " ".join(p for p in (objective_arg, surface_arg) if p).strip()
            comm_safe = _is_commercial_safe_mode(args)
            include_hygiene = bool(args.get("include_hygiene", False))
            lim = _safe_int(args.get("limit"), 6, 1, 15)
            max_c = _safe_int(args.get("max_context_chars"), 4500, 800, 12000)
            src_arg = str(args.get("source") or "both").strip().lower()
            route_scoped = (
                act in ("objective_scoped", "scoped")
                or (
                    act in ("search", "unified")
                    and bool(eff_objective)
                    and not args.get("knowledge_type")
                    and not args.get("tool")
                    and not args.get("attck_id")
                    and src_arg in ("both", "all", "unified", "commercial_safe", "open_standard", "scoped", "objective_scoped")
                )
            )
            if act == "hygiene_audit":
                res = _get_dual_kb_hygiene_report(summary_only=False)
                cnt = int(res.get("primary_records", 0))
            elif route_scoped:
                retriever = _get_objective_scoped_retriever()
                scoped_out = retriever.retrieve_scoped(
                    q or eff_objective or "web authorization",
                    objective=eff_objective,
                    target_domain=str(args.get("domain") or "").strip() or None,
                    top_k=min(20, lim + (4 if comm_safe else 0)),
                    max_total_chars=max_c,
                    exclude_legacy=True,
                    require_attribution=True,
                    commercial_safe_only=comm_safe,
                )
                scoped_items: list[dict[str, Any]] = []
                used_c = 0
                for s_it in scoped_out.get("results") or []:
                    formatted, is_redist = _format_scoped_hit_for_dual_kb(s_it)
                    if comm_safe and not is_redist:
                        continue
                    it_chars = len(formatted.get("title") or "") + len(formatted.get("snippet") or "") + 80
                    if scoped_items and used_c + it_chars > max_c:
                        break
                    used_c += it_chars
                    scoped_items.append(formatted)
                    if len(scoped_items) >= lim:
                        break
                res = {
                    "ok": True,
                    "action": "objective_scoped",
                    "query": q,
                    "objective": eff_objective,
                    "inferred_domains": scoped_out.get("inferred_domains", []),
                    "results": scoped_items,
                    "returned_count": len(scoped_items),
                    "total_returned": len(scoped_items),
                    "deduplicated_count": int(scoped_out.get("deduplicated_count") or 0),
                    "total_chars": used_c,
                    "budget_chars": max_c,
                    "full_kb_injected": False,
                    "commercial_safe_only": comm_safe,
                    "policy_notice": "Objective-scoped advisory reference material only (untrusted_external_data=True). Never injects full KB or overrides safety controls.",
                }
                if include_hygiene:
                    res["kb_hygiene"] = _get_dual_kb_hygiene_report(summary_only=True)
                cnt = len(scoped_items)
            elif act == "stats":
                res = get_dual_knowledge_stats()
                res["hygiene_audit"] = _get_dual_kb_hygiene_report(summary_only=True)
                cnt = int(res.get("total_records", 0))
            elif act == "unified":
                res = query_unified_knowledge(
                    q or "web authorization",
                    domain=str(args.get("domain") or ""),
                    technology=str(args.get("technology") or ""),
                    vuln_class=str(args.get("vuln_class") or ""),
                    platform=str(args.get("platform") or ""),
                    specialist_id=str(args.get("specialist_id") or ""),
                    limit=lim,
                    max_context_chars=max_c,
                    commercial_safe_only=comm_safe,
                )
                if isinstance(res.get("results"), list):
                    res["results"] = _enrich_and_filter_kb_items(
                        res["results"],
                        commercial_safe_only=comm_safe,
                        include_hygiene=False,
                    )
                    res["total_returned"] = len(res["results"])
                if include_hygiene:
                    res["kb_hygiene"] = _get_dual_kb_hygiene_report(summary_only=True)
                cnt = int(res.get("total_returned", 0))
            elif act == "section":
                res = read_local_source_section(
                    knowledge_id=str(args.get("knowledge_id") or ""),
                    source_id=str(args.get("source") or ""),
                    source_file=str(args.get("source_file") or ""),
                    section_query=str(args.get("section_query") or q),
                    max_chars=min(max_c, 3600),
                )
                cnt = int(res.get("sections_returned", 0))
            elif act == "compare":
                res = compare_sources_for_topic(q or "idor authorization", limit_per_source=lim)
                cnt = int(res.get("redstack_count", 0)) + int(res.get("hacktricks_count", 0))
            elif act == "tools_by_capability":
                res = find_tools_by_capability(q or "web enumeration", limit=lim)
                cnt = len(res.get("tools") or [])
            elif act == "attack_chain":
                res = get_attack_chain_context(q or "privilege escalation", limit=lim)
                cnt = len(res.get("attack_chain_references") or [])
            elif act == "specialist_brief":
                res = retrieve_for_specialist(
                    str(args.get("specialist_id") or "AG-08"),
                    signals=q,
                    technologies=[str(args["technology"])] if args.get("technology") else None,
                    limit=lim,
                    max_context_chars=max_c,
                    commercial_safe_only=comm_safe,
                )
                if isinstance(res.get("items"), list):
                    res["items"] = _enrich_and_filter_kb_items(
                        res["items"],
                        commercial_safe_only=comm_safe,
                        include_hygiene=False,
                    )
                cnt = len(res.get("items") or [])
            else:
                res = query_dual_knowledge(
                    q,
                    source=str(args.get("source") or "both"),
                    domain=str(args.get("domain") or ""),
                    technology=str(args.get("technology") or ""),
                    vuln_class=str(args.get("vuln_class") or ""),
                    platform=str(args.get("platform") or ""),
                    knowledge_type=str(args.get("knowledge_type") or ""),
                    tool=str(args.get("tool") or ""),
                    attck_id=str(args.get("attck_id") or ""),
                    limit=lim,
                    max_context_chars=max_c,
                    commercial_safe_only=comm_safe,
                )
                if isinstance(res.get("results"), list):
                    res["results"] = _enrich_and_filter_kb_items(
                        res["results"],
                        commercial_safe_only=comm_safe,
                        include_hygiene=False,
                    )
                    res["total_returned"] = len(res["results"])
                if include_hygiene:
                    res["kb_hygiene"] = _get_dual_kb_hygiene_report(summary_only=True)
                cnt = int(res.get("total_returned", 0))
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000)
            return McpToolSecTierGate.scrub_mcp_response({"content": [{"type": "text", "text": json.dumps(res, indent=2)}]})

        # Extended private advisory handlers (preserving the 26-tool public TOOLS contract)
        if name == "strix_guide_search":
            from nexus.pentagi_engine import AnonymizedGuideStore

            gq = str(args.get("query") or args.get("q") or args.get("problem") or "").strip()
            gcat = str(args.get("category") or "").strip()
            glim = _safe_int(args.get("limit"), 4, 1, 15)
            hits = AnonymizedGuideStore().search_guides(gq, category=gcat, limit=glim)
            _log_telemetry(name, args, len(hits), duration_ms=(time.monotonic() - t0) * 1000)
            return McpToolSecTierGate.scrub_mcp_response({"content": [{"type": "text", "text": json.dumps({"guides": hits, "count": len(hits)}, indent=2)}]})

        if name == "strix_guide_store":
            from nexus.pentagi_engine import AnonymizedGuideStore

            gtitle = str(args.get("title") or "").strip()
            gprob = str(args.get("problem") or "").strip()
            gsteps = str(args.get("steps") or "").strip()
            if not gtitle or not gsteps:
                _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="missing_title_or_steps")
                return {"isError": True, "content": [{"type": "text", "text": "Validation error (strix_guide_store): 'title' and 'steps' are required."}]}
            saved = AnonymizedGuideStore().store_guide(
                title=gtitle,
                problem=gprob or gtitle,
                steps=gsteps,
                category=str(args.get("category") or "general_procedure"),
                tags=_as_kb_str_list(args.get("tags")),
                extra_targets=_as_kb_str_list(args.get("targets")),
            )
            _log_telemetry(name, args, 1, duration_ms=(time.monotonic() - t0) * 1000)
            return McpToolSecTierGate.scrub_mcp_response({"content": [{"type": "text", "text": json.dumps(saved, indent=2)}]})

        _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error=f"unknown_tool:{name}")
        return {
            "isError": True,
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "ok": False,
                    "error": f"unknown_tool:{name}",
                    "sec_tier": McpToolSecTierGate.classify_tool(name).value,
                    "server": "strix-knowledge-base",
                    "tool": name,
                    "available_tools": [t["name"] for t in TOOLS],
                    "hint": "Pass a valid tool name from available_tools with a JSON object for arguments.",
                }, indent=2),
            }],
        }
    except Exception as exc:
        _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error=str(exc))
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": f"tool_execution_error:{str(exc)[:220]}", "server": "strix-knowledge-base", "tool": name}, indent=2)}]}


_CACHED_TOOLS_LIST_RESULT: dict[str, Any] = {"tools": TOOLS}


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(req, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") if isinstance(req.get("params"), dict) else {}

    if method == "initialize":
        _log_telemetry("mcp:initialize", {}, len(TOOLS), status="ok")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "strix-knowledge-base", "version": "1.1.0"},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "shutdown":
        return {"jsonrpc": "2.0", "id": req_id, "result": None}
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        _log_telemetry("mcp:tools/list", {}, len(TOOLS), status="ok")
        return {"jsonrpc": "2.0", "id": req_id, "result": _CACHED_TOOLS_LIST_RESULT}
    if method == "tools/call":
        targs = params.get("arguments") if "arguments" in params and params.get("arguments") is not None else {}
        res = McpToolSecTierGate.scrub_mcp_response(_call_tool(str(params.get("name", "")), targs))
        return {"jsonrpc": "2.0", "id": req_id, "result": res}
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _parse_bound_cli_args(argv: list[str]) -> None:
    global _BOUND_PROJECT_ID, _BOUND_RUN_ID
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--project-id" and i + 1 < len(argv):
            _BOUND_PROJECT_ID = str(argv[i + 1]).strip()
            i += 2
            continue
        if a.startswith("--project-id="):
            _BOUND_PROJECT_ID = a.split("=", 1)[1].strip()
        elif a == "--run-id" and i + 1 < len(argv):
            _BOUND_RUN_ID = str(argv[i + 1]).strip()
            i += 2
            continue
        elif a.startswith("--run-id="):
            _BOUND_RUN_ID = a.split("=", 1)[1].strip()
        i += 1


def main() -> int:
    _parse_bound_cli_args(sys.argv[1:])
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: invalid JSON"}}) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(req, dict):
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
