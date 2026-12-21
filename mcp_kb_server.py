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
import sys
import time
from pathlib import Path
from typing import Any

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent))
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
                "source": {"type": "string", "default": "all", "description": "all | strix_kb | redstack_vault | hacktricks | both"},
                "limit": {"type": "integer", "default": 5},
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
                    "enum": ["unified", "search", "compare", "section", "tools_by_capability", "attack_chain", "specialist_brief", "stats"],
                    "description": "unified | search | compare | section | tools_by_capability | attack_chain | specialist_brief | stats",
                },
                "query": {"type": "string", "default": "", "description": "Security question, topic, vulnerability class, or capability"},
                "q": {"type": "string", "default": "", "description": "Alias for query"},
                "topic": {"type": "string", "default": "", "description": "Alias for query/topic"},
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
            },
        },
    },
]


from nexus.mcp_observability import record_mcp_invocation, safe_int, validate_tool_arguments  # noqa: E402

_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    str(t.get("name") or ""): dict(t.get("inputSchema") or {})
    for t in TOOLS
    if isinstance(t, dict) and t.get("name")
}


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
            include_dual = bool(args.get("include_dual_kb", True)) and src_filter != "strix_kb" and not kind_filter and not repo_filter
            res: list[dict[str, Any]] = []
            want_ext_first = (
                src_filter in ("anthropic_skills", "burpai", "anthropic_burpai")
                or kind_filter in ("anthropic_cybersec_skill", "burp_ai_agent")
                or any(k in repo_filter.lower() for k in ("anthropic", "mukul975", "burp-ai-agent", "six2dez"))
                or any(k in q.lower() for k in ("burpai", "burp-ai-agent", "priv-05", "tripwire"))
            )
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
            if len(res) < lim and src_filter in ("all", "strix_kb"):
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
            if len(res) < lim and include_dual:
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
                            commercial_safe_only=bool(args.get("commercial_safe_only", False)),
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
            if len(res) < lim and not want_ext_first and src_filter == "all":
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
            _log_telemetry(name, args, len(res), duration_ms=(time.monotonic() - t0) * 1000)
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        if name == "strix_kb_lookup_id":
            ext_id = str(args.get("external_id") or args.get("id") or args.get("cwe") or args.get("capec") or args.get("wstg") or "").strip()
            if not ext_id:
                _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="missing_required_external_id")
                return {"isError": True, "content": [{"type": "text", "text": "Validation error (strix_kb_lookup_id): 'external_id' (e.g. CWE-639, T1190, WSTG-ATHZ-02) is required."}]}
            res = kb.lookup_external_id(ext_id)
            res_list: list[Any] = list(res) if isinstance(res, list) else ([res] if res else [])
            try:
                from nexus.anthropic_skills_mapper import lookup_extended_by_external_id

                for xr in lookup_extended_by_external_id(ext_id, limit=8):
                    res_list.append(xr)
            except Exception:
                pass
            cnt = len(res_list)
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000)
            return {"content": [{"type": "text", "text": json.dumps(res_list, indent=2)}]}

        if name == "strix_route_skills":
            target = str(args.get("target") or args.get("url") or args.get("domain") or "https://example.local")
            ctx = str(args.get("context") or args.get("instruction") or args.get("surface") or args.get("query") or "").strip()
            if not ctx:
                _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="missing_required_context")
                return {"isError": True, "content": [{"type": "text", "text": "Validation error (strix_route_skills): 'context' describing the discovered surface or task is required."}]}
            cat = skill_selector.discover_custom_skills(STRIX_DIR / "skills")
            sigs = skill_selector.analyze_targets([target])
            ints = skill_selector.analyze_instruction(ctx)
            mode, root_sk, sub_sk, _ = skill_selector.select_skills(cat, sigs, ints, ctx)
            agent_map = skill_selector.build_specialist_agent_map(cat, sigs | ints)
            ext_sk = skill_selector.route_extended_anthropic_skills(ctx, limit=6)
            out = {
                "mode": mode,
                "root_skills": root_sk,
                "subagent_skills": sub_sk,
                "specialist_agent_map": agent_map,
                "anthropic_818_matched_skills": ext_sk,
                "burp_ai_passive_capabilities": [
                    "PRIV-05 JSON-escaped CRLF HTTP header redaction + Host-first keyed HMAC-SHA256 hostname aliasing",
                    "SC3 no-leak 13-shape + Shannon bits/char SecretTripwire pre-send gate",
                    "Zero-traffic passive HTTP analyzer (CWE-444 smuggling, CWE-352 CSRF, CWE-502 serialized sinks, CWE-434 upload, CWE-1004 cookie, CWE-942 CORS, CWE-209 error leak, JS endpoint extractor)",
                    "SharedScanKnowledgeBase + McpToolSecTierGate + ProviderEgressGate",
                ],
                "policy_note": "External skills are advisory only and never override enterprise/safety.py.",
            }
            _log_telemetry(name, args, len(root_sk) + len(sub_sk) + len(ext_sk), duration_ms=(time.monotonic() - t0) * 1000)
            return {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}

        if name == "strix_methodology_lookup":
            from nexus.methodology_catalog import METHODOLOGY_CATALOG
            from nexus.native_bridge import _enrich_methodology_for_native, _load_tool_health_index
            q = str(args.get("query") or args.get("methodology_id") or args.get("id") or args.get("category") or "").strip().lower()
            mode_f = str(args.get("execution_mode") or "").strip().lower()
            lim = _safe_int(args.get("limit", 8), 8, 1, 25)
            th = _load_tool_health_index()
            matches = []
            for m in METHODOLOGY_CATALOG:
                if mode_f and mode_f != "full" and str(m.get("execution_mode", "")).lower() != mode_f:
                    continue
                blob = f"{m.get('id','')} {m.get('label','')} {m.get('category','')} {m.get('description','')}".lower()
                if not q or q in blob or all(tok in blob for tok in q.split() if len(tok) >= 3):
                    matches.append(_enrich_methodology_for_native(m, th))
                    if len(matches) >= lim:
                        break
            _log_telemetry(name, args, len(matches), duration_ms=(time.monotonic() - t0) * 1000)
            return {"content": [{"type": "text", "text": json.dumps({"total_catalog": len(METHODOLOGY_CATALOG), "matches": matches}, indent=2)}]}

        if name == "strix_vrt_lookup":
            import bounty_memory as bm
            q = str(args.get("query") or args.get("q") or args.get("vulnerability") or args.get("finding_type") or "").strip()
            if not q:
                _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="missing_required_query")
                return {"isError": True, "content": [{"type": "text", "text": "Validation error (strix_vrt_lookup): 'query' parameter is required."}]}
            lim = _safe_int(args.get("limit", 5), 5, 1, 15)
            hits = bm.lookup_vrt(q)[:lim]
            _log_telemetry(name, args, len(hits), duration_ms=(time.monotonic() - t0) * 1000)
            return {"content": [{"type": "text", "text": json.dumps({"query": q, "matches": hits}, indent=2)}]}

        if name == "strix_cve_lookup":
            from nexus.cve_intelligence import CVEIntelligenceClient
            prod = str(args.get("product") or "").strip()
            if not prod:
                _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error="missing_required_product")
                return {"isError": True, "content": [{"type": "text", "text": "Validation error (strix_cve_lookup): 'product' parameter is required."}]}
            ver = str(args.get("version") or "").strip()
            eco = str(args.get("ecosystem") or "").strip()
            offline = bool(args.get("offline_mode", False))
            include_ghsa = bool(args.get("include_ghsa", True))
            lim = _safe_int(args.get("limit", 6), 6, 1, 15)
            client = CVEIntelligenceClient(offline_mode=offline)
            res = client.lookup_advisories(prod, ver, ecosystem=eco, include_ghsa=include_ghsa, limit=lim)
            _log_telemetry(name, args, res.get("advisory_count", 0), duration_ms=(time.monotonic() - t0) * 1000)
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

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
            lim = _safe_int(args.get("limit"), 6, 1, 15)
            max_c = _safe_int(args.get("max_context_chars"), 4500, 800, 12000)
            if act == "stats":
                res = get_dual_knowledge_stats()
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
                    commercial_safe_only=bool(args.get("commercial_safe_only", False)),
                )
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
                    commercial_safe_only=bool(args.get("commercial_safe_only", False)),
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
                    commercial_safe_only=bool(args.get("commercial_safe_only", False)),
                )
                cnt = int(res.get("total_returned", 0))
            _log_telemetry(name, args, cnt, duration_ms=(time.monotonic() - t0) * 1000)
            return {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}

        _log_telemetry(name, args, 0, status="error", duration_ms=(time.monotonic() - t0) * 1000, error=f"unknown_tool:{name}")
        return {
            "isError": True,
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "ok": False,
                    "error": f"unknown_tool:{name}",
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
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        _log_telemetry("mcp:tools/list", {}, len(TOOLS), status="ok")
        return {"jsonrpc": "2.0", "id": req_id, "result": _CACHED_TOOLS_LIST_RESULT}
    if method == "tools/call":
        targs = params.get("arguments") if "arguments" in params and params.get("arguments") is not None else {}
        res = _call_tool(str(params.get("name", "")), targs)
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
