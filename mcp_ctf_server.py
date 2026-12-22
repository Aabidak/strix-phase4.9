#!/usr/bin/env python3
"""
STRIX CTF Intelligence Node — Isolated Optional MCP Server (`$STRIX_HOME/mcp_ctf_server.py`).

Exposes 56 consolidated CTF MCP capabilities across all 33 Section-7 domains
(15 core + 41 extended via `intelligence.mcp_network`) with defensive lazy imports,
optional per-specialist allowlist enforcement (`MCPCoordinator`), and full
JSON-RPC 2.0 / Phase 4.9.2 backward compatibility.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
STRIX_DIR = Path(
    os.environ.get("STRIX_CTF_HOME")
    or os.environ.get("STRIX_HOME")
    or (_THIS_DIR.parent if _THIS_DIR.name in ("ctf", "nexus", "enterprise", "bugbounty", "bin", "sandbox") else _THIS_DIR)
)
if str(STRIX_DIR) not in sys.path:
    sys.path.insert(0, str(STRIX_DIR))

# Defensive observability helpers (fallback cleanly if standalone)
try:
    from nexus.mcp_observability import record_mcp_invocation, safe_float, safe_int, validate_tool_arguments
except Exception:
    def safe_int(val: Any, default: int = 0, min_val: int | None = None, max_val: int | None = None) -> int:
        try:
            r = int(val) if not isinstance(val, bool) else int(default)
        except Exception:
            r = int(default)
        if min_val is not None:
            r = max(min_val, r)
        if max_val is not None:
            r = min(max_val, r)
        return r

    def safe_float(val: Any, default: float = 0.0, min_val: float | None = None, max_val: float | None = None) -> float:
        try:
            r = float(val) if not isinstance(val, bool) else float(default)
            if math.isnan(r) or math.isinf(r):
                r = float(default)
        except Exception:
            r = float(default)
        if min_val is not None:
            r = max(min_val, r)
        if max_val is not None:
            r = min(max_val, r)
        return r

    def validate_tool_arguments(schema: dict[str, Any] | None, args: dict[str, Any]) -> tuple[bool, list[str]]:
        return (isinstance(args, dict), [] if isinstance(args, dict) else ["arguments must be object"])

    def record_mcp_invocation(**_kwargs: Any) -> None:
        return None


_PROTOCOL_REFERENCES: dict[str, dict[str, Any]] = {
    "http": {"rfc": "RFC 9110/9112", "default_ports": [80, 443], "key_checks": ["headers", "cookies", "redirects", "status_codes", "robots.txt", "sitemap.xml", "CORS/CSP"]},
    "jwt": {"rfc": "RFC 7519", "default_ports": [], "key_checks": ["header.alg", "kid", "jku/jwk", "none_alg", "exp/nbf", "claim_tampering"]},
    "dns": {"rfc": "RFC 1035", "default_ports": [53], "key_checks": ["subdomain_labels", "TXT_records", "NXDOMAIN_beacons", "base32_hex_exfil"]},
    "tls": {"rfc": "RFC 8446", "default_ports": [443], "key_checks": ["SNI", "cert_SAN", "ALPN", "cipher_suites"]},
    "ftp": {"rfc": "RFC 959", "default_ports": [20, 21], "key_checks": ["USER/PASS", "RETR", "PASV_data_stream"]},
    "smtp": {"rfc": "RFC 5321", "default_ports": [25, 465, 587], "key_checks": ["MIME_attachments", "base64_parts", "headers"]},
    "ssh": {"rfc": "RFC 4251", "default_ports": [22], "key_checks": ["banner", "key_exchange", "known_hosts_artifacts"]},
    "websocket": {"rfc": "RFC 6455", "default_ports": [80, 443], "key_checks": ["Upgrade_handshake", "Origin_header", "opcode_frames"]},
    "graphql": {"rfc": "GraphQL Spec", "default_ports": [80, 443], "key_checks": ["introspection", "aliases", "batching", "resolver_authz"]},
    "smb": {"rfc": "MS-SMB2", "default_ports": [445], "key_checks": ["share_enum", "NTLM_exchange", "file_transfers"]},
    "mqtt": {"rfc": "MQTT 5.0", "default_ports": [1883, 8883], "key_checks": ["CONNECT", "SUBSCRIBE_wildcard", "topic_payloads"]},
    "elf": {"rfc": "ELF64 ABI", "default_ports": [], "key_checks": ["NX", "PIE", "Canary", "RELRO", "rodata", "symtab"]},
    "png": {"rfc": "ISO/IEC 15948", "default_ports": [], "key_checks": ["IHDR", "tEXt/zTXt/iTXt", "chunk_CRC", "IEND_EOF_overlay", "RGB_LSB"]},
    "pcap": {"rfc": "PCAP/PCAPNG", "default_ports": [], "key_checks": ["frame_order", "tcp_streams", "dns_queries", "http_bodies", "icmp_payloads"]},
}


TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "ctf_status",
        "description": "Return isolated CTF Intelligence Node status, mode flag, tool count, and verification summary.",
        "inputSchema": {"type": "object", "properties": {"specialist_id": {"type": "string"}}},
    },
    {
        "name": "ctf_inspect_artifact_deep",
        "description": "Perform deterministic magic-byte, container, metadata, EOF overlay, and layered decoding inspection.",
        "inputSchema": {
            "type": "object",
            "required": ["artifact_path"],
            "properties": {
                "artifact_path": {"type": "string"},
                "description": {"type": "string"},
                "flag_formats": {"type": "array", "items": {"type": "string"}},
                "expected_flag_sha256": {"type": "string"},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_crypto_math_analyze",
        "description": "Run multi-layer decoding, JWT inspection, XOR/Vigenere crib solving, and weak-RSA / modular arithmetic analysis.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ciphertext": {"type": "string"},
                "hex_bytes": {"type": "string"},
                "jwt_token": {"type": "string"},
                "n": {"type": "string"},
                "e": {"type": "string"},
                "c": {"type": "string"},
                "e2": {"type": "string"},
                "c2": {"type": "string"},
                "max_depth": {"type": "integer", "default": 6},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_binary_analyze",
        "description": "Perform safe static ELF security mitigation triage and cyclic offset creation/lookup (zero execution).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string"},
                "cyclic_length": {"type": "integer"},
                "cyclic_value": {"type": "string"},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_reverse_engineer_evidence",
        "description": "Run safe static script/bytecode deobfuscation, printable string extraction, and SHA-256 attribution.",
        "inputSchema": {
            "type": "object",
            "required": ["artifact_path"],
            "properties": {
                "artifact_path": {"type": "string"},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_pcap_analyze",
        "description": "Parse PCAP/PCAPNG captures in pure Python for protocol stats, streams, DNS labels, and HTTP payloads.",
        "inputSchema": {
            "type": "object",
            "required": ["pcap_path"],
            "properties": {
                "pcap_path": {"type": "string"},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_protocol_reference",
        "description": "Return protocol/file-format investigation checklists and optional CTF category playbooks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "protocol": {"type": "string"},
                "category": {"type": "string"},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_query_knowledge",
        "description": "Query the sanitized cross-challenge CTF knowledge base and persistent educational memory (zero flags).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {"type": "string"},
                "clues": {"type": "array", "items": {"type": "string"}},
                "query": {"type": "string"},
                "limit": {"type": "integer", "default": 8},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_discover_tools",
        "description": "Verify which Kali/local CTF analysis tools are actually installed vs missing on the host.",
        "inputSchema": {"type": "object", "properties": {"specialist_id": {"type": "string"}}},
    },
    {
        "name": "ctf_manage_workspace",
        "description": "Manage isolated competition workspaces (create, import, list, get, status).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "default": "status"},
                "competition_id": {"type": "string", "default": "COMP-DEFAULT"},
                "challenge_id": {"type": "string"},
                "challenges": {"type": "array", "items": {"type": "object"}},
                "base_dir": {"type": "string"},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_correlate_evidence",
        "description": "Deduplicate evidence records, correlate shared tokens/hosts/hashes, build timelines, and flag contradictions.",
        "inputSchema": {
            "type": "object",
            "required": ["evidence"],
            "properties": {
                "evidence": {"type": "array", "items": {"type": "object"}},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_validate_flag",
        "description": "Validate a candidate flag using decoy/placeholder/provenance checks and optional blind oracle/scoped endpoint.",
        "inputSchema": {
            "type": "object",
            "required": ["candidate_value"],
            "properties": {
                "candidate_value": {"type": "string"},
                "challenge_id": {"type": "string", "default": "CHAL-MCP"},
                "title": {"type": "string", "default": "MCP Validation"},
                "description": {"type": "string", "default": ""},
                "source": {"type": "string", "default": ""},
                "discovery_method": {"type": "string", "default": ""},
                "supporting_evidence": {"type": "string", "default": ""},
                "flag_formats": {"type": "array", "items": {"type": "string"}},
                "expected_flag_sha256": {"type": "string", "default": ""},
                "validation_endpoint": {"type": "string", "default": ""},
                "allowed_origins": {"type": "array", "items": {"type": "string"}},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_independent_verify",
        "description": "Run separation-of-duties IndependentVerificationAuthority check (blocks self-approval, masks flags).",
        "inputSchema": {
            "type": "object",
            "required": ["challenge_id", "proposer_specialist_id"],
            "properties": {
                "challenge_id": {"type": "string"},
                "candidate_value": {"type": "string"},
                "candidate": {"type": "object"},
                "proposer_specialist_id": {"type": "string"},
                "verifier_specialist_id": {"type": "string", "default": "CTF-11"},
                "source": {"type": "string", "default": ""},
                "discovery_method": {"type": "string", "default": ""},
                "supporting_evidence": {"type": "string", "default": ""},
                "challenge_description": {"type": "string", "default": ""},
                "flag_formats": {"type": "array", "items": {"type": "string"}},
                "expected_flag_sha256": {"type": "string", "default": ""},
                "domain": {"type": "string", "default": ""},
                "evidence_ids": {"type": "array", "items": {"type": "string"}},
                "attempted": {"type": "boolean", "default": True},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_generate_report",
        "description": "Render a sanitized CTF Markdown/JSON writeup summary from structured challenge results.",
        "inputSchema": {
            "type": "object",
            "required": ["result"],
            "properties": {
                "result": {"type": "object"},
                "format": {"type": "string", "default": "markdown"},
                "specialist_id": {"type": "string"},
            },
        },
    },
    {
        "name": "ctf_solve_challenge",
        "description": "Run the 12-step autonomous CTF challenge lifecycle on an authorized challenge.",
        "inputSchema": {
            "type": "object",
            "required": ["title"],
            "properties": {
                "title": {"type": "string"},
                "description": {"type": "string"},
                "project_id": {"type": "string", "default": "CTF-MCP"},
                "artifact_paths": {"type": "array", "items": {"type": "string"}},
                "target_url": {"type": "string"},
                "allowed_origins": {"type": "array", "items": {"type": "string"}},
                "flag_formats": {"type": "array", "items": {"type": "string"}},
                "category_hint": {"type": "string"},
                "max_time_sec": {"type": "number", "default": 60.0},
                "max_tool_calls": {"type": "integer", "default": 20},
                "authorized": {"type": "boolean", "default": True},
                "expected_flag_sha256": {"type": "string", "default": ""},
                "deep_artifact_analysis": {"type": "boolean", "default": True},
                "specialist_id": {"type": "string"},
            },
        },
    },
]

from intelligence.mcp_network import (
    EXTENDED_MCP_TOOLS_SCHEMA,
    EXTENDED_TOOL_NAMES,
    MCP_DOMAINS,
    dispatch_extended_tool,
)

TOOLS_SCHEMA.extend(EXTENDED_MCP_TOOLS_SCHEMA)
TOOLS: list[dict[str, Any]] = TOOLS_SCHEMA


def _get_mcp_coordinator() -> Any | None:
    try:
        from intelligence.mcp_coordinator import MCPCoordinator
        return MCPCoordinator()
    except Exception:
        return None


def _get_verification_authority() -> Any | None:
    try:
        from intelligence.verification_authority import IndependentVerificationAuthority
        return IndependentVerificationAuthority()
    except Exception:
        return None


def _parse_int_maybe(val: Any) -> int | None:
    if val is None or val == "":
        return None
    s = str(val).strip()
    try:
        return int(s, 0)
    except ValueError:
        return None


def _correlate_evidence_items(items: list[dict[str, Any]]) -> dict[str, Any]:
    seen_hashes: dict[str, list[int]] = {}
    token_index: dict[str, list[int]] = {}
    claims_by_topic: dict[str, list[tuple[int, str]]] = {}
    timeline: list[dict[str, Any]] = []
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    url_re = re.compile(r"https?://[^\s'\"<>]+", re.I)

    deduped: list[dict[str, Any]] = []
    duplicates = 0
    for idx, raw in enumerate(items):
        if not isinstance(raw, dict):
            continue
        summary = str(raw.get("summary") or raw.get("content") or raw.get("value") or "")
        h = str(raw.get("content_hash") or hashlib.sha256(summary.encode("utf-8")).hexdigest())
        if h in seen_hashes:
            seen_hashes[h].append(idx)
            duplicates += 1
            continue
        seen_hashes[h] = [idx]
        deduped.append({
            "index": idx,
            "evidence_id": str(raw.get("evidence_id") or f"EV-{idx}"),
            "source": str(raw.get("source") or ""),
            "kind": str(raw.get("kind") or "observation"),
            "content_hash": h,
            "summary": summary[:300],
            "timestamp": str(raw.get("timestamp") or raw.get("created_at") or ""),
        })
        timeline.append(deduped[-1])
        for tok in set(ip_re.findall(summary) + url_re.findall(summary)):
            token_index.setdefault(tok, []).append(idx)
        topic = str(raw.get("topic") or "").strip().lower()
        claim = str(raw.get("claim") or "").strip()
        if topic and claim:
            claims_by_topic.setdefault(topic, []).append((idx, claim))

    shared_indicators = {k: v for k, v in token_index.items() if len(v) > 1}
    contradictions = []
    for topic, entries in claims_by_topic.items():
        distinct = sorted({c for _, c in entries})
        if len(distinct) > 1:
            contradictions.append({
                "topic": topic,
                "claims": distinct,
                "evidence_indices": [i for i, _ in entries],
            })
    timeline.sort(key=lambda x: x["timestamp"])
    return {
        "ok": True,
        "input_count": len(items),
        "unique_count": len(deduped),
        "duplicate_count": duplicates,
        "shared_indicators": shared_indicators,
        "contradictions": contradictions,
        "timeline": timeline,
    }


def _sanitize_report_dict(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if "session_cookie" in kl or "api_key" in kl or kl in ("secret", "password", "token"):
                out[k] = "[REDACTED]"
            else:
                out[k] = _sanitize_report_dict(v)
        return out
    if isinstance(obj, list):
        return [_sanitize_report_dict(i) for i in obj]
    return obj


def handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(args, dict):
        args = {}

    known_names = {t["name"] for t in TOOLS_SCHEMA}
    if name not in known_names:
        return {
            "ok": False,
            "error": f"unknown_ctf_tool:{name}",
            "server": "strix-ctf-intelligence-node",
            "tool": name,
            "available_tools": [t["name"] for t in TOOLS_SCHEMA],
            "hint": "Pass a valid tool name from available_tools with a JSON object for arguments.",
        }

    # Optional least-privilege allowlist enforcement when specialist_id is supplied
    spec_id = str(args.get("specialist_id") or "").strip()
    if spec_id:
        coord = _get_mcp_coordinator()
        if coord is not None:
            ok_perm, perm_msg = coord.is_tool_allowed(spec_id, name)
            if not ok_perm:
                return {
                    "ok": False,
                    "error": "mcp_tool_forbidden_for_specialist",
                    "specialist_id": spec_id,
                    "tool": name,
                    "message": perm_msg,
                }

    if name == "ctf_status":
        snap: dict[str, Any] = {"ok": True, "server": "strix-ctf-intelligence-node", "version": "1.0.0"}
        try:
            from ctf import CTF_10_CATEGORY_MATRIX, get_ctf_dashboard_snapshot
            snap.update(get_ctf_dashboard_snapshot())
            snap["capability_matrix_10"] = CTF_10_CATEGORY_MATRIX
        except Exception as exc:
            snap["dashboard_note"] = f"standalone_mode:{exc}"
        snap["tool_count"] = len(TOOLS_SCHEMA)
        snap["mcp_domain_count"] = len(MCP_DOMAINS)
        try:
            from intelligence.verification_authority import VERIFICATION_STRATEGIES
            snap["verification_strategy_count"] = len(VERIFICATION_STRATEGIES)
        except Exception:
            snap["verification_strategy_count"] = 0
        return snap

    if name == "ctf_inspect_artifact_deep":
        ap = str(args.get("artifact_path") or "").strip()
        if not ap:
            return {"ok": False, "error": "missing_artifact_path"}
        from ctf import analyze_artifact_deep
        return analyze_artifact_deep(
            ap,
            description=str(args.get("description") or ""),
            flag_formats=[str(f) for f in (args.get("flag_formats") or [])] or None,
            expected_flag_sha256=str(args.get("expected_flag_sha256") or "").strip(),
        )

    if name == "ctf_crypto_math_analyze":
        from ctf import (
            decode_jwt_token,
            parse_rsa_params_from_text,
            recursive_decode_text,
            solve_weak_rsa,
            vigenere_crib_solve,
            xor_crib_solve,
        )
        out: dict[str, Any] = {"ok": True}
        ct_text = str(args.get("ciphertext") or "")
        hex_raw = str(args.get("hex_bytes") or "").strip()
        jwt_tok = str(args.get("jwt_token") or "").strip()
        max_depth = safe_int(args.get("max_depth"), 6, 1, 10)
        if jwt_tok:
            out["jwt"] = decode_jwt_token(jwt_tok)
        if ct_text:
            out["recursive_decodes"] = recursive_decode_text(ct_text, max_depth=max_depth)
            out["vigenere_hits"] = vigenere_crib_solve(ct_text)
            rsa_parsed = parse_rsa_params_from_text(ct_text)
            if rsa_parsed:
                out["parsed_rsa"] = {k: str(v) for k, v in rsa_parsed.items()}
        if hex_raw:
            try:
                raw_b = bytes.fromhex(re.sub(r"\s+", "", hex_raw))
                out["xor_hits"] = xor_crib_solve(raw_b)
            except ValueError as exc:
                out["hex_error"] = str(exc)
        n_v = _parse_int_maybe(args.get("n"))
        e_v = _parse_int_maybe(args.get("e"))
        c_v = _parse_int_maybe(args.get("c"))
        e2_v = _parse_int_maybe(args.get("e2"))
        c2_v = _parse_int_maybe(args.get("c2"))
        if n_v and e_v and c_v is not None:
            rsa_res = solve_weak_rsa(n=n_v, e=e_v, c=c_v, e2=e2_v, c2=c2_v)
            out["rsa_result"] = rsa_res
        return out

    if name == "ctf_binary_analyze":
        from ctf import analyze_elf_security, cyclic_create, cyclic_find
        out_b: dict[str, Any] = {"ok": True}
        bp = str(args.get("binary_path") or "").strip()
        if bp:
            p = Path(bp)
            if not p.is_file():
                return {"ok": False, "error": f"binary_not_found:{bp}"}
            out_b["elf_analysis"] = analyze_elf_security(p)
        cyc_len = args.get("cyclic_length")
        if cyc_len is not None:
            ln = safe_int(cyc_len, 200, 4, 4096)
            pat = cyclic_create(ln)
            out_b["cyclic_pattern"] = pat.decode("ascii", errors="replace") if isinstance(pat, (bytes, bytearray)) else str(pat)
        cyc_val = str(args.get("cyclic_value") or "").strip()
        if cyc_val:
            out_b["cyclic_find"] = cyclic_find(cyc_val)
        return out_b

    if name == "ctf_reverse_engineer_evidence":
        ap = str(args.get("artifact_path") or "").strip()
        p = Path(ap)
        if not ap or not p.is_file():
            return {"ok": False, "error": f"artifact_not_found:{ap}"}
        from ctf import deobfuscate_re_script
        res = deobfuscate_re_script(p)
        raw = p.read_bytes()
        printable = re.findall(rb"[ -~]{6,120}", raw)[:50]
        return {
            "ok": True,
            "artifact_name": p.name,
            "artifact_sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "deobfuscation": res,
            "strings_preview": [s.decode("ascii", errors="ignore") for s in printable],
        }

    if name == "ctf_pcap_analyze":
        pp = str(args.get("pcap_path") or "").strip()
        p = Path(pp)
        if not pp or not p.is_file():
            return {"ok": False, "error": f"pcap_not_found:{pp}"}
        from ctf import parse_pcap_pure_python
        parsed = parse_pcap_pure_python(p)
        return {
            "ok": True,
            "pcap_name": p.name,
            "pcap_sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            "analysis": parsed,
        }

    if name == "ctf_protocol_reference":
        proto = str(args.get("protocol") or "").strip().lower()
        cat = str(args.get("category") or "").strip().lower()
        res_p: dict[str, Any] = {"ok": True}
        if proto:
            if proto in _PROTOCOL_REFERENCES:
                res_p["protocol"] = proto
                res_p["reference"] = _PROTOCOL_REFERENCES[proto]
            else:
                res_p["protocol"] = proto
                res_p["reference"] = None
                res_p["available_protocols"] = sorted(_PROTOCOL_REFERENCES.keys())
        else:
            res_p["protocols"] = dict(_PROTOCOL_REFERENCES)
        if cat:
            try:
                from ctf import format_playbook
                res_p["playbook"] = format_playbook(cat)
            except Exception:
                res_p["playbook"] = ""
        return res_p

    if name == "ctf_query_knowledge":
        cat = str(args.get("category") or "")
        clues = [str(c) for c in (args.get("clues") or [])]
        query = str(args.get("query") or "")
        limit = safe_int(args.get("limit"), 8, 1, 50)
        lessons: list[dict[str, Any]] = []
        try:
            from ctf import CTFKnowledgeEngine
            lessons.extend(
                CTFKnowledgeEngine().retrieve_relevant_knowledge(
                    category=cat,
                    indicators=clues or ([query] if query else []),
                    limit=limit,
                )
            )
        except Exception:
            pass
        edu_hits: list[dict[str, Any]] = []
        try:
            from intelligence.persistent_memory import CTFIntelligenceMemoryDB
            with CTFIntelligenceMemoryDB() as mdb:
                edu_hits = mdb.query_educational_knowledge(category=cat, query=query, limit=limit)
        except Exception:
            pass
        return {
            "ok": True,
            "count": len(lessons) + len(edu_hits),
            "lessons": lessons,
            "educational_knowledge": edu_hits,
        }

    if name == "ctf_discover_tools":
        from ctf import CTFToolSelector
        return CTFToolSelector().discover_tools()

    if name == "ctf_manage_workspace":
        from intelligence.competition_workspace import CompetitionWorkspace
        action = str(args.get("action") or "status").strip().lower()
        comp_id = str(args.get("competition_id") or "COMP-DEFAULT").strip()
        base_dir = str(args.get("base_dir") or "").strip() or None
        ws = CompetitionWorkspace(comp_id, base_dir=base_dir)
        ws.load_state()
        if action in ("create", "import"):
            imported = ws.import_challenges([c for c in (args.get("challenges") or []) if isinstance(c, dict)])
            ws.save_state()
            return {"ok": True, "competition_id": ws.competition_id, "imported": [r.to_dict() for r in imported]}
        if action == "list":
            return {"ok": True, "competition_id": ws.competition_id, "challenges": [r.to_dict() for r in ws.list_workspaces()]}
        if action == "get":
            rec = ws.get_workspace(str(args.get("challenge_id") or ""))
            return {"ok": rec is not None, "challenge": rec.to_dict() if rec else None}
        if action == "session_bind":
            from ctf.session_documentation import CTFSessionDocumentationManager
            mgr = CTFSessionDocumentationManager(desktop_dir=str(args.get("desktop_dir") or "").strip() or None)
            return {
                "ok": True,
                "session": mgr.create_or_resume_session(
                    str(args.get("session_name") or comp_id),
                    operator_note=str(args.get("operator_note") or ""),
                    resume_existing=bool(args.get("resume_existing", True)),
                    disclosure_mode=str(args.get("disclosure_mode") or "masked"),
                ),
            }
        if action == "record_finding":
            from ctf.session_documentation import CTFSessionDocumentationManager
            payload = dict(args.get("finding") or args)
            mgr = CTFSessionDocumentationManager(desktop_dir=str(payload.get("desktop_dir") or args.get("desktop_dir") or "").strip() or None)
            rec = mgr.record_challenge_finding(
                session_name=str(payload.get("session_name") or comp_id),
                challenge_id=str(payload.get("challenge_id") or args.get("challenge_id") or "CHAL-1"),
                title=str(payload.get("title") or "Recorded Finding"),
                category=str(payload.get("category") or "miscellaneous"),
                contributor_id=str(payload.get("contributor_id") or "CTF-00"),
                description=str(payload.get("description") or ""),
                observations=list(payload.get("observations") or []),
                local_artifacts=list(payload.get("local_artifacts") or []),
                methodology=str(payload.get("methodology") or ""),
                tools_used=list(payload.get("tools_used") or []),
                commands_recorded=list(payload.get("commands_recorded") or []),
                supporting_output=str(payload.get("supporting_output") or ""),
                candidate_flag=str(payload.get("candidate_flag") or ""),
                disclosure_mode=str(payload.get("disclosure_mode") or "").strip() or None,
                verifier_id=str(payload.get("verifier_id") or "AG-12-Verifier"),
                expected_flag_sha256=str(payload.get("expected_flag_sha256") or ""),
                platform_receipt=payload.get("platform_receipt") if isinstance(payload.get("platform_receipt"), dict) else None,
                fixture_proof=payload.get("fixture_proof") if isinstance(payload.get("fixture_proof"), dict) else None,
                limitations=str(payload.get("limitations") or ""),
                submission_status=str(payload.get("submission_status") or "unsubmitted"),
                provenance_source="mcp_ctf_server:ctf_manage_workspace",
            )
            return {"ok": True, "record": rec}
        if action == "export_session":
            from ctf.session_documentation import CTFSessionDocumentationManager
            mgr = CTFSessionDocumentationManager(desktop_dir=str(args.get("desktop_dir") or "").strip() or None)
            return {"ok": True, **mgr.export_session_reports(str(args.get("session_name") or comp_id))}
        if action == "reconcile_inventory":
            from ctf.inventory_reconciler import reconcile_intelligence_inventory
            return {"ok": True, "reconciliation": reconcile_intelligence_inventory()}
        return {
            "ok": True,
            "competition_id": ws.competition_id,
            "root_dir": str(ws.root_dir),
            "challenge_count": len(ws.list_workspaces()),
        }

    if name == "ctf_correlate_evidence":
        ev_items = args.get("evidence") or []
        if not isinstance(ev_items, list):
            return {"ok": False, "error": "evidence_must_be_list"}
        return _correlate_evidence_items(ev_items)

    if name == "ctf_validate_flag":
        from ctf import CTFChallengeSpec, CTFResultValidator, CTFScopePolicy
        val = str(args.get("candidate_value") or "").strip()
        cid = str(args.get("challenge_id") or "CHAL-MCP")
        val_url = str(args.get("validation_endpoint") or "").strip()
        allowed = [str(o) for o in (args.get("allowed_origins") or [])]
        spec = CTFChallengeSpec(
            title=str(args.get("title") or "MCP Validation"),
            description=str(args.get("description") or ""),
            challenge_id=cid,
            flag_formats=[str(f) for f in (args.get("flag_formats") or [])]
            or [r"flag\{[^}\r\n]{3,128}\}", r"CTF\{[^}\r\n]{3,128}\}", r"FLAG\{[^}\r\n]{3,128}\}"],
            expected_flag_sha256=str(args.get("expected_flag_sha256") or "").strip(),
            scope=CTFScopePolicy(
                authorized=True,
                allow_network=bool(val_url and allowed),
                allowed_origins=allowed,
                validation_endpoint=val_url,
            ),
        )
        cand = {
            "challenge_id": cid,
            "value": val,
            "source": str(args.get("source") or ""),
            "discovery_method": str(args.get("discovery_method") or ""),
            "supporting_evidence": str(args.get("supporting_evidence") or ""),
        }
        res = CTFResultValidator().validate_candidate(cand, spec)
        # Do not echo raw plaintext candidate flag unnecessarily in validation summary
        try:
            from intelligence.flag_validator import mask_flag_value
            res["candidate_value_masked"] = mask_flag_value(val)
        except Exception:
            pass
        return res

    if name == "ctf_independent_verify":
        auth = _get_verification_authority()
        if auth is None:
            return {"ok": False, "error": "verification_authority_unavailable"}
        cand_obj: dict[str, Any] | str | None = args.get("candidate")
        if cand_obj is None and args.get("candidate_value") is not None:
            cand_obj = {
                "challenge_id": str(args.get("challenge_id") or ""),
                "value": str(args.get("candidate_value") or ""),
                "source": str(args.get("source") or ""),
                "discovery_method": str(args.get("discovery_method") or ""),
                "supporting_evidence": str(args.get("supporting_evidence") or ""),
                "evidence_ids": [str(e) for e in (args.get("evidence_ids") or [])],
            }
        assessment = auth.assess_candidate(
            cand_obj,
            challenge_id=str(args.get("challenge_id") or ""),
            proposer_specialist_id=str(args.get("proposer_specialist_id") or ""),
            verifier_specialist_id=str(args.get("verifier_specialist_id") or "CTF-11"),
            flag_formats=[str(f) for f in (args.get("flag_formats") or [])] or None,
            challenge_description=str(args.get("challenge_description") or ""),
            expected_flag_sha256=str(args.get("expected_flag_sha256") or ""),
            domain=str(args.get("domain") or ""),
            evidence_ids=[str(e) for e in (args.get("evidence_ids") or [])],
            attempted=bool(args.get("attempted", True)),
        )
        out_dict = {"ok": True, "assessment": assessment.to_dict()}
        try:
            from ctf.verification_7state import verify_challenge_outcome
            cand_val = (cand_obj.get("value") if isinstance(cand_obj, dict) else (cand_obj if isinstance(cand_obj, str) else "")) or ""
            v7 = verify_challenge_outcome(
                challenge_id=str(args.get("challenge_id") or ""),
                proposer_id=str(args.get("proposer_specialist_id") or ""),
                verifier_id=str(args.get("verifier_specialist_id") or "CTF-11"),
                candidate_flag=str(cand_val),
                expected_flag_sha256=str(args.get("expected_flag_sha256") or ""),
            )
            # Keep MCP ctf_independent_verify output strictly deterministic across repeated identical calls
            v7.pop("verified_at_utc", None)
            out_dict["verification_7state"] = v7
        except Exception:
            pass
        return out_dict

    if name == "ctf_generate_report":
        raw_result = _sanitize_report_dict(args.get("result") or {})
        fmt = str(args.get("format") or "markdown").strip().lower()
        if fmt == "json":
            return {"ok": True, "format": "json", "report": raw_result}
        try:
            from ctf import render_ctf_writeup_markdown
            md = render_ctf_writeup_markdown(raw_result)
        except Exception:
            md = f"# CTF Report: {raw_result.get('title', 'Untitled')}\n\n```json\n{json.dumps(raw_result, indent=2)}\n```\n"
        return {"ok": True, "format": "markdown", "report": md}

    if name == "ctf_solve_challenge":
        from ctf import CTFBudget, CTFChallengeSpec, CTFIntelligenceNode, CTFScopePolicy, is_ctf_mode_enabled
        if not is_ctf_mode_enabled():
            return {
                "error": "ctf_mode_disabled",
                "message": "Enable STRIX_CTF_MODE=1 or POST /api/ctf/mode before invoking ctf_solve_challenge.",
            }
        target_url = str(args.get("target_url") or "")
        allowed = [str(o) for o in (args.get("allowed_origins") or [])]
        if target_url:
            p = urllib.parse.urlparse(target_url)
            if p.scheme in ("http", "https") and p.netloc:
                origin = f"{p.scheme}://{p.netloc}"
                if origin not in allowed:
                    allowed.append(origin)
        spec = CTFChallengeSpec(
            title=str(args.get("title") or "Untitled CTF Challenge"),
            description=str(args.get("description") or ""),
            project_id=str(args.get("project_id") or "CTF-MCP"),
            artifact_paths=[str(p) for p in (args.get("artifact_paths") or [])],
            target_url=target_url,
            flag_formats=[str(f) for f in (args.get("flag_formats") or [])]
            or [r"flag\{[^}\r\n]{3,128}\}", r"CTF\{[^}\r\n]{3,128}\}"],
            category_hint=str(args.get("category_hint") or ""),
            scope=CTFScopePolicy(
                authorized=bool(args.get("authorized", True)),
                authorization_ref="AUTHORIZED-CTF-MCP",
                allowed_origins=allowed,
                allow_network=bool(target_url or allowed),
            ),
            budget=CTFBudget(
                max_time_sec=safe_float(args.get("max_time_sec"), 60.0, 1.0, 600.0),
                max_tool_calls=safe_int(args.get("max_tool_calls"), 20, 1, 100),
            ),
            expected_flag_sha256=str(args.get("expected_flag_sha256") or "").strip(),
            deep_artifact_analysis=bool(args.get("deep_artifact_analysis", True)),
        )
        return CTFIntelligenceNode().solve_challenge(spec)

    if name in EXTENDED_TOOL_NAMES:
        return dispatch_extended_tool(name, args)

    return {"ok": False, "error": f"unhandled_ctf_tool:{name}"}


_CTF_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    str(t.get("name") or ""): dict(t.get("inputSchema") or {})
    for t in TOOLS
    if isinstance(t, dict) and t.get("name")
}


def _log_ctf_telemetry(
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
    eff_pid = str(safe_a.get("project_id") or os.environ.get("STRIX_ACTIVE_PROJECT_ID", "")).strip()
    eff_rid = str(safe_a.get("run_id") or os.environ.get("STRIX_ACTIVE_RUN_ID", "")).strip()
    if not eff_pid and os.environ.get("STRIX_INTERACTIVE_SESSION_FILE"):
        try:
            from nexus.interactive_session_bridge import resolve_interactive_ids
            s_pid, s_rid, _ = resolve_interactive_ids()
            eff_pid = eff_pid or s_pid
            eff_rid = eff_rid or s_rid
        except Exception:
            pass
    record_mcp_invocation(
        server="strix-ctf-intelligence-node",
        tool_name=tool_name,
        args=safe_a,
        duration_ms=duration_ms,
        status=status,
        result_count=result_count,
        error=str(error)[:160] if error else "",
        validation_ok=validation_ok,
        project_id=eff_pid,
        run_id=eff_rid,
        action=str(safe_a.get("category_hint") or safe_a.get("category") or safe_a.get("action") or "")[:64],
        query=str(safe_a.get("title") or safe_a.get("category") or safe_a.get("protocol") or "")[:120],
        log_path=STRIX_DIR / "logs" / "mcp_telemetry.jsonl",
    )


def _call_tool(name: str, args: Any) -> dict[str, Any]:
    import time as _t
    t0 = _t.monotonic()
    if isinstance(args, str):
        try:
            parsed = json.loads(args) if args.strip() else {}
            args = parsed if isinstance(parsed, dict) else {}
        except Exception:
            _log_ctf_telemetry(name, {}, 0, status="error", duration_ms=(_t.monotonic() - t0) * 1000.0, error="invalid_json_arguments", validation_ok=False)
            return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "invalid_json_arguments", "tool": name}, indent=2)}]}
    if not isinstance(args, dict):
        _log_ctf_telemetry(name, {}, 0, status="error", duration_ms=(_t.monotonic() - t0) * 1000.0, error="non_dict_arguments", validation_ok=False)
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "arguments_must_be_object", "tool": name}, indent=2)}]}
    _tschema = _CTF_TOOL_SCHEMAS.get(name)
    _val_ok, _val_errs = validate_tool_arguments(_tschema, args) if _tschema else (True, [])
    _hard_errs = [
        e for e in _val_errs
        if e.startswith("invalid_type:") and len(e.split(":")) >= 2 and isinstance(args.get(e.split(":")[1]), (list, dict))
    ]
    if _hard_errs:
        _log_ctf_telemetry(name, args, 0, status="error", duration_ms=(_t.monotonic() - t0) * 1000.0, error=f"schema_validation_failed:{','.join(_hard_errs[:3])}", validation_ok=False)
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": "schema_validation_failed", "validation_errors": _hard_errs, "tool": name}, indent=2)}]}
    try:
        res = handle_tool_call(name, args)
        has_err = isinstance(res, dict) and bool(res.get("error"))
        _log_ctf_telemetry(
            name,
            args,
            int(res.get("count") or len((res.get("flags") or {}).get("valid") or []) or (0 if has_err else 1)) if isinstance(res, dict) else 0,
            status="error" if has_err else "ok",
            duration_ms=(_t.monotonic() - t0) * 1000.0,
            error=str(res.get("error") or "") if has_err else "",
        )
        return {
            **({"isError": True} if has_err else {}),
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
        }
    except Exception as exc:
        _log_ctf_telemetry(name, args, 0, status="error", duration_ms=(_t.monotonic() - t0) * 1000.0, error=str(exc))
        return {"isError": True, "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)[:240], "tool": name}, indent=2)}]}


def handle_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    mid = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "initialize":
        _log_ctf_telemetry("mcp:initialize", {}, len(TOOLS_SCHEMA), status="ok")
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "strix-ctf-intelligence-node", "version": "1.0.0"},
                "capabilities": {"tools": {}},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        _log_ctf_telemetry("mcp:tools/list", {}, len(TOOLS_SCHEMA), status="ok")
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS_SCHEMA}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") if "arguments" in params and params.get("arguments") is not None else {}
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": _call_tool(tname, targs),
        }
    if mid is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": mid,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: invalid JSON"}}) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(msg, dict):
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
