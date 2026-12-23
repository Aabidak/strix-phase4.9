#!/usr/bin/env python3
"""
STRIX CTF Visual Brain Engine (`$STRIX_HOME/nexus/ctf_brain_graph.py`).

Design & Security Invariants:
  1. 100% READ-ONLY (`?mode=ro` SQLite URIs only): NEVER mutates `ctf_projects/`,
     `_shared_ctf_knowledge.db`, or `enterprise_projects/`, and NEVER calls
     `set_ctf_mode_enabled()` (`is_ctf_mode_enabled()` remains untouched).
  2. Strict Flag & Secret Redaction (`AGENTS.md`): All discovered or candidate flag
     values are masked via `mask_flag_value()` (`flag{[REDACTED:8hex]}`) plus
     `redact_deep()` so raw secret flags or credentials are never exposed in UI/API blobs.
  3. Zero Regression on VAPT: Reuses the exact 17 canonical node types & relationship
     ontology from `nexus.knowledge_brain_graph` without altering VAPT graphs, VAPT
     role/tool/methodology counts, or VAPT DB isolation.
  4. Supports BOTH dedicated `ctf_projects/CTF-*` runs (`bin/strix-ctf`, `mcp_ctf_server.py`)
     AND hybrid interactive/CLI `strix` CTF runs (`strix --ctf` / CTF-target assessments).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ctf.models import (
    CATEGORY_TO_SPECIALIST,
    CTF_CATEGORIES,
    CTF_CATEGORY_SUPPORT_TIERS,
    CTF_PROJECTS_ROOT,
    CTF_SPECIALISTS,
    is_ctf_mode_enabled,
)
from nexus.visual_brain_telemetry import (
    PROJECTS_ROOT,
    STRIX_HOME,
    _clean_target_label,
    _eff_projects_root,
    _load_project_context,
    _ro_connect,
    _utc_now,
    redact_deep,
    redact_text,
)

_FLAG_LIKE_RE = re.compile(r"\b([A-Za-z0-9_-]{2,16})\{([^}\r\n]{1,180})\}")

_CTF_KALI_TOOLS: dict[str, list[str]] = {
    "web_exploitation": ["curl", "ffuf", "gobuster", "httpx", "katana", "python3"],
    "cryptography": ["python3", "hashid", "john", "hashcat", "openssl"],
    "digital_forensics": ["file", "strings", "binwalk", "exiftool", "xxd", "foremost"],
    "reverse_engineering": ["file", "readelf", "strings", "objdump", "nm", "radare2"],
    "binary_exploitation": ["checksec", "readelf", "objdump", "gdb", "python3"],
    "linux_system": ["bash", "python3", "find", "grep"],
    "network_analysis": ["tshark", "tcpdump", "strings"],
    "steganography": ["exiftool", "binwalk", "strings", "zsteg", "steghide", "python3"],
    "osint": ["dig", "whois", "curl"],
    "programming_algorithmic": ["python3"],
    "miscellaneous": ["file", "strings", "python3"],
}

_STATIC_SEED_LESSONS: list[dict[str, Any]] = [
    {
        "lesson_id": "SEED-WEB-INSPECT",
        "category": "web_exploitation",
        "indicators": ["http", "headers", "cookies", "robots", "html_comments", "api"],
        "successful_techniques": ["http_header_cookie_audit", "robots_and_js_discovery", "cookie_decode"],
        "tools_used": ["curl", "python3"],
        "failed_approaches": ["homepage_body_only"],
        "reusable_lesson": "Inspect HTTP response headers, cookies (Base64/JWT), HTML comments, robots.txt, JS assets, and linked JSON APIs strictly within authorized origin.",
        "success_count": 1,
    },
    {
        "lesson_id": "SEED-CRYPTO-ENC",
        "category": "cryptography",
        "indicators": ["base64", "hex", "caesar", "rot13", "xor", "ciphertext"],
        "successful_techniques": ["multi_layer_decode", "caesar_shift_sweep", "single_byte_xor_sweep"],
        "tools_used": ["python3", "hashid"],
        "failed_approaches": ["direct_plaintext_regex_only"],
        "reusable_lesson": "Try layered Base64/Hex/Base32 decoding followed by ROT13/Caesar shift sweeps and single-byte XOR scoring before heavier attacks.",
        "success_count": 1,
    },
    {
        "lesson_id": "SEED-FORENSICS-EOF",
        "category": "digital_forensics",
        "indicators": ["png", "jpeg", "zip", "appended_data", "magic_bytes"],
        "successful_techniques": ["file_signature_check", "binwalk_carve", "eof_trailer_inspect", "strings_extract"],
        "tools_used": ["file", "strings", "binwalk", "xxd", "exiftool"],
        "failed_approaches": ["filename_extension_trust"],
        "reusable_lesson": "Inspect magic bytes and trailing data after PNG IEND / JPEG FFD9 / ZIP EOCD markers; files often embed appended archives or plaintext.",
        "success_count": 1,
    },
    {
        "lesson_id": "SEED-STEGO-LSB",
        "category": "steganography",
        "indicators": ["png", "bmp", "image", "exif", "comment", "lsb"],
        "successful_techniques": ["exif_metadata_extract", "png_text_chunks", "rgb_lsb_extract", "eof_trailer_inspect"],
        "tools_used": ["exiftool", "strings", "binwalk", "python3"],
        "failed_approaches": ["visual_inspection_only"],
        "reusable_lesson": "Check EXIF/PNG tEXt chunks and EOF trailers first, then extract RGB least-significant-bit bitstreams for hidden ASCII payloads.",
        "success_count": 1,
    },
    {
        "lesson_id": "SEED-RE-STATIC",
        "category": "reverse_engineering",
        "indicators": ["elf", "binary", "rodata", "xor_obfuscation", "symbols"],
        "successful_techniques": ["static_file_readelf", "strings_and_symbols", "objdump_disasm", "rodata_xor_decode"],
        "tools_used": ["file", "readelf", "strings", "objdump", "nm", "radare2"],
        "failed_approaches": ["host_binary_execution"],
        "reusable_lesson": "Perform static ELF/symbol/section analysis and decode obfuscated .rodata byte arrays without executing untrusted binaries on the host.",
        "success_count": 1,
    },
    {
        "lesson_id": "SEED-NET-PCAP",
        "category": "network_analysis",
        "indicators": ["pcap", "pcapng", "http", "dns", "tcp_stream"],
        "successful_techniques": ["tshark_protocol_hierarchy", "tshark_http_dns_extract", "tcp_payload_reassembly"],
        "tools_used": ["tshark", "strings"],
        "failed_approaches": ["raw_pcap_grep_only"],
        "reusable_lesson": "Use tshark protocol hierarchy and field extraction (HTTP URI/body, DNS queries, TCP payloads) to reconstruct hidden traffic.",
        "success_count": 1,
    },
]

_CTF_TOOL_CACHE: tuple[float, dict[str, Any]] | None = None
_CTF_GRAPH_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def mask_flag_value(raw_val: str) -> str:
    """Redact secret flag body while preserving format prefix + 8-char SHA-256 fingerprint."""
    s = str(raw_val or "").strip()
    if not s:
        return "[REDACTED_FLAG]"
    fp = hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()[:8]
    m = _FLAG_LIKE_RE.search(s)
    if m:
        prefix = m.group(1)
        return f"{prefix}{{[REDACTED:{fp}]}}"
    return f"[REDACTED_FLAG:{fp}]"


def mask_text_flags(text: str) -> str:
    s = str(text or "")
    if not s:
        return ""

    def _repl(m: re.Match[str]) -> str:
        fp = hashlib.sha256(m.group(0).encode("utf-8", errors="ignore")).hexdigest()[:8]
        return f"{m.group(1)}{{[REDACTED:{fp}]}}"

    return redact_text(_FLAG_LIKE_RE.sub(_repl, s))


def _discover_ctf_tools_ro() -> dict[str, Any]:
    global _CTF_TOOL_CACHE
    now_m = time.monotonic()
    if _CTF_TOOL_CACHE is not None and (now_m - _CTF_TOOL_CACHE[0]) < 120.0:
        return _CTF_TOOL_CACHE[1]
    unique_tools = sorted({t for tl in _CTF_KALI_TOOLS.values() for t in tl})
    installed: list[str] = []
    missing: list[str] = []
    paths: dict[str, str] = {}
    for t in unique_tools:
        p = shutil.which(t)
        if p:
            installed.append(t)
            paths[t] = p
        else:
            missing.append(t)
    res = {
        "total_cataloged": len(unique_tools),
        "installed_count": len(installed),
        "missing_count": len(missing),
        "installed": installed,
        "missing": missing,
        "paths": paths,
        "by_category": {
            cat: [t for t in tl if t in paths]
            for cat, tl in _CTF_KALI_TOOLS.items()
        },
    }
    _CTF_TOOL_CACHE = (now_m, res)
    return res


def _read_shared_ctf_lessons_ro(limit: int = 50) -> list[dict[str, Any]]:
    db_p = CTF_PROJECTS_ROOT / "_shared_ctf_knowledge.db"
    con = _ro_connect(db_p)
    if con is None:
        return list(_STATIC_SEED_LESSONS[:limit])
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "ctf_lessons" not in tables:
            return list(_STATIC_SEED_LESSONS[:limit])
        rows = con.execute(
            "SELECT * FROM ctf_lessons ORDER BY success_count DESC, updated_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            for k in ("indicators", "successful_techniques", "tools_used", "failed_approaches"):
                try:
                    d[k] = json.loads(d.pop(f"{k}_json", "[]") or "[]")
                except Exception:
                    d[k] = []
            d["reusable_lesson"] = mask_text_flags(str(d.get("reusable_lesson") or ""))
            out.append(d)
        return out or list(_STATIC_SEED_LESSONS[:limit])
    except Exception:
        return list(_STATIC_SEED_LESSONS[:limit])
    finally:
        con.close()


def _sanitize_no_strix_path(val: str) -> str:
    s = str(val or "")
    if ".strix" in s:
        s = re.sub(r"~?/[^\s\"']*\.strix[^\s\"']*", "$STRIX_HOME", s)
        s = s.replace("~/.strix", "$STRIX_HOME").replace(".strix", "strix_home")
    return s


_CTF_TO_INTEL_CAT: dict[str, str] = {
    "web_exploitation": "web",
    "cryptography": "crypto",
    "digital_forensics": "forensics",
    "reverse_engineering": "reverse_engineering",
    "binary_exploitation": "pwn",
    "linux_system": "cloud",
    "network_analysis": "network",
    "steganography": "stego",
    "osint": "osint",
    "programming_algorithmic": "programming",
    "miscellaneous": "misc",
}


_CTF_TO_SKILL_CAT: dict[str, str] = {
    "web_exploitation": "web_security",
    "cryptography": "cryptography",
    "digital_forensics": "digital_forensics",
    "reverse_engineering": "reverse_engineering",
    "binary_exploitation": "binary_analysis",
    "linux_system": "container_security",
    "network_analysis": "network_forensics",
    "steganography": "steganography",
    "osint": "osint",
    "programming_algorithmic": "programming",
    "miscellaneous": "miscellaneous",
}


_CTF_MCP_TOOL_DESCRIPTIONS: dict[str, str] = {
    "ctf_status": "Isolated CTF status, subsystems, mode flag & challenge summary",
    "ctf_inspect_artifact_deep": "Deep multi-format static artifact & magic/entropy inspection",
    "ctf_discover_tools": "Sanitized host tool capability discovery & pack report",
    "ctf_query_knowledge": "Hybrid search across 630 skills, 225 methodologies & playbooks",
    "ctf_solve_challenge": "11-step autonomous CTF challenge solver with independent verification",
    "ctf_classify_challenge": "Weighted 120-pattern challenge category & difficulty classifier",
    "ctf_build_team": "Dynamic 9-role specialist team selection from 240-agent registry",
    "ctf_plan_tasks": "DAG task planner with dependencies & specialist assignments",
    "ctf_verify_flag": "Independent Verification Authority blind/oracle flag check",
    "ctf_route_model": "14-provider model router preview & fallback chain selection",
    "ctf_import_competition": "Competition batch workspace import & content-hash dedup",
    "ctf_competition_status": "Active competition queue, deadlines & worker utilization",
    "ctf_memory_query": "Read-only query against isolated 10-store CTF intelligence DB",
    "ctf_correlate_evidence": "Cross-artifact evidence correlation & contradiction scan",
    "ctf_generate_writeup": "Educational writeup generation with strictly masked flags",
}


def _read_ctf_mcp_telemetry_ro(project_filter: str = "") -> dict[str, Any]:
    log_p = STRIX_HOME / "logs" / "mcp_telemetry.jsonl"
    tool_counts: Counter = Counter()
    error_counts: Counter = Counter()
    total_calls = 0
    last_ts = ""
    if log_p.is_file():
        try:
            with log_p.open("rb") as fh:
                fh.seek(0, 2)
                sz = fh.tell()
                fh.seek(max(0, sz - 262144))
                tail = fh.read().decode("utf-8", errors="ignore")
            for ln in tail.splitlines():
                if "strix-ctf-intelligence-node" not in ln:
                    continue
                try:
                    rec = json.loads(ln)
                except Exception:
                    continue
                if rec.get("server") != "strix-ctf-intelligence-node":
                    continue
                if project_filter and rec.get("project_id") and str(rec.get("project_id")) != project_filter:
                    continue
                tn = str(rec.get("tool_name") or rec.get("tool") or "")
                if not tn:
                    continue
                total_calls += 1
                if str(rec.get("status") or "ok") != "ok":
                    error_counts[tn] += 1
                else:
                    tool_counts[tn] += 1
                ts = str(rec.get("timestamp") or "")
                if ts > last_ts:
                    last_ts = ts
        except Exception:
            pass
    try:
        from intelligence.mcp_coordinator import ALL_CTF_MCP_TOOLS
        tool_names = list(ALL_CTF_MCP_TOOLS)
    except Exception:
        tool_names = list(_CTF_MCP_TOOL_DESCRIPTIONS.keys())[:15]
    tools_list = [
        {
            "name": tn,
            "calls": int(tool_counts.get(tn, 0)),
            "errors": int(error_counts.get(tn, 0)),
            "description": _CTF_MCP_TOOL_DESCRIPTIONS.get(tn, f"STRIX CTF MCP tool: {tn}"),
        }
        for tn in tool_names
    ]
    return {
        "server_name": "strix-ctf-intelligence-node",
        "script_path": _sanitize_no_strix_path(str(STRIX_HOME / "mcp_ctf_server.py")),
        "present_on_disk": (STRIX_HOME / "mcp_ctf_server.py").is_file(),
        "total_calls": total_calls,
        "tools_count": len(tools_list),
        "last_observed_at": last_ts or None,
        "tools": tools_list,
    }


def list_ctf_projects_with_status(limit: int = 15) -> list[dict[str, Any]]:
    """Strictly read-only enumeration of `ctf_projects/*/ctf_state.db` for Visual Brain project picker."""
    if _eff_projects_root() != PROJECTS_ROOT:
        return []
    if not CTF_PROJECTS_ROOT.is_dir():
        return []
    entries: list[dict[str, Any]] = []
    now_ts = time.time()
    cdirs = sorted(
        (d for d in CTF_PROJECTS_ROOT.iterdir() if d.is_dir() and not d.name.startswith("_") and (d / "ctf_state.db").is_file()),
        key=lambda d: (d / "ctf_state.db").stat().st_mtime,
        reverse=True,
    )[:limit]
    for cd in cdirs:
        db_p = cd / "ctf_state.db"
        try:
            mt = db_p.stat().st_mtime
        except OSError:
            mt = 0.0
        con = _ro_connect(db_p)
        if con is None:
            continue
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            title = cd.name
            target = ""
            status = "completed"
            cat = "miscellaneous"
            ch_count = 0
            valid_flags = 0
            if "ctf_challenges" in tables:
                ch_count = int(con.execute("SELECT COUNT(*) FROM ctf_challenges").fetchone()[0])
                row = con.execute("SELECT * FROM ctf_challenges ORDER BY started_at DESC LIMIT 1").fetchone()
                if row:
                    rd = dict(row)
                    title = str(rd.get("title") or cd.name)
                    target = str(rd.get("target_url") or "")
                    status = str(rd.get("status") or rd.get("stage") or "completed").lower()
                    cat = str(rd.get("category") or "miscellaneous")
            if "ctf_flag_candidates" in tables:
                valid_flags = int(con.execute("SELECT COUNT(*) FROM ctf_flag_candidates WHERE UPPER(validation_status)='VALID'").fetchone()[0])
            is_live = status in ("active", "running", "executing") and (now_ts - mt) <= 180.0
            lbl = _clean_target_label(target, "") if target else f"CTF · {title[:28]}"
            entries.append({
                "project_id": f"CTF:{cd.name}",
                "ctf_project_id": cd.name,
                "run_id": f"CTF-{cd.name}",
                "target_url": target or f"ctf://{cd.name}/{cat}",
                "target_label": f"[CTF] {lbl}",
                "primary_domain": lbl,
                "category": cat,
                "challenges_count": ch_count,
                "valid_flags_count": valid_flags,
                "run_status": "running" if is_live else status,
                "is_live": is_live,
                "is_local_test": False,
                "is_ctf_project": True,
                "updated_at": datetime.fromtimestamp(mt, timezone.utc).isoformat() if mt else "",
                "_mtime": mt,
            })
        except Exception:
            continue
        finally:
            con.close()
    return entries


def _read_ctf_project_db_ro(ctf_pid: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ctf_project_id": ctf_pid,
        "db_path": "",
        "challenges": [],
        "tasks": [],
        "tool_executions": [],
        "hypotheses": [],
        "flag_candidates": [],
        "evidence": [],
        "kg_nodes": [],
        "kg_edges": [],
        "table_counts": {},
    }
    if not ctf_pid or "/" in ctf_pid or ".." in ctf_pid:
        return out
    db_p = CTF_PROJECTS_ROOT / ctf_pid / "ctf_state.db"
    if not db_p.is_file():
        return out
    out["db_path"] = str(db_p)
    con = _ro_connect(db_p)
    if con is None:
        return out
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        for tn in tables:
            try:
                out["table_counts"][tn] = int(con.execute(f"SELECT COUNT(*) FROM {tn}").fetchone()[0])
            except Exception:
                pass
        if "ctf_challenges" in tables:
            for r in con.execute("SELECT * FROM ctf_challenges ORDER BY started_at DESC LIMIT 50").fetchall():
                d = dict(r)
                d["description"] = mask_text_flags(str(d.get("description") or ""))[:300]
                d["summary"] = mask_text_flags(str(d.get("summary") or ""))[:360]
                d.pop("report_json", None)
                for jk in ("category_signals", "artifact_paths"):
                    try:
                        d[jk] = json.loads(d.pop(f"{jk}_json", "[]") or "[]")
                    except Exception:
                        d[jk] = []
                d.pop("scope_json", None)
                d.pop("budget_json", None)
                out["challenges"].append(d)
        if "ctf_tasks" in tables:
            for r in con.execute("SELECT * FROM ctf_tasks ORDER BY rowid DESC LIMIT 120").fetchall():
                d = dict(r)
                d["genuinely_executed"] = bool(d.get("genuinely_executed"))
                d["objective"] = mask_text_flags(str(d.get("objective") or ""))[:240]
                d["outcome"] = mask_text_flags(str(d.get("outcome") or ""))[:240]
                for jk in ("tools_executed", "evidence_refs"):
                    try:
                        d[jk] = json.loads(d.pop(f"{jk}_json", "[]") or "[]")
                    except Exception:
                        d[jk] = []
                out["tasks"].append(d)
        if "ctf_tool_executions" in tables:
            for r in con.execute("SELECT * FROM ctf_tool_executions ORDER BY created_at DESC LIMIT 150").fetchall():
                d = dict(r)
                d["sandboxed"] = bool(d.get("sandboxed"))
                d["command_preview"] = mask_text_flags(str(d.get("command_preview") or ""))[:220]
                d["stdout_preview"] = mask_text_flags(str(d.get("stdout_preview") or ""))[:220]
                d["stderr_preview"] = mask_text_flags(str(d.get("stderr_preview") or ""))[:160]
                out["tool_executions"].append(d)
        if "ctf_hypotheses" in tables:
            for r in con.execute("SELECT * FROM ctf_hypotheses ORDER BY priority DESC, updated_at DESC LIMIT 100").fetchall():
                d = dict(r)
                d["title"] = mask_text_flags(str(d.get("title") or ""))[:180]
                d["strategy"] = mask_text_flags(str(d.get("strategy") or ""))[:260]
                d["rationale"] = mask_text_flags(str(d.get("rationale") or ""))[:220]
                out["hypotheses"].append(d)
        if "ctf_flag_candidates" in tables:
            for r in con.execute("SELECT * FROM ctf_flag_candidates ORDER BY confidence DESC, updated_at DESC LIMIT 100").fetchall():
                d = dict(r)
                raw_v = str(d.pop("value", "") or "")
                d["masked_flag"] = mask_flag_value(raw_v)
                d["flag_sha256_prefix"] = hashlib.sha256(raw_v.encode("utf-8", errors="ignore")).hexdigest()[:12] if raw_v else ""
                d["supporting_evidence"] = mask_text_flags(str(d.get("supporting_evidence") or ""))[:240]
                d["validation_reason"] = mask_text_flags(str(d.get("validation_reason") or ""))[:220]
                d["evidence_supported_only"] = bool(d.get("evidence_supported_only"))
                out["flag_candidates"].append(d)
        if "ctf_evidence" in tables:
            for r in con.execute("SELECT * FROM ctf_evidence ORDER BY created_at DESC LIMIT 100").fetchall():
                d = dict(r)
                d["content_preview"] = mask_text_flags(str(d.get("content_preview") or ""))[:220]
                out["evidence"].append(d)
        if "ctf_kg_nodes" in tables:
            for r in con.execute("SELECT * FROM ctf_kg_nodes LIMIT 200").fetchall():
                d = dict(r)
                d["label"] = mask_text_flags(str(d.get("label") or ""))[:100]
                try:
                    d["properties"] = json.loads(d.pop("properties_json", "{}") or "{}")
                except Exception:
                    d["properties"] = {}
                out["kg_nodes"].append(d)
        if "ctf_kg_edges" in tables:
            for r in con.execute("SELECT * FROM ctf_kg_edges LIMIT 300").fetchall():
                d = dict(r)
                try:
                    d["properties"] = json.loads(d.pop("properties_json", "{}") or "{}")
                except Exception:
                    d["properties"] = {}
                out["kg_edges"].append(d)
    except Exception:
        pass
    finally:
        con.close()
    return out


def load_ctf_project_context_for_telemetry(ctf_project_id: str) -> dict[str, Any]:
    """Build a `_load_project_context`-compatible read-only dict when `CTF:<id>` is selected."""
    from nexus.finding_accuracy import compute_finding_seal

    raw_id = ctf_project_id.split("CTF:", 1)[1].strip() if ctf_project_id.startswith("CTF:") else ctf_project_id.strip()
    cdb = _read_ctf_project_db_ro(raw_id)
    ch0 = cdb["challenges"][0] if cdb["challenges"] else {}
    target_url = str(ch0.get("target_url") or (f"ctf://{raw_id}/{ch0.get('category', 'challenge')}" if ch0 else "UNKNOWN"))
    run_status = str(ch0.get("status") or ("completed" if cdb["challenges"] else "UNKNOWN"))
    eff_pid = f"CTF:{raw_id}" if cdb["db_path"] else ""
    eff_rid = str(ch0.get("challenge_id") or f"CTF-{raw_id}")

    proposer_label = "CTF-01 (Challenge-Triage)"
    for _t in cdb["tasks"]:
        _sid = str(_t.get("specialist_id") or "").strip()
        if _sid and not _sid.upper().startswith(("AG-12", "CTF-11")):
            _sname = CTF_SPECIALISTS.get(_sid, {}).get("name") or str(_t.get("specialist_name") or _sid)
            proposer_label = f"{_sid} ({_sname})"
            break
    ev_by_cid: dict[str, list[str]] = {}
    for _ev in cdb["evidence"]:
        _ecid = str(_ev.get("challenge_id") or "")
        _eid = str(_ev.get("evidence_id") or "").strip()
        if _ecid and _eid:
            ev_by_cid.setdefault(_ecid, []).append(_eid)

    findings: list[dict[str, Any]] = []
    verification_records: list[dict[str, Any]] = []
    for fc in cdb["flag_candidates"]:
        _fc_id = str(fc.get("candidate_id") or "")
        _fc_cid = str(fc.get("challenge_id") or eff_rid)
        _fc_st = str(fc.get("validation_status") or "CANDIDATE").upper()
        _is_valid = _fc_st in ("VALID", "SOLVED_VERIFIED", "CONFIRMED")
        _ep = str(fc.get("source_location") or target_url)
        _sev = "HIGH" if _is_valid else "INFO"
        _desc = str(fc.get("validation_reason") or ("Confirmed VALID against blind SHA-256 flag oracle." if _is_valid else "Flag candidate awaiting validation."))
        _repro = f"Discovery method: {fc.get('discovery_method') or 'ctf_analysis'} | Source: {_ep}"
        _ev_refs = list(ev_by_cid.get(_fc_cid) or ([f"CTFEV-{_fc_id}"] if _fc_id else []))
        _ver_agent = "AG-12 (CTF Blind Flag Oracle)"
        findings.append({
            "finding_id": _fc_id,
            "id": _fc_id,
            "project_id": eff_pid,
            "run_id": eff_rid,
            "title": f"Flag [{_fc_st}] {fc['masked_flag']}",
            "severity": _sev,
            "cwe": "CTF-FLAG",
            "endpoint": _ep,
            "agent_name": proposer_label,
            "discovered_by_agent": "CTF-11" if _is_valid else "CTF-01",
            "description": _desc,
            "poc_description": _repro,
            "reproduction_steps": _repro,
            "evidence_ref": _ev_refs[0] if _ev_refs else "",
            "evidence_references": _ev_refs,
            "evidence": f"Masked Flag: {fc['masked_flag']} | {_desc}",
            "classification": "Confirmed" if _is_valid else "Not_Verified",
            "status": "independently_verified" if _is_valid else "awaiting_verification",
            "verification_state": "CONFIRMED" if _is_valid else _fc_st,
            "raw": {
                "id": _fc_id,
                "finding_id": _fc_id,
                "title": f"Flag [{_fc_st}] {fc['masked_flag']}",
                "severity": _sev,
                "cwe": "CTF-FLAG",
                "endpoint": _ep,
                "agent_name": proposer_label,
                "description": _desc,
                "poc_description": _repro,
                "evidence": f"Masked Flag: {fc['masked_flag']} | {_desc}",
                "evidence_references": _ev_refs,
            },
        })
        if _is_valid:
            _seal = compute_finding_seal({
                "finding_id": _fc_id,
                "endpoint": _ep,
                "cwe": "CTF-FLAG",
                "severity": _sev.lower(),
                "verification_state": "CONFIRMED",
                "evidence_references": _ev_refs,
                "verified_by": _ver_agent,
            })
            verification_records.append({
                "verification_id": f"VR-{_fc_id}",
                "project_id": eff_pid,
                "run_id": eff_rid,
                "target_type": "finding",
                "target_id": _fc_id,
                "endpoint": _ep,
                "original_agent": proposer_label,
                "verifier_agent": _ver_agent,
                "verdict": "ACCEPTED",
                "resulting_state": "CONFIRMED",
                "reproduced": True,
                "independent_verified": True,
                "independent_evidence_refs": _ev_refs,
                "observed_behavior": _desc,
                "seal_sha256": _seal,
                "created_at": str(fc.get("created_at") or ch0.get("completed_at") or ""),
            })
    spec_counts: Counter = Counter(str(t.get("specialist_id") or "") for t in cdb["tasks"])
    native_agents = [
        {
            "agent_id": sid,
            "name": CTF_SPECIALISTS[sid]["name"],
            "status": "completed" if any(str(t.get("status")).lower() == "completed" for t in cdb["tasks"] if t.get("specialist_id") == sid) else "executing",
            "tool_calls_count": int(spec_counts[sid]),
            "actually_executed": any(t.get("genuinely_executed") for t in cdb["tasks"] if t.get("specialist_id") == sid),
        }
        for sid in sorted(spec_counts)
        if sid in CTF_SPECIALISTS
    ]
    return {
        "available": bool(cdb["db_path"]),
        "project_id": eff_pid,
        "run_id": eff_rid,
        "project_dir": None,
        "target_url": target_url,
        "run_status": run_status,
        "manifest": {"seed_url": target_url, "primary_domain": _clean_target_label(target_url, raw_id), "mode": "ctf"},
        "runs": [
            {
                "run_id": c["challenge_id"],
                "target": c.get("target_url") or c["title"],
                "mode": f"ctf:{c.get('category', 'misc')}",
                "status": c.get("status", "completed"),
                "started_at": c.get("started_at"),
                "ended_at": c.get("completed_at") or None,
            }
            for c in cdb["challenges"][:15]
        ],
        "findings": findings,
        "verification_records": verification_records,
        "attack_chains": [],
        "tasks": cdb["tasks"],
        "dynamic_tool_executions": cdb["tool_executions"],
        "endpoints": [],
        "cost_ledger": [],
        "methodology_states": [],
        "hypotheses": cdb["hypotheses"],
        "decisions": [],
        "negative_knowledge": [],
        "attack_surface_model": {},
        "agent_hierarchy_nodes": [],
        "native_telemetry": {},
        "native_run_dir": None,
        "native_agents": native_agents,
        "native_mcp_calls": [],
        "native_exec_cmds": [
            {
                "msg_id": i + 1,
                "agent_id": ex.get("specialist_id") or "CTF-00",
                "agent_name": CTF_SPECIALISTS.get(str(ex.get("specialist_id") or ""), {}).get("name", "CTF-Specialist"),
                "cmd": ex.get("command_preview") or ex.get("tool_name") or "",
                "status": "completed" if int(ex.get("exit_code") or 0) == 0 else "failed",
                "timestamp": ex.get("created_at") or "",
            }
            for i, ex in enumerate(cdb["tool_executions"][:80])
        ],
        "native_user_commands": [],
        "native_spawned_agents": [],
        "native_vuln_reports": [],
        "db_table_counts": cdb["table_counts"],
        "ctf_bundle": cdb,
    }


def extract_ctf_timeline_events(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert read-only CTF DB telemetry into ordered SSE timeline events."""
    cdb = ctx.get("ctf_bundle") if isinstance(ctx.get("ctf_bundle"), dict) else {}
    pid = str(ctx.get("project_id") or "")
    rid = str(ctx.get("run_id") or "")
    evts: list[dict[str, Any]] = []
    for c in cdb.get("challenges") or []:
        cid = str(c.get("challenge_id") or "")
        evts.append({
            "event_id": f"ctf-chal-{cid}",
            "event_type": "run.lifecycle",
            "stage": "orchestration",
            "timestamp": str(c.get("started_at") or _utc_now()),
            "project_id": pid,
            "run_id": cid or rid,
            "agent": "CTF-Coordinator (CTF-00)",
            "summary": f"CTF Challenge [{c.get('category', 'misc')}] {c.get('title', cid)} -> stage={c.get('stage')} ({c.get('status')})",
            "status": str(c.get("status") or "completed"),
        })
    for h in cdb.get("hypotheses") or []:
        hid = str(h.get("hypothesis_id") or "")
        evts.append({
            "event_id": f"ctf-hyp-{hid}",
            "event_type": "brain.decision",
            "stage": "reasoning",
            "timestamp": str(h.get("updated_at") or h.get("created_at") or _utc_now()),
            "project_id": pid,
            "run_id": str(h.get("challenge_id") or rid),
            "agent": str(h.get("specialist_id") or "CTF-00"),
            "summary": f"CTF Hypothesis [{h.get('category')}] {h.get('title')} (P={h.get('priority')}, status={h.get('status')})",
            "status": str(h.get("status") or "pending"),
        })
    for ex in cdb.get("tool_executions") or []:
        xid = str(ex.get("exec_id") or "")
        evts.append({
            "event_id": f"ctf-exec-{xid}",
            "event_type": "tool.execution",
            "stage": "execution",
            "timestamp": str(ex.get("created_at") or _utc_now()),
            "project_id": pid,
            "run_id": str(ex.get("challenge_id") or rid),
            "agent": str(ex.get("specialist_id") or "CTF-00"),
            "summary": f"[{ex.get('tool_name')}] {ex.get('command_preview', '')[:120]} (rc={ex.get('exit_code', 0)})",
            "status": "completed" if int(ex.get("exit_code") or 0) == 0 else "failed",
        })
    for fc in cdb.get("flag_candidates") or []:
        fid = str(fc.get("candidate_id") or "")
        vst = str(fc.get("validation_status") or "CANDIDATE").upper()
        evts.append({
            "event_id": f"ctf-flag-{fid}",
            "event_type": "finding.verified" if vst == "VALID" else "finding.candidate",
            "stage": "verification" if vst == "VALID" else "discovery",
            "timestamp": str(fc.get("updated_at") or fc.get("created_at") or _utc_now()),
            "project_id": pid,
            "run_id": str(fc.get("challenge_id") or rid),
            "agent": "CTF-11" if vst == "VALID" else "CTF-01",
            "summary": f"Flag {vst}: {fc.get('masked_flag')} via {fc.get('discovery_method') or fc.get('source_location') or 'analysis'}",
            "status": "completed" if vst == "VALID" else "awaiting_verification",
        })
    evts.sort(key=lambda e: str(e.get("timestamp") or ""))
    return evts


def _collect_all_ctf_bundles_ro(selected_project_id: str = "") -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Gather read-only CTF bundles + optional active hybrid `strix` run context."""
    bundles: list[dict[str, Any]] = []
    hybrid_ctx: dict[str, Any] | None = None

    if selected_project_id.startswith("CTF:"):
        raw_id = selected_project_id.split("CTF:", 1)[1].strip()
        b = _read_ctf_project_db_ro(raw_id)
        if b["db_path"]:
            bundles.append(b)
    else:
        if _eff_projects_root() == PROJECTS_ROOT and CTF_PROJECTS_ROOT.is_dir():
            cdirs = sorted(
                (d for d in CTF_PROJECTS_ROOT.iterdir() if d.is_dir() and not d.name.startswith("_") and (d / "ctf_state.db").is_file()),
                key=lambda d: (d / "ctf_state.db").stat().st_mtime,
                reverse=True,
            )[:8]
            for cd in cdirs:
                b = _read_ctf_project_db_ro(cd.name)
                if b["db_path"]:
                    bundles.append(b)
        try:
            ctx = _load_project_context(selected_project_id)
            if ctx.get("available"):
                hybrid_ctx = ctx
        except Exception:
            hybrid_ctx = None

    return bundles, hybrid_ctx


def _read_ctf_workspaces_ro(limit: int = 12) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Read-only loader of persisted Phase 4.9.2 CTF workspaces (`workspace.json`) with flag masking."""
    root = Path(os.environ.get("STRIX_HOME") or STRIX_HOME) / "ctf_projects"
    if not root.is_dir():
        return [], None
    active_id = ""
    ap = root / "active_workspace.json"
    if ap.is_file():
        try:
            active_id = str((json.loads(ap.read_text(encoding="utf-8")) or {}).get("active_workspace_id") or "")
        except Exception:
            active_id = ""
    workspaces: list[dict[str, Any]] = []
    active_ws: dict[str, Any] | None = None
    for d in sorted(root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        wf = d / "workspace.json"
        if not (d.is_dir() and wf.is_file()):
            continue
        try:
            raw_ws = json.loads(wf.read_text(encoding="utf-8"))
        except Exception:
            continue
        wid = str(raw_ws.get("workspace_id") or d.name)
        masked_confirmed = [
            {
                "masked_flag": mask_flag_value(str(f.get("value") or "")),
                "state": "VERIFIED",
                "method": str(f.get("method") or f.get("source") or ""),
            }
            for f in (raw_ws.get("confirmed_flags") or [])
        ]
        masked_cands = [
            {
                "masked_flag": mask_flag_value(str(f.get("value") or "")),
                "state": "CANDIDATE",
                "method": str(f.get("method") or f.get("source") or ""),
            }
            for f in (raw_ws.get("candidate_flags") or [])
        ]
        ws_clean = {
            "workspace_id": wid,
            "challenge_id": str(raw_ws.get("challenge_id") or ""),
            "title": mask_text_flags(str(raw_ws.get("title") or wid)),
            "category": str(raw_ws.get("category") or "miscellaneous"),
            "category_confidence": float(raw_ws.get("category_confidence") or 0.0),
            "category_support_tier": str(raw_ws.get("category_support_tier") or ""),
            "primary_specialist_id": str(raw_ws.get("primary_specialist_id") or "CTF-00"),
            "assigned_specialists": list(raw_ws.get("assigned_specialists") or ["CTF-00"]),
            "operating_mode": str(raw_ws.get("operating_mode") or "OFFLINE"),
            "offline_challenge": bool(raw_ws.get("offline_challenge", True)),
            "status": str(raw_ws.get("status") or "UNKNOWN"),
            "progress": dict(raw_ws.get("progress") or {}),
            "todo_list": [
                {
                    "task_id": str(t.get("task_id") or ""),
                    "title": mask_text_flags(str(t.get("title") or "")),
                    "specialist_id": str(t.get("specialist_id") or "CTF-00"),
                    "state": str(t.get("state") or "PENDING"),
                    "depends_on": list(t.get("depends_on") or []),
                    "analysis_method": str(t.get("analysis_method") or ""),
                    "observations": [mask_text_flags(str(o))[:180] for o in (t.get("observations") or [])[:3]],
                }
                for t in (raw_ws.get("todo_list") or [])
            ],
            "knowledge_matches": [
                {"title": str(k.get("title") or "")[:100], "repo": str(k.get("repo") or ""), "domain": str(k.get("domain") or "")}
                for k in (raw_ws.get("knowledge_matches") or [])[:8]
            ],
            "tool_inventory_used": list(raw_ws.get("tool_inventory_used") or []),
            "evidence_count": len(raw_ws.get("evidence_items") or []),
            "learning_mode": str(raw_ws.get("learning_mode") or "guided"),
            "investigation_profile": str(raw_ws.get("investigation_profile") or "standard"),
            "estimated_difficulty": str(raw_ws.get("estimated_difficulty") or "Intermediate"),
            "weakness_domains": list(raw_ws.get("weakness_domains") or []),
            "multi_stage_trace": dict(raw_ws.get("multi_stage_trace") or {}),
            "confirmed_flags": masked_confirmed,
            "candidate_flags": masked_cands,
            "updated_at": str(raw_ws.get("updated_at") or ""),
            "elapsed_sec": float(raw_ws.get("elapsed_sec") or 0.0),
        }
        workspaces.append(ws_clean)
        if wid == active_id:
            active_ws = ws_clean
        if len(workspaces) >= limit:
            break
    if active_ws is None and workspaces:
        active_ws = workspaces[0]
    return workspaces, active_ws


def build_ctf_brain_view(project_id: str = "") -> dict[str, Any]:
    """Read-only `/api/brain/ctf` endpoint payload covering CTF Specialists, Categories, Challenges, Flags & Playbooks."""
    tools_info = _discover_ctf_tools_ro()
    lessons = _read_shared_ctf_lessons_ro(limit=50)
    ctf_Filter = project_id.split("CTF:", 1)[1] if project_id.startswith("CTF:") else ""
    mcp_info = _read_ctf_mcp_telemetry_ro(project_filter=ctf_Filter)
    ctf_projects = list_ctf_projects_with_status(limit=20)
    bundles, hybrid_ctx = _collect_all_ctf_bundles_ro(project_id)

    challenges: list[dict[str, Any]] = []
    tasks: list[dict[str, Any]] = []
    tool_execs: list[dict[str, Any]] = []
    hypotheses: list[dict[str, Any]] = []
    flag_candidates: list[dict[str, Any]] = []

    for b in bundles:
        for c in b["challenges"]:
            challenges.append({**c, "ctf_project_id": b["ctf_project_id"], "source_type": "ctf_node"})
        tasks.extend(b["tasks"])
        tool_execs.extend(b["tool_executions"])
        hypotheses.extend(b["hypotheses"])
        for fc in b["flag_candidates"]:
            flag_candidates.append({**fc, "ctf_project_id": b["ctf_project_id"]})

    # Bridge active interactive/CLI `strix` target when viewing CTF mode on a `PRJ-*` or `NATIVE:*` engagement
    hybrid_summary: dict[str, Any] | None = None
    if hybrid_ctx and hybrid_ctx.get("available"):
        h_pid = str(hybrid_ctx.get("project_id") or "")
        h_url = str(hybrid_ctx.get("target_url") or "")
        h_st = str(hybrid_ctx.get("run_status") or "UNKNOWN")
        h_prompts = " ".join(str(u.get("prompt") or "") for u in (hybrid_ctx.get("native_user_commands") or []))
        is_ctf_styled = bool(
            re.search(r"\b(ctf|flags?|hackycorp|challenge|capture)\b", f"{h_url} {h_prompts}", re.I)
            or any("ctf" in str(m.get("server") or "").lower() for m in (hybrid_ctx.get("native_mcp_calls") or []))
        )
        hybrid_summary = {
            "project_id": h_pid,
            "run_id": str(hybrid_ctx.get("run_id") or ""),
            "target_url": h_url,
            "run_status": h_st,
            "is_ctf_styled_target": is_ctf_styled,
            "native_agents_count": len(hybrid_ctx.get("native_agents") or []),
            "exec_commands_count": len(hybrid_ctx.get("native_exec_cmds") or []),
        }
        if h_url and h_url != "UNKNOWN":
            challenges.insert(0, {
                "challenge_id": str(hybrid_ctx.get("run_id") or h_pid),
                "ctf_project_id": h_pid,
                "title": f"Live Target Assessment ({_clean_target_label(h_url, '')})",
                "category": "web_exploitation",
                "stage": "EXECUTING_ANALYSIS" if h_st.lower() in ("running", "executing") else "COMPLETED",
                "status": h_st,
                "target_url": h_url,
                "started_at": str((hybrid_ctx.get("runs") or [{}])[0].get("started_at") or ""),
                "elapsed_sec": 0.0,
                "summary": f"Native STRIX session ({len(hybrid_ctx.get('native_agents') or [])} agents, {len(hybrid_ctx.get('native_exec_cmds') or [])} tool runs)",
                "source_type": "hybrid_strix_run",
            })
        for f in (hybrid_ctx.get("findings") or [])[:40]:
            f_title = str(f.get("title") or "")
            if re.search(r"\b(flag|ctf|secret|key|token|recon)\b", f_title, re.I) or is_ctf_styled:
                vst = "VALID" if str(f.get("verification_state") or f.get("status") or "").lower() in ("confirmed", "verified", "independently_verified", "accepted") else "CANDIDATE"
                flag_candidates.append({
                    "candidate_id": str(f.get("finding_id") or f"HYB-{len(flag_candidates)+1}"),
                    "challenge_id": str(hybrid_ctx.get("run_id") or h_pid),
                    "ctf_project_id": h_pid,
                    "masked_flag": mask_text_flags(f_title)[:90],
                    "format_matched": str(f.get("cwe") or f.get("severity") or "finding"),
                    "source_location": str(f.get("endpoint") or h_url),
                    "discovery_method": str(f.get("discovered_by_agent") or "STRIX-Specialist"),
                    "validation_status": vst,
                    "confidence": 0.9 if vst == "VALID" else 0.65,
                    "updated_at": str(f.get("recorded_at") or ""),
                })

    spec_task_cnt = Counter(str(t.get("specialist_id") or "") for t in tasks)
    spec_exec_cnt = Counter(str(x.get("specialist_id") or "") for x in tool_execs)
    specialists_out = []
    for sid, spec in sorted(CTF_SPECIALISTS.items()):
        tc = int(spec_task_cnt.get(sid, 0))
        xc = int(spec_exec_cnt.get(sid, 0))
        specialists_out.append({
            "specialist_id": sid,
            "graph_node_id": f"ctf_agent:{sid}",
            "name": spec["name"],
            "role": "Coordinator" if sid == "CTF-00" else ("Verifier" if sid == "CTF-11" else "Category Specialist"),
            "categories": list(spec.get("categories") or []),
            "description": spec.get("description", ""),
            "tasks_count": tc,
            "tool_executions_count": xc,
            "status": "runtime_verified" if (tc > 0 or xc > 0) else "registered",
        })

    chal_by_cat = Counter(str(c.get("category") or "miscellaneous") for c in challenges)
    les_by_cat = Counter(str(l.get("category") or "miscellaneous") for l in lessons)
    categories_out = []
    for cat in CTF_CATEGORIES:
        tier = CTF_CATEGORY_SUPPORT_TIERS.get(cat, "unsupported_deferred")
        owner = CATEGORY_TO_SPECIALIST.get(cat, "CTF-10")
        categories_out.append({
            "category": cat,
            "graph_node_id": f"ctf_cat:{cat}",
            "support_tier": tier,
            "specialist_id": owner,
            "specialist_name": CTF_SPECIALISTS.get(owner, {}).get("name", owner),
            "installed_tools": tools_info["by_category"].get(cat, []),
            "challenges_count": int(chal_by_cat.get(cat, 0)),
            "lessons_count": int(les_by_cat.get(cat, 0)),
        })

    valid_flags = [f for f in flag_candidates if str(f.get("validation_status") or "").upper() == "VALID"]
    cand_flags = [f for f in flag_candidates if str(f.get("validation_status") or "").upper() != "VALID"]
    workspaces_list, active_ws = _read_ctf_workspaces_ro(limit=12)

    return redact_deep({
        "generated_at": _utc_now(),
        "selected_project_id": project_id or (active_ws["workspace_id"] if active_ws else (hybrid_summary["project_id"] if hybrid_summary else "CTF-GLOBAL")),
        "ctf_mode_enabled": is_ctf_mode_enabled(),
        "isolation_guarantee": "READ_ONLY_SEPARATE_CTF_STORE (Zero writes to enterprise_projects/ or ctf_projects/)",
        "summary": {
            "specialists_total": len(specialists_out),
            "specialists_active": sum(1 for s in specialists_out if s["tasks_count"] > 0 or s["tool_executions_count"] > 0),
            "categories_total": len(categories_out),
            "supported_automated_categories": sum(1 for c in categories_out if c["support_tier"] == "supported_automated"),
            "static_triage_categories": sum(1 for c in categories_out if c["support_tier"] == "static_triage_only"),
            "deferred_categories": sum(1 for c in categories_out if c["support_tier"] == "unsupported_deferred"),
            "ctf_projects_count": len(ctf_projects),
            "workspaces_count": len(workspaces_list),
            "challenges_count": len(challenges),
            "valid_flags_count": len(valid_flags),
            "candidate_flags_count": len(cand_flags),
            "installed_tools_count": tools_info["installed_count"],
            "total_cataloged_tools": tools_info["total_cataloged"],
            "shared_lessons_count": len(lessons),
            "mcp_calls_count": mcp_info["total_calls"],
        },
        "active_workspace": active_ws,
        "workspaces": workspaces_list,
        "hybrid_active_run": hybrid_summary,
        "mcp_server": mcp_info,
        "tools": tools_info,
        "specialists": specialists_out,
        "categories": categories_out,
        "ctf_projects": ctf_projects,
        "challenges": challenges[:50],
        "flag_candidates": flag_candidates[:80],
        "hypotheses": hypotheses[:60],
        "shared_lessons": lessons[:40],
    })


def _read_competitions_ro(limit: int = 8) -> list[dict[str, Any]]:
    """Read-only enumeration of `$STRIX_HOME/ctf_projects/competitions/*`."""
    comp_root = Path(os.environ.get("STRIX_HOME") or STRIX_HOME) / "ctf_projects" / "competitions"
    if not comp_root.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for cd in sorted((p for p in comp_root.iterdir() if p.is_dir()), key=lambda p: p.stat().st_mtime, reverse=True)[:limit]:
        cid = cd.name
        cjson = cd / "competition.json"
        meta: dict[str, Any] = {}
        if cjson.is_file():
            try:
                meta = json.loads(cjson.read_text(encoding="utf-8")) or {}
            except Exception:
                meta = {}
        chal_items: list[dict[str, Any]] = []
        ch_dir = cd / "challenges"
        if ch_dir.is_dir():
            for chd in sorted(p for p in ch_dir.iterdir() if p.is_dir())[:20]:
                sf = chd / "state.json"
                if sf.is_file():
                    try:
                        rec = json.loads(sf.read_text(encoding="utf-8")) or {}
                        rec["title"] = mask_text_flags(str(rec.get("title") or chd.name))[:120]
                        rec["description"] = mask_text_flags(str(rec.get("description") or ""))[:200]
                        chal_items.append(rec)
                    except Exception:
                        continue
        # Also read workspaces.json if CompetitionWorkspace wrote it
        ws_json = cd / "workspaces.json"
        if not chal_items and ws_json.is_file():
            try:
                raw_map = json.loads(ws_json.read_text(encoding="utf-8")) or {}
                items = raw_map.values() if isinstance(raw_map, dict) else (raw_map if isinstance(raw_map, list) else [])
                for rec in list(items)[:20]:
                    if isinstance(rec, dict):
                        rc = dict(rec)
                        rc["title"] = mask_text_flags(str(rc.get("title") or rc.get("challenge_id") or ""))[:120]
                        chal_items.append(rc)
            except Exception:
                pass
        out.append({
            "competition_id": cid,
            "name": str(meta.get("name") or cid),
            "status": str(meta.get("status") or ("active" if chal_items else "standby")),
            "deadline": str(meta.get("deadline") or ""),
            "challenges_count": len(chal_items),
            "challenges": chal_items,
        })
    return out


def _read_intelligence_db_ro() -> dict[str, Any]:
    """Strictly `?mode=ro` read of `data/ctf_intelligence.db`."""
    db_p = Path(os.environ.get("STRIX_HOME") or STRIX_HOME) / "data" / "ctf_intelligence.db"
    out: dict[str, Any] = {
        "present": db_p.is_file(),
        "path": _sanitize_no_strix_path(str(db_p)),
        "counts": {},
        "verified_results": [],
        "failed_hypotheses": [],
        "observations": [],
        "model_performance": [],
    }
    con = _ro_connect(db_p)
    if con is None:
        return out
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        for tn in sorted(tables):
            if tn == "sqlite_sequence":
                continue
            try:
                out["counts"][tn] = int(con.execute(f"SELECT COUNT(*) FROM {tn}").fetchone()[0])
            except Exception:
                pass
        if "verified_results" in tables:
            for r in con.execute("SELECT * FROM verified_results ORDER BY rowid DESC LIMIT 20").fetchall():
                d = dict(r)
                for fk in ("flag_value", "raw_flag", "value", "masked_flag"):
                    if fk in d and d[fk]:
                        d["masked_flag"] = mask_flag_value(str(d[fk]))
                        if fk != "masked_flag":
                            d[fk] = d["masked_flag"]
                if "evidence_summary" in d:
                    d["evidence_summary"] = mask_text_flags(str(d.get("evidence_summary") or ""))[:200]
                out["verified_results"].append(d)
        if "failed_hypotheses" in tables:
            for r in con.execute("SELECT * FROM failed_hypotheses ORDER BY rowid DESC LIMIT 15").fetchall():
                d = dict(r)
                for tk in ("hypothesis", "failure_reason", "strategy_name", "reason"):
                    if tk in d and d[tk]:
                        d[tk] = mask_text_flags(str(d[tk]))[:180]
                out["failed_hypotheses"].append(d)
        if "technical_observations" in tables:
            for r in con.execute("SELECT * FROM technical_observations ORDER BY rowid DESC LIMIT 20").fetchall():
                d = dict(r)
                for tk in ("summary", "detail", "content", "observation"):
                    if tk in d and d[tk]:
                        d[tk] = mask_text_flags(str(d[tk]))[:180]
                out["observations"].append(d)
        if "model_performance" in tables:
            for r in con.execute("SELECT * FROM model_performance ORDER BY rowid DESC LIMIT 12").fetchall():
                out["model_performance"].append(dict(r))
    except Exception:
        pass
    finally:
        con.close()
    return out


def _infer_ctf_group(nid: str, ntype: str) -> str:
    if nid.startswith("ctf_comp:"):
        return "competitions"
    if nid.startswith(("ctf_ws:", "ctf_chal:")):
        return "workspaces"
    if nid.startswith(("ctf_spec:", "ctf_agent:", "ctf_hyb_ag:")):
        return "specialists"
    if nid.startswith("ctf_contra:"):
        return "contradictions"
    if nid.startswith(("ctf_hyp:", "ctf_todo:", "ctf_unres:")):
        return "hypotheses"
    if nid.startswith(("ctf_ev:", "ctf_ep:")):
        return "evidence"
    if nid.startswith(("ctf_model:", "ctf_intel:router")):
        return "models"
    if nid.startswith(("ctf_skill:", "ctf_kb:", "ctf_know:")):
        return "skills"
    if nid.startswith(("ctf_tool:", "mcp_tool:", "mcp:")):
        return "tools"
    if nid.startswith(("ctf_ver:", "ctf_flag:", "ctf_intel:flag_engine")):
        return "verification"
    if nid.startswith(("ctf_cat:", "ctf_diff:")):
        return "categories"
    return "core"


def build_ctf_full_graph(project_id: str = "") -> dict[str, Any]:
    """
    Build deterministic STRIX CTF Intelligence Graph compatible with all Canvas layouts.
    Strictly read-only (`?mode=ro`), masks all flags via `mask_flag_value()`, tags every
    node with `ctf_group`, and bounds payload to <= 285 nodes with priority retention so
    downstream `redact_deep` (300-item list cap) never truncates `ctf_ws:` or `ctf_todo:`.
    """
    from nexus.knowledge_brain_graph import (
        ARCH_STATES,
        KNOWLEDGE_SCOPES,
        NODE_TYPE_METADATA,
        RELATIONSHIP_TYPES,
        _seeded_cluster_pos,
        _slug,
    )

    cache_key = f"ctf::{project_id}::{_eff_projects_root()}"
    now_m = time.monotonic()
    hit = _CTF_GRAPH_CACHE.get(cache_key)
    if hit is not None and (now_m - hit[0]) < 2.0:
        return hit[1]

    t0 = time.perf_counter()
    view = build_ctf_brain_view(project_id)
    bundles, hybrid_ctx = _collect_all_ctf_bundles_ro(project_id)
    competitions = _read_competitions_ro(limit=8)
    intel_db = _read_intelligence_db_ro()

    # Load 324-specialist registry & expanded intelligence stats gracefully (zero writes)
    intel_reg = None
    intel_alias_map: dict[str, str] = {}
    spec_total_240 = 324
    dedicated_verifiers_count = 32
    verif_strat_count = 108
    unified_graph_stats: dict[str, Any] = {}
    repo_stats_dict: dict[str, Any] = {}
    taxonomy_stats_dict: dict[str, Any] = {}
    llm_caps_count = 18
    eval_metrics_count = 11
    try:
        from intelligence.specialist_registry_236 import build_default_registry
        intel_reg = build_default_registry()
        reg_s = intel_reg.stats()
        spec_total_240 = int(reg_s.get("total_specialists", len(intel_reg)))
        dedicated_verifiers_count = int(reg_s.get("dedicated_verifier_division_count", 32))
        for leg_id in sorted(CTF_SPECIALISTS.keys()):
            rid = intel_reg.resolve_alias(leg_id)
            if rid:
                intel_alias_map[leg_id] = str(rid)
    except Exception:
        intel_reg = None
    try:
        from intelligence.verification_authority import VERIFICATION_STRATEGIES
        verif_strat_count = len(VERIFICATION_STRATEGIES)
    except Exception:
        verif_strat_count = 108
    try:
        from intelligence.unified_intelligence_graph import UnifiedIntelligenceGraph
        unified_graph_stats = UnifiedIntelligenceGraph().graph_stats()
    except Exception:
        unified_graph_stats = {}
    try:
        from intelligence.github_repo_intelligence import repo_stats
        repo_stats_dict = repo_stats()
    except Exception:
        repo_stats_dict = {}
    try:
        from intelligence.ttp_taxonomy import taxonomy_stats
        taxonomy_stats_dict = taxonomy_stats()
    except Exception:
        taxonomy_stats_dict = {}
    try:
        from intelligence.llm_reasoner import REASONING_CAPABILITIES
        llm_caps_count = len(REASONING_CAPABILITIES)
    except Exception:
        llm_caps_count = 18
    try:
        from intelligence.capability_evaluator import EVALUATOR_METRICS
        eval_metrics_count = len(EVALUATOR_METRICS)
    except Exception:
        eval_metrics_count = 11

    all_modes = ["global", "architecture", "knowledge", "live", "ctf"]
    arch_ctf = ["global", "architecture", "ctf"]
    know_ctf = ["global", "knowledge", "ctf"]
    live_ctf = ["global", "live", "ctf"]

    nodes_map: dict[str, dict[str, Any]] = {}
    edges_map: dict[str, dict[str, Any]] = {}

    def add_node(
        nid: str,
        ntype: str,
        label: str,
        *,
        full_name: str = "",
        arch_state: str = "registered",
        live_state: str = "idle",
        knowledge_scope: str = "system_architecture",
        modes: list[str] | None = None,
        runtime_activity: int = 0,
        measured_confidence: float | None = None,
        first_observed_at: str | None = None,
        last_observed_at: str | None = None,
        ctf_group: str = "",
        meta: dict[str, Any] | None = None,
    ) -> str:
        nt = ntype if ntype in NODE_TYPE_METADATA else "intelligence"
        md = NODE_TYPE_METADATA[nt]
        grp = ctf_group or _infer_ctf_group(nid, nt)
        m_clean = dict(meta or {})
        m_clean["ctf_group"] = grp
        nodes_map[nid] = {
            "id": nid,
            "node_type": nt,
            "label": _sanitize_no_strix_path(mask_text_flags(str(label)))[:64],
            "full_name": _sanitize_no_strix_path(mask_text_flags(str(full_name or label)))[:160],
            "cluster": md["cluster"],
            "ctf_group": grp,
            "shape": md["shape"],
            "color": md["color"],
            "arch_state": arch_state if arch_state in ARCH_STATES else "unknown",
            "live_state": live_state,
            "knowledge_scope": knowledge_scope if knowledge_scope in KNOWLEDGE_SCOPES else "system_architecture",
            "modes": list(dict.fromkeys(modes or all_modes)),
            "runtime_activity": int(runtime_activity),
            "measured_confidence": measured_confidence,
            "first_observed_at": first_observed_at,
            "last_observed_at": last_observed_at,
            "meta": m_clean,
        }
        return nid

    def add_edge(
        src: str,
        tgt: str,
        rel: str,
        *,
        origin_source: str,
        evidence_supporting: list[str] | None = None,
        operational: bool = False,
        verification_status: str = "verified",
        modes: list[str] | None = None,
    ) -> None:
        if src == tgt or src not in nodes_map or tgt not in nodes_map:
            return
        rtype = rel if rel in RELATIONSHIP_TYPES else "relates_to"
        eid = f"edge:{src}|{rtype}|{tgt}"
        edges_map[eid] = {
            "id": eid,
            "source": src,
            "target": tgt,
            "relationship_type": rtype,
            "color": RELATIONSHIP_TYPES[rtype]["color"],
            "evidence_supporting": [_sanitize_no_strix_path(mask_text_flags(str(e)))[:160] for e in (evidence_supporting or []) if e][:10],
            "origin_source": _sanitize_no_strix_path(origin_source),
            "first_observed_at": None,
            "last_observed_at": None,
            "measured_confidence": None,
            "verification_status": verification_status,
            "operational": bool(operational),
            "modes": list(dict.fromkeys(modes or all_modes)),
        }

    has_chals = len(view["challenges"]) > 0 or bool(view.get("workspaces"))

    # 1. Core STRIX CTF Orchestration & Intelligence Engines
    add_node(
        "ctf_core:node", "strix_core", "STRIX CTF Brain",
        full_name="UnifiedCTFBrain (11-Step Autonomous Intelligence & 30 Subsystems)",
        arch_state="runtime_verified" if has_chals else "configured",
        live_state="executing" if any(str(c.get("status")).lower() in ("running", "active") for c in view["challenges"]) else ("completed" if has_chals else "connected"),
        modes=all_modes, runtime_activity=len(view["challenges"]) + view["summary"]["mcp_calls_count"],
        ctf_group="core",
        meta={"module": "intelligence/unified_ctf_brain.py", "specialists_total": spec_total_240, "ctf_mode_enabled": view["ctf_mode_enabled"]},
    )
    add_node(
        "ctf_intel:analyzer", "intelligence", "Classifier (120 Pat.)",
        full_name="ChallengeClassificationEngine — 120 Weighted Patterns",
        arch_state="runtime_verified" if has_chals else "configured",
        live_state="completed" if has_chals else "connected",
        modes=arch_ctf + ["knowledge", "live"], runtime_activity=len(view["challenges"]),
        ctf_group="core",
        meta={"module": "intelligence/classification_engine.py", "patterns": 120, "categories": 11},
    )
    add_node(
        "ctf_intel:reasoning", "intelligence", "Reasoning Coord (11-Step)",
        full_name="ReasoningCoordinator — Hypotheses, Contradictions & Evidence Correlation",
        arch_state="runtime_verified" if (view["hypotheses"] or intel_db["failed_hypotheses"]) else "configured",
        live_state="completed" if view["hypotheses"] else "connected",
        modes=arch_ctf + ["knowledge", "live"], runtime_activity=len(view["hypotheses"]),
        ctf_group="core",
        meta={"module": "intelligence/reasoning_coordinator.py", "steps": 11},
    )
    add_node(
        "ctf_intel:router", "intelligence", "Model Router (14 Prov.)",
        full_name="ModelRouter & QuotaIntelligence — 14 LLM Providers",
        arch_state="configured",
        live_state="connected",
        modes=arch_ctf + ["live"], runtime_activity=len(intel_db["model_performance"]),
        ctf_group="models",
        meta={"module": "intelligence/model_router.py", "providers_total": 14},
    )
    add_node(
        "ctf_intel:flag_engine", "intelligence", f"IVA ({verif_strat_count} Strategies)",
        full_name="IndependentVerificationAuthority — Decoy Elimination & Blind Oracle",
        arch_state="runtime_verified" if view["flag_candidates"] else "configured",
        live_state="independently_verified" if view["summary"]["valid_flags_count"] > 0 else ("completed" if view["flag_candidates"] else "connected"),
        modes=all_modes, runtime_activity=len(view["flag_candidates"]),
        ctf_group="verification",
        meta={"module": "intelligence/verification_authority.py", "strategies_count": verif_strat_count, "valid_flags": view["summary"]["valid_flags_count"]},
    )
    add_edge("ctf_core:node", "ctf_intel:analyzer", "orchestrates", origin_source="intelligence/unified_ctf_brain.py", operational=has_chals)
    add_edge("ctf_core:node", "ctf_intel:reasoning", "orchestrates", origin_source="intelligence/reasoning_coordinator.py", operational=bool(view["hypotheses"]))
    add_edge("ctf_core:node", "ctf_intel:router", "orchestrates", origin_source="intelligence/model_router.py", operational=False)
    add_edge("ctf_core:node", "ctf_intel:flag_engine", "orchestrates", origin_source="intelligence/verification_authority.py", operational=bool(view["flag_candidates"]))

    # Expanded Wave A/B intelligence summary cluster nodes (priority 1, edges priority 3 so depends_on/ctf_unres are never truncated)
    ug_nodes = int(unified_graph_stats.get("node_count", 0))
    ug_kb = int(unified_graph_stats.get("kb_backed_docs", 0))
    add_node(
        "ctf_intel:unified_graph", "intelligence", f"UnifiedGraph ({ug_nodes:,} nodes)",
        full_name=f"UnifiedIntelligenceGraph — {ug_nodes:,} in-memory nodes + {ug_kb:,} KB-backed FTS5 records",
        arch_state="configured", live_state="connected",
        modes=arch_ctf + ["knowledge"], runtime_activity=min(ug_nodes, 40),
        ctf_group="core",
        meta={"module": "intelligence/unified_intelligence_graph.py", "node_count": ug_nodes, "edge_count": int(unified_graph_stats.get("edge_count", 0)), "kb_backed_docs": ug_kb},
    )
    gr_total = int(repo_stats_dict.get("total_repos", 0))
    add_node(
        "ctf_intel:github_repos", "intelligence", f"GitHubRepoEngine ({gr_total:,})",
        full_name=f"GitHubRepoEngine — {gr_total:,} repos ({repo_stats_dict.get('independently_tested_count', 0)} tested, {repo_stats_dict.get('integrated_count', 0)} integrated, {repo_stats_dict.get('installed_count', 0)} installed, {repo_stats_dict.get('indexed_count', 0)} indexed)",
        arch_state="configured", live_state="connected",
        modes=arch_ctf + ["knowledge"], runtime_activity=int(repo_stats_dict.get("independently_tested_count", 0)),
        ctf_group="tools",
        meta={
            "module": "intelligence/github_repo_intelligence.py",
            "total_repos": gr_total,
            "indexed_count": int(repo_stats_dict.get("indexed_count", 0)),
            "installed_count": int(repo_stats_dict.get("installed_count", 0)),
            "integrated_count": int(repo_stats_dict.get("integrated_count", 0)),
            "independently_tested_count": int(repo_stats_dict.get("independently_tested_count", 0)),
        },
    )
    tx_ttps = int(taxonomy_stats_dict.get("total_ttps", 0))
    tx_techs = int(taxonomy_stats_dict.get("total_techniques", 0))
    add_node(
        "ctf_intel:ttp_taxonomy", "intelligence", f"TTPTaxonomy ({tx_ttps:,} TTPs)",
        full_name=f"TTPTaxonomy — {taxonomy_stats_dict.get('total_tactics', 0)} tactics, {tx_ttps:,} TTPs, {tx_techs:,} techniques",
        arch_state="configured", live_state="connected",
        modes=arch_ctf + ["knowledge"], runtime_activity=int(taxonomy_stats_dict.get("total_tactics", 0)),
        ctf_group="skills",
        meta={
            "module": "intelligence/ttp_taxonomy.py",
            "total_tactics": int(taxonomy_stats_dict.get("total_tactics", 0)),
            "total_ttps": tx_ttps,
            "total_techniques": tx_techs,
        },
    )
    add_node(
        "ctf_intel:llm_reasoner", "intelligence", f"LLMReasoner ({llm_caps_count} caps)",
        full_name=f"LLMSpecialistReasoner — {llm_caps_count} reasoning capabilities & {eval_metrics_count} evaluator metrics",
        arch_state="configured", live_state="connected",
        modes=arch_ctf + ["live"], runtime_activity=llm_caps_count,
        ctf_group="models",
        meta={"module": "intelligence/llm_reasoner.py", "reasoning_capabilities_count": llm_caps_count, "evaluator_metrics_count": eval_metrics_count},
    )
    add_node(
        "ctf_intel:verif_division", "verification", f"IndepVerifDiv ({dedicated_verifiers_count})",
        full_name=f"IndependentVerificationDivision (VER-AGT-001..{dedicated_verifiers_count:03d}) — {verif_strat_count} strategies",
        arch_state="runtime_verified" if view["summary"]["valid_flags_count"] > 0 else "configured",
        live_state="independently_verified" if view["summary"]["valid_flags_count"] > 0 else "connected",
        modes=all_modes, runtime_activity=dedicated_verifiers_count,
        ctf_group="verification",
        meta={"module": "intelligence/specialist_registry_236.py", "range": f"VER-AGT-001..{dedicated_verifiers_count:03d}", "dedicated_verifiers_count": dedicated_verifiers_count, "strategies_count": verif_strat_count},
    )
    add_edge("ctf_core:node", "ctf_intel:unified_graph", "orchestrates", origin_source="intelligence/unified_intelligence_graph.py", operational=False)
    add_edge("ctf_core:node", "ctf_intel:github_repos", "orchestrates", origin_source="intelligence/github_repo_intelligence.py", operational=False)
    add_edge("ctf_core:node", "ctf_intel:ttp_taxonomy", "orchestrates", origin_source="intelligence/ttp_taxonomy.py", operational=False)
    add_edge("ctf_intel:router", "ctf_intel:llm_reasoner", "delegates_to", origin_source="intelligence/llm_reasoner.py", operational=False)
    add_edge("ctf_intel:flag_engine", "ctf_intel:verif_division", "delegates_to", origin_source="intelligence/specialist_registry_236.py", operational=bool(view["flag_candidates"]))

    # 2. CTF MCP Server & Tool Nodes (bounded for graph clarity)
    mcp = view["mcp_server"]
    mcp_nid = "mcp:strix-ctf-intelligence-node"
    add_node(
        mcp_nid, "mcp_server", f"strix-ctf-mcp ({mcp.get('tools_count', 56)} tools)",
        full_name=f"Isolated CTF MCP Server ({mcp.get('tools_count', 56)} Tools)",
        arch_state="runtime_verified" if mcp["total_calls"] > 0 else ("connected" if view["ctf_mode_enabled"] else "configured"),
        live_state="completed" if mcp["total_calls"] > 0 else ("connected" if view["ctf_mode_enabled"] else "idle"),
        modes=all_modes, runtime_activity=mcp["total_calls"],
        ctf_group="tools",
        meta=mcp,
    )
    add_edge("ctf_core:node", mcp_nid, "invokes_mcp", origin_source="mcp_ctf_server.py", operational=mcp["total_calls"] > 0)
    for tl in mcp["tools"][:15]:
        tnid = f"mcp_tool:{tl['name']}"
        add_node(
            tnid, "mcp_tool", tl["name"],
            full_name=f"{tl['name']} — {tl['description']}",
            arch_state="runtime_verified" if tl["calls"] > 0 else "configured",
            live_state="completed" if tl["calls"] > 0 else "idle",
            modes=arch_ctf + (["live"] if tl["calls"] > 0 else []),
            runtime_activity=tl["calls"],
            ctf_group="tools",
            meta=tl,
        )
        add_edge(mcp_nid, tnid, "exposes_tool", origin_source="intelligence/mcp_coordinator.py", operational=tl["calls"] > 0)

    # 3. Legacy 12 Specialist Aliases (mapped to real 240-registry IDs) + Dynamic 9-Role Specialist Team
    for sp in view["specialists"]:
        sid = sp["specialist_id"]
        nid = sp["graph_node_id"]
        mapped_real_id = intel_alias_map.get(sid, "")
        is_coord = sid == "CTF-00"
        is_verif = sid == "CTF-11"
        act = sp["tasks_count"] + sp["tool_executions_count"]
        ast = "runtime_verified" if act > 0 else "configured"
        lst = "independently_verified" if (is_verif and view["summary"]["valid_flags_count"] > 0) else ("completed" if act > 0 else "idle")
        sp_meta = dict(sp)
        if mapped_real_id:
            sp_meta["registry_240_id"] = mapped_real_id
        add_node(
            nid,
            "agent" if is_coord or is_verif else "subagent",
            f"{sid}→{mapped_real_id}" if mapped_real_id else f"{sid} {sp['name']}",
            full_name=f"{sid} · {sp['name']} ({sp['role']})" + (f" [240-Registry: {mapped_real_id}]" if mapped_real_id else ""),
            arch_state=ast, live_state=lst,
            modes=arch_ctf + ["knowledge"] + (["live"] if act > 0 or is_coord or is_verif else []),
            runtime_activity=act,
            ctf_group="specialists",
            meta=sp_meta,
        )
        if is_coord:
            add_edge("ctf_core:node", nid, "orchestrates", origin_source="ctf/models.py", operational=has_chals)
        else:
            add_edge("ctf_agent:CTF-00", nid, "supervises", origin_source="ctf/models.py", operational=act > 0)
        if is_verif:
            add_edge("ctf_intel:flag_engine", nid, "delegates_to", origin_source="intelligence/verification_authority.py", operational=bool(view["flag_candidates"]))

    # Dynamic 9-role specialist team from `intelligence.team_builder` + `specialist_registry_236`
    active_cat = (
        str((view.get("active_workspace") or {}).get("category") or "")
        or (str(view["challenges"][0].get("category") or "") if view["challenges"] else "")
        or "web_exploitation"
    )
    active_diff = (
        str((view.get("active_workspace") or {}).get("estimated_difficulty") or "")
        or "Intermediate"
    )
    team_member_nids: list[str] = []
    if intel_reg is not None:
        try:
            from intelligence.team_builder import DynamicTeamSelector
            intel_cat = _CTF_TO_INTEL_CAT.get(active_cat, active_cat)
            team = DynamicTeamSelector(intel_reg).build_team(
                challenge_id=str((view.get("active_workspace") or {}).get("workspace_id") or "ACTIVE"),
                primary_category=intel_cat,
                max_team_size=9,
            )
            for m in (team.members or [])[:9]:
                real_sid = str(m.specialist_id)
                snid = f"ctf_spec:{real_sid}"
                prof = intel_reg.get(real_sid)
                can_v = bool(getattr(m, "can_verify_flags", False))
                add_node(
                    snid,
                    "verification" if can_v else ("agent" if m.role in ("coordinator", "primary_specialist") else "subagent"),
                    f"{real_sid} ({m.role})",
                    full_name=f"{real_sid} · {m.name} [{m.division}] — role={m.role}",
                    arch_state="runtime_verified" if has_chals else "connected",
                    live_state="independently_verified" if (can_v and view["summary"]["valid_flags_count"] > 0) else ("connected" if has_chals else "idle"),
                    modes=all_modes,
                    runtime_activity=1 if has_chals else 0,
                    ctf_group="specialists",
                    meta={
                        "specialist_id": real_sid,
                        "name": m.name,
                        "division": m.division,
                        "role": m.role,
                        "specialization": m.specialization,
                        "can_verify_flags": can_v,
                        "reason": getattr(m, "reason", ""),
                        "model_tier": (getattr(prof, "model_requirements", {}) or {}).get("tier", "balanced") if prof else "balanced",
                        "applicable_tools": list(getattr(prof, "applicable_tools", []) or [])[:8] if prof else [],
                        "responsibilities": list(getattr(prof, "responsibilities", []) or [])[:5] if prof else [],
                    },
                )
                team_member_nids.append(snid)
                if m.role == "coordinator":
                    add_edge("ctf_core:node", snid, "orchestrates", origin_source="intelligence/team_builder.py", operational=has_chals)
                else:
                    add_edge("ctf_spec:ORC-001" if "ctf_spec:ORC-001" in nodes_map else "ctf_core:node", snid, "delegates_to", origin_source="intelligence/team_builder.py", operational=has_chals)
                if can_v:
                    add_edge("ctf_intel:flag_engine", snid, "verified_by", origin_source="intelligence/verification_authority.py", operational=bool(view["flag_candidates"]))
        except Exception:
            pass

    # 4. 11 Canonical CTF Categories + Difficulty Tiers
    for cat_obj in view["categories"]:
        cat = cat_obj["category"]
        cnid = cat_obj["graph_node_id"]
        tier = cat_obj["support_tier"]
        c_act = cat_obj["challenges_count"] + cat_obj["lessons_count"]
        ast = "runtime_verified" if cat_obj["challenges_count"] > 0 else ("connected" if tier == "supported_automated" else ("configured" if tier == "static_triage_only" else "registered"))
        add_node(
            cnid, "methodology", f"CTF:{cat}",
            full_name=f"CTF Category: {cat} [{tier}]",
            arch_state=ast,
            live_state="completed" if cat_obj["challenges_count"] > 0 else "connected",
            knowledge_scope="global_reusable_knowledge",
            modes=arch_ctf + ["knowledge"] + (["live"] if cat_obj["challenges_count"] > 0 else []),
            runtime_activity=c_act,
            ctf_group="categories",
            meta=cat_obj,
        )
        owner_nid = f"ctf_agent:{cat_obj['specialist_id']}"
        add_edge(owner_nid, cnid, "applies_methodology", origin_source="ctf/models.py", operational=cat_obj["challenges_count"] > 0)

    seen_diffs: set[str] = set()
    for dlabel in (active_diff, "Beginner", "Intermediate", "Advanced", "Expert"):
        dl = str(dlabel or "Intermediate").strip()
        if dl in seen_diffs:
            continue
        seen_diffs.add(dl)
        dnid = f"ctf_diff:{_slug(dl)}"
        add_node(
            dnid, "methodology", f"Tier:{dl}",
            full_name=f"Challenge Difficulty Tier: {dl}",
            arch_state="connected" if dl == active_diff else "registered",
            live_state="connected" if dl == active_diff else "idle",
            knowledge_scope="global_reusable_knowledge",
            modes=["ctf", "knowledge"],
            runtime_activity=1 if dl == active_diff else 0,
            ctf_group="categories",
            meta={"difficulty": dl, "active": dl == active_diff},
        )

    # 5. Model Routing Decisions (Live Provider Registry + ModelRouter preview — zero secrets!)
    try:
        from intelligence.llm_providers import ProviderRegistry
        from intelligence.model_router import ModelRouter
        pr = ProviderRegistry()
        mr = ModelRouter(registry=pr)
        for prof_name in ("BALANCED", "DEEP"):
            dec = mr.route_challenge(category=active_cat, difficulty=active_diff, profile=prof_name)
            mnid = f"ctf_model:{_slug(dec.provider)}:{_slug(dec.model)}:{prof_name.lower()}"
            add_node(
                mnid, "intelligence", f"{dec.provider}/{dec.model[:22]}",
                full_name=f"Model Route [{prof_name}]: {dec.provider}/{dec.model} (tier={dec.tier}, est=${dec.estimated_cost_usd:.5f})",
                arch_state="connected" if not dec.offline_fallback else "configured",
                live_state="connected",
                modes=all_modes,
                runtime_activity=1,
                ctf_group="models",
                meta={
                    "profile": prof_name,
                    "provider": dec.provider,
                    "model": dec.model,
                    "tier": dec.tier,
                    "context_window": dec.context_window,
                    "estimated_cost_usd": float(dec.estimated_cost_usd),
                    "empirical_score": float(dec.empirical_score),
                    "offline_fallback": bool(dec.offline_fallback),
                    "reason": _sanitize_no_strix_path(str(dec.reason))[:200],
                    "fallback_chain": list(dec.fallback_chain or [])[:3],
                },
            )
            add_edge("ctf_intel:router", mnid, "delegates_to", origin_source="intelligence/model_router.py", operational=True)
    except Exception:
        pass

    # 6. Installed & Executed CTF Tools (capped to keep graph under 285 nodes)
    exec_by_tool = Counter(str(x.get("tool_name") or "") for b in bundles for x in b["tool_executions"])
    if hybrid_ctx:
        for cmd_rec in hybrid_ctx.get("native_exec_cmds") or []:
            tok = str(cmd_rec.get("cmd") or "").strip().split()[0].split("/")[-1] if cmd_rec.get("cmd") else ""
            if tok:
                exec_by_tool[tok] += 1

    for tname in view["tools"]["installed"][:28]:
        knid = f"ctf_tool:{tname}"
        t_act = int(exec_by_tool.get(tname, 0))
        add_node(
            knid, "kali_tool", tname,
            full_name=f"CTF Tool: {tname} ({_sanitize_no_strix_path(view['tools']['paths'].get(tname, ''))})",
            arch_state="runtime_verified" if t_act > 0 else "connected",
            live_state="completed" if t_act > 0 else "connected",
            modes=arch_ctf + (["live"] if t_act > 0 else []),
            runtime_activity=t_act,
            ctf_group="tools",
            meta={"tool": tname, "path": _sanitize_no_strix_path(view["tools"]["paths"].get(tname, "")), "executions": t_act},
        )
        for cat, ct_list in view["tools"]["by_category"].items():
            if tname in ct_list and f"ctf_cat:{cat}" in nodes_map:
                add_edge(f"ctf_cat:{cat}", knid, "requires_tool", origin_source="ctf/tool_selector.py", operational=t_act > 0)

    # 7. Consulted Knowledge Lessons + Matched Skills (`intelligence.skills_catalog`)
    for les in view["shared_lessons"][:16]:
        lid = str(les.get("lesson_id") or "")
        lnid = f"ctf_kb:{_slug(lid)}"
        cat = str(les.get("category") or "miscellaneous")
        add_node(
            lnid, "knowledge", lid,
            full_name=f"[{cat}] {les.get('reusable_lesson', '')[:120]}",
            arch_state="runtime_verified" if int(les.get("success_count") or 1) > 1 else "connected",
            live_state="completed",
            knowledge_scope="global_reusable_knowledge",
            modes=know_ctf,
            runtime_activity=int(les.get("success_count") or 1),
            ctf_group="skills",
            meta=les,
        )
        if f"ctf_cat:{cat}" in nodes_map:
            add_edge(lnid, f"ctf_cat:{cat}", "recommends_methodology", origin_source="_shared_ctf_knowledge.db", operational=True, modes=know_ctf)

    try:
        from intelligence.skills_catalog import list_skills
        sk_cat = _CTF_TO_SKILL_CAT.get(active_cat, "web_security")
        matched_skills = list_skills(category=sk_cat)[:8]
        for sk in matched_skills:
            skid = str(sk.get("skill_id") or "")
            if not skid:
                continue
            sknid = f"ctf_skill:{skid}"
            add_node(
                sknid, "knowledge", f"{skid}: {str(sk.get('title') or '')[:26]}",
                full_name=f"Skill {skid} [{sk.get('category')}/{sk.get('difficulty')}]: {sk.get('title', '')}",
                arch_state="connected",
                live_state="connected",
                knowledge_scope="global_reusable_knowledge",
                modes=know_ctf + ["architecture"],
                runtime_activity=1,
                ctf_group="skills",
                meta={
                    "skill_id": skid,
                    "title": sk.get("title", ""),
                    "category": sk.get("category", ""),
                    "difficulty": sk.get("difficulty", ""),
                    "applicable_tools": list(sk.get("applicable_tools") or [])[:6],
                },
            )
            if f"ctf_cat:{active_cat}" in nodes_map:
                add_edge(sknid, f"ctf_cat:{active_cat}", "recommends_methodology", origin_source="intelligence/skills_catalog.py", operational=False, modes=know_ctf)
    except Exception:
        pass

    # 8. Active Competitions (`ctf_comp:*`)
    for comp in competitions[:6]:
        cid = comp["competition_id"]
        comp_nid = f"ctf_comp:{_slug(cid)}"
        add_node(
            comp_nid, "assessment", f"Comp: {comp['name'][:28]}",
            full_name=f"Competition {cid}: {comp['name']} ({comp['challenges_count']} challenges, status={comp['status']})",
            arch_state="runtime_verified" if comp["challenges_count"] > 0 else "configured",
            live_state="executing" if comp["status"].lower() == "active" else "idle",
            knowledge_scope="engagement_specific_evidence",
            modes=all_modes,
            runtime_activity=max(1, comp["challenges_count"]),
            ctf_group="competitions",
            meta=comp,
        )
        add_edge("ctf_core:node", comp_nid, "orchestrates", origin_source="intelligence/competition_workspace.py", operational=comp["challenges_count"] > 0)
        for ch_rec in (comp.get("challenges") or [])[:8]:
            rcid = str(ch_rec.get("challenge_id") or "")
            if not rcid:
                continue
            rws_nid = f"ctf_ws:{_slug(cid)}_{_slug(rcid)}"
            rcat = str(ch_rec.get("category") or "miscellaneous")
            add_node(
                rws_nid, "assessment", f"WS {rcid[:20]}",
                full_name=f"Competition Challenge Workspace {rcid}: {ch_rec.get('title', '')}",
                arch_state="runtime_verified",
                live_state="completed" if str(ch_rec.get("status", "")).upper() in ("SOLVED", "VERIFIED", "COMPLETED") else "idle",
                knowledge_scope="engagement_specific_evidence",
                modes=all_modes,
                runtime_activity=1,
                ctf_group="workspaces",
                meta=ch_rec,
            )
            add_edge(comp_nid, rws_nid, "orchestrates", origin_source="intelligence/competition_workspace.py", operational=True)
            if f"ctf_cat:{rcat}" in nodes_map:
                add_edge(rws_nid, f"ctf_cat:{rcat}", "applies_methodology", origin_source="intelligence/competition_workspace.py", operational=True)

    # 9. Active & Historical Challenges + Guaranteed `ctf_ws:*` and `ctf_todo:*` from real DBs
    _state_to_live = {
        "PENDING": "idle", "RUNNING": "executing", "EXECUTING": "executing",
        "COMPLETED": "completed", "BLOCKED": "failed", "FAILED": "failed", "VERIFIED": "independently_verified",
    }

    for b in bundles[:6]:
        bpid = str(b.get("ctf_project_id") or "")
        if not bpid:
            continue
        bws_nid = f"ctf_ws:{_slug(bpid)}"
        ch_count = len(b.get("challenges") or [])
        tk_count = len(b.get("tasks") or [])
        top_cat = str((b["challenges"][0].get("category") if b["challenges"] else "") or "miscellaneous")
        if bws_nid not in nodes_map:
            add_node(
                bws_nid, "assessment", f"WS {bpid[:28]}",
                full_name=f"Isolated CTF Store Workspace {bpid} ({ch_count} challenges, {tk_count} tasks)",
                arch_state="runtime_verified",
                live_state="completed" if ch_count > 0 else "connected",
                knowledge_scope="engagement_specific_evidence",
                modes=all_modes,
                runtime_activity=max(1, ch_count + tk_count),
                ctf_group="workspaces",
                meta={
                    "workspace_id": bpid,
                    "source": "ctf_state.db",
                    "category": top_cat,
                    "challenges_count": ch_count,
                    "tasks_count": tk_count,
                    "evidence_count": len(b.get("evidence") or []),
                    "flags_count": len(b.get("flag_candidates") or []),
                },
            )
            add_edge("ctf_core:node", bws_nid, "orchestrates", origin_source="ctf/memory_store.py (mode=ro)", operational=True, modes=live_ctf)
            if f"ctf_cat:{top_cat}" in nodes_map:
                add_edge(bws_nid, f"ctf_cat:{top_cat}", "applies_methodology", origin_source="ctf/memory_store.py (mode=ro)", operational=True)
            for snid in team_member_nids[:4]:
                add_edge(bws_nid, snid, "delegates_to", origin_source="intelligence/team_builder.py", operational=True)
        prev_td_nid = ""
        for idx_t, td in enumerate((b.get("tasks") or [])[:12], start=1):
            tid = str(td.get("task_id") or f"T{idx_t}")
            tnid = f"ctf_todo:{_slug(bpid)}:{_slug(tid)}"
            tstate = str(td.get("status") or td.get("state") or "COMPLETED").upper()
            sp_id = str(td.get("specialist_id") or "CTF-00")
            add_node(
                tnid, "hypothesis", f"{tid} [{tstate[:6]}] {str(td.get('objective') or td.get('stage') or '')[:26]}",
                full_name=f"Task {tid} ({tstate}) [{sp_id}]: {td.get('objective') or td.get('outcome') or ''}",
                arch_state="runtime_verified",
                live_state=_state_to_live.get(tstate, "completed"),
                knowledge_scope="engagement_specific_evidence",
                modes=live_ctf + ["knowledge"],
                runtime_activity=2 if td.get("genuinely_executed") else 1,
                ctf_group="hypotheses",
                meta={
                    "task_id": tid,
                    "workspace_id": bpid,
                    "specialist_id": sp_id,
                    "registry_240_id": intel_alias_map.get(sp_id, ""),
                    "state": tstate,
                    "stage": td.get("stage", ""),
                    "objective": str(td.get("objective") or "")[:180],
                    "outcome": str(td.get("outcome") or "")[:180],
                    "genuinely_executed": bool(td.get("genuinely_executed")),
                },
            )
            add_edge(bws_nid, tnid, "orchestrates", origin_source="ctf/memory_store.py (mode=ro)", operational=True, modes=live_ctf)
            if f"ctf_agent:{sp_id}" in nodes_map:
                add_edge(f"ctf_agent:{sp_id}", tnid, "executes_tool", origin_source="ctf/memory_store.py (mode=ro)", operational=bool(td.get("genuinely_executed")), modes=live_ctf)
            if prev_td_nid:
                add_edge(prev_td_nid, tnid, "relates_to", origin_source="ctf/memory_store.py (task_order)", operational=True, modes=live_ctf)
            prev_td_nid = tnid

    for ch in view["challenges"][:18]:
        cid = str(ch.get("challenge_id") or "")
        chnid = f"ctf_chal:{_slug(cid)}"
        cat = str(ch.get("category") or "miscellaneous")
        st_low = str(ch.get("status") or "").lower()
        lst = "executing" if st_low in ("running", "active", "executing") else ("failed" if st_low in ("failed", "blocked") else "completed")
        add_node(
            chnid, "assessment", str(ch.get("title") or cid)[:48],
            full_name=f"Challenge {cid}: {ch.get('title', '')} ({cat})",
            arch_state="runtime_verified",
            live_state=lst,
            knowledge_scope="engagement_specific_evidence",
            modes=all_modes,
            runtime_activity=3,
            ctf_group="workspaces",
            meta=ch,
        )
        add_edge("ctf_core:node", chnid, "orchestrates", origin_source="ctf/node.py", operational=True, modes=live_ctf)
        bws_link = f"ctf_ws:{_slug(str(ch.get('ctf_project_id') or ''))}"
        if bws_link in nodes_map:
            add_edge(bws_link, chnid, "orchestrates", origin_source="ctf/memory_store.py", operational=True)
        if f"ctf_cat:{cat}" in nodes_map:
            add_edge(f"ctf_cat:{cat}", chnid, "targets_endpoint", origin_source="ctf/analyzer.py", operational=True, modes=know_ctf + ["live"])
        t_url = str(ch.get("target_url") or "")
        if t_url:
            epnid = f"ctf_ep:{_slug(t_url)}"
            add_node(
                epnid, "endpoint", _clean_target_label(t_url, t_url),
                full_name=f"CTF Target Surface: {t_url}",
                arch_state="runtime_verified",
                live_state=lst,
                knowledge_scope="engagement_specific_evidence",
                modes=know_ctf + ["live"],
                runtime_activity=2,
                ctf_group="evidence",
                meta={"target_url": t_url, "challenge_id": cid},
            )
            add_edge(chnid, epnid, "targets_endpoint", origin_source="ctf/node.py", operational=True, modes=know_ctf + ["live"])

    # Hypotheses (`ctf_hyp:*`) & Contradictions (`ctf_contra:*`)
    contra_idx = 0
    for hyp in view["hypotheses"][:24]:
        hid = str(hyp.get("hypothesis_id") or "")
        hst = str(hyp.get("status") or "").lower()
        hnid = f"ctf_hyp:{_slug(hid)}"
        add_node(
            hnid, "hypothesis", str(hyp.get("title") or hid)[:48],
            full_name=f"CTF Hypothesis {hid}: {hyp.get('title', '')}",
            arch_state="runtime_verified",
            live_state="completed" if hst in ("confirmed", "validated", "completed") else ("failed" if hst in ("disproved", "rejected", "failed", "contradicted") else "awaiting_verification"),
            knowledge_scope="unverified_hypothesis",
            modes=know_ctf + ["live"],
            runtime_activity=1,
            ctf_group="hypotheses",
            meta=hyp,
        )
        sp_id = str(hyp.get("specialist_id") or "CTF-00")
        if f"ctf_agent:{sp_id}" in nodes_map:
            add_edge(f"ctf_agent:{sp_id}", hnid, "informs_hypothesis", origin_source="ctf/node.py", operational=True, modes=know_ctf + ["live"])
        chn = f"ctf_chal:{_slug(str(hyp.get('challenge_id') or ''))}"
        if chn in nodes_map:
            add_edge(hnid, chn, "hypothesizes_about", origin_source="ctf/node.py", operational=True, modes=know_ctf + ["live"])
        if hst in ("disproved", "rejected", "failed", "contradicted") and contra_idx < 10:
            contra_idx += 1
            cnid = f"ctf_contra:{_slug(hid)}"
            add_node(
                cnid, "hypothesis", f"Contra: {str(hyp.get('title') or hid)[:34]}",
                full_name=f"Contradicted / Refuted Hypothesis {hid}: {hyp.get('rationale') or hyp.get('title', '')}",
                arch_state="runtime_verified",
                live_state="failed",
                knowledge_scope="unverified_hypothesis",
                modes=know_ctf + ["live"],
                runtime_activity=1,
                ctf_group="contradictions",
                meta={"hypothesis_id": hid, "status": hst, "reason": str(hyp.get("rationale") or "")[:200]},
            )
            add_edge(hnid, cnid, "relates_to", origin_source="intelligence/contradiction_engine.py", operational=True)
            add_edge("ctf_intel:reasoning", cnid, "monitors", origin_source="intelligence/contradiction_engine.py", operational=True)

    for fh in (intel_db.get("failed_hypotheses") or [])[:6]:
        fhid = str(fh.get("hypothesis_id") or fh.get("id") or f"FH-{contra_idx + 1}")
        cnid = f"ctf_contra:db_{_slug(fhid)}"
        contra_idx += 1
        add_node(
            cnid, "hypothesis", f"Refuted: {str(fh.get('strategy_name') or fhid)[:32]}",
            full_name=f"Recorded Contradiction/Failure: {fh.get('failure_reason') or fh.get('reason') or fhid}",
            arch_state="runtime_verified",
            live_state="failed",
            knowledge_scope="unverified_hypothesis",
            modes=know_ctf + ["live"],
            runtime_activity=1,
            ctf_group="contradictions",
            meta=fh,
        )
        add_edge("ctf_intel:reasoning", cnid, "monitors", origin_source="data/ctf_intelligence.db (mode=ro)", operational=True)

    # Evidence items + Evidence correlation edges (`ctf_ev:*`)
    ev_by_chal: dict[str, list[str]] = {}
    for b in bundles:
        for ev in b["evidence"][:14]:
            evid = str(ev.get("evidence_id") or "")
            if not evid:
                continue
            evnid = f"ctf_ev:{_slug(evid)}"
            cid_ref = str(ev.get("challenge_id") or "")
            add_node(
                evnid, "evidence", f"{evid} ({ev.get('kind', 'artifact')})",
                full_name=f"SHA-256 Sealed CTF Evidence {evid}: {ev.get('source', '')}",
                arch_state="runtime_verified",
                live_state="completed",
                knowledge_scope="engagement_specific_evidence",
                modes=know_ctf + ["live"],
                runtime_activity=1,
                ctf_group="evidence",
                meta=ev,
            )
            chn = f"ctf_chal:{_slug(cid_ref)}"
            if chn in nodes_map:
                add_edge(chn, evnid, "produces_evidence", origin_source="ctf/memory_store.py", operational=True, modes=know_ctf + ["live"])
            if cid_ref:
                ev_by_chal.setdefault(cid_ref, []).append(evnid)
    for ev_list in ev_by_chal.values():
        for i in range(len(ev_list) - 1):
            add_edge(ev_list[i], ev_list[i + 1], "relates_to", origin_source="intelligence/evidence_correlator.py", operational=True, modes=know_ctf + ["live"])

    # Flag Candidates & Independent Verification Authority verdicts (STRICTLY MASKED!)
    verifier_node = "ctf_spec:ORC-008" if "ctf_spec:ORC-008" in nodes_map else "ctf_agent:CTF-11"
    for fc in view["flag_candidates"][:24]:
        fid = str(fc.get("candidate_id") or "")
        fnid = f"ctf_flag:{_slug(fid)}"
        vst = str(fc.get("validation_status") or "CANDIDATE").upper()
        is_valid = vst == "VALID"
        is_rej = vst in ("INVALID", "DECOY", "REJECTED")
        # Double-ensure flag masking
        masked_val = str(fc.get("masked_flag") or "")
        if not masked_val or "[REDACTED" not in masked_val:
            masked_val = mask_flag_value(masked_val or fid)
        fc_safe = dict(fc)
        fc_safe["masked_flag"] = masked_val
        fc_safe.pop("value", None)
        add_node(
            fnid, "finding", f"[{vst}] {masked_val}"[:54],
            full_name=f"Flag {vst}: {masked_val} @ {fc.get('source_location', '')}",
            arch_state="runtime_verified",
            live_state="independently_verified" if is_valid else ("failed" if is_rej else "awaiting_verification"),
            knowledge_scope="independently_verified_finding" if is_valid else "engagement_specific_evidence",
            modes=all_modes,
            runtime_activity=3 if is_valid else 1,
            measured_confidence=float(fc.get("confidence") or 0.5),
            ctf_group="verification",
            meta=fc_safe,
        )
        chn = f"ctf_chal:{_slug(str(fc.get('challenge_id') or ''))}"
        if chn in nodes_map:
            add_edge(chn, fnid, "evidences_finding", origin_source="ctf/flag_engine.py", operational=True, modes=know_ctf + ["live"])
        vnid = f"ctf_ver:{_slug(fid)}"
        verdict_lbl = "VERIFIED" if is_valid else ("REJECTED" if is_rej else "CANDIDATE")
        add_node(
            vnid, "verification", f"IVA:{verdict_lbl} {fid[:18]}",
            full_name=f"Independent Verification ({verdict_lbl}): {masked_val}",
            arch_state="runtime_verified",
            live_state="independently_verified" if is_valid else ("failed" if is_rej else "awaiting_verification"),
            knowledge_scope="independently_verified_finding" if is_valid else "engagement_specific_evidence",
            modes=know_ctf + ["live"],
            runtime_activity=2 if is_valid else 1,
            ctf_group="verification",
            meta={"candidate_id": fid, "verdict": verdict_lbl, "masked_flag": masked_val, "verifier": verifier_node, "reason": str(fc.get("validation_reason") or "")[:180]},
        )
        add_edge(fnid, vnid, "verified_by", origin_source="intelligence/verification_authority.py", operational=True, modes=know_ctf + ["live"])
        add_edge(verifier_node, vnid, "orchestrates", origin_source="intelligence/verification_authority.py", operational=is_valid, modes=live_ctf)
        add_edge("ctf_intel:flag_engine", vnid, "monitors", origin_source="intelligence/verification_authority.py", operational=True, modes=live_ctf)

    # 10. Persisted `workspace.json` Workspaces + TODO DAG + Contradictions
    for ws in (view.get("workspaces") or [])[:6]:
        wid = str(ws.get("workspace_id") or "")
        if not wid:
            continue
        wsnid = f"ctf_ws:{_slug(wid)}"
        ws_cat = str(ws.get("category") or "miscellaneous")
        ws_st = str(ws.get("status") or "UNKNOWN").upper()
        ws_prog = ws.get("progress") or {}
        add_node(
            wsnid, "assessment", f"WS {wid}: {str(ws.get('title') or '')[:32]}",
            full_name=f"CTF Workspace {wid}: {ws.get('title', '')} | cat={ws_cat} | mode={ws.get('operating_mode', 'OFFLINE')} | status={ws_st} ({ws_prog.get('percent', 0)}%)",
            arch_state="runtime_verified",
            live_state=_state_to_live.get(ws_st, "completed"),
            knowledge_scope="engagement_specific_evidence",
            modes=all_modes,
            runtime_activity=max(1, len(ws.get("todo_list") or [])),
            ctf_group="workspaces",
            meta={
                "workspace_id": wid, "category": ws_cat, "status": ws_st,
                "operating_mode": ws.get("operating_mode", "OFFLINE"),
                "estimated_difficulty": ws.get("estimated_difficulty", "Intermediate"),
                "progress": ws_prog,
                "confirmed_flags_count": len(ws.get("confirmed_flags") or []),
                "candidate_flags_count": len(ws.get("candidate_flags") or []),
                "evidence_count": int(ws.get("evidence_count") or 0),
            },
        )
        add_edge("ctf_core:node", wsnid, "orchestrates", origin_source="ctf/workspace_engine.py", operational=True, modes=live_ctf)
        if f"ctf_cat:{ws_cat}" in nodes_map:
            add_edge(wsnid, f"ctf_cat:{ws_cat}", "applies_methodology", origin_source="ctf/workspace_engine.py", operational=True, modes=all_modes)
        for sp_id in ws.get("assigned_specialists") or []:
            if f"ctf_agent:{sp_id}" in nodes_map:
                add_edge(wsnid, f"ctf_agent:{sp_id}", "delegates_to", origin_source="ctf/workspace_engine.py", operational=True, modes=live_ctf)
        task_nid_map: dict[str, str] = {}
        for td in (ws.get("todo_list") or [])[:18]:
            tid = str(td.get("task_id") or "")
            if not tid:
                continue
            tnid = f"ctf_todo:{_slug(wid)}:{_slug(tid)}"
            task_nid_map[tid] = tnid
            tstate = str(td.get("state") or "PENDING").upper()
            sp_id = str(td.get("specialist_id") or "CTF-00")
            add_node(
                tnid, "hypothesis", f"{tid} [{tstate}] {str(td.get('title') or '')[:30]}",
                full_name=f"Task {tid} ({tstate}) [{sp_id}]: {td.get('title', '')}",
                arch_state="runtime_verified",
                live_state=_state_to_live.get(tstate, "completed"),
                knowledge_scope="independently_verified_finding" if tstate == "VERIFIED" else "engagement_specific_evidence",
                modes=live_ctf + ["knowledge"],
                runtime_activity=2 if tstate in ("COMPLETED", "VERIFIED", "RUNNING") else 1,
                ctf_group="hypotheses",
                meta=td,
            )
            add_edge(wsnid, tnid, "orchestrates", origin_source="ctf/workspace_engine.py", operational=True, modes=live_ctf)
            if f"ctf_agent:{sp_id}" in nodes_map:
                add_edge(f"ctf_agent:{sp_id}", tnid, "executes_tool", origin_source="ctf/workspace_engine.py", operational=tstate in ("RUNNING", "COMPLETED", "VERIFIED"), modes=live_ctf)
        for td in (ws.get("todo_list") or [])[:18]:
            dst_n = task_nid_map.get(str(td.get("task_id") or ""))
            if not dst_n:
                continue
            for dep in td.get("depends_on") or []:
                src_n = task_nid_map.get(str(dep))
                if src_n:
                    add_edge(src_n, dst_n, "relates_to", origin_source="ctf/workspace_engine.py (depends_on)", operational=True, modes=live_ctf)
        for km in (ws.get("knowledge_matches") or [])[:5]:
            ktitle = str(km.get("title") or "")
            if not ktitle:
                continue
            kbnid = f"ctf_kb:{_slug(ktitle[:48])}"
            add_node(
                kbnid, "knowledge", ktitle[:44],
                full_name=f"KB Reference: {ktitle} ({km.get('repo', '')})",
                arch_state="runtime_verified", live_state="completed",
                knowledge_scope="global_reusable_knowledge",
                modes=know_ctf + ["live"], runtime_activity=1,
                ctf_group="skills", meta=km,
            )
            add_edge(kbnid, wsnid, "recommends_methodology", origin_source="knowledge-base/strix_kb.db", operational=True, modes=know_ctf + ["live"])
        for tname in (ws.get("tool_inventory_used") or [])[:8]:
            tnid = f"ctf_tool:{tname}"
            if tnid not in nodes_map:
                add_node(
                    tnid, "kali_tool", tname,
                    full_name=f"Executed CTF Analysis Capability: {tname}",
                    arch_state="runtime_verified", live_state="completed",
                    modes=live_ctf + ["architecture"], runtime_activity=1,
                    ctf_group="tools", meta={"tool": tname, "source": "ctf_workspace"},
                )
            add_edge(wsnid, tnid, "executes_tool", origin_source="ctf/workspace_engine.py", operational=True, modes=live_ctf)

        # Unresolved objectives / missing evidence (real state only, zero fake nodes!)
        mtrace = ws.get("multi_stage_trace") or {}
        for u_idx, uq in enumerate((mtrace.get("unresolved_questions") or [])[:3], start=1):
            unid = f"ctf_unres:{_slug(wid)}:{u_idx}"
            add_node(
                unid,
                "hypothesis",
                f"Unresolved: {str(uq)[:38]}",
                full_name=f"Unresolved Objective ({wid}): {uq}",
                arch_state="runtime_verified",
                live_state="awaiting_verification",
                knowledge_scope="unverified_hypothesis",
                modes=live_ctf,
                runtime_activity=1,
                ctf_group="hypotheses",
                meta={"workspace_id": wid, "question": uq, "missing_evidence": mtrace.get("missing_evidence") or []},
            )
            add_edge(wsnid, unid, "explores", origin_source="ctf/workspace_engine.py", operational=True, modes=live_ctf)

    # 11. Isolated CTF Databases (`database` nodes)
    add_node(
        "ctf_db:shared_kb", "database", "_shared_ctf_knowledge.db",
        full_name="Sanitized Shared CTF Playbook Store ($STRIX_HOME/ctf_projects/_shared_ctf_knowledge.db)",
        arch_state="runtime_verified", live_state="completed",
        modes=arch_ctf + ["knowledge"], runtime_activity=len(view["shared_lessons"]),
        ctf_group="skills",
        meta={"path": "$STRIX_HOME/ctf_projects/_shared_ctf_knowledge.db", "read_only_enforced": True, "lessons": len(view["shared_lessons"])},
    )
    add_node(
        "ctf_db:project_store", "database", "ctf_projects/*/ctf_state.db",
        full_name="Isolated Per-Challenge SQLite Stores ($STRIX_HOME/ctf_projects)",
        arch_state="runtime_verified" if bundles else "configured",
        live_state="completed" if bundles else "connected",
        modes=arch_ctf + ["live"], runtime_activity=len(bundles),
        ctf_group="workspaces",
        meta={"path": "$STRIX_HOME/ctf_projects", "read_only_enforced": True, "projects_count": len(view["ctf_projects"])},
    )
    add_node(
        "ctf_db:intelligence_db", "database", "ctf_intelligence.db (10 stores)",
        full_name="Isolated Intelligence Memory DB ($STRIX_HOME/data/ctf_intelligence.db)",
        arch_state="runtime_verified" if intel_db["present"] else "configured",
        live_state="completed" if intel_db["present"] else "idle",
        modes=arch_ctf + ["knowledge", "live"],
        runtime_activity=sum(intel_db["counts"].values()),
        ctf_group="core",
        meta={"path": "$STRIX_HOME/data/ctf_intelligence.db", "read_only_enforced": True, "table_counts": intel_db["counts"]},
    )
    add_edge("ctf_core:node", "ctf_db:project_store", "persists_to", origin_source="ctf/memory_store.py (mode=ro)", operational=bool(bundles))
    add_edge("ctf_core:node", "ctf_db:shared_kb", "persists_to", origin_source="ctf/memory_store.py (mode=ro)", operational=True)
    add_edge("ctf_core:node", "ctf_db:intelligence_db", "persists_to", origin_source="intelligence/persistent_memory.py (mode=ro)", operational=intel_db["present"])

    # Priority-bounded node retention (<= 285 nodes) so downstream redact_deep (300-cap) NEVER drops ctf_ws:/ctf_todo:
    def _node_priority(nid: str) -> int:
        if nid.startswith(("ctf_core:", "ctf_ws:", "ctf_comp:", "ctf_todo:")):
            return 0
        if nid.startswith(("ctf_intel:", "ctf_ver:", "ctf_flag:", "ctf_contra:", "ctf_unres:")):
            return 1
        if nid.startswith(("ctf_spec:", "ctf_model:", "ctf_chal:", "ctf_ev:")):
            return 2
        if nid.startswith(("ctf_hyp:", "ctf_agent:", "ctf_db:")):
            return 3
        if nid.startswith(("ctf_cat:", "ctf_skill:", "ctf_kb:")):
            return 4
        return 5

    kept_ids = set(sorted(nodes_map.keys(), key=lambda nid: (_node_priority(nid), nid))[:285])
    nodes_map = {k: v for k, v in nodes_map.items() if k in kept_ids}
    edges_map = {k: v for k, v in edges_map.items() if v["source"] in kept_ids and v["target"] in kept_ids}

    # Finalize deterministic coordinates & grounded sizing
    degree_cnt: Counter = Counter()
    for e in edges_map.values():
        degree_cnt[e["source"]] += 1
        degree_cnt[e["target"]] += 1

    by_cluster: dict[str, list[dict[str, Any]]] = {}
    for n in nodes_map.values():
        by_cluster.setdefault(n["cluster"], []).append(n)

    for cname, clist in by_cluster.items():
        clist.sort(key=lambda item: item["id"])
        spread = 220.0 if len(clist) > 25 else (165.0 if len(clist) > 12 else 115.0)
        total = len(clist)
        for idx, n in enumerate(clist):
            x, y = _seeded_cluster_pos(n["id"], cname, idx=idx, total=total, spread=spread)
            deg = int(degree_cnt.get(n["id"], 0))
            act = int(n["runtime_activity"])
            n["x"] = x
            n["y"] = y
            n["degree"] = deg
            n["size_metric"] = deg + min(act, 40)
            n["size_basis"] = f"degree={deg}, observed_activity={act}"

    def _edge_priority(e: dict[str, Any]) -> int:
        orig = str(e.get("origin_source") or "")
        src = str(e.get("source") or "")
        dst = str(e.get("target") or "")
        if orig == "ctf/workspace_engine.py (depends_on)":
            return 0
        if src.startswith(("ctf_ws:", "ctf_todo:", "ctf_ver:")) or dst.startswith(("ctf_ws:", "ctf_todo:", "ctf_ver:")):
            return 1
        if src.startswith(("ctf_kb:", "ctf_skill:", "ctf_spec:", "ctf_comp:")) or dst.startswith(("ctf_kb:", "ctf_skill:", "ctf_spec:", "ctf_comp:")):
            return 2
        return 3

    nodes_list = sorted(nodes_map.values(), key=lambda x: (_node_priority(x["id"]), NODE_TYPE_METADATA[x["node_type"]]["order"], x["id"]))
    edges_list = sorted(edges_map.values(), key=lambda x: (_edge_priority(x), x["id"]))[:295]
    build_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    target_u = (
        view["challenges"][0].get("target_url")
        if view["challenges"] and view["challenges"][0].get("target_url")
        else (view["hybrid_active_run"]["target_url"] if view.get("hybrid_active_run") else "ctf://strix-ctf-intelligence")
    )
    r_stat = (
        view["challenges"][0].get("status")
        if view["challenges"]
        else ("ready" if view["ctf_mode_enabled"] else "standby")
    )
    group_counts = dict(Counter(n.get("ctf_group", "core") for n in nodes_list))
    result = {
        "project_id": _sanitize_no_strix_path(redact_text(str(view["selected_project_id"]))),
        "run_id": _sanitize_no_strix_path(redact_text(str(view["challenges"][0]["challenge_id"] if view["challenges"] else "CTF-BRAIN"))),
        "target_url": _sanitize_no_strix_path(redact_text(str(target_u or "ctf://strix-ctf-intelligence"))),
        "run_status": _sanitize_no_strix_path(redact_text(str(r_stat or "ready"))),
        "generated_at": view["generated_at"],
        "build_ms": build_ms,
        "ctf_group_counts": group_counts,
        "nodes": [redact_deep(n) for n in nodes_list],
        "edges": [redact_deep(e) for e in edges_list],
        "learning_summary": {
            "shared_ctf_lessons": len(view["shared_lessons"]),
            "specialists_total_240": spec_total_240,
            "dedicated_verifiers_count": dedicated_verifiers_count,
            "verification_strategies": verif_strat_count,
            "mcp_tools_count": mcp.get("tools_count", 56),
            "unified_graph_nodes": ug_nodes,
            "github_repos_total": gr_total,
            "ttps_count": tx_ttps,
            "techniques_count": tx_techs,
            "reasoning_capabilities_count": llm_caps_count,
            "evaluator_metrics_count": eval_metrics_count,
        },
        "historical_assessments": [],
    }
    if len(_CTF_GRAPH_CACHE) > 24:
        _CTF_GRAPH_CACHE.clear()
    _CTF_GRAPH_CACHE[cache_key] = (now_m, result)
    return result
