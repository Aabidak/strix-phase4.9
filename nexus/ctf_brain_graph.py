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
    tools_list = [
        {"name": "ctf_status", "calls": int(tool_counts.get("ctf_status", 0)), "errors": int(error_counts.get("ctf_status", 0)), "description": "Isolated CTF Node status, mode flag & challenge summary"},
        {"name": "ctf_discover_tools", "calls": int(tool_counts.get("ctf_discover_tools", 0)), "errors": int(error_counts.get("ctf_discover_tools", 0)), "description": "Host Kali CTF binary discovery & missing-tool report"},
        {"name": "ctf_query_knowledge", "calls": int(tool_counts.get("ctf_query_knowledge", 0)), "errors": int(error_counts.get("ctf_query_knowledge", 0)), "description": "Sanitized cross-challenge CTF playbook & lesson query"},
        {"name": "ctf_solve_challenge", "calls": int(tool_counts.get("ctf_solve_challenge", 0)), "errors": int(error_counts.get("ctf_solve_challenge", 0)), "description": "12-step autonomous CTF challenge solver with blind/HTTP flag validation"},
    ]
    return {
        "server_name": "strix-ctf-intelligence-node",
        "script_path": str(STRIX_HOME / "mcp_ctf_server.py"),
        "present_on_disk": (STRIX_HOME / "mcp_ctf_server.py").is_file(),
        "total_calls": total_calls,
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
    raw_id = ctf_project_id.split("CTF:", 1)[1].strip() if ctf_project_id.startswith("CTF:") else ctf_project_id.strip()
    cdb = _read_ctf_project_db_ro(raw_id)
    ch0 = cdb["challenges"][0] if cdb["challenges"] else {}
    target_url = str(ch0.get("target_url") or (f"ctf://{raw_id}/{ch0.get('category', 'challenge')}" if ch0 else "UNKNOWN"))
    run_status = str(ch0.get("status") or ("completed" if cdb["challenges"] else "UNKNOWN"))
    findings = [
        {
            "finding_id": fc["candidate_id"],
            "title": f"Flag [{fc.get('validation_status', 'CANDIDATE')}] {fc['masked_flag']}",
            "severity": "HIGH" if str(fc.get("validation_status")).upper() == "VALID" else "INFO",
            "cwe": "CTF-FLAG",
            "endpoint": str(fc.get("source_location") or target_url),
            "status": "independently_verified" if str(fc.get("validation_status")).upper() == "VALID" else "awaiting_verification",
            "verification_state": str(fc.get("validation_status") or "CANDIDATE"),
            "discovered_by_agent": "CTF-11" if str(fc.get("validation_status")).upper() == "VALID" else "CTF-01",
        }
        for fc in cdb["flag_candidates"]
    ]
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
        "project_id": f"CTF:{raw_id}" if cdb["db_path"] else "",
        "run_id": str(ch0.get("challenge_id") or f"CTF-{raw_id}"),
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
        "verification_records": [],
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


def build_ctf_full_graph(project_id: str = "") -> dict[str, Any]:
    """
    Build deterministic 17-entity-type CTF Intelligence Graph compatible with all 10
    60-FPS Canvas layouts (`cortex`, `prism`, `dendrite`, `hologram`, `obsidian`, etc.).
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
        meta: dict[str, Any] | None = None,
    ) -> str:
        nt = ntype if ntype in NODE_TYPE_METADATA else "intelligence"
        md = NODE_TYPE_METADATA[nt]
        nodes_map[nid] = {
            "id": nid,
            "node_type": nt,
            "label": str(label)[:64],
            "full_name": str(full_name or label)[:160],
            "cluster": md["cluster"],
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
            "meta": dict(meta or {}),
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
            "evidence_supporting": [str(e)[:160] for e in (evidence_supporting or []) if e][:10],
            "origin_source": origin_source,
            "first_observed_at": None,
            "last_observed_at": None,
            "measured_confidence": None,
            "verification_status": verification_status,
            "operational": bool(operational),
            "modes": list(dict.fromkeys(modes or all_modes)),
        }

    has_chals = len(view["challenges"]) > 0

    # 1. Core CTF Orchestration & Intelligence Engines
    add_node(
        "ctf_core:node", "strix_core", "STRIX CTF Node",
        full_name="CTFIntelligenceNode (12-Step Autonomous Challenge Solver)",
        arch_state="runtime_verified" if has_chals else "configured",
        live_state="executing" if any(str(c.get("status")).lower() in ("running", "active") for c in view["challenges"]) else ("completed" if has_chals else "connected"),
        modes=all_modes, runtime_activity=len(view["challenges"]) + view["summary"]["mcp_calls_count"],
        meta={"module": "ctf/node.py", "ctf_mode_enabled": view["ctf_mode_enabled"], "cli": "bin/strix-ctf & strix --ctf"},
    )
    add_node(
        "ctf_intel:analyzer", "intelligence", "CTF Artifact Analyzer",
        full_name="CTFAnalyzer & Category Classifier (ctf/analyzer.py)",
        arch_state="runtime_verified" if has_chals else "configured",
        live_state="completed" if has_chals else "connected",
        modes=arch_ctf + ["knowledge", "live"], runtime_activity=len(view["challenges"]),
        meta={"module": "ctf/analyzer.py", "categories": 11},
    )
    add_node(
        "ctf_intel:flag_engine", "intelligence", "Blind Flag Validator",
        full_name="CTFFlagEngine — Decoy Elimination & 2-Run Blind/HTTP Flag Oracle (ctf/flag_engine.py)",
        arch_state="runtime_verified" if view["flag_candidates"] else "configured",
        live_state="independently_verified" if view["summary"]["valid_flags_count"] > 0 else ("completed" if view["flag_candidates"] else "connected"),
        modes=all_modes, runtime_activity=len(view["flag_candidates"]),
        meta={"module": "ctf/flag_engine.py", "valid_flags": view["summary"]["valid_flags_count"]},
    )
    add_edge("ctf_core:node", "ctf_intel:analyzer", "orchestrates", origin_source="ctf/node.py", operational=has_chals)
    add_edge("ctf_core:node", "ctf_intel:flag_engine", "orchestrates", origin_source="ctf/node.py", operational=bool(view["flag_candidates"]))

    # 2. CTF MCP Server & 4 Tools
    mcp = view["mcp_server"]
    mcp_nid = "mcp:strix-ctf-intelligence-node"
    add_node(
        mcp_nid, "mcp_server", "strix-ctf-intelligence-node",
        full_name="Isolated CTF MCP Server (mcp_ctf_server.py · 4 Tools)",
        arch_state="runtime_verified" if mcp["total_calls"] > 0 else ("connected" if view["ctf_mode_enabled"] else "configured"),
        live_state="completed" if mcp["total_calls"] > 0 else ("connected" if view["ctf_mode_enabled"] else "idle"),
        modes=all_modes, runtime_activity=mcp["total_calls"],
        meta=mcp,
    )
    add_edge("ctf_core:node", mcp_nid, "invokes_mcp", origin_source="mcp_ctf_server.py", operational=mcp["total_calls"] > 0)
    for tl in mcp["tools"]:
        tnid = f"mcp_tool:{tl['name']}"
        add_node(
            tnid, "mcp_tool", tl["name"],
            full_name=f"{tl['name']} — {tl['description']}",
            arch_state="runtime_verified" if tl["calls"] > 0 else "configured",
            live_state="completed" if tl["calls"] > 0 else "idle",
            modes=arch_ctf + (["live"] if tl["calls"] > 0 else []),
            runtime_activity=tl["calls"],
            meta=tl,
        )
        add_edge(mcp_nid, tnid, "exposes_tool", origin_source="mcp_ctf_server.py", operational=tl["calls"] > 0)

    # 3. 12 Dedicated CTF Specialists (`CTF-00` Coordinator + `CTF-01..11`)
    for sp in view["specialists"]:
        sid = sp["specialist_id"]
        nid = sp["graph_node_id"]
        is_coord = sid == "CTF-00"
        is_verif = sid == "CTF-11"
        act = sp["tasks_count"] + sp["tool_executions_count"]
        ast = "runtime_verified" if act > 0 else "configured"
        lst = "independently_verified" if (is_verif and view["summary"]["valid_flags_count"] > 0) else ("completed" if act > 0 else "idle")
        add_node(
            nid,
            "agent" if is_coord or is_verif else "subagent",
            f"{sid} {sp['name']}",
            full_name=f"{sid} · {sp['name']} ({sp['role']})",
            arch_state=ast,
            live_state=lst,
            modes=arch_ctf + ["knowledge"] + (["live"] if act > 0 or is_coord or is_verif else []),
            runtime_activity=act,
            meta=sp,
        )
        if is_coord:
            add_edge("ctf_core:node", nid, "orchestrates", origin_source="ctf/models.py", operational=has_chals)
        else:
            add_edge("ctf_agent:CTF-00", nid, "supervises", origin_source="ctf/models.py", operational=act > 0)
        if is_verif:
            add_edge("ctf_intel:flag_engine", nid, "delegates_to", origin_source="ctf/flag_engine.py", operational=bool(view["flag_candidates"]))

    # 4. 11 Canonical CTF Categories (`methodology` nodes) + Installed CTF Kali Tools (`kali_tool` nodes)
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
            meta=cat_obj,
        )
        owner_nid = f"ctf_agent:{cat_obj['specialist_id']}"
        add_edge(owner_nid, cnid, "applies_methodology", origin_source="ctf/models.py", operational=cat_obj["challenges_count"] > 0)

    exec_by_tool = Counter(str(x.get("tool_name") or "") for b in bundles for x in b["tool_executions"])
    if hybrid_ctx:
        for cmd_rec in hybrid_ctx.get("native_exec_cmds") or []:
            tok = str(cmd_rec.get("cmd") or "").strip().split()[0].split("/")[-1] if cmd_rec.get("cmd") else ""
            if tok:
                exec_by_tool[tok] += 1

    for tname in view["tools"]["installed"]:
        knid = f"ctf_tool:{tname}"
        t_act = int(exec_by_tool.get(tname, 0))
        add_node(
            knid, "kali_tool", tname,
            full_name=f"Kali CTF Tool: {tname} ({view['tools']['paths'].get(tname, '')})",
            arch_state="runtime_verified" if t_act > 0 else "connected",
            live_state="completed" if t_act > 0 else "connected",
            modes=arch_ctf + (["live"] if t_act > 0 else []),
            runtime_activity=t_act,
            meta={"tool": tname, "path": view["tools"]["paths"].get(tname, ""), "executions": t_act},
        )
        for cat, ct_list in view["tools"]["by_category"].items():
            if tname in ct_list and f"ctf_cat:{cat}" in nodes_map:
                add_edge(f"ctf_cat:{cat}", knid, "requires_tool", origin_source="ctf/tool_selector.py", operational=t_act > 0)

    # 5. Sanitized Shared CTF Playbook Lessons (`knowledge` nodes)
    for les in view["shared_lessons"][:30]:
        lid = str(les.get("lesson_id") or "")
        lnid = f"ctf_know:{_slug(lid)}"
        cat = str(les.get("category") or "miscellaneous")
        add_node(
            lnid, "knowledge", lid,
            full_name=f"[{cat}] {les.get('reusable_lesson', '')[:120]}",
            arch_state="runtime_verified" if int(les.get("success_count") or 1) > 1 else "connected",
            live_state="completed",
            knowledge_scope="global_reusable_knowledge",
            modes=know_ctf,
            runtime_activity=int(les.get("success_count") or 1),
            meta=les,
        )
        if f"ctf_cat:{cat}" in nodes_map:
            add_edge(lnid, f"ctf_cat:{cat}", "recommends_methodology", origin_source="_shared_ctf_knowledge.db", operational=True, modes=know_ctf)

    # 6. Live / Historical CTF Challenges, Hypotheses, Evidence & Masked Flag Candidates
    for ch in view["challenges"][:25]:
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
            meta=ch,
        )
        add_edge("ctf_core:node", chnid, "orchestrates", origin_source="ctf/node.py", operational=True, modes=live_ctf)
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
                meta={"target_url": t_url, "challenge_id": cid},
            )
            add_edge(chnid, epnid, "targets_endpoint", origin_source="ctf/node.py", operational=True, modes=know_ctf + ["live"])

    # Hybrid Native Agents bridge when viewing CTF Brain on an active `strix` run (e.g. hackycorp.com)
    if hybrid_ctx and hybrid_ctx.get("native_agents"):
        h_cid = str(hybrid_ctx.get("run_id") or hybrid_ctx.get("project_id") or "")
        h_chnid = f"ctf_chal:{_slug(h_cid)}"
        for na in (hybrid_ctx.get("native_agents") or [])[:20]:
            aname = str(na.get("name") or na.get("agent_id") or "Agent")
            anid = f"ctf_hyb_ag:{_slug(str(na.get('agent_id') or aname))}"
            ast_l = str(na.get("status") or "idle").lower()
            add_node(
                anid,
                "agent" if aname == "Root Agent" or "Team-Lead" in aname else "subagent",
                aname[:44],
                full_name=f"Live STRIX Agent: {aname} (calls={na.get('tool_calls_count', 0)})",
                arch_state="runtime_verified" if int(na.get("tool_calls_count") or 0) > 0 else "connected",
                live_state="executing" if ast_l in ("running", "executing") else ("completed" if ast_l == "completed" else "idle"),
                modes=live_ctf,
                runtime_activity=int(na.get("tool_calls_count") or 1),
                meta=na,
            )
            add_edge("ctf_core:node", anid, "delegates_to", origin_source="bin/strix.real", operational=True, modes=live_ctf)
            if h_chnid in nodes_map:
                add_edge(anid, h_chnid, "targets_endpoint", origin_source="bin/strix.real", operational=True, modes=live_ctf)

    for hyp in view["hypotheses"][:35]:
        hid = str(hyp.get("hypothesis_id") or "")
        hnid = f"ctf_hyp:{_slug(hid)}"
        add_node(
            hnid, "hypothesis", str(hyp.get("title") or hid)[:48],
            full_name=f"CTF Hypothesis {hid}: {hyp.get('title', '')}",
            arch_state="runtime_verified",
            live_state="completed" if str(hyp.get("status")).lower() in ("confirmed", "validated", "completed") else "awaiting_verification",
            knowledge_scope="unverified_hypothesis",
            modes=know_ctf + ["live"],
            runtime_activity=1,
            meta=hyp,
        )
        sp_id = str(hyp.get("specialist_id") or "CTF-00")
        if f"ctf_agent:{sp_id}" in nodes_map:
            add_edge(f"ctf_agent:{sp_id}", hnid, "informs_hypothesis", origin_source="ctf/node.py", operational=True, modes=know_ctf + ["live"])
        chn = f"ctf_chal:{_slug(str(hyp.get('challenge_id') or ''))}"
        if chn in nodes_map:
            add_edge(hnid, chn, "hypothesizes_about", origin_source="ctf/node.py", operational=True, modes=know_ctf + ["live"])

    for b in bundles:
        for ev in b["evidence"][:30]:
            evid = str(ev.get("evidence_id") or "")
            evnid = f"ctf_ev:{_slug(evid)}"
            add_node(
                evnid, "evidence", f"{evid} ({ev.get('kind', 'artifact')})",
                full_name=f"SHA-256 Sealed CTF Evidence {evid}: {ev.get('source', '')}",
                arch_state="runtime_verified",
                live_state="completed",
                knowledge_scope="engagement_specific_evidence",
                modes=know_ctf + ["live"],
                runtime_activity=1,
                meta=ev,
            )
            chn = f"ctf_chal:{_slug(str(ev.get('challenge_id') or ''))}"
            if chn in nodes_map:
                add_edge(chn, evnid, "produces_evidence", origin_source="ctf/memory_store.py", operational=True, modes=know_ctf + ["live"])

    for fc in view["flag_candidates"][:40]:
        fid = str(fc.get("candidate_id") or "")
        fnid = f"ctf_flag:{_slug(fid)}"
        vst = str(fc.get("validation_status") or "CANDIDATE").upper()
        is_valid = vst == "VALID"
        add_node(
            fnid, "finding", f"[{vst}] {fc.get('masked_flag', fid)}"[:54],
            full_name=f"Flag {vst}: {fc.get('masked_flag', '')} @ {fc.get('source_location', '')}",
            arch_state="runtime_verified",
            live_state="independently_verified" if is_valid else ("failed" if vst == "INVALID" else "awaiting_verification"),
            knowledge_scope="independently_verified_finding" if is_valid else "engagement_specific_evidence",
            modes=all_modes,
            runtime_activity=3 if is_valid else 1,
            measured_confidence=float(fc.get("confidence") or 0.5),
            meta=fc,
        )
        chn = f"ctf_chal:{_slug(str(fc.get('challenge_id') or ''))}"
        if chn in nodes_map:
            add_edge(chn, fnid, "evidences_finding", origin_source="ctf/flag_engine.py", operational=True, modes=know_ctf + ["live"])
        if is_valid:
            vnid = f"ctf_ver:{_slug(fid)}"
            add_node(
                vnid, "verification", f"Verified {fid}",
                full_name=f"CTF-11 Independent Flag Validation ({fid})",
                arch_state="runtime_verified",
                live_state="independently_verified",
                knowledge_scope="independently_verified_finding",
                modes=know_ctf + ["live"],
                runtime_activity=2,
                meta={"candidate_id": fid, "verdict": "VALID", "verifier": "CTF-11 (Flag-Verification-Specialist)"},
            )
            add_edge(fnid, vnid, "verified_by", origin_source="ctf/flag_engine.py", operational=True, modes=know_ctf + ["live"])
            add_edge("ctf_agent:CTF-11", vnid, "orchestrates", origin_source="ctf/flag_engine.py", operational=True, modes=live_ctf)

    # 6b. Phase 4.9.2 Live CTF Workspaces, TODO DAG Tasks (6 states + dependencies), Consulted KB & Executed Tools
    _state_to_live = {
        "PENDING": "idle",
        "RUNNING": "executing",
        "COMPLETED": "completed",
        "BLOCKED": "failed",
        "FAILED": "failed",
        "VERIFIED": "independently_verified",
    }
    for ws in (view.get("workspaces") or [])[:6]:
        wid = str(ws.get("workspace_id") or "")
        if not wid:
            continue
        wsnid = f"ctf_ws:{_slug(wid)}"
        ws_cat = str(ws.get("category") or "miscellaneous")
        ws_st = str(ws.get("status") or "UNKNOWN").upper()
        ws_prog = ws.get("progress") or {}
        add_node(
            wsnid,
            "assessment",
            f"WS {wid}: {str(ws.get('title') or '')[:32]}",
            full_name=(
                f"CTF Workspace {wid}: {ws.get('title', '')} | cat={ws_cat} | "
                f"mode={ws.get('operating_mode', 'OFFLINE')} | status={ws_st} ({ws_prog.get('percent', 0)}%)"
            ),
            arch_state="runtime_verified",
            live_state=_state_to_live.get(ws_st, "completed"),
            knowledge_scope="engagement_specific_evidence",
            modes=all_modes,
            runtime_activity=max(1, len(ws.get("todo_list") or [])),
            meta={
                "workspace_id": wid,
                "category": ws_cat,
                "status": ws_st,
                "operating_mode": ws.get("operating_mode", "OFFLINE"),
                "learning_mode": ws.get("learning_mode", "guided"),
                "investigation_profile": ws.get("investigation_profile", "standard"),
                "estimated_difficulty": ws.get("estimated_difficulty", "Intermediate"),
                "weakness_domains": list(ws.get("weakness_domains") or []),
                "multi_stage_trace": ws.get("multi_stage_trace") or {},
                "progress": ws_prog,
                "confirmed_flags_count": len(ws.get("confirmed_flags") or []),
                "candidate_flags_count": len(ws.get("candidate_flags") or []),
                "evidence_count": int(ws.get("evidence_count") or 0),
            },
        )
        add_edge("ctf_core:node", wsnid, "orchestrates", origin_source="ctf/workspace_engine.py", operational=True, modes=live_ctf)
        if f"ctf_cat:{ws_cat}" in nodes_map:
            add_edge(wsnid, f"ctf_cat:{ws_cat}", "applies_methodology", origin_source="ctf/workspace_engine.py", operational=True, modes=all_modes)

        # Link assigned specialists strictly from actual workspace state
        for sp_id in ws.get("assigned_specialists") or []:
            if f"ctf_agent:{sp_id}" in nodes_map:
                add_edge(wsnid, f"ctf_agent:{sp_id}", "delegates_to", origin_source="ctf/workspace_engine.py", operational=True, modes=live_ctf)

        # Real TODO tasks & dependency DAG
        task_nid_map: dict[str, str] = {}
        for td in (ws.get("todo_list") or [])[:25]:
            tid = str(td.get("task_id") or "")
            if not tid:
                continue
            tnid = f"ctf_todo:{_slug(wid)}:{_slug(tid)}"
            task_nid_map[tid] = tnid
            tstate = str(td.get("state") or "PENDING").upper()
            sp_id = str(td.get("specialist_id") or "CTF-00")
            add_node(
                tnid,
                "hypothesis",
                f"{tid} [{tstate}] {str(td.get('title') or '')[:34]}",
                full_name=f"Task {tid} ({tstate}) [{sp_id}]: {td.get('title', '')} — method={td.get('analysis_method', '')}",
                arch_state="runtime_verified",
                live_state=_state_to_live.get(tstate, "completed"),
                knowledge_scope="independently_verified_finding" if tstate == "VERIFIED" else "engagement_specific_evidence",
                modes=live_ctf + ["knowledge"],
                runtime_activity=2 if tstate in ("COMPLETED", "VERIFIED", "RUNNING") else 1,
                meta=td,
            )
            add_edge(wsnid, tnid, "orchestrates", origin_source="ctf/workspace_engine.py", operational=True, modes=live_ctf)
            if f"ctf_agent:{sp_id}" in nodes_map:
                add_edge(f"ctf_agent:{sp_id}", tnid, "executes_tool", origin_source="ctf/workspace_engine.py", operational=tstate in ("RUNNING", "COMPLETED", "VERIFIED"), modes=live_ctf)
        for td in (ws.get("todo_list") or [])[:25]:
            tid = str(td.get("task_id") or "")
            dst_n = task_nid_map.get(tid)
            if not dst_n:
                continue
            for dep in td.get("depends_on") or []:
                src_n = task_nid_map.get(str(dep))
                if src_n:
                    add_edge(src_n, dst_n, "relates_to", origin_source="ctf/workspace_engine.py (depends_on)", operational=True, modes=live_ctf)

        # Dynamically consulted KB docs (only real matches!)
        for km in (ws.get("knowledge_matches") or [])[:6]:
            ktitle = str(km.get("title") or "")
            if not ktitle:
                continue
            kbnid = f"ctf_kb:{_slug(ktitle[:48])}"
            add_node(
                kbnid,
                "knowledge",
                ktitle[:44],
                full_name=f"KB Reference: {ktitle} ({km.get('repo', '')})",
                arch_state="runtime_verified",
                live_state="completed",
                knowledge_scope="global_reusable_knowledge",
                modes=know_ctf + ["live"],
                runtime_activity=1,
                meta=km,
            )
            add_edge(kbnid, wsnid, "recommends_methodology", origin_source="knowledge-base/strix_kb.db", operational=True, modes=know_ctf + ["live"])

        # Executed built-in / host analysis tools (only actually invoked tools!)
        for tname in (ws.get("tool_inventory_used") or [])[:12]:
            tnid = f"ctf_tool:{tname}"
            if tnid not in nodes_map:
                add_node(
                    tnid,
                    "kali_tool",
                    tname,
                    full_name=f"Executed CTF Analysis Capability: {tname}",
                    arch_state="runtime_verified",
                    live_state="completed",
                    modes=live_ctf + ["architecture"],
                    runtime_activity=1,
                    meta={"tool": tname, "source": "ctf_workspace"},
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
                meta={"workspace_id": wid, "question": uq, "missing_evidence": mtrace.get("missing_evidence") or []},
            )
            add_edge(wsnid, unid, "relates_to", origin_source="ctf/node.py (unresolved_objective)", operational=True, modes=live_ctf)

    # 7. Isolated CTF Databases (`database` nodes)
    add_node(
        "ctf_db:shared_kb", "database", "_shared_ctf_knowledge.db",
        full_name=f"Sanitized Shared CTF Playbook Store ({CTF_PROJECTS_ROOT / '_shared_ctf_knowledge.db'})",
        arch_state="runtime_verified",
        live_state="completed",
        modes=arch_ctf + ["knowledge"],
        runtime_activity=len(view["shared_lessons"]),
        meta={"path": str(CTF_PROJECTS_ROOT / "_shared_ctf_knowledge.db"), "read_only_enforced": True, "lessons": len(view["shared_lessons"])},
    )
    add_node(
        "ctf_db:project_store", "database", "ctf_projects/*/ctf_state.db",
        full_name=f"Isolated Per-Challenge SQLite Stores ({CTF_PROJECTS_ROOT})",
        arch_state="runtime_verified" if bundles else "configured",
        live_state="completed" if bundles else "connected",
        modes=arch_ctf + ["live"],
        runtime_activity=len(bundles),
        meta={"path": str(CTF_PROJECTS_ROOT), "read_only_enforced": True, "projects_count": len(view["ctf_projects"])},
    )
    add_edge("ctf_core:node", "ctf_db:project_store", "persists_to", origin_source="ctf/memory_store.py (mode=ro)", operational=bool(bundles))
    add_edge("ctf_core:node", "ctf_db:shared_kb", "persists_to", origin_source="ctf/memory_store.py (mode=ro)", operational=True)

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

    nodes_list = sorted(nodes_map.values(), key=lambda x: (NODE_TYPE_METADATA[x["node_type"]]["order"], x["id"]))
    edges_list = sorted(edges_map.values(), key=lambda x: x["id"])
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
    result = {
        "project_id": redact_text(str(view["selected_project_id"])),
        "run_id": redact_text(str(view["challenges"][0]["challenge_id"] if view["challenges"] else "CTF-BRAIN")),
        "target_url": redact_text(str(target_u or "ctf://strix-ctf-intelligence")),
        "run_status": redact_text(str(r_stat or "ready")),
        "generated_at": view["generated_at"],
        "build_ms": build_ms,
        "nodes": [redact_deep(n) for n in nodes_list],
        "edges": [redact_deep(e) for e in edges_list],
        "learning_summary": {"shared_ctf_lessons": len(view["shared_lessons"])},
        "historical_assessments": [],
    }
    if len(_CTF_GRAPH_CACHE) > 24:
        _CTF_GRAPH_CACHE.clear()
    _CTF_GRAPH_CACHE[cache_key] = (now_m, result)
    return result
