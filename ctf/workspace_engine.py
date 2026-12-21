#!/usr/bin/env python3
"""
STRIX Phase 4.9.2 — Unified CTF Workspace, Task Planning, Mode & Telemetry Engine
(`ctf/workspace_engine.py`).

Unifies existing Phase 4.9 components into one cohesive application:
  - Persistent CTF Workspaces & Session Checkpoints (`$STRIX_HOME/ctf_projects/WS-*/workspace.json` + `ctf_state.db`)
  - 10-Step Investigation Workflow & 6-State TODO DAG:
      PENDING | RUNNING | COMPLETED | BLOCKED | FAILED | VERIFIED
  - Dynamic Knowledge Base (`knowledge_base.py` `strix_kb.db`) + `CTFKnowledgeEngine`
  - Specialist Coordination (`CTF-00`..`CTF-11`) & Tool Registry (`CTFToolSelector`)
  - Dual Operating Profiles:
      OFFLINE MODE      (deterministic artifact analysis, KB, flag verification, writeups)
      AI-ASSISTED MODE  (optional router `:9092` model selection, explanation & interactive Q&A)
  - Automatic Error Recovery & Resource Monitoring
  - Real-time state shared cleanly by Terminal (`strix`), Dashboard (`:9095`), and Visual Brain (`:9096/brain`)
"""
from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

from strix_paths import get_strix_home, is_placeholder_secret

from .analyzer import CTFChallengeAnalyzer, CTFStrategyPlanner
from .ctf_playbook import CTF_PLAYBOOK
from .ctf_writeup_reporter import save_ctf_writeup
from .memory_store import CTFKnowledgeEngine, CTFMemoryStore
from .models import (
    CATEGORY_TO_SPECIALIST,
    CTF_CATEGORIES,
    CTF_CATEGORY_SUPPORT_TIERS,
    CTF_SPECIALISTS,
    DEFAULT_CTF_FLAG_FORMATS,
    CTFBudget,
    CTFChallengeSpec,
    CTFScopePolicy,
)
from .node import CTFIntelligenceNode
from .tool_selector import CTFToolSelector

TODO_STATES: tuple[str, ...] = (
    "PENDING",
    "RUNNING",
    "COMPLETED",
    "BLOCKED",
    "FAILED",
    "VERIFIED",
)

_TOOL_EXPLANATIONS: dict[str, str] = {
    "ctf_crypto_pro_suite": "Tests layered encodings (Base64/32/85/Hex/Binary/Morse/ROT/Atbash/Rail-Fence), XOR crib-dragging, Vigenere, and weak RSA parameters offline.",
    "ctf_stego_pro_suite": "Inspects invisible Zero-Width Unicode, trailing whitespace, PNG metadata/zTXt chunks, multi-channel image LSBs, and WAV audio LSBs.",
    "ctf_forensics_pro_suite": "Detects disguised magic bytes, unpacks embedded ZIP/GZIP/TAR/PDF/SQLite/Git artifacts, and parses PCAP/PCAPNG captures in pure Python.",
    "ctf_web_jwt_auditor": "Audits authorized HTTP headers, cookies, HTML/JS comments, robots.txt/sitemap routes, and decodes JWT tokens safely.",
    "ctf_re_pro_deobfuscator": "Statically disassembles Python .pyc bytecode and deobfuscates JS/C/Python character arrays without executing untrusted code.",
    "ctf_pwn_elf_profiler": "Statically profiles ELF security mitigations (NX/PIE/Canary/RELRO), unsafe libc imports, and interesting symbols without running the binary.",
    "ctf_osint_metadata_intel": "Extracts EXIF/GPS tags, PDF properties, emails, URLs, and hashes from challenge-supplied materials.",
    "strings": "Extracts printable ASCII/UTF-8 text sequences embedded in binary or image files.",
    "file": "Identifies true file type from magic-byte headers regardless of filename extension.",
    "exiftool": "Reads embedded metadata fields from images, PDFs, and media files.",
    "binwalk": "Scans files for embedded file signatures and compressed payloads.",
    "tshark": "Dissects network packet captures (PCAP/PCAPNG) into HTTP, DNS, and TCP streams.",
    "readelf": "Inspects ELF binary headers, segments, sections, and security mitigations statically.",
    "objdump": "Produces static disassembly of compiled binary code sections without execution.",
    "nm": "Lists function and variable symbols inside unstripped binaries.",
}

_CATEGORY_KB_QUERIES: dict[str, str] = {
    "web_exploitation": "OWASP web HTTP cookies headers JWT robots information disclosure",
    "cryptography": "cryptography weak cipher RSA XOR encoding key management",
    "digital_forensics": "forensics metadata archive file signature carving hidden data",
    "steganography": "steganography image metadata covert channel media inspection",
    "reverse_engineering": "reverse engineering binary static analysis obfuscation hardcoded secret",
    "binary_exploitation": "buffer overflow binary memory safety canary PIE RELRO NX",
    "network_analysis": "network packet capture cleartext HTTP DNS traffic analysis",
    "osint": "OSINT metadata information leakage document properties",
    "linux_system": "Linux privilege permissions scripts configuration audit",
    "programming_algorithmic": "input parsing algorithmic security logic",
    "miscellaneous": "CTF encoding artifact triage security analysis",
}


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _strix_home() -> Path:
    return get_strix_home()


def _workspaces_root() -> Path:
    p = _strix_home() / "ctf_projects"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _settings_path() -> Path:
    p = _strix_home() / "config" / "settings.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


DEFAULT_SETTINGS: dict[str, Any] = {
    "version": "4.9.2-ctf",
    "operating_profile": "auto",  # auto | offline | ai
    "learning_mode": "guided",  # guided | practice | analysis
    "investigation_profile": "standard",  # quick | standard | deep
    "preferred_model": "auto",
    "default_flag_prefix": "",
    "router_port": 9092,
    "dashboard_port": 9095,
    "visual_brain_port": 9096,
    "budget_max_time_sec": 60.0,
    "budget_max_tool_calls": 20,
    "budget_max_http_requests": 20,
    "budget_max_rounds": 3,
    "auto_export_writeup": True,
}


def load_strix_settings() -> dict[str, Any]:
    cfg = dict(DEFAULT_SETTINGS)
    # Honor environment port overrides first if present
    for env_k, cfg_k in (
        ("STRIX_ROUTER_PORT", "router_port"),
        ("STRIX_DASHBOARD_PORT", "dashboard_port"),
        ("STRIX_BRAIN_PORT", "visual_brain_port"),
    ):
        v = os.environ.get(env_k, "").strip()
        if v.isdigit():
            cfg[cfg_k] = int(v)
    sp = _settings_path()
    if sp.is_file():
        try:
            saved = json.loads(sp.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                cfg.update(saved)
        except Exception:
            pass
    # Keep live env port override highest priority for isolated multi-port runs
    for env_k, cfg_k in (
        ("STRIX_ROUTER_PORT", "router_port"),
        ("STRIX_DASHBOARD_PORT", "dashboard_port"),
        ("STRIX_BRAIN_PORT", "visual_brain_port"),
    ):
        v = os.environ.get(env_k, "").strip()
        if v.isdigit():
            cfg[cfg_k] = int(v)
    return cfg


def save_strix_settings(updates: dict[str, Any]) -> dict[str, Any]:
    cfg = load_strix_settings()
    for k, v in updates.items():
        if k in DEFAULT_SETTINGS:
            cfg[k] = v
    cfg["updated_at"] = _utc_now()
    sp = _settings_path()
    sp.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return cfg


def _configured_api_providers() -> list[str]:
    """Return exact Phase 4.9.2 router provider env vars that have non-placeholder keys configured."""
    providers = (
        "NVIDIA_API_KEY",
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "OPENROUTER_API_KEY",
        "OPENCODE_API_KEY",
        "ORCAROUTER_API_KEY",
        "CEREBRAS_API_KEY",
        "MISTRAL_API_KEY",
        "SAMBANOVA_API_KEY",
        "GITHUB_TOKEN",
        "HF_TOKEN",
        "COHERE_API_KEY",
    )
    found: list[str] = []
    # Check process env
    for p in providers:
        if not is_placeholder_secret(os.environ.get(p, "")):
            found.append(p)
    # Check $STRIX_HOME/config/api_keys.env
    env_file = _strix_home() / "config" / "api_keys.env"
    if env_file.is_file():
        txt = env_file.read_text(encoding="utf-8", errors="ignore")
        for p in providers:
            if p in found:
                continue
            m = re.search(rf'^\s*(?:export\s+)?{re.escape(p)}=["\']?([^"\'\s#]+)', txt, re.M)
            if m and not is_placeholder_secret(m.group(1)):
                found.append(p)
    # Check $STRIX_HOME/config/cli-config.json (or legacy cli-config.json)
    for cli_cfg in (_strix_home() / "config" / "cli-config.json", _strix_home() / "cli-config.json"):
        if cli_cfg.is_file():
            try:
                env_map = (json.loads(cli_cfg.read_text(encoding="utf-8")) or {}).get("env") or {}
                for p in providers:
                    if p not in found and not is_placeholder_secret(str(env_map.get(p, ""))):
                        found.append(p)
            except Exception:
                pass
    return found


def query_router_status(router_port: int | None = None, timeout: float = 1.5) -> dict[str, Any]:
    port = int(router_port or load_strix_settings()["router_port"])
    url = f"http://127.0.0.1:{port}/status"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            data = json.loads(resp.read(262144).decode("utf-8", errors="ignore"))
            slots = data.get("queue") or data.get("slots") or data.get("models") or []
            ready_models: list[str] = []
            all_models: list[str] = []
            if isinstance(slots, list):
                for s in slots:
                    if isinstance(s, dict):
                        mid = str(s.get("id") or s.get("model") or s.get("name") or "")
                        if mid:
                            all_models.append(mid)
                            st = str(s.get("state") or s.get("status") or "").lower()
                            rfs = s.get("ready_for_selection")
                            is_ready = bool(rfs) if rfs is not None else (st in ("ready", "ready_standby", "ok", "healthy", "up", "") and not s.get("cooldown_sec"))
                            if is_ready and not s.get("cooldown_sec"):
                                ready_models.append(mid)
            return {
                "reachable": True,
                "port": port,
                "url": f"http://127.0.0.1:{port}",
                "total_models": len(all_models),
                "ready_models": ready_models[:40],
                "all_models": all_models[:60],
                "providers": (data.get("model_inventory") or {}).get("providers") or sorted({str(s.get("provider") or "") for s in slots if isinstance(s, dict) and s.get("provider")}),
                "raw_summary": {k: data.get(k) for k in ("status", "pool_size", "ready_count", "active_model", "model_inventory") if k in data},
            }
    except Exception as exc:
        return {
            "reachable": False,
            "port": port,
            "url": f"http://127.0.0.1:{port}",
            "total_models": 0,
            "ready_models": [],
            "all_models": [],
            "error": str(exc)[:140],
        }


def detect_operating_mode(settings: dict[str, Any] | None = None) -> dict[str, Any]:
    """Determine active profile: OFFLINE MODE vs AI-ASSISTED MODE with explicit capability breakdown."""
    cfg = settings or load_strix_settings()
    pref = str(cfg.get("operating_profile", "auto")).lower()
    keys = _configured_api_providers()
    router = query_router_status(int(cfg.get("router_port", 9092)))

    ai_available = bool(keys and router["reachable"] and (router["total_models"] > 0 or router["ready_models"]))
    if pref == "offline":
        active_mode = "OFFLINE"
        reason = "User selected OFFLINE operating profile in settings."
    elif pref == "ai":
        if ai_available:
            active_mode = "AI-ASSISTED"
            reason = f"AI Router reachable on :{router['port']} with {len(keys)} provider key(s)."
        else:
            active_mode = "OFFLINE"
            reason = "AI-ASSISTED requested, but automatic fallback to OFFLINE MODE engaged (no live router/API key ready)."
    else:
        if ai_available:
            active_mode = "AI-ASSISTED"
            reason = f"Auto-detected live AI Router on :{router['port']} with {len(keys)} configured provider key(s)."
        else:
            active_mode = "OFFLINE"
            if not keys:
                reason = "No LLM API keys configured (config/api_keys.env uses placeholders) — running full deterministic OFFLINE MODE."
            else:
                reason = f"API key(s) configured ({len(keys)}), but AI Router on :{router['port']} is not running — run `./start_strix.sh` to enable AI-ASSISTED MODE."

    return {
        "mode": active_mode,
        "profile_preference": pref,
        "reason": reason,
        "configured_providers": keys,
        "router": router,
        "preferred_model": cfg.get("preferred_model", "auto"),
        "available_offline_capabilities": [
            "Guided CTF Workspace & 10-step investigation workflow",
            "Automatic challenge classification & 6-state TODO task planning",
            "20 built-in deterministic CTF solvers (Crypto/RSA/XOR, Stego, Forensics, PCAP, Static RE, ELF Triage, Local Web Lab)",
            "9,425-document Security Knowledge Base search (strix_kb.db)",
            "Evidence-based flag candidate detection & blind SHA-256 verification",
            "Aligned Markdown, HTML & JSON writeup reports + progressive playbook hints",
            "Live Web Dashboard (:9095) & Functional Visual Brain (:9096/brain)",
        ],
        "ai_assisted_only_capabilities": [
            "Natural-language LLM challenge explanation & custom hint dialogue (`explain` / `ask`)",
            "AI-assisted planning commentary & evidence interpretation via local Router (:9092)",
        ],
    }


def ask_ai_assistant(prompt: str, *, system_prompt: str = "", settings: dict[str, Any] | None = None) -> dict[str, Any]:
    """Call local Phase 4.9 AI Router (:9092) if in AI-ASSISTED mode; recover gracefully on errors."""
    cfg = settings or load_strix_settings()
    mode_info = detect_operating_mode(cfg)
    if mode_info["mode"] != "AI-ASSISTED":
        return {
            "ok": False,
            "mode": "OFFLINE",
            "fallback": True,
            "reason": mode_info["reason"],
            "answer": "",
        }
    port = int(cfg.get("router_port", 9092))
    model = str(cfg.get("preferred_model") or "strix-auto")
    if model == "auto":
        model = "strix-auto"
    payload = json.dumps({
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": system_prompt or (
                    "You are STRIX Phase 4.9.2 Educational CTF Mentor. Explain security concepts, "
                    "artifacts, and evidence clearly for students in authorized CTF labs. Never fabricate flags."
                ),
            },
            {"role": "user", "content": prompt[:4000]},
        ],
        "temperature": 0.2,
        "max_tokens": 700,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/chat/completions",
        data=payload,
        headers={"Content-Type": "application/json", "Authorization": "Bearer strix-router-local"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = json.loads(resp.read(131072).decode("utf-8", errors="ignore"))
            msg = (((body.get("choices") or [{}])[0]).get("message") or {}).get("content") or ""
            return {
                "ok": bool(msg.strip()),
                "mode": "AI-ASSISTED",
                "fallback": False,
                "model": body.get("model") or model,
                "answer": msg.strip(),
            }
    except Exception as exc:
        return {
            "ok": False,
            "mode": "OFFLINE",
            "fallback": True,
            "reason": f"AI Router request failed ({exc.__class__.__name__}: {str(exc)[:120]}); recovered cleanly to Offline guidance.",
            "answer": "",
        }


def collect_resource_snapshot(settings: dict[str, Any] | None = None) -> dict[str, Any]:
    """Lightweight stdlib resource, service, KB, MCP & tool health snapshot."""
    cfg = settings or load_strix_settings()
    strix_home = _strix_home()
    # Memory from /proc/meminfo
    mem_total_mb = 0
    mem_avail_mb = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_mb = int(line.split()[1]) // 1024
            elif line.startswith("MemAvailable:"):
                mem_avail_mb = int(line.split()[1]) // 1024
    except Exception:
        pass
    try:
        load1, load5, load15 = os.getloadavg()
    except Exception:
        load1 = load5 = load15 = 0.0
    du = shutil.disk_usage(str(strix_home))

    def _http_ok(port: int, path: str) -> bool:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=1.2) as r:
                return 200 <= r.status < 400
        except Exception:
            return False

    kb_docs = 0
    kb_path = strix_home / "knowledge-base" / "strix_kb.db"
    if kb_path.is_file():
        try:
            import sqlite3 as _sq
            _c = _sq.connect(f"file:{kb_path}?mode=ro", uri=True)
            kb_docs = int(_c.execute("SELECT COUNT(*) FROM docs").fetchone()[0])
            _c.close()
        except Exception:
            pass

    mcp_servers = [
        {"name": "strix-ctf", "file": "mcp_ctf_server.py", "available": (strix_home / "mcp_ctf_server.py").is_file()},
        {"name": "strix-kb", "file": "mcp_kb_server.py", "available": (strix_home / "mcp_kb_server.py").is_file()},
        {"name": "strix-tool-intel", "file": "mcp_tool_intel_server.py", "available": (strix_home / "mcp_tool_intel_server.py").is_file()},
        {"name": "strix-live-intel", "file": "mcp_live_intel_server.py", "available": (strix_home / "mcp_live_intel_server.py").is_file()},
    ]
    tool_inv = (CTFToolSelector().discover_tools() or {}).get("summary") or {}
    mode_info = detect_operating_mode(cfg)
    r_port = int(cfg["router_port"])
    d_port = int(cfg["dashboard_port"])
    b_port = int(cfg["visual_brain_port"])

    return {
        "timestamp": _utc_now(),
        "version": "4.9.2-ctf",
        "strix_home": str(strix_home),
        "operating_mode": mode_info,
        "services": {
            "router": {"port": r_port, "url": f"http://127.0.0.1:{r_port}/status", "healthy": mode_info["router"]["reachable"]},
            "dashboard": {"port": d_port, "url": f"http://127.0.0.1:{d_port}/", "healthy": _http_ok(d_port, "/api/observability/health")},
            "visual_brain": {"port": b_port, "url": f"http://127.0.0.1:{b_port}/brain", "healthy": _http_ok(b_port, "/api/brain/ctf")},
        },
        "knowledge_base": {
            "path": str(strix_home / "knowledge-base" / "strix_kb.db"),
            "documents": kb_docs,
            "ready": kb_docs > 0,
        },
        "mcp_servers": mcp_servers,
        "tools": {
            "installed_count": len(tool_inv["installed_names"]),
            "total_cataloged": tool_inv["total_cataloged"],
            "installed_names": tool_inv["installed_names"],
            "missing_names": tool_inv["missing_names"],
        },
        "resources": {
            "cpu_load_1m": round(load1, 2),
            "cpu_load_5m": round(load5, 2),
            "mem_total_mb": mem_total_mb,
            "mem_available_mb": mem_avail_mb,
            "mem_used_pct": round(((mem_total_mb - mem_avail_mb) / max(1, mem_total_mb)) * 100, 1) if mem_total_mb else 0.0,
            "disk_free_gb": round(du.free / (1024 ** 3), 2),
            "disk_total_gb": round(du.total / (1024 ** 3), 2),
        },
    }


_KB_QUERY_CACHE: dict[tuple[str, tuple[str, ...], str, int], list[dict[str, Any]]] = {}


def _query_unified_kb(category: str, indicators: list[str], description: str, limit: int = 5) -> list[dict[str, Any]]:
    cache_key = (category, tuple(sorted(set(indicators))[:6]), description[:100], int(limit))
    cached = _KB_QUERY_CACHE.get(cache_key)
    if cached is not None:
        return [dict(item) for item in cached]

    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    # 1. Dynamic query into the 9,425-doc strix_kb.db
    try:
        import knowledge_base as kb
        q_parts = [_CATEGORY_KB_QUERIES.get(category, category.replace("_", " "))]
        if indicators:
            q_parts.extend(indicators[:4])
        if description:
            q_parts.append(description[:120])
        for row in kb.search_kb(" ".join(q_parts), limit=limit):
            key = str(row.get("doc_key") or row.get("title") or "")
            if key and key not in seen:
                seen.add(key)
                hits.append({
                    "source": "strix_kb.db",
                    "title": str(row.get("title") or "")[:120],
                    "repo": str(row.get("source_repo") or ""),
                    "domain": str(row.get("domain") or ""),
                    "external_id": str(row.get("external_id") or ""),
                    "snippet": str(row.get("snippet") or "")[:220],
                })
    except Exception:
        pass
    # 2. Cross-challenge sanitized CTF Knowledge Engine lessons
    try:
        ke = CTFKnowledgeEngine()
        for les in ke.retrieve_relevant_knowledge(category=category, indicators=indicators, limit=3):
            lid = str(les.get("lesson_id") or les.get("strategy_name") or "")
            if lid and lid not in seen:
                seen.add(lid)
                hits.append({
                    "source": "ctf_shared_knowledge",
                    "title": f"CTF Lesson: {les.get('strategy_name', lid)}",
                    "repo": "STRIX CTF Memory",
                    "domain": category,
                    "external_id": lid,
                    "snippet": str(les.get("reusable_lesson") or "")[:220],
                })
    except Exception:
        pass
    if len(_KB_QUERY_CACHE) > 256:
        _KB_QUERY_CACHE.clear()
    out = hits[:limit + 3]
    _KB_QUERY_CACHE[cache_key] = [dict(item) for item in out]
    return out


def _progressive_guidance(
    category: str,
    status: str,
    valid_flags: list[dict[str, Any]],
    cand_flags: list[dict[str, Any]],
    indicators: list[str],
    learning_mode: str = "guided",
) -> dict[str, Any]:
    alias = {
        "web_exploitation": "web",
        "cryptography": "crypto",
        "digital_forensics": "forensics",
        "steganography": "stego",
        "reverse_engineering": "re",
        "binary_exploitation": "pwn",
        "network_analysis": "network",
        "osint": "osint",
    }
    pb = CTF_PLAYBOOK.get(alias.get(category, ""), CTF_PLAYBOOK["crypto"])
    hints = list(pb.get("checklist") or [])
    commands = list(pb.get("commands") or [])
    if valid_flags:
        incomplete_reason = ""
        summary = f"Confirmed flag recovered via verified evidence ({len(valid_flags)} confirmed)."
    elif cand_flags:
        incomplete_reason = (
            "Candidate flag string(s) matched the configured flag format from real artifact evidence, "
            "but no blind SHA-256 hash or validation endpoint was supplied to independently confirm them."
        )
        summary = "Review the candidate flag(s) below and verify against your CTF scoreboard (or supply --expected-sha256)."
    else:
        incomplete_reason = (
            f"Automated bounded Phase 4.9 strategies for '{category}' completed without matching the configured flag format. "
            "The challenge may require custom manual cryptanalysis, password cracking, interactive exploitation, "
            "or a different flag prefix (--flag-prefix)."
        )
        summary = "Use the progressive hints, Knowledge Base references, and manual starter commands below to continue investigating."
    return {
        "learning_mode": learning_mode,
        "summary": summary,
        "incomplete_reason": incomplete_reason,
        "progressive_hints": hints[:2] if learning_mode == "practice" else ([] if learning_mode == "analysis" else hints),
        "suggested_manual_commands": commands[:2] if learning_mode == "practice" else commands,
        "observed_indicators": indicators[:12],
    }


class CTFWorkspaceEngine:
    """Orchestrates unified, persistent, checkpointed Phase 4.9.2 CTF Workspaces."""

    def __init__(self, *, base_root: Path | None = None) -> None:
        self.base_root = Path(base_root) if base_root is not None else _workspaces_root()
        self.base_root.mkdir(parents=True, exist_ok=True)
        self.active_pointer = self.base_root / "active_workspace.json"

    def _ws_dir(self, workspace_id: str) -> Path:
        d = self.base_root / workspace_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _save_checkpoint(self, ws: dict[str, Any]) -> None:
        ws["updated_at"] = _utc_now()
        todos = ws.get("todo_list") or []
        done_cnt = sum(1 for t in todos if t.get("state") in ("COMPLETED", "VERIFIED"))
        ws["progress"] = {
            "total_tasks": len(todos),
            "completed_or_verified": done_cnt,
            "by_state": {st: sum(1 for t in todos if t.get("state") == st) for st in TODO_STATES},
            "percent": round((done_cnt / max(1, len(todos))) * 100.0, 1),
        }
        wdir = self._ws_dir(ws["workspace_id"])
        (wdir / "workspace.json").write_text(json.dumps(ws, indent=2, default=str) + "\n", encoding="utf-8")
        self.active_pointer.write_text(
            json.dumps({"active_workspace_id": ws["workspace_id"], "updated_at": ws["updated_at"]}, indent=2) + "\n",
            encoding="utf-8",
        )

    def start_workspace(
        self,
        *,
        title: str,
        description: str = "",
        category_hint: str = "",
        artifact_paths: list[str] | None = None,
        inline_text: str = "",
        inline_filename: str = "challenge_input.txt",
        target_url: str = "",
        flag_prefix: str = "",
        flag_formats: list[str] | None = None,
        expected_flag_sha256: str = "",
        validation_endpoint: str = "",
        session_cookie: str = "",
        learning_mode: str = "",
        investigation_profile: str = "",
        difficulty_hint: str = "",
        multi_stage_expected: bool = False,
        authorized: bool = True,
        progress_cb: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Execute the full 10-step integrated CTF Workspace investigation with live checkpoints."""
        t0 = time.monotonic()
        cfg = load_strix_settings()
        eff_learning_mode = str(learning_mode or cfg.get("learning_mode") or "guided").lower()
        if eff_learning_mode not in ("guided", "practice", "analysis"):
            eff_learning_mode = "guided"
        eff_profile = str(investigation_profile or cfg.get("investigation_profile") or "standard").lower()
        if eff_profile not in ("quick", "standard", "deep"):
            eff_profile = "standard"
        prof_cfg = {
            "quick": {"max_time_sec": 25.0, "max_tool_calls": 14, "max_http_requests": 12, "max_hypotheses": 6, "max_rounds": 2},
            "standard": {"max_time_sec": 60.0, "max_tool_calls": 25, "max_http_requests": 24, "max_hypotheses": 12, "max_rounds": 4},
            "deep": {"max_time_sec": 120.0, "max_tool_calls": 48, "max_http_requests": 40, "max_hypotheses": 20, "max_rounds": 6},
        }[eff_profile]
        mode_info = detect_operating_mode(cfg)
        ws_id = f"CTF-WS-{uuid.uuid4().hex[:8].upper()}"
        wdir = self._ws_dir(ws_id)

        # Materialize inline pasted data/source code safely inside workspace inputs/
        resolved_artifacts: list[str] = [str(Path(a).expanduser().resolve()) for a in (artifact_paths or []) if str(a).strip()]
        if inline_text and inline_text.strip():
            inp_dir = wdir / "inputs"
            inp_dir.mkdir(parents=True, exist_ok=True)
            safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", inline_filename or "challenge_input.txt")[:64]
            inp_path = inp_dir / safe_name
            inp_path.write_text(inline_text, encoding="utf-8")
            resolved_artifacts.append(str(inp_path))

        # Build configurable flag formats
        eff_formats = list(flag_formats) if flag_formats else list(DEFAULT_CTF_FLAG_FORMATS)
        eff_prefix = (flag_prefix or cfg.get("default_flag_prefix") or "").strip()
        if eff_prefix:
            pfx_esc = re.escape(eff_prefix.rstrip("{"))
            eff_formats.insert(0, rf"{pfx_esc}\{{[^}}\r\n]{{3,128}}\}}")

        # Initial dynamic challenge-tailored TODO skeleton
        art_names = ", ".join(Path(a).name for a in resolved_artifacts[:4]) or ("authorized URL target" if target_url else "inline challenge data")
        todos: list[dict[str, Any]] = [
            {
                "task_id": "T01",
                "step": 1,
                "title": f"Understand objective for '{title.strip()[:42] or ws_id}' ({eff_learning_mode} mode)",
                "description": f"Initialize workspace '{ws_id}' (profile={eff_profile}) for {art_names} and enforce scope.",
                "specialist_id": "CTF-00",
                "state": "RUNNING",
                "depends_on": [],
                "analysis_method": "workspace_init",
                "tool_explanation": "Initializes isolated CTF workspace storage and verifies non-offensive local/lab bounds.",
                "observations": [],
                "started_at": _utc_now(),
                "finished_at": "",
            },
            {
                "task_id": "T02",
                "step": 2,
                "title": f"Inspect & classify materials ({art_names[:48]})",
                "description": "Identify magic bytes, multi-file pairs, weakness domains, difficulty tier & stage dependencies.",
                "specialist_id": "CTF-00",
                "state": "PENDING",
                "depends_on": ["T01"],
                "analysis_method": "artifact_classification",
                "tool_explanation": "Inspects magic headers, entropy, text patterns, and structural metadata without executing binaries.",
                "observations": [],
                "started_at": "",
                "finished_at": "",
            },
            {
                "task_id": "T03",
                "step": 3,
                "title": "Select Knowledge Base guidance, specialists & profile capabilities",
                "description": f"Query cached 9,425-doc strix_kb.db & lessons under '{eff_profile}' profile.",
                "specialist_id": "CTF-00",
                "state": "PENDING",
                "depends_on": ["T02"],
                "analysis_method": "kb_and_tool_selection",
                "tool_explanation": "Searches 9,425 offline security docs and matches available Kali/pure-Python analysis tools.",
                "observations": [],
                "started_at": "",
                "finished_at": "",
            },
        ]

        ws: dict[str, Any] = {
            "workspace_id": ws_id,
            "challenge_id": "",
            "title": title.strip() or "Untitled CTF Challenge",
            "description": description.strip(),
            "category": category_hint or "pending_classification",
            "category_confidence": 0.0,
            "category_support_tier": "",
            "estimated_difficulty": difficulty_hint or "Intermediate",
            "weakness_domains": [],
            "objective_summary": "",
            "multi_stage_trace": {},
            "learning_mode": eff_learning_mode,
            "investigation_profile": eff_profile,
            "primary_specialist_id": "CTF-00",
            "assigned_specialists": ["CTF-00"],
            "operating_mode": mode_info["mode"],
            "operating_mode_reason": mode_info["reason"],
            "offline_challenge": not bool(target_url.strip()),
            "target_url": target_url.strip(),
            "artifact_paths": resolved_artifacts,
            "flag_prefix": eff_prefix,
            "flag_formats": eff_formats[:12],
            "has_blind_sha256_oracle": bool(expected_flag_sha256.strip()),
            "status": "RUNNING",
            "created_at": _utc_now(),
            "updated_at": _utc_now(),
            "elapsed_sec": 0.0,
            "todo_list": todos,
            "knowledge_matches": [],
            "tool_inventory_used": [],
            "evidence_items": [],
            "confirmed_flags": [],
            "candidate_flags": [],
            "rejected_flags": [],
            "guidance": {},
            "ai_explanation": "",
            "writeup_files": {},
            "classification": {},
        }

        def _emit(task: dict[str, Any]) -> None:
            self._save_checkpoint(ws)
            if callable(progress_cb):
                try:
                    progress_cb(task)
                except Exception:
                    pass

        # Step 1 complete
        todos[0]["observations"].append(
            f"Workspace {ws_id} ready (mode={mode_info['mode']}, artifacts={len(resolved_artifacts)}, url={'set' if target_url else 'offline/none'})."
        )
        todos[0]["state"] = "COMPLETED"
        todos[0]["finished_at"] = _utc_now()
        _emit(todos[0])

        # Check authorization gate cleanly (produces BLOCKED state if unauthorized!)
        if not authorized:
            todos[1]["state"] = "BLOCKED"
            todos[1]["observations"].append("Blocked: Challenge authorization flag is False. Authorized educational/CTF targets only.")
            todos[2]["state"] = "BLOCKED"
            ws["status"] = "BLOCKED"
            ws["elapsed_sec"] = round(time.monotonic() - t0, 3)
            self._save_checkpoint(ws)
            return ws

        # Step 2: Classify materials
        todos[1]["state"] = "RUNNING"
        todos[1]["started_at"] = _utc_now()
        _emit(todos[1])

        allowed_origins: list[str] = []
        for u in (target_url.strip(), validation_endpoint.strip()):
            if u:
                up = urllib.parse.urlparse(u)
                if up.scheme in ("http", "https") and up.netloc:
                    orig = f"{up.scheme}://{up.netloc}"
                    if orig not in allowed_origins:
                        allowed_origins.append(orig)

        spec = CTFChallengeSpec(
            title=ws["title"],
            description=ws["description"],
            project_id=ws_id,
            artifact_paths=resolved_artifacts,
            target_url=target_url.strip(),
            flag_formats=eff_formats,
            category_hint=category_hint if category_hint in CTF_CATEGORIES else "",
            expected_flag_sha256=expected_flag_sha256.strip(),
            learning_mode=eff_learning_mode,
            investigation_profile=eff_profile,
            difficulty_hint=difficulty_hint,
            multi_stage_expected=bool(multi_stage_expected),
            scope=CTFScopePolicy(
                authorized=True,
                authorization_ref=f"STRIX-WS-{ws_id}",
                competition_name="authorized_student_ctf",
                allowed_origins=allowed_origins,
                allow_network=bool(allowed_origins),
                allow_sandbox_binary_exec=False,
                validation_endpoint=validation_endpoint.strip(),
                session_cookie=session_cookie.strip(),
            ),
            budget=CTFBudget(
                max_time_sec=float(cfg.get("budget_max_time_sec", prof_cfg["max_time_sec"])),
                max_tool_calls=int(cfg.get("budget_max_tool_calls", prof_cfg["max_tool_calls"])),
                max_http_requests=int(cfg.get("budget_max_http_requests", prof_cfg["max_http_requests"])),
                max_hypotheses=int(prof_cfg["max_hypotheses"]),
                max_rounds=int(cfg.get("budget_max_rounds", prof_cfg["max_rounds"])),
            ),
        )
        ws["challenge_id"] = spec.challenge_id

        analyzer = CTFChallengeAnalyzer()
        pre_store = CTFMemoryStore(ws_id, base_root=self.base_root)
        tool_sel = CTFToolSelector()
        inspection = analyzer.inspect_artifacts(spec, pre_store, tool_sel)
        classification = analyzer.classify_challenge(spec, inspection)
        cat = str(classification.get("category") or "miscellaneous")
        primary_spec = CATEGORY_TO_SPECIALIST.get(cat, "CTF-10")
        indicators = list(inspection.get("indicators") or [])

        ws["category"] = cat
        ws["category_confidence"] = float(classification.get("confidence") or 0.5)
        ws["category_support_tier"] = CTF_CATEGORY_SUPPORT_TIERS.get(cat, "supported_automated")
        ws["estimated_difficulty"] = str(classification.get("estimated_difficulty") or difficulty_hint or "Intermediate")
        ws["weakness_domains"] = list(classification.get("weakness_domains") or [])
        ws["objective_summary"] = str(classification.get("objective_summary") or "")
        ws["primary_specialist_id"] = primary_spec
        ws["classification"] = classification
        if primary_spec not in ws["assigned_specialists"]:
            ws["assigned_specialists"].append(primary_spec)

        todos[1]["observations"].append(
            f"Detected category '{cat}' (confidence={ws['category_confidence']}, specialist={primary_spec}, indicators={indicators[:6]})."
        )
        todos[1]["state"] = "COMPLETED"
        todos[1]["finished_at"] = _utc_now()
        _emit(todos[1])

        # Step 3: Dynamic Knowledge Base & Tool Selection
        todos[2]["state"] = "RUNNING"
        todos[2]["started_at"] = _utc_now()
        _emit(todos[2])

        kb_matches = _query_unified_kb(cat, indicators, ws["description"], limit=5)
        avail_tools = tool_sel.select_tools_for_category(cat)
        ws["knowledge_matches"] = kb_matches
        todos[2]["observations"].append(
            f"Retrieved {len(kb_matches)} Knowledge Base & CTF lesson references; {len(avail_tools)} local tools matched for '{cat}'."
        )
        todos[2]["state"] = "COMPLETED"
        todos[2]["finished_at"] = _utc_now()
        _emit(todos[2])

        # Step 4: Plan specialist analysis TODO items from CTFStrategyPlanner
        planner = CTFStrategyPlanner()
        ke = CTFKnowledgeEngine()
        plan = planner.build_initial_plan(spec, classification, inspection, ke)
        planned_hyps = list(plan.get("hypotheses") or [])

        strat_task_ids: list[str] = []
        for idx, hyp in enumerate(planned_hyps, start=4):
            tid = f"T{idx:02d}"
            sid = str(hyp.get("specialist_id") or primary_spec)
            sname = str(hyp.get("strategy") or "analysis")
            if sid not in ws["assigned_specialists"]:
                ws["assigned_specialists"].append(sid)
            todos.append({
                "task_id": tid,
                "step": idx,
                "title": str(hyp.get("title") or sname),
                "description": str(hyp.get("rationale") or ""),
                "specialist_id": sid,
                "state": "PENDING",
                "depends_on": ["T03"],
                "analysis_method": sname,
                "tool_explanation": _TOOL_EXPLANATIONS.get(sname, f"Executes bounded '{sname}' CTF analysis strategy."),
                "observations": [],
                "started_at": "",
                "finished_at": "",
            })
            strat_task_ids.append(tid)

        # Append final Evidence, Flag Verification (CTF-11), and Report tasks
        ev_tid = f"T{len(todos) + 1:02d}"
        ver_tid = f"T{len(todos) + 2:02d}"
        rep_tid = f"T{len(todos) + 3:02d}"
        if "CTF-11" not in ws["assigned_specialists"]:
            ws["assigned_specialists"].append("CTF-11")
        todos.extend([
            {
                "task_id": ev_tid,
                "step": len(todos) + 1,
                "title": "Collect observations & correlate evidence",
                "description": "Store artifact hashes, decoded outputs, and analysis logs in isolated workspace DB.",
                "specialist_id": primary_spec,
                "state": "PENDING",
                "depends_on": strat_task_ids or ["T03"],
                "analysis_method": "evidence_correlation",
                "tool_explanation": "Persists verifiable SHA-256 evidence records into ctf_state.db.",
                "observations": [],
                "started_at": "",
                "finished_at": "",
            },
            {
                "task_id": ver_tid,
                "step": len(todos) + 2,
                "title": "Verify candidate flags & eliminate decoys",
                "description": "Distinguish independently verified flags from unverified candidates (never fabricate flags).",
                "specialist_id": "CTF-11",
                "state": "PENDING",
                "depends_on": [ev_tid],
                "analysis_method": "flag_verification",
                "tool_explanation": "Runs format validation, decoy filtering, and blind SHA-256 / endpoint verification when supplied.",
                "observations": [],
                "started_at": "",
                "finished_at": "",
            },
            {
                "task_id": rep_tid,
                "step": len(todos) + 3,
                "title": "Generate reproducible findings & learning writeup",
                "description": "Export aligned Markdown, HTML & JSON report with working method and defensive lesson.",
                "specialist_id": "CTF-00",
                "state": "PENDING",
                "depends_on": [ver_tid],
                "analysis_method": "writeup_generation",
                "tool_explanation": "Builds reproducible student CTF writeup with exact commands and remediation notes.",
                "observations": [],
                "started_at": "",
                "finished_at": "",
            },
        ])
        self._save_checkpoint(ws)

        # Step 5-7: Execute the real integrated CTFIntelligenceNode (all 20 strategies!)
        for tid in strat_task_ids[:1]:
            for t in todos:
                if t["task_id"] == tid:
                    t["state"] = "RUNNING"
                    t["started_at"] = _utc_now()
                    _emit(t)
                    break

        node = CTFIntelligenceNode(base_root=self.base_root)
        solve_result = node.solve_challenge(spec)

        # Synchronize real executed hypothesis states from ctf_state.db into TODO list
        store = CTFMemoryStore(ws_id, base_root=self.base_root)
        db_hyps = store.list_hypotheses(spec.challenge_id)
        db_execs = store.list_tool_executions(spec.challenge_id)
        db_evs = store.list_evidence(spec.challenge_id) if hasattr(store, "list_evidence") else []
        hyp_by_strat = {str(h.get("strategy") or ""): h for h in db_hyps}

        for t in todos:
            if t["task_id"] in strat_task_ids:
                h = hyp_by_strat.get(t["analysis_method"])
                if h:
                    hst = str(h.get("status") or "").lower()
                    if hst in ("succeeded", "completed"):
                        t["state"] = "COMPLETED"
                    elif hst == "failed":
                        t["state"] = "FAILED"
                    elif hst in ("blocked", "skipped"):
                        t["state"] = "BLOCKED"
                    else:
                        t["state"] = "COMPLETED"
                    obs = str(h.get("result_summary") or h.get("rationale") or f"Executed ({hst}).")
                    t["observations"].append(obs[:260])
                else:
                    # Strategy skipped cleanly because an earlier strategy already solved the challenge
                    t["state"] = "COMPLETED" if str(solve_result.get("status", "")).lower() == "solved_validated" else "BLOCKED"
                    t["observations"].append(
                        "Skipped automatically after earlier strategy confirmed the flag."
                        if t["state"] == "COMPLETED"
                        else "Not executed within current strategy round."
                    )
                t["finished_at"] = _utc_now()
                _emit(t)

        # Append dynamically revised hypotheses (round 2/3 follow-ups) if executed by node
        strat_to_tid = {
            next(t["analysis_method"] for t in todos if t["task_id"] == tid): tid
            for tid in strat_task_ids
        }
        ev_idx = next((i for i, t in enumerate(todos) if t["task_id"] == ev_tid), len(todos))
        for dh in db_hyps:
            d_strat = str(dh.get("strategy") or "")
            if not d_strat or d_strat in strat_to_tid:
                continue
            d_sid = str(dh.get("specialist_id") or primary_spec)
            if d_sid not in ws["assigned_specialists"]:
                ws["assigned_specialists"].append(d_sid)
            new_tid = f"T{len(todos) + 1:02d}"
            hst = str(dh.get("status") or "").lower()
            d_state = "COMPLETED" if hst in ("succeeded", "completed") else ("FAILED" if hst == "failed" else "BLOCKED")
            obs = str(dh.get("result_summary") or dh.get("rationale") or f"Dynamic follow-up ({hst}).")
            dyn_task = {
                "task_id": new_tid,
                "step": ev_idx + 1,
                "title": str(dh.get("title") or d_strat),
                "description": str(dh.get("rationale") or ""),
                "specialist_id": d_sid,
                "state": d_state,
                "depends_on": list(strat_task_ids[-1:]) or ["T03"],
                "analysis_method": d_strat,
                "tool_explanation": _TOOL_EXPLANATIONS.get(d_strat, f"Dynamic strategy revision '{d_strat}'."),
                "observations": [obs[:260]],
                "started_at": _utc_now(),
                "finished_at": _utc_now(),
            }
            todos.insert(ev_idx, dyn_task)
            ev_idx += 1
            strat_task_ids.append(new_tid)
            for t_ev in todos:
                if t_ev["task_id"] == ev_tid and new_tid not in t_ev["depends_on"]:
                    t_ev["depends_on"].append(new_tid)
        for s_num, t_obj in enumerate(todos, start=1):
            t_obj["step"] = s_num

        # Update Evidence task
        ws["tool_inventory_used"] = sorted({
            str(e.get("tool_name") or "") for e in db_execs if e.get("tool_name")
        } | set(solve_result.get("tools_executed_names") or []))
        ws["evidence_items"] = [
            {
                "evidence_id": str(ev.get("evidence_id") or ""),
                "kind": str(ev.get("kind") or ""),
                "source": str(ev.get("source") or ""),
                "sha256": str(ev.get("sha256") or ""),
                "preview": str(ev.get("content_preview") or "")[:240],
            }
            for ev in db_evs[:25]
        ]
        for t in todos:
            if t["task_id"] == ev_tid:
                t["state"] = "COMPLETED"
                t["started_at"] = t["started_at"] or _utc_now()
                t["finished_at"] = _utc_now()
                t["observations"].append(
                    f"Collected {len(ws['evidence_items'])} persisted evidence record(s) across {len(ws['tool_inventory_used'])} tool(s)."
                )
                _emit(t)

        # Update Flag Verification task (CTF-11) — strictly distinguish confirmed vs candidate!
        confirmed = list(solve_result.get("valid_flags") or [])
        candidates = list(solve_result.get("candidate_flags") or [])
        rejected = [
            {
                "value": c.get("value") or "",
                "reason": c.get("validation_reason") or "rejected_decoy",
                "state": c.get("validation_status", "INVALID"),
            }
            for c in ((solve_result.get("flags") or {}).get("invalid_rejected") or [])
        ]
        ws["confirmed_flags"] = confirmed
        ws["candidate_flags"] = candidates
        ws["rejected_flags"] = rejected

        for t in todos:
            if t["task_id"] == ver_tid:
                t["started_at"] = _utc_now()
                if confirmed:
                    t["state"] = "VERIFIED"
                    t["observations"].append(f"Confirmed {len(confirmed)} flag(s) via verified evidence/oracle.")
                elif candidates:
                    t["state"] = "COMPLETED"
                    t["observations"].append(
                        f"Found {len(candidates)} unverified candidate flag(s) (format matched; awaiting scoreboard or SHA-256 verification)."
                    )
                else:
                    t["state"] = "COMPLETED"
                    t["observations"].append("Zero confirmed or candidate flags recovered within bounded Phase 4.9 strategies.")
                t["finished_at"] = _utc_now()
                _emit(t)

        # Guidance, multi-stage trace & optional AI explanation
        guidance = _progressive_guidance(
            cat,
            str(solve_result.get("status") or ""),
            confirmed,
            candidates,
            indicators,
            learning_mode=eff_learning_mode,
        )
        ws["guidance"] = guidance
        ws["multi_stage_trace"] = dict(solve_result.get("multi_stage_trace") or {})
        if mode_info["mode"] == "AI-ASSISTED":
            ai_prompt = (
                f"Challenge: {ws['title']} (Difficulty: {ws['estimated_difficulty']})\n"
                f"Category: {cat} | Domains: {ws['weakness_domains']}\n"
                f"Objective: {ws['objective_summary']}\n"
                f"Observed indicators: {indicators} | Stage trace: {ws['multi_stage_trace']}\n"
                f"Confirmed flags count: {len(confirmed)} | Candidate flags count: {len(candidates)}\n"
                "Explain concisely (4-6 bullets) what security weakness is tested, why selected methods matter, "
                "what unresolved questions remain (if any), and the defensive remediation for students. Never fabricate flags."
            )
            ai_res = ask_ai_assistant(ai_prompt, settings=cfg)
            if ai_res.get("ok"):
                ws["ai_explanation"] = ai_res["answer"]
            else:
                ws["operating_mode_reason"] = str(ai_res.get("reason") or ws["operating_mode_reason"])

        # Step 10: Generate aligned Markdown, HTML & JSON writeups
        solve_result["workspace_id"] = ws_id
        solve_result["operating_mode"] = ws["operating_mode"]
        solve_result["todo_list"] = todos
        solve_result["knowledge_matches"] = kb_matches
        writeup_dir = wdir / "reports"
        saved_writeups = save_ctf_writeup(solve_result, writeup_dir, stem=ws_id)
        ws["writeup_files"] = saved_writeups
        for t in todos:
            if t["task_id"] == rep_tid:
                t["started_at"] = _utc_now()
                t["state"] = "COMPLETED"
                t["finished_at"] = _utc_now()
                t["observations"].append(f"Exported writeup: {saved_writeups['markdown']}")
                _emit(t)

        # Final status & Section 14 standardized flag-status / candidate records
        elapsed_tot = round(time.monotonic() - t0, 3)
        all_flag_recs = (solve_result.get("flags") or {}).get("all_records") or []
        if confirmed:
            ws["status"] = "VERIFIED"
            ws["flag_status"] = "VERIFIED"
        elif candidates:
            ws["status"] = "CANDIDATE_FOUND"
            ws["flag_status"] = "CANDIDATE"
        elif rejected:
            ws["status"] = "COMPLETED_UNSOLVED"
            ws["flag_status"] = "INVALID"
        else:
            ws["status"] = "COMPLETED_UNSOLVED"
            ws["flag_status"] = "NOT_FOUND"
        ws["candidate_records"] = [
            {
                "challenge_id": spec.challenge_id,
                "source_artifact": str(rec.get("source_location") or rec.get("source") or ""),
                "evidence": str(rec.get("supporting_evidence") or "")[:240],
                "analysis_method": str(rec.get("discovery_method") or ""),
                "candidate_flag": str(rec.get("value") or ""),
                "confidence": float(rec.get("confidence") or 0.0),
                "validation_result": (
                    "VERIFIED" if str(rec.get("validation_status", "")).upper() == "VALID"
                    else str(rec.get("validation_status") or "CANDIDATE").upper()
                ),
                "validation_reason": str(rec.get("validation_reason") or ""),
                "execution_duration": elapsed_tot,
            }
            for rec in all_flag_recs
        ]
        ws["elapsed_sec"] = elapsed_tot
        ws["solve_result_summary"] = {
            "node_status": solve_result.get("status"),
            "working_methods": solve_result.get("working_methods") or [],
            "counters": solve_result.get("counters") or {},
        }
        self._save_checkpoint(ws)
        return ws

    def list_workspaces(self, limit: int = 30) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        if not self.base_root.is_dir():
            return items
        for d in sorted(self.base_root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            wf = d / "workspace.json"
            if d.is_dir() and wf.is_file():
                try:
                    ws = json.loads(wf.read_text(encoding="utf-8"))
                    items.append({
                        "workspace_id": ws.get("workspace_id", d.name),
                        "challenge_id": ws.get("challenge_id", ""),
                        "title": ws.get("title", d.name),
                        "category": ws.get("category", "unknown"),
                        "status": ws.get("status", "UNKNOWN"),
                        "operating_mode": ws.get("operating_mode", "OFFLINE"),
                        "confirmed_flags_count": len(ws.get("confirmed_flags") or []),
                        "candidate_flags_count": len(ws.get("candidate_flags") or []),
                        "progress": ws.get("progress") or {},
                        "updated_at": ws.get("updated_at", ""),
                        "elapsed_sec": ws.get("elapsed_sec", 0.0),
                    })
                except Exception:
                    continue
            if len(items) >= limit:
                break
        return items

    def load_workspace(self, workspace_id: str) -> dict[str, Any] | None:
        if not workspace_id or "/" in workspace_id or ".." in workspace_id:
            return None
        wf = self.base_root / workspace_id / "workspace.json"
        if not wf.is_file():
            return None
        try:
            return json.loads(wf.read_text(encoding="utf-8"))
        except Exception:
            return None

    def get_active_workspace(self) -> dict[str, Any] | None:
        if self.active_pointer.is_file():
            try:
                wid = str((json.loads(self.active_pointer.read_text(encoding="utf-8")) or {}).get("active_workspace_id") or "")
                ws = self.load_workspace(wid)
                if ws:
                    return ws
            except Exception:
                pass
        all_ws = self.list_workspaces(limit=1)
        return self.load_workspace(all_ws[0]["workspace_id"]) if all_ws else None

    def explain_workspace(self, workspace_id: str, question: str = "") -> dict[str, Any]:
        ws = self.load_workspace(workspace_id)
        if not ws:
            return {"ok": False, "error": f"Workspace '{workspace_id}' not found."}
        cfg = load_strix_settings()
        if question.strip():
            ai_res = ask_ai_assistant(
                f"Active CTF Workspace: {ws['title']} ({ws['category']})\n"
                f"Description: {ws.get('description', '')}\n"
                f"Status: {ws.get('status')} | Confirmed flags: {len(ws.get('confirmed_flags') or [])} | Candidates: {len(ws.get('candidate_flags') or [])}\n"
                f"Evidence count: {len(ws.get('evidence_items') or [])}\n"
                f"Student question: {question.strip()}",
                settings=cfg,
            )
            if ai_res.get("ok"):
                return {"ok": True, "mode": "AI-ASSISTED", "model": ai_res.get("model"), "answer": ai_res["answer"]}
            # Graceful offline fallback with clear note
            g = ws.get("guidance") or {}
            kb_titles = [k.get("title") for k in (ws.get("knowledge_matches") or [])[:3]]
            offline_ans = (
                f"[OFFLINE MODE — AI Q&A requires a configured API key in config/api_keys.env + live Router :{cfg['router_port']}]\n"
                f"Reason: {ai_res.get('reason', 'Offline mode active')}\n\n"
                f"Deterministic Guidance for '{ws['title']}' ({ws['category']}):\n"
                f"- {g.get('summary', '')}\n"
                + (f"- Why incomplete: {g['incomplete_reason']}\n" if g.get("incomplete_reason") else "")
                + "- Progressive Hints:\n"
                + "\n".join(f"  * {h}" for h in (g.get("progressive_hints") or [])[:4])
                + (f"\n- Relevant KB Docs: {', '.join(kb_titles)}" if kb_titles else "")
            )
            return {"ok": True, "mode": "OFFLINE", "answer": offline_ans}
        g = ws.get("guidance") or {}
        return {
            "ok": True,
            "mode": ws.get("operating_mode", "OFFLINE"),
            "summary": g.get("summary", ""),
            "incomplete_reason": g.get("incomplete_reason", ""),
            "progressive_hints": g.get("progressive_hints") or [],
            "suggested_manual_commands": g.get("suggested_manual_commands") or [],
            "ai_explanation": ws.get("ai_explanation", ""),
            "knowledge_matches": ws.get("knowledge_matches") or [],
        }
