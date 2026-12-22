#!/usr/bin/env python3
"""
STRIX CTF v1.0.0 — Unified CTF Workspace, Intelligence, Task Planning, Mode & Telemetry Engine
(`ctf/workspace_engine.py`).

Unifies all STRIX CTF subsystems into one cohesive portable workstation:
  - Persistent CTF Workspaces & Session Checkpoints (`$STRIX_CTF_HOME/ctf_projects/CTF-WS-*/workspace.json` + `ctf_state.db` + `ctf_intelligence_memory.db`)
  - 10-Step Investigation Workflow & 6-State TODO DAG:
      PENDING | RUNNING | COMPLETED | BLOCKED | FAILED | VERIFIED
  - 324-Specialist Registry (13 divisions, 32 dedicated independent verifiers) & Dynamic 5–9 Specialist Team Builder (`UnifiedCTFBrain`)
  - 120-Pattern Classifier, 15 Tactics, 1,050 TTPs, 1,050 Techniques, 2,040 Skills, 1,020 Methodologies, 56 Playbooks, 36 Protocol/Format Refs
  - Dual-DB Read-Only Knowledge Base (`strix_kb.db` + `strix_ctf_expanded_kb.db`, 33,755 FTS5 docs) & 3,614-node `UnifiedIntelligenceGraph`
  - 1,050-Repo GitHub Intelligence Engine, 18 `LLMSpecialistReasoner` capabilities & 11-Metric `ContinuousCapabilityEvaluator`
  - 14 LLM Provider Adapters & Operating Profile Router (`FAST` | `BALANCED` | `DEEP` | `COMPETITION` | `LEARNING`)
  - Independent Verification Authority (108 strategies, anti-self-approval, canonical verdicts)
  - 315-Tool Intelligence Catalog (5 packs, 13 baseline + 6 extended parsers) & 56 MCP tool definitions across 33/33 domains
  - Dedicated isolated ports `9192` (Router) / `9195` (Dashboard) / `9196` (Visual Brain)
"""
from __future__ import annotations

import datetime
import hashlib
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

from strix_paths import (
    APP_NAME,
    APP_VERSION,
    DEFAULT_BRAIN_PORT,
    DEFAULT_DASHBOARD_PORT,
    DEFAULT_ROUTER_PORT,
    get_port,
    get_strix_home,
    is_placeholder_secret,
)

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

OPERATING_PROFILES: tuple[str, ...] = (
    "FAST",
    "BALANCED",
    "DEEP",
    "COMPETITION",
    "LEARNING",
)

_PROFILE_TO_OPERATING: dict[str, str] = {
    "quick": "FAST",
    "fast": "FAST",
    "standard": "BALANCED",
    "balanced": "BALANCED",
    "deep": "DEEP",
    "competition": "COMPETITION",
    "learning": "LEARNING",
}

_OPERATING_TO_INVESTIGATION: dict[str, str] = {
    "FAST": "quick",
    "BALANCED": "standard",
    "DEEP": "deep",
    "COMPETITION": "deep",
    "LEARNING": "standard",
}


def resolve_operating_profile(raw_profile: str | None = None, *, fallback: str = "BALANCED") -> tuple[str, str]:
    """Return canonical ``(OPERATING_PROFILE, investigation_profile)`` pair."""
    key = str(raw_profile or "").strip().lower()
    op = _PROFILE_TO_OPERATING.get(key)
    if op is None:
        fb_key = str(fallback or "BALANCED").strip().lower()
        op = _PROFILE_TO_OPERATING.get(fb_key, "BALANCED")
    return op, _OPERATING_TO_INVESTIGATION[op]


# Lazy read-only module singletons (zero stray writes outside explicit base_root)
_SINGLETONS: dict[str, Any] = {}


def _get_specialist_registry() -> Any:
    if "registry" not in _SINGLETONS:
        from intelligence.specialist_registry_236 import build_default_registry
        _SINGLETONS["registry"] = build_default_registry()
    return _SINGLETONS["registry"]


def _get_classifier() -> Any:
    if "classifier" not in _SINGLETONS:
        from intelligence.classification_engine import ChallengeClassificationEngine
        _SINGLETONS["classifier"] = ChallengeClassificationEngine()
    return _SINGLETONS["classifier"]


def _get_retriever(kb_db_path: Path | None = None) -> Any:
    key = f"retriever:{str(kb_db_path) if kb_db_path else 'default'}"
    if key not in _SINGLETONS:
        from intelligence.knowledge_retrieval import CTFKnowledgeRetriever
        _SINGLETONS[key] = CTFKnowledgeRetriever(kb_db_path=kb_db_path)
    return _SINGLETONS[key]


def _get_iva() -> Any:
    if "iva" not in _SINGLETONS:
        from intelligence.verification_authority import IndependentVerificationAuthority
        _SINGLETONS["iva"] = IndependentVerificationAuthority(default_verifier_id="ORC-010")
    return _SINGLETONS["iva"]


def _get_unified_brain() -> Any:
    if "brain" not in _SINGLETONS:
        from intelligence.unified_ctf_brain import UnifiedCTFBrain
        _SINGLETONS["brain"] = UnifiedCTFBrain(registry=_get_specialist_registry())
    return _SINGLETONS["brain"]


def _get_unified_graph() -> Any:
    if "unified_graph" not in _SINGLETONS:
        from intelligence.unified_intelligence_graph import UnifiedIntelligenceGraph
        _SINGLETONS["unified_graph"] = UnifiedIntelligenceGraph()
    return _SINGLETONS["unified_graph"]


def _read_kb_doc_counts_ro() -> tuple[int, int]:
    """Return ``(primary_docs, expanded_docs)`` read-only from `$STRIX_HOME/knowledge-base`."""
    import sqlite3 as _sq
    kb_dir = _strix_home() / "knowledge-base"
    counts: list[int] = []
    for fname in ("strix_kb.db", "strix_ctf_expanded_kb.db"):
        p = kb_dir / fname
        cnt = 0
        if p.is_file():
            try:
                con = _sq.connect(f"file:{p}?mode=ro", uri=True)
                try:
                    cnt = int(con.execute("SELECT COUNT(*) FROM docs").fetchone()[0])
                finally:
                    con.close()
            except Exception:
                cnt = 0
        counts.append(cnt)
    return counts[0], counts[1]


def get_intelligence_overview() -> dict[str, Any]:
    """Return live counts across STRIX CTF v1.0.0 intelligence subsystems (read-only)."""
    out: dict[str, Any] = {
        "app_name": APP_NAME,
        "version": APP_VERSION,
        "specialists_registered": 0,
        "divisions_count": 0,
        "verifiers_count": 0,
        "dedicated_verifiers_count": 0,
        "tactics_count": 0,
        "ttps_count": 0,
        "techniques_count": 0,
        "skills_count": 0,
        "methodologies_count": 0,
        "playbooks_count": 0,
        "patterns_count": 0,
        "protocol_refs_count": 0,
        "tools_cataloged": 0,
        "tool_packs_count": 0,
        "parsers_count": 0,
        "extended_parsers_count": 0,
        "github_repos_indexed": 0,
        "github_repos_installed": 0,
        "github_repos_integrated": 0,
        "github_repos_tested": 0,
        "expanded_kb_documents": 0,
        "curated_knowledge_records": 0,
        "reasoning_capabilities_count": 0,
        "evaluator_metrics_count": 0,
        "unified_graph_nodes": 0,
        "providers_count": 0,
        "verification_strategies_count": 0,
        "mcp_tools_count": 0,
        "intelligence_modules_count": 0,
    }
    try:
        reg_stats = _get_specialist_registry().stats()
        out["specialists_registered"] = int(reg_stats.get("total_specialists", 0))
        out["divisions_count"] = int(reg_stats.get("division_count", 0))
        out["verifiers_count"] = int(reg_stats.get("verifier_count", 0))
        out["dedicated_verifiers_count"] = int(reg_stats.get("dedicated_verifier_division_count", 0))
    except Exception:
        pass
    try:
        from intelligence.ttp_taxonomy import taxonomy_stats
        tx = taxonomy_stats()
        out["tactics_count"] = int(tx.get("total_tactics", 0))
        out["ttps_count"] = int(tx.get("total_ttps", 0))
        out["techniques_count"] = int(tx.get("total_techniques", 0))
    except Exception:
        pass
    try:
        from intelligence.skills_catalog import catalog_stats
        out["skills_count"] = int(catalog_stats().get("total_skills", 0))
    except Exception:
        pass
    try:
        from intelligence.methodology_engine import engine_stats
        ms = engine_stats()
        out["methodologies_count"] = int(ms.get("total_methodologies", 0))
        out["playbooks_count"] = int(ms.get("total_playbooks", 0))
    except Exception:
        pass
    try:
        from intelligence.classification_engine import CLASSIFICATION_PATTERNS
        out["patterns_count"] = len(CLASSIFICATION_PATTERNS)
    except Exception:
        pass
    try:
        from intelligence.protocol_format_refs import PROTOCOL_FORMAT_REFS
        out["protocol_refs_count"] = len(PROTOCOL_FORMAT_REFS)
    except Exception:
        pass
    try:
        from intelligence import tool_intelligence as _ti
        ts = _ti.tool_stats()
        out["tools_cataloged"] = int(ts.get("total_tools", 0))
        out["tool_packs_count"] = len(_ti.TOOL_PACKS)
        out["parsers_count"] = len(_ti.SUPPORTED_PARSERS)
        out["extended_parsers_count"] = len(getattr(_ti, "EXTENDED_PARSERS", ()) or ())
    except Exception:
        pass
    try:
        from intelligence.github_repo_intelligence import repo_stats
        rs = repo_stats()
        out["github_repos_indexed"] = int(rs.get("indexed_count", 0))
        out["github_repos_installed"] = int(rs.get("installed_count", 0))
        out["github_repos_integrated"] = int(rs.get("integrated_count", 0))
        out["github_repos_tested"] = int(rs.get("independently_tested_count", 0))
    except Exception:
        pass
    try:
        p_cnt, e_cnt = _read_kb_doc_counts_ro()
        out["expanded_kb_documents"] = e_cnt
        out["curated_knowledge_records"] = p_cnt + e_cnt
    except Exception:
        pass
    try:
        from intelligence.llm_reasoner import REASONING_CAPABILITIES
        out["reasoning_capabilities_count"] = len(REASONING_CAPABILITIES)
    except Exception:
        pass
    try:
        from intelligence.capability_evaluator import EVALUATOR_METRICS
        out["evaluator_metrics_count"] = len(EVALUATOR_METRICS)
    except Exception:
        pass
    try:
        gs = _get_unified_graph().graph_stats()
        out["unified_graph_nodes"] = int(gs.get("node_count", 0))
    except Exception:
        pass
    try:
        from intelligence.llm_providers import ProviderRegistry
        out["providers_count"] = len(ProviderRegistry(env={}).list_providers())
    except Exception:
        pass
    try:
        out["verification_strategies_count"] = len(_get_iva().list_strategies())
    except Exception:
        pass
    try:
        import mcp_ctf_server
        out["mcp_tools_count"] = len(getattr(mcp_ctf_server, "TOOLS", ()) or ())
    except Exception:
        pass
    try:
        intel_dir = Path(__file__).resolve().parent.parent / "intelligence"
        out["intelligence_modules_count"] = sum(
            1 for p in intel_dir.glob("*.py") if not p.name.startswith("_") and p.name != "contracts.py"
        )
    except Exception:
        pass
    return out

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
    "app_name": APP_NAME,
    "version": APP_VERSION,
    "operating_profile": "auto",  # auto | offline | ai (AI routing connectivity mode)
    "ai_operating_profile": "BALANCED",  # FAST | BALANCED | DEEP | COMPETITION | LEARNING
    "learning_mode": "guided",  # guided | practice | analysis
    "investigation_profile": "standard",  # quick | standard | deep (alias for FAST/BALANCED/DEEP)
    "preferred_model": "auto",
    "default_flag_prefix": "",
    "router_port": DEFAULT_ROUTER_PORT,
    "dashboard_port": DEFAULT_DASHBOARD_PORT,
    "visual_brain_port": DEFAULT_BRAIN_PORT,
    "budget_max_time_sec": 60.0,
    "budget_max_tool_calls": 36,
    "budget_max_http_requests": 80,
    "budget_max_rounds": 4,
    "auto_export_writeup": True,
}


def load_strix_settings() -> dict[str, Any]:
    cfg = dict(DEFAULT_SETTINGS)
    # Resolve default ports honoring STRIX_CTF_*_PORT, then STRIX_*_PORT, else 9192/9195/9196
    cfg["router_port"] = get_port("router")
    cfg["dashboard_port"] = get_port("dashboard")
    cfg["visual_brain_port"] = get_port("visual_brain")
    env_op = os.environ.get("STRIX_CTF_OPERATING_PROFILE", "").strip()
    if env_op:
        op_name, inv_name = resolve_operating_profile(env_op)
        cfg["ai_operating_profile"] = op_name
        cfg["investigation_profile"] = inv_name
    sp = _settings_path()
    if sp.is_file():
        try:
            saved = json.loads(sp.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                cfg.update(saved)
        except Exception:
            pass
    # Keep live env port override highest priority for isolated multi-port runs
    for cfg_k, svc in (
        ("router_port", "router"),
        ("dashboard_port", "dashboard"),
        ("visual_brain_port", "visual_brain"),
    ):
        if any(os.environ.get(ek, "").strip().isdigit() for ek in (
            f"STRIX_CTF_{'BRAIN' if svc == 'visual_brain' else svc.upper()}_PORT",
            f"STRIX_{'BRAIN' if svc == 'visual_brain' else svc.upper()}_PORT",
        )):
            cfg[cfg_k] = get_port(svc)
    if env_op:
        op_name, inv_name = resolve_operating_profile(env_op)
        cfg["ai_operating_profile"] = op_name
        cfg["investigation_profile"] = inv_name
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
    """Return configured non-placeholder LLM provider env vars across all 14 canonical + compat providers."""
    providers = (
        "NVIDIA_API_KEY",
        "OPENROUTER_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "DEEPSEEK_API_KEY",
        "GROQ_API_KEY",
        "MISTRAL_API_KEY",
        "CEREBRAS_API_KEY",
        "TOGETHER_API_KEY",
        "FIREWORKS_API_KEY",
        "HF_TOKEN",
        "CUSTOM_OPENAI_API_KEY",
        # Compatibility provider keys
        "OPENCODE_API_KEY",
        "ORCAROUTER_API_KEY",
        "SAMBANOVA_API_KEY",
        "GITHUB_TOKEN",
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


def detect_operating_mode(settings: dict[str, Any] | None = None, *, target_url: str = "") -> dict[str, Any]:
    """Determine active LLM routing state separately from HTTP target reachability mode."""
    cfg = settings or load_strix_settings()
    pref = str(cfg.get("operating_profile", "auto")).lower()
    keys = _configured_api_providers()
    r_port = int(cfg.get("router_port", DEFAULT_ROUTER_PORT))
    d_port = int(cfg.get("dashboard_port", DEFAULT_DASHBOARD_PORT))
    b_port = int(cfg.get("visual_brain_port", DEFAULT_BRAIN_PORT))
    router = query_router_status(r_port)
    has_url = bool(str(target_url or "").strip())
    target_mode = "AUTHORIZED_URL_TARGET" if has_url else "LOCAL_ARTIFACT_ONLY"

    ai_available = bool(keys and router["reachable"] and (router["total_models"] > 0 or router["ready_models"]))
    if pref == "offline":
        active_mode = "OFFLINE"
        llm_mode = "DETERMINISTIC_LOCAL"
        reason = "User selected deterministic local LLM mode in settings."
    elif pref == "ai":
        if ai_available:
            active_mode = "AI-ASSISTED"
            llm_mode = "AI_ROUTER_ONLINE"
            reason = f"AI Router reachable on :{router['port']} with {len(keys)} provider key(s)."
        else:
            active_mode = "OFFLINE"
            llm_mode = "DETERMINISTIC_LOCAL"
            reason = "AI-ASSISTED requested, but automatic fallback to deterministic local mode engaged (no live router/API key ready)."
    else:
        if ai_available:
            active_mode = "AI-ASSISTED"
            llm_mode = "AI_ROUTER_ONLINE"
            reason = f"Auto-detected live AI Router on :{router['port']} with {len(keys)} configured provider key(s)."
        else:
            active_mode = "OFFLINE"
            llm_mode = "DETERMINISTIC_LOCAL"
            if not keys:
                reason = "No LLM API keys configured (config/api_keys.env uses placeholders) — LLM routing in DETERMINISTIC_LOCAL mode."
            else:
                reason = f"API key(s) configured ({len(keys)}), but AI Router on :{router['port']} is not running — run `./start_strix_ctf.sh` to enable AI-ASSISTED mode."
    if has_url and llm_mode == "DETERMINISTIC_LOCAL":
        reason += " (Note: target URL network mode is AUTHORIZED_URL_TARGET — independent of LLM routing availability.)"

    try:
        intel = get_intelligence_overview()
    except Exception:
        intel = {}
    repos_total = (
        int(intel.get("github_repos_indexed", 0))
        + int(intel.get("github_repos_installed", 0))
        + int(intel.get("github_repos_integrated", 0))
        + int(intel.get("github_repos_tested", 0))
    )
    return {
        "mode": active_mode,
        "llm_mode": llm_mode,
        "target_mode": target_mode,
        "profile_preference": pref,
        "reason": reason,
        "configured_providers": keys,
        "router": router,
        "preferred_model": cfg.get("preferred_model", "auto"),
        "available_offline_capabilities": [
            f"Guided CTF Workspace & 10-step investigation workflow ({intel.get('specialists_registered', 0)} specialists, {intel.get('dedicated_verifiers_count', 0)} dedicated verifiers, 5-9 dynamic team)",
            f"{intel.get('patterns_count', 0)}-pattern classifier, {intel.get('tactics_count', 0)} tactics, {intel.get('ttps_count', 0):,} TTPs, {intel.get('techniques_count', 0):,} techniques, {intel.get('skills_count', 0):,} skills, {intel.get('methodologies_count', 0):,} methodologies, {intel.get('playbooks_count', 0)} playbooks, {intel.get('protocol_refs_count', 0)} format refs",
            f"Built-in deterministic CTF solvers + {intel.get('tools_cataloged', 0)} cataloged tools ({intel.get('tool_packs_count', 0)} packs, {intel.get('parsers_count', 0)}+{intel.get('extended_parsers_count', 0)} parsers) & {intel.get('mcp_tools_count', 0)} MCP tools",
            f"{intel.get('curated_knowledge_records', 0):,}-document read-only dual-DB Knowledge Base (strix_kb.db + strix_ctf_expanded_kb.db) & {intel.get('unified_graph_nodes', 0):,}-node UnifiedIntelligenceGraph",
            f"GitHub Repo Intelligence ({repos_total:,} tracked: {intel.get('github_repos_tested', 0)} tested, {intel.get('github_repos_integrated', 0)} integrated, {intel.get('github_repos_installed', 0)} installed, {intel.get('github_repos_indexed', 0)} indexed)",
            f"Independent Verification Authority ({intel.get('verification_strategies_count', 0)} strategies, anti-self-approval, blind SHA-256 verification)",
            f"11-table SQLite WAL persistent memory, {intel.get('reasoning_capabilities_count', 0)} reasoning capabilities & {intel.get('evaluator_metrics_count', 0)} evaluation metrics",
            f"Aligned Markdown, HTML & JSON writeups + Live Dashboard (:{d_port}) & Visual Brain (:{b_port}/brain)",
        ],
        "ai_assisted_only_capabilities": [
            "Natural-language LLM challenge explanation & custom hint dialogue (`explain` / `ask`)",
            f"Multi-provider AI routing across {intel.get('providers_count', 14)} adapters & 5 operating profiles via local Router (:{r_port})",
        ],
    }


def ask_ai_assistant(prompt: str, *, system_prompt: str = "", settings: dict[str, Any] | None = None) -> dict[str, Any]:
    """Call local STRIX CTF AI Router (:9192 default) if in AI-ASSISTED mode; recover gracefully on errors."""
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
    port = int(cfg.get("router_port", DEFAULT_ROUTER_PORT))
    model = str(cfg.get("preferred_model") or "strix-auto")
    if model == "auto":
        model = "strix-auto"
    payload = json.dumps({
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": system_prompt or (
                    f"You are {APP_NAME} v{APP_VERSION} Educational CTF Mentor. Explain security concepts, "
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
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=2.0) as r:
                return 200 <= r.status < 400
        except Exception:
            return False

    kb_docs, exp_kb_docs = _read_kb_doc_counts_ro()

    mcp_servers = [
        {"name": "strix-ctf", "file": "mcp_ctf_server.py", "available": (strix_home / "mcp_ctf_server.py").is_file()},
        {"name": "strix-kb", "file": "mcp_kb_server.py", "available": (strix_home / "mcp_kb_server.py").is_file()},
        {"name": "strix-tool-intel", "file": "mcp_tool_intel_server.py", "available": (strix_home / "mcp_tool_intel_server.py").is_file()},
        {"name": "strix-live-intel", "file": "mcp_live_intel_server.py", "available": (strix_home / "mcp_live_intel_server.py").is_file()},
    ]
    tool_inv = (CTFToolSelector().discover_tools() or {}).get("summary") or {}
    intel = get_intelligence_overview()
    mode_info = detect_operating_mode(cfg)
    r_port = int(cfg["router_port"])
    d_port = int(cfg["dashboard_port"])
    b_port = int(cfg["visual_brain_port"])

    return {
        "timestamp": _utc_now(),
        "app_name": APP_NAME,
        "version": APP_VERSION,
        "strix_home": str(strix_home),
        "operating_mode": mode_info,
        "operating_profiles": list(OPERATING_PROFILES),
        "default_operating_profile": resolve_operating_profile(
            cfg.get("ai_operating_profile") or cfg.get("investigation_profile")
        )[0],
        "ports": {
            "router": r_port,
            "dashboard": d_port,
            "visual_brain": b_port,
        },
        "specialists_registered": intel["specialists_registered"],
        "skills_count": intel["skills_count"],
        "methodologies_count": intel["methodologies_count"],
        "playbooks_count": intel["playbooks_count"],
        "patterns_count": intel["patterns_count"],
        "protocol_refs_count": intel["protocol_refs_count"],
        "tools_cataloged": intel["tools_cataloged"],
        "providers_count": intel["providers_count"],
        "mcp_tools_count": intel["mcp_tools_count"],
        "verification_strategies_count": intel["verification_strategies_count"],
        "intelligence": intel,
        "services": {
            "router": {"port": r_port, "url": f"http://127.0.0.1:{r_port}/status", "healthy": mode_info["router"]["reachable"]},
            "dashboard": {"port": d_port, "url": f"http://127.0.0.1:{d_port}/", "healthy": _http_ok(d_port, "/health")},
            "visual_brain": {"port": b_port, "url": f"http://127.0.0.1:{b_port}/brain", "healthy": _http_ok(b_port, "/health")},
        },
        "knowledge_base": {
            "path": str(strix_home / "knowledge-base" / "strix_kb.db"),
            "documents": kb_docs,
            "expanded_path": str(strix_home / "knowledge-base" / "strix_ctf_expanded_kb.db"),
            "expanded_documents": exp_kb_docs,
            "total_documents": kb_docs + exp_kb_docs,
            "ready": (kb_docs + exp_kb_docs) > 0,
        },
        "mcp_servers": mcp_servers,
        "tools": {
            "installed_count": len(tool_inv.get("installed_names") or []),
            "total_cataloged": int(tool_inv.get("total_intelligence_catalog") or intel["tools_cataloged"] or tool_inv.get("total_cataloged") or 0),
            "host_probed_count": int(tool_inv.get("total_cataloged") or 0),
            "installed_names": tool_inv.get("installed_names") or [],
            "missing_names": tool_inv.get("missing_names") or [],
            "installed_by_pack": tool_inv.get("installed_by_pack") or {},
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


def _query_unified_kb(
    category: str,
    indicators: list[str],
    description: str,
    limit: int = 5,
    *,
    base_root: Path | None = None,
) -> list[dict[str, Any]]:
    kb_path = _strix_home() / "knowledge-base" / "strix_kb.db"
    cache_key = (category, tuple(sorted(set(indicators))[:6]), description[:100], int(limit))
    if kb_path.is_file() and base_root is None:
        cached = _KB_QUERY_CACHE.get(cache_key)
        if cached is not None:
            return [dict(item) for item in cached]

    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    # 1. Dynamic read-only query into the 9,425-doc strix_kb.db
    try:
        if kb_path.is_file():
            retriever = _get_retriever(kb_path)
            q_parts = [_CATEGORY_KB_QUERIES.get(category, category.replace("_", " "))]
            if indicators:
                q_parts.extend(indicators[:4])
            if description:
                q_parts.append(description[:120])
            for row in retriever.query_kb_readonly(" ".join(q_parts), limit=limit):
                pl = row.get("payload") or {}
                key = str(pl.get("doc_key") or row.get("doc_id") or row.get("title") or "")
                if key and key not in seen:
                    seen.add(key)
                    hits.append({
                        "source": "strix_kb.db",
                        "title": str(row.get("title") or "")[:120],
                        "repo": str(pl.get("source_repo") or ""),
                        "domain": str(pl.get("domain") or row.get("category") or ""),
                        "external_id": str(pl.get("external_id") or ""),
                        "snippet": str(pl.get("snippet") or "")[:220],
                    })
    except Exception:
        pass
    # Fallback to legacy knowledge_base helper if needed
    if not hits:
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
    # 2. Cross-challenge sanitized CTF Knowledge Engine lessons (scoped to base_root)
    try:
        ke = CTFKnowledgeEngine(base_root=base_root) if base_root is not None else CTFKnowledgeEngine()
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
    if base_root is None:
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
            f"Automated bounded {APP_NAME} v{APP_VERSION} strategies for '{category}' completed without matching the configured flag format. "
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
    """Orchestrates unified, persistent, checkpointed STRIX CTF v1.0.0 Workspaces."""

    def __init__(self, *, base_root: Path | None = None) -> None:
        self.base_root = Path(base_root) if base_root is not None else _workspaces_root()
        self.base_root.mkdir(parents=True, exist_ok=True)
        self.active_pointer = self.base_root / "active_workspace.json"
        self.intelligence_db_path = self.base_root / "ctf_intelligence_memory.db"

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
        operating_profile: str = "",
        difficulty_hint: str = "",
        multi_stage_expected: bool = False,
        authorized: bool = True,
        ai_assist: bool | None = None,
        progress_cb: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Execute the full 10-step integrated CTF Workspace investigation with live checkpoints."""
        t0 = time.monotonic()
        cfg = load_strix_settings()
        eff_learning_mode = str(learning_mode or cfg.get("learning_mode") or "guided").lower()
        if eff_learning_mode not in ("guided", "practice", "analysis"):
            eff_learning_mode = "guided"
        raw_profile = operating_profile or investigation_profile or cfg.get("ai_operating_profile") or cfg.get("investigation_profile") or "BALANCED"
        eff_operating_profile, eff_profile = resolve_operating_profile(raw_profile)
        if eff_operating_profile == "LEARNING" and not learning_mode:
            eff_learning_mode = "guided"
        prof_cfg = {
            "quick": {"max_time_sec": 25.0, "max_tool_calls": 14, "max_http_requests": 30, "max_hypotheses": 6, "max_rounds": 2},
            "standard": {"max_time_sec": 60.0, "max_tool_calls": 30, "max_http_requests": 80, "max_hypotheses": 12, "max_rounds": 4},
            "deep": {"max_time_sec": 120.0, "max_tool_calls": 48, "max_http_requests": 140, "max_hypotheses": 20, "max_rounds": 6},
        }[eff_profile]
        mode_info = detect_operating_mode(cfg)
        eff_ai_assist = bool(ai_assist) if ai_assist is not None else (mode_info["mode"] == "AI-ASSISTED")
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
                "description": f"Query cached dual-DB FTS5 KB (strix_kb.db + strix_ctf_expanded_kb.db) & lessons under '{eff_profile}' profile.",
                "specialist_id": "CTF-00",
                "state": "PENDING",
                "depends_on": ["T02"],
                "analysis_method": "kb_and_tool_selection",
                "tool_explanation": "Searches dual-DB offline security docs and matches available Kali/pure-Python analysis tools.",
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
            "operating_profile": eff_operating_profile,
            "primary_specialist_id": "CTF-00",
            "assigned_specialists": ["CTF-00"],
            "specialist_team": {},
            "model_decision": {},
            "skills_recommended": [],
            "methodologies_matched": [],
            "playbooks_matched": [],
            "protocol_refs_matched": [],
            "pattern_matches": [],
            "reasoning_trace": {},
            "verification_assessments": [],
            "intelligence_summary": {},
            "operating_mode": mode_info["mode"],
            "operating_mode_reason": mode_info["reason"],
            "ai_assist_enabled": eff_ai_assist,
            "llm_reasoning_telemetry": {},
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
            ai_assist=eff_ai_assist,
            ai_profile=eff_operating_profile,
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
                max_time_sec=float(prof_cfg["max_time_sec"]),
                max_tool_calls=max(int(cfg.get("budget_max_tool_calls", 0)), int(prof_cfg["max_tool_calls"])),
                max_http_requests=int(prof_cfg["max_http_requests"]),
                max_hypotheses=int(prof_cfg["max_hypotheses"]),
                max_rounds=int(prof_cfg["max_rounds"]),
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

        # Step 3: Dynamic Knowledge Base, 240-Specialist Brain, Classifier, Skills, Playbooks & Model Router
        todos[2]["state"] = "RUNNING"
        todos[2]["started_at"] = _utc_now()
        _emit(todos[2])

        kb_matches = _query_unified_kb(cat, indicators, ws["description"], limit=5, base_root=self.base_root)
        avail_tools = tool_sel.select_tools_for_category(cat)
        ws["knowledge_matches"] = kb_matches

        # Enrich with Wave-1 intelligence subsystems (read-only / isolated; zero stray writes)
        clf_extra: dict[str, Any] = {}
        try:
            clf_extra = _get_classifier().classify(
                title=ws["title"],
                description=ws["description"],
                artifacts=resolved_artifacts,
                target_url=ws["target_url"],
            )
            ws["pattern_matches"] = list(clf_extra.get("matched_patterns") or [])[:8]
            if not ws["weakness_domains"] and clf_extra.get("secondary_categories"):
                ws["weakness_domains"] = [clf_extra.get("primary_category", cat), *clf_extra.get("secondary_categories", [])][:5]
        except Exception:
            pass

        try:
            kb_path = _strix_home() / "knowledge-base" / "strix_kb.db"
            retriever = _get_retriever(kb_path if kb_path.is_file() else None)
            rec = retriever.recommend_for_challenge(
                title=ws["title"],
                description=ws["description"],
                artifacts=resolved_artifacts,
                target_url=ws["target_url"],
                limit=6,
            )
            ws["skills_recommended"] = [
                {
                    "skill_id": str((s.get("payload") or {}).get("skill_id") or s.get("doc_id") or ""),
                    "title": str(s.get("title") or ""),
                    "category": str(s.get("category") or ""),
                    "difficulty": str((s.get("payload") or {}).get("difficulty") or ""),
                    "score": round(float(s.get("score") or 0.0), 4),
                }
                for s in (rec.get("skills") or [])[:6]
            ]
            ws["methodologies_matched"] = [
                {
                    "methodology_id": str((m.get("payload") or {}).get("methodology_id") or m.get("doc_id") or ""),
                    "title": str(m.get("title") or ""),
                    "category": str(m.get("category") or ""),
                    "score": round(float(m.get("score") or 0.0), 4),
                }
                for m in (rec.get("methodologies") or [])[:4]
            ]
            ws["playbooks_matched"] = [
                {
                    "playbook_id": str((p.get("payload") or {}).get("playbook_id") or p.get("doc_id") or ""),
                    "title": str(p.get("title") or ""),
                    "category": str(p.get("category") or ""),
                    "phases": list((p.get("payload") or {}).get("phases") or [])[:6],
                }
                for p in (rec.get("playbooks") or [])[:3]
            ]
            ws["protocol_refs_matched"] = [
                {
                    "ref_id": str((r.get("payload") or {}).get("ref_id") or r.get("doc_id") or ""),
                    "name": str((r.get("payload") or {}).get("name") or r.get("title") or ""),
                    "category": str(r.get("category") or ""),
                }
                for r in (rec.get("protocol_refs") or [])[:4]
            ]
            # Merge KB hits from retriever if legacy lookup returned few
            seen_kb = {str(k.get("external_id") or k.get("title") or "") for k in ws["knowledge_matches"]}
            for r_kb in (rec.get("kb_references") or [])[:4]:
                pl = r_kb.get("payload") or {}
                k_id = str(pl.get("external_id") or r_kb.get("title") or "")
                if k_id and k_id not in seen_kb:
                    seen_kb.add(k_id)
                    ws["knowledge_matches"].append({
                        "source": "strix_kb.db",
                        "title": str(r_kb.get("title") or "")[:120],
                        "repo": str(pl.get("source_repo") or ""),
                        "domain": str(pl.get("domain") or r_kb.get("category") or ""),
                        "external_id": str(pl.get("external_id") or ""),
                        "snippet": str(pl.get("snippet") or "")[:220],
                    })
        except Exception:
            pass

        # Route model decision (strictly offline_fallback=True when OFFLINE mode is active)
        try:
            from intelligence.llm_providers import ProviderRegistry
            from intelligence.model_router import ModelRouter
            pr_env = os.environ if mode_info["mode"] == "AI-ASSISTED" else {}
            pr = ProviderRegistry(env=pr_env)
            mr = ModelRouter(pr)
            pref_model = str(cfg.get("preferred_model") or "")
            dec = mr.route_challenge(
                category=cat,
                difficulty=ws["estimated_difficulty"],
                artifact_complexity=min(1.0, 0.35 + 0.1 * len(resolved_artifacts)),
                profile=eff_operating_profile,
                preferred_model=None if pref_model in ("", "auto") else pref_model,
            )
            ws["model_decision"] = dec.to_dict()
        except Exception:
            ws["model_decision"] = {
                "provider": "offline",
                "model": "deterministic-offline",
                "tier": "offline",
                "profile": eff_operating_profile,
                "reason": "Deterministic offline routing active.",
                "offline_fallback": True,
            }

        # Dynamic 5-9 specialist team & 11-step reasoning trace via UnifiedCTFBrain
        team_dict: dict[str, Any] = {}
        trace_summary: dict[str, Any] = {}
        try:
            brain = _get_unified_brain()
            trace = brain.triage_and_plan(
                challenge_id=spec.challenge_id,
                title=ws["title"],
                description=ws["description"],
                artifacts=[Path(a).name for a in resolved_artifacts],
                category_hint=clf_extra.get("primary_category") or cat,
                operating_profile=eff_operating_profile,
                flag_regex=eff_formats[0] if eff_formats else None,
            )
            team_dict = dict(trace.get("team") or {})
            ws["specialist_team"] = team_dict
            for mem in (team_dict.get("members") or []):
                mid = str(mem.get("specialist_id") or "")
                if mid and mid not in ws["assigned_specialists"]:
                    ws["assigned_specialists"].append(mid)
            trace_summary = {
                "challenge_id": trace.get("challenge_id"),
                "primary_category": trace.get("primary_category"),
                "secondary_categories": trace.get("secondary_categories") or [],
                "category_scores": trace.get("category_scores") or {},
                "operating_profile": eff_operating_profile,
                "team_size": len(team_dict.get("members") or []),
                "verifier_id": trace.get("verifier_id") or team_dict.get("verifier_id") or "ORC-010",
                "proposer_ids": list(trace.get("proposer_ids") or []),
                "steps": list(trace.get("steps") or []),
                "hypotheses_count": len(trace.get("hypotheses") or []),
                "contradictions_count": len(trace.get("contradictions") or []),
                "injection_flags": list(trace.get("injection_flags") or []),
                "conclusion": str(trace.get("conclusion") or "")[:300],
            }
            ws["reasoning_trace"] = trace_summary
        except Exception:
            pass

        todos[2]["observations"].append(
            f"Retrieved {len(ws['knowledge_matches'])} KB & lesson refs, {len(ws['skills_recommended'])} skill(s), "
            f"{len(ws['playbooks_matched'])} playbook(s); team={len(team_dict.get('members') or [])} specialists; "
            f"profile={eff_operating_profile}; {len(avail_tools)} local tools matched for '{cat}'."
        )
        todos[2]["state"] = "COMPLETED"
        todos[2]["finished_at"] = _utc_now()
        _emit(todos[2])

        # Step 4: Plan specialist analysis TODO items from CTFStrategyPlanner
        planner = CTFStrategyPlanner()
        ke = CTFKnowledgeEngine(base_root=self.base_root)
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
        if hasattr(store, "list_evidence"):
            db_evs = store.list_evidence(spec.challenge_id)
        else:
            db_evs = []
            try:
                with store._conn() as _ev_conn:
                    _rows = _ev_conn.execute(
                        "SELECT evidence_id, challenge_id, kind, source, sha256, content_preview, file_path, created_at "
                        "FROM ctf_evidence WHERE challenge_id = ? ORDER BY created_at ASC",
                        (spec.challenge_id,),
                    ).fetchall()
                    db_evs = [dict(r) for r in _rows]
            except Exception:
                db_evs = []
        llm_tel_records: list[dict[str, Any]] = []
        ev_dir_resolved = store.evidence_dir.resolve()
        for _ev in db_evs:
            if str(_ev.get("kind") or "") != "llm_reasoning_telemetry":
                continue
            raw_tel = ""
            fp_raw = str(_ev.get("file_path") or "")
            if fp_raw:
                try:
                    fp = Path(fp_raw).resolve()
                    if fp.is_file() and str(fp).startswith(str(ev_dir_resolved)):
                        raw_tel = fp.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    raw_tel = ""
            if not raw_tel:
                raw_tel = str(_ev.get("content_preview") or "")
            try:
                parsed_tel = json.loads(raw_tel)
                if isinstance(parsed_tel, dict):
                    parsed_tel.setdefault("source", str(_ev.get("source") or ""))
                    llm_tel_records.append(parsed_tel)
            except Exception:
                continue
        if len(llm_tel_records) == 1:
            ws["llm_reasoning_telemetry"] = llm_tel_records[0]
        elif len(llm_tel_records) > 1:
            merged_tel = dict(llm_tel_records[-1])
            merged_tel["records"] = llm_tel_records
            ws["llm_reasoning_telemetry"] = merged_tel
        else:
            ws["llm_reasoning_telemetry"] = {}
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
                    t["observations"].append(f"Zero confirmed or candidate flags recovered within bounded {APP_NAME} v{APP_VERSION} strategies.")
                t["finished_at"] = _utc_now()
                _emit(t)

        # Independent Verification Authority (108 strategies, anti-self-approval, masked output)
        iva_assessments: list[dict[str, Any]] = []
        canonical_verdict = "NOT_TESTED"
        try:
            iva = _get_iva()
            proposer_id = next(
                (str(m.get("specialist_id")) for m in (ws.get("specialist_team") or {}).get("members") or []
                 if m.get("role") == "primary_specialist" and m.get("specialist_id")),
                primary_spec,
            )
            verifier_id = str((ws.get("specialist_team") or {}).get("verifier_id") or "ORC-010")
            if verifier_id == proposer_id:
                verifier_id = "ORC-010" if proposer_id != "ORC-010" else "CTF-11"
            ev_ids = [str(ev.get("evidence_id") or "") for ev in ws["evidence_items"] if ev.get("evidence_id")][:10]
            all_recs_for_iva = list(confirmed) + list(candidates) + list(rejected)
            for rec in all_recs_for_iva[:12]:
                raw_val = str(rec.get("value") or "")
                if not raw_val:
                    continue
                is_conf = rec in confirmed
                # Pass expected_flag_sha256 only when candidate actually matches oracle (or let IVA verify)
                rec_sha = hashlib.sha256(raw_val.encode("utf-8")).hexdigest()
                asm = iva.assess_candidate(
                    raw_val,
                    challenge_id=spec.challenge_id,
                    proposer_specialist_id=proposer_id,
                    verifier_specialist_id=verifier_id,
                    flag_formats=eff_formats,
                    challenge_description=ws["description"],
                    expected_flag_sha256=expected_flag_sha256.strip() if expected_flag_sha256.strip() else "",
                    title=ws["title"],
                    evidence_ids=ev_ids,
                    domain=cat,
                    allow_duplicate=True,
                )
                asm_dict = asm.to_dict()
                # Ensure rejected decoys from node never upgrade and confirmed flags from node validation oracle stay traceable
                if rec in rejected and asm_dict.get("verdict") not in ("INVALID",):
                    asm_dict["verdict"] = "INVALID"
                    asm_dict["reason"] = str(rec.get("reason") or asm_dict.get("reason") or "rejected_decoy")
                elif is_conf and asm_dict.get("verdict") == "CANDIDATE":
                    # Confirmed via node callback/endpoint/sha256
                    asm_dict["verdict"] = "VERIFIED"
                    asm_dict["checks_passed"] = list(asm_dict.get("checks_passed") or []) + ["workspace_node_oracle_confirmed"]
                asm_dict["candidate_sha256"] = asm_dict.get("candidate_sha256") or rec_sha
                iva_assessments.append(asm_dict)
            if any(a.get("verdict") == "VERIFIED" for a in iva_assessments):
                canonical_verdict = "VERIFIED"
            elif any(a.get("verdict") == "CANDIDATE" for a in iva_assessments):
                canonical_verdict = "CANDIDATE"
            elif any(a.get("verdict") == "INVALID" for a in iva_assessments):
                canonical_verdict = "INVALID"
            elif all_recs_for_iva:
                canonical_verdict = "UNRESOLVED"
            else:
                canonical_verdict = "NOT_TESTED"
        except Exception:
            canonical_verdict = "VERIFIED" if confirmed else ("CANDIDATE" if candidates else ("INVALID" if rejected else "NOT_TESTED"))
        ws["verification_assessments"] = iva_assessments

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

        # Persist sanitized telemetry & checkpoint into isolated base_root/ctf_intelligence_memory.db
        mem_tables_count = 0
        try:
            from intelligence.persistent_memory import CTFIntelligenceMemoryDB
            mem_db = CTFIntelligenceMemoryDB(self.intelligence_db_path)
            try:
                mem_tables_count = len(mem_db.list_tables())
                mem_db.upsert_challenge_metadata(
                    challenge_id=spec.challenge_id,
                    title=ws["title"],
                    competition_id=ws_id,
                    category=cat,
                    difficulty_estimate=ws["estimated_difficulty"],
                    status=canonical_verdict,
                    metadata={
                        "workspace_id": ws_id,
                        "operating_profile": eff_operating_profile,
                        "learning_mode": eff_learning_mode,
                        "offline_challenge": ws["offline_challenge"],
                    },
                )
                for ap in resolved_artifacts[:16]:
                    p = Path(ap)
                    if p.is_file():
                        try:
                            raw = p.read_bytes()
                            mem_db.record_artifact_hash(
                                challenge_id=spec.challenge_id,
                                artifact_name=p.name,
                                sha256=hashlib.sha256(raw).hexdigest(),
                                size_bytes=len(raw),
                            )
                        except OSError:
                            pass
                for asm in iva_assessments[:8]:
                    mem_db.record_verified_result(
                        challenge_id=spec.challenge_id,
                        flag_sha256=str(asm.get("candidate_sha256") or ""),
                        verdict=str(asm.get("verdict") or canonical_verdict),
                        proposer_specialist_id=str(asm.get("proposer_specialist_id") or primary_spec),
                        verifier_specialist_id=str(asm.get("verifier_specialist_id") or "ORC-010"),
                        verification_strategy=str(asm.get("verification_strategy") or ""),
                        confidence=float(asm.get("confidence") or 0.0),
                        notes=str(asm.get("reason") or "")[:240],
                    )
                mem_db.save_checkpoint(
                    scope_id=ws_id,
                    challenge_id=spec.challenge_id,
                    stage="completed",
                    status=ws["status"],
                    state={
                        "flag_status": ws["flag_status"],
                        "canonical_verdict": canonical_verdict,
                        "operating_profile": eff_operating_profile,
                        "elapsed_sec": elapsed_tot,
                    },
                )
            finally:
                mem_db.close()
        except Exception:
            pass

        intel_ov = get_intelligence_overview()
        ws["intelligence_summary"] = {
            "app_name": APP_NAME,
            "version": APP_VERSION,
            "operating_profile": eff_operating_profile,
            "ai_assist_enabled": eff_ai_assist,
            "specialists_registered": intel_ov["specialists_registered"],
            "dedicated_verifiers_count": intel_ov["dedicated_verifiers_count"],
            "team_size": len((ws.get("specialist_team") or {}).get("members") or []),
            "verifier_id": str((ws.get("specialist_team") or {}).get("verifier_id") or "ORC-010"),
            "tactics_count": intel_ov["tactics_count"],
            "ttps_count": intel_ov["ttps_count"],
            "techniques_count": intel_ov["techniques_count"],
            "skills_count": intel_ov["skills_count"],
            "methodologies_count": intel_ov["methodologies_count"],
            "playbooks_count": intel_ov["playbooks_count"],
            "patterns_count": intel_ov["patterns_count"],
            "tools_cataloged": intel_ov["tools_cataloged"],
            "extended_parsers_count": intel_ov["extended_parsers_count"],
            "github_repos_indexed": intel_ov["github_repos_indexed"],
            "github_repos_installed": intel_ov["github_repos_installed"],
            "github_repos_integrated": intel_ov["github_repos_integrated"],
            "github_repos_tested": intel_ov["github_repos_tested"],
            "expanded_kb_documents": intel_ov["expanded_kb_documents"],
            "curated_knowledge_records": intel_ov["curated_knowledge_records"],
            "reasoning_capabilities_count": intel_ov["reasoning_capabilities_count"],
            "evaluator_metrics_count": intel_ov["evaluator_metrics_count"],
            "unified_graph_nodes": intel_ov["unified_graph_nodes"],
            "providers_count": intel_ov["providers_count"],
            "verification_strategies_count": intel_ov["verification_strategies_count"],
            "mcp_tools_count": intel_ov["mcp_tools_count"],
            "matched_pattern_ids": [str(pm.get("pattern_id") or "") for pm in ws.get("pattern_matches") or [] if pm.get("pattern_id")],
            "recommended_playbook_id": str(((ws.get("playbooks_matched") or [{}])[0]).get("playbook_id") or ""),
            "canonical_verdict": canonical_verdict,
            "memory_db_path": str(self.intelligence_db_path),
            "memory_tables_count": mem_tables_count,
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
