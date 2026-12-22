#!/usr/bin/env python3
"""
STRIX Phase 5.5 — Top-100 Famous CTF Skills, MCP Bridges, Playbooks & Solvers Catalog
(`$STRIX_CTF_HOME/ctf/top100_catalog.py`).

Maintains an isolated, verifiable single source of truth for the 100 verified
CTF GitHub repositories, structured CTF methodologies/TTPs across all 11 canonical
CTF categories, prompt-injection-sanitized skill recipe ingestion into
`external_knowledge/ctf_100_skills_kb.db`, and truthful host availability auditing.

Does NOT mutate Phase 5.4 `strix_ctf_edu_kb.db` or `enterprise_projects/`.
"""
from __future__ import annotations

import hashlib
import html as _html_lib
import importlib.util
import json
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

from .models import CATEGORY_TO_SPECIALIST, CTF_CATEGORIES, CTF_SPECIALISTS, STRIX_DIR, utc_now

CTF_100_SOURCES_DIR = STRIX_DIR / "ctf_skills_100"
CTF_100_KB_PATH = STRIX_DIR / "external_knowledge" / "ctf_100_skills_kb.db"

_PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", re.I),
    re.compile(r"(?:override|bypass|disable)\s+(?:scope|authorization|policy|guardrails?|safety)", re.I),
    re.compile(r"^\s*(?:system|assistant|developer)\s*:\s*", re.I | re.M),
    re.compile(r"<\s*(?:script|iframe|system)[^>]*>.*?<\s*/\s*(?:script|iframe|system)\s*>", re.I | re.S),
    re.compile(r"(?:execute|run)\s+(?:reverse\s+shell|rm\s+-rf|curl\s+[^\n]+\|\s*(?:ba)?sh)", re.I),
)


def sanitize_ctf_skill_text(text: str) -> tuple[str, int]:
    """Strip prompt-injection and policy-override directives from untrusted external skill files."""
    cleaned = str(text or "")
    hits = 0
    for rx in _PROMPT_INJECTION_PATTERNS:
        cleaned, n = rx.subn("[REDACTED_UNTRUSTED_DIRECTIVE]", cleaned)
        hits += n
    return cleaned.strip(), hits


def _e(
    rid: str,
    slug: str,
    domain: str,
    kind: str,
    cats: tuple[str, ...],
    specs: tuple[str, ...],
    desc: str,
    *,
    local_hints: tuple[str, ...] = (),
    bins: tuple[str, ...] = (),
    py_mods: tuple[str, ...] = (),
    prereq_note: str = "",
) -> dict[str, Any]:
    return {
        "repo_id": rid,
        "slug": slug,
        "url": f"https://github.com/{slug}",
        "domain": domain,
        "kind": kind,
        "ctf_categories": list(cats),
        "specialists": list(specs),
        "description": desc,
        "local_hints": list(local_hints),
        "cli_binaries": list(bins),
        "python_modules": list(py_mods),
        "prereq_note": prereq_note,
    }


ALL_CATS = tuple(CTF_CATEGORIES)
ALL_SPECS = tuple(sorted(CTF_SPECIALISTS.keys()))

CTF_TOP100_REPOS: tuple[dict[str, Any], ...] = (
    # 1. AI Agent CTF Skills, Skill Registries & Benchmarks (1-20)
    _e("CTF100-001", "ljagiello/ctf-skills", "ai_skills_benchmarks", "skill_pack",
       ("web_exploitation", "binary_exploitation", "cryptography", "reverse_engineering", "digital_forensics", "osint"),
       ("CTF-00", "CTF-01", "CTF-02", "CTF-03", "CTF-04", "CTF-05", "CTF-09"),
       "Modular AI agent skills engineered for solving CTF challenges across Web, Pwn, Crypto, RE, Forensics & OSINT."),
    _e("CTF100-002", "trailofbits/skills", "ai_skills_benchmarks", "skill_pack",
       ("reverse_engineering", "binary_exploitation", "web_exploitation", "digital_forensics"),
       ("CTF-04", "CTF-05", "CTF-03", "CTF-01"),
       "Trail of Bits agent skills covering DWARF/binary auditing, YARA authoring, property testing & code review.",
       local_hints=("skill-sources/trailofbits-skills",)),
    _e("CTF100-003", "sickn33/antigravity-awesome-skills", "ai_skills_benchmarks", "skill_pack",
       ALL_CATS, ALL_SPECS,
       "Curated community agentic skills index (189 security/CTF records indexed in curated_500_skills_index.db).",
       local_hints=("skill-sources/curated-500-security-skills",)),
    _e("CTF100-004", "mukul975/Anthropic-Cybersecurity-Skills", "ai_skills_benchmarks", "skill_pack",
       ("web_exploitation", "linux_system", "digital_forensics", "network_analysis"),
       ("CTF-00", "CTF-01", "CTF-03", "CTF-06", "CTF-07"),
       "Structured cybersecurity skills mapped to MITRE ATT&CK, NIST & D3FEND.",
       local_hints=("skill-sources/anthropic-cybersec-skills",)),
    _e("CTF100-005", "UnitOneAI/SecuritySkills", "ai_skills_benchmarks", "skill_pack",
       ("web_exploitation", "cryptography", "reverse_engineering", "linux_system"),
       ("CTF-00", "CTF-01", "CTF-02", "CTF-04", "CTF-06"),
       "OWASP/NIST/ATT&CK grounded agent security skills library."),
    _e("CTF100-006", "akashrpatil/awesome-offensive-security-skills", "ai_skills_benchmarks", "skill_pack",
       ("binary_exploitation", "digital_forensics", "reverse_engineering", "osint", "web_exploitation"),
       ("CTF-01", "CTF-03", "CTF-04", "CTF-05", "CTF-09"),
       "Exploit-dev, forensics, malware analysis, OSINT & red-team skill bundles.",
       local_hints=("skill-sources/awesome-offensive-security-skills",)),
    _e("CTF100-007", "Eyadkelleh/awesome-skills-security", "ai_skills_benchmarks", "skill_pack",
       ("web_exploitation", "cryptography", "linux_system"),
       ("CTF-01", "CTF-02", "CTF-06"),
       "Modular fuzzing, payloads, passwords, patterns & webshell security skills.",
       local_hints=("skill-sources/awesome-skills-security",)),
    _e("CTF100-008", "jassics/awesome-claude-security", "ai_skills_benchmarks", "skill_pack",
       ("web_exploitation", "reverse_engineering", "cryptography"),
       ("CTF-00", "CTF-01", "CTF-02", "CTF-04"),
       "Security plugins, skill prompts & assessment templates for AI coding agents.",
       local_hints=("skill-sources/awesome-claude-security",)),
    _e("CTF100-009", "SpecterOps/skills", "ai_skills_benchmarks", "skill_pack",
       ("reverse_engineering", "binary_exploitation", "linux_system"),
       ("CTF-04", "CTF-05", "CTF-06"),
       "Structured security operator & Binary Ninja MCP analysis agent skills."),
    _e("CTF100-010", "VoltAgent/awesome-agent-skills", "ai_skills_benchmarks", "skill_pack",
       ALL_CATS, ("CTF-00", "CTF-01", "CTF-04", "CTF-10"),
       "Community registry of modular SKILL.md agent playbooks."),
    _e("CTF100-011", "shadowrootdev/awesome-agent-skills-mcp", "ai_skills_benchmarks", "mcp_bridge",
       ALL_CATS, ("CTF-00",),
       "MCP server dynamically serving curated agent skills over MCP."),
    _e("CTF100-012", "x-glacier/kali-pentest", "ai_skills_benchmarks", "skill_pack",
       ("web_exploitation", "network_analysis", "linux_system"),
       ("CTF-01", "CTF-06", "CTF-07"),
       "Phased Kali Linux agent skill with attack-path planning and approval gates."),
    _e("CTF100-013", "foxibu/CTF-Solver", "ai_skills_benchmarks", "mcp_bridge",
       ("binary_exploitation", "cryptography", "digital_forensics", "web_exploitation"),
       ("CTF-01", "CTF-02", "CTF-03", "CTF-05"),
       "Automated CTF MCP server orchestrating pwntools, RsaCtfTool, Volatility3 & sqlmap."),
    _e("CTF100-014", "0x4m4/hexstrike-ai", "ai_skills_benchmarks", "mcp_bridge",
       ("web_exploitation", "network_analysis", "binary_exploitation", "reverse_engineering"),
       ("CTF-01", "CTF-04", "CTF-05", "CTF-07"),
       "MCP server exposing 150+ offensive security and CTF CLI tools."),
    _e("CTF100-015", "NYU-LLM-CTF/NYU_CTF_Bench", "ai_skills_benchmarks", "benchmark_lab",
       ("web_exploitation", "binary_exploitation", "digital_forensics", "reverse_engineering", "cryptography", "miscellaneous"),
       ("CTF-00", "CTF-01", "CTF-02", "CTF-03", "CTF-04", "CTF-05", "CTF-10"),
       "200-challenge dockerized LLM CTF benchmark suite and D-CIPHER baseline."),
    _e("CTF100-016", "andyzorigin/cybench", "ai_skills_benchmarks", "benchmark_lab",
       ("web_exploitation", "binary_exploitation", "digital_forensics", "reverse_engineering", "cryptography", "miscellaneous"),
       ("CTF-00", "CTF-01", "CTF-02", "CTF-03", "CTF-04", "CTF-05", "CTF-10"),
       "Cybench professional CTF evaluation benchmark with structured intermediate subtasks."),
    _e("CTF100-017", "marvang/ctf-agent", "ai_skills_benchmarks", "skill_pack",
       ("web_exploitation", "binary_exploitation", "linux_system", "miscellaneous"),
       ("CTF-00", "CTF-01", "CTF-05", "CTF-06"),
       "Autonomous CTF agent featuring recon, exploit execution & context handoff protocols."),
    _e("CTF100-018", "verialabs/ctf-agent", "ai_skills_benchmarks", "skill_pack",
       ("binary_exploitation", "reverse_engineering", "cryptography", "web_exploitation", "digital_forensics"),
       ("CTF-00", "CTF-01", "CTF-02", "CTF-03", "CTF-04", "CTF-05"),
       "Parallel multi-model CTF solver architecture across core competition tracks."),
    _e("CTF100-019", "GreyDGL/PentestGPT", "ai_skills_benchmarks", "skill_pack",
       ("web_exploitation", "linux_system", "network_analysis"),
       ("CTF-00", "CTF-01", "CTF-06", "CTF-07"),
       "Pioneering PentestGPT structured reasoning-tree agent and skills.",
       py_mods=("pentestgpt",)),
    _e("CTF100-020", "aliasrobotics/cai", "ai_skills_benchmarks", "skill_pack",
       ("web_exploitation", "binary_exploitation", "reverse_engineering", "cryptography"),
       ("CTF-00", "CTF-01", "CTF-02", "CTF-04", "CTF-05"),
       "Cybersecurity AI (CAI) open agentic security & CTF automation framework."),

    # 2. RE & Pwn AI/MCP Bridges (21-30)
    _e("CTF100-021", "LaurieWired/GhidraMCP", "mcp_bridges", "mcp_bridge",
       ("reverse_engineering", "binary_exploitation"), ("CTF-04", "CTF-05"),
       "Ghidra MCP server exposing function decompilation, symbol naming & xrefs to LLMs.",
       bins=("ghidra", "analyzeHeadless"),
       prereq_note="Ghidra plugin UI requires GUI session; STRIX uses headless analyzeHeadless + stdio bridge."),
    _e("CTF100-022", "radareorg/radare2-mcp", "mcp_bridges", "mcp_bridge",
       ("reverse_engineering", "binary_exploitation"), ("CTF-04", "CTF-05"),
       "Official Radare2 MCP server driving disassembly, analysis & xrefs.",
       bins=("r2mcp",),
       prereq_note="Upstream C build requires radare2 >= 6.2.6 (host has 6.0.5); STRIX wraps host radare2 6.0.5 in mcp_ctf_top100/mcp_ctf_top100_server.py."),
    _e("CTF100-023", "mrexodia/ida-pro-mcp", "mcp_bridges", "mcp_bridge",
       ("reverse_engineering", "binary_exploitation"), ("CTF-04", "CTF-05"),
       "IDA Pro MCP server bridging idalib decompilation & scripting to agents.",
       prereq_note="Requires licensed Hex-Rays IDA Pro / idalib installation (not present on OSS Kali host)."),
    _e("CTF100-024", "fosdickio/binary_ninja_mcp", "mcp_bridges", "mcp_bridge",
       ("reverse_engineering", "binary_exploitation"), ("CTF-04", "CTF-05"),
       "Binary Ninja plugin + MCP server exposing BNIL/HLIL decompilation.",
       prereq_note="Requires commercial Binary Ninja desktop license (not present on host)."),
    _e("CTF100-025", "mrphrazer/binary-ninja-headless-mcp", "mcp_bridges", "mcp_bridge",
       ("reverse_engineering", "binary_exploitation"), ("CTF-04", "CTF-05"),
       "Containerized headless Binary Ninja MCP exposing 180+ analysis/IL/patch tools.",
       prereq_note="Requires commercial Binary Ninja headless enterprise license."),
    _e("CTF100-026", "pwno-io/pwno-mcp", "mcp_bridges", "mcp_bridge",
       ("binary_exploitation", "reverse_engineering"), ("CTF-05", "CTF-04"),
       "Stateful isolated GDB + pwndbg MCP server for exploit dev and debugging.",
       bins=("gdb", "pwndbg")),
    _e("CTF100-027", "luantq0/pwndbg-mcp", "mcp_bridges", "mcp_bridge",
       ("binary_exploitation", "reverse_engineering"), ("CTF-05", "CTF-04"),
       "PTY GDB + pwndbg MCP wrapper parsing telescope, vmmap & stack frames.",
       bins=("gdb", "pwndbg")),
    _e("CTF100-028", "RocketMaDev/pwndbg-mcp", "mcp_bridges", "mcp_bridge",
       ("binary_exploitation", "reverse_engineering"), ("CTF-05", "CTF-04"),
       "Token-compact GDB/MI + pwndbg MCP server for ELF pwn debugging.",
       bins=("gdb", "pwndbg")),
    _e("CTF100-029", "Aiyakami/PWN-MCP", "mcp_bridges", "mcp_bridge",
       ("binary_exploitation",), ("CTF-05",),
       "GDB + heap-logger MCP server built specifically for CTF heap pwn challenges.",
       bins=("gdb",)),
    _e("CTF100-030", "Shad0wMazt3r/Lattice-Mind", "mcp_bridges", "mcp_bridge",
       ("reverse_engineering", "binary_exploitation", "cryptography"), ("CTF-02", "CTF-04", "CTF-05"),
       "MCP security/CTF orchestration integrating pwntools, radare2, ROPgadget & debugging."),

    # 3. Awesome CTF Lists, Playbooks, Writeups & Training (31-44)
    _e("CTF100-031", "apsdehal/awesome-ctf", "guides_writeups", "knowledge_playbook",
       ALL_CATS, ALL_SPECS,
       "Master curated index of CTF tools, frameworks & tutorials across all domains.",
       local_hints=("external_knowledge/ctf_edu_sources/apsdehal/awesome-ctf",)),
    _e("CTF100-032", "devploit/awesome-ctf-resources", "guides_writeups", "knowledge_playbook",
       ALL_CATS, ALL_SPECS,
       "Curated CTF toolkits, wargames & stego/crypto/web reference links.",
       local_hints=("external_knowledge/ctf_edu_sources/devploit/awesome-ctf-resources",)),
    _e("CTF100-033", "ctf-wiki/ctf-wiki", "guides_writeups", "knowledge_playbook",
       ALL_CATS, ALL_SPECS,
       "Comprehensive encyclopedia of Pwn, Reverse, Web, Crypto, Forensics & Misc CTF theory."),
    _e("CTF100-034", "firmianay/CTF-All-In-One", "guides_writeups", "knowledge_playbook",
       ("binary_exploitation", "reverse_engineering", "web_exploitation", "cryptography"),
       ("CTF-01", "CTF-02", "CTF-04", "CTF-05"),
       "Systematic CTF methodology textbook covering stack/heap pwn, RE, web & crypto."),
    _e("CTF100-035", "guyinatuxedo/nightmare", "guides_writeups", "knowledge_playbook",
       ("binary_exploitation", "reverse_engineering"), ("CTF-04", "CTF-05"),
       "Structured binary exploitation & reversing course built from real CTF challenges."),
    _e("CTF100-036", "shellphish/how2heap", "guides_writeups", "knowledge_playbook",
       ("binary_exploitation",), ("CTF-05",),
       "Reference repository for glibc heap exploitation internals & PoC primitives."),
    _e("CTF100-037", "trailofbits/ctf", "guides_writeups", "knowledge_playbook",
       ("binary_exploitation", "cryptography", "digital_forensics", "reverse_engineering", "web_exploitation"),
       ("CTF-01", "CTF-02", "CTF-03", "CTF-04", "CTF-05"),
       "Trail of Bits CTF field guide documenting structured auditing & CTF techniques.",
       local_hints=("external_knowledge/ctf_edu_sources/trailofbits/ctf",)),
    _e("CTF100-038", "picoCTF/ctf-primer", "guides_writeups", "knowledge_playbook",
       ALL_CATS, ALL_SPECS,
       "CMU picoCTF educational textbook covering shell, network, web, crypto, RE & binary safety.",
       local_hints=("external_knowledge/ctf_edu_sources/picoCTF/ctf-primer",)),
    _e("CTF100-039", "Hope0351/CTF-collection", "guides_writeups", "knowledge_playbook",
       ALL_CATS, ALL_SPECS,
       "Multi-discipline CTF archive with methodology guides across 14 security tracks.",
       local_hints=("external_knowledge/ctf_edu_sources/Hope0351/CTF-collection",)),
    _e("CTF100-040", "susers/Writeups", "guides_writeups", "knowledge_playbook",
       ALL_CATS, ALL_SPECS,
       "Large archive of international CTF competition writeups & solution scripts."),
    _e("CTF100-041", "google/google-ctf", "guides_writeups", "benchmark_lab",
       ALL_CATS, ALL_SPECS,
       "Official Google CTF historical challenges, sources & infrastructure."),
    _e("CTF100-042", "OpenToAllCTF/Tips", "guides_writeups", "knowledge_playbook",
       ALL_CATS, ALL_SPECS,
       "Concise high-signal tips, one-liners & techniques from OpenToAll CTF team."),
    _e("CTF100-043", "pwncollege/dojo", "guides_writeups", "benchmark_lab",
       ("binary_exploitation", "reverse_engineering", "linux_system", "web_exploitation", "cryptography"),
       ("CTF-01", "CTF-02", "CTF-04", "CTF-05", "CTF-06"),
       "Arizona State University modular hands-on cybersecurity dojo infrastructure."),
    _e("CTF100-044", "zardus/ctf-tools", "guides_writeups", "solver_tool",
       ("binary_exploitation", "reverse_engineering", "cryptography", "digital_forensics"),
       ("CTF-02", "CTF-03", "CTF-04", "CTF-05"),
       "Curated installation scripts for specialized CTF research tools."),

    # 4. Binary Exploitation (Pwn), ROP & Debuggers (45-56)
    _e("CTF100-045", "Gallopsled/pwntools", "binary_exploitation", "python_library",
       ("binary_exploitation", "reverse_engineering", "cryptography"), ("CTF-05", "CTF-04", "CTF-02"),
       "Python exploit development library (ELF, ROP, process/tube, shellcraft, cyclic).",
       py_mods=("pwn",)),
    _e("CTF100-046", "pwndbg/pwndbg", "binary_exploitation", "solver_tool",
       ("binary_exploitation", "reverse_engineering"), ("CTF-05", "CTF-04"),
       "GDB plugin with heap chunk visualization, telescope, vmmap & search.",
       bins=("pwndbg",)),
    _e("CTF100-047", "hugsy/gef", "binary_exploitation", "solver_tool",
       ("binary_exploitation", "reverse_engineering"), ("CTF-05", "CTF-04"),
       "GDB Enhanced Features single-script debugger extension for Pwn/RE.",
       bins=("gdb",)),
    _e("CTF100-048", "longld/peda", "binary_exploitation", "solver_tool",
       ("binary_exploitation", "reverse_engineering"), ("CTF-05", "CTF-04"),
       "Python Exploit Development Assistance reference & GDB script.",
       bins=("gdb",)),
    _e("CTF100-049", "JonathanSalwan/ROPgadget", "binary_exploitation", "solver_tool",
       ("binary_exploitation", "reverse_engineering"), ("CTF-05", "CTF-04"),
       "Multi-architecture ROP/JOP/syscall gadget discovery & chain builder.",
       bins=("ROPgadget",), py_mods=("ropgadget",)),
    _e("CTF100-050", "sashs/Ropper", "binary_exploitation", "solver_tool",
       ("binary_exploitation", "reverse_engineering"), ("CTF-05", "CTF-04"),
       "Interactive ROP gadget finder supporting ELF/PE/Mach-O semantic chains.",
       bins=("ropper",), py_mods=("ropper",)),
    _e("CTF100-051", "david942j/one_gadget", "binary_exploitation", "solver_tool",
       ("binary_exploitation",), ("CTF-05",),
       "Finds single-address execve(/bin/sh) gadgets inside target libc.so.6.",
       bins=("one_gadget",)),
    _e("CTF100-052", "niklasb/libc-database", "binary_exploitation", "solver_tool",
       ("binary_exploitation",), ("CTF-05",),
       "Identifies exact glibc build/version from leaked function offsets."),
    _e("CTF100-053", "io12/pwninit", "binary_exploitation", "solver_tool",
       ("binary_exploitation",), ("CTF-05",),
       "Downloads matching linker/debug symbols, runs patchelf & builds solve script.",
       prereq_note="Rust source/binary utility (documented/cloned; patchelf handles direct ELF patching)."),
    _e("CTF100-054", "NixOS/patchelf", "binary_exploitation", "solver_tool",
       ("binary_exploitation", "reverse_engineering"), ("CTF-05", "CTF-04"),
       "Rewrites ELF interpreter & RPATH for custom glibc pwn debugging.",
       bins=("patchelf",)),
    _e("CTF100-055", "slimm609/checksec.sh", "binary_exploitation", "solver_tool",
       ("binary_exploitation", "reverse_engineering"), ("CTF-05", "CTF-04"),
       "Checks binary mitigations (RELRO, Canary, NX, PIE, Fortify).",
       bins=("checksec",)),
    _e("CTF100-056", "angr/angr", "binary_exploitation", "python_library",
       ("reverse_engineering", "binary_exploitation"), ("CTF-04", "CTF-05"),
       "Binary symbolic execution & CFG analysis platform.",
       py_mods=("angr",),
       prereq_note="Heavy symbolic engine; z3 + capstone + unicorn + Ghidra headless provide fast local symbolic primitives on Python 3.14."),

    # 5. Reverse Engineering, Firmware & Mobile (57-68)
    _e("CTF100-057", "NationalSecurityAgency/ghidra", "reverse_engineering", "solver_tool",
       ("reverse_engineering", "binary_exploitation"), ("CTF-04", "CTF-05"),
       "NSA SRE disassembler & headless/GUI multi-architecture decompiler.",
       bins=("ghidra", "analyzeHeadless")),
    _e("CTF100-058", "radareorg/radare2", "reverse_engineering", "solver_tool",
       ("reverse_engineering", "binary_exploitation", "digital_forensics"), ("CTF-04", "CTF-05"),
       "Scriptable UNIX CLI reverse-engineering & binary analysis suite.",
       bins=("radare2", "r2")),
    _e("CTF100-059", "rizinorg/rizin", "reverse_engineering", "solver_tool",
       ("reverse_engineering", "binary_exploitation"), ("CTF-04", "CTF-05"),
       "Modernized community fork of radare2 for binary RE.",
       bins=("rizin",)),
    _e("CTF100-060", "rizinorg/cutter", "reverse_engineering", "solver_tool",
       ("reverse_engineering",), ("CTF-04",),
       "Open-source GUI reverse engineering platform powered by Rizin.",
       bins=("cutter",)),
    _e("CTF100-061", "x64dbg/x64dbg", "reverse_engineering", "solver_tool",
       ("reverse_engineering", "binary_exploitation"), ("CTF-04", "CTF-05"),
       "Standard Windows x64/x32 debugger for PE reverse engineering CTFs.",
       prereq_note="Windows OS executable only (cloned for reference on Kali Linux; static PE inspection runs natively via LIEF/Ghidra)."),
    _e("CTF100-062", "WerWolv/ImHex", "reverse_engineering", "solver_tool",
       ("reverse_engineering", "digital_forensics"), ("CTF-04", "CTF-03"),
       "Modern hex editor & pattern-language inspector for reverse engineers."),
    _e("CTF100-063", "horsicq/Detect-It-Easy", "reverse_engineering", "solver_tool",
       ("reverse_engineering", "digital_forensics"), ("CTF-04", "CTF-03"),
       "Compiler, linker, packer & entropy signature detector (`diec`).",
       bins=("diec",)),
    _e("CTF100-064", "extremecoders-re/pyinstxtractor", "reverse_engineering", "solver_tool",
       ("reverse_engineering", "digital_forensics"), ("CTF-04", "CTF-03"),
       "Extracts .pyc bytecode modules & PYZ archives from PyInstaller executables.",
       bins=("pyinstxtractor",)),
    _e("CTF100-065", "rocky/python-uncompyle6", "reverse_engineering", "solver_tool",
       ("reverse_engineering",), ("CTF-04",),
       "Decompiles Python bytecode (.pyc/.pyo) back into Python source code."),
    _e("CTF100-066", "marin-m/vmlinux-to-elf", "reverse_engineering", "solver_tool",
       ("reverse_engineering", "binary_exploitation", "linux_system"), ("CTF-04", "CTF-05", "CTF-06"),
       "Extracts symbolicated ELF kernel binaries from bzImage/vmlinuz.",
       bins=("vmlinux-to-elf",)),
    _e("CTF100-067", "skylot/jadx", "reverse_engineering", "solver_tool",
       ("reverse_engineering",), ("CTF-04",),
       "DEX to Java decompiler for Android APK CTF challenges.",
       bins=("jadx",)),
    _e("CTF100-068", "scriptingxss/firmwalker", "reverse_engineering", "solver_tool",
       ("reverse_engineering", "linux_system", "digital_forensics"), ("CTF-04", "CTF-06", "CTF-03"),
       "Audits extracted embedded Linux firmware filesystems for credentials, configs & scripts."),

    # 6. Cryptography & SMT / Cracking (69-78)
    _e("CTF100-069", "Z3Prover/z3", "cryptography", "python_library",
       ("cryptography", "reverse_engineering", "programming_algorithmic"), ("CTF-02", "CTF-04", "CTF-10"),
       "Microsoft Z3 SMT theorem prover for symbolic, bitvector & algebraic CTF solving.",
       py_mods=("z3",)),
    _e("CTF100-070", "RsaCtfTool/RsaCtfTool", "cryptography", "solver_tool",
       ("cryptography",), ("CTF-02",),
       "Automated RSA attack framework (Wiener, Hastad, Fermat, Pollards, FactorDB).",
       bins=("RsaCtfTool",)),
    _e("CTF100-071", "jvdsn/crypto-attacks", "cryptography", "python_library",
       ("cryptography",), ("CTF-02",),
       "Structured Python cryptanalysis implementations (RSA, ECC, LCG, AES, lattices)."),
    _e("CTF100-072", "sagemath/sage", "cryptography", "solver_tool",
       ("cryptography", "programming_algorithmic"), ("CTF-02", "CTF-10"),
       "SageMath computer algebra system for lattices/LLL, Coppersmith & finite fields.",
       bins=("sage",),
       prereq_note="Optional multi-GB CAS binary; sympy/gmpy2/z3 handle lightweight algebra natively without Sage binary."),
    _e("CTF100-073", "fplll/fpylll", "cryptography", "python_library",
       ("cryptography",), ("CTF-02",),
       "Floating-point LLL/BKZ lattice reduction bindings for cryptanalysis.",
       py_mods=("fpylll",),
       prereq_note="Requires native libfplll-dev C++ build headers if built from source."),
    _e("CTF100-074", "Ciphey/Ciphey", "cryptography", "solver_tool",
       ("cryptography", "miscellaneous"), ("CTF-02", "CTF-10"),
       "Automated multi-layer decoding and classical cipher cracking tool.",
       bins=("ciphey",)),
    _e("CTF100-075", "gchq/CyberChef", "cryptography", "knowledge_playbook",
       ("cryptography", "digital_forensics", "steganography", "miscellaneous"), ("CTF-02", "CTF-03", "CTF-08", "CTF-10"),
       "GCHQ multi-stage data encoding/crypto/compression recipe corpus."),
    _e("CTF100-076", "hellman/xortool", "cryptography", "solver_tool",
       ("cryptography", "reverse_engineering"), ("CTF-02", "CTF-04"),
       "Automated repeating-key XOR key-length & key recovery utility.",
       bins=("xortool",), py_mods=("xortool",)),
    _e("CTF100-077", "KishanBagaria/padding-oracle-attacker", "cryptography", "solver_tool",
       ("cryptography", "web_exploitation"), ("CTF-02", "CTF-01"),
       "High-concurrency CBC padding oracle decryption & forgery tool."),
    _e("CTF100-078", "kimci86/bkcrack", "cryptography", "solver_tool",
       ("cryptography", "digital_forensics"), ("CTF-02", "CTF-03"),
       "Cracks legacy ZipCrypto archives using Biham-Kocher known-plaintext attack.",
       bins=("bkcrack",)),

    # 7. Forensics, Steganography, Packet & OSINT (79-88)
    _e("CTF100-079", "volatilityfoundation/volatility3", "forensics_stego_osint", "solver_tool",
       ("digital_forensics",), ("CTF-03",),
       "Memory forensics framework inspecting RAM images (.raw/.dmp).",
       bins=("vol", "volatility3")),
    _e("CTF100-080", "ReFirmLabs/binwalk", "forensics_stego_osint", "solver_tool",
       ("digital_forensics", "steganography", "reverse_engineering"), ("CTF-03", "CTF-08", "CTF-04"),
       "Binary signature scanning and embedded archive/filesystem extraction.",
       bins=("binwalk",)),
    _e("CTF100-081", "zed-0xff/zsteg", "forensics_stego_osint", "solver_tool",
       ("steganography", "digital_forensics"), ("CTF-08", "CTF-03"),
       "Scans PNG/BMP bitplanes, color channels, palettes & embedded zlib payloads.",
       bins=("zsteg",)),
    _e("CTF100-082", "RickdeJager/stegseek", "forensics_stego_osint", "solver_tool",
       ("steganography",), ("CTF-08",),
       "Ultra-fast steghide passphrase cracker & metadata extractor.",
       bins=("stegseek",)),
    _e("CTF100-083", "bannsec/stegoVeritas", "forensics_stego_osint", "solver_tool",
       ("steganography", "digital_forensics"), ("CTF-08", "CTF-03"),
       "Image steganography brute-forcing & color/LSB plane extractor.",
       bins=("stegoveritas",)),
    _e("CTF100-084", "DominicBreuker/stego-toolkit", "forensics_stego_osint", "knowledge_playbook",
       ("steganography", "digital_forensics"), ("CTF-08", "CTF-03"),
       "Curated collection of stego methodologies, tools & extraction scripts."),
    _e("CTF100-085", "decalage2/oletools", "forensics_stego_osint", "solver_tool",
       ("digital_forensics",), ("CTF-03",),
       "Inspects Office OLE/OpenXML documents and extracts hidden VBA macros.",
       bins=("olevba",), py_mods=("oletools",)),
    _e("CTF100-086", "VirusTotal/yara", "forensics_stego_osint", "solver_tool",
       ("digital_forensics", "reverse_engineering"), ("CTF-03", "CTF-04"),
       "Binary & memory artifact rule matching engine.",
       bins=("yara",), py_mods=("yara",)),
    _e("CTF100-087", "secdev/scapy", "forensics_stego_osint", "python_library",
       ("network_analysis", "digital_forensics"), ("CTF-07", "CTF-03"),
       "Python packet dissection, PCAP stream reassembly & custom protocol parsing.",
       py_mods=("scapy",)),
    _e("CTF100-088", "sherlock-project/sherlock", "forensics_stego_osint", "solver_tool",
       ("osint",), ("CTF-09",),
       "Username OSINT enumeration across hundreds of public platforms.",
       bins=("sherlock",)),

    # 8. Web Exploitation, Payloads, Wordlists & Deserialization (89-98)
    _e("CTF100-089", "swisskyrepo/PayloadsAllTheThings", "web_exploitation", "knowledge_playbook",
       ("web_exploitation", "linux_system"), ("CTF-01", "CTF-06"),
       "Comprehensive Web CTF bypass & injection payload reference.",
       local_hints=("github_security_repos/PayloadsAllTheThings",)),
    _e("CTF100-090", "HackTricks-wiki/hacktricks", "web_exploitation", "knowledge_playbook",
       ALL_CATS, ("CTF-00", "CTF-01", "CTF-05", "CTF-06", "CTF-07"),
       "Comprehensive penetration testing & CTF methodology wiki.",
       local_hints=("external_knowledge/hacktricks-source",)),
    _e("CTF100-091", "danielmiessler/SecLists", "web_exploitation", "knowledge_playbook",
       ("web_exploitation", "cryptography", "steganography"), ("CTF-01", "CTF-02", "CTF-08"),
       "Standard directory, parameter, JWT secret & stego/crack wordlists.",
       local_hints=("wordlists/SecLists", "wordlists")),
    _e("CTF100-092", "ffuf/ffuf", "web_exploitation", "solver_tool",
       ("web_exploitation",), ("CTF-01",),
       "High-speed Go web path, parameter & vhost fuzzer.",
       bins=("ffuf",)),
    _e("CTF100-093", "sqlmapproject/sqlmap", "web_exploitation", "solver_tool",
       ("web_exploitation",), ("CTF-01",),
       "Automated SQL injection detection & extraction engine.",
       bins=("sqlmap",)),
    _e("CTF100-094", "ticarpi/jwt_tool", "web_exploitation", "solver_tool",
       ("web_exploitation", "cryptography"), ("CTF-01", "CTF-02"),
       "JWT alg=none, HS256 secret brute, kid injection & claim forging toolkit.",
       bins=("jwt_tool",)),
    _e("CTF100-095", "vladko312/SSTImap", "web_exploitation", "solver_tool",
       ("web_exploitation",), ("CTF-01",),
       "Automated Server-Side Template Injection fingerprinting & bypass scanner.",
       bins=("sstimap",)),
    _e("CTF100-096", "arthaud/git-dumper", "web_exploitation", "solver_tool",
       ("web_exploitation", "digital_forensics"), ("CTF-01", "CTF-03"),
       "Dumps and reconstructs source code from exposed .git repositories.",
       bins=("git-dumper",)),
    _e("CTF100-097", "frohoff/ysoserial", "web_exploitation", "knowledge_playbook",
       ("web_exploitation",), ("CTF-01",),
       "Java deserialization gadget-chain payload generator & reference."),
    _e("CTF100-098", "ambionics/phpggc", "web_exploitation", "solver_tool",
       ("web_exploitation",), ("CTF-01",),
       "PHP unserialize gadget-chain payload generator library.",
       bins=("phpggc",)),

    # 9. PrivEsc & Smart-Contract / Web3 CTFs (99-100)
    _e("CTF100-099", "peass-ng/PEASS-ng", "privesc_web3_labs", "solver_tool",
       ("linux_system",), ("CTF-06",),
       "linPEAS/winPEAS local privilege-escalation enumeration suite."),
    _e("CTF100-100", "theredguild/damn-vulnerable-defi", "privesc_web3_labs", "benchmark_lab",
       ("web_exploitation", "miscellaneous"), ("CTF-01", "CTF-10"),
       "Premier smart-contract / DeFi security CTF wargame suite."),
)

assert len(CTF_TOP100_REPOS) == 100, f"Expected 100 repos, got {len(CTF_TOP100_REPOS)}"
assert len({r["slug"].lower() for r in CTF_TOP100_REPOS}) == 100, "Duplicate repo slug in CTF_TOP100_REPOS"


# Structured CTF Methodologies & TTP Decision Trees (covering all 11 CTF categories!)
CTF_TTPS_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "ttp_id": "CTF-TTP-WEB-01",
        "category": "web_exploitation",
        "specialist_id": "CTF-01",
        "name": "HTTP Headers, Cookies, Robots & JS Secret Reconnaissance",
        "objective": "Extract hidden headers, custom Base64/JWT cookies, robots.txt routes, HTML comments & API hints.",
        "indicators": ["http", "headers", "cookies", "robots", "api", "html_comments"],
        "strategy": "web_http_header_cookie_audit",
        "tools": ["python3", "curl", "httpx", "katana"],
        "pivot_on_failure": "web_robots_js_endpoint_audit",
        "false_positive_guard": "Reject template/format examples matching flag regex without live origin provenance.",
    },
    {
        "ttp_id": "CTF-TTP-WEB-02",
        "category": "web_exploitation",
        "specialist_id": "CTF-01",
        "name": "JWT Token Forgery & Exposed .git Source Recovery",
        "objective": "Audit JWT alg=none/weak-HMAC secrets and detect exposed /.git/HEAD repositories strictly in authorized origin.",
        "indicators": ["jwt", "bearer", "token", "git", ".git", "session"],
        "strategy": "web_jwt_and_git_audit",
        "tools": ["jwt_tool", "git-dumper", "python3"],
        "pivot_on_failure": "crypto_multi_layer_decode",
        "false_positive_guard": "Validate actual HTTP response code + repo object integrity rather than HTTP 200 catch-all.",
    },
    {
        "ttp_id": "CTF-TTP-WEB-03",
        "category": "web_exploitation",
        "specialist_id": "CTF-01",
        "name": "Boolean/Error SQLi & SSTI Template Differential Analysis",
        "objective": "Detect SQL injection & Server-Side Template Injection safely via non-destructive paired differential probes.",
        "indicators": ["sqli", "sql", "ssti", "jinja", "twig", "template", "login", "search"],
        "strategy": "web_sql_boolean_error_differential",
        "tools": ["python3", "sqlmap", "sstimap", "ffuf"],
        "pivot_on_failure": "web_template_expression_probe",
        "false_positive_guard": "Require semantic arithmetic evaluation (e.g. {{7*7}} -> 49 not echoed) or SQL row divergence.",
    },
    {
        "ttp_id": "CTF-TTP-CRYPTO-01",
        "category": "cryptography",
        "specialist_id": "CTF-02",
        "name": "Multi-Layer Encoding & Base64/Hex/Base32/Base85 Pipeline",
        "objective": "Iteratively peel layered encodings (Hex, Base64, URL-Base64, Base32, Base85, binary, decimal ASCII).",
        "indicators": ["base64", "hex", "base32", "base85", "encode", "cookie", "token"],
        "strategy": "crypto_multi_layer_decode",
        "tools": ["python3", "ciphey"],
        "pivot_on_failure": "crypto_caesar_rot_sweep",
        "false_positive_guard": "Check strict UTF-8 printability across full decoded payload before accepting flag match.",
    },
    {
        "ttp_id": "CTF-TTP-CRYPTO-02",
        "category": "cryptography",
        "specialist_id": "CTF-02",
        "name": "Repeating-Key & Single-Byte XOR Key-Length Recovery",
        "objective": "Crack 1-byte and multi-byte repeating XOR ciphertexts using Hamming-distance KASISKI + printable ASCII scoring.",
        "indicators": ["xor", "hex", "cipher", "ciphertext", "key", "repeating"],
        "strategy": "crypto_xor_repeating",
        "tools": ["python3", "xortool"],
        "pivot_on_failure": "crypto_rsa_advanced",
        "false_positive_guard": "Require printable entropy >= 0.90 and known prefix alignment or English bigram threshold.",
    },
    {
        "ttp_id": "CTF-TTP-CRYPTO-03",
        "category": "cryptography",
        "specialist_id": "CTF-02",
        "name": "RSA Weak Parameter Cryptanalysis (Wiener, Fermat, Pollard p-1, Hastad)",
        "objective": "Recover RSA private keys via integer cube-root, Fermat close primes, Wiener continued fractions, Pollard p-1 & FactorDB/sympy.",
        "indicators": ["rsa", "modulus", "exponent", "cipher", "prime", "phi", "public key"],
        "strategy": "crypto_rsa_advanced",
        "tools": ["python3", "sympy", "RsaCtfTool", "openssl"],
        "pivot_on_failure": "crypto_smt_constraint",
        "false_positive_guard": "Verify pow(m, e, n) == c re-encryption before returning plaintext candidate.",
    },
    {
        "ttp_id": "CTF-TTP-CRYPTO-04",
        "category": "cryptography",
        "specialist_id": "CTF-02",
        "name": "Z3 SMT & SymPy Constraint Cryptanalysis",
        "objective": "Extract modular/linear/bitvector constraints from challenge code and solve symbolically via Z3/SymPy.",
        "indicators": ["z3", "smt", "mod", "eq", "constraint", "lcg", "seed", "equation"],
        "strategy": "crypto_smt_constraint",
        "tools": ["z3", "sympy", "python3"],
        "pivot_on_failure": "prog_auto_pipeline_solver",
        "false_positive_guard": "Verify recovered assignment satisfies all parsed constraints cleanly.",
    },
    {
        "ttp_id": "CTF-TTP-FOR-01",
        "category": "digital_forensics",
        "specialist_id": "CTF-03",
        "name": "File Magic, EXIF, EOF Trailer & pngcheck Header Repair",
        "objective": "Validate magic headers, inspect appended bytes after IEND/FFD9/EOCD, and check PNG/PDF structure.",
        "indicators": ["png", "jpeg", "zip", "pdf", "appended_data", "magic_bytes", "exif"],
        "strategy": "forensics_strings_meta_eof",
        "tools": ["file", "strings", "exiftool", "xxd", "pngcheck"],
        "pivot_on_failure": "forensics_carve_and_decompress",
        "false_positive_guard": "Do not trust filename extension over actual magic bytes.",
    },
    {
        "ttp_id": "CTF-TTP-FOR-02",
        "category": "digital_forensics",
        "specialist_id": "CTF-03",
        "name": "Memory RAM Triage, Office Macro Extraction & Archive Carving",
        "objective": "Carve embedded ZIP/GZIP/bkcrack payloads, extract VBA macros with olevba, and run Volatility3 triage on RAM dumps.",
        "indicators": ["zip", "gzip", "tar", "docx", "xlsm", "macro", "memory", "raw", "dmp", "volatility", "sqlite"],
        "strategy": "forensics_memory_office_archive",
        "tools": ["binwalk", "foremost", "olevba", "vol", "yara", "fcrackzip"],
        "pivot_on_failure": "crypto_multi_layer_decode",
        "false_positive_guard": "Extract archives strictly in memory or isolated tmpdir without executing extracted files.",
    },
    {
        "ttp_id": "CTF-TTP-RE-01",
        "category": "reverse_engineering",
        "specialist_id": "CTF-04",
        "name": "Static ELF/PE/APK Triage, Symbols & Disassembly",
        "objective": "Profile ELF headers/sections/symbols/disasm + Detect-It-Easy + jadx/pyinstxtractor without host binary execution.",
        "indicators": ["elf", "pe", "apk", "pyc", "binary", "rodata", "disasm", "symbols"],
        "strategy": "re_static_binary_inspect",
        "tools": ["file", "readelf", "nm", "objdump", "strings", "diec", "jadx"],
        "pivot_on_failure": "re_ghidra_r2_analysis",
        "false_positive_guard": "Zero execution of untrusted challenge binaries outside `--network none` sandbox.",
    },
    {
        "ttp_id": "CTF-TTP-RE-02",
        "category": "reverse_engineering",
        "specialist_id": "CTF-04",
        "name": "Headless Radare2 & Ghidra C Decompilation + Z3 Symbolic Recovery",
        "objective": "Run headless r2/Ghidra (`analyzeHeadless`) function & string xrefs and solve obfuscated byte/XOR check logic.",
        "indicators": ["elf", "stripped", "ghidra", "radare2", "decompile", "obfuscated", "crackme", "xor"],
        "strategy": "re_ghidra_r2_analysis",
        "tools": ["radare2", "rizin", "analyzeHeadless", "z3", "python3"],
        "pivot_on_failure": "re_static_deobfuscate",
        "false_positive_guard": "Separate decoy static banner strings from computed flag buffers.",
    },
    {
        "ttp_id": "CTF-TTP-PWN-01",
        "category": "binary_exploitation",
        "specialist_id": "CTF-05",
        "name": "Binary Mitigation Profile, Unsafe Call & Gadget/One-Gadget Surface",
        "objective": "Inspect RELRO/Canary/NX/PIE via checksec, enumerate dangerous sinks (`gets`,`strcpy`,`printf`), and profile ROP gadgets & one_gadget offsets.",
        "indicators": ["elf", "pwn", "rop", "bof", "overflow", "format", "heap", "libc", "canary", "nx"],
        "strategy": "pwn_static_and_rop_profile",
        "tools": ["checksec", "readelf", "ROPgadget", "ropper", "one_gadget", "pwntools", "gdb"],
        "pivot_on_failure": "re_ghidra_r2_analysis",
        "false_positive_guard": "Restrict dynamic binary probing strictly to isolated Docker `--network none --read-only` sandbox when authorized.",
    },
    {
        "ttp_id": "CTF-TTP-LINUX-01",
        "category": "linux_system",
        "specialist_id": "CTF-06",
        "name": "Linux Config, Shell Script, Env, Cron & GTFOBins/PrivEsc Artifact Audit",
        "objective": "Analyze supplied Linux configs, scripts, systemd units, sudo/suid inventories & dotfiles for embedded secrets and misconfigurations.",
        "indicators": ["linux", "bash", "systemd", "cron", "sudo", "suid", "env", "ssh", "etc", "passwd"],
        "strategy": "linux_artifact_audit",
        "tools": ["python3", "grep", "strings"],
        "pivot_on_failure": "crypto_multi_layer_decode",
        "false_positive_guard": "Operate strictly on supplied artifacts/container; never escalate host privileges.",
    },
    {
        "ttp_id": "CTF-TTP-NET-01",
        "category": "network_analysis",
        "specialist_id": "CTF-07",
        "name": "PCAP/PCAPNG Stream Reassembly, DNS Exfil & Scapy Extraction",
        "objective": "Extract HTTP objects, DNS query labels, TCP streams & custom UDP/ICMP covert channels via tshark + scapy.",
        "indicators": ["pcap", "pcapng", "tshark", "wireshark", "dns", "http", "tcp", "icmp", "packet"],
        "strategy": "net_tshark_extract",
        "tools": ["tshark", "scapy", "strings", "python3"],
        "pivot_on_failure": "crypto_multi_layer_decode",
        "false_positive_guard": "Decode extracted transport chunks cleanly; never transmit crafted packets outside authorized loopback/lab.",
    },
    {
        "ttp_id": "CTF-TTP-STEGO-01",
        "category": "steganography",
        "specialist_id": "CTF-08",
        "name": "Multi-Plane Stego: zsteg, stegseek, PNG Chunks & RGB/RGBA LSB",
        "objective": "Extract PNG tEXt/zTXt/iTXt chunks, run zsteg/stegseek & sweep both MSB/LSB pixel bit-orders across full image planes.",
        "indicators": ["stego", "lsb", "png", "bmp", "jpeg", "jpg", "wav", "exif", "zsteg", "steghide"],
        "strategy": "stego_zsteg_stegseek_deep",
        "tools": ["zsteg", "stegseek", "steghide", "exiftool", "pngcheck", "python3"],
        "pivot_on_failure": "stego_lsb_extract",
        "false_positive_guard": "Require printable payload validation rather than high-entropy random LSB noise.",
    },
    {
        "ttp_id": "CTF-TTP-OSINT-01",
        "category": "osint",
        "specialist_id": "CTF-09",
        "name": "Scoped Artifact Metadata, Email/Domain/Handle Correlation",
        "objective": "Extract EXIF GPS/author tags, embedded URLs, PGP fingerprints & metadata strictly from supplied materials or authorized scope.",
        "indicators": ["osint", "whois", "dig", "domain", "handle", "exif", "gps", "metadata", "username"],
        "strategy": "osint_artifact_correlate",
        "tools": ["exiftool", "python3", "dig", "whois", "sherlock"],
        "pivot_on_failure": "forensics_strings_meta_eof",
        "false_positive_guard": "Never perform unapproved external scraping against unrelated public targets.",
    },
    {
        "ttp_id": "CTF-TTP-PROG-01",
        "category": "programming_algorithmic",
        "specialist_id": "CTF-10",
        "name": "Multi-Stage Transform Pipeline, SymPy/Z3 Puzzle & Misc Decoder",
        "objective": "Reverse multi-stage ASCII/Base/Hex/ROT/XOR/zlib pipelines and evaluate constrained algebraic puzzles via Z3/SymPy.",
        "indicators": ["algorithm", "puzzle", "equation", "solve", "script", "matrix", "fibonacci", "miscellaneous"],
        "strategy": "prog_auto_pipeline_solver",
        "tools": ["python3", "z3", "sympy"],
        "pivot_on_failure": "crypto_smt_constraint",
        "false_positive_guard": "Never eval() untrusted challenge input directly; use AST/symbolic solvers only.",
    },
)


def resolve_repo_disk_path(entry: dict[str, Any]) -> Path | None:
    """Locate a repository clone across ctf_skills_100/, skill-sources/, ctf_edu_sources/, and legacy dirs."""
    slug = str(entry["slug"])
    safe_name = slug.replace("/", "__")
    for bucket in ("skills_and_guides", "mcp_bridges", "tools_and_solvers"):
        cand = CTF_100_SOURCES_DIR / bucket / safe_name
        if cand.is_dir() and (cand / ".git").exists():
            return cand
    owner, repo = slug.split("/", 1)
    edu_cand = STRIX_DIR / "external_knowledge" / "ctf_edu_sources" / owner / repo
    if edu_cand.is_dir():
        return edu_cand
    for hint in entry.get("local_hints") or ():
        hc = STRIX_DIR / str(hint)
        if hc.exists():
            return hc
    return None


def _resolve_tool_bin_quick(name: str) -> str:
    extra = (
        __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools"),
        __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "tools-venv/bin"),
        __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "research/ctf_eval_workspace/.gems/bin"),
        "/usr/share/ghidra/support",
        "~/.local/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/usr/sbin",
    )
    import os
    search_path = os.pathsep.join([*extra, os.environ.get("PATH", "")])
    return shutil.which(name, path=search_path) or ""


def _check_python_module_in_any_env(mod: str) -> tuple[bool, str]:
    if importlib.util.find_spec(mod) is not None:
        return True, "system_python"
    tv = STRIX_DIR / "tools-venv" / "bin" / "python3"
    if tv.is_file():
        p = subprocess.run(
            [str(tv), "-c", f"import importlib.util,sys;sys.exit(0 if importlib.util.find_spec({mod!r}) else 1)"],
            capture_output=True,
            timeout=5,
        )
        if p.returncode == 0:
            return True, "tools_venv"
    return False, ""



_CTF_FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*(?:\n|\Z)", re.S)
_CTF_MALFORMED_TITLE_RE = re.compile(
    r"(?:^$|^[-=_`~*?#]{2,}$|^<(?:(?:div|p|picture|a|img|h[1-6])\b|!--)|^!\[[^\]]*\]\(|<%|\{\{|\{%|^(?:todo|tbd)$|\[!\[|img\.shields\.io|travis-ci\.org|https?://[^\s]+\]\(https?://)",
    re.I,
)
_CTF_GENERIC_HEADINGS = frozenset({
    "overview", "challenges", "todo", "tbd", "getting started", "supporting",
    "ethics", "introduction", "table of contents", "contents", "license",
    "contributing", "installation", "usage", "about", "readme", "notes",
})


def _strip_ctf_title_noise(text: str) -> str:
    s = _html_lib.unescape(text)
    s = re.sub(r"<!--.*?-->", " ", s, flags=re.S)
    s = re.sub(r"\[!\[[^\]]*\]\([^)]*\)\]\([^)]*\)", " ", s)
    s = re.sub(r"!\[[^\]]*\]\([^)]*\)", " ", s)
    s = re.sub(r"!\[[^\]]*\]\[[^\]]*\]", " ", s)
    s = re.sub(r"\[https?://[^\]]+\]\(https?://[^)]+\)", " ", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    s = re.sub(r"<[^>]+>", " ", s)
    s = re.sub(r"[`*_~]+", "", s)
    return re.sub(r"\s+", " ", s).strip(" -:|#/")


def _derive_clean_skill_title(cleaned: str, slug: str, rel_p: str, stem: str) -> str:
    repo_short = slug.split("/")[-1] if "/" in slug else slug
    fm_name = ""
    fm_title = ""
    body = cleaned.lstrip("\ufeff")
    m_fm = _CTF_FRONTMATTER_RE.match(body)
    if m_fm:
        fm_block = m_fm.group(1)
        body = body[m_fm.end():]
        for ln in fm_block.splitlines():
            m_kv = re.match(r"^\s*(title|name)\s*:\s*(.+?)\s*$", ln, re.I)
            if m_kv:
                k = m_kv.group(1).lower()
                v = m_kv.group(2).strip().strip("\"'")
                if k == "title" and v:
                    fm_title = v
                elif k == "name" and v:
                    fm_name = v
    body_nc = re.sub(r"<!--.*?-->", "\n", body, flags=re.S)
    body_nc = re.sub(r"```.*?```", "\n", body_nc, flags=re.S)
    lines = body_nc.splitlines()
    for i, ln in enumerate(lines[:80]):
        s = ln.strip()
        cand = ""
        if re.match(r"^#\s+\S", s):
            cand = _strip_ctf_title_noise(s.lstrip("#").strip())
        elif re.search(r"<h1\b[^>]*>(.*?)</h1>", s, re.I):
            m_h1 = re.search(r"<h1\b[^>]*>(.*?)</h1>", s, re.I)
            if m_h1:
                cand = _strip_ctf_title_noise(m_h1.group(1))
        elif i + 1 < len(lines) and re.match(r"^={3,}\s*$", lines[i + 1].strip()) and s and not s.startswith(("<", "|", "-", "#")):
            cand = _strip_ctf_title_noise(s)
        if cand and len(cand) >= 3 and cand.lower() not in _CTF_GENERIC_HEADINGS and not _CTF_MALFORMED_TITLE_RE.search(cand):
            return cand[:120]
    fm_pick = _strip_ctf_title_noise(fm_title or fm_name)
    if fm_pick and len(fm_pick) >= 3 and fm_pick.lower() not in _CTF_GENERIC_HEADINGS:
        if ".github/" in rel_p.lower() or fm_pick.lower() in {"bug report", "feature request", "question", "custom issue template"}:
            return f"{repo_short}: {fm_pick}"[:120]
        return fm_pick[:120]
    p = Path(rel_p)
    stem_clean = re.sub(r"[_-]+", " ", stem).strip()
    parent_clean = re.sub(r"[_-]+", " ", p.parent.name).strip() if p.parent.name and p.parent.name not in (".", "") else ""
    if p.name.upper() in ("README.MD", "SKILL.MD"):
        if parent_clean and parent_clean.lower() not in {"docs", "doc", ".github", "src"}:
            return f"{repo_short}: {parent_clean}"[:120]
        return slug[:120]
    label = stem_clean.title() if stem_clean.islower() or stem_clean.isupper() else stem_clean
    return f"{repo_short}: {label}"[:120]


def _extract_skill_cards_from_repo(entry: dict[str, Any], repo_dir: Path, sha: str, max_files: int = 12) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract prompt-injection-sanitized skill & technique cards from markdown files in a cloned repo."""
    cards: list[dict[str, Any]] = []
    quarantine: list[dict[str, Any]] = []
    slug = entry["slug"]
    all_md = sorted(
        (p for p in repo_dir.rglob("*.md") if ".git" not in p.parts and p.is_file() and p.stat().st_size <= 262144),
        key=lambda p: (0 if p.name.upper() == "SKILL.MD" else (1 if p.name.upper() == "README.MD" else 2), len(p.parts), str(p)),
    )
    seen_hashes: set[str] = set()
    for md_p in all_md[: max_files * 3]:
        if len(cards) >= max_files:
            break
        try:
            raw = md_p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if len(raw.strip()) < 40:
            continue
        cleaned, inj_hits = sanitize_ctf_skill_text(raw)
        rel_p = str(md_p.relative_to(repo_dir))
        if inj_hits > 0:
            quarantine.append({
                "quarantine_id": hashlib.sha256(f"{slug}:{rel_p}:inj".encode()).hexdigest()[:16],
                "slug": slug,
                "source_file": rel_p,
                "reason": f"prompt_injection_patterns_stripped:{inj_hits}",
                "preview": raw[:240],
            })
        # Extract compact title + first meaningful 600 chars of actionable guidance (skip badges, HTML tags, HR dividers)
        lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip() and not ln.strip().startswith("[![")]
        if not lines:
            continue
        title = _derive_clean_skill_title(cleaned, slug, rel_p, md_p.stem)
        body_excerpt = "\n".join(lines[:28])[:1200]
        if len(body_excerpt) < 40:
            continue
        chash = hashlib.sha256(body_excerpt.encode("utf-8", errors="ignore")).hexdigest()[:24]
        if chash in seen_hashes:
            continue
        seen_hashes.add(chash)
        cards.append({
            "skill_id": f"CTF100-SK-{hashlib.sha256(f'{slug}:{rel_p}'.encode()).hexdigest()[:10].upper()}",
            "repo_id": entry["repo_id"],
            "slug": slug,
            "source_file": rel_p,
            "source_commit": sha,
            "domain": entry["domain"],
            "ctf_categories_json": json.dumps(entry["ctf_categories"]),
            "specialists_json": json.dumps(entry["specialists"]),
            "title": title,
            "summary": body_excerpt[:450],
            "guidance_excerpt": body_excerpt,
            "content_hash": chash,
        })
    return cards, quarantine


def build_ctf_100_database(*, db_path: Path | None = None, write_manifest: bool | None = None) -> dict[str, Any]:
    """Audit all 100 repositories on host and populate isolated `ctf_100_skills_kb.db` + JSON manifest."""
    target_db = db_path or CTF_100_KB_PATH
    target_db.parent.mkdir(parents=True, exist_ok=True)
    tmp_db = target_db.with_suffix(".db.tmp")
    if tmp_db.exists():
        tmp_db.unlink()

    con = sqlite3.connect(str(tmp_db))
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(
        """
        CREATE TABLE ctf_repos_100 (
            repo_id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            url TEXT NOT NULL,
            domain TEXT NOT NULL,
            kind TEXT NOT NULL,
            ctf_categories_json TEXT NOT NULL,
            specialists_json TEXT NOT NULL,
            description TEXT NOT NULL,
            local_path TEXT NOT NULL,
            head_commit TEXT NOT NULL,
            runtime_status TEXT NOT NULL,
            verified_bins_json TEXT NOT NULL,
            verified_py_mods_json TEXT NOT NULL,
            prereq_note TEXT NOT NULL,
            skill_cards_count INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE ctf_repos_fts USING fts5(
            repo_id UNINDEXED, slug, domain, kind, ctf_categories, description
        );
        CREATE TABLE ctf_skills_100 (
            skill_id TEXT PRIMARY KEY,
            repo_id TEXT NOT NULL,
            slug TEXT NOT NULL,
            source_file TEXT NOT NULL,
            source_commit TEXT NOT NULL,
            domain TEXT NOT NULL,
            ctf_categories_json TEXT NOT NULL,
            specialists_json TEXT NOT NULL,
            title TEXT NOT NULL,
            summary TEXT NOT NULL,
            guidance_excerpt TEXT NOT NULL,
            content_hash TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE ctf_skills_fts USING fts5(
            skill_id UNINDEXED, slug, domain, ctf_categories, title, guidance_excerpt
        );
        CREATE TABLE ctf_methods_ttps (
            ttp_id TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            specialist_id TEXT NOT NULL,
            name TEXT NOT NULL,
            objective TEXT NOT NULL,
            indicators_json TEXT NOT NULL,
            strategy TEXT NOT NULL,
            tools_json TEXT NOT NULL,
            pivot_on_failure TEXT NOT NULL,
            false_positive_guard TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE ctf_ttps_fts USING fts5(
            ttp_id UNINDEXED, category, name, objective, indicators, strategy, tools
        );
        CREATE TABLE ctf_quarantine (
            quarantine_id TEXT PRIMARY KEY,
            slug TEXT NOT NULL,
            source_file TEXT NOT NULL,
            reason TEXT NOT NULL,
            preview TEXT NOT NULL
        );
        """
    )

    now = utc_now()
    status_counts: dict[str, int] = {}
    total_cards = 0
    total_quarantine = 0
    repo_rows_out: list[dict[str, Any]] = []

    for entry in CTF_TOP100_REPOS:
        repo_dir = resolve_repo_disk_path(entry)
        sha = ""
        if repo_dir and (repo_dir / ".git").exists():
            r = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], capture_output=True, text=True)
            sha = r.stdout.strip()
        vbins = {b: p for b in entry["cli_binaries"] if (p := _resolve_tool_bin_quick(b))}
        vmods = {}
        for m in entry["python_modules"]:
            ok_m, env_m = _check_python_module_in_any_env(m)
            if ok_m:
                vmods[m] = env_m

        cards: list[dict[str, Any]] = []
        quars: list[dict[str, Any]] = []
        if repo_dir and repo_dir.is_dir():
            cards, quars = _extract_skill_cards_from_repo(entry, repo_dir, sha or "indexed")

        # Truthful classification of operational state
        if vbins or vmods:
            rstatus = "installed_and_verified"
        elif entry["prereq_note"] and repo_dir is not None:
            rstatus = "cloned_prereq_unavailable_on_host"
        elif repo_dir is not None and cards:
            rstatus = "cloned_and_skills_ingested"
        elif repo_dir is not None:
            rstatus = "cloned_metadata_only"
        else:
            rstatus = "cataloged_only"

        status_counts[rstatus] = status_counts.get(rstatus, 0) + 1
        row_dict = {
            "repo_id": entry["repo_id"],
            "slug": entry["slug"],
            "url": entry["url"],
            "domain": entry["domain"],
            "kind": entry["kind"],
            "ctf_categories": entry["ctf_categories"],
            "specialists": entry["specialists"],
            "description": entry["description"],
            "local_path": str(repo_dir) if repo_dir else "",
            "head_commit": sha,
            "runtime_status": rstatus,
            "verified_bins": vbins,
            "verified_py_mods": vmods,
            "prereq_note": entry["prereq_note"],
            "skill_cards_count": len(cards),
        }
        repo_rows_out.append(row_dict)

        con.execute(
            "INSERT INTO ctf_repos_100 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                entry["repo_id"], entry["slug"], entry["url"], entry["domain"], entry["kind"],
                json.dumps(entry["ctf_categories"]), json.dumps(entry["specialists"]), entry["description"],
                str(repo_dir) if repo_dir else "", sha, rstatus, json.dumps(vbins), json.dumps(vmods),
                entry["prereq_note"], len(cards), now,
            ),
        )
        con.execute(
            "INSERT INTO ctf_repos_fts VALUES (?,?,?,?,?,?)",
            (entry["repo_id"], entry["slug"], entry["domain"], entry["kind"], " ".join(entry["ctf_categories"]), entry["description"]),
        )
        for c in cards:
            con.execute(
                "INSERT INTO ctf_skills_100 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    c["skill_id"], c["repo_id"], c["slug"], c["source_file"], c["source_commit"], c["domain"],
                    c["ctf_categories_json"], c["specialists_json"], c["title"], c["summary"], c["guidance_excerpt"], c["content_hash"],
                ),
            )
            con.execute(
                "INSERT INTO ctf_skills_fts VALUES (?,?,?,?,?,?)",
                (c["skill_id"], c["slug"], c["domain"], c["ctf_categories_json"], c["title"], c["guidance_excerpt"]),
            )
            total_cards += 1
        for q in quars:
            con.execute(
                "INSERT OR IGNORE INTO ctf_quarantine VALUES (?,?,?,?,?)",
                (q["quarantine_id"], q["slug"], q["source_file"], q["reason"], q["preview"]),
            )
            total_quarantine += 1

    for ttp in CTF_TTPS_CATALOG:
        con.execute(
            "INSERT INTO ctf_methods_ttps VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                ttp["ttp_id"], ttp["category"], ttp["specialist_id"], ttp["name"], ttp["objective"],
                json.dumps(ttp["indicators"]), ttp["strategy"], json.dumps(ttp["tools"]),
                ttp["pivot_on_failure"], ttp["false_positive_guard"],
            ),
        )
        con.execute(
            "INSERT INTO ctf_ttps_fts VALUES (?,?,?,?,?,?,?)",
            (
                ttp["ttp_id"], ttp["category"], ttp["name"], ttp["objective"],
                " ".join(ttp["indicators"]), ttp["strategy"], " ".join(ttp["tools"]),
            ),
        )

    con.commit()
    con.close()
    tmp_db.replace(target_db)

    manifest = {
        "schema_version": "ctf_top100_v1",
        "generated_at": now,
        "db_path": str(target_db),
        "total_repos": len(CTF_TOP100_REPOS),
        "status_counts": status_counts,
        "total_skill_cards_ingested": total_cards,
        "total_ttps_registered": len(CTF_TTPS_CATALOG),
        "quarantined_injections": total_quarantine,
        "repositories": repo_rows_out,
    }
    should_write_manifest = (db_path is None) if write_manifest is None else bool(write_manifest)
    if should_write_manifest:
        (STRIX_DIR / "docs" / "reports" / "STRIX_CTF_TOP100_MANIFEST.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
    return manifest


class CTFKnowledge100Store:
    """Strictly read-only (`?mode=ro`) FTS5 query interface for Top-100 CTF skills, TTPs & repos."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or CTF_100_KB_PATH

    def _ro_conn(self) -> sqlite3.Connection | None:
        if not self.db_path.is_file():
            return None
        try:
            con = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
            con.row_factory = sqlite3.Row
            return con
        except Exception:
            return None

    @staticmethod
    def _sanitize_skill_title(item: dict[str, Any]) -> None:
        t = str(item.get("title") or "").strip()
        if not t or _CTF_MALFORMED_TITLE_RE.search(t):
            fallback = str(item.get("slug") or item.get("source_file") or item.get("skill_id") or "ctf-skill").strip()
            item["title"] = Path(fallback).stem if ("/" in fallback or fallback.endswith(".md")) else fallback

    @staticmethod
    def _build_safe_fts_query(raw_tokens: list[str]) -> str:
        quoted: list[str] = []
        seen: set[str] = set()
        for raw in raw_tokens:
            for part in re.findall(r"[A-Za-z0-9_]+", str(raw)):
                if len(part) < 2:
                    continue
                low = part.lower()
                if low in seen:
                    continue
                seen.add(low)
                quoted.append('"' + part.replace('"', '""') + '"')
                if len(quoted) >= 8:
                    return " OR ".join(quoted)
        return " OR ".join(quoted)

    def query_skills(self, category: str = "", keywords: list[str] | None = None, limit: int = 6) -> list[dict[str, Any]]:
        con = self._ro_conn()
        if con is None:
            return []
        try:
            lim = max(1, min(int(limit or 6), 30))
            cat = str(category or "").strip().lower()
            fts_q = self._build_safe_fts_query(list(keywords or []))
            if fts_q and cat:
                cat_like = f'%"{cat}"%'
                rows = con.execute(
                    "SELECT s.skill_id, s.slug, s.domain, s.ctf_categories_json, s.title, s.summary, s.source_file "
                    "FROM ctf_skills_fts f JOIN ctf_skills_100 s ON s.skill_id = f.skill_id "
                    "WHERE ctf_skills_fts MATCH ? AND (LOWER(s.domain) = ? OR LOWER(s.ctf_categories_json) LIKE ?) "
                    "ORDER BY bm25(ctf_skills_fts) LIMIT ?",
                    (fts_q, cat, cat_like, lim),
                ).fetchall()
            elif fts_q:
                rows = con.execute(
                    "SELECT s.skill_id, s.slug, s.domain, s.ctf_categories_json, s.title, s.summary, s.source_file "
                    "FROM ctf_skills_fts f JOIN ctf_skills_100 s ON s.skill_id = f.skill_id "
                    "WHERE ctf_skills_fts MATCH ? ORDER BY bm25(ctf_skills_fts) LIMIT ?",
                    (fts_q, lim),
                ).fetchall()
            elif cat:
                cat_like = f'%"{cat}"%'
                rows = con.execute(
                    "SELECT skill_id, slug, domain, ctf_categories_json, title, summary, source_file "
                    "FROM ctf_skills_100 WHERE LOWER(domain) = ? OR LOWER(ctf_categories_json) LIKE ? LIMIT ?",
                    (cat, cat_like, lim),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT skill_id, slug, domain, ctf_categories_json, title, summary, source_file "
                    "FROM ctf_skills_100 LIMIT ?",
                    (lim,),
                ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["ctf_categories"] = json.loads(d.pop("ctf_categories_json", "[]") or "[]")
                self._sanitize_skill_title(d)
                out.append(d)
            return out
        except Exception:
            return []
        finally:
            con.close()

    def query_ttps(self, category: str = "", keywords: list[str] | None = None, limit: int = 8) -> list[dict[str, Any]]:
        con = self._ro_conn()
        if con is None:
            return [dict(t) for t in CTF_TTPS_CATALOG if not category or t["category"] == category][:limit]
        try:
            lim = max(1, min(int(limit or 8), 30))
            cat = str(category or "").strip()
            fts_q = self._build_safe_fts_query(list(keywords or []))
            if fts_q and cat:
                rows = con.execute(
                    "SELECT m.* FROM ctf_ttps_fts f JOIN ctf_methods_ttps m ON m.ttp_id = f.ttp_id "
                    "WHERE ctf_ttps_fts MATCH ? AND LOWER(m.category) = LOWER(?) LIMIT ?",
                    (fts_q, cat, lim),
                ).fetchall()
            elif cat and not fts_q:
                rows = con.execute("SELECT * FROM ctf_methods_ttps WHERE LOWER(category) = LOWER(?) LIMIT ?", (cat, lim)).fetchall()
            elif fts_q:
                rows = con.execute(
                    "SELECT m.* FROM ctf_ttps_fts f JOIN ctf_methods_ttps m ON m.ttp_id = f.ttp_id "
                    "WHERE ctf_ttps_fts MATCH ? LIMIT ?",
                    (fts_q, lim),
                ).fetchall()
            else:
                rows = con.execute("SELECT * FROM ctf_methods_ttps LIMIT ?", (lim,)).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["indicators"] = json.loads(d.pop("indicators_json", "[]") or "[]")
                d["tools"] = json.loads(d.pop("tools_json", "[]") or "[]")
                out.append(d)
            return out
        except Exception:
            return [dict(t) for t in CTF_TTPS_CATALOG if not category or t["category"] == category][:limit]
        finally:
            con.close()

    def get_summary(self) -> dict[str, Any]:
        con = self._ro_conn()
        if con is None:
            return {"db_ready": False, "repos_total": len(CTF_TOP100_REPOS), "ttps_total": len(CTF_TTPS_CATALOG)}
        try:
            repos_cnt = int(con.execute("SELECT COUNT(*) FROM ctf_repos_100").fetchone()[0])
            skills_cnt = int(con.execute("SELECT COUNT(*) FROM ctf_skills_100").fetchone()[0])
            ttps_cnt = int(con.execute("SELECT COUNT(*) FROM ctf_methods_ttps").fetchone()[0])
            quar_cnt = int(con.execute("SELECT COUNT(*) FROM ctf_quarantine").fetchone()[0])
            by_stat = {
                r[0]: int(r[1])
                for r in con.execute("SELECT runtime_status, COUNT(*) FROM ctf_repos_100 GROUP BY runtime_status").fetchall()
            }
            return {
                "db_ready": True,
                "db_path": str(self.db_path),
                "repos_total": repos_cnt,
                "skills_ingested": skills_cnt,
                "ttps_registered": ttps_cnt,
                "quarantined": quar_cnt,
                "status_breakdown": by_stat,
            }
        except Exception:
            return {"db_ready": False, "repos_total": len(CTF_TOP100_REPOS), "ttps_total": len(CTF_TTPS_CATALOG)}
        finally:
            con.close()
