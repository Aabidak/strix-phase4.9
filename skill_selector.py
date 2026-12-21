#!/usr/bin/env python3
"""
Portable Skill Selector & Specialist Router for STRIX Phase 4.9 (CTF Student Edition).
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from strix_paths import get_strix_home

STRIX_DIR = get_strix_home()

_CTF_KEYWORDS: dict[str, tuple[str, ...]] = {
    "ctf_web": ("web", "http", "https", "sqli", "xss", "csrf", "ssrf", "jwt", "cookie", "graphql", "api", "robots", "ssti", "lfi", "idor"),
    "ctf_crypto": ("crypto", "cipher", "rsa", "aes", "xor", "base64", "rot13", "caesar", "vigenere", "hash", "decode", "decrypt", "modulus"),
    "ctf_forensics": ("forensics", "pcap", "pcapng", "memory", "disk", "carve", "binwalk", "exif", "zip", "pdf", "git", "strings", "dump"),
    "ctf_stego": ("stego", "steganography", "lsb", "png", "bmp", "jpg", "wav", "audio", "pixel", "zero-width", "whitespace", "steghide"),
    "ctf_re": ("reverse", "reversing", "elf", "binary", "disasm", "objdump", "ghidra", "radare", "pyc", "decompile", "obfuscate", "crackme"),
    "ctf_pwn": ("pwn", "bof", "overflow", "rop", "canary", "pie", "relro", "checksec", "gdb", "pwntools", "format string", "shellcode"),
    "ctf_network": ("network", "pcap", "tshark", "wireshark", "dns", "tcp", "udp", "icmp", "packet", "stream", "capture"),
    "ctf_osint": ("osint", "gps", "metadata", "whois", "geolocate", "social", "username", "domain"),
}

_BUILTIN_SKILLS: dict[str, dict[str, Any]] = {
    "ctf-web-analyst": {
        "name": "ctf-web-analyst",
        "category": "ctf_web",
        "specialist": "CTF-01",
        "description": "Web CTF header, cookie, JWT, JS source, and authorized endpoint auditing.",
        "enabled": True,
    },
    "ctf-crypto-solver": {
        "name": "ctf-crypto-solver",
        "category": "ctf_crypto",
        "specialist": "CTF-02",
        "description": "Multi-layer encodings, classical ciphers, XOR crib-dragging, Vigenere, and weak RSA attacks.",
        "enabled": True,
    },
    "ctf-forensics-analyst": {
        "name": "ctf-forensics-analyst",
        "category": "ctf_forensics",
        "specialist": "CTF-03",
        "description": "Magic-byte detection, EOF carving, archive/PDF/SQLite/Git/PCAP forensic analysis.",
        "enabled": True,
    },
    "ctf-reverse-engineer": {
        "name": "ctf-reverse-engineer",
        "category": "ctf_re",
        "specialist": "CTF-04",
        "description": "Safe static binary, bytecode (.pyc), and obfuscated script analysis.",
        "enabled": True,
    },
    "ctf-binary-triage": {
        "name": "ctf-binary-triage",
        "category": "ctf_pwn",
        "specialist": "CTF-05",
        "description": "ELF security mitigation profiling (NX/PIE/Canary/RELRO), symbols, and cyclic offsets.",
        "enabled": True,
    },
    "ctf-network-analyst": {
        "name": "ctf-network-analyst",
        "category": "ctf_network",
        "specialist": "CTF-07",
        "description": "PCAP/PCAPNG packet, HTTP, DNS, and stream extraction.",
        "enabled": True,
    },
    "ctf-stego-analyst": {
        "name": "ctf-stego-analyst",
        "category": "ctf_stego",
        "specialist": "CTF-08",
        "description": "PNG/JPEG/WAV metadata, multi-channel LSB bitplanes, and zero-width Unicode steganography.",
        "enabled": True,
    },
}


def discover_custom_skills(skills_dir: Path | None = None) -> dict[str, dict[str, Any]]:
    catalog: dict[str, dict[str, Any]] = {k: dict(v) for k, v in _BUILTIN_SKILLS.items()}
    root = Path(skills_dir) if skills_dir is not None else (get_strix_home() / "skills")
    if root.is_dir():
        for md in sorted(root.rglob("*.md")):
            sid = md.stem.lower().replace(" ", "-")
            if sid in catalog:
                continue
            try:
                first_line = md.read_text(encoding="utf-8", errors="ignore").splitlines()[0].lstrip("# ").strip()
            except Exception:
                first_line = sid
            catalog[sid] = {
                "name": sid,
                "category": md.parent.name,
                "specialist": "CTF-00",
                "description": first_line[:200],
                "path": str(md),
                "enabled": True,
            }
    return catalog


def analyze_targets(targets: list[str] | None) -> set[str]:
    signals: set[str] = set()
    for t in targets or []:
        low = str(t or "").lower()
        if low.startswith(("http://", "https://")):
            signals.add("ctf_web")
            signals.add("web")
        if any(ext in low for ext in (".pcap", ".pcapng", ".cap")):
            signals.add("ctf_network")
            signals.add("ctf_forensics")
        if any(ext in low for ext in (".png", ".jpg", ".jpeg", ".bmp", ".gif", ".wav")):
            signals.add("ctf_stego")
        if any(ext in low for ext in (".elf", ".bin", ".exe", ".so", ".pyc", ".o")):
            signals.add("ctf_re")
            signals.add("ctf_pwn")
        if any(ext in low for ext in (".zip", ".tar", ".gz", ".pdf", ".docx", ".db", ".sqlite")):
            signals.add("ctf_forensics")
        for sig, kws in _CTF_KEYWORDS.items():
            if any(k in low for k in kws):
                signals.add(sig)
    return signals


def analyze_instruction(instruction: str | None) -> set[str]:
    signals: set[str] = set()
    low = str(instruction or "").lower()
    if "ctf" in low or "flag{" in low or "capture the flag" in low:
        signals.add("ctf")
    for sig, kws in _CTF_KEYWORDS.items():
        if any(re.search(rf"\b{re.escape(k)}\b", low) or k in low for k in kws):
            signals.add(sig)
    return signals


def select_skills(
    catalog: dict[str, dict[str, Any]],
    target_signals: set[str],
    instruction_signals: set[str],
    instruction: str = "",
) -> tuple[str, list[str], list[str], dict[str, Any]]:
    combined = set(target_signals) | set(instruction_signals)
    mode = "ctf" if ("ctf" in combined or any(s.startswith("ctf_") for s in combined)) else "standard"
    matched: list[str] = []
    for sid, meta in catalog.items():
        if not meta.get("enabled", True):
            continue
        cat = str(meta.get("category", "")).lower()
        if cat in combined or (mode == "ctf" and cat.startswith("ctf_") and not any(s.startswith("ctf_") for s in combined)):
            matched.append(sid)
    if not matched:
        matched = ["ctf-web-analyst", "ctf-crypto-solver", "ctf-forensics-analyst"]
    root_skills = matched[:3]
    sub_skills = matched[3:8]
    return mode, root_skills, sub_skills, {"signals": sorted(combined), "mode": mode}


def build_specialist_agent_map(
    catalog: dict[str, dict[str, Any]],
    signals: set[str],
) -> dict[str, list[str]]:
    agent_map: dict[str, list[str]] = {}
    for sid, meta in catalog.items():
        if not meta.get("enabled", True):
            continue
        cat = str(meta.get("category", "")).lower()
        if not signals or cat in signals or "ctf" in signals:
            spec = str(meta.get("specialist") or "CTF-00")
            agent_map.setdefault(spec, []).append(sid)
    return agent_map


def route_extended_anthropic_skills(instruction: str, limit: int = 6) -> list[dict[str, Any]]:
    try:
        import knowledge_base as kb
        hits = kb.search_kb(instruction or "ctf web crypto forensics", limit=limit)
        if isinstance(hits, list):
            return [
                {
                    "title": h.get("title", ""),
                    "source_repo": h.get("source_repo", ""),
                    "domain": h.get("domain", ""),
                    "kind": h.get("kind", ""),
                }
                for h in hits[:limit]
                if isinstance(h, dict)
            ]
    except Exception:
        pass
    return []
