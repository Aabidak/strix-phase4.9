#!/usr/bin/env python3
"""
STRIX Phase 4.9 — Built-in Offline CTF Playbook & Command Cheat Sheet (`ctf/ctf_playbook.py`).

Gives students structured, category-by-category CTF methodologies and exact Linux/Kali
commands they can learn and run manually alongside `strix-ctf`.
"""
from __future__ import annotations

from typing import Any

CTF_PLAYBOOK: dict[str, dict[str, Any]] = {
    "web": {
        "category": "web_exploitation",
        "title": "Web Exploitation CTF Playbook",
        "checklist": [
            "Inspect page HTML source, inline JS, comments, HTTP response headers, and cookies.",
            "Check /robots.txt, /sitemap.xml, /.well-known/security.txt, /backup, /.git/HEAD, and /api routes.",
            "Decode any JWT tokens (check alg:none, weak HS256 secret, kid header, role/admin claims).",
            "Test input handling on authorized lab forms/parameters (SQLi, SSTI, IDOR, LFI/path traversal, SSRF, XSS).",
        ],
        "commands": [
            "curl -i http://127.0.0.1:8080/",
            "curl -s http://127.0.0.1:8080/robots.txt",
            "strix-ctf solve --title 'Web Lab' --url http://127.0.0.1:8080/ --category-hint web_exploitation",
            "strix-ctf decode 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...'",
        ],
    },
    "crypto": {
        "category": "cryptography",
        "title": "Cryptography CTF Playbook",
        "checklist": [
            "Identify encoding layers first (Base64/32/16/85, Hex, URL, Binary, Decimal, Morse, Reversed).",
            "Test classical ciphers (ROT13, Caesar 1-25, Atbash, ROT47, Rail-Fence, Vigenere).",
            "For hex/binary ciphertext, run single-byte and repeating-key XOR crib-dragging with CTF{/flag{.",
            "For RSA challenges, inspect n, e, c for small e (e=3), close primes (Fermat), small d (Wiener), or common modulus.",
        ],
        "commands": [
            "strix-ctf decode ciphertext.txt",
            "strix-ctf rsa --n <N> --e <E> --c <C>",
            "strix-ctf solve --title 'Crypto Challenge' --artifact ciphertext.txt --category-hint cryptography",
        ],
    },
    "forensics": {
        "category": "digital_forensics",
        "title": "Digital Forensics CTF Playbook",
        "checklist": [
            "Always check magic bytes first (`file`, `xxd | head`) — extensions are often disguised.",
            "Scan printable strings, metadata (`exiftool`), and appended data after PNG IEND / JPEG FFD9.",
            "Carve embedded archives (`binwalk -e`), inspect ZIP/TAR/PDF streams, SQLite DBs, and `.git` commit history.",
        ],
        "commands": [
            "file artifact.bin && strings -n 6 artifact.bin | grep -iE 'ctf|flag'",
            "binwalk -e artifact.bin",
            "strix-ctf inspect artifact.bin",
            "strix-ctf solve --title 'Forensics' --artifact artifact.bin --category-hint digital_forensics",
        ],
    },
    "stego": {
        "category": "steganography",
        "title": "Steganography CTF Playbook",
        "checklist": [
            "Check metadata & PNG chunks (tEXt, zTXt, iTXt, EXIF) before pixel bitplanes.",
            "Inspect RGB / R / G / B / BGR least-significant-bit (LSB) bitstreams in PNG/BMP and WAV audio.",
            "For text files, check for invisible Zero-Width Unicode characters (U+200B/200C/200D) and trailing spaces/tabs.",
        ],
        "commands": [
            "exiftool image.png && pngcheck -v image.png",
            "zsteg image.png  # or steghide extract -sf image.jpg",
            "strix-ctf solve --title 'Stego' --artifact image.png --category-hint steganography",
        ],
    },
    "re": {
        "category": "reverse_engineering",
        "title": "Reverse Engineering CTF Playbook",
        "checklist": [
            "Start statically (zero execution): `file`, `strings`, `nm`, `readelf -s`, `objdump -d`.",
            "Look for encoded byte arrays (XOR/add/sub), `String.fromCharCode`, `atob`, or Python `.pyc` bytecode.",
            "Trace the comparison function (`strcmp`, `memcmp`, `check_flag`) in Ghidra/radare2/objdump.",
        ],
        "commands": [
            "file chal && strings chal | grep -iE 'ctf|flag|correct'",
            "objdump -d -M intel chal | less",
            "strix-ctf solve --title 'Crackme' --artifact chal --category-hint reverse_engineering",
        ],
    },
    "pwn": {
        "category": "binary_exploitation",
        "title": "Binary Exploitation (Pwn) Educational Playbook",
        "checklist": [
            "Profile mitigations first: NX, PIE, Stack Canary, RELRO (`strix-ctf inspect <elf>` or `checksec`).",
            "Identify unsafe functions (`gets`, `strcpy`, `sprintf`, `printf(user_input)`) and `win`/`flag` symbols.",
            "Use a De Bruijn cyclic pattern in local GDB to calculate exact stack return offset cleanly.",
        ],
        "commands": [
            "strix-ctf inspect vuln_binary",
            "strix-ctf cyclic create 200",
            "strix-ctf cyclic find 0x6161616b",
            "strix-ctf solve --title 'Pwn Triage' --artifact vuln_binary --category-hint binary_exploitation",
        ],
    },
    "network": {
        "category": "network_analysis",
        "title": "Network / PCAP CTF Playbook",
        "checklist": [
            "Inspect protocol hierarchy (`tshark -r cap.pcap -z io,phs`) and HTTP/DNS/TCP streams.",
            "Check HTTP objects, custom headers, DNS query subdomains (often hex/base64 encoded!), and ICMP payloads.",
            "STRIX Phase 4.9 includes a pure-Python PCAP/PCAPNG fallback parser even if tshark isn't installed.",
        ],
        "commands": [
            "tshark -r capture.pcap -Y 'http or dns' -T fields -e http.request.uri -e dns.qry.name",
            "strix-ctf solve --title 'PCAP Hunt' --artifact capture.pcap --category-hint network_analysis",
        ],
    },
    "osint": {
        "category": "osint",
        "title": "OSINT & Metadata CTF Playbook",
        "checklist": [
            "Extract EXIF GPS coordinates, camera make/model, author/creator tags, and PDF properties.",
            "Extract embedded emails, URLs, domains, usernames, and cryptographic hashes from challenge documents.",
            "Operate strictly within authorized competition scope.",
        ],
        "commands": [
            "strix-ctf inspect photo.jpg",
            "strix-ctf solve --title 'OSINT File' --artifact document.pdf --category-hint osint",
        ],
    },
}


def format_playbook(topic: str = "") -> str:
    key = topic.strip().lower()
    alias = {
        "web_exploitation": "web",
        "cryptography": "crypto",
        "digital_forensics": "forensics",
        "steganography": "stego",
        "reverse_engineering": "re",
        "binary_exploitation": "pwn",
        "network_analysis": "network",
    }
    key = alias.get(key, key)
    entries = [CTF_PLAYBOOK[key]] if key in CTF_PLAYBOOK else list(CTF_PLAYBOOK.values())
    lines = ["# STRIX Phase 4.9 — Student CTF Playbook", ""]
    for item in entries:
        lines.append(f"## {item['title']} (`{item['category']}`)")
        lines.append("")
        lines.append("**Checklist:**")
        for step in item["checklist"]:
            lines.append(f"- {step}")
        lines.append("")
        lines.append("**Starter Commands:**")
        lines.append("```bash")
        for cmd in item["commands"]:
            lines.append(cmd)
        lines.append("```")
        lines.append("")
    return "\n".join(lines)
